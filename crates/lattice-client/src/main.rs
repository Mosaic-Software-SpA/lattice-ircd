//! Command-line entry point for `lattice-client`.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use lattice_client::config::{config_directory, default_config_path};
use lattice_client::import::{ImportRequest, import, instructions, status};
use lattice_client::{ClientConfig, bridge, renew};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "lattice-client",
    version,
    about = "Loopback plaintext-to-PQ-TLS bridge with automatic certificate renewal"
)]
struct Cli {
    /// Client configuration file.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the loopback bridge and the renewal loop.
    Run {
        /// Override the loopback listener; must remain on loopback.
        #[arg(long)]
        listen: Option<String>,
    },
    /// Import a certificate, private key, and CA into the client directory.
    Import {
        /// Account name embedded in the certificate.
        #[arg(long)]
        account: String,
        /// IRC server as host:port.
        #[arg(long)]
        server: String,
        /// HTTPS registration service base URL.
        #[arg(long)]
        registrar: String,
        /// Certificate PEM.
        #[arg(long)]
        cert: PathBuf,
        /// ML-DSA-65 private key PEM.
        #[arg(long)]
        key: PathBuf,
        /// Lattice CA certificate PEM.
        #[arg(long)]
        ca: PathBuf,
        /// Replace existing installed credential files.
        #[arg(long)]
        force: bool,
    },
    /// Show certificate status without contacting the network.
    Status,
    /// Renew the certificate now, or only when due.
    Renew {
        /// Renew even when the certificate is outside its renewal window.
        #[arg(long)]
        force: bool,
    },
}

#[allow(clippy::print_stdout)]
fn print(text: &str) {
    println!("{text}");
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("lattice_client=info,warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

#[tokio::main]
async fn main() -> Result<()> {
    init_logging();
    let cli = Cli::parse();
    let config_path = match cli.config {
        Some(path) => path,
        None => default_config_path()?,
    };

    match cli.command {
        Commands::Run { listen } => {
            let mut config = ClientConfig::load(&config_path)?;
            if let Some(listen) = listen {
                config.listen = listen;
                config.validate()?;
            }
            let directory = config_directory(&config_path)?;
            bridge::run(config, directory).await
        }
        Commands::Import {
            account,
            server,
            registrar,
            cert,
            key,
            ca,
            force,
        } => {
            let request = ImportRequest {
                account,
                server,
                registrar,
                certificate: cert,
                private_key: key,
                ca,
                config_path: config_path.clone(),
                force,
            };
            let outcome = import(&request)?;
            let config = ClientConfig::load(&config_path)?;
            print(&instructions(&outcome, &config));
            Ok(())
        }
        Commands::Status => {
            let config = ClientConfig::load(&config_path)?;
            let directory = config_directory(&config_path)?;
            print(&status(&config, &directory)?);
            Ok(())
        }
        Commands::Renew { force } => {
            let config = ClientConfig::load(&config_path)?;
            let directory = config_directory(&config_path)?;
            let outcome = if force {
                Some(renew::renew_now(&config, &directory)?)
            } else {
                renew::renew_if_due(&config, &directory)?
            };
            match outcome {
                Some(outcome) => print(&format!(
                    "renewed fingerprint={} days_remaining={}",
                    outcome.fingerprint,
                    lattice_client::cert::days_remaining(outcome.not_after)
                )),
                None => print("certificate is outside its renewal window; nothing to do"),
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use clap::error::ErrorKind;

    use super::*;

    #[test]
    fn malformed_command_lines_are_refused() {
        for (arguments, kind) in [
            (&[][..], ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand),
            (&["connect"], ErrorKind::InvalidSubcommand),
            (
                &["import", "--account", "alice"],
                ErrorKind::MissingRequiredArgument,
            ),
            (&["run", "--listen"], ErrorKind::InvalidValue),
            (&["run", "--plaintext"], ErrorKind::UnknownArgument),
            (
                &["status", "--config", "a", "--config", "b"],
                ErrorKind::ArgumentConflict,
            ),
            (&["renew", "--force=yes"], ErrorKind::TooManyValues),
        ] {
            let line = std::iter::once(&"lattice-client").chain(arguments);
            let error = Cli::try_parse_from(line).unwrap_err();
            assert_eq!(error.kind(), kind, "{arguments:?}");
        }
        Cli::try_parse_from(["lattice-client", "renew", "--force", "--config", "a"]).unwrap();
    }
}

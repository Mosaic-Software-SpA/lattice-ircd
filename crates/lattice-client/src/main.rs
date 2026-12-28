//! Command-line entry point for `lattice-client`.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use lattice_client::config::{config_directory, default_config_path};
use lattice_client::import::{ImportRequest, import, instructions, status};
use lattice_client::{ClientConfig, bridge, renew};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

const DEFAULT_FILTER: &str = "lattice_client=info,warn";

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
    let requested = std::env::var("RUST_LOG").unwrap_or_default();
    let _ = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .with(log_filter(&requested, DEFAULT_FILTER))
        .try_init();
}

/// Parse a comma-separated list of `level`, `target` or `target=level`.
///
/// An empty or unusable list selects `default`, so that a mistake cannot
/// silence the log. Span filters (`target[span]`) are not supported.
fn log_filter(requested: &str, default: &str) -> Targets {
    let directives: Vec<String> = requested
        .split(',')
        .map(|directive| {
            directive
                .split('=')
                .map(str::trim)
                .collect::<Vec<_>>()
                .join("=")
        })
        .filter(|directive| !directive.is_empty())
        .collect();
    // The parser takes anything else for a target name, which would match
    // nothing and silence the log.
    let odd = |c: char| c.is_whitespace() || matches!(c, '[' | ']' | '{' | '}');
    let usable = !directives.is_empty() && !directives.iter().any(|text| text.contains(odd));
    usable
        .then(|| directives.join(",").parse().ok())
        .flatten()
        .unwrap_or_else(|| default.parse().unwrap_or_default())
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

    use tracing::Level;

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

    #[test]
    fn an_empty_or_unusable_log_filter_selects_the_default() {
        for bad in [
            "",
            "  ",
            ",",
            " , ,",
            "lattice_client=loud",
            "lattice_client=info;x",
            "lattice_client=info=debug",
            "lattice_client[span]=debug",
            "warn info",
            "lattice_client warn",
            "lattice_client=info rustls=warn",
            "lattice_client[{conn=1}]=debug",
        ] {
            let filter = log_filter(bad, DEFAULT_FILTER);
            assert!(
                filter.would_enable("lattice_client", &Level::INFO),
                "{bad:?}"
            );
            assert!(
                !filter.would_enable("lattice_client", &Level::DEBUG),
                "{bad:?}"
            );
            assert!(!filter.would_enable("rustls", &Level::INFO), "{bad:?}");
        }
    }

    #[test]
    fn stray_commas_and_spaces_do_not_change_a_log_filter() {
        for text in [
            "lattice_client=debug,warn",
            " lattice_client=debug , warn ,",
            ",lattice_client=DEBUG,,WARN",
            "lattice_client = debug,warn",
            "lattice_client\t=debug , warn",
        ] {
            let filter = log_filter(text, DEFAULT_FILTER);
            assert!(
                filter.would_enable("lattice_client::web", &Level::DEBUG),
                "{text:?}"
            );
            assert!(
                !filter.would_enable("lattice_client", &Level::TRACE),
                "{text:?}"
            );
            assert!(filter.would_enable("rustls", &Level::WARN), "{text:?}");
            assert!(!filter.would_enable("rustls", &Level::INFO), "{text:?}");
        }
        assert!(!log_filter("off", DEFAULT_FILTER).would_enable("lattice_client", &Level::ERROR));
    }
}

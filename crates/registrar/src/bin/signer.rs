//! Administrative entry point for the isolated Lattice signer.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use registrar::config::SignerConfig;
use registrar::signer::Signer;

#[derive(Debug, Parser)]
#[command(
    name = "lattice-signer",
    version,
    about = "Isolated CA signer for Lattice IRC"
)]
struct Cli {
    /// Signer configuration file.
    #[arg(long)]
    config: PathBuf,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the Unix-socket signing service.
    Serve,
    /// Import an existing certificate for an administrative account.
    ImportAccount {
        /// Account name; must match the certificate common name.
        #[arg(long)]
        name: String,
        /// Client certificate PEM.
        #[arg(long)]
        cert: PathBuf,
    },
    /// Revoke an account and append its certificate to the revocation file.
    Revoke {
        /// Account name.
        #[arg(long)]
        name: String,
    },
    /// List accounts.
    List,
    /// Print account statistics.
    Stats,
}

#[allow(clippy::print_stdout)]
fn print(text: &str) {
    println!("{text}");
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("registrar=info,warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

#[tokio::main]
async fn main() -> Result<()> {
    init_logging();
    let cli = Cli::parse();
    let config = SignerConfig::load(&cli.config)?;
    match cli.command {
        Commands::Serve => registrar::signer::serve(config).await,
        Commands::ImportAccount { name, cert } => {
            let signer = Signer::open(config)?;
            let account = signer.import_account(&name, &cert)?;
            print(&format!(
                "imported account={} fingerprint={} expires_at={}",
                account.name, account.cert_fingerprint, account.cert_not_after
            ));
            Ok(())
        }
        Commands::Revoke { name } => {
            let signer = Signer::open(config)?;
            let revocation = signer.revoke(&name)?;
            print(&format!(
                "revoked account={} certificates={}",
                revocation.account.name,
                revocation.fingerprints.len()
            ));
            for fingerprint in &revocation.fingerprints {
                print(&format!("revoked fingerprint={fingerprint}"));
            }
            Ok(())
        }
        Commands::List => {
            let signer = Signer::open(config)?;
            for account in signer.list()? {
                print(&format!(
                    "{}\t{}\t{}\t{}",
                    account.name, account.status, account.source, account.cert_not_after
                ));
            }
            Ok(())
        }
        Commands::Stats => {
            let signer = Signer::open(config)?;
            let stats = signer.stats()?;
            print(&format!(
                "active={} revoked={} created_24h={}",
                stats.active, stats.revoked, stats.created_24h
            ));
            Ok(())
        }
    }
}

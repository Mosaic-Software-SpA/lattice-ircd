//! `ircd` — a security-first IRC server with mandatory post-quantum mTLS.

use std::path::PathBuf;

use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "ircd", version, about = "Post-quantum secure IRC server")]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(long, short, default_value = "ircd.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("ircd=info,ircd_core=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
    let cli = Cli::parse();
    ircd::run(cli.config).await
}

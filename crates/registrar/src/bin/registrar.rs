//! Public registration web service entry point.

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use registrar::config::WebConfig;

#[derive(Debug, Parser)]
#[command(
    name = "lattice-registrar",
    version,
    about = "Public Lattice IRC certificate registration service"
)]
struct Cli {
    /// Web configuration file.
    #[arg(long)]
    config: PathBuf,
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
    let config = WebConfig::load(&cli.config)?;
    registrar::web::serve(config).await
}

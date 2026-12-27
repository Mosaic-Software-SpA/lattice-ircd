//! `ircd` — a security-first IRC server with mandatory post-quantum mTLS.

use std::io::IsTerminal;
use std::path::PathBuf;

use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "ircd", version, about = "Post-quantum secure IRC server")]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(long, short, default_value = "ircd.toml")]
    config: PathBuf,

    /// Check that a running server accepts connections on every configured
    /// listener, then exit: status 0 when it does, non-zero when it does not.
    #[arg(long)]
    healthcheck: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("ircd=info,ircd_core=info"));
    tracing_subscriber::fmt()
        // Service managers capture stdout/stderr in syslog/journald; only
        // colorize when both streams are terminals.
        .with_ansi(std::io::stdout().is_terminal() && std::io::stderr().is_terminal())
        .with_env_filter(filter)
        .init();
    let cli = Cli::parse();
    if cli.healthcheck {
        return ircd::healthcheck(&cli.config).await;
    }
    ircd::run(cli.config).await
}

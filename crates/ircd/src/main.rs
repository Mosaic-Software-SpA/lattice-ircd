//! `ircd` — a security-first IRC server with mandatory post-quantum mTLS.

use std::io::IsTerminal;
use std::path::PathBuf;

use clap::Parser;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

const DEFAULT_FILTER: &str = "ircd=info,ircd_core=info";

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
    let requested = std::env::var("RUST_LOG").unwrap_or_default();
    // Service managers capture stdout/stderr in syslog/journald; only
    // colorize when both streams are terminals.
    let ansi = std::io::stdout().is_terminal() && std::io::stderr().is_terminal();
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_ansi(ansi))
        .with(log_filter(&requested, DEFAULT_FILTER))
        .init();
    let cli = Cli::parse();
    if cli.healthcheck {
        return ircd::healthcheck(&cli.config).await;
    }
    ircd::run(cli.config).await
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

#[cfg(test)]
mod tests {
    use tracing::Level;

    use super::*;

    #[test]
    fn an_empty_or_unusable_log_filter_selects_the_default() {
        for bad in [
            "",
            "  ",
            ",",
            " , ,",
            "ircd=loud",
            "ircd=info;x",
            "ircd=info=debug",
            "ircd[span]=debug",
            "warn info",
            "ircd warn",
            "ircd=info rustls=warn",
            "ircd[{conn=1}]=debug",
        ] {
            let filter = log_filter(bad, DEFAULT_FILTER);
            assert!(filter.would_enable("ircd", &Level::INFO), "{bad:?}");
            assert!(!filter.would_enable("ircd", &Level::DEBUG), "{bad:?}");
            assert!(!filter.would_enable("rustls", &Level::INFO), "{bad:?}");
        }
    }

    #[test]
    fn stray_commas_and_spaces_do_not_change_a_log_filter() {
        for text in [
            "ircd=debug,warn",
            " ircd=debug , warn ,",
            ",ircd=DEBUG,,WARN",
            "ircd = debug,warn",
            "ircd\t=debug , warn",
        ] {
            let filter = log_filter(text, DEFAULT_FILTER);
            assert!(filter.would_enable("ircd::web", &Level::DEBUG), "{text:?}");
            assert!(!filter.would_enable("ircd", &Level::TRACE), "{text:?}");
            assert!(filter.would_enable("rustls", &Level::WARN), "{text:?}");
            assert!(!filter.would_enable("rustls", &Level::INFO), "{text:?}");
        }
        assert!(!log_filter("off", DEFAULT_FILTER).would_enable("ircd", &Level::ERROR));
    }
}

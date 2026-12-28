//! Log output shared by the two service binaries.

use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

const DEFAULT_FILTER: &str = "registrar=info,warn";

/// Log to standard error, filtered by `RUST_LOG`.
pub fn init() {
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
    let directives: Vec<&str> = requested
        .split(',')
        .map(str::trim)
        .filter(|directive| !directive.is_empty())
        .collect();
    let usable = !directives.is_empty() && !requested.contains(['[', ']', '{', '}']);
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
            "registrar=loud",
            "registrar=info;x",
            "registrar=info=debug",
            "registrar[span]=debug",
            "registrar[{conn=1}]=debug",
        ] {
            let filter = log_filter(bad, DEFAULT_FILTER);
            assert!(filter.would_enable("registrar", &Level::INFO), "{bad:?}");
            assert!(!filter.would_enable("registrar", &Level::DEBUG), "{bad:?}");
            assert!(!filter.would_enable("rustls", &Level::INFO), "{bad:?}");
        }
    }

    #[test]
    fn stray_commas_and_spaces_do_not_change_a_log_filter() {
        for text in [
            "registrar=debug,warn",
            " registrar=debug , warn ,",
            ",registrar=DEBUG,,WARN",
        ] {
            let filter = log_filter(text, DEFAULT_FILTER);
            assert!(
                filter.would_enable("registrar::web", &Level::DEBUG),
                "{text:?}"
            );
            assert!(!filter.would_enable("registrar", &Level::TRACE), "{text:?}");
            assert!(filter.would_enable("rustls", &Level::WARN), "{text:?}");
            assert!(!filter.would_enable("rustls", &Level::INFO), "{text:?}");
        }
        assert!(!log_filter("off", DEFAULT_FILTER).would_enable("registrar", &Level::ERROR));
    }
}

//! Runtime configuration loading.

use std::path::Path;

use anyhow::{Context, Result};
use ircd_core::config::{Config, parse_fingerprint};
use ircd_core::limit;
use ircd_core::message::MAX_LINE_BYTES;

/// Configuration plus the files loaded beside it.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    /// Parsed and validated configuration.
    pub config: Config,
    /// Message-of-the-day lines.
    pub motd: Vec<String>,
    /// Revoked certificate fingerprints.
    pub revocations: Vec<[u8; 32]>,
}

/// Read, parse, and validate the configuration and its companion files.
///
/// # Errors
///
/// Returns an error when the file cannot be read, TOML parsing fails, or
/// validation rejects an unsafe combination.
pub fn load(path: &Path) -> Result<LoadedConfig> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let config: Config =
        toml::from_str(&text).with_context(|| format!("cannot parse {}", path.display()))?;
    config
        .validate()
        .context("configuration validation failed")?;
    let motd = load_motd(&config);
    let revocations = load_revocations(&config)?;
    Ok(LoadedConfig {
        config,
        motd,
        revocations,
    })
}

/// Compute the outbound message capacity from the configured byte cap.
#[must_use]
pub fn sendq_capacity(config: &Config) -> usize {
    (config.limits.sendq_bytes / MAX_LINE_BYTES).max(16)
}

fn load_motd(config: &Config) -> Vec<String> {
    let Some(path) = &config.server.motd_file else {
        return Vec::new();
    };
    match std::fs::read_to_string(path) {
        Ok(text) => motd_lines(&text),
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "MOTD file is unavailable");
            Vec::new()
        }
    }
}

fn motd_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.chars().take(limit::MAX_REALNAME_LENGTH).collect())
        .collect()
}

/// Parse a revocation file: one fingerprint per line, `#` starts a comment.
/// One bad line refuses the whole file, so a typo cannot silently leave a
/// certificate valid.
fn parse_revocations(text: &str, source: &str) -> Result<Vec<[u8; 32]>> {
    text.lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(number, line)| {
            parse_fingerprint(line)
                .with_context(|| format!("invalid fingerprint at {source}:{number}"))
        })
        .collect()
}

fn load_revocations(config: &Config) -> Result<Vec<[u8; 32]>> {
    let mut revocations = Vec::new();
    for fingerprint in &config.tls.revoked_fingerprints {
        revocations.push(parse_fingerprint(fingerprint).with_context(|| {
            format!("invalid revoked fingerprint in configuration: {fingerprint}")
        })?);
    }
    if let Some(path) = &config.tls.revocation_file {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        revocations.extend(parse_revocations(&text, &path.display().to_string())?);
    }
    revocations.sort_unstable();
    revocations.dedup();
    Ok(revocations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sendq_capacity_has_a_lower_bound() {
        let mut config = Config::default();
        config.limits.sendq_bytes = 1024;
        assert_eq!(sendq_capacity(&config), 16);
    }

    #[test]
    fn load_reads_the_motd_and_revocation_file() {
        let directory = tempfile::tempdir().unwrap();
        let motd = directory.path().join("motd");
        std::fs::write(&motd, "line one\nline two\n").unwrap();
        let revocation = directory.path().join("revoked.txt");
        std::fs::write(
            &revocation,
            "# revoked certificates\nsha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        )
        .unwrap();
        let config_path = directory.path().join("ircd.toml");
        std::fs::write(
            &config_path,
            format!(
                "[server]\nname = \"irc.test\"\nmotd_file = \"{}\"\n\n[tls]\nrevocation_file = \"{}\"\n",
                motd.display(),
                revocation.display()
            ),
        )
        .unwrap();

        let loaded = load(&config_path).unwrap();
        assert_eq!(
            loaded.motd,
            vec!["line one".to_owned(), "line two".to_owned()]
        );
        assert_eq!(loaded.revocations.len(), 1);
        assert_eq!(loaded.revocations[0], [0xAA; 32]);
    }

    #[test]
    fn an_invalid_revocation_line_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let revocation = directory.path().join("revoked.txt");
        std::fs::write(&revocation, "not-a-fingerprint\n").unwrap();
        let config_path = directory.path().join("ircd.toml");
        std::fs::write(
            &config_path,
            format!(
                "[server]\nname = \"irc.test\"\n\n[tls]\nrevocation_file = \"{}\"\n",
                revocation.display()
            ),
        )
        .unwrap();
        assert!(load(&config_path).is_err());
    }

    #[test]
    fn a_revocation_list_is_refused_as_a_whole_for_one_bad_line() {
        let good = "ab".repeat(32);
        let text = format!("# note\n\n  sha256:{good}  \r\n{good}\n");
        assert_eq!(parse_revocations(&text, "f").unwrap(), [[0xab; 32]; 2]);
        assert!(parse_revocations("", "f").unwrap().is_empty());
        for bad in [
            "zz".to_owned(),
            good[1..].to_owned(),
            format!("{good} # comment"),
            format!("sha1:{good}"),
            format!("{good},{good}"),
            "\u{feff}".to_owned() + &good,
            "\0".to_owned(),
        ] {
            let error = parse_revocations(&format!("{good}\n{bad}\n"), "list").unwrap_err();
            assert_eq!(
                error.to_string(),
                "invalid fingerprint at list:2",
                "{bad:?}"
            );
        }
    }

    #[test]
    fn motd_lines_are_cut_at_character_boundaries() {
        assert!(motd_lines("").is_empty());
        assert_eq!(motd_lines("a\r\n\nb"), ["a", "", "b"]);
        let long = motd_lines(&"\u{1f600}".repeat(500));
        assert_eq!(long[0].chars().count(), limit::MAX_REALNAME_LENGTH);
    }

    #[test]
    fn a_configuration_that_cannot_be_used_is_refused_with_the_reason() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ircd.toml");
        let error = |contents: &[u8]| {
            std::fs::write(&path, contents).unwrap();
            format!("{:#}", load(&path).unwrap_err())
        };
        for contents in [
            &b"[server"[..],
            b"[server]\nnmae = \"irc.test\"\n",
            b"[server]\nname = 7\n",
            b"[limits]\nnick_length = -1\n",
            b"[[listen]]\nport = 65536\n",
            b"[server]\nname = \"irc.test\"\nname = \"irc.test\"\n",
            b"unknown = true\n",
        ] {
            let text = error(contents);
            assert!(text.starts_with("cannot parse"), "{text}");
        }
        assert!(error(b"\xff\xfe").starts_with("cannot read"));
        assert!(error(b"[tls]\nrequire_client_cert = false\n").contains("client certificates"));
        assert!(error(b"[server]\nname = \".\"\n").contains("invalid character"));
        assert!(
            error(b"[tls]\nrevocation_file = \"/nonexistent/list\"\n").contains("cannot read"),
            "a missing revocation list must not be treated as empty"
        );
        let missing = load(&directory.path().join("none.toml")).unwrap_err();
        assert!(missing.to_string().starts_with("cannot read"));
        assert!(load(directory.path()).is_err(), "a directory is not a file");
        // Only the MOTD is optional.
        std::fs::write(&path, "[server]\nmotd_file = \"/nonexistent/motd\"\n").unwrap();
        assert!(load(&path).unwrap().motd.is_empty());
    }
}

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
        Ok(text) => text
            .lines()
            .map(|line| line.chars().take(limit::MAX_REALNAME_LENGTH).collect())
            .collect(),
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "MOTD file is unavailable");
            Vec::new()
        }
    }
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
        for (line_number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            revocations.push(parse_fingerprint(line).with_context(|| {
                format!(
                    "invalid fingerprint at {}:{}",
                    path.display(),
                    line_number + 1
                )
            })?);
        }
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
}

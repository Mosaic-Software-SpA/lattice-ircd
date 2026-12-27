//! Certificate renewal over the registration service.
//!
//! Renewal proves possession of the current private key. The service returns a
//! new certificate for the same key; this module verifies the returned
//! certificate and CA before replacing the on-disk credential.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::cert::{
    self, SigningMaterial, certificate_matches, create_private_directory, days_remaining,
    inspect_certificate, write_atomic,
};
use crate::config::ClientConfig;

/// Result of one successful renewal.
#[derive(Debug, Clone)]
pub struct RenewOutcome {
    /// New certificate fingerprint.
    pub fingerprint: String,
    /// New expiry as a UTC timestamp.
    pub not_after: SystemTime,
}

#[derive(Serialize)]
struct ChallengeRequest<'a> {
    account: &'a str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeResponse {
    nonce: String,
    /// The service returns the proof-of-work difficulty for every challenge;
    /// renewal proves key possession and does not solve a puzzle.
    #[serde(rename = "difficulty")]
    _difficulty: u8,
    expires_at: i64,
}

#[derive(Serialize)]
struct RenewRequest<'a> {
    account: &'a str,
    nonce: &'a str,
    signature: &'a str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewResponse {
    account: String,
    certificate_pem: String,
    ca_pem: String,
    fingerprint: String,
    expires_at: i64,
}

/// Renew now, regardless of the remaining lifetime.
///
/// # Errors
///
/// Returns an error when the current credential cannot be loaded, the service
/// is unreachable or refuses the request, or the returned material does not
/// match the pinned CA, account, or key.
pub fn renew_now(config: &ClientConfig, config_dir: &Path) -> Result<RenewOutcome> {
    config.validate()?;
    renew_now_with_agent(config, config_dir, &http_agent())
}

/// Renew with a caller-supplied HTTP agent.
///
/// This is used by embedders that need a custom trust store. The configuration
/// is still validated, so a plaintext registrar URL is refused.
///
/// # Errors
///
/// Returns an error when the configuration is invalid, the credential cannot
/// be loaded, the service refuses the request, or the response does not match
/// the pinned CA, account, or key.
pub fn renew_now_with_agent(
    config: &ClientConfig,
    config_dir: &Path,
    agent: &ureq::Agent,
) -> Result<RenewOutcome> {
    config.validate()?;
    let certificate_path = config.certificate_path(config_dir);
    let private_key_path = config.private_key_path(config_dir);
    let ca_path = config.ca_path(config_dir);

    cert::ensure_private_key_permissions(&private_key_path)?;
    let current = inspect_certificate(&certificate_path)?;
    if current.common_name != config.account {
        bail!(
            "the current certificate is for {}, not {}",
            current.common_name,
            config.account
        );
    }
    let material = cert::load_signing_material(&private_key_path, &config.openssl)?;
    if current.public_key != material.public_key() {
        bail!("the current certificate does not match the configured private key");
    }

    let challenge_url = format!("{}/api/renew/challenge", config.registrar_base());
    let mut response = agent
        .post(&challenge_url)
        .send_json(ChallengeRequest {
            account: &config.account,
        })
        .with_context(|| format!("cannot request a renewal challenge from {challenge_url}"))?;
    let challenge: ChallengeResponse = response
        .body_mut()
        .with_config()
        .limit(16_384)
        .read_json()
        .context("the registration service returned an invalid challenge")?;
    validate_nonce(&challenge.nonce)?;
    if challenge.expires_at <= unix_now() {
        bail!("the registration service returned an expired challenge");
    }

    let message = renewal_message(&config.account, &challenge.nonce);
    let signature = material.sign(message.as_bytes())?;
    let signature_hex = hex::encode(signature);
    let renew_url = format!("{}/api/renew", config.registrar_base());
    let mut response = agent
        .post(&renew_url)
        .send_json(RenewRequest {
            account: &config.account,
            nonce: &challenge.nonce,
            signature: &signature_hex,
        })
        .with_context(|| format!("cannot renew the certificate at {renew_url}"))?;
    let renewed: RenewResponse = response
        .body_mut()
        .with_config()
        .limit(65_536)
        .read_json()
        .context("the registration service returned an invalid renewal response")?;

    validate_returned_certificate(config, &renewed, &material, &ca_path)?;
    create_private_directory(config_dir)?;
    write_atomic(&certificate_path, renewed.certificate_pem.as_bytes(), 0o644)?;
    let info = inspect_certificate(&certificate_path)?;
    Ok(RenewOutcome {
        fingerprint: cert::fingerprint(&info.der),
        not_after: info.not_after,
    })
}

/// Renew only when the certificate is inside its configured renewal window.
///
/// # Errors
///
/// Returns an error when the certificate cannot be inspected or a due renewal
/// fails.
pub fn renew_if_due(config: &ClientConfig, config_dir: &Path) -> Result<Option<RenewOutcome>> {
    let info = inspect_certificate(&config.certificate_path(config_dir))?;
    if days_remaining(info.not_after) > config.renew_before_days {
        return Ok(None);
    }
    renew_now(config, config_dir).map(Some)
}

fn validate_returned_certificate(
    config: &ClientConfig,
    renewed: &RenewResponse,
    material: &SigningMaterial,
    ca_path: &Path,
) -> Result<()> {
    if renewed.account != config.account {
        bail!("the registration service returned a certificate for another account");
    }
    let info = cert::inspect_certificate_pem(renewed.certificate_pem.as_bytes())
        .context("the registration service returned an unparseable certificate")?;
    certificate_matches(&info, &config.account, material)?;

    let expected_fingerprint = cert::fingerprint(&info.der);
    if expected_fingerprint != renewed.fingerprint {
        bail!("the registration service returned a mismatched certificate fingerprint");
    }
    let certificate_expiry = info
        .not_after
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        });
    if renewed.expires_at.abs_diff(certificate_expiry) > 120 {
        bail!("the registration service returned inconsistent certificate metadata");
    }

    let returned_ca = cert::inspect_certificate_pem(renewed.ca_pem.as_bytes())
        .context("the registration service returned an unparseable CA certificate")?;
    let pinned_ca = inspect_certificate(ca_path)?;
    if returned_ca.der != pinned_ca.der {
        bail!(
            "the registration service returned a different CA certificate; refusing to rotate the trust anchor"
        );
    }
    // Installing a certificate the server will not accept would lock the user
    // out, so the signature is checked before the working one is replaced.
    cert::verify_issued_by(&info, &pinned_ca)
        .context("the renewed certificate is not signed by the pinned CA")?;
    Ok(())
}

fn validate_nonce(nonce: &str) -> Result<()> {
    if nonce.len() < 32 || nonce.len() > 256 || !nonce.len().is_multiple_of(2) {
        bail!("the registration service returned an invalid challenge nonce");
    }
    if !nonce.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("the registration service returned a non-hexadecimal challenge nonce");
    }
    Ok(())
}

/// Domain-separated renewal challenge message.
#[must_use]
pub fn renewal_message(account: &str, nonce: &str) -> String {
    format!("lattice-renew-v1\n{account}\n{nonce}")
}

fn http_agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(45)))
        .timeout_connect(Some(Duration::from_secs(10)))
        // The request carries a possession signature for this registrar
        // only: never downgrade to plaintext and never follow a redirect.
        .https_only(true)
        .max_redirects(0)
        .build();
    ureq::Agent::new_with_config(config)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn the_renewal_message_is_domain_separated_and_includes_the_account_and_nonce() {
        assert_eq!(
            renewal_message("alice", "abcd"),
            "lattice-renew-v1\nalice\nabcd"
        );
    }

    #[test]
    fn a_renewal_challenge_carrying_the_proof_of_work_difficulty_is_accepted() {
        let challenge: ChallengeResponse = serde_json::from_str(
            r#"{"nonce":"0000000000000000000000000000000000000000000000000000000000000000","difficulty":18,"expires_at":2000000000}"#,
        )
        .unwrap();
        assert_eq!(challenge.expires_at, 2_000_000_000);
    }

    #[test]
    fn malformed_nonces_are_rejected() {
        assert!(validate_nonce("abcd").is_err());
        assert!(validate_nonce(&"z".repeat(64)).is_err());
        assert!(validate_nonce(&"a".repeat(63)).is_err());
        assert!(validate_nonce(&"a".repeat(64)).is_ok());
    }
}

#[cfg(test)]
mod agent_tests {
    use super::http_agent;

    #[test]
    fn the_renewal_agent_never_follows_redirects_and_never_speaks_plaintext() {
        // The renewal request carries a possession signature: it goes to the
        // configured HTTPS registrar and nowhere a redirect points.
        let agent = http_agent();
        assert!(agent.config().https_only());
        assert_eq!(agent.config().max_redirects(), 0);
    }
}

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
    self, CertificateInfo, certificate_matches_at, create_private_directory, inspect_certificate,
    renewal_due, write_atomic,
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
    validate_challenge(&challenge, unix_now())?;

    let message = renewal_message(&config.account, &challenge.nonce);
    let signature = material.sign(message.as_bytes())?;
    let signature_hex = ircd_tls::hex_encode(&signature);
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

    let pinned_ca = inspect_certificate(&ca_path)?;
    validate_returned_certificate(
        &config.account,
        &renewed,
        material.public_key(),
        &pinned_ca,
        SystemTime::now(),
    )?;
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
    if !renewal_due(info.not_after, SystemTime::now(), config.renew_before_days) {
        return Ok(None);
    }
    renew_now(config, config_dir).map(Some)
}

/// Decide whether a renewal response may replace the installed certificate.
fn validate_returned_certificate(
    account: &str,
    renewed: &RenewResponse,
    public_key: &[u8],
    pinned_ca: &CertificateInfo,
    now: SystemTime,
) -> Result<()> {
    if renewed.account != account {
        bail!("the registration service returned a certificate for another account");
    }
    let info = cert::inspect_certificate_pem(renewed.certificate_pem.as_bytes())
        .context("the registration service returned an unparseable certificate")?;
    certificate_matches_at(&info, account, public_key, now)?;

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
    if returned_ca.der != pinned_ca.der {
        bail!(
            "the registration service returned a different CA certificate; refusing to rotate the trust anchor"
        );
    }
    // Installing a certificate the server will not accept would lock the user
    // out, so the signature is checked before the working one is replaced.
    cert::verify_issued_by(&info, pinned_ca)
        .context("the renewed certificate is not signed by the pinned CA")?;
    Ok(())
}

fn validate_challenge(challenge: &ChallengeResponse, now: i64) -> Result<()> {
    validate_nonce(&challenge.nonce)?;
    if challenge.expires_at <= now {
        bail!("the registration service returned an expired challenge");
    }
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
    ureq::Agent::new_with_config(agent_config().build())
}

fn agent_config() -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(45)))
        .timeout_connect(Some(Duration::from_secs(10)))
        // The request carries a possession signature for this registrar
        // only: never downgrade to plaintext and never follow a redirect.
        .https_only(true)
        .max_redirects(0)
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
    use crate::test_support::{
        Authority, assert_refused, classical_certificate, private_key_pem, public_key,
        require_mldsa, valid_config, write_private,
    };
    use std::fs;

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

    const NOW: i64 = 1_000;

    fn challenge(nonce: String, expires_at: i64) -> ChallengeResponse {
        ChallengeResponse {
            nonce,
            _difficulty: 18,
            expires_at,
        }
    }

    #[test]
    fn a_challenge_with_an_unusable_nonce_or_past_expiry_is_refused() {
        for (nonce, expires_at, fragment) in [
            (String::new(), NOW + 1, "invalid challenge nonce"),
            ("a".repeat(30), NOW + 1, "invalid challenge nonce"),
            ("a".repeat(33), NOW + 1, "invalid challenge nonce"),
            ("a".repeat(258), NOW + 1, "invalid challenge nonce"),
            (
                format!("{}\n\n", "a".repeat(32)),
                NOW + 1,
                "non-hexadecimal",
            ),
            (format!("{}\0a", "a".repeat(32)), NOW + 1, "non-hexadecimal"),
            ("é".repeat(16), NOW + 1, "non-hexadecimal"),
            ("a".repeat(64), NOW, "expired challenge"),
            ("a".repeat(64), 0, "expired challenge"),
            ("a".repeat(64), i64::MIN, "expired challenge"),
        ] {
            assert_refused(
                validate_challenge(&challenge(nonce, expires_at), NOW),
                fragment,
            );
        }
        for length in [32, 256] {
            validate_challenge(&challenge("a".repeat(length), NOW + 1), NOW).unwrap();
        }
    }

    #[test]
    fn a_renewal_response_that_does_not_fit_the_account_key_and_pinned_ca_is_refused() {
        if !require_mldsa() {
            return;
        }
        let authority = Authority::new("Test CA");
        let other = Authority::new("Test CA");
        let pinned = authority.info();
        let public = public_key(1);
        let pem = authority.issue("alice", 1);
        let not_after = cert::inspect_certificate_pem(pem.as_bytes())
            .unwrap()
            .not_after;
        let expiry =
            i64::try_from(not_after.duration_since(UNIX_EPOCH).unwrap().as_secs()).unwrap();
        let response = |certificate_pem: &str| RenewResponse {
            account: "alice".to_owned(),
            certificate_pem: certificate_pem.to_owned(),
            ca_pem: authority.pem(),
            fingerprint: cert::fingerprint_pem(certificate_pem.as_bytes()).unwrap_or_default(),
            expires_at: expiry,
        };
        let now = SystemTime::now();
        let check = |renewed: &RenewResponse, now| {
            validate_returned_certificate("alice", renewed, &public, &pinned, now)
        };

        for skew in [-120, 0, 120] {
            let mut renewed = response(&pem);
            renewed.expires_at += skew;
            check(&renewed, now).unwrap();
        }
        for expires_at in [expiry - 121, expiry + 121, 0, i64::MIN, i64::MAX] {
            let mut renewed = response(&pem);
            renewed.expires_at = expires_at;
            assert_refused(check(&renewed, now), "inconsistent certificate metadata");
        }
        for account in ["bob", "", "Alice"] {
            let mut renewed = response(&pem);
            renewed.account = account.to_owned();
            assert_refused(check(&renewed, now), "for another account");
        }
        for (certificate, fragment) in [
            (String::new(), "unparseable certificate"),
            (pem[..pem.len() / 2].to_owned(), "unparseable certificate"),
            (private_key_pem(1), "unparseable certificate"),
            (classical_certificate("alice"), "not ML-DSA-65"),
            (authority.issue("bob", 1), "does not match account alice"),
            (
                authority.issue("alice", 2),
                "configured private key's public key",
            ),
            (other.issue("alice", 1), "not signed by the pinned CA"),
        ] {
            assert_refused(check(&response(&certificate), now), fragment);
        }
        assert_refused(check(&response(&pem), not_after), "has expired");
        for fingerprint in [String::new(), cert::fingerprint(b"other")] {
            let mut renewed = response(&pem);
            renewed.fingerprint = fingerprint;
            assert_refused(check(&renewed, now), "mismatched certificate fingerprint");
        }
        for (ca_pem, fragment) in [
            (String::new(), "unparseable CA certificate"),
            ("garbage".to_owned(), "unparseable CA certificate"),
            (other.pem(), "refusing to rotate the trust anchor"),
        ] {
            let mut renewed = response(&pem);
            renewed.ca_pem = ca_pem;
            assert_refused(check(&renewed, now), fragment);
        }
    }

    /// A client directory with alice's working credential.
    fn client_directory(authority: &Authority) -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("alice.pem"),
            authority.issue("alice", 1),
        )
        .unwrap();
        write_private(&directory.path().join("alice-key.pem"), private_key_pem(1));
        fs::write(directory.path().join("ca.pem"), authority.pem()).unwrap();
        directory
    }

    #[test]
    fn a_broken_local_credential_stops_a_renewal_before_the_network_is_used() {
        if !require_mldsa() {
            return;
        }
        let authority = Authority::new("Test CA");
        let directory = client_directory(&authority);
        let path = directory.path();
        // Port 1 on loopback: any attempt to connect would fail differently.
        let mut config = valid_config();
        config.registrar = "https://127.0.0.1:1".to_owned();
        let original = fs::read(path.join("alice.pem")).unwrap();

        for (file, contents, fragment) in [
            (
                "alice.pem",
                authority.issue("bob", 1),
                "is for bob, not alice",
            ),
            (
                "alice.pem",
                authority.issue("alice", 2),
                "does not match the configured private key",
            ),
            (
                "alice.pem",
                "garbage".to_owned(),
                "cannot parse the certificate",
            ),
            (
                "alice-key.pem",
                private_key_pem(2),
                "does not match the configured private key",
            ),
            (
                "alice-key.pem",
                "garbage".to_owned(),
                "not a supported ML-DSA-65 key",
            ),
        ] {
            let saved = fs::read(path.join(file)).unwrap();
            fs::write(path.join(file), contents).unwrap();
            assert_refused(renew_now(&config, path), fragment);
            fs::write(path.join(file), saved).unwrap();
        }
        #[cfg(unix)]
        {
            crate::test_support::set_mode(&path.join("alice-key.pem"), 0o640);
            assert_refused(renew_now(&config, path), "accessible by other users");
            crate::test_support::set_mode(&path.join("alice-key.pem"), 0o600);
        }
        let mut plaintext = config.clone();
        plaintext.registrar = "http://127.0.0.1:1".to_owned();
        assert_refused(renew_now(&plaintext, path), "must use https://");

        // With everything repaired only the unreachable service is left.
        assert_refused(
            renew_now(&config, path),
            "cannot request a renewal challenge",
        );
        assert_eq!(fs::read(path.join("alice.pem")).unwrap(), original);
    }

    #[test]
    fn a_renewal_that_is_not_due_does_nothing_and_a_due_one_reports_its_failure() {
        let directory = tempfile::tempdir().unwrap();
        assert_refused(
            renew_if_due(&valid_config(), directory.path()),
            "cannot read",
        );
        if !require_mldsa() {
            return;
        }
        let directory = client_directory(&Authority::new("Test CA"));
        let mut config = valid_config();
        config.registrar = "https://127.0.0.1:1".to_owned();
        assert!(renew_if_due(&config, directory.path()).unwrap().is_none());
        config.renew_before_days = 29;
        assert_refused(
            renew_if_due(&config, directory.path()),
            "cannot request a renewal challenge",
        );
    }

    /// Serve one canned HTTP reply per connection over TLS on loopback.
    /// An empty reply closes the connection after the request.
    fn canned_registrar(replies: Vec<String>) -> (u16, ureq::Agent, std::thread::JoinHandle<()>) {
        use std::io::{Read as _, Write as _};
        use std::sync::Arc;
        use tokio_rustls::rustls::{
            ServerConfig, ServerConnection, StreamOwned, crypto, pki_types,
        };

        let generated = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let key = pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der());
        let server =
            ServerConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![generated.cert.der().clone()], key.into())
                .unwrap();
        let server = Arc::new(server);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let thread = std::thread::spawn(move || {
            for reply in replies {
                let (tcp, _) = listener.accept().unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let connection = ServerConnection::new(Arc::clone(&server)).unwrap();
                let mut tls = StreamOwned::new(connection, tcp);
                // Every request body is one JSON object without nesting.
                let mut request = Vec::new();
                let mut chunk = [0_u8; 4096];
                while !request.ends_with(b"}") {
                    let count = tls.read(&mut chunk).unwrap();
                    assert_ne!(count, 0);
                    request.extend_from_slice(&chunk[..count]);
                }
                // The client may hang up on an oversized reply.
                let _ = tls.write_all(reply.as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        let certificate =
            ureq::tls::Certificate::from_pem(generated.cert.pem().as_bytes()).unwrap();
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(vec![certificate].into())
            .build();
        let agent = ureq::Agent::new_with_config(agent_config().tls_config(tls).build());
        (port, agent, thread)
    }

    fn reply(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn a_registrar_that_fails_or_answers_nonsense_never_changes_the_installed_certificate() {
        if !require_mldsa() {
            return;
        }
        let authority = Authority::new("Test CA");
        let directory = client_directory(&authority);
        let path = directory.path();
        let original = fs::read(path.join("alice.pem")).unwrap();
        let nonce = "b".repeat(64);
        let good = format!(
            r#"{{"nonce":"{nonce}","difficulty":18,"expires_at":{}}}"#,
            i64::MAX
        );
        let padded =
            |limit: usize, body: &str| format!("{}{body}", " ".repeat(limit + 1 - body.len()));
        let renewed = |account: &str| {
            serde_json::json!({
                "account": account, "certificate_pem": "x", "ca_pem": "x",
                "fingerprint": "x", "expires_at": 1,
            })
            .to_string()
        };

        const CHALLENGE: &str = "returned an invalid challenge";
        const RENEWAL: &str = "returned an invalid renewal response";
        let first = [
            (
                reply("500 Internal Server Error", "{}"),
                "cannot request a renewal challenge",
            ),
            (
                reply("429 Too Many Requests", &good),
                "cannot request a renewal challenge",
            ),
            (String::new(), "cannot request a renewal challenge"),
            (
                "garbage\r\n\r\n".to_owned(),
                "cannot request a renewal challenge",
            ),
            (
                reply("302 Found\r\nLocation: https://127.0.0.1:1/", ""),
                CHALLENGE,
            ),
            (reply("200 OK", ""), CHALLENGE),
            (reply("200 OK", "not json"), CHALLENGE),
            (reply("200 OK", "[]"), CHALLENGE),
            (reply("200 OK", r#"{"nonce":"aa"}"#), CHALLENGE),
            (reply("200 OK", &good.replace("18", "256")), CHALLENGE),
            (
                reply("200 OK", &good.replace("18", "18,\"extra\":1")),
                CHALLENGE,
            ),
            (reply("200 OK", &padded(16_384, &good)), CHALLENGE),
            (reply("200 OK", &good[..20]), CHALLENGE),
            (
                reply("200 OK", &good.replace(&nonce, "abcd")),
                "invalid challenge nonce",
            ),
            (
                reply("200 OK", &good.replace(&i64::MAX.to_string(), "1")),
                "expired challenge",
            ),
        ]
        .map(|(answer, fragment)| (vec![answer], fragment));
        let second = [
            (reply("403 Forbidden", "{}"), "cannot renew the certificate"),
            (String::new(), "cannot renew the certificate"),
            (reply("200 OK", "not json"), RENEWAL),
            (reply("200 OK", &good), RENEWAL),
            (reply("200 OK", &padded(65_536, &renewed("alice"))), RENEWAL),
            (reply("200 OK", &renewed("mallory")), "for another account"),
            (
                reply("200 OK", &renewed("alice")),
                "unparseable certificate",
            ),
        ]
        .map(|(answer, fragment)| (vec![reply("200 OK", &good), answer], fragment));

        for (replies, fragment) in first.into_iter().chain(second) {
            let (port, agent, server) = canned_registrar(replies);
            let mut config = valid_config();
            config.registrar = format!("https://127.0.0.1:{port}");
            assert_refused(renew_now_with_agent(&config, path, &agent), fragment);
            server.join().unwrap();
            assert_eq!(fs::read(path.join("alice.pem")).unwrap(), original);
        }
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

//! Certificate issuance through the audited `ircd-cert` library.
//!
//! The signer never handles client private keys. It writes the supplied public
//! key to a temporary directory, signs it with the library's CA code, and
//! verifies the resulting certificate's algorithm, identity, key, and
//! client-auth usage.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::config::SignerConfig;
use crate::hex;
use crate::protocol::{IssuedCertificate, PublicKey};

/// OID for id-ml-dsa-65.
pub const ML_DSA_65_OID: &str = "2.16.840.1.101.3.4.3.18";

/// Issues client certificates.
pub trait CertificateIssuer: Send + Sync {
    /// Sign a client certificate for `account` and `public_key`.
    ///
    /// # Errors
    ///
    /// Returns an error when signing or verification fails.
    fn issue(&self, account: &str, public_key: &PublicKey, days: u32) -> Result<IssuedCertificate>;
}

/// Production issuer backed by the Lattice CA.
#[derive(Debug, Clone)]
pub struct CertToolIssuer {
    ca_dir: PathBuf,
    openssl: PathBuf,
}

impl CertToolIssuer {
    /// Create an issuer for the configured CA.
    #[must_use]
    pub fn new(config: &SignerConfig) -> Self {
        Self {
            ca_dir: config.ca_dir.clone(),
            openssl: PathBuf::from(&config.openssl),
        }
    }

    /// Create an issuer with an explicit CA directory; used by tests.
    #[must_use]
    pub fn with_paths(ca_dir: PathBuf) -> Self {
        Self {
            ca_dir,
            openssl: PathBuf::from("openssl"),
        }
    }
}

impl CertificateIssuer for CertToolIssuer {
    fn issue(&self, account: &str, public_key: &PublicKey, days: u32) -> Result<IssuedCertificate> {
        let directory = tempfile::Builder::new()
            .prefix("lattice-issued-")
            .tempdir()
            .context("cannot create an issuance workspace")?;
        let spki = directory.path().join("client-spki.pem");
        let certificate = directory.path().join("client.pem");
        fs::write(&spki, &public_key.pem)
            .with_context(|| format!("cannot write {}", spki.display()))?;

        ircd_cert::sign_public_key_with_openssl(
            &self.openssl,
            &self.ca_dir,
            account,
            &spki,
            days,
            Some(certificate.as_path()),
        )
        .context("certificate signing failed")?;

        let pem = fs::read(&certificate).context("cannot read the issued certificate")?;
        let ca_pem = fs::read_to_string(self.ca_dir.join("ca.pem"))
            .context("cannot read the CA certificate")?;
        inspect_issued(&pem, account, public_key, &ca_pem)
    }
}

/// Validate a certificate that claims to be issued to `account` for `public_key`.
///
/// # Errors
///
/// Returns an error when the certificate is malformed, is not ML-DSA-65, is
/// not a client certificate, names another account, carries another key, or is
/// expired.
pub fn inspect_issued(
    pem: &[u8],
    account: &str,
    public_key: &PublicKey,
    ca_pem: &str,
) -> Result<IssuedCertificate> {
    inspect_issued_at(pem, account, public_key, ca_pem, unix_now())
}

/// [`inspect_issued`] with the clock passed in.
fn inspect_issued_at(
    pem: &[u8],
    account: &str,
    public_key: &PublicKey,
    ca_pem: &str,
    now: i64,
) -> Result<IssuedCertificate> {
    let (_, parsed) = x509_parser::pem::parse_x509_pem(pem)
        .map_err(|error| anyhow::anyhow!("invalid certificate PEM: {error}"))?;
    let certificate = parsed
        .parse_x509()
        .map_err(|error| anyhow::anyhow!("invalid certificate: {error}"))?;
    if certificate.public_key().algorithm.algorithm.to_id_string() != ML_DSA_65_OID {
        bail!("issued certificate does not use ML-DSA-65");
    }
    if certificate.signature_algorithm.algorithm.to_id_string() != ML_DSA_65_OID {
        bail!("issued certificate is not signed with ML-DSA-65");
    }
    let common_name = certificate
        .subject()
        .iter_common_name()
        .next()
        .and_then(|name| name.as_str().ok())
        .context("issued certificate has no common name")?;
    if common_name != account {
        bail!("issued certificate names {common_name}, not {account}");
    }
    let raw_key = certificate.public_key().subject_public_key.data.as_ref();
    if raw_key != public_key.raw.as_slice() {
        bail!("issued certificate does not contain the requested public key");
    }
    let usage = certificate
        .extended_key_usage()
        .context("cannot read the extended key usage extension")?
        .context("issued certificate has no extended key usage")?;
    let usage = usage.value;
    if !usage.client_auth {
        bail!("issued certificate is not valid for client authentication");
    }
    let not_after = certificate.validity().not_after.to_datetime();
    let seconds = not_after.unix_timestamp();
    if seconds < 0 {
        bail!("issued certificate expiry predates the Unix epoch");
    }
    let expires_at = seconds;
    if expires_at <= now {
        bail!("issued certificate is already expired");
    }
    let fingerprint = format!("sha256:{}", hex::encode(Sha256::digest(&parsed.contents)));

    // Parse the CA too so a missing or malformed trust anchor fails here rather
    // than on every client connection.
    let (_, ca_parsed) = x509_parser::pem::parse_x509_pem(ca_pem.as_bytes())
        .map_err(|error| anyhow::anyhow!("invalid CA certificate PEM: {error}"))?;
    ca_parsed
        .parse_x509()
        .map_err(|error| anyhow::anyhow!("invalid CA certificate: {error}"))?;

    Ok(IssuedCertificate {
        account: account.to_owned(),
        certificate_pem: String::from_utf8(pem.to_vec())
            .context("issued certificate is not UTF-8 PEM")?,
        ca_pem: ca_pem.to_owned(),
        fingerprint,
        expires_at,
    })
}

/// Verify an existing certificate against the CA for administrative import.
///
/// # Errors
///
/// Returns an error when OpenSSL verification fails or the certificate does not
/// use ML-DSA-65 client authentication.
pub fn verify_imported(
    config: &SignerConfig,
    certificate: &Path,
    account: &str,
    public_key: &PublicKey,
) -> Result<IssuedCertificate> {
    let ca = config.ca_dir.join("ca.pem");
    let output = Command::new(&config.openssl)
        .args(["verify", "-CAfile"])
        .arg(&ca)
        .args(["-purpose", "sslclient"])
        .arg(certificate)
        .output()
        .with_context(|| format!("cannot execute {}", config.openssl))?;
    if !output.status.success() {
        bail!(
            "the certificate does not verify against the Lattice CA: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let pem =
        fs::read(certificate).with_context(|| format!("cannot read {}", certificate.display()))?;
    let ca_pem = fs::read_to_string(&ca).context("cannot read the CA certificate")?;
    inspect_issued(&pem, account, public_key, &ca_pem)
}

/// Current Unix timestamp.
#[must_use]
pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stderr
    )]

    use super::*;
    use crate::signer::public_key_from_raw;

    fn require_mldsa() -> bool {
        let available = Command::new("openssl")
            .args(["list", "-signature-algorithms"])
            .output()
            .is_ok_and(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("ML-DSA-65")
            });
        assert!(
            available || std::env::var_os("IRCD_REQUIRE_PQ_TESTS").is_none(),
            "needs OpenSSL with ML-DSA support; IRCD_REQUIRE_PQ_TESTS forbids skipping"
        );
        if !available {
            eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        }
        available
    }

    fn openssl(directory: &Path, arguments: &str) {
        let output = Command::new("openssl")
            .current_dir(directory)
            .args(arguments.split_whitespace())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl {arguments}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// An executable shell script standing in for `openssl`. A child process
    /// writes it: were the file open for writing here, a test forking at the
    /// same moment would make executing it fail with "text file busy".
    fn fake_openssl(directory: &Path, body: &str) -> PathBuf {
        let path = directory.join("fake-openssl");
        let status = Command::new("sh")
            .args([
                "-c",
                "printf '#!/bin/sh\\n%s\\n' \"$1\" > \"$0\" && chmod 700 \"$0\"",
            ])
            .arg(&path)
            .arg(body)
            .status()
            .unwrap();
        assert!(status.success());
        path
    }

    fn config(ca_dir: &Path, openssl: &Path) -> SignerConfig {
        SignerConfig {
            database: ca_dir.join("signer.db"),
            ca_dir: ca_dir.to_path_buf(),
            socket: ca_dir.join("signer.sock"),
            openssl: openssl.to_str().unwrap().to_owned(),
            certificate_days: 30,
            renew_before_days: 10,
            min_renew_interval_days: 7,
            global_daily_accounts: 200,
            pow_difficulty: 8,
            challenge_ttl_seconds: 600,
            min_challenge_age_seconds: 0,
            allow_revoked_import: false,
            revocation_file: None,
        }
    }

    /// A syntactically valid key that belongs to no certificate.
    fn unrelated_key() -> PublicKey {
        public_key_from_raw(&[7_u8; 1952]).unwrap()
    }

    /// The key inside a certificate, whatever its algorithm.
    fn key_in(certificate: &Path) -> PublicKey {
        let pem = fs::read(certificate).unwrap();
        let (_, parsed) = x509_parser::pem::parse_x509_pem(&pem).unwrap();
        let certificate = parsed.parse_x509().unwrap();
        PublicKey {
            pem: String::new(),
            raw: certificate.public_key().subject_public_key.data.to_vec(),
            spki_sha256: String::new(),
        }
    }

    fn assert_refused<T: std::fmt::Debug>(result: Result<T>, reason: &str, case: &str) {
        let error = format!("{:#}", result.expect_err(case));
        assert!(error.contains(reason), "{case}: {error}");
    }

    #[test]
    fn text_that_is_not_a_certificate_is_refused() {
        let pem = "invalid certificate PEM";
        let der = "invalid certificate:";
        for (case, text, reason) in [
            ("empty", &b""[..], pem),
            ("garbage", b"garbage", pem),
            ("NUL bytes", &[0; 64], pem),
            ("not UTF-8", &[0xff; 64], pem),
            ("no footer", b"-----BEGIN CERTIFICATE-----\nAA==\n", pem),
            (
                "not base64",
                b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
                pem,
            ),
            (
                "not a certificate inside",
                b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
                der,
            ),
        ] {
            assert_refused(
                inspect_issued(text, "alice", &unrelated_key(), ""),
                reason,
                case,
            );
        }
    }

    #[test]
    fn a_certificate_outside_the_ml_dsa_client_profile_is_refused() {
        if !require_mldsa() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let ca = directory.path().join("ca");
        ircd_cert::init_ca(&ca, "Issuer Test CA", 30).unwrap();
        ircd_cert::issue_client(&ca, "alice", 30).unwrap();
        ircd_cert::issue_server(&ca, "server", &["DNS:localhost".to_owned()], 30).unwrap();
        openssl(
            &ca,
            "req -x509 -newkey ed25519 -nodes -keyout ed-key.pem -out ed.pem -subj /CN=alice",
        );
        fs::write(ca.join("client.ext"), "extendedKeyUsage=clientAuth\n").unwrap();
        fs::write(ca.join("plain.ext"), "basicConstraints=CA:FALSE\n").unwrap();
        openssl(&ca, "pkey -in alice-key.pem -pubout -out alice-pub.pem");
        let sign = "x509 -new -force_pubkey alice-pub.pem";
        let by_ca = "-CA ca.pem -CAkey ca-key.pem";
        openssl(
            &ca,
            &format!(
                "{sign} -subj /CN=alice -CA ed.pem -CAkey ed-key.pem -extfile client.ext -out ed-signed.pem"
            ),
        );
        openssl(
            &ca,
            &format!("{sign} -subj /O=alice {by_ca} -extfile client.ext -out unnamed.pem"),
        );
        openssl(
            &ca,
            &format!("{sign} -subj /CN=alice {by_ca} -extfile plain.ext -out no-usage.pem"),
        );
        openssl(
            &ca,
            &format!(
                "{sign} -subj /CN=alice {by_ca} -extfile client.ext -not_before 19500101000000Z -not_after 19600101000000Z -out ancient.pem"
            ),
        );
        let ca_pem = fs::read_to_string(ca.join("ca.pem")).unwrap();
        for (file, account, reason) in [
            ("ed.pem", "alice", "does not use ML-DSA-65"),
            ("ed-signed.pem", "alice", "not signed with ML-DSA-65"),
            ("unnamed.pem", "alice", "no common name"),
            ("no-usage.pem", "alice", "no extended key usage"),
            (
                "server.pem",
                "server",
                "not valid for client authentication",
            ),
            ("ancient.pem", "alice", "predates the Unix epoch"),
            ("alice.pem", "bob", "names alice, not bob"),
            ("alice.pem", "Alice", "names alice, not Alice"),
            ("alice.pem", "", "names alice, not "),
            ("alice-key.pem", "alice", "invalid certificate:"),
        ] {
            let path = ca.join(file);
            let key = if file == "alice-key.pem" {
                unrelated_key()
            } else {
                key_in(&path)
            };
            assert_refused(
                inspect_issued(&fs::read(&path).unwrap(), account, &key, &ca_pem),
                reason,
                file,
            );
        }

        let pem = fs::read(ca.join("alice.pem")).unwrap();
        let key = key_in(&ca.join("alice.pem"));
        let issued = inspect_issued(&pem, "alice", &key, &ca_pem).unwrap();
        assert_eq!(
            issued.fingerprint,
            ircd_cert::fingerprint(&ca.join("alice.pem")).unwrap()
        );
        assert_refused(
            inspect_issued(&pem, "alice", &unrelated_key(), &ca_pem),
            "does not contain the requested public key",
            "another key",
        );

        // The certificate is valid up to, not including, its expiry second.
        let at = |now| inspect_issued_at(&pem, "alice", &key, &ca_pem, now);
        at(issued.expires_at - 1).unwrap();
        for now in [issued.expires_at, i64::MAX] {
            assert_refused(at(now), "already expired", "expired");
        }

        for (ca_pem, reason) in [
            ("", "invalid CA certificate PEM"),
            ("garbage", "invalid CA certificate PEM"),
            (
                "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
                "invalid CA certificate:",
            ),
        ] {
            assert_refused(inspect_issued(&pem, "alice", &key, ca_pem), reason, ca_pem);
        }

        let mut trailing = pem.clone();
        trailing.push(0xff);
        assert_refused(
            inspect_issued(&trailing, "alice", &key, &ca_pem),
            "not UTF-8 PEM",
            "trailing bytes",
        );
    }

    #[test]
    fn issuance_fails_when_the_signing_tool_is_missing_fails_or_prints_garbage() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("ca.pem"), "ca").unwrap();
        fs::write(directory.path().join("ca-key.pem"), "key").unwrap();
        let not_executable = directory.path().join("ca.pem");
        for tool in [
            directory.path().join("missing"),
            not_executable,
            fake_openssl(directory.path(), "exit 1"),
            fake_openssl(directory.path(), "echo garbage"),
            fake_openssl(directory.path(), "kill -9 $$"),
        ] {
            let issuer = CertToolIssuer::new(&config(directory.path(), &tool));
            assert_refused(
                issuer.issue("alice", &unrelated_key(), 30),
                "certificate signing failed",
                &tool.display().to_string(),
            );
        }
    }

    #[test]
    fn issuance_refuses_an_unsafe_account_a_malformed_key_or_a_missing_ca() {
        if !require_mldsa() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let ca = directory.path().join("ca");
        ircd_cert::init_ca(&ca, "Issuer Test CA", 30).unwrap();
        let issuer = CertToolIssuer::with_paths(ca);
        for account in ["", "../alice", "alice/CN=admin", "alice\n", "\u{e9}"] {
            assert_refused(
                issuer.issue(account, &unrelated_key(), 30),
                "certificate signing failed",
                account,
            );
        }
        for pem in ["", "garbage"] {
            let mut key = unrelated_key();
            key.pem = pem.to_owned();
            assert_refused(
                issuer.issue("alice", &key, 30),
                "certificate signing failed",
                "a malformed key",
            );
        }
        for days in [0, u32::MAX] {
            assert_refused(
                issuer.issue("alice", &unrelated_key(), days),
                "certificate signing failed",
                &format!("{days} days"),
            );
        }
        issuer.issue("alice", &unrelated_key(), 30).unwrap();

        let missing = CertToolIssuer::with_paths(directory.path().join("missing"));
        assert_refused(
            missing.issue("alice", &unrelated_key(), 30),
            "certificate signing failed",
            "a missing CA",
        );
    }

    #[test]
    fn an_import_fails_when_the_verification_tool_or_a_file_is_unusable() {
        let directory = tempfile::tempdir().unwrap();
        let certificate = directory.path().join("alice.pem");
        let verify = |tool: &Path| {
            verify_imported(
                &config(directory.path(), tool),
                &certificate,
                "alice",
                &unrelated_key(),
            )
        };
        assert_refused(
            verify(&directory.path().join("missing")),
            "cannot execute",
            "no tool",
        );
        let failing = fake_openssl(directory.path(), "echo 'bad signature' >&2; exit 2");
        assert_refused(
            verify(&failing),
            "does not verify against the Lattice CA: bad signature",
            "a failing tool",
        );
        // A tool that always succeeds must not be enough to import anything.
        let agreeable = fake_openssl(directory.path(), "echo garbage");
        assert_refused(verify(&agreeable), "cannot read", "no certificate");
        fs::write(&certificate, "garbage").unwrap();
        assert_refused(
            verify(&agreeable),
            "cannot read the CA certificate",
            "no CA",
        );
        fs::write(directory.path().join("ca.pem"), "ca").unwrap();
        assert_refused(
            verify(&agreeable),
            "invalid certificate PEM",
            "a garbage certificate",
        );
    }

    #[test]
    fn a_certificate_from_another_ca_cannot_be_imported() {
        if !require_mldsa() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let ours = directory.path().join("ours");
        let theirs = directory.path().join("theirs");
        for ca in [&ours, &theirs] {
            ircd_cert::init_ca(ca, "Lattice CA", 30).unwrap();
            ircd_cert::issue_client(ca, "alice", 30).unwrap();
        }
        let import = |ca: &Path| {
            let certificate = ca.join("alice.pem");
            verify_imported(
                &config(&ours, Path::new("openssl")),
                &certificate,
                "alice",
                &key_in(&certificate),
            )
        };
        import(&ours).unwrap();
        assert_refused(
            import(&theirs),
            "does not verify against the Lattice CA",
            "a foreign certificate",
        );
    }
}

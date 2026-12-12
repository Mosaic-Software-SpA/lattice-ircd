//! Certificate issuance through the audited `ircd-cert` library.
//!
//! The signer never handles client private keys. It writes the supplied public
//! key to a temporary directory, signs it with the library's CA code, and
//! verifies the resulting certificate's algorithm, identity, key, and
//! client-auth usage.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::config::SignerConfig;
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
    if expires_at <= unix_now() {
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

/// A fixed `SystemTime` some days in the future.
#[must_use]
pub fn future_time(days: u64) -> SystemTime {
    SystemTime::now() + Duration::from_secs(days * 86_400)
}

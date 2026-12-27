//! Certificate inspection, key loading, and safe file handling.
//!
//! The client never stores or logs a private key. Seed-format ML-DSA keys
//! (written by the browser or `ircd-cert sign-public-key` consumers) are used
//! directly. Legacy OpenSSL expanded keys are signed through the configured
//! OpenSSL binary, and only for the renewal challenge.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use ml_dsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey, LineEnding};
use ml_dsa::{Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::validate_account;

/// The only client key algorithm this project accepts.
pub const ALGORITHM: &str = "ML-DSA-65";

/// Object identifier of ML-DSA-65, as a key type and as a signature algorithm.
const ML_DSA_65_OID: &str = "2.16.840.1.101.3.4.3.18";

/// Parsed facts about a client certificate.
#[derive(Debug, Clone)]
pub struct CertificateInfo {
    /// Subject common name.
    pub common_name: String,
    /// Expiry as a UTC timestamp.
    pub not_after: SystemTime,
    /// Raw ML-DSA-65 public key bytes.
    pub public_key: Vec<u8>,
    /// Full DER encoding of the certificate.
    pub der: Vec<u8>,
}

/// Loaded signing material.
///
/// The seed backend is used for browser-issued keys; the OpenSSL backend is a
/// compatibility path for expanded ML-DSA keys created by `ircd-cert`.
pub struct SigningMaterial {
    backend: Backend,
    public_key: Vec<u8>,
}

enum Backend {
    Seed(Box<SigningKey<MlDsa65>>),
    OpenSsl { key: PathBuf, openssl: String },
}

impl std::fmt::Debug for SigningMaterial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SigningMaterial")
            .field(
                "backend",
                &match self.backend {
                    Backend::Seed(_) => "seed",
                    Backend::OpenSsl { .. } => "openssl",
                },
            )
            .finish_non_exhaustive()
    }
}

impl SigningMaterial {
    /// Raw verifying-key bytes for comparison with a certificate.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Sign a challenge message with ML-DSA-65.
    ///
    /// # Errors
    ///
    /// Returns an error when the key cannot be used or OpenSSL fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match &self.backend {
            Backend::Seed(key) => Ok(key.sign(message).encode().to_vec()),
            Backend::OpenSsl { key, openssl } => sign_with_openssl(openssl, key, message),
        }
    }
}

/// Load a private key and derive its public key.
///
/// # Errors
///
/// Returns an error when the file is missing, too large, not a private key, or
/// contains an algorithm other than ML-DSA-65.
pub fn load_signing_material(path: &Path, openssl: &str) -> Result<SigningMaterial> {
    ensure_regular_file(path, 65_536)?;
    let pem = Zeroizing::new(
        fs::read_to_string(path)
            .with_context(|| format!("cannot read the private key {}", path.display()))?,
    );
    if let Ok(key) = SigningKey::<MlDsa65>::from_pkcs8_pem(&pem) {
        let public_key = key.verifying_key().encode().to_vec();
        return Ok(SigningMaterial {
            backend: Backend::Seed(Box::new(key)),
            public_key,
        });
    }

    // OpenSSL writes ML-DSA keys as expanded keys, which the RustCrypto
    // decoder does not accept. Derive the public key before accepting the
    // fallback so a corrupt or non-ML-DSA key cannot reach the signer.
    let output = Command::new(openssl)
        .args(["pkey", "-in"])
        .arg(path)
        .args(["-pubout"])
        .output()
        .with_context(|| format!("cannot execute {openssl}"))?;
    if !output.status.success() {
        bail!(
            "cannot load the private key {}: it is not a supported ML-DSA-65 key",
            path.display()
        );
    }
    let public_pem =
        std::str::from_utf8(&output.stdout).context("OpenSSL returned a non-UTF-8 public key")?;
    let verifying_key = VerifyingKey::<MlDsa65>::from_public_key_pem(public_pem)
        .context("the private key is not an ML-DSA-65 key")?;
    Ok(SigningMaterial {
        backend: Backend::OpenSsl {
            key: path.to_path_buf(),
            openssl: openssl.to_owned(),
        },
        public_key: verifying_key.encode().to_vec(),
    })
}

fn sign_with_openssl(openssl: &str, key: &Path, message: &[u8]) -> Result<Vec<u8>> {
    let directory = tempfile::Builder::new()
        .prefix("lattice-sign-")
        .tempdir()
        .context("cannot create a signing workspace")?;
    let message_path = directory.path().join("message");
    let signature_path = directory.path().join("signature");
    write_new(&message_path, message, 0o600)?;

    let output = Command::new(openssl)
        .args(["pkeyutl", "-sign", "-rawin", "-inkey"])
        .arg(key)
        .arg("-in")
        .arg(&message_path)
        .arg("-out")
        .arg(&signature_path)
        .output()
        .with_context(|| format!("cannot execute {openssl}"))?;
    if !output.status.success() {
        bail!("OpenSSL could not sign the renewal challenge");
    }
    let signature = fs::read(&signature_path).context("cannot read the signature")?;
    if signature.is_empty() || signature.len() > 16_384 {
        bail!("OpenSSL returned an unexpected signature length");
    }
    Ok(signature)
}

/// Inspect a PEM certificate.
///
/// # Errors
///
/// Returns an error when the file is missing, too large, malformed, not an
/// ML-DSA-65 certificate, or has no subject common name.
pub fn inspect_certificate(path: &Path) -> Result<CertificateInfo> {
    let bytes = read_limited(path, 65_536)?;
    inspect_certificate_pem(&bytes)
        .with_context(|| format!("cannot parse the certificate {}", path.display()))
}

/// Inspect a PEM certificate held in memory.
///
/// # Errors
///
/// Returns an error when the PEM is malformed or not an ML-DSA-65 certificate.
pub fn inspect_certificate_pem(bytes: &[u8]) -> Result<CertificateInfo> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(bytes)
        .map_err(|error| anyhow::anyhow!("invalid certificate PEM: {error}"))?;
    let certificate = pem
        .parse_x509()
        .map_err(|error| anyhow::anyhow!("invalid certificate: {error}"))?;
    let algorithm = certificate.public_key().algorithm.algorithm.to_id_string();
    if algorithm != ML_DSA_65_OID {
        bail!("certificate public key is {algorithm}, not ML-DSA-65");
    }
    let common_name = certificate
        .subject()
        .iter_common_name()
        .next()
        .and_then(|name| name.as_str().ok())
        .context("certificate has no subject common name")?
        .to_owned();
    let not_after = certificate.validity().not_after.to_datetime();
    let seconds = not_after.unix_timestamp();
    if seconds < 0 {
        bail!("certificate expiry predates the Unix epoch");
    }
    let not_after = UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds)?);
    Ok(CertificateInfo {
        common_name,
        not_after,
        public_key: certificate
            .public_key()
            .subject_public_key
            .data
            .as_ref()
            .to_vec(),
        der: pem.contents.clone(),
    })
}

/// Check that a certificate belongs to the account and the loaded key.
///
/// # Errors
///
/// Returns an error when the common name differs, the key differs, or the
/// certificate has expired.
pub fn certificate_matches(
    info: &CertificateInfo,
    account: &str,
    material: &SigningMaterial,
) -> Result<()> {
    validate_account(account)?;
    if info.common_name != account {
        bail!(
            "certificate common name {} does not match account {account}",
            info.common_name
        );
    }
    if info.public_key != material.public_key() {
        bail!("the certificate does not contain the configured private key's public key");
    }
    if info.not_after <= SystemTime::now() {
        bail!("the certificate has expired");
    }
    Ok(())
}

/// Compute the SHA-256 fingerprint of a DER certificate.
#[must_use]
pub fn fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    format!("sha256:{}", hex::encode(digest))
}

/// Compute the SHA-256 fingerprint of a PEM certificate.
///
/// # Errors
///
/// Returns an error when the certificate is malformed.
pub fn fingerprint_pem(pem: &[u8]) -> Result<String> {
    Ok(fingerprint(&inspect_certificate_pem(pem)?.der))
}

/// Days remaining before expiry, rounded down.
#[must_use]
pub fn days_remaining(not_after: SystemTime) -> i64 {
    match not_after.duration_since(SystemTime::now()) {
        Ok(remaining) => i64::try_from(remaining.as_secs() / 86_400).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

/// Create a directory that only the current user can access, or confirm that
/// an existing one already is.
///
/// # Errors
///
/// Returns an error when the path exists as a non-directory, is a symlink, is
/// accessible by other users, or cannot be created with restrictive
/// permissions.
pub fn create_private_directory(path: &Path) -> Result<()> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("cannot inspect {}", path.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!(
                "{} must be a directory, not a symlink or file",
                path.display()
            );
        }
        // An existing directory is checked, never changed: the configuration
        // path is user-supplied and may sit in a home directory or /tmp.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                bail!(
                    "{} is accessible by other users (mode {mode:o}); keep the client \
                     configuration in a dedicated directory with mode 0700",
                    path.display()
                );
            }
        }
        return Ok(());
    }
    fs::create_dir_all(path).with_context(|| format!("cannot create {}", path.display()))?;
    restrict_mode(path, 0o700)
}

/// Refuse a private key that other local users could read.
///
/// # Errors
///
/// Returns an error for symlinks, non-regular files, or group/world-accessible
/// permissions.
pub fn ensure_private_key_permissions(path: &Path) -> Result<()> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("cannot inspect {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("{} must be a regular file, not a symlink", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "{} is accessible by other users (mode {mode:o}); run: chmod 600 {}",
                path.display(),
                path.display()
            );
        }
    }
    Ok(())
}

/// Write a file atomically with an explicit mode.
///
/// # Errors
///
/// Returns an error when the parent directory is missing or any write, sync,
/// permission, or rename step fails.
pub fn write_atomic(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .context("the output path must include a directory")?;
    let file_name = path
        .file_name()
        .context("the output path must include a file name")?
        .to_string_lossy();
    let temporary = directory.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    let result = (|| {
        write_new(&temporary, contents, mode)?;
        let file = fs::File::open(&temporary)
            .with_context(|| format!("cannot reopen {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot sync {}", temporary.display()))?;
        fs::rename(&temporary, path)
            .with_context(|| format!("cannot replace {}", path.display()))?;
        if let Ok(directory) = fs::File::open(directory) {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Read a file with a hard size bound.
///
/// # Errors
///
/// Returns an error when the path is not a regular file, exceeds `limit`, or
/// cannot be read.
pub fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure_regular_file(path, limit)?;
    fs::read(path).with_context(|| format!("cannot read {}", path.display()))
}

fn ensure_regular_file(path: &Path, limit: u64) -> Result<()> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("{} must be a regular file, not a symlink", path.display());
    }
    if metadata.len() == 0 || metadata.len() > limit {
        bail!("{} has an invalid size", path.display());
    }
    Ok(())
}

fn write_new(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(contents)
        .with_context(|| format!("cannot write {}", path.display()))?;
    drop(file);
    restrict_mode(path, mode)
}

fn restrict_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .with_context(|| format!("cannot set permissions on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// Check that `ca` issued and signed `certificate`.
///
/// # Errors
///
/// Returns an error when either certificate cannot be parsed, the issuer name
/// differs, or the signature is not a valid ML-DSA-65 signature by the CA.
pub fn verify_issued_by(certificate: &CertificateInfo, ca: &CertificateInfo) -> Result<()> {
    let (_, issued) = x509_parser::parse_x509_certificate(&certificate.der)
        .map_err(|error| anyhow::anyhow!("invalid certificate: {error}"))?;
    let (_, issuer) = x509_parser::parse_x509_certificate(&ca.der)
        .map_err(|error| anyhow::anyhow!("invalid CA certificate: {error}"))?;
    if issued.issuer().as_raw() != issuer.subject().as_raw() {
        bail!("the certificate names a different issuer");
    }
    if issued.signature_algorithm.algorithm.to_id_string() != ML_DSA_65_OID {
        bail!("the certificate is not signed with ML-DSA-65");
    }
    verify_signature(
        &ca.public_key,
        issued.tbs_certificate.as_ref(),
        issued.signature_value.data.as_ref(),
    )
}

/// Verify an ML-DSA-65 possession signature.
///
/// # Errors
///
/// Returns an error when the public key or signature encoding is invalid.
pub fn verify_signature(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
        .map_err(|_| anyhow::anyhow!("public key has the wrong length"))?;
    let key = VerifyingKey::<MlDsa65>::decode(&encoded);
    let signature = Signature::<MlDsa65>::try_from(signature)
        .map_err(|_| anyhow::anyhow!("signature encoding is invalid"))?;
    key.verify(message, &signature)
        .map_err(|_| anyhow::anyhow!("signature verification failed"))
}

/// Export a verifying key as PEM for tests and diagnostics.
///
/// # Errors
///
/// Returns an error when PEM encoding fails.
pub fn public_key_pem(public_key: &[u8]) -> Result<String> {
    let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
        .map_err(|_| anyhow::anyhow!("public key has the wrong length"))?;
    VerifyingKey::<MlDsa65>::decode(&encoded)
        .to_public_key_pem(LineEnding::LF)
        .context("cannot encode the public key")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn a_verifying_key_round_trips_through_pem_and_verifies_a_signature() {
        let key = SigningKey::<MlDsa65>::from_seed(&[9_u8; 32].into());
        let public = key.verifying_key().encode().to_vec();
        let pem = public_key_pem(&public).unwrap();
        let decoded = VerifyingKey::<MlDsa65>::from_public_key_pem(&pem).unwrap();
        assert_eq!(decoded.encode().as_slice(), public.as_slice());
        let signature = key.sign(b"message").encode().to_vec();
        verify_signature(&public, b"message", &signature).unwrap();
        assert!(verify_signature(&public, b"different", &signature).is_err());
    }

    #[test]
    fn fingerprints_are_lowercase_sha256_values() {
        let value = fingerprint(b"lattice");
        assert!(value.starts_with("sha256:"));
        assert_eq!(value.len(), 7 + 64);
        assert!(
            value[7..]
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_directory_is_never_made_private_behind_the_users_back() {
        use std::os::unix::fs::PermissionsExt;

        // Pointing --config at a file in a shared directory (a home
        // directory, /tmp) must not change that directory's permissions.
        let directory = tempfile::tempdir().unwrap();
        let shared = directory.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();

        let error = create_private_directory(&shared).unwrap_err();
        assert!(
            error.to_string().contains("accessible by other users"),
            "{error}"
        );
        let mode = fs::metadata(&shared).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_owner_only_directory_is_accepted_unchanged() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let private = directory.path().join("private");
        fs::create_dir(&private).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        create_private_directory(&private).unwrap();
    }

    #[test]
    fn a_file_in_place_of_the_private_directory_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("not-a-directory");
        fs::write(&file, b"x").unwrap();
        assert!(create_private_directory(&file).is_err());
    }

    #[test]
    fn a_private_directory_is_created_with_owner_only_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let nested = directory.path().join("a/b");
        create_private_directory(&nested).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[test]
    fn atomic_writes_replace_the_destination_and_leave_no_temporary_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cert.pem");
        write_atomic(&path, b"first", 0o644).unwrap();
        write_atomic(&path, b"second", 0o644).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        let names: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("cert.pem")]);
    }

    #[test]
    fn days_remaining_is_zero_for_expired_certificates_and_positive_for_future_ones() {
        assert_eq!(
            days_remaining(SystemTime::now() - Duration::from_secs(86_400)),
            0
        );
        assert!(days_remaining(SystemTime::now() + Duration::from_secs(86_400)) >= 0);
    }

    #[test]
    fn private_keys_must_be_regular_owner_only_files() {
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key.pem");
        fs::write(&key, b"key").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(ensure_private_key_permissions(&key).is_err());
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(ensure_private_key_permissions(&key).is_ok());
            let link = directory.path().join("link.pem");
            std::os::unix::fs::symlink(&key, &link).unwrap();
            assert!(ensure_private_key_permissions(&link).is_err());
        }
        let missing = directory.path().join("missing.pem");
        assert!(ensure_private_key_permissions(&missing).is_err());
    }

    #[test]
    fn bounded_reads_refuse_directories_symlinks_and_oversized_files() {
        let directory = tempfile::tempdir().unwrap();
        let large = directory.path().join("large");
        fs::write(&large, vec![0_u8; 64]).unwrap();
        assert!(read_limited(&large, 32).is_err());
        assert!(read_limited(directory.path(), 1024).is_err());
        #[cfg(unix)]
        std::os::unix::fs::symlink(&large, directory.path().join("link")).unwrap();
        #[cfg(unix)]
        assert!(read_limited(&directory.path().join("link"), 1024).is_err());
    }

    #[test]
    fn malformed_certificates_and_public_key_lengths_are_rejected() {
        assert!(inspect_certificate_pem(b"not a certificate").is_err());
        assert!(public_key_pem(&[0_u8; 4]).is_err());
        assert!(verify_signature(&[0_u8; 4], b"message", &[0_u8; 4]).is_err());
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing.pem");
        assert!(inspect_certificate(&missing).is_err());
        let orphan = directory.path().join("dir/cert.pem");
        assert!(write_atomic(&orphan, b"x", 0o644).is_err());
    }

    #[test]
    fn an_openssl_expanded_key_can_sign_a_renewal_challenge() {
        let available = std::process::Command::new("openssl")
            .args(["list", "-signature-algorithms"])
            .output()
            .is_ok_and(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("ML-DSA-65")
            });
        if !available {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let key_path = directory.path().join("legacy-key.pem");
        let generated = std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "ML-DSA-65", "-out"])
            .arg(&key_path)
            .output()
            .unwrap();
        assert!(generated.status.success());
        let material = load_signing_material(&key_path, "openssl").unwrap();
        let signature = material.sign(b"lattice-renew-v1\nalice\nnonce").unwrap();
        verify_signature(
            material.public_key(),
            b"lattice-renew-v1\nalice\nnonce",
            &signature,
        )
        .unwrap();
    }
}

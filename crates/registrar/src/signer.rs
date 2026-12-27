//! Isolated signer: account state, possession checks, issuance, and the Unix
//! socket server used by the public web process.

use std::fs;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use pkcs8::{EncodePublicKey, LineEnding};
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, info, warn};

use crate::challenge;
use crate::config::SignerConfig;
use crate::db::{self, Account, Challenge, ReserveOutcome, SignerDb, unix_now};
use crate::issuer::{CertToolIssuer, CertificateIssuer};
use crate::protocol::{
    self, ChallengeResponse, ErrorCode, IssuedCertificate, PublicKey, Purpose, RegisterRequest,
    RenewRequest, SignerRequest, SignerResponse, registration_message, renewal_message,
};

const MAX_REQUEST_BYTES: usize = 131_072;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(15);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
/// Minimum time between retention purges.
const PURGE_INTERVAL_S: i64 = 3_600;

/// A signer-side failure with a safe public message.
#[derive(Debug, Clone)]
pub struct SignerError {
    /// Error category.
    pub code: ErrorCode,
    /// Safe message returned to the web service.
    pub message: String,
}

impl SignerError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::BadRequest,
            message: message.into(),
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::Conflict,
            message: message.into(),
        }
    }

    fn rate_limited(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::RateLimited,
            message: message.into(),
        }
    }

    fn internal(error: anyhow::Error) -> Self {
        error!(error = %format!("{error:#}"), "signer internal error");
        Self {
            code: ErrorCode::Internal,
            message: "the signer could not complete the request".to_owned(),
        }
    }
}

impl std::fmt::Display for SignerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

/// The signer core.
pub struct Signer {
    config: SignerConfig,
    db: SignerDb,
    issuer: Arc<dyn CertificateIssuer>,
    /// Serialises every check-issue-record sequence. Without it two requests
    /// for one account both pass the renewal-interval check before either is
    /// recorded, and parallel `openssl` runs share the CA serial file.
    issuance: std::sync::Mutex<()>,
    /// When the retention purge last ran, as a Unix timestamp.
    last_purge: std::sync::atomic::AtomicI64,
}

/// The outcome of revoking an account.
#[derive(Debug, Clone)]
pub struct Revocation {
    /// The revoked account.
    pub account: Account,
    /// Every unexpired certificate fingerprint that was denylisted.
    pub fingerprints: Vec<String>,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Signer")
            .field("database", &self.config.database)
            .field("ca_dir", &self.config.ca_dir)
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Open the database and prepare the signer.
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration or CA material is invalid or the
    /// database cannot be opened.
    pub fn open(config: SignerConfig) -> Result<Self> {
        config.validate()?;
        let db = SignerDb::open(&config.database)?;
        let issuer = Arc::new(CertToolIssuer::new(&config));
        Ok(Self {
            config,
            db,
            issuer,
            issuance: std::sync::Mutex::new(()),
            last_purge: std::sync::atomic::AtomicI64::new(i64::MIN),
        })
    }

    /// Open with a custom issuer; used by tests.
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration is invalid or the database
    /// cannot be opened.
    pub fn open_with_issuer(
        config: SignerConfig,
        issuer: Arc<dyn CertificateIssuer>,
    ) -> Result<Self> {
        config.validate()?;
        let db = SignerDb::open(&config.database)?;
        Ok(Self {
            config,
            db,
            issuer,
            issuance: std::sync::Mutex::new(()),
            last_purge: std::sync::atomic::AtomicI64::new(i64::MIN),
        })
    }

    /// Handle one signer request.
    #[must_use]
    pub fn handle(&self, request: SignerRequest) -> SignerResponse {
        self.purge_if_due(unix_now());
        let result = match request {
            SignerRequest::Challenge { account, purpose } => self
                .challenge(&account, purpose)
                .map(|challenge| SignerResponse::Challenge { challenge }),
            SignerRequest::Register {
                account,
                spki_pem,
                signature,
                nonce,
                pow_solution,
            } => {
                let request = RegisterRequest {
                    account,
                    spki_pem,
                    signature,
                    nonce,
                    pow_solution,
                };
                self.register(&request)
                    .map(|certificate| SignerResponse::Issued { certificate })
            }
            SignerRequest::Renew {
                account,
                nonce,
                signature,
            } => {
                let request = RenewRequest {
                    account,
                    nonce,
                    signature,
                };
                self.renew(&request)
                    .map(|certificate| SignerResponse::Issued { certificate })
            }
            SignerRequest::Health => match self.db.stats() {
                Ok(_) => Ok(SignerResponse::Healthy),
                Err(error) => Err(SignerError::internal(error)),
            },
        };
        result.unwrap_or_else(|failure| SignerResponse::Error {
            code: failure.code,
            message: failure.message,
        })
    }

    fn challenge(&self, account: &str, purpose: Purpose) -> Result<ChallengeResponse, SignerError> {
        protocol::validate_account(account)
            .map_err(|error| SignerError::bad_request(error.to_string()))?;
        match purpose {
            Purpose::Register => {
                if protocol::is_reserved(account) {
                    return Err(SignerError::conflict("that account name is unavailable"));
                }
                if self.db.name_taken(account).map_err(SignerError::internal)? {
                    return Err(SignerError::conflict("that account name is unavailable"));
                }
            }
            Purpose::Renew => {
                let account_row = self
                    .db
                    .account(account)
                    .map_err(SignerError::internal)?
                    .ok_or_else(|| SignerError::bad_request("unknown account"))?;
                if account_row.status != "active" {
                    return Err(SignerError::bad_request("unknown account"));
                }
            }
        }

        let now = unix_now();
        let nonce = challenge::generate_nonce().map_err(SignerError::internal)?;
        let expires_at = now + self.config.challenge_ttl_seconds;
        let challenge = Challenge {
            nonce: nonce.clone(),
            account: account.to_owned(),
            purpose,
            difficulty: self.config.pow_difficulty,
            created_at: now,
            expires_at,
            consumed: false,
        };
        self.db.insert_challenge(&challenge).map_err(|error| {
            let message = error.to_string();
            if message.contains("challenge store is full") {
                SignerError {
                    code: ErrorCode::Unavailable,
                    message: "the challenge store is busy".to_owned(),
                }
            } else {
                SignerError::internal(error)
            }
        })?;
        Ok(ChallengeResponse {
            nonce,
            difficulty: self.config.pow_difficulty,
            expires_at,
        })
    }

    fn register(&self, request: &RegisterRequest) -> Result<IssuedCertificate, SignerError> {
        protocol::validate_account(&request.account)
            .map_err(|error| SignerError::bad_request(error.to_string()))?;
        if protocol::is_reserved(&request.account) {
            return Err(SignerError::conflict("that account name is unavailable"));
        }
        protocol::validate_nonce(&request.nonce)
            .map_err(|error| SignerError::bad_request(error.to_string()))?;
        protocol::validate_pow_solution(&request.pow_solution)
            .map_err(|error| SignerError::bad_request(error.to_string()))?;
        let public_key = protocol::parse_spki_pem(&request.spki_pem)
            .map_err(|error| SignerError::bad_request(error.to_string()))?;
        let signature = protocol::parse_signature(&request.signature)
            .map_err(|_| SignerError::bad_request("signature is invalid"))?;

        let challenge = self.load_challenge(&request.nonce, &request.account, Purpose::Register)?;
        let now = unix_now();
        if now < challenge.created_at + self.config.min_challenge_age_seconds {
            return Err(SignerError::bad_request("challenge is too new"));
        }
        let valid = challenge::verify(
            &request.account,
            &request.nonce,
            &request.pow_solution,
            challenge.difficulty,
        )
        .map_err(SignerError::internal)?;
        if !valid {
            return Err(SignerError::bad_request("proof of work is invalid"));
        }

        let message =
            registration_message(&request.account, &request.nonce, &public_key.spki_sha256);
        protocol::verify_possession(&public_key.raw, message.as_bytes(), &signature)
            .map_err(|_| SignerError::bad_request("possession proof is invalid"))?;

        let _issuing = self.lock_issuance()?;
        if !self
            .db
            .consume_challenge(&request.nonce, now)
            .map_err(SignerError::internal)?
        {
            return Err(SignerError::bad_request("challenge is no longer valid"));
        }
        match self
            .db
            .reserve_pending(
                &request.account,
                &public_key.raw,
                &public_key.spki_sha256,
                now,
                self.config.global_daily_accounts,
            )
            .map_err(SignerError::internal)?
        {
            ReserveOutcome::Reserved => {}
            ReserveOutcome::NameTaken => {
                return Err(SignerError::conflict("that account name is unavailable"));
            }
            ReserveOutcome::CapReached => {
                return Err(SignerError::rate_limited(
                    "the daily registration limit has been reached",
                ));
            }
        }

        let issued =
            match self
                .issuer
                .issue(&request.account, &public_key, self.config.certificate_days)
            {
                Ok(issued) => issued,
                Err(error) => {
                    let _ = self.db.remove_pending(&request.account);
                    return Err(SignerError::internal(error));
                }
            };
        if let Err(error) = self.db.activate(
            &request.account,
            &issued.fingerprint,
            issued.expires_at,
            now,
        ) {
            let _ = self.db.remove_pending(&request.account);
            return Err(SignerError::internal(error));
        }
        info!(account = %request.account, "account registered");
        Ok(issued)
    }

    fn renew(&self, request: &RenewRequest) -> Result<IssuedCertificate, SignerError> {
        protocol::validate_account(&request.account)
            .map_err(|error| SignerError::bad_request(error.to_string()))?;
        protocol::validate_nonce(&request.nonce)
            .map_err(|error| SignerError::bad_request(error.to_string()))?;
        let signature = protocol::parse_signature(&request.signature)
            .map_err(|_| SignerError::bad_request("signature is invalid"))?;
        let _issuing = self.lock_issuance()?;
        let account = self
            .db
            .account(&request.account)
            .map_err(SignerError::internal)?
            .ok_or_else(|| SignerError::bad_request("unknown account"))?;
        if account.status != "active" {
            return Err(SignerError::bad_request("unknown account"));
        }
        let _challenge = self.load_challenge(&request.nonce, &request.account, Purpose::Renew)?;
        let message = renewal_message(&request.account, &request.nonce);
        protocol::verify_possession(&account.public_key, message.as_bytes(), &signature)
            .map_err(|_| SignerError::bad_request("possession proof is invalid"))?;

        let now = unix_now();
        let within_window = account.cert_not_after - now <= self.config.renew_before_days * 86_400;
        let interval = self.config.min_renew_interval_days * 86_400;
        if !within_window && now - account.renewed_at < interval {
            return Err(SignerError::rate_limited(
                "the certificate is not due for renewal",
            ));
        }
        if !self
            .db
            .consume_challenge(&request.nonce, now)
            .map_err(SignerError::internal)?
        {
            return Err(SignerError::bad_request("challenge is no longer valid"));
        }

        let public_key = public_key_from_account(&account).map_err(SignerError::internal)?;
        let issued = self
            .issuer
            .issue(&request.account, &public_key, self.config.certificate_days)
            .map_err(SignerError::internal)?;
        self.db
            .update_certificate(
                &request.account,
                &issued.fingerprint,
                issued.expires_at,
                now,
            )
            .map_err(SignerError::internal)?;
        info!(account = %request.account, "certificate renewed");
        Ok(issued)
    }

    fn load_challenge(
        &self,
        nonce: &str,
        account: &str,
        purpose: Purpose,
    ) -> Result<Challenge, SignerError> {
        let challenge = self
            .db
            .challenge(nonce)
            .map_err(SignerError::internal)?
            .ok_or_else(|| SignerError::bad_request("challenge is no longer valid"))?;
        let now = unix_now();
        if challenge.consumed
            || challenge.purpose != purpose
            || challenge.account != account
            || challenge.expires_at <= now
        {
            return Err(SignerError::bad_request("challenge is no longer valid"));
        }
        Ok(challenge)
    }

    /// Delete metadata past its retention period, at most once per
    /// [`PURGE_INTERVAL_S`]. A failure is logged and retried next interval:
    /// retention must never stop the signer from answering.
    fn purge_if_due(&self, now: i64) {
        use std::sync::atomic::Ordering;

        let last = self.last_purge.load(Ordering::Acquire);
        if now.saturating_sub(last) < PURGE_INTERVAL_S
            || self
                .last_purge
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return;
        }
        match self.db.purge_expired(now) {
            Ok(purged) if purged != db::Purged::default() => info!(
                accounts = purged.accounts,
                pending = purged.pending,
                certificates = purged.certificates,
                "purged metadata past its retention period"
            ),
            Ok(_) => {}
            Err(error) => warn!(error = %error, "the retention purge failed"),
        }
    }

    fn lock_issuance(&self) -> Result<std::sync::MutexGuard<'_, ()>, SignerError> {
        self.issuance
            .lock()
            .map_err(|_| SignerError::internal(anyhow::anyhow!("the issuance lock is poisoned")))
    }

    /// Revoke an account and denylist every unexpired certificate it holds.
    ///
    /// Renewal replaces the fingerprint stored on the account, but the
    /// previous certificate stays valid until it expires, so all unexpired
    /// fingerprints are written. The revocation file is updated before the
    /// account is marked revoked: if the file cannot be written the account
    /// stays as it was and the command can be repeated. Repeating it for an
    /// already-revoked account re-adds any missing fingerprint.
    ///
    /// # Errors
    ///
    /// Returns an error when no issued account has that name or the file or
    /// database cannot be updated.
    pub fn revoke(&self, account: &str) -> Result<Revocation> {
        let _issuing = self
            .issuance
            .lock()
            .map_err(|_| anyhow::anyhow!("the issuance lock is poisoned"))?;
        let current = self
            .db
            .account(account)?
            .filter(|row| row.status != "pending")
            .with_context(|| format!("no account named {account}"))?;
        let mut fingerprints = self.db.unexpired_fingerprints(account, unix_now())?;
        if !current.cert_fingerprint.is_empty() && !fingerprints.contains(&current.cert_fingerprint)
        {
            fingerprints.push(current.cert_fingerprint.clone());
        }
        if let Some(path) = &self.config.revocation_file {
            append_revocations(path, &fingerprints)?;
        }
        let account = self.db.revoke(account)?;
        Ok(Revocation {
            account,
            fingerprints,
        })
    }

    /// Import an existing certificate for an administrative account.
    ///
    /// # Errors
    ///
    /// Returns an error when the certificate does not match the CA, account, or
    /// ML-DSA-65 profile.
    pub fn import_account(&self, account: &str, certificate_file: &Path) -> Result<Account> {
        protocol::validate_account(account)?;
        let pem = fs::read(certificate_file)
            .with_context(|| format!("cannot read {}", certificate_file.display()))?;
        let (_, parsed) = x509_parser::pem::parse_x509_pem(&pem)
            .map_err(|error| anyhow::anyhow!("invalid certificate PEM: {error}"))?;
        let certificate = parsed
            .parse_x509()
            .map_err(|error| anyhow::anyhow!("invalid certificate: {error}"))?;
        let common_name = certificate
            .subject()
            .iter_common_name()
            .next()
            .and_then(|name| name.as_str().ok())
            .context("certificate has no common name")?;
        if common_name != account {
            bail!("certificate common name {common_name} does not match {account}");
        }
        let raw = certificate
            .public_key()
            .subject_public_key
            .data
            .as_ref()
            .to_vec();
        let public_key = public_key_from_raw(&raw)?;
        let issued =
            crate::issuer::verify_imported(&self.config, certificate_file, account, &public_key)?;
        let now = unix_now();
        self.db.import_account(
            account,
            &public_key.raw,
            &public_key.spki_sha256,
            &issued.fingerprint,
            issued.expires_at,
            now,
        )?;
        self.db
            .account(account)?
            .context("the imported account disappeared")
    }

    /// List accounts.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be queried.
    pub fn list(&self) -> Result<Vec<Account>> {
        self.db.list()
    }

    /// Statistics.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be queried.
    pub fn stats(&self) -> Result<crate::db::Stats> {
        self.db.stats()
    }
}

/// Rebuild a `PublicKey` from stored raw bytes and verify its hash.
///
/// # Errors
///
/// Returns an error when the key is malformed or the hash is inconsistent.
pub fn public_key_from_raw(raw: &[u8]) -> Result<PublicKey> {
    let key = protocol::verifying_key(raw)?;
    let pem = key
        .to_public_key_pem(LineEnding::LF)
        .context("cannot encode the stored public key")?;
    let der = key
        .to_public_key_der()
        .context("cannot encode the stored public key")?;
    let spki_sha256 = hex::encode(sha2::Sha256::digest(der.as_bytes()));
    Ok(PublicKey {
        pem,
        raw: raw.to_vec(),
        spki_sha256,
    })
}

fn public_key_from_account(account: &Account) -> Result<PublicKey> {
    let public_key = public_key_from_raw(&account.public_key)?;
    if public_key.spki_sha256 != account.spki_sha256 {
        bail!("stored public key hash is inconsistent");
    }
    Ok(public_key)
}

/// Append the fingerprints that the revocation file does not already list.
fn append_revocations(path: &Path, fingerprints: &[String]) -> Result<()> {
    use std::io::Write as _;

    let existing = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    let missing: Vec<&String> = fingerprints
        .iter()
        .filter(|fingerprint| {
            !existing
                .lines()
                .any(|line| line.trim() == fingerprint.as_str())
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }

    let mut options = fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    let mut block = String::new();
    if !existing.is_empty() && !existing.ends_with('\n') {
        block.push('\n');
    }
    for fingerprint in missing {
        block.push_str(fingerprint);
        block.push('\n');
    }
    file.write_all(block.as_bytes())
        .with_context(|| format!("cannot update {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("cannot sync {}", path.display()))?;
    Ok(())
}

/// Run the signer socket server until the process is terminated.
///
/// # Errors
///
/// Returns an error when the socket cannot be bound or the database cannot be
/// opened.
pub async fn serve(config: SignerConfig) -> Result<()> {
    let signer = Arc::new(Signer::open(config.clone())?);
    prepare_socket(&config.socket)?;
    let listener = UnixListener::bind(&config.socket)
        .with_context(|| format!("cannot bind {}", config.socket.display()))?;
    fs::set_permissions(&config.socket, fs::Permissions::from_mode(0o660))
        .with_context(|| format!("cannot restrict {}", config.socket.display()))?;
    info!(socket = %config.socket.display(), "signer listening");
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                // Typically descriptor exhaustion. Exiting here would take
                // issuance and renewal down until an operator intervened.
                warn!(error = %error, "cannot accept a signer connection");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let signer = Arc::clone(&signer);
        tokio::spawn(async move {
            if let Err(error) = handle_connection(stream, signer).await {
                warn!(error = %error, "signer connection failed");
            }
        });
    }
}

fn prepare_socket(path: &Path) -> Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        let metadata = fs::symlink_metadata(parent)
            .with_context(|| format!("cannot inspect {}", parent.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("{} must be a real directory", parent.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o022 != 0 {
                bail!(
                    "{} must not be group/world writable (mode {mode:o})",
                    parent.display()
                );
            }
        }
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                bail!("{} exists and is not a Unix socket", path.display());
            }
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                bail!("another signer is already listening on {}", path.display());
            }
            fs::remove_file(path)
                .with_context(|| format!("cannot remove stale socket {}", path.display()))?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
        }
    }
    Ok(())
}

async fn handle_connection(mut stream: UnixStream, signer: Arc<Signer>) -> Result<()> {
    let request = tokio::time::timeout(SOCKET_TIMEOUT, read_request(&mut stream))
        .await
        .context("timed out reading a signer request")??;
    let parsed: SignerRequest =
        serde_json::from_slice(&request).context("cannot parse the signer request")?;
    let response = tokio::task::spawn_blocking(move || signer.handle(parsed))
        .await
        .context("signer task failed")?;
    let body = serde_json::to_vec(&response).context("cannot serialize the signer response")?;
    tokio::time::timeout(SOCKET_TIMEOUT, async {
        stream
            .write_all(&body)
            .await
            .context("cannot write the signer response")?;
        stream
            .write_all(b"\n")
            .await
            .context("cannot terminate the signer response")?;
        stream
            .flush()
            .await
            .context("cannot flush the signer response")?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("timed out writing a signer response")??;
    Ok(())
}

async fn read_request(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .context("cannot read request")?;
        if read == 0 {
            break;
        }
        if buffer.len() + read > MAX_REQUEST_BYTES {
            bail!("signer request is too large");
        }
        buffer.extend_from_slice(&chunk[..read]);
        if chunk[..read].contains(&b'\n') {
            break;
        }
    }
    if buffer.is_empty() {
        bail!("empty signer request");
    }
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::config::SignerConfig;
    use crate::protocol::{PublicKey, sign_with_key};
    use ml_dsa::{Keypair, MlDsa65, SigningKey};
    use std::sync::Arc;

    struct FakeIssuer;

    impl CertificateIssuer for FakeIssuer {
        fn issue(
            &self,
            account: &str,
            public_key: &PublicKey,
            _days: u32,
        ) -> Result<IssuedCertificate> {
            assert!(!public_key.raw.is_empty());
            Ok(IssuedCertificate {
                account: account.to_owned(),
                certificate_pem: format!(
                    "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                    hex::encode(&public_key.raw[..8])
                ),
                ca_pem: "ca".to_owned(),
                fingerprint: format!("sha256:{}", "0".repeat(64)),
                expires_at: unix_now() + 30 * 86_400,
            })
        }
    }

    fn config(directory: &Path) -> SignerConfig {
        let ca_dir = directory.join("ca");
        std::fs::create_dir_all(&ca_dir).unwrap();
        let ca_key = ca_dir.join("ca-key.pem");
        let ca = ca_dir.join("ca.pem");
        std::fs::write(&ca_key, "key").unwrap();
        std::fs::write(&ca, "ca").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ca_key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        SignerConfig {
            database: directory.join("signer.db"),
            ca_dir,
            socket: directory.join("signer.sock"),
            openssl: "openssl".to_owned(),
            certificate_days: 30,
            renew_before_days: 10,
            min_renew_interval_days: 7,
            global_daily_accounts: 200,
            pow_difficulty: 8,
            challenge_ttl_seconds: 600,
            min_challenge_age_seconds: 0,
            revocation_file: None,
        }
    }

    fn register_request(
        directory: &Path,
        signer: &Signer,
    ) -> (RegisterRequest, PublicKey, SigningKey<MlDsa65>) {
        register_request_for("alice", 5, directory, signer)
    }

    fn register_request_for(
        account: &str,
        seed: u8,
        directory: &Path,
        signer: &Signer,
    ) -> (RegisterRequest, PublicKey, SigningKey<MlDsa65>) {
        let key = SigningKey::<MlDsa65>::from_seed(&[seed; 32].into());
        let pem = key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let public = protocol::parse_spki_pem(&pem).unwrap();
        let nonce = match signer.handle(SignerRequest::Challenge {
            account: account.to_owned(),
            purpose: Purpose::Register,
        }) {
            SignerResponse::Challenge { challenge } => challenge.nonce,
            other => panic!("unexpected challenge response: {other:?}"),
        };
        let solution = challenge::solve(account, &nonce, 8).unwrap();
        let message = registration_message(account, &nonce, &public.spki_sha256);
        let signature = hex::encode(sign_with_key(&key, message.as_bytes()).unwrap());
        let request = RegisterRequest {
            account: account.to_owned(),
            spki_pem: pem,
            signature,
            nonce,
            pow_solution: solution,
        };
        let _ = directory;
        (request, public, key)
    }

    fn expired_portal_account(signer: &Signer, name: &str, expired_for: i64) {
        let now = unix_now();
        signer
            .db
            .reserve_pending(name, &[1], "h", now, 1_000)
            .unwrap();
        signer
            .db
            .activate(name, "sha256:old", now - expired_for, now)
            .unwrap();
    }

    #[test]
    fn a_name_is_registrable_again_thirty_days_after_its_certificate_expired() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        expired_portal_account(&signer, "alice", db::RETENTION_AFTER_EXPIRY_S + 60);

        let (request, _public, _key) = register_request(directory.path(), &signer);
        assert!(matches!(
            signer.handle(SignerRequest::register(&request)),
            SignerResponse::Issued { .. }
        ));
    }

    #[test]
    fn a_name_inside_the_retention_period_stays_taken() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        expired_portal_account(&signer, "alice", db::RETENTION_AFTER_EXPIRY_S - 3_600);

        // The name is refused as early as the challenge.
        assert!(matches!(
            signer.handle(SignerRequest::Challenge {
                account: "alice".to_owned(),
                purpose: Purpose::Register,
            }),
            SignerResponse::Error {
                code: ErrorCode::Conflict,
                ..
            }
        ));
    }

    #[test]
    fn the_retention_purge_runs_at_most_once_per_interval() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        signer.purge_if_due(10_000_000);
        expired_portal_account(&signer, "alice", db::RETENTION_AFTER_EXPIRY_S + 60);
        // Inside the interval nothing is deleted; after it the account goes.
        signer.purge_if_due(10_000_000 + PURGE_INTERVAL_S - 1);
        assert!(signer.db.account("alice").unwrap().is_some());
        signer.purge_if_due(unix_now() + PURGE_INTERVAL_S);
        assert!(signer.db.account("alice").unwrap().is_none());
    }

    #[test]
    fn registration_requires_a_valid_proof_of_work_and_possession_proof() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        let (request, _public, _key) = register_request(directory.path(), &signer);
        // Pick a solution that is known not to meet the difficulty; a fixed
        // value such as "0" would pass by chance once in 256 runs.
        let mut invalid = request.clone();
        invalid.pow_solution = (0_u32..)
            .map(|candidate| format!("{candidate:x}"))
            .find(|candidate| {
                !challenge::verify(&request.account, &request.nonce, candidate, 8).unwrap()
            })
            .unwrap();
        assert!(matches!(
            signer.handle(SignerRequest::register(&invalid)),
            SignerResponse::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ));

        let mut invalid = request.clone();
        invalid.signature = "00".to_owned();
        assert!(matches!(
            signer.handle(SignerRequest::register(&invalid)),
            SignerResponse::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ));
    }

    #[test]
    fn challenges_and_registrations_are_refused_for_existing_or_invalid_accounts() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        let (request, _public, _key) = register_request(directory.path(), &signer);
        assert!(matches!(
            signer.handle(SignerRequest::register(&request)),
            SignerResponse::Issued { .. }
        ));
        assert!(matches!(
            signer.handle(SignerRequest::Challenge {
                account: "alice".to_owned(),
                purpose: Purpose::Register,
            }),
            SignerResponse::Error {
                code: ErrorCode::Conflict,
                ..
            }
        ));
        assert!(matches!(
            signer.handle(SignerRequest::Challenge {
                account: "bad name".to_owned(),
                purpose: Purpose::Register,
            }),
            SignerResponse::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ));
    }

    #[test]
    fn the_signer_enforces_its_own_global_daily_account_cap() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = config(directory.path());
        config.global_daily_accounts = 1;
        let signer = Signer::open_with_issuer(config, Arc::new(FakeIssuer)).unwrap();
        let (first, _public, _key) = register_request_for("alice", 6, directory.path(), &signer);
        assert!(matches!(
            signer.handle(SignerRequest::register(&first)),
            SignerResponse::Issued { .. }
        ));
        let (second, _public, _key) = register_request_for("bob", 7, directory.path(), &signer);
        assert!(matches!(
            signer.handle(SignerRequest::register(&second)),
            SignerResponse::Error {
                code: ErrorCode::RateLimited,
                ..
            }
        ));
    }

    #[test]
    fn an_unknown_account_cannot_obtain_a_renewal_challenge() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        assert!(matches!(
            signer.handle(SignerRequest::Challenge {
                account: "nobody".to_owned(),
                purpose: Purpose::Renew,
            }),
            SignerResponse::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ));
    }

    #[test]
    fn a_challenge_cannot_be_replayed_for_a_second_registration() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        let (request, _public, _key) = register_request(directory.path(), &signer);
        assert!(matches!(
            signer.handle(SignerRequest::register(&request)),
            SignerResponse::Issued { .. }
        ));
        assert!(matches!(
            signer.handle(SignerRequest::register(&request)),
            SignerResponse::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ));
    }

    #[test]
    fn reserved_names_are_refused_before_a_challenge_is_issued() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        assert!(matches!(
            signer.handle(SignerRequest::Challenge {
                account: "admin".to_owned(),
                purpose: Purpose::Register,
            }),
            SignerResponse::Error {
                code: ErrorCode::Conflict,
                ..
            }
        ));
    }

    /// Issues distinct fingerprints. The first `near_expiry` certificates
    /// expire inside the renewal window; later ones are far from expiry.
    struct SequenceIssuer {
        issued: std::sync::atomic::AtomicU64,
        near_expiry: u64,
        delay: Duration,
    }

    impl SequenceIssuer {
        fn new(near_expiry: u64) -> Self {
            Self {
                issued: std::sync::atomic::AtomicU64::new(0),
                near_expiry,
                delay: Duration::ZERO,
            }
        }
    }

    impl CertificateIssuer for SequenceIssuer {
        fn issue(
            &self,
            account: &str,
            _public_key: &PublicKey,
            _days: u32,
        ) -> Result<IssuedCertificate> {
            std::thread::sleep(self.delay);
            let index = self
                .issued
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let lifetime = if index < self.near_expiry { 5 } else { 30 };
            Ok(IssuedCertificate {
                account: account.to_owned(),
                certificate_pem: "cert".to_owned(),
                ca_pem: "ca".to_owned(),
                fingerprint: fingerprint(index),
                expires_at: unix_now() + lifetime * 86_400,
            })
        }
    }

    fn fingerprint(index: u64) -> String {
        format!("sha256:{index:064x}")
    }

    fn renew_request(signer: &Signer, key: &SigningKey<MlDsa65>) -> SignerRequest {
        let nonce = match signer.handle(SignerRequest::Challenge {
            account: "alice".to_owned(),
            purpose: Purpose::Renew,
        }) {
            SignerResponse::Challenge { challenge } => challenge.nonce,
            other => panic!("unexpected challenge response: {other:?}"),
        };
        let message = renewal_message("alice", &nonce);
        SignerRequest::Renew {
            account: "alice".to_owned(),
            nonce,
            signature: hex::encode(sign_with_key(key, message.as_bytes()).unwrap()),
        }
    }

    fn registered(
        directory: &Path,
        config: SignerConfig,
        issuer: SequenceIssuer,
    ) -> (Signer, SigningKey<MlDsa65>) {
        let signer = Signer::open_with_issuer(config, Arc::new(issuer)).unwrap();
        let (request, _public, key) = register_request(directory, &signer);
        assert!(matches!(
            signer.handle(SignerRequest::register(&request)),
            SignerResponse::Issued { .. }
        ));
        (signer, key)
    }

    fn revoked_lines(path: &Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn renewal_is_refused_inside_the_minimum_interval_outside_the_window() {
        let directory = tempfile::tempdir().unwrap();
        // The certificate is far from expiry and was issued moments ago.
        let (signer, key) = registered(
            directory.path(),
            config(directory.path()),
            SequenceIssuer::new(0),
        );
        let response = signer.handle(renew_request(&signer, &key));
        assert!(
            matches!(
                response,
                SignerResponse::Error {
                    code: ErrorCode::RateLimited,
                    ..
                }
            ),
            "{response:?}"
        );
    }

    #[test]
    fn renewal_inside_the_window_issues_a_new_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let (signer, key) = registered(
            directory.path(),
            config(directory.path()),
            SequenceIssuer::new(1),
        );
        assert!(matches!(
            signer.handle(renew_request(&signer, &key)),
            SignerResponse::Issued { .. }
        ));
    }

    #[test]
    fn renewal_with_a_signature_from_another_key_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let (signer, _key) = registered(
            directory.path(),
            config(directory.path()),
            SequenceIssuer::new(1),
        );
        let other = SigningKey::<MlDsa65>::from_seed(&[99_u8; 32].into());
        assert!(matches!(
            signer.handle(renew_request(&signer, &other)),
            SignerResponse::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ));
    }

    #[test]
    fn revoking_an_account_denylists_every_unexpired_certificate_it_was_issued() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = config(directory.path());
        let revoked = directory.path().join("revoked.txt");
        config.revocation_file = Some(revoked.clone());
        let (signer, key) = registered(directory.path(), config, SequenceIssuer::new(1));
        assert!(matches!(
            signer.handle(renew_request(&signer, &key)),
            SignerResponse::Issued { .. }
        ));

        signer.revoke("alice").unwrap();

        let lines = revoked_lines(&revoked);
        assert!(lines.contains(&fingerprint(0)), "{lines:?}");
        assert!(lines.contains(&fingerprint(1)), "{lines:?}");
        assert_eq!(signer.list().unwrap()[0].status, "revoked");
    }

    #[test]
    fn a_revocation_whose_file_write_failed_leaves_the_account_active_and_can_be_retried() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = config(directory.path());
        let revoked = directory.path().join("revoked.txt");
        config.revocation_file = Some(revoked.clone());
        let (signer, _key) = registered(directory.path(), config, SequenceIssuer::new(0));

        // A directory in place of the file makes the append fail.
        std::fs::create_dir(&revoked).unwrap();
        assert!(signer.revoke("alice").is_err());
        assert_eq!(signer.list().unwrap()[0].status, "active");

        std::fs::remove_dir(&revoked).unwrap();
        signer.revoke("alice").unwrap();
        assert_eq!(revoked_lines(&revoked), vec![fingerprint(0)]);
        assert_eq!(signer.list().unwrap()[0].status, "revoked");
    }

    #[test]
    fn revoking_twice_is_idempotent_and_repairs_a_truncated_revocation_file() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = config(directory.path());
        let revoked = directory.path().join("revoked.txt");
        config.revocation_file = Some(revoked.clone());
        let (signer, _key) = registered(directory.path(), config, SequenceIssuer::new(0));

        signer.revoke("alice").unwrap();
        signer.revoke("alice").unwrap();
        assert_eq!(revoked_lines(&revoked), vec![fingerprint(0)]);

        std::fs::write(&revoked, "# operator comment\n").unwrap();
        signer.revoke("alice").unwrap();
        assert_eq!(
            revoked_lines(&revoked),
            vec!["# operator comment".to_owned(), fingerprint(0)]
        );
    }

    #[test]
    fn revoking_an_unknown_account_fails_without_touching_the_revocation_file() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = config(directory.path());
        let revoked = directory.path().join("revoked.txt");
        config.revocation_file = Some(revoked.clone());
        let signer = Signer::open_with_issuer(config, Arc::new(SequenceIssuer::new(0))).unwrap();
        assert!(signer.revoke("nobody").is_err());
        assert!(!revoked.exists());
    }

    #[test]
    fn a_revoked_account_cannot_renew() {
        let directory = tempfile::tempdir().unwrap();
        let (signer, _key) = registered(
            directory.path(),
            config(directory.path()),
            SequenceIssuer::new(1),
        );
        signer.revoke("alice").unwrap();
        assert!(matches!(
            signer.handle(SignerRequest::Challenge {
                account: "alice".to_owned(),
                purpose: Purpose::Renew,
            }),
            SignerResponse::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ));
    }

    #[test]
    fn simultaneous_renewals_issue_exactly_one_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let mut issuer = SequenceIssuer::new(1);
        issuer.delay = Duration::from_millis(40);
        let (signer, key) = registered(directory.path(), config(directory.path()), issuer);
        let requests: Vec<SignerRequest> = (0..4).map(|_| renew_request(&signer, &key)).collect();
        let signer = Arc::new(signer);
        let threads: Vec<_> = requests
            .into_iter()
            .map(|request| {
                let signer = Arc::clone(&signer);
                std::thread::spawn(move || signer.handle(request))
            })
            .collect();
        let issued = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .filter(|response| matches!(response, SignerResponse::Issued { .. }))
            .count();
        assert_eq!(issued, 1);
    }
}

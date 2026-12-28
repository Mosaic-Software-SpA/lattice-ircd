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
use crate::hex;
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

/// Whether a stored challenge may still be spent on this account and purpose.
fn challenge_is_usable(challenge: &Challenge, account: &str, purpose: Purpose, now: i64) -> bool {
    !challenge.consumed
        && challenge.purpose == purpose
        && challenge.account == account
        && challenge.expires_at > now
}

/// Whether the client waited the minimum time before answering a challenge.
fn challenge_is_old_enough(created_at: i64, min_age_seconds: i64, now: i64) -> bool {
    now >= created_at.saturating_add(min_age_seconds)
}

/// Whether a certificate may be renewed: it is inside its renewal window, or
/// the minimum interval since the last issuance has passed.
fn renewal_is_due(
    not_after: i64,
    renewed_at: i64,
    now: i64,
    renew_before_days: i64,
    min_interval_days: i64,
) -> bool {
    not_after.saturating_sub(now) <= renew_before_days.saturating_mul(86_400)
        || now.saturating_sub(renewed_at) >= min_interval_days.saturating_mul(86_400)
}

/// Whether the retention purge is due again.
fn purge_is_due(last: i64, now: i64) -> bool {
    now.saturating_sub(last) >= PURGE_INTERVAL_S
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
            SignerRequest::Health {} => match self.db.stats() {
                Ok(_) => Ok(SignerResponse::Healthy {}),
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
        if !challenge_is_old_enough(
            challenge.created_at,
            self.config.min_challenge_age_seconds,
            now,
        ) {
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
        if !renewal_is_due(
            account.cert_not_after,
            account.renewed_at,
            now,
            self.config.renew_before_days,
            self.config.min_renew_interval_days,
        ) {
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
        if !challenge_is_usable(&challenge, account, purpose, unix_now()) {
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
        if !purge_is_due(last, now)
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
    /// ML-DSA-65 profile, or when the account is revoked and
    /// `allow_revoked_import` is off.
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
            &public_key,
            &issued.fingerprint,
            issued.expires_at,
            now,
            self.config.allow_revoked_import,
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

/// The text to append so that `existing` lists every fingerprint, or `None`
/// when it already does. An unterminated last line is ended first.
fn revocation_block(existing: &str, fingerprints: &[String]) -> Option<String> {
    let mut block = String::new();
    for fingerprint in fingerprints {
        if !existing.lines().any(|line| line.trim() == fingerprint) {
            block.push_str(fingerprint);
            block.push('\n');
        }
    }
    if block.is_empty() {
        return None;
    }
    if !existing.is_empty() && !existing.ends_with('\n') {
        block.insert(0, '\n');
    }
    Some(block)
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
    let Some(block) = revocation_block(&existing, fingerprints) else {
        return Ok(());
    };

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
            allow_revoked_import: false,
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

    fn assert_refused<T: std::fmt::Debug>(result: Result<T>, reason: &str, case: &str) {
        let error = format!("{:#}", result.expect_err(case));
        assert!(error.contains(reason), "{case}: {error}");
    }

    fn assert_error(response: &SignerResponse, code: ErrorCode, message: &str, case: &str) {
        match response {
            SignerResponse::Error {
                code: actual,
                message: text,
            } => assert_eq!((*actual, text.as_str()), (code, message), "{case}"),
            other => panic!("{case}: {other:?}"),
        }
    }

    fn sql(signer: &Signer, statement: &str) {
        rusqlite::Connection::open(&signer.config.database)
            .unwrap()
            .execute_batch(statement)
            .unwrap();
    }

    #[test]
    fn a_challenge_that_is_consumed_expired_or_bound_elsewhere_is_unusable() {
        let valid = Challenge {
            nonce: "n".to_owned(),
            account: "alice".to_owned(),
            purpose: Purpose::Register,
            difficulty: 8,
            created_at: 100,
            expires_at: 200,
            consumed: false,
        };
        let usable = |challenge: &Challenge, account, purpose, now| {
            challenge_is_usable(challenge, account, purpose, now)
        };
        assert!(usable(&valid, "alice", Purpose::Register, 199));
        for (account, purpose, now) in [
            ("alice", Purpose::Register, 200),
            ("alice", Purpose::Register, i64::MAX),
            ("alice", Purpose::Renew, 199),
            ("Alice", Purpose::Register, 199),
            ("", Purpose::Register, 199),
        ] {
            assert!(!usable(&valid, account, purpose, now), "{account} {now}");
        }
        let consumed = Challenge {
            consumed: true,
            ..valid
        };
        assert!(!usable(&consumed, "alice", Purpose::Register, 199));
    }

    #[test]
    fn a_challenge_answered_before_its_minimum_age_is_too_new() {
        for (created_at, min_age, now, accepted) in [
            (100, 2, 101, false),
            (100, 2, 102, true),
            (100, 0, 100, true),
            // The clock went backwards.
            (100, 0, 99, false),
            (i64::MAX, 2, i64::MAX - 1, false),
            (i64::MIN, 2, i64::MIN, false),
        ] {
            assert_eq!(
                challenge_is_old_enough(created_at, min_age, now),
                accepted,
                "{created_at} {min_age} {now}"
            );
        }
    }

    #[test]
    fn a_renewal_is_due_only_in_the_window_or_after_the_interval() {
        const DAY: i64 = 86_400;
        let now = 1_000 * DAY;
        for (not_after, renewed_at, now, due) in [
            // Exactly at, and one second outside, the ten-day window.
            (now + 10 * DAY, now, now, true),
            (now + 10 * DAY + 1, now, now, false),
            // Exactly at, and one second before, the seven-day interval.
            (now + 20 * DAY, now - 7 * DAY, now, true),
            (now + 20 * DAY, now - 7 * DAY + 1, now, false),
            (now - 1, now, now, true),
            // A last renewal in the future does not count as long ago.
            (now + 20 * DAY, now + DAY, now, false),
            (i64::MAX, i64::MAX, i64::MIN, false),
            (i64::MIN, i64::MIN, i64::MAX, true),
        ] {
            assert_eq!(
                renewal_is_due(not_after, renewed_at, now, 10, 7),
                due,
                "{not_after} {renewed_at} {now}"
            );
        }
        assert!(!renewal_is_due(i64::MAX, 0, 0, 1, i64::MAX));
    }

    #[test]
    fn the_retention_purge_is_not_due_early_or_when_the_clock_goes_back() {
        for (last, now, due) in [
            (i64::MIN, 0, true),
            (0, PURGE_INTERVAL_S - 1, false),
            (0, PURGE_INTERVAL_S, true),
            (1_000_000, 0, false),
            (i64::MAX, i64::MIN, false),
        ] {
            assert_eq!(purge_is_due(last, now), due, "{last} {now}");
        }
    }

    #[test]
    fn only_missing_fingerprints_are_added_to_a_revocation_list() {
        let fingerprints = [fingerprint(1), fingerprint(2)];
        let [one, two] = &fingerprints;
        for (existing, expected) in [
            (String::new(), Some(format!("{one}\n{two}\n"))),
            (format!("{one}\r\n  {two}\n"), None),
            // An unterminated line must not swallow the next fingerprint.
            (one.clone(), Some(format!("\n{two}\n"))),
            // A commented-out or truncated entry denylists nothing.
            (format!("#{one}\n{two}\n"), Some(format!("{one}\n"))),
            (format!("{}\n{two}\n", &one[..70]), Some(format!("{one}\n"))),
        ] {
            assert_eq!(
                revocation_block(&existing, &fingerprints),
                expected,
                "{existing:?}"
            );
        }
        assert_eq!(revocation_block("", &[]), None);
    }

    #[test]
    fn a_revocation_file_that_is_not_text_or_has_no_directory_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("revoked.txt");
        fs::write(&path, [0xff, 0xfe]).unwrap();
        assert_refused(
            append_revocations(&path, &[fingerprint(1)]),
            "cannot read",
            "not UTF-8",
        );
        assert_eq!(fs::read(&path).unwrap(), [0xff, 0xfe]);
        assert_refused(
            append_revocations(&directory.path().join("no/file"), &[fingerprint(1)]),
            "cannot open",
            "no directory",
        );
    }

    #[test]
    fn stored_key_material_that_is_damaged_is_never_used() {
        for length in [0, 1951, 1953] {
            assert_refused(
                public_key_from_raw(&vec![7; length]),
                "wrong length",
                &length.to_string(),
            );
        }
        let public = public_key_from_raw(&[7; 1952]).unwrap();
        let mut account = Account {
            name: "alice".to_owned(),
            public_key: public.raw.clone(),
            spki_sha256: public.spki_sha256.clone(),
            cert_fingerprint: String::new(),
            cert_not_after: 0,
            status: "active".to_owned(),
            source: "portal".to_owned(),
            created_at: 0,
            renewed_at: 0,
        };
        public_key_from_account(&account).unwrap();
        account.spki_sha256 = String::new();
        assert_refused(
            public_key_from_account(&account),
            "hash is inconsistent",
            "no hash",
        );
        account.spki_sha256 = public.spki_sha256;
        account.public_key[0] ^= 1;
        assert_refused(
            public_key_from_account(&account),
            "hash is inconsistent",
            "another key",
        );
    }

    #[test]
    fn every_invalid_challenge_request_is_refused_with_its_reason() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        signer
            .db
            .insert_pending("pending", &[1], "h", unix_now())
            .unwrap();
        let unavailable = (ErrorCode::Conflict, "that account name is unavailable");
        let unknown = (ErrorCode::BadRequest, "unknown account");
        let length = (
            ErrorCode::BadRequest,
            "account must contain between 1 and 64 characters",
        );
        let long = "a".repeat(65);
        for (account, purpose, (code, message)) in [
            ("", Purpose::Register, length),
            ("", Purpose::Renew, length),
            (long.as_str(), Purpose::Renew, length),
            ("ADMIN", Purpose::Register, unavailable),
            ("pending", Purpose::Register, unavailable),
            ("PENDING", Purpose::Register, unavailable),
            ("pending", Purpose::Renew, unknown),
            ("nobody", Purpose::Renew, unknown),
            // Reserved names can be renewed, but only once imported.
            ("admin", Purpose::Renew, unknown),
        ] {
            let response = signer.handle(SignerRequest::Challenge {
                account: account.to_owned(),
                purpose,
            });
            assert_error(&response, code, message, account);
        }
    }

    #[test]
    fn every_invalid_registration_field_is_refused_before_the_challenge_is_spent() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        let (valid, _public, _key) = register_request(directory.path(), &signer);
        let (other, _public, _key) = register_request_for("bob", 9, directory.path(), &signer);
        type Edit<'a> = &'a dyn Fn(&mut RegisterRequest);
        let gone = "challenge is no longer valid";
        let proof = "possession proof is invalid";
        let cases: &[(&str, Edit<'_>)] = &[
            ("account must contain between 1 and 64 characters", &|r| {
                r.account.clear();
            }),
            ("challenge nonce is invalid", &|r| r.nonce.clear()),
            (gone, &|r| r.nonce = "0".repeat(64)),
            (gone, &|r| r.nonce.clone_from(&other.nonce)),
            (gone, &|r| r.account = "carol".to_owned()),
            ("proof-of-work solution has an invalid length", &|r| {
                r.pow_solution.clear();
            }),
            ("proof-of-work solution is not hexadecimal", &|r| {
                r.pow_solution = "xyz".to_owned();
            }),
            ("public key PEM has an invalid size", &|r| {
                r.spki_pem.clear()
            }),
            (
                "public key is not an ML-DSA-65 SubjectPublicKeyInfo",
                &|r| r.spki_pem = "garbage".to_owned(),
            ),
            ("signature is invalid", &|r| r.signature.clear()),
            ("signature is invalid", &|r| {
                r.signature = "f".repeat(protocol::SIGNATURE_HEX_LEN);
            }),
            (proof, &|r| r.signature.clone_from(&other.signature)),
            (proof, &|r| r.spki_pem.clone_from(&other.spki_pem)),
        ];
        for (index, (message, edit)) in cases.iter().enumerate() {
            let mut request = valid.clone();
            edit(&mut request);
            assert_error(
                &signer.handle(SignerRequest::register(&request)),
                ErrorCode::BadRequest,
                message,
                &format!("case {index}"),
            );
        }
        let mut reserved = valid.clone();
        reserved.account = "Root".to_owned();
        assert_error(
            &signer.handle(SignerRequest::register(&reserved)),
            ErrorCode::Conflict,
            "that account name is unavailable",
            "reserved",
        );
        // None of the refusals spent the challenge or reserved the name.
        assert!(matches!(
            signer.handle(SignerRequest::register(&valid)),
            SignerResponse::Issued { .. }
        ));
    }

    #[test]
    fn a_registration_answered_too_early_too_late_or_after_the_name_was_taken_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = config(directory.path());
        config.min_challenge_age_seconds = 10;
        let signer = Signer::open_with_issuer(config, Arc::new(FakeIssuer)).unwrap();
        let (request, _public, _key) = register_request(directory.path(), &signer);
        let register = || signer.handle(SignerRequest::register(&request));
        assert_error(
            &register(),
            ErrorCode::BadRequest,
            "challenge is too new",
            "early",
        );
        sql(
            &signer,
            "UPDATE challenges SET created_at = 9223372036854775807;",
        );
        assert_error(
            &register(),
            ErrorCode::BadRequest,
            "challenge is too new",
            "a damaged creation time",
        );
        sql(
            &signer,
            "UPDATE challenges SET created_at = 0, difficulty = 29;",
        );
        assert_error(
            &register(),
            ErrorCode::Internal,
            "the signer could not complete the request",
            "a damaged difficulty",
        );
        sql(
            &signer,
            "UPDATE challenges SET difficulty = 8, expires_at = 1;",
        );
        assert_error(
            &register(),
            ErrorCode::BadRequest,
            "challenge is no longer valid",
            "late",
        );
        sql(
            &signer,
            "UPDATE challenges SET expires_at = 9223372036854775807;",
        );
        signer
            .db
            .insert_pending("ALICE", &[1], "h", unix_now())
            .unwrap();
        assert_error(
            &register(),
            ErrorCode::Conflict,
            "that account name is unavailable",
            "taken in another case",
        );
    }

    struct FailingIssuer;

    impl CertificateIssuer for FailingIssuer {
        fn issue(&self, _: &str, _: &PublicKey, _: u32) -> Result<IssuedCertificate> {
            bail!("secret path /etc/ca")
        }
    }

    struct PanickingIssuer;

    impl CertificateIssuer for PanickingIssuer {
        fn issue(&self, _: &str, _: &PublicKey, _: u32) -> Result<IssuedCertificate> {
            panic!("the issuer crashed")
        }
    }

    #[test]
    fn a_failed_issuance_frees_the_name_and_hides_the_cause() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FailingIssuer)).unwrap();
        let (request, _public, _key) = register_request(directory.path(), &signer);
        assert_error(
            &signer.handle(SignerRequest::register(&request)),
            ErrorCode::Internal,
            "the signer could not complete the request",
            "issuance failed",
        );
        assert!(!signer.db.name_taken("alice").unwrap());
        assert_error(
            &signer.handle(SignerRequest::register(&request)),
            ErrorCode::BadRequest,
            "challenge is no longer valid",
            "the challenge is spent",
        );
    }

    #[test]
    fn a_crash_during_issuance_stops_further_issuance_with_an_internal_error() {
        let directory = tempfile::tempdir().unwrap();
        let signer = Arc::new(
            Signer::open_with_issuer(config(directory.path()), Arc::new(PanickingIssuer)).unwrap(),
        );
        let (request, _public, _key) = register_request(directory.path(), &signer);
        let (second, _public, _key) = register_request_for("bob", 9, directory.path(), &signer);
        let crashing = Arc::clone(&signer);
        std::thread::spawn(move || crashing.handle(SignerRequest::register(&request)))
            .join()
            .unwrap_err();
        assert_error(
            &signer.handle(SignerRequest::register(&second)),
            ErrorCode::Internal,
            "the signer could not complete the request",
            "poisoned",
        );
        assert_refused(signer.revoke("alice"), "lock is poisoned", "revoke");
    }

    #[test]
    fn every_invalid_renewal_field_is_refused_before_the_challenge_is_spent() {
        let directory = tempfile::tempdir().unwrap();
        let (signer, key) = registered(
            directory.path(),
            config(directory.path()),
            SequenceIssuer::new(1),
        );
        signer
            .db
            .insert_pending("pending", &[1], "h", unix_now())
            .unwrap();
        let (registration, _public, _key) =
            register_request_for("bob", 9, directory.path(), &signer);
        let SignerRequest::Renew {
            account,
            nonce,
            signature,
        } = renew_request(&signer, &key)
        else {
            panic!("not a renewal")
        };
        let gone = "challenge is no longer valid";
        let unknown = "unknown account";
        let zeros = "0".repeat(64);
        let wrong_purpose = registration.nonce.as_str();
        for (account, nonce, signature, message) in [
            (
                "",
                nonce.as_str(),
                signature.as_str(),
                "account must contain between 1 and 64 characters",
            ),
            (&account, "", &signature, "challenge nonce is invalid"),
            (&account, &nonce, "", "signature is invalid"),
            (&account, &nonce, &signature[2..], "signature is invalid"),
            ("nobody", &nonce, &signature, unknown),
            ("pending", &nonce, &signature, unknown),
            ("ALICE", &nonce, &signature, unknown),
            (&account, &zeros, &signature, gone),
            (&account, wrong_purpose, &signature, gone),
            (
                &account,
                &nonce,
                &registration.signature,
                "possession proof is invalid",
            ),
        ] {
            let response = signer.handle(SignerRequest::Renew {
                account: account.to_owned(),
                nonce: nonce.to_owned(),
                signature: signature.to_owned(),
            });
            assert_error(&response, ErrorCode::BadRequest, message, account);
        }
        let valid = SignerRequest::Renew {
            account,
            nonce,
            signature,
        };
        assert!(matches!(
            signer.handle(valid.clone()),
            SignerResponse::Issued { .. }
        ));
        assert_error(
            &signer.handle(valid),
            ErrorCode::BadRequest,
            gone,
            "a replay",
        );
    }

    #[test]
    fn a_renewal_with_an_expired_challenge_revoked_account_or_damaged_key_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        for (damage, code, message) in [
            (
                "UPDATE challenges SET expires_at = 1;",
                ErrorCode::BadRequest,
                "challenge is no longer valid",
            ),
            (
                "UPDATE accounts SET status = 'revoked';",
                ErrorCode::BadRequest,
                "unknown account",
            ),
            (
                "UPDATE accounts SET public_key = x'00';",
                ErrorCode::BadRequest,
                "possession proof is invalid",
            ),
            (
                "UPDATE accounts SET spki_sha256 = 'other';",
                ErrorCode::Internal,
                "the signer could not complete the request",
            ),
        ] {
            let directory = tempfile::tempdir_in(directory.path()).unwrap();
            let (signer, key) = registered(
                directory.path(),
                config(directory.path()),
                SequenceIssuer::new(9),
            );
            let request = renew_request(&signer, &key);
            sql(&signer, damage);
            assert_error(&signer.handle(request), code, message, damage);
        }
    }

    #[test]
    fn a_database_that_lost_its_tables_is_an_internal_error_without_details() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        let (request, _public, _key) = register_request(directory.path(), &signer);
        assert!(matches!(
            signer.handle(SignerRequest::Health {}),
            SignerResponse::Healthy {}
        ));
        sql(&signer, "DROP TABLE accounts; DROP TABLE challenges;");
        for request in [
            SignerRequest::Health {},
            SignerRequest::register(&request),
            SignerRequest::Challenge {
                account: "alice".to_owned(),
                purpose: Purpose::Register,
            },
            SignerRequest::Challenge {
                account: "alice".to_owned(),
                purpose: Purpose::Renew,
            },
        ] {
            let case = format!("{request:?}");
            assert_error(
                &signer.handle(request),
                ErrorCode::Internal,
                "the signer could not complete the request",
                &case,
            );
        }
        assert!(signer.list().is_err());
        assert!(signer.stats().is_err());
        assert!(signer.revoke("alice").is_err());
    }

    #[test]
    fn a_full_challenge_store_is_reported_as_temporary() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        sql(
            &signer,
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20001) \
             INSERT INTO challenges SELECT 'n' || i, 'a' || i, 'renew', 8, 1, 9223372036854775807, NULL FROM n;",
        );
        assert_error(
            &signer.handle(SignerRequest::Challenge {
                account: "alice".to_owned(),
                purpose: Purpose::Register,
            }),
            ErrorCode::Unavailable,
            "the challenge store is busy",
            "full",
        );
    }

    #[test]
    fn a_signer_does_not_open_with_unsafe_settings_or_a_corrupt_database() {
        let directory = tempfile::tempdir().unwrap();
        let mut unsafe_settings = config(directory.path());
        unsafe_settings.pow_difficulty = 0;
        let mut corrupt = config(directory.path());
        corrupt.database = directory.path().join("corrupt.db");
        fs::write(&corrupt.database, "not a database ".repeat(100)).unwrap();
        for (config, reason) in [
            (unsafe_settings, "pow_difficulty must"),
            (corrupt, "not a database"),
        ] {
            assert_refused(Signer::open(config.clone()), reason, "open");
            assert_refused(
                Signer::open_with_issuer(config, Arc::new(FakeIssuer)),
                reason,
                "open_with_issuer",
            );
        }
        Signer::open(config(directory.path())).unwrap();
    }

    #[test]
    fn a_pending_registration_cannot_be_revoked() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        signer.db.insert_pending("alice", &[1], "h", 1).unwrap();
        for name in ["alice", "", "nobody"] {
            assert_refused(signer.revoke(name), "no account named", name);
        }
    }

    #[test]
    fn an_import_of_a_bad_name_or_a_file_that_is_no_matching_certificate_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let signer =
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap();
        let certificate = directory.path().join("cert.pem");
        let import = |name: &str| signer.import_account(name, &certificate);
        assert_refused(import("../admin"), "account may only contain", "bad name");
        assert_refused(import("admin"), "cannot read", "a missing file");
        for (text, reason) in [
            ("", "invalid certificate PEM"),
            ("garbage", "invalid certificate PEM"),
            (
                "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
                "invalid certificate:",
            ),
        ] {
            fs::write(&certificate, text).unwrap();
            assert_refused(import("admin"), reason, text);
        }
        for (subject, reason) in [
            ("/O=admin", "certificate has no common name"),
            ("/CN=Admin", "common name Admin does not match admin"),
            // An Ed25519 key is not an ML-DSA-65 key.
            ("/CN=admin", "wrong length"),
        ] {
            let output = std::process::Command::new("openssl")
                .args([
                    "req", "-x509", "-newkey", "ed25519", "-nodes", "-subj", subject,
                ])
                .arg("-keyout")
                .arg(directory.path().join("key.pem"))
                .arg("-out")
                .arg(&certificate)
                .output()
                .unwrap();
            assert!(output.status.success());
            assert_refused(import("admin"), reason, subject);
        }
        assert!(signer.list().unwrap().is_empty());
    }

    #[test]
    fn a_socket_path_that_is_unsafe_or_in_use_is_refused_but_a_stale_socket_is_replaced() {
        use std::os::unix::net::UnixListener as StdListener;

        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().join("run");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let file = real.join("file");
        fs::write(&file, "keep").unwrap();
        for (path, reason) in [
            (directory.path().join("missing/s"), "cannot inspect"),
            (link.join("s"), "must be a real directory"),
            (file.join("s"), "must be a real directory"),
            (file.clone(), "is not a Unix socket"),
        ] {
            assert_refused(prepare_socket(&path), reason, &path.display().to_string());
        }
        assert_eq!(fs::read_to_string(&file).unwrap(), "keep");

        let socket = real.join("s");
        prepare_socket(&socket).unwrap();
        let listener = StdListener::bind(&socket).unwrap();
        assert_refused(prepare_socket(&socket), "already listening", "in use");
        drop(listener);
        assert!(socket.exists());
        // A child process that another test is starting right now holds a copy
        // of the listener until it executes its program.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            assert!(std::time::Instant::now() < deadline, "still listening");
            std::thread::sleep(Duration::from_millis(5));
        }
        prepare_socket(&socket).unwrap();
        assert!(!socket.exists());

        for mode in [0o775, 0o757] {
            fs::set_permissions(&real, fs::Permissions::from_mode(mode)).unwrap();
            assert_refused(prepare_socket(&socket), "group/world writable", "shared");
        }
    }

    #[tokio::test]
    async fn the_server_does_not_start_on_an_unusable_socket_path() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = config(directory.path());
        config.socket = directory.path().join("missing/signer.sock");
        assert_refused(serve(config.clone()).await, "cannot inspect", "no parent");
        // Longer than a Unix socket address can hold.
        config.socket = directory.path().join("s".repeat(200));
        assert_refused(serve(config).await, "cannot bind", "too long");
    }

    async fn read_sent(bytes: Vec<u8>) -> Result<Vec<u8>> {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let writer = tokio::spawn(async move {
            let _ = client.write_all(&bytes).await;
        });
        let result = read_request(&mut server).await;
        drop(server);
        writer.await.unwrap();
        result
    }

    #[tokio::test]
    async fn an_empty_or_oversized_request_is_refused_while_reading() {
        assert_refused(
            read_sent(Vec::new()).await,
            "empty signer request",
            "closed early",
        );
        assert_refused(
            read_sent(vec![b'a'; MAX_REQUEST_BYTES + 1]).await,
            "too large",
            "one byte too large",
        );
        let largest = read_sent(vec![b'a'; MAX_REQUEST_BYTES]).await.unwrap();
        assert_eq!(largest.len(), MAX_REQUEST_BYTES);
    }

    #[tokio::test]
    async fn a_connection_with_a_malformed_request_is_closed_without_a_reply() {
        let directory = tempfile::tempdir().unwrap();
        let signer = Arc::new(
            Signer::open_with_issuer(config(directory.path()), Arc::new(FakeIssuer)).unwrap(),
        );
        let exchange = |request: &'static [u8]| {
            let signer = Arc::clone(&signer);
            async move {
                let (mut client, server) = UnixStream::pair().unwrap();
                client.write_all(request).await.unwrap();
                client.shutdown().await.unwrap();
                let result = handle_connection(server, signer).await;
                let mut reply = String::new();
                client.read_to_string(&mut reply).await.unwrap();
                (result, reply)
            }
        };
        for request in [
            &b"\n"[..],
            b"garbage\n",
            b"\xff\xfe\n",
            b"\0\n",
            b"{\"op\":\"health\"",
            b"{\"op\":\"revoke\",\"account\":\"alice\"}\n",
            b"{\"op\":\"health\"}{\"op\":\"health\"}\n",
            b"{\"op\":\"challenge\",\"account\":\"a\",\"purpose\":\"renew\",\"x\":1}\n",
        ] {
            let (result, reply) = exchange(request).await;
            assert_refused(
                result,
                "cannot parse the signer request",
                &String::from_utf8_lossy(request),
            );
            assert_eq!(reply, "");
        }
        let (result, reply) = exchange(b"{\"op\":\"health\"}\n").await;
        result.unwrap();
        assert_eq!(reply, "{\"status\":\"healthy\"}\n");
    }
}

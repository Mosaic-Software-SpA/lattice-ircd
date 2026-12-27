//! Signer-owned SQLite state: accounts, one-time challenges, and metadata.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, ErrorCode, OptionalExtension, params};

use crate::protocol::{PublicKey, Purpose};

/// Result of reserving an account name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveOutcome {
    /// The name was reserved as pending.
    Reserved,
    /// The name is already in use.
    NameTaken,
    /// The daily account cap has been reached.
    CapReached,
}

/// A registered account.
#[derive(Debug, Clone)]
pub struct Account {
    /// Account name.
    pub name: String,
    /// Raw ML-DSA-65 public key.
    pub public_key: Vec<u8>,
    /// SHA-256 of the canonical SPKI DER.
    pub spki_sha256: String,
    /// Certificate fingerprint.
    pub cert_fingerprint: String,
    /// Certificate expiry as a Unix timestamp.
    pub cert_not_after: i64,
    /// `active` or `revoked`.
    pub status: String,
    /// `portal` or `import`.
    pub source: String,
    /// First registration timestamp.
    pub created_at: i64,
    /// Last issuance timestamp.
    pub renewed_at: i64,
}

/// How long account and certificate metadata is kept after the certificate
/// expired: the retention period promised in the acceptable use policy.
pub const RETENTION_AFTER_EXPIRY_S: i64 = 30 * 86_400;

/// How long an unfinished registration may hold a name. Issuance takes
/// seconds; an older reservation was abandoned by a crash.
pub const PENDING_RETENTION_S: i64 = 3_600;

/// Rows removed by [`SignerDb::purge_expired`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Purged {
    /// Portal accounts whose certificate expired beyond the retention period.
    pub accounts: usize,
    /// Abandoned registrations.
    pub pending: usize,
    /// Certificate records expired beyond the retention period.
    pub certificates: usize,
}

fn name_taken(connection: &Connection, account: &str) -> Result<bool> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts WHERE name = ?1 COLLATE NOCASE)",
            params![account],
            |row| row.get(0),
        )
        .context("cannot check the account name")
}

/// Whether the name is revoked in any spelling; IRC ignores case.
fn name_revoked(connection: &Connection, account: &str) -> Result<bool> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts WHERE name = ?1 COLLATE NOCASE AND status = 'revoked')",
            params![account],
            |row| row.get(0),
        )
        .context("cannot check whether the account is revoked")
}

/// Stored form of a challenge purpose.
fn purpose_name(purpose: Purpose) -> &'static str {
    match purpose {
        Purpose::Register => "register",
        Purpose::Renew => "renew",
    }
}

/// Inverse of [`purpose_name`]; `None` for a value this binary never stores.
fn parse_purpose(name: &str) -> Option<Purpose> {
    match name {
        "register" => Some(Purpose::Register),
        "renew" => Some(Purpose::Renew),
        _ => None,
    }
}

/// Outstanding challenges kept per account and purpose.
const MAX_OUTSTANDING_CHALLENGES: i64 = 5;

/// Newest schema this binary understands.
const SCHEMA_VERSION: i64 = 2;

/// A one-time challenge.
#[derive(Debug, Clone)]
pub struct Challenge {
    /// Challenge nonce.
    pub nonce: String,
    /// Bound account name.
    pub account: String,
    /// Purpose.
    pub purpose: Purpose,
    /// Proof-of-work difficulty.
    pub difficulty: u8,
    /// Creation timestamp.
    pub created_at: i64,
    /// Expiry timestamp.
    pub expires_at: i64,
    /// Whether the challenge was already used.
    pub consumed: bool,
}

/// Handle to the signer database.
#[derive(Debug, Clone)]
pub struct SignerDb {
    path: PathBuf,
}

/// Statistics for the admin CLI.
#[derive(Debug, Clone)]
pub struct Stats {
    /// Active accounts.
    pub active: i64,
    /// Revoked accounts.
    pub revoked: i64,
    /// Accounts created in the last 24 hours.
    pub created_24h: i64,
}

impl SignerDb {
    /// Open (or create) the database and apply the schema.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory or database cannot be created or
    /// the schema cannot be applied.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_private_directory(parent)?;
        }
        let db = Self {
            path: path.to_path_buf(),
        };
        let connection = db.connect()?;
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .context("cannot read the database version")?;
        if version > SCHEMA_VERSION {
            bail!("database schema version {version} is newer than this binary supports");
        }
        connection
            .execute_batch(
                "PRAGMA journal_mode = WAL;\
                 PRAGMA foreign_keys = ON;\
                 CREATE TABLE IF NOT EXISTS accounts (\
                     name TEXT PRIMARY KEY,\
                     public_key BLOB NOT NULL,\
                     spki_sha256 TEXT NOT NULL,\
                     cert_fingerprint TEXT NOT NULL,\
                     cert_not_after INTEGER NOT NULL,\
                     status TEXT NOT NULL CHECK(status IN ('pending','active','revoked')),\
                     source TEXT NOT NULL CHECK(source IN ('portal','import')),\
                     created_at INTEGER NOT NULL,\
                     renewed_at INTEGER NOT NULL\
                 );\
                 CREATE TABLE IF NOT EXISTS challenges (\
                     nonce TEXT PRIMARY KEY,\
                     account TEXT NOT NULL,\
                     purpose TEXT NOT NULL CHECK(purpose IN ('register','renew')),\
                     difficulty INTEGER NOT NULL,\
                     created_at INTEGER NOT NULL,\
                     expires_at INTEGER NOT NULL,\
                     consumed_at INTEGER\
                 );\
                 CREATE INDEX IF NOT EXISTS challenges_expiry ON challenges(expires_at);\
                 CREATE INDEX IF NOT EXISTS challenges_account ON challenges(account);\
                 CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);\
                 CREATE TABLE IF NOT EXISTS certificates (\
                     fingerprint TEXT PRIMARY KEY,\
                     account TEXT NOT NULL,\
                     not_after INTEGER NOT NULL,\
                     issued_at INTEGER NOT NULL\
                 );\
                 CREATE INDEX IF NOT EXISTS certificates_account ON certificates(account);\
                 INSERT OR IGNORE INTO certificates (fingerprint, account, not_after, issued_at) \
                     SELECT cert_fingerprint, name, cert_not_after, renewed_at FROM accounts \
                     WHERE cert_fingerprint != '';\
                 PRAGMA user_version = 2;",
            )
            .context("cannot initialize the signer database")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&db.path, fs::Permissions::from_mode(0o600));
        }
        Ok(db)
    }

    fn connect(&self) -> Result<Connection> {
        let connection = Connection::open(&self.path)
            .with_context(|| format!("cannot open {}", self.path.display()))?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .context("cannot configure the database timeout")?;
        connection
            .execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")
            .context("cannot configure the database")?;
        Ok(connection)
    }

    /// Insert a pending account before issuing a certificate.
    ///
    /// Returns `false` when the name already exists.
    ///
    /// # Errors
    ///
    /// Returns an error for database failures other than a name conflict.
    pub fn insert_pending(
        &self,
        account: &str,
        public_key: &[u8],
        spki_sha256: &str,
        now: i64,
    ) -> Result<bool> {
        let connection = self.connect()?;
        let result = connection.execute(
            "INSERT INTO accounts (name, public_key, spki_sha256, cert_fingerprint, cert_not_after, status, source, created_at, renewed_at) \
             VALUES (?1, ?2, ?3, '', 0, 'pending', 'portal', ?4, ?4)",
            params![account, public_key, spki_sha256, now],
        );
        match result {
            Ok(_) => Ok(true),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == ErrorCode::ConstraintViolation =>
            {
                Ok(false)
            }
            Err(error) => Err(error).context("cannot reserve the account name"),
        }
    }

    /// Whether a name is in use, ignoring ASCII case: `Alice` and `alice`
    /// would be indistinguishable to the people reading a certificate name.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be read.
    pub fn name_taken(&self, account: &str) -> Result<bool> {
        name_taken(&self.connect()?, account)
    }

    /// Reserve a pending account and enforce the daily cap in one transaction.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be updated.
    pub fn reserve_pending(
        &self,
        account: &str,
        public_key: &[u8],
        spki_sha256: &str,
        now: i64,
        daily_cap: i64,
    ) -> Result<ReserveOutcome> {
        let mut connection = self.connect()?;
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("cannot begin the reservation transaction")?;
        let recent: i64 = transaction
            .query_row(
                "SELECT COUNT(*) FROM accounts WHERE created_at >= ?1",
                params![now.saturating_sub(86_400)],
                |row| row.get(0),
            )
            .context("cannot count recent accounts")?;
        if recent >= daily_cap {
            return Ok(ReserveOutcome::CapReached);
        }
        if name_taken(&transaction, account)? {
            return Ok(ReserveOutcome::NameTaken);
        }
        let result = transaction.execute(
            "INSERT INTO accounts (name, public_key, spki_sha256, cert_fingerprint, cert_not_after, status, source, created_at, renewed_at) \
             VALUES (?1, ?2, ?3, '', 0, 'pending', 'portal', ?4, ?4)",
            params![account, public_key, spki_sha256, now],
        );
        match result {
            Ok(_) => {
                transaction
                    .commit()
                    .context("cannot commit the reservation")?;
                Ok(ReserveOutcome::Reserved)
            }
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == ErrorCode::ConstraintViolation =>
            {
                Ok(ReserveOutcome::NameTaken)
            }
            Err(error) => Err(error).context("cannot reserve the account name"),
        }
    }

    /// Activate a pending account after a certificate is issued.
    ///
    /// # Errors
    ///
    /// Returns an error when the row is missing or the update fails.
    pub fn activate(
        &self,
        account: &str,
        fingerprint: &str,
        not_after: i64,
        now: i64,
    ) -> Result<()> {
        let mut connection = self.connect()?;
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("cannot begin the activation transaction")?;
        let changed = transaction
            .execute(
                "UPDATE accounts SET cert_fingerprint = ?1, cert_not_after = ?2, status = 'active', renewed_at = ?3 \
                 WHERE name = ?4 AND status = 'pending'",
                params![fingerprint, not_after, now, account],
            )
            .context("cannot activate the account")?;
        if changed != 1 {
            bail!("the pending account disappeared before activation");
        }
        record_certificate(&transaction, account, fingerprint, not_after, now)?;
        transaction.commit().context("cannot commit the activation")
    }

    /// Update an account after renewal.
    ///
    /// # Errors
    ///
    /// Returns an error when the account is not active or the update fails.
    pub fn update_certificate(
        &self,
        account: &str,
        fingerprint: &str,
        not_after: i64,
        now: i64,
    ) -> Result<()> {
        let mut connection = self.connect()?;
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("cannot begin the renewal transaction")?;
        let changed = transaction
            .execute(
                "UPDATE accounts SET cert_fingerprint = ?1, cert_not_after = ?2, renewed_at = ?3 \
                 WHERE name = ?4 AND status = 'active'",
                params![fingerprint, not_after, now, account],
            )
            .context("cannot record the renewed certificate")?;
        if changed != 1 {
            bail!("the account is no longer active");
        }
        record_certificate(&transaction, account, fingerprint, not_after, now)?;
        transaction.commit().context("cannot commit the renewal")
    }

    /// Remove a pending account after issuance fails.
    ///
    /// # Errors
    ///
    /// Returns an error when the row cannot be removed.
    pub fn remove_pending(&self, account: &str) -> Result<()> {
        let connection = self.connect()?;
        connection
            .execute(
                "DELETE FROM accounts WHERE name = ?1 AND status = 'pending'",
                params![account],
            )
            .context("cannot roll back the pending account")?;
        Ok(())
    }

    /// Look up an account.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be queried.
    pub fn account(&self, name: &str) -> Result<Option<Account>> {
        let connection = self.connect()?;
        connection
            .query_row(
                "SELECT name, public_key, spki_sha256, cert_fingerprint, cert_not_after, status, source, created_at, renewed_at \
                 FROM accounts WHERE name = ?1",
                params![name],
                |row| {
                    Ok(Account {
                        name: row.get(0)?,
                        public_key: row.get(1)?,
                        spki_sha256: row.get(2)?,
                        cert_fingerprint: row.get(3)?,
                        cert_not_after: row.get(4)?,
                        status: row.get(5)?,
                        source: row.get(6)?,
                        created_at: row.get(7)?,
                        renewed_at: row.get(8)?,
                    })
                },
            )
            .optional()
            .context("cannot read the account")
    }

    /// Store a new one-time challenge.
    ///
    /// # Errors
    ///
    /// Returns an error when the challenge store is full or the insert fails.
    pub fn insert_challenge(&self, challenge: &Challenge) -> Result<()> {
        let connection = self.connect()?;
        connection
            .execute(
                "DELETE FROM challenges WHERE expires_at <= ?1",
                params![challenge.created_at],
            )
            .context("cannot expire old challenges")?;
        // Challenges need no proof of identity, so a cap that refused new
        // ones would let anyone lock an account out of renewal. Instead the
        // oldest outstanding challenges of the same purpose give way.
        let purpose = purpose_name(challenge.purpose);
        connection
            .execute(
                "DELETE FROM challenges WHERE nonce IN (\
                     SELECT nonce FROM challenges \
                     WHERE account = ?1 AND purpose = ?2 AND consumed_at IS NULL \
                     ORDER BY created_at DESC, nonce LIMIT -1 OFFSET ?3)",
                params![challenge.account, purpose, MAX_OUTSTANDING_CHALLENGES - 1],
            )
            .context("cannot retire old challenges")?;
        let total: i64 = connection
            .query_row("SELECT COUNT(*) FROM challenges", [], |row| row.get(0))
            .context("cannot count challenges")?;
        if total > 20_000 {
            bail!("the challenge store is full");
        }
        connection
            .execute(
                "INSERT INTO challenges (nonce, account, purpose, difficulty, created_at, expires_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    challenge.nonce,
                    challenge.account,
                    purpose,
                    challenge.difficulty,
                    challenge.created_at,
                    challenge.expires_at,
                ],
            )
            .context("cannot store the challenge")?;
        Ok(())
    }

    /// Read a challenge.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be queried.
    pub fn challenge(&self, nonce: &str) -> Result<Option<Challenge>> {
        let connection = self.connect()?;
        connection
            .query_row(
                "SELECT nonce, account, purpose, difficulty, created_at, expires_at, consumed_at \
                 FROM challenges WHERE nonce = ?1",
                params![nonce],
                |row| {
                    let purpose: String = row.get(2)?;
                    Ok(Challenge {
                        nonce: row.get(0)?,
                        account: row.get(1)?,
                        purpose: parse_purpose(&purpose).ok_or_else(|| {
                            rusqlite::Error::InvalidColumnType(
                                2,
                                "purpose".to_owned(),
                                rusqlite::types::Type::Text,
                            )
                        })?,
                        difficulty: row.get(3)?,
                        created_at: row.get(4)?,
                        expires_at: row.get(5)?,
                        consumed: row.get::<_, Option<i64>>(6)?.is_some(),
                    })
                },
            )
            .optional()
            .context("cannot read the challenge")
    }

    /// Mark a challenge used. Returns `false` when it was already used.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub fn consume_challenge(&self, nonce: &str, now: i64) -> Result<bool> {
        let connection = self.connect()?;
        let changed = connection
            .execute(
                "UPDATE challenges SET consumed_at = ?1 WHERE nonce = ?2 AND consumed_at IS NULL",
                params![now, nonce],
            )
            .context("cannot consume the challenge")?;
        Ok(changed == 1)
    }

    /// Count accounts created in the last 24 hours.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be queried.
    pub fn accounts_created_since(&self, since: i64) -> Result<i64> {
        let connection = self.connect()?;
        connection
            .query_row(
                "SELECT COUNT(*) FROM accounts WHERE created_at >= ?1 AND status != 'pending'",
                params![since],
                |row| row.get(0),
            )
            .context("cannot count recent accounts")
    }

    /// Every certificate fingerprint issued to `account` that has not expired
    /// at `now`, oldest first.
    ///
    /// The account row holds only the newest certificate; earlier ones remain
    /// valid until they expire and must be denylisted with it on revocation.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be queried.
    pub fn unexpired_fingerprints(&self, account: &str, now: i64) -> Result<Vec<String>> {
        let connection = self.connect()?;
        let mut statement = connection
            .prepare(
                "SELECT fingerprint FROM certificates WHERE account = ?1 AND not_after > ?2 \
                 ORDER BY issued_at, fingerprint",
            )
            .context("cannot prepare the certificate history")?;
        let rows = statement
            .query_map(params![account, now], |row| row.get(0))
            .context("cannot query the certificate history")?;
        let mut fingerprints = Vec::new();
        for row in rows {
            fingerprints.push(row.context("cannot read a certificate fingerprint")?);
        }
        Ok(fingerprints)
    }

    /// Delete metadata that is past its retention period.
    ///
    /// Portal accounts go 30 days after their certificate expired, which
    /// frees the name. Revoked accounts are kept so a revoked name cannot be
    /// registered again, and imported accounts are kept because an
    /// administrator provisioned them.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be updated; nothing is
    /// deleted in that case.
    pub fn purge_expired(&self, now: i64) -> Result<Purged> {
        let mut connection = self.connect()?;
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("cannot begin the retention transaction")?;
        let horizon = now.saturating_sub(RETENTION_AFTER_EXPIRY_S);
        let accounts = transaction
            .execute(
                "DELETE FROM accounts WHERE status = 'active' AND source = 'portal'                  AND cert_not_after < ?1",
                params![horizon],
            )
            .context("cannot purge expired accounts")?;
        let pending = transaction
            .execute(
                "DELETE FROM accounts WHERE status = 'pending' AND created_at < ?1",
                params![now.saturating_sub(PENDING_RETENTION_S)],
            )
            .context("cannot purge abandoned registrations")?;
        let certificates = transaction
            .execute(
                "DELETE FROM certificates WHERE not_after < ?1 AND account NOT IN                  (SELECT name FROM accounts WHERE status = 'revoked' OR source = 'import')",
                params![horizon],
            )
            .context("cannot purge expired certificate records")?;
        transaction
            .commit()
            .context("cannot commit the retention purge")?;
        Ok(Purged {
            accounts,
            pending,
            certificates,
        })
    }

    /// Mark an account revoked.
    ///
    /// Revoking an already-revoked account succeeds, so an interrupted
    /// revocation can be repeated.
    ///
    /// # Errors
    ///
    /// Returns an error when no issued account has that name or the update
    /// fails.
    pub fn revoke(&self, name: &str) -> Result<Account> {
        let connection = self.connect()?;
        let changed = connection
            .execute(
                "UPDATE accounts SET status = 'revoked' \
                 WHERE name = ?1 AND status IN ('active', 'revoked')",
                params![name],
            )
            .context("cannot revoke the account")?;
        if changed != 1 {
            bail!("no account named {name}");
        }
        drop(connection);
        self.account(name)?
            .context("the revoked account disappeared")
    }

    /// Import or replace an account from an existing certificate.
    ///
    /// # Errors
    ///
    /// Returns an error when the row cannot be written, or when the account is
    /// revoked and `allow_revoked` is false.
    pub fn import_account(
        &self,
        name: &str,
        public_key: &PublicKey,
        fingerprint: &str,
        not_after: i64,
        now: i64,
        allow_revoked: bool,
    ) -> Result<()> {
        let mut connection = self.connect()?;
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("cannot begin the import transaction")?;
        if !allow_revoked && name_revoked(&transaction, name)? {
            bail!(
                "account {name} is revoked; set allow_revoked_import = true in the signer \
                 configuration to make it active again"
            );
        }
        record_certificate(&transaction, name, fingerprint, not_after, now)?;
        transaction
            .execute(
                "INSERT INTO accounts (name, public_key, spki_sha256, cert_fingerprint, cert_not_after, status, source, created_at, renewed_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'active', 'import', ?6, ?6) \
                 ON CONFLICT(name) DO UPDATE SET public_key = excluded.public_key, spki_sha256 = excluded.spki_sha256, \
                     cert_fingerprint = excluded.cert_fingerprint, cert_not_after = excluded.cert_not_after, \
                     status = 'active', source = 'import', renewed_at = excluded.renewed_at",
                params![name, public_key.raw, public_key.spki_sha256, fingerprint, not_after, now],
            )
            .context("cannot import the account")?;
        transaction.commit().context("cannot commit the import")
    }

    /// List accounts for the admin CLI.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be queried.
    pub fn list(&self) -> Result<Vec<Account>> {
        let connection = self.connect()?;
        let mut statement = connection
            .prepare(
                "SELECT name, public_key, spki_sha256, cert_fingerprint, cert_not_after, status, source, created_at, renewed_at \
                 FROM accounts ORDER BY name",
            )
            .context("cannot prepare the account list")?;
        let rows = statement
            .query_map([], |row| {
                Ok(Account {
                    name: row.get(0)?,
                    public_key: row.get(1)?,
                    spki_sha256: row.get(2)?,
                    cert_fingerprint: row.get(3)?,
                    cert_not_after: row.get(4)?,
                    status: row.get(5)?,
                    source: row.get(6)?,
                    created_at: row.get(7)?,
                    renewed_at: row.get(8)?,
                })
            })
            .context("cannot query accounts")?;
        let mut accounts = Vec::new();
        for row in rows {
            accounts.push(row.context("cannot read an account")?);
        }
        Ok(accounts)
    }

    /// Collect dashboard statistics.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be queried.
    pub fn stats(&self) -> Result<Stats> {
        let connection = self.connect()?;
        let active = connection
            .query_row(
                "SELECT COUNT(*) FROM accounts WHERE status = 'active'",
                [],
                |row| row.get(0),
            )
            .context("cannot count active accounts")?;
        let revoked = connection
            .query_row(
                "SELECT COUNT(*) FROM accounts WHERE status = 'revoked'",
                [],
                |row| row.get(0),
            )
            .context("cannot count revoked accounts")?;
        let created_24h = self.accounts_created_since(unix_now() - 86_400)?;
        Ok(Stats {
            active,
            revoked,
            created_24h,
        })
    }
}

fn record_certificate(
    connection: &Connection,
    account: &str,
    fingerprint: &str,
    not_after: i64,
    now: i64,
) -> Result<()> {
    connection
        .execute(
            "INSERT INTO certificates (fingerprint, account, not_after, issued_at) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(fingerprint) DO UPDATE SET account = excluded.account, \
                 not_after = excluded.not_after",
            params![fingerprint, account, not_after, now],
        )
        .context("cannot record the issued certificate")?;
    Ok(())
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

/// Create an owner-only directory.
///
/// # Errors
///
/// Returns an error when the path is not a directory or cannot be created.
pub fn ensure_private_directory(path: &Path) -> Result<()> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("cannot inspect {}", path.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!(
                "{} must be a directory, not a symlink or file",
                path.display()
            );
        }
    } else {
        fs::create_dir_all(path).with_context(|| format!("cannot create {}", path.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot restrict {}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn database() -> (tempfile::TempDir, SignerDb) {
        let directory = tempfile::tempdir().unwrap();
        let db = SignerDb::open(&directory.path().join("signer.db")).unwrap();
        (directory, db)
    }

    fn challenge(db: &SignerDb, nonce: &str, purpose: Purpose) {
        db.insert_challenge(&Challenge {
            nonce: nonce.to_owned(),
            account: "alice".to_owned(),
            purpose,
            difficulty: 8,
            created_at: unix_now(),
            expires_at: unix_now() + 600,
            consumed: false,
        })
        .unwrap();
    }

    fn key() -> PublicKey {
        PublicKey {
            pem: String::new(),
            raw: vec![1],
            spki_sha256: "h".to_owned(),
        }
    }

    #[test]
    fn account_names_are_unique_so_two_people_cannot_claim_the_same_certificate_identity() {
        let (_directory, db) = database();
        assert!(db.insert_pending("alice", b"key", "hash", 1).unwrap());
        assert!(!db.insert_pending("alice", b"key", "hash", 1).unwrap());
    }

    #[test]
    fn a_challenge_can_only_be_consumed_once() {
        let (_directory, db) = database();
        challenge(&db, &"a".repeat(64), Purpose::Register);
        assert!(db.consume_challenge(&"a".repeat(64), 2).unwrap());
        assert!(!db.consume_challenge(&"a".repeat(64), 3).unwrap());
    }

    #[test]
    fn renewal_can_update_an_active_account_but_not_a_pending_one() {
        let (_directory, db) = database();
        db.insert_pending("alice", b"key", "hash", 1).unwrap();
        assert!(db.update_certificate("alice", "fp", 10, 2).is_err());
        db.activate("alice", "fp", 10, 2).unwrap();
        db.update_certificate("alice", "fp2", 20, 3).unwrap();
        let account = db.account("alice").unwrap().unwrap();
        assert_eq!(account.cert_fingerprint, "fp2");
        assert_eq!(account.cert_not_after, 20);
    }

    #[test]
    fn revoking_an_account_is_visible_and_terminal() {
        let (_directory, db) = database();
        db.insert_pending("alice", b"key", "hash", 1).unwrap();
        db.activate("alice", "fp", 10, 2).unwrap();
        let account = db.revoke("alice").unwrap();
        assert_eq!(account.status, "revoked");
        // Repeating a revocation is allowed so an interrupted one can finish,
        // but it never reactivates the account.
        assert_eq!(db.revoke("alice").unwrap().status, "revoked");
        assert!(db.revoke("nobody").is_err());
    }

    #[test]
    fn a_pending_account_cannot_be_revoked() {
        let (_directory, db) = database();
        db.insert_pending("alice", b"key", "hash", 1).unwrap();
        assert!(db.revoke("alice").is_err());
    }

    #[test]
    fn recent_account_counts_ignore_pending_rows() {
        let (_directory, db) = database();
        db.insert_pending("alice", b"key", "hash", unix_now())
            .unwrap();
        assert_eq!(db.accounts_created_since(unix_now() - 60).unwrap(), 0);
    }

    #[test]
    fn a_version_one_database_is_migrated_and_its_certificates_are_backfilled() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("signer.db");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE accounts (name TEXT PRIMARY KEY, public_key BLOB NOT NULL, \
                 spki_sha256 TEXT NOT NULL, cert_fingerprint TEXT NOT NULL, \
                 cert_not_after INTEGER NOT NULL, status TEXT NOT NULL, source TEXT NOT NULL, \
                 created_at INTEGER NOT NULL, renewed_at INTEGER NOT NULL);\
                 INSERT INTO accounts VALUES ('alice', x'00', 'h', 'sha256:aa', 5000, 'active', 'portal', 1, 1);\
                 INSERT INTO accounts VALUES ('pending', x'00', 'h', '', 0, 'pending', 'portal', 1, 1);\
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        drop(connection);

        let db = SignerDb::open(&path).unwrap();
        assert_eq!(
            db.unexpired_fingerprints("alice", 100).unwrap(),
            vec!["sha256:aa".to_owned()]
        );
        assert!(
            db.unexpired_fingerprints("pending", 100)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_database_from_a_newer_binary_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("signer.db");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch("PRAGMA user_version = 3;")
            .unwrap();
        drop(connection);
        assert!(SignerDb::open(&path).is_err());
    }

    #[test]
    fn expired_certificates_are_not_listed_for_revocation() {
        let directory = tempfile::tempdir().unwrap();
        let db = SignerDb::open(&directory.path().join("signer.db")).unwrap();
        db.import_account("alice", &key(), "sha256:old", 100, 1, false)
            .unwrap();
        db.update_certificate("alice", "sha256:new", 900, 50)
            .unwrap();
        assert_eq!(
            db.unexpired_fingerprints("alice", 10).unwrap(),
            vec!["sha256:old".to_owned(), "sha256:new".to_owned()]
        );
        assert_eq!(
            db.unexpired_fingerprints("alice", 500).unwrap(),
            vec!["sha256:new".to_owned()]
        );
        assert!(db.unexpired_fingerprints("bob", 10).unwrap().is_empty());
    }

    #[test]
    fn a_name_that_differs_only_in_case_is_already_taken() {
        let directory = tempfile::tempdir().unwrap();
        let db = SignerDb::open(&directory.path().join("signer.db")).unwrap();
        db.reserve_pending("alice", &[1], "h", 1, 1_000).unwrap();
        assert!(db.name_taken("ALICE").unwrap());
        assert!(!db.name_taken("alice2").unwrap());
        assert_eq!(
            db.reserve_pending("Alice", &[2], "h2", 2, 1_000).unwrap(),
            ReserveOutcome::NameTaken
        );
        // Lookups stay exact: a look-alike is never mistaken for the account.
        assert!(db.account("Alice").unwrap().is_none());
    }

    const DAY: i64 = 86_400;

    fn portal_account(db: &SignerDb, name: &str, not_after: i64) {
        assert_eq!(
            db.reserve_pending(name, &[1], "h", 1, 1_000).unwrap(),
            ReserveOutcome::Reserved
        );
        db.activate(name, &format!("sha256:{name}"), not_after, 1)
            .unwrap();
    }

    #[test]
    fn an_account_is_purged_thirty_days_after_its_certificate_expired() {
        let directory = tempfile::tempdir().unwrap();
        let db = SignerDb::open(&directory.path().join("signer.db")).unwrap();
        portal_account(&db, "alice", 1_000);

        let purged = db
            .purge_expired(1_000 + RETENTION_AFTER_EXPIRY_S + 1)
            .unwrap();
        assert_eq!(purged.accounts, 1);
        assert_eq!(purged.certificates, 1);
        assert!(db.account("alice").unwrap().is_none());
        // The name is free again.
        assert_eq!(
            db.reserve_pending("alice", &[2], "h2", 9_000_000, 1_000)
                .unwrap(),
            ReserveOutcome::Reserved
        );
    }

    #[test]
    fn an_account_inside_the_retention_period_is_kept() {
        let directory = tempfile::tempdir().unwrap();
        let db = SignerDb::open(&directory.path().join("signer.db")).unwrap();
        portal_account(&db, "alice", 1_000);
        portal_account(&db, "valid", 1_000 + 400 * DAY);

        let purged = db.purge_expired(1_000 + RETENTION_AFTER_EXPIRY_S).unwrap();
        assert_eq!(purged, Purged::default());
        assert!(db.account("alice").unwrap().is_some());
        assert!(db.account("valid").unwrap().is_some());
    }

    #[test]
    fn revoked_and_imported_accounts_are_never_purged() {
        let directory = tempfile::tempdir().unwrap();
        let db = SignerDb::open(&directory.path().join("signer.db")).unwrap();
        portal_account(&db, "mallory", 1_000);
        db.revoke("mallory").unwrap();
        db.import_account("operator", &key(), "sha256:op", 1_000, 1, false)
            .unwrap();

        let purged = db.purge_expired(1_000 + 400 * DAY).unwrap();
        assert_eq!(purged.accounts, 0);
        // A revoked name must stay taken, or its holder could re-register.
        assert_eq!(db.account("mallory").unwrap().unwrap().status, "revoked");
        assert!(db.account("operator").unwrap().is_some());
    }

    #[test]
    fn an_abandoned_pending_reservation_is_purged_but_a_fresh_one_is_kept() {
        let directory = tempfile::tempdir().unwrap();
        let db = SignerDb::open(&directory.path().join("signer.db")).unwrap();
        db.reserve_pending("stale", &[1], "h", 1_000, 1_000)
            .unwrap();
        db.reserve_pending("fresh", &[1], "h", 1_000 + PENDING_RETENTION_S, 1_000)
            .unwrap();

        let purged = db.purge_expired(1_001 + PENDING_RETENTION_S).unwrap();
        assert_eq!(purged.pending, 1);
        assert!(db.account("stale").unwrap().is_none());
        assert!(db.account("fresh").unwrap().is_some());
    }

    #[test]
    fn expired_certificates_of_a_live_account_are_purged_without_touching_the_current_one() {
        let directory = tempfile::tempdir().unwrap();
        let db = SignerDb::open(&directory.path().join("signer.db")).unwrap();
        portal_account(&db, "alice", 1_000);
        let now = 1_000 + RETENTION_AFTER_EXPIRY_S + 1;
        db.update_certificate("alice", "sha256:new", now + 30 * DAY, 500)
            .unwrap();

        let purged = db.purge_expired(now).unwrap();
        assert_eq!(purged.accounts, 0);
        assert_eq!(purged.certificates, 1);
        assert_eq!(
            db.unexpired_fingerprints("alice", now).unwrap(),
            vec!["sha256:new".to_owned()]
        );
    }

    fn challenge_at(db: &SignerDb, nonce: &str, purpose: Purpose, created_at: i64) -> Result<()> {
        db.insert_challenge(&Challenge {
            nonce: nonce.to_owned(),
            account: "alice".to_owned(),
            purpose,
            difficulty: 8,
            created_at,
            expires_at: created_at + 600,
            consumed: false,
        })
    }

    #[test]
    fn a_full_set_of_outstanding_challenges_cannot_lock_an_account_out() {
        let (_directory, db) = database();
        for index in 0..5 {
            challenge_at(&db, &format!("held-{index}"), Purpose::Renew, 100 + index).unwrap();
        }
        // Whoever holds the slots, the account owner's request still succeeds;
        // the oldest outstanding challenge gives way.
        challenge_at(&db, "owner", Purpose::Renew, 200).unwrap();
        assert!(db.challenge("owner").unwrap().is_some());
        assert!(db.challenge("held-0").unwrap().is_none());
        assert!(db.challenge("held-1").unwrap().is_some());
    }

    #[test]
    fn registration_and_renewal_challenges_do_not_compete_for_slots() {
        let (_directory, db) = database();
        for index in 0..5 {
            challenge_at(&db, &format!("renew-{index}"), Purpose::Renew, 100 + index).unwrap();
        }
        challenge_at(&db, "register", Purpose::Register, 200).unwrap();
        for index in 0..5 {
            assert!(db.challenge(&format!("renew-{index}")).unwrap().is_some());
        }
    }

    #[test]
    fn a_duplicate_nonce_is_refused() {
        let (_directory, db) = database();
        challenge_at(&db, "same", Purpose::Renew, 100).unwrap();
        assert!(challenge_at(&db, "same", Purpose::Renew, 101).is_err());
    }

    fn assert_refused<T: std::fmt::Debug>(result: Result<T>, reason: &str) {
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains(reason), "{reason}: {error}");
    }

    #[test]
    fn only_stored_purposes_are_recognised() {
        for purpose in [Purpose::Register, Purpose::Renew] {
            assert_eq!(parse_purpose(purpose_name(purpose)), Some(purpose));
        }
        for name in ["", "Register", "renew ", "revoke", "renew\0"] {
            assert_eq!(parse_purpose(name), None, "{name:?}");
        }
    }

    #[test]
    fn a_database_that_is_a_directory_corrupt_or_under_a_file_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("folder.db");
        fs::create_dir(&folder).unwrap();
        assert_refused(SignerDb::open(&folder), "cannot open");
        let garbage = directory.path().join("garbage.db");
        fs::write(&garbage, "not a database ".repeat(100)).unwrap();
        assert_refused(SignerDb::open(&garbage), "not a database");
        assert_refused(
            SignerDb::open(&garbage.join("signer.db")),
            "must be a directory",
        );
    }

    #[test]
    fn a_database_whose_tables_have_other_columns_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("signer.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE accounts (other TEXT);")
            .unwrap();
        assert_refused(
            SignerDb::open(&path),
            "cannot initialize the signer database",
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_private_directory_must_be_a_real_directory_and_becomes_owner_only() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().join("a/b");
        ensure_private_directory(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o777)).unwrap();
        ensure_private_directory(&real).unwrap();
        let mode = fs::metadata(&real).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let file = directory.path().join("file");
        fs::write(&file, "").unwrap();
        let link = directory.path().join("link");
        symlink(&real, &link).unwrap();
        let dangling = directory.path().join("dangling");
        symlink(directory.path().join("missing"), &dangling).unwrap();
        for (path, reason) in [
            (file.as_path(), "must be a directory"),
            (&link, "must be a directory"),
            (&dangling, "cannot create"),
            (&file.join("child"), "cannot create"),
            (Path::new(""), "cannot restrict"),
            (Path::new("nul\0byte"), "cannot create"),
        ] {
            assert_refused(ensure_private_directory(path), reason);
        }
    }

    #[test]
    fn every_operation_reports_a_database_that_lost_its_tables() {
        type Operation = fn(&SignerDb) -> Result<()>;
        let operations: &[(&str, Operation)] = &[
            ("cannot reserve the account name", |db| {
                db.insert_pending("a", &[1], "h", 1).map(drop)
            }),
            ("cannot check the account name", |db| {
                db.name_taken("a").map(drop)
            }),
            ("cannot count recent accounts", |db| {
                db.reserve_pending("a", &[1], "h", 1, 10).map(drop)
            }),
            ("cannot activate the account", |db| {
                db.activate("a", "f", 1, 1)
            }),
            ("cannot record the renewed certificate", |db| {
                db.update_certificate("a", "f", 1, 1)
            }),
            ("cannot roll back the pending account", |db| {
                db.remove_pending("a")
            }),
            ("cannot read the account", |db| db.account("a").map(drop)),
            ("cannot expire old challenges", |db| {
                challenge_at(db, "n", Purpose::Renew, 1)
            }),
            ("cannot read the challenge", |db| {
                db.challenge("n").map(drop)
            }),
            ("cannot consume the challenge", |db| {
                db.consume_challenge("n", 1).map(drop)
            }),
            ("cannot count recent accounts", |db| {
                db.accounts_created_since(1).map(drop)
            }),
            ("cannot prepare the certificate history", |db| {
                db.unexpired_fingerprints("a", 1).map(drop)
            }),
            ("cannot purge expired accounts", |db| {
                db.purge_expired(1).map(drop)
            }),
            ("cannot revoke the account", |db| db.revoke("a").map(drop)),
            ("cannot check whether the account is revoked", |db| {
                db.import_account("a", &key(), "f", 1, 1, false)
            }),
            ("cannot prepare the account list", |db| db.list().map(drop)),
            ("cannot count active accounts", |db| db.stats().map(drop)),
        ];
        let (_directory, db) = database();
        db.connect()
            .unwrap()
            .execute_batch("DROP TABLE accounts; DROP TABLE challenges; DROP TABLE certificates;")
            .unwrap();
        for (reason, operation) in operations {
            assert_refused(operation(&db), reason);
        }
    }

    #[test]
    fn a_stored_challenge_with_impossible_values_is_an_error_not_a_guess() {
        for damage in [
            "purpose = 'revoke'",
            "purpose = ''",
            "difficulty = 256",
            "difficulty = -1",
            "difficulty = 'hard'",
            "expires_at = 'never'",
        ] {
            let (_directory, db) = database();
            challenge(&db, "nonce", Purpose::Register);
            assert!(db.challenge("nonce").unwrap().is_some());
            db.connect()
                .unwrap()
                .execute_batch(&format!(
                    "PRAGMA ignore_check_constraints = ON; UPDATE challenges SET {damage};"
                ))
                .unwrap();
            assert_refused(db.challenge("nonce"), "cannot read the challenge");
        }
    }

    #[test]
    fn a_stored_account_with_a_mistyped_column_is_an_error() {
        let (_directory, db) = database();
        portal_account(&db, "alice", 1_000);
        db.connect()
            .unwrap()
            .execute_batch("UPDATE accounts SET cert_not_after = 'never';")
            .unwrap();
        assert_refused(db.account("alice"), "cannot read the account");
        assert_refused(db.list(), "cannot read an account");
    }

    #[test]
    fn unknown_nonces_and_accounts_are_absent_rather_than_matched_loosely() {
        let (_directory, db) = database();
        challenge(&db, "nonce", Purpose::Register);
        for nonce in ["", "NONCE", "nonc", "nonce ", "nonce\0", "%", "' OR 1=1 --"] {
            assert!(db.challenge(nonce).unwrap().is_none(), "{nonce:?}");
            assert!(!db.consume_challenge(nonce, 1).unwrap(), "{nonce:?}");
        }
        portal_account(&db, "alice", 1_000);
        for name in ["", "alic", "alice ", "al%", "' OR 1=1 --"] {
            assert!(db.account(name).unwrap().is_none(), "{name:?}");
            assert!(!db.name_taken(name).unwrap(), "{name:?}");
            assert_refused(db.revoke(name), "no account named");
        }
        assert!(db.challenge("nonce").unwrap().is_some());
        assert_eq!(db.account("alice").unwrap().unwrap().status, "active");
    }

    #[test]
    fn a_certificate_is_only_recorded_for_an_account_in_the_expected_state() {
        let (_directory, db) = database();
        portal_account(&db, "active", 1_000);
        portal_account(&db, "revoked", 1_000);
        db.revoke("revoked").unwrap();
        db.insert_pending("pending", &[1], "h", 1).unwrap();
        for name in ["unknown", "active", "revoked"] {
            assert_refused(
                db.activate(name, "new", 5_000, 2),
                "disappeared before activation",
            );
        }
        for name in ["unknown", "pending", "revoked"] {
            assert_refused(
                db.update_certificate(name, "new", 5_000, 2),
                "no longer active",
            );
        }
        // A refused update must not leave a certificate record behind.
        for name in ["unknown", "active", "revoked", "pending"] {
            assert!(
                !db.unexpired_fingerprints(name, 0)
                    .unwrap()
                    .contains(&"new".to_owned()),
                "{name}"
            );
        }
    }

    #[test]
    fn rolling_back_a_registration_never_removes_an_issued_account() {
        let (_directory, db) = database();
        portal_account(&db, "active", 1_000);
        portal_account(&db, "revoked", 1_000);
        db.revoke("revoked").unwrap();
        db.insert_pending("pending", &[1], "h", 1).unwrap();
        for name in ["active", "revoked", "pending", "unknown"] {
            db.remove_pending(name).unwrap();
        }
        assert!(db.account("active").unwrap().is_some());
        assert!(db.account("revoked").unwrap().is_some());
        assert!(db.account("pending").unwrap().is_none());
    }

    #[test]
    fn a_zero_negative_or_reached_daily_cap_reserves_nothing() {
        let (_directory, db) = database();
        for cap in [0, -1, i64::MIN] {
            assert_eq!(
                db.reserve_pending("alice", &[1], "h", 1, cap).unwrap(),
                ReserveOutcome::CapReached
            );
        }
        assert!(!db.name_taken("alice").unwrap());
        assert_eq!(
            db.reserve_pending("alice", &[1], "h", 1, 1).unwrap(),
            ReserveOutcome::Reserved
        );
        assert_eq!(
            db.reserve_pending("bob", &[1], "h", 1, 1).unwrap(),
            ReserveOutcome::CapReached
        );
    }

    #[test]
    fn extreme_timestamps_neither_overflow_nor_delete_live_accounts() {
        for now in [i64::MIN, -1, 0] {
            let (_directory, db) = database();
            portal_account(&db, "alice", 1_000);
            assert_eq!(
                db.reserve_pending("bob", &[1], "h", now, 10).unwrap(),
                ReserveOutcome::Reserved
            );
            assert_eq!(db.purge_expired(now).unwrap(), Purged::default(), "{now}");
            assert_eq!(db.unexpired_fingerprints("alice", now).unwrap().len(), 1);
        }
        let (_directory, db) = database();
        portal_account(&db, "forever", i64::MAX);
        assert_eq!(db.purge_expired(i64::MAX).unwrap(), Purged::default());
        assert_eq!(db.accounts_created_since(i64::MAX).unwrap(), 0);
        assert_eq!(
            db.unexpired_fingerprints("forever", i64::MAX)
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn a_full_challenge_store_refuses_more_until_old_challenges_expire() {
        let (_directory, db) = database();
        db.connect()
            .unwrap()
            .execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20001) \
                 INSERT INTO challenges SELECT 'n' || i, 'a' || i, 'renew', 8, 100, 700, NULL FROM n;",
            )
            .unwrap();
        assert_refused(
            challenge_at(&db, "late", Purpose::Renew, 699),
            "the challenge store is full",
        );
        challenge_at(&db, "late", Purpose::Renew, 700).unwrap();
    }
}

//! Signer-owned SQLite state: accounts, one-time challenges, and metadata.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, ErrorCode, OptionalExtension, params};

use crate::protocol::Purpose;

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
                params![now - 86_400],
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
        let purpose = match challenge.purpose {
            Purpose::Register => "register",
            Purpose::Renew => "renew",
        };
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
                        purpose: if purpose == "register" {
                            Purpose::Register
                        } else {
                            Purpose::Renew
                        },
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
    /// Returns an error when the row cannot be written.
    pub fn import_account(
        &self,
        name: &str,
        public_key: &[u8],
        spki_sha256: &str,
        fingerprint: &str,
        not_after: i64,
        now: i64,
    ) -> Result<()> {
        let mut connection = self.connect()?;
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("cannot begin the import transaction")?;
        record_certificate(&transaction, name, fingerprint, not_after, now)?;
        transaction
            .execute(
                "INSERT INTO accounts (name, public_key, spki_sha256, cert_fingerprint, cert_not_after, status, source, created_at, renewed_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'active', 'import', ?6, ?6) \
                 ON CONFLICT(name) DO UPDATE SET public_key = excluded.public_key, spki_sha256 = excluded.spki_sha256, \
                     cert_fingerprint = excluded.cert_fingerprint, cert_not_after = excluded.cert_not_after, \
                     status = 'active', source = 'import', renewed_at = excluded.renewed_at",
                params![name, public_key, spki_sha256, fingerprint, not_after, now],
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
        db.import_account("alice", &[1], "h", "sha256:old", 100, 1)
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
        db.import_account("operator", &[1], "h", "sha256:op", 1_000, 1)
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
}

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
        if version > 1 {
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
                 PRAGMA user_version = 1;",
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
        let connection = self.connect()?;
        let changed = connection
            .execute(
                "UPDATE accounts SET cert_fingerprint = ?1, cert_not_after = ?2, status = 'active', renewed_at = ?3 \
                 WHERE name = ?4 AND status = 'pending'",
                params![fingerprint, not_after, now, account],
            )
            .context("cannot activate the account")?;
        if changed != 1 {
            bail!("the pending account disappeared before activation");
        }
        Ok(())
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
        let connection = self.connect()?;
        let changed = connection
            .execute(
                "UPDATE accounts SET cert_fingerprint = ?1, cert_not_after = ?2, renewed_at = ?3 \
                 WHERE name = ?4 AND status = 'active'",
                params![fingerprint, not_after, now, account],
            )
            .context("cannot record the renewed certificate")?;
        if changed != 1 {
            bail!("the account is no longer active");
        }
        Ok(())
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
    /// Returns an error when the challenge limits are exceeded or the insert
    /// fails.
    pub fn insert_challenge(&self, challenge: &Challenge) -> Result<()> {
        let connection = self.connect()?;
        connection
            .execute(
                "DELETE FROM challenges WHERE expires_at <= ?1",
                params![challenge.created_at],
            )
            .context("cannot expire old challenges")?;
        let outstanding: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM challenges WHERE account = ?1 AND consumed_at IS NULL AND expires_at > ?2",
                params![challenge.account, challenge.created_at],
                |row| row.get(0),
            )
            .context("cannot count outstanding challenges")?;
        if outstanding >= 5 {
            bail!("too many outstanding challenges for this account");
        }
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
                    match challenge.purpose {
                        Purpose::Register => "register",
                        Purpose::Renew => "renew",
                    },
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

    /// Mark an account revoked.
    ///
    /// # Errors
    ///
    /// Returns an error when the account is missing or the update fails.
    pub fn revoke(&self, name: &str) -> Result<Account> {
        let connection = self.connect()?;
        let changed = connection
            .execute(
                "UPDATE accounts SET status = 'revoked' WHERE name = ?1 AND status = 'active'",
                params![name],
            )
            .context("cannot revoke the account")?;
        if changed != 1 {
            bail!("no active account named {name}");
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
        let connection = self.connect()?;
        connection
            .execute(
                "INSERT INTO accounts (name, public_key, spki_sha256, cert_fingerprint, cert_not_after, status, source, created_at, renewed_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'active', 'import', ?6, ?6) \
                 ON CONFLICT(name) DO UPDATE SET public_key = excluded.public_key, spki_sha256 = excluded.spki_sha256, \
                     cert_fingerprint = excluded.cert_fingerprint, cert_not_after = excluded.cert_not_after, \
                     status = 'active', source = 'import', renewed_at = excluded.renewed_at",
                params![name, public_key, spki_sha256, fingerprint, not_after, now],
            )
            .context("cannot import the account")?;
        Ok(())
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
        assert!(db.revoke("alice").is_err());
    }

    #[test]
    fn recent_account_counts_ignore_pending_rows() {
        let (_directory, db) = database();
        db.insert_pending("alice", b"key", "hash", unix_now())
            .unwrap();
        assert_eq!(db.accounts_created_since(unix_now() - 60).unwrap(), 0);
    }
}

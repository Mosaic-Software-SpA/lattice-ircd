//! Fixed-window rate limiting keyed by salted IP and subnet hashes.
//!
//! Raw IP addresses are never stored. Each key is a SHA-256 hash of a random
//! salt, a purpose tag, and the address or masked network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::db::ensure_private_directory;
use crate::hex;

/// One fixed-window counter.
#[derive(Debug, Clone)]
pub struct LimitKey {
    /// Hashed key name.
    pub name: String,
    /// Maximum events in the window.
    pub limit: i64,
    /// Window length in seconds.
    pub window_seconds: i64,
}

/// How long counters are kept. A longer window would lose its counter, and
/// with it the limit, before it ends.
const RETENTION_S: i64 = 172_800;

/// Whether a key describes a limit this store can enforce.
fn is_enforceable(key: &LimitKey) -> bool {
    key.limit > 0 && (1..=RETENTION_S).contains(&key.window_seconds)
}

/// Start of the fixed window containing `now`.
fn window_start(now: i64, window_seconds: i64) -> i64 {
    now.saturating_sub(now.rem_euclid(window_seconds))
}

/// Salted rate-limit store.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    path: PathBuf,
    salt: Vec<u8>,
}

impl RateLimiter {
    /// Open the rate-limit database.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory or database cannot be created.
    pub fn open(path: &Path, salt: Vec<u8>) -> Result<Self> {
        if salt.len() < 32 {
            bail!("the rate-limit salt must contain at least 32 bytes");
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_private_directory(parent)?;
        }
        let limiter = Self {
            path: path.to_path_buf(),
            salt,
        };
        let connection = limiter.connect()?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS limits (\
                     key TEXT NOT NULL,\
                     window_start INTEGER NOT NULL,\
                     count INTEGER NOT NULL,\
                     PRIMARY KEY (key, window_start)\
                 );\
                 CREATE INDEX IF NOT EXISTS limits_window ON limits(window_start);",
            )
            .context("cannot initialize the rate-limit database")?;
        Ok(limiter)
    }

    fn connect(&self) -> Result<Connection> {
        let connection = Connection::open(&self.path)
            .with_context(|| format!("cannot open {}", self.path.display()))?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .context("cannot configure the rate-limit timeout")?;
        connection
            .execute_batch("PRAGMA journal_mode = WAL;")
            .context("cannot configure the rate-limit database")?;
        Ok(connection)
    }

    /// Hash an address for storage.
    #[must_use]
    pub fn hash_ip(&self, tag: &str, address: IpAddr) -> String {
        let mut hasher = Sha256::new();
        hasher.update(&self.salt);
        hasher.update(tag.as_bytes());
        hasher.update([0]);
        match address.to_canonical() {
            IpAddr::V4(address) => hasher.update(address.octets()),
            IpAddr::V6(address) => hasher.update(address.octets()),
        }
        hex::encode(hasher.finalize())
    }

    /// Hash the /24 (IPv4) or /64 (IPv6) network containing `address`.
    #[must_use]
    pub fn hash_subnet(&self, tag: &str, address: IpAddr) -> String {
        self.hash_ip(tag, subnet(address))
    }

    /// Count one event against every key, or none of them.
    ///
    /// Returns `false` when any key is already at its limit. A rejected
    /// attempt changes no counter: a caller that has exhausted its own per-IP
    /// allowance must not be able to spend the shared subnet or global budget
    /// on other callers' behalf, and rejected requests must not add rows.
    /// Windows are fixed, so retrying cannot evade a limit that is reached.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be updated.
    pub fn allow(&self, keys: &[LimitKey], now: i64) -> Result<bool> {
        let mut connection = self.connect()?;
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("cannot begin a rate-limit transaction")?;
        transaction
            .execute(
                "DELETE FROM limits WHERE window_start < ?1",
                params![now.saturating_sub(RETENTION_S)],
            )
            .context("cannot expire rate-limit rows")?;
        let mut windows = Vec::with_capacity(keys.len());
        let mut allowed = true;
        for key in keys {
            if !is_enforceable(key) {
                bail!("rate-limit key is invalid");
            }
            let window_start = window_start(now, key.window_seconds);
            let count: i64 = transaction
                .query_row(
                    "SELECT count FROM limits WHERE key = ?1 AND window_start = ?2",
                    params![key.name, window_start],
                    |row| row.get(0),
                )
                .optional()
                .context("cannot read the rate-limit counter")?
                .unwrap_or(0);
            if count >= key.limit {
                allowed = false;
            }
            windows.push(window_start);
        }
        if allowed {
            for (key, window_start) in keys.iter().zip(windows) {
                transaction
                    .execute(
                        "INSERT INTO limits (key, window_start, count) VALUES (?1, ?2, 1) \
                         ON CONFLICT(key, window_start) DO UPDATE SET count = count + 1",
                        params![key.name, window_start],
                    )
                    .context("cannot update the rate-limit counter")?;
            }
        }
        transaction
            .commit()
            .context("cannot commit the rate-limit transaction")?;
        Ok(allowed)
    }
}

/// Mask an address to a /24 or /64 network.
///
/// An IPv4-mapped IPv6 address, as written by a dual-stack proxy, counts as
/// IPv4; masked to a /64 every IPv4 client would share one network.
#[must_use]
pub fn subnet(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            let octets = address.octets();
            IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], 0))
        }
        IpAddr::V6(address) => {
            let mut octets = address.octets();
            for byte in &mut octets[8..] {
                *byte = 0;
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn limiter() -> (tempfile::TempDir, RateLimiter) {
        let directory = tempfile::tempdir().unwrap();
        let limiter =
            RateLimiter::open(&directory.path().join("limits.db"), vec![9_u8; 32]).unwrap();
        (directory, limiter)
    }

    #[test]
    fn the_limit_rejects_after_the_configured_number_of_events() {
        let (_directory, limiter) = limiter();
        let key = LimitKey {
            name: "test".to_owned(),
            limit: 2,
            window_seconds: 3600,
        };
        assert!(limiter.allow(std::slice::from_ref(&key), 100).unwrap());
        assert!(limiter.allow(std::slice::from_ref(&key), 101).unwrap());
        assert!(!limiter.allow(&[key], 102).unwrap());
    }

    fn key(name: &str, limit: i64) -> LimitKey {
        LimitKey {
            name: name.to_owned(),
            limit,
            window_seconds: 3600,
        }
    }

    #[test]
    fn a_caller_over_its_own_limit_cannot_spend_the_shared_global_budget() {
        let (_directory, limiter) = limiter();
        let attacker = [key("ip:attacker", 2), key("global", 5)];
        for now in 0..50 {
            let _ = limiter.allow(&attacker, now).unwrap();
        }
        // The attacker used its 2 slots; 3 of the 5 global slots must remain
        // for everyone else no matter how many rejected retries it sent.
        let victim = [key("ip:victim", 10), key("global", 5)];
        assert!(limiter.allow(&victim, 60).unwrap());
        assert!(limiter.allow(&victim, 61).unwrap());
        assert!(limiter.allow(&victim, 62).unwrap());
        assert!(!limiter.allow(&victim, 63).unwrap());
    }

    #[test]
    fn a_rejected_attempt_adds_no_rows_for_its_other_keys() {
        let (_directory, limiter) = limiter();
        assert!(limiter.allow(&[key("global", 1)], 0).unwrap());
        for index in 0..20 {
            let keys = [key(&format!("ip:{index}"), 5), key("global", 1)];
            assert!(!limiter.allow(&keys, 1).unwrap());
        }
        let rows: i64 = limiter
            .connect()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM limits", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }

    #[test]
    fn an_invalid_key_is_an_error_not_an_allowance() {
        let (_directory, limiter) = limiter();
        assert!(limiter.allow(&[key("zero", 0)], 0).is_err());
        let mut negative_window = key("window", 1);
        negative_window.window_seconds = 0;
        assert!(limiter.allow(&[negative_window], 0).is_err());
    }

    #[test]
    fn a_short_salt_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        assert!(RateLimiter::open(&directory.path().join("limits.db"), vec![1_u8; 31]).is_err());
    }

    #[test]
    fn different_windows_do_not_share_counters() {
        let (_directory, limiter) = limiter();
        let key = LimitKey {
            name: "test".to_owned(),
            limit: 1,
            window_seconds: 60,
        };
        assert!(limiter.allow(std::slice::from_ref(&key), 100).unwrap());
        assert!(!limiter.allow(std::slice::from_ref(&key), 101).unwrap());
        assert!(limiter.allow(&[key], 160).unwrap());
    }

    #[test]
    fn ip_hashes_hide_the_address_and_group_a_subnet() {
        let (_directory, limiter) = limiter();
        let first: IpAddr = "192.0.2.10".parse().unwrap();
        let second: IpAddr = "192.0.2.11".parse().unwrap();
        let hash = limiter.hash_ip("ip", first);
        assert_eq!(hash.len(), 64);
        assert!(!hash.contains("192.0.2.10"));
        assert_eq!(
            limiter.hash_subnet("net", first),
            limiter.hash_subnet("net", second)
        );
        assert_ne!(limiter.hash_ip("ip", first), limiter.hash_ip("ip", second));
    }

    fn assert_refused<T: std::fmt::Debug>(result: Result<T>, reason: &str) {
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains(reason), "{reason}: {error}");
    }

    fn rows(limiter: &RateLimiter) -> i64 {
        limiter
            .connect()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM limits", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn a_limit_or_window_that_cannot_be_enforced_is_refused_without_counting_anything() {
        let (_directory, limiter) = limiter();
        for (limit, window_seconds) in [
            (0, 60),
            (-1, 60),
            (i64::MIN, 60),
            (1, 0),
            (1, -1),
            (1, i64::MIN),
            // Counters of a longer window are deleted before it ends, which
            // would silently reset the limit.
            (1, RETENTION_S + 1),
            (1, i64::MAX),
        ] {
            let invalid = LimitKey {
                name: "bad".to_owned(),
                limit,
                window_seconds,
            };
            assert!(!is_enforceable(&invalid));
            assert_refused(
                limiter.allow(&[key("good", 5), invalid], 100),
                "rate-limit key is invalid",
            );
        }
        assert_eq!(rows(&limiter), 0);
        for (limit, window_seconds) in [(1, 1), (i64::MAX, RETENTION_S)] {
            assert!(is_enforceable(&LimitKey {
                name: String::new(),
                limit,
                window_seconds,
            }));
        }
    }

    #[test]
    fn a_limit_holds_until_the_last_second_of_the_longest_window() {
        let (_directory, limiter) = limiter();
        let key = LimitKey {
            name: "long".to_owned(),
            limit: 1,
            window_seconds: RETENTION_S,
        };
        assert!(limiter.allow(std::slice::from_ref(&key), 0).unwrap());
        assert!(
            !limiter
                .allow(std::slice::from_ref(&key), RETENTION_S - 1)
                .unwrap()
        );
        assert!(limiter.allow(&[key], RETENTION_S).unwrap());
    }

    #[test]
    fn negative_and_extreme_clock_values_never_overflow() {
        assert_eq!(window_start(119, 60), 60);
        assert_eq!(window_start(120, 60), 120);
        assert_eq!(window_start(-1, 60), -60);
        assert_eq!(window_start(i64::MIN, 60), i64::MIN);
        assert!(window_start(i64::MAX, 60) > i64::MAX - 60);
        for now in [i64::MIN, -1, i64::MAX] {
            let (_directory, limiter) = limiter();
            assert!(limiter.allow(&[key("k", 1)], now).unwrap(), "{now}");
            assert!(!limiter.allow(&[key("k", 1)], now).unwrap(), "{now}");
        }
    }

    #[test]
    fn an_empty_salt_is_refused_with_the_required_length() {
        let directory = tempfile::tempdir().unwrap();
        for length in [0, 31] {
            assert_refused(
                RateLimiter::open(&directory.path().join("limits.db"), vec![1; length]),
                "at least 32 bytes",
            );
        }
    }

    #[test]
    fn a_database_that_is_a_directory_corrupt_or_under_a_file_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let salt = vec![9_u8; 32];
        let folder = directory.path().join("folder.db");
        std::fs::create_dir(&folder).unwrap();
        assert_refused(RateLimiter::open(&folder, salt.clone()), "cannot open");
        let garbage = directory.path().join("garbage.db");
        std::fs::write(&garbage, "not a database ".repeat(100)).unwrap();
        assert_refused(RateLimiter::open(&garbage, salt.clone()), "not a database");
        assert_refused(
            RateLimiter::open(&garbage.join("limits.db"), salt),
            "must be a directory",
        );
    }

    #[test]
    fn a_damaged_counter_table_is_an_error_not_an_allowance() {
        let (_directory, limiter) = limiter();
        assert!(limiter.allow(&[key("k", 5)], 0).unwrap());
        let connection = limiter.connect().unwrap();
        connection
            .execute_batch("UPDATE limits SET count = 'many';")
            .unwrap();
        assert_refused(
            limiter.allow(&[key("k", 5)], 1),
            "cannot read the rate-limit counter",
        );
        connection.execute_batch("DROP TABLE limits;").unwrap();
        assert_refused(
            limiter.allow(&[key("k", 5)], 2),
            "cannot expire rate-limit rows",
        );
    }

    #[test]
    fn an_ipv4_address_written_as_ipv6_is_limited_like_the_ipv4_address() {
        let (_directory, limiter) = limiter();
        let plain: IpAddr = "192.0.2.10".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        let elsewhere: IpAddr = "::ffff:198.51.100.1".parse().unwrap();
        assert_eq!(subnet(mapped), "192.0.2.0".parse::<IpAddr>().unwrap());
        assert_eq!(limiter.hash_ip("ip", mapped), limiter.hash_ip("ip", plain));
        // Masked to a /64, every IPv4 client would share one subnet budget.
        assert_ne!(
            limiter.hash_subnet("net", mapped),
            limiter.hash_subnet("net", elsewhere)
        );
    }

    #[test]
    fn subnets_stop_at_the_documented_prefix_and_tags_separate_hashes() {
        let (_directory, limiter) = limiter();
        for (address, network) in [
            ("192.0.2.255", "192.0.2.0"),
            ("192.0.3.0", "192.0.3.0"),
            ("2001:db8:1:2:ffff::1", "2001:db8:1:2::"),
            ("2001:db8:1:3::", "2001:db8:1:3::"),
        ] {
            let address: IpAddr = address.parse().unwrap();
            assert_eq!(subnet(address), network.parse::<IpAddr>().unwrap());
            assert_ne!(
                limiter.hash_ip("register", address),
                limiter.hash_ip("renew", address)
            );
        }
    }
}

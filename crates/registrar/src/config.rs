//! Configuration for the signer and public web service.
//!
//! Both configurations fail closed: unknown fields, non-loopback web binds,
//! weak challenge settings, and missing CA material are rejected.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::challenge::MAX_DIFFICULTY;

/// Signer configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerConfig {
    /// SQLite database path.
    pub database: PathBuf,
    /// CA directory containing `ca.pem` and `ca-key.pem`.
    pub ca_dir: PathBuf,
    /// Unix socket the signer listens on.
    pub socket: PathBuf,
    /// OpenSSL binary used to verify imported certificates.
    #[serde(default = "default_openssl")]
    pub openssl: String,
    /// Issued certificate lifetime.
    #[serde(default = "default_certificate_days")]
    pub certificate_days: u32,
    /// Renewal window in days; clients renew when this many remain.
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: i64,
    /// Minimum days between explicit renewals outside the renewal window.
    #[serde(default = "default_min_renew_interval_days")]
    pub min_renew_interval_days: i64,
    /// Hard cap on new accounts per 24 hours.
    #[serde(default = "default_global_daily_accounts")]
    pub global_daily_accounts: i64,
    /// Proof-of-work difficulty in leading zero bits.
    #[serde(default = "default_pow_difficulty")]
    pub pow_difficulty: u8,
    /// Challenge lifetime in seconds.
    #[serde(default = "default_challenge_ttl_seconds")]
    pub challenge_ttl_seconds: i64,
    /// Minimum delay between challenge creation and registration.
    #[serde(default = "default_min_challenge_age_seconds")]
    pub min_challenge_age_seconds: i64,
    /// Optional file that receives `sha256:<hex>` lines for revoked certificates.
    #[serde(default)]
    pub revocation_file: Option<PathBuf>,
    /// Let `import-account` make a revoked account active again.
    #[serde(default)]
    pub allow_revoked_import: bool,
}

fn default_openssl() -> String {
    "openssl".to_owned()
}

fn default_certificate_days() -> u32 {
    30
}

fn default_renew_before_days() -> i64 {
    10
}

fn default_min_renew_interval_days() -> i64 {
    7
}

fn default_global_daily_accounts() -> i64 {
    200
}

fn default_pow_difficulty() -> u8 {
    18
}

fn default_challenge_ttl_seconds() -> i64 {
    600
}

fn default_min_challenge_age_seconds() -> i64 {
    2
}

impl SignerConfig {
    /// Load and validate the signer configuration.
    ///
    /// # Errors
    ///
    /// Returns an error for unreadable, malformed, or unsafe settings.
    pub fn load(path: &Path) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct File {
            signer: SignerConfig,
        }
        let text = read_config(path)?;
        let file: File = toml::from_str(&text)
            .with_context(|| format!("cannot parse the signer configuration {}", path.display()))?;
        file.signer.validate()?;
        Ok(file.signer)
    }

    /// Validate security-relevant settings and CA material.
    ///
    /// # Errors
    ///
    /// Returns an error when a value is out of range or the CA is unusable.
    pub fn validate(&self) -> Result<()> {
        self.validate_settings()?;
        validate_ca_material(&self.ca_dir)
    }

    /// The part of [`Self::validate`] that touches no file.
    fn validate_settings(&self) -> Result<()> {
        if !(1..=365).contains(&self.certificate_days) {
            bail!("certificate_days must be between 1 and 365");
        }
        let days = i64::from(self.certificate_days);
        if !(1..days).contains(&self.renew_before_days) {
            bail!("renew_before_days must be between 1 and certificate_days - 1");
        }
        if !(0..=30).contains(&self.min_renew_interval_days) {
            bail!("min_renew_interval_days must be between 0 and 30");
        }
        if !(1..=10_000).contains(&self.global_daily_accounts) {
            bail!("global_daily_accounts must be between 1 and 10000");
        }
        if self.pow_difficulty == 0 || self.pow_difficulty > MAX_DIFFICULTY {
            bail!("pow_difficulty must be between 1 and {MAX_DIFFICULTY}");
        }
        if !(30..=3600).contains(&self.challenge_ttl_seconds) {
            bail!("challenge_ttl_seconds must be between 30 and 3600");
        }
        if !(0..=10).contains(&self.min_challenge_age_seconds) {
            bail!("min_challenge_age_seconds must be between 0 and 10");
        }
        let tool = &self.openssl;
        if tool.is_empty() || tool.len() > 1024 || tool.chars().any(char::is_control) {
            bail!("tool path is invalid");
        }
        Ok(())
    }
}

/// Whether a file mode grants any access beyond its owner.
#[cfg(unix)]
fn is_shared(mode: u32) -> bool {
    mode & 0o077 != 0
}

fn validate_ca_material(ca_dir: &Path) -> Result<()> {
    for file in ["ca.pem", "ca-key.pem"] {
        let path = ca_dir.join(file);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("cannot inspect {}", path.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            bail!("{} must be a regular file, not a symlink", path.display());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key = ca_dir.join("ca-key.pem");
        let mode = fs::metadata(&key)
            .with_context(|| format!("cannot inspect {}", key.display()))?
            .permissions()
            .mode()
            & 0o777;
        if is_shared(mode) {
            bail!(
                "{} is accessible by other users (mode {mode:o}); run: chmod 600 {}",
                key.display(),
                key.display()
            );
        }
    }
    Ok(())
}

/// Public web service configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// Loopback bind address, normally behind a TLS terminator.
    pub bind: String,
    /// Signer Unix socket.
    pub signer_socket: PathBuf,
    /// Rate-limit database path.
    pub database: PathBuf,
    /// Directory containing the built UI and WASM package.
    #[serde(default)]
    pub static_dir: Option<PathBuf>,
    /// File containing at least 32 bytes of random rate-limit salt.
    pub rate_limit_salt: PathBuf,
    /// Trust `X-Forwarded-For` from the loopback TLS terminator.
    #[serde(default)]
    pub trust_forwarded_for: bool,
    /// Public terms version shown by the UI.
    pub terms_version: String,
    /// IRC server address shown in the installation instructions.
    #[serde(default = "default_irc_server")]
    pub irc_server: String,
    /// Whether public registration is open.
    #[serde(default = "default_true")]
    pub registration_enabled: bool,
    /// Maximum accepted JSON body.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
}

fn default_true() -> bool {
    true
}

fn default_irc_server() -> String {
    "irc.mosiac.software:6697".to_owned()
}

fn default_max_body_bytes() -> usize {
    32_768
}

impl WebConfig {
    /// Load and validate the web service configuration.
    ///
    /// # Errors
    ///
    /// Returns an error for unreadable, malformed, or unsafe settings.
    pub fn load(path: &Path) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct File {
            web: WebConfig,
        }
        let text = read_config(path)?;
        let file: File = toml::from_str(&text)
            .with_context(|| format!("cannot parse the web configuration {}", path.display()))?;
        file.web.validate()?;
        Ok(file.web)
    }

    /// Validate security-relevant settings.
    ///
    /// # Errors
    ///
    /// Returns an error when the bind is not loopback, the salt is weak, or a
    /// limit is out of range.
    pub fn validate(&self) -> Result<()> {
        self.validate_settings()?;
        if let Some(directory) = &self.static_dir
            && !directory.is_dir()
        {
            bail!("static_dir {} is not a directory", directory.display());
        }
        read_salt(&self.rate_limit_salt)?;
        Ok(())
    }

    /// The part of [`Self::validate`] that touches no file.
    fn validate_settings(&self) -> Result<()> {
        let address: SocketAddr = self
            .bind
            .parse()
            .context("bind must be a numeric IP address and port")?;
        if !address.ip().is_loopback() {
            bail!("web bind must be loopback; terminate TLS in front of the service");
        }
        if !(1_024..=65_536).contains(&self.max_body_bytes) {
            bail!("max_body_bytes must be between 1024 and 65536");
        }
        if self.terms_version.is_empty()
            || self.terms_version.len() > 64
            || self.terms_version.chars().any(char::is_control)
        {
            bail!("terms_version is invalid");
        }
        if self.irc_server.is_empty()
            || self.irc_server.len() > 255
            || self
                .irc_server
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("irc_server is invalid");
        }
        Ok(())
    }

    /// Load the rate-limit salt bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when the salt file is missing, unsafe, or too short.
    pub fn salt(&self) -> Result<Vec<u8>> {
        read_salt(&self.rate_limit_salt)
    }
}

fn read_salt(path: &Path) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("cannot read the rate-limit salt {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("the rate-limit salt must be a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if is_shared(metadata.permissions().mode()) {
            bail!(
                "the rate-limit salt {} is accessible by other users; run: chmod 600 {}",
                path.display(),
                path.display()
            );
        }
    }
    let bytes = fs::read(path)
        .with_context(|| format!("cannot read the rate-limit salt {}", path.display()))?;
    if bytes.len() < 32 || bytes.len() > 4096 {
        bail!("the rate-limit salt has an invalid size");
    }
    Ok(bytes)
}

fn read_config(path: &Path) -> Result<String> {
    let metadata = fs::metadata(path)
        .with_context(|| format!("cannot read the configuration {}", path.display()))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 65_536 {
        bail!("configuration {} has an invalid size", path.display());
    }
    fs::read_to_string(path)
        .with_context(|| format!("cannot read the configuration {}", path.display()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn web(salt: &Path) -> WebConfig {
        WebConfig {
            bind: "127.0.0.1:8080".to_owned(),
            signer_socket: PathBuf::from("/run/lattice/signer.sock"),
            database: PathBuf::from("/tmp/web.db"),
            static_dir: None,
            rate_limit_salt: salt.to_path_buf(),
            trust_forwarded_for: true,
            terms_version: "2026-12-07".to_owned(),
            irc_server: "irc.example.com:6697".to_owned(),
            registration_enabled: true,
            max_body_bytes: 32_768,
        }
    }

    fn salt_file(directory: &Path) -> PathBuf {
        let path = directory.join("salt");
        fs::write(&path, [7_u8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    #[test]
    fn a_public_web_bind_is_refused_because_the_service_has_no_tls_terminator() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = web(&salt_file(directory.path()));
        config.bind = "0.0.0.0:8080".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn a_world_readable_rate_limit_salt_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = salt_file(directory.path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        assert!(web(&path).validate().is_err());
    }

    #[test]
    fn a_valid_loopback_configuration_is_accepted() {
        let directory = tempfile::tempdir().unwrap();
        web(&salt_file(directory.path())).validate().unwrap();
    }

    fn signer(directory: &Path) -> SignerConfig {
        let ca_dir = directory.join("ca");
        fs::create_dir_all(&ca_dir).unwrap();
        fs::write(ca_dir.join("ca.pem"), "ca").unwrap();
        fs::write(ca_dir.join("ca-key.pem"), "key").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(ca_dir.join("ca-key.pem"), fs::Permissions::from_mode(0o600))
                .unwrap();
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
            pow_difficulty: 18,
            challenge_ttl_seconds: 600,
            min_challenge_age_seconds: 2,
            allow_revoked_import: false,
            revocation_file: None,
        }
    }

    #[test]
    fn signer_settings_outside_the_safe_ranges_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        signer(directory.path()).validate().unwrap();
        let mutations: &[fn(&mut SignerConfig)] = &[
            |config| config.certificate_days = 0,
            |config| config.renew_before_days = 0,
            |config| config.renew_before_days = 30,
            |config| config.min_renew_interval_days = 31,
            |config| config.global_daily_accounts = 0,
            |config| config.pow_difficulty = 0,
            |config| config.pow_difficulty = 29,
            |config| config.challenge_ttl_seconds = 1,
            |config| config.min_challenge_age_seconds = 11,
            |config| config.openssl = String::new(),
            |config| config.openssl = "bad\ntool".to_owned(),
        ];
        for mutate in mutations {
            let mut config = signer(directory.path());
            mutate(&mut config);
            assert!(config.validate().is_err());
        }
    }

    #[test]
    fn a_missing_or_unsafe_ca_key_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let config = signer(directory.path());
        fs::remove_file(config.ca_dir.join("ca-key.pem")).unwrap();
        assert!(config.validate().is_err());

        let config = signer(directory.path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                config.ca_dir.join("ca-key.pem"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
        assert!(config.validate().is_err());

        let mut config = signer(directory.path());
        #[cfg(unix)]
        {
            let real = config.ca_dir.join("ca-key.pem");
            let link = config.ca_dir.join("ca-key-link.pem");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            config.ca_dir = directory.path().join("ca");
            fs::remove_file(config.ca_dir.join("ca-key.pem")).unwrap();
            std::os::unix::fs::symlink(&real, config.ca_dir.join("ca-key.pem")).unwrap();
        }
        assert!(config.validate().is_err());
    }

    #[test]
    fn a_short_salt_or_missing_static_directory_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("short-salt");
        fs::write(&path, [1_u8; 8]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(web(&path).validate().is_err());

        let mut config = web(&salt_file(directory.path()));
        config.static_dir = Some(directory.path().join("missing"));
        assert!(config.validate().is_err());
        config.static_dir = None;
        config.bind = "localhost:8080".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn malformed_configuration_files_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bad.toml");
        fs::write(&path, "[signer]\nunknown = true\n").unwrap();
        assert!(SignerConfig::load(&path).is_err());
        fs::write(&path, "[web]\nunknown = true\n").unwrap();
        assert!(WebConfig::load(&path).is_err());
        fs::write(&path, vec![b'x'; 70_000]).unwrap();
        assert!(WebConfig::load(&path).is_err());
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn assert_refused<T: std::fmt::Debug>(result: Result<T>, reason: &str, case: &str) {
        let error = format!("{:#}", result.expect_err(case));
        assert!(error.contains(reason), "{case}: {error}");
    }

    #[test]
    fn each_signer_setting_is_accepted_at_its_bounds_and_refused_just_outside() {
        type Set = fn(&mut SignerConfig, i64);
        let directory = tempfile::tempdir().unwrap();
        let cases: &[(&str, Set, &[i64], &[i64])] = &[
            (
                "certificate_days must",
                |config, value| {
                    config.certificate_days = u32::try_from(value).unwrap();
                    config.renew_before_days = 1;
                },
                &[2, 365],
                &[0, 366, u32::MAX as i64],
            ),
            (
                "renew_before_days must",
                |config, value| config.renew_before_days = value,
                &[1, 29],
                &[i64::MIN, -1, 0, 30, i64::MAX],
            ),
            (
                "min_renew_interval_days must",
                |config, value| config.min_renew_interval_days = value,
                &[0, 30],
                &[i64::MIN, -1, 31, i64::MAX],
            ),
            (
                "global_daily_accounts must",
                |config, value| config.global_daily_accounts = value,
                &[1, 10_000],
                &[i64::MIN, -1, 0, 10_001, i64::MAX],
            ),
            (
                "pow_difficulty must",
                |config, value| config.pow_difficulty = u8::try_from(value).unwrap(),
                &[1, 28],
                &[0, 29, 255],
            ),
            (
                "challenge_ttl_seconds must",
                |config, value| config.challenge_ttl_seconds = value,
                &[30, 3600],
                &[i64::MIN, 0, 29, 3601, i64::MAX],
            ),
            (
                "min_challenge_age_seconds must",
                |config, value| config.min_challenge_age_seconds = value,
                &[0, 10],
                &[i64::MIN, -1, 11, i64::MAX],
            ),
        ];
        for (reason, set, good, bad) in cases {
            for value in *good {
                let mut config = signer(directory.path());
                set(&mut config, *value);
                assert!(config.validate_settings().is_ok(), "{reason} {value}");
            }
            for value in *bad {
                let mut config = signer(directory.path());
                set(&mut config, *value);
                assert_refused(config.validate_settings(), reason, &value.to_string());
            }
        }
    }

    #[test]
    fn a_tool_path_that_is_empty_overlong_or_has_control_characters_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = signer(directory.path());
        for tool in [
            String::new(),
            "a".repeat(1025),
            "openssl\0".to_owned(),
            "openssl\r".to_owned(),
            "openssl\u{85}".to_owned(),
        ] {
            config.openssl = tool.clone();
            assert_refused(config.validate_settings(), "tool path is invalid", &tool);
        }
        config.openssl = "a".repeat(1024);
        config.validate_settings().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn any_permission_beyond_the_owner_makes_a_secret_shared() {
        for bit in [0o1, 0o2, 0o4, 0o10, 0o20, 0o40] {
            assert!(is_shared(0o600 | bit), "{bit:o}");
        }
        for mode in [0o400, 0o600, 0o700, 0o100_600] {
            assert!(!is_shared(mode), "{mode:o}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn ca_material_that_is_missing_linked_shared_or_not_a_file_is_refused_by_name() {
        for name in ["ca.pem", "ca-key.pem"] {
            let directory = tempfile::tempdir().unwrap();
            let ca_dir = signer(directory.path()).ca_dir;
            validate_ca_material(&ca_dir).unwrap();
            let path = ca_dir.join(name);
            let moved = directory.path().join("moved");
            fs::rename(&path, &moved).unwrap();
            let inspect = format!("cannot inspect {}", path.display());
            assert_refused(validate_ca_material(&ca_dir), &inspect, "missing");
            std::os::unix::fs::symlink(&moved, &path).unwrap();
            let regular = format!("{} must be a regular file", path.display());
            assert_refused(validate_ca_material(&ca_dir), &regular, "a symlink");
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
            assert_refused(validate_ca_material(&ca_dir), &regular, "a directory");
        }
        let directory = tempfile::tempdir().unwrap();
        let ca_dir = signer(directory.path()).ca_dir;
        set_mode(&ca_dir.join("ca-key.pem"), 0o640);
        assert_refused(
            validate_ca_material(&ca_dir),
            "accessible by other users (mode 640)",
            "a shared key",
        );
    }

    #[test]
    fn each_malformed_web_setting_is_refused_with_its_reason() {
        type Set = fn(&mut WebConfig);
        let numeric = "numeric IP address and port";
        let loopback = "must be loopback";
        let body = "max_body_bytes must";
        let terms = "terms_version is invalid";
        let server = "irc_server is invalid";
        let cases: &[(&str, Set)] = &[
            (numeric, |config| config.bind = String::new()),
            (numeric, |config| config.bind = "127.0.0.1".to_owned()),
            (numeric, |config| config.bind = "127.0.0.1:65536".to_owned()),
            (numeric, |config| config.bind = "127.0.0.1:-1".to_owned()),
            (numeric, |config| config.bind = "::1:8080".to_owned()),
            (numeric, |config| config.bind = "127.0.0.1:80\n".to_owned()),
            (numeric, |config| config.bind = "localhost:80".to_owned()),
            (loopback, |config| config.bind = "0.0.0.0:8080".to_owned()),
            (loopback, |config| config.bind = "[::]:8080".to_owned()),
            (loopback, |config| config.bind = "192.0.2.1:80".to_owned()),
            (body, |config| config.max_body_bytes = 0),
            (body, |config| config.max_body_bytes = 1_023),
            (body, |config| config.max_body_bytes = 65_537),
            (body, |config| config.max_body_bytes = usize::MAX),
            (terms, |config| config.terms_version = String::new()),
            (terms, |config| config.terms_version = "a".repeat(65)),
            (terms, |config| config.terms_version = "1\n".to_owned()),
            (terms, |config| config.terms_version = "1\0".to_owned()),
            (server, |config| config.irc_server = String::new()),
            (server, |config| config.irc_server = "a".repeat(256)),
            (server, |config| config.irc_server = "a b:1".to_owned()),
            (server, |config| config.irc_server = "a\r\n".to_owned()),
            (server, |config| config.irc_server = "a\0".to_owned()),
            (server, |config| config.irc_server = "a\u{a0}".to_owned()),
        ];
        for (index, (reason, set)) in cases.iter().enumerate() {
            let mut config = web(Path::new("unused"));
            set(&mut config);
            assert_refused(config.validate_settings(), reason, &format!("case {index}"));
        }
        for size in [1_024, 65_536] {
            let mut config = web(Path::new("unused"));
            config.bind = "[::1]:0".to_owned();
            config.max_body_bytes = size;
            config.terms_version = "a".repeat(64);
            config.irc_server = "a".repeat(255);
            config.validate_settings().unwrap();
        }
    }

    #[test]
    fn a_static_directory_that_is_a_file_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let salt = salt_file(directory.path());
        let mut config = web(&salt);
        config.static_dir = Some(salt);
        assert_refused(config.validate(), "is not a directory", "a file");
        config.static_dir = Some(directory.path().to_path_buf());
        config.validate().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_salt_that_is_missing_linked_shared_or_missized_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("salt");
        let regular = "must be a regular file";
        assert_refused(
            web(&path).salt(),
            "cannot read the rate-limit salt",
            "missing",
        );
        assert_refused(web(directory.path()).salt(), regular, "a directory");
        for (length, accepted) in [
            (0, false),
            (31, false),
            (32, true),
            (4096, true),
            (4097, false),
        ] {
            fs::write(&path, vec![1_u8; length]).unwrap();
            set_mode(&path, 0o600);
            let salt = web(&path).salt();
            if accepted {
                assert_eq!(salt.unwrap().len(), length);
            } else {
                assert_refused(salt, "invalid size", &length.to_string());
            }
        }
        fs::write(&path, [1_u8; 32]).unwrap();
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_refused(web(&link).salt(), regular, "a symlink");
        set_mode(&path, 0o604);
        assert_refused(web(&path).salt(), "accessible by other users", "shared");
        set_mode(&path, 0o000);
        // Root reads any file, so the refusal is only visible to other users.
        if fs::File::open(&path).is_err() {
            assert_refused(web(&path).salt(), "cannot read", "unreadable");
        }
    }

    #[test]
    fn a_configuration_file_that_is_missing_missized_or_not_text_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        let read = "cannot read the configuration";
        let size = "has an invalid size";
        assert_refused(read_config(&path), read, "missing");
        assert_refused(read_config(directory.path()), size, "a directory");
        fs::write(&path, "").unwrap();
        assert_refused(read_config(&path), size, "empty");
        fs::write(&path, "#".repeat(65_537)).unwrap();
        assert_refused(read_config(&path), size, "one byte too large");
        fs::write(&path, [b'#', 0xff]).unwrap();
        assert_refused(read_config(&path), read, "not UTF-8");
        fs::write(&path, "#".repeat(65_536)).unwrap();
        assert_eq!(read_config(&path).unwrap().len(), 65_536);
    }

    fn signer_toml(directory: &Path) -> String {
        let config = signer(directory);
        format!(
            "[signer]\ndatabase = {:?}\nca_dir = {:?}\nsocket = {:?}\n",
            config.database, config.ca_dir, config.socket
        )
    }

    fn web_toml(directory: &Path) -> String {
        format!(
            "[web]\nbind = \"127.0.0.1:8080\"\nsigner_socket = \"s\"\ndatabase = \"d\"\n\
             rate_limit_salt = {:?}\nterms_version = \"1\"\n",
            salt_file(directory)
        )
    }

    /// Every broken variant of `valid` must be refused by `load`.
    fn assert_load_refuses<T: std::fmt::Debug>(
        load: fn(&Path) -> Result<T>,
        valid: &str,
        cases: &[(String, &str)],
    ) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        fs::write(&path, valid).unwrap();
        load(&path).unwrap();
        for (text, reason) in cases {
            fs::write(&path, text).unwrap();
            assert_refused(load(&path), reason, text);
        }
    }

    #[test]
    fn a_signer_file_with_wrong_syntax_fields_types_or_values_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let valid = signer_toml(directory.path());
        assert_load_refuses(
            SignerConfig::load,
            &valid,
            &[
                ("[signer".to_owned(), "cannot parse the signer"),
                ("# nothing".to_owned(), "missing field `signer`"),
                ("[signer]".to_owned(), "missing field `database`"),
                (format!("{valid}x = 1\n"), "unknown field `x`"),
                (format!("{valid}[web]\n"), "unknown field `web`"),
                (format!("{valid}socket = \"b\"\n"), "duplicate key"),
                (
                    format!("{valid}certificate_days = \"30\"\n"),
                    "invalid type",
                ),
                (format!("{valid}certificate_days = -1\n"), "invalid value"),
                (format!("{valid}pow_difficulty = 256\n"), "invalid value"),
                (
                    format!("{valid}challenge_ttl_seconds = 9223372036854775808\n"),
                    "cannot parse the signer",
                ),
                (
                    format!("{valid}certificate_days = 0\n"),
                    "between 1 and 365",
                ),
            ],
        );
    }

    #[test]
    fn a_web_file_with_wrong_syntax_fields_types_or_values_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let valid = web_toml(directory.path());
        assert_load_refuses(
            WebConfig::load,
            &valid,
            &[
                ("web = 1".to_owned(), "invalid type"),
                ("[web]".to_owned(), "missing field `bind`"),
                (format!("{valid}x = 1\n"), "unknown field `x`"),
                (format!("{valid}[signer]\n"), "unknown field `signer`"),
                (format!("{valid}max_body_bytes = -1\n"), "invalid value"),
                (
                    format!("{valid}registration_enabled = \"no\"\n"),
                    "invalid type",
                ),
                (
                    format!("{valid}max_body_bytes = 1\n"),
                    "max_body_bytes must",
                ),
            ],
        );
    }

    #[test]
    fn importing_revoked_accounts_is_off_unless_a_boolean_turns_it_on() {
        let example = include_str!("../../../signer.example.toml");
        let parse = |line: &str| {
            let text = example.replace("allow_revoked_import = false", line);
            let table: toml::Table = toml::from_str(&text).unwrap();
            table["signer"].clone().try_into::<SignerConfig>()
        };
        assert!(
            !parse("allow_revoked_import = false")
                .unwrap()
                .allow_revoked_import
        );
        assert!(!parse("").unwrap().allow_revoked_import);
        assert!(
            parse("allow_revoked_import = true")
                .unwrap()
                .allow_revoked_import
        );
        for bad in ["\"true\"", "1", "[]"] {
            assert!(
                parse(&format!("allow_revoked_import = {bad}")).is_err(),
                "{bad}"
            );
        }
    }
}

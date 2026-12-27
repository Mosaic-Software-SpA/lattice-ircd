//! Configuration loading and validation for `lattice-client`.
//!
//! Configuration is deliberately strict: unknown fields, plaintext registrar
//! URLs, and non-loopback bridge listeners are rejected at load time.

use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Ten days remaining is the default point at which a certificate is renewed.
pub const DEFAULT_RENEW_BEFORE_DAYS: i64 = 10;
/// Check for renewal every six hours by default.
pub const DEFAULT_CHECK_INTERVAL_HOURS: u64 = 6;
/// Bound the number of simultaneously forwarded local connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;
/// The bridge listener must stay on loopback.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:6667";

/// On-disk client configuration.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// Account name embedded in the certificate common name.
    pub account: String,
    /// IRC server as `host:port`.
    pub server: String,
    /// HTTPS base URL of the registration service.
    pub registrar: String,
    /// Loopback listener for local IRC clients.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Client certificate path, relative to the configuration directory.
    pub certificate: String,
    /// Private key path, relative to the configuration directory.
    pub private_key: String,
    /// CA certificate path, relative to the configuration directory.
    pub ca: String,
    /// Renew when this many days or fewer remain.
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: i64,
    /// How often the renewal loop checks, in hours.
    #[serde(default = "default_check_interval_hours")]
    pub check_interval_hours: u64,
    /// Maximum concurrently forwarded local connections.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// OpenSSL binary used only to sign renewals for legacy expanded keys.
    #[serde(default = "default_openssl")]
    pub openssl: String,
    /// Password a local IRC client must send as `PASS` before the bridge
    /// connects it. Loopback is reachable by every process on the machine, so
    /// without this any local user can use the account's certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_password: Option<String>,
}

/// Shortest accepted bridge password.
pub const MIN_LOCAL_PASSWORD_LENGTH: usize = 16;

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClientConfig")
            .field("account", &self.account)
            .field("server", &self.server)
            .field("registrar", &self.registrar)
            .field("listen", &self.listen)
            .field("certificate", &self.certificate)
            .field("private_key", &self.private_key)
            .field("ca", &self.ca)
            .field("renew_before_days", &self.renew_before_days)
            .field("check_interval_hours", &self.check_interval_hours)
            .field("max_connections", &self.max_connections)
            .field("openssl", &self.openssl)
            // Never printed: debug output ends up in logs.
            .field(
                "local_password",
                &self.local_password.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

fn default_listen() -> String {
    DEFAULT_LISTEN.to_owned()
}

fn default_renew_before_days() -> i64 {
    DEFAULT_RENEW_BEFORE_DAYS
}

fn default_check_interval_hours() -> u64 {
    DEFAULT_CHECK_INTERVAL_HOURS
}

fn default_max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}

fn default_openssl() -> String {
    "openssl".to_owned()
}

/// A parsed `host:port` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAddress {
    /// Hostname or IP literal.
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl ServerAddress {
    /// Parse `host`, `host:port`, or `[v6]:port`.
    ///
    /// # Errors
    ///
    /// Returns an error for empty hosts, invalid ports, whitespace, or control
    /// characters.
    pub fn parse(value: &str) -> Result<Self> {
        if value.is_empty() || value.len() > 255 {
            bail!("server must contain between 1 and 255 characters");
        }
        if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
            bail!("server must not contain whitespace or control characters");
        }
        let (host, port) = if let Some(rest) = value.strip_prefix('[') {
            let (host, tail) = rest
                .split_once(']')
                .context("an IPv6 server must look like [address]:port")?;
            let port = tail
                .strip_prefix(':')
                .context("an IPv6 server must include :port")?;
            (host, port)
        } else if let Some((host, port)) = value.rsplit_once(':') {
            if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
                (host, port)
            } else {
                bail!("server port is not a number");
            }
        } else {
            (value, "6697")
        };
        if host.is_empty() {
            bail!("server host must not be empty");
        }
        let port: u16 = port.parse().context("server port is not a number")?;
        if port == 0 {
            bail!("server port must not be zero");
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    /// Render the address for display and logging.
    #[must_use]
    pub fn display(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Validate an account name with the same grammar as `ircd-cert`.
///
/// # Errors
///
/// Returns an error for empty, overlong, or unsafe names.
pub fn validate_account(account: &str) -> Result<()> {
    if account.is_empty() || account.len() > 64 {
        bail!("account must contain between 1 and 64 characters");
    }
    if !account
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        bail!("account may only contain ASCII letters, digits, '.', '-', and '_'");
    }
    if account.starts_with('.') || account.starts_with('-') {
        bail!("account must not start with '.' or '-'");
    }
    Ok(())
}

impl ClientConfig {
    /// Load and validate a configuration file.
    ///
    /// The file uses a `[client]` table, matching the example file and the
    /// output of `lattice-client import`.
    ///
    /// # Errors
    ///
    /// Returns an error when the file is missing, too large, malformed, or
    /// contains a value that violates the client's security policy.
    pub fn load(path: &Path) -> Result<Self> {
        let metadata = fs::metadata(path)
            .with_context(|| format!("cannot read the configuration {}", path.display()))?;
        if !metadata.is_file() {
            bail!("configuration {} is not a regular file", path.display());
        }
        if metadata.len() == 0 || metadata.len() > 65_536 {
            bail!("configuration {} has an invalid size", path.display());
        }
        let text = fs::read_to_string(path)
            .with_context(|| format!("cannot read the configuration {}", path.display()))?;
        let file: ClientFile = toml::from_str(&text)
            .with_context(|| format!("cannot parse the configuration {}", path.display()))?;
        file.client.validate()?;
        Ok(file.client)
    }

    /// Validate every security-relevant field.
    ///
    /// # Errors
    ///
    /// Returns an error for a bad account, server, registrar URL, listener,
    /// renewal window, or connection bound.
    pub fn validate(&self) -> Result<()> {
        validate_account(&self.account)?;
        validate_server(&self.server)?;
        validate_registrar(&self.registrar)?;
        validate_listen(&self.listen)?;
        for (label, value) in [
            ("certificate", &self.certificate),
            ("private_key", &self.private_key),
            ("ca", &self.ca),
        ] {
            if value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
                bail!("{label} path is invalid");
            }
        }
        if !(1..=29).contains(&self.renew_before_days) {
            bail!("renew_before_days must be between 1 and 29");
        }
        if !(1..=168).contains(&self.check_interval_hours) {
            bail!("check_interval_hours must be between 1 and 168");
        }
        if !(1..=1024).contains(&self.max_connections) {
            bail!("max_connections must be between 1 and 1024");
        }
        if let Some(password) = &self.local_password {
            validate_local_password(password)?;
        }
        Ok(())
    }

    /// Resolve a configured path against the configuration directory.
    #[must_use]
    pub fn resolve(&self, config_dir: &Path, value: &str) -> PathBuf {
        let path = Path::new(value);
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            config_dir.join(path)
        }
    }

    /// Certificate path.
    #[must_use]
    pub fn certificate_path(&self, config_dir: &Path) -> PathBuf {
        self.resolve(config_dir, &self.certificate)
    }

    /// Private key path.
    #[must_use]
    pub fn private_key_path(&self, config_dir: &Path) -> PathBuf {
        self.resolve(config_dir, &self.private_key)
    }

    /// CA certificate path.
    #[must_use]
    pub fn ca_path(&self, config_dir: &Path) -> PathBuf {
        self.resolve(config_dir, &self.ca)
    }

    /// Parsed server address.
    ///
    /// # Errors
    ///
    /// Returns an error when the server value is malformed.
    pub fn server_address(&self) -> Result<ServerAddress> {
        ServerAddress::parse(&self.server)
    }

    /// Parsed listener address.
    ///
    /// # Errors
    ///
    /// Returns an error when the listener is malformed or not loopback.
    pub fn listen_address(&self) -> Result<SocketAddr> {
        validate_listen(&self.listen)?;
        self.listen
            .parse()
            .context("the listener address is malformed")
    }

    /// Registrar base URL without a trailing slash.
    #[must_use]
    pub fn registrar_base(&self) -> &str {
        self.registrar.trim_end_matches('/')
    }
}

fn validate_server(server: &str) -> Result<()> {
    let address = ServerAddress::parse(server)?;
    // The host is also the TLS server name the certificate is checked
    // against, so it must be one before anything is written or dialled.
    crate::bridge::validate_server_name(&address.host)
}

fn validate_registrar(registrar: &str) -> Result<()> {
    if registrar.len() < 9 || registrar.len() > 512 {
        bail!("registrar must be an HTTPS URL");
    }
    if registrar
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("registrar must not contain whitespace or control characters");
    }
    let Some(rest) = registrar.strip_prefix("https://") else {
        bail!("registrar must use https://; refusing a plaintext registration channel");
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        bail!("registrar URL must name a host without embedded credentials");
    }
    Ok(())
}

fn validate_local_password(password: &str) -> Result<()> {
    if !(MIN_LOCAL_PASSWORD_LENGTH..=128).contains(&password.len()) {
        bail!("local_password must contain between {MIN_LOCAL_PASSWORD_LENGTH} and 128 characters");
    }
    // It travels as a single IRC parameter, so it cannot contain a space or
    // start with a colon.
    if password.starts_with(':') || !password.chars().all(|c| c.is_ascii_graphic()) {
        bail!(
            "local_password may only contain printable ASCII without spaces and must not start with ':'"
        );
    }
    Ok(())
}

fn validate_listen(listen: &str) -> Result<()> {
    let address: SocketAddr = listen
        .parse()
        .context("the listener must be a numeric IP address and port")?;
    let ip: IpAddr = address.ip();
    if !ip.is_loopback() {
        bail!("the bridge listener must be loopback-only; refusing {listen}");
    }
    Ok(())
}

/// Return the default configuration path.
///
/// `LATTICE_CLIENT_CONFIG` overrides the platform default.
///
/// # Errors
///
/// Returns an error when no home or configuration directory is available.
pub fn default_config_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("LATTICE_CLIENT_CONFIG") {
        return Ok(PathBuf::from(path));
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
        .context("cannot determine a configuration directory; set LATTICE_CLIENT_CONFIG")?;
    Ok(base.join("lattice-ircd/client/client.toml"))
}

/// Return the directory that contains a configuration file.
///
/// # Errors
///
/// Returns an error when the path has no parent directory.
pub fn config_directory(path: &Path) -> Result<PathBuf> {
    path.parent()
        .map(Path::to_path_buf)
        .filter(|parent| !parent.as_os_str().is_empty())
        .context("the configuration path must include a directory")
}

/// Serialize and write a configuration file atomically.
///
/// # Errors
///
/// Returns an error when the directory cannot be created or the file cannot be
/// written.
pub fn write_config(path: &Path, config: &ClientConfig) -> Result<()> {
    let directory = config_directory(path)?;
    crate::cert::create_private_directory(&directory)?;
    let file = ClientFile {
        client: config.clone(),
    };
    let text = toml::to_string_pretty(&file).context("cannot serialize the configuration")?;
    crate::cert::write_atomic(path, text.as_bytes(), 0o644)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ClientFile {
    client: ClientConfig,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn valid() -> ClientConfig {
        ClientConfig {
            account: "alice".to_owned(),
            server: "irc.example.com:6697".to_owned(),
            registrar: "https://register.example.com".to_owned(),
            listen: DEFAULT_LISTEN.to_owned(),
            certificate: "alice.pem".to_owned(),
            private_key: "alice-key.pem".to_owned(),
            ca: "ca.pem".to_owned(),
            renew_before_days: DEFAULT_RENEW_BEFORE_DAYS,
            check_interval_hours: DEFAULT_CHECK_INTERVAL_HOURS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            openssl: default_openssl(),
            local_password: None,
        }
    }

    #[test]
    fn a_plaintext_registrar_url_is_refused_because_renewal_carries_a_signature() {
        let mut config = valid();
        config.registrar = "http://register.example.com".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn a_bridge_listener_that_is_not_loopback_is_refused() {
        let mut config = valid();
        config.listen = "0.0.0.0:6667".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn unknown_configuration_fields_are_rejected_instead_of_ignored() {
        let text = "account = \"alice\"\nserver = \"irc.example.com:6697\"\nregistrar = \"https://register.example.com\"\ncertificate = \"a.pem\"\nprivate_key = \"a-key.pem\"\nca = \"ca.pem\"\nallow_plaintext = true\n";
        assert!(toml::from_str::<ClientConfig>(text).is_err());
    }

    #[test]
    fn server_addresses_default_to_the_ircs_port_and_support_ipv6_literals() {
        let plain = ServerAddress::parse("irc.example.com").unwrap();
        assert_eq!(plain.port, 6697);
        let v6 = ServerAddress::parse("[2001:db8::1]:7000").unwrap();
        assert_eq!(v6.host, "2001:db8::1");
        assert_eq!(v6.port, 7000);
    }

    #[test]
    fn a_local_password_is_optional_but_must_be_strong_and_a_single_irc_parameter() {
        let mut config = valid();
        assert!(config.validate().is_ok());
        config.local_password = Some("correct-horse-battery".to_owned());
        assert!(config.validate().is_ok());
        for weak in [
            "short",
            "",
            "has a space in the middle",
            ":starts-with-a-colon-x",
            "control\u{7}character-here",
            "non-ascii-pässword-here",
        ] {
            config.local_password = Some(weak.to_owned());
            assert!(config.validate().is_err(), "{weak:?} was accepted");
        }
        config.local_password = Some("x".repeat(129));
        assert!(config.validate().is_err());
    }

    #[test]
    fn the_local_password_never_appears_in_debug_output() {
        let mut config = valid();
        config.local_password = Some("correct-horse-battery".to_owned());
        let debug = format!("{config:?}");
        assert!(!debug.contains("correct-horse-battery"), "{debug}");
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn an_unset_local_password_is_omitted_from_the_written_configuration() {
        let text = toml::to_string(&ClientFile { client: valid() }).unwrap();
        assert!(!text.contains("local_password"));
    }

    #[test]
    fn a_server_host_that_is_not_a_dns_name_or_ip_literal_is_refused() {
        let mut config = valid();
        for server in [
            "irc_bad!host:6697",
            "-leading.example:6697",
            "a..b:6697",
            "[::1:6697",
        ] {
            config.server = server.to_owned();
            assert!(config.validate().is_err(), "{server} was accepted");
        }
        for server in [
            "irc.example.com",
            "127.0.0.1:6697",
            "[::1]:6697",
            "localhost:1",
        ] {
            config.server = server.to_owned();
            assert!(config.validate().is_ok(), "{server} was refused");
        }
    }

    #[test]
    fn validation_accepts_the_documented_default_configuration() {
        valid().validate().unwrap();
    }

    #[test]
    fn unsafe_or_malformed_fields_are_rejected_individually() {
        let mutations: &[fn(&mut ClientConfig)] = &[
            |config: &mut ClientConfig| config.account = "../alice".to_owned(),
            |config: &mut ClientConfig| config.server = "host name:6697".to_owned(),
            |config: &mut ClientConfig| config.server = "host:notaport".to_owned(),
            |config: &mut ClientConfig| config.registrar = "https:///api".to_owned(),
            |config: &mut ClientConfig| config.registrar = "https://user@host".to_owned(),
            |config: &mut ClientConfig| config.listen = "localhost:6667".to_owned(),
            |config: &mut ClientConfig| config.listen = "0.0.0.0:6667".to_owned(),
            |config: &mut ClientConfig| config.certificate = String::new(),
            |config: &mut ClientConfig| config.private_key = "bad\nkey".to_owned(),
            |config: &mut ClientConfig| config.renew_before_days = 0,
            |config: &mut ClientConfig| config.renew_before_days = 30,
            |config: &mut ClientConfig| config.check_interval_hours = 0,
            |config: &mut ClientConfig| config.check_interval_hours = 169,
            |config: &mut ClientConfig| config.max_connections = 0,
            |config: &mut ClientConfig| config.max_connections = 1025,
        ];
        for mutate in mutations {
            let mut config = valid();
            mutate(&mut config);
            assert!(config.validate().is_err(), "accepted {config:?}");
        }
    }

    #[test]
    fn the_configuration_round_trips_through_toml_and_can_be_loaded_from_disk() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("client/client.toml");
        write_config(&path, &valid()).unwrap();
        let loaded = ClientConfig::load(&path).unwrap();
        assert_eq!(loaded.account, "alice");
        assert_eq!(
            loaded
                .resolve(directory.path(), "alice.pem")
                .file_name()
                .unwrap(),
            "alice.pem"
        );
        assert!(config_directory(&path).unwrap().ends_with("client"));
    }

    #[test]
    fn configuration_files_with_unsafe_sizes_or_missing_paths_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("empty.toml");
        fs::write(&path, "").unwrap();
        assert!(ClientConfig::load(&path).is_err());
        fs::write(&path, vec![b'a'; 70_000]).unwrap();
        assert!(ClientConfig::load(&path).is_err());
        assert!(ClientConfig::load(&directory.path().join("missing.toml")).is_err());
        assert!(config_directory(Path::new("client.toml")).is_err());
    }

    #[test]
    fn ipv6_servers_require_brackets_and_a_port() {
        assert!(ServerAddress::parse("[::1]").is_err());
        assert!(ServerAddress::parse("[::1]:6697").is_ok());
        assert!(ServerAddress::parse("irc.example.com:0").is_err());
    }
}

//! Server configuration and validation.
//!
//! Unknown keys are rejected (`deny_unknown_fields`) so a typo cannot silently
//! weaken the security posture. Validation fails closed: a TLS listener
//! without a client CA, a plaintext listener without the explicit insecure
//! opt-in, or an operator hash that is not valid Argon2id all refuse to load.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{auth, limit};

/// Top-level server configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Identity and descriptive fields.
    pub server: ServerConfig,
    /// Protocol limits.
    pub limits: Limits,
    /// Connection access control.
    pub access: AccessConfig,
    /// TLS policy.
    pub tls: TlsPolicy,
    /// Flood control.
    pub flood: FloodConfig,
    /// Listening sockets (`[[listen]]`).
    #[serde(rename = "listen")]
    pub listeners: Vec<ListenerConfig>,
    /// Operator accounts (`[[operator]]`).
    #[serde(rename = "operator")]
    pub operators: Vec<OperatorConfig>,
    /// Administrative contact details.
    pub admin: AdminConfig,
}

/// Identity fields from the `[server]` table.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Server name; must contain a dot and be at most 63 octets.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// IRC network name.
    pub network: String,
    /// Path to the message-of-the-day file.
    pub motd_file: Option<PathBuf>,
    /// Optional Argon2id hash required in PASS during registration.
    pub password_hash: Option<String>,
    /// Allow the operator DIE command. Off by default.
    pub allow_die: bool,
    /// Allow the operator RESTART command. Off by default.
    pub allow_restart: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: "irc.local".to_owned(),
            description: "ircd".to_owned(),
            network: "ircd".to_owned(),
            motd_file: None,
            password_hash: None,
            allow_die: false,
            allow_restart: false,
        }
    }
}

/// Protocol limits from `[limits]`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Maximum nickname length.
    pub nick_length: usize,
    /// Maximum channels one user may join.
    pub channels_per_user: usize,
    /// Maximum ban/exception/invite masks per channel.
    pub masks_per_channel: usize,
    /// Maximum targets in one PRIVMSG or NOTICE.
    pub targets_per_message: usize,
    /// Per-connection send queue cap in bytes.
    pub sendq_bytes: usize,
    /// PING interval in seconds.
    pub ping_interval_s: u64,
    /// PING timeout in seconds.
    pub ping_timeout_s: u64,
    /// Registration timeout in seconds.
    pub registration_timeout_s: u64,
    /// Nickname-delay in seconds after KILL.
    pub nick_delay_s: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            nick_length: limit::DEFAULT_NICK_LENGTH,
            channels_per_user: 10,
            masks_per_channel: 50,
            targets_per_message: 4,
            sendq_bytes: 1024 * 1024,
            ping_interval_s: 120,
            ping_timeout_s: 240,
            registration_timeout_s: 60,
            nick_delay_s: 60,
        }
    }
}

/// Connection access rules from `[access]`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessConfig {
    /// Host masks allowed to connect; `*` allows everyone not denied.
    pub allow: Vec<String>,
    /// Host masks denied before registration.
    pub deny: Vec<String>,
    /// Maximum simultaneous connections from one peer address.
    pub max_connections_per_ip: usize,
}

impl Default for AccessConfig {
    fn default() -> Self {
        Self {
            allow: vec!["*".to_owned()],
            deny: Vec::new(),
            max_connections_per_ip: 5,
        }
    }
}

/// TLS policy from `[tls]`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsPolicy {
    /// Permit a plaintext listener. Off by default; loopback testing only.
    pub allow_insecure_plaintext: bool,
    /// Require a client certificate. Must remain true in this build.
    pub require_client_cert: bool,
    /// TLS handshake deadline in seconds.
    pub handshake_timeout_s: u64,
    /// SHA-256 certificate fingerprints that must be refused.
    pub revoked_fingerprints: Vec<String>,
    /// Optional file containing one fingerprint per line.
    pub revocation_file: Option<PathBuf>,
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self {
            allow_insecure_plaintext: false,
            require_client_cert: true,
            handshake_timeout_s: 10,
            revoked_fingerprints: Vec::new(),
            revocation_file: None,
        }
    }
}

/// Flood control from `[flood]`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct FloodConfig {
    /// Enable the per-connection token bucket.
    pub enabled: bool,
    /// Exempt operators from flood control.
    pub exempt_operators: bool,
    /// Sustained messages per second.
    pub rate_per_second: f64,
    /// Burst capacity in messages.
    pub burst: f64,
}

impl Default for FloodConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            exempt_operators: true,
            rate_per_second: 0.5,
            burst: 5.0,
        }
    }
}

/// One `[[listen]]` entry.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ListenerConfig {
    /// Bind address.
    pub host: String,
    /// Bind port.
    pub port: u16,
    /// Whether this listener speaks TLS.
    pub tls: bool,
    /// Server certificate chain (PEM).
    pub cert_file: Option<PathBuf>,
    /// Server private key (PEM, PKCS#8).
    pub key_file: Option<PathBuf>,
    /// CA bundle used to verify client certificates (PEM).
    pub client_ca_file: Option<PathBuf>,
}

/// One `[[operator]]` entry.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OperatorConfig {
    /// Operator login name.
    pub name: String,
    /// Host mask required for OPER, matched against `user@host`.
    pub host_mask: String,
    /// Argon2id password hash.
    pub password_hash: String,
}

/// Administrative contact details from `[admin]`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminConfig {
    /// Location of the server.
    pub location: String,
    /// Organisation responsible for the server.
    pub organisation: String,
    /// Contact email address.
    pub email: String,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            location: String::new(),
            organisation: String::new(),
            email: "admin@localhost".to_owned(),
        }
    }
}

/// Configuration validation failures.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    /// The server name is empty.
    #[error("server name must not be empty")]
    EmptyServerName,
    /// The server name has no dot, which clients depend on.
    #[error("server name must contain a dot")]
    ServerNameWithoutDot,
    /// The server name is too long.
    #[error("server name must be at most 63 octets")]
    ServerNameTooLong,
    /// The server name contains an unsafe character.
    #[error("server name contains an invalid character")]
    InvalidServerName,
    /// A TLS listener is missing certificate material.
    #[error("TLS listener requires cert_file, key_file, and client_ca_file")]
    MissingTlsMaterial,
    /// A plaintext listener was configured without the insecure opt-in.
    #[error("plaintext listener requires [tls] allow_insecure_plaintext = true")]
    PlaintextNotAllowed,
    /// Client certificates were disabled.
    #[error("client certificates are mandatory in this build")]
    ClientCertificatesRequired,
    /// A limit is outside its accepted range.
    #[error("invalid limit: {0}")]
    InvalidLimit(&'static str),
    /// An operator password hash is not valid Argon2id.
    #[error("operator password hash is not valid Argon2id")]
    InvalidOperatorHash,
    /// A revocation fingerprint is malformed.
    #[error("invalid revocation fingerprint")]
    InvalidFingerprint,
    /// The administrative email is missing or malformed.
    #[error("admin email must contain '@'")]
    InvalidAdminEmail,
    /// A listener has an empty host or a zero port.
    #[error("listener host must not be empty and the port must be non-zero")]
    InvalidListener,
    /// The flood control parameters are unusable.
    #[error("flood rate must be a finite positive number and burst a finite number of at least 1")]
    InvalidFlood,
    /// No host is allowed to connect.
    #[error("[access] allow must not be empty; use [\"*\"] to admit every host not denied")]
    EmptyAllowList,
}

impl Config {
    /// Validate the configuration, failing closed on unsafe combinations.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] describing the first invariant that fails.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_server_name(&self.server.name)?;

        if !self.tls.require_client_cert {
            return Err(ConfigError::ClientCertificatesRequired);
        }
        if self.tls.handshake_timeout_s == 0 {
            return Err(ConfigError::InvalidLimit("handshake_timeout_s"));
        }
        for fingerprint in &self.tls.revoked_fingerprints {
            parse_fingerprint(fingerprint)?;
        }

        if self.limits.nick_length == 0 || self.limits.nick_length > 32 {
            return Err(ConfigError::InvalidLimit("nick_length"));
        }
        if self.limits.channels_per_user == 0 {
            return Err(ConfigError::InvalidLimit("channels_per_user"));
        }
        if self.limits.masks_per_channel == 0 {
            return Err(ConfigError::InvalidLimit("masks_per_channel"));
        }
        if self.limits.targets_per_message == 0 || self.limits.targets_per_message > 15 {
            return Err(ConfigError::InvalidLimit("targets_per_message"));
        }
        if self.limits.sendq_bytes < 4096 {
            return Err(ConfigError::InvalidLimit("sendq_bytes"));
        }
        if self.limits.ping_interval_s == 0
            || self.limits.ping_timeout_s <= self.limits.ping_interval_s
        {
            return Err(ConfigError::InvalidLimit("ping_timeout_s"));
        }
        if self.limits.registration_timeout_s == 0 {
            return Err(ConfigError::InvalidLimit("registration_timeout_s"));
        }
        if self.access.max_connections_per_ip == 0 {
            return Err(ConfigError::InvalidLimit("max_connections_per_ip"));
        }
        // NaN compares false with everything, so test for the accepted range
        // instead of the rejected one.
        let rate = self.flood.rate_per_second;
        let burst = self.flood.burst;
        if !(rate.is_finite() && burst.is_finite() && rate > 0.0 && burst >= 1.0) {
            return Err(ConfigError::InvalidFlood);
        }
        if self.access.allow.is_empty() {
            return Err(ConfigError::EmptyAllowList);
        }

        for listener in &self.listeners {
            if listener.host.is_empty() || listener.port == 0 {
                return Err(ConfigError::InvalidListener);
            }
            if listener.tls {
                if listener.cert_file.is_none()
                    || listener.key_file.is_none()
                    || listener.client_ca_file.is_none()
                {
                    return Err(ConfigError::MissingTlsMaterial);
                }
            } else if !self.tls.allow_insecure_plaintext {
                return Err(ConfigError::PlaintextNotAllowed);
            }
        }

        for operator in &self.operators {
            if operator.name.is_empty()
                || operator.host_mask.is_empty()
                || !auth::is_valid_hash(&operator.password_hash)
            {
                return Err(ConfigError::InvalidOperatorHash);
            }
        }
        if let Some(hash) = &self.server.password_hash
            && !auth::is_valid_hash(hash)
        {
            return Err(ConfigError::InvalidOperatorHash);
        }
        if !self.admin.email.contains('@') {
            return Err(ConfigError::InvalidAdminEmail);
        }

        Ok(())
    }
}

fn validate_server_name(name: &str) -> Result<(), ConfigError> {
    if name.is_empty() {
        return Err(ConfigError::EmptyServerName);
    }
    if name.len() > limit::MAX_SERVER_NAME {
        return Err(ConfigError::ServerNameTooLong);
    }
    if !name.contains('.') {
        return Err(ConfigError::ServerNameWithoutDot);
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(ConfigError::InvalidServerName);
    }
    Ok(())
}

/// Parse a certificate fingerprint in `sha256:<hex>` or bare-hex form.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidFingerprint`] unless the value is 64
/// hexadecimal characters after the optional `sha256:` prefix.
pub fn parse_fingerprint(value: &str) -> Result<[u8; 32], ConfigError> {
    let hex = value.strip_prefix("sha256:").unwrap_or(value);
    if hex.len() != 64 {
        return Err(ConfigError::InvalidFingerprint);
    }
    let mut output = [0_u8; 32];
    for (index, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        output[index] = (high << 4) | low;
    }
    Ok(output)
}

fn hex_value(byte: u8) -> Result<u8, ConfigError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ConfigError::InvalidFingerprint),
    }
}

//! Human-readable acceptance tests for configuration validation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ircd_core::config::{Config, parse_fingerprint};

#[test]
fn defaults_match_the_design_document() {
    let config = Config::default();
    assert_eq!(config.limits.nick_length, 9);
    assert_eq!(config.limits.channels_per_user, 10);
    assert_eq!(config.limits.masks_per_channel, 50);
    assert_eq!(config.limits.targets_per_message, 4);
    assert_eq!(config.limits.sendq_bytes, 1024 * 1024);
    assert_eq!(config.limits.ping_interval_s, 120);
    assert_eq!(config.limits.ping_timeout_s, 240);
    assert_eq!(config.limits.registration_timeout_s, 60);
    assert!(!config.tls.allow_insecure_plaintext);
    assert!(config.flood.enabled);
}

#[test]
fn a_complete_toml_configuration_parses_and_validates() {
    let toml = r#"
[server]
name = "irc.example.org"
description = "Example IRC server"
network = "ExampleNet"
motd_file = "/etc/ircd/motd"

[[listen]]
host = "0.0.0.0"
port = 6697
tls = true
cert_file = "/etc/ircd/server.pem"
key_file = "/etc/ircd/server-key.pem"
client_ca_file = "/etc/ircd/client-ca.pem"

[limits]
nick_length = 16
channels_per_user = 20

[access]
allow = ["*"]
deny = ["*.bad.example"]
max_connections_per_ip = 3

[tls]
allow_insecure_plaintext = false
handshake_timeout_s = 5
revoked_fingerprints = ["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]

[flood]
enabled = true
exempt_operators = true

[[operator]]
name = "admin"
host_mask = "*@192.0.2.*"

[admin]
location = "Test Lab"
organisation = "Example Org"
email = "admin@example.org"
"#;
    let mut config: Config = toml::from_str(toml).unwrap();
    config.operators[0].password_hash = ircd_core::auth::hash_password("hunter2").unwrap();
    config.validate().unwrap();
    assert_eq!(config.server.name, "irc.example.org");
    assert_eq!(config.listeners.len(), 1);
    assert_eq!(config.operators.len(), 1);
}

#[test]
fn tls_listener_requires_certificate_key_and_client_ca() {
    let mut config = Config::default();
    config.listeners.push(ircd_core::config::ListenerConfig {
        host: "127.0.0.1".to_owned(),
        port: 6697,
        tls: true,
        cert_file: None,
        key_file: None,
        client_ca_file: None,
    });
    assert!(config.validate().is_err());
}

#[test]
fn plaintext_listener_requires_explicit_insecure_opt_in() {
    let mut config = Config::default();
    config.listeners.push(ircd_core::config::ListenerConfig {
        host: "127.0.0.1".to_owned(),
        port: 6667,
        tls: false,
        cert_file: None,
        key_file: None,
        client_ca_file: None,
    });
    assert!(config.validate().is_err());
    config.tls.allow_insecure_plaintext = true;
    config.validate().unwrap();
}

#[test]
fn server_name_requires_a_dot_and_at_most_63_characters() {
    let mut config = Config::default();
    config.server.name = "localhost".to_owned();
    assert!(config.validate().is_err());
    config.server.name = "irc.example.org".to_owned();
    config.validate().unwrap();
    config.server.name = format!("{}.example.org", "a".repeat(60));
    assert!(config.validate().is_err());
}

#[test]
fn operator_password_hashes_must_be_valid_argon2() {
    let mut config = Config::default();
    config.operators.push(ircd_core::config::OperatorConfig {
        name: "admin".to_owned(),
        host_mask: "*@127.0.0.1".to_owned(),
        password_hash: "not-a-hash".to_owned(),
    });
    assert!(config.validate().is_err());
}

#[test]
fn revoked_fingerprints_accept_the_sha256_prefix_and_reject_bad_hex() {
    let fingerprint = parse_fingerprint(
        "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )
    .unwrap();
    assert_eq!(fingerprint, [0xAA; 32]);
    assert!(parse_fingerprint("sha256:xyz").is_err());
    assert!(parse_fingerprint("deadbeef").is_err());
}

#[test]
fn flood_parameters_must_be_finite_positive_numbers() {
    for (rate, burst) in [
        (f64::NAN, 5.0),
        (2.0, f64::NAN),
        (f64::INFINITY, 5.0),
        (2.0, f64::INFINITY),
        (0.0, 5.0),
        (-1.0, 5.0),
        (2.0, 0.5),
    ] {
        let mut config = Config::default();
        config.flood.rate_per_second = rate;
        config.flood.burst = burst;
        assert!(
            config.validate().is_err(),
            "rate {rate} with burst {burst} was accepted"
        );
    }
    let mut config = Config::default();
    config.flood.rate_per_second = 0.5;
    config.flood.burst = 1.0;
    config.validate().unwrap();
}

#[test]
fn toml_nan_and_infinity_are_refused_for_flood_control() {
    for value in ["nan", "inf", "-inf"] {
        let toml = format!("[flood]\nrate_per_second = {value}\n");
        assert!(parse_and_validate(&toml).is_err(), "{value} was accepted");
    }
}

#[test]
fn an_empty_allow_list_is_refused_instead_of_admitting_everyone() {
    let mut config = Config::default();
    config.access.allow.clear();
    assert!(config.validate().is_err());
    assert!(parse_and_validate("[access]\nallow = []\n").is_err());
    // Leaving the key out keeps the documented default of "*".
    let config = parse_and_validate("[access]\nmax_connections_per_ip = 3\n").unwrap();
    assert_eq!(config.access.allow, vec!["*".to_owned()]);
}

/// Parse a fragment on top of the defaults and validate it, as loading does.
fn parse_and_validate(fragment: &str) -> Result<Config, String> {
    let config: Config = toml::from_str(fragment).map_err(|error| error.to_string())?;
    config.validate().map_err(|error| error.to_string())?;
    Ok(config)
}

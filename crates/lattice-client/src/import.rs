//! Import a browser-issued credential bundle into the client configuration.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result, bail};

use crate::cert::{
    CertificateInfo, certificate_matches, create_private_directory, days_remaining_at,
    inspect_certificate, load_signing_material, renewal_due, verify_issued_by, write_atomic,
};
use crate::config::{ClientConfig, config_directory, validate_account, write_config};

/// Inputs for `lattice-client import`.
#[derive(Debug, Clone)]
pub struct ImportRequest {
    /// Account name.
    pub account: String,
    /// IRC server as `host:port`.
    pub server: String,
    /// HTTPS registration service.
    pub registrar: String,
    /// Source certificate.
    pub certificate: PathBuf,
    /// Source private key.
    pub private_key: PathBuf,
    /// Source CA certificate.
    pub ca: PathBuf,
    /// Configuration file to create.
    pub config_path: PathBuf,
    /// Replace existing files.
    pub force: bool,
}

/// Paths written by a successful import.
#[derive(Debug, Clone)]
pub struct ImportOutcome {
    /// Configuration file.
    pub config_path: PathBuf,
    /// Installed certificate.
    pub certificate: PathBuf,
    /// Installed private key.
    pub private_key: PathBuf,
    /// Installed CA certificate.
    pub ca: PathBuf,
}

/// Validate and install a credential bundle.
///
/// # Errors
///
/// Returns an error when the account, server, or registrar is invalid, the
/// certificate does not match the key or was not signed by the CA, the existing
/// `local_password` cannot be kept, or any destination cannot be written.
pub fn import(request: &ImportRequest) -> Result<ImportOutcome> {
    // Everything the user typed is checked before the first file is written,
    // so a typo cannot leave a credential installed without a configuration.
    let mut config = imported_config(&request.account, &request.server, &request.registrar)?;
    let config_dir = config_directory(&request.config_path)?;
    create_private_directory(&config_dir)?;

    let info = inspect_certificate(&request.certificate)?;
    let material = load_signing_material(&request.private_key, "openssl")?;
    certificate_matches(&info, &request.account, &material)?;
    let ca_info = inspect_certificate(&request.ca)?;
    if ca_info.common_name.is_empty() {
        bail!("the CA certificate has no common name");
    }
    verify_issued_by(&info, &ca_info).context("the certificate is not signed by the given CA")?;

    let certificate_path = config_dir.join(&config.certificate);
    let key_path = config_dir.join(&config.private_key);
    let ca_path = config_dir.join(&config.ca);
    for path in [&certificate_path, &key_path, &ca_path, &request.config_path] {
        if fs::symlink_metadata(path).is_ok() && !request.force {
            bail!(
                "refusing to overwrite {}; pass --force to replace the credential",
                path.display()
            );
        }
    }

    // Losing the password would silently open the bridge to every local user.
    if fs::symlink_metadata(&request.config_path).is_ok() {
        config.local_password = fs::read(&request.config_path)
            .map_err(anyhow::Error::from)
            .and_then(|contents| existing_local_password(&contents))
            .with_context(|| {
                format!(
                    "cannot keep local_password from {}; correct or remove that file",
                    request.config_path.display()
                )
            })?;
        config.validate()?;
    }

    let certificate_pem = fs::read(&request.certificate)
        .with_context(|| format!("cannot read {}", request.certificate.display()))?;
    let key_pem = fs::read(&request.private_key)
        .with_context(|| format!("cannot read {}", request.private_key.display()))?;
    let ca_pem =
        fs::read(&request.ca).with_context(|| format!("cannot read {}", request.ca.display()))?;

    write_atomic(&certificate_path, &certificate_pem, 0o644)?;
    write_atomic(&key_path, &key_pem, 0o600)?;
    write_atomic(&ca_path, &ca_pem, 0o644)?;

    write_config(&request.config_path, &config)?;

    Ok(ImportOutcome {
        config_path: request.config_path.clone(),
        certificate: certificate_path,
        private_key: key_path,
        ca: ca_path,
    })
}

/// The `local_password` in an existing configuration file, whose other
/// settings may be outdated.
fn existing_local_password(contents: &[u8]) -> Result<Option<String>> {
    // The parser's own message would quote the file, password included.
    let table: toml::Table = std::str::from_utf8(contents)
        .ok()
        .and_then(|text| toml::from_str(text).ok())
        .context("the file is not valid TOML")?;
    match table
        .get("client")
        .and_then(|client| client.get("local_password"))
    {
        None => Ok(None),
        Some(toml::Value::String(password)) => Ok(Some(password.clone())),
        Some(_) => bail!("local_password is not a string"),
    }
}

/// The validated configuration an import writes for an account.
fn imported_config(account: &str, server: &str, registrar: &str) -> Result<ClientConfig> {
    const CA_FILE: &str = "ca.pem";

    validate_account(account)?;
    let certificate = format!("{account}.pem");
    if certificate.eq_ignore_ascii_case(CA_FILE) {
        bail!("account {account} cannot be imported: its certificate would replace {CA_FILE}");
    }
    let config = ClientConfig {
        account: account.to_owned(),
        server: server.to_owned(),
        registrar: registrar.to_owned(),
        listen: crate::config::DEFAULT_LISTEN.to_owned(),
        certificate,
        private_key: format!("{account}-key.pem"),
        ca: CA_FILE.to_owned(),
        renew_before_days: crate::config::DEFAULT_RENEW_BEFORE_DAYS,
        check_interval_hours: crate::config::DEFAULT_CHECK_INTERVAL_HOURS,
        max_connections: crate::config::DEFAULT_MAX_CONNECTIONS,
        openssl: "openssl".to_owned(),
        local_password: None,
    };
    config.validate()?;
    Ok(config)
}

/// Build the user-facing next steps after an import.
#[must_use]
pub fn instructions(outcome: &ImportOutcome, config: &ClientConfig) -> String {
    let config_display = outcome.config_path.display();
    format!(
        "Imported credential for {}.\n\
         Certificate: {}\n\
         Private key: {}\n\
         CA: {}\n\
         \n\
         Start the bridge:\n\
         lattice-client --config {config_display} run\n\
         \n\
         Point your IRC client at 127.0.0.1:6667 with TLS disabled.\n\
         The bridge keeps the certificate renewed automatically.\n\
         Server: {}",
        config.account,
        outcome.certificate.display(),
        outcome.private_key.display(),
        outcome.ca.display(),
        config.server,
    )
}

/// Print a certificate status for `lattice-client status`.
///
/// # Errors
///
/// Returns an error when the configuration or certificate cannot be read.
pub fn status(config: &ClientConfig, config_dir: &Path) -> Result<String> {
    let info = inspect_certificate(&config.certificate_path(config_dir))?;
    Ok(status_text(config, &info, SystemTime::now()))
}

fn status_text(config: &ClientConfig, info: &CertificateInfo, now: SystemTime) -> String {
    let remaining = days_remaining_at(info.not_after, now);
    let due = renewal_due(info.not_after, now, config.renew_before_days);
    format!(
        "account={}\n\
         common_name={}\n\
         fingerprint={}\n\
         days_remaining={remaining}\n\
         renewal_due={due}\n\
         server={}\n\
         registrar={}\n\
         listener={}",
        config.account,
        info.common_name,
        crate::cert::fingerprint(&info.der),
        config.server,
        config.registrar_base(),
        config.listen,
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::process::Command;

    use super::*;
    use crate::test_support::{
        Authority, assert_refused, classical_certificate, file_names, private_key_pem,
        require_mldsa, valid_config,
    };

    fn self_signed(directory: &Path, name: &str) -> (PathBuf, PathBuf) {
        let key = directory.join(format!("{name}-key.pem"));
        let cert = directory.join(format!("{name}.pem"));
        let generated = Command::new("openssl")
            .args(["genpkey", "-algorithm", "ML-DSA-65", "-out"])
            .arg(&key)
            .output()
            .unwrap();
        assert!(generated.status.success());
        let issued = Command::new("openssl")
            .args(["req", "-x509", "-new", "-key"])
            .arg(&key)
            .args(["-days", "30", "-subj", &format!("/CN={name}"), "-out"])
            .arg(&cert)
            .output()
            .unwrap();
        assert!(issued.status.success());
        (cert, key)
    }

    #[test]
    fn importing_a_matching_bundle_installs_owner_only_key_permissions() {
        if !require_mldsa() {
            return;
        }
        let destination = tempfile::tempdir().unwrap();
        let config_path = destination.path().join("client/client.toml");
        let (_source, mut request) = valid_request();
        request.config_path = config_path.clone();
        let outcome = import(&request).unwrap();
        let config = ClientConfig::load(&config_path).unwrap();
        assert!(status(&config, destination.path().join("client").as_path()).is_ok());
        assert!(
            import(&request).is_err(),
            "an import must not silently overwrite"
        );
        let mut forced = request.clone();
        forced.force = true;
        assert!(import(&forced).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&outcome.private_key)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn a_bad_server_or_registrar_is_refused_before_any_credential_is_written() {
        if !require_mldsa() {
            return;
        }
        let source = tempfile::tempdir().unwrap();
        let (cert, key) = self_signed(source.path(), "alice");
        let (ca, _) = self_signed(source.path(), "Test CA");
        for (server, registrar) in [
            ("irc.example.com:6697", "http://register.example.com"),
            ("irc.example.com:notaport", "https://register.example.com"),
            ("bad host:6697", "https://register.example.com"),
            ("irc_bad!host:6697", "https://register.example.com"),
            (
                "irc.example.com:6697",
                "https://user:pw@register.example.com",
            ),
        ] {
            let destination = tempfile::tempdir().unwrap();
            let config_path = destination.path().join("client/client.toml");
            let request = ImportRequest {
                account: "alice".to_owned(),
                server: server.to_owned(),
                registrar: registrar.to_owned(),
                certificate: cert.clone(),
                private_key: key.clone(),
                ca: ca.clone(),
                config_path,
                force: false,
            };
            assert!(
                import(&request).is_err(),
                "{server} {registrar} was accepted"
            );
            let written: Vec<_> = fs::read_dir(destination.path().join("client"))
                .map(|entries| entries.map(|entry| entry.unwrap().file_name()).collect())
                .unwrap_or_default();
            assert!(
                written.is_empty(),
                "{server} {registrar} left {written:?} behind"
            );
        }
    }

    #[test]
    fn importing_a_certificate_for_a_different_account_is_refused() {
        if !require_mldsa() {
            return;
        }
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        let (cert, key) = self_signed(source.path(), "mallory");
        let (ca, _) = self_signed(source.path(), "Test CA");
        let request = ImportRequest {
            account: "alice".to_owned(),
            server: "irc.example.com:6697".to_owned(),
            registrar: "https://register.example.com".to_owned(),
            certificate: cert,
            private_key: key,
            ca,
            config_path: destination.path().join("client.toml"),
            force: false,
        };
        assert!(import(&request).is_err());
    }

    #[test]
    fn an_account_that_is_unsafe_or_would_collide_with_the_ca_file_is_refused() {
        let build =
            |account| imported_config(account, "irc.example.com", "https://register.example.com");
        for (account, fragment) in [
            ("", "between 1 and 64"),
            ("../alice", "may only contain"),
            ("-alice", "must not start"),
            ("ca", "would replace ca.pem"),
            ("CA", "would replace ca.pem"),
        ] {
            assert_refused(build(account), fragment);
        }
        assert_eq!(build("ca2").unwrap().private_key, "ca2-key.pem");
        assert_refused(
            imported_config("alice", "irc.example.com:0", "https://register.example.com"),
            "must not be zero",
        );
        assert_refused(
            imported_config("alice", "irc.example.com", "http://register.example.com"),
            "must use https://",
        );
    }

    /// A complete, valid request plus the directories it refers to.
    fn valid_request() -> (tempfile::TempDir, ImportRequest) {
        let directory = tempfile::tempdir().unwrap();
        let authority = Authority::new("Test CA");
        let at = |name: &str| directory.path().join(name);
        fs::write(at("cert.pem"), authority.issue("alice", 1)).unwrap();
        fs::write(at("key.pem"), private_key_pem(1)).unwrap();
        fs::write(at("ca.pem"), authority.pem()).unwrap();
        let request = ImportRequest {
            account: "alice".to_owned(),
            server: "irc.example.com:6697".to_owned(),
            registrar: "https://register.example.com".to_owned(),
            certificate: at("cert.pem"),
            private_key: at("key.pem"),
            ca: at("ca.pem"),
            config_path: at("client/client.toml"),
            force: false,
        };
        (directory, request)
    }

    #[test]
    fn a_bundle_with_a_missing_corrupt_or_mismatched_file_installs_nothing() {
        if !require_mldsa() {
            return;
        }
        let (directory, valid) = valid_request();
        let bad = |name: &str, contents: &[u8]| {
            let path = directory.path().join(name);
            fs::write(&path, contents).unwrap();
            path
        };
        let garbage = bad("garbage", b"garbage");
        let empty = bad("empty", b"");
        let oversized = bad("oversized", &[b'a'; 65_537]);
        let other_key = bad("other-key", private_key_pem(2).as_bytes());
        let classical = bad("classical", classical_certificate("alice").as_bytes());
        let missing = directory.path().join("missing");

        let certificate = |path: &PathBuf| ImportRequest {
            certificate: path.clone(),
            ..valid.clone()
        };
        let key = |path: &PathBuf| ImportRequest {
            private_key: path.clone(),
            ..valid.clone()
        };
        let ca = |path: &PathBuf| ImportRequest {
            ca: path.clone(),
            ..valid.clone()
        };
        for (request, fragment) in [
            (certificate(&missing), "cannot read"),
            (certificate(&empty), "invalid size"),
            (certificate(&oversized), "invalid size"),
            (certificate(&garbage), "invalid certificate PEM"),
            (certificate(&valid.private_key), "unexpected label"),
            (certificate(&classical), "not ML-DSA-65"),
            (certificate(&valid.ca), "does not match account alice"),
            (key(&missing), "cannot read"),
            (key(&empty), "invalid size"),
            (key(&garbage), "not a supported ML-DSA-65 key"),
            (key(&other_key), "configured private key's public key"),
            (ca(&missing), "cannot read"),
            (ca(&garbage), "invalid certificate PEM"),
            (ca(&classical), "not ML-DSA-65"),
        ] {
            assert_refused(import(&request), fragment);
            assert!(file_names(&directory.path().join("client")).is_empty());
        }
        import(&valid).unwrap();
    }

    #[test]
    fn a_configuration_path_that_cannot_hold_a_private_credential_is_refused() {
        if !require_mldsa() {
            return;
        }
        let (directory, mut request) = valid_request();
        request.config_path = PathBuf::from("client.toml");
        assert_refused(import(&request), "must include a directory");
        #[cfg(unix)]
        {
            let shared = directory.path().join("shared");
            fs::create_dir(&shared).unwrap();
            crate::test_support::set_mode(&shared, 0o755);
            request.config_path = shared.join("client.toml");
            assert_refused(import(&request), "accessible by other users");
        }
        #[cfg(not(unix))]
        drop(directory);
    }

    #[test]
    fn any_existing_destination_file_stops_an_import_without_force() {
        if !require_mldsa() {
            return;
        }
        let (directory, mut request) = valid_request();
        let client = directory.path().join("client");
        create_private_directory(&client).unwrap();
        for name in ["alice.pem", "alice-key.pem", "ca.pem", "client.toml"] {
            let path = client.join(name);
            fs::write(&path, "original").unwrap();
            assert_refused(import(&request), "refusing to overwrite");
            assert_eq!(file_names(&client), [name]);
            assert_eq!(fs::read_to_string(&path).unwrap(), "original");
            fs::remove_file(&path).unwrap();
        }
        fs::write(client.join("client.toml"), "[client]\n").unwrap();
        request.force = true;
        import(&request).unwrap();
        ClientConfig::load(&request.config_path).unwrap();
    }

    #[test]
    fn the_status_of_a_missing_or_corrupt_certificate_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let config = valid_config();
        assert_refused(status(&config, directory.path()), "cannot read");
        fs::write(directory.path().join("alice.pem"), "garbage").unwrap();
        assert_refused(status(&config, directory.path()), "cannot parse");
    }

    #[test]
    fn an_expired_certificate_is_reported_as_due_with_no_days_left() {
        let info = CertificateInfo {
            common_name: "alice".to_owned(),
            not_after: SystemTime::UNIX_EPOCH,
            public_key: Vec::new(),
            der: Vec::new(),
        };
        let config = valid_config();
        let expired = status_text(&config, &info, SystemTime::now());
        assert!(
            expired.contains("days_remaining=0\nrenewal_due=true"),
            "{expired}"
        );
        let earlier = SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(20 * 86_400);
        let fresh = status_text(&config, &info, earlier);
        assert!(
            fresh.contains("days_remaining=20\nrenewal_due=false"),
            "{fresh}"
        );
    }

    #[test]
    fn a_certificate_that_the_given_ca_did_not_sign_is_not_installed() {
        if !require_mldsa() {
            return;
        }
        let (directory, valid) = valid_request();
        // The same name but another key, and another name altogether.
        for (name, reason) in [
            ("Test CA", "signature verification failed"),
            ("Other CA", "names a different issuer"),
        ] {
            let ca = directory.path().join("other-ca.pem");
            fs::write(&ca, Authority::new(name).pem()).unwrap();
            let request = ImportRequest {
                ca,
                force: true,
                ..valid.clone()
            };
            let error = format!("{:#}", import(&request).unwrap_err());
            assert!(error.contains("not signed by the given CA"), "{error}");
            assert!(error.contains(reason), "{error}");
            assert!(file_names(&directory.path().join("client")).is_empty());
        }
    }

    #[test]
    fn a_forced_import_keeps_the_local_password() {
        if !require_mldsa() {
            return;
        }
        let (_directory, mut request) = valid_request();
        import(&request).unwrap();
        let mut config = ClientConfig::load(&request.config_path).unwrap();
        assert_eq!(config.local_password, None);
        config.local_password = Some("correct-horse-battery".to_owned());
        write_config(&request.config_path, &config).unwrap();
        request.force = true;
        request.server = "irc.example.org:6697".to_owned();
        import(&request).unwrap();
        let replaced = ClientConfig::load(&request.config_path).unwrap();
        assert_eq!(replaced.server, "irc.example.org:6697");
        assert_eq!(replaced.local_password, config.local_password);
    }

    #[test]
    fn a_forced_import_never_drops_a_password_it_cannot_carry_over() {
        if !require_mldsa() {
            return;
        }
        let (directory, mut request) = valid_request();
        request.force = true;
        let client = directory.path().join("client");
        create_private_directory(&client).unwrap();
        for (existing, reason) in [
            (&b"not toml"[..], "cannot keep local_password"),
            (b"\xff\xfe", "cannot keep local_password"),
            (b"[client]\nlocal_password = 7\n", "is not a string"),
            (
                b"[client]\nlocal_password = \"short\"\n",
                "must contain between",
            ),
        ] {
            fs::write(client.join("client.toml"), existing).unwrap();
            assert_refused(import(&request), reason);
            assert_eq!(file_names(&client), ["client.toml"]);
            assert_eq!(fs::read(client.join("client.toml")).unwrap(), existing);
        }
        // Other settings of the old file may be outdated or invalid.
        let old =
            "[client]\nserver = \"\"\nunknown = 1\nlocal_password = \"correct-horse-battery\"\n";
        fs::write(client.join("client.toml"), old).unwrap();
        import(&request).unwrap();
        let config = ClientConfig::load(&request.config_path).unwrap();
        assert_eq!(
            config.local_password.as_deref(),
            Some("correct-horse-battery")
        );
    }
}

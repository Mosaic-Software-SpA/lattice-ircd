//! Import a browser-issued credential bundle into the client configuration.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::cert::{
    certificate_matches, create_private_directory, inspect_certificate, load_signing_material,
    write_atomic,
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
/// certificate does not match the key, or any destination cannot be written.
pub fn import(request: &ImportRequest) -> Result<ImportOutcome> {
    validate_account(&request.account)?;
    // Everything the user typed is checked before the first file is written,
    // so a typo cannot leave a credential installed without a configuration.
    let certificate_name = format!("{}.pem", request.account);
    let key_name = format!("{}-key.pem", request.account);
    let config = ClientConfig {
        account: request.account.clone(),
        server: request.server.clone(),
        registrar: request.registrar.clone(),
        listen: crate::config::DEFAULT_LISTEN.to_owned(),
        certificate: certificate_name.clone(),
        private_key: key_name.clone(),
        ca: "ca.pem".to_owned(),
        renew_before_days: crate::config::DEFAULT_RENEW_BEFORE_DAYS,
        check_interval_hours: crate::config::DEFAULT_CHECK_INTERVAL_HOURS,
        max_connections: crate::config::DEFAULT_MAX_CONNECTIONS,
        openssl: "openssl".to_owned(),
        local_password: None,
    };
    config.validate()?;
    let config_dir = config_directory(&request.config_path)?;
    create_private_directory(&config_dir)?;

    let info = inspect_certificate(&request.certificate)?;
    let material = load_signing_material(&request.private_key, "openssl")?;
    certificate_matches(&info, &request.account, &material)?;
    let ca_info = inspect_certificate(&request.ca)?;
    if ca_info.common_name.is_empty() {
        bail!("the CA certificate has no common name");
    }

    let certificate_path = config_dir.join(&certificate_name);
    let key_path = config_dir.join(&key_name);
    let ca_path = config_dir.join("ca.pem");
    for path in [&certificate_path, &key_path, &ca_path] {
        if path.exists() && !request.force {
            bail!(
                "refusing to overwrite {}; pass --force to replace the credential",
                path.display()
            );
        }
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
    let remaining = crate::cert::days_remaining(info.not_after);
    let due = remaining <= config.renew_before_days;
    Ok(format!(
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
    ))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stderr
    )]

    use std::process::Command;

    use super::*;

    fn require_mldsa() -> bool {
        let available = Command::new("openssl")
            .args(["list", "-signature-algorithms"])
            .output()
            .is_ok_and(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("ML-DSA-65")
            });
        assert!(
            available || std::env::var_os("IRCD_REQUIRE_PQ_TESTS").is_none(),
            "needs OpenSSL with ML-DSA support; IRCD_REQUIRE_PQ_TESTS forbids skipping"
        );
        available
    }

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
            eprintln!("SKIP: needs OpenSSL with ML-DSA support");
            return;
        }
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        let (cert, key) = self_signed(source.path(), "alice");
        let (ca, _) = self_signed(source.path(), "Test CA");
        let config_path = destination.path().join("client/client.toml");
        let request = ImportRequest {
            account: "alice".to_owned(),
            server: "irc.example.com:6697".to_owned(),
            registrar: "https://register.example.com".to_owned(),
            certificate: cert,
            private_key: key,
            ca,
            config_path: config_path.clone(),
            force: false,
        };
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
            eprintln!("SKIP: needs OpenSSL with ML-DSA support");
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
            eprintln!("SKIP: needs OpenSSL with ML-DSA support");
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
}

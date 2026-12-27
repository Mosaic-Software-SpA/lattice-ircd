//! Helpers shared by the unit tests of this crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ml_dsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use ml_dsa::{Keypair, MlDsa65, SigningKey};

use crate::cert::{CertificateInfo, inspect_certificate, inspect_certificate_pem};
use crate::config::ClientConfig;

/// Whether the system OpenSSL supports ML-DSA. A missing implementation is a
/// skip by default, but a failure when `IRCD_REQUIRE_PQ_TESTS` is set.
pub(crate) fn require_mldsa() -> bool {
    let available = Command::new("openssl")
        .args(["list", "-signature-algorithms"])
        .output()
        .is_ok_and(|output| {
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("ML-DSA-65")
        });
    assert!(
        available || std::env::var_os("IRCD_REQUIRE_PQ_TESTS").is_none(),
        "needs OpenSSL with ML-DSA support; IRCD_REQUIRE_PQ_TESTS forbids skipping"
    );
    if !available {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
    }
    available
}

/// Assert that `result` failed and that its error chain names the reason.
#[track_caller]
pub(crate) fn assert_refused<T: std::fmt::Debug>(result: anyhow::Result<T>, fragment: &str) {
    let error = format!("{:#}", result.unwrap_err());
    assert!(
        error.contains(fragment),
        "expected {fragment:?} in {error:?}"
    );
}

pub(crate) fn valid_config() -> ClientConfig {
    ClientConfig {
        account: "alice".to_owned(),
        server: "irc.example.com:6697".to_owned(),
        registrar: "https://register.example.com".to_owned(),
        listen: "127.0.0.1:6667".to_owned(),
        certificate: "alice.pem".to_owned(),
        private_key: "alice-key.pem".to_owned(),
        ca: "ca.pem".to_owned(),
        renew_before_days: 10,
        check_interval_hours: 6,
        max_connections: 8,
        openssl: "openssl".to_owned(),
        local_password: None,
    }
}

pub(crate) fn key(seed: u8) -> SigningKey<MlDsa65> {
    SigningKey::from_seed(&[seed; 32].into())
}

pub(crate) fn public_key(seed: u8) -> Vec<u8> {
    key(seed).verifying_key().encode().to_vec()
}

pub(crate) fn private_key_pem(seed: u8) -> String {
    key(seed).to_pkcs8_pem(LineEnding::LF).unwrap().to_string()
}

/// Write a file only its owner can read.
pub(crate) fn write_private(path: &Path, contents: impl AsRef<[u8]>) {
    fs::write(path, contents).unwrap();
    set_mode(path, 0o600);
}

pub(crate) fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// Names of everything inside `directory`, sorted.
pub(crate) fn file_names(directory: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

pub(crate) fn openssl(arguments: &[&str]) {
    let output = Command::new("openssl").args(arguments).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Install an executable shell script standing in for OpenSSL.
///
/// A child process writes the file: a descriptor open for writing in this
/// multi-threaded process could leak into a concurrent spawn and make the
/// script fail with "text file busy".
#[cfg(unix)]
pub(crate) fn fake_openssl(directory: &Path, body: &str) -> String {
    let path = directory.join("fake-openssl");
    let written = Command::new("sh")
        .args([
            "-c",
            "printf '#!/bin/sh\\n%s\\n' \"$1\" > \"$2\" && chmod 700 \"$2\"",
            "sh",
        ])
        .arg(body)
        .arg(&path)
        .status()
        .unwrap();
    assert!(written.success());
    path.to_str().unwrap().to_owned()
}

/// A self-signed certificate with an ECDSA key.
pub(crate) fn classical_certificate(name: &str) -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.self_signed(&key).unwrap().pem()
}

/// An ML-DSA-65 certificate authority in a temporary directory.
pub(crate) struct Authority {
    directory: tempfile::TempDir,
}

impl Authority {
    pub(crate) fn new(name: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        ircd_cert::init_ca(directory.path(), name, 30).unwrap();
        Self { directory }
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    pub(crate) fn pem(&self) -> String {
        fs::read_to_string(self.path("ca.pem")).unwrap()
    }

    pub(crate) fn info(&self) -> CertificateInfo {
        inspect_certificate(&self.path("ca.pem")).unwrap()
    }

    /// Issue a 30-day certificate for the key derived from `seed`.
    pub(crate) fn issue(&self, account: &str, seed: u8) -> String {
        let spki = self.path("spki.pem");
        let pem = key(seed)
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        fs::write(&spki, pem).unwrap();
        let out = self.path("issued.pem");
        let _ = fs::remove_file(&out);
        ircd_cert::sign_public_key(self.directory.path(), account, &spki, 30, Some(&out)).unwrap();
        fs::read_to_string(&out).unwrap()
    }

    pub(crate) fn issue_info(&self, account: &str, seed: u8) -> CertificateInfo {
        inspect_certificate_pem(self.issue(account, seed).as_bytes()).unwrap()
    }
}

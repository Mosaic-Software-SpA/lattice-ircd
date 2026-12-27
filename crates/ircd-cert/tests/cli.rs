//! End-to-end tests for the `ircd-cert` command.
//!
//! Each test drives the real binary and inspects the generated X.509 material
//! with the system OpenSSL, so the tests prove the certificates are actually
//! usable rather than merely present.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::OnceLock;

fn cert_tool(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ircd-cert"))
        .args(args)
        .output()
        .expect("the ircd-cert binary must be built before the test runs")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn openssl_text(cert: &Path) -> String {
    let output = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(cert)
        .args(["-noout", "-text"])
        .output()
        .expect("openssl must be installed");
    assert!(output.status.success(), "{}", stderr_of(&output));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[cfg(unix)]
fn unix_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Return whether the system OpenSSL can issue ML-DSA certificates.
///
/// Stock CI images may ship OpenSSL 3.0, which predates ML-DSA; those runs
/// skip with a clear message unless `IRCD_REQUIRE_PQ_TESTS` forbids skipping.
#[allow(clippy::print_stderr)]
fn require_mldsa() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    let available = *AVAILABLE.get_or_init(|| {
        Command::new("openssl")
            .args(["list", "-signature-algorithms"])
            .output()
            .is_ok_and(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("ML-DSA-65")
            })
    });
    if !available {
        let message = "SKIP: needs OpenSSL with ML-DSA support (OpenSSL >= 3.5)";
        assert!(
            std::env::var_os("IRCD_REQUIRE_PQ_TESTS").is_none(),
            "{message}; IRCD_REQUIRE_PQ_TESTS is set, so skipping is forbidden"
        );
        eprintln!("{message}");
    }
    available
}

#[test]
fn init_ca_creates_an_mldsa65_ca_with_owner_only_key_permissions() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let out = cert_tool(&[
        "init-ca",
        "--dir",
        dir.path().to_str().unwrap(),
        "--name",
        "Test CA",
    ]);
    assert!(out.status.success(), "{}", stderr_of(&out));

    let ca = dir.path().join("ca.pem");
    let key = dir.path().join("ca-key.pem");
    assert!(ca.exists());
    assert!(key.exists());

    let text = openssl_text(&ca);
    assert!(text.contains("Signature Algorithm: ML-DSA-65"));
    assert!(text.contains("CA:TRUE"));

    #[cfg(unix)]
    assert_eq!(
        unix_mode(&key),
        0o600,
        "a world-readable CA key is a breach"
    );
}

#[test]
fn issue_server_certificate_has_mldsa65_signature_and_localhost_san() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "Test CA"])
            .status
            .success()
    );

    let out = cert_tool(&[
        "issue-server",
        "--dir",
        path,
        "--name",
        "localhost",
        "--san",
        "IP:127.0.0.1",
    ]);
    assert!(out.status.success(), "{}", stderr_of(&out));

    let text = openssl_text(&dir.path().join("server.pem"));
    assert!(text.contains("Signature Algorithm: ML-DSA-65"));
    assert!(text.contains("DNS:localhost"));
    assert!(text.contains("IP Address:127.0.0.1"));
    assert!(text.contains("TLS Web Server Authentication"));
    assert!(text.contains("Issuer: CN=Test CA"));

    #[cfg(unix)]
    assert_eq!(unix_mode(&dir.path().join("server-key.pem")), 0o600);
}

#[test]
fn issue_client_certificate_is_signed_by_the_ca_for_client_auth() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "Test CA"])
            .status
            .success()
    );

    let out = cert_tool(&["issue-client", "--dir", path, "--name", "alice"]);
    assert!(out.status.success(), "{}", stderr_of(&out));

    let text = openssl_text(&dir.path().join("alice.pem"));
    assert!(text.contains("Signature Algorithm: ML-DSA-65"));
    assert!(text.contains("TLS Web Client Authentication"));
    assert!(text.contains("Issuer: CN=Test CA"));
}

#[test]
fn show_reports_a_lowercase_sha256_fingerprint_in_config_format() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "Test CA"])
            .status
            .success()
    );
    assert!(
        cert_tool(&["issue-client", "--dir", path, "--name", "alice"])
            .status
            .success()
    );

    let cert = dir.path().join("alice.pem");
    let out = cert_tool(&["show", "--cert", cert.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr_of(&out));
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();

    let fingerprint = stdout
        .lines()
        .find_map(|line| line.strip_prefix("fingerprint="))
        .expect("show must print a fingerprint line");
    let hex = fingerprint
        .strip_prefix("sha256:")
        .expect("fingerprints use the sha256: prefix");
    assert_eq!(hex.len(), 64);
    assert!(
        hex.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );

    let standalone = cert_tool(&["fingerprint", "--cert", cert.to_str().unwrap()]);
    assert!(standalone.status.success());
    assert_eq!(
        String::from_utf8_lossy(&standalone.stdout).trim(),
        fingerprint
    );
}

fn openssl(args: &[&str]) -> Output {
    Command::new("openssl")
        .args(args)
        .output()
        .expect("openssl must be installed")
}

fn generate_public_key(dir: &Path, algorithm: &str) -> std::path::PathBuf {
    let key = dir.join("external-key.pem");
    let public = dir.join("external-pub.pem");
    let generated = openssl(&[
        "genpkey",
        "-algorithm",
        algorithm,
        "-out",
        key.to_str().unwrap(),
    ]);
    assert!(generated.status.success(), "{}", stderr_of(&generated));
    let extracted = openssl(&[
        "pkey",
        "-in",
        key.to_str().unwrap(),
        "-pubout",
        "-out",
        public.to_str().unwrap(),
    ]);
    assert!(extracted.status.success(), "{}", stderr_of(&extracted));
    public
}

fn normalized_pem(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn signing_a_client_certificate_for_an_external_mldsa65_public_key_produces_a_usable_credential() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "Test CA"])
            .status
            .success()
    );
    let public = generate_public_key(dir.path(), "ML-DSA-65");

    let out = cert_tool(&[
        "sign-public-key",
        "--dir",
        path,
        "--name",
        "alice",
        "--pubkey",
        public.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", stderr_of(&out));

    let cert = dir.path().join("alice.pem");
    assert!(cert.exists(), "the certificate must be written");
    assert!(
        !dir.path().join("alice-key.pem").exists(),
        "signing an external key must never create a private key"
    );

    let text = openssl_text(&cert);
    assert!(text.contains("Signature Algorithm: ML-DSA-65"));
    assert!(text.contains("Public Key Algorithm: ML-DSA-65"));
    assert!(text.contains("TLS Web Client Authentication"));
    assert!(text.contains("Issuer: CN=Test CA"));
    assert!(text.contains("Subject: CN=alice"));

    let verified = openssl(&[
        "verify",
        "-CAfile",
        dir.path().join("ca.pem").to_str().unwrap(),
        "-purpose",
        "sslclient",
        cert.to_str().unwrap(),
    ]);
    assert!(verified.status.success(), "{}", stderr_of(&verified));

    let embedded = openssl(&["x509", "-in", cert.to_str().unwrap(), "-pubkey", "-noout"]);
    assert!(embedded.status.success(), "{}", stderr_of(&embedded));
    assert_eq!(
        normalized_pem(&String::from_utf8_lossy(&embedded.stdout)),
        normalized_pem(&fs::read_to_string(&public).unwrap()),
        "the certificate must carry exactly the supplied public key"
    );
}

#[test]
fn signing_an_external_public_key_refuses_a_key_that_is_not_mldsa65() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "Test CA"])
            .status
            .success()
    );
    let public = generate_public_key(dir.path(), "RSA");

    let out = cert_tool(&[
        "sign-public-key",
        "--dir",
        path,
        "--name",
        "alice",
        "--pubkey",
        public.to_str().unwrap(),
    ]);
    assert!(!out.status.success(), "a classical key must be refused");
    assert!(
        stderr_of(&out).contains("ML-DSA-65"),
        "the error must name the required algorithm: {}",
        stderr_of(&out)
    );
    assert!(!dir.path().join("alice.pem").exists());
}

#[test]
fn signing_an_external_public_key_refuses_to_overwrite_an_existing_certificate() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "Test CA"])
            .status
            .success()
    );
    assert!(
        cert_tool(&["issue-client", "--dir", path, "--name", "alice"])
            .status
            .success()
    );
    let public = generate_public_key(dir.path(), "ML-DSA-65");

    let out = cert_tool(&[
        "sign-public-key",
        "--dir",
        path,
        "--name",
        "alice",
        "--pubkey",
        public.to_str().unwrap(),
    ]);
    assert!(!out.status.success(), "silent replacement is a hazard");
}

#[test]
fn signing_an_external_public_key_rejects_an_identity_that_could_inject_a_subject_field() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "Test CA"])
            .status
            .success()
    );
    let public = generate_public_key(dir.path(), "ML-DSA-65");

    let out = cert_tool(&[
        "sign-public-key",
        "--dir",
        path,
        "--name",
        "../../evil/CN=attacker",
        "--pubkey",
        public.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(!dir.path().join("evil").exists());
}

#[test]
fn signing_an_external_public_key_requires_the_ca_directory() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let public = generate_public_key(dir.path(), "ML-DSA-65");

    let out = cert_tool(&[
        "sign-public-key",
        "--dir",
        dir.path().to_str().unwrap(),
        "--name",
        "alice",
        "--pubkey",
        public.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(stderr_of(&out).contains("ca.pem"));
}

#[test]
fn rejects_names_that_could_inject_subject_fields() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    // A real CA is present, so the only thing that can refuse these commands
    // is the identity check itself.
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "Test CA"])
            .status
            .success()
    );
    let before: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();

    for name in [
        "../../evil/CN=attacker",
        "alice/CN=admin",
        "alice,O=Evil",
        "-out",
        ".hidden",
        "",
    ] {
        for command in ["issue-server", "issue-client"] {
            let argument = format!("--name={name}");
            let out = cert_tool(&[command, "--dir", path, &argument]);
            assert!(!out.status.success(), "{command} accepted {name:?}");
            assert!(
                stderr_of(&out).contains("identity"),
                "{command} {name:?} failed for another reason: {}",
                stderr_of(&out)
            );
        }
    }
    assert!(!dir.path().join("evil").exists());
    let after: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(
        before.len(),
        after.len(),
        "a refused name left files behind"
    );
}

#[test]
fn a_well_formed_name_is_still_issued_after_refusals() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "Test CA"])
            .status
            .success()
    );
    let out = cert_tool(&["issue-client", "--dir", path, "--name", "alice.dev_1-x"]);
    assert!(out.status.success(), "{}", stderr_of(&out));
}

#[test]
fn refuses_to_overwrite_an_existing_ca() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "First CA"])
            .status
            .success()
    );
    let second = cert_tool(&["init-ca", "--dir", path, "--name", "Second CA"]);
    assert!(
        !second.status.success(),
        "silently replacing a trust anchor is a security hazard"
    );
}

#[test]
fn a_failed_issuance_leaves_no_key_behind_and_can_be_retried() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "Test CA"])
            .status
            .success()
    );
    // Break the CA key so the key and request are created but signing fails.
    let ca_key = dir.path().join("ca-key.pem");
    let good_key = std::fs::read(&ca_key).unwrap();
    std::fs::write(&ca_key, b"not a key").unwrap();

    for (command, name, stem) in [
        ("issue-client", "alice", "alice"),
        ("issue-server", "irc.example.org", "server"),
    ] {
        let out = cert_tool(&[command, "--dir", path, "--name", name]);
        assert!(
            !out.status.success(),
            "{command} succeeded with a broken CA key"
        );
        for suffix in ["-key.pem", ".pem", ".csr", ".ext"] {
            let leftover = dir.path().join(format!("{stem}{suffix}"));
            assert!(!leftover.exists(), "{} was left behind", leftover.display());
        }
    }

    // With the CA repaired the same names can be issued: nothing blocks a retry.
    std::fs::write(&ca_key, good_key).unwrap();
    for (command, name) in [
        ("issue-client", "alice"),
        ("issue-server", "irc.example.org"),
    ] {
        let out = cert_tool(&[command, "--dir", path, "--name", name]);
        assert!(out.status.success(), "{}", stderr_of(&out));
    }
    // And an existing credential is still never overwritten.
    let out = cert_tool(&["issue-client", "--dir", path, "--name", "alice"]);
    assert!(!out.status.success());
    assert!(dir.path().join("alice-key.pem").exists());
}

#[test]
fn certificates_issued_at_the_same_time_never_share_a_serial_number() {
    if !require_mldsa() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    assert!(
        cert_tool(&["init-ca", "--dir", path, "--name", "Test CA"])
            .status
            .success()
    );
    std::thread::scope(|scope| {
        for index in 0..12 {
            scope.spawn(move || {
                let name = format!("client{index}");
                let out = cert_tool(&["issue-client", "--dir", path, "--name", &name]);
                assert!(out.status.success(), "{}", stderr_of(&out));
            });
        }
    });
    let serials: std::collections::BTreeSet<String> = (0..12)
        .map(|index| {
            let out = std::process::Command::new("openssl")
                .args(["x509", "-noout", "-serial", "-in"])
                .arg(dir.path().join(format!("client{index}.pem")))
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        })
        .collect();
    assert_eq!(serials.len(), 12, "{serials:?}");
    assert!(
        !dir.path().join("ca.srl").exists(),
        "issuance must not depend on a shared serial file"
    );
}

//! Test fixture generation for the post-quantum TLS tests.
//!
//! The fixtures are produced by the system OpenSSL (4.x, ML-DSA support) so the
//! tests exercise the same certificate shapes an operator would deploy.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    dead_code,
    missing_docs,
    unreachable_pub
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Return whether the system OpenSSL can generate ML-DSA keys.
///
/// Stock CI images may ship OpenSSL 3.0, which predates ML-DSA. Tests that
/// need post-quantum certificates call [`require_mldsa`] and return early when
/// this is false, so the rest of the suite still runs.
pub fn mldsa_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        Command::new("openssl")
            .args(["list", "-signature-algorithms"])
            .output()
            .is_ok_and(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("ML-DSA-65")
            })
    })
}

/// Return whether post-quantum tests may proceed.
///
/// A missing ML-DSA implementation is a skip by default, but a hard failure
/// when `IRCD_REQUIRE_PQ_TESTS` is set. The dedicated CI job sets that variable
/// so a silent loss of PQ coverage cannot pass review.
#[allow(clippy::print_stderr)]
pub fn require_mldsa() -> bool {
    let available = mldsa_available();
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

pub struct TestCerts {
    dir: tempfile::TempDir,
}

impl TestCerts {
    pub fn generate() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let ca_key = root.join("ca-key.pem");
        let ca = root.join("ca.pem");

        run(Command::new("openssl")
            .args(["genpkey", "-algorithm", "ML-DSA-65", "-out"])
            .arg(&ca_key));
        run(Command::new("openssl")
            .args(["req", "-x509", "-new", "-key"])
            .arg(&ca_key)
            .args(["-days", "1", "-subj", "/CN=Test CA"])
            .args(["-addext", "basicConstraints=critical,CA:TRUE"])
            .args(["-addext", "keyUsage=critical,keyCertSign,cRLSign"])
            .arg("-out")
            .arg(&ca));

        issue(&root, &ca, &ca_key, "localhost", "server", true);
        issue(&root, &ca, &ca_key, "alice", "alice", false);

        Self { dir }
    }

    pub fn ca(&self) -> PathBuf {
        self.dir.path().join("ca.pem")
    }

    pub fn server_cert(&self) -> PathBuf {
        self.dir.path().join("server.pem")
    }

    pub fn server_key(&self) -> PathBuf {
        self.dir.path().join("server-key.pem")
    }

    pub fn client_cert(&self) -> PathBuf {
        self.dir.path().join("alice.pem")
    }

    pub fn client_key(&self) -> PathBuf {
        self.dir.path().join("alice-key.pem")
    }
}

fn issue(root: &Path, ca: &Path, ca_key: &Path, name: &str, stem: &str, server: bool) {
    let key = root.join(format!("{stem}-key.pem"));
    let csr = root.join(format!("{stem}.csr"));
    let ext = root.join(format!("{stem}.ext"));
    let cert = root.join(format!("{stem}.pem"));

    run(Command::new("openssl")
        .args(["genpkey", "-algorithm", "ML-DSA-65", "-out"])
        .arg(&key));
    run(Command::new("openssl")
        .args(["req", "-new", "-key"])
        .arg(&key)
        .args(["-subj", &format!("/CN={name}"), "-out"])
        .arg(&csr));

    let extension = if server {
        "basicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature\n\
         extendedKeyUsage=serverAuth\n\
         subjectAltName=DNS:localhost,IP:127.0.0.1\n"
    } else {
        "basicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature\n\
         extendedKeyUsage=clientAuth\n"
    };
    fs::write(&ext, extension).unwrap();

    run(Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&csr)
        .args(["-CA"])
        .arg(ca)
        .args(["-CAkey"])
        .arg(ca_key)
        .args(["-CAcreateserial", "-CAserial"])
        .arg(root.join("ca.srl"))
        .args(["-days", "1", "-extfile"])
        .arg(&ext)
        .arg("-out")
        .arg(&cert));
}

fn run(command: &mut Command) {
    let output = command.output().expect("openssl must be installed");
    assert!(
        output.status.success(),
        "openssl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

//! End-to-end bridge tests with a real post-quantum mutual-TLS server.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use lattice_client::bridge;
use lattice_client::config::ClientConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

fn require_mldsa() -> bool {
    let available = Command::new("openssl")
        .args(["list", "-signature-algorithms"])
        .output()
        .is_ok_and(|output| {
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("ML-DSA-65")
        });
    // A missing ML-DSA implementation is a skip by default, but a failure
    // when the CI gauntlet demands post-quantum coverage.
    assert!(
        available || std::env::var_os("IRCD_REQUIRE_PQ_TESTS").is_none(),
        "needs OpenSSL with ML-DSA support; IRCD_REQUIRE_PQ_TESTS forbids skipping"
    );
    available
}

fn run(command: &mut Command) {
    let output = command.output().expect("openssl must run");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

struct Pki {
    directory: tempfile::TempDir,
}

impl Pki {
    fn generate() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let ca_key = root.join("ca-key.pem");
        let ca = root.join("ca.pem");
        run(Command::new("openssl")
            .args(["genpkey", "-algorithm", "ML-DSA-65", "-out"])
            .arg(&ca_key));
        run(Command::new("openssl")
            .args(["req", "-x509", "-new", "-key"])
            .arg(&ca_key)
            .args(["-days", "1", "-subj", "/CN=Bridge Test CA"])
            .args(["-addext", "basicConstraints=critical,CA:TRUE"])
            .args(["-addext", "keyUsage=critical,keyCertSign,cRLSign"])
            .arg("-out")
            .arg(&ca));
        issue(
            root,
            &ca,
            &ca_key,
            "server",
            "localhost",
            "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
        );
        issue(
            root,
            &ca,
            &ca_key,
            "alice",
            "alice",
            "extendedKeyUsage=clientAuth\n",
        );
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }
}

fn issue(root: &Path, ca: &Path, ca_key: &Path, stem: &str, cn: &str, extensions: &str) {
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
        .args(["-subj", &format!("/CN={cn}"), "-out"])
        .arg(&csr));
    fs::write(
        &ext,
        format!(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n{extensions}"
        ),
    )
    .unwrap();
    run(Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&csr)
        .args(["-CA"])
        .arg(ca)
        .args(["-CAkey"])
        .arg(ca_key)
        .args(["-CAcreateserial", "-days", "1", "-extfile"])
        .arg(&ext)
        .arg("-out")
        .arg(&cert));
}

fn install_credentials(pki: &Pki) -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    for file in ["alice.pem", "alice-key.pem", "ca.pem"] {
        fs::copy(pki.path(file), directory.path().join(file)).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            directory.path().join("alice-key.pem"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    directory
}

fn config(directory: &Path, server: String) -> ClientConfig {
    let _ = directory;
    ClientConfig {
        account: "alice".to_owned(),
        server,
        registrar: "https://register.example.com".to_owned(),
        listen: "127.0.0.1:0".to_owned(),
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

/// A server that completes PQ mutual TLS and echoes bytes.
async fn spawn_echo_server(pki: &Pki) -> u16 {
    let config = ircd_tls::server_config(
        &pki.path("server.pem"),
        &pki.path("server-key.pem"),
        &pki.path("ca.pem"),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buffer = [0_u8; 4096];
        loop {
            match tls.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if tls.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    port
}

#[tokio::test]
async fn a_local_plaintext_client_reaches_a_pq_mutual_tls_server_through_the_bridge() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let pki = Pki::generate();
    let server_port = spawn_echo_server(&pki).await;
    let config_dir = tempfile::tempdir().unwrap();
    for file in ["alice.pem", "alice-key.pem", "ca.pem"] {
        fs::copy(pki.path(file), config_dir.path().join(file)).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            config_dir.path().join("alice-key.pem"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let config = config(config_dir.path(), format!("127.0.0.1:{server_port}"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_port = listener.local_addr().unwrap().port();
    let directory = config_dir.path().to_path_buf();
    let task = tokio::spawn(async move { bridge::serve(listener, config, directory).await });

    let mut local = TcpStream::connect(("127.0.0.1", bridge_port))
        .await
        .unwrap();
    local.write_all(b"PING\r\n").await.unwrap();
    let mut reply = [0_u8; 6];
    timeout(Duration::from_secs(10), local.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"PING\r\n");
    task.abort();
}

#[tokio::test]
async fn a_failed_upstream_handshake_is_reported_to_the_local_client() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let pki = Pki::generate();
    let config_dir = install_credentials(&pki);

    // Accept the TCP connection but close it before the TLS handshake so the
    // bridge exercises its handshake-failure path deterministically.
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream.accept().await else {
                break;
            };
            drop(stream);
        }
    });

    let config = config(config_dir.path(), format!("127.0.0.1:{upstream_port}"));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_port = listener.local_addr().unwrap().port();
    let directory = config_dir.path().to_path_buf();
    let task = tokio::spawn(async move { bridge::serve(listener, config, directory).await });

    let mut local = TcpStream::connect(("127.0.0.1", bridge_port))
        .await
        .unwrap();
    local
        .write_all(b"NICK alice\r\nUSER alice 0 * :Alice\r\n")
        .await
        .unwrap();
    let mut data = Vec::new();
    timeout(Duration::from_secs(10), local.read_to_end(&mut data))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&data);
    assert!(
        text.contains("ERROR :Bridge cannot reach the IRC server"),
        "the local client must receive the upstream failure: {text}"
    );
    task.abort();
}

#[tokio::test]
async fn the_bridge_refuses_to_start_with_a_private_key_other_users_can_read() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let pki = Pki::generate();
    let config_dir = tempfile::tempdir().unwrap();
    for file in ["alice.pem", "alice-key.pem", "ca.pem"] {
        fs::copy(pki.path(file), config_dir.path().join(file)).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            config_dir.path().join("alice-key.pem"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = config(config_dir.path(), "127.0.0.1:6697".to_owned());
    let error = bridge::serve(listener, config, config_dir.path().to_path_buf())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("accessible by other users"));
}

async fn bridge_with_password(pki: &Pki, password: &str) -> (u16, tokio::task::JoinHandle<()>) {
    let server_port = spawn_echo_server(pki).await;
    let config_dir = install_credentials(pki);
    let mut config = config(config_dir.path(), format!("127.0.0.1:{server_port}"));
    config.local_password = Some(password.to_owned());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let directory = config_dir.path().to_path_buf();
        let _ = bridge::serve(listener, config, directory).await;
    });
    (bridge_port, task)
}

async fn read_all(local: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let _ = timeout(Duration::from_secs(10), local.read_to_end(&mut data)).await;
    String::from_utf8_lossy(&data).into_owned()
}

#[tokio::test]
async fn a_local_client_with_the_bridge_password_is_connected_and_the_password_is_not_forwarded() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let pki = Pki::generate();
    let (port, task) = bridge_with_password(&pki, "correct-horse-battery").await;
    let mut local = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    local
        .write_all(b"PASS correct-horse-battery\r\nPING\r\n")
        .await
        .unwrap();
    // The echo server returns exactly what the bridge forwarded.
    let mut reply = [0_u8; 6];
    timeout(Duration::from_secs(10), local.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"PING\r\n");
    task.abort();
}

#[tokio::test]
async fn a_local_client_without_the_bridge_password_is_refused_before_any_upstream_connection() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let pki = Pki::generate();
    for attempt in [
        &b"NICK mallory\r\nUSER m 0 * :m\r\n"[..],
        b"PASS wrong-password-entirely\r\nNICK mallory\r\n",
        b"PASS\r\n",
        b"PASS correct-horse-battery-and-more\r\n",
    ] {
        let (port, task) = bridge_with_password(&pki, "correct-horse-battery").await;
        let mut local = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        local.write_all(attempt).await.unwrap();
        let text = read_all(&mut local).await;
        assert!(
            text.contains("ERROR :Bridge password required"),
            "{attempt:?} -> {text:?}"
        );
        // Nothing the client sent was echoed by the upstream server.
        assert!(!text.contains("mallory"), "{text:?}");
        task.abort();
    }
}

#[tokio::test]
async fn an_overlong_first_line_is_refused_when_a_bridge_password_is_set() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let pki = Pki::generate();
    let (port, task) = bridge_with_password(&pki, "correct-horse-battery").await;
    let mut local = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = local.write_all(&vec![b'A'; 4096]).await;
    let text = read_all(&mut local).await;
    assert!(text.contains("ERROR :Bridge password required"), "{text:?}");
    task.abort();
}

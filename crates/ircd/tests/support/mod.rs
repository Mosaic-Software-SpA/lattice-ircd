//! Shared fixtures for the post-quantum TLS and end-to-end command tests.
//!
//! Certificates are produced by the system OpenSSL (4.x, ML-DSA support) so the
//! tests exercise the same certificate shapes an operator would deploy. The
//! [`TestServer`] harness boots the real runtime on a loopback TLS listener and
//! [`TestClient`] speaks IRC over a real mutual-TLS socket.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    dead_code,
    missing_docs,
    unreachable_pub
)]

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ircd_core::config::{Config, ListenerConfig, OperatorConfig};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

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
        for name in ["alice", "bob", "carol", "dave"] {
            issue(&root, &ca, &ca_key, name, name, false);
        }

        Self { dir }
    }

    /// Generate the fixtures once per test process.
    pub fn shared() -> &'static Self {
        static CERTS: OnceLock<TestCerts> = OnceLock::new();
        CERTS.get_or_init(Self::generate)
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
        self.client_cert_named("alice")
    }

    pub fn client_key(&self) -> PathBuf {
        self.client_key_named("alice")
    }

    /// Issue an extra credential under the test CA with an arbitrary key
    /// algorithm, given as `openssl genpkey` arguments. Used to prove that
    /// credentials other than ML-DSA-65 are refused.
    pub fn issue_with_key(&self, stem: &str, server: bool, key_arguments: &[&str]) {
        let root = self.dir.path();
        let name = if server { "localhost" } else { stem };
        issue_with_key(
            root,
            &self.ca(),
            &root.join("ca-key.pem"),
            name,
            stem,
            server,
            key_arguments,
        );
    }

    pub fn client_cert_named(&self, name: &str) -> PathBuf {
        self.dir.path().join(format!("{name}.pem"))
    }

    pub fn client_key_named(&self, name: &str) -> PathBuf {
        self.dir.path().join(format!("{name}-key.pem"))
    }
}

fn issue(root: &Path, ca: &Path, ca_key: &Path, name: &str, stem: &str, server: bool) {
    issue_with_key(
        root,
        ca,
        ca_key,
        name,
        stem,
        server,
        &["-algorithm", "ML-DSA-65"],
    );
}

fn issue_with_key(
    root: &Path,
    ca: &Path,
    ca_key: &Path,
    name: &str,
    stem: &str,
    server: bool,
    key_arguments: &[&str],
) {
    let key = root.join(format!("{stem}-key.pem"));
    let csr = root.join(format!("{stem}.csr"));
    let ext = root.join(format!("{stem}.ext"));
    let cert = root.join(format!("{stem}.pem"));

    run(Command::new("openssl")
        .arg("genpkey")
        .args(key_arguments)
        .arg("-out")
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

/// Return an ephemeral loopback port that this test process has not used.
///
/// Tests run in parallel threads. Two calls that close their probe listener
/// could otherwise receive the same port and one server would silently bind
/// the other's address. Ports stay reserved for the life of the process.
pub fn free_port() -> u16 {
    static USED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let used = USED.get_or_init(|| Mutex::new(HashSet::new()));
    loop {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        if used.lock().unwrap().insert(port) {
            return port;
        }
    }
}

/// A shared Argon2id hash for the test operator password `oper-secret`.
pub fn operator_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| ircd_core::auth::hash_password("oper-secret").unwrap())
}

/// A default operator entry matching any loopback client.
pub fn operator() -> OperatorConfig {
    OperatorConfig {
        name: "admin".to_owned(),
        host_mask: "*@127.0.0.1".to_owned(),
        password_hash: operator_hash().to_owned(),
    }
}

/// A running server instance backed by a temporary configuration and MOTD.
pub struct TestServer {
    port: u16,
    directory: tempfile::TempDir,
    config_path: PathBuf,
    motd_path: PathBuf,
    shutdown: Option<watch::Sender<bool>>,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

impl TestServer {
    /// Start a real TLS listener with the supplied configuration overrides.
    pub async fn start(certs: &TestCerts, customize: impl FnOnce(&mut Config)) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let motd_path = directory.path().join("motd");
        fs::write(&motd_path, "Test MOTD line\n").unwrap();

        let port = free_port();
        let mut config = Config::default();
        config.server.name = "irc.test".to_owned();
        config.server.description = "Test server".to_owned();
        config.server.network = "TestNet".to_owned();
        config.server.motd_file = Some(motd_path.clone());
        config.flood.enabled = false;
        config.listeners = vec![ListenerConfig {
            host: "127.0.0.1".to_owned(),
            port,
            tls: true,
            cert_file: Some(certs.server_cert()),
            key_file: Some(certs.server_key()),
            client_ca_file: Some(certs.ca()),
        }];
        customize(&mut config);
        config.validate().unwrap();

        let config_path = directory.path().join("ircd.toml");
        fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(ircd::run_with_shutdown(config_path.clone(), shutdown_rx));

        for _ in 0..200 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        Self {
            port,
            directory,
            config_path,
            motd_path,
            shutdown: Some(shutdown_tx),
            task: Some(task),
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn motd_path(&self) -> &Path {
        &self.motd_path
    }

    /// Ask the server to stop and wait for the runtime task to finish.
    pub async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
        if let Some(task) = self.task.take() {
            let _ = timeout(Duration::from_secs(5), task).await;
        }
    }

    /// Wait for the server to exit on its own and report whether it did so.
    /// Ask the runtime to stop, as SIGTERM would.
    #[allow(dead_code)]
    pub fn request_shutdown(&mut self) {
        if let Some(shutdown) = &self.shutdown {
            let _ = shutdown.send(true);
        }
    }

    /// Wait for the runtime to end and return how it ended: `Some(Ok(()))`
    /// for a clean stop, `Some(Err(text))` when it reported a failure, and
    /// `None` when it did not stop in time.
    #[allow(dead_code)]
    pub async fn exit_result(mut self) -> Option<Result<(), String>> {
        let task = self.task.take()?;
        match timeout(Duration::from_secs(5), task).await {
            Ok(Ok(result)) => Some(result.map_err(|error| format!("{error:#}"))),
            _ => None,
        }
    }

    pub async fn wait_for_exit(mut self) -> bool {
        let Some(task) = self.task.take() else {
            return false;
        };
        matches!(timeout(Duration::from_secs(5), task).await, Ok(Ok(Ok(()))))
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = &self.directory;
    }
}

/// An IRC client over a real post-quantum mutual-TLS socket.
pub struct TestClient {
    stream: TlsStream<TcpStream>,
    buffer: Vec<u8>,
}

impl TestClient {
    /// Connect with the named client certificate and wait for the listener.
    pub async fn connect(server: &TestServer, certs: &TestCerts, name: &str) -> Self {
        let config = ircd::tls::client_config(
            &certs.client_cert_named(name),
            &certs.client_key_named(name),
            &certs.ca(),
        )
        .unwrap();
        let connector = TlsConnector::from(Arc::new(config));

        let mut tcp = None;
        for _ in 0..200 {
            match TcpStream::connect(("127.0.0.1", server.port)).await {
                Ok(stream) => {
                    tcp = Some(stream);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
        let tcp = tcp.expect("the test listener never accepted a connection");
        let stream = connector
            .connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp)
            .await
            .unwrap();
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    /// Send one line, appending CR-LF.
    pub async fn send(&mut self, line: &str) {
        self.stream
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .unwrap();
    }

    /// Register with NICK, USER, and an optional PASS.
    pub async fn register(&mut self, nick: &str) {
        self.send(&format!("NICK {nick}")).await;
        self.send(&format!("USER {nick} 0 * :{nick}")).await;
        let lines = self.read_until_any(&[" 376 ", " 422 "]).await;
        assert!(
            lines.iter().any(|line| line.contains(" 001 ")),
            "registration did not produce a welcome burst: {lines:?}"
        );
    }

    /// Register after sending a server password.
    pub async fn register_with_password(&mut self, nick: &str, password: &str) {
        self.send(&format!("PASS {password}")).await;
        self.register(nick).await;
    }

    /// Read lines until one contains `needle`.
    pub async fn read_until(&mut self, needle: &str) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let line = self.read_line().await;
            let found = line.contains(needle);
            lines.push(line);
            if found {
                return lines;
            }
        }
    }

    /// Read lines until one contains any of `needles`.
    pub async fn read_until_any(&mut self, needles: &[&str]) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let line = self.read_line().await;
            let found = needles.iter().any(|needle| line.contains(needle));
            lines.push(line);
            if found {
                return lines;
            }
        }
    }

    /// Read lines until the first numeric `code` and return that line.
    pub async fn expect_numeric(&mut self, code: u16) -> String {
        let needle = format!(" {code:03}");
        self.read_until(&needle)
            .await
            .last()
            .cloned()
            .unwrap_or_default()
    }

    /// Read until the server closes the connection and return the lines seen.
    ///
    /// A timeout is a failure: this proves that the server closed the socket.
    pub async fn lines_until_closed(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut buffer = [0_u8; 4096];
        loop {
            while let Some(line) = self.take_line() {
                lines.push(line);
            }
            match timeout(Duration::from_secs(5), self.stream.read(&mut buffer)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return lines,
                Ok(Ok(count)) => self.buffer.extend_from_slice(&buffer[..count]),
                Err(_) => panic!("the server did not close the connection: {lines:?}"),
            }
        }
    }

    /// Collect every line that arrives within `duration`.
    pub async fn lines_for(&mut self, duration: Duration) -> Vec<String> {
        let deadline = tokio::time::Instant::now() + duration;
        let mut lines = Vec::new();
        loop {
            while let Some(line) = self.take_line() {
                lines.push(line);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let mut buffer = [0_u8; 4096];
            match timeout(deadline - now, self.stream.read(&mut buffer)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(count)) => self.buffer.extend_from_slice(&buffer[..count]),
            }
        }
        lines
    }

    /// Whether a line containing `needle` arrives within `duration`.
    pub async fn receives_within(&mut self, needle: &str, duration: Duration) -> bool {
        self.lines_for(duration)
            .await
            .iter()
            .any(|line| line.contains(needle))
    }

    async fn read_line(&mut self) -> String {
        loop {
            if let Some(line) = self.take_line() {
                return line;
            }
            let mut buffer = [0_u8; 4096];
            match timeout(Duration::from_secs(5), self.stream.read(&mut buffer)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    panic!(
                        "connection closed while waiting for a line; buffered={:?}",
                        { String::from_utf8_lossy(&self.buffer) }
                    );
                }
                Err(_) => panic!("timed out waiting for a line"),
                Ok(Ok(count)) => self.buffer.extend_from_slice(&buffer[..count]),
            }
        }
    }

    fn take_line(&mut self) -> Option<String> {
        let position = self.buffer.windows(2).position(|pair| pair == b"\r\n")?;
        let line: Vec<u8> = self.buffer.drain(..position + 2).collect();
        Some(String::from_utf8_lossy(&line[..position]).into_owned())
    }
}

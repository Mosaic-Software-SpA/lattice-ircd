//! End-to-end tests for the opt-in plaintext path and non-TLS rejection.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use support::{TestCerts, free_port};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

fn write_config(directory: &tempfile::TempDir, motd: &Path, port: u16) -> PathBuf {
    let config = directory.path().join("ircd.toml");
    let contents = format!(
        r#"
[server]
name = "irc.test"
description = "Test server"
network = "TestNet"
motd_file = "{}"

[[listen]]
host = "127.0.0.1"
port = {port}
tls = false

[access]
allow = ["*"]
deny = []
max_connections_per_ip = 5

[tls]
allow_insecure_plaintext = true
require_client_cert = true
handshake_timeout_s = 5

[flood]
enabled = false

[admin]
email = "admin@test"
"#,
        motd.display()
    );
    let mut file = std::fs::File::create(&config).unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    config
}

async fn connect_plain(port: u16) -> TcpStream {
    for _ in 0..100 {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
            return stream;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the plaintext listener did not start");
}

async fn read_until(stream: &mut TcpStream, needle: &str) -> String {
    let mut data = Vec::new();
    let mut buffer = [0_u8; 4096];
    for _ in 0..100 {
        if String::from_utf8_lossy(&data).contains(needle) {
            break;
        }
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
            .await
            .expect("read timed out")
            .expect("read failed");
        if read == 0 {
            break;
        }
        data.extend_from_slice(&buffer[..read]);
    }
    String::from_utf8_lossy(&data).into_owned()
}

#[tokio::test]
async fn an_opt_in_plaintext_listener_still_speaks_irc() {
    let directory = tempfile::tempdir().unwrap();
    let motd = directory.path().join("motd");
    std::fs::write(&motd, "Welcome\n").unwrap();
    let port = free_port();
    let config = write_config(&directory, &motd, port);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(ircd::run_with_shutdown(config, shutdown_rx));

    let mut stream = connect_plain(port).await;
    stream
        .write_all(b"NICK carol\r\nUSER carol 0 * :Carol\r\n")
        .await
        .unwrap();
    let welcome = read_until(&mut stream, " 001 ").await;
    assert!(welcome.contains(" 001 "), "no welcome burst: {welcome}");

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

#[tokio::test]
async fn a_non_tls_client_is_rejected_by_the_tls_listener() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    let directory = tempfile::tempdir().unwrap();
    let motd = directory.path().join("motd");
    std::fs::write(&motd, "Welcome\n").unwrap();
    let port = free_port();
    let config = directory.path().join("ircd.toml");
    let contents = format!(
        r#"
[server]
name = "irc.test"
description = "Test server"
network = "TestNet"
motd_file = "{}"

[[listen]]
host = "127.0.0.1"
port = {port}
tls = true
cert_file = "{}"
key_file = "{}"
client_ca_file = "{}"

[tls]
allow_insecure_plaintext = false
require_client_cert = true
handshake_timeout_s = 2

[flood]
enabled = false

[admin]
email = "admin@test"
"#,
        motd.display(),
        certs.server_cert().display(),
        certs.server_key().display(),
        certs.ca().display()
    );
    let mut file = std::fs::File::create(&config).unwrap();
    file.write_all(contents.as_bytes()).unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(ircd::run_with_shutdown(config, shutdown_rx));

    let mut stream = connect_plain(port).await;
    // Speak plaintext IRC to the TLS listener. It must never answer in IRC
    // and must close the connection; a timeout is a failure.
    stream
        .write_all(b"NICK mallory\r\nUSER mallory 0 * :m\r\nPING x\r\n")
        .await
        .unwrap();
    let mut received = Vec::new();
    let mut buffer = [0_u8; 256];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(count)) => received.extend_from_slice(&buffer[..count]),
            Err(_) => panic!("the TLS listener kept a plaintext connection open"),
        }
    }
    let text = String::from_utf8_lossy(&received);
    for forbidden in [" 001 ", "PONG", "mallory", "NOTICE", "ERROR"] {
        assert!(
            !text.contains(forbidden),
            "the TLS listener answered a plaintext client in IRC: {text:?}"
        );
    }

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

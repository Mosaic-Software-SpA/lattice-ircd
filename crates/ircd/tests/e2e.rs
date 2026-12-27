//! End-to-end tests through the real TLS listener and runtime.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ircd::tls::{certificate_fingerprint_hex, client_config, load_certificates};
use rustls::pki_types::ServerName;
use support::{TestCerts, free_port};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

fn write_config(
    certs: &TestCerts,
    port: u16,
    motd: &Path,
    revoked: &[String],
) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("ircd.toml");
    let fingerprints = revoked
        .iter()
        .map(|value| format!("\"{value}\""))
        .collect::<Vec<_>>()
        .join(", ");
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

[access]
allow = ["*"]
deny = []
max_connections_per_ip = 5

[tls]
allow_insecure_plaintext = false
require_client_cert = true
handshake_timeout_s = 5
revoked_fingerprints = [{fingerprints}]

[flood]
enabled = false

[admin]
email = "admin@test"
"#,
        motd.display(),
        certs.server_cert().display(),
        certs.server_key().display(),
        certs.ca().display(),
    );
    let mut file = std::fs::File::create(&config).unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    (directory, config)
}

async fn connect(connector: &TlsConnector, port: u16) -> TlsStream<TcpStream> {
    for _ in 0..100 {
        if let Ok(tcp) = TcpStream::connect(("127.0.0.1", port)).await
            && let Ok(stream) = connector
                .connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp)
                .await
        {
            return stream;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the server did not accept a TLS connection");
}

async fn read_until(stream: &mut TlsStream<TcpStream>, needle: &str) -> String {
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
async fn two_tls_clients_register_join_and_exchange_a_channel_message() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    let motd_dir = tempfile::tempdir().unwrap();
    let motd = motd_dir.path().join("motd");
    std::fs::write(&motd, "Welcome\n").unwrap();
    let port = free_port();
    let (_config_dir, config_path) = write_config(&certs, port, &motd, &[]);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(ircd::run_with_shutdown(config_path, shutdown_rx));

    // Each client uses its own certificate: registration with a certificate
    // that already owns a live session replaces that session.
    let alice_connector = TlsConnector::from(Arc::new(
        client_config(
            &certs.client_cert_named("alice"),
            &certs.client_key_named("alice"),
            &certs.ca(),
        )
        .unwrap(),
    ));
    let bob_connector = TlsConnector::from(Arc::new(
        client_config(
            &certs.client_cert_named("bob"),
            &certs.client_key_named("bob"),
            &certs.ca(),
        )
        .unwrap(),
    ));
    let mut alice = connect(&alice_connector, port).await;
    alice
        .write_all(b"NICK alice\r\nUSER alice 0 * :Alice\r\n")
        .await
        .unwrap();
    let welcome = read_until(&mut alice, " 001 ").await;
    assert!(welcome.contains(" 001 "), "no welcome burst: {welcome}");
    alice.write_all(b"JOIN #room\r\n").await.unwrap();
    let joined = read_until(&mut alice, " 366 ").await;
    assert!(joined.contains("#room"));

    let mut bob = connect(&bob_connector, port).await;
    bob.write_all(b"NICK bob\r\nUSER bob 0 * :Bob\r\n")
        .await
        .unwrap();
    let bob_welcome = read_until(&mut bob, " 001 ").await;
    assert!(bob_welcome.contains(" 001 "));
    bob.write_all(b"JOIN #room\r\n").await.unwrap();
    let _ = read_until(&mut bob, " 366 ").await;
    let _ = read_until(&mut alice, "JOIN #room").await;

    alice
        .write_all(b"PRIVMSG #room :hello from alice\r\n")
        .await
        .unwrap();
    let delivered = read_until(&mut bob, "hello from alice").await;
    assert!(
        delivered.contains("PRIVMSG #room") && delivered.contains("hello from alice"),
        "bob did not receive the message: {delivered}"
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

#[tokio::test]
async fn a_revoked_client_certificate_is_refused_after_the_handshake() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    let certificate = load_certificates(&certs.client_cert()).unwrap().remove(0);
    let fingerprint = format!("sha256:{}", certificate_fingerprint_hex(&certificate));

    let motd_dir = tempfile::tempdir().unwrap();
    let motd = motd_dir.path().join("motd");
    std::fs::write(&motd, "Welcome\n").unwrap();
    let port = free_port();
    let (_config_dir, config_path) = write_config(&certs, port, &motd, &[fingerprint]);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(ircd::run_with_shutdown(config_path, shutdown_rx));

    let connector = TlsConnector::from(Arc::new(
        client_config(&certs.client_cert(), &certs.client_key(), &certs.ca()).unwrap(),
    ));
    let mut stream = connect(&connector, port).await;
    let data = read_until(&mut stream, "revoked").await;
    assert!(
        !data.contains(" 001 "),
        "a revoked client registered: {data}"
    );
    assert!(
        data.contains("revoked"),
        "expected a revocation error: {data}"
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

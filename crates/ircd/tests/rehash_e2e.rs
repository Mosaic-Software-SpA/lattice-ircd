//! REHASH must apply revocations to live sessions and reload TLS material,
//! and must keep the running configuration when the new one is unusable.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use ircd::tls::{certificate_fingerprint_hex, client_config, load_certificates};
use rustls::pki_types::ServerName;
use support::{TestCerts, TestClient, TestServer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn fingerprint_line(certs: &TestCerts, name: &str) -> String {
    let certificate = load_certificates(&certs.client_cert_named(name))
        .unwrap()
        .remove(0);
    format!("sha256:{}\n", certificate_fingerprint_hex(&certificate))
}

async fn oper(server: &TestServer, certs: &TestCerts) -> TestClient {
    let mut alice = TestClient::connect(server, certs, "alice").await;
    alice.register("alice").await;
    alice.send("OPER admin oper-secret").await;
    assert!(alice.expect_numeric(381).await.contains(" 381"));
    let _ = alice.read_until("MODE alice").await;
    alice
}

/// Try to register with the given credential; return everything received
/// until the server closes the connection or stops talking.
async fn attempt_registration(port: u16, certs: &TestCerts, name: &str) -> String {
    let config = client_config(
        &certs.client_cert_named(name),
        &certs.client_key_named(name),
        &certs.ca(),
    )
    .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let Ok(mut stream) = connector
        .connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp)
        .await
    else {
        return String::new();
    };
    let _ = stream
        .write_all(format!("NICK {name}\r\nUSER {name} 0 * :{name}\r\n").as_bytes())
        .await;
    let mut received = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer)).await {
            Ok(Ok(count)) if count > 0 => {
                received.extend_from_slice(&buffer[..count]);
                if String::from_utf8_lossy(&received).contains(" 376 ") {
                    break;
                }
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&received).into_owned()
}

#[tokio::test]
async fn rehash_disconnects_a_session_whose_certificate_was_just_revoked() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::shared();
    let directory = tempfile::tempdir().unwrap();
    let revoked = directory.path().join("revoked.txt");
    std::fs::write(&revoked, "").unwrap();
    let server = TestServer::start(certs, |config| {
        config.operators.push(support::operator());
        config.tls.revocation_file = Some(revoked.clone());
    })
    .await;

    let mut alice = oper(&server, certs).await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;
    let mut carol = TestClient::connect(&server, certs, "carol").await;
    carol.register("carol").await;

    std::fs::write(&revoked, fingerprint_line(certs, "bob")).unwrap();
    alice.send("REHASH").await;
    assert!(alice.expect_numeric(382).await.contains(" 382"));

    let last_words = bob.lines_until_closed().await;
    assert!(
        last_words
            .iter()
            .any(|line| line.starts_with("ERROR") && line.contains("revoked")),
        "{last_words:?}"
    );

    // Sessions whose certificates are not listed are untouched.
    carol.send("PING still-here").await;
    let _ = carol.read_until("still-here").await;
    alice.send("WHOIS bob").await;
    assert!(alice.expect_numeric(401).await.contains(" 401"));
}

#[tokio::test]
async fn rehash_with_an_invalid_revocation_file_keeps_existing_sessions() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::shared();
    let directory = tempfile::tempdir().unwrap();
    let revoked = directory.path().join("revoked.txt");
    std::fs::write(&revoked, "").unwrap();
    let server = TestServer::start(certs, |config| {
        config.operators.push(support::operator());
        config.tls.revocation_file = Some(revoked.clone());
    })
    .await;
    let mut alice = oper(&server, certs).await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;

    std::fs::write(&revoked, "not-a-fingerprint\n").unwrap();
    alice.send("REHASH").await;
    assert!(alice.expect_numeric(382).await.contains(" 382"));
    tokio::time::sleep(Duration::from_millis(200)).await;

    bob.send("PING still-here").await;
    let _ = bob.read_until("still-here").await;
}

#[tokio::test]
async fn rehash_reloads_the_client_ca_and_refuses_the_old_one() {
    if !support::require_mldsa() {
        return;
    }
    let old = TestCerts::generate();
    let new = TestCerts::generate();
    let directory = tempfile::tempdir().unwrap();
    let client_ca = directory.path().join("client-ca.pem");
    std::fs::copy(old.ca(), &client_ca).unwrap();
    let server = TestServer::start(&old, |config| {
        config.operators.push(support::operator());
        config.listeners[0].client_ca_file = Some(client_ca.clone());
    })
    .await;
    let mut alice = oper(&server, &old).await;

    std::fs::copy(new.ca(), &client_ca).unwrap();
    alice.send("REHASH").await;
    assert!(alice.expect_numeric(382).await.contains(" 382"));
    tokio::time::sleep(Duration::from_millis(300)).await;

    // A credential from the removed CA no longer authenticates.
    let refused = attempt_registration(server.port(), &old, "bob").await;
    assert!(!refused.contains(" 001 "), "{refused}");
}

#[tokio::test]
async fn rehash_with_unreadable_tls_material_keeps_the_previous_tls_configuration() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    let directory = tempfile::tempdir().unwrap();
    let client_ca = directory.path().join("client-ca.pem");
    std::fs::copy(certs.ca(), &client_ca).unwrap();
    let server = TestServer::start(&certs, |config| {
        config.operators.push(support::operator());
        config.listeners[0].client_ca_file = Some(client_ca.clone());
    })
    .await;
    let mut alice = oper(&server, &certs).await;

    std::fs::write(&client_ca, "this is not a certificate\n").unwrap();
    alice.send("REHASH").await;
    assert!(alice.expect_numeric(382).await.contains(" 382"));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let accepted = attempt_registration(server.port(), &certs, "bob").await;
    assert!(accepted.contains(" 001 "), "{accepted}");
}

#[tokio::test]
async fn idle_sockets_beyond_the_per_address_handshake_cap_are_closed_at_once() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::shared();
    let server = TestServer::start(certs, |config| {
        config.access.max_connections_per_ip = 3;
        config.tls.handshake_timeout_s = 30;
    })
    .await;

    // Three sockets that never speak TLS occupy every handshake slot.
    let mut idle = Vec::new();
    for _ in 0..3 {
        idle.push(
            TcpStream::connect(("127.0.0.1", server.port()))
                .await
                .unwrap(),
        );
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut extra = TcpStream::connect(("127.0.0.1", server.port()))
        .await
        .unwrap();
    let mut buffer = [0_u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut buffer)).await;
    assert!(
        matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
        "a socket beyond the cap was left open: {closed:?}"
    );

    // Releasing the slots lets a real client in.
    drop(idle);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
}

#[tokio::test]
async fn the_health_check_passes_while_listening_and_fails_once_the_server_is_gone() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::shared();
    let server = TestServer::start(certs, |_| {}).await;
    let config_path = server.config_path().to_path_buf();

    ircd::healthcheck(&config_path).await.unwrap();

    // The same configuration on a port nothing listens on must fail.
    let unused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_port = unused.local_addr().unwrap().port();
    drop(unused);
    let text = std::fs::read_to_string(&config_path).unwrap();
    let moved = text.replace(
        &format!("port = {}", server.port()),
        &format!("port = {unused_port}"),
    );
    assert_ne!(text, moved);
    let directory = tempfile::tempdir().unwrap();
    let copy = directory.path().join("ircd.toml");
    std::fs::write(&copy, moved).unwrap();
    let error = ircd::healthcheck(&copy).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("is not accepting connections"),
        "{error:#}"
    );
}

#[tokio::test]
async fn the_health_check_fails_for_a_missing_or_invalid_configuration() {
    let missing = std::path::Path::new("/nonexistent/ircd.toml");
    assert!(ircd::healthcheck(missing).await.is_err());

    let directory = tempfile::tempdir().unwrap();
    let invalid = directory.path().join("ircd.toml");
    std::fs::write(&invalid, "this is not = [valid").unwrap();
    assert!(ircd::healthcheck(&invalid).await.is_err());
}

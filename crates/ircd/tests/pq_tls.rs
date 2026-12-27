//! M0 acceptance tests: mandatory post-quantum mutual TLS.
//!
//! These tests prove, against real sockets, that:
//! - TLS 1.3 negotiates X25519MLKEM768;
//! - the server requires an ML-DSA client certificate;
//! - a client without a certificate and a classical-only client are rejected;
//! - certificate fingerprints are stable and usable for revocation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::error::Error;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use ircd::tls::{
    TLS13_ONLY, certificate_fingerprint, certificate_fingerprint_hex, client_config, is_revoked,
    load_certificates, load_private_key, load_root_store, post_quantum_provider, server_config,
};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use support::TestCerts;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

type BoxError = Box<dyn Error + Send + Sync>;

#[tokio::test]
async fn tls13_with_x25519_mlkem768_and_mldsa_client_auth_completes() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    let server =
        Arc::new(server_config(&certs.server_cert(), &certs.server_key(), &certs.ca()).unwrap());
    let client =
        Arc::new(client_config(&certs.client_cert(), &certs.client_key(), &certs.ca()).unwrap());
    let expected = certificate_fingerprint(
        load_certificates(&certs.client_cert())
            .unwrap()
            .first()
            .unwrap(),
    );

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server);
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let mut tls = acceptor.accept(tcp).await?;
        let (_, conn) = tls.get_ref();
        let group = conn
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        let peer = conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(certificate_fingerprint);
        let mut buf = [0_u8; 4];
        tls.read_exact(&mut buf).await?;
        Ok::<_, BoxError>((group, peer))
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let connector = TlsConnector::from(client);
    let mut tls = connector
        .connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "the session must use the hybrid post-quantum group"
    );
    tls.write_all(b"ping").await.unwrap();

    let (group, peer) = server_task.await.unwrap().unwrap();
    assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
    assert_eq!(
        peer,
        Some(expected),
        "the server must see the client certificate fingerprint"
    );
}

#[tokio::test]
async fn connection_without_client_certificate_is_rejected() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    let server =
        Arc::new(server_config(&certs.server_cert(), &certs.server_key(), &certs.ca()).unwrap());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server);
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        match tokio::time::timeout(Duration::from_secs(5), acceptor.accept(tcp)).await {
            Ok(Ok(_)) => Ok::<(), BoxError>(()),
            Ok(Err(error)) => Err::<(), BoxError>(Box::new(error)),
            Err(error) => Err::<(), BoxError>(Box::new(error)),
        }
    });

    let client = ClientConfig::builder_with_provider(Arc::new(post_quantum_provider()))
        .with_protocol_versions(TLS13_ONLY)
        .unwrap()
        .with_root_certificates(load_root_store(&certs.ca()).unwrap())
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let client_result = tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp),
    )
    .await;

    assert!(
        server_task.await.unwrap().is_err(),
        "the server accepted a client without a certificate"
    );
    let _ = client_result;
}

#[tokio::test]
async fn classical_only_client_is_rejected() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    let server =
        Arc::new(server_config(&certs.server_cert(), &certs.server_key(), &certs.ca()).unwrap());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server);
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        match tokio::time::timeout(Duration::from_secs(5), acceptor.accept(tcp)).await {
            Ok(Ok(_)) => Ok::<(), BoxError>(()),
            Ok(Err(error)) => Err::<(), BoxError>(Box::new(error)),
            Err(error) => Err::<(), BoxError>(Box::new(error)),
        }
    });

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let client = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(TLS13_ONLY)
        .unwrap()
        .with_root_certificates(load_root_store(&certs.ca()).unwrap())
        .with_client_auth_cert(
            load_certificates(&certs.client_cert()).unwrap(),
            load_private_key(&certs.client_key()).unwrap(),
        )
        .unwrap();
    let connector = TlsConnector::from(Arc::new(client));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let client_result = tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp),
    )
    .await;

    assert!(
        server_task.await.unwrap().is_err(),
        "the server accepted a classical-only key exchange"
    );
    assert!(
        client_result.is_err() || client_result.unwrap().is_err(),
        "the classical-only client must not complete the handshake"
    );
}

#[test]
fn certificate_fingerprint_is_sha256_and_revocation_matches() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    let cert = load_certificates(&certs.client_cert()).unwrap().remove(0);
    let fingerprint = certificate_fingerprint(&cert);
    let hex = certificate_fingerprint_hex(&cert);

    assert_eq!(hex.len(), 64);
    assert!(
        hex.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    assert!(is_revoked(&[fingerprint], &fingerprint));
    assert!(!is_revoked(&[fingerprint], &[0_u8; 32]));
}

#[test]
fn generated_server_certificate_uses_mldsa65() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    let output = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(certs.server_cert())
        .args(["-noout", "-text"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Signature Algorithm: ML-DSA-65"));
    assert!(text.contains("DNS:localhost"));
}

/// Run one handshake between `server` and a client built from the default
/// (unrestricted-signature) provider that still offers only the hybrid group,
/// presenting the named credential. Returns whether the server accepted.
async fn server_accepts_client_credential(certs: &TestCerts, stem: &str) -> bool {
    let server =
        Arc::new(server_config(&certs.server_cert(), &certs.server_key(), &certs.ca()).unwrap());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server);
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        matches!(
            tokio::time::timeout(Duration::from_secs(5), acceptor.accept(tcp)).await,
            Ok(Ok(_))
        )
    });

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let client = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(TLS13_ONLY)
        .unwrap()
        .with_root_certificates(load_root_store(&certs.ca()).unwrap())
        .with_client_auth_cert(
            load_certificates(&certs.client_cert_named(stem)).unwrap(),
            load_private_key(&certs.client_key_named(stem)).unwrap(),
        )
        .unwrap();
    let connector = TlsConnector::from(Arc::new(client));
    let tcp = TcpStream::connect(addr).await.unwrap();
    if let Ok(Ok(mut tls)) = tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp),
    )
    .await
    {
        // TLS 1.3 clients finish before the server validates the certificate;
        // push a byte so the alert surfaces.
        let _ = tls.write_all(b"x").await;
    }
    server_task.await.unwrap()
}

#[test]
fn the_provider_verifies_only_mldsa65_signatures() {
    let provider = post_quantum_provider();
    let algorithms = provider.signature_verification_algorithms;
    assert_eq!(algorithms.all.len(), 1);
    assert_eq!(algorithms.mapping.len(), 1);
    assert_eq!(algorithms.mapping[0].0, rustls::SignatureScheme::ML_DSA_65);
}

#[tokio::test]
async fn an_mldsa65_client_is_accepted_by_the_same_unrestricted_client_stack() {
    if !support::require_mldsa() {
        return;
    }
    // Control for the refusal tests below: the helper itself can succeed.
    let certs = TestCerts::generate();
    assert!(server_accepts_client_credential(&certs, "alice").await);
}

#[tokio::test]
async fn a_classical_ecdsa_client_certificate_from_the_trusted_ca_is_refused() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    certs.issue_with_key(
        "ecdsa",
        false,
        &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    );
    assert!(
        !server_accepts_client_credential(&certs, "ecdsa").await,
        "the server accepted an ECDSA client certificate"
    );
}

#[tokio::test]
async fn an_mldsa44_client_certificate_from_the_trusted_ca_is_refused() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    certs.issue_with_key("weak", false, &["-algorithm", "ML-DSA-44"]);
    assert!(
        !server_accepts_client_credential(&certs, "weak").await,
        "the server accepted an ML-DSA-44 client certificate"
    );
}

#[test]
fn a_server_credential_that_is_not_mldsa65_is_refused_at_load_time() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    certs.issue_with_key(
        "classical-server",
        true,
        &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    );
    let error = server_config(
        &certs.client_cert_named("classical-server"),
        &certs.client_key_named("classical-server"),
        &certs.ca(),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("ML-DSA-65"), "{error:#}");
}

#[test]
fn a_client_credential_that_is_not_mldsa65_is_refused_at_load_time() {
    if !support::require_mldsa() {
        return;
    }
    let certs = TestCerts::generate();
    certs.issue_with_key("weak", false, &["-algorithm", "ML-DSA-44"]);
    let error = client_config(
        &certs.client_cert_named("weak"),
        &certs.client_key_named("weak"),
        &certs.ca(),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("ML-DSA-65"), "{error:#}");
}

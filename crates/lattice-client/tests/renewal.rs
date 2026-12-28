//! Renewal integration with a local TLS registrar mock.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ml_dsa::pkcs8::EncodePublicKey;
use ml_dsa::{Keypair, MlDsa65, SigningKey, Verifier};
use pkcs8::{DecodePublicKey, EncodePrivateKey, LineEnding};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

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

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

struct ClientCredential {
    key: SigningKey<MlDsa65>,
    spki_pem: String,
    certificate_pem: String,
    ca_pem: String,
}

fn issue_initial_credential(directory: &Path, ca_dir: &Path) -> ClientCredential {
    let key = SigningKey::<MlDsa65>::from_seed(&[21_u8; 32].into());
    let spki_pem = key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let spki_path = directory.join("alice-spki.pem");
    fs::write(&spki_path, &spki_pem).unwrap();
    let cert_path = directory.join("alice.pem");
    ircd_cert::sign_public_key(ca_dir, "alice", &spki_path, 30, Some(&cert_path)).unwrap();
    ClientCredential {
        key,
        spki_pem,
        certificate_pem: fs::read_to_string(&cert_path).unwrap(),
        ca_pem: fs::read_to_string(ca_dir.join("ca.pem")).unwrap(),
    }
}

fn server_config() -> (TlsAcceptor, String) {
    let subject_alt_names = vec!["127.0.0.1".to_owned()];
    let generated = rcgen::generate_simple_self_signed(subject_alt_names).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        generated.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    (TlsAcceptor::from(Arc::new(config)), generated.cert.pem())
}

async fn read_request(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> (String, Vec<u8>) {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await.unwrap();
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        assert!(buffer.len() < 65_536);
    }
    let header_end = buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + 4;
    let headers = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let path = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap()
        .to_owned();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buffer.len() < header_end + content_length {
        let read = stream.read(&mut chunk).await.unwrap();
        assert_ne!(read, 0);
        buffer.extend_from_slice(&chunk[..read]);
    }
    (
        path,
        buffer[header_end..header_end + content_length].to_vec(),
    )
}

async fn respond(stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>, body: &str) {
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
}

struct Renewal {
    outcome: anyhow::Result<lattice_client::renew::RenewOutcome>,
    /// Fingerprint of the certificate the registrar returned.
    issued: String,
    /// The installed certificate after the attempt.
    installed: String,
    /// The certificate installed before the attempt.
    original: String,
}

#[tokio::test]
async fn a_client_renews_its_certificate_when_the_registrar_is_mounted_under_a_path_prefix() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let renewal = renew_with(false).await;
    let outcome = renewal.outcome.unwrap();
    assert_eq!(outcome.fingerprint, renewal.issued);
    assert!(outcome.not_after > SystemTime::now() + Duration::from_secs(29 * 86_400));
    assert!(renewal.installed.contains("BEGIN CERTIFICATE"));
    assert_ne!(renewal.installed, renewal.original);
}

#[tokio::test]
async fn a_renewed_certificate_the_pinned_ca_did_not_sign_is_refused_and_not_installed() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    // Same account, same key, same issuer name and the pinned CA in the
    // response: only the signature gives the impostor away.
    let renewal = renew_with(true).await;
    let error = format!("{:#}", renewal.outcome.unwrap_err());
    assert!(error.contains("not signed by the pinned CA"), "{error}");
    assert_eq!(renewal.installed, renewal.original);
}

/// Run one renewal; `impostor` signs with another CA of the same name.
async fn renew_with(impostor: bool) -> Renewal {
    let directory = tempfile::tempdir().unwrap();
    let ca_dir = directory.path().join("ca");
    ircd_cert::init_ca(&ca_dir, "Renewal Test CA", 1).unwrap();
    let credential = issue_initial_credential(directory.path(), &ca_dir);

    let (acceptor, server_pem) = server_config();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ca_dir_for_server = if impostor {
        let other = directory.path().join("other-ca");
        ircd_cert::init_ca(&other, "Renewal Test CA", 1).unwrap();
        other
    } else {
        ca_dir.clone()
    };
    let credential_for_server = ClientCredential {
        key: SigningKey::<MlDsa65>::from_seed(&[21_u8; 32].into()),
        spki_pem: credential.spki_pem.clone(),
        certificate_pem: credential.certificate_pem.clone(),
        ca_pem: credential.ca_pem.clone(),
    };
    let server = tokio::spawn(async move {
        let mut issued = None;
        for _ in 0..2 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let (path, body) = read_request(&mut tls).await;
            if path == "/register/api/renew/challenge" {
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(request["account"], "alice");
                let response = serde_json::json!({
                    "nonce": "b".repeat(64),
                    "difficulty": 18,
                    "expires_at": unix_now() + 600,
                });
                respond(&mut tls, &response.to_string()).await;
            } else if path == "/register/api/renew" {
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(request["account"], "alice");
                let message = format!(
                    "lattice-renew-v1\nalice\n{}",
                    request["nonce"].as_str().unwrap()
                );
                let signature = hex_decode(request["signature"].as_str().unwrap());
                let key = ml_dsa::VerifyingKey::<MlDsa65>::from_public_key_pem(
                    &credential_for_server.spki_pem,
                )
                .unwrap();
                key.verify(
                    message.as_bytes(),
                    &ml_dsa::Signature::<MlDsa65>::try_from(signature.as_slice()).unwrap(),
                )
                .unwrap();

                let spki_path = ca_dir_for_server.join("renew-spki.pem");
                fs::write(&spki_path, &credential_for_server.spki_pem).unwrap();
                let cert_path = ca_dir_for_server.join("renewed.pem");
                ircd_cert::sign_public_key(
                    &ca_dir_for_server,
                    "alice",
                    &spki_path,
                    30,
                    Some(&cert_path),
                )
                .unwrap();
                let certificate_pem = fs::read_to_string(&cert_path).unwrap();
                let info = lattice_client::cert::inspect_certificate(&cert_path).unwrap();
                let expires_at =
                    info.not_after.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
                let response = serde_json::json!({
                    "account": "alice",
                    "certificate_pem": certificate_pem,
                    "ca_pem": credential_for_server.ca_pem,
                    "fingerprint": lattice_client::cert::fingerprint(&info.der),
                    "expires_at": expires_at,
                });
                issued = Some(lattice_client::cert::fingerprint(&info.der));
                respond(&mut tls, &response.to_string()).await;
            } else {
                panic!("unexpected path {path}");
            }
        }
        issued
    });

    let config_dir = directory.path().join("client");
    fs::create_dir_all(&config_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(config_dir.join("alice.pem"), &credential.certificate_pem).unwrap();
    fs::write(
        config_dir.join("alice-key.pem"),
        credential
            .key
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    fs::write(config_dir.join("ca.pem"), &credential.ca_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            config_dir.join("alice-key.pem"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let config = lattice_client::ClientConfig {
        account: "alice".to_owned(),
        server: "127.0.0.1:6697".to_owned(),
        registrar: format!("https://127.0.0.1:{port}/register"),
        listen: "127.0.0.1:6667".to_owned(),
        certificate: "alice.pem".to_owned(),
        private_key: "alice-key.pem".to_owned(),
        ca: "ca.pem".to_owned(),
        renew_before_days: 10,
        check_interval_hours: 6,
        max_connections: 8,
        openssl: "openssl".to_owned(),
        local_password: None,
    };

    let certificate: ureq::tls::Certificate<'static> =
        ureq::tls::Certificate::from_pem(server_pem.as_bytes()).unwrap();
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(vec![certificate].into())
        .build();
    let agent = ureq::Agent::new_with_config(ureq::Agent::config_builder().tls_config(tls).build());
    let outcome = tokio::task::spawn_blocking({
        let config = config.clone();
        let directory = config_dir.clone();
        move || lattice_client::renew::renew_now_with_agent(&config, &directory, &agent)
    })
    .await
    .unwrap();
    Renewal {
        outcome,
        issued: server.await.unwrap().unwrap(),
        installed: fs::read_to_string(config_dir.join("alice.pem")).unwrap(),
        original: credential.certificate_pem,
    }
}

fn hex_decode(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

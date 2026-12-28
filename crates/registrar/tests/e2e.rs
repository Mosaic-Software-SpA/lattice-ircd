//! Full signing-flow tests against a real ML-DSA CA and the system OpenSSL.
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
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;

use ml_dsa::{Keypair, MlDsa65, SigningKey};
use pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use registrar::challenge;
use registrar::config::SignerConfig;
use registrar::issuer::CertificateIssuer;
use registrar::protocol::{
    self, ErrorCode, Purpose, RegisterRequest, RenewRequest, SignerRequest, SignerResponse,
    registration_message, renewal_message, sign_with_key,
};
use registrar::signer::Signer;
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

fn config(directory: &Path, ca_dir: &Path) -> SignerConfig {
    SignerConfig {
        database: directory.join("signer.db"),
        ca_dir: ca_dir.to_path_buf(),
        socket: directory.join("signer.sock"),
        openssl: "openssl".to_owned(),
        certificate_days: 30,
        renew_before_days: 10,
        min_renew_interval_days: 0,
        global_daily_accounts: 200,
        pow_difficulty: 8,
        challenge_ttl_seconds: 600,
        min_challenge_age_seconds: 0,
        allow_revoked_import: false,
        revocation_file: Some(directory.join("revoked.txt")),
    }
}

fn challenge_for(signer: &Signer, account: &str, purpose: Purpose) -> (String, u8) {
    match signer.handle(SignerRequest::Challenge {
        account: account.to_owned(),
        purpose,
    }) {
        SignerResponse::Challenge { challenge } => (challenge.nonce, challenge.difficulty),
        other => panic!("unexpected challenge response: {other:?}"),
    }
}

struct Registered {
    account: String,
    key: SigningKey<MlDsa65>,
    certificate: String,
}

fn register(signer: &Signer, account: &str) -> Registered {
    let key = SigningKey::<MlDsa65>::from_seed(&[11_u8; 32].into());
    let spki = key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let parsed = protocol::parse_spki_pem(&spki).unwrap();
    let (nonce, difficulty) = challenge_for(signer, account, Purpose::Register);
    let solution = challenge::solve(account, &nonce, difficulty).unwrap();
    let message = registration_message(account, &nonce, &parsed.spki_sha256);
    let signature = registrar::hex::encode(sign_with_key(&key, message.as_bytes()).unwrap());
    let request = RegisterRequest {
        account: account.to_owned(),
        spki_pem: spki,
        signature,
        nonce,
        pow_solution: solution,
    };
    match signer.handle(SignerRequest::register(&request)) {
        SignerResponse::Issued { certificate } => Registered {
            account: account.to_owned(),
            key,
            certificate: certificate.certificate_pem,
        },
        other => panic!("registration failed: {other:?}"),
    }
}

#[test]
fn a_browser_key_can_register_and_renew_a_real_ml_dsa_certificate() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let ca_dir = directory.path().join("ca");
    ircd_cert::init_ca(&ca_dir, "Registrar Test CA", 1).unwrap();
    let signer = Signer::open(config(directory.path(), &ca_dir)).unwrap();

    let registered = register(&signer, "alice");
    let cert_path = directory.path().join("alice.pem");
    fs::write(&cert_path, &registered.certificate).unwrap();

    let verification = Command::new("openssl")
        .args(["verify", "-CAfile"])
        .arg(ca_dir.join("ca.pem"))
        .args(["-purpose", "sslclient"])
        .arg(&cert_path)
        .output()
        .unwrap();
    assert!(
        verification.status.success(),
        "{}",
        String::from_utf8_lossy(&verification.stderr)
    );

    let embedded = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&cert_path)
        .args(["-pubkey", "-noout"])
        .output()
        .unwrap();
    assert!(embedded.status.success());
    let expected = registered
        .key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&embedded.stdout)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>(),
        expected
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
    );

    // Renewal uses the same key and produces a different certificate.
    let (nonce, _) = challenge_for(&signer, &registered.account, Purpose::Renew);
    let message = renewal_message(&registered.account, &nonce);
    let signature =
        registrar::hex::encode(sign_with_key(&registered.key, message.as_bytes()).unwrap());
    let renewal = RenewRequest {
        account: registered.account.clone(),
        nonce,
        signature,
    };
    let renewed = match signer.handle(SignerRequest::renew(&renewal)) {
        SignerResponse::Issued { certificate } => certificate,
        other => panic!("renewal failed: {other:?}"),
    };
    assert_ne!(
        renewed.fingerprint,
        ircd_cert::fingerprint(&cert_path).unwrap()
    );
    let renewed_path = directory.path().join("alice-renewed.pem");
    fs::write(&renewed_path, &renewed.certificate_pem).unwrap();
    let verification = Command::new("openssl")
        .args(["verify", "-CAfile"])
        .arg(ca_dir.join("ca.pem"))
        .args(["-purpose", "sslclient"])
        .arg(&renewed_path)
        .output()
        .unwrap();
    assert!(
        verification.status.success(),
        "{}",
        String::from_utf8_lossy(&verification.stderr)
    );
}

#[cfg(unix)]
#[test]
fn registration_signing_uses_the_openssl_binary_named_in_the_signer_configuration() {
    use std::os::unix::fs::PermissionsExt;

    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let ca_dir = directory.path().join("ca");
    ircd_cert::init_ca(&ca_dir, "Registrar Test CA", 1).unwrap();

    let marker = directory.path().join("openssl-invoked");
    let wrapper = directory.path().join("openssl-wrapper");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nprintf 'called\\n' >> '{}'\nexec openssl \"$@\"\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let mut settings = config(directory.path(), &ca_dir);
    settings.openssl = wrapper.to_str().unwrap().to_owned();
    let signer = Signer::open(settings).unwrap();

    let registered = register(&signer, "carol");
    assert!(registered.certificate.contains("BEGIN CERTIFICATE"));
    assert!(
        marker.exists(),
        "certificate issuance must use the configured OpenSSL binary, not PATH"
    );
}

#[test]
fn a_revoked_account_cannot_request_a_renewal_challenge() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let ca_dir = directory.path().join("ca");
    ircd_cert::init_ca(&ca_dir, "Registrar Test CA", 1).unwrap();
    let signer = Signer::open(config(directory.path(), &ca_dir)).unwrap();
    let registered = register(&signer, "bob");
    signer.revoke(&registered.account).unwrap();
    assert!(matches!(
        signer.handle(SignerRequest::Challenge {
            account: registered.account.clone(),
            purpose: Purpose::Renew,
        }),
        SignerResponse::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
    let revoked = fs::read_to_string(directory.path().join("revoked.txt")).unwrap();
    assert!(revoked.starts_with("sha256:"));
}

#[test]
fn a_registration_challenge_is_bound_to_one_account_and_one_use() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let ca_dir = directory.path().join("ca");
    ircd_cert::init_ca(&ca_dir, "Registrar Test CA", 1).unwrap();
    let signer = Signer::open(config(directory.path(), &ca_dir)).unwrap();

    let key = SigningKey::<MlDsa65>::from_seed(&[12_u8; 32].into());
    let spki = key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let parsed = protocol::parse_spki_pem(&spki).unwrap();
    let (nonce, difficulty) = challenge_for(&signer, "carol", Purpose::Register);
    let solution = challenge::solve("carol", &nonce, difficulty).unwrap();
    let message = registration_message("carol", &nonce, &parsed.spki_sha256);
    let signature = registrar::hex::encode(sign_with_key(&key, message.as_bytes()).unwrap());
    let request = RegisterRequest {
        account: "carol".to_owned(),
        spki_pem: spki,
        signature,
        nonce,
        pow_solution: solution,
    };
    assert!(matches!(
        signer.handle(SignerRequest::register(&request)),
        SignerResponse::Issued { .. }
    ));
    assert!(matches!(
        signer.handle(SignerRequest::register(&request)),
        SignerResponse::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));

    // A fresh challenge is bound to the requested account.
    let (nonce, difficulty) = challenge_for(&signer, "dave", Purpose::Register);
    let solution = challenge::solve("dave", &nonce, difficulty).unwrap();
    let message = registration_message("dave", &nonce, &parsed.spki_sha256);
    let signature = registrar::hex::encode(sign_with_key(&key, message.as_bytes()).unwrap());
    let wrong = RegisterRequest {
        account: "mallory".to_owned(),
        spki_pem: key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap(),
        signature,
        nonce,
        pow_solution: solution,
    };
    assert!(matches!(
        signer.handle(SignerRequest::register(&wrong)),
        SignerResponse::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
}

#[tokio::test]
async fn the_web_api_registers_and_renews_through_the_unix_socket() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let ca_dir = directory.path().join("ca");
    ircd_cert::init_ca(&ca_dir, "API Test CA", 1).unwrap();
    let socket = directory.path().join("signer.sock");
    let mut signer_config = config(directory.path(), &ca_dir);
    signer_config.socket = socket.clone();
    let signer_task = tokio::spawn(async move { registrar::signer::serve(signer_config).await });
    for _ in 0..200 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(socket.exists(), "the signer socket never appeared");

    let salt_path = directory.path().join("salt");
    fs::write(&salt_path, [5_u8; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&salt_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let web_config = registrar::config::WebConfig {
        bind: "127.0.0.1:0".to_owned(),
        signer_socket: socket.clone(),
        database: directory.path().join("web.db"),
        static_dir: None,
        rate_limit_salt: salt_path,
        trust_forwarded_for: false,
        terms_version: "test".to_owned(),
        irc_server: "irc.example.com:6697".to_owned(),
        registration_enabled: true,
        max_body_bytes: 32_768,
    };
    let app = registrar::web::build_app(
        web_config,
        Arc::new(registrar::web::UnixSigner::new(socket)),
    )
    .unwrap();

    async fn post(
        app: &axum::Router,
        path: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = app
            .clone()
            .oneshot(
                Request::post(path)
                    .extension(ConnectInfo(std::net::SocketAddr::from((
                        [127, 0, 0, 1],
                        40000,
                    ))))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1_000_000).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    let key = SigningKey::<MlDsa65>::from_seed(&[31_u8; 32].into());
    let spki = key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let parsed = protocol::parse_spki_pem(&spki).unwrap();

    let (status, challenge) = post(
        &app,
        "/register/api/challenge",
        serde_json::json!({ "account": "grace" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    let nonce = challenge["nonce"].as_str().unwrap().to_owned();
    let difficulty = challenge["difficulty"].as_u64().unwrap() as u8;
    let solution = challenge::solve("grace", &nonce, difficulty).unwrap();
    let message = registration_message("grace", &nonce, &parsed.spki_sha256);
    let signature = registrar::hex::encode(sign_with_key(&key, message.as_bytes()).unwrap());
    let (status, issued) = post(
        &app,
        "/register/api/register",
        serde_json::json!({
            "account": "grace",
            "spki_pem": spki,
            "signature": signature,
            "nonce": nonce,
            "pow_solution": solution,
            "accepted_terms": true,
            "terms_version": "test",
            "website": ""
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let first_fingerprint = issued["fingerprint"].as_str().unwrap().to_owned();

    let (status, challenge) = post(
        &app,
        "/register/api/renew/challenge",
        serde_json::json!({ "account": "grace" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    let nonce = challenge["nonce"].as_str().unwrap().to_owned();
    let message = renewal_message("grace", &nonce);
    let signature = registrar::hex::encode(sign_with_key(&key, message.as_bytes()).unwrap());
    let (status, renewed) = post(
        &app,
        "/register/api/renew",
        serde_json::json!({
            "account": "grace",
            "nonce": nonce,
            "signature": signature
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    assert_ne!(renewed["fingerprint"], first_fingerprint.as_str());
    assert!(
        renewed["certificate_pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    signer_task.abort();
}

#[test]
fn an_imported_administrator_certificate_is_recorded_for_renewal() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let ca_dir = directory.path().join("ca");
    ircd_cert::init_ca(&ca_dir, "Import Test CA", 1).unwrap();
    ircd_cert::issue_client(&ca_dir, "admin", 30).unwrap();
    let signer = Signer::open(config(directory.path(), &ca_dir)).unwrap();
    let account = signer
        .import_account("admin", &ca_dir.join("admin.pem"))
        .unwrap();
    assert_eq!(account.status, "active");
    assert_eq!(account.source, "import");
    assert!(account.cert_fingerprint.starts_with("sha256:"));
    assert!(
        signer
            .import_account("other", &ca_dir.join("admin.pem"))
            .is_err()
    );
}

#[test]
fn a_revoked_account_is_imported_again_only_when_the_configuration_allows_it() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let ca_dir = directory.path().join("ca");
    ircd_cert::init_ca(&ca_dir, "Import Test CA", 30).unwrap();
    for name in ["admin", "Admin"] {
        ircd_cert::issue_client(&ca_dir, name, 30).unwrap();
    }
    let mut settings = config(directory.path(), &ca_dir);
    let import = |settings: &SignerConfig, name: &str| {
        Signer::open(settings.clone())
            .unwrap()
            .import_account(name, &ca_dir.join(format!("{name}.pem")))
    };
    import(&settings, "admin").unwrap();
    import(&settings, "admin").expect("an active account can be imported again");
    let signer = Signer::open(settings.clone()).unwrap();
    signer.revoke("admin").unwrap();
    let before = signer.list().unwrap();
    // IRC ignores case, so another spelling is the same identity.
    for name in ["admin", "Admin"] {
        let error = import(&settings, name).unwrap_err().to_string();
        assert!(error.contains("allow_revoked_import"), "{name}: {error}");
    }
    let after = signer.list().unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].status, "revoked");
    assert_eq!(after[0].renewed_at, before[0].renewed_at);

    settings.allow_revoked_import = true;
    assert_eq!(import(&settings, "admin").unwrap().status, "active");
}

#[test]
fn the_production_issuer_returns_a_verifiable_client_certificate() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let ca_dir = directory.path().join("ca");
    ircd_cert::init_ca(&ca_dir, "Issuer Test CA", 1).unwrap();
    let key = SigningKey::<MlDsa65>::from_seed(&[13_u8; 32].into());
    let pem = key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let public = protocol::parse_spki_pem(&pem).unwrap();
    let issuer = registrar::issuer::CertToolIssuer::with_paths(ca_dir.clone());
    let issued = issuer.issue("erin", &public, 30).unwrap();
    assert!(issued.fingerprint.starts_with("sha256:"));
    let path = directory.path().join("erin.pem");
    fs::write(&path, &issued.certificate_pem).unwrap();
    let verified = Command::new("openssl")
        .args(["verify", "-CAfile"])
        .arg(ca_dir.join("ca.pem"))
        .args(["-purpose", "sslclient"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(verified.status.success());
}

#[tokio::test]
async fn a_browser_issued_credential_completes_pq_mutual_tls_through_the_bridge() {
    if !require_mldsa() {
        eprintln!("SKIP: needs OpenSSL with ML-DSA support");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let ca_dir = directory.path().join("ca");
    ircd_cert::init_ca(&ca_dir, "Pipeline Test CA", 1).unwrap();
    ircd_cert::issue_server(&ca_dir, "localhost", &["IP:127.0.0.1".to_owned()], 1).unwrap();

    let signer = Signer::open(config(directory.path(), &ca_dir)).unwrap();
    let registered = register(&signer, "frank");

    let client_dir = directory.path().join("client");
    std::fs::create_dir_all(&client_dir).unwrap();
    let certificate_path = client_dir.join("frank.pem");
    let key_path = client_dir.join("frank-key.pem");
    let ca_path = client_dir.join("ca.pem");
    fs::write(&certificate_path, &registered.certificate).unwrap();
    fs::write(
        &key_path,
        registered
            .key
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    fs::write(&ca_path, fs::read(ca_dir.join("ca.pem")).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let server_config = ircd_tls::server_config(
        &ca_dir.join("server.pem"),
        &ca_dir.join("server-key.pem"),
        &ca_dir.join("ca.pem"),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = server_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (tcp, _) = server_listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buffer = [0_u8; 64];
        let read = tls.read(&mut buffer).await.unwrap();
        tls.write_all(&buffer[..read]).await.unwrap();
    });

    let client_config = lattice_client::ClientConfig {
        account: "frank".to_owned(),
        server: format!("127.0.0.1:{server_port}"),
        registrar: "https://register.example.com".to_owned(),
        listen: "127.0.0.1:0".to_owned(),
        certificate: "frank.pem".to_owned(),
        private_key: "frank-key.pem".to_owned(),
        ca: "ca.pem".to_owned(),
        renew_before_days: 10,
        check_interval_hours: 6,
        max_connections: 8,
        openssl: "openssl".to_owned(),
        local_password: None,
    };
    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_port = bridge_listener.local_addr().unwrap().port();
    let bridge_dir = client_dir.clone();
    let task = tokio::spawn(async move {
        lattice_client::bridge::serve(bridge_listener, client_config, bridge_dir).await
    });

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

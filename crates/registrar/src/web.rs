//! Public HTTPS-terminated registration API.
//!
//! The service binds loopback only and has no CA key. TLS termination is the
//! operator's responsibility (relayd/httpd, nginx, Caddy, or a load balancer).
//! Requests are validated here and re-validated by the signer.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::json;
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::config::WebConfig;
use crate::db::unix_now;
use crate::protocol::{
    ChallengeRequest, ChallengeResponse, ErrorCode, IssuedCertificate, PublicKey, Purpose,
    SignerRequest, SignerResponse, WebRegisterRequest, WebRenewRequest, validate_account,
    validate_nonce, validate_pow_solution,
};
use crate::rate_limit::{LimitKey, RateLimiter};

const SIGNER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_SIGNER_RESPONSE: usize = 2_097_152;
const MAX_STATIC_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CERTIFICATE_BYTES: usize = 65_536;
const MAX_CA_BYTES: usize = 16_384;

const SECURITY_POLICY: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
     connect-src 'self'; img-src 'self' data:; style-src 'self'; base-uri 'none'; \
     form-action 'self'; frame-ancestors 'none'";

/// Transport to the isolated signer.
pub trait SignerApi: Send + Sync {
    /// Send one request and return one response.
    ///
    /// # Errors
    ///
    /// Returns an error when the socket cannot be reached or the response is
    /// malformed.
    fn call(&self, request: SignerRequest) -> Result<SignerResponse>;
}

/// Unix-socket signer client.
#[derive(Debug, Clone)]
pub struct UnixSigner {
    socket: PathBuf,
}

impl UnixSigner {
    /// Create a client for `socket`.
    #[must_use]
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }
}

impl SignerApi for UnixSigner {
    fn call(&self, request: SignerRequest) -> Result<SignerResponse> {
        let mut stream = std::os::unix::net::UnixStream::connect(&self.socket)
            .with_context(|| format!("cannot connect to {}", self.socket.display()))?;
        stream
            .set_read_timeout(Some(SIGNER_TIMEOUT))
            .context("cannot set the signer read timeout")?;
        stream
            .set_write_timeout(Some(SIGNER_TIMEOUT))
            .context("cannot set the signer write timeout")?;
        let body = serde_json::to_vec(&request).context("cannot serialize the signer request")?;
        stream
            .write_all(&body)
            .context("cannot write the signer request")?;
        stream
            .write_all(b"\n")
            .context("cannot terminate the signer request")?;
        stream.flush().context("cannot flush the signer request")?;

        let mut response = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let read = stream
                .read(&mut chunk)
                .context("cannot read the response")?;
            if read == 0 {
                break;
            }
            if response.len() + read > MAX_SIGNER_RESPONSE {
                bail!("signer response is too large");
            }
            response.extend_from_slice(&chunk[..read]);
            if chunk[..read].contains(&b'\n') {
                break;
            }
        }
        serde_json::from_slice(&response).context("cannot parse the signer response")
    }
}

#[derive(Clone)]
struct AppState {
    config: Arc<WebConfig>,
    signer: Arc<dyn SignerApi>,
    limiter: Arc<RateLimiter>,
    static_root: Option<Arc<PathBuf>>,
    /// Last health probe and when it ran. `/healthz` is unauthenticated and
    /// not rate limited, so its result is cached: a flood of probes must not
    /// become a flood of signer connections.
    health: Arc<std::sync::Mutex<Option<(std::time::Instant, bool)>>>,
}

/// Requests handled at once. Far above honest use of a registration form, and
/// low enough that a flood cannot exhaust memory or signer connections.
const MAX_CONCURRENT_REQUESTS: usize = 128;

/// Longest a request may take, body included. It must exceed the signer's own
/// timeout so that a slow signer is reported as such.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(45);

/// Bounds on concurrent requests and on the time each may take.
#[derive(Clone)]
struct LoadLimit {
    slots: Arc<tokio::sync::Semaphore>,
    timeout: Duration,
}

impl LoadLimit {
    fn new(slots: usize, timeout: Duration) -> Self {
        Self {
            slots: Arc::new(tokio::sync::Semaphore::new(slots)),
            timeout,
        }
    }
}

async fn limit_load(
    State(limit): State<LoadLimit>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let Ok(_slot) = limit.slots.try_acquire() else {
        return ApiError::unavailable().into_response();
    };
    match tokio::time::timeout(limit.timeout, next.run(request)).await {
        Ok(response) => response,
        Err(_) => ApiError {
            status: StatusCode::REQUEST_TIMEOUT,
            message: "the request took too long".to_owned(),
        }
        .into_response(),
    }
}

/// How long a signer health result is reused.
const HEALTH_CACHE: std::time::Duration = std::time::Duration::from_secs(5);

/// Build the public application.
///
/// # Errors
///
/// Returns an error when the configuration, salt, rate-limit database, or
/// static directory cannot be prepared.
pub fn build_app(config: WebConfig, signer: Arc<dyn SignerApi>) -> Result<Router> {
    config.validate()?;
    let salt = config.salt()?;
    let limiter = Arc::new(RateLimiter::open(&config.database, salt)?);
    let static_root = match &config.static_dir {
        Some(directory) => {
            let canonical = directory
                .canonicalize()
                .with_context(|| format!("cannot resolve {}", directory.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&canonical)
                    .with_context(|| format!("cannot inspect {}", canonical.display()))?
                    .permissions()
                    .mode()
                    & 0o777;
                if mode & 0o022 != 0 {
                    bail!(
                        "static directory {} must not be group/world writable (mode {mode:o})",
                        canonical.display()
                    );
                }
            }
            Some(Arc::new(canonical))
        }
        None => None,
    };
    let state = AppState {
        config: Arc::new(config.clone()),
        signer,
        limiter,
        static_root,
        health: Arc::new(std::sync::Mutex::new(None)),
    };
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/", get(redirect_to_portal))
        .route("/register", get(index))
        .route("/register/", get(index))
        .route("/register/api/config", get(api_config))
        .route("/register/api/challenge", post(api_challenge))
        .route("/register/api/register", post(api_register))
        .route("/register/api/renew/challenge", post(api_renew_challenge))
        .route("/register/api/renew", post(api_renew))
        .route("/register/{*path}", get(static_file))
        .layer(DefaultBodyLimit::max(config.max_body_bytes))
        .layer(middleware::from_fn_with_state(
            LoadLimit::new(MAX_CONCURRENT_REQUESTS, REQUEST_TIMEOUT),
            limit_load,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state);
    Ok(app)
}

/// Run the web service until Ctrl-C.
///
/// # Errors
///
/// Returns an error when the app cannot be built or the listener cannot bind.
pub async fn serve(config: WebConfig) -> Result<()> {
    let bind = config.bind.clone();
    let signer = Arc::new(UnixSigner::new(config.signer_socket.clone()));
    let app = build_app(config, signer)?;
    let listener = TcpListener::bind(&bind)
        .await
        .with_context(|| format!("cannot bind the web service at {bind}"))?;
    info!(bind = %bind, "registration web service listening; terminate TLS in front of it");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .context("the web service failed")
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }

    fn unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "the registration service is unavailable".to_owned(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

fn from_signer_error(response: SignerResponse) -> ApiError {
    match response {
        SignerResponse::Error { code, message } => {
            let status = match code {
                ErrorCode::BadRequest => StatusCode::BAD_REQUEST,
                ErrorCode::Conflict => StatusCode::CONFLICT,
                ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            };
            ApiError {
                status,
                message: if code == ErrorCode::Internal {
                    "the registration service could not complete the request".to_owned()
                } else {
                    message
                },
            }
        }
        _ => ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "the registration service returned an unexpected response".to_owned(),
        },
    }
}

async fn call_signer(
    state: &AppState,
    request: SignerRequest,
) -> std::result::Result<SignerResponse, ApiError> {
    let signer = Arc::clone(&state.signer);
    match tokio::task::spawn_blocking(move || signer.call(request)).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(error)) => {
            warn!(error = %error, "signer transport failed");
            Err(ApiError::unavailable())
        }
        Err(error) => {
            warn!(error = %error, "signer task failed");
            Err(ApiError::unavailable())
        }
    }
}

fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>, trust_forwarded_for: bool) -> IpAddr {
    let peer_ip = peer.map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |address| address.ip());
    if trust_forwarded_for
        && peer_ip.is_loopback()
        // The trusted hop wrote the last entry of the last header line. A
        // proxy that appends its own line leaves a client-supplied line
        // first, so earlier lines and entries are never trusted.
        && let Some(value) = headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|value| value.to_str().ok())
        && let Some(last) = value
            .split(',')
            .map(str::trim)
            .rfind(|part| !part.is_empty())
        && let Ok(address) = last.parse::<IpAddr>()
    {
        return address;
    }
    peer_ip
}

fn rate_keys(
    state: &AppState,
    ip: IpAddr,
    kind: &str,
    limits: (i64, i64, i64),
    window: i64,
) -> Vec<LimitKey> {
    let ip_hash = state.limiter.hash_ip(kind, ip);
    let subnet_hash = state.limiter.hash_subnet(kind, ip);
    vec![
        LimitKey {
            name: format!("{kind}:ip:{ip_hash}"),
            limit: limits.0,
            window_seconds: window,
        },
        LimitKey {
            name: format!("{kind}:net:{subnet_hash}"),
            limit: limits.1,
            window_seconds: window,
        },
        LimitKey {
            name: format!("{kind}:global"),
            limit: limits.2,
            window_seconds: window,
        },
    ]
}

async fn check_rate(
    state: &AppState,
    ip: IpAddr,
    kind: &str,
    limits: (i64, i64, i64),
    window: i64,
) -> std::result::Result<(), ApiError> {
    let keys = rate_keys(state, ip, kind, limits, window);
    // SQLite blocks, for up to its busy timeout under contention; keep that
    // off the async workers.
    let limiter = Arc::clone(&state.limiter);
    let outcome = tokio::task::spawn_blocking(move || limiter.allow(&keys, unix_now()))
        .await
        .unwrap_or_else(|error| Err(anyhow::anyhow!("the rate-limit task failed: {error}")));
    match outcome {
        Ok(true) => Ok(()),
        Ok(false) => Err(ApiError {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: "too many requests; try again later".to_owned(),
        }),
        Err(error) => {
            warn!(error = %error, "rate limiter failed");
            Err(ApiError::unavailable())
        }
    }
}

#[derive(Debug, Serialize)]
struct ConfigResponse {
    registration_enabled: bool,
    terms_version: String,
    irc_server: String,
}

async fn api_config(State(state): State<AppState>) -> Json<ConfigResponse> {
    Json(ConfigResponse {
        registration_enabled: state.config.registration_enabled,
        terms_version: state.config.terms_version.clone(),
        irc_server: state.config.irc_server.clone(),
    })
}

async fn healthz(
    State(state): State<AppState>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let cached = state
        .health
        .lock()
        .ok()
        .and_then(|guard| *guard)
        .filter(|(checked, _)| checked.elapsed() < HEALTH_CACHE)
        .map(|(_, healthy)| healthy);
    let healthy = match cached {
        Some(healthy) => healthy,
        None => {
            let healthy = matches!(
                call_signer(&state, SignerRequest::Health).await,
                Ok(SignerResponse::Healthy)
            );
            if let Ok(mut guard) = state.health.lock() {
                *guard = Some((std::time::Instant::now(), healthy));
            }
            healthy
        }
    };
    if healthy {
        Ok(Json(json!({ "status": "ok" })))
    } else {
        Err(ApiError::unavailable())
    }
}

async fn api_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect: ConnectInfo<SocketAddr>,
    Json(payload): Json<ChallengeRequest>,
) -> std::result::Result<Json<ChallengeResponse>, ApiError> {
    if !state.config.registration_enabled {
        return Err(ApiError::forbidden("registration is closed"));
    }
    validate_account(&payload.account).map_err(|error| ApiError::bad_request(error.to_string()))?;
    let ip = client_ip(&headers, Some(connect.0), state.config.trust_forwarded_for);
    check_rate(&state, ip, "challenge", (30, 100, 2_000), 3_600).await?;

    match call_signer(
        &state,
        SignerRequest::Challenge {
            account: payload.account,
            purpose: Purpose::Register,
        },
    )
    .await?
    {
        SignerResponse::Challenge { challenge } => Ok(Json(challenge)),
        other => Err(from_signer_error(other)),
    }
}

async fn api_register(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect: ConnectInfo<SocketAddr>,
    Json(payload): Json<WebRegisterRequest>,
) -> std::result::Result<Json<IssuedCertificate>, ApiError> {
    if !state.config.registration_enabled {
        return Err(ApiError::forbidden("registration is closed"));
    }
    if !payload.website.is_empty() {
        return Err(ApiError::bad_request("the request could not be accepted"));
    }
    if !payload.accepted_terms {
        return Err(ApiError::bad_request(
            "you must accept the acceptable use policy",
        ));
    }
    if payload.terms_version != state.config.terms_version {
        return Err(ApiError::bad_request(
            "the acceptable use policy has changed; reload the page",
        ));
    }
    validate_account(&payload.account).map_err(|error| ApiError::bad_request(error.to_string()))?;
    validate_nonce(&payload.nonce).map_err(|error| ApiError::bad_request(error.to_string()))?;
    validate_pow_solution(&payload.pow_solution)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    crate::protocol::parse_spki_pem(&payload.spki_pem)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    crate::protocol::parse_signature(&payload.signature)
        .map_err(|_| ApiError::bad_request("signature is invalid"))?;

    let ip = client_ip(&headers, Some(connect.0), state.config.trust_forwarded_for);
    check_rate(&state, ip, "register", (5, 30, 600), 3_600).await?;
    check_rate(&state, ip, "register-day", (10, 100, 300), 86_400).await?;

    match call_signer(&state, payload.signer_request()).await? {
        SignerResponse::Issued { certificate } => {
            validate_issued(&certificate, &payload.account)?;
            Ok(Json(certificate))
        }
        other => Err(from_signer_error(other)),
    }
}

async fn api_renew_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect: ConnectInfo<SocketAddr>,
    Json(payload): Json<ChallengeRequest>,
) -> std::result::Result<Json<ChallengeResponse>, ApiError> {
    validate_account(&payload.account).map_err(|error| ApiError::bad_request(error.to_string()))?;
    let ip = client_ip(&headers, Some(connect.0), state.config.trust_forwarded_for);
    check_rate(&state, ip, "renew-challenge", (30, 100, 2_000), 3_600).await?;
    match call_signer(
        &state,
        SignerRequest::Challenge {
            account: payload.account,
            purpose: Purpose::Renew,
        },
    )
    .await?
    {
        SignerResponse::Challenge { challenge } => Ok(Json(challenge)),
        other => Err(from_signer_error(other)),
    }
}

async fn api_renew(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect: ConnectInfo<SocketAddr>,
    Json(payload): Json<WebRenewRequest>,
) -> std::result::Result<Json<IssuedCertificate>, ApiError> {
    validate_account(&payload.account).map_err(|error| ApiError::bad_request(error.to_string()))?;
    validate_nonce(&payload.nonce).map_err(|error| ApiError::bad_request(error.to_string()))?;
    crate::protocol::parse_signature(&payload.signature)
        .map_err(|_| ApiError::bad_request("signature is invalid"))?;
    let ip = client_ip(&headers, Some(connect.0), state.config.trust_forwarded_for);
    check_rate(&state, ip, "renew", (30, 100, 1_000), 3_600).await?;
    match call_signer(&state, payload.signer_request()).await? {
        SignerResponse::Issued { certificate } => {
            validate_issued(&certificate, &payload.account)?;
            Ok(Json(certificate))
        }
        other => Err(from_signer_error(other)),
    }
}

fn validate_issued(
    certificate: &IssuedCertificate,
    account: &str,
) -> std::result::Result<(), ApiError> {
    if certificate.account != account {
        return Err(ApiError::unavailable());
    }
    if certificate.certificate_pem.len() > MAX_CERTIFICATE_BYTES
        || !certificate
            .certificate_pem
            .starts_with("-----BEGIN CERTIFICATE-----")
    {
        return Err(ApiError::unavailable());
    }
    if certificate.ca_pem.len() > MAX_CA_BYTES
        || !certificate
            .ca_pem
            .starts_with("-----BEGIN CERTIFICATE-----")
    {
        return Err(ApiError::unavailable());
    }
    if !certificate.fingerprint.starts_with("sha256:") || certificate.fingerprint.len() != 7 + 64 {
        return Err(ApiError::unavailable());
    }
    if certificate.expires_at <= unix_now() {
        return Err(ApiError::unavailable());
    }
    Ok(())
}

async fn index(State(state): State<AppState>) -> Response {
    serve_path(&state, "index.html").await
}

async fn redirect_to_portal() -> Redirect {
    Redirect::temporary("/register/")
}

async fn static_file(State(state): State<AppState>, AxumPath(path): AxumPath<String>) -> Response {
    serve_path(&state, &path).await
}

async fn serve_path(state: &AppState, requested: &str) -> Response {
    let Some(root) = &state.static_root else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(relative) = safe_relative_path(requested) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let candidate = root.join(relative);
    let canonical = match candidate.canonicalize() {
        Ok(path) => path,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    if !canonical.starts_with(root.as_ref()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let metadata = match tokio::fs::metadata(&canonical).await {
        Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_STATIC_BYTES => metadata,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let bytes = match tokio::fs::read(&canonical).await {
        Ok(bytes) if u64::try_from(bytes.len()).unwrap_or(u64::MAX) == metadata.len() => bytes,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let mime = content_type(&canonical);
    let mut response = (StatusCode::OK, bytes).into_response();
    if let Ok(value) = HeaderValue::from_str(mime) {
        response.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    response
}

fn safe_relative_path(requested: &str) -> Option<&Path> {
    if requested.is_empty() || requested.len() > 512 || requested.starts_with('/') {
        return None;
    }
    if requested
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/')))
    {
        return None;
    }
    let path = Path::new(requested);
    for component in path.components() {
        match component {
            std::path::Component::Normal(value) => {
                if value.to_string_lossy().starts_with('.') {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(path)
}

fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

async fn security_headers(request: axum::extract::Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(SECURITY_POLICY),
    );
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
    );
    let cache = if path.starts_with("/register/api/") || path == "/healthz" {
        "no-store"
    } else {
        "no-cache"
    };
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    response
}

/// Public key type re-exported for handler tests.
pub type ClientPublicKey = PublicKey;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::sync::Mutex;

    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;
    use crate::config::WebConfig;

    struct MockSigner {
        response: Mutex<SignerResponse>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl MockSigner {
        fn new(response: SignerResponse) -> Self {
            Self {
                response: Mutex::new(response),
                calls: Arc::default(),
            }
        }
    }

    impl SignerApi for MockSigner {
        fn call(&self, _request: SignerRequest) -> Result<SignerResponse> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.response.lock().unwrap().clone())
        }
    }

    /// A registration body that passes every syntactic check, so a refusal
    /// can only come from the rule a test names.
    fn registration_body(edit: impl FnOnce(&mut Value)) -> Body {
        use ml_dsa::pkcs8::EncodePublicKey as _;
        use ml_dsa::{Keypair as _, MlDsa65, SigningKey};

        let key = SigningKey::<MlDsa65>::from_seed(&[9_u8; 32].into());
        let spki_pem = key
            .verifying_key()
            .to_public_key_pem(ml_dsa::pkcs8::LineEnding::LF)
            .unwrap();
        let signature = crate::protocol::sign_with_key(&key, b"any message").unwrap();
        let mut body = json!({
            "account": "alice",
            "spki_pem": spki_pem,
            "signature": hex::encode(signature),
            "nonce": "a".repeat(64),
            "pow_solution": "0",
            "accepted_terms": true,
            "terms_version": "2026-12-07",
            "website": "",
        });
        edit(&mut body);
        Body::from(body.to_string())
    }

    fn issued(account: &str) -> SignerResponse {
        SignerResponse::Issued {
            certificate: IssuedCertificate {
                account: account.to_owned(),
                certificate_pem: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
                    .to_owned(),
                ca_pem: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n".to_owned(),
                fingerprint: format!("sha256:{}", "0".repeat(64)),
                expires_at: unix_now() + 86_400,
            },
        }
    }

    /// Post a registration and return the status, error text and the number
    /// of times the signer was reached.
    async fn register(
        config: WebConfig,
        response: SignerResponse,
        edit: impl FnOnce(&mut Value),
    ) -> (StatusCode, String, usize) {
        let signer = MockSigner::new(response);
        let calls = Arc::clone(&signer.calls);
        let app = build_app(config, Arc::new(signer)).unwrap();
        let response = app
            .oneshot(
                Request::post("/register/api/register")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(registration_body(edit))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let error = body_json(response).await["error"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        (
            status,
            error,
            calls.load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    fn config(directory: &Path) -> WebConfig {
        let salt = directory.join("salt");
        std::fs::write(&salt, [3_u8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&salt, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        WebConfig {
            bind: "127.0.0.1:8080".to_owned(),
            signer_socket: directory.join("signer.sock"),
            database: directory.join("web.db"),
            static_dir: Some(directory.to_path_buf()),
            rate_limit_salt: salt,
            trust_forwarded_for: false,
            terms_version: "2026-12-07".to_owned(),
            irc_server: "irc.example.com:6697".to_owned(),
            registration_enabled: true,
            max_body_bytes: 32_768,
        }
    }

    fn test_app(directory: &Path, response: SignerResponse) -> Router {
        build_app(config(directory), Arc::new(MockSigner::new(response))).unwrap()
    }

    fn challenge_response() -> SignerResponse {
        SignerResponse::Challenge {
            challenge: ChallengeResponse {
                nonce: "a".repeat(64),
                difficulty: 18,
                expires_at: unix_now() + 600,
            },
        }
    }

    async fn body_json(response: Response) -> Value {
        let bytes = to_bytes(response.into_body(), 1_000_000).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn every_response_carries_the_hardening_headers_and_api_responses_are_not_cached() {
        let directory = tempfile::tempdir().unwrap();
        let app = test_app(directory.path(), challenge_response());
        let response = app
            .oneshot(
                Request::get("/register/api/config")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert!(
            headers[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("wasm-unsafe-eval")
        );
        let body = body_json(response).await;
        assert_eq!(body["terms_version"], "2026-12-07");
    }

    #[tokio::test]
    async fn a_challenge_request_is_validated_and_forwarded_to_the_signer() {
        let directory = tempfile::tempdir().unwrap();
        let app = test_app(directory.path(), challenge_response());
        let response = app
            .oneshot(
                Request::post("/register/api/challenge")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"account":"alice"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["difficulty"], 18);

        let app = test_app(directory.path(), challenge_response());
        let response = app
            .oneshot(
                Request::post("/register/api/challenge")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"account":"../evil"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    fn slow_app(slots: usize, timeout: Duration, work: Duration) -> Router {
        Router::new()
            .route(
                "/",
                get(move || async move {
                    tokio::time::sleep(work).await;
                    "done"
                }),
            )
            .layer(middleware::from_fn_with_state(
                LoadLimit::new(slots, timeout),
                limit_load,
            ))
    }

    async fn fetch(app: Router) -> StatusCode {
        app.oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn a_request_that_takes_too_long_is_abandoned_with_a_timeout_status() {
        let app = slow_app(4, Duration::from_millis(50), Duration::from_secs(60));
        assert_eq!(fetch(app).await, StatusCode::REQUEST_TIMEOUT);
        let app = slow_app(4, Duration::from_secs(5), Duration::ZERO);
        assert_eq!(fetch(app).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn requests_beyond_the_concurrency_cap_are_refused_and_slots_are_released() {
        let app = slow_app(1, Duration::from_secs(5), Duration::from_millis(200));
        let (first, second) = tokio::join!(fetch(app.clone()), fetch(app.clone()));
        assert_eq!(first, StatusCode::OK);
        assert_eq!(second, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(fetch(app).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_well_formed_registration_reaches_the_signer_and_returns_the_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let (status, error, calls) =
            register(config(directory.path()), issued("alice"), |_| {}).await;
        assert_eq!(status, StatusCode::OK, "{error}");
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn the_honeypot_and_terms_checkbox_are_enforced_before_signing() {
        let directory = tempfile::tempdir().unwrap();
        let (status, error, calls) = register(config(directory.path()), issued("alice"), |body| {
            body["website"] = json!("bot");
        })
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error, "the request could not be accepted");
        assert_eq!(calls, 0);

        let (status, error, calls) = register(config(directory.path()), issued("alice"), |body| {
            body["accepted_terms"] = json!(false);
        })
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error, "you must accept the acceptable use policy");
        assert_eq!(calls, 0);
    }

    #[tokio::test]
    async fn a_certificate_issued_for_another_account_is_never_returned() {
        let directory = tempfile::tempdir().unwrap();
        let (status, _, calls) =
            register(config(directory.path()), issued("mallory"), |_| {}).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            calls, 1,
            "the mismatch must be caught on the signer's answer"
        );
    }

    #[tokio::test]
    async fn malformed_registration_fields_are_refused_before_signing() {
        let directory = tempfile::tempdir().unwrap();
        for (field, value) in [
            ("account", json!("../etc")),
            ("nonce", json!("short")),
            ("pow_solution", json!("not-hex")),
            ("spki_pem", json!("x")),
            ("signature", json!("abcd")),
        ] {
            let (status, error, calls) =
                register(config(directory.path()), issued("alice"), |body| {
                    body[field] = value;
                })
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {error}");
            assert_eq!(calls, 0, "{field} reached the signer");
        }
    }

    #[tokio::test]
    async fn closed_registration_and_stale_terms_are_refused_before_any_signing() {
        let directory = tempfile::tempdir().unwrap();
        let mut no_registration = config(directory.path());
        no_registration.registration_enabled = false;
        let app = build_app(
            no_registration,
            Arc::new(MockSigner::new(challenge_response())),
        )
        .unwrap();
        let response = app
            .oneshot(
                Request::post("/register/api/challenge")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"account":"alice"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let (status, error, calls) = register(config(directory.path()), issued("alice"), |body| {
            body["terms_version"] = json!("old");
        })
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            error,
            "the acceptable use policy has changed; reload the page"
        );
        assert_eq!(calls, 0);

        let mut closed = config(directory.path());
        closed.registration_enabled = false;
        let (status, error, calls) = register(closed, issued("alice"), |_| {}).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error, "registration is closed");
        assert_eq!(calls, 0);
    }

    #[tokio::test]
    async fn an_unhealthy_signer_and_missing_static_root_fail_closed() {
        let directory = tempfile::tempdir().unwrap();
        let app = test_app(
            directory.path(),
            SignerResponse::Error {
                code: ErrorCode::Unavailable,
                message: "down".to_owned(),
            },
        );
        let response = app
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        let mut config = config(directory.path());
        config.static_dir = None;
        let app = build_app(config, Arc::new(MockSigner::new(challenge_response()))).unwrap();
        let response = app
            .oneshot(Request::get("/register").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    struct CountingSigner {
        calls: std::sync::atomic::AtomicUsize,
        healthy: bool,
    }

    impl SignerApi for CountingSigner {
        fn call(&self, _request: SignerRequest) -> Result<SignerResponse> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.healthy {
                Ok(SignerResponse::Healthy)
            } else {
                anyhow::bail!("signer is down")
            }
        }
    }

    async fn health_flood(healthy: bool) -> (usize, Vec<StatusCode>) {
        let directory = tempfile::tempdir().unwrap();
        let signer = Arc::new(CountingSigner {
            calls: std::sync::atomic::AtomicUsize::new(0),
            healthy,
        });
        let app = build_app(config(directory.path()), signer.clone()).unwrap();
        let mut statuses = Vec::new();
        for _ in 0..25 {
            let response = app
                .clone()
                .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
                .await
                .unwrap();
            statuses.push(response.status());
        }
        (
            signer.calls.load(std::sync::atomic::Ordering::SeqCst),
            statuses,
        )
    }

    #[tokio::test]
    async fn repeated_health_checks_reach_the_signer_once_per_cache_period() {
        let (calls, statuses) = health_flood(true).await;
        assert_eq!(calls, 1);
        assert!(statuses.iter().all(|status| *status == StatusCode::OK));
    }

    #[tokio::test]
    async fn an_unhealthy_signer_is_reported_without_being_hammered() {
        let (calls, statuses) = health_flood(false).await;
        assert_eq!(calls, 1);
        assert!(
            statuses
                .iter()
                .all(|status| *status == StatusCode::SERVICE_UNAVAILABLE)
        );
    }

    #[test]
    fn a_forwarded_header_supplied_by_the_client_is_ignored_when_the_proxy_appends_its_own() {
        // Proxies that append a separate header line leave the client's own
        // line first; only the last line was written by the trusted hop.
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "203.0.113.7".parse().unwrap());
        headers.append("x-forwarded-for", "198.51.100.9".parse().unwrap());
        let loopback: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        assert_eq!(
            client_ip(&headers, Some(loopback), true),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn an_unparseable_forwarded_address_falls_back_to_the_peer_address() {
        let loopback: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        for value in ["not-an-address", "", " , ", "203.0.113.7, bogus"] {
            let mut headers = HeaderMap::new();
            headers.insert("x-forwarded-for", value.parse().unwrap());
            assert_eq!(
                client_ip(&headers, Some(loopback), true),
                loopback.ip(),
                "{value:?}"
            );
        }
    }

    #[test]
    fn forwarded_addresses_are_trusted_only_from_loopback_and_only_in_the_last_entry() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.9, 203.0.113.5"),
        );
        let loopback = SocketAddr::from(([127, 0, 0, 1], 40000));
        assert_eq!(
            client_ip(&headers, Some(loopback), true),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(&headers, Some(loopback), false),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(
                &headers,
                Some(SocketAddr::from(([192, 0, 2, 1], 40000))),
                true
            ),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn static_paths_cannot_escape_the_configured_root() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("index.html"), b"hello").unwrap();
        let app = test_app(directory.path(), challenge_response());
        let response = app
            .oneshot(Request::get("/register").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(&bytes[..], b"hello");

        let app = test_app(directory.path(), challenge_response());
        let response = app
            .oneshot(
                Request::get("/register/..%2Fetc%2Fpasswd")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(safe_relative_path("../etc/passwd").is_none());
        assert!(safe_relative_path(".env").is_none());
    }

    #[tokio::test]
    async fn the_portal_is_mounted_under_register_and_the_root_redirects_there() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("index.html"), b"portal").unwrap();
        let app = test_app(directory.path(), challenge_response());

        let response = app
            .clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(response.headers()[header::LOCATION], "/register/");

        for path in ["/register", "/register/"] {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
            assert_eq!(&bytes[..], b"portal");
        }

        let response = app
            .oneshot(Request::get("/api/config").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "the API must not remain at the domain root"
        );
    }
}

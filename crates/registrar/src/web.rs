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

fn signer_error_status(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::BadRequest => StatusCode::BAD_REQUEST,
        ErrorCode::Conflict => StatusCode::CONFLICT,
        ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        ErrorCode::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn from_signer_error(response: SignerResponse) -> ApiError {
    match response {
        SignerResponse::Error { code, message } => ApiError {
            status: signer_error_status(code),
            message: if code == ErrorCode::Internal {
                "the registration service could not complete the request".to_owned()
            } else {
                message
            },
        },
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

/// The cached health result, unless it is older than [`HEALTH_CACHE`].
fn fresh_health(
    cached: Option<(std::time::Instant, bool)>,
    now: std::time::Instant,
) -> Option<bool> {
    cached
        .filter(|(checked, _)| now.saturating_duration_since(*checked) < HEALTH_CACHE)
        .map(|(_, healthy)| healthy)
}

async fn healthz(
    State(state): State<AppState>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let cached = state
        .health
        .lock()
        .ok()
        .and_then(|guard| fresh_health(*guard, std::time::Instant::now()));
    let healthy = match cached {
        Some(healthy) => healthy,
        None => {
            let healthy = matches!(
                call_signer(&state, SignerRequest::Health {}).await,
                Ok(SignerResponse::Healthy {})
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

/// Everything about a registration that can be refused without the signer.
fn check_registration(
    payload: &WebRegisterRequest,
    registration_enabled: bool,
    terms_version: &str,
) -> std::result::Result<(), ApiError> {
    if !registration_enabled {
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
    if payload.terms_version != terms_version {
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
    Ok(())
}

/// Everything about a renewal that can be refused without the signer.
fn check_renewal(payload: &WebRenewRequest) -> std::result::Result<(), ApiError> {
    validate_account(&payload.account).map_err(|error| ApiError::bad_request(error.to_string()))?;
    validate_nonce(&payload.nonce).map_err(|error| ApiError::bad_request(error.to_string()))?;
    crate::protocol::parse_signature(&payload.signature)
        .map_err(|_| ApiError::bad_request("signature is invalid"))?;
    Ok(())
}

async fn api_register(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect: ConnectInfo<SocketAddr>,
    Json(payload): Json<WebRegisterRequest>,
) -> std::result::Result<Json<IssuedCertificate>, ApiError> {
    check_registration(
        &payload,
        state.config.registration_enabled,
        &state.config.terms_version,
    )?;

    let ip = client_ip(&headers, Some(connect.0), state.config.trust_forwarded_for);
    check_rate(&state, ip, "register", (5, 30, 600), 3_600).await?;
    check_rate(&state, ip, "register-day", (10, 100, 300), 86_400).await?;

    match call_signer(&state, payload.signer_request()).await? {
        SignerResponse::Issued { certificate } => {
            validate_issued(&certificate, &payload.account, unix_now())?;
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
    check_renewal(&payload)?;
    let ip = client_ip(&headers, Some(connect.0), state.config.trust_forwarded_for);
    check_rate(&state, ip, "renew", (30, 100, 1_000), 3_600).await?;
    match call_signer(&state, payload.signer_request()).await? {
        SignerResponse::Issued { certificate } => {
            validate_issued(&certificate, &payload.account, unix_now())?;
            Ok(Json(certificate))
        }
        other => Err(from_signer_error(other)),
    }
}

fn validate_issued(
    certificate: &IssuedCertificate,
    account: &str,
    now: i64,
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
    if !certificate
        .fingerprint
        .strip_prefix("sha256:")
        .is_some_and(|digest| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(ApiError::unavailable());
    }
    if certificate.expires_at <= now {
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
    use crate::hex;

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
                Ok(SignerResponse::Healthy {})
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

    fn assert_refused<T: std::fmt::Debug>(result: Result<T>, reason: &str, case: &str) {
        let error = format!("{:#}", result.expect_err(case));
        assert!(error.contains(reason), "{case}: {error}");
    }

    /// Serve one connection with `reply` and return the client's result.
    fn call_with_reply(reply: impl Into<Vec<u8>>) -> Result<SignerResponse> {
        let reply = reply.into();
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("signer.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // The client sends the terminator in a separate write.
            let mut request = [0_u8; 16];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"{\"op\":\"health\"}\n");
            // The client may hang up on an oversized reply.
            let _ = stream.write_all(&reply);
        });
        let result = UnixSigner::new(socket).call(SignerRequest::Health {});
        server.join().unwrap();
        result
    }

    #[test]
    fn a_missing_or_dead_signer_socket_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("signer.sock");
        let call = || UnixSigner::new(socket.clone()).call(SignerRequest::Health {});
        assert_refused(call(), "cannot connect to", "missing");
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        assert_refused(call(), "cannot connect to", "stale");
        std::fs::remove_file(&socket).unwrap();
        std::fs::write(&socket, "").unwrap();
        assert_refused(call(), "cannot connect to", "a regular file");
    }

    #[test]
    fn a_truncated_malformed_or_oversized_signer_reply_is_an_error() {
        let parse = "cannot parse the signer response";
        for (reply, reason) in [
            (&b""[..], parse),
            (b"\n", parse),
            (b"garbage\n", parse),
            (b"\xff\xfe\n", parse),
            (b"{\"status\":\"heal", parse),
            (b"{\"status\":\"ok\"}\n", parse),
            (b"{\"status\":\"healthy\",\"x\":1}\n", parse),
            (b"{\"status\":\"healthy\"}{\"status\":\"healthy\"}\n", parse),
        ] {
            assert_refused(
                call_with_reply(reply),
                reason,
                &String::from_utf8_lossy(reply),
            );
        }
        assert_refused(
            call_with_reply(vec![b' '; MAX_SIGNER_RESPONSE + 1]),
            "signer response is too large",
            "oversized",
        );
        // The terminator is optional when the signer closes the connection.
        for reply in ["{\"status\":\"healthy\"}\n", "{\"status\":\"healthy\"}"] {
            assert!(matches!(
                call_with_reply(reply),
                Ok(SignerResponse::Healthy {})
            ));
        }
    }

    #[test]
    fn each_signer_error_maps_to_one_status_and_internal_details_are_hidden() {
        for (code, status, message) in [
            (ErrorCode::BadRequest, 400, "detail"),
            (ErrorCode::Conflict, 409, "detail"),
            (ErrorCode::RateLimited, 429, "detail"),
            (ErrorCode::Unavailable, 503, "detail"),
            (
                ErrorCode::Internal,
                500,
                "the registration service could not complete the request",
            ),
        ] {
            assert_eq!(signer_error_status(code).as_u16(), status);
            let error = from_signer_error(SignerResponse::Error {
                code,
                message: "detail".to_owned(),
            });
            assert_eq!(
                (error.status.as_u16(), error.message.as_str()),
                (status, message)
            );
        }
        for unexpected in [
            SignerResponse::Healthy {},
            challenge_response(),
            issued("alice"),
        ] {
            let error = from_signer_error(unexpected);
            assert_eq!(error.status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(
                error.message,
                "the registration service returned an unexpected response"
            );
        }
    }

    #[test]
    fn a_forwarded_address_with_a_port_brackets_or_foreign_bytes_is_ignored() {
        let loopback: SocketAddr = "[::1]:1234".parse().unwrap();
        for value in [
            &b"203.0.113.7:4000"[..],
            b"[2001:db8::1]",
            b"203.0.113.256",
            b"203.0.113",
            b"0xcb.0.113.7",
            b"\xff\xfe",
            b"203.0.113.7\xa0",
            b"unknown",
            b"for=203.0.113.7",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("x-forwarded-for", HeaderValue::from_bytes(value).unwrap());
            assert_eq!(
                client_ip(&headers, Some(loopback), true),
                loopback.ip(),
                "{}",
                String::from_utf8_lossy(value)
            );
        }
        assert_eq!(
            client_ip(&HeaderMap::new(), None, true),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }

    #[test]
    fn a_health_result_is_reused_only_while_fresh() {
        let now = std::time::Instant::now();
        assert_eq!(fresh_health(None, now), None);
        for healthy in [true, false] {
            let cached = Some((now, healthy));
            assert_eq!(fresh_health(cached, now), Some(healthy));
            let last = now + HEALTH_CACHE - Duration::from_nanos(1);
            assert_eq!(fresh_health(cached, last), Some(healthy));
            assert_eq!(fresh_health(cached, now + HEALTH_CACHE), None);
        }
    }

    fn registration_payload() -> WebRegisterRequest {
        let mut fields = Value::Null;
        let _ = registration_body(|body| fields = body.clone());
        serde_json::from_value(fields).unwrap()
    }

    #[test]
    fn every_invalid_registration_payload_is_refused_with_its_reason() {
        type Edit = fn(&mut WebRegisterRequest);
        let terms = "the acceptable use policy has changed; reload the page";
        let cases: &[(&str, Edit)] = &[
            ("the request could not be accepted", |p| {
                p.website = " ".to_owned();
            }),
            ("you must accept the acceptable use policy", |p| {
                p.accepted_terms = false;
            }),
            (terms, |p| p.terms_version.clear()),
            (terms, |p| p.terms_version.push(' ')),
            ("account must contain between 1 and 64 characters", |p| {
                p.account.clear();
            }),
            ("account must not start with '.' or '-'", |p| {
                p.account = "-rf".to_owned();
            }),
            ("challenge nonce is invalid", |p| p.nonce.push('a')),
            ("proof-of-work solution has an invalid length", |p| {
                p.pow_solution.clear();
            }),
            ("proof-of-work solution is not hexadecimal", |p| {
                p.pow_solution = "\0".to_owned();
            }),
            ("public key PEM has an invalid size", |p| p.spki_pem.clear()),
            ("public key is not an ML-DSA-65 SubjectPublicKeyInfo", |p| {
                p.spki_pem = "garbage".to_owned()
            }),
            ("signature is invalid", |p| p.signature.clear()),
            ("signature is invalid", |p| p.signature.push('0')),
        ];
        check_registration(&registration_payload(), true, "2026-12-07").unwrap();
        for (message, edit) in cases {
            let mut payload = registration_payload();
            edit(&mut payload);
            let error = check_registration(&payload, true, "2026-12-07").unwrap_err();
            assert_eq!(
                (error.status, error.message.as_str()),
                (StatusCode::BAD_REQUEST, *message)
            );
        }
        let error = check_registration(&registration_payload(), false, "2026-12-07").unwrap_err();
        assert_eq!(error.status, StatusCode::FORBIDDEN);
    }

    fn renewal_payload() -> WebRenewRequest {
        let registration = registration_payload();
        WebRenewRequest {
            account: registration.account,
            nonce: registration.nonce,
            signature: registration.signature,
        }
    }

    #[test]
    fn every_invalid_renewal_payload_is_refused_with_its_reason() {
        type Edit = fn(&mut WebRenewRequest);
        let cases: &[(&str, Edit)] = &[
            ("account must contain between 1 and 64 characters", |p| {
                p.account = "a".repeat(65);
            }),
            ("challenge nonce is invalid", |p| p.nonce.clear()),
            ("challenge nonce is invalid", |p| {
                p.nonce = "A".repeat(64);
            }),
            ("signature is invalid", |p| p.signature.clear()),
            ("signature is invalid", |p| {
                p.signature = "g".repeat(p.signature.len());
            }),
        ];
        check_renewal(&renewal_payload()).unwrap();
        for (message, edit) in cases {
            let mut payload = renewal_payload();
            edit(&mut payload);
            let error = check_renewal(&payload).unwrap_err();
            assert_eq!(
                (error.status, error.message.as_str()),
                (StatusCode::BAD_REQUEST, *message)
            );
        }
    }

    #[test]
    fn a_certificate_answer_with_any_implausible_field_is_never_passed_on() {
        type Edit = fn(&mut IssuedCertificate);
        fn padded(length: usize) -> String {
            let mut text = "-----BEGIN CERTIFICATE-----".to_owned();
            text.push_str(&" ".repeat(length - text.len()));
            text
        }
        let SignerResponse::Issued { certificate } = issued("alice") else {
            panic!("not issued")
        };
        let expires_at = certificate.expires_at;
        let edits: &[Edit] = &[
            |c| c.account.clear(),
            |c| c.account = "Alice".to_owned(),
            |c| c.certificate_pem.clear(),
            |c| c.certificate_pem.insert(0, '\n'),
            |c| c.certificate_pem = "-----BEGIN PRIVATE KEY-----".to_owned(),
            |c| c.certificate_pem = padded(MAX_CERTIFICATE_BYTES + 1),
            |c| c.ca_pem.clear(),
            |c| c.ca_pem = "ca".to_owned(),
            |c| c.ca_pem = padded(MAX_CA_BYTES + 1),
            |c| c.fingerprint.clear(),
            |c| c.fingerprint = "0".repeat(71),
            |c| c.fingerprint = format!("SHA256:{}", "0".repeat(64)),
            |c| c.fingerprint = format!("sha256:{}", "0".repeat(63)),
            |c| c.fingerprint = format!("sha256:{}", "0".repeat(65)),
            |c| c.fingerprint = format!("sha256:{}", "g".repeat(64)),
            |c| c.fingerprint = format!("sha256:{}\n", "0".repeat(63)),
            |c| c.fingerprint = format!("sha256:{}", "\u{e9}".repeat(32)),
        ];
        for (index, edit) in edits.iter().enumerate() {
            let mut certificate = certificate.clone();
            edit(&mut certificate);
            let error = validate_issued(&certificate, "alice", 0).expect_err(&index.to_string());
            assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        }
        for now in [expires_at, i64::MAX] {
            assert!(validate_issued(&certificate, "alice", now).is_err());
        }
        let mut largest = certificate;
        largest.certificate_pem = padded(MAX_CERTIFICATE_BYTES);
        largest.ca_pem = padded(MAX_CA_BYTES);
        validate_issued(&largest, "alice", expires_at - 1).unwrap();
    }

    #[test]
    fn a_static_path_that_is_absolute_hidden_climbing_or_oddly_spelled_is_refused() {
        let long = "a".repeat(513);
        for path in [
            "",
            "/",
            "/etc/passwd",
            "..",
            "a/../b",
            "a/..",
            "./a",
            ".hidden",
            "a/.hidden",
            "a\\b",
            "%2e%2e",
            "a b",
            "a\0",
            "a\r\n",
            "\u{e9}.js",
            long.as_str(),
        ] {
            assert!(safe_relative_path(path).is_none(), "{path:?}");
        }
        for path in ["a", "pkg/app.js", "a..b", &"a".repeat(512)] {
            assert!(safe_relative_path(path).is_some(), "{path:?}");
        }
        for byte in 0_u8..=255 {
            let character = char::from(byte);
            let accepted =
                character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_' | '/');
            assert_eq!(
                safe_relative_path(&format!("a{character}b")).is_some(),
                accepted,
                "{character:?}"
            );
        }
    }

    #[test]
    fn an_unknown_missing_or_oddly_cased_extension_is_served_as_opaque_bytes() {
        for path in ["", "a", "a.", ".html", "a.HTML", "a.php", "a.html.bak"] {
            assert_eq!(
                content_type(Path::new(path)),
                "application/octet-stream",
                "{path}"
            );
        }
        assert_eq!(
            content_type(Path::new("a.html")),
            "text/html; charset=utf-8"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_app_is_not_built_with_a_shared_static_directory_or_an_unusable_database() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let build =
            |config| build_app(config, Arc::new(MockSigner::new(challenge_response()))).map(drop);
        build(config(directory.path())).unwrap();

        let mut public_bind = config(directory.path());
        public_bind.bind = "0.0.0.0:80".to_owned();
        assert_refused(build(public_bind), "must be loopback", "a public bind");

        let mut corrupt = config(directory.path());
        corrupt.database = directory.path().join("corrupt.db");
        std::fs::write(&corrupt.database, "not a database ".repeat(100)).unwrap();
        assert_refused(build(corrupt), "not a database", "a corrupt database");

        let shared = directory.path().join("static");
        std::fs::create_dir(&shared).unwrap();
        for mode in [0o775, 0o757] {
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
            let mut config = config(directory.path());
            config.static_dir = Some(shared.clone());
            assert_refused(build(config), "group/world writable", "a shared directory");
        }
    }

    #[tokio::test]
    async fn the_service_does_not_start_on_an_address_in_use() {
        let directory = tempfile::tempdir().unwrap();
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = config(directory.path());
        config.bind = taken.local_addr().unwrap().to_string();
        assert_refused(serve(config).await, "cannot bind the web service", "in use");
    }

    async fn post(app: &Router, path: &str, content_type: &str, body: Body) -> Response {
        app.clone()
            .oneshot(
                Request::post(path)
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
                    .header(header::CONTENT_TYPE, content_type)
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    const API: [&str; 4] = [
        "/register/api/challenge",
        "/register/api/register",
        "/register/api/renew/challenge",
        "/register/api/renew",
    ];

    #[tokio::test]
    async fn requests_that_are_not_the_expected_json_never_reach_the_signer() {
        let directory = tempfile::tempdir().unwrap();
        let signer = MockSigner::new(challenge_response());
        let calls = Arc::clone(&signer.calls);
        let app = build_app(config(directory.path()), Arc::new(signer)).unwrap();
        let json = "application/json";
        let oversized = format!("{{\"account\":\"{}\"}}", "a".repeat(32_768));
        for path in API {
            for (kind, body, status) in [
                (json, "", 400),
                (json, "{", 400),
                (json, "{\"account\":\"\\ud800\"}", 400),
                (json, "[]", 422),
                (json, "{}", 422),
                (json, "{\"account\":1}", 422),
                (json, "{\"account\":\"alice\",\"admin\":true}", 422),
                (json, oversized.as_str(), 413),
                ("text/plain", "{\"account\":\"alice\"}", 415),
            ] {
                let response = post(&app, path, kind, Body::from(body.to_owned())).await;
                assert_eq!(
                    response.status().as_u16(),
                    status,
                    "{path} {kind} {body:.40}"
                );
            }
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    fn valid_body(path: &str) -> Body {
        match path {
            "/register/api/register" => registration_body(|_| {}),
            "/register/api/renew" => Body::from(serde_json::to_string(&renewal_payload()).unwrap()),
            _ => Body::from("{\"account\":\"alice\"}"),
        }
    }

    struct PanickingSigner;

    impl SignerApi for PanickingSigner {
        fn call(&self, _request: SignerRequest) -> Result<SignerResponse> {
            panic!("the signer client crashed")
        }
    }

    #[tokio::test]
    async fn a_failing_or_confused_signer_is_reported_without_details() {
        let unreachable = CountingSigner {
            calls: std::sync::atomic::AtomicUsize::new(0),
            healthy: false,
        };
        let signers: [(Arc<dyn SignerApi>, u16); 3] = [
            (Arc::new(unreachable), 503),
            (Arc::new(PanickingSigner), 503),
            (Arc::new(MockSigner::new(SignerResponse::Healthy {})), 500),
        ];
        for (signer, status) in signers {
            let directory = tempfile::tempdir().unwrap();
            let app = build_app(config(directory.path()), signer).unwrap();
            for path in API {
                let response = post(&app, path, "application/json", valid_body(path)).await;
                assert_eq!(response.status().as_u16(), status, "{path}");
                let error = body_json(response).await["error"].to_string();
                assert!(error.contains("the registration service"), "{error}");
                assert!(!error.contains("down"), "{error}");
            }
        }
    }

    #[tokio::test]
    async fn a_caller_over_the_limit_or_a_broken_limiter_never_reaches_the_signer() {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path());
        let database = config.database.clone();
        let signer = MockSigner::new(issued("alice"));
        let calls = Arc::clone(&signer.calls);
        let app = build_app(config, Arc::new(signer)).unwrap();
        let path = "/register/api/register";
        for attempt in 0..6 {
            let response = post(&app, path, "application/json", valid_body(path)).await;
            let expected = if attempt < 5 { 200 } else { 429 };
            assert_eq!(response.status().as_u16(), expected, "attempt {attempt}");
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 5);

        rusqlite::Connection::open(database)
            .unwrap()
            .execute_batch("DROP TABLE limits;")
            .unwrap();
        for path in API {
            let response = post(&app, path, "application/json", valid_body(path)).await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 5);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn static_files_that_are_missing_oversized_or_outside_the_root_are_not_found() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("static");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let secret = directory.path().join("secret.txt");
        std::fs::write(&secret, "secret").unwrap();
        std::os::unix::fs::symlink(&secret, root.join("link.txt")).unwrap();
        std::os::unix::fs::symlink("missing", root.join("dangling.txt")).unwrap();
        for (name, size) in [
            ("largest.txt", MAX_STATIC_BYTES),
            ("oversized.txt", MAX_STATIC_BYTES + 1),
        ] {
            let file = std::fs::File::create(root.join(name)).unwrap();
            file.set_len(size).unwrap();
        }
        let mut config = config(directory.path());
        config.static_dir = Some(root);
        let app = build_app(config, Arc::new(MockSigner::new(challenge_response()))).unwrap();
        for (name, status) in [
            ("largest.txt", 200),
            ("oversized.txt", 404),
            ("link.txt", 404),
            ("dangling.txt", 404),
            ("missing.txt", 404),
            ("sub", 404),
            ("largest.txt/child", 404),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("/register/{name}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), status, "{name}");
        }
    }
}

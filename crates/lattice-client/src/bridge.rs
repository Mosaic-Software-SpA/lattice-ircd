//! Loopback-only plaintext-to-post-quantum-TLS bridge.
//!
//! Local IRC clients speak plaintext to `127.0.0.1`; the bridge opens a fresh
//! TLS 1.3 `X25519MLKEM768` mutual-TLS connection to the configured server for
//! every local client. The plaintext hop never leaves loopback.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tracing::{debug, info, warn};

use crate::cert::create_private_directory;
use crate::config::ClientConfig;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// Pause after a failed accept so a persistent error cannot spin a core.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
/// How long a local client has to send the bridge password.
const LOCAL_PASSWORD_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest first line read while waiting for the bridge password.
const MAX_LOCAL_LINE_BYTES: usize = 512;

struct BridgeState {
    config: ClientConfig,
    config_dir: PathBuf,
    connector: Mutex<TlsConnector>,
    server_name: ServerName<'static>,
    semaphore: Arc<Semaphore>,
}

/// Run the bridge until the process receives Ctrl-C.
///
/// # Errors
///
/// Returns an error when the listener cannot bind, the initial credential
/// cannot be loaded, or the accept loop fails.
pub async fn run(config: ClientConfig, config_dir: PathBuf) -> Result<()> {
    config.validate()?;
    create_private_directory(&config_dir)?;
    let connector = TlsConnector::from(Arc::new(build_connector(&config, &config_dir)?));
    let server = config.server_address()?;
    let server_name = ServerName::try_from(server.host.clone())
        .with_context(|| format!("{} is not a valid TLS server name", server.host))?;
    let listen = config.listen_address()?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("cannot bind the bridge listener at {listen}"))?;
    info!(
        listen = %listen,
        server = %server.display(),
        tls = true,
        "bridge listening"
    );

    let state = Arc::new(BridgeState {
        config: config.clone(),
        config_dir: config_dir.clone(),
        connector: Mutex::new(connector),
        server_name,
        semaphore: Arc::new(Semaphore::new(config.max_connections)),
    });

    let renewal = tokio::spawn(renewal_loop(config, config_dir));
    let result = tokio::select! {
        result = accept_loop(listener, state) => result,
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    renewal.abort();
    result
}

/// Serve an already-bound listener until it errors or the returned future is
/// cancelled. Intended for integration tests and embedders.
///
/// # Errors
///
/// Returns an error when the initial credential cannot be loaded or accepting
/// a connection fails fatally.
pub async fn serve(listener: TcpListener, config: ClientConfig, config_dir: PathBuf) -> Result<()> {
    config.validate()?;
    if let Some(warning) = open_bridge_warning(&config) {
        warn!(listen = %config.listen, "{warning}");
    }
    let connector = TlsConnector::from(Arc::new(build_connector(&config, &config_dir)?));
    let server = config.server_address()?;
    let server_name = ServerName::try_from(server.host.clone())
        .with_context(|| format!("{} is not a valid TLS server name", server.host))?;
    let state = Arc::new(BridgeState {
        config: config.clone(),
        config_dir,
        connector: Mutex::new(connector),
        server_name,
        semaphore: Arc::new(Semaphore::new(config.max_connections)),
    });
    accept_loop(listener, state).await
}

async fn accept_loop(listener: TcpListener, state: Arc<BridgeState>) -> Result<()> {
    loop {
        // A failed accept (descriptor exhaustion, an aborted connection) is
        // transient. Ending the bridge would also end certificate renewal.
        let local = match listener.accept().await {
            Ok((local, _)) => local,
            Err(error) => {
                warn!(error = %error, "cannot accept a local connection");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let permit = state
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .context("the bridge connection limiter closed")?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let peer = local.peer_addr().ok();
            if let Err(error) = proxy_connection(local, &state).await {
                warn!(
                    local = ?peer,
                    server = %state.config.server,
                    error = ?error,
                    "bridge connection ended"
                );
            }
            drop(permit);
        });
    }
}

async fn proxy_connection(mut local: TcpStream, state: &BridgeState) -> Result<()> {
    let _ = local.set_nodelay(true);
    let server = match state.config.server_address() {
        Ok(server) => server,
        Err(error) => {
            report_upstream_failure(&mut local, &error).await;
            return Err(error);
        }
    };
    // Loopback is shared by every process on the machine. When a bridge
    // password is configured, nothing is opened upstream for a client that
    // has not presented it.
    let leftover = match &state.config.local_password {
        Some(password) => match authenticate_local(&mut local, password).await {
            Some(leftover) => leftover,
            None => {
                let line = b"ERROR :Bridge password required\r\n";
                let _ = timeout(Duration::from_millis(250), local.write_all(line)).await;
                let _ = timeout(Duration::from_millis(250), local.shutdown()).await;
                bail!("a local client did not present the bridge password");
            }
        },
        None => Vec::new(),
    };
    let connector = refresh_connector(state);

    let upstream = async {
        let tcp = timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((server.host.as_str(), server.port)),
        )
        .await
        .context("timed out connecting to the IRC server")?
        .with_context(|| format!("cannot connect to {}", server.display()))?;
        let _ = tcp.set_nodelay(true);

        timeout(
            HANDSHAKE_TIMEOUT,
            connector.connect(state.server_name.clone(), tcp),
        )
        .await
        .context("timed out during the post-quantum TLS handshake")?
        .context("the post-quantum mutual-TLS handshake failed")
    }
    .await;

    let mut remote = match upstream {
        Ok(remote) => remote,
        Err(error) => {
            report_upstream_failure(&mut local, &error).await;
            return Err(error);
        }
    };

    if !leftover.is_empty()
        && let Err(error) = remote
            .write_all(&leftover)
            .await
            .context("the bridged connection failed")
    {
        report_upstream_failure(&mut local, &error).await;
        return Err(error);
    }
    if let Err(error) = copy_bidirectional(&mut local, &mut remote)
        .await
        .context("the bridged connection failed")
    {
        report_upstream_failure(&mut local, &error).await;
        return Err(error);
    }
    Ok(())
}

/// Read the first line from a local client and check it is `PASS <password>`.
///
/// Returns the bytes received after that line, which belong to the IRC
/// session, or `None` when the password is missing, wrong, late, or the line
/// is too long. The password line itself is consumed and never forwarded.
async fn authenticate_local(local: &mut TcpStream, password: &str) -> Option<Vec<u8>> {
    let mut received = Vec::new();
    let mut chunk = [0_u8; 512];
    let line_end = timeout(LOCAL_PASSWORD_TIMEOUT, async {
        loop {
            if let Some(position) = received.iter().position(|byte| *byte == b'\n') {
                return Some(position);
            }
            if received.len() > MAX_LOCAL_LINE_BYTES {
                return None;
            }
            match local.read(&mut chunk).await {
                Ok(0) | Err(_) => return None,
                Ok(count) => received.extend_from_slice(&chunk[..count]),
            }
        }
    })
    .await
    .ok()
    .flatten()?;
    let line = received.get(..line_end)?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let (command, argument) = line.split_at(line.iter().position(|byte| *byte == b' ')?);
    let argument = argument.get(1..)?;
    let argument = argument.strip_prefix(b":").unwrap_or(argument);
    if !command.eq_ignore_ascii_case(b"PASS") || !constant_time_eq(argument, password.as_bytes()) {
        return None;
    }
    received.get(line_end + 1..).map(<[u8]>::to_vec)
}

/// Compare two byte strings without an early exit on the first difference.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

/// Tell the local client why the bridge could not reach the IRC server.
///
/// Without this line the bridge would only close the loopback socket, which
/// reaches the user as an opaque `ECONNRESET`.
async fn report_upstream_failure(local: &mut TcpStream, error: &anyhow::Error) {
    const MAX_TEXT_BYTES: usize = 400;

    let mut text = format!("{error:#}").replace(['\r', '\n'], " ");
    if text.len() > MAX_TEXT_BYTES {
        let mut end = MAX_TEXT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    let line = format!("ERROR :Bridge cannot reach the IRC server: {text}\r\n");
    let _ = timeout(Duration::from_millis(250), local.write_all(line.as_bytes())).await;
    let _ = timeout(Duration::from_millis(250), local.shutdown()).await;
}

fn refresh_connector(state: &BridgeState) -> TlsConnector {
    match build_connector(&state.config, &state.config_dir) {
        Ok(config) => {
            let connector = TlsConnector::from(Arc::new(config));
            if let Ok(mut cached) = state.connector.lock() {
                *cached = connector.clone();
            }
            connector
        }
        Err(error) => {
            warn!(error = %error, "using the last known-good client credential");
            match state.connector.lock() {
                Ok(cached) => cached.clone(),
                Err(poisoned) => poisoned.into_inner().clone(),
            }
        }
    }
}

fn build_connector(
    config: &ClientConfig,
    config_dir: &Path,
) -> Result<tokio_rustls::rustls::ClientConfig> {
    let certificate = config.certificate_path(config_dir);
    let key = config.private_key_path(config_dir);
    let ca = config.ca_path(config_dir);
    crate::cert::ensure_private_key_permissions(&key)?;
    ircd_tls::client_config(&certificate, &key, &ca)
}

async fn renewal_loop(config: ClientConfig, config_dir: PathBuf) {
    let interval = Duration::from_secs(config.check_interval_hours.saturating_mul(3600));
    loop {
        let config_for_check = config.clone();
        let directory = config_dir.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            crate::renew::renew_if_due(&config_for_check, &directory)
        })
        .await;
        match outcome {
            Ok(Ok(Some(renewed))) => info!(
                fingerprint = %renewed.fingerprint,
                expires_in_days = crate::cert::days_remaining(renewed.not_after),
                "certificate renewed"
            ),
            Ok(Ok(None)) => debug!("certificate is outside its renewal window"),
            Ok(Err(error)) => warn!(error = ?error, "automatic certificate renewal failed"),
            Err(error) => warn!(error = ?error, "renewal task failed"),
        }
        tokio::time::sleep(interval).await;
    }
}

/// The start-up warning for a bridge that any local process can use, or
/// `None` when a bridge password is configured.
#[must_use]
pub fn open_bridge_warning(config: &ClientConfig) -> Option<&'static str> {
    config.local_password.is_none().then_some(
        "no local_password is set: any process on this machine can use this \
         account's certificate through the bridge",
    )
}

/// Validate the server name without performing I/O.
///
/// # Errors
///
/// Returns an error when the host is not a valid DNS name or IP literal.
pub fn validate_server_name(host: &str) -> Result<()> {
    ServerName::try_from(host.to_owned())
        .map(|_| ())
        .map_err(|_| anyhow::anyhow!("{host} is not a valid TLS server name"))
}

/// Refuse to start if the configured listener is not loopback.
///
/// # Errors
///
/// Returns an error when the listener is not a loopback socket address.
pub fn require_loopback_listener(config: &ClientConfig) -> Result<()> {
    let address = config.listen_address()?;
    if !address.ip().is_loopback() {
        bail!("the bridge listener must remain loopback-only");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn a_non_loopback_listener_is_rejected_before_the_bridge_binds() {
        let mut config = test_config();
        config.listen = "192.0.2.1:6667".to_owned();
        assert!(require_loopback_listener(&config).is_err());
    }

    #[test]
    fn constant_time_comparison_matches_only_identical_byte_strings() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret1"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn a_bridge_without_a_password_warns_and_one_with_a_password_does_not() {
        let mut config = test_config();
        let warning = open_bridge_warning(&config).unwrap();
        assert!(warning.contains("local_password"));
        config.local_password = Some("correct-horse-battery".to_owned());
        assert!(open_bridge_warning(&config).is_none());
    }

    #[test]
    fn a_loopback_listener_is_accepted() {
        require_loopback_listener(&test_config()).unwrap();
    }

    fn test_config() -> ClientConfig {
        ClientConfig {
            account: "alice".to_owned(),
            server: "irc.example.com:6697".to_owned(),
            registrar: "https://register.example.com".to_owned(),
            listen: "127.0.0.1:6667".to_owned(),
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
}

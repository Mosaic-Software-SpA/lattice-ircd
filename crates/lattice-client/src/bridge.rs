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
    let state = Arc::new(prepare_bridge(&config, &config_dir)?);
    let listen = config.listen_address()?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("cannot bind the bridge listener at {listen}"))?;
    info!(
        listen = %listen,
        server = %config.server_address()?.display(),
        tls = true,
        "bridge listening"
    );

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
    let state = Arc::new(prepare_bridge(&config, &config_dir)?);
    accept_loop(listener, state).await
}

/// Warn about an open bridge and load everything a connection needs.
fn prepare_bridge(config: &ClientConfig, config_dir: &Path) -> Result<BridgeState> {
    if let Some(warning) = open_bridge_warning(config) {
        warn!(listen = %config.listen, "{warning}");
    }
    let connector = TlsConnector::from(Arc::new(build_connector(config, config_dir)?));
    let server = config.server_address()?;
    let server_name = ServerName::try_from(server.host.clone())
        .with_context(|| format!("{} is not a valid TLS server name", server.host))?;
    Ok(BridgeState {
        config: config.clone(),
        config_dir: config_dir.to_path_buf(),
        connector: Mutex::new(connector),
        server_name,
        semaphore: Arc::new(Semaphore::new(config.max_connections)),
    })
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
        Some(password) => {
            match authenticate_local(&mut local, password, LOCAL_PASSWORD_TIMEOUT).await {
                Some(leftover) => leftover,
                None => {
                    let line = b"ERROR :Bridge password required\r\n";
                    let _ = timeout(Duration::from_millis(250), local.write_all(line)).await;
                    let _ = timeout(Duration::from_millis(250), local.shutdown()).await;
                    bail!("a local client did not present the bridge password");
                }
            }
        }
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
async fn authenticate_local(
    local: &mut TcpStream,
    password: &str,
    limit: Duration,
) -> Option<Vec<u8>> {
    let mut received = Vec::new();
    let mut chunk = [0_u8; 512];
    timeout(limit, async {
        loop {
            match check_local_password(&received, password) {
                LocalPassword::Incomplete => {}
                LocalPassword::Refused => return None,
                LocalPassword::Accepted(leftover) => return Some(leftover.to_vec()),
            }
            match local.read(&mut chunk).await {
                Ok(0) | Err(_) => return None,
                Ok(count) => received.extend_from_slice(&chunk[..count]),
            }
        }
    })
    .await
    .ok()
    .flatten()
}

/// What the bytes received so far say about the bridge password.
#[derive(Debug, PartialEq, Eq)]
enum LocalPassword<'a> {
    /// The first line has not ended yet.
    Incomplete,
    /// The first line is not `PASS <password>`, or is too long.
    Refused,
    /// The password matched; the rest belongs to the IRC session.
    Accepted(&'a [u8]),
}

fn check_local_password<'a>(received: &'a [u8], password: &str) -> LocalPassword<'a> {
    let line_end = received.iter().position(|byte| *byte == b'\n');
    if line_end.unwrap_or(received.len()) > MAX_LOCAL_LINE_BYTES {
        return LocalPassword::Refused;
    }
    let Some(line_end) = line_end else {
        return LocalPassword::Incomplete;
    };
    let (line, rest) = received.split_at(line_end);
    if pass_argument(line).is_some_and(|given| constant_time_eq(given, password.as_bytes())) {
        LocalPassword::Accepted(rest.get(1..).unwrap_or_default())
    } else {
        LocalPassword::Refused
    }
}

/// The argument of a `PASS` line given without its line feed.
fn pass_argument(line: &[u8]) -> Option<&[u8]> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let (command, argument) = line.split_at(line.iter().position(|byte| *byte == b' ')?);
    if !command.eq_ignore_ascii_case(b"PASS") {
        return None;
    }
    let argument = argument.get(1..)?;
    Some(argument.strip_prefix(b":").unwrap_or(argument))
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
    let line = upstream_failure_line(error);
    let _ = timeout(Duration::from_millis(250), local.write_all(line.as_bytes())).await;
    let _ = timeout(Duration::from_millis(250), local.shutdown()).await;
}

/// One bounded IRC `ERROR` line describing `error`.
fn upstream_failure_line(error: &anyhow::Error) -> String {
    const MAX_TEXT_BYTES: usize = 400;

    let mut text = format!("{error:#}").replace(['\r', '\n'], " ");
    if text.len() > MAX_TEXT_BYTES {
        let mut end = MAX_TEXT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    format!("ERROR :Bridge cannot reach the IRC server: {text}\r\n")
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
    use crate::test_support::{
        Authority, assert_refused, private_key_pem, require_mldsa, valid_config as test_config,
        write_private,
    };
    use std::fs;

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

    const PASSWORD: &str = "correct-horse-battery";

    #[test]
    fn only_a_complete_pass_line_with_the_exact_password_is_accepted() {
        for (received, leftover) in [
            (&b"PASS correct-horse-battery\r\n"[..], &b""[..]),
            (b"PASS correct-horse-battery\n", b""),
            (b"pass :correct-horse-battery\r\nNICK a\r\n", b"NICK a\r\n"),
        ] {
            assert_eq!(
                check_local_password(received, PASSWORD),
                LocalPassword::Accepted(leftover)
            );
        }
        for incomplete in [
            &b""[..],
            b"PASS correct-horse-battery",
            b"PASS x\r",
            &[b'A'; 512],
        ] {
            assert_eq!(
                check_local_password(incomplete, PASSWORD),
                LocalPassword::Incomplete
            );
        }
        for refused in [
            &b"\n"[..],
            b"\r\n",
            b"PASS\r\n",
            b"PASS \r\n",
            b"PASS :\r\n",
            b" PASS correct-horse-battery\r\n",
            b"PASS  correct-horse-battery\r\n",
            b"PASS\tcorrect-horse-battery\r\n",
            b"PASS correct-horse-battery \r\n",
            b"PASS ::correct-horse-battery\r\n",
            b"PASS correct-horse-batter\r\n",
            b"PASS correct-horse-battery1\r\n",
            b"PASS Correct-horse-battery\r\n",
            b"PASS correct-horse-battery\0\r\n",
            b"PASS correct-horse-battery\r\r\n",
            b"PASS \xff\xfe\r\n",
            b"PASSWORD correct-horse-battery\r\n",
            b"NICK correct-horse-battery\r\n",
            b"NICK a\r\nPASS correct-horse-battery\r\n",
            &[b'A'; 513],
            &[&[b' '; 513][..], b"\n"].concat(),
        ] {
            assert_eq!(
                check_local_password(refused, PASSWORD),
                LocalPassword::Refused,
                "{refused:?}"
            );
        }
    }

    /// Run `authenticate_local` against a peer that sends `parts` and then
    /// closes, or stays silent.
    async fn authenticate(parts: &[&[u8]], close: bool) -> Option<Vec<u8>> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut local, _) = listener.accept().await.unwrap();
        for part in parts {
            peer.write_all(part).await.unwrap();
        }
        if close {
            peer.shutdown().await.unwrap();
        }
        authenticate_local(&mut local, PASSWORD, Duration::from_millis(100)).await
    }

    #[tokio::test]
    async fn a_local_client_that_closes_early_or_stays_silent_is_not_authenticated() {
        assert_eq!(authenticate(&[], true).await, None);
        assert_eq!(
            authenticate(&[b"PASS correct-horse-battery"], true).await,
            None
        );
        assert_eq!(authenticate(&[], false).await, None);
        assert_eq!(authenticate(&[b"PASS correct"], false).await, None);
        assert_eq!(authenticate(&[&[b'A'; 2_000]], false).await, None);
        assert_eq!(
            authenticate(&[b"PASS correct-", b"horse-battery\r\nNICK a"], false).await,
            Some(b"NICK a".to_vec())
        );
    }

    #[test]
    fn an_upstream_failure_is_reported_as_exactly_one_bounded_line() {
        let hostile = anyhow::anyhow!("one\r\nQUIT\ntwo").context("outer");
        assert_eq!(
            upstream_failure_line(&hostile),
            "ERROR :Bridge cannot reach the IRC server: outer: one  QUIT two\r\n"
        );
        // A multi-byte character straddling the limit is dropped whole.
        for text in [
            "x".repeat(401),
            format!("{}é", "x".repeat(399)),
            "é".repeat(4_000),
        ] {
            let line = upstream_failure_line(&anyhow::anyhow!(text));
            assert!(line.len() <= 512, "{}", line.len());
            assert!(line.ends_with("\r\n"));
        }
        assert!(
            upstream_failure_line(&anyhow::anyhow!("x".repeat(400))).contains(&"x".repeat(400))
        );
    }

    #[test]
    fn a_host_that_cannot_be_a_tls_server_name_is_refused() {
        for host in [
            "",
            ".",
            "a..b",
            "-a",
            "a b",
            "a\0",
            "a\r\n",
            "bücher.example",
            "[::1]",
            "1.2.3.4:1",
            &"a".repeat(64),
            &["a"; 128].join("."),
        ] {
            assert_refused(validate_server_name(host), "not a valid TLS server name");
        }
        for host in ["a", "irc.example.com", "127.0.0.1", "::1", &"a".repeat(63)] {
            validate_server_name(host).unwrap();
        }
    }

    #[test]
    fn an_unparseable_listener_is_refused_before_the_bridge_binds() {
        for (listen, fragment) in [
            ("", "numeric IP address"),
            ("localhost:6667", "numeric IP address"),
            ("0.0.0.0:6667", "loopback-only"),
        ] {
            let mut config = test_config();
            config.listen = listen.to_owned();
            assert_refused(require_loopback_listener(&config), fragment);
        }
    }

    #[tokio::test]
    async fn the_bridge_refuses_to_start_with_an_invalid_configuration_or_credential() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("client");
        let mut invalid = test_config();
        invalid.listen = "0.0.0.0:0".to_owned();
        let listener = || TcpListener::bind("127.0.0.1:0");
        assert_refused(run(invalid.clone(), path.clone()).await, "loopback-only");
        assert_refused(
            serve(listener().await.unwrap(), invalid, path.clone()).await,
            "loopback-only",
        );
        assert_refused(run(test_config(), path.clone()).await, "cannot inspect");
        assert_refused(
            serve(listener().await.unwrap(), test_config(), path.clone()).await,
            "cannot inspect",
        );
        write_private(&path.join("alice-key.pem"), "not a key");
        assert_refused(
            build_connector(&test_config(), &path),
            "cannot load a private key",
        );
        write_private(&path.join("alice-key.pem"), private_key_pem(1));
        assert_refused(build_connector(&test_config(), &path), "ca.pem");
    }

    #[test]
    fn a_key_that_does_not_belong_to_the_certificate_is_refused() {
        if !require_mldsa() {
            return;
        }
        let authority = Authority::new("Test CA");
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        fs::write(path.join("ca.pem"), authority.pem()).unwrap();
        fs::write(path.join("alice.pem"), authority.issue("alice", 1)).unwrap();
        write_private(&path.join("alice-key.pem"), private_key_pem(2));
        assert_refused(build_connector(&test_config(), path), "do not match");
        write_private(&path.join("alice-key.pem"), private_key_pem(1));
        build_connector(&test_config(), path).unwrap();

        // Once running, a broken replacement falls back to the last good one.
        let state = prepare_bridge(&test_config(), path).unwrap();
        fs::write(path.join("alice.pem"), "garbage").unwrap();
        let before = Arc::as_ptr(state.connector.lock().unwrap().config());
        assert_eq!(Arc::as_ptr(refresh_connector(&state).config()), before);
    }

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn running_the_bridge_without_a_password_logs_the_open_bridge_warning() {
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .finish();
        // Global, because a thread-local subscriber races with other tests
        // reaching the same log statement first. The listener address tells
        // this test's line apart from theirs.
        tracing::subscriber::set_global_default(subscriber).unwrap();
        tracing::callsite::rebuild_interest_cache();
        let mut config = test_config();
        config.listen = "127.9.9.9:6667".to_owned();
        let directory = tempfile::tempdir().unwrap();
        // The credential is missing, so the bridge stops right after start-up.
        let result = run(config, directory.path().join("client")).await;
        assert_refused(result, "cannot inspect");
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        let line = text.lines().find(|line| line.contains("127.9.9.9:6667"));
        assert!(
            line.is_some_and(|line| line.contains("no local_password is set")),
            "{text:?}"
        );
    }
}

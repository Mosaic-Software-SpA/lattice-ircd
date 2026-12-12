//! Server runtime: listeners, the single-owner actor, and graceful shutdown.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use ircd_core::config::{Config, ListenerConfig};
use ircd_core::state::{Action, CloseReason, ConnId, ServerState};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{RwLock, mpsc, watch};
use tokio::time::{MissedTickBehavior, interval, timeout};
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

use crate::config_load;
use crate::connection;
use crate::tls;

static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);

/// Idle time before the first TCP keepalive probe.
const KEEPALIVE_TIME: Duration = Duration::from_secs(30);
/// Interval between keepalive probes.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Probes before the kernel reports the peer dead.
const KEEPALIVE_RETRIES: u32 = 3;

/// Events delivered to the single-owner state actor.
#[derive(Debug)]
pub enum Event {
    /// A connection completed its transport handshake.
    Connected {
        /// Connection identifier.
        conn: ConnId,
        /// Peer address (numeric; reverse DNS is deliberately not used).
        peer_host: String,
        /// Whether the connection is inside TLS.
        tls: bool,
        /// Client certificate fingerprint.
        fingerprint: Option<[u8; 32]>,
        /// Outbound line channel.
        outbound: mpsc::Sender<Vec<u8>>,
        /// Per-connection shutdown signal.
        shutdown: watch::Sender<bool>,
    },
    /// A parsed client message.
    Message {
        /// Connection identifier.
        conn: ConnId,
        /// Parsed message.
        message: ircd_core::message::Message,
    },
    /// The transport closed.
    Disconnected {
        /// Connection identifier.
        conn: ConnId,
    },
}

struct ConnHandle {
    outbound: mpsc::Sender<Vec<u8>>,
    shutdown: watch::Sender<bool>,
}

/// Run the server until SIGINT/SIGTERM or an operator shutdown.
///
/// # Errors
///
/// Returns an error when the configuration cannot be loaded or a listener
/// cannot bind.
pub async fn run(config_path: PathBuf) -> Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal = tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });
    let result = run_with_shutdown(config_path, shutdown_rx).await;
    signal.abort();
    result
}

/// Run the server with an externally controlled shutdown signal.
///
/// This is the testable entry point; [`run`] wraps it with OS signals.
///
/// # Errors
///
/// Returns an error when configuration loading or listener binding fails.
pub async fn run_with_shutdown(
    config_path: PathBuf,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let loaded = config_load::load(&config_path)?;
    let config = loaded.config.clone();
    let now = unix_now();
    let state = ServerState::new(config.clone(), now, loaded.motd.clone())
        .context("cannot build server state")?;
    let (events_tx, events_rx) = mpsc::unbounded_channel();
    let revocations = Arc::new(RwLock::new(loaded.revocations.clone()));
    let sendq_capacity = config_load::sendq_capacity(&config);

    let mut listeners = Vec::new();
    for listener in &config.listeners {
        let task = spawn_listener(
            listener.clone(),
            &config,
            events_tx.clone(),
            shutdown.clone(),
            revocations.clone(),
            sendq_capacity,
        )?;
        listeners.push(task);
    }
    info!(
        listeners = listeners.len(),
        "ircd started; post-quantum mutual TLS is mandatory"
    );

    let actor = tokio::spawn(actor_loop(
        state,
        events_rx,
        shutdown.clone(),
        config_path,
        revocations,
    ));

    tokio::select! {
        result = actor => {
            match result {
                Ok(Ok(action)) => {
                    if let Some(action) = action {
                        info!(?action, "operator shutdown");
                    }
                }
                Ok(Err(error)) => error!(%error, "actor failed"),
                Err(error) => error!(%error, "actor task failed"),
            }
        }
        _ = shutdown.changed() => {
            info!("shutdown requested");
        }
    }

    for listener in listeners {
        listener.abort();
    }
    Ok(())
}

fn spawn_listener(
    listener: ListenerConfig,
    config: &Config,
    events: mpsc::UnboundedSender<Event>,
    shutdown: watch::Receiver<bool>,
    revocations: Arc<RwLock<Vec<[u8; 32]>>>,
    sendq_capacity: usize,
) -> Result<tokio::task::JoinHandle<()>> {
    let tcp = std::net::TcpListener::bind((listener.host.as_str(), listener.port))
        .with_context(|| format!("cannot bind {}:{}", listener.host, listener.port))?;
    tcp.set_nonblocking(true)
        .context("cannot set the listener non-blocking")?;
    let tcp = TcpListener::from_std(tcp).context("cannot adopt the listener")?;
    let local_address = tcp.local_addr().context("cannot read the local address")?;
    info!(address = %local_address, tls = listener.tls, "listener bound");

    let tls_config = if listener.tls {
        let certificate = listener
            .cert_file
            .as_ref()
            .context("TLS listener is missing cert_file")?;
        let key = listener
            .key_file
            .as_ref()
            .context("TLS listener is missing key_file")?;
        let client_ca = listener
            .client_ca_file
            .as_ref()
            .context("TLS listener is missing client_ca_file")?;
        Some(Arc::new(tls::server_config(certificate, key, client_ca)?))
    } else {
        warn!(
            address = %local_address,
            "insecure plaintext listener enabled; use only for loopback testing"
        );
        None
    };
    let handshake_timeout = Duration::from_secs(config.tls.handshake_timeout_s);

    Ok(tokio::spawn(async move {
        let mut shutdown = shutdown;
        loop {
            let accepted = tokio::select! {
                _ = shutdown.changed() => break,
                accepted = tcp.accept() => accepted,
            };
            let Ok((stream, peer)) = accepted else {
                continue;
            };
            if let Err(error) = configure_tcp_keepalive(&stream) {
                warn!(peer = %peer, %error, "cannot enable TCP keepalive");
            }
            let conn = NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed);
            let events = events.clone();
            let revocations = revocations.clone();

            if let Some(tls_config) = &tls_config {
                let acceptor = TlsAcceptor::from(tls_config.clone());
                tokio::spawn(async move {
                    let handshake = timeout(handshake_timeout, acceptor.accept(stream)).await;
                    let mut tls_stream = match handshake {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(error)) => {
                            warn!(conn, peer = %peer, %error, "TLS handshake rejected");
                            return;
                        }
                        Err(_) => {
                            warn!(conn, peer = %peer, "TLS handshake timed out");
                            return;
                        }
                    };
                    let Some(fingerprint) = tls_stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|certificates| certificates.first())
                        .map(tls::certificate_fingerprint)
                    else {
                        warn!(conn, peer = %peer, "client certificate missing after handshake");
                        return;
                    };
                    {
                        let revoked = revocations.read().await;
                        if tls::is_revoked(&revoked, &fingerprint) {
                            warn!(conn, peer = %peer, "revoked client certificate");
                            let _ = tls_stream
                                .write_all(b"ERROR :Client certificate revoked\r\n")
                                .await;
                            let _ = tls_stream.shutdown().await;
                            return;
                        }
                    }
                    info!(conn, peer = %peer, "post-quantum mutual TLS established");
                    let peer_host = peer.ip().to_string();
                    let (outbound_tx, outbound_rx) = mpsc::channel(sendq_capacity);
                    let (conn_shutdown_tx, conn_shutdown_rx) = watch::channel(false);
                    if events
                        .send(Event::Connected {
                            conn,
                            peer_host,
                            tls: true,
                            fingerprint: Some(fingerprint),
                            outbound: outbound_tx,
                            shutdown: conn_shutdown_tx,
                        })
                        .is_err()
                    {
                        return;
                    }
                    connection::serve(tls_stream, conn, events, outbound_rx, conn_shutdown_rx)
                        .await;
                });
            } else {
                tokio::spawn(async move {
                    let conn = conn;
                    let peer_host = peer.ip().to_string();
                    let (outbound_tx, outbound_rx) = mpsc::channel(sendq_capacity);
                    let (conn_shutdown_tx, conn_shutdown_rx) = watch::channel(false);
                    if events
                        .send(Event::Connected {
                            conn,
                            peer_host,
                            tls: false,
                            fingerprint: None,
                            outbound: outbound_tx,
                            shutdown: conn_shutdown_tx,
                        })
                        .is_err()
                    {
                        return;
                    }
                    connection::serve(stream, conn, events, outbound_rx, conn_shutdown_rx).await;
                });
            }
        }
    }))
}

async fn actor_loop(
    mut state: ServerState,
    mut events: mpsc::UnboundedReceiver<Event>,
    mut shutdown: watch::Receiver<bool>,
    config_path: PathBuf,
    revocations: Arc<RwLock<Vec<[u8; 32]>>>,
) -> Result<Option<Action>> {
    let mut handles: HashMap<ConnId, ConnHandle> = HashMap::new();
    let mut ticker = interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut stop = None;

    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = ticker.tick() => {
                let now = unix_now();
                state.sweep_connections(now);
                pump(&mut state, &mut handles, now);
            }
            event = events.recv() => {
                let Some(event) = event else {
                    break;
                };
                let now = unix_now();
                match event {
                    Event::Connected { conn, peer_host, tls, fingerprint, outbound, shutdown: conn_shutdown } => {
                        match state.connect(conn, &peer_host, tls, fingerprint, now) {
                            Ok(()) => info!(conn, peer = %peer_host, tls, "connection admitted"),
                            Err(refusal) => info!(
                                conn,
                                peer = %peer_host,
                                reason = refusal.as_str(),
                                "connection refused"
                            ),
                        }
                        handles.insert(conn, ConnHandle { outbound, shutdown: conn_shutdown });
                        pump(&mut state, &mut handles, now);
                    }
                    Event::Message { conn, message } => {
                        state.handle(conn, message, now);
                        pump(&mut state, &mut handles, now);
                    }
                    Event::Disconnected { conn } => {
                        state.note_close_reason(conn, CloseReason::TransportClosed);
                        state.disconnect(conn, now, "Connection closed");
                        if let Some(handle) = handles.remove(&conn) {
                            let _ = handle.shutdown.send(true);
                        }
                        pump(&mut state, &mut handles, now);
                    }
                }

                for action in state.take_actions() {
                    match action {
                        Action::Rehash => match config_load::load(&config_path) {
                            Ok(loaded) => {
                                state.apply_config(loaded.config.clone(), loaded.motd);
                                *revocations.write().await = loaded.revocations;
                                info!("configuration reloaded");
                            }
                            Err(error) => error!(%error, "rehash failed; keeping the old configuration"),
                        },
                        other => {
                            stop = Some(other);
                            break;
                        }
                    }
                }
                if stop.is_some() {
                    break;
                }
            }
        }
    }

    for handle in handles.into_values() {
        let _ = handle.shutdown.send(true);
    }
    Ok(stop)
}

fn pump(state: &mut ServerState, handles: &mut HashMap<ConnId, ConnHandle>, now: u64) {
    flush(state, handles);
    let to_close: Vec<ConnId> = handles
        .keys()
        .copied()
        .filter(|conn| state.should_close(*conn))
        .collect();
    for conn in to_close {
        if state.connection(conn).is_some() {
            state.disconnect(conn, now, "Closing Link");
        }
        if let Some(handle) = handles.remove(&conn) {
            let _ = handle.shutdown.send(true);
        }
    }
    flush(state, handles);
    log_closed(state);
}

fn log_closed(state: &mut ServerState) {
    for closed in state.take_closed() {
        info!(
            conn = closed.conn,
            peer = %closed.peer_host,
            reason = closed.reason.as_str(),
            "connection closed"
        );
    }
}

fn configure_tcp_keepalive(stream: &tokio::net::TcpStream) -> std::io::Result<()> {
    let socket = socket2::SockRef::from(stream);
    socket.set_keepalive(true)?;
    let keepalive = socket2::TcpKeepalive::new().with_time(KEEPALIVE_TIME);
    // OpenBSD exposes SO_KEEPALIVE but not the per-socket idle, interval, or
    // probe-count knobs through socket2, so the system defaults apply there.
    #[cfg(not(target_os = "openbsd"))]
    let keepalive = keepalive
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_RETRIES);
    socket.set_tcp_keepalive(&keepalive)
}

fn flush(state: &mut ServerState, handles: &HashMap<ConnId, ConnHandle>) {
    let mut overloaded = Vec::new();
    for outbound in state.take_outbox() {
        if let Some(handle) = handles.get(&outbound.conn)
            && handle.outbound.try_send(outbound.line).is_err()
        {
            overloaded.push(outbound.conn);
        }
    }
    for conn in overloaded {
        state.request_close(conn, CloseReason::SendQueueOverflow);
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn accepted_connections_enable_tcp_keepalive() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(async move { TcpStream::connect(address).await.unwrap() });
        let (stream, _) = listener.accept().await.unwrap();

        configure_tcp_keepalive(&stream).unwrap();

        let socket = socket2::SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        let _ = client.await.unwrap();
    }
}

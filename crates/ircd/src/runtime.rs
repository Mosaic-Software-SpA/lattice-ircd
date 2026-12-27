//! Server runtime: listeners, the single-owner actor, and graceful shutdown.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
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
#[cfg(not(target_os = "openbsd"))]
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Probes before the kernel reports the peer dead.
#[cfg(not(target_os = "openbsd"))]
const KEEPALIVE_RETRIES: u32 = 3;

/// Capacity of the actor's event queue.
///
/// The queue is bounded so that peers cannot grow server memory by sending
/// lines faster than the actor handles them: when it is full, connection
/// readers stop reading from their sockets and TCP backpressure reaches the
/// sender.
pub const EVENT_QUEUE_CAPACITY: usize = 1024;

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

/// Most transport handshakes that may be in progress at once, over all peers.
pub const MAX_PENDING_HANDSHAKES: usize = 1024;

/// Pause after a failed `accept`, so that running out of file descriptors
/// does not turn the listener into a busy loop.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Longest a refusal line may take to reach a peer that is being turned away.
const REFUSAL_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Bounds the handshakes in progress, overall and per peer address.
///
/// The per-address connection cap is otherwise applied only after a complete
/// handshake, so a peer that opens sockets and never finishes one would hold a
/// task and a descriptor each until the handshake timeout.
#[derive(Debug)]
pub struct HandshakeLimiter {
    per_address: usize,
    total: usize,
    pending: Mutex<PendingHandshakes>,
}

#[derive(Debug, Default)]
struct PendingHandshakes {
    total: usize,
    by_address: HashMap<IpAddr, usize>,
}

/// One handshake slot; dropping it releases the slot.
#[derive(Debug)]
pub struct HandshakePermit {
    limiter: Arc<HandshakeLimiter>,
    address: IpAddr,
}

impl HandshakeLimiter {
    /// Create a limiter allowing `per_address` handshakes per peer address
    /// and `total` overall.
    #[must_use]
    pub fn new(per_address: usize, total: usize) -> Arc<Self> {
        Arc::new(Self {
            per_address,
            total,
            pending: Mutex::new(PendingHandshakes::default()),
        })
    }

    /// Take a slot for `address`, or return `None` when a cap is reached.
    #[must_use]
    pub fn try_acquire(self: &Arc<Self>, address: IpAddr) -> Option<HandshakePermit> {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending.total >= self.total {
            return None;
        }
        let count = pending.by_address.get(&address).copied().unwrap_or(0);
        if count >= self.per_address {
            return None;
        }
        pending.by_address.insert(address, count + 1);
        pending.total += 1;
        Some(HandshakePermit {
            limiter: Arc::clone(self),
            address,
        })
    }

    /// Handshakes currently in progress.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total
    }
}

impl Drop for HandshakePermit {
    fn drop(&mut self) {
        let mut pending = self
            .limiter
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pending.total = pending.total.saturating_sub(1);
        if let Some(count) = pending.by_address.get_mut(&self.address) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                pending.by_address.remove(&self.address);
            }
        }
    }
}

/// The TLS configuration of one listener, replaceable by REHASH.
#[derive(Clone)]
struct TlsSlot {
    host: String,
    port: u16,
    current: Arc<Mutex<Arc<rustls::ServerConfig>>>,
}

impl TlsSlot {
    fn load(&self) -> Arc<rustls::ServerConfig> {
        Arc::clone(&self.current.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn store(&self, config: rustls::ServerConfig) {
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(config);
    }
}

fn listener_tls_config(listener: &ListenerConfig) -> Result<rustls::ServerConfig> {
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
    tls::server_config(certificate, key, client_ca)
}

/// Rebuild the TLS configuration of every running TLS listener from `config`.
///
/// A listener whose new material cannot be loaded keeps its previous
/// configuration. Listeners cannot be added, removed, or rebound by REHASH.
fn reload_tls(slots: &[TlsSlot], config: &Config) {
    for slot in slots {
        let Some(listener) = config.listeners.iter().find(|listener| {
            listener.tls && listener.host == slot.host && listener.port == slot.port
        }) else {
            warn!(
                host = %slot.host,
                port = slot.port,
                "listener is absent from the reloaded configuration; restart to change listeners"
            );
            continue;
        };
        match listener_tls_config(listener) {
            Ok(tls_config) => {
                slot.store(tls_config);
                info!(host = %slot.host, port = slot.port, "TLS material reloaded");
            }
            Err(error) => error!(
                host = %slot.host,
                port = slot.port,
                error = %format!("{error:#}"),
                "cannot reload TLS material; keeping the previous configuration"
            ),
        }
    }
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

/// How long a shutdown waits for clients to receive their final line.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// How long the health check waits for each listener.
const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// Check that every configured listener of a running server accepts
/// connections.
///
/// It only opens and closes a TCP connection: no TLS handshake, so it needs
/// no client credential and never weakens the mutual-TLS requirement. A
/// wildcard bind address is probed over loopback.
///
/// # Errors
///
/// Returns an error when the configuration cannot be loaded or a listener
/// does not accept a connection in time.
pub async fn healthcheck(config_path: &Path) -> Result<()> {
    let loaded = config_load::load(config_path)?;
    // Checking no listener at all would pass; that server is unreachable.
    ensure_listeners(&loaded.config)?;
    for listener in &loaded.config.listeners {
        let host = probe_host(&listener.host);
        let connected = tokio::time::timeout(
            HEALTHCHECK_TIMEOUT,
            tokio::net::TcpStream::connect((host, listener.port)),
        )
        .await;
        if !matches!(connected, Ok(Ok(_))) {
            anyhow::bail!(
                "listener {}:{} is not accepting connections",
                listener.host,
                listener.port
            );
        }
    }
    Ok(())
}

/// A server without a listener runs but can never be reached.
fn ensure_listeners(config: &Config) -> Result<()> {
    if config.listeners.is_empty() {
        anyhow::bail!("no listeners are configured; add at least one [[listen]] section");
    }
    Ok(())
}

/// The peer address with an IPv4-mapped IPv6 address turned back into IPv4.
///
/// A listener on `::` reports IPv4 peers as `::ffff:a.b.c.d`; bans and
/// operator host masks written for the IPv4 address would never match that.
fn canonical_peer(peer: std::net::SocketAddr) -> std::net::SocketAddr {
    std::net::SocketAddr::new(peer.ip().to_canonical(), peer.port())
}

/// Where to reach a listener bound to `host`: a wildcard address is probed
/// over loopback.
fn probe_host(host: &str) -> &str {
    match host {
        "0.0.0.0" => "127.0.0.1",
        "::" | "[::]" => "::1",
        other => other,
    }
}

/// Turn the way the actor ended into the way the process ends.
fn exit_outcome(
    result: std::result::Result<Result<Option<Action>>, tokio::task::JoinError>,
) -> Result<()> {
    match result {
        Ok(Ok(Some(Action::Restart))) => {
            info!("operator restart");
            Err(anyhow::anyhow!(
                "restart requested by an operator; exiting with a failure status \
                 so the service supervisor starts the server again"
            ))
        }
        Ok(Ok(action)) => {
            if let Some(action) = action {
                info!(?action, "operator shutdown");
            }
            Ok(())
        }
        Ok(Err(error)) => {
            error!(%error, "actor failed");
            Err(error.context("the server actor failed"))
        }
        Err(error) => {
            error!(%error, "actor task failed");
            Err(anyhow::anyhow!("the server actor task failed: {error}"))
        }
    }
}

/// Run the server with an externally controlled shutdown signal.
///
/// This is the testable entry point; [`run`] wraps it with OS signals.
///
/// # Errors
///
/// Returns an error when configuration loading or listener binding fails,
/// when the actor fails, and when an operator issues `RESTART`: the non-zero
/// exit is what makes a supervisor (`Restart=on-failure`) start it again.
pub async fn run_with_shutdown(
    config_path: PathBuf,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let loaded = config_load::load(&config_path)?;
    ensure_listeners(&loaded.config)?;
    let config = loaded.config.clone();
    let now = unix_now();
    let state = ServerState::new(config.clone(), now, loaded.motd.clone())
        .context("cannot build server state")?;
    let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
    let revocations = Arc::new(RwLock::new(loaded.revocations.clone()));
    let sendq_capacity = config_load::sendq_capacity(&config);

    let handshakes =
        HandshakeLimiter::new(config.access.max_connections_per_ip, MAX_PENDING_HANDSHAKES);
    let (draining_tx, mut draining_rx) = mpsc::channel::<()>(1);
    let mut listeners = Vec::new();
    let mut tls_slots = Vec::new();
    let shared = ListenerShared {
        events: events_tx,
        shutdown: shutdown.clone(),
        revocations: Arc::clone(&revocations),
        sendq_capacity,
        handshakes,
        draining: draining_tx,
    };
    for listener in &config.listeners {
        let (task, slot) = spawn_listener(listener.clone(), &config, shared.clone())?;
        listeners.push(task);
        tls_slots.extend(slot);
    }
    info!(
        listeners = listeners.len(),
        "ircd started; post-quantum mutual TLS is mandatory"
    );

    let mut actor = tokio::spawn(actor_loop(
        state,
        events_rx,
        shutdown.clone(),
        config_path,
        revocations,
        tls_slots,
    ));

    // How the runtime ends decides the process exit status, which is what a
    // supervisor acts on: a clean stop stays stopped, a failure is restarted.
    let outcome = tokio::select! {
        result = &mut actor => exit_outcome(result),
        _ = shutdown.changed() => {
            info!("shutdown requested");
            // The actor sees the same signal and says goodbye to every client.
            let _ = timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut actor).await;
            Ok(())
        }
    };

    for listener in listeners {
        listener.abort();
    }
    // Returning ends the process, so first let the connection tasks flush the
    // final ERROR line. `recv` yields once the last task has dropped its
    // sender; a stalled peer only costs the timeout.
    drop(shared);
    let _ = timeout(SHUTDOWN_DRAIN_TIMEOUT, draining_rx.recv()).await;
    outcome
}

/// What every listener shares with the runtime.
#[derive(Clone)]
struct ListenerShared {
    events: mpsc::Sender<Event>,
    shutdown: watch::Receiver<bool>,
    revocations: Arc<RwLock<Vec<[u8; 32]>>>,
    sendq_capacity: usize,
    handshakes: Arc<HandshakeLimiter>,
    /// Never sent on: a live clone means a connection is still open.
    draining: mpsc::Sender<()>,
}

fn spawn_listener(
    listener: ListenerConfig,
    config: &Config,
    shared: ListenerShared,
) -> Result<(tokio::task::JoinHandle<()>, Option<TlsSlot>)> {
    let ListenerShared {
        events,
        mut shutdown,
        revocations,
        sendq_capacity,
        handshakes,
        draining,
    } = shared;
    let tcp = std::net::TcpListener::bind((listener.host.as_str(), listener.port))
        .with_context(|| format!("cannot bind {}:{}", listener.host, listener.port))?;
    tcp.set_nonblocking(true)
        .context("cannot set the listener non-blocking")?;
    let tcp = TcpListener::from_std(tcp).context("cannot adopt the listener")?;
    let local_address = tcp.local_addr().context("cannot read the local address")?;
    info!(address = %local_address, tls = listener.tls, "listener bound");

    let tls_slot = if listener.tls {
        Some(TlsSlot {
            host: listener.host.clone(),
            port: listener.port,
            current: Arc::new(Mutex::new(Arc::new(listener_tls_config(&listener)?))),
        })
    } else {
        warn!(
            address = %local_address,
            "insecure plaintext listener enabled; use only for loopback testing"
        );
        None
    };
    let listener_slot = tls_slot.clone();
    let handshake_timeout = Duration::from_secs(config.tls.handshake_timeout_s);

    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = shutdown.changed() => break,
                accepted = tcp.accept() => accepted,
            };
            let (stream, peer) = match accepted {
                Ok((stream, peer)) => (stream, canonical_peer(peer)),
                Err(error) => {
                    // Typically EMFILE/ENFILE. Without a pause the loop would
                    // spin on the same error and starve everything else.
                    warn!(address = %local_address, %error, "accept failed");
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                    }
                    continue;
                }
            };
            let Some(permit) = handshakes.try_acquire(peer.ip()) else {
                warn!(peer = %peer, "too many handshakes in progress; connection dropped");
                continue;
            };
            if let Err(error) = configure_tcp_keepalive(&stream) {
                warn!(peer = %peer, %error, "cannot enable TCP keepalive");
            }
            let conn = NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed);
            let events = events.clone();
            let revocations = revocations.clone();
            // Held by the task for its whole life; see `run_with_shutdown`.
            let draining = draining.clone();

            if let Some(slot) = &tls_slot {
                let acceptor = TlsAcceptor::from(slot.load());
                tokio::spawn(async move {
                    let _draining = draining;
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
                    // The client certificate first, then any intermediates it
                    // sent: revoking an intermediate revokes what it issued.
                    let chain: Vec<[u8; 32]> = tls_stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .unwrap_or_default()
                        .iter()
                        .map(tls::certificate_fingerprint)
                        .collect();
                    let Some(fingerprint) = chain.first().copied() else {
                        warn!(conn, peer = %peer, "client certificate missing after handshake");
                        return;
                    };
                    // The guard is released before any network write so that a
                    // stalled peer cannot block a later REHASH.
                    let revoked = tls::chain_is_revoked(&revocations.read().await, &chain);
                    if revoked {
                        warn!(conn, peer = %peer, "revoked client certificate");
                        let _ = timeout(REFUSAL_WRITE_TIMEOUT, async {
                            let _ = tls_stream
                                .write_all(b"ERROR :Client certificate revoked\r\n")
                                .await;
                            let _ = tls_stream.shutdown().await;
                        })
                        .await;
                        return;
                    }
                    // The handshake is over; from here the per-address cap in
                    // the state machine applies.
                    drop(permit);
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
                        .await
                        .is_err()
                    {
                        return;
                    }
                    connection::serve(tls_stream, conn, events, outbound_rx, conn_shutdown_rx)
                        .await;
                });
            } else {
                drop(permit);
                tokio::spawn(async move {
                    let _draining = draining;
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
                        .await
                        .is_err()
                    {
                        return;
                    }
                    connection::serve(stream, conn, events, outbound_rx, conn_shutdown_rx).await;
                });
            }
        }
    });
    Ok((task, listener_slot))
}

async fn actor_loop(
    mut state: ServerState,
    mut events: mpsc::Receiver<Event>,
    mut shutdown: watch::Receiver<bool>,
    config_path: PathBuf,
    revocations: Arc<RwLock<Vec<[u8; 32]>>>,
    tls_slots: Vec<TlsSlot>,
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
                                if let Err(error) =
                                    state.apply_config(loaded.config.clone(), loaded.motd)
                                {
                                    error!(%error, "rehash failed; keeping the old configuration");
                                    continue;
                                }
                                reload_tls(&tls_slots, &loaded.config);
                                (*revocations.write().await).clone_from(&loaded.revocations);
                                // New handshakes consult the list above; live
                                // sessions must be removed here.
                                let removed = state.disconnect_revoked(&loaded.revocations, now);
                                pump(&mut state, &mut handles, now);
                                info!(revoked_sessions = removed, "configuration reloaded");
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
        let _ = handle
            .outbound
            .try_send(b"ERROR :Server shutting down".to_vec());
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

    #[test]
    fn the_handshake_limiter_caps_one_address_without_starving_others() {
        let limiter = HandshakeLimiter::new(2, 10);
        let noisy: IpAddr = "192.0.2.1".parse().unwrap();
        let quiet: IpAddr = "192.0.2.2".parse().unwrap();
        let first = limiter.try_acquire(noisy).unwrap();
        let _second = limiter.try_acquire(noisy).unwrap();
        assert!(limiter.try_acquire(noisy).is_none());
        assert!(limiter.try_acquire(quiet).is_some());

        drop(first);
        assert!(limiter.try_acquire(noisy).is_some());
    }

    #[test]
    fn the_handshake_limiter_enforces_the_overall_cap_and_releases_on_drop() {
        let limiter = HandshakeLimiter::new(5, 3);
        let permits: Vec<_> = (1..=3_u8)
            .map(|octet| {
                limiter
                    .try_acquire(IpAddr::from([192, 0, 2, octet]))
                    .unwrap()
            })
            .collect();
        assert_eq!(limiter.pending(), 3);
        assert!(limiter.try_acquire(IpAddr::from([192, 0, 2, 9])).is_none());
        drop(permits);
        assert_eq!(limiter.pending(), 0);
        assert!(limiter.try_acquire(IpAddr::from([192, 0, 2, 9])).is_some());
    }

    #[test]
    fn a_zero_cap_refuses_every_handshake() {
        let limiter = HandshakeLimiter::new(0, 10);
        assert!(limiter.try_acquire(IpAddr::from([192, 0, 2, 1])).is_none());
        assert_eq!(limiter.pending(), 0);
    }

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

    #[test]
    fn only_wildcard_addresses_are_probed_over_loopback() {
        for (host, probe) in [
            ("0.0.0.0", "127.0.0.1"),
            ("::", "::1"),
            ("[::]", "::1"),
            ("", ""),
            ("0.0.0.0 ", "0.0.0.0 "),
            ("192.0.2.1", "192.0.2.1"),
        ] {
            assert_eq!(probe_host(host), probe);
        }
    }

    #[tokio::test]
    async fn only_a_clean_stop_ends_the_process_with_success() {
        assert!(exit_outcome(Ok(Ok(None))).is_ok());
        assert!(exit_outcome(Ok(Ok(Some(Action::Shutdown)))).is_ok());
        let error = exit_outcome(Ok(Ok(Some(Action::Restart)))).unwrap_err();
        assert!(error.to_string().contains("restart requested"));
        let error = exit_outcome(Ok(Err(anyhow::anyhow!("broken")))).unwrap_err();
        assert_eq!(format!("{error:#}"), "the server actor failed: broken");
        let task = tokio::spawn(std::future::pending::<Result<Option<Action>>>());
        task.abort();
        let error = exit_outcome(task.await).unwrap_err();
        assert!(error.to_string().contains("actor task failed"));
    }

    fn tls_listener(port: u16) -> ListenerConfig {
        ListenerConfig {
            host: "127.0.0.1".to_owned(),
            port,
            tls: true,
            cert_file: Some("/nonexistent/cert.pem".into()),
            key_file: Some("/nonexistent/key.pem".into()),
            client_ca_file: Some("/nonexistent/ca.pem".into()),
        }
    }

    #[test]
    fn a_tls_listener_without_all_its_material_has_no_configuration() {
        type Change = fn(&mut ListenerConfig);
        let cases: [(&str, Change); 4] = [
            ("cert_file", |l| l.cert_file = None),
            ("key_file", |l| l.key_file = None),
            ("client_ca_file", |l| l.client_ca_file = None),
            ("/nonexistent/key.pem", |_| {}),
        ];
        for (missing, change) in cases {
            let mut listener = tls_listener(6697);
            change(&mut listener);
            let error = format!("{:#}", listener_tls_config(&listener).unwrap_err());
            assert!(error.contains(missing), "{error}");
        }
    }

    async fn write_config(contents: &str) -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ircd.toml");
        std::fs::write(&path, contents).unwrap();
        (directory, path)
    }

    async fn start_error(contents: &str) -> String {
        let (_directory, path) = write_config(contents).await;
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let run = run_with_shutdown(path, shutdown_rx);
        let ended = timeout(Duration::from_secs(5), run)
            .await
            .expect("must fail at once");
        format!("{:#}", ended.unwrap_err())
    }

    #[tokio::test]
    async fn a_server_that_cannot_serve_anybody_refuses_to_start() {
        let nobody = start_error("[server]\nname = \"irc.test\"\n").await;
        assert!(nobody.contains("no listeners"), "{nobody}");

        let taken = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = taken.local_addr().unwrap().port();
        let plaintext = |host: &str| {
            format!(
                "[tls]\nallow_insecure_plaintext = true\n[[listen]]\nhost = \"{host}\"\nport = {port}\n"
            )
        };
        let busy = start_error(&plaintext("127.0.0.1")).await;
        assert!(busy.contains("cannot bind 127.0.0.1"), "{busy}");
        let foreign = start_error(&plaintext("192.0.2.1")).await;
        assert!(foreign.contains("cannot bind 192.0.2.1"), "{foreign}");
    }

    #[tokio::test]
    async fn a_configuration_without_listeners_is_never_healthy() {
        let (_directory, path) = write_config("[server]\nname = \"irc.test\"\n").await;
        let error = healthcheck(&path).await.unwrap_err();
        assert!(error.to_string().contains("no listeners"), "{error}");
    }

    #[test]
    fn output_for_a_missing_or_full_connection_is_dropped_and_the_slow_one_closed() {
        let mut config = Config::default();
        config.flood.enabled = false;
        let mut state = ServerState::new(config, 0, Vec::new()).unwrap();
        state.connect(1, "192.0.2.1", true, None, 0).unwrap();
        let (outbound, _receiver) = mpsc::channel(1);
        let (shutdown, _shutdown_rx) = watch::channel(false);
        let mut handles = HashMap::from([(1, ConnHandle { outbound, shutdown })]);
        state.raw_line(99, b"nobody".to_vec());
        flush(&mut state, &handles);
        assert!(!state.should_close(1));
        state.raw_line(1, b"fits".to_vec());
        state.raw_line(1, b"does not".to_vec());
        pump(&mut state, &mut handles, 0);
        assert!(handles.is_empty() && state.connection(1).is_none());
    }

    fn slot(port: u16) -> TlsSlot {
        let provider = Arc::new(tls::post_quantum_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(tls::TLS13_ONLY)
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        TlsSlot {
            host: "127.0.0.1".to_owned(),
            port,
            current: Arc::new(Mutex::new(Arc::new(config))),
        }
    }

    #[test]
    fn a_reload_with_missing_or_broken_material_keeps_the_running_tls_configuration() {
        let slot = slot(6697);
        let before = slot.load();
        let plaintext = ListenerConfig {
            tls: false,
            ..tls_listener(6697)
        };
        for listeners in [
            vec![],
            vec![tls_listener(6698)],
            vec![plaintext],
            vec![tls_listener(6697)],
        ] {
            let config = Config {
                listeners,
                ..Config::default()
            };
            reload_tls(std::slice::from_ref(&slot), &config);
            assert!(Arc::ptr_eq(&before, &slot.load()));
        }
    }

    #[tokio::test]
    async fn the_actor_ignores_unknown_connections_and_survives_a_failed_rehash() {
        let mut config = Config::default();
        config.flood.enabled = false;
        config.operators = vec![ircd_core::config::OperatorConfig {
            name: "root".to_owned(),
            host_mask: "*".to_owned(),
            password_hash: ircd_core::auth::hash_password("secret").unwrap(),
        }];
        let state = ServerState::new(config, unix_now(), Vec::new()).unwrap();
        let (events_tx, events_rx) = mpsc::channel(8);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let actor = tokio::spawn(actor_loop(
            state,
            events_rx,
            shutdown_rx,
            "/nonexistent/ircd.toml".into(),
            Arc::new(RwLock::new(Vec::new())),
            Vec::new(),
        ));
        let message = |conn, line: &str| Event::Message {
            conn,
            message: ircd_core::message::Message::parse(line.as_bytes()).unwrap(),
        };
        events_tx.send(message(99, "PING x")).await.unwrap();
        events_tx
            .send(Event::Disconnected { conn: 99 })
            .await
            .unwrap();

        let (outbound, mut outbound_rx) = mpsc::channel(64);
        let (shutdown, _conn_shutdown) = watch::channel(false);
        events_tx
            .send(Event::Connected {
                conn: 1,
                peer_host: "192.0.2.1".to_owned(),
                tls: true,
                fingerprint: None,
                outbound,
                shutdown,
            })
            .await
            .unwrap();
        for line in [
            "NICK alice",
            "USER alice 0 * :alice",
            "OPER root secret",
            "REHASH",
            "PING still-here",
        ] {
            events_tx.send(message(1, line)).await.unwrap();
        }
        let mut lines = Vec::new();
        while !lines
            .last()
            .is_some_and(|line: &String| line.ends_with("still-here"))
        {
            let line = timeout(Duration::from_secs(5), outbound_rx.recv()).await;
            lines.push(String::from_utf8(line.unwrap().unwrap()).unwrap());
        }
        assert!(
            lines.iter().any(|line| line.contains(" 382 alice ")),
            "{lines:?}"
        );
        // Losing every event source is a clean end, not a hang.
        drop(events_tx);
        let ended = timeout(Duration::from_secs(5), actor)
            .await
            .unwrap()
            .unwrap();
        assert!(ended.unwrap().is_none());
    }

    #[test]
    fn an_ipv4_peer_of_a_dual_stack_listener_is_known_by_its_ipv4_address() {
        for (seen, expected) in [
            ("[::ffff:192.0.2.1]:5000", "192.0.2.1:5000"),
            ("192.0.2.1:5000", "192.0.2.1:5000"),
            ("[2001:db8::1]:5000", "[2001:db8::1]:5000"),
            ("[::1]:5000", "[::1]:5000"),
            // The deprecated IPv4-compatible form is not a mapped address.
            ("[::192.0.2.1]:5000", "[::192.0.2.1]:5000"),
        ] {
            assert_eq!(
                canonical_peer(seen.parse().unwrap()),
                expected.parse().unwrap()
            );
        }
    }
}

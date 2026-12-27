//! Authoritative in-memory IRC state.
//!
//! One [`ServerState`] owns every user, channel, connection, nickname-history
//! entry, and unavailable name. Command handlers live in [`crate::server`] and
//! communicate outward only through the outbox, which keeps the state machine
//! deterministic and independent of sockets.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;

use zeroize::Zeroizing;

use crate::casemap;
use crate::config::{Config, ConfigError};
use crate::flood::FloodBucket;
use crate::limit;
use crate::message::{Command, Message};
use crate::numeric;
use crate::proto::ChannelKind;
use crate::rules::{self, Overdue};

/// Identifier for one accepted connection.
pub type ConnId = u64;

/// Identifier for one registered user.
pub type UserId = u64;

/// Maximum number of close records retained for the runtime to log.
const MAX_CLOSED_CONNECTIONS: usize = 1024;

/// Registration phase of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionPhase {
    /// Connected but not yet registered.
    Unregistered,
    /// Fully registered as a user.
    Registered,
    /// The server intends to close this connection after flushing.
    Closing,
}

/// Machine-readable reason a connection is closed.
///
/// User-supplied text, such as the message on `QUIT`, is deliberately never
/// used here so message bodies cannot leak into logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// No NICK/USER pair arrived within the registration timeout.
    RegistrationTimeout,
    /// No PONG arrived within the ping timeout.
    PingTimeout,
    /// The outbound send queue stayed full, so the peer cannot keep up.
    SendQueueOverflow,
    /// The server password did not verify.
    AuthenticationFailed,
    /// A new session presented the same client-certificate fingerprint.
    SessionReplaced,
    /// The client certificate was added to the revocation list.
    CertificateRevoked,
    /// The client sent QUIT.
    ClientQuit,
    /// An operator removed the user with KILL.
    Killed,
    /// The transport closed without a protocol-level reason.
    TransportClosed,
    /// The state machine requested closure without a more specific reason.
    Requested,
}

impl CloseReason {
    /// Short lowercase text used in structured logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RegistrationTimeout => "registration timeout",
            Self::PingTimeout => "ping timeout",
            Self::SendQueueOverflow => "send queue overflow",
            Self::AuthenticationFailed => "authentication failed",
            Self::SessionReplaced => "session replaced",
            Self::CertificateRevoked => "certificate revoked",
            Self::ClientQuit => "client quit",
            Self::Killed => "killed",
            Self::TransportClosed => "transport closed",
            Self::Requested => "requested",
        }
    }
}

/// Why a completed transport connection was refused admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionRefusal {
    /// The connection identifier is already present.
    DuplicateConnection,
    /// An access mask denies the peer address.
    AccessDenied,
    /// The per-address connection cap is reached.
    TooManyConnections,
}

impl AdmissionRefusal {
    /// Short lowercase text used in structured logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateConnection => "duplicate connection",
            Self::AccessDenied => "access denied",
            Self::TooManyConnections => "too many connections",
        }
    }
}

/// Namespace of a temporarily unavailable name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnavailableKind {
    /// A nickname held after KILL or a split.
    Nick,
    /// A channel name held after a split.
    Channel,
}

/// Failed OPER attempts for one connection identity.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct OperAttempts {
    /// Consecutive failures.
    pub(crate) failures: u32,
    /// Time of the most recent failure.
    pub(crate) last_failure: u64,
    /// Attempts are refused until this time.
    pub(crate) blocked_until: u64,
}

/// Origin shown for activity on anonymous (+a) channels (RFC 2811 §4.2.1).
pub(crate) const ANONYMOUS_PREFIX: &[u8] = b"anonymous!anonymous@anonymous.";

/// One unavailable-name reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnavailableEntry {
    /// Which namespace is reserved.
    pub kind: UnavailableKind,
    /// Unix timestamp at which the reservation expires.
    pub until: u64,
}

/// Per-connection protocol state.
pub struct ConnectionState {
    /// Connection identifier.
    pub id: ConnId,
    /// Peer address or resolved hostname.
    pub peer_host: String,
    /// Whether the connection is inside TLS.
    pub tls: bool,
    /// SHA-256 of the client certificate, when mutual TLS completed.
    pub fingerprint: Option<[u8; 32]>,
    /// Registration phase.
    pub phase: ConnectionPhase,
    /// Nickname proposed by NICK.
    pub pending_nick: Option<String>,
    /// Username proposed by USER.
    pub pending_username: Option<String>,
    /// Real name proposed by USER.
    pub pending_realname: Option<String>,
    /// Modes requested by the USER bitmask.
    pub pending_modes: UserModes,
    /// PASS value, redacted from debug output and zeroized on drop.
    pub password: Option<Zeroizing<String>>,
    /// Registered user identifier.
    pub user_id: Option<UserId>,
    /// Registration timestamp.
    pub registered_at: Option<u64>,
    /// Last time any input arrived.
    pub last_activity: u64,
    /// When a liveness PING was sent.
    pub ping_sent_at: Option<u64>,
    /// Set when the runtime must close the connection.
    pub close_requested: bool,
    /// Machine-readable reason for the close, when one is known.
    pub close_reason: Option<CloseReason>,
    /// Flood-control bucket.
    pub flood: FloodBucket,
    /// When the transport was accepted. The registration deadline counts
    /// from here, so sending lines cannot postpone it.
    pub connected_at: u64,
}

impl fmt::Debug for ConnectionState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionState")
            .field("id", &self.id)
            .field("peer_host", &self.peer_host)
            .field("tls", &self.tls)
            .field("fingerprint", &self.fingerprint)
            .field("phase", &self.phase)
            .field("pending_nick", &self.pending_nick)
            .field("user_id", &self.user_id)
            .field("close_requested", &self.close_requested)
            .field("close_reason", &self.close_reason)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl ConnectionState {
    /// Whether this connection completed registration.
    #[must_use]
    pub fn is_registered(&self) -> bool {
        self.phase == ConnectionPhase::Registered
    }
}

/// User modes supported by this server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserModes {
    /// `i` — invisible.
    pub invisible: bool,
    /// `w` — receives WALLOPS.
    pub wallops: bool,
    /// `o` — global operator.
    pub oper: bool,
    /// `O` — local operator.
    pub local_oper: bool,
    /// `r` — restricted.
    pub restricted: bool,
    /// `s` — receives server notices.
    pub server_notices: bool,
    /// `Z` — connected over TLS.
    pub tls: bool,
}

impl UserModes {
    /// Whether the user is a global or local operator.
    #[must_use]
    pub fn is_operator(&self) -> bool {
        self.oper || self.local_oper
    }

    /// Render the mode letters in RPL_UMODEIS order.
    #[must_use]
    pub fn as_str(&self) -> String {
        let mut modes = String::new();
        if self.invisible {
            modes.push('i');
        }
        if self.wallops {
            modes.push('w');
        }
        if self.restricted {
            modes.push('r');
        }
        if self.server_notices {
            modes.push('s');
        }
        if self.oper {
            modes.push('o');
        }
        if self.local_oper {
            modes.push('O');
        }
        if self.tls {
            modes.push('Z');
        }
        modes
    }
}

/// A registered user.
#[derive(Debug, Clone)]
pub struct User {
    /// Internal identifier.
    pub id: UserId,
    /// Display nickname.
    pub nick: String,
    /// RFC 1459 folded nickname, used as the index key.
    pub nick_folded: String,
    /// Username, prefixed with `~` because ident is disabled.
    pub username: String,
    /// Real name supplied by USER.
    pub realname: String,
    /// Hostname or numeric address.
    pub hostname: String,
    /// User modes.
    pub modes: UserModes,
    /// Away message, if any.
    pub away: Option<String>,
    /// Folded names of joined channels.
    pub channels: BTreeSet<String>,
    /// Connection carrying this user.
    pub conn: ConnId,
    /// Registration timestamp.
    pub registered_at: u64,
    /// Last PRIVMSG/NOTICE timestamp.
    pub last_message_at: u64,
    /// Client certificate fingerprint.
    pub fingerprint: Option<[u8; 32]>,
}

impl User {
    /// Full `nick!user@host` identifier.
    #[must_use]
    pub fn prefix(&self) -> String {
        format!("{}!{}@{}", self.nick, self.username, self.hostname)
    }

    /// User modes including the away flag derived from the away message.
    #[must_use]
    pub fn mode_string(&self) -> String {
        let mut modes = format!("+{}", self.modes.as_str());
        if self.away.is_some() {
            modes.push('a');
        }
        modes
    }
}

/// Membership flags for one user in one channel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Membership {
    /// `O` — channel creator (safe channels only).
    pub is_creator: bool,
    /// `o` — channel operator.
    pub is_op: bool,
    /// `v` — voice.
    pub has_voice: bool,
}

impl Membership {
    /// Prefix shown in NAMES/WHO: `@` for ops, `+` for voice.
    #[must_use]
    pub fn prefix(&self) -> &'static str {
        if self.is_creator || self.is_op {
            "@"
        } else if self.has_voice {
            "+"
        } else {
            ""
        }
    }

    /// Whether this member may speak on a moderated channel.
    #[must_use]
    pub fn may_speak(&self) -> bool {
        self.is_op || self.is_creator || self.has_voice
    }
}

/// Boolean channel modes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChannelModes {
    /// `a` — anonymous.
    pub anonymous: bool,
    /// `i` — invite only.
    pub invite_only: bool,
    /// `m` — moderated.
    pub moderated: bool,
    /// `n` — no external messages.
    pub no_external: bool,
    /// `q` — quiet (server use only).
    pub quiet: bool,
    /// `p` — private.
    pub private: bool,
    /// `s` — secret.
    pub secret: bool,
    /// `r` — server reop (safe channels only).
    pub reop: bool,
    /// `t` — topic restricted to operators.
    pub topic_protected: bool,
}

impl ChannelModes {
    /// Whether outsiders must not learn that the channel exists.
    #[must_use]
    pub fn hides_channel(&self) -> bool {
        self.secret || self.private
    }

    /// The numeric for a command from someone who is not a member: a hidden
    /// channel answers exactly like one that does not exist.
    #[must_use]
    pub(crate) fn outsider_refusal(&self) -> u16 {
        if self.hides_channel() {
            crate::numeric::ERR_NOSUCHCHANNEL
        } else {
            crate::numeric::ERR_NOTONCHANNEL
        }
    }

    /// Render set flags in canonical order.
    #[must_use]
    pub fn as_str(&self) -> String {
        let mut modes = String::from("+");
        for (flag, set) in [
            ('a', self.anonymous),
            ('i', self.invite_only),
            ('m', self.moderated),
            ('n', self.no_external),
            ('p', self.private),
            ('q', self.quiet),
            ('r', self.reop),
            ('s', self.secret),
            ('t', self.topic_protected),
        ] {
            if set {
                modes.push(flag);
            }
        }
        modes
    }

    /// Set or clear a boolean flag, returning `false` for unknown flags.
    pub fn set(&mut self, flag: char, adding: bool) -> bool {
        match flag {
            'a' => self.anonymous = adding,
            'i' => self.invite_only = adding,
            'm' => self.moderated = adding,
            'n' => self.no_external = adding,
            'q' => self.quiet = adding,
            'p' => self.private = adding,
            's' => self.secret = adding,
            'r' => self.reop = adding,
            't' => self.topic_protected = adding,
            _ => return false,
        }
        true
    }
}

/// One ban, exception, or invite mask.
#[derive(Debug, Clone)]
pub struct MaskEntry {
    /// Mask text (`nick!user@host` with wildcards) or a bare host mask.
    pub mask: String,
    /// Nickname that set the entry.
    pub set_by: String,
    /// Timestamp the entry was set.
    pub set_at: u64,
}

/// A channel and its members.
#[derive(Debug, Clone)]
pub struct Channel {
    /// Display name.
    pub name: String,
    /// Folded name, used as the index key.
    pub name_folded: String,
    /// Scope determined by the prefix.
    pub kind: ChannelKind,
    /// Topic, if set.
    pub topic: Option<String>,
    /// Nickname that set the topic.
    pub topic_setter: Option<String>,
    /// When the topic was set.
    pub topic_set_at: Option<u64>,
    /// Boolean modes.
    pub modes: ChannelModes,
    /// Key (`k`), if set.
    pub key: Option<String>,
    /// User limit (`l`), if set.
    pub limit: Option<u32>,
    /// Members by user id.
    pub members: HashMap<UserId, Membership>,
    /// Ban masks.
    pub bans: Vec<MaskEntry>,
    /// Ban exceptions.
    pub excepts: Vec<MaskEntry>,
    /// Invite masks.
    pub invite_masks: Vec<MaskEntry>,
    /// One-shot invitations.
    pub invited: HashSet<UserId>,
    /// Creation timestamp.
    pub created_at: u64,
}

/// One nickname-history entry, feeding WHOWAS and race-condition traces.
#[derive(Debug, Clone)]
pub struct NickHistoryEntry {
    /// Nickname as it was used.
    pub nick: String,
    /// Username at the time.
    pub username: String,
    /// Hostname at the time.
    pub hostname: String,
    /// Real name at the time.
    pub realname: String,
    /// When the nickname was released.
    pub left_at: u64,
}

/// One line destined for one connection.
#[derive(Debug, Clone)]
pub struct Outbound {
    /// Target connection.
    pub conn: ConnId,
    /// Serialised line without CR-LF.
    pub line: Vec<u8>,
}

/// A connection removed from the state, retained until the runtime logs it.
#[derive(Debug, Clone)]
pub struct ClosedConnection {
    /// Connection identifier.
    pub conn: ConnId,
    /// Peer address, captured before the connection state is dropped.
    pub peer_host: String,
    /// Machine-readable reason for the close.
    pub reason: CloseReason,
}

/// Side effect the runtime must perform after a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Re-read configuration and MOTD, then apply them.
    Rehash,
    /// Shut down gracefully.
    Shutdown,
    /// Restart: the runtime exits and relies on its supervisor.
    Restart,
}

/// The authoritative server state.
pub struct ServerState {
    /// Active configuration.
    pub config: Config,
    /// Message-of-the-day lines loaded by the runtime.
    pub motd: Vec<String>,
    /// Server start timestamp.
    pub started_at: u64,
    pub(crate) users: HashMap<UserId, User>,
    pub(crate) users_by_nick: HashMap<String, UserId>,
    pub(crate) channels: HashMap<String, Channel>,
    pub(crate) connections: HashMap<ConnId, ConnectionState>,
    pub(crate) nick_history: HashMap<String, VecDeque<NickHistoryEntry>>,
    pub(crate) unavailable: HashMap<String, UnavailableEntry>,
    pub(crate) next_user_id: UserId,
    pub(crate) outbox: Vec<Outbound>,
    pub(crate) actions: Vec<Action>,
    pub(crate) oper_attempts: HashMap<String, OperAttempts>,
    pub(crate) closed: VecDeque<ClosedConnection>,
}

impl fmt::Debug for ServerState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerState")
            .field("users", &self.users.len())
            .field("channels", &self.channels.len())
            .field("connections", &self.connections.len())
            .finish()
    }
}

impl ServerState {
    /// Create an empty state after validating the configuration.
    ///
    /// # Errors
    ///
    /// Returns the configuration error when `config.validate()` fails.
    pub fn new(
        config: Config,
        started_at: u64,
        motd: Vec<String>,
    ) -> std::result::Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            motd,
            started_at,
            users: HashMap::new(),
            users_by_nick: HashMap::new(),
            channels: HashMap::new(),
            connections: HashMap::new(),
            nick_history: HashMap::new(),
            unavailable: HashMap::new(),
            next_user_id: 1,
            outbox: Vec::new(),
            actions: Vec::new(),
            oper_attempts: HashMap::new(),
            closed: VecDeque::new(),
        })
    }

    /// Replace the configuration and MOTD after a rehash.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`], and keeps the running configuration, when
    /// the new one is invalid.
    pub fn apply_config(&mut self, config: Config, motd: Vec<String>) -> Result<(), ConfigError> {
        config.validate()?;
        self.config = config;
        self.motd = motd;
        Ok(())
    }

    /// Find a user by display nickname using RFC case folding.
    #[must_use]
    pub fn find_user(&self, nick: &str) -> Option<&User> {
        let folded = casemap::fold_str(nick);
        self.users_by_nick
            .get(&folded)
            .and_then(|id| self.users.get(id))
    }

    /// Find a user by internal identifier.
    #[must_use]
    pub fn user(&self, id: UserId) -> Option<&User> {
        self.users.get(&id)
    }

    /// Find the user behind a connection.
    #[must_use]
    pub fn user_for_conn(&self, conn: ConnId) -> Option<&User> {
        self.connections
            .get(&conn)
            .and_then(|connection| connection.user_id)
            .and_then(|id| self.users.get(&id))
    }

    /// Find a channel by display name using RFC case folding.
    #[must_use]
    pub fn find_channel(&self, name: &str) -> Option<&Channel> {
        self.channels.get(&casemap::fold_str(name))
    }

    /// Borrow a connection.
    #[must_use]
    pub fn connection(&self, conn: ConnId) -> Option<&ConnectionState> {
        self.connections.get(&conn)
    }

    /// Drain the outbox.
    pub fn take_outbox(&mut self) -> Vec<Outbound> {
        std::mem::take(&mut self.outbox)
    }

    /// Drain pending side effects.
    pub fn take_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }

    /// Drain connections removed since the last call, for runtime logging.
    pub fn take_closed(&mut self) -> Vec<ClosedConnection> {
        self.closed.drain(..).collect()
    }

    /// Whether the runtime must close a connection.
    #[must_use]
    pub fn should_close(&self, conn: ConnId) -> bool {
        self.connections
            .get(&conn)
            .is_none_or(|connection| connection.close_requested)
    }

    /// Number of registered users.
    #[must_use]
    pub fn user_count(&self) -> usize {
        self.users.len()
    }

    /// Number of channels.
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    /// Number of distinct nicknames with WHOWAS history.
    #[must_use]
    pub fn history_nick_count(&self) -> usize {
        self.nick_history.len()
    }

    /// Number of name reservations currently held.
    #[must_use]
    pub fn unavailable_count(&self) -> usize {
        self.unavailable.len()
    }

    /// Number of identities with recorded OPER failures.
    #[must_use]
    pub fn oper_attempt_count(&self) -> usize {
        self.oper_attempts.len()
    }

    /// Reserve a name in the unavailable table.
    pub fn reserve_unavailable(&mut self, name: &str, kind: UnavailableKind, until: u64) {
        self.unavailable
            .insert(casemap::fold_str(name), UnavailableEntry { kind, until });
    }

    /// Whether a name is currently unavailable for the given namespace.
    #[must_use]
    pub fn is_unavailable(&self, name: &str, kind: UnavailableKind, now: u64) -> bool {
        self.unavailable
            .get(&casemap::fold_str(name))
            .is_some_and(|entry| entry.kind == kind && entry.until > now)
    }

    /// Accept a connection after applying access control and per-IP caps.
    ///
    /// Access and per-address cap refusals queue a raw `ERROR` line for the
    /// peer.
    ///
    /// # Errors
    ///
    /// Returns the refusal reason when the identifier already exists, an
    /// access mask denies the peer, or the per-address cap is reached.
    pub fn connect(
        &mut self,
        conn: ConnId,
        peer_host: &str,
        tls: bool,
        fingerprint: Option<[u8; 32]>,
        now: u64,
    ) -> Result<(), AdmissionRefusal> {
        if self.connections.contains_key(&conn) {
            return Err(AdmissionRefusal::DuplicateConnection);
        }
        if rules::access_denied(&self.config.access, peer_host) {
            self.raw_error(conn, "You are banned from this server");
            return Err(AdmissionRefusal::AccessDenied);
        }
        let same_host = self
            .connections
            .values()
            .filter(|connection| connection.peer_host == peer_host)
            .count();
        if same_host >= self.config.access.max_connections_per_ip {
            self.raw_error(conn, "Too many connections from your host");
            return Err(AdmissionRefusal::TooManyConnections);
        }
        self.connections.insert(
            conn,
            ConnectionState {
                id: conn,
                peer_host: peer_host.to_owned(),
                tls,
                fingerprint,
                phase: ConnectionPhase::Unregistered,
                pending_nick: None,
                pending_username: None,
                pending_realname: None,
                pending_modes: UserModes {
                    tls,
                    ..UserModes::default()
                },
                password: None,
                user_id: None,
                registered_at: None,
                last_activity: now,
                ping_sent_at: None,
                close_requested: false,
                close_reason: None,
                flood: FloodBucket::new(
                    self.config.flood.rate_per_second,
                    self.config.flood.burst,
                    now,
                ),
                connected_at: now,
            },
        );
        Ok(())
    }

    /// Queue a raw line for a connection.
    pub fn raw_line(&mut self, conn: ConnId, line: Vec<u8>) {
        self.outbox.push(Outbound { conn, line });
    }

    fn raw_error(&mut self, conn: ConnId, message: &str) {
        self.raw_line(conn, format!("ERROR :{message}").into_bytes());
    }

    /// Queue a serialised message for one connection.
    pub fn send_to_conn(&mut self, conn: ConnId, message: &Message) {
        self.outbox.push(Outbound {
            conn,
            line: message.serialize(),
        });
    }

    /// Queue a message for a user.
    pub fn send_to_user(&mut self, user: UserId, message: &Message) {
        let Some(conn) = self.users.get(&user).map(|user| user.conn) else {
            return;
        };
        self.send_to_conn(conn, message);
    }

    /// Queue a message for every member of a channel except `exclude`.
    pub fn send_to_channel(&mut self, channel: &str, message: &Message, exclude: Option<UserId>) {
        let recipients: Vec<UserId> = self
            .channels
            .get(channel)
            .map(|channel| {
                channel
                    .members
                    .keys()
                    .filter(|member| Some(**member) != exclude)
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        for recipient in recipients {
            self.send_to_user(recipient, message);
        }
    }

    /// Announce something `actor` did on a channel to its members.
    ///
    /// On an anonymous (+a) channel the other members see the fixed anonymous
    /// origin instead of the actor's `nick!user@host`; the actor always sees
    /// its own identity so that its client can track its own state.
    pub(crate) fn send_channel_event(
        &mut self,
        channel: &str,
        actor: &User,
        command: &str,
        params: Vec<Vec<u8>>,
    ) {
        let Some(state) = self.channels.get(channel) else {
            return;
        };
        let anonymous = state.modes.anonymous;
        let recipients: Vec<UserId> = state.members.keys().copied().collect();
        let named = Message::with_prefix(
            actor.prefix().into_bytes(),
            Command::Named(command.to_owned()),
            params.clone(),
        );
        let masked = Message::with_prefix(
            ANONYMOUS_PREFIX.to_vec(),
            Command::Named(command.to_owned()),
            params,
        );
        for recipient in recipients {
            if anonymous && recipient != actor.id {
                self.send_to_user(recipient, &masked);
            } else {
                self.send_to_user(recipient, &named);
            }
        }
    }

    /// Queue a message for everyone sharing a channel with `user`.
    pub fn send_to_common_channels(&mut self, user: UserId, message: &Message, include_self: bool) {
        let Some(state_user) = self.users.get(&user) else {
            return;
        };
        let mut conns = HashSet::new();
        if include_self {
            conns.insert(state_user.conn);
        }
        for channel_name in &state_user.channels {
            if let Some(channel) = self.channels.get(channel_name) {
                if channel.modes.anonymous {
                    // Members of an anonymous channel never learn who else
                    // is on it, so they are told nothing about this user.
                    continue;
                }
                for member in channel.members.keys() {
                    if let Some(member_user) = self.users.get(member) {
                        conns.insert(member_user.conn);
                    }
                }
            }
        }
        for conn in conns {
            self.send_to_conn(conn, message);
        }
    }

    /// Emit a numeric reply. The helper prepends the recipient nick (or `*`).
    pub fn numeric(&mut self, conn: ConnId, code: u16, params: Vec<Vec<u8>>) {
        let target = self
            .connections
            .get(&conn)
            .and_then(|connection| connection.user_id)
            .and_then(|id| self.users.get(&id))
            .map_or_else(|| b"*".to_vec(), |user| user.nick.clone().into_bytes());
        let mut all_params = Vec::with_capacity(params.len() + 1);
        all_params.push(target);
        let text = numeric::standard_text(code)
            .filter(|(context, _)| *context == params.len())
            .map(|(_, text)| text.as_bytes().to_vec());
        all_params.extend(params);
        all_params.extend(text);
        let message = Message::with_prefix(
            self.config.server.name.clone().into_bytes(),
            Command::Numeric(code),
            all_params,
        );
        self.send_to_conn(conn, &message);
    }

    /// Mark a connection for closure, recording why.
    pub fn request_close(&mut self, conn: ConnId, reason: CloseReason) {
        if let Some(connection) = self.connections.get_mut(&conn) {
            connection.phase = ConnectionPhase::Closing;
            connection.close_requested = true;
            connection.close_reason.get_or_insert(reason);
        }
    }

    /// Record a close reason without requesting closure.
    pub fn note_close_reason(&mut self, conn: ConnId, reason: CloseReason) {
        if let Some(connection) = self.connections.get_mut(&conn) {
            connection.close_reason.get_or_insert(reason);
        }
    }

    /// Whether two connections presented the same client certificate.
    ///
    /// Connections without a certificate (the opt-in plaintext listener) never
    /// share an identity.
    #[must_use]
    pub(crate) fn shares_credential(&self, conn: ConnId, other: ConnId) -> bool {
        let Some(fingerprint) = self
            .connections
            .get(&conn)
            .and_then(|connection| connection.fingerprint)
        else {
            return false;
        };
        self.connections
            .get(&other)
            .is_some_and(|connection| connection.fingerprint == Some(fingerprint))
    }

    /// Registered connections that presented the same certificate as `conn`.
    #[must_use]
    pub(crate) fn credential_siblings(&self, conn: ConnId) -> Vec<ConnId> {
        let Some(fingerprint) = self
            .connections
            .get(&conn)
            .and_then(|connection| connection.fingerprint)
        else {
            return Vec::new();
        };
        self.connections
            .iter()
            .filter(|(id, connection)| {
                **id != conn
                    && connection.user_id.is_some()
                    && connection.fingerprint == Some(fingerprint)
            })
            .map(|(id, _)| *id)
            .collect()
    }

    /// Disconnect a session displaced by a new registration that presented the
    /// same client certificate.
    pub(crate) fn replace_session(&mut self, conn: ConnId, now: u64) {
        let reason = "Connection replaced by a new session";
        self.raw_error(conn, reason);
        self.request_close(conn, CloseReason::SessionReplaced);
        self.disconnect(conn, now, reason);
    }

    /// Disconnect every connection whose client certificate is in `revoked`.
    ///
    /// Revocation is otherwise only checked when a connection is accepted, so
    /// the runtime calls this after reloading the revocation list. Returns the
    /// number of connections closed.
    pub fn disconnect_revoked(&mut self, revoked: &[[u8; 32]], now: u64) -> usize {
        let targets: Vec<ConnId> = self
            .connections
            .iter()
            .filter(|(_, connection)| {
                connection
                    .fingerprint
                    .is_some_and(|fingerprint| revoked.contains(&fingerprint))
            })
            .map(|(conn, _)| *conn)
            .collect();
        let reason = "Client certificate revoked";
        for conn in &targets {
            self.raw_error(*conn, reason);
            self.request_close(*conn, CloseReason::CertificateRevoked);
            self.disconnect(*conn, now, reason);
        }
        targets.len()
    }

    /// Remove a connection and, if registered, announce QUIT to its channels.
    pub fn disconnect(&mut self, conn: ConnId, now: u64, reason: &str) {
        let Some(connection) = self.connections.remove(&conn) else {
            return;
        };
        self.closed.push_back(ClosedConnection {
            conn,
            peer_host: connection.peer_host.clone(),
            reason: connection.close_reason.unwrap_or(CloseReason::Requested),
        });
        if self.closed.len() > MAX_CLOSED_CONNECTIONS {
            self.closed.pop_front();
        }
        let Some(user_id) = connection.user_id else {
            return;
        };
        let Some(user) = self.users.remove(&user_id) else {
            return;
        };
        self.users_by_nick.remove(&user.nick_folded);

        let channels: Vec<String> = user.channels.iter().cloned().collect();
        // One QUIT per recipient, however many channels are shared. Members
        // of anonymous channels get an unattributed PART instead.
        let mut quit_recipients: HashSet<ConnId> = HashSet::new();
        for channel_name in &channels {
            let Some(channel) = self.channels.get(channel_name) else {
                continue;
            };
            let others: Vec<UserId> = channel
                .members
                .keys()
                .filter(|member| **member != user_id)
                .copied()
                .collect();
            if channel.modes.anonymous {
                let part = Message::with_prefix(
                    ANONYMOUS_PREFIX.to_vec(),
                    Command::Named("PART".to_owned()),
                    vec![channel.name.clone().into_bytes()],
                );
                for member in others {
                    self.send_to_user(member, &part);
                }
            } else {
                quit_recipients.extend(
                    others
                        .iter()
                        .filter_map(|member| self.users.get(member).map(|member| member.conn)),
                );
            }
        }
        let quit = Message::with_prefix(
            user.prefix().into_bytes(),
            Command::Named("QUIT".to_owned()),
            vec![reason.as_bytes().to_vec()],
        );
        for recipient in quit_recipients {
            self.send_to_conn(recipient, &quit);
        }
        for channel_name in &channels {
            if let Some(channel) = self.channels.get_mut(channel_name) {
                channel.members.remove(&user_id);
                channel.invited.remove(&user_id);
            }
            let empty = self
                .channels
                .get(channel_name)
                .is_some_and(|channel| channel.members.is_empty());
            if empty {
                self.channels.remove(channel_name);
            }
        }

        self.push_history(&user, now);
    }

    /// Record a nickname in WHOWAS history.
    pub(crate) fn push_history(&mut self, user: &User, now: u64) {
        let entry = NickHistoryEntry {
            nick: user.nick.clone(),
            username: user.username.clone(),
            hostname: user.hostname.clone(),
            realname: user.realname.clone(),
            left_at: now,
        };
        self.record_history(user.nick_folded.clone(), entry);
    }

    /// Record one WHOWAS entry, keeping the history bounded both per nickname
    /// and in the number of nicknames remembered.
    pub(crate) fn record_history(&mut self, folded: String, entry: NickHistoryEntry) {
        let history = self.nick_history.entry(folded).or_default();
        history.push_front(entry);
        history.truncate(limit::MAX_HISTORY_PER_NICK);
        while self.nick_history.len() > limit::MAX_HISTORY_NICKS {
            let oldest = self
                .nick_history
                .iter()
                .min_by_key(|(_, entries)| entries.front().map_or(0, |entry| entry.left_at))
                .map(|(nick, _)| nick.clone());
            let Some(oldest) = oldest else {
                break;
            };
            self.nick_history.remove(&oldest);
        }
    }

    /// Drop expired name reservations and stale OPER failure records.
    fn prune_expired(&mut self, now: u64) {
        self.unavailable.retain(|_, entry| entry.until > now);
        self.oper_attempts
            .retain(|_, attempts| rules::keep_oper_attempts(attempts, now));
    }

    /// Number of unregistered connections.
    #[must_use]
    pub fn unknown_connection_count(&self) -> usize {
        self.connections
            .values()
            .filter(|connection| connection.phase == ConnectionPhase::Unregistered)
            .count()
    }

    /// Number of invisible users.
    #[must_use]
    pub fn invisible_count(&self) -> usize {
        self.users
            .values()
            .filter(|user| user.modes.invisible)
            .count()
    }

    /// Number of operators.
    #[must_use]
    pub fn oper_count(&self) -> usize {
        self.users
            .values()
            .filter(|user| user.modes.is_operator())
            .count()
    }

    /// Number of connections.
    #[must_use]
    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    /// Apply registration and liveness deadlines.
    ///
    /// Queues PING for idle registered users, queues ERROR and requests close
    /// for registration or ping timeouts. The runtime calls this from its
    /// periodic tick and flushes the outbox afterwards.
    pub fn sweep_connections(&mut self, now: u64) {
        self.prune_expired(now);
        let server = self.config.server.name.clone();
        let connections: Vec<ConnId> = self.connections.keys().copied().collect();

        for conn in connections {
            let Some(connection) = self.connections.get(&conn) else {
                continue;
            };
            match rules::overdue(connection, &self.config.limits, now) {
                Some(Overdue::Registration) => {
                    self.raw_line(conn, b"ERROR :Registration timeout".to_vec());
                    self.request_close(conn, CloseReason::RegistrationTimeout);
                }
                Some(Overdue::Pong) => {
                    self.raw_line(conn, b"ERROR :Ping timeout".to_vec());
                    self.request_close(conn, CloseReason::PingTimeout);
                }
                Some(Overdue::Ping) => {
                    let ping = Message::with_prefix(
                        server.clone().into_bytes(),
                        Command::Named("PING".to_owned()),
                        vec![server.clone().into_bytes()],
                    );
                    self.send_to_conn(conn, &ping);
                    if let Some(connection) = self.connections.get_mut(&conn) {
                        connection.ping_sent_at = Some(now);
                    }
                }
                None => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{NOW, config, run, server};

    #[test]
    fn an_invalid_configuration_never_becomes_a_server() {
        let mut bad = config();
        bad.tls.require_client_cert = false;
        assert_eq!(
            ServerState::new(bad, NOW, Vec::new()).err(),
            Some(ConfigError::ClientCertificatesRequired)
        );
    }

    #[test]
    fn a_connection_is_refused_when_duplicated_denied_or_over_the_cap() {
        let mut config = config();
        config.access.max_connections_per_ip = 1;
        config.access.deny = vec!["198.51.100.*".to_owned()];
        let mut state = ServerState::new(config, NOW, Vec::new()).unwrap();
        assert_eq!(state.connect(1, "192.0.2.1", true, None, NOW), Ok(()));
        for (conn, host, refusal) in [
            (1, "192.0.2.2", AdmissionRefusal::DuplicateConnection),
            (2, "198.51.100.1", AdmissionRefusal::AccessDenied),
            (2, "192.0.2.1", AdmissionRefusal::TooManyConnections),
        ] {
            assert_eq!(state.connect(conn, host, true, None, NOW), Err(refusal));
            assert!(!refusal.as_str().is_empty());
        }
        assert_eq!(state.connection_count(), 1);
        // The refused connection was told why and must be closed.
        assert_eq!(state.take_outbox().len(), 2);
        assert!(state.should_close(2));
    }

    #[test]
    fn lookups_of_unknown_or_malformed_names_find_nothing() {
        let state = server();
        for name in ["", " ", "nobody", "alice ", "\u{fffd}", "#room"] {
            assert!(state.find_user(name).is_none(), "{name:?}");
        }
        for name in ["", "#", "room", "#room ", "alice"] {
            assert!(state.find_channel(name).is_none(), "{name:?}");
        }
        assert!(state.user(0).is_none() && state.user(u64::MAX).is_none());
        assert!(state.user_for_conn(99).is_none() && state.connection(99).is_none());
        assert!(!state.is_oper(99));
        assert!(!state.shares_credential(1, 99) && !state.shares_credential(99, 1));
        assert!(state.credential_siblings(99).is_empty());
    }

    #[test]
    fn acting_on_a_connection_or_channel_that_is_gone_changes_nothing() {
        let mut state = server();
        let message = Message::new(Command::Named("PING".to_owned()), Vec::new());
        state.send_to_user(99, &message);
        state.send_to_channel("#none", &message, None);
        state.send_to_common_channels(99, &message, true);
        state.request_close(99, CloseReason::Killed);
        state.note_close_reason(99, CloseReason::Killed);
        state.disconnect(99, NOW, "gone");
        assert!(state.take_outbox().is_empty() && state.take_closed().is_empty());
        assert_eq!((state.user_count(), state.channel_count()), (3, 1));
    }

    #[test]
    fn the_first_reason_for_closing_is_the_one_reported() {
        let mut state = server();
        state.request_close(1, CloseReason::PingTimeout);
        state.request_close(1, CloseReason::Killed);
        state.note_close_reason(1, CloseReason::TransportClosed);
        assert!(
            run(&mut state, 1, "JOIN #late").is_empty(),
            "closing clients are ignored"
        );
        state.disconnect(1, NOW, "bye");
        state.disconnect(1, NOW, "bye");
        let closed = state.take_closed();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].reason, CloseReason::PingTimeout);
    }

    #[test]
    fn a_reservation_ends_on_time_and_covers_only_its_own_kind() {
        let mut state = server();
        state.reserve_unavailable("Ghost", UnavailableKind::Nick, NOW + 10);
        assert!(state.is_unavailable("GHOST", UnavailableKind::Nick, NOW + 9));
        assert!(!state.is_unavailable("ghost", UnavailableKind::Nick, NOW + 10));
        assert!(!state.is_unavailable("ghost", UnavailableKind::Channel, NOW));
        assert!(!state.is_unavailable("", UnavailableKind::Nick, NOW));
        state.sweep_connections(NOW + 10);
        assert_eq!(state.unavailable_count(), 0);
    }

    #[test]
    fn revoking_an_unknown_or_no_certificate_disconnects_nobody() {
        let mut state = server();
        state.connect(9, "192.0.2.9", false, None, NOW).unwrap();
        assert_eq!(state.disconnect_revoked(&[], NOW), 0);
        assert_eq!(state.disconnect_revoked(&[[0; 32], [0xff; 32]], NOW), 0);
        assert_eq!(state.disconnect_revoked(&[[2; 32], [2; 32]], NOW), 1);
        assert!(state.find_user("bob").is_none() && state.connection(9).is_some());
    }

    #[test]
    fn an_unknown_channel_flag_is_rejected_by_set() {
        let mut modes = ChannelModes::default();
        for flag in (0..=u8::MAX).map(char::from) {
            assert_eq!(
                modes.set(flag, true),
                "aimnqpsrt".contains(flag),
                "{flag:?}"
            );
        }
        assert_eq!(modes.as_str(), "+aimnpqrst");
        assert_eq!(ChannelModes::default().as_str(), "+");
    }

    #[test]
    fn a_user_without_modes_is_reported_as_a_single_plus_sign() {
        let mut someone = crate::test_fixtures::user(1, "alice");
        assert_eq!(someone.mode_string(), "+");
        someone.away = Some("out".to_owned());
        assert_eq!(someone.mode_string(), "+a");
    }

    #[test]
    fn debug_output_never_contains_the_password() {
        let mut state = ServerState::new(config(), NOW, Vec::new()).unwrap();
        state.connect(1, "192.0.2.1", true, None, NOW).unwrap();
        run(&mut state, 1, "PASS hunter2");
        let text = format!("{:?} {state:?}", state.connection(1));
        assert!(
            text.contains("redacted") && !text.contains("hunter2"),
            "{text}"
        );
    }

    #[test]
    fn nickname_history_is_bounded_per_name_and_overall() {
        let mut state = server();
        let someone = crate::test_fixtures::user(7, "ghost");
        for second in 0..50 {
            state.push_history(&someone, NOW + second);
        }
        assert_eq!(
            state.nick_history["ghost"].len(),
            limit::MAX_HISTORY_PER_NICK
        );
        for index in 0..limit::MAX_HISTORY_NICKS as u64 {
            let entry = NickHistoryEntry {
                nick: String::new(),
                username: String::new(),
                hostname: String::new(),
                realname: String::new(),
                left_at: NOW + 100 + index,
            };
            state.record_history(format!("n{index}"), entry);
        }
        assert_eq!(state.history_nick_count(), limit::MAX_HISTORY_NICKS);
        assert!(
            !state.nick_history.contains_key("ghost"),
            "the oldest goes first"
        );
    }

    #[test]
    fn an_invalid_new_configuration_leaves_the_running_one_in_place() {
        let mut state = server();
        let mut bad = config();
        bad.server.name = "other.test".to_owned();
        bad.tls.require_client_cert = false;
        assert_eq!(
            state.apply_config(bad, vec!["new".to_owned()]),
            Err(ConfigError::ClientCertificatesRequired)
        );
        assert_eq!(state.config.server.name, "irc.test");
        assert_eq!(state.motd, ["Welcome"]);
        let mut good = config();
        good.server.name = "other.test".to_owned();
        assert_eq!(state.apply_config(good, Vec::new()), Ok(()));
        assert_eq!(state.config.server.name, "other.test");
    }

    #[test]
    fn an_outsider_is_told_that_a_hidden_channel_does_not_exist() {
        let mut state = server();
        for line in ["TOPIC #room", "PART #room", "KICK #room bob"] {
            let lines = run(&mut state, 3, line);
            assert!(
                lines[0].starts_with(":irc.test 442 carol #room :"),
                "{lines:?}"
            );
        }
        for mode in ["+s", "-s+p"] {
            run(&mut state, 1, &format!("MODE #room {mode}"));
            for line in ["TOPIC #room", "PART #room", "KICK #room bob", "MODE #room"] {
                let lines = run(&mut state, 3, line);
                assert!(
                    lines[0].starts_with(":irc.test 403 carol #room :"),
                    "{line}: {lines:?}"
                );
            }
        }
    }

    #[test]
    fn only_the_same_certificate_can_take_over_a_nickname() {
        for (fingerprint, taken_over) in
            [(None, false), (Some([9; 32]), false), (Some([1; 32]), true)]
        {
            let mut state = server();
            state
                .connect(9, "192.0.2.9", true, fingerprint, NOW)
                .unwrap();
            run(&mut state, 9, "NICK alice");
            assert_eq!(
                state.find_user("alice").unwrap().conn,
                1,
                "NICK alone takes nothing"
            );
            run(&mut state, 9, "USER x 0 * :x");
            let owner = state.find_user("alice").unwrap().conn;
            assert_eq!(owner == 9, taken_over, "{fingerprint:?}");
            assert_eq!(state.connection(1).is_none(), taken_over);
        }
    }
}

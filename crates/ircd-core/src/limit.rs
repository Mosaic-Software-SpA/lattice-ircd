//! Protocol limits from the RFCs and the design document.

/// Maximum wire message size including CR-LF.
pub const MAX_MESSAGE_BYTES: usize = 512;

/// Maximum serialised line size excluding CR-LF.
pub const MAX_LINE_BYTES: usize = 510;

/// Maximum number of parameters in one message.
pub const MAX_PARAMETERS: usize = 15;

/// Default maximum nickname length (RFC 2812 §1.2.1).
pub const DEFAULT_NICK_LENGTH: usize = 9;

/// Maximum channel name length (RFC 2811 §2.1).
pub const MAX_CHANNEL_NAME: usize = 50;

/// Maximum server name length (RFC 2812 §1.1).
pub const MAX_SERVER_NAME: usize = 63;

/// Maximum channel key length (RFC 2812 §2.3.1).
pub const MAX_KEY_LENGTH: usize = 23;

/// Maximum username length accepted from a client.
///
/// The RFC imposes no explicit limit because the enclosing 512-byte message
/// does; this tighter bound keeps `nick!user@host` identifiers predictable.
pub const MAX_USERNAME_LENGTH: usize = 64;

/// Maximum length of a client-supplied real name.
pub const MAX_REALNAME_LENGTH: usize = 128;

/// Maximum WHOWAS entries kept for one nickname.
pub const MAX_HISTORY_PER_NICK: usize = 10;

/// Maximum number of distinct nicknames with WHOWAS history.
///
/// Nickname changes are client-driven, so the history is a bounded cache: when
/// it is full the nickname whose newest entry is oldest is evicted.
pub const MAX_HISTORY_NICKS: usize = 4096;

/// Seconds after the last failure for which an OPER failure count is kept.
pub const OPER_FAILURE_RETENTION_S: u64 = 3600;

/// Maximum mode changes applied from one MODE command.
pub const MAX_MODE_CHANGES: usize = 12;

/// Entries processed from one comma-separated list (JOIN, PART, NAMES, WHOIS).
///
/// The configured channels-per-user limit applies instead when it is higher.
pub const MAX_LIST_ITEMS: usize = 20;

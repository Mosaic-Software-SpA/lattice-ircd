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

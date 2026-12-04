//! Validators for protocol identifiers.
//!
//! These functions enforce the character grammars from RFC 2812 §2.3.1 and the
//! security-relevant reservations from RFC 2811 §4.2.1 (the nickname
//! `anonymous` is forbidden).

use crate::casemap;
use crate::limit;
use thiserror::Error;

/// The kind of channel, determined by its prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelKind {
    /// `#` — network-wide channel.
    Network,
    /// `&` — server-local channel.
    Local,
    /// `+` — modeless network channel.
    Modeless,
    /// `!` — safe channel with a server-generated identifier.
    Safe,
}

/// Reasons a protocol identifier is invalid.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtoError {
    /// The identifier is empty.
    #[error("identifier is empty")]
    Empty,
    /// The identifier exceeds its maximum length.
    #[error("identifier is too long")]
    TooLong,
    /// The identifier contains a forbidden character.
    #[error("identifier contains a forbidden character")]
    InvalidCharacter,
    /// The identifier is reserved by the protocol.
    #[error("identifier is reserved")]
    ReservedName,
    /// A safe-channel identifier is malformed.
    #[error("safe channel identifier is malformed")]
    InvalidSafeChannel,
}

/// Validate a nickname using the RFC 2812 grammar and the reserved-name list.
///
/// # Errors
///
/// Returns an error when the nickname is empty, longer than `max_len`, uses a
/// character outside the grammar, or is the reserved name `anonymous`.
pub fn validate_nick(nick: &[u8], max_len: usize) -> Result<(), ProtoError> {
    if nick.is_empty() {
        return Err(ProtoError::Empty);
    }
    if nick.len() > max_len {
        return Err(ProtoError::TooLong);
    }
    if !is_letter(nick[0]) && !is_special(nick[0]) {
        return Err(ProtoError::InvalidCharacter);
    }
    if !nick[1..]
        .iter()
        .all(|byte| is_letter(*byte) || byte.is_ascii_digit() || is_special(*byte) || *byte == b'-')
    {
        return Err(ProtoError::InvalidCharacter);
    }
    if casemap::fold(nick) == b"anonymous" {
        return Err(ProtoError::ReservedName);
    }
    Ok(())
}

/// Validate and classify a channel name.
///
/// Safe (`!`) channels are parsed here but rejected by JOIN in v1; keeping the
/// grammar in one place means the policy can change without touching the
/// parser.
///
/// # Errors
///
/// Returns an error when the name is empty, too long, has an unknown prefix,
/// contains a forbidden separator, or has a malformed safe-channel identifier.
pub fn validate_channel(name: &[u8], max_len: usize) -> Result<ChannelKind, ProtoError> {
    if name.is_empty() {
        return Err(ProtoError::Empty);
    }
    if name.len() > max_len {
        return Err(ProtoError::TooLong);
    }
    let kind = match name[0] {
        b'#' => ChannelKind::Network,
        b'&' => ChannelKind::Local,
        b'+' => ChannelKind::Modeless,
        b'!' => ChannelKind::Safe,
        _ => return Err(ProtoError::InvalidCharacter),
    };
    if name.len() < 2 {
        return Err(ProtoError::InvalidCharacter);
    }
    if !name[1..]
        .iter()
        .all(|byte| !matches!(*byte, 0x00 | b'\x07' | b'\n' | b'\r' | b' ' | b',' | b':'))
    {
        return Err(ProtoError::InvalidCharacter);
    }
    if kind == ChannelKind::Safe {
        validate_safe_channel(name)?;
    }
    Ok(kind)
}

/// A safe channel is `!` followed by five `A-Z0-9` identifier characters and a
/// non-empty short name.
fn validate_safe_channel(name: &[u8]) -> Result<(), ProtoError> {
    if name.len() < 7 {
        return Err(ProtoError::InvalidSafeChannel);
    }
    if !name[1..6]
        .iter()
        .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    {
        return Err(ProtoError::InvalidSafeChannel);
    }
    Ok(())
}

/// Validate a username.
///
/// # Errors
///
/// Returns an error when the username is empty, longer than
/// [`limit::MAX_USERNAME_LENGTH`], or contains NUL, CR, LF, space, or `@`.
pub fn validate_username(username: &[u8]) -> Result<(), ProtoError> {
    if username.is_empty() {
        return Err(ProtoError::Empty);
    }
    if username.len() > limit::MAX_USERNAME_LENGTH {
        return Err(ProtoError::TooLong);
    }
    if username
        .iter()
        .any(|byte| matches!(*byte, 0x00 | b'\n' | b'\r' | b' ' | b'@'))
    {
        return Err(ProtoError::InvalidCharacter);
    }
    Ok(())
}

/// Validate a channel key using the RFC 2812 §2.3.1 grammar.
///
/// # Errors
///
/// Returns an error when the key is empty, longer than
/// [`limit::MAX_KEY_LENGTH`], or contains a forbidden octet.
pub fn validate_key(key: &[u8]) -> Result<(), ProtoError> {
    if key.is_empty() {
        return Err(ProtoError::Empty);
    }
    if key.len() > limit::MAX_KEY_LENGTH {
        return Err(ProtoError::TooLong);
    }
    if !key.iter().all(|byte| {
        matches!(
            *byte,
            0x01..=0x05 | 0x07..=0x08 | 0x0C | 0x0E..=0x1F | 0x21..=0x7F
        )
    }) {
        return Err(ProtoError::InvalidCharacter);
    }
    Ok(())
}

const fn is_letter(byte: u8) -> bool {
    byte.is_ascii_alphabetic()
}

const fn is_special(byte: u8) -> bool {
    matches!(
        byte,
        b'[' | b']' | b'\\' | b'`' | b'_' | b'^' | b'{' | b'|' | b'}'
    )
}

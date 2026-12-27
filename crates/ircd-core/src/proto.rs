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
/// contains a forbidden separator, is not UTF-8, or has a malformed safe-channel identifier.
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
    // Names are stored as text. Undecodable bytes all become U+FFFD, so two
    // different names would address one channel; refusing U+FFFD itself as well
    // means no channel can ever receive what was sent to such a name.
    match std::str::from_utf8(name) {
        Ok(text) if !text.contains(char::REPLACEMENT_CHARACTER) => {}
        _ => return Err(ProtoError::InvalidCharacter),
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

#[cfg(test)]
mod tests {
    use super::*;
    use ProtoError::{Empty, InvalidCharacter, InvalidSafeChannel, ReservedName, TooLong};

    #[test]
    fn every_byte_is_judged_in_the_first_and_in_later_nickname_positions() {
        for byte in 0..=u8::MAX {
            let starts = byte.is_ascii_alphabetic() || b"[]\\`_^{|}".contains(&byte);
            let continues = starts || byte.is_ascii_digit() || byte == b'-';
            assert_eq!(
                validate_nick(&[byte], 9).is_ok(),
                starts,
                "first {byte:#04x}"
            );
            assert_eq!(
                validate_nick(&[b'a', byte], 9).is_ok(),
                continues,
                "later {byte:#04x}"
            );
        }
    }

    #[test]
    fn a_nickname_must_not_be_empty_too_long_or_reserved() {
        assert_eq!(validate_nick(b"", 9), Err(Empty));
        assert_eq!(validate_nick(b"ninechars", 9), Ok(()));
        assert_eq!(validate_nick(b"tenletters", 9), Err(TooLong));
        assert_eq!(validate_nick(b"a", 0), Err(TooLong));
        assert_eq!(validate_nick(b"anonymous", 9), Err(ReservedName));
        assert_eq!(validate_nick(b"ANONymous", 9), Err(ReservedName));
        assert_eq!(
            validate_nick("\u{e9}ve".as_bytes(), 9),
            Err(InvalidCharacter)
        );
    }

    #[test]
    fn a_channel_name_needs_a_known_prefix_a_name_and_legal_characters() {
        assert_eq!(validate_channel(b"", 50), Err(Empty));
        assert_eq!(validate_channel(b"#a", 1), Err(TooLong));
        for prefix_only in [&b"#"[..], b"&", b"+", b"!"] {
            assert!(validate_channel(prefix_only, 50).is_err());
        }
        for byte in 0..=u8::MAX {
            assert_eq!(
                validate_channel(&[byte, b'a'], 50).is_ok(),
                b"#&+".contains(&byte),
                "prefix {byte:#04x}"
            );
            assert_eq!(
                validate_channel(&[b'#', byte], 50).is_ok(),
                byte.is_ascii() && !b"\0\x07\n\r ,:".contains(&byte),
                "name {byte:#04x}"
            );
        }
        assert!(validate_channel(&[b"#".to_vec(), vec![b'x'; 49]].concat(), 50).is_ok());
        assert_eq!(
            validate_channel(&[b"#".to_vec(), vec![b'x'; 50]].concat(), 50),
            Err(TooLong)
        );
    }

    #[test]
    fn a_safe_channel_needs_a_complete_upper_case_identifier_and_a_name() {
        assert_eq!(validate_channel(b"!ABC12x", 50), Ok(ChannelKind::Safe));
        for bad in [&b"!a"[..], b"!ABC12", b"!abc12x", b"!ABC1-x", b"!ABC1\xffx"] {
            assert_eq!(
                validate_channel(bad, 50),
                Err(InvalidSafeChannel),
                "{bad:?}"
            );
        }
        // Called on its own it must not trust its caller about the length.
        assert_eq!(validate_safe_channel(b""), Err(InvalidSafeChannel));
    }

    #[test]
    fn a_username_must_not_be_empty_too_long_or_break_the_user_at_host_form() {
        assert_eq!(validate_username(b""), Err(Empty));
        assert_eq!(validate_username(&[b'u'; 64]), Ok(()));
        assert_eq!(validate_username(&[b'u'; 65]), Err(TooLong));
        for byte in 0..=u8::MAX {
            assert_eq!(
                validate_username(&[b'u', byte]).is_ok(),
                !b"\0\n\r @".contains(&byte),
                "{byte:#04x}"
            );
        }
    }

    #[test]
    fn a_channel_key_must_be_short_seven_bit_text_without_spaces() {
        assert_eq!(validate_key(b""), Err(Empty));
        assert_eq!(validate_key(&[b'k'; 23]), Ok(()));
        assert_eq!(validate_key(&[b'k'; 24]), Err(TooLong));
        for byte in 0..=u8::MAX {
            let allowed = matches!(byte, 1..=5 | 7 | 8 | 12 | 14..=31 | 33..=127);
            assert_eq!(validate_key(&[byte]).is_ok(), allowed, "{byte:#04x}");
        }
    }

    #[test]
    fn a_channel_name_that_is_not_utf8_is_refused() {
        for bad in [
            &b"#\xff"[..],
            b"#caf\xe9",
            b"&\xc3",
            b"+a\x80b",
            b"#\xed\xa0\x80",
            b"#\xc0\xaf",
            b"!ABC12\xff",
            // What the bytes above decode to: such a channel would receive
            // everything sent to any of them.
            "#\u{fffd}".as_bytes(),
        ] {
            assert_eq!(validate_channel(bad, 50), Err(InvalidCharacter), "{bad:?}");
        }
        for good in ["#caf\u{e9}", "#\u{1f600}", "&\u{65e5}\u{672c}"] {
            assert!(validate_channel(good.as_bytes(), 50).is_ok(), "{good}");
        }
    }
}

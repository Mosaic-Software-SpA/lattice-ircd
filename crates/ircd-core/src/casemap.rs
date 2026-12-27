//! RFC 1459/2812 case folding.
//!
//! IRC names are case-insensitive with Scandinavian bracket rules: `{}|^` are
//! the lowercase forms of `[]\~`. Folding is applied to every nickname and
//! channel-name index key.

/// Map one octet to its folded form.
#[must_use]
pub const fn fold_byte(byte: u8) -> u8 {
    match byte {
        b'A'..=b'Z' => byte + 32,
        b'[' => b'{',
        b']' => b'}',
        b'\\' => b'|',
        b'~' => b'^',
        _ => byte,
    }
}

/// Fold a byte string into a new allocation.
#[must_use]
pub fn fold(input: &[u8]) -> Vec<u8> {
    input.iter().map(|byte| fold_byte(*byte)).collect()
}

/// Fold a valid UTF-8 string while preserving multi-byte characters.
#[must_use]
pub fn fold_str(input: &str) -> String {
    input
        .chars()
        .map(|character| {
            if character.is_ascii() {
                char::from(fold_byte(character as u8))
            } else {
                character
            }
        })
        .collect()
}

/// Compare two names using IRC case folding.
#[must_use]
pub fn eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| fold_byte(*left) == fold_byte(*right))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_letters_and_the_four_bracket_pairs_are_folded() {
        for byte in 0..=u8::MAX {
            let expected = match byte {
                b'A'..=b'Z' => byte.to_ascii_lowercase(),
                b'[' => b'{',
                b']' => b'}',
                b'\\' => b'|',
                b'~' => b'^',
                other => other,
            };
            assert_eq!(fold_byte(byte), expected, "{byte:#04x}");
            assert_eq!(fold_byte(fold_byte(byte)), expected, "folding twice");
        }
    }

    #[test]
    fn empty_non_ascii_and_invalid_utf8_input_is_left_alone() {
        assert_eq!(fold(b""), b"");
        assert_eq!(fold(b"\xff\0A"), b"\xff\0a");
        assert_eq!(fold_str(""), "");
        assert_eq!(fold_str("\u{c9}A\u{212a}"), "\u{c9}a\u{212a}");
    }

    #[test]
    fn names_of_different_length_or_content_are_never_equal() {
        assert!(eq(b"", b""));
        assert!(eq(b"Nick[a]", b"nICK{A}"));
        for (left, right) in [
            (&b"alice"[..], &b""[..]),
            (b"alice", b"alic"),
            (b"alice", b"alice\0"),
            (b"alice", b"alicf"),
            (b"\xc3\x89", b"\xc3\xa9"),
        ] {
            assert!(!eq(left, right) && !eq(right, left), "{left:?} {right:?}");
        }
    }
}

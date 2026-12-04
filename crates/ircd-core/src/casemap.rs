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

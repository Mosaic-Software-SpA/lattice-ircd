//! Hexadecimal encoding and decoding.

/// Encode as lowercase hexadecimal.
#[must_use]
pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    use std::fmt::Write as _;

    let bytes = bytes.as_ref();
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Decode lowercase or uppercase hexadecimal; `None` for an odd number of
/// digits or any other character.
#[must_use]
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    pairs
        .iter()
        .map(|&[high, low]| Some((digit(high)? << 4) | digit(low)?))
        .collect()
}

const fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_survives_a_round_trip_in_either_case() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        let text = encode(&bytes);
        assert!(text.starts_with("000102") && text.ends_with("fdfeff"));
        assert_eq!(decode(&text), Some(bytes.clone()));
        assert_eq!(decode(&text.to_uppercase()), Some(bytes));
        assert_eq!(encode([]), "");
        assert_eq!(decode(""), Some(Vec::new()));
    }

    #[test]
    fn text_that_is_not_whole_bytes_of_hexadecimal_is_refused() {
        for bad in [
            "0", "abc", "0g", "g0", " 00", "00 ", "0x00", "+1", "-1", "00\n", "\0\0", "é", "0é0",
            "／０", "@A", "`a", ":0", "/0",
        ] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }
}

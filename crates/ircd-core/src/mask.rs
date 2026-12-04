//! RFC 2812 wildcard mask matching.
//!
//! `*` matches any run (including the empty run), `?` matches exactly one
//! octet, and `\` escapes a following wildcard. A backslash not followed by a
//! wildcard is a literal backslash, matching the RFC's "cannot escape the
//! escape" limitation.

/// Match `text` against an IRC wildcard `pattern`.
#[must_use]
pub fn matches(pattern: &[u8], text: &[u8]) -> bool {
    let mut pattern_index = 0;
    let mut text_index = 0;
    let mut star: Option<usize> = None;
    let mut star_text_index = 0;

    while text_index < text.len() {
        if pattern_index < pattern.len() {
            match pattern[pattern_index] {
                b'*' => {
                    star = Some(pattern_index);
                    pattern_index += 1;
                    star_text_index = text_index;
                    continue;
                }
                b'?' => {
                    pattern_index += 1;
                    text_index += 1;
                    continue;
                }
                b'\\'
                    if pattern_index + 1 < pattern.len()
                        && matches!(pattern[pattern_index + 1], b'*' | b'?') =>
                {
                    if pattern[pattern_index + 1] == text[text_index] {
                        pattern_index += 2;
                        text_index += 1;
                        continue;
                    }
                }
                literal if literal == text[text_index] => {
                    pattern_index += 1;
                    text_index += 1;
                    continue;
                }
                _ => {}
            }
        }

        if let Some(star_index) = star {
            pattern_index = star_index + 1;
            star_text_index += 1;
            text_index = star_text_index;
        } else {
            return false;
        }
    }

    while pattern_index < pattern.len() {
        match pattern[pattern_index] {
            b'*' => pattern_index += 1,
            b'\\'
                if pattern_index + 1 < pattern.len()
                    && matches!(pattern[pattern_index + 1], b'*' | b'?') =>
            {
                return false;
            }
            _ => return false,
        }
    }

    true
}

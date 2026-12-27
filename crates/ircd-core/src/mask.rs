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

/// Match `text` against `pattern` after RFC 1459 case folding of both.
///
/// Nicknames, usernames, and hostnames are case-insensitive, so every match of
/// a mask against a `nick!user@host` identifier must use this form.
#[must_use]
pub fn matches_folded(pattern: &[u8], text: &[u8]) -> bool {
    matches(&crate::casemap::fold(pattern), &crate::casemap::fold(text))
}

/// Expand a ban-style mask to the canonical `nick!user@host` form.
///
/// `nick` becomes `nick!*@*`, `user@host` becomes `*!user@host`, and
/// `nick!user` becomes `nick!user@*`, so a short mask means what its author
/// expects instead of never matching.
#[must_use]
pub fn canonical_user_mask(mask: &str) -> String {
    match (mask.find('!'), mask.find('@')) {
        (Some(_), Some(_)) => mask.to_owned(),
        (Some(_), None) => format!("{mask}@*"),
        (None, Some(_)) => format!("*!{mask}"),
        (None, None) => format!("{mask}!*@*"),
    }
}

#[cfg(test)]
mod canonical_tests {
    use super::{canonical_user_mask, matches, matches_folded};

    #[test]
    fn short_masks_are_expanded_and_full_masks_are_left_alone() {
        assert_eq!(canonical_user_mask("bob"), "bob!*@*");
        assert_eq!(canonical_user_mask("*@example.org"), "*!*@example.org");
        assert_eq!(canonical_user_mask("bob!~b"), "bob!~b@*");
        assert_eq!(canonical_user_mask("bob!~b@host"), "bob!~b@host");
        assert_eq!(canonical_user_mask(""), "!*@*");
    }

    #[test]
    fn folded_matching_ignores_case_including_the_rfc1459_bracket_pairs() {
        assert!(matches_folded(b"ALICE!*@*", b"alice!~a@host"));
        assert!(matches_folded(b"nick[a]!*@*", b"NICK{A}!u@h"));
        assert!(!matches_folded(b"alice!*@*", b"alicia!~a@host"));
    }

    #[test]
    fn a_pattern_that_does_not_cover_the_whole_text_does_not_match() {
        assert!(matches(b"", b"") && matches(b"*", b"") && matches(b"***", b"abc"));
        for (pattern, text) in [
            (&b""[..], &b"a"[..]),
            (b"a", b""),
            (b"?", b""),
            (b"?", b"ab"),
            (b"a", b"ab"),
            (b"ab", b"a"),
            (b"*a", b"ab"),
            (b"a*b", b"a"),
            (b"*??", b"a"),
            (b"A", b"a"),
        ] {
            assert!(!matches(pattern, text), "{pattern:?} {text:?}");
        }
    }

    #[test]
    fn broken_escapes_are_literal_and_invalid_bytes_are_ordinary_octets() {
        assert!(matches(b"\\", b"\\"));
        assert!(matches(b"\\a", b"\\a"));
        assert!(matches(b"a\\*", b"a*") && !matches(b"a\\*", b"ab"));
        assert!(!matches(b"a\\*", b"a") && !matches(b"a\\?", b"a"));
        assert!(matches(b"*\\?", b"what?") && !matches(b"*\\?", b"whatx"));
        assert!(matches(b"?\xff\0", b"a\xff\0") && !matches(b"\xff", b"\xfe"));
    }

    #[test]
    fn a_pattern_made_to_backtrack_finishes_quickly() {
        let pattern = b"*a".repeat(250);
        let mut text = vec![b'a'; 510];
        assert!(matches(&pattern, &text));
        text.push(b'b');
        assert!(!matches(&pattern, &text));
    }

    #[test]
    fn malformed_user_masks_stay_malformed_instead_of_covering_everyone() {
        for (mask, expected) in [
            ("@", "*!@"),
            ("!", "!@*"),
            ("!@", "!@"),
            ("a@b!c", "a@b!c"),
            (" ", " !*@*"),
        ] {
            assert_eq!(canonical_user_mask(mask), expected);
            assert!(!matches_folded(expected.as_bytes(), b"alice!~a@host"));
        }
    }
}

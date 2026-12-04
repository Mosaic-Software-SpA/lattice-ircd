//! Property-based security tests for untrusted-input handling.
//!
//! These complement the example-based suites: instead of enumerating cases,
//! they assert invariants over thousands of generated inputs, including
//! arbitrary binary data. A panic anywhere in the parser, serialiser, mask
//! matcher, or case folder is a test failure by construction.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ircd_core::casemap;
use ircd_core::mask;
use ircd_core::message::{Command, MAX_LINE_BYTES, MAX_PARAMETERS, Message};
use ircd_core::proto::{self, ChannelKind};
use proptest::prelude::*;

/// Bytes that carry no protocol meaning inside a parameter and therefore
/// survive serialise→parse unchanged.
fn safe_parameter() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(
        prop::sample::select(vec![
            b'a', b'Z', b'0', b'!', b'@', b'#', b'$', b'%', b'&', b'*', b'+', b'-', b'.', b'/',
            b'=', b'?', b'[', b']', b'_', b'{', b'}', b'|', b'~', b'\\',
        ]),
        1..20,
    )
}

/// A message whose serialised form is unambiguous and shorter than the cap.
fn round_trippable_message() -> impl Strategy<Value = Message> {
    (
        prop::option::of(prop::collection::vec(
            prop::sample::select(vec![b'a', b'b', b'c', b'.', b'!', b'@', b'-', b'~']),
            1..30,
        )),
        "[A-Za-z]{1,15}",
        prop::collection::vec(safe_parameter(), 0..12),
    )
        .prop_map(|(prefix, command, params)| Message {
            prefix,
            command: Command::Named(command.to_ascii_uppercase()),
            params,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn the_parser_never_panics_on_arbitrary_octets(input in prop::collection::vec(any::<u8>(), 0..4096)) {
        // Reaching the end of the closure without a panic is the assertion.
        let _ = Message::parse(&input);
    }

    #[test]
    fn any_accepted_message_serialises_within_the_wire_limit(
        input in prop::collection::vec(any::<u8>(), 0..4096)
    ) {
        if let Some(message) = Message::parse(&input) {
            prop_assert!(message.serialize().len() <= MAX_LINE_BYTES);
            prop_assert!(message.params.len() <= MAX_PARAMETERS);
        }
    }

    #[test]
    fn serialisation_truncates_even_adversarially_oversized_messages(
        prefix in prop::collection::vec(any::<u8>(), 0..256),
        params in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..2048), 0..16),
    ) {
        let message = Message {
            prefix: Some(prefix),
            command: Command::Named("PRIVMSG".to_owned()),
            params,
        };
        prop_assert!(message.serialize().len() <= MAX_LINE_BYTES);
    }

    #[test]
    fn a_well_formed_message_survives_serialise_and_parse(message in round_trippable_message()) {
        let wire = message.serialize();
        prop_assert!(wire.len() <= MAX_LINE_BYTES);
        let parsed = Message::parse(&wire);
        prop_assert_eq!(parsed.as_ref(), Some(&message));
    }

    #[test]
    fn a_trailing_crlf_does_not_change_parsing(message in round_trippable_message()) {
        let wire = message.serialize();
        let mut framed = wire.clone();
        framed.extend_from_slice(b"\r\n");
        let parsed_bare = Message::parse(&wire);
        let parsed_framed = Message::parse(&framed);
        prop_assert_eq!(parsed_framed.clone(), parsed_bare);
        prop_assert_eq!(parsed_framed.as_ref(), Some(&message));
    }

    #[test]
    fn the_mask_matcher_never_panics_on_arbitrary_patterns_and_text(
        pattern in prop::collection::vec(any::<u8>(), 0..128),
        text in prop::collection::vec(any::<u8>(), 0..128),
    ) {
        let _ = mask::matches(&pattern, &text);
    }

    #[test]
    fn an_unanchored_star_matches_everything(text in prop::collection::vec(any::<u8>(), 0..128)) {
        prop_assert!(mask::matches(b"*", &text));
    }

    #[test]
    fn a_question_mark_matches_exactly_one_octet(text in prop::collection::vec(any::<u8>(), 0..16)) {
        prop_assert_eq!(mask::matches(b"?", &text), text.len() == 1);
    }

    #[test]
    fn an_empty_pattern_matches_only_the_empty_string(text in prop::collection::vec(any::<u8>(), 0..16)) {
        prop_assert_eq!(mask::matches(b"", &text), text.is_empty());
    }

    #[test]
    fn a_pattern_without_wildcards_matches_itself(text in prop::collection::vec(any::<u8>(), 0..64)) {
        let pattern: Vec<u8> = text
            .iter()
            .map(|byte| match byte {
                b'*' | b'?' | b'\\' => b'_',
                other => *other,
            })
            .collect();
        prop_assert!(mask::matches(&pattern, &pattern));
        prop_assert!(!mask::matches(&pattern, &[pattern.as_slice(), b"x"].concat()));
    }

    #[test]
    fn folding_is_idempotent(input in prop::collection::vec(any::<u8>(), 0..128)) {
        let once = casemap::fold(&input);
        prop_assert_eq!(casemap::fold(&once), once);
    }

    #[test]
    fn folded_equality_agrees_with_byte_equality_of_folded_names(
        left in prop::collection::vec(any::<u8>(), 0..64),
        right in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        prop_assert_eq!(
            casemap::eq(&left, &right),
            casemap::fold(&left) == casemap::fold(&right)
        );
    }

    #[test]
    fn ascii_string_folding_agrees_with_byte_folding(input in "[ -~]{0,64}") {
        prop_assert_eq!(
            casemap::fold_str(&input).into_bytes(),
            casemap::fold(input.as_bytes())
        );
    }

    #[test]
    fn identifier_validators_never_panic_on_arbitrary_names(name in prop::collection::vec(any::<u8>(), 0..256)) {
        let _ = proto::validate_nick(&name, 9);
        let _ = proto::validate_channel(&name, 50);
        let _ = proto::validate_username(&name);
        let _ = proto::validate_key(&name);
    }

    #[test]
    fn a_validated_channel_is_classified_by_its_first_octet(name in "#&+![ -~]{1,49}") {
        if let Ok(kind) = proto::validate_channel(name.as_bytes(), 50) {
            let expected = match name.as_bytes()[0] {
                b'#' => ChannelKind::Network,
                b'&' => ChannelKind::Local,
                b'+' => ChannelKind::Modeless,
                b'!' => ChannelKind::Safe,
                other => panic!("unexpected channel prefix {other}"),
            };
            prop_assert_eq!(kind, expected);
        }
    }
}

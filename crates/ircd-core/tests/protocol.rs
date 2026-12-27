//! Human-readable acceptance tests for the pure protocol layer.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ircd_core::casemap::{eq, fold};
use ircd_core::mask::matches;
use ircd_core::message::{Command, MAX_LINE_BYTES, Message};
use ircd_core::proto::{
    ChannelKind, validate_channel, validate_key, validate_nick, validate_username,
};

#[test]
fn rfc1459_folds_ascii_letters_and_bracket_equivalents() {
    assert_eq!(fold(b"[Nick]\\^~"), b"{nick}|^^");
    assert_eq!(fold(b"ABCxyz"), b"abcxyz");
}

#[test]
fn folding_is_idempotent() {
    let once = fold(b"[Weird]\\^~Name");
    assert_eq!(fold(&once), once);
}

#[test]
fn equality_uses_the_folded_form() {
    assert!(eq(b"[Nick]", b"{nick}"));
    assert!(eq(b"a\\b", b"a|b"));
    assert!(!eq(b"alice", b"bob"));
}

#[test]
fn nickname_requires_a_letter_or_special_first_character() {
    assert!(validate_nick(b"alice", 9).is_ok());
    assert!(validate_nick(b"[alice]", 9).is_ok());
    assert!(validate_nick(b"1alice", 9).is_err());
    assert!(validate_nick(b"-alice", 9).is_err());
}

#[test]
fn nickname_rejects_the_reserved_anonymous_name() {
    assert!(validate_nick(b"anonymous", 32).is_err());
    assert!(validate_nick(b"AnOnYmOuS", 32).is_err());
}

#[test]
fn nickname_length_is_bounded() {
    assert!(validate_nick(b"abcdefghi", 9).is_ok());
    assert!(validate_nick(b"abcdefghij", 9).is_err());
    assert!(validate_nick(b"", 9).is_err());
}

#[test]
fn channel_names_require_a_known_prefix_and_forbid_separators() {
    assert_eq!(
        validate_channel(b"#room", 50).unwrap(),
        ChannelKind::Network
    );
    assert_eq!(validate_channel(b"&local", 50).unwrap(), ChannelKind::Local);
    assert_eq!(
        validate_channel(b"+modeless", 50).unwrap(),
        ChannelKind::Modeless
    );
    assert!(validate_channel(b"room", 50).is_err());
    assert!(validate_channel(b"#bad name", 50).is_err());
    assert!(validate_channel(b"#bad,name", 50).is_err());
    assert!(validate_channel(b"#bad\x07name", 50).is_err());
    assert!(validate_channel(b"#bad:name", 50).is_err());
}

#[test]
fn channel_names_are_capped_at_fifty_octets() {
    let mut name = vec![b'#'];
    name.extend(std::iter::repeat_n(b'a', 49));
    assert!(validate_channel(&name, 50).is_ok());
    name.push(b'a');
    assert!(validate_channel(&name, 50).is_err());
}

#[test]
fn safe_channel_names_require_a_five_character_identifier() {
    assert_eq!(
        validate_channel(b"!ABCDEroom", 50).unwrap(),
        ChannelKind::Safe
    );
    assert!(validate_channel(b"!room", 50).is_err());
    assert!(validate_channel(b"!abcde12345room", 50).is_err());
}

#[test]
fn username_rejects_at_sign_space_and_controls() {
    assert!(validate_username(b"alice").is_ok());
    assert!(validate_username(b"a@b").is_err());
    assert!(validate_username(b"a b").is_err());
    assert!(validate_username(b"a\0b").is_err());
    assert!(validate_username(b"").is_err());
}

#[test]
fn channel_key_grammar_matches_rfc_2812() {
    assert!(validate_key(b"secret").is_ok());
    assert!(validate_key(b"with space").is_err());
    assert!(validate_key(b"with\ttab").is_err());
    assert!(validate_key(&[b'x'; 23]).is_ok());
    assert!(validate_key(&[b'x'; 24]).is_err());
    assert!(validate_key(b"").is_err());
}

#[test]
fn star_matches_empty_and_arbitrary_runs() {
    assert!(matches(b"*", b""));
    assert!(matches(b"*", b"anything at all"));
    assert!(matches(b"a*e", b"alice"));
    assert!(matches(b"*!*@*.edu", b"bob!~bob@cs.example.edu"));
    assert!(!matches(b"a*e", b"alicex"));
}

#[test]
fn question_mark_matches_exactly_one_octet() {
    assert!(matches(b"a?c", b"abc"));
    assert!(!matches(b"a?c", b"ac"));
    assert!(!matches(b"a?c", b"abbc"));
}

#[test]
fn backslash_escapes_a_wildcard() {
    assert!(matches(b"a\\*c", b"a*c"));
    assert!(!matches(b"a\\*c", b"abc"));
    assert!(matches(b"a\\?c", b"a?c"));
    assert!(!matches(b"a\\?c", b"abc"));
}

#[test]
fn a_lone_backslash_is_literal() {
    assert!(matches(b"a\\", b"a\\"));
    assert!(!matches(b"a\\", b"a"));
}

#[test]
fn parser_reads_prefix_command_and_params() {
    let message = Message::parse(b":alice!u@h PRIVMSG bob :hello world").unwrap();
    assert_eq!(message.prefix.as_deref(), Some(b"alice!u@h".as_slice()));
    assert_eq!(message.command, Command::Named("PRIVMSG".to_owned()));
    assert_eq!(
        message.params,
        vec![b"bob".to_vec(), b"hello world".to_vec()]
    );
}

#[test]
fn parser_supports_fifteen_parameters() {
    let line = format!(
        "CMD {}",
        (1..=15)
            .map(|n| format!("p{n}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let message = Message::parse(line.as_bytes()).unwrap();
    assert_eq!(message.params.len(), 15);
    assert_eq!(message.params[14], b"p15".to_vec());
}

#[test]
fn parser_treats_the_remainder_after_fourteen_middles_as_trailing() {
    let mut line = b"CMD".to_vec();
    for n in 1..=14 {
        line.push(b' ');
        line.extend(format!("p{n}").bytes());
    }
    line.push(b' ');
    line.extend_from_slice(b"the rest has spaces");
    let message = Message::parse(&line).unwrap();
    assert_eq!(message.params.len(), 15);
    assert_eq!(message.params[14], b"the rest has spaces".to_vec());
}

#[test]
fn parser_rejects_nul_and_empty_lines() {
    assert!(Message::parse(b"").is_none());
    assert!(Message::parse(b"PRIVMSG alice :hi\0there").is_none());
}

#[test]
fn parser_rejects_a_command_that_is_not_letters_or_three_digits() {
    assert!(Message::parse(b"PRIV1 alice :hi").is_none());
    assert!(Message::parse(b"12 alice :hi").is_none());
    assert!(Message::parse(b"1234 alice :hi").is_none());
}

#[test]
fn serialiser_uses_a_colon_only_when_required() {
    let message = Message::new(
        Command::Named("PRIVMSG".to_owned()),
        vec![b"alice".to_vec(), b"hello world".to_vec()],
    );
    assert_eq!(message.serialize(), b"PRIVMSG alice :hello world");

    let plain = Message::new(Command::Named("JOIN".to_owned()), vec![b"#room".to_vec()]);
    assert_eq!(plain.serialize(), b"JOIN #room");

    let empty = Message::new(
        Command::Named("TOPIC".to_owned()),
        vec![b"#room".to_vec(), Vec::new()],
    );
    assert_eq!(empty.serialize(), b"TOPIC #room :");
}

#[test]
fn serialised_lines_are_capped_at_510_octets() {
    let mut text = b"hello ".to_vec();
    text.extend(std::iter::repeat_n(b'x', 1000));
    let message = Message::new(
        Command::Named("PRIVMSG".to_owned()),
        vec![b"alice".to_vec(), text],
    );
    let line = message.serialize();
    assert!(line.len() <= MAX_LINE_BYTES);
    assert!(line.starts_with(b"PRIVMSG alice :"));
}

#[test]
fn numeric_command_round_trips() {
    let message = Message::parse(b":irc.test 001 alice :Welcome").unwrap();
    assert_eq!(message.command, Command::Numeric(1));
    assert_eq!(message.serialize(), b":irc.test 001 alice Welcome");
}

#[test]
fn parser_rejects_a_carriage_return_or_line_feed_inside_the_line() {
    // A bare CR relayed to another client can be read there as a line break,
    // letting a sender smuggle a second command into someone else's stream.
    assert!(Message::parse(b"PRIVMSG #room :hi\rQUIT :gone").is_none());
    assert!(Message::parse(b"PRIVMSG #room :hi\nQUIT :gone").is_none());
    assert!(Message::parse(b"TOPIC #room :a\r\nb").is_none());
    assert!(Message::parse(b":pre\rfix PING x").is_none());
    // Terminators at the very end are framing and are still accepted.
    assert!(Message::parse(b"PING x\r\n").is_some());
    assert!(Message::parse(b"PING x\n").is_some());
    assert!(Message::parse(b"PING x\r").is_some());
}

#[test]
fn the_fifteenth_parameter_does_not_keep_separator_spaces() {
    let line = b"CMD 1 2 3 4 5 6 7 8 9 10 11 12 13 14    last words";
    let message = Message::parse(line).unwrap();
    assert_eq!(message.params.len(), 15);
    assert_eq!(message.params[14], b"last words");

    let line = b"CMD 1 2 3 4 5 6 7 8 9 10 11 12 13 14   :last words";
    let message = Message::parse(line).unwrap();
    assert_eq!(message.params[14], b"last words");

    // Trailing spaces alone add no empty fifteenth parameter.
    let line = b"CMD 1 2 3 4 5 6 7 8 9 10 11 12 13 14   ";
    assert_eq!(Message::parse(line).unwrap().params.len(), 14);
}

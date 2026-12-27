//! Human-readable acceptance tests for PRIVMSG and NOTICE.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TestServer, has_numeric};

#[test]
fn privmsg_to_nick_reaches_only_that_connection() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");

    server.send(1, "PRIVMSG bob :hello");
    let lines = server.all_lines();

    assert!(lines.iter().any(|(conn, line)| {
        *conn == 2
            && line.contains("PRIVMSG bob")
            && line.contains("hello")
            && line.starts_with(":alice!")
    }));
    assert!(!lines.iter().any(|(conn, _)| *conn == 1));
}

#[test]
fn notice_to_unknown_nick_generates_no_reply() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.send(1, "NOTICE ghost :hello");
    assert!(server.lines_for(1).is_empty());
}

#[test]
fn away_target_gets_301_for_privmsg_only() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(2, "AWAY :lunch");
    server.lines_for(2);

    server.send(1, "PRIVMSG bob :are you there");
    assert!(has_numeric(&server.lines_for(1), "301"));

    server.send(1, "NOTICE bob :are you there");
    assert!(server.lines_for(1).is_empty());
}

#[test]
fn privmsg_to_unknown_nick_gets_401() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.send(1, "PRIVMSG ghost :hello");
    assert!(has_numeric(&server.lines_for(1), "401"));
}

#[test]
fn missing_target_or_text_produces_the_right_numeric_without_a_notice_reply() {
    let mut server = TestServer::new();
    server.register(1, "alice");

    server.send(1, "PRIVMSG");
    assert!(has_numeric(&server.lines_for(1), "411"));

    server.send(1, "PRIVMSG bob");
    assert!(has_numeric(&server.lines_for(1), "412"));

    server.send(1, "NOTICE");
    server.send(1, "NOTICE bob");
    assert!(server.lines_for(1).is_empty());
}

#[test]
fn a_client_prefix_that_is_not_the_sender_nick_is_discarded() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, ":bob PRIVMSG bob :spoofed");
    assert!(server.all_lines().is_empty());
}

#[test]
fn numeric_commands_from_clients_are_dropped() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.send(1, "001 alice :forged");
    assert!(server.lines_for(1).is_empty());
}

#[test]
fn channel_messages_reach_members_but_not_the_sender() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.register(3, "carol");
    server.send(1, "JOIN #room");
    server.send(2, "JOIN #room");
    server.send(3, "JOIN #room");
    server.lines_for(1);
    server.lines_for(2);
    server.lines_for(3);

    server.send(1, "PRIVMSG #room :hello room");
    let lines = server.all_lines();
    for member in [2, 3] {
        assert!(
            lines
                .iter()
                .any(|(conn, line)| *conn == member && line.contains("PRIVMSG #room :hello room")),
            "member {member} did not receive the message: {lines:?}"
        );
    }
    assert!(!lines.iter().any(|(conn, _)| *conn == 1));
}

#[test]
fn a_host_mask_target_is_resolved_before_the_channel_branch() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.send(1, "PRIVMSG #*.edu :hello");
    assert!(
        has_numeric(&server.lines_for(1), "481"),
        "a non-operator mask broadcast must be refused, not treated as a channel"
    );
}

#[test]
fn too_many_targets_gets_407() {
    let mut config = ircd_core::config::Config::default();
    config.flood.enabled = false;
    config.limits.targets_per_message = 4;
    let mut server = TestServer::with_config(config);
    server.register(1, "alice");
    server.send(1, "PRIVMSG bob,bob2,bob3,bob4,bob5 :hello");
    assert!(has_numeric(&server.lines_for(1), "407"));
}

#[test]
fn outsiders_cannot_speak_on_a_no_external_channel() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "JOIN #room");
    server.send(1, "MODE #room +n");
    server.lines_for(1);

    server.send(2, "PRIVMSG #room :hello");
    assert!(has_numeric(&server.lines_for(2), "404"));
}

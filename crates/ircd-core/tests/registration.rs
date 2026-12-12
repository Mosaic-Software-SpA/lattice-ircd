//! Human-readable acceptance tests for registration and the welcome burst.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TestServer, has_numeric, numeric_codes};
use ircd_core::auth::hash_password;
use ircd_core::config::Config;
use ircd_core::state::UnavailableKind;

#[test]
fn nick_and_user_may_arrive_in_either_order() {
    let mut server = TestServer::new();
    server.connect(1);
    server.send(1, "NICK alice");
    server.send(1, "USER alice 0 * :Alice");
    assert!(server.state.find_user("alice").is_some());
    assert!(has_numeric(&server.lines_for(1), "001"));

    server.connect(2);
    server.send(2, "USER bob 0 * :Bob");
    server.send(2, "NICK bob");
    assert!(server.state.find_user("bob").is_some());
    assert!(has_numeric(&server.lines_for(2), "001"));
}

#[test]
fn welcome_burst_is_001_to_004_then_isupport_lusers_and_motd() {
    let mut server = TestServer::new();
    server.connect(1);
    server.send(1, "NICK alice");
    server.send(1, "USER alice 0 * :Alice");
    let lines = server.lines_for(1);
    let codes = numeric_codes(&lines);

    assert_eq!(&codes[0..4], ["001", "002", "003", "004"]);
    assert!(codes.contains(&"005"), "RPL_ISUPPORT is required");
    assert!(codes.contains(&"251"), "LUSERS must follow");
    assert!(
        codes.contains(&"375") && codes.contains(&"376"),
        "MOTD burst"
    );
    assert!(lines.iter().any(|line| line.contains("~alice")));
}

#[test]
fn a_configured_server_password_must_match_and_the_last_pass_wins() {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.server.password_hash = Some(hash_password("right").unwrap());
    let mut server = TestServer::with_config(config);
    server.connect(1);
    server.send(1, "PASS wrong");
    server.send(1, "PASS right");
    server.send(1, "NICK alice");
    server.send(1, "USER alice 0 * :Alice");
    assert!(server.state.find_user("alice").is_some());
}

#[test]
fn wrong_password_gets_464_and_marks_the_connection_for_close() {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.server.password_hash = Some(hash_password("right").unwrap());
    let mut server = TestServer::with_config(config);
    server.connect(1);
    server.send(1, "PASS wrong");
    server.send(1, "NICK alice");
    server.send(1, "USER alice 0 * :Alice");

    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "464"));
    assert!(server.state.should_close(1));
    assert!(server.state.find_user("alice").is_none());
}

#[test]
fn pass_arriving_after_nick_and_user_cannot_rescue_registration() {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.server.password_hash = Some(hash_password("right").unwrap());
    let mut server = TestServer::with_config(config);
    server.connect(1);
    server.send(1, "NICK alice");
    server.send(1, "USER alice 0 * :Alice");
    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "464"));
    assert!(server.state.should_close(1));
}

#[test]
fn duplicate_nick_gets_433_and_does_not_replace_the_owner() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.connect(2);
    server.send(2, "NICK alice");

    assert!(has_numeric(&server.lines_for(2), "433"));
    let owner = server.state.find_user("alice").unwrap();
    assert_eq!(owner.conn, 1);
}

#[test]
fn a_new_session_with_the_same_certificate_reclaims_its_nick() {
    let mut server = TestServer::new();
    server.connect_with_fingerprint(1, [7_u8; 32]);
    server.send(1, "NICK cassidy");
    server.send(1, "USER cassidy 0 * :Cassidy");
    server.lines_for(1);

    server.connect_with_fingerprint(2, [7_u8; 32]);
    server.send(2, "NICK cassidy");
    server.send(2, "USER cassidy 0 * :Cassidy");

    let lines = server.all_lines();
    let second: Vec<String> = lines
        .iter()
        .filter(|(conn, _)| *conn == 2)
        .map(|(_, line)| line.clone())
        .collect();
    assert!(has_numeric(&second, "001"));
    assert!(
        server
            .state
            .find_user("cassidy")
            .is_some_and(|user| user.conn == 2)
    );
    assert_eq!(server.state.connection_count(), 1);
    assert!(
        lines.iter().any(|(conn, line)| *conn == 1
            && line.contains("Connection replaced by a new session")),
        "the replaced session must be told why it was closed: {lines:#?}"
    );
}

#[test]
fn a_new_session_with_the_same_certificate_replaces_a_session_on_a_different_nick() {
    let mut server = TestServer::new();
    server.connect_with_fingerprint(1, [9_u8; 32]);
    server.send(1, "NICK cassidy");
    server.send(1, "USER cassidy 0 * :Cassidy");
    server.lines_for(1);

    server.connect_with_fingerprint(2, [9_u8; 32]);
    server.send(2, "NICK cassidy2");
    server.send(2, "USER cassidy2 0 * :Cassidy");

    assert!(has_numeric(&server.lines_for(2), "001"));
    assert!(server.state.find_user("cassidy2").is_some());
    assert!(server.state.find_user("cassidy").is_none());
    assert_eq!(server.state.connection_count(), 1);
}

#[test]
fn certificate_less_connections_do_not_share_an_identity() {
    let mut server = TestServer::new();
    assert!(
        server
            .state
            .connect(1, "203.0.113.7", false, None, server.now)
            .is_ok()
    );
    assert!(
        server
            .state
            .connect(2, "203.0.113.7", false, None, server.now)
            .is_ok()
    );
    server.send(1, "NICK alice");
    server.send(1, "USER alice 0 * :Alice");
    server.lines_for(1);

    server.send(2, "NICK alice");

    assert!(has_numeric(&server.lines_for(2), "433"));
    assert_eq!(server.state.find_user("alice").unwrap().conn, 1);
    assert_eq!(server.state.connection_count(), 2);
}

#[test]
fn a_temporarily_unavailable_nick_gets_437() {
    let mut server = TestServer::new();
    let until = server.now + 60;
    server
        .state
        .reserve_unavailable("alice", UnavailableKind::Nick, until);
    server.connect(1);
    server.send(1, "NICK alice");
    assert!(has_numeric(&server.lines_for(1), "437"));
}

#[test]
fn invalid_and_too_long_nicks_get_432() {
    let mut server = TestServer::new();
    server.connect(1);
    server.send(1, "NICK 1bad");
    assert!(has_numeric(&server.lines_for(1), "432"));
    server.send(1, "NICK abcdefghij");
    assert!(has_numeric(&server.lines_for(1), "432"));
    server.send(1, "NICK anonymous");
    assert!(has_numeric(&server.lines_for(1), "432"));
}

#[test]
fn user_mode_bitmask_sets_invisible_and_wallops() {
    let mut server = TestServer::new();
    server.connect(1);
    server.send(1, "NICK carol");
    server.send(1, "USER carol 12 * :Carol");
    let user = server.state.find_user("carol").unwrap();
    assert!(user.modes.invisible);
    assert!(user.modes.wallops);
}

#[test]
fn registration_is_required_before_messaging() {
    let mut server = TestServer::new();
    server.connect(1);
    server.send(1, "PRIVMSG bob :hello");
    assert!(has_numeric(&server.lines_for(1), "451"));
}

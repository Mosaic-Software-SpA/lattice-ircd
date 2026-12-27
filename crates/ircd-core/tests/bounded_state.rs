//! State driven by client input must stay bounded, and the OPER lockout must
//! follow the connection rather than a name the client can change.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TestServer, has_numeric};
use ircd_core::auth::hash_password;
use ircd_core::config::{Config, OperatorConfig};
use ircd_core::limit;

fn oper_server() -> TestServer {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.operators.push(OperatorConfig {
        name: "admin".to_owned(),
        host_mask: "*@203.0.113.7".to_owned(),
        password_hash: hash_password("s3cret").unwrap(),
    });
    TestServer::with_config(config)
}

fn count(lines: &[String], code: &str) -> usize {
    lines
        .iter()
        .filter(|line| line.split(' ').nth(1) == Some(code))
        .count()
}

#[test]
fn alternating_between_two_nicknames_keeps_a_bounded_history_per_nickname() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    for _ in 0..200 {
        server.send(1, "NICK aa");
        server.send(1, "NICK bb");
    }
    server.all_lines();
    server.send(1, "WHOWAS aa");
    let lines = server.lines_for(1);
    assert_eq!(count(&lines, "314"), limit::MAX_HISTORY_PER_NICK);
}

#[test]
fn cycling_through_many_nicknames_keeps_a_bounded_number_of_histories() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    for index in 0..(limit::MAX_HISTORY_NICKS + 500) {
        server.send(1, &format!("NICK n{index}"));
        server.state.take_outbox();
        server.advance(1);
    }
    assert_eq!(server.state.history_nick_count(), limit::MAX_HISTORY_NICKS);
    // The most recent names survive; the oldest were evicted.
    server.send(1, &format!("WHOWAS n{}", limit::MAX_HISTORY_NICKS + 400));
    assert!(has_numeric(&server.lines_for(1), "314"));
    server.send(1, "WHOWAS alice");
    assert!(has_numeric(&server.lines_for(1), "406"));
}

#[test]
fn whowas_for_a_nickname_that_was_never_used_reports_no_history() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.send(1, "WHOWAS ghost");
    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "406"));
    assert_eq!(count(&lines, "314"), 0);
}

#[test]
fn changing_nickname_does_not_reset_the_oper_lockout() {
    let mut server = oper_server();
    server.register(1, "alice");
    for _ in 0..3 {
        server.send(1, "OPER admin wrong");
    }
    server.send(1, "NICK mallory");
    server.all_lines();

    server.send(1, "OPER admin s3cret");
    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "464"), "{lines:?}");
    assert!(!has_numeric(&lines, "381"), "{lines:?}");
    assert!(!server.state.is_oper(1));
}

#[test]
fn the_oper_lockout_expires_and_the_right_password_then_succeeds() {
    let mut server = oper_server();
    server.register(1, "alice");
    for _ in 0..3 {
        server.send(1, "OPER admin wrong");
    }
    server.all_lines();
    server.advance(1000);
    server.send(1, "OPER admin s3cret");
    assert!(has_numeric(&server.lines_for(1), "381"));
    assert_eq!(server.state.oper_attempt_count(), 0);
}

#[test]
fn the_oper_lockout_does_not_affect_a_different_client_certificate() {
    let mut server = oper_server();
    server.register(1, "alice");
    for _ in 0..3 {
        server.send(1, "OPER admin wrong");
    }
    server.register(2, "bob");
    server.all_lines();
    server.send(2, "OPER admin s3cret");
    assert!(has_numeric(&server.lines_for(2), "381"));
}

#[test]
fn reconnecting_with_the_same_certificate_does_not_reset_the_oper_lockout() {
    let mut server = oper_server();
    server.register(1, "alice");
    for _ in 0..3 {
        server.send(1, "OPER admin wrong");
    }
    server.send(1, "QUIT :bye");
    server.state.disconnect(1, server.now, "bye");
    server.all_lines();

    server.connect_with_fingerprint(9, [1; 32]);
    server.send(9, "NICK carol");
    server.send(9, "USER carol 0 * :carol");
    server.all_lines();
    server.send(9, "OPER admin s3cret");
    let lines = server.lines_for(9);
    assert!(has_numeric(&lines, "464"), "{lines:?}");
}

#[test]
fn stale_oper_failures_and_expired_name_reservations_are_swept() {
    let mut server = oper_server();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(2, "OPER admin wrong");
    server.send(1, "OPER admin s3cret");
    server.send(1, "KILL bob :bye");
    server.all_lines();
    assert_eq!(server.state.oper_attempt_count(), 1);
    assert_eq!(server.state.unavailable_count(), 1);

    // Still inside both retention periods: nothing is dropped early.
    server.advance(10);
    server.state.sweep_connections(server.now);
    assert_eq!(server.state.oper_attempt_count(), 1);
    assert_eq!(server.state.unavailable_count(), 1);

    server.advance(86_400);
    server.state.sweep_connections(server.now);
    assert_eq!(server.state.oper_attempt_count(), 0);
    assert_eq!(server.state.unavailable_count(), 0);
}

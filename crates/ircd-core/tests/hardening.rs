//! Human-readable acceptance tests for hardening controls.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::TestServer;
use ircd_core::config::Config;
use ircd_core::state::{AdmissionRefusal, CloseReason};

#[test]
fn flood_bucket_drops_messages_beyond_the_burst() {
    let mut config = Config::default();
    config.flood.enabled = true;
    config.flood.rate_per_second = 0.5;
    config.flood.burst = 5.0;
    let mut server = TestServer::with_config(config);
    server.register(1, "alice");
    server.register(2, "bob");
    server.lines_for(2);

    server.send(1, "PRIVMSG bob :one");
    server.send(1, "PRIVMSG bob :two");
    server.send(1, "PRIVMSG bob :three");
    let lines = server.lines_for(2);
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("PRIVMSG bob"))
            .count(),
        2,
        "registration consumed three of five tokens; only two messages fit"
    );
}

#[test]
fn registration_timeout_marks_a_silent_connection_for_close() {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.limits.registration_timeout_s = 60;
    let mut server = TestServer::with_config(config);
    server.connect(1);
    server.advance(61);
    server.state.sweep_connections(server.now);

    let lines = server.lines_for(1);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("Registration timeout"))
    );
    assert!(server.state.should_close(1));

    server.state.disconnect(1, server.now, "Closing Link");
    let closed = server.state.take_closed();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].reason, CloseReason::RegistrationTimeout);
}

#[test]
fn idle_users_get_a_ping_and_then_a_ping_timeout() {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.limits.ping_interval_s = 120;
    config.limits.ping_timeout_s = 240;
    let mut server = TestServer::with_config(config);
    server.register(1, "alice");

    server.advance(121);
    server.state.sweep_connections(server.now);
    let lines = server.lines_for(1);
    assert!(lines.iter().any(|line| line.contains("PING")));
    assert!(!server.state.should_close(1));

    server.advance(240);
    server.state.sweep_connections(server.now);
    assert!(server.state.should_close(1));

    server.state.disconnect(1, server.now, "Closing Link");
    let closed = server.state.take_closed();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].reason, CloseReason::PingTimeout);
}

#[test]
fn per_ip_connection_cap_rejects_the_sixth_connection() {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.access.max_connections_per_ip = 5;
    let mut server = TestServer::with_config(config);
    for conn in 1..=5 {
        assert!(
            server
                .state
                .connect(conn, "198.51.100.9", true, None, server.now)
                .is_ok()
        );
    }
    assert_eq!(
        server
            .state
            .connect(6, "198.51.100.9", true, None, server.now),
        Err(AdmissionRefusal::TooManyConnections)
    );
    let lines = server.lines_for(6);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("Too many connections"))
    );
}

#[test]
fn a_deny_mask_refuses_the_connection() {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.access.deny = vec!["198.51.100.*".to_owned()];
    let mut server = TestServer::with_config(config);
    assert_eq!(
        server
            .state
            .connect(1, "198.51.100.7", true, None, server.now),
        Err(AdmissionRefusal::AccessDenied)
    );
    let lines = server.lines_for(1);
    assert!(lines.iter().any(|line| line.contains("banned")));
}

#[test]
fn revoking_a_certificate_disconnects_only_the_sessions_that_presented_it() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "JOIN #room");
    server.send(2, "JOIN #room");
    server.all_lines();

    let closed = server.state.disconnect_revoked(&[[2; 32]], server.now);
    assert_eq!(closed, 1);
    let lines = server.all_lines();
    assert!(
        lines.iter().any(|(conn, line)| *conn == 2
            && line.starts_with("ERROR")
            && line.contains("revoked"))
    );
    assert!(
        lines
            .iter()
            .any(|(conn, line)| *conn == 1 && line.contains("QUIT"))
    );
    assert!(server.state.connection(2).is_none());
    assert!(server.state.connection(1).is_some());
    let closed = server.state.take_closed();
    assert_eq!(closed[0].reason, CloseReason::CertificateRevoked);
}

#[test]
fn an_empty_or_unrelated_revocation_list_disconnects_nobody() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    assert_eq!(server.state.disconnect_revoked(&[], server.now), 0);
    assert_eq!(server.state.disconnect_revoked(&[[9; 32]], server.now), 0);
    assert!(server.state.connection(1).is_some());
}

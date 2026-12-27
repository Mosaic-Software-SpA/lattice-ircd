//! Channel and user visibility: +s, +p, +a channels and +i users must not be
//! discoverable by clients that share no channel with them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TestServer, has_numeric};
use ircd_core::auth;
use ircd_core::config::{Config, OperatorConfig};

fn server_with_hidden_channels() -> TestServer {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    for channel in ["#public", "#private", "#secret"] {
        server.send(1, &format!("JOIN {channel}"));
    }
    server.send(1, "MODE #private +p");
    server.send(1, "MODE #secret +s");
    server.all_lines();
    server
}

fn mentions(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|line| line.contains(needle))
}

#[test]
fn a_bare_names_does_not_reveal_secret_or_private_channel_names_to_outsiders() {
    let mut server = server_with_hidden_channels();
    server.send(2, "NAMES");
    let lines = server.lines_for(2);
    assert!(mentions(&lines, "#public"), "{lines:?}");
    assert!(!mentions(&lines, "#secret"), "{lines:?}");
    assert!(!mentions(&lines, "#private"), "{lines:?}");
    assert!(has_numeric(&lines, "366"));
}

#[test]
fn a_member_still_sees_its_own_secret_and_private_channels_in_names() {
    let mut server = server_with_hidden_channels();
    server.send(1, "NAMES");
    let lines = server.lines_for(1);
    assert!(mentions(&lines, "#secret"));
    assert!(mentions(&lines, "#private"));
    server.send(1, "NAMES #secret");
    assert!(has_numeric(&server.lines_for(1), "353"));
}

#[test]
fn names_for_a_hidden_channel_is_indistinguishable_from_a_missing_channel() {
    let mut server = server_with_hidden_channels();
    for hidden in ["#SECRET", "#private"] {
        server.send(2, &format!("NAMES {hidden}"));
        let hidden_reply = server.lines_for(2);
        server.send(2, "NAMES #absent");
        let missing_reply = server.lines_for(2);
        assert_eq!(hidden_reply.len(), 1, "{hidden_reply:?}");
        assert_eq!(
            hidden_reply[0].replace(hidden, "#absent"),
            missing_reply[0],
            "the reply must echo the request, not the stored channel name"
        );
    }
}

#[test]
fn who_on_a_hidden_channel_lists_nobody_for_an_outsider() {
    let mut server = server_with_hidden_channels();
    for hidden in ["#secret", "#private"] {
        server.send(2, &format!("WHO {hidden}"));
        let lines = server.lines_for(2);
        assert!(!has_numeric(&lines, "352"), "{lines:?}");
        assert!(has_numeric(&lines, "315"));
    }
    server.send(1, "WHO #secret");
    assert!(has_numeric(&server.lines_for(1), "352"));
}

#[test]
fn who_on_an_anonymous_channel_lists_nobody_for_an_outsider() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "JOIN &quiet");
    server.send(1, "MODE &quiet +a");
    server.all_lines();
    server.send(2, "WHO &quiet");
    assert!(!has_numeric(&server.lines_for(2), "352"));
}

#[test]
fn invisible_users_are_hidden_from_wildcard_who_unless_a_channel_is_shared() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.register(3, "carol");
    server.send(1, "MODE alice +i");
    server.send(1, "JOIN #room");
    server.send(3, "JOIN #room");
    server.all_lines();

    server.send(2, "WHO *");
    let stranger = server.lines_for(2);
    assert!(!mentions(&stranger, " alice "), "{stranger:?}");
    assert!(mentions(&stranger, " carol "));
    assert!(mentions(&stranger, " bob "));

    server.send(2, "WHO alice");
    assert!(!has_numeric(&server.lines_for(2), "352"));

    server.send(3, "WHO *");
    assert!(mentions(&server.lines_for(3), " alice "));

    server.send(1, "WHO *");
    assert!(mentions(&server.lines_for(1), " alice "));
}

#[test]
fn invisible_members_are_hidden_from_outsiders_asking_about_a_public_channel() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.register(3, "carol");
    server.send(1, "MODE alice +i");
    server.send(1, "JOIN #room");
    server.send(3, "JOIN #room");
    server.all_lines();

    server.send(2, "NAMES #room");
    let names = server.lines_for(2);
    assert!(!mentions(&names, "alice"), "{names:?}");
    assert!(mentions(&names, "carol"));

    server.send(2, "WHO #room");
    let who = server.lines_for(2);
    assert!(!mentions(&who, " alice "), "{who:?}");
    assert!(mentions(&who, " carol "));

    server.send(3, "NAMES #room");
    assert!(mentions(&server.lines_for(3), "alice"));
}

#[test]
fn trace_hides_invisible_strangers_from_ordinary_users_but_not_from_operators() {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.operators.push(OperatorConfig {
        name: "admin".to_owned(),
        password_hash: auth::hash_password("s3cret").unwrap(),
        host_mask: "*@203.0.113.7".to_owned(),
    });
    let mut server = TestServer::with_config(config);
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "MODE alice +i");
    server.all_lines();

    server.send(2, "TRACE");
    let ordinary = server.lines_for(2);
    assert!(!mentions(&ordinary, "alice"), "{ordinary:?}");
    assert!(mentions(&ordinary, "bob"));
    assert!(has_numeric(&ordinary, "262"));

    server.send(2, "OPER admin s3cret");
    server.all_lines();
    server.send(2, "TRACE");
    assert!(mentions(&server.lines_for(2), "alice"));
}

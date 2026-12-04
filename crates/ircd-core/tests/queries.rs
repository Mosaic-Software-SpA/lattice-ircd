//! Human-readable acceptance tests for queries and operator commands.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TestServer, has_numeric};
use ircd_core::auth::hash_password;
use ircd_core::config::{Config, OperatorConfig};
use ircd_core::state::Action;

fn oper_config(allow_die: bool) -> Config {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.server.allow_die = allow_die;
    config.operators.push(OperatorConfig {
        name: "admin".to_owned(),
        host_mask: "*@203.0.113.7".to_owned(),
        password_hash: hash_password("s3cret").unwrap(),
    });
    config
}

#[test]
fn whois_reports_channels_certificate_fingerprint_and_idle_time() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "JOIN #room");
    server.lines_for(1);

    server.send(2, "WHOIS alice");
    let lines = server.lines_for(2);
    assert!(has_numeric(&lines, "311"));
    assert!(has_numeric(&lines, "319"));
    assert!(has_numeric(&lines, "276"));
    assert!(has_numeric(&lines, "318"));
    assert!(lines.iter().any(|line| line.contains("#room")));
    assert!(lines.iter().any(|line| line.contains("sha256:01010101")));
}

#[test]
fn whowas_reads_the_nickname_history() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "NICK alice2");
    server.lines_for(1);
    server.send(1, "QUIT :gone");
    server.lines_for(1);

    server.send(2, "WHOWAS alice");
    let lines = server.lines_for(2);
    assert!(has_numeric(&lines, "314"));
    assert!(has_numeric(&lines, "369"));
}

#[test]
fn oper_requires_a_matching_host_mask_and_argon2_password() {
    let mut server = TestServer::with_config(oper_config(false));
    server.register(1, "alice");

    server.send(1, "OPER admin wrong");
    assert!(has_numeric(&server.lines_for(1), "464"));

    server.send(1, "OPER admin s3cret");
    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "381"));
    assert!(server.state.find_user("alice").unwrap().modes.oper);
}

#[test]
fn oper_refuses_a_host_outside_the_configured_mask() {
    let mut config = oper_config(false);
    config.operators[0].host_mask = "*@198.51.100.*".to_owned();
    let mut server = TestServer::with_config(config);
    server.register(1, "alice");
    server.send(1, "OPER admin s3cret");
    assert!(has_numeric(&server.lines_for(1), "491"));
}

#[test]
fn kill_removes_the_user_and_delays_the_nickname() {
    let mut server = TestServer::with_config(oper_config(false));
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "OPER admin s3cret");
    server.lines_for(1);

    server.send(1, "KILL bob :spam");
    assert!(server.state.find_user("bob").is_none());
    assert!(server.state.should_close(2));

    server.connect(3);
    server.send(3, "NICK bob");
    assert!(has_numeric(&server.lines_for(3), "437"));
}

#[test]
fn wallops_reaches_only_users_with_mode_w() {
    let mut server = TestServer::with_config(oper_config(false));
    server.register(1, "alice");
    server.register(2, "bob");
    server.register(3, "carol");
    server.send(2, "MODE bob +w");
    server.lines_for(2);
    server.send(1, "OPER admin s3cret");
    server.lines_for(1);

    server.send(1, "WALLOPS :maintenance soon");
    let lines = server.all_lines();
    assert!(
        lines
            .iter()
            .any(|(conn, line)| *conn == 2 && line.contains("WALLOPS"))
    );
    assert!(!lines.iter().any(|(conn, _)| *conn == 3));
    assert!(!lines.iter().any(|(conn, _)| *conn == 1));
}

#[test]
fn die_is_refused_unless_explicitly_enabled() {
    let mut server = TestServer::with_config(oper_config(false));
    server.register(1, "alice");
    server.send(1, "OPER admin s3cret");
    server.lines_for(1);
    server.send(1, "DIE");
    assert!(has_numeric(&server.lines_for(1), "481"));
    assert!(server.state.take_actions().is_empty());
}

#[test]
fn enabled_die_and_rehash_surface_actions_to_the_runtime() {
    let mut server = TestServer::with_config(oper_config(true));
    server.register(1, "alice");
    server.send(1, "OPER admin s3cret");
    server.lines_for(1);

    server.send(1, "REHASH");
    assert!(has_numeric(&server.lines_for(1), "382"));
    assert_eq!(server.state.take_actions(), vec![Action::Rehash]);

    server.send(1, "DIE");
    assert_eq!(server.state.take_actions(), vec![Action::Shutdown]);
}

#[test]
fn lusers_reports_client_and_channel_counts() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "JOIN #room");
    server.lines_for(1);

    server.send(1, "LUSERS");
    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "251"));
    assert!(has_numeric(&lines, "255"));
}

#[test]
fn who_on_a_channel_lists_its_members() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "JOIN #room");
    server.send(2, "JOIN #room");
    server.lines_for(1);
    server.lines_for(2);

    server.send(1, "WHO #room");
    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "352"));
    assert!(has_numeric(&lines, "315"));
    assert!(lines.iter().filter(|line| line.contains("352")).count() >= 2);
}

#[test]
fn trace_reports_local_users_and_the_server() {
    let mut server = TestServer::with_config(oper_config(false));
    server.register(1, "alice");
    server.send(1, "OPER admin s3cret");
    server.lines_for(1);
    server.send(1, "TRACE");
    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "204"));
    assert!(has_numeric(&lines, "206"));
    assert!(has_numeric(&lines, "262"));
}

#[test]
fn user_mode_query_returns_the_current_modes() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.send(1, "MODE alice");
    assert!(has_numeric(&server.lines_for(1), "221"));
}

//! Broad command-path coverage tests.
//!
//! These are still behavioural tests with readable names; each one exercises a
//! family of commands that the focused suites do not need to repeat.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TestServer, has_numeric};
use ircd_core::auth::hash_password;
use ircd_core::config::{Config, OperatorConfig};
use ircd_core::state::UnavailableKind;

fn oper_server() -> TestServer {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.server.allow_die = true;
    config.server.allow_restart = true;
    config.operators.push(OperatorConfig {
        name: "admin".to_owned(),
        host_mask: "*@203.0.113.7".to_owned(),
        password_hash: hash_password("s3cret").unwrap(),
    });
    TestServer::with_config(config)
}

fn login_oper(server: &mut TestServer, conn: u64) {
    server.send(conn, "OPER admin s3cret");
    server.lines_for(conn);
}

#[test]
fn server_query_commands_produce_numerics() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    for command in [
        "MOTD", "LUSERS", "VERSION", "STATS u", "STATS m", "STATS o", "STATS l", "LINKS", "TIME",
        "ADMIN", "INFO", "TRACE",
    ] {
        server.send(1, command);
        let lines = server.lines_for(1);
        assert!(!lines.is_empty(), "{command} produced no reply");
    }
}

#[test]
fn away_ison_and_userhost_cover_both_states() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(2, "AWAY :lunch");
    assert!(has_numeric(&server.lines_for(2), "306"));
    server.send(2, "AWAY");
    assert!(has_numeric(&server.lines_for(2), "305"));
    server.send(1, "ISON bob ghost");
    assert!(has_numeric(&server.lines_for(1), "303"));
    server.send(1, "USERHOST bob ghost");
    assert!(has_numeric(&server.lines_for(1), "302"));
}

#[test]
fn who_whois_and_whowas_cover_masks_and_unknowns() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "WHO *");
    assert!(has_numeric(&server.lines_for(1), "352"));
    server.send(1, "WHO alice o");
    assert!(has_numeric(&server.lines_for(1), "315"));
    server.send(1, "WHOIS ghost");
    assert!(has_numeric(&server.lines_for(1), "401"));
    server.send(1, "WHOIS irc.local alice");
    assert!(has_numeric(&server.lines_for(1), "311"));
    server.send(1, "WHOIS elsewhere alice");
    assert!(has_numeric(&server.lines_for(1), "402"));
    server.send(1, "WHOWAS ghost");
    assert!(has_numeric(&server.lines_for(1), "406"));
}

#[test]
fn names_and_list_cover_visibility_rules() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    for channel in ["#public", "#private", "#secret"] {
        server.send(1, &format!("JOIN {channel}"));
    }
    server.send(1, "MODE #private +p");
    server.send(1, "MODE #secret +s");
    server.lines_for(1);

    server.send(2, "LIST");
    let list = server.lines_for(2);
    assert!(has_numeric(&list, "322"));
    assert!(has_numeric(&list, "323"));
    assert!(list.iter().any(|line| line.contains("#public")));
    assert!(
        !list.iter().any(|line| line.contains("#secret")),
        "{list:?}"
    );

    server.send(2, "NAMES #public");
    assert!(has_numeric(&server.lines_for(2), "353"));
    server.send(2, "NAMES #secret");
    assert!(!has_numeric(&server.lines_for(2), "353"));
    server.send(2, "NAMES #missing");
    assert!(has_numeric(&server.lines_for(2), "366"));
    server.send(2, "NAMES");
    let names = server.lines_for(2);
    assert!(has_numeric(&names, "366"));
    assert!(
        !names.iter().any(|line| line.contains("#secret")),
        "{names:?}"
    );
}

#[test]
fn topic_can_be_queried_set_and_cleared() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.send(1, "JOIN #topic");
    server.lines_for(1);
    server.send(1, "TOPIC #topic :hello");
    server.lines_for(1);
    server.send(1, "TOPIC #topic");
    assert!(has_numeric(&server.lines_for(1), "332"));
    server.send(1, "TOPIC #topic :");
    server.lines_for(1);
    server.send(1, "TOPIC #topic");
    assert!(has_numeric(&server.lines_for(1), "331"));
}

#[test]
fn invite_and_kick_error_paths_are_covered() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "INVITE bob #nowhere");
    assert!(has_numeric(&server.lines_for(1), "341"));
    server.send(1, "INVITE ghost #nowhere");
    assert!(has_numeric(&server.lines_for(1), "401"));
    server.send(1, "KICK #nowhere bob");
    assert!(has_numeric(&server.lines_for(1), "403"));
    server.send(1, "KICK #missing bob");
    assert!(has_numeric(&server.lines_for(1), "403"));

    server.send(1, "JOIN #kick");
    server.send(2, "JOIN #kick");
    server.lines_for(1);
    server.lines_for(2);
    server.send(1, "KICK #kick ghost");
    assert!(has_numeric(&server.lines_for(1), "401"));
    server.send(1, "KICK #kick bob");
    server.lines_for(1);
    server.lines_for(2);
    server.send(1, "KICK #kick bob");
    assert!(has_numeric(&server.lines_for(1), "441"));
}

#[test]
fn user_mode_changes_and_errors_are_covered() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "MODE alice +iws");
    let echoed = server.lines_for(1);
    assert!(
        echoed.iter().any(|line| line.contains(" MODE alice ")),
        "{echoed:?}"
    );
    server.send(1, "MODE alice");
    assert!(has_numeric(&server.lines_for(1), "221"));
    server.send(1, "MODE bob +i");
    assert!(has_numeric(&server.lines_for(1), "502"));
    server.send(1, "MODE alice +z");
    assert!(has_numeric(&server.lines_for(1), "501"));
    server.send(1, "MODE alice -o");
    server.lines_for(1);
}

#[test]
fn channel_mode_rich_paths_are_covered() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "JOIN #mode");
    server.send(2, "JOIN #mode");
    server.lines_for(1);
    server.lines_for(2);

    for mode in [
        "+k hunter2",
        "+k other",
        "+l 5",
        "+l zero",
        "-l",
        "-k",
        "+b bad!*@*",
        "+e good!*@*",
        "+I ok!*@*",
        "b",
        "e",
        "I",
        "-b bad!*@*",
        "+v bob",
        "+o bob",
        "-o bob",
        "+i",
        "+m",
        "+n",
        "+t",
        "+p",
        "+s",
        "+p",
        "+a",
        "+q",
        "+r",
        "+O",
    ] {
        server.send(1, &format!("MODE #mode {mode}"));
        server.lines_for(1);
        server.lines_for(2);
    }
    server.send(1, "MODE #mode");
    let query = server.lines_for(1);
    assert!(has_numeric(&query, "324"));
    assert!(query.iter().any(|line| {
        line.contains("324")
            && line
                .split(' ')
                .any(|token| token.starts_with('+') && token.contains('s') && !token.contains('p'))
    }));

    server.send(1, "MODE #missing +m");
    assert!(has_numeric(&server.lines_for(1), "403"));
    server.send(2, "MODE #mode +m");
    assert!(has_numeric(&server.lines_for(2), "482"));
}

#[test]
fn join_errors_cover_limits_names_and_unavailable_channels() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    for index in 0..10 {
        server.send(1, &format!("JOIN #room{index}"));
        server.lines_for(1);
    }
    server.send(1, "JOIN #overflow");
    assert!(has_numeric(&server.lines_for(1), "405"));

    server.send(1, "JOIN not-a-channel");
    assert!(has_numeric(&server.lines_for(1), "403"));
    server.send(1, "JOIN !ABCDEroom");
    assert!(has_numeric(&server.lines_for(1), "476"));

    let until = server.now + 60;
    server
        .state
        .reserve_unavailable("#gone", UnavailableKind::Channel, until);
    server.send(1, "JOIN #gone");
    assert!(has_numeric(&server.lines_for(1), "437"));

    server.send(1, "PART #absent");
    assert!(has_numeric(&server.lines_for(1), "403"));
    server.send(1, "PART #room0");
    server.lines_for(1);
    server.send(2, "JOIN #room0");
    server.lines_for(2);
    server.send(1, "PART #room0");
    assert!(has_numeric(&server.lines_for(1), "442"));
}

#[test]
fn oper_mask_and_user_host_targets_are_covered() {
    let mut server = oper_server();
    server.register(1, "alice");
    server.register(2, "bob");
    login_oper(&mut server, 1);

    server.send(1, "PRIVMSG #* :hello");
    assert!(has_numeric(&server.lines_for(1), "413"));
    server.send(1, "PRIVMSG $irc.* :hello");
    assert!(has_numeric(&server.lines_for(1), "414"));
    server.send(1, "PRIVMSG $*.local :hello");
    assert!(
        server
            .lines_for(2)
            .iter()
            .any(|line| line.contains("PRIVMSG"))
    );
    server.send(1, "PRIVMSG bob@irc.local :hello");
    assert!(
        server
            .lines_for(2)
            .iter()
            .any(|line| line.contains("hello"))
    );
    server.send(1, "PRIVMSG bob@elsewhere :hello");
    assert!(has_numeric(&server.lines_for(1), "402"));
    server.send(1, "PRIVMSG alice!~alice@203.0.113.7 :hello");
    server.lines_for(1);
}

#[test]
fn oper_throttle_and_kill_errors_are_covered() {
    let mut server = oper_server();
    server.register(1, "alice");
    for _ in 0..3 {
        server.send(1, "OPER admin wrong");
        server.lines_for(1);
    }
    server.send(1, "OPER admin s3cret");
    assert!(has_numeric(&server.lines_for(1), "464"));
    server.advance(1000);
    server.send(1, "OPER admin s3cret");
    server.lines_for(1);
    server.send(1, "KILL ghost :gone");
    assert!(has_numeric(&server.lines_for(1), "401"));
}

#[test]
fn disabled_commands_and_link_stubs_are_answered() {
    let mut server = oper_server();
    server.register(1, "alice");
    login_oper(&mut server, 1);
    for (command, code) in [
        ("SUMMON bob", "445"),
        ("USERS", "446"),
        ("SERVICE x", "421"),
        ("SERVLIST", "421"),
        ("SQUERY x :y", "421"),
        ("CONNECT other.example 6697", "402"),
        ("SQUIT other.example :bye", "402"),
        ("NOTACOMMAND", "421"),
    ] {
        server.send(1, command);
        assert!(
            has_numeric(&server.lines_for(1), code),
            "{command} did not produce {code}"
        );
    }
    server.send(1, "STATS o");
    assert!(has_numeric(&server.lines_for(1), "243"));
    server.send(1, "STATS l");
    assert!(has_numeric(&server.lines_for(1), "211"));
    server.send(1, "ERROR :ignored");
    assert!(server.lines_for(1).is_empty());
}

#[test]
fn ping_pong_and_nick_change_relaying_are_covered() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "PING");
    assert!(has_numeric(&server.lines_for(1), "409"));
    server.send(1, "PING token");
    assert!(server.lines_for(1).iter().any(|line| line.contains("PONG")));
    server.send(1, "PONG token");
    server.lines_for(1);

    server.send(1, "JOIN #room");
    server.send(2, "JOIN #room");
    server.lines_for(1);
    server.lines_for(2);
    server.send(1, "NICK alice2");
    assert!(
        server
            .lines_for(2)
            .iter()
            .any(|line| line.contains("NICK alice2") && line.starts_with(":alice!"))
    );
    server.send(1, "QUIT :bye");
    assert!(server.lines_for(2).iter().any(|line| line.contains("QUIT")));
    assert!(server.state.find_user("alice2").is_none());
}

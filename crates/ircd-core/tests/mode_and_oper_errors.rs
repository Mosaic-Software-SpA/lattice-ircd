//! MODE and OPER must explain a refusal, and must not explain more than the
//! sender is entitled to know.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TestServer, has_numeric};
use ircd_core::config::{Config, OperatorConfig};

fn room() -> TestServer {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.register(3, "carol");
    server.send(1, "JOIN #room");
    server.send(2, "JOIN #room");
    server.all_lines();
    server
}

fn reply(server: &mut TestServer, id: u64, line: &str) -> Vec<String> {
    server.all_lines();
    server.send(id, line);
    server.lines_for(id)
}

#[test]
fn an_unknown_channel_mode_is_named_in_the_refusal() {
    let mut server = room();
    let lines = reply(&mut server, 1, "MODE #room +Q");
    assert!(
        lines.iter().any(|line| line.contains(" 472 alice Q ")),
        "{lines:?}"
    );
}

#[test]
fn giving_status_to_someone_outside_the_channel_is_refused_with_the_right_numeric() {
    let mut server = room();
    let lines = reply(&mut server, 1, "MODE #room +o carol");
    assert!(has_numeric(&lines, "441"), "{lines:?}");
    let lines = reply(&mut server, 1, "MODE #room +v nobody");
    assert!(has_numeric(&lines, "401"), "{lines:?}");
}

#[test]
fn a_second_key_is_refused_until_the_first_is_removed() {
    let mut server = room();
    server.send(1, "MODE #room +k first");
    let lines = reply(&mut server, 1, "MODE #room +k second");
    assert!(has_numeric(&lines, "467"), "{lines:?}");
    server.send(1, "MODE #room -k first");
    let lines = reply(&mut server, 1, "MODE #room +k second");
    assert!(
        lines.iter().any(|line| line.contains("+k second")),
        "{lines:?}"
    );
}

#[test]
fn a_full_ban_list_is_reported() {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.limits.masks_per_channel = 1;
    let mut server = TestServer::with_config(config);
    server.register(1, "alice");
    server.send(1, "JOIN #room");
    server.send(1, "MODE #room +b one!*@*");
    let lines = reply(&mut server, 1, "MODE #room +b two!*@*");
    assert!(has_numeric(&lines, "478"), "{lines:?}");
}

#[test]
fn key_and_limit_without_an_argument_need_more_parameters() {
    let mut server = room();
    for mode in ["+k", "+l", "+o"] {
        let lines = reply(&mut server, 1, &format!("MODE #room {mode}"));
        assert!(has_numeric(&lines, "461"), "{mode}: {lines:?}");
    }
}

#[test]
fn a_mode_that_changes_nothing_is_not_broadcast() {
    let mut server = room();
    server.send(1, "MODE #room +ps");
    server.send(1, "MODE #room +l 5");
    server.send(1, "MODE #room +v bob");
    for mode in ["+s", "+l 5", "+v bob", "-o bob", "-p"] {
        server.all_lines();
        server.send(1, &format!("MODE #room {mode}"));
        let lines = server.all_lines();
        assert!(lines.is_empty(), "{mode}: {lines:?}");
    }
}

#[test]
fn a_user_mode_change_echoes_only_what_changed() {
    let mut server = room();
    let lines = reply(&mut server, 1, "MODE alice +iw");
    assert!(
        lines.iter().any(|line| line.ends_with("MODE alice +iw")),
        "{lines:?}"
    );
    // One flag removed, one already set, one new.
    let lines = reply(&mut server, 1, "MODE alice -i+ws");
    assert!(
        lines.iter().any(|line| line.ends_with("MODE alice -i+s")),
        "{lines:?}"
    );
    // Nothing changes, so nothing is echoed.
    assert!(reply(&mut server, 1, "MODE alice +s").is_empty());
    // A user can never give themselves operator status.
    assert!(reply(&mut server, 1, "MODE alice +o").is_empty());
}

#[test]
fn a_hidden_channel_answers_outsiders_like_one_that_does_not_exist() {
    for hidden in ["+s", "+p"] {
        let mut server = room();
        server.send(1, &format!("MODE #room {hidden}n"));
        for command in [
            "MODE NAME",
            "MODE NAME b",
            "MODE NAME +t",
            "TOPIC NAME",
            "TOPIC NAME :x",
            "PART NAME",
            "KICK NAME bob",
            "PRIVMSG NAME :hello",
        ] {
            let real = reply(&mut server, 3, &command.replace("NAME", "#room"));
            let absent = reply(&mut server, 3, &command.replace("NAME", "#nope"));
            let absent: Vec<String> = absent
                .iter()
                .map(|line| line.replace("#nope", "#room"))
                .collect();
            assert_eq!(real, absent, "{hidden}: {command}");
        }
    }
    // A public channel still says why.
    let mut server = room();
    assert!(has_numeric(&reply(&mut server, 3, "TOPIC #room"), "442"));
}

#[test]
fn a_long_comma_list_is_cut_off_and_the_client_is_told() {
    let mut server = room();
    let many = vec!["#room"; 60].join(",");
    for command in ["NAMES", "PART"] {
        let lines = reply(&mut server, 3, &format!("{command} {many}"));
        assert!(has_numeric(&lines, "407"), "{command}: {lines:?}");
        assert!(
            lines.len() <= 45,
            "{command} produced {} lines",
            lines.len()
        );
    }
    let nicks = vec!["bob"; 60].join(",");
    let lines = reply(&mut server, 1, &format!("WHOIS {nicks}"));
    assert!(has_numeric(&lines, "407"), "{lines:?}");
    // A list within the cap is answered in full.
    let lines = reply(&mut server, 1, "NAMES #room,#other");
    assert!(!has_numeric(&lines, "407"), "{lines:?}");
}

fn with_operator() -> TestServer {
    let mut config = Config::default();
    config.operators.push(OperatorConfig {
        name: "admin".to_owned(),
        host_mask: "*@192.0.2.1".to_owned(),
        password_hash: ircd_core::auth::hash_password("oper-secret").unwrap(),
    });
    let mut server = TestServer::with_config(config);
    server.register(1, "alice");
    server.all_lines();
    server
}

#[test]
fn oper_does_not_reveal_which_operator_names_exist() {
    // Right name, wrong host, wrong password: same answer as a wrong name.
    let known = reply(&mut with_operator(), 1, "OPER admin guess");
    let unknown = reply(&mut with_operator(), 1, "OPER nosuch guess");
    assert_eq!(known, unknown);
    assert!(has_numeric(&known, "464"), "{known:?}");
    // Whoever knows the password is told the host is the problem.
    let lines = reply(&mut with_operator(), 1, "OPER admin oper-secret");
    assert!(has_numeric(&lines, "491"), "{lines:?}");
}

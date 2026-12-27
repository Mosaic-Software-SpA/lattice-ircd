//! Small protocol details where the reply or its absence would mislead a
//! client.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TestServer, has_numeric};

fn registered() -> TestServer {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.all_lines();
    server
}

#[test]
fn nick_without_a_parameter_reports_no_nickname_given() {
    let mut server = registered();
    server.send(1, "NICK");
    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "431"), "{lines:?}");
    assert!(!has_numeric(&lines, "461"), "{lines:?}");
}

#[test]
fn whois_and_whowas_without_a_parameter_report_no_nickname_given() {
    let mut server = registered();
    for command in ["WHOIS", "WHOWAS"] {
        server.send(1, command);
        let lines = server.lines_for(1);
        assert!(has_numeric(&lines, "431"), "{command}: {lines:?}");
    }
    // The ordinary forms still answer.
    server.send(1, "WHOIS bob");
    assert!(has_numeric(&server.lines_for(1), "311"));
    server.send(1, "WHOWAS nobody");
    assert!(has_numeric(&server.lines_for(1), "406"));
}

#[test]
fn away_with_an_empty_message_clears_the_away_state_and_says_so() {
    let mut server = registered();
    server.send(1, "AWAY :lunch");
    assert!(has_numeric(&server.lines_for(1), "306"));
    server.send(1, "AWAY :");
    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "305"), "{lines:?}");
    assert!(!has_numeric(&lines, "306"), "{lines:?}");
    // No away reply is generated any more.
    server.send(2, "PRIVMSG alice :hello");
    assert!(!has_numeric(&server.lines_for(2), "301"));
}

#[test]
fn pong_names_the_server_first_and_echoes_the_token_last() {
    let mut server = registered();
    server.send(1, "PING token-123");
    let lines = server.lines_for(1);
    let pong = lines.iter().find(|line| line.contains(" PONG ")).unwrap();
    let name = server.state.config.server.name.clone();
    assert!(
        pong.ends_with(&format!("PONG {name} token-123")),
        "unexpected PONG: {pong}"
    );
    server.send(1, "PING");
    assert!(has_numeric(&server.lines_for(1), "409"));
}

#[test]
fn a_nick_change_that_differs_only_in_case_is_applied_and_announced() {
    let mut server = registered();
    server.send(1, "JOIN #room");
    server.send(2, "JOIN #room");
    server.all_lines();

    server.send(1, "NICK Alice");
    let lines = server.all_lines();
    for member in [1, 2] {
        assert!(
            lines
                .iter()
                .any(|(conn, line)| *conn == member && line.ends_with("NICK Alice")),
            "member {member} saw no NICK: {lines:?}"
        );
    }
    server.send(2, "WHOIS alice");
    let whois = server.lines_for(2);
    assert!(
        whois.iter().any(|line| line.contains(" 311 bob Alice ")),
        "{whois:?}"
    );
    // The old spelling is not a past nickname.
    server.send(2, "WHOWAS alice");
    assert!(has_numeric(&server.lines_for(2), "406"));

    // Repeating the current nick exactly stays silent.
    server.send(1, "NICK Alice");
    assert!(server.all_lines().is_empty());
}

#[test]
fn removing_the_limit_does_not_swallow_the_argument_of_the_next_mode() {
    let mut server = registered();
    server.send(1, "JOIN #room");
    server.send(2, "JOIN #room");
    server.send(1, "MODE #room +l 5");
    server.all_lines();

    // `-l` takes no argument, so `bob` belongs to `+o`.
    server.send(1, "MODE #room -l+o bob");
    let lines = server.lines_for(2);
    assert!(
        lines.iter().any(|line| line.ends_with("MODE #room -l")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|line| line.ends_with("MODE #room +o bob")),
        "{lines:?}"
    );
    server.send(2, "MODE #room +t");
    assert!(!has_numeric(&server.lines_for(2), "482"));
}

#[test]
fn who_reports_the_server_name_not_the_users_host_as_the_server() {
    let mut server = registered();
    let name = server.state.config.server.name.clone();
    server.send(1, "WHO bob");
    let lines = server.lines_for(1);
    let row = lines.iter().find(|line| line.contains(" 352 ")).unwrap();
    let fields: Vec<&str> = row.split(' ').collect();
    // :server 352 me channel user host server nick flags :hops realname
    assert_eq!(fields[6], name, "{row}");
    assert_eq!(fields[7], "bob", "{row}");
}

#[test]
fn list_never_reveals_the_name_of_a_private_channel_to_an_outsider() {
    let mut server = registered();
    server.send(1, "JOIN #hideout");
    server.send(1, "MODE #hideout +p");
    server.send(1, "TOPIC #hideout :members only");
    server.all_lines();

    for query in ["LIST", "LIST #hideout"] {
        server.send(2, query);
        let lines = server.lines_for(2);
        assert!(
            !lines
                .iter()
                .any(|line| line.contains("hideout") || line.contains("members only")),
            "{query}: {lines:?}"
        );
        assert!(has_numeric(&lines, "323"));
    }
    // A member still sees it in full.
    server.send(1, "LIST");
    let lines = server.lines_for(1);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("#hideout") && line.contains("members only"))
    );
}

#[test]
fn a_quit_reason_is_marked_as_supplied_by_the_user() {
    let mut server = registered();
    server.send(1, "JOIN #room");
    server.send(2, "JOIN #room");
    server.all_lines();

    // Without the marker a user could impersonate a server-generated reason.
    server.send(1, "QUIT :Killed by admin (you are next)");
    let lines = server.lines_for(2);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("QUIT :Quit: Killed by admin (you are next)")),
        "{lines:?}"
    );

    server.register(3, "carol");
    server.send(3, "JOIN #room");
    server.all_lines();
    server.send(3, "QUIT");
    let lines = server.lines_for(2);
    assert!(
        lines.iter().any(|line| line.contains("QUIT :Client Quit")),
        "{lines:?}"
    );
}

#[test]
fn the_server_does_not_advertise_status_messages_it_does_not_implement() {
    let mut server = TestServer::new();
    server.connect(1);
    server.send(1, "NICK alice");
    server.send(1, "USER alice 0 * :Alice");
    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "005"));
    assert!(
        !lines.iter().any(|line| line.contains("STATUSMSG")),
        "{lines:?}"
    );
}

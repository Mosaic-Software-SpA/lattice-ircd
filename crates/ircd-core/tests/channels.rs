//! Human-readable acceptance tests for channels and modes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TestServer, has_numeric};

fn join(server: &mut TestServer, conn: u64, channel: &str) {
    server.send(conn, &format!("JOIN {channel}"));
    server.lines_for(conn);
}

#[test]
fn join_creates_the_channel_and_ops_the_creator() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.send(1, "JOIN #room");
    let lines = server.lines_for(1);

    let channel = server.state.find_channel("#room").unwrap();
    let user = server.state.find_user("alice").unwrap();
    assert!(channel.members.get(&user.id).unwrap().is_op);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("353") && line.contains("@alice"))
    );
    assert!(lines.iter().any(|line| line.contains("366")));
}

#[test]
fn part_relays_to_every_member_and_keeps_the_channel_alive() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    join(&mut server, 1, "#room");
    join(&mut server, 2, "#room");

    server.send(2, "PART #room :bye");
    let lines = server.all_lines();
    for member in [1, 2] {
        assert!(
            lines.iter().any(|(conn, line)| {
                *conn == member && line.contains("PART #room") && line.contains("bye")
            }),
            "member {member} did not receive the PART: {lines:?}"
        );
    }
    assert!(server.state.find_channel("#room").is_some());
}

#[test]
fn join_zero_parts_every_channel() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    join(&mut server, 1, "#a");
    join(&mut server, 1, "#b");

    server.send(1, "JOIN 0");
    server.lines_for(1);
    assert!(server.state.find_channel("#a").is_none());
    assert!(server.state.find_channel("#b").is_none());
}

#[test]
fn safe_channels_are_rejected_with_476_in_v1() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.send(1, "JOIN !ABCDEroom");
    assert!(has_numeric(&server.lines_for(1), "476"));
}

#[test]
fn a_channel_key_is_required_and_accepted() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    join(&mut server, 1, "#secret");
    server.send(1, "MODE #secret +k hunter2");
    server.lines_for(1);

    server.send(2, "JOIN #secret");
    assert!(has_numeric(&server.lines_for(2), "475"));

    server.send(2, "JOIN #secret hunter2");
    assert!(server.state.find_channel("#secret").unwrap().members.len() == 2);
}

#[test]
fn a_channel_limit_is_enforced() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.register(3, "carol");
    join(&mut server, 1, "#small");
    server.send(1, "MODE #small +l 1");
    server.lines_for(1);

    server.send(2, "JOIN #small");
    assert!(has_numeric(&server.lines_for(2), "471"));
}

#[test]
fn an_invite_bypasses_invite_only_after_an_operator_issues_it() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    join(&mut server, 1, "#invite");
    server.send(1, "MODE #invite +i");
    server.lines_for(1);

    server.send(2, "JOIN #invite");
    assert!(has_numeric(&server.lines_for(2), "473"));

    server.send(1, "INVITE bob #invite");
    server.lines_for(1);
    server.lines_for(2);

    server.send(2, "JOIN #invite");
    assert!(server.state.find_channel("#invite").unwrap().members.len() == 2);
}

#[test]
fn a_ban_blocks_join_and_an_exception_lifts_it() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    join(&mut server, 1, "#banned");
    server.send(1, "MODE #banned +b bob!*@*");
    server.lines_for(1);

    server.send(2, "JOIN #banned");
    assert!(has_numeric(&server.lines_for(2), "474"));

    server.send(1, "MODE #banned +e bob!*@*");
    server.lines_for(1);
    server.send(2, "JOIN #banned");
    assert!(server.state.find_channel("#banned").unwrap().members.len() == 2);
}

#[test]
fn listing_bans_without_an_argument_sends_the_ban_list() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    join(&mut server, 1, "#bans");
    server.send(1, "MODE #bans +b *!*@*.example");
    server.lines_for(1);

    server.send(1, "MODE #bans b");
    let lines = server.lines_for(1);
    assert!(has_numeric(&lines, "367"));
    assert!(has_numeric(&lines, "368"));
    assert!(lines.iter().any(|line| line.contains("*!*@*.example")));
}

#[test]
fn at_most_three_argument_taking_mode_changes_are_applied() {
    let mut server = TestServer::new();
    for (conn, nick) in [
        (1, "alice"),
        (2, "bob"),
        (3, "carol"),
        (4, "dave"),
        (5, "erin"),
    ] {
        server.register(conn, nick);
        join(&mut server, conn, "#many");
    }
    server.lines_for(1);
    server.send(1, "MODE #many +oooo bob carol dave erin");
    server.lines_for(1);

    let channel = server.state.find_channel("#many").unwrap();
    let bob = server.state.find_user("bob").unwrap();
    let carol = server.state.find_user("carol").unwrap();
    let dave = server.state.find_user("dave").unwrap();
    let erin = server.state.find_user("erin").unwrap();
    assert!(channel.members[&bob.id].is_op);
    assert!(channel.members[&carol.id].is_op);
    assert!(channel.members[&dave.id].is_op);
    assert!(!channel.members[&erin.id].is_op);
}

#[test]
fn topic_is_operator_only_when_mode_t_is_set() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    join(&mut server, 1, "#topic");
    join(&mut server, 2, "#topic");
    server.send(1, "MODE #topic +t");
    server.lines_for(1);

    server.send(2, "TOPIC #topic :nope");
    assert!(has_numeric(&server.lines_for(2), "482"));

    server.send(1, "TOPIC #topic :allowed");
    assert!(
        server
            .state
            .find_channel("#topic")
            .unwrap()
            .topic
            .as_deref()
            == Some("allowed")
    );
}

#[test]
fn anonymous_channels_hide_members_and_mask_message_origins() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.register(3, "carol");
    join(&mut server, 1, "&anon");
    join(&mut server, 2, "&anon");
    server.send(1, "MODE &anon +a");
    server.lines_for(1);
    server.lines_for(2);

    server.send(2, "NAMES &anon");
    let bob_names = server.lines_for(2);
    assert!(
        bob_names
            .iter()
            .any(|line| line.contains("353") && line.contains("bob"))
    );
    assert!(
        !bob_names
            .iter()
            .any(|line| line.contains("353") && line.contains("alice"))
    );

    server.send(3, "NAMES &anon");
    let carol_names = server.lines_for(3);
    assert!(!carol_names.iter().any(|line| line.contains("353")));

    server.send(1, "PRIVMSG &anon :hello");
    let lines = server.lines_for(2);
    assert!(lines.iter().any(|line| line.contains("PRIVMSG &anon")
        && line.starts_with(":anonymous!anonymous@anonymous.")));
}

#[test]
fn plus_channels_support_only_the_topic_mode() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.send(1, "JOIN +modeless");
    server.lines_for(1);

    server.send(1, "MODE +modeless +m");
    assert!(has_numeric(&server.lines_for(1), "477"));

    server.send(1, "MODE +modeless");
    let lines = server.lines_for(1);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("324") && line.contains("+t"))
    );
}

#[test]
fn kick_requires_channel_operator_and_removes_the_target() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    join(&mut server, 1, "#kick");
    join(&mut server, 2, "#kick");

    server.send(2, "KICK #kick alice :nope");
    assert!(has_numeric(&server.lines_for(2), "482"));

    server.send(1, "KICK #kick bob :bye");
    let bob = server.state.find_user("bob").unwrap();
    assert!(
        !server
            .state
            .find_channel("#kick")
            .unwrap()
            .members
            .contains_key(&bob.id)
    );
    assert!(
        server
            .lines_for(2)
            .iter()
            .any(|line| line.contains("KICK #kick bob"))
    );
}

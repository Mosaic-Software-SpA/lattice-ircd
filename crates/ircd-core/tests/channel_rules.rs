//! Channel access rules that clients must not be able to sidestep.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TestServer, has_numeric};
use ircd_core::config::Config;
use ircd_core::state::CloseReason;

const ANONYMOUS: &str = ":anonymous!anonymous@anonymous.";

fn room(server: &mut TestServer) {
    server.register(1, "alice");
    server.register(2, "bob");
    server.register(3, "carol");
    server.send(1, "JOIN #room");
    server.send(2, "JOIN #room");
    server.all_lines();
}

fn joined(lines: &[String]) -> bool {
    lines.iter().any(|line| line.contains(" JOIN "))
}

#[test]
fn an_ordinary_member_cannot_lift_a_ban_by_inviting_the_banned_user() {
    let mut server = TestServer::new();
    room(&mut server);
    server.send(1, "MODE #room +b carol!*@*");
    server.all_lines();

    server.send(2, "INVITE carol #room");
    assert!(has_numeric(&server.lines_for(2), "482"));
    server.send(3, "JOIN #room");
    let lines = server.lines_for(3);
    assert!(has_numeric(&lines, "474"), "{lines:?}");
    assert!(!joined(&lines));
}

#[test]
fn a_channel_operator_can_still_invite_a_banned_user() {
    let mut server = TestServer::new();
    room(&mut server);
    server.send(1, "MODE #room +b carol!*@*");
    server.send(1, "INVITE carol #room");
    server.all_lines();
    server.send(3, "JOIN #room");
    assert!(joined(&server.lines_for(3)));
}

#[test]
fn an_ordinary_member_can_invite_someone_who_is_not_banned() {
    let mut server = TestServer::new();
    room(&mut server);
    server.send(2, "INVITE carol #room");
    assert!(has_numeric(&server.lines_for(2), "341"));
}

#[test]
fn bans_match_nicknames_without_regard_to_case() {
    let mut server = TestServer::new();
    room(&mut server);
    server.send(1, "MODE #room +b CAROL!*@*");
    server.all_lines();
    server.send(3, "JOIN #room");
    let lines = server.lines_for(3);
    assert!(has_numeric(&lines, "474"), "{lines:?}");
}

#[test]
fn a_bare_nickname_ban_is_stored_as_a_full_mask_and_takes_effect() {
    let mut server = TestServer::new();
    room(&mut server);
    server.send(1, "MODE #room +b carol");
    let echoed = server.lines_for(1);
    assert!(
        echoed.iter().any(|line| line.contains("+b carol!*@*")),
        "{echoed:?}"
    );
    server.all_lines();
    server.send(3, "JOIN #room");
    assert!(has_numeric(&server.lines_for(3), "474"));

    // Removing it by the short form works too.
    server.send(1, "MODE #room -b carol");
    server.all_lines();
    server.send(3, "JOIN #room");
    assert!(joined(&server.lines_for(3)));
}

#[test]
fn a_user_at_host_ban_is_stored_with_a_wildcard_nickname() {
    let mut server = TestServer::new();
    room(&mut server);
    server.send(1, "MODE #room +b *@203.0.113.7");
    let echoed = server.lines_for(1);
    assert!(
        echoed
            .iter()
            .any(|line| line.contains("+b *!*@203.0.113.7")),
        "{echoed:?}"
    );
}

#[test]
fn a_ban_exception_still_admits_a_matching_user_whatever_its_case() {
    let mut server = TestServer::new();
    room(&mut server);
    server.send(1, "MODE #room +b *!*@*");
    server.send(1, "MODE #room +e CAROL!*@*");
    server.all_lines();
    server.send(3, "JOIN #room");
    assert!(joined(&server.lines_for(3)));
}

#[test]
fn a_mode_line_with_hundreds_of_flags_is_capped_and_repeats_are_not_broadcast() {
    let mut server = TestServer::new();
    room(&mut server);
    server.send(1, &format!("MODE #room +{}", "m".repeat(400)));
    let lines = server.lines_for(2);
    let modes = lines.iter().filter(|line| line.contains(" MODE ")).count();
    assert_eq!(modes, 1, "{lines:?}");

    // Setting a flag that is already set tells nobody anything.
    server.send(1, "MODE #room +m");
    assert!(server.lines_for(2).is_empty());
}

#[test]
fn a_mode_line_still_applies_several_distinct_changes() {
    let mut server = TestServer::new();
    room(&mut server);
    server.send(1, "MODE #room +mnt-n+i");
    let lines = server.lines_for(2);
    for change in ["+m", "+t", "+i"] {
        assert!(lines.iter().any(|line| line.contains(change)), "{lines:?}");
    }
}

#[test]
fn a_channel_whose_name_contains_a_wildcard_can_be_messaged_by_its_members() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "JOIN #what?");
    server.send(2, "JOIN #what?");
    server.all_lines();
    server.send(1, "PRIVMSG #what? :hello");
    let lines = server.lines_for(2);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("PRIVMSG #what? ") && line.ends_with("hello")),
        "{lines:?}"
    );
}

#[test]
fn a_host_mask_target_from_an_ordinary_user_is_still_refused() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.send(1, "PRIVMSG #*.example :hello");
    assert!(has_numeric(&server.lines_for(1), "481"));
}

#[test]
fn a_quit_is_announced_once_to_a_user_who_shares_several_channels() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    for channel in ["#a", "#b", "#c"] {
        server.send(1, &format!("JOIN {channel}"));
        server.send(2, &format!("JOIN {channel}"));
    }
    server.all_lines();
    server.send(1, "QUIT :bye");
    server.state.disconnect(1, server.now, "bye");
    let lines = server.lines_for(2);
    let quits = lines.iter().filter(|line| line.contains(" QUIT ")).count();
    assert_eq!(quits, 1, "{lines:?}");
}

#[test]
fn a_quit_is_not_sent_to_users_who_share_no_channel() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "JOIN #a");
    server.all_lines();
    server.state.disconnect(1, server.now, "bye");
    assert!(server.lines_for(2).is_empty());
}

fn lines_of(all: &[(u64, String)], conn: u64) -> Vec<String> {
    all.iter()
        .filter(|(id, _)| *id == conn)
        .map(|(_, line)| line.clone())
        .collect()
}

fn anonymous_room(server: &mut TestServer) {
    server.register(1, "alice");
    server.register(2, "bob");
    server.register(3, "carol");
    server.send(1, "JOIN &quiet");
    server.send(1, "MODE &quiet +a");
    server.send(2, "JOIN &quiet");
    server.all_lines();
}

#[test]
fn joins_parts_topics_and_kicks_on_an_anonymous_channel_do_not_name_the_actor() {
    let mut server = TestServer::new();
    anonymous_room(&mut server);

    server.send(3, "JOIN &quiet");
    let all = server.all_lines();
    let seen = lines_of(&all, 2);
    assert!(
        seen.iter()
            .any(|line| line.starts_with(ANONYMOUS) && line.contains(" JOIN ")),
        "{seen:?}"
    );
    assert!(!seen.iter().any(|line| line.contains("carol")), "{seen:?}");
    // The joining client still sees its own JOIN under its own name.
    let own = lines_of(&all, 3);
    assert!(
        own.iter()
            .any(|line| line.starts_with(":carol!") && line.contains(" JOIN ")),
        "{own:?}"
    );

    server.send(1, "TOPIC &quiet :new topic");
    let seen = server.lines_for(2);
    assert!(
        seen.iter()
            .any(|line| line.starts_with(ANONYMOUS) && line.contains(" TOPIC ")),
        "{seen:?}"
    );
    assert!(!seen.iter().any(|line| line.contains("alice")), "{seen:?}");
    server.all_lines();

    server.send(3, "PART &quiet :leaving");
    let seen = server.lines_for(2);
    assert!(
        seen.iter()
            .any(|line| line.starts_with(ANONYMOUS) && line.contains(" PART ")),
        "{seen:?}"
    );
    assert!(!seen.iter().any(|line| line.contains("carol")), "{seen:?}");
}

#[test]
fn a_quit_reaches_an_anonymous_channel_as_an_unattributed_part_with_its_display_name() {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "JOIN &Quiet");
    server.send(1, "MODE &Quiet +a");
    server.send(2, "JOIN &Quiet");
    server.all_lines();

    server.state.disconnect(2, server.now, "bye");
    let seen = server.lines_for(1);
    assert!(
        seen.iter()
            .any(|line| line.starts_with(ANONYMOUS) && line.contains(" PART &Quiet")),
        "{seen:?}"
    );
    assert!(!seen.iter().any(|line| line.contains("bob")), "{seen:?}");
}

#[test]
fn a_nickname_change_is_not_announced_to_users_who_share_only_an_anonymous_channel() {
    let mut server = TestServer::new();
    anonymous_room(&mut server);
    server.send(2, "NICK robert");
    let all = server.all_lines();
    assert!(lines_of(&all, 1).is_empty());
    // The client that changed its nickname is told.
    assert!(lines_of(&all, 2).iter().any(|line| line.contains(" NICK ")));
}

#[test]
fn a_nickname_change_is_still_announced_on_an_ordinary_shared_channel() {
    let mut server = TestServer::new();
    room(&mut server);
    server.send(2, "NICK robert");
    assert!(
        server
            .lines_for(1)
            .iter()
            .any(|line| line.contains(" NICK "))
    );
}

fn timeout_server() -> TestServer {
    let mut config = Config::default();
    config.flood.enabled = false;
    config.limits.registration_timeout_s = 60;
    TestServer::with_config(config)
}

#[test]
fn sending_lines_does_not_extend_the_registration_deadline() {
    let mut server = timeout_server();
    server.connect(1);
    for _ in 0..3 {
        server.advance(25);
        server.send(1, "PING keepalive");
        server.state.sweep_connections(server.now);
    }
    assert!(server.state.should_close(1));
    let closed = {
        server.state.disconnect(1, server.now, "timeout");
        server.state.take_closed()
    };
    assert_eq!(closed[0].reason, CloseReason::RegistrationTimeout);
}

#[test]
fn a_client_that_registers_in_time_is_not_closed_by_the_registration_deadline() {
    let mut server = timeout_server();
    server.connect(1);
    server.advance(30);
    server.send(1, "NICK alice");
    server.send(1, "USER alice 0 * :alice");
    server.advance(45);
    server.send(1, "PING keepalive");
    server.state.sweep_connections(server.now);
    assert!(!server.state.should_close(1));
}

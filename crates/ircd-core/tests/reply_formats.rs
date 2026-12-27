//! Clients read numeric replies by position, so the layout is part of the
//! protocol (RFC 2812 section 5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::TestServer;

fn room() -> TestServer {
    let mut server = TestServer::new();
    server.register(1, "alice");
    server.register(2, "bob");
    server.send(1, "JOIN #room");
    server.send(2, "JOIN #room");
    server.all_lines();
    server
}

fn reply(server: &mut TestServer, line: &str) -> Vec<String> {
    server.all_lines();
    server.send(1, line);
    server.lines_for(1)
}

#[test]
fn a_names_reply_separates_the_channel_symbol_from_the_channel_name() {
    let mut server = room();
    for (mode, symbol) in [("-s", "="), ("+p", "*"), ("+s", "@")] {
        server.send(1, &format!("MODE #room {mode}"));
        let lines = reply(&mut server, "NAMES #room");
        let start = format!(":irc.local 353 alice {symbol} #room :");
        let names = lines[0].strip_prefix(&start).expect(&lines[0]);
        // The order of the names is not part of the protocol.
        let mut names: Vec<&str> = names.split(' ').collect();
        names.sort_unstable();
        assert_eq!(names, ["@alice", "bob"]);
    }
}

#[test]
fn every_error_and_end_of_list_reply_carries_readable_text() {
    let mut server = room();
    server.register(3, "carol");
    for (line, expected) in [
        ("NICK bob", "433 alice bob :Nickname is already in use"),
        ("NICK 1bad", "432 alice 1bad :Erroneous nickname"),
        ("NICK", "431 alice :No nickname given"),
        ("JOIN bad", "403 alice bad :No such channel"),
        ("PART #none", "403 alice #none :No such channel"),
        ("PRIVMSG bob", "412 alice :No text to send"),
        ("PRIVMSG zed :hi", "401 alice zed :No such nick/channel"),
        (
            "INVITE bob #room",
            "443 alice bob #room :is already on channel",
        ),
        (
            "KICK #room carol",
            "441 alice carol #room :They aren't on that channel",
        ),
        ("OPER a b", "464 alice :Password incorrect"),
        ("OPER", "461 alice OPER :Not enough parameters"),
        (
            "USER a b c d",
            "462 alice :Unauthorized command (already registered)",
        ),
        (
            "KILL bob :x",
            "481 alice :Permission Denied- You're not an IRC operator",
        ),
        ("FOO", "421 alice FOO :Unknown command"),
        ("USERS", "446 alice :USERS has been disabled"),
        ("WHOWAS zed", "406 alice zed :There was no such nickname"),
        ("WHO bob", "315 alice bob :End of WHO list"),
        ("MODE #room b", "368 alice #room :End of channel ban list"),
        ("STATS u", "219 alice u :End of STATS report"),
        ("TOPIC #room", "331 alice #room :No topic is set"),
    ] {
        let lines = reply(&mut server, line);
        let expected = format!(":irc.local {expected}");
        assert!(
            lines.contains(&expected),
            "{line}: wanted {expected:?}, got {lines:?}"
        );
    }
}

#[test]
fn trace_lines_and_user_modes_are_labelled_as_the_protocol_requires() {
    let mut server = room();
    let lines = reply(&mut server, "TRACE");
    assert!(
        lines.contains(&":irc.local 205 alice User 1 bob".to_owned()),
        "{lines:?}"
    );
    assert!(
        lines.contains(
            &":irc.local 206 alice Serv 1 0S 2C irc.local *!*@irc.local V0210".to_owned()
        ),
        "{lines:?}"
    );
    server.send(1, "MODE alice +i");
    let lines = reply(&mut server, "MODE alice");
    assert!(lines[0].starts_with(":irc.local 221 alice +"), "{lines:?}");
}

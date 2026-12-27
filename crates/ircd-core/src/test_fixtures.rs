//! Values and hostile inputs shared by the unit tests.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::config::Config;
use crate::message::Message;
use crate::proto::ChannelKind;
use crate::state::{Channel, ChannelModes, MaskEntry, ServerState, User, UserModes};

pub(crate) const NOW: u64 = 1_700_000_000;

/// Parameters no well-behaved client sends, for every command to survive.
pub(crate) fn hostile_values() -> Vec<Vec<u8>> {
    let mut values: Vec<Vec<u8>> = [
        &b""[..],
        b" ",
        b"  leading and trailing  ",
        b":",
        b"::1",
        b",",
        b",,,,",
        b"*",
        b"?",
        b"\\",
        b"#",
        b"&",
        b"+",
        b"!",
        b"$",
        b"#*",
        b"$*",
        b"$*.x",
        b"#a.*",
        b"#bad name",
        b"#a,b",
        b"#colon:name",
        b"!SHORT",
        b"@",
        b"a@",
        b"@irc.test",
        b"%@irc.test",
        b"a!",
        b"!@",
        b"0",
        b"-1",
        b"4294967296",
        b"18446744073709551616",
        b"NaN",
        b"\xff\xfe",
        b"\xc3\x28",
        b"#\xff",
        b"\x01ACTION\x01",
        b"\x07\x08\x7f",
        "h\u{e9}llo \u{1f600}".as_bytes(),
        b"anonymous",
        b"alice",
        b"ALICE",
        b"nobody",
        b"#room",
        b"#ROOM",
        b"+o-o+o",
        b"+++---",
        b"+bbbbbbbbbbbbbbbbbbbb",
        b"+Q",
        b"+\xff",
        b"+ ",
    ]
    .iter()
    .map(|value| value.to_vec())
    .collect();
    values.push(vec![b'x'; 510]);
    values.push([b"#".to_vec(), vec![b'x'; 509]].concat());
    values.push(b"a,".repeat(255));
    values.push(vec![0xff; 510]);
    values
}

pub(crate) fn user(id: u64, nick: &str) -> User {
    User {
        id,
        nick: nick.to_owned(),
        nick_folded: crate::casemap::fold_str(nick),
        username: format!("~{nick}"),
        realname: nick.to_owned(),
        hostname: "203.0.113.7".to_owned(),
        modes: UserModes::default(),
        away: None,
        channels: BTreeSet::new(),
        conn: id,
        registered_at: NOW,
        last_message_at: NOW,
        fingerprint: None,
    }
}

pub(crate) fn channel(name: &str) -> Channel {
    Channel {
        name: name.to_owned(),
        name_folded: crate::casemap::fold_str(name),
        kind: ChannelKind::Network,
        topic: None,
        topic_setter: None,
        topic_set_at: None,
        modes: ChannelModes::default(),
        key: None,
        limit: None,
        members: HashMap::new(),
        bans: Vec::new(),
        excepts: Vec::new(),
        invite_masks: Vec::new(),
        invited: HashSet::new(),
        created_at: NOW,
    }
}

pub(crate) fn mask_entry(mask: &str) -> MaskEntry {
    MaskEntry {
        mask: mask.to_owned(),
        set_by: "alice".to_owned(),
        set_at: NOW,
    }
}

pub(crate) fn config() -> Config {
    let mut config = Config::default();
    config.server.name = "irc.test".to_owned();
    config.flood.enabled = false;
    config
}

/// A server where `alice` (1) and `bob` (2) share `#room` and alice operates
/// it; `carol` (3) is on no channel.
pub(crate) fn server() -> ServerState {
    let mut state = ServerState::new(config(), NOW, vec!["Welcome".to_owned()]).unwrap();
    for (id, nick) in [(1, "alice"), (2, "bob"), (3, "carol")] {
        state
            .connect(id, "203.0.113.7", true, Some([id as u8; 32]), NOW)
            .unwrap();
        run(&mut state, id, &format!("NICK {nick}"));
        run(&mut state, id, &format!("USER {nick} 0 * :{nick}"));
    }
    run(&mut state, 1, "JOIN #room");
    run(&mut state, 2, "JOIN #room");
    state.take_outbox();
    state
}

/// Send one line and return the lines the sender gets back.
pub(crate) fn run(state: &mut ServerState, conn: u64, line: &str) -> Vec<String> {
    state.take_outbox();
    state.handle(conn, Message::parse(line.as_bytes()).unwrap(), NOW);
    state
        .take_outbox()
        .into_iter()
        .filter(|outbound| outbound.conn == conn)
        .map(|outbound| String::from_utf8_lossy(&outbound.line).into_owned())
        .collect()
}

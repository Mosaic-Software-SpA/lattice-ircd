//! Protocol decisions as pure functions.
//!
//! Nothing here reads or changes [`crate::state::ServerState`], a clock, or
//! the network: everything a decision depends on is an argument. The command
//! handlers look the arguments up, ask a rule, and carry out the answer.

use crate::casemap;
use crate::config::{AccessConfig, OperatorConfig};
use crate::limit;
use crate::mask;
use crate::numeric::*;
use crate::proto;
use crate::state::{
    Channel, ConnectionPhase, ConnectionState, Membership, OperAttempts, User, UserModes,
};

/// Longest run of names put into one NAMES reply.
const NAMES_CHUNK_BYTES: usize = 300;

/// Split a comma-separated list, keeping at most `cap` items.
///
/// The second value is the first item that did not fit, if any.
pub(crate) fn split_bounded(list: &[u8], cap: usize) -> (Vec<&[u8]>, Option<&[u8]>) {
    let mut items = list.split(|byte| *byte == b',');
    let taken = items.by_ref().take(cap).collect();
    (taken, items.next())
}

/// Whether the address rules turn `host` away.
///
/// A deny entry wins over an allow entry, and an empty allow list admits
/// nobody. Validation refuses an empty list at load time; this keeps the check
/// fail-closed if one is ever reached.
pub(crate) fn access_denied(access: &AccessConfig, host: &str) -> bool {
    let listed = |patterns: &[String]| {
        patterns
            .iter()
            .any(|pattern| mask::matches(pattern.as_bytes(), host.as_bytes()))
    };
    listed(&access.deny) || !listed(&access.allow)
}

/// Whether a ban covers `user` and no exception does.
pub(crate) fn is_banned(channel: &Channel, user: &User) -> bool {
    let identity = user.prefix();
    matches_any(&channel.bans, &identity) && !matches_any(&channel.excepts, &identity)
}

/// Whether `user` may enter an invite-only channel by its invitation masks.
pub(crate) fn matches_invite_mask(channel: &Channel, user: &User) -> bool {
    matches_any(&channel.invite_masks, &user.prefix())
}

fn matches_any(entries: &[crate::state::MaskEntry], identity: &str) -> bool {
    entries
        .iter()
        .any(|entry| mask::matches_folded(entry.mask.as_bytes(), identity.as_bytes()))
}

/// Why `user` may not join an existing channel, as a numeric.
pub(crate) fn join_refusal(channel: &Channel, user: &User, key: Option<&[u8]>) -> Option<u16> {
    if channel
        .key
        .as_ref()
        .is_some_and(|expected| key != Some(expected.as_bytes()))
    {
        return Some(ERR_BADCHANNELKEY);
    }
    let invited = channel.invited.contains(&user.id) || matches_invite_mask(channel, user);
    if is_banned(channel, user) && !invited {
        return Some(ERR_BANNEDFROMCHAN);
    }
    if channel.modes.invite_only && !invited {
        return Some(ERR_INVITEONLYCHAN);
    }
    channel
        .limit
        .is_some_and(|limit| channel.members.len() >= limit as usize)
        .then_some(ERR_CHANNELISFULL)
}

/// Why `sender` may not speak in a channel, as a numeric.
///
/// An outsider to a hidden channel is told that it does not exist.
pub(crate) fn speech_refusal(channel: &Channel, sender: &User) -> Option<u16> {
    let membership = channel.members.get(&sender.id);
    let may_speak = membership.is_some_and(Membership::may_speak);
    let refused = (channel.modes.no_external && membership.is_none())
        || (channel.modes.moderated && !may_speak)
        || (is_banned(channel, sender) && !may_speak);
    refused.then(|| {
        if membership.is_none() && channel.modes.hides_channel() {
            ERR_NOSUCHCHANNEL
        } else {
            ERR_CANNOTSENDTOCHAN
        }
    })
}

/// Whether `target` may be shown to `requester` in a listing.
///
/// Invisible (+i) users are only shown to themselves, to operators, and to
/// users who share a channel with them.
pub(crate) fn user_visible_to(requester: &User, target: &User) -> bool {
    !target.modes.invisible
        || requester.id == target.id
        || requester.modes.is_operator()
        || target
            .channels
            .iter()
            .any(|channel| requester.channels.contains(channel))
}

/// Join names with spaces into as few lines as fit the size of one reply.
pub(crate) fn names_chunks(names: &[String]) -> Vec<String> {
    let mut chunks: Vec<String> = Vec::new();
    for name in names {
        match chunks.last_mut() {
            Some(chunk) if chunk.len() + 1 + name.len() <= NAMES_CHUNK_BYTES => {
                chunk.push(' ');
                chunk.push_str(name);
            }
            _ => chunks.push(name.clone()),
        }
    }
    chunks
}

/// The result of a user MODE request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UserModeChange {
    /// The modes afterwards.
    pub(crate) modes: UserModes,
    /// What really changed, as `-i+s`; empty when nothing did.
    pub(crate) echoed: String,
    /// Whether an unknown flag was present.
    pub(crate) unknown: bool,
}

/// Apply a user MODE string such as `+i-w`.
///
/// Operator status is granted by OPER alone, so MODE can only drop it. Flags
/// the server controls (`a`, `r`, `Z`) are ignored without complaint.
pub(crate) fn change_user_modes(current: UserModes, request: &[u8]) -> UserModeChange {
    let mut modes = current;
    let mut adding = true;
    let mut unknown = false;
    let mut echoed = String::new();
    let mut echoed_sign = None;
    for byte in request {
        let flag = match byte {
            b'+' => {
                adding = true;
                continue;
            }
            b'-' => {
                adding = false;
                continue;
            }
            byte => char::from(*byte),
        };
        let stored = match flag {
            'i' => &mut modes.invisible,
            'w' => &mut modes.wallops,
            's' => &mut modes.server_notices,
            'o' if !adding => &mut modes.oper,
            'O' if !adding => &mut modes.local_oper,
            'o' | 'O' | 'r' | 'a' | 'Z' => continue,
            _ => {
                unknown = true;
                continue;
            }
        };
        if std::mem::replace(stored, adding) != adding {
            if echoed_sign != Some(adding) {
                echoed.push(if adding { '+' } else { '-' });
                echoed_sign = Some(adding);
            }
            echoed.push(flag);
        }
    }
    UserModeChange {
        modes,
        echoed,
        unknown,
    }
}

/// How many WHOWAS entries were asked for.
///
/// RFC 2812: a count that is not positive means all of them; so does one that
/// is not a number.
pub(crate) fn whowas_count(argument: Option<&[u8]>) -> usize {
    argument
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .and_then(|text| text.parse().ok())
        .filter(|count| *count > 0)
        .unwrap_or(usize::MAX)
}

/// The outcome of an OPER attempt: `None` grants it.
///
/// The host is mentioned only to someone who knows the password, so the reply
/// does not tell a guesser which operator names exist.
pub(crate) fn oper_refusal(
    operator: Option<&OperatorConfig>,
    password_matches: bool,
    identity: &str,
) -> Option<u16> {
    match operator {
        Some(operator) if password_matches => {
            (!mask::matches(operator.host_mask.as_bytes(), identity.as_bytes()))
                .then_some(ERR_NOOPERHOST)
        }
        _ => Some(ERR_PASSWDMISMATCH),
    }
}

/// The lockout record after one more failed OPER attempt.
///
/// From the third failure on, further attempts are blocked for 30 seconds per
/// failure, up to five minutes.
pub(crate) fn after_oper_failure(attempts: OperAttempts, now: u64) -> OperAttempts {
    let failures = attempts.failures.saturating_add(1);
    let blocked_until = if failures >= 3 {
        now.saturating_add(30 * u64::from(failures).min(10))
    } else {
        attempts.blocked_until
    };
    OperAttempts {
        failures,
        last_failure: now,
        blocked_until,
    }
}

/// Whether an OPER failure record still matters.
pub(crate) fn keep_oper_attempts(attempts: &OperAttempts, now: u64) -> bool {
    attempts.blocked_until > now
        || now.saturating_sub(attempts.last_failure) < limit::OPER_FAILURE_RETENTION_S
}

/// What USER asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UserRequest {
    pub(crate) username: String,
    pub(crate) realname: String,
    pub(crate) invisible: bool,
    pub(crate) wallops: bool,
}

/// Read the USER parameters, or `None` when the username or the real name is
/// unusable. A mode that is not a number requests nothing.
pub(crate) fn parse_user_request(
    username: &[u8],
    mode: Option<&[u8]>,
    realname: &[u8],
) -> Option<UserRequest> {
    proto::validate_username(username).ok()?;
    if realname.len() > limit::MAX_REALNAME_LENGTH {
        return None;
    }
    let mode_bits: u32 = mode
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .and_then(|text| text.parse().ok())
        .unwrap_or(0);
    Some(UserRequest {
        username: String::from_utf8_lossy(username).into_owned(),
        realname: String::from_utf8_lossy(realname).into_owned(),
        invisible: mode_bits & 8 != 0,
        wallops: mode_bits & 4 != 0,
    })
}

/// Flood tokens one command costs. Listings cost more because they generate
/// more traffic.
pub(crate) fn flood_cost(command: &str) -> f64 {
    match command {
        "WHO" | "LIST" | "NAMES" => 2.0,
        _ => 1.0,
    }
}

/// Whether a message target is a `$server` or `#host` mask rather than a name.
pub(crate) fn is_broadcast_mask(target: &[u8]) -> bool {
    matches!(target.first(), Some(b'$' | b'#'))
        && target.iter().any(|byte| matches!(byte, b'*' | b'?'))
}

/// Why a broadcast mask is unusable: it needs a dot, and no wildcard after the
/// last one (RFC 2812 section 3.3.1).
pub(crate) fn broadcast_mask_refusal(target: &[u8]) -> Option<u16> {
    let Some(last_dot) = target.iter().rposition(|byte| *byte == b'.') else {
        return Some(ERR_NOTOPLEVEL);
    };
    target
        .iter()
        .skip(last_dot + 1)
        .any(|byte| matches!(byte, b'*' | b'?'))
        .then_some(ERR_WILDTOPLEVEL)
}

/// Split a `nick%host@server` target into its nickname and its server.
pub(crate) fn split_server_target(target: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = target.iter().rposition(|byte| *byte == b'@')?;
    let (user, server) = (target.get(..at)?, target.get(at + 1..)?);
    let nick = user.split(|byte| *byte == b'%').next().unwrap_or(user);
    Some((nick, server))
}

/// Whether a client-supplied message prefix names somebody else.
pub(crate) fn prefix_mismatch(prefix: Option<&[u8]>, own_nick: Option<&str>) -> bool {
    prefix.is_some_and(|prefix| own_nick.is_none_or(|nick| !casemap::eq(prefix, nick.as_bytes())))
}

/// What the periodic sweep owes a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Overdue {
    /// It never completed registration.
    Registration,
    /// It did not answer a PING.
    Pong,
    /// It has been quiet long enough to be asked whether it is alive.
    Ping,
}

/// What, if anything, is overdue on `connection` at `now`.
pub(crate) fn overdue(
    connection: &ConnectionState,
    limits: &crate::config::Limits,
    now: u64,
) -> Option<Overdue> {
    if connection.close_requested {
        return None;
    }
    match connection.phase {
        ConnectionPhase::Unregistered => (now.saturating_sub(connection.connected_at)
            >= limits.registration_timeout_s)
            .then_some(Overdue::Registration),
        ConnectionPhase::Registered => match connection.ping_sent_at {
            Some(sent_at) => {
                (now.saturating_sub(sent_at) >= limits.ping_timeout_s).then_some(Overdue::Pong)
            }
            None => (now.saturating_sub(connection.last_activity) >= limits.ping_interval_s)
                .then_some(Overdue::Ping),
        },
        ConnectionPhase::Closing => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Limits;
    use crate::test_fixtures::{NOW, channel, hostile_values, mask_entry, server, user};

    #[test]
    fn a_list_is_cut_at_its_cap_and_the_first_dropped_item_is_named() {
        assert_eq!(
            split_bounded(b"a,b,c", 2),
            (vec![&b"a"[..], b"b"], Some(&b"c"[..]))
        );
        assert_eq!(split_bounded(b"a,b", 2), (vec![&b"a"[..], b"b"], None));
        assert_eq!(split_bounded(b"", 2), (vec![&b""[..]], None));
        assert_eq!(split_bounded(b",", 5), (vec![&b""[..], b""], None));
        assert_eq!(split_bounded(b"a", 0), (vec![], Some(&b"a"[..])));
        assert_eq!(split_bounded(&b",".repeat(510), 20).0.len(), 20);
    }

    #[test]
    fn an_address_is_admitted_only_when_allowed_and_not_denied() {
        let denied = |allow: &[&str], deny: &[&str], host: &str| {
            let own = |list: &[&str]| list.iter().map(|item| (*item).to_owned()).collect();
            let access = AccessConfig {
                allow: own(allow),
                deny: own(deny),
                max_connections_per_ip: 1,
            };
            access_denied(&access, host)
        };
        assert!(!denied(&["*"], &[], "192.0.2.1"));
        assert!(denied(&[], &[], "192.0.2.1"), "an empty list admits nobody");
        assert!(denied(&[""], &[], "192.0.2.1"));
        assert!(denied(&["198.51.*"], &[], "192.0.2.1"));
        assert!(denied(&["*"], &["192.0.2.*"], "192.0.2.1"), "deny wins");
        assert!(denied(&["*"], &["*"], ""));
        assert!(
            !denied(&["*"], &["", "192.0.2"], "192.0.2.1"),
            "no partial match"
        );
    }

    #[test]
    fn joining_is_refused_for_each_reason_with_its_own_numeric() {
        let bob = user(2, "bob");
        let mut room = channel("#room");
        assert_eq!(join_refusal(&room, &bob, None), None);
        assert_eq!(join_refusal(&room, &bob, Some(b"unneeded")), None);

        room.key = Some("sesame".to_owned());
        for key in [
            None,
            Some(&b""[..]),
            Some(b"Sesame"),
            Some(b"sesame "),
            Some(b"\xff"),
        ] {
            assert_eq!(
                join_refusal(&room, &bob, key),
                Some(ERR_BADCHANNELKEY),
                "{key:?}"
            );
        }
        assert_eq!(join_refusal(&room, &bob, Some(b"sesame")), None);
        room.key = None;

        room.bans.push(mask_entry("BOB!*@*"));
        assert_eq!(join_refusal(&room, &bob, None), Some(ERR_BANNEDFROMCHAN));
        room.excepts.push(mask_entry("*!~bob@*"));
        assert_eq!(join_refusal(&room, &bob, None), None);

        room.modes.invite_only = true;
        assert_eq!(join_refusal(&room, &bob, None), Some(ERR_INVITEONLYCHAN));
        room.invite_masks.push(mask_entry("someone!*@*"));
        assert_eq!(join_refusal(&room, &bob, None), Some(ERR_INVITEONLYCHAN));
        room.invited.insert(3);
        assert_eq!(join_refusal(&room, &bob, None), Some(ERR_INVITEONLYCHAN));
        room.invited.insert(2);
        assert_eq!(join_refusal(&room, &bob, None), None);

        room.limit = Some(1);
        room.members.insert(9, Membership::default());
        assert_eq!(join_refusal(&room, &bob, None), Some(ERR_CHANNELISFULL));
        room.limit = Some(2);
        assert_eq!(join_refusal(&room, &bob, None), None);
    }

    #[test]
    fn an_empty_or_malformed_mask_entry_covers_nobody() {
        let bob = user(2, "bob");
        let mut room = channel("#room");
        for mask in ["", "!", "@", "!@", "bob", "bob!~bob", "\u{fffd}"] {
            room.bans = vec![mask_entry(mask)];
            room.invite_masks = vec![mask_entry(mask)];
            assert!(!is_banned(&room, &bob), "{mask:?}");
            assert!(!matches_invite_mask(&room, &bob), "{mask:?}");
        }
    }

    #[test]
    fn speaking_is_refused_without_the_right_membership() {
        let bob = user(2, "bob");
        let mut room = channel("#room");
        assert_eq!(speech_refusal(&room, &bob), None);
        room.modes.no_external = true;
        assert_eq!(speech_refusal(&room, &bob), Some(ERR_CANNOTSENDTOCHAN));
        room.modes.secret = true;
        assert_eq!(speech_refusal(&room, &bob), Some(ERR_NOSUCHCHANNEL));

        room.members.insert(2, Membership::default());
        assert_eq!(speech_refusal(&room, &bob), None);
        room.modes.moderated = true;
        assert_eq!(speech_refusal(&room, &bob), Some(ERR_CANNOTSENDTOCHAN));
        room.modes.moderated = false;
        room.bans.push(mask_entry("bob!*@*"));
        assert_eq!(speech_refusal(&room, &bob), Some(ERR_CANNOTSENDTOCHAN));
        let voiced = Membership {
            has_voice: true,
            ..Membership::default()
        };
        room.members.insert(2, voiced);
        assert_eq!(speech_refusal(&room, &bob), None);
    }

    #[test]
    fn an_invisible_user_is_hidden_from_strangers_only() {
        let (mut alice, mut bob) = (user(1, "alice"), user(2, "bob"));
        assert!(user_visible_to(&alice, &bob));
        bob.modes.invisible = true;
        assert!(!user_visible_to(&alice, &bob));
        assert!(user_visible_to(&bob, &bob));
        alice.channels.insert("#one".to_owned());
        bob.channels.insert("#two".to_owned());
        assert!(!user_visible_to(&alice, &bob));
        bob.channels.insert("#one".to_owned());
        assert!(user_visible_to(&alice, &bob));
        bob.channels.clear();
        alice.modes.local_oper = true;
        assert!(user_visible_to(&alice, &bob));
    }

    #[test]
    fn names_are_never_lost_or_split_however_long_the_list_is() {
        assert!(names_chunks(&[]).is_empty());
        let huge = "x".repeat(NAMES_CHUNK_BYTES + 1);
        assert_eq!(
            names_chunks(&[huge.clone(), "b".to_owned()]),
            [huge, "b".to_owned()]
        );
        let names: Vec<String> = (0..500).map(|index| format!("nick{index}")).collect();
        let chunks = names_chunks(&names);
        assert!(chunks.iter().all(|chunk| chunk.len() <= NAMES_CHUNK_BYTES));
        assert_eq!(chunks.join(" "), names.join(" "));
    }

    #[test]
    fn a_user_mode_request_cannot_grant_what_the_server_controls() {
        let plain = UserModes::default();
        for request in [
            &b""[..],
            b"+",
            b"-",
            b"+-+-",
            b"+o",
            b"+O",
            b"+oO",
            b"+a",
            b"+r",
            b"+Z",
        ] {
            let change = change_user_modes(plain, request);
            assert_eq!(change.modes, plain, "{request:?}");
            assert!(change.echoed.is_empty() && !change.unknown, "{request:?}");
        }
        for request in [&b"x"[..], b"+X", b"+ ", b"+\xff", b"+0", b"-,"] {
            let change = change_user_modes(plain, request);
            assert!(change.unknown && change.modes == plain, "{request:?}");
        }
    }

    #[test]
    fn a_user_mode_request_echoes_only_real_changes() {
        let change = change_user_modes(UserModes::default(), b"iw-w+ss-xZ");
        assert_eq!(change.echoed, "+iw-w+s");
        assert!(change.unknown && change.modes.invisible && !change.modes.wallops);
        let oper = UserModes {
            oper: true,
            tls: true,
            ..UserModes::default()
        };
        let change = change_user_modes(oper, b"-oZ");
        assert_eq!(change.echoed, "-o");
        assert!(!change.modes.oper && change.modes.tls);
    }

    #[test]
    fn a_whowas_count_that_is_not_a_positive_number_means_everything() {
        assert_eq!(whowas_count(Some(b"2")), 2);
        for bad in [
            None,
            Some(&b""[..]),
            Some(b"0"),
            Some(b"-1"),
            Some(b"two"),
            Some(b"2 "),
            Some(b"\xff"),
            Some(b"99999999999999999999999"),
        ] {
            assert_eq!(whowas_count(bad), usize::MAX, "{bad:?}");
        }
    }

    #[test]
    fn operator_status_needs_the_name_the_password_and_the_host() {
        let operator = OperatorConfig {
            name: "root".to_owned(),
            host_mask: "*!*@198.51.100.*".to_owned(),
            password_hash: String::new(),
        };
        let (here, elsewhere) = ("a!~a@198.51.100.7", "a!~a@192.0.2.1");
        assert_eq!(oper_refusal(Some(&operator), true, here), None);
        assert_eq!(
            oper_refusal(Some(&operator), true, elsewhere),
            Some(ERR_NOOPERHOST)
        );
        for (operator, matched, identity) in [
            (Some(&operator), false, here),
            (Some(&operator), false, elsewhere),
            (None, true, here),
            (None, false, here),
        ] {
            assert_eq!(
                oper_refusal(operator, matched, identity),
                Some(ERR_PASSWDMISMATCH)
            );
        }
    }

    #[test]
    fn repeated_operator_failures_lock_out_for_longer_up_to_a_ceiling() {
        let mut attempts = OperAttempts::default();
        let mut delays = Vec::new();
        for _ in 0..12 {
            attempts = after_oper_failure(attempts, 1_000);
            delays.push(attempts.blocked_until.saturating_sub(1_000));
        }
        assert_eq!(
            delays,
            [0, 0, 90, 120, 150, 180, 210, 240, 270, 300, 300, 300]
        );

        let worst = OperAttempts {
            failures: u32::MAX,
            last_failure: 0,
            blocked_until: 0,
        };
        assert_eq!(after_oper_failure(worst, u64::MAX).blocked_until, u64::MAX);
        assert_eq!(after_oper_failure(worst, u64::MAX).failures, u32::MAX);
    }

    #[test]
    fn a_failure_record_is_dropped_only_once_it_no_longer_matters() {
        let record = |last_failure, blocked_until| OperAttempts {
            failures: 1,
            last_failure,
            blocked_until,
        };
        let retention = limit::OPER_FAILURE_RETENTION_S;
        assert!(keep_oper_attempts(&record(0, 0), retention - 1));
        assert!(!keep_oper_attempts(&record(0, 0), retention));
        assert!(keep_oper_attempts(&record(0, retention + 1), retention));
        assert!(
            keep_oper_attempts(&record(u64::MAX, 0), 0),
            "clock went back"
        );
    }

    #[test]
    fn a_user_request_with_an_unusable_name_is_refused() {
        for username in [&b""[..], b"a b", b"a@b", b"a\0b", b"a\nb", &[b'u'; 65]] {
            assert_eq!(
                parse_user_request(username, None, b"x"),
                None,
                "{username:?}"
            );
        }
        assert!(parse_user_request(b"u", None, &[b'r'; 128]).is_some());
        assert_eq!(parse_user_request(b"u", None, &[b'r'; 129]), None);
        let lossy = parse_user_request(b"\xff", None, b"\xfe").unwrap();
        assert_eq!(
            (lossy.username.as_str(), lossy.realname.as_str()),
            ("\u{fffd}", "\u{fffd}")
        );
    }

    #[test]
    fn a_user_mode_parameter_that_is_not_a_number_requests_nothing() {
        let modes = |mode| {
            let request = parse_user_request(b"u", mode, b"").unwrap();
            (request.invisible, request.wallops)
        };
        assert_eq!(modes(Some(b"8")), (true, false));
        assert_eq!(modes(Some(b"4")), (false, true));
        assert_eq!(modes(Some(b"4294967295")), (true, true));
        for bad in [
            None,
            Some(&b""[..]),
            Some(b"*"),
            Some(b"-8"),
            Some(b"4294967296"),
            Some(b"8 "),
            Some(b"\xff"),
        ] {
            assert_eq!(modes(bad), (false, false), "{bad:?}");
        }
    }

    #[test]
    fn broadcast_masks_without_a_literal_top_level_are_refused() {
        for name in [
            &b""[..],
            b"$",
            b"#room",
            b"alice",
            b"*",
            b"&*",
            b"$irc.test",
        ] {
            assert!(!is_broadcast_mask(name), "{name:?}");
        }
        assert!(is_broadcast_mask(b"$*") && is_broadcast_mask(b"#a?"));
        assert_eq!(broadcast_mask_refusal(b"$*.test"), None);
        for (mask, code) in [
            (&b""[..], ERR_NOTOPLEVEL),
            (b"$*", ERR_NOTOPLEVEL),
            (b"#*?", ERR_NOTOPLEVEL),
            (b"$irc.*", ERR_WILDTOPLEVEL),
            (b"#*.te?t", ERR_WILDTOPLEVEL),
            (b"#a.b.*", ERR_WILDTOPLEVEL),
        ] {
            assert_eq!(broadcast_mask_refusal(mask), Some(code), "{mask:?}");
        }
    }

    #[test]
    fn a_server_target_with_missing_parts_yields_empty_parts_not_a_panic() {
        for (target, expected) in [
            (&b""[..], None),
            (b"alice", None),
            (b"@", Some((&b""[..], &b""[..]))),
            (b"a@", Some((b"a", b""))),
            (b"@s", Some((b"", b"s"))),
            (b"%h@s", Some((b"", b"s"))),
            (b"a%h%i@s", Some((b"a", b"s"))),
            (b"a@b@s", Some((b"a@b", b"s"))),
        ] {
            assert_eq!(split_server_target(target), expected, "{target:?}");
        }
    }

    #[test]
    fn a_prefix_that_is_not_the_senders_own_nickname_is_a_mismatch() {
        assert!(!prefix_mismatch(None, None) && !prefix_mismatch(None, Some("alice")));
        assert!(!prefix_mismatch(Some(b"ALICE"), Some("alice")));
        for forged in [&b""[..], b"bob", b"alice!~a@h", b"alice ", b"\xff"] {
            assert!(prefix_mismatch(Some(forged), Some("alice")), "{forged:?}");
        }
        assert!(prefix_mismatch(Some(b"alice"), None), "no nickname yet");
    }

    #[test]
    fn listings_cost_more_and_unknown_commands_are_not_free() {
        for command in ["WHO", "LIST", "NAMES"] {
            assert!(flood_cost(command) > flood_cost("PRIVMSG"));
        }
        for command in ["", "who", "NOSUCH"] {
            assert!(flood_cost(command) >= 1.0);
        }
    }

    #[test]
    fn timers_fire_at_their_limit_and_survive_a_clock_that_goes_back() {
        let limits = Limits::default();
        let mut state = server();
        state.connect(9, "192.0.2.9", true, None, NOW).unwrap();
        let waiting = state.connection(9).unwrap();
        let deadline = NOW + limits.registration_timeout_s;
        assert_eq!(overdue(waiting, &limits, deadline - 1), None);
        assert_eq!(
            overdue(waiting, &limits, deadline),
            Some(Overdue::Registration)
        );
        assert_eq!(overdue(waiting, &limits, 0), None);

        let quiet = state.connections.get_mut(&1).unwrap();
        assert_eq!(
            overdue(quiet, &limits, NOW + limits.ping_interval_s - 1),
            None
        );
        assert_eq!(
            overdue(quiet, &limits, NOW + limits.ping_interval_s),
            Some(Overdue::Ping)
        );
        assert_eq!(overdue(quiet, &limits, 0), None);
        quiet.ping_sent_at = Some(NOW);
        assert_eq!(
            overdue(quiet, &limits, NOW + limits.ping_timeout_s - 1),
            None
        );
        assert_eq!(
            overdue(quiet, &limits, NOW + limits.ping_timeout_s),
            Some(Overdue::Pong)
        );
        quiet.close_requested = true;
        assert_eq!(overdue(quiet, &limits, u64::MAX), None);
    }

    #[test]
    fn no_rule_panics_on_any_hostile_value() {
        let modes = UserModes::default();
        for value in hostile_values() {
            let _ = split_bounded(&value, 3);
            let _ = change_user_modes(modes, &value);
            let _ = whowas_count(Some(&value));
            let _ = parse_user_request(&value, Some(&value), &value);
            let _ = is_broadcast_mask(&value);
            let _ = broadcast_mask_refusal(&value);
            let _ = split_server_target(&value);
            let _ = prefix_mismatch(Some(&value), Some("alice"));
            let _ = join_refusal(&channel("#room"), &user(1, "alice"), Some(&value));
        }
    }
}

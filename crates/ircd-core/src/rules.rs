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

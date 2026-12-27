//! Channel, mode, query, and operator command handlers.

use std::collections::HashSet;
use std::str;

use crate::casemap;
use crate::limit;
use crate::mask;
use crate::message::{Command, Message};
use crate::numeric::*;
use crate::proto;
use crate::rules;
use crate::state::{
    Action, Channel, ChannelModes, CloseReason, MaskEntry, Membership, ServerState,
    UnavailableKind, User,
};

/// What became of one requested channel mode change.
enum ModeOutcome {
    /// The state changed; tell the channel.
    Applied,
    /// The channel is already in that state.
    Unchanged,
    /// Refused, with the numeric and parameters that explain why.
    Refused(u16, Vec<Vec<u8>>),
}

impl ModeOutcome {
    fn from_change(changed: bool) -> Self {
        if changed {
            Self::Applied
        } else {
            Self::Unchanged
        }
    }

    fn missing_argument() -> Self {
        Self::Refused(ERR_NEEDMOREPARAMS, vec![b"MODE".to_vec()])
    }
}

struct ModeChange {
    adding: bool,
    flag: char,
    argument: Option<String>,
}

impl ServerState {
    /// Split a comma-separated list, bounded by [`limit::MAX_LIST_ITEMS`] or
    /// the channel limit if that is higher, so one line cannot demand an
    /// unbounded amount of work. The client is told when the rest is dropped.
    fn bounded_list<'a>(&mut self, conn: u64, list: &'a [u8]) -> Vec<&'a [u8]> {
        let cap = limit::MAX_LIST_ITEMS.max(self.config.limits.channels_per_user);
        let (taken, dropped) = rules::split_bounded(list, cap);
        if let Some(first_dropped) = dropped {
            self.numeric(
                conn,
                ERR_TOOMANYTARGETS,
                vec![
                    first_dropped.to_vec(),
                    b"Too many targets; the rest of the list was ignored".to_vec(),
                ],
            );
        }
        taken
    }

    pub(crate) fn handle_join(&mut self, conn: u64, message: &Message, now: u64) {
        let Some(channel_list) = message.param(0) else {
            return;
        };
        if channel_list == b"0" {
            self.part_all(conn, now);
            return;
        }
        let keys: Vec<&[u8]> = message
            .param(1)
            .map(|value| value.split(|byte| *byte == b',').collect())
            .unwrap_or_default();
        for (index, channel_bytes) in self
            .bounded_list(conn, channel_list)
            .into_iter()
            .enumerate()
        {
            self.join_one(conn, channel_bytes, keys.get(index).copied(), now);
        }
    }

    fn part_all(&mut self, conn: u64, now: u64) {
        let Some(user) = self.user_for_conn(conn) else {
            return;
        };
        let channels: Vec<String> = user.channels.iter().cloned().collect();
        for channel in channels {
            self.part_one(conn, channel.as_bytes(), b"Leaving", now);
        }
    }

    fn join_one(&mut self, conn: u64, channel_bytes: &[u8], key_bytes: Option<&[u8]>, now: u64) {
        let display = String::from_utf8_lossy(channel_bytes).into_owned();
        let kind = match proto::validate_channel(channel_bytes, limit::MAX_CHANNEL_NAME) {
            Ok(kind) => kind,
            Err(_) => {
                self.numeric(conn, ERR_NOSUCHCHANNEL, vec![channel_bytes.to_vec()]);
                return;
            }
        };
        if kind == crate::proto::ChannelKind::Safe {
            self.numeric(conn, ERR_BADCHANMASK, vec![channel_bytes.to_vec()]);
            return;
        }
        if self.is_unavailable(&display, UnavailableKind::Channel, now) {
            self.numeric(conn, ERR_UNAVAILRESOURCE, vec![channel_bytes.to_vec()]);
            return;
        }
        let Some(user_id) = self.connections.get(&conn).and_then(|state| state.user_id) else {
            return;
        };
        let Some(user) = self.users.get(&user_id).cloned() else {
            return;
        };
        let folded = casemap::fold_str(&display);
        if user.channels.contains(&folded) {
            return;
        }
        if user.channels.len() >= self.config.limits.channels_per_user {
            self.numeric(conn, ERR_TOOMANYCHANNELS, vec![channel_bytes.to_vec()]);
            return;
        }
        let mut created = false;
        if let Some(channel) = self.channels.get(&folded) {
            if let Some(code) = rules::join_refusal(channel, &user, key_bytes) {
                self.numeric(conn, code, vec![channel_bytes.to_vec()]);
                return;
            }
        } else {
            let modes = if kind == crate::proto::ChannelKind::Modeless {
                ChannelModes {
                    topic_protected: true,
                    ..ChannelModes::default()
                }
            } else {
                ChannelModes::default()
            };
            self.channels.insert(
                folded.clone(),
                Channel {
                    name: display.clone(),
                    name_folded: folded.clone(),
                    kind,
                    topic: None,
                    topic_setter: None,
                    topic_set_at: None,
                    modes,
                    key: None,
                    limit: None,
                    members: std::collections::HashMap::new(),
                    bans: Vec::new(),
                    excepts: Vec::new(),
                    invite_masks: Vec::new(),
                    invited: HashSet::new(),
                    created_at: now,
                },
            );
            created = true;
        }

        let membership = if created && kind != crate::proto::ChannelKind::Modeless {
            Membership {
                is_op: true,
                ..Membership::default()
            }
        } else {
            Membership::default()
        };
        if let Some(channel) = self.channels.get_mut(&folded) {
            channel.members.insert(user_id, membership);
            channel.invited.remove(&user_id);
        }
        if let Some(user) = self.users.get_mut(&user_id) {
            user.channels.insert(folded.clone());
        }

        self.send_channel_event(&folded, &user, "JOIN", vec![display.clone().into_bytes()]);

        if let Some(channel) = self.channels.get(&folded) {
            match &channel.topic {
                Some(topic) => self.numeric(
                    conn,
                    RPL_TOPIC,
                    vec![
                        channel.name.clone().into_bytes(),
                        topic.clone().into_bytes(),
                    ],
                ),
                None => self.numeric(conn, RPL_NOTOPIC, vec![channel.name.clone().into_bytes()]),
            }
        }
        self.send_names(conn, &folded);
    }

    pub(crate) fn handle_part(&mut self, conn: u64, message: &Message, now: u64) {
        let Some(channels) = message.param(0) else {
            return;
        };
        let reason = message
            .param(1)
            .map(|value| String::from_utf8_lossy(value).into_owned())
            .or_else(|| self.user_for_conn(conn).map(|user| user.nick.clone()))
            .unwrap_or_else(|| "Leaving".to_owned());
        for channel in self.bounded_list(conn, channels) {
            self.part_one(conn, channel, reason.as_bytes(), now);
        }
    }

    fn part_one(&mut self, conn: u64, channel_bytes: &[u8], reason: &[u8], _now: u64) {
        let display = String::from_utf8_lossy(channel_bytes).into_owned();
        let folded = casemap::fold_str(&display);
        let Some(channel) = self.channels.get(&folded) else {
            self.numeric(conn, ERR_NOSUCHCHANNEL, vec![channel_bytes.to_vec()]);
            return;
        };
        let Some(user_id) = self.connections.get(&conn).and_then(|state| state.user_id) else {
            return;
        };
        if !channel.members.contains_key(&user_id) {
            let code = channel.modes.outsider_refusal();
            self.numeric(conn, code, vec![channel_bytes.to_vec()]);
            return;
        }
        let Some(user) = self.users.get(&user_id).cloned() else {
            return;
        };
        // The default part message is the nickname, which an anonymous
        // channel must not reveal.
        let reason = if channel.modes.anonymous && reason == user.nick.as_bytes() {
            &[][..]
        } else {
            reason
        };
        let params = vec![channel.name.clone().into_bytes(), reason.to_vec()];
        self.send_channel_event(&folded, &user, "PART", params);
        if let Some(channel) = self.channels.get_mut(&folded) {
            channel.members.remove(&user_id);
            channel.invited.remove(&user_id);
        }
        if let Some(user) = self.users.get_mut(&user_id) {
            user.channels.remove(&folded);
        }
        let empty = self
            .channels
            .get(&folded)
            .is_some_and(|channel| channel.members.is_empty());
        if empty {
            self.channels.remove(&folded);
        }
    }

    pub(crate) fn handle_topic(&mut self, conn: u64, message: &Message, now: u64) {
        let Some(channel_bytes) = message.param(0) else {
            return;
        };
        let display = String::from_utf8_lossy(channel_bytes).into_owned();
        let folded = casemap::fold_str(&display);
        let Some(channel) = self.channels.get(&folded) else {
            self.numeric(conn, ERR_NOSUCHCHANNEL, vec![channel_bytes.to_vec()]);
            return;
        };
        let Some(user_id) = self.connections.get(&conn).and_then(|state| state.user_id) else {
            return;
        };
        let membership = channel.members.get(&user_id).copied();
        if membership.is_none() {
            let code = channel.modes.outsider_refusal();
            self.numeric(conn, code, vec![channel_bytes.to_vec()]);
            return;
        }
        if message.params.len() < 2 {
            match &channel.topic {
                Some(topic) => self.numeric(
                    conn,
                    RPL_TOPIC,
                    vec![
                        channel.name.clone().into_bytes(),
                        topic.clone().into_bytes(),
                    ],
                ),
                None => self.numeric(conn, RPL_NOTOPIC, vec![channel.name.clone().into_bytes()]),
            }
            return;
        }
        if channel.modes.topic_protected
            && !membership.is_some_and(|member| member.is_op || member.is_creator)
        {
            self.numeric(conn, ERR_CHANOPRIVSNEEDED, vec![channel_bytes.to_vec()]);
            return;
        }
        let topic = String::from_utf8_lossy(message.param(1).unwrap_or_default()).into_owned();
        let setter = self
            .users
            .get(&user_id)
            .map_or_else(|| "*".to_owned(), |user| user.nick.clone());
        if let Some(channel) = self.channels.get_mut(&folded) {
            channel.topic = if topic.is_empty() {
                None
            } else {
                Some(topic.clone())
            };
            channel.topic_setter = Some(setter);
            channel.topic_set_at = Some(now);
        }
        let Some(user) = self.users.get(&user_id).cloned() else {
            return;
        };
        self.send_channel_event(
            &folded,
            &user,
            "TOPIC",
            vec![display.into_bytes(), topic.into_bytes()],
        );
    }

    /// Send the NAMES reply for one channel.
    ///
    /// Returns `false` without sending anything when the channel is secret,
    /// private, or anonymous and the requester is not a member: the caller
    /// must answer exactly as it would for a channel that does not exist.
    fn send_names(&mut self, conn: u64, folded: &str) -> bool {
        let Some(requester) = self.user_for_conn(conn).cloned() else {
            return false;
        };
        let user_id = requester.id;
        let Some(channel) = self.channels.get(folded) else {
            return false;
        };
        let channel_name = channel.name.clone();
        let secret = channel.modes.secret;
        let private = channel.modes.private;
        let anonymous = channel.modes.anonymous;
        let requester_is_member = channel.members.contains_key(&user_id);
        let members: Vec<(u64, Membership)> = channel
            .members
            .iter()
            .map(|(id, membership)| (*id, *membership))
            .collect();
        if (secret || private || anonymous) && !requester_is_member {
            return false;
        }
        let symbol = if secret {
            '@'
        } else if private {
            '*'
        } else {
            '='
        };
        let mut entries: Vec<String> = Vec::new();
        if anonymous {
            let membership = channel.members.get(&user_id).copied().unwrap_or_default();
            entries.push(format!("{}{}", membership.prefix(), requester.nick));
        } else {
            for (member_id, membership) in &members {
                if let Some(member) = self.users.get(member_id)
                    && (requester_is_member || rules::user_visible_to(&requester, member))
                {
                    entries.push(format!("{}{}", membership.prefix(), member.nick));
                }
            }
        }
        let header = vec![
            symbol.to_string().into_bytes(),
            channel_name.clone().into_bytes(),
        ];
        for chunk in rules::names_chunks(&entries) {
            let mut params = header.clone();
            params.push(chunk.into_bytes());
            self.numeric(conn, RPL_NAMREPLY, params);
        }
        self.numeric(
            conn,
            RPL_ENDOFNAMES,
            vec![channel_name.into_bytes(), b"End of /NAMES list".to_vec()],
        );
        true
    }

    pub(crate) fn handle_names(&mut self, conn: u64, message: &Message) {
        match message.param(0) {
            Some(channels) => {
                for channel_bytes in self.bounded_list(conn, channels) {
                    let display = String::from_utf8_lossy(channel_bytes).into_owned();
                    let folded = casemap::fold_str(&display);
                    if !self.send_names(conn, &folded) {
                        self.numeric(
                            conn,
                            RPL_ENDOFNAMES,
                            vec![channel_bytes.to_vec(), b"End of /NAMES list".to_vec()],
                        );
                    }
                }
            }
            None => {
                let channels: Vec<String> = self.channels.keys().cloned().collect();
                for channel in channels {
                    let _ = self.send_names(conn, &channel);
                }
                self.numeric(
                    conn,
                    RPL_ENDOFNAMES,
                    vec![b"*".to_vec(), b"End of /NAMES list".to_vec()],
                );
            }
        }
    }

    pub(crate) fn handle_list(&mut self, conn: u64, message: &Message) {
        let Some(user_id) = self.connections.get(&conn).and_then(|state| state.user_id) else {
            return;
        };
        let requested: Option<Vec<String>> = message.param(0).map(|channels| {
            channels
                .split(|byte| *byte == b',')
                .map(|bytes| casemap::fold_str(&String::from_utf8_lossy(bytes)))
                .collect()
        });
        let mut rows = Vec::new();
        for (folded, channel) in &self.channels {
            if requested
                .as_ref()
                .is_some_and(|wanted| !wanted.iter().any(|name| name == folded))
            {
                continue;
            }
            let member = channel.members.contains_key(&user_id);
            // Neither a secret nor a private channel gives its name to an
            // outsider. Listing a private one under a placeholder would still
            // confirm a guessed name when it is asked for directly.
            if (channel.modes.secret || channel.modes.private) && !member {
                continue;
            }
            rows.push((
                channel.name.clone(),
                channel.members.len().to_string(),
                channel.topic.clone().unwrap_or_default(),
            ));
        }
        for (name, count, topic) in rows {
            self.numeric(
                conn,
                RPL_LIST,
                vec![name.into_bytes(), count.into_bytes(), topic.into_bytes()],
            );
        }
        self.numeric(conn, RPL_LISTEND, vec![b"End of /LIST".to_vec()]);
    }

    pub(crate) fn handle_invite(&mut self, conn: u64, message: &Message, now: u64) {
        let Some(target_bytes) = message.param(0) else {
            return;
        };
        let Some(channel_bytes) = message.param(1) else {
            return;
        };
        let target_name = String::from_utf8_lossy(target_bytes).into_owned();
        let Some(target) = self.find_user(&target_name).cloned() else {
            self.numeric(conn, ERR_NOSUCHNICK, vec![target_bytes.to_vec()]);
            return;
        };
        let Some(sender_id) = self.connections.get(&conn).and_then(|state| state.user_id) else {
            return;
        };
        let Some(sender) = self.users.get(&sender_id).cloned() else {
            return;
        };
        // The channel need not exist, but its name goes to the invited user.
        if proto::validate_channel(channel_bytes, limit::MAX_CHANNEL_NAME).is_err() {
            self.numeric(conn, ERR_NOSUCHCHANNEL, vec![channel_bytes.to_vec()]);
            return;
        }
        let display = String::from_utf8_lossy(channel_bytes).into_owned();
        let folded = casemap::fold_str(&display);
        if let Some(channel) = self.channels.get(&folded) {
            let Some(membership) = channel.members.get(&sender_id).copied() else {
                self.numeric(conn, ERR_NOTONCHANNEL, vec![channel_bytes.to_vec()]);
                return;
            };
            // An invitation overrides both +i and a ban, so issuing one that
            // has either effect is a channel-operator action.
            let overrides = channel.modes.invite_only || rules::is_banned(channel, &target);
            if overrides && !membership.is_op && !membership.is_creator {
                self.numeric(conn, ERR_CHANOPRIVSNEEDED, vec![channel_bytes.to_vec()]);
                return;
            }
            if channel.members.contains_key(&target.id) {
                self.numeric(
                    conn,
                    ERR_USERONCHANNEL,
                    vec![target.nick.clone().into_bytes(), channel_bytes.to_vec()],
                );
                return;
            }
        }
        if let Some(channel) = self.channels.get_mut(&folded) {
            channel.invited.insert(target.id);
        }
        self.numeric(
            conn,
            RPL_INVITING,
            vec![
                target.nick.clone().into_bytes(),
                display.clone().into_bytes(),
            ],
        );
        let invite = Message::with_prefix(
            sender.prefix().into_bytes(),
            Command::Named("INVITE".to_owned()),
            vec![target.nick.clone().into_bytes(), display.into_bytes()],
        );
        self.send_to_user(target.id, &invite);
        if let Some(away) = target.away {
            self.numeric(
                conn,
                RPL_AWAY,
                vec![target.nick.into_bytes(), away.into_bytes()],
            );
        }
        let _ = now;
    }

    pub(crate) fn handle_kick(&mut self, conn: u64, message: &Message, _now: u64) {
        let Some(channel_bytes) = message.param(0) else {
            return;
        };
        let Some(target_bytes) = message.param(1) else {
            return;
        };
        let display = String::from_utf8_lossy(channel_bytes).into_owned();
        let folded = casemap::fold_str(&display);
        let Some(channel) = self.channels.get(&folded) else {
            self.numeric(conn, ERR_NOSUCHCHANNEL, vec![channel_bytes.to_vec()]);
            return;
        };
        let Some(sender_id) = self.connections.get(&conn).and_then(|state| state.user_id) else {
            return;
        };
        let Some(membership) = channel.members.get(&sender_id).copied() else {
            let code = channel.modes.outsider_refusal();
            self.numeric(conn, code, vec![channel_bytes.to_vec()]);
            return;
        };
        if !membership.is_op && !membership.is_creator {
            self.numeric(conn, ERR_CHANOPRIVSNEEDED, vec![channel_bytes.to_vec()]);
            return;
        }
        let target_name = String::from_utf8_lossy(target_bytes).into_owned();
        let Some(target) = self.find_user(&target_name).cloned() else {
            self.numeric(conn, ERR_NOSUCHNICK, vec![target_bytes.to_vec()]);
            return;
        };
        if !channel.members.contains_key(&target.id) {
            self.numeric(
                conn,
                ERR_USERNOTINCHANNEL,
                vec![target.nick.clone().into_bytes(), channel_bytes.to_vec()],
            );
            return;
        }
        let comment = message
            .param(2)
            .map(|value| String::from_utf8_lossy(value).into_owned())
            .unwrap_or_else(|| target.nick.clone());
        let sender = self.users.get(&sender_id).cloned();
        if let Some(sender) = sender {
            self.send_channel_event(
                &folded,
                &sender,
                "KICK",
                vec![
                    display.into_bytes(),
                    target.nick.clone().into_bytes(),
                    comment.into_bytes(),
                ],
            );
        }
        if let Some(channel) = self.channels.get_mut(&folded) {
            channel.members.remove(&target.id);
            channel.invited.remove(&target.id);
        }
        if let Some(user) = self.users.get_mut(&target.id) {
            user.channels.remove(&folded);
        }
        let empty = self
            .channels
            .get(&folded)
            .is_some_and(|channel| channel.members.is_empty());
        if empty {
            self.channels.remove(&folded);
        }
    }

    pub(crate) fn handle_mode(&mut self, conn: u64, message: &Message, now: u64) {
        let Some(target_bytes) = message.param(0) else {
            return;
        };
        if target_bytes
            .first()
            .is_some_and(|byte| matches!(byte, b'#' | b'&' | b'+' | b'!'))
        {
            self.handle_channel_mode(conn, message, now);
        } else {
            self.handle_user_mode(conn, message, target_bytes);
        }
    }

    fn handle_user_mode(&mut self, conn: u64, message: &Message, target_bytes: &[u8]) {
        let Some(user) = self.user_for_conn(conn) else {
            return;
        };
        let target = String::from_utf8_lossy(target_bytes);
        if !casemap::eq(target.as_bytes(), user.nick.as_bytes()) {
            self.numeric(conn, ERR_USERSDONTMATCH, Vec::new());
            return;
        }
        if message.params.len() < 2 {
            let modes = user.mode_string();
            self.numeric(conn, RPL_UMODEIS, vec![modes.into_bytes()]);
            return;
        }
        let user_id = user.id;
        let change = rules::change_user_modes(user.modes, message.param(1).unwrap_or_default());
        if change.unknown {
            self.numeric(conn, ERR_UMODEUNKNOWNFLAG, Vec::new());
        }
        if change.echoed.is_empty() {
            return;
        }
        let Some(user) = self.users.get_mut(&user_id) else {
            return;
        };
        user.modes = change.modes;
        let notice = Message::with_prefix(
            user.prefix().into_bytes(),
            Command::Named("MODE".to_owned()),
            vec![user.nick.clone().into_bytes(), change.echoed.into_bytes()],
        );
        self.send_to_conn(conn, &notice);
    }

    fn handle_channel_mode(&mut self, conn: u64, message: &Message, now: u64) {
        let Some(channel_bytes) = message.param(0) else {
            return;
        };
        let display = String::from_utf8_lossy(channel_bytes).into_owned();
        let folded = casemap::fold_str(&display);
        let Some(channel_snapshot) = self.channels.get(&folded).cloned() else {
            self.numeric(conn, ERR_NOSUCHCHANNEL, vec![channel_bytes.to_vec()]);
            return;
        };
        let Some(sender_id) = self.connections.get(&conn).and_then(|state| state.user_id) else {
            return;
        };
        let membership = channel_snapshot.members.get(&sender_id).copied();
        if membership.is_none() && channel_snapshot.modes.hides_channel() {
            self.numeric(conn, ERR_NOSUCHCHANNEL, vec![channel_bytes.to_vec()]);
            return;
        }
        if message.params.len() < 2 {
            let mut params = vec![
                channel_snapshot.name.clone().into_bytes(),
                channel_snapshot.modes.as_str().into_bytes(),
            ];
            if membership.is_some() {
                if let Some(key) = &channel_snapshot.key {
                    params[1].extend_from_slice(b"k");
                    params.push(key.clone().into_bytes());
                }
                if let Some(limit) = channel_snapshot.limit {
                    params[1].extend_from_slice(b"l");
                    params.push(limit.to_string().into_bytes());
                }
            }
            self.numeric(conn, RPL_CHANNELMODEIS, params);
            return;
        }
        if channel_snapshot.kind == crate::proto::ChannelKind::Modeless {
            self.numeric(conn, ERR_NOCHANMODES, vec![channel_bytes.to_vec()]);
            return;
        }
        let Some(mode_bytes) = message.param(1) else {
            return;
        };
        let arguments: Vec<&[u8]> = message.params.iter().skip(2).map(Vec::as_slice).collect();
        let changes = parse_mode_changes(mode_bytes, &arguments);

        let list_only = changes
            .iter()
            .all(|change| matches!(change.flag, 'b' | 'e' | 'I') && change.argument.is_none());
        if list_only {
            if membership.is_none() {
                self.numeric(conn, ERR_NOTONCHANNEL, vec![channel_bytes.to_vec()]);
                return;
            }
            for change in changes {
                self.send_mask_list(conn, &folded, change.flag);
            }
            return;
        }
        let is_op = membership.is_some_and(|member| member.is_op || member.is_creator);
        if !is_op {
            self.numeric(conn, ERR_CHANOPRIVSNEEDED, vec![channel_bytes.to_vec()]);
            return;
        }
        let Some(sender) = self.users.get(&sender_id).cloned() else {
            return;
        };
        let prefix = sender.prefix();
        let masks_limit = self.config.limits.masks_per_channel;

        for change in changes {
            let target = change
                .argument
                .as_deref()
                .filter(|_| matches!(change.flag, 'o' | 'v'))
                .and_then(|name| self.find_user(name).cloned());
            let Some(channel) = self.channels.get_mut(&folded) else {
                return;
            };
            let outcome =
                apply_mode_change(channel, &change, target.as_ref(), &prefix, masks_limit, now);
            if let ModeOutcome::Refused(code, params) = outcome {
                self.numeric(conn, code, params);
            } else if matches!(outcome, ModeOutcome::Applied) {
                let mut params = vec![
                    channel_snapshot.name.clone().into_bytes(),
                    format!("{}{}", if change.adding { '+' } else { '-' }, change.flag)
                        .into_bytes(),
                ];
                if let Some(argument) = &change.argument {
                    let shown = if matches!(change.flag, 'b' | 'e' | 'I') {
                        mask::canonical_user_mask(argument)
                    } else {
                        argument.clone()
                    };
                    params.push(shown.into_bytes());
                }
                self.send_channel_event(&folded, &sender, "MODE", params);
            }
        }
    }

    fn send_mask_list(&mut self, conn: u64, folded: &str, flag: char) {
        let Some(channel) = self.channels.get(folded) else {
            return;
        };
        let (list, item_code, end_code) = match flag {
            'b' => (&channel.bans, RPL_BANLIST, RPL_ENDOFBANLIST),
            'e' => (&channel.excepts, RPL_EXCEPTLIST, RPL_ENDOFEXCEPTLIST),
            _ => (&channel.invite_masks, RPL_INVITELIST, RPL_ENDOFINVITELIST),
        };
        let channel_name = channel.name.clone().into_bytes();
        let entries: Vec<String> = list.iter().map(|entry| entry.mask.clone()).collect();
        for mask in entries {
            self.numeric(
                conn,
                item_code,
                vec![channel_name.clone(), mask.into_bytes()],
            );
        }
        self.numeric(conn, end_code, vec![channel_name]);
    }

    // ---- queries -------------------------------------------------------

    pub(crate) fn handle_motd(&mut self, conn: u64) {
        self.send_motd(conn);
    }

    pub(crate) fn handle_lusers(&mut self, conn: u64) {
        self.send_lusers(conn);
    }

    pub(crate) fn handle_version(&mut self, conn: u64) {
        let version = env!("CARGO_PKG_VERSION");
        self.numeric(
            conn,
            RPL_VERSION,
            vec![
                format!("{version}.0").into_bytes(),
                self.config.server.name.clone().into_bytes(),
                b"post-quantum secure ircd".to_vec(),
            ],
        );
    }

    pub(crate) fn handle_stats(&mut self, conn: u64, message: &Message, now: u64) {
        let query = message
            .param(0)
            .and_then(|bytes| bytes.first().copied())
            .unwrap_or(b'u');
        match query {
            b'u' => {
                let uptime = now.saturating_sub(self.started_at);
                self.numeric(
                    conn,
                    RPL_STATSUPTIME,
                    vec![format!("Server Up {uptime} seconds").into_bytes()],
                );
            }
            b'o' if self.is_oper(conn) => {
                let operators: Vec<(String, String)> = self
                    .config
                    .operators
                    .iter()
                    .map(|operator| (operator.host_mask.clone(), operator.name.clone()))
                    .collect();
                for (mask, name) in operators {
                    self.numeric(
                        conn,
                        RPL_STATSOLINE,
                        vec![format!("O {mask} * {name}").into_bytes()],
                    );
                }
            }
            b'l' if self.is_oper(conn) => {
                let rows: Vec<(String, u64)> = self
                    .connections
                    .values()
                    .map(|connection| {
                        (
                            connection.peer_host.clone(),
                            now.saturating_sub(connection.last_activity),
                        )
                    })
                    .collect();
                for (host, idle) in rows {
                    self.numeric(
                        conn,
                        RPL_STATSLINKINFO,
                        vec![
                            host.into_bytes(),
                            b"0".to_vec(),
                            b"0".to_vec(),
                            b"0".to_vec(),
                            b"0".to_vec(),
                            b"0".to_vec(),
                            idle.to_string().into_bytes(),
                        ],
                    );
                }
            }
            _ => {}
        }
        self.numeric(conn, RPL_ENDOFSTATS, vec![vec![query]]);
    }

    pub(crate) fn handle_links(&mut self, conn: u64) {
        let server = self.config.server.name.clone();
        let description = self.config.server.description.clone();
        self.numeric(
            conn,
            RPL_LINKS,
            vec![
                server.clone().into_bytes(),
                server.into_bytes(),
                format!("0 {description}").into_bytes(),
            ],
        );
        self.numeric(
            conn,
            RPL_ENDOFLINKS,
            vec![b"*".to_vec(), b"End of /LINKS list".to_vec()],
        );
    }

    pub(crate) fn handle_time(&mut self, conn: u64, now: u64) {
        self.numeric(
            conn,
            RPL_TIME,
            vec![
                self.config.server.name.clone().into_bytes(),
                now.to_string().into_bytes(),
            ],
        );
    }

    pub(crate) fn handle_admin(&mut self, conn: u64) {
        let server = self.config.server.name.clone();
        self.numeric(
            conn,
            RPL_ADMINME,
            vec![server.into_bytes(), b"Administrative info".to_vec()],
        );
        self.numeric(
            conn,
            RPL_ADMINLOC1,
            vec![self.config.admin.location.clone().into_bytes()],
        );
        self.numeric(
            conn,
            RPL_ADMINLOC2,
            vec![self.config.admin.organisation.clone().into_bytes()],
        );
        self.numeric(
            conn,
            RPL_ADMINEMAIL,
            vec![self.config.admin.email.clone().into_bytes()],
        );
    }

    pub(crate) fn handle_info(&mut self, conn: u64) {
        self.numeric(
            conn,
            RPL_INFO,
            vec![format!("ircd {}", env!("CARGO_PKG_VERSION")).into_bytes()],
        );
        self.numeric(
            conn,
            RPL_INFO,
            vec![format!("started {}", self.started_at).into_bytes()],
        );
        self.numeric(conn, RPL_ENDOFINFO, vec![b"End of /INFO list".to_vec()]);
    }

    pub(crate) fn handle_who(&mut self, conn: u64, message: &Message) {
        let mask_text = message
            .param(0)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .unwrap_or_else(|| "0".to_owned());
        let oper_only = message.param(1).is_some_and(|bytes| bytes == b"o");
        let folded = casemap::fold_str(&mask_text);
        let mut reports: Vec<(String, String, String, String, String, String, String)> = Vec::new();
        let Some(requester) = self.user_for_conn(conn).cloned() else {
            return;
        };
        if let Some(channel) = self.channels.get(&folded) {
            let member = channel.members.contains_key(&requester.id);
            let hidden = channel.modes.secret || channel.modes.private || channel.modes.anonymous;
            for (member_id, membership) in &channel.members {
                if hidden && !member {
                    // Outsiders learn nothing about a hidden channel.
                    break;
                }
                if channel.modes.anonymous && *member_id != requester.id {
                    continue;
                }
                if let Some(user) = self.users.get(member_id) {
                    if oper_only && !user.modes.is_operator() {
                        continue;
                    }
                    if !member && !rules::user_visible_to(&requester, user) {
                        continue;
                    }
                    reports.push(who_report(user, &channel.name, Some(*membership)));
                }
            }
        } else {
            let wildcard = mask_text == "0" || mask_text == "*";
            for user in self.users.values() {
                if oper_only && !user.modes.is_operator() {
                    continue;
                }
                if !rules::user_visible_to(&requester, user) {
                    continue;
                }
                let matches = wildcard
                    || mask::matches(mask_text.as_bytes(), user.nick.as_bytes())
                    || mask::matches(mask_text.as_bytes(), user.username.as_bytes())
                    || mask::matches(mask_text.as_bytes(), user.hostname.as_bytes())
                    || mask::matches(mask_text.as_bytes(), user.realname.as_bytes());
                if matches {
                    reports.push(who_report(user, "*", None));
                }
            }
        }
        let server_name = self.config.server.name.clone();
        for (channel, username, hostname, _, nick, flags, realname) in reports {
            let server = server_name.clone();
            self.numeric(
                conn,
                RPL_WHOREPLY,
                vec![
                    channel.into_bytes(),
                    username.into_bytes(),
                    hostname.into_bytes(),
                    server.into_bytes(),
                    nick.into_bytes(),
                    flags.into_bytes(),
                    realname.into_bytes(),
                ],
            );
        }
        self.numeric(conn, RPL_ENDOFWHO, vec![mask_text.into_bytes()]);
    }

    pub(crate) fn handle_whois(&mut self, conn: u64, message: &Message, now: u64) {
        let Some(target) = message.params.last().cloned() else {
            self.numeric(conn, ERR_NONICKNAMEGIVEN, Vec::new());
            return;
        };
        if message.params.len() >= 2
            && !casemap::eq(
                message.param(0).unwrap_or_default(),
                self.config.server.name.as_bytes(),
            )
        {
            self.numeric(
                conn,
                ERR_NOSUCHSERVER,
                vec![message.param(0).unwrap_or_default().to_vec()],
            );
            return;
        }
        let requester_id = self.connections.get(&conn).and_then(|state| state.user_id);
        for nick_bytes in self.bounded_list(conn, &target) {
            let nick = String::from_utf8_lossy(nick_bytes).into_owned();
            let Some(user) = self.find_user(&nick).cloned() else {
                self.numeric(conn, ERR_NOSUCHNICK, vec![nick_bytes.to_vec()]);
                continue;
            };
            self.numeric(
                conn,
                RPL_WHOISUSER,
                vec![
                    user.nick.clone().into_bytes(),
                    user.username.clone().into_bytes(),
                    user.hostname.clone().into_bytes(),
                    b"*".to_vec(),
                    user.realname.clone().into_bytes(),
                ],
            );
            self.numeric(
                conn,
                RPL_WHOISSERVER,
                vec![
                    user.nick.clone().into_bytes(),
                    self.config.server.name.clone().into_bytes(),
                    self.config.server.description.clone().into_bytes(),
                ],
            );
            if user.modes.is_operator() {
                self.numeric(
                    conn,
                    RPL_WHOISOPERATOR,
                    vec![
                        user.nick.clone().into_bytes(),
                        b"is an IRC operator".to_vec(),
                    ],
                );
            }
            if let Some(fingerprint) = user.fingerprint {
                self.numeric(
                    conn,
                    RPL_WHOISCERTFP,
                    vec![
                        user.nick.clone().into_bytes(),
                        format!("sha256:{}", hex_fingerprint(&fingerprint)).into_bytes(),
                    ],
                );
            }
            if user.modes.tls {
                self.numeric(
                    conn,
                    RPL_WHOISSECURE,
                    vec![
                        user.nick.clone().into_bytes(),
                        b"is using a secure connection".to_vec(),
                    ],
                );
            }
            if let Some(away) = &user.away {
                self.numeric(
                    conn,
                    RPL_AWAY,
                    vec![user.nick.clone().into_bytes(), away.clone().into_bytes()],
                );
            }
            let mut channel_names: Vec<String> = Vec::new();
            for channel_name in &user.channels {
                if let Some(channel) = self.channels.get(channel_name) {
                    let visible = requester_id.is_some_and(|id| channel.members.contains_key(&id));
                    if (channel.modes.secret || channel.modes.private || channel.modes.anonymous)
                        && !visible
                    {
                        continue;
                    }
                    let membership = channel.members.get(&user.id).copied().unwrap_or_default();
                    channel_names.push(format!("{}{}", membership.prefix(), channel.name));
                }
            }
            if !channel_names.is_empty() {
                self.numeric(
                    conn,
                    RPL_WHOISCHANNELS,
                    vec![
                        user.nick.clone().into_bytes(),
                        channel_names.join(" ").into_bytes(),
                    ],
                );
            }
            let idle = now.saturating_sub(user.last_message_at);
            self.numeric(
                conn,
                RPL_WHOISIDLE,
                vec![
                    user.nick.clone().into_bytes(),
                    idle.to_string().into_bytes(),
                    b"seconds idle".to_vec(),
                ],
            );
            self.numeric(
                conn,
                RPL_ENDOFWHOIS,
                vec![user.nick.into_bytes(), b"End of /WHOIS list".to_vec()],
            );
        }
    }

    pub(crate) fn handle_whowas(&mut self, conn: u64, message: &Message) {
        let Some(nick_bytes) = message.param(0) else {
            self.numeric(conn, ERR_NONICKNAMEGIVEN, Vec::new());
            return;
        };
        let nick = String::from_utf8_lossy(nick_bytes).into_owned();
        let folded = casemap::fold_str(&nick);
        let count = rules::whowas_count(message.param(1));
        let entries: Vec<_> = self
            .nick_history
            .get(&folded)
            .map(|history| history.iter().take(count).cloned().collect())
            .unwrap_or_default();
        if entries.is_empty() {
            self.numeric(conn, ERR_WASNOSUCHNICK, vec![nick_bytes.to_vec()]);
            self.numeric(
                conn,
                RPL_ENDOFWHOWAS,
                vec![nick_bytes.to_vec(), b"End of WHOWAS".to_vec()],
            );
            return;
        }
        for entry in entries {
            self.numeric(
                conn,
                RPL_WHOWASUSER,
                vec![
                    entry.nick.clone().into_bytes(),
                    entry.username.into_bytes(),
                    entry.hostname.into_bytes(),
                    b"*".to_vec(),
                    entry.realname.into_bytes(),
                ],
            );
            self.numeric(
                conn,
                RPL_WHOISSERVER,
                vec![
                    entry.nick.into_bytes(),
                    self.config.server.name.clone().into_bytes(),
                    self.config.server.description.clone().into_bytes(),
                ],
            );
        }
        self.numeric(
            conn,
            RPL_ENDOFWHOWAS,
            vec![nick_bytes.to_vec(), b"End of WHOWAS".to_vec()],
        );
    }

    pub(crate) fn handle_trace(&mut self, conn: u64) {
        let Some(requester) = self.user_for_conn(conn).cloned() else {
            return;
        };
        let users: Vec<(String, bool)> = self
            .users
            .values()
            .filter(|user| rules::user_visible_to(&requester, user))
            .map(|user| (user.nick.clone(), user.modes.is_operator()))
            .collect();
        for (nick, oper) in users {
            if oper {
                self.numeric(
                    conn,
                    RPL_TRACEOPERATOR,
                    vec![b"Oper".to_vec(), b"1".to_vec(), nick.into_bytes()],
                );
            } else {
                self.numeric(
                    conn,
                    RPL_TRACEUSER,
                    vec![b"User".to_vec(), b"1".to_vec(), nick.into_bytes()],
                );
            }
        }
        self.numeric(
            conn,
            RPL_TRACESERVER,
            vec![
                b"Serv".to_vec(),
                b"1".to_vec(),
                b"0S".to_vec(),
                format!("{}C", self.users.len()).into_bytes(),
                self.config.server.name.clone().into_bytes(),
                format!("*!*@{}", self.config.server.name).into_bytes(),
                b"V0210".to_vec(),
            ],
        );
        self.numeric(
            conn,
            RPL_TRACEEND,
            vec![
                self.config.server.name.clone().into_bytes(),
                b"End of TRACE".to_vec(),
            ],
        );
    }

    pub(crate) fn handle_away(&mut self, conn: u64, message: &Message) {
        let Some(user_id) = self.connections.get(&conn).and_then(|state| state.user_id) else {
            return;
        };
        let away = message
            .param(0)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .filter(|text| !text.is_empty());
        let now_away = away.is_some();
        if let Some(user) = self.users.get_mut(&user_id) {
            user.away = away;
        }
        if now_away {
            self.numeric(
                conn,
                RPL_NOWAWAY,
                vec![b"You have been marked as being away".to_vec()],
            );
        } else {
            self.numeric(
                conn,
                RPL_UNAWAY,
                vec![b"You are no longer marked as being away".to_vec()],
            );
        }
    }

    pub(crate) fn handle_ison(&mut self, conn: u64, message: &Message) {
        let mut present = Vec::new();
        for bytes in &message.params {
            let nick = String::from_utf8_lossy(bytes);
            if let Some(user) = self.find_user(&nick) {
                present.push(user.nick.clone());
            }
        }
        self.numeric(conn, RPL_ISON, vec![present.join(" ").into_bytes()]);
    }

    pub(crate) fn handle_userhost(&mut self, conn: u64, message: &Message) {
        let mut replies = Vec::new();
        for bytes in message.params.iter().take(5) {
            let nick = String::from_utf8_lossy(bytes);
            if let Some(user) = self.find_user(&nick) {
                let oper = if user.modes.is_operator() { "*" } else { "" };
                let away = if user.away.is_some() { '-' } else { '+' };
                replies.push(format!("{}{oper}={away}{}", user.nick, user.hostname));
            }
        }
        self.numeric(conn, RPL_USERHOST, vec![replies.join(" ").into_bytes()]);
    }

    // ---- operators -----------------------------------------------------

    pub(crate) fn handle_oper(&mut self, conn: u64, message: &Message, now: u64) {
        let Some(name_bytes) = message.param(0) else {
            return;
        };
        let Some(password_bytes) = message.param(1) else {
            return;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        // The copy is scrubbed on drop; the parsed message scrubs its own
        // parameters when it leaves scope.
        let password =
            zeroize::Zeroizing::new(String::from_utf8_lossy(password_bytes).into_owned());
        let Some(user) = self.user_for_conn(conn).cloned() else {
            return;
        };
        let identity = user.prefix();
        // The lockout follows what the client cannot change: its certificate,
        // or its address on a plaintext listener. A nickname change or a
        // reconnect must not earn a fresh set of guesses.
        let attempt_key = oper_attempt_key(&user);
        if self
            .oper_attempts
            .get(&attempt_key)
            .is_some_and(|attempts| attempts.blocked_until > now)
        {
            self.numeric(conn, ERR_PASSWDMISMATCH, Vec::new());
            return;
        }
        let operators = &self.config.operators;
        let operator = operators.iter().find(|operator| operator.name == name);
        // An unknown name still costs one Argon2id verification, and the host
        // is mentioned only to someone who knows the password: neither the
        // reply nor its timing tells a guesser which names exist.
        let hash = operator
            .or_else(|| operators.first())
            .map(|operator| operator.password_hash.as_str());
        let verified = hash.is_some_and(|hash| {
            matches!(
                crate::auth::verify_password(password.as_str(), hash),
                Ok(true)
            )
        });
        let refusal = rules::oper_refusal(operator, verified, &identity);
        if let Some(code) = refusal {
            self.note_oper_failure(&attempt_key, now);
            self.numeric(conn, code, Vec::new());
            return;
        }
        self.oper_attempts.remove(&attempt_key);
        if let Some(stored) = self.users.get_mut(&user.id) {
            stored.modes.oper = true;
        }
        self.numeric(
            conn,
            RPL_YOUREOPER,
            vec![b"You are now an IRC operator".to_vec()],
        );
        let notice = Message::with_prefix(
            user.prefix().into_bytes(),
            Command::Named("MODE".to_owned()),
            vec![user.nick.into_bytes(), b"+o".to_vec()],
        );
        self.send_to_conn(conn, &notice);
    }

    fn note_oper_failure(&mut self, attempt_key: &str, now: u64) {
        let attempts = self
            .oper_attempts
            .entry(attempt_key.to_owned())
            .or_default();
        *attempts = rules::after_oper_failure(*attempts, now);
    }

    pub(crate) fn handle_kill(&mut self, conn: u64, message: &Message, now: u64) {
        let Some(target_bytes) = message.param(0) else {
            return;
        };
        let target_name = String::from_utf8_lossy(target_bytes).into_owned();
        let Some(target) = self.find_user(&target_name).cloned() else {
            self.numeric(conn, ERR_NOSUCHNICK, vec![target_bytes.to_vec()]);
            return;
        };
        let Some(oper) = self.user_for_conn(conn).cloned() else {
            return;
        };
        let reason = message
            .param(1)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .unwrap_or_else(|| "Killed".to_owned());
        let kill = Message::with_prefix(
            oper.prefix().into_bytes(),
            Command::Named("KILL".to_owned()),
            vec![
                target.nick.clone().into_bytes(),
                reason.clone().into_bytes(),
            ],
        );
        self.send_to_user(target.id, &kill);
        let until = now.saturating_add(self.config.limits.nick_delay_s);
        self.reserve_unavailable(&target.nick, UnavailableKind::Nick, until);
        self.note_close_reason(target.conn, CloseReason::Killed);
        self.disconnect(target.conn, now, &reason);
    }

    pub(crate) fn handle_wallops(&mut self, conn: u64, message: &Message) {
        let Some(text) = message.param(0) else {
            return;
        };
        let Some(oper) = self.user_for_conn(conn).cloned() else {
            return;
        };
        let recipients: Vec<u64> = self
            .users
            .values()
            .filter(|user| user.modes.wallops)
            .map(|user| user.id)
            .collect();
        let notice = Message::with_prefix(
            oper.prefix().into_bytes(),
            Command::Named("WALLOPS".to_owned()),
            vec![text.to_vec()],
        );
        for recipient in recipients {
            self.send_to_user(recipient, &notice);
        }
    }

    pub(crate) fn handle_rehash(&mut self, conn: u64) {
        self.numeric(
            conn,
            RPL_REHASHING,
            vec![b"ircd.toml".to_vec(), b"Rehashing".to_vec()],
        );
        self.actions.push(Action::Rehash);
    }

    pub(crate) fn handle_die(&mut self, conn: u64) {
        if !self.config.server.allow_die {
            self.numeric(conn, ERR_NOPRIVILEGES, Vec::new());
            return;
        }
        self.actions.push(Action::Shutdown);
    }

    pub(crate) fn handle_restart(&mut self, conn: u64) {
        if !self.config.server.allow_restart {
            self.numeric(conn, ERR_NOPRIVILEGES, Vec::new());
            return;
        }
        self.actions.push(Action::Restart);
    }
}

/// Apply one requested mode change to `channel`.
///
/// `target` is the user an `o` or `v` change names, if that user exists.
fn apply_mode_change(
    channel: &mut Channel,
    change: &ModeChange,
    target: Option<&User>,
    actor: &str,
    masks_limit: usize,
    now: u64,
) -> ModeOutcome {
    let channel_name = channel.name.clone().into_bytes();
    match change.flag {
        'b' | 'e' | 'I' => {
            let Some(mask_text) = &change.argument else {
                return ModeOutcome::Unchanged;
            };
            let mask_text = mask::canonical_user_mask(mask_text);
            let list = match change.flag {
                'b' => &mut channel.bans,
                'e' => &mut channel.excepts,
                _ => &mut channel.invite_masks,
            };
            let known = list
                .iter()
                .position(|entry| casemap::eq(entry.mask.as_bytes(), mask_text.as_bytes()));
            match (change.adding, known) {
                (true, None) if list.len() >= masks_limit => ModeOutcome::Refused(
                    ERR_BANLISTFULL,
                    vec![channel_name, change.flag.to_string().into_bytes()],
                ),
                (true, None) => {
                    list.push(MaskEntry {
                        mask: mask_text,
                        set_by: actor.to_owned(),
                        set_at: now,
                    });
                    ModeOutcome::Applied
                }
                (false, Some(index)) => {
                    list.remove(index);
                    ModeOutcome::Applied
                }
                _ => ModeOutcome::Unchanged,
            }
        }
        'o' | 'v' => {
            let Some(name) = &change.argument else {
                return ModeOutcome::missing_argument();
            };
            let Some(target) = target else {
                return ModeOutcome::Refused(ERR_NOSUCHNICK, vec![name.clone().into_bytes()]);
            };
            let Some(member) = channel.members.get_mut(&target.id) else {
                return ModeOutcome::Refused(
                    ERR_USERNOTINCHANNEL,
                    vec![target.nick.clone().into_bytes(), channel_name],
                );
            };
            let status = if change.flag == 'o' {
                &mut member.is_op
            } else {
                &mut member.has_voice
            };
            let before = std::mem::replace(status, change.adding);
            ModeOutcome::from_change(before != change.adding)
        }
        'k' if change.adding => {
            let Some(key) = &change.argument else {
                return ModeOutcome::missing_argument();
            };
            if channel.key.is_some() {
                return ModeOutcome::Refused(ERR_KEYSET, vec![channel_name]);
            }
            if proto::validate_key(key.as_bytes()).is_err() {
                return ModeOutcome::Unchanged;
            }
            channel.key = Some(key.clone());
            ModeOutcome::Applied
        }
        'k' => ModeOutcome::from_change(channel.key.take().is_some()),
        'l' if change.adding => {
            let Some(argument) = &change.argument else {
                return ModeOutcome::missing_argument();
            };
            match argument.parse::<u32>() {
                Ok(limit) if limit > 0 => {
                    let before = channel.limit.replace(limit);
                    ModeOutcome::from_change(before != Some(limit))
                }
                _ => ModeOutcome::Unchanged,
            }
        }
        'l' => ModeOutcome::from_change(channel.limit.take().is_some()),
        // Only local channels can be anonymous, and a secret channel
        // cannot be private at the same time.
        'a' if channel.kind != proto::ChannelKind::Local => ModeOutcome::Unchanged,
        'p' if change.adding && channel.modes.secret => ModeOutcome::Unchanged,
        'a' | 'p' | 's' | 'i' | 'm' | 'n' | 't' => {
            let before = channel.modes.as_str();
            match change.flag {
                'a' => channel.modes.anonymous = change.adding,
                'p' => channel.modes.private = change.adding,
                's' => {
                    channel.modes.secret = change.adding;
                    channel.modes.private &= !change.adding;
                }
                flag => {
                    channel.modes.set(flag, change.adding);
                }
            }
            ModeOutcome::from_change(channel.modes.as_str() != before)
        }
        flag => ModeOutcome::Refused(ERR_UNKNOWNMODE, vec![flag.to_string().into_bytes()]),
    }
}

/// Key for OPER failure tracking: the certificate fingerprint when there is
/// one, otherwise the peer address.
fn oper_attempt_key(user: &User) -> String {
    use std::fmt::Write as _;

    match user.fingerprint {
        Some(fingerprint) => {
            let mut key = String::with_capacity(67);
            key.push_str("fp:");
            for byte in fingerprint {
                let _ = write!(key, "{byte:02x}");
            }
            key
        }
        None => format!("host:{}", user.hostname),
    }
}

fn who_report(
    user: &User,
    channel: &str,
    membership: Option<Membership>,
) -> (String, String, String, String, String, String, String) {
    let mut flags = String::new();
    flags.push(if user.away.is_some() { 'G' } else { 'H' });
    if user.modes.is_operator() {
        flags.push('*');
    }
    if let Some(membership) = membership {
        flags.push_str(membership.prefix());
    }
    (
        channel.to_owned(),
        user.username.clone(),
        user.hostname.clone(),
        user.hostname.clone(),
        user.nick.clone(),
        flags,
        format!("0 {}", user.realname),
    )
}

fn parse_mode_changes(mode: &[u8], arguments: &[&[u8]]) -> Vec<ModeChange> {
    let mut changes = Vec::new();
    let mut adding = true;
    let mut argument_index = 0;
    let mut argument_changes = 0;
    for byte in mode {
        match byte {
            b'+' => adding = true,
            b'-' => adding = false,
            // Every applied change is broadcast to the whole channel, so one
            // line may carry only a bounded number of them.
            _ if changes.len() >= crate::limit::MAX_MODE_CHANGES => break,
            _ => {
                let flag = char::from(*byte);
                // Removing the limit takes no argument (RFC 2811).
                let takes_argument = matches!(flag, 'O' | 'o' | 'v' | 'k' | 'b' | 'e' | 'I')
                    || (flag == 'l' && adding);
                let argument = if takes_argument && argument_changes < 3 {
                    let value = arguments
                        .get(argument_index)
                        .map(|value| String::from_utf8_lossy(value).into_owned());
                    if value.is_some() {
                        argument_index += 1;
                        argument_changes += 1;
                    }
                    value
                } else {
                    None
                };
                changes.push(ModeChange {
                    adding,
                    flag,
                    argument,
                });
            }
        }
    }
    changes
}

fn hex_fingerprint(fingerprint: &[u8; 32]) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(64);
    for byte in fingerprint {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{NOW, channel, mask_entry, run, server, user};

    fn parsed(mode: &[u8], arguments: &[&[u8]]) -> Vec<(bool, char, Option<String>)> {
        parse_mode_changes(mode, arguments)
            .into_iter()
            .map(|change| (change.adding, change.flag, change.argument))
            .collect()
    }

    #[test]
    fn mode_strings_without_flags_or_arguments_parse_to_what_is_there() {
        for empty in [&b""[..], b"+", b"-", b"+-+-"] {
            assert!(parsed(empty, &[b"unused"]).is_empty(), "{empty:?}");
        }
        assert_eq!(parsed(b"o", &[]), [(true, 'o', None)]);
        assert_eq!(parsed(b"-l", &[b"5"]), [(false, 'l', None)]);
        assert_eq!(parsed(b"+\xff", &[]), [(true, '\u{ff}', None)]);
        assert_eq!(
            parsed(b"+k", &[b"\xff"]),
            [(true, 'k', Some("\u{fffd}".to_owned()))]
        );
    }

    #[test]
    fn one_mode_line_carries_at_most_three_arguments_and_twelve_changes() {
        let arguments: Vec<&[u8]> = vec![b"a"; 10];
        let with_arguments = parsed(b"+vvvvv", &arguments)
            .iter()
            .filter(|(_, _, argument)| argument.is_some())
            .count();
        assert_eq!(with_arguments, 3);
        assert_eq!(parsed(&[b'm'; 510], &[]).len(), limit::MAX_MODE_CHANGES);
    }

    fn apply(
        room: &mut Channel,
        adding: bool,
        flag: char,
        argument: Option<&str>,
        target: Option<&User>,
    ) -> ModeOutcome {
        let change = ModeChange {
            adding,
            flag,
            argument: argument.map(str::to_owned),
        };
        apply_mode_change(room, &change, target, "alice!~alice@h", 2, NOW)
    }

    fn refusal(outcome: &ModeOutcome) -> Option<u16> {
        match outcome {
            ModeOutcome::Refused(code, _) => Some(*code),
            _ => None,
        }
    }

    #[test]
    fn an_unknown_mode_flag_is_refused_and_changes_nothing() {
        let known = "beIovklapsimnt";
        for flag in (0..=u8::MAX)
            .map(char::from)
            .filter(|flag| !known.contains(*flag))
        {
            for adding in [true, false] {
                let mut room = channel("#room");
                let outcome = apply(&mut room, adding, flag, Some("x"), None);
                assert_eq!(refusal(&outcome), Some(ERR_UNKNOWNMODE), "{flag:?}");
                assert_eq!(room.modes, ChannelModes::default());
            }
        }
    }

    #[test]
    fn a_mode_missing_its_argument_is_refused_or_ignored() {
        let mut room = channel("#room");
        for flag in ['k', 'l', 'o', 'v'] {
            let outcome = apply(&mut room, true, flag, None, None);
            assert_eq!(refusal(&outcome), Some(ERR_NEEDMOREPARAMS), "{flag}");
        }
        for flag in ['b', 'e', 'I'] {
            let outcome = apply(&mut room, true, flag, None, None);
            assert!(matches!(outcome, ModeOutcome::Unchanged), "{flag}");
        }
        assert!(room.bans.is_empty() && room.excepts.is_empty() && room.invite_masks.is_empty());
    }

    #[test]
    fn unusable_keys_and_limits_leave_the_channel_as_it_was() {
        let mut room = channel("#room");
        let long = "k".repeat(24);
        for key in ["", "two words", "caf\u{e9}", "a\tb", &long] {
            let outcome = apply(&mut room, true, 'k', Some(key), None);
            assert!(matches!(outcome, ModeOutcome::Unchanged), "{key:?}");
            assert_eq!(room.key, None);
        }
        for limit in [
            "",
            "0",
            "-1",
            "1.5",
            "ten",
            " 5",
            "5 ",
            "4294967296",
            "\u{fffd}",
        ] {
            let outcome = apply(&mut room, true, 'l', Some(limit), None);
            assert!(matches!(outcome, ModeOutcome::Unchanged), "{limit:?}");
            assert_eq!(room.limit, None);
        }
        assert!(matches!(
            apply(&mut room, true, 'l', Some("4294967295"), None),
            ModeOutcome::Applied
        ));
        assert!(matches!(
            apply(&mut room, true, 'k', Some("one"), None),
            ModeOutcome::Applied
        ));
        assert_eq!(
            refusal(&apply(&mut room, true, 'k', Some("two"), None)),
            Some(ERR_KEYSET)
        );
        assert_eq!(room.key.as_deref(), Some("one"));
    }

    #[test]
    fn status_can_be_given_only_to_an_existing_member() {
        let mut room = channel("#room");
        let bob = user(2, "bob");
        assert_eq!(
            refusal(&apply(&mut room, true, 'o', Some("nobody"), None)),
            Some(ERR_NOSUCHNICK)
        );
        assert_eq!(
            refusal(&apply(&mut room, true, 'o', Some(""), None)),
            Some(ERR_NOSUCHNICK)
        );
        assert_eq!(
            refusal(&apply(&mut room, true, 'v', Some("bob"), Some(&bob))),
            Some(ERR_USERNOTINCHANNEL)
        );
        room.members.insert(2, Membership::default());
        assert!(matches!(
            apply(&mut room, false, 'o', Some("bob"), Some(&bob)),
            ModeOutcome::Unchanged
        ));
        assert!(matches!(
            apply(&mut room, true, 'o', Some("bob"), Some(&bob)),
            ModeOutcome::Applied
        ));
        assert!(room.members[&2].is_op);
    }

    #[test]
    fn a_mask_list_refuses_duplicates_unknown_removals_and_overflow() {
        let mut room = channel("#room");
        assert!(matches!(
            apply(&mut room, false, 'b', Some("x"), None),
            ModeOutcome::Unchanged
        ));
        assert!(matches!(
            apply(&mut room, true, 'b', Some("x"), None),
            ModeOutcome::Applied
        ));
        assert!(matches!(
            apply(&mut room, true, 'b', Some("X!*@*"), None),
            ModeOutcome::Unchanged
        ));
        room.bans.push(mask_entry("y!*@*"));
        assert_eq!(
            refusal(&apply(&mut room, true, 'b', Some("z"), None)),
            Some(ERR_BANLISTFULL)
        );
        assert_eq!(room.bans.len(), 2);
    }

    #[test]
    fn a_secret_channel_cannot_also_be_private_and_only_local_ones_are_anonymous() {
        let mut room = channel("#room");
        assert!(matches!(
            apply(&mut room, true, 'a', None, None),
            ModeOutcome::Unchanged
        ));
        assert!(matches!(
            apply(&mut room, true, 's', None, None),
            ModeOutcome::Applied
        ));
        assert!(matches!(
            apply(&mut room, true, 'p', None, None),
            ModeOutcome::Unchanged
        ));
        assert!(room.modes.secret && !room.modes.private && !room.modes.anonymous);
        room.kind = proto::ChannelKind::Local;
        assert!(matches!(
            apply(&mut room, true, 'a', None, None),
            ModeOutcome::Applied
        ));
    }

    #[test]
    fn each_command_answers_wrong_input_with_its_own_numeric() {
        for (line, expected) in [
            ("JOIN", "461 alice JOIN :"),
            ("JOIN :", "403 alice * :"),
            ("JOIN :bad name", "403 alice bad :"),
            ("JOIN !ABC12x", "476 alice !ABC12x :"),
            ("JOIN #a,,#b", "403 alice * :"),
            ("PART", "461 alice PART :"),
            ("PART :", "403 alice * :"),
            ("TOPIC", "461 alice TOPIC :"),
            ("TOPIC #none :x", "403 alice #none :"),
            ("NAMES #none", "366 alice #none :"),
            ("LIST #none", "323 alice :"),
            ("INVITE bob", "461 alice INVITE :"),
            ("INVITE nobody #room", "401 alice nobody :"),
            ("INVITE carol :not a channel", "403 alice not :"),
            ("INVITE carol room", "403 alice room :"),
            ("INVITE carol :", "403 alice * :"),
            ("KICK #room", "461 alice KICK :"),
            ("KICK #none bob", "403 alice #none :"),
            ("KICK #room nobody", "401 alice nobody :"),
            ("KICK #room carol", "441 alice carol #room :"),
            ("MODE", "461 alice MODE :"),
            ("MODE #none +t", "403 alice #none :"),
            ("MODE bob +i", "502 alice :"),
            ("MODE alice +Q", "501 alice :"),
            ("STATS :", "219 alice u :"),
            ("STATS :?", "219 alice ? :"),
            ("WHO :", "315 alice * :"),
            ("WHOIS", "431 alice :"),
            ("WHOIS :", "401 alice * :"),
            ("WHOIS other.server alice", "402 alice other.server :"),
            ("WHOWAS", "431 alice :"),
            ("WHOWAS :", "406 alice * :"),
            ("ISON", "303 alice :"),
            ("USERHOST nobody", "302 alice :"),
            ("OPER root", "461 alice OPER :"),
            ("OPER root wrong", "464 alice :"),
            ("KILL bob :x", "481 alice :"),
            ("WALLOPS :x", "481 alice :"),
            ("REHASH", "481 alice :"),
            ("DIE", "481 alice :"),
            ("RESTART", "481 alice :"),
        ] {
            let mut state = server();
            let lines = run(&mut state, 1, line);
            let expected = format!(":irc.test {expected}");
            assert!(
                lines.iter().any(|sent| sent.starts_with(&expected)),
                "{line}: {lines:?}"
            );
            assert!(state.take_actions().is_empty(), "{line}");
            assert_eq!(state.user_count(), 3, "{line}");
        }
    }

    #[test]
    fn an_operator_gets_errors_too_and_die_and_restart_stay_off_by_default() {
        for (line, expected) in [
            ("KILL", "461 alice KILL :"),
            ("KILL nobody :x", "401 alice nobody :"),
            ("WALLOPS", "461 alice WALLOPS :"),
            ("CONNECT", "461 alice CONNECT :"),
            ("SQUIT nowhere", "402 alice nowhere :"),
            ("DIE", "481 alice :"),
            ("RESTART", "481 alice :"),
        ] {
            let mut state = server();
            state
                .users
                .values_mut()
                .for_each(|user| user.modes.oper = true);
            let lines = run(&mut state, 1, line);
            let expected = format!(":irc.test {expected}");
            assert!(
                lines.iter().any(|sent| sent.starts_with(&expected)),
                "{line}: {lines:?}"
            );
            assert!(state.take_actions().is_empty(), "{line}");
        }
    }

    #[test]
    fn a_member_without_operator_status_cannot_change_the_channel() {
        let mut state = server();
        run(&mut state, 1, "MODE #room +t");
        for line in [
            "MODE #room +m",
            "MODE #room +b x",
            "KICK #room alice",
            "TOPIC #room :x",
        ] {
            let lines = run(&mut state, 2, line);
            assert!(
                lines[0].starts_with(":irc.test 482 bob #room :"),
                "{line}: {lines:?}"
            );
        }
        assert_eq!(state.find_channel("#room").unwrap().members.len(), 2);
    }

    #[test]
    fn the_lockout_key_follows_the_certificate_or_else_the_address() {
        let mut someone = user(1, "alice");
        assert_eq!(oper_attempt_key(&someone), "host:203.0.113.7");
        someone.fingerprint = Some([0x0a; 32]);
        assert_eq!(
            oper_attempt_key(&someone),
            format!("fp:{}", "0a".repeat(32))
        );
        assert_eq!(hex_fingerprint(&[0xff; 32]), "ff".repeat(32));
    }

    #[test]
    fn channel_names_that_are_not_utf8_never_reach_a_shared_channel() {
        let mut state = server();
        let send = |state: &mut ServerState, conn, command: &str, name: &[u8]| {
            let params = vec![name.to_vec(), b"hi".to_vec()];
            let command = crate::message::Command::Named(command.to_owned());
            state.handle(conn, Message::new(command, params), NOW);
            state.take_outbox()
        };
        for (conn, name) in [
            (1, &b"#\xff"[..]),
            (2, b"#\xfe"),
            (2, "#\u{fffd}".as_bytes()),
        ] {
            let sent = send(&mut state, conn, "JOIN", name);
            assert_eq!(sent.len(), 1);
            assert!(sent[0].line.starts_with(b":irc.test 403 "), "{name:?}");
        }
        assert_eq!(state.channels.len(), 1, "only the fixture's #room exists");
        for command in ["PRIVMSG", "TOPIC", "PART"] {
            let sent = send(&mut state, 1, command, b"#\xfd");
            assert!(sent.iter().all(|outbound| outbound.conn == 1), "{command}");
        }
    }
}

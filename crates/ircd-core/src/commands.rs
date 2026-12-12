//! Channel, mode, query, and operator command handlers.

use std::collections::HashSet;
use std::str;

use crate::casemap;
use crate::limit;
use crate::mask;
use crate::message::{Command, Message};
use crate::numeric::*;
use crate::proto;
use crate::state::{
    Action, Channel, ChannelModes, CloseReason, MaskEntry, Membership, ServerState,
    UnavailableKind, User,
};

struct ModeChange {
    adding: bool,
    flag: char,
    argument: Option<String>,
}

impl ServerState {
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
        for (index, channel_bytes) in channel_list.split(|byte| *byte == b',').enumerate() {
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
        let key = key_bytes
            .and_then(|value| str::from_utf8(value).ok())
            .map(str::to_owned);

        let mut created = false;
        if let Some(channel) = self.channels.get(&folded) {
            if let Some(expected) = &channel.key
                && key.as_deref() != Some(expected.as_str())
            {
                self.numeric(conn, ERR_BADCHANNELKEY, vec![channel_bytes.to_vec()]);
                return;
            }
            let invited =
                channel.invited.contains(&user_id) || self.matches_invite_mask(channel, &user);
            if self.is_banned(channel, &user) && !invited {
                self.numeric(conn, ERR_BANNEDFROMCHAN, vec![channel_bytes.to_vec()]);
                return;
            }
            if channel.modes.invite_only && !invited {
                self.numeric(conn, ERR_INVITEONLYCHAN, vec![channel_bytes.to_vec()]);
                return;
            }
            if channel
                .limit
                .is_some_and(|limit| channel.members.len() >= limit as usize)
            {
                self.numeric(conn, ERR_CHANNELISFULL, vec![channel_bytes.to_vec()]);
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

        let join = Message::with_prefix(
            user.prefix().into_bytes(),
            Command::Named("JOIN".to_owned()),
            vec![display.clone().into_bytes()],
        );
        self.send_to_channel(&folded, &join, None);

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
        for channel in channels.split(|byte| *byte == b',') {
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
            self.numeric(conn, ERR_NOTONCHANNEL, vec![channel_bytes.to_vec()]);
            return;
        }
        let Some(user) = self.users.get(&user_id) else {
            return;
        };
        let part = Message::with_prefix(
            user.prefix().into_bytes(),
            Command::Named("PART".to_owned()),
            vec![channel.name.clone().into_bytes(), reason.to_vec()],
        );
        self.send_to_channel(&folded, &part, None);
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
            self.numeric(conn, ERR_NOTONCHANNEL, vec![channel_bytes.to_vec()]);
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
        let Some(user) = self.users.get(&user_id) else {
            return;
        };
        let notice = Message::with_prefix(
            user.prefix().into_bytes(),
            Command::Named("TOPIC".to_owned()),
            vec![display.into_bytes(), topic.into_bytes()],
        );
        self.send_to_channel(&folded, &notice, None);
    }

    fn send_names(&mut self, conn: u64, folded: &str) {
        let Some(user_id) = self.connections.get(&conn).and_then(|state| state.user_id) else {
            return;
        };
        let Some(channel) = self.channels.get(folded) else {
            return;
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
        if secret && !requester_is_member {
            self.numeric(
                conn,
                RPL_ENDOFNAMES,
                vec![channel_name.into_bytes(), b"End of /NAMES list".to_vec()],
            );
            return;
        }
        let symbol = if secret {
            '@'
        } else if private {
            '*'
        } else {
            '='
        };
        let mut entries: Vec<String> = Vec::new();
        if anonymous && !requester_is_member {
            // The channel is invisible to non-members.
        } else if anonymous {
            if let Some(user) = self.users.get(&user_id) {
                let membership = channel.members.get(&user_id).copied().unwrap_or_default();
                entries.push(format!("{}{}", membership.prefix(), user.nick));
            }
        } else {
            for (member_id, membership) in &members {
                if let Some(member) = self.users.get(member_id) {
                    entries.push(format!("{}{}", membership.prefix(), member.nick));
                }
            }
        }
        let header = format!("{symbol}{channel_name}");
        let mut chunk = String::new();
        for entry in entries {
            if !chunk.is_empty() && chunk.len() + 1 + entry.len() > 300 {
                self.numeric(
                    conn,
                    RPL_NAMREPLY,
                    vec![header.clone().into_bytes(), chunk.clone().into_bytes()],
                );
                chunk.clear();
            }
            if !chunk.is_empty() {
                chunk.push(' ');
            }
            chunk.push_str(&entry);
        }
        if !chunk.is_empty() {
            self.numeric(
                conn,
                RPL_NAMREPLY,
                vec![header.into_bytes(), chunk.into_bytes()],
            );
        }
        self.numeric(
            conn,
            RPL_ENDOFNAMES,
            vec![channel_name.into_bytes(), b"End of /NAMES list".to_vec()],
        );
    }

    pub(crate) fn handle_names(&mut self, conn: u64, message: &Message) {
        match message.param(0) {
            Some(channels) => {
                for channel_bytes in channels.split(|byte| *byte == b',') {
                    let display = String::from_utf8_lossy(channel_bytes).into_owned();
                    let folded = casemap::fold_str(&display);
                    if self.channels.contains_key(&folded) {
                        self.send_names(conn, &folded);
                    } else {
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
                    self.send_names(conn, &channel);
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
            if channel.modes.secret && !member {
                continue;
            }
            let topic = if channel.modes.private && !member {
                "Prv".to_owned()
            } else {
                channel.topic.clone().unwrap_or_default()
            };
            rows.push((
                channel.name.clone(),
                channel.members.len().to_string(),
                topic,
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
        let display = String::from_utf8_lossy(channel_bytes).into_owned();
        let folded = casemap::fold_str(&display);
        if let Some(channel) = self.channels.get(&folded) {
            let Some(membership) = channel.members.get(&sender_id).copied() else {
                self.numeric(conn, ERR_NOTONCHANNEL, vec![channel_bytes.to_vec()]);
                return;
            };
            if channel.modes.invite_only && !membership.is_op && !membership.is_creator {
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
            self.numeric(conn, ERR_NOTONCHANNEL, vec![channel_bytes.to_vec()]);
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
            let kick = Message::with_prefix(
                sender.prefix().into_bytes(),
                Command::Named("KICK".to_owned()),
                vec![
                    display.into_bytes(),
                    target.nick.clone().into_bytes(),
                    comment.into_bytes(),
                ],
            );
            self.send_to_channel(&folded, &kick, None);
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
        let mut adding = true;
        let mut changed = false;
        let mut unknown = false;
        if let Some(mode_bytes) = message.param(1) {
            for byte in mode_bytes {
                match byte {
                    b'+' => adding = true,
                    b'-' => adding = false,
                    _ => {
                        let flag = *byte as char;
                        let Some(stored) = self.user_for_conn(conn).map(|u| u.id) else {
                            return;
                        };
                        let Some(state_user) = self.users.get_mut(&stored) else {
                            return;
                        };
                        match flag {
                            'i' => {
                                state_user.modes.invisible = adding;
                                changed = true;
                            }
                            'w' => {
                                state_user.modes.wallops = adding;
                                changed = true;
                            }
                            's' => {
                                state_user.modes.server_notices = adding;
                                changed = true;
                            }
                            'o' => {
                                if !adding {
                                    state_user.modes.oper = false;
                                    changed = true;
                                }
                            }
                            'O' => {
                                if !adding {
                                    state_user.modes.local_oper = false;
                                    changed = true;
                                }
                            }
                            'r' | 'a' | 'Z' => {}
                            _ => unknown = true,
                        }
                    }
                }
            }
        }
        if unknown {
            self.numeric(conn, ERR_UMODEUNKNOWNFLAG, Vec::new());
        }
        if changed && let Some(user) = self.user_for_conn(conn) {
            let modes = user.mode_string();
            let modes = if modes.starts_with('+') {
                modes
            } else {
                format!("+{modes}")
            };
            let notice = Message::with_prefix(
                user.prefix().into_bytes(),
                Command::Named("MODE".to_owned()),
                vec![user.nick.clone().into_bytes(), modes.into_bytes()],
            );
            self.send_to_conn(conn, &notice);
        }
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

        for change in changes {
            let applied = self.apply_mode_change(&folded, &prefix, &change, now);
            if applied {
                let mut params = vec![
                    channel_snapshot.name.clone().into_bytes(),
                    format!("{}{}", if change.adding { '+' } else { '-' }, change.flag)
                        .into_bytes(),
                ];
                if let Some(argument) = &change.argument {
                    params.push(argument.clone().into_bytes());
                }
                let notice = Message::with_prefix(
                    prefix.clone().into_bytes(),
                    Command::Named("MODE".to_owned()),
                    params,
                );
                self.send_to_channel(&folded, &notice, None);
            }
        }
    }

    fn apply_mode_change(
        &mut self,
        folded: &str,
        actor: &str,
        change: &ModeChange,
        now: u64,
    ) -> bool {
        let Some(channel_snapshot) = self.channels.get(folded).cloned() else {
            return false;
        };
        match change.flag {
            'b' | 'e' | 'I' => {
                let Some(mask_text) = &change.argument else {
                    return false;
                };
                let masks_limit = self.config.limits.masks_per_channel;
                let Some(channel) = self.channels.get_mut(folded) else {
                    return false;
                };
                let list = match change.flag {
                    'b' => &mut channel.bans,
                    'e' => &mut channel.excepts,
                    _ => &mut channel.invite_masks,
                };
                if change.adding {
                    if list.len() >= masks_limit {
                        return false;
                    }
                    if !list.iter().any(|entry| entry.mask == *mask_text) {
                        list.push(MaskEntry {
                            mask: mask_text.clone(),
                            set_by: actor.to_owned(),
                            set_at: now,
                        });
                    }
                    true
                } else {
                    let before = list.len();
                    list.retain(|entry| entry.mask != *mask_text);
                    list.len() != before
                }
            }
            'o' | 'v' => {
                let Some(target_name) = &change.argument else {
                    return false;
                };
                let Some(target) = self.find_user(target_name).cloned() else {
                    return false;
                };
                let Some(channel) = self.channels.get_mut(folded) else {
                    return false;
                };
                let Some(member) = channel.members.get_mut(&target.id) else {
                    return false;
                };
                if change.flag == 'o' {
                    member.is_op = change.adding;
                } else {
                    member.has_voice = change.adding;
                }
                true
            }
            'k' => {
                if change.adding {
                    let Some(key) = &change.argument else {
                        return false;
                    };
                    if proto::validate_key(key.as_bytes()).is_err() {
                        return false;
                    }
                    let Some(channel) = self.channels.get_mut(folded) else {
                        return false;
                    };
                    if channel.key.is_some() {
                        return false;
                    }
                    channel.key = Some(key.clone());
                    true
                } else {
                    let Some(channel) = self.channels.get_mut(folded) else {
                        return false;
                    };
                    channel.key.take().is_some()
                }
            }
            'l' => {
                if change.adding {
                    let Some(limit) = change
                        .argument
                        .as_deref()
                        .and_then(|value| value.parse::<u32>().ok())
                    else {
                        return false;
                    };
                    if limit == 0 {
                        return false;
                    }
                    let Some(channel) = self.channels.get_mut(folded) else {
                        return false;
                    };
                    channel.limit = Some(limit);
                    true
                } else {
                    let Some(channel) = self.channels.get_mut(folded) else {
                        return false;
                    };
                    channel.limit.take().is_some()
                }
            }
            'a' => {
                if channel_snapshot.kind != crate::proto::ChannelKind::Local {
                    return false;
                }
                let Some(channel) = self.channels.get_mut(folded) else {
                    return false;
                };
                channel.modes.anonymous = change.adding;
                true
            }
            'p' => {
                if change.adding && channel_snapshot.modes.secret {
                    return false;
                }
                let Some(channel) = self.channels.get_mut(folded) else {
                    return false;
                };
                channel.modes.private = change.adding;
                true
            }
            's' => {
                let Some(channel) = self.channels.get_mut(folded) else {
                    return false;
                };
                channel.modes.secret = change.adding;
                if change.adding {
                    channel.modes.private = false;
                }
                true
            }
            'i' | 'm' | 'n' | 't' => {
                let Some(channel) = self.channels.get_mut(folded) else {
                    return false;
                };
                channel.modes.set(change.flag, change.adding)
            }
            'q' | 'r' | 'O' => false,
            _ => false,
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
        if let Some(channel) = self.channels.get(&folded) {
            for (member_id, membership) in &channel.members {
                if let Some(user) = self.users.get(member_id) {
                    if oper_only && !(user.modes.oper || user.modes.local_oper) {
                        continue;
                    }
                    reports.push(who_report(user, &channel.name, Some(*membership)));
                }
            }
        } else {
            let wildcard = mask_text == "0" || mask_text == "*";
            for user in self.users.values() {
                if oper_only && !(user.modes.oper || user.modes.local_oper) {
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
        for (channel, username, hostname, server, nick, flags, realname) in reports {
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
        for nick_bytes in target.split(|byte| *byte == b',') {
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
            if user.modes.oper || user.modes.local_oper {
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
            return;
        };
        let nick = String::from_utf8_lossy(nick_bytes).into_owned();
        let folded = casemap::fold_str(&nick);
        let count = message
            .param(1)
            .and_then(|bytes| str::from_utf8(bytes).ok())
            .and_then(|text| text.parse::<usize>().ok())
            .unwrap_or(usize::MAX);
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
        let users: Vec<(String, bool)> = self
            .users
            .values()
            .map(|user| (user.nick.clone(), user.modes.oper || user.modes.local_oper))
            .collect();
        for (nick, oper) in users {
            if oper {
                self.numeric(
                    conn,
                    RPL_TRACEOPERATOR,
                    vec![b"1".to_vec(), nick.into_bytes()],
                );
            } else {
                self.numeric(conn, RPL_TRACEUSER, vec![b"1".to_vec(), nick.into_bytes()]);
            }
        }
        self.numeric(
            conn,
            RPL_TRACESERVER,
            vec![
                b"1".to_vec(),
                b"0".to_vec(),
                self.config.server.name.clone().into_bytes(),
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
        if let Some(user) = self.users.get_mut(&user_id) {
            user.away = away;
        }
        if message.param(0).is_some() {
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
                let oper = if user.modes.oper || user.modes.local_oper {
                    "*"
                } else {
                    ""
                };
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
        if self
            .oper_backoff
            .get(&identity)
            .is_some_and(|until| *until > now)
        {
            self.numeric(conn, ERR_PASSWDMISMATCH, Vec::new());
            return;
        }
        let Some(operator) = self
            .config
            .operators
            .iter()
            .find(|operator| operator.name == name)
            .cloned()
        else {
            self.note_oper_failure(&identity, now);
            self.numeric(conn, ERR_PASSWDMISMATCH, Vec::new());
            return;
        };
        if !mask::matches(operator.host_mask.as_bytes(), identity.as_bytes()) {
            self.note_oper_failure(&identity, now);
            self.numeric(conn, ERR_NOOPERHOST, Vec::new());
            return;
        }
        match crate::auth::verify_password(password.as_str(), &operator.password_hash) {
            Ok(true) => {
                self.oper_failures.remove(&identity);
                self.oper_backoff.remove(&identity);
                let user_id = user.id;
                if let Some(stored) = self.users.get_mut(&user_id) {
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
            _ => {
                self.note_oper_failure(&identity, now);
                self.numeric(conn, ERR_PASSWDMISMATCH, Vec::new());
            }
        }
    }

    fn note_oper_failure(&mut self, identity: &str, now: u64) {
        let failures = self.oper_failures.entry(identity.to_owned()).or_insert(0);
        *failures += 1;
        if *failures >= 3 {
            let delay = 30 * u64::from(*failures).min(10);
            self.oper_backoff
                .insert(identity.to_owned(), now.saturating_add(delay));
        }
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

fn who_report(
    user: &User,
    channel: &str,
    membership: Option<Membership>,
) -> (String, String, String, String, String, String, String) {
    let mut flags = String::new();
    flags.push(if user.away.is_some() { 'G' } else { 'H' });
    if user.modes.oper || user.modes.local_oper {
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
            _ => {
                let flag = char::from(*byte);
                let takes_argument = matches!(flag, 'O' | 'o' | 'v' | 'k' | 'l' | 'b' | 'e' | 'I');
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

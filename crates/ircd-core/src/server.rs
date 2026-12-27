//! Command dispatch, registration, and messaging handlers.

use std::str;

use crate::auth;
use crate::casemap;
use crate::limit;
use crate::mask;
use crate::message::{Command, Message};
use crate::numeric::*;
use crate::proto;
use crate::state::{
    CloseReason, ConnectionPhase, ConnectionState, NickHistoryEntry, ServerState, UnavailableKind,
    User, UserModes,
};

struct CommandSpec {
    min_params: usize,
    registration_required: bool,
    registration_only: bool,
    oper_required: bool,
}

const fn spec(
    min_params: usize,
    registration_required: bool,
    registration_only: bool,
    oper_required: bool,
) -> CommandSpec {
    CommandSpec {
        min_params,
        registration_required,
        registration_only,
        oper_required,
    }
}

fn command_spec(name: &str) -> Option<CommandSpec> {
    Some(match name {
        "PASS" => spec(1, false, true, false),
        "NICK" => spec(0, false, false, false),
        "USER" => spec(4, false, true, false),
        "QUIT" => spec(0, false, false, false),
        "PING" => spec(0, false, false, false),
        "PONG" => spec(0, false, false, false),
        "ERROR" => spec(0, false, false, false),
        "OPER" => spec(2, true, false, false),
        "MODE" => spec(1, true, false, false),
        "JOIN" => spec(1, true, false, false),
        "PART" => spec(1, true, false, false),
        "TOPIC" => spec(1, true, false, false),
        "NAMES" => spec(0, true, false, false),
        "LIST" => spec(0, true, false, false),
        "INVITE" => spec(2, true, false, false),
        "KICK" => spec(2, true, false, false),
        "PRIVMSG" | "NOTICE" => spec(0, true, false, false),
        "MOTD" | "LUSERS" | "VERSION" | "STATS" | "LINKS" | "TIME" | "ADMIN" | "INFO" | "WHO"
        | "WHOIS" | "WHOWAS" | "TRACE" | "AWAY" | "ISON" | "USERHOST" => {
            spec(0, true, false, false)
        }
        "KILL" => spec(2, true, false, true),
        "WALLOPS" => spec(1, true, false, true),
        "REHASH" => spec(0, true, false, true),
        "DIE" => spec(0, true, false, true),
        "RESTART" => spec(0, true, false, true),
        "CONNECT" | "SQUIT" => spec(1, true, false, true),
        "SUMMON" | "USERS" => spec(0, true, false, false),
        "SERVICE" | "SERVLIST" | "SQUERY" => spec(0, true, false, false),
        _ => return None,
    })
}

impl ServerState {
    /// Dispatch one parsed client message.
    pub fn handle(&mut self, conn: u64, message: Message, now: u64) {
        let Some(connection) = self.connections.get_mut(&conn) else {
            return;
        };
        if connection.close_requested {
            return;
        }
        connection.last_activity = now;

        let command = match &message.command {
            Command::Named(name) => name.clone(),
            // Numerics never originate from clients.
            Command::Numeric(_) => return,
        };

        if !matches!(command.as_str(), "PONG" | "QUIT") && self.flooded(conn, &command, now) {
            return;
        }
        if self.prefix_mismatch(conn, &message) {
            return;
        }

        let Some(specification) = command_spec(&command) else {
            if self
                .connections
                .get(&conn)
                .is_some_and(ConnectionState::is_registered)
            {
                self.numeric(conn, ERR_UNKNOWNCOMMAND, vec![command.into_bytes()]);
            }
            return;
        };

        let registered = self
            .connections
            .get(&conn)
            .is_some_and(ConnectionState::is_registered);
        if specification.registration_required && !registered {
            self.numeric(conn, ERR_NOTREGISTERED, Vec::new());
            return;
        }
        if specification.registration_only && registered {
            self.numeric(conn, ERR_ALREADYREGISTRED, Vec::new());
            return;
        }
        if message.params.len() < specification.min_params {
            self.numeric(conn, ERR_NEEDMOREPARAMS, vec![command.into_bytes()]);
            return;
        }
        if specification.oper_required && !self.is_oper(conn) {
            self.numeric(conn, ERR_NOPRIVILEGES, Vec::new());
            return;
        }

        let is_notice = command == "NOTICE";
        match command.as_str() {
            "PASS" => self.handle_pass(conn, &message),
            "NICK" => self.handle_nick(conn, &message, now),
            "USER" => self.handle_user(conn, &message, now),
            "QUIT" => self.handle_quit(conn, &message, now),
            "PING" => self.handle_ping(conn, &message),
            "PONG" => self.handle_pong(conn),
            "PRIVMSG" | "NOTICE" => self.handle_message(conn, &message, is_notice, now),
            "JOIN" => self.handle_join(conn, &message, now),
            "PART" => self.handle_part(conn, &message, now),
            "TOPIC" => self.handle_topic(conn, &message, now),
            "NAMES" => self.handle_names(conn, &message),
            "LIST" => self.handle_list(conn, &message),
            "INVITE" => self.handle_invite(conn, &message, now),
            "KICK" => self.handle_kick(conn, &message, now),
            "MODE" => self.handle_mode(conn, &message, now),
            "MOTD" => self.handle_motd(conn),
            "LUSERS" => self.handle_lusers(conn),
            "VERSION" => self.handle_version(conn),
            "STATS" => self.handle_stats(conn, &message, now),
            "LINKS" => self.handle_links(conn),
            "TIME" => self.handle_time(conn, now),
            "ADMIN" => self.handle_admin(conn),
            "INFO" => self.handle_info(conn),
            "WHO" => self.handle_who(conn, &message),
            "WHOIS" => self.handle_whois(conn, &message, now),
            "WHOWAS" => self.handle_whowas(conn, &message),
            "TRACE" => self.handle_trace(conn),
            "AWAY" => self.handle_away(conn, &message),
            "ISON" => self.handle_ison(conn, &message),
            "USERHOST" => self.handle_userhost(conn, &message),
            "OPER" => self.handle_oper(conn, &message, now),
            "KILL" => self.handle_kill(conn, &message, now),
            "WALLOPS" => self.handle_wallops(conn, &message),
            "REHASH" => self.handle_rehash(conn),
            "DIE" => self.handle_die(conn),
            "RESTART" => self.handle_restart(conn),
            "CONNECT" | "SQUIT" => self.numeric(
                conn,
                ERR_NOSUCHSERVER,
                vec![message.param(0).unwrap_or_default().to_vec()],
            ),
            "SUMMON" => self.numeric(conn, ERR_SUMMONDISABLED, Vec::new()),
            "USERS" => self.numeric(conn, ERR_USERSDISABLED, Vec::new()),
            "SERVICE" | "SERVLIST" | "SQUERY" => {
                self.numeric(conn, ERR_UNKNOWNCOMMAND, vec![command.into_bytes()]);
            }
            "ERROR" => {}
            _ => {}
        }
    }

    fn flooded(&mut self, conn: u64, command: &str, now: u64) -> bool {
        let enabled = self.config.flood.enabled;
        if !enabled {
            return false;
        }
        let is_oper = self
            .user_for_conn(conn)
            .is_some_and(|user| user.modes.oper || user.modes.local_oper);
        if self.config.flood.exempt_operators && is_oper {
            return false;
        }
        let cost = match command {
            "WHO" | "LIST" | "NAMES" => 2.0,
            _ => 1.0,
        };
        self.connections
            .get_mut(&conn)
            .is_none_or(|connection| !connection.flood.try_consume(now, cost))
    }

    fn prefix_mismatch(&self, conn: u64, message: &Message) -> bool {
        let Some(prefix) = &message.prefix else {
            return false;
        };
        let nick = self
            .connections
            .get(&conn)
            .and_then(|connection| connection.pending_nick.as_deref())
            .or_else(|| self.user_for_conn(conn).map(|user| user.nick.as_str()));
        nick.is_none_or(|nick| !casemap::eq(prefix, nick.as_bytes()))
    }

    /// Whether a connection belongs to an operator.
    #[must_use]
    pub fn is_oper(&self, conn: u64) -> bool {
        self.user_for_conn(conn)
            .is_some_and(|user| user.modes.oper || user.modes.local_oper)
    }

    fn handle_pass(&mut self, conn: u64, message: &Message) {
        let value = message.param(0).unwrap_or_default();
        if let Some(connection) = self.connections.get_mut(&conn) {
            connection.password = Some(zeroize::Zeroizing::new(
                String::from_utf8_lossy(value).into_owned(),
            ));
        }
    }

    fn handle_nick(&mut self, conn: u64, message: &Message, now: u64) {
        let Some(raw) = message.param(0) else {
            self.numeric(conn, ERR_NONICKNAMEGIVEN, Vec::new());
            return;
        };
        let Ok(nick) = str::from_utf8(raw) else {
            self.numeric(conn, ERR_ERRONEUSNICKNAME, vec![raw.to_vec()]);
            return;
        };
        if proto::validate_nick(raw, self.config.limits.nick_length).is_err() {
            self.numeric(conn, ERR_ERRONEUSNICKNAME, vec![raw.to_vec()]);
            return;
        }
        let folded = casemap::fold_str(nick);
        let current_user = self.user_for_conn(conn).map(|user| user.id);
        if let Some(owner) = self.users_by_nick.get(&folded).copied()
            && Some(owner) != current_user
        {
            // Defer a collision with the same client certificate to
            // `try_register`, which replaces the old session only once the new
            // connection has sent both NICK and USER. A first NICK alone must
            // not displace a live session.
            let owner_conn = self.users.get(&owner).map(|user| user.conn);
            let shares_credential = current_user.is_none()
                && owner_conn.is_some_and(|owner_conn| self.shares_credential(conn, owner_conn));
            if !shares_credential {
                self.numeric(conn, ERR_NICKNAMEINUSE, vec![raw.to_vec()]);
                return;
            }
        }
        if self.is_unavailable(nick, UnavailableKind::Nick, now) {
            self.numeric(conn, ERR_UNAVAILRESOURCE, vec![raw.to_vec()]);
            return;
        }

        if let Some(user_id) = current_user {
            let Some(stored) = self.users.get(&user_id) else {
                return;
            };
            let previous_nick = stored.nick.clone();
            let previous_folded = stored.nick_folded.clone();
            let previous_prefix = stored.prefix();
            let previous_username = stored.username.clone();
            let previous_hostname = stored.hostname.clone();
            let previous_realname = stored.realname.clone();

            if previous_nick == nick {
                return;
            }
            // A change of letter case only keeps the same identity: it is
            // announced, but leaves no WHOWAS entry for a nick still in use.
            let case_only = previous_folded == folded;

            if let Some(user) = self.users.get_mut(&user_id) {
                user.nick = nick.to_owned();
                user.nick_folded = folded.clone();
            }
            self.users_by_nick.remove(&previous_folded);
            self.users_by_nick.insert(folded, user_id);
            if !case_only {
                self.record_history(
                    previous_folded,
                    NickHistoryEntry {
                        nick: previous_nick,
                        username: previous_username,
                        hostname: previous_hostname,
                        realname: previous_realname,
                        left_at: now,
                    },
                );
            }
            let notice = Message::with_prefix(
                previous_prefix.into_bytes(),
                Command::Named("NICK".to_owned()),
                vec![nick.as_bytes().to_vec()],
            );
            self.send_to_common_channels(user_id, &notice, true);
        } else {
            if let Some(connection) = self.connections.get_mut(&conn) {
                connection.pending_nick = Some(nick.to_owned());
            }
            self.try_register(conn, now);
        }
    }

    fn handle_user(&mut self, conn: u64, message: &Message, now: u64) {
        let Some(username_bytes) = message.param(0) else {
            return;
        };
        if proto::validate_username(username_bytes).is_err() {
            self.numeric(conn, ERR_NEEDMOREPARAMS, vec![b"USER".to_vec()]);
            return;
        }
        let username = String::from_utf8_lossy(username_bytes).into_owned();
        let realname_bytes = message.param(3).unwrap_or_default();
        if realname_bytes.len() > limit::MAX_REALNAME_LENGTH {
            self.numeric(conn, ERR_NEEDMOREPARAMS, vec![b"USER".to_vec()]);
            return;
        }
        let realname = String::from_utf8_lossy(realname_bytes).into_owned();
        let mode_bits = message
            .param(1)
            .and_then(|bytes| str::from_utf8(bytes).ok())
            .and_then(|text| text.parse::<u32>().ok())
            .unwrap_or(0);

        if let Some(connection) = self.connections.get_mut(&conn) {
            let tls = connection.tls;
            connection.pending_username = Some(username);
            connection.pending_realname = Some(realname);
            connection.pending_modes = UserModes {
                invisible: mode_bits & 8 != 0,
                wallops: mode_bits & 4 != 0,
                tls,
                ..UserModes::default()
            };
        }
        self.try_register(conn, now);
    }

    fn try_register(&mut self, conn: u64, now: u64) {
        let Some(connection) = self.connections.get(&conn) else {
            return;
        };
        let (Some(nick), Some(username)) = (
            connection.pending_nick.clone(),
            connection.pending_username.clone(),
        ) else {
            return;
        };
        let realname = connection.pending_realname.clone().unwrap_or_default();
        let modes = connection.pending_modes;
        let fingerprint = connection.fingerprint;
        let hostname = connection.peer_host.clone();
        // Still the scrubbing type: a plain copy would outlive the check.
        let password = connection.password.clone();

        if proto::validate_nick(nick.as_bytes(), self.config.limits.nick_length).is_err() {
            self.numeric(conn, ERR_ERRONEUSNICKNAME, vec![nick.into_bytes()]);
            return;
        }
        let folded = casemap::fold_str(&nick);
        if let Some(owner) = self.users_by_nick.get(&folded).copied() {
            let owner_conn = self.users.get(&owner).map(|user| user.conn);
            if !owner_conn.is_some_and(|owner_conn| self.shares_credential(conn, owner_conn)) {
                self.numeric(conn, ERR_NICKNAMEINUSE, vec![nick.into_bytes()]);
                return;
            }
        }
        if self.is_unavailable(&nick, UnavailableKind::Nick, now) {
            self.numeric(conn, ERR_UNAVAILRESOURCE, vec![nick.into_bytes()]);
            return;
        }
        if let Some(hash) = &self.config.server.password_hash {
            let Some(password) = password else {
                self.numeric(conn, ERR_PASSWDMISMATCH, Vec::new());
                self.request_close(conn, CloseReason::AuthenticationFailed);
                return;
            };
            match auth::verify_password(&password, hash) {
                Ok(true) => {}
                _ => {
                    self.numeric(conn, ERR_PASSWDMISMATCH, Vec::new());
                    self.request_close(conn, CloseReason::AuthenticationFailed);
                    return;
                }
            }
        }

        // A client certificate identifies its holder. Registration from the
        // same certificate replaces any older live session, so a reconnect
        // cannot be blocked by the stale transport of a previous connection.
        for replaced in self.credential_siblings(conn) {
            self.replace_session(replaced, now);
        }

        let user_id = self.next_user_id;
        self.next_user_id += 1;
        let user = User {
            id: user_id,
            nick: nick.clone(),
            nick_folded: folded.clone(),
            username: format!("~{username}"),
            realname,
            hostname,
            modes,
            away: None,
            channels: std::collections::BTreeSet::new(),
            conn,
            registered_at: now,
            last_message_at: now,
            fingerprint,
        };
        self.users.insert(user_id, user);
        self.users_by_nick.insert(folded, user_id);
        if let Some(connection) = self.connections.get_mut(&conn) {
            connection.phase = ConnectionPhase::Registered;
            connection.user_id = Some(user_id);
            connection.registered_at = Some(now);
            connection.pending_nick = None;
            connection.pending_username = None;
            connection.pending_realname = None;
            connection.password = None;
            connection.ping_sent_at = None;
        }
        self.send_welcome(conn);
    }

    fn send_welcome(&mut self, conn: u64) {
        let Some(user) = self.user_for_conn(conn).cloned() else {
            return;
        };
        let server = self.config.server.name.clone();
        let version = env!("CARGO_PKG_VERSION");
        self.numeric(
            conn,
            RPL_WELCOME,
            vec![format!("Welcome to the Internet Relay Network {}", user.prefix()).into_bytes()],
        );
        self.numeric(
            conn,
            RPL_YOURHOST,
            vec![format!("Your host is {server}, running version {version}").into_bytes()],
        );
        self.numeric(
            conn,
            RPL_CREATED,
            vec![format!("This server was created {}", self.started_at).into_bytes()],
        );
        self.numeric(
            conn,
            RPL_MYINFO,
            vec![
                server.into_bytes(),
                version.as_bytes().to_vec(),
                b"iwOorsZa".to_vec(),
                b"ovaimnpstklbeI".to_vec(),
            ],
        );
        self.numeric(
            conn,
            RPL_ISUPPORT,
            vec![
                format!(
                    "CASEMAPPING=rfc1459 CHANNELLEN=50 NICKLEN={} CHANTYPES=#&+ PREFIX=(ov)@+ CHANMODES=beI,k,l,aimnpst",
                    self.config.limits.nick_length
                )
                .into_bytes(),
                b"are supported by this server".to_vec(),
            ],
        );
        self.send_lusers(conn);
        self.send_motd(conn);
    }

    pub(crate) fn send_lusers(&mut self, conn: u64) {
        let users = self.user_count();
        let opers = self.oper_count();
        let unknown = self.unknown_connection_count();
        let channels = self.channel_count();
        self.numeric(
            conn,
            RPL_LUSERCLIENT,
            vec![format!("There are {users} users and 0 services on 1 servers").into_bytes()],
        );
        if opers > 0 {
            self.numeric(
                conn,
                RPL_LUSEROP,
                vec![
                    opers.to_string().into_bytes(),
                    b"operator(s) online".to_vec(),
                ],
            );
        }
        if unknown > 0 {
            self.numeric(
                conn,
                RPL_LUSERUNKNOWN,
                vec![
                    unknown.to_string().into_bytes(),
                    b"unknown connection(s)".to_vec(),
                ],
            );
        }
        if channels > 0 {
            self.numeric(
                conn,
                RPL_LUSERCHANNELS,
                vec![
                    channels.to_string().into_bytes(),
                    b"channels formed".to_vec(),
                ],
            );
        }
        self.numeric(
            conn,
            RPL_LUSERME,
            vec![format!("I have {users} clients and 1 servers").into_bytes()],
        );
    }

    pub(crate) fn send_motd(&mut self, conn: u64) {
        if self.motd.is_empty() {
            self.numeric(conn, ERR_NOMOTD, Vec::new());
            return;
        }
        let server = self.config.server.name.clone();
        self.numeric(
            conn,
            RPL_MOTDSTART,
            vec![format!("- {server} Message of the day -").into_bytes()],
        );
        for line in self.motd.clone() {
            self.numeric(conn, RPL_MOTD, vec![format!("- {line}").into_bytes()]);
        }
        self.numeric(conn, RPL_ENDOFMOTD, vec![b"End of /MOTD command".to_vec()]);
    }

    fn handle_ping(&mut self, conn: u64, message: &Message) {
        let Some(origin) = message.param(0) else {
            self.numeric(conn, ERR_NOORIGIN, Vec::new());
            return;
        };
        let reply = Message::with_prefix(
            self.config.server.name.clone().into_bytes(),
            Command::Named("PONG".to_owned()),
            // RFC 2812: the server that answers, then the token it was sent.
            vec![
                self.config.server.name.clone().into_bytes(),
                origin.to_vec(),
            ],
        );
        self.send_to_conn(conn, &reply);
    }

    fn handle_pong(&mut self, conn: u64) {
        if let Some(connection) = self.connections.get_mut(&conn) {
            connection.ping_sent_at = None;
        }
    }

    fn handle_quit(&mut self, conn: u64, message: &Message, now: u64) {
        let reason = message
            .param(0)
            // The marker separates a user's own text from reasons the server
            // generates (ping timeout, KILL), which a user could otherwise
            // imitate.
            .map(|bytes| format!("Quit: {}", String::from_utf8_lossy(bytes)))
            .unwrap_or_else(|| "Client Quit".to_owned());
        self.note_close_reason(conn, CloseReason::ClientQuit);
        self.disconnect(conn, now, &reason);
    }

    fn handle_message(&mut self, conn: u64, message: &Message, is_notice: bool, now: u64) {
        let Some(user) = self.user_for_conn(conn) else {
            return;
        };
        let sender_id = user.id;
        let source = user.prefix().into_bytes();

        let Some(targets) = message.param(0) else {
            self.error(
                conn,
                is_notice,
                ERR_NORECIPIENT,
                vec![b"No recipient given".to_vec()],
            );
            return;
        };
        let Some(text) = message.param(1) else {
            self.error(conn, is_notice, ERR_NOTEXTTOSEND, Vec::new());
            return;
        };
        let target_list: Vec<&[u8]> = targets
            .split(|byte| *byte == b',')
            .filter(|target| !target.is_empty())
            .collect();
        if target_list.is_empty() {
            self.error(conn, is_notice, ERR_NORECIPIENT, Vec::new());
            return;
        }
        if target_list.len() > self.config.limits.targets_per_message {
            self.error(
                conn,
                is_notice,
                ERR_TOOMANYTARGETS,
                vec![targets.to_vec(), b"Too many recipients".to_vec()],
            );
            return;
        }

        if let Some(user) = self.users.get_mut(&sender_id) {
            user.last_message_at = now;
        }

        for target in target_list {
            self.deliver_target(conn, sender_id, &source, target, text, is_notice);
        }
    }

    fn deliver_target(
        &mut self,
        conn: u64,
        sender_id: u64,
        source: &[u8],
        target: &[u8],
        text: &[u8],
        is_notice: bool,
    ) {
        let command = if is_notice { "NOTICE" } else { "PRIVMSG" };
        // Channel names may legally contain `*` and `?`; an existing channel
        // is always a channel, never a host mask.
        let is_channel = self
            .channels
            .contains_key(&casemap::fold_str(&String::from_utf8_lossy(target)));
        let is_mask = !is_channel
            && target
                .first()
                .is_some_and(|byte| matches!(byte, b'$' | b'#'))
            && target.iter().any(|byte| matches!(byte, b'*' | b'?'));
        if is_mask {
            if !self.is_oper(conn) {
                self.error(conn, is_notice, ERR_NOPRIVILEGES, Vec::new());
                return;
            }
            let Some(last_dot) = target.iter().rposition(|byte| *byte == b'.') else {
                self.error(conn, is_notice, ERR_NOTOPLEVEL, vec![target.to_vec()]);
                return;
            };
            if target[last_dot + 1..]
                .iter()
                .any(|byte| matches!(byte, b'*' | b'?'))
            {
                self.error(conn, is_notice, ERR_WILDTOPLEVEL, vec![target.to_vec()]);
                return;
            }
            let pattern = &target[1..];
            let matching: Vec<u64> = self
                .users
                .values()
                .filter(|user| {
                    let value = if target[0] == b'$' {
                        self.config.server.name.as_bytes()
                    } else {
                        user.hostname.as_bytes()
                    };
                    mask::matches(pattern, value)
                })
                .map(|user| user.id)
                .collect();
            let message = Message::with_prefix(
                source.to_vec(),
                Command::Named(command.to_owned()),
                vec![target.to_vec(), text.to_vec()],
            );
            for user_id in matching {
                self.send_to_user(user_id, &message);
            }
            return;
        }

        if target
            .first()
            .is_some_and(|byte| matches!(byte, b'#' | b'&' | b'+' | b'!'))
        {
            if target[0] == b'!' {
                self.error(conn, is_notice, ERR_NOSUCHCHANNEL, vec![target.to_vec()]);
                return;
            }
            let folded = casemap::fold_str(&String::from_utf8_lossy(target));
            let Some(channel) = self.channels.get(&folded) else {
                self.error(conn, is_notice, ERR_NOSUCHCHANNEL, vec![target.to_vec()]);
                return;
            };
            let membership = channel.members.get(&sender_id).copied();
            let sender = self.users.get(&sender_id).cloned();
            let refusal = if membership.is_none() && channel.modes.hides_channel() {
                ERR_NOSUCHCHANNEL
            } else {
                ERR_CANNOTSENDTOCHAN
            };
            if let Some(sender) = &sender {
                if channel.modes.no_external && membership.is_none() {
                    self.error(conn, is_notice, refusal, vec![target.to_vec()]);
                    return;
                }
                if channel.modes.moderated && !membership.is_some_and(|member| member.may_speak()) {
                    self.error(conn, is_notice, refusal, vec![target.to_vec()]);
                    return;
                }
                if self.is_banned(channel, sender)
                    && !membership.is_some_and(|member| member.may_speak())
                {
                    self.error(conn, is_notice, refusal, vec![target.to_vec()]);
                    return;
                }
            }
            let displayed = channel.name.clone();
            let anonymous = channel.modes.anonymous;
            let prefix = if anonymous {
                b"anonymous!anonymous@anonymous.".to_vec()
            } else {
                source.to_vec()
            };
            let message = Message::with_prefix(
                prefix,
                Command::Named(command.to_owned()),
                vec![displayed.into_bytes(), text.to_vec()],
            );
            self.send_to_channel(&folded, &message, Some(sender_id));
            return;
        }

        if target.contains(&b'!') && target.contains(&b'@') {
            let matching: Vec<u64> = self
                .users
                .values()
                .filter(|user| mask::matches(target, user.prefix().as_bytes()))
                .map(|user| user.id)
                .collect();
            match matching.len() {
                0 => self.error(conn, is_notice, ERR_NOSUCHNICK, vec![target.to_vec()]),
                1 => {
                    let message = Message::with_prefix(
                        source.to_vec(),
                        Command::Named(command.to_owned()),
                        vec![target.to_vec(), text.to_vec()],
                    );
                    self.send_to_user(matching[0], &message);
                }
                _ => self.error(
                    conn,
                    is_notice,
                    ERR_TOOMANYTARGETS,
                    vec![target.to_vec(), b"Duplicate recipients".to_vec()],
                ),
            }
            return;
        }

        if target.contains(&b'@') {
            let Some(at) = target.iter().rposition(|byte| *byte == b'@') else {
                return;
            };
            let user_part = &target[..at];
            let server_part = &target[at + 1..];
            if !casemap::eq(server_part, self.config.server.name.as_bytes()) {
                self.error(
                    conn,
                    is_notice,
                    ERR_NOSUCHSERVER,
                    vec![server_part.to_vec()],
                );
                return;
            }
            let nick_bytes = user_part
                .split(|byte| *byte == b'%')
                .next()
                .unwrap_or(user_part);
            let Some(recipient) = self.find_user(&String::from_utf8_lossy(nick_bytes)) else {
                self.error(conn, is_notice, ERR_NOSUCHNICK, vec![target.to_vec()]);
                return;
            };
            self.deliver_to_nick(conn, recipient.clone(), source, command, text, is_notice);
            return;
        }

        let Some(recipient) = self.find_user(&String::from_utf8_lossy(target)).cloned() else {
            self.error(conn, is_notice, ERR_NOSUCHNICK, vec![target.to_vec()]);
            return;
        };
        self.deliver_to_nick(conn, recipient, source, command, text, is_notice);
    }

    fn deliver_to_nick(
        &mut self,
        conn: u64,
        recipient: User,
        source: &[u8],
        command: &str,
        text: &[u8],
        is_notice: bool,
    ) {
        if !is_notice && let Some(away) = &recipient.away {
            self.numeric(
                conn,
                RPL_AWAY,
                vec![
                    recipient.nick.clone().into_bytes(),
                    away.clone().into_bytes(),
                ],
            );
        }
        let message = Message::with_prefix(
            source.to_vec(),
            Command::Named(command.to_owned()),
            vec![recipient.nick.clone().into_bytes(), text.to_vec()],
        );
        self.send_to_user(recipient.id, &message);
    }

    fn error(&mut self, conn: u64, is_notice: bool, code: u16, params: Vec<Vec<u8>>) {
        if !is_notice {
            self.numeric(conn, code, params);
        }
    }
}

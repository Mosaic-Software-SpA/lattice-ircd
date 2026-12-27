//! Command dispatch, registration, and messaging handlers.

use std::str;

use crate::auth;
use crate::casemap;
use crate::mask;
use crate::message::{Command, Message};
use crate::numeric::*;
use crate::proto;
use crate::rules;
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
        let own_nick = self
            .connections
            .get(&conn)
            .and_then(|connection| connection.pending_nick.as_deref())
            .or_else(|| self.user_for_conn(conn).map(|user| user.nick.as_str()));
        if rules::prefix_mismatch(message.prefix.as_deref(), own_nick) {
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
        let is_oper = self.is_oper(conn);
        if self.config.flood.exempt_operators && is_oper {
            return false;
        }
        let cost = rules::flood_cost(command);
        self.connections
            .get_mut(&conn)
            .is_none_or(|connection| !connection.flood.try_consume(now, cost))
    }

    /// Whether a connection belongs to an operator.
    #[must_use]
    pub fn is_oper(&self, conn: u64) -> bool {
        self.user_for_conn(conn)
            .is_some_and(|user| user.modes.is_operator())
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
        let Some(request) = rules::parse_user_request(
            username_bytes,
            message.param(1),
            message.param(3).unwrap_or_default(),
        ) else {
            self.numeric(conn, ERR_NEEDMOREPARAMS, vec![b"USER".to_vec()]);
            return;
        };

        if let Some(connection) = self.connections.get_mut(&conn) {
            let tls = connection.tls;
            connection.pending_username = Some(request.username);
            connection.pending_realname = Some(request.realname);
            connection.pending_modes = UserModes {
                invisible: request.invisible,
                wallops: request.wallops,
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
        let is_mask = !is_channel && rules::is_broadcast_mask(target);
        if is_mask {
            if !self.is_oper(conn) {
                self.error(conn, is_notice, ERR_NOPRIVILEGES, Vec::new());
                return;
            }
            if let Some(code) = rules::broadcast_mask_refusal(target) {
                self.error(conn, is_notice, code, vec![target.to_vec()]);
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
            let refusal = self
                .users
                .get(&sender_id)
                .and_then(|sender| rules::speech_refusal(channel, sender));
            if let Some(code) = refusal {
                self.error(conn, is_notice, code, vec![target.to_vec()]);
                return;
            }
            let displayed = channel.name.clone();
            let anonymous = channel.modes.anonymous;
            let prefix = if anonymous {
                crate::state::ANONYMOUS_PREFIX.to_vec()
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

        if let Some((nick_bytes, server_part)) = rules::split_server_target(target) {
            if !casemap::eq(server_part, self.config.server.name.as_bytes()) {
                self.error(
                    conn,
                    is_notice,
                    ERR_NOSUCHSERVER,
                    vec![server_part.to_vec()],
                );
                return;
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{NOW, config, hostile_values, run, server};

    const COMMANDS: [&str; 43] = [
        "PASS", "NICK", "USER", "PING", "PONG", "ERROR", "OPER", "MODE", "JOIN", "PART", "TOPIC",
        "NAMES", "LIST", "INVITE", "KICK", "PRIVMSG", "NOTICE", "MOTD", "LUSERS", "VERSION",
        "STATS", "LINKS", "TIME", "ADMIN", "INFO", "WHO", "WHOIS", "WHOWAS", "TRACE", "AWAY",
        "ISON", "USERHOST", "KILL", "WALLOPS", "REHASH", "DIE", "RESTART", "CONNECT", "SQUIT",
        "SUMMON", "USERS", "SERVICE", "QUIT",
    ];

    /// What must hold for anything the server sends, whatever it was sent.
    fn assert_well_formed(state: &mut ServerState, context: &str) {
        for outbound in state.take_outbox() {
            let line = &outbound.line;
            assert!(line.len() <= limit_of_a_line(), "{context}: too long");
            assert!(
                !line.iter().any(|byte| matches!(byte, 0 | b'\r' | b'\n')),
                "{context}"
            );
            let read = Message::parse(line).unwrap_or_else(|| panic!("{context}: {line:?}"));
            let Command::Numeric(code) = read.command else {
                continue;
            };
            let full = line.len() == limit_of_a_line();
            if (400..600).contains(&code) && !full {
                let expected = crate::numeric::standard_text(code).map(|(context, _)| context + 2);
                assert!(read.text().contains(&b' '), "{context}: no text in {code}");
                assert_eq!(
                    Some(read.params.len()),
                    expected,
                    "{context}: {code} fields moved"
                );
            }
        }
    }

    fn limit_of_a_line() -> usize {
        crate::limit::MAX_LINE_BYTES
    }

    #[test]
    fn every_command_survives_hostile_values_in_every_parameter() {
        let ordinary = [&b"#room"[..], b"bob", b"x", b"y"];
        let hostile = hostile_values();
        for command in COMMANDS {
            for as_operator in [false, true] {
                for position in 0..ordinary.len() {
                    for value in &hostile {
                        let mut params: Vec<Vec<u8>> = ordinary[..=position]
                            .iter()
                            .map(|param| param.to_vec())
                            .collect();
                        params[position].clone_from(value);
                        let mut state = server();
                        if let Some(alice) = state.users.get_mut(&1) {
                            alice.modes.oper = as_operator;
                        }
                        let context = format!("{command} {params:?}");
                        let message = Message::new(Command::Named(command.to_owned()), params);
                        state.handle(1, message, NOW);
                        assert_well_formed(&mut state, &context);
                        // Every index still agrees with every other one.
                        assert_eq!(state.users.len(), state.users_by_nick.len(), "{context}");
                        for (name, channel) in &state.channels {
                            assert!(!channel.members.is_empty(), "{context}: empty channel");
                            for member in channel.members.keys() {
                                assert!(state.users[member].channels.contains(name), "{context}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn registration_survives_hostile_values_and_never_half_completes() {
        for command in ["PASS", "NICK", "USER", "JOIN", "PRIVMSG", "OPER"] {
            for value in hostile_values() {
                let mut state = ServerState::new(config(), NOW, Vec::new()).unwrap();
                state.connect(1, "::1", true, None, NOW).unwrap();
                let message = Message::new(Command::Named(command.to_owned()), vec![value; 4]);
                state.handle(1, message, NOW);
                assert_well_formed(&mut state, command);
                assert_eq!(state.user_count(), 0, "{command}");
                assert!(!state.connection(1).unwrap().is_registered());
            }
        }
    }

    #[test]
    fn only_registration_commands_work_before_registration() {
        for command in COMMANDS {
            let mut state = ServerState::new(config(), NOW, Vec::new()).unwrap();
            state.connect(1, "192.0.2.1", true, None, NOW).unwrap();
            let lines = run(&mut state, 1, &format!("{command} a b c d"));
            let open = ["PASS", "NICK", "USER", "PING", "PONG", "ERROR", "QUIT"].contains(&command);
            let refused = lines
                .iter()
                .any(|line| line.starts_with(":irc.test 451 * :"));
            assert_eq!(refused, !open, "{command}: {lines:?}");
        }
    }

    #[test]
    fn unknown_commands_numerics_forged_prefixes_and_unknown_connections_do_nothing() {
        assert!(command_spec("").is_none() && command_spec("join").is_none());
        let mut state = server();
        assert_eq!(
            run(&mut state, 1, "NOSUCH x"),
            [":irc.test 421 alice NOSUCH :Unknown command"]
        );
        assert!(run(&mut state, 1, "001 alice").is_empty());
        assert!(run(&mut state, 1, ":bob JOIN #forged").is_empty());
        assert!(run(&mut state, 99, "JOIN #ghost").is_empty());
        assert_eq!(state.channel_count(), 1);
    }

    #[test]
    fn a_refused_nickname_or_user_command_says_why() {
        let mut state = server();
        for (line, expected) in [
            ("NICK", "431 alice :"),
            ("NICK :", "432 alice * :"),
            ("NICK 9lives", "432 alice 9lives :"),
            ("NICK :two words", "432 alice two :"),
            ("NICK waytoolongnick", "432 alice waytoolongnick :"),
            ("NICK anonymous", "432 alice anonymous :"),
            ("NICK BOB", "433 alice BOB :"),
            ("USER a b c d", "462 alice :"),
            ("PASS x", "462 alice :"),
            ("PING", "409 alice :"),
        ] {
            let lines = run(&mut state, 1, line);
            assert!(
                lines[0].starts_with(&format!(":irc.test {expected}")),
                "{line}: {lines:?}"
            );
            assert!(state.find_user("alice").is_some(), "{line}");
        }
        state.connect(9, "192.0.2.9", true, None, NOW).unwrap();
        for line in [
            "USER",
            "USER a",
            "USER a b c",
            "USER : 0 * :x",
            "USER a@b 0 * :x",
        ] {
            let lines = run(&mut state, 9, line);
            assert!(
                lines[0].starts_with(":irc.test 461 * USER :"),
                "{line}: {lines:?}"
            );
        }
    }

    #[test]
    fn undeliverable_messages_are_explained_but_never_for_a_notice() {
        let mut state = server();
        run(&mut state, 1, "MODE #room +n");
        for (rest, expected) in [
            ("", "411 carol :"),
            (" bob", "412 carol :"),
            (" :", "412 carol :"),
            (" ,,, :x", "411 carol :"),
            (" a,b,c,d,e :x", "407 carol a,b,c,d,e :"),
            (" nobody :x", "401 carol nobody :"),
            (" #none :x", "403 carol #none :"),
            (" #room :x", "404 carol #room :"),
            (" !ABC12x :x", "403 carol !ABC12x :"),
            (" $*.test :x", "481 carol :"),
            (" bob@elsewhere.test :x", "402 carol elsewhere.test :"),
            (" nobody@irc.test :x", "401 carol nobody@irc.test :"),
            (" @irc.test :x", "401 carol @irc.test :"),
            (" x!y@z :x", "401 carol x!y@z :"),
            (" *!*@* :x", "407 carol *!*@* :"),
        ] {
            let lines = run(&mut state, 3, &format!("PRIVMSG{rest}"));
            assert_eq!(lines.len(), 1, "{rest}: {lines:?}");
            assert!(
                lines[0].starts_with(&format!(":irc.test {expected}")),
                "{rest}: {lines:?}"
            );
            assert!(
                run(&mut state, 3, &format!("NOTICE{rest}")).is_empty(),
                "{rest}"
            );
        }
    }

    #[test]
    fn an_operator_broadcast_needs_a_literal_top_level() {
        let mut state = server();
        state
            .users
            .values_mut()
            .for_each(|user| user.modes.oper = true);
        for (target, code) in [("$*", 413), ("$irc.*", 414), ("#*?", 413), ("#*.te?t", 414)] {
            let lines = run(&mut state, 1, &format!("PRIVMSG {target} :x"));
            assert!(
                lines[0].starts_with(&format!(":irc.test {code} alice {target} :")),
                "{lines:?}"
            );
        }
    }

    #[test]
    fn a_missing_or_wrong_server_password_closes_the_connection() {
        let mut config = config();
        config.server.password_hash = Some(auth::hash_password("letmein").unwrap());
        for (password, admitted) in [
            (None, false),
            (Some("wrong"), false),
            (Some("letmein"), true),
        ] {
            let mut state = ServerState::new(config.clone(), NOW, Vec::new()).unwrap();
            state.connect(1, "192.0.2.1", true, None, NOW).unwrap();
            if let Some(password) = password {
                run(&mut state, 1, &format!("PASS {password}"));
            }
            run(&mut state, 1, "NICK alice");
            run(&mut state, 1, "USER alice 0 * :a");
            assert_eq!(state.user_count() == 1, admitted, "{password:?}");
            assert_eq!(state.should_close(1), !admitted, "{password:?}");
        }
    }

    #[test]
    fn a_flooding_client_is_ignored_but_can_still_quit() {
        let mut config = config();
        config.flood.enabled = true;
        let mut state = ServerState::new(config, NOW, Vec::new()).unwrap();
        state.connect(1, "192.0.2.1", true, None, NOW).unwrap();
        let answered = (0..20)
            .filter(|_| !run(&mut state, 1, "PING x").is_empty())
            .count();
        assert_eq!(answered, 5);
        run(&mut state, 1, "QUIT");
        assert!(state.connection(1).is_none());
    }

    #[test]
    fn hostile_text_reaches_the_recipient_as_exactly_one_message() {
        for text in hostile_values() {
            let mut state = server();
            run(&mut state, 2, "AWAY :lunch");
            state.take_outbox();
            let params = vec![b"BOB@irc.test".to_vec(), text.clone()];
            let message = Message::new(Command::Named("PRIVMSG".to_owned()), params);
            state.handle(1, message, NOW);
            let sent = state.take_outbox();
            let to_bob: Vec<_> = sent.iter().filter(|outbound| outbound.conn == 2).collect();
            assert_eq!((sent.len(), to_bob.len()), (2, 1), "{text:?}");
            let read = Message::parse(&to_bob[0].line).unwrap();
            assert_eq!(read.param(0), Some(&b"bob"[..]));
            assert!(
                text.starts_with(read.text()),
                "only cutting to length may alter the text"
            );
        }
    }
}

//! IRC numeric reply constants.
//!
//! Names follow RFC 2812 §5 and the de facto numerics noted in the design
//! document (`RPL_ISUPPORT` 005 and `RPL_WHOISCERTFP` 276).

macro_rules! numerics {
    ($($name:ident = $value:literal;)*) => {
        $(
            #[doc = concat!("`", stringify!($name), "`")]
            pub const $name: u16 = $value;
        )*
    };
}

numerics! {
    RPL_WELCOME = 1;
    RPL_YOURHOST = 2;
    RPL_CREATED = 3;
    RPL_MYINFO = 4;
    RPL_ISUPPORT = 5;
    RPL_TRACELINK = 200;
    RPL_TRACECONNECTING = 201;
    RPL_TRACEHANDSHAKE = 202;
    RPL_TRACEUNKNOWN = 203;
    RPL_TRACEOPERATOR = 204;
    RPL_TRACEUSER = 205;
    RPL_TRACESERVER = 206;
    RPL_TRACESERVICE = 207;
    RPL_TRACENEWTYPE = 208;
    RPL_TRACECLASS = 209;
    RPL_STATSLINKINFO = 211;
    RPL_STATSCOMMANDS = 212;
    RPL_ENDOFSTATS = 219;
    RPL_UMODEIS = 221;
    RPL_SERVLIST = 234;
    RPL_SERVLISTEND = 235;
    RPL_STATSUPTIME = 242;
    RPL_STATSOLINE = 243;
    RPL_STATSHLINE = 244;
    RPL_LUSERCLIENT = 251;
    RPL_LUSEROP = 252;
    RPL_LUSERUNKNOWN = 253;
    RPL_LUSERCHANNELS = 254;
    RPL_LUSERME = 255;
    RPL_ADMINME = 256;
    RPL_ADMINLOC1 = 257;
    RPL_ADMINLOC2 = 258;
    RPL_ADMINEMAIL = 259;
    RPL_TRACELOG = 261;
    RPL_TRACEEND = 262;
    RPL_TRYAGAIN = 263;
    RPL_WHOISCERTFP = 276;
    RPL_AWAY = 301;
    RPL_USERHOST = 302;
    RPL_ISON = 303;
    RPL_UNAWAY = 305;
    RPL_NOWAWAY = 306;
    RPL_WHOISUSER = 311;
    RPL_WHOISSERVER = 312;
    RPL_WHOISOPERATOR = 313;
    RPL_WHOWASUSER = 314;
    RPL_ENDOFWHO = 315;
    RPL_WHOISIDLE = 317;
    RPL_ENDOFWHOIS = 318;
    RPL_WHOISCHANNELS = 319;
    RPL_LISTSTART = 321;
    RPL_LIST = 322;
    RPL_LISTEND = 323;
    RPL_CHANNELMODEIS = 324;
    RPL_CREATIONTIME = 329;
    RPL_NOTOPIC = 331;
    RPL_TOPIC = 332;
    RPL_TOPICWHOTIME = 333;
    RPL_INVITING = 341;
    RPL_INVITELIST = 346;
    RPL_ENDOFINVITELIST = 347;
    RPL_EXCEPTLIST = 348;
    RPL_ENDOFEXCEPTLIST = 349;
    RPL_VERSION = 351;
    RPL_WHOREPLY = 352;
    RPL_NAMREPLY = 353;
    RPL_LINKS = 364;
    RPL_ENDOFLINKS = 365;
    RPL_ENDOFNAMES = 366;
    RPL_BANLIST = 367;
    RPL_ENDOFBANLIST = 368;
    RPL_ENDOFWHOWAS = 369;
    RPL_INFO = 371;
    RPL_MOTD = 372;
    RPL_ENDOFINFO = 374;
    RPL_MOTDSTART = 375;
    RPL_ENDOFMOTD = 376;
    RPL_YOUREOPER = 381;
    RPL_REHASHING = 382;
    RPL_TIME = 391;
    ERR_NOSUCHNICK = 401;
    ERR_NOSUCHSERVER = 402;
    ERR_NOSUCHCHANNEL = 403;
    ERR_CANNOTSENDTOCHAN = 404;
    ERR_TOOMANYCHANNELS = 405;
    ERR_WASNOSUCHNICK = 406;
    ERR_TOOMANYTARGETS = 407;
    ERR_NOORIGIN = 409;
    ERR_NORECIPIENT = 411;
    ERR_NOTEXTTOSEND = 412;
    ERR_NOTOPLEVEL = 413;
    ERR_WILDTOPLEVEL = 414;
    ERR_BADMASK = 415;
    ERR_UNKNOWNCOMMAND = 421;
    ERR_NOMOTD = 422;
    ERR_NOADMININFO = 423;
    ERR_FILEERROR = 424;
    ERR_NONICKNAMEGIVEN = 431;
    ERR_ERRONEUSNICKNAME = 432;
    ERR_NICKNAMEINUSE = 433;
    ERR_NICKCOLLISION = 436;
    ERR_UNAVAILRESOURCE = 437;
    ERR_USERNOTINCHANNEL = 441;
    ERR_NOTONCHANNEL = 442;
    ERR_USERONCHANNEL = 443;
    ERR_NOLOGIN = 444;
    ERR_SUMMONDISABLED = 445;
    ERR_USERSDISABLED = 446;
    ERR_NOTREGISTERED = 451;
    ERR_NEEDMOREPARAMS = 461;
    ERR_ALREADYREGISTRED = 462;
    ERR_NOPERMFORHOST = 463;
    ERR_PASSWDMISMATCH = 464;
    ERR_YOUREBANNEDCREEP = 465;
    ERR_KEYSET = 467;
    ERR_CHANNELISFULL = 471;
    ERR_UNKNOWNMODE = 472;
    ERR_INVITEONLYCHAN = 473;
    ERR_BANNEDFROMCHAN = 474;
    ERR_BADCHANNELKEY = 475;
    ERR_BADCHANMASK = 476;
    ERR_NOCHANMODES = 477;
    ERR_BANLISTFULL = 478;
    ERR_NOPRIVILEGES = 481;
    ERR_CHANOPRIVSNEEDED = 482;
    ERR_CANTKILLSERVER = 483;
    ERR_RESTRICTED = 484;
    ERR_UNIQOPPRIVSNEEDED = 485;
    ERR_NOOPERHOST = 491;
    ERR_UMODEUNKNOWNFLAG = 501;
    ERR_USERSDONTMATCH = 502;
    RPL_WHOISSECURE = 671;
}

/// The closing text of a reply whose wording never varies, with the number of
/// parameters that come before it (RFC 2812 section 5).
///
/// A caller that supplies its own text passes one parameter more, and nothing
/// is added.
#[must_use]
pub fn standard_text(code: u16) -> Option<(usize, &'static str)> {
    Some(match code {
        RPL_ENDOFSTATS => (1, "End of STATS report"),
        RPL_ENDOFWHO => (1, "End of WHO list"),
        RPL_NOTOPIC => (1, "No topic is set"),
        RPL_ENDOFINVITELIST => (1, "End of channel invite list"),
        RPL_ENDOFEXCEPTLIST => (1, "End of channel exception list"),
        RPL_ENDOFBANLIST => (1, "End of channel ban list"),
        ERR_NOSUCHNICK => (1, "No such nick/channel"),
        ERR_NOSUCHSERVER => (1, "No such server"),
        ERR_NOSUCHCHANNEL => (1, "No such channel"),
        ERR_CANNOTSENDTOCHAN => (1, "Cannot send to channel"),
        ERR_TOOMANYCHANNELS => (1, "You have joined too many channels"),
        ERR_WASNOSUCHNICK => (1, "There was no such nickname"),
        ERR_TOOMANYTARGETS => (1, "Too many targets"),
        ERR_NOORIGIN => (0, "No origin specified"),
        ERR_NORECIPIENT => (0, "No recipient given"),
        ERR_NOTEXTTOSEND => (0, "No text to send"),
        ERR_NOTOPLEVEL => (1, "No toplevel domain specified"),
        ERR_WILDTOPLEVEL => (1, "Wildcard in toplevel domain"),
        ERR_UNKNOWNCOMMAND => (1, "Unknown command"),
        ERR_NOMOTD => (0, "MOTD File is missing"),
        ERR_NONICKNAMEGIVEN => (0, "No nickname given"),
        ERR_ERRONEUSNICKNAME => (1, "Erroneous nickname"),
        ERR_NICKNAMEINUSE => (1, "Nickname is already in use"),
        ERR_NICKCOLLISION => (1, "Nickname collision KILL"),
        ERR_UNAVAILRESOURCE => (1, "Nick/channel is temporarily unavailable"),
        ERR_USERNOTINCHANNEL => (2, "They aren't on that channel"),
        ERR_NOTONCHANNEL => (1, "You're not on that channel"),
        ERR_USERONCHANNEL => (2, "is already on channel"),
        ERR_SUMMONDISABLED => (0, "SUMMON has been disabled"),
        ERR_USERSDISABLED => (0, "USERS has been disabled"),
        ERR_NOTREGISTERED => (0, "You have not registered"),
        ERR_NEEDMOREPARAMS => (1, "Not enough parameters"),
        ERR_ALREADYREGISTRED => (0, "Unauthorized command (already registered)"),
        ERR_NOPERMFORHOST => (0, "Your host isn't among the privileged"),
        ERR_PASSWDMISMATCH => (0, "Password incorrect"),
        ERR_YOUREBANNEDCREEP => (0, "You are banned from this server"),
        ERR_KEYSET => (1, "Channel key already set"),
        ERR_CHANNELISFULL => (1, "Cannot join channel (+l)"),
        ERR_UNKNOWNMODE => (1, "is unknown mode char to me"),
        ERR_INVITEONLYCHAN => (1, "Cannot join channel (+i)"),
        ERR_BANNEDFROMCHAN => (1, "Cannot join channel (+b)"),
        ERR_BADCHANNELKEY => (1, "Cannot join channel (+k)"),
        ERR_BADCHANMASK => (1, "Bad Channel Mask"),
        ERR_NOCHANMODES => (1, "Channel doesn't support modes"),
        ERR_BANLISTFULL => (2, "Channel list is full"),
        ERR_NOPRIVILEGES => (0, "Permission Denied- You're not an IRC operator"),
        ERR_CHANOPRIVSNEEDED => (1, "You're not channel operator"),
        ERR_CANTKILLSERVER => (0, "You can't kill a server!"),
        ERR_RESTRICTED => (0, "Your connection is restricted!"),
        ERR_UNIQOPPRIVSNEEDED => (0, "You're not the original channel operator"),
        ERR_NOOPERHOST => (0, "No O-lines for your host"),
        ERR_UMODEUNKNOWNFLAG => (0, "Unknown MODE flag"),
        ERR_USERSDONTMATCH => (0, "Cannot change mode for other users"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::standard_text;

    #[test]
    fn standard_text_is_safe_to_send_and_absent_for_unknown_codes() {
        for code in 0..=u16::MAX {
            let Some((context, text)) = standard_text(code) else {
                continue;
            };
            assert!((200..=502).contains(&code), "{code}");
            assert!(context <= 2, "{code}");
            // The space is what makes the serialiser mark it as trailing text.
            assert!(text.contains(' '), "{code}: {text}");
            assert!(
                text.bytes().all(|byte| (b' '..=b'~').contains(&byte)),
                "{code}"
            );
        }
        for code in [0, 1, 353, 999, u16::MAX] {
            assert_eq!(standard_text(code), None, "{code}");
        }
    }
}

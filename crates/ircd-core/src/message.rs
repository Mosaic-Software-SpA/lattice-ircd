//! IRC wire message parsing and serialisation.
//!
//! Parameters are opaque octets. The parser never panics and never allocates
//! more than the line it was given; the serialiser truncates at the 510-octet
//! line limit so a server-generated message can never exceed the wire cap.

use crate::limit;

/// Maximum serialised line length excluding CR-LF.
pub const MAX_LINE_BYTES: usize = limit::MAX_LINE_BYTES;

/// Maximum number of parameters.
pub const MAX_PARAMETERS: usize = limit::MAX_PARAMETERS;

/// The command part of a message: alphabetic or a three-digit numeric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// A named command, normalised to uppercase ASCII.
    Named(String),
    /// A three-digit numeric reply, stored as its integer value.
    Numeric(u16),
}

impl Command {
    /// Parse a command token, returning `None` for anything outside the grammar.
    #[must_use]
    pub fn parse(token: &[u8]) -> Option<Self> {
        if token.len() == 3 && token.iter().all(u8::is_ascii_digit) {
            let value = token
                .iter()
                .fold(0_u16, |value, digit| value * 10 + u16::from(digit - b'0'));
            return Some(Self::Numeric(value));
        }
        if token.is_empty() || !token.iter().all(u8::is_ascii_alphabetic) {
            return None;
        }
        Some(Self::Named(
            String::from_utf8(token.to_ascii_uppercase()).ok()?,
        ))
    }

    /// Render the command the way it appears on the wire.
    #[must_use]
    pub fn as_bytes(&self) -> Vec<u8> {
        match self {
            Self::Named(name) => name.as_bytes().to_vec(),
            Self::Numeric(value) => format!("{value:03}").into_bytes(),
        }
    }
}

/// A parsed IRC message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Optional origin prefix.
    pub prefix: Option<Vec<u8>>,
    /// Command or numeric.
    pub command: Command,
    /// Up to fifteen parameters, in order.
    pub params: Vec<Vec<u8>>,
}

impl Drop for Message {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;

        // Parsed lines can carry PASS/OPER arguments, keys, and private message
        // text. Scrub them when the message leaves scope, including error and
        // flood-drop paths that never reach a command handler.
        if let Some(prefix) = &mut self.prefix {
            prefix.zeroize();
        }
        for parameter in &mut self.params {
            parameter.zeroize();
        }
        if let Command::Named(name) = &mut self.command {
            name.zeroize();
        }
    }
}

impl Message {
    /// Build a message without a prefix.
    #[must_use]
    pub fn new(command: Command, params: Vec<Vec<u8>>) -> Self {
        Self {
            prefix: None,
            command,
            params,
        }
    }

    /// Build a message with a prefix.
    #[must_use]
    pub fn with_prefix(prefix: Vec<u8>, command: Command, params: Vec<Vec<u8>>) -> Self {
        Self {
            prefix: Some(prefix),
            command,
            params,
        }
    }

    /// Parse one line. Returns `None` for empty lines, NUL-containing input,
    /// or input that does not form a valid message.
    #[must_use]
    pub fn parse(line: &[u8]) -> Option<Self> {
        let mut line = line;
        while let [rest @ .., last] = line {
            if matches!(*last, b'\r' | b'\n') {
                line = rest;
            } else {
                break;
            }
        }
        // After the framing terminators are removed, any NUL, CR or LF left
        // inside the line would be relayed verbatim and could be read by
        // another client as the start of a new line.
        if line.is_empty() || line.iter().any(|byte| matches!(*byte, 0 | b'\r' | b'\n')) {
            return None;
        }

        let mut index = 0;
        let prefix = if line[0] == b':' {
            let space = line.iter().position(|byte| *byte == b' ')?;
            if space == 1 {
                return None;
            }
            let prefix = line[1..space].to_vec();
            index = space + 1;
            Some(prefix)
        } else {
            None
        };

        while index < line.len() && line[index] == b' ' {
            index += 1;
        }
        let command_start = index;
        while index < line.len() && line[index] != b' ' {
            index += 1;
        }
        let command = Command::parse(&line[command_start..index])?;

        let mut params = Vec::with_capacity(MAX_PARAMETERS);
        while params.len() < MAX_PARAMETERS - 1 {
            while index < line.len() && line[index] == b' ' {
                index += 1;
            }
            if index >= line.len() {
                break;
            }
            if line[index] == b':' {
                params.push(line[index + 1..].to_vec());
                return Some(Self {
                    prefix,
                    command,
                    params,
                });
            }
            let start = index;
            while index < line.len() && line[index] != b' ' {
                index += 1;
            }
            params.push(line[start..index].to_vec());
        }

        while index < line.len() && line[index] == b' ' {
            index += 1;
        }
        if index < line.len() {
            if line[index] == b':' {
                index += 1;
            }
            params.push(line[index..].to_vec());
        }

        Some(Self {
            prefix,
            command,
            params,
        })
    }

    /// Serialise the message without CR-LF, capped at [`MAX_LINE_BYTES`].
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(64);
        if let Some(prefix) = &self.prefix {
            output.push(b':');
            output.extend_from_slice(prefix);
            output.push(b' ');
        }
        output.extend_from_slice(&self.command.as_bytes());
        if let Some((last, middle)) = self.params.split_last() {
            for parameter in middle {
                output.push(b' ');
                push_middle(&mut output, parameter);
            }
            output.push(b' ');
            if last.is_empty() || last[0] == b':' || last.contains(&b' ') {
                output.push(b':');
            }
            output.extend_from_slice(last);
        }
        // Text from a client cannot contain these, but the MOTD and the
        // configuration can. One would end the line early for the receiver.
        output.retain(|byte| !matches!(byte, 0 | b'\r' | b'\n'));
        output.truncate(MAX_LINE_BYTES);
        output
    }

    /// Borrow a parameter by index.
    #[must_use]
    pub fn param(&self, index: usize) -> Option<&[u8]> {
        self.params.get(index).map(Vec::as_slice)
    }

    /// Borrow a parameter as UTF-8, if it is valid UTF-8.
    #[must_use]
    pub fn param_str(&self, index: usize) -> Option<&str> {
        self.param(index)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
    }

    /// The final parameter, which carries message text.
    #[must_use]
    pub fn text(&self) -> &[u8] {
        self.params.last().map_or(&[], Vec::as_slice)
    }
}

/// Append a parameter that others follow, in a form that stays one parameter.
///
/// Error replies quote what the client sent, and an IPv6 host may begin with a
/// colon. Unchanged, a space, a leading colon or an empty value would shift
/// every parameter after it.
fn push_middle(output: &mut Vec<u8>, parameter: &[u8]) {
    let word = parameter
        .split(|byte| *byte == b' ')
        .next()
        .unwrap_or_default();
    match word.first() {
        None => output.push(b'*'),
        Some(b':') => {
            output.push(b'0');
            output.extend_from_slice(word);
        }
        Some(_) => output.extend_from_slice(word),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numeric(params: &[&[u8]]) -> Vec<u8> {
        let params = params.iter().map(|param| param.to_vec()).collect();
        Message::with_prefix(b"irc.test".to_vec(), Command::Numeric(403), params).serialize()
    }

    #[test]
    fn a_command_is_letters_only_or_exactly_three_digits() {
        assert_eq!(Command::parse(b"001"), Some(Command::Numeric(1)));
        assert_eq!(Command::parse(b"999"), Some(Command::Numeric(999)));
        assert_eq!(
            Command::parse(b"nIcK"),
            Some(Command::Named("NICK".to_owned()))
        );
        for bad in [
            &b""[..],
            b"1",
            b"12",
            b"1234",
            b"1a2",
            b"NICK1",
            b"NI-CK",
            b"NICK\0",
            b" NICK",
            b"\xff",
            b"\xc3\x89",
            b"-01",
        ] {
            assert_eq!(Command::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Command::Numeric(7).as_bytes(), b"007");
    }

    #[test]
    fn lines_without_a_usable_command_are_refused() {
        for bad in [
            &b""[..],
            b" ",
            b"\r\n",
            b":",
            b": ",
            b":prefix",
            b":prefix ",
            b": NICK a",
            b":p 12 a",
            b":p :NICK a",
            b"\xff\xfe",
            b"NICK\0 a",
            b"NICK a\0",
            b"NICK a\r\nQUIT",
            b"NICK a\nQUIT",
            b"NICK a\rQUIT",
            b"\nNICK a",
        ] {
            assert_eq!(Message::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_sixteenth_parameter_is_folded_into_the_fifteenth() {
        let line = [b"X".to_vec(), b" a".repeat(20)].concat();
        let message = Message::parse(&line).unwrap();
        assert_eq!(message.params.len(), MAX_PARAMETERS);
        assert_eq!(message.param(14), Some(&b"a a a a a a"[..]));
    }

    #[test]
    fn accessors_return_nothing_for_missing_or_undecodable_parameters() {
        let message = Message::parse(b"X \xff ok").unwrap();
        assert_eq!(message.param(2), None);
        assert_eq!(message.param(usize::MAX), None);
        assert_eq!(message.param_str(0), None);
        assert_eq!(message.param_str(1), Some("ok"));
        assert_eq!(message.param_str(9), None);
        assert_eq!(message.text(), b"ok");
        assert_eq!(
            Message::new(message.command.clone(), Vec::new()).text(),
            b""
        );
    }

    #[test]
    fn an_echoed_parameter_cannot_shift_the_ones_after_it() {
        for (echoed, sent) in [
            (&b""[..], &b"*"[..]),
            (b" ", b"*"),
            (b"bad name", b"bad"),
            (b":x", b"0:x"),
            (b"::1", b"0::1"),
        ] {
            let line = numeric(&[b"alice", echoed, b"No such channel"]);
            let read = Message::parse(&line).unwrap();
            assert_eq!(read.params.len(), 3, "{echoed:?}");
            assert_eq!(read.param(1), Some(sent), "{echoed:?}");
            assert_eq!(read.param(2), Some(&b"No such channel"[..]));
        }
    }

    #[test]
    fn a_reply_never_contains_a_line_break_or_nul_whatever_it_quotes() {
        let line = numeric(&[b"a\rb", b"c\nd", b"evil\r\nQUIT\0 :x"]);
        assert!(
            !line.iter().any(|byte| matches!(byte, 0 | b'\r' | b'\n')),
            "{line:?}"
        );
        assert!(Message::parse(&line).is_some());
    }

    #[test]
    fn an_overlong_reply_is_cut_at_the_line_limit() {
        let line = numeric(&[b"alice", &[b'x'; 2000]]);
        assert_eq!(line.len(), MAX_LINE_BYTES);
    }
}

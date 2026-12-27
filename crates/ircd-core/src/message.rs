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
        let last_index = self.params.len().saturating_sub(1);
        for (index, parameter) in self.params.iter().enumerate() {
            output.push(b' ');
            let needs_colon = index == last_index
                && (parameter.is_empty() || parameter[0] == b':' || parameter.contains(&b' '));
            if needs_colon {
                output.push(b':');
            }
            output.extend_from_slice(parameter);
        }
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

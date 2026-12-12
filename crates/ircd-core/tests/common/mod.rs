//! Shared helpers for the state-machine acceptance tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    dead_code,
    missing_docs,
    unreachable_pub
)]

use ircd_core::config::Config;
use ircd_core::message::Message;
use ircd_core::state::ServerState;

pub struct TestServer {
    pub state: ServerState,
    pub now: u64,
}

impl TestServer {
    pub fn new() -> Self {
        let mut config = Config::default();
        config.flood.enabled = false;
        Self::with_config(config)
    }

    pub fn with_config(config: Config) -> Self {
        let state = ServerState::new(
            config,
            1_700_000_000,
            vec!["Welcome to the test network".to_owned()],
        )
        .unwrap();
        Self {
            state,
            now: 1_700_000_000,
        }
    }

    pub fn connect(&mut self, id: u64) {
        self.connect_with_fingerprint(id, [id as u8; 32]);
    }

    pub fn connect_with_fingerprint(&mut self, id: u64, fingerprint: [u8; 32]) {
        assert!(
            self.state
                .connect(id, "203.0.113.7", true, Some(fingerprint), self.now)
                .is_ok(),
            "the test connection must be accepted"
        );
    }

    pub fn send(&mut self, id: u64, line: &str) {
        let message = Message::parse(line.as_bytes()).expect("test line must parse");
        self.state.handle(id, message, self.now);
    }

    pub fn send_message(&mut self, id: u64, message: Message) {
        self.state.handle(id, message, self.now);
    }

    pub fn register(&mut self, id: u64, nick: &str) {
        self.connect(id);
        self.send(id, &format!("PASS {nick}"));
        self.send(id, &format!("NICK {nick}"));
        self.send(id, &format!("USER {nick} 0 * :{nick}"));
        self.lines_for(id);
    }

    pub fn lines_for(&mut self, id: u64) -> Vec<String> {
        self.state
            .take_outbox()
            .into_iter()
            .filter(|outbound| outbound.conn == id)
            .map(|outbound| String::from_utf8_lossy(&outbound.line).into_owned())
            .collect()
    }

    pub fn all_lines(&mut self) -> Vec<(u64, String)> {
        self.state
            .take_outbox()
            .into_iter()
            .map(|outbound| {
                (
                    outbound.conn,
                    String::from_utf8_lossy(&outbound.line).into_owned(),
                )
            })
            .collect()
    }

    pub fn advance(&mut self, seconds: u64) {
        self.now += seconds;
    }
}

impl Default for TestServer {
    fn default() -> Self {
        Self::new()
    }
}

pub fn numeric_codes(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter_map(|line| {
            line.split(' ')
                .find(|token| token.len() == 3 && token.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect()
}

pub fn has_numeric(lines: &[String], code: &str) -> bool {
    numeric_codes(lines).contains(&code)
}

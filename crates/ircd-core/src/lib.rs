//! Core IRC protocol and server state for the `ircd` server.
//!
//! This crate is pure: it performs no IO, spawns no tasks, and reads no clock.
//! All time-dependent behaviour takes an explicit timestamp so the protocol
//! state machine is deterministic and testable.
//!
//! Security posture:
//! - no `unsafe` code;
//! - every public item is documented;
//! - parser and state machine never panic on untrusted input;
//! - operator passwords use Argon2id and are verified in constant time by the
//!   password-hash implementation.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod auth;
pub mod casemap;
pub mod commands;
pub mod config;
pub mod flood;
pub mod limit;
pub mod mask;
pub mod message;
pub mod numeric;
pub mod proto;
mod rules;
pub mod server;
pub mod state;
#[cfg(test)]
mod test_fixtures;

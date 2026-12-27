//! Runtime support for the `ircd` server.
//!
//! The library holds everything that must be testable without a live process:
//! TLS policy, the connection state machine, and the server actor. The binary
//! is a thin wrapper around the library entry point.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod config_load;
pub mod connection;
pub mod runtime;
pub use ircd_tls as tls;

pub use runtime::{healthcheck, run, run_with_shutdown};

//! Automatic post-quantum TLS bridge and certificate renewal for Lattice IRC.
//!
//! `lattice-client` accepts plaintext IRC from a local client on loopback and
//! forwards it over the same mandatory TLS 1.3, `X25519MLKEM768`, ML-DSA-65
//! mutual-TLS policy as the server. It renews its certificate automatically and
//! swaps the new credential in for new connections.

#![forbid(unsafe_code)]

pub mod bridge;
pub mod cert;
pub mod config;
pub mod import;
pub mod renew;
#[cfg(test)]
mod test_support;

pub use bridge::run;
pub use config::{ClientConfig, default_config_path};
pub use renew::{renew_if_due, renew_now};

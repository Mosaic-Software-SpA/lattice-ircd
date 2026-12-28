//! Public registration service and isolated CA signer for Lattice IRC.
//!
//! The web process terminates no TLS and holds no CA key. It forwards
//! validated, rate-limited requests over a Unix socket to the signer, which
//! owns the CA and the account database.

#![forbid(unsafe_code)]

pub mod challenge;
pub mod config;
pub mod db;
pub mod hex;
pub mod issuer;
pub mod logging;
pub mod protocol;
pub mod rate_limit;
pub mod signer;
pub mod web;

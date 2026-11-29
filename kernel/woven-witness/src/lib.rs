#![forbid(unsafe_code)]
//! The M2 witness: an unanchored Rust witness over pinned mTLS and SQLite.
//!
//! Build information, config, the TLS stream and the framing loop; store and server follow.

pub mod buildinfo;
pub mod config;
pub mod framing;
pub mod tls;

#![forbid(unsafe_code)]
//! The M2 witness: an unanchored Rust witness over pinned mTLS and SQLite.
//!
//! Build information, config, the TLS stream, the framing loop, the SQLite store and the
//! test-only crash barriers; the server follows.

pub mod barrier;
pub mod buildinfo;
pub mod config;
pub mod framing;
pub mod store;
pub mod tls;

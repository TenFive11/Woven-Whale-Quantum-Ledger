#![forbid(unsafe_code)]
//! The M2 witness: an unanchored Rust witness over pinned mTLS and SQLite.
//!
//! Task 1 holds only the build information; config, TLS, framing, store and server follow.

pub mod buildinfo;
pub mod config;

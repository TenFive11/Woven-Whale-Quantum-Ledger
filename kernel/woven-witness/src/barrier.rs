//! Crash-cut barriers (spec §7), compiled only with the test feature `crash-barriers`.
//!
//! Without the feature, `hit` and `set_conn` are empty and inlined, and nothing in this module
//! names the environment variables or the barrier files, so a release build carries none of it.
//!
//! With the feature, a barrier named in `WOVEN_BARRIER_ARM` (comma-separated) writes
//! `<WOVEN_BARRIER_DIR>/<conn>.<name>.hit` and then polls every 5 ms for
//! `<WOVEN_BARRIER_DIR>/<conn>.<name>.go`; `<conn>` is the accept counter the server passes in
//! through `set_conn` for the connection's thread (0 until it is set).
//!
//! The points: B0 before `BEGIN IMMEDIATE`, B1 after it, B2 after the row read, B3 after the
//! write, B4 before `COMMIT`, B5 after `COMMIT`, the durability barrier and AuthorizeReceipt
//! (before signing), B6 after signing (the permit released, nothing sent), B7 between the two
//! halves of the receipt, BR before the `ROLLBACK` of a refusal or replay, and BQ inside
//! AuthorizeReceipt, after the health check and before the `SigningPermit` is returned, with the
//! store's mutex held (spec §12.7), and BS immediately before the Ed25519 signature of a
//! receipt or QUERY answer is computed (server `signed`; with the permit held), where Q6 pauses
//! (controller ruling, M2.1 Task 4).

#[cfg(not(feature = "crash-barriers"))]
#[inline(always)]
pub fn hit(_: &str) {}

#[cfg(not(feature = "crash-barriers"))]
#[inline(always)]
pub fn set_conn(_: u64) {}

#[cfg(feature = "crash-barriers")]
pub use armed::{hit, set_conn};

#[cfg(feature = "crash-barriers")]
mod armed {
    use std::cell::Cell;
    use std::path::Path;
    use std::time::Duration;

    thread_local! {
        static CONN: Cell<u64> = const { Cell::new(0) };
    }

    /// Names the connection this thread serves in the barrier files.
    pub fn set_conn(n: u64) {
        CONN.with(|c| c.set(n));
    }

    /// Stops at `name` if it is armed, until its `.go` file exists.
    pub fn hit(name: &str) {
        let (Some(dir), Some(arm)) = (
            std::env::var_os("WOVEN_BARRIER_DIR"),
            std::env::var("WOVEN_BARRIER_ARM").ok(),
        ) else {
            return;
        };
        if !arm.split(',').any(|a| a == name) {
            return;
        }
        let dir = Path::new(&dir);
        let conn = CONN.with(Cell::get);
        let hit = dir.join(format!("{conn}.{name}.hit"));
        let go = dir.join(format!("{conn}.{name}.go"));
        if let Err(e) = std::fs::write(&hit, format!("{name}\n")) {
            panic!("barrier {name}: cannot write {}: {e}", hit.display());
        }
        while !go.exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

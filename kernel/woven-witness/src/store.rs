//! The witness's SQLite store (spec §5): `open_witness_db` and `witness_store_advance` of the
//! pinned runner, statement for statement, and the QUERY read of `Handler.handle`.
//!
//! The reference's error handling is kept exactly (spec §4.1):
//! - `BEGIN IMMEDIATE` is outside its `try`: an error there is silence (H10);
//! - any error inside it (the `SELECT`, the `ROLLBACK` of a refusal or replay, the write,
//!   `COMMIT`) rolls back if a transaction is still open and gives `storage_error`; if that
//!   `ROLLBACK` fails, silence (H14).
//!
//! Transactions are explicit `BEGIN IMMEDIATE` / `ROLLBACK` / `COMMIT` statements on the one
//! connection, and `Connection::is_autocommit` is the inverse of Python's `in_transaction`.
//!
//! Rows outside the parity domain (a storage class other than INTEGER ×4 and TEXT ×2) fail
//! closed: `storage_error` on ADVANCE, an error (silence) on QUERY.
//!
//! One strengthening on QUERY (final review m1): the reference reads even while H14's failed
//! `ROLLBACK` has left a transaction open, so it could sign a row that never commits. Here QUERY
//! is refused (silence, H16) whenever the connection is not in autocommit or a `ROLLBACK` has
//! failed before, and stays refused for the life of the process.
//!
//! Durability (owner ruling 2026-11-29, spec §5 "Durability"; an accepted durability-strengthening
//! divergence from the reference's `FULL`, spec §4.4):
//! - the schema sets `synchronous=EXTRA`, and the open reads back `3` or refuses to start;
//! - after `COMMIT` returns, and before the mutex is released (so no other connection can see the
//!   new row first), an independent barrier opens the database's directory and syncs it, checking
//!   the result: the bundled SQLite ignores a failed directory open (measured in Task 9). The
//!   directory is that of the file SQLite opened (its own filename, canonicalized at open: SQLite
//!   follows symlinks and makes a relative name absolute), not the configured path's parent;
//! - the flag lives inside the mutex-guarded value, so it cannot be touched without the lock;
//!   a write sets it before `COMMIT` is issued, and only a successful `COMMIT` followed by a
//!   successful barrier clears it;
//! - a failed barrier, or a failed `COMMIT` (which can fail after the commit point: SQLite
//!   reports a failed directory sync after the journal unlink), gives `storage_error` and leaves
//!   the store *durability-uncertain*; while it
//!   is, an exact replay and QUERY re-run the barrier before any receipt and are refused
//!   (`storage_error`, silence) unless it succeeds, which clears the flag. A fresh commit always
//!   runs it. A store starts uncertain: the previous process may have died between `COMMIT` and
//!   its barrier. Visibility is not durability.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, Row, params};
use woven_kernel::pyjson::PyStr;
use woven_kernel::witness::advance::Watermark;
use woven_kernel::witness::handler::{Fields, Store as Rule, fields_watermark, store_rule};

use crate::barrier::hit;

pub const PRAGMA_JOURNAL: &str = "PRAGMA journal_mode=DELETE;";
pub const PRAGMA_SYNC: &str = "PRAGMA synchronous=EXTRA;"; // guard:sync_full
pub const CREATE_WATERMARKS: &str = "CREATE TABLE IF NOT EXISTS watermarks (
    key_id      TEXT PRIMARY KEY,
    height      INTEGER NOT NULL,
    max_seq     INTEGER NOT NULL,
    max_round   INTEGER NOT NULL,
    lock_round  INTEGER NOT NULL,
    lock_val    TEXT NOT NULL,
    op_digest   TEXT NOT NULL
);";

const SCHEMA_PARTS: [&str; 7] = ["\n", PRAGMA_JOURNAL, "\n", PRAGMA_SYNC, "\n", CREATE_WATERMARKS, "\n"];
const SCHEMA_LEN: usize = total_len(&SCHEMA_PARTS);
const SCHEMA_BYTES: [u8; SCHEMA_LEN] = join(&SCHEMA_PARTS);

/// The runner's `WITNESS_SCHEMA` with `synchronous=EXTRA` for its `FULL` (spec §5 Durability),
/// executed as one batch at open.
pub const SCHEMA: &str = match std::str::from_utf8(&SCHEMA_BYTES) {
    Ok(s) => s,
    Err(_) => panic!("the schema parts are UTF-8"),
};

/// Python's `sqlite3.connect` default (`timeout=5.0`), set explicitly.
pub const BUSY_TIMEOUT_MS: u64 = 5000;

const SELECT_ROW: &str =
    "SELECT height, max_seq, max_round, lock_round, lock_val, op_digest FROM watermarks WHERE key_id=?";
const INSERT_ROW: &str = "INSERT OR REPLACE INTO watermarks \
     (key_id, height, max_seq, max_round, lock_round, lock_val, op_digest) \
     VALUES (?, ?, ?, ?, ?, ?, ?)";

const fn total_len(parts: &[&str]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < parts.len() {
        n += parts[i].len();
        i += 1;
    }
    n
}

const fn join<const N: usize>(parts: &[&str]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut k = 0;
    let mut i = 0;
    while i < parts.len() {
        let b = parts[i].as_bytes();
        let mut j = 0;
        while j < b.len() {
            out[k] = b[j];
            k += 1;
            j += 1;
        }
        i += 1;
    }
    assert!(k == N);
    out
}

/// Why the witness refuses to start on this database.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OpenError {
    /// The database file cannot be opened or created.
    Open,
    /// The schema batch (or the column check after it) failed.
    Schema,
    /// A `watermarks` table from before witness protocol 2: refused, no migration.
    NoOpDigest,
    /// A pragma did not read back as the schema set it.
    Pragma(&'static str),
    /// The directory of the file SQLite opened cannot be resolved (the durability barrier
    /// needs it).
    Directory,
}

/// The result of one ADVANCE at the database.
#[derive(Clone, PartialEq, Debug)]
pub enum Advance {
    /// H15: the row now holds this watermark, and `COMMIT` returned.
    Committed(Watermark),
    /// H12: the same (h, seq) and tuple; the row's watermark, nothing written.
    Replay(Watermark),
    /// H11, H13: the refusal code, after `ROLLBACK`.
    Refused(&'static str),
    /// H14: a statement inside the reference's `try` failed and the transaction is closed.
    StorageError,
    /// H10, or H14's `ROLLBACK` failed: nothing is sent.
    Silence,
}

/// What `begin_advance` decided.
#[must_use = "a dropped Write is rolled back: commit it, or the request was never stored"]
pub enum Decided<'a> {
    /// The row is written and the transaction is open, under the mutex, until `commit`.
    Write(PendingCommit<'a>),
    /// A replay, a refusal, a storage error or silence: the transaction is already closed.
    Done(Advance),
}

/// The store's connection under the mutex, from before `BEGIN IMMEDIATE` until the reference's
/// code would have returned. Dropped while still armed (an unwind from a barrier, possible only
/// under the test feature, or a `PendingCommit` dropped without `commit`), it rolls back an open
/// transaction, so the shared connection is never left inside one by a panic. Every normal path
/// disarms it first, so the reference's outcomes are unchanged, including H14's failed
/// `ROLLBACK`, which leaves the transaction open in both.
struct Tx<'a> {
    g: MutexGuard<'a, Guarded>,
    armed: bool,
}

impl std::ops::Deref for Tx<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.g.conn
    }
}

impl Drop for Tx<'_> {
    fn drop(&mut self) {
        if self.armed && !self.g.conn.is_autocommit() {
            let _ = self.g.conn.execute_batch("ROLLBACK");
        }
    }
}

/// A normal end of `begin_advance` before a write: the transaction is as the reference leaves it.
fn done(mut tx: Tx<'_>, a: Advance) -> Decided<'_> {
    tx.armed = false;
    Decided::Done(a)
}

/// A written, uncommitted watermark. It holds the store's mutex and the open transaction.
#[must_use = "dropped without commit, the write is rolled back"]
pub struct PendingCommit<'a> {
    tx: Tx<'a>,
    watermark: Watermark,
    dir: &'a Path,
    poisoned: &'a AtomicBool,
}

impl PendingCommit<'_> {
    /// The watermark that `commit` will make durable. Nothing may be signed from it.
    pub fn watermark(&self) -> &Watermark {
        &self.watermark
    }

    /// The store is marked uncertain, then barrier B4, then `COMMIT`, then the durability
    /// barrier: `Committed` once both succeed, which alone clears the flag; `storage_error`
    /// (uncertain) if the barrier fails; H14 (uncertain) if `COMMIT` fails. Releases the mutex.
    pub fn commit(mut self) -> Advance {
        // Uncertain from before COMMIT is issued until COMMIT and the barrier have both
        // succeeded (final review m2): no early return or unwind between them can leave a
        // committed, unbarriered row marked certain. A failed COMMIT stays uncertain: it can
        // fail after the commit point (SQLite reports a failed directory sync after the journal
        // unlink).
        self.tx.g.uncertain = true;
        hit("B4");
        let result = match self.tx.execute_batch("COMMIT") {
            Ok(()) if self.tx.g.after_commit(self.dir) => Advance::Committed(self.watermark.clone()),
            Ok(()) => Advance::StorageError,
            Err(_) => {
                let a = fail(&self.tx);
                if a == Advance::Silence {
                    // Its ROLLBACK failed: QUERY is refused from now on (final review m1).
                    self.poisoned.store(true, Ordering::Relaxed);
                }
                a
            }
        };
        self.tx.armed = false;
        result
    }
}

/// The pragmas of the store's connection, as SQLite reports them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Settings {
    pub journal_mode: String,
    pub synchronous: i64,
    pub busy_timeout: i64,
    pub foreign_keys: i64,
    pub recursive_triggers: i64,
}

/// Opens the database's directory and syncs it: the durability barrier.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all() // guard:durability_barrier
}

/// What the store's mutex guards: the connection and the durability-uncertain flag, so the flag
/// cannot be read or written without the lock.
struct Guarded {
    conn: Connection,
    uncertain: bool,
}

impl Guarded {
    /// After `COMMIT` returned (the flag is already set): the barrier; only its success clears
    /// the flag.
    fn after_commit(&mut self, dir: &Path) -> bool {
        let ok = sync_dir(dir).is_ok();
        if ok {
            self.uncertain = false;
        }
        ok
    }

    /// Before a receipt from stored state (an exact replay, QUERY): true unless the store is
    /// uncertain and the barrier, run again now, fails.
    fn established(&mut self, dir: &Path) -> bool {
        if self.uncertain {
            self.uncertain = sync_dir(dir).is_err();
        }
        !self.uncertain
    }
}

/// The witness's one connection, behind the reference's `db_lock`.
pub struct Store {
    inner: Mutex<Guarded>,
    /// The directory of the file SQLite opened (symlinks resolved, absolute), which is where
    /// SQLite creates and unlinks the journal.
    dir: PathBuf,
    path: PathBuf,
    /// QUERY poison (final review m1): set once a `ROLLBACK` has failed or QUERY has found a
    /// transaction open on the connection, never cleared, so QUERY refuses for the rest of the
    /// process's life. ADVANCE is unaffected: after H14's failed `ROLLBACK` its `BEGIN
    /// IMMEDIATE` fails inside the open transaction, which is silence, as in the reference.
    /// It is written and read only while `inner` is locked (the lock orders it; `Relaxed`
    /// suffices). It sits beside `Guarded`, not in it, so that `Guarded`, `Tx`, `fail` and
    /// `done` keep the shapes the planted faults patch against. A `ROLLBACK` that fails in
    /// `Tx::drop` (an unwind, test builds only) leaves the transaction open, which QUERY's
    /// autocommit check then finds.
    poisoned: AtomicBool,
}

/// The reference's `except` branch: `ROLLBACK` if a transaction is open, then `storage_error`;
/// a failing `ROLLBACK` propagates out of the handler, which is silence.
fn fail(conn: &Connection) -> Advance {
    if !conn.is_autocommit() && conn.execute_batch("ROLLBACK").is_err() {
        return Advance::Silence;
    }
    Advance::StorageError
}

/// Python's `sqlite3.connect(path)` never reads `path` as a URI, but the bundled SQLite is built
/// with `SQLITE_USE_URI`, which reads a name starting with `file:` as one whatever the open
/// flags. Such a (relative) path is passed as `./file:…`, the same file.
fn sqlite_path(path: &Path) -> Cow<'_, Path> {
    if path.as_os_str().as_encoded_bytes().starts_with(b"file:") {
        Cow::Owned(Path::new(".").join(path))
    } else {
        Cow::Borrowed(path)
    }
}

fn int(row: &Row<'_>, i: usize) -> Result<i64, ()> {
    match row.get_ref(i) {
        Ok(ValueRef::Integer(n)) => Ok(n),
        _ => Err(()),
    }
}

fn text(row: &Row<'_>, i: usize) -> Result<String, ()> {
    match row.get_ref(i) {
        Ok(ValueRef::Text(b)) => std::str::from_utf8(b).map(str::to_owned).map_err(drop),
        _ => Err(()),
    }
}

/// The reference's `SELECT … WHERE key_id=?` and `fetchone()`. A row with a foreign storage
/// class, or TEXT that is not UTF-8, is an error.
fn read_row(conn: &Connection, kid: &str) -> Result<Option<Watermark>, ()> {
    let mut stmt = conn.prepare(SELECT_ROW).map_err(drop)?;
    let mut rows = stmt.query([kid]).map_err(drop)?;
    let Some(row) = rows.next().map_err(drop)? else {
        return Ok(None);
    };
    Ok(Some(Watermark {
        height: int(row, 0)?,
        max_seq: int(row, 1)?,
        max_round: int(row, 2)?,
        lock_round: int(row, 3)?,
        lock_val: PyStr::from_str(&text(row, 4)?),
        op_digest: text(row, 5)?,
    }))
}

/// The lock value as TEXT; `None` for a lone surrogate, which is never storable (Python's
/// binding would raise inside the `try`).
fn lock_val_text(lv: &PyStr) -> Option<String> {
    lv.0.iter().map(|&c| char::from_u32(c)).collect()
}

/// The directory of the database file SQLite opened: its own filename (`sqlite3_db_filename`,
/// absolute, symlinks resolved by the unix VFS), canonicalized again. None if it cannot be had.
fn resolved_dir(conn: &Connection) -> Option<PathBuf> {
    let name = conn.path().filter(|p| !p.is_empty())?;
    let canon = std::fs::canonicalize(name).ok()?;
    canon.parent().map(Path::to_path_buf)
}

fn has_op_digest(conn: &Connection) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare("PRAGMA table_info(watermarks)")?;
    let names = stmt.query_map([], |r| r.get::<_, String>(1))?;
    for name in names {
        if name? == "op_digest" {
            return Ok(true);
        }
    }
    Ok(false)
}

fn pragma<T: rusqlite::types::FromSql>(conn: &Connection, name: &str) -> rusqlite::Result<T> {
    conn.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
}

impl Store {
    /// `open_witness_db`: the schema as one batch, the `op_digest` check, then the read-back of
    /// `journal_mode` and `synchronous`.
    pub fn open(path: &Path) -> Result<Store, OpenError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(sqlite_path(path), flags).map_err(|_| OpenError::Open)?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|_| OpenError::Open)?;
        conn.execute_batch(SCHEMA).map_err(|_| OpenError::Schema)?;
        if !has_op_digest(&conn).map_err(|_| OpenError::Schema)? {
            return Err(OpenError::NoOpDigest);
        }
        let journal: String = pragma(&conn, "journal_mode").map_err(|_| OpenError::Pragma("journal_mode"))?;
        if journal != "delete" {
            return Err(OpenError::Pragma("journal_mode"));
        }
        let sync: i64 = pragma(&conn, "synchronous").map_err(|_| OpenError::Pragma("synchronous"))?;
        if sync != 3 { return Err(OpenError::Pragma("synchronous")); } // guard:sync_readback
        let dir = resolved_dir(&conn).ok_or(OpenError::Directory)?;
        // A store starts uncertain: the previous process may have died between COMMIT and its
        // barrier.
        Ok(Store {
            inner: Mutex::new(Guarded { conn, uncertain: true }),
            dir,
            path: path.to_path_buf(),
            poisoned: AtomicBool::new(false),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `ROLLBACK` on the store's connection (the caller holds the lock); a failure poisons
    /// QUERY.
    fn rollback(&self, conn: &Connection) -> bool {
        let ok = conn.execute_batch("ROLLBACK").is_ok();
        if !ok {
            self.poisoned.store(true, Ordering::Relaxed);
        }
        ok
    }

    /// `fail`; if its `ROLLBACK` fails (silence, H14), QUERY is poisoned.
    fn fail_closed(&self, conn: &Connection) -> Advance {
        let a = fail(conn);
        if a == Advance::Silence {
            self.poisoned.store(true, Ordering::Relaxed);
        }
        a
    }

    /// The connection's pragmas.
    pub fn settings(&self) -> rusqlite::Result<Settings> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let conn: &Connection = &g.conn;
        Ok(Settings {
            journal_mode: pragma(conn, "journal_mode")?,
            synchronous: pragma(conn, "synchronous")?,
            busy_timeout: pragma(conn, "busy_timeout")?,
            foreign_keys: pragma(conn, "foreign_keys")?,
            recursive_triggers: pragma(conn, "recursive_triggers")?,
        })
    }

    /// `witness_store_advance` up to the write (H10 to H14), under the mutex. Barriers B0 to B3
    /// and BR; `PendingCommit::commit` hits B4.
    pub fn begin_advance(&self, kid: &str, f: &Fields) -> Decided<'_> {
        let mut tx = Tx { g: self.inner.lock().unwrap_or_else(PoisonError::into_inner), armed: true }; // guard:serialize
        hit("B0");
        if tx.execute_batch("BEGIN IMMEDIATE").is_err() {
            return done(tx, Advance::Silence);
        }
        hit("B1");
        let prior = match read_row(&tx, kid) { Ok(p) => p, Err(()) => { let a = self.fail_closed(&tx); return done(tx, a) } }; // guard:read_in_tx
        hit("B2");
        let rule = store_rule(prior.as_ref(), f);
        let outcome = match (rule, prior) {
            (Err(code), _) => Advance::Refused(code),
            (Ok(Rule::Replay), Some(row)) => Advance::Replay(row),
            // store_rule replays only onto a row; fail closed rather than panic.
            (Ok(Rule::Replay), None) => {
                let a = self.fail_closed(&tx);
                return done(tx, a);
            }
            (Ok(Rule::Write), _) => {
                let w = fields_watermark(f);
                let Some(lv) = lock_val_text(&w.lock_val) else {
                    let a = self.fail_closed(&tx);
                    return done(tx, a);
                };
                let written = tx.execute(
                    INSERT_ROW,
                    params![kid, w.height, w.max_seq, w.max_round, w.lock_round, lv, w.op_digest],
                );
                if written.is_err() {
                    let a = self.fail_closed(&tx);
                    return done(tx, a);
                }
                hit("B3");
                return Decided::Write(PendingCommit { tx, watermark: w, dir: &self.dir, poisoned: &self.poisoned });
            }
        };
        hit("BR");
        if !self.rollback(&tx) {
            let a = self.fail_closed(&tx);
            return done(tx, a);
        }
        // An exact replay is a receipt path: while uncertain, the barrier must succeed first.
        if matches!(outcome, Advance::Replay(_)) && !tx.g.established(&self.dir) {
            return done(tx, Advance::StorageError);
        }
        done(tx, outcome)
    }

    /// `begin_advance`, then `commit` on a write.
    pub fn advance(&self, kid: &str, f: &Fields) -> Advance {
        match self.begin_advance(kid, f) {
            Decided::Write(pending) => pending.commit(),
            Decided::Done(a) => a,
        }
    }

    /// H16: the key's row under the mutex, outside a transaction. `Err` (silence) on any
    /// database error, on a row outside the parity domain, while the store is
    /// durability-uncertain and the barrier, run again, fails, and (final review m1) whenever
    /// a transaction is open on the connection (H14's failed `ROLLBACK` leaves one) or a
    /// `ROLLBACK` has failed before: nothing is read or signed from inside a transaction.
    #[allow(clippy::result_unit_err)] // the interface is fixed: every error is the same silence
    pub fn query(&self, kid: &str) -> Result<Option<Watermark>, ()> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !g.conn.is_autocommit() {
            self.poisoned.store(true, Ordering::Relaxed);
        }
        if self.poisoned.load(Ordering::Relaxed) || !g.established(&self.dir) {
            return Err(());
        }
        read_row(&g.conn, kid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_prefix_is_made_relative() {
        assert_eq!(sqlite_path(Path::new("file:x.db")), Path::new("./file:x.db"));
        assert_eq!(sqlite_path(Path::new("file:/a/b.db")), Path::new("./file:/a/b.db"));
        assert_eq!(sqlite_path(Path::new("/t/file:x.db")), Path::new("/t/file:x.db"));
        assert_eq!(sqlite_path(Path::new("x.db")), Path::new("x.db"));
    }

    #[test]
    fn schema_is_built_from_the_parts() {
        assert_eq!(
            SCHEMA,
            format!("\n{PRAGMA_JOURNAL}\n{PRAGMA_SYNC}\n{CREATE_WATERMARKS}\n")
        );
    }

    #[test]
    fn surrogates_are_not_text() {
        assert_eq!(lock_val_text(&PyStr(vec![0x61, 0x1F600])).as_deref(), Some("a\u{1F600}"));
        assert_eq!(lock_val_text(&PyStr(vec![0x61, 0xD800])), None);
    }

    const D1: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    /// A fresh, unique directory under the system temp directory (removed by the caller).
    fn scratch(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "woven-witness-unit-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("create the scratch dir");
        d
    }

    fn fields(seq: i64) -> Fields {
        Fields { h: 1, seq, mr: 0, lr: -1, lv: PyStr::from_str("v"), digest: D1.to_string() }
    }

    fn uncertain(store: &Store) -> bool {
        store.inner.lock().unwrap_or_else(PoisonError::into_inner).uncertain
    }

    /// The child half of `unwind_before_commit_leaves_the_store_uncertain`: does nothing unless
    /// that test started this process with `WOVEN_TEST_B4_DB` set (and B4 armed with a barrier
    /// directory that does not exist, so `hit("B4")` panics).
    #[cfg(feature = "crash-barriers")]
    #[test]
    fn unwind_before_commit_child() {
        let Ok(db) = std::env::var("WOVEN_TEST_B4_DB") else {
            return;
        };
        let store = Store::open(Path::new(&db)).expect("child open");
        // QUERY runs the barrier (it does not reach B4): the store is certain.
        assert_eq!(store.query("k"), Ok(None));
        assert!(!uncertain(&store), "certain after a successful barrier");
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.advance("k", &fields(1))
        }));
        assert!(unwound.is_err(), "B4 must panic without its dir");
        assert!(uncertain(&store), "an unwind at B4, after the flag is set, leaves the store uncertain");
        let g = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(g.conn.is_autocommit(), "the unwind rolled the write back");
        assert_eq!(read_row(&g.conn, "k"), Ok(None));
    }

    /// Final review m2: the durability-uncertain flag is set before COMMIT is issued (before
    /// B4, the last point before it) and cleared only once COMMIT and the barrier both
    /// succeed, so no early return or unwind between them can leave a row marked certain.
    #[cfg(feature = "crash-barriers")]
    #[test]
    fn unwind_before_commit_leaves_the_store_uncertain() {
        let dir = scratch("b4");
        let db = dir.join("w.db");
        drop(Store::open(&db).expect("create the db"));
        let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", "store::tests::unwind_before_commit_child", "--nocapture", "--test-threads=1"])
            .env("WOVEN_TEST_B4_DB", &db)
            .env("WOVEN_BARRIER_DIR", dir.join("no-such-dir"))
            .env("WOVEN_BARRIER_ARM", "B4")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("run the child");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status.success(), "child: {status}");
    }

    /// Final review m1: H14's failed `ROLLBACK` leaves a transaction open on the shared
    /// connection (as in the reference). A QUERY must not read, and sign, from inside it: it is
    /// refused (silence, as for any store error) and the store is poisoned for QUERY, even
    /// after the transaction is closed.
    #[test]
    fn query_refuses_inside_an_open_transaction() {
        let dir = scratch("m1-open");
        let store = Store::open(&dir.join("w.db")).expect("open");
        assert!(matches!(store.advance("k", &fields(1)), Advance::Committed(_)));
        // The state H14 leaves when its ROLLBACK fails: an open transaction holding a write
        // that may never commit.
        store
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .conn
            .execute_batch(&format!(
                "BEGIN; INSERT OR REPLACE INTO watermarks VALUES ('k', 9, 9, 0, -1, 'v', '{D1}');"
            ))
            .expect("open a transaction with an uncommitted write");
        assert_eq!(store.query("k"), Err(()), "no read, and no receipt, inside an open transaction");
        store
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .conn
            .execute_batch("ROLLBACK")
            .expect("close it");
        assert_eq!(store.query("k"), Err(()), "poisoned: still refused once it is closed");
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// m1, the other half: any failed `ROLLBACK` poisons the store for QUERY, even where the
    /// connection is back in autocommit. (`ROLLBACK` with no transaction open fails, which is
    /// the one failure a test can cause on demand.) ADVANCE is unchanged.
    #[test]
    fn a_failed_rollback_poisons_query() {
        let dir = scratch("m1-rollback");
        let store = Store::open(&dir.join("w.db")).expect("open");
        assert!(matches!(store.advance("k", &fields(1)), Advance::Committed(_)));
        assert!(store.query("k").is_ok());
        {
            let g = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
            assert!(!store.rollback(&g.conn), "ROLLBACK outside a transaction fails");
            assert!(g.conn.is_autocommit());
        }
        assert_eq!(store.query("k"), Err(()), "poisoned by the failed ROLLBACK");
        assert!(matches!(store.advance("k", &fields(1)), Advance::Replay(_)), "ADVANCE as before");
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The flag is set by `commit` and cleared by a successful barrier (both builds).
    #[test]
    fn commit_and_barrier_leave_the_store_certain() {
        let dir = scratch("certain");
        let store = Store::open(&dir.join("w.db")).expect("open");
        assert!(uncertain(&store), "a store starts uncertain");
        assert!(matches!(store.advance("k", &fields(1)), Advance::Committed(_)));
        assert!(!uncertain(&store));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

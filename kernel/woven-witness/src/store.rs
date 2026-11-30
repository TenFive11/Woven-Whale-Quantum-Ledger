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
//! Durability (owner ruling 2026-11-29, spec §5 "Durability"; an accepted durability-strengthening
//! divergence from the reference's `FULL`, spec §4.4):
//! - the schema sets `synchronous=EXTRA`, and the open reads back `3` or refuses to start;
//! - after `COMMIT` returns, and before the mutex is released (so no other connection can see the
//!   new row first), an independent barrier opens the database's directory and syncs it, checking
//!   the result: the bundled SQLite ignores a failed directory open (measured in Task 9). The
//!   directory is that of the file SQLite opened (its own filename, canonicalized at open: SQLite
//!   follows symlinks and makes a relative name absolute), not the configured path's parent.
//!
//! Storage health (owner rulings D2 and D3, spec §12.3):
//! - the mutex-guarded value holds `Health`, `Healthy` or `Quarantined(Reason)`, so it cannot be
//!   read or written without the lock;
//! - a store opens with a startup barrier (the same directory sync): failure quarantines, writes
//!   the marker and refuses to start; a marker `<db_path>.quarantined` present at open refuses to
//!   start, whatever it holds, before the database is opened;
//! - a failed barrier, a `COMMIT` error, a failed `ROLLBACK` (also in `Tx::drop`), or QUERY
//!   finding the connection not in autocommit quarantines, under the mutex, once: the marker is
//!   attempted, then one stderr line. Both stderr writes ignore their errors, so a stderr that
//!   cannot be written (EPIPE) can neither panic (release builds abort on panic) nor prevent
//!   the marker. A synchronous readback that errs or mismatches at open quarantines too
//!   (`Readback`: marker, line, exit 3);
//! - a mutex poisoned by a thread that unwound while holding it (test builds only: the release
//!   profile aborts on panic) quarantines (`Poisoned`) when it is next locked;
//! - nothing leaves `Quarantined` within the process: no later sync, commit or replay clears it;
//! - while quarantined, an ADVANCE returns silence before `BEGIN IMMEDIATE`: the database is not
//!   touched (controller ruling, within §12.3's fail-closed intent), so a storage-rule refusal
//!   (H11, H13) is silence too; refusals decided before the store (`classify`) are still sent;
//! - the normative sequence (spec §12.5) is CommitSuccess → BarrierSuccess → AuthorizeReceipt →
//!   Sign → Emit. AuthorizeReceipt checks `Healthy` under the mutex and returns a
//!   `SigningPermit` that holds the mutex guard; the caller signs inside `SigningPermit::sign`
//!   and drops the permit before it writes to the socket. So no signature is computed at or
//!   after the transition, and every request that would yield signed evidence while quarantined
//!   (a fresh ADVANCE on any key, an exact replay, QUERY) ends in silence (H16). The request that
//!   observes the fault keeps its reply (`storage_error` for a failed barrier, H14 otherwise).

use std::borrow::Cow;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// The suffix of the quarantine marker, `<db_path>.quarantined` (spec §12.3).
pub const MARKER_SUFFIX: &str = ".quarantined";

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

/// Why the store was quarantined (spec §12.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reason {
    /// The startup barrier failed.
    StartupBarrier,
    /// The durability barrier after a `COMMIT` failed.
    Barrier,
    /// `COMMIT` returned an error (it can fail after the commit point).
    Commit,
    /// A `ROLLBACK` failed.
    Rollback,
    /// QUERY found the connection inside a transaction (not in autocommit).
    QueryInTransaction,
    /// The synchronous readback at open erred or did not read back `3`.
    Readback,
    /// The store's mutex was poisoned: a thread unwound while holding it (unwind builds only).
    Poisoned,
}

impl Reason {
    /// The snake_case name, in the stderr line and the marker.
    pub fn as_str(&self) -> &'static str {
        match self {
            Reason::StartupBarrier => "startup_barrier",
            Reason::Barrier => "barrier",
            Reason::Commit => "commit",
            Reason::Rollback => "rollback",
            Reason::QueryInTransaction => "query_in_transaction",
            Reason::Readback => "readback",
            Reason::Poisoned => "poisoned",
        }
    }
}

/// The store's health. There is no transition out of `Quarantined` within the process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Health {
    Healthy,
    Quarantined(Reason),
}

/// Why the witness refuses to start on this database.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum OpenError {
    /// The database file cannot be opened or created.
    Open,
    /// The schema batch (or the column check after it) failed.
    Schema,
    /// A `watermarks` table from before witness protocol 2: refused, no migration.
    NoOpDigest,
    /// `journal_mode` did not read back as the schema set it (`delete`). A `synchronous`
    /// readback that errs or is not `3` is `Quarantined(Reason::Readback)` instead.
    Pragma(&'static str),
    /// The directory of the file SQLite opened cannot be resolved (the durability barrier
    /// needs it).
    Directory,
    /// The startup barrier failed, or the synchronous readback: the store was quarantined (the
    /// marker attempted and the stderr line printed) and the witness exits 3.
    Quarantined(Reason),
    /// A quarantine marker is present (whatever it holds): operator recovery is required, and
    /// the witness exits 3. The database was not opened.
    MarkerPresent(PathBuf),
}

/// The result of one ADVANCE at the database, as `Store::advance` reports it.
#[derive(Clone, PartialEq, Debug)]
pub enum Advance {
    /// H15: the row now holds this watermark, `COMMIT` and the barrier succeeded, and a
    /// receipt was authorized.
    Committed(Watermark),
    /// H12: the same (h, seq) and tuple; the row's watermark, nothing written, a receipt
    /// authorized.
    Replay(Watermark),
    /// H11, H13: the refusal code, after `ROLLBACK`.
    Refused(&'static str),
    /// H14: a statement inside the reference's `try` failed and the transaction is closed, or
    /// the durability barrier failed.
    StorageError,
    /// H10, H14's `ROLLBACK` failed, or (spec §12.3) the store is quarantined: nothing is sent.
    Silence,
}

/// What `begin_advance` decided.
#[must_use = "a dropped Write is rolled back: commit it, or the request was never stored"]
pub enum Decided<'a> {
    /// The row is written and the transaction is open, under the mutex, until `commit`.
    Write(PendingCommit<'a>),
    /// An exact replay, authorized: the permit holds the mutex and the row's watermark.
    Replay(SigningPermit<'a>),
    /// A refusal, a storage error or silence (including a replay while quarantined): the
    /// transaction is already closed.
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
        if self.armed && !self.g.conn.is_autocommit() && self.g.conn.execute_batch(drop_rollback()).is_err() {
            quarantine_guarded(&mut self.g, Reason::Rollback, &mut std::io::stderr());
        }
    }
}

/// The statement an armed `Tx` is rolled back with when dropped: `ROLLBACK`.
#[cfg(not(test))]
fn drop_rollback() -> &'static str {
    "ROLLBACK"
}

/// Unit tests may replace it with one that fails inside a transaction, which `ROLLBACK` itself
/// cannot be made to do (review n1).
#[cfg(test)]
fn drop_rollback() -> &'static str {
    tests::DROP_ROLLBACK.with(std::cell::Cell::get)
}

/// A normal end of `begin_advance` before a write: the transaction is as the reference leaves it.
fn done(mut tx: Tx<'_>, a: Advance) -> Decided<'_> {
    tx.armed = false;
    Decided::Done(a)
}

/// The authorization to sign one receipt or QUERY answer (spec §12.3, §12.5): it exists only
/// if the store was `Healthy` when it was created, and it holds the store's mutex guard (in a
/// disarmed `Tx`), so no quarantine can begin until it is dropped. Sign inside `sign`, drop the
/// permit, then send.
///
/// **The permit must be dropped before Emit** (final review m2). Nothing may be written to a
/// socket while a permit is live: the store's mutex would then be held across a socket write
/// (up to `SOCKET_TIMEOUT`, 2 s, per connection), and every request would wait behind a slow
/// client. Safety does not depend on it (§12.3 allows sending a receipt signed before the
/// transition), but the documented sequence does. The type does not enforce it, because `sign`
/// borrows the permit. The server keeps it by its structure: `sign_receipt` and `sign_query`
/// take the permit by value and return the signed line, so the permit is dropped before any
/// `send_all`. `test_no_send_while_a_permit_is_live` (kernel/mutants/test_run_witness_faults.py)
/// checks server.rs for this lexically.
#[must_use = "a permit holds the store's mutex: sign under it, then drop it before sending"]
pub struct SigningPermit<'a> {
    held: Tx<'a>,
    row: Option<Watermark>,
}

impl SigningPermit<'_> {
    /// The watermark the receipt attests: the committed row, the replayed row, or QUERY's row
    /// (`None`: nothing recorded for the key).
    pub fn row(&self) -> Option<&Watermark> {
        self.row.as_ref()
    }

    /// Computes the signature (`f`) while the permit, and so the mutex, is held. `f` must not
    /// write to a socket, and the caller must drop the permit before it sends the signed line
    /// (see `SigningPermit`: borrowed here, so this is not enforced by the type).
    pub fn sign<T>(&self, f: impl FnOnce() -> T) -> T {
        // The guard is held, so no quarantine can have begun since AuthorizeReceipt.
        debug_assert_eq!(self.held.g.health, Health::Healthy);
        f() // guard:sign_under_permit
    }
}

/// A written, uncommitted watermark. It holds the store's mutex and the open transaction.
#[must_use = "dropped without commit, the write is rolled back"]
pub struct PendingCommit<'a> {
    tx: Tx<'a>,
    watermark: Watermark,
    store: &'a Store,
}

impl<'a> PendingCommit<'a> {
    /// The watermark that `commit` will make durable. Nothing may be signed from it.
    pub fn watermark(&self) -> &Watermark {
        &self.watermark
    }

    /// Barrier B4, then `COMMIT`, then the durability barrier, then AuthorizeReceipt (spec
    /// §12.5). A permit for the committed watermark once all three succeed. Otherwise: a
    /// `COMMIT` error quarantines (H14: `storage_error`, or silence if its `ROLLBACK` fails); a
    /// failed barrier quarantines (`storage_error`); a quarantined store gives silence. Only
    /// the permit keeps the mutex.
    pub fn commit(mut self) -> Result<SigningPermit<'a>, Advance> {
        hit("B4");
        let committed = self.tx.execute_batch("COMMIT"); // guard:sqlite_commit
        if committed.is_err() {
            // An uncertain outcome: COMMIT can fail after the commit point (SQLite reports a
            // failed directory sync after the journal unlink).
            let a = fail(&self.tx);
            self.store.quarantine(&mut self.tx.g, Reason::Commit);
            self.tx.armed = false;
            return Err(a);
        }
        self.tx.armed = false;
        if sync_dir(&self.store.dir).is_err() {
            self.store.quarantine(&mut self.tx.g, Reason::Barrier);
            return Err(Advance::StorageError);
        }
        self.store.authorize(self.tx, Some(self.watermark)).ok_or(Advance::Silence)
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

/// What the store's mutex guards: the connection, the store's health (so the health cannot be
/// read or written without the lock) and the marker's path, `<db_path>.quarantined`.
struct Guarded {
    conn: Connection,
    health: Health,
    marker: PathBuf,
}

/// The witness's one connection, behind the reference's `db_lock`.
pub struct Store {
    inner: Mutex<Guarded>,
    /// The directory of the file SQLite opened (symlinks resolved, absolute), which is where
    /// SQLite creates and unlinks the journal.
    dir: PathBuf,
    path: PathBuf,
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
    #[cfg(test)]
    tests::ROW_READS.with(|n| n.set(n.get() + 1));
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

/// `<db_path>.quarantined`.
fn marker_path(path: &Path) -> PathBuf {
    let mut m = path.as_os_str().to_owned();
    m.push(MARKER_SUFFIX);
    PathBuf::from(m)
}

/// Seconds since the Unix epoch as RFC 3339 UTC, `YYYY-MM-DDTHH:MM:SSZ` (proleptic Gregorian).
fn rfc3339_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Days to civil date (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Creates the marker (`create_new`), writes `reason=<reason>\ntime=<RFC3339 UTC>\n`, syncs
/// the file, then syncs its directory. A marker that already exists (made by hand, say) counts
/// as persisted: presence is what a restart checks.
fn write_marker(marker: &Path, r: Reason) -> std::io::Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut f = match std::fs::OpenOptions::new().write(true).create_new(true).open(marker) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        Err(e) => return Err(e),
    };
    f.write_all(format!("reason={}\ntime={}\n", r.as_str(), rfc3339_utc(now)).as_bytes())?;
    f.sync_all()?;
    let dir = match marker.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    sync_dir(dir)
}

/// The marker, then the stderr lines (spec §12.3), in that order, so a stderr that cannot be
/// written never prevents the marker. Every write to `err` ignores its error: it cannot panic.
fn report_quarantine(marker: &Path, r: Reason, err: &mut dyn Write) {
    let persisted = write_marker(marker, r);
    let _ = writeln!(err, "woven-witness: quarantined: {}", r.as_str());
    if let Err(e) = persisted {
        let _ = writeln!(err, "woven-witness: quarantine marker not persisted: {e}");
    }
}

/// Enters `Quarantined(r)` (the caller holds the lock). The state is set first; on the
/// transition only, which happens once per process, the marker and the line follow. Once
/// quarantined, the first reason stays.
fn quarantine_guarded(g: &mut Guarded, r: Reason, err: &mut dyn Write) {
    if g.health != Health::Healthy {
        return;
    }
    g.health = Health::Quarantined(r);
    report_quarantine(&g.marker, r, err);
}

/// What `open` runs that a unit test can replace: the startup barrier, and the synchronous
/// readback.
#[derive(Clone, Copy)]
struct OpenHooks {
    startup: fn(&Path) -> std::io::Result<()>,
    synchronous: fn(&Connection) -> rusqlite::Result<i64>,
}

impl OpenHooks {
    const REAL: OpenHooks = OpenHooks { startup: sync_dir, synchronous: |c| pragma(c, "synchronous") };
}

/// The open up to the synchronous readback; a readback error or mismatch is
/// `Quarantined(Readback)` (the caller reports it).
fn open_conn(path: &Path, hooks: OpenHooks) -> Result<Connection, OpenError> {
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
    let sync: i64 = (hooks.synchronous)(&conn).map_err(|_| OpenError::Quarantined(Reason::Readback))?;
    if sync != 3 { return Err(OpenError::Quarantined(Reason::Readback)); } // guard:sync_readback
    Ok(conn)
}

impl Store {
    /// `open_witness_db`: the marker check (spec §12.3), the schema as one batch, the
    /// `op_digest` check, the read-back of `journal_mode` and `synchronous` (a synchronous
    /// readback error quarantines), then the startup barrier.
    pub fn open(path: &Path) -> Result<Store, OpenError> {
        Store::open_with(path, OpenHooks::REAL)
    }

    /// `open`, with its hooks given (a test seam; `open` passes the real ones).
    fn open_with(path: &Path, hooks: OpenHooks) -> Result<Store, OpenError> {
        // Presence is what matters: anything at the marker's path, or a failure to tell (any
        // error but NotFound), refuses, before the database is opened.
        let marker = marker_path(path);
        match std::fs::symlink_metadata(&marker) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(OpenError::MarkerPresent(marker)),
        }
        let conn = match open_conn(path, hooks) {
            Ok(conn) => conn,
            Err(OpenError::Quarantined(r)) => {
                report_quarantine(&marker, r, &mut std::io::stderr());
                return Err(OpenError::Quarantined(r));
            }
            Err(e) => return Err(e),
        };
        let dir = resolved_dir(&conn).ok_or(OpenError::Directory)?;
        let store = Store {
            inner: Mutex::new(Guarded { conn, health: Health::Healthy, marker }),
            dir,
            path: path.to_path_buf(),
        };
        // The previous process may have died between COMMIT and its barrier: the startup
        // barrier establishes what is stored, or the witness does not start.
        if (hooks.startup)(&store.dir).is_err() {
            let mut g = store.lock();
            store.quarantine(&mut g, Reason::StartupBarrier);
            return Err(OpenError::Quarantined(Reason::StartupBarrier));
        }
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The store's mutex. A poisoned mutex (a thread unwound while holding it; unwind builds
    /// only) quarantines.
    fn lock(&self) -> MutexGuard<'_, Guarded> {
        self.inner.lock().unwrap_or_else(|poisoned: PoisonError<_>| {
            let mut g = poisoned.into_inner();
            self.quarantine(&mut g, Reason::Poisoned);
            g
        })
    }

    /// The store's health, under the mutex.
    pub fn health(&self) -> Health {
        self.lock().health
    }

    /// Enters `Quarantined(r)` (the caller holds the lock): the state first, then, on the
    /// transition only (once per process), the marker attempt and the stderr line. A marker
    /// failure goes to stderr and changes nothing. No stderr write can panic.
    fn quarantine(&self, g: &mut Guarded, r: Reason) {
        quarantine_guarded(g, r, &mut std::io::stderr());
    }

    /// AuthorizeReceipt (spec §12.5): a permit, holding the mutex, only if the store is
    /// healthy now. Barrier BQ (test builds only) sits between the check and the permit.
    fn authorize<'a>(&'a self, mut tx: Tx<'a>, row: Option<Watermark>) -> Option<SigningPermit<'a>> {
        tx.armed = false;
        if tx.g.health != Health::Healthy { return None; } // guard:authorize_receipt
        hit("BQ");
        Some(SigningPermit { held: tx, row })
    }

    /// `ROLLBACK` on the store's connection (the caller holds the lock); a failure
    /// quarantines.
    fn rollback(&self, tx: &mut Tx<'_>) -> bool {
        let ok = tx.execute_batch("ROLLBACK").is_ok();
        if !ok {
            self.quarantine(&mut tx.g, Reason::Rollback);
        }
        ok
    }

    /// `fail`; if its `ROLLBACK` fails (silence, H14), the store is quarantined.
    fn fail_closed(&self, tx: &mut Tx<'_>) -> Advance {
        let a = fail(tx);
        if a == Advance::Silence {
            self.quarantine(&mut tx.g, Reason::Rollback);
        }
        a
    }

    /// The connection's pragmas.
    pub fn settings(&self) -> rusqlite::Result<Settings> {
        let g = self.lock();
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
    /// and BR; `PendingCommit::commit` hits B4. While quarantined: silence, before `BEGIN
    /// IMMEDIATE`, with nothing read or written. An exact replay is authorized here, after its
    /// `ROLLBACK`.
    pub fn begin_advance(&self, kid: &str, f: &Fields) -> Decided<'_> {
        let mut tx = Tx { g: self.lock(), armed: true }; // guard:serialize
        if tx.g.health != Health::Healthy { return done(tx, Advance::Silence); } // guard:quarantine_before_begin
        hit("B0");
        if tx.execute_batch("BEGIN IMMEDIATE").is_err() {
            return done(tx, Advance::Silence);
        }
        hit("B1");
        let prior = match read_row(&tx, kid) { Ok(p) => p, Err(()) => { let a = self.fail_closed(&mut tx); return done(tx, a) } }; // guard:read_in_tx
        hit("B2");
        let rule = store_rule(prior.as_ref(), f);
        let outcome = match (rule, prior) {
            (Err(code), _) => Advance::Refused(code),
            (Ok(Rule::Replay), Some(row)) => Advance::Replay(row),
            // store_rule replays only onto a row; fail closed rather than panic.
            (Ok(Rule::Replay), None) => {
                let a = self.fail_closed(&mut tx);
                return done(tx, a);
            }
            (Ok(Rule::Write), _) => {
                let w = fields_watermark(f);
                let Some(lv) = lock_val_text(&w.lock_val) else {
                    let a = self.fail_closed(&mut tx);
                    return done(tx, a);
                };
                let written = tx.execute(
                    INSERT_ROW,
                    params![kid, w.height, w.max_seq, w.max_round, w.lock_round, lv, w.op_digest],
                );
                if written.is_err() {
                    let a = self.fail_closed(&mut tx);
                    return done(tx, a);
                }
                hit("B3");
                return Decided::Write(PendingCommit { tx, watermark: w, store: self });
            }
        };
        hit("BR");
        if !self.rollback(&mut tx) {
            let a = self.fail_closed(&mut tx);
            return done(tx, a);
        }
        match outcome {
            // An exact replay is a receipt path: AuthorizeReceipt, from the stored row.
            Advance::Replay(row) => match self.authorize(tx, Some(row)) {
                Some(permit) => Decided::Replay(permit),
                None => Decided::Done(Advance::Silence),
            },
            other => done(tx, other),
        }
    }

    /// `begin_advance`, then `commit` on a write, as one outcome; a permit is dropped at once
    /// (nothing is signed here).
    pub fn advance(&self, kid: &str, f: &Fields) -> Advance {
        match self.begin_advance(kid, f) {
            Decided::Write(pending) => match pending.commit() {
                Ok(permit) => permit.row().cloned().map_or(Advance::Silence, Advance::Committed),
                Err(a) => a,
            },
            Decided::Replay(permit) => permit.row().cloned().map_or(Advance::Silence, Advance::Replay),
            Decided::Done(a) => a,
        }
    }

    /// H16 under the mutex, outside a transaction: AuthorizeReceipt for a QUERY answer, a permit
    /// holding the key's row (`None` inside it: nothing recorded). `None` (silence) on any
    /// database error, on a row outside the parity domain, while quarantined (checked first,
    /// before any database access: a read could make SQLite roll back a hot journal onto the
    /// faulted storage; R1c review I4), and whenever a transaction is open on the connection
    /// (H14's failed `ROLLBACK` leaves one), which quarantines (final review m1, D3): nothing is
    /// read or signed from inside a transaction.
    pub fn query_permit(&self, kid: &str) -> Option<SigningPermit<'_>> {
        let mut tx = Tx { g: self.lock(), armed: false };
        if tx.g.health != Health::Healthy { return None; } // guard:quarantine_before_read
        if !tx.is_autocommit() {
            self.quarantine(&mut tx.g, Reason::QueryInTransaction);
            return None;
        }
        let row = read_row(&tx, kid).ok()?;
        self.authorize(tx, row)
    }

    /// `query_permit`'s row, the permit dropped at once (nothing is signed here). `Err` is
    /// silence.
    #[allow(clippy::result_unit_err)] // the interface is fixed: every error is the same silence
    pub fn query(&self, kid: &str) -> Result<Option<Watermark>, ()> {
        self.query_permit(kid).map(|p| p.row().cloned()).ok_or(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// `Tx::drop`'s statement on this test's thread (`drop_rollback`).
        pub(super) static DROP_ROLLBACK: std::cell::Cell<&'static str> = const { std::cell::Cell::new("ROLLBACK") };
        /// Calls of `read_row` on this test's thread.
        pub(super) static ROW_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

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

    /// Final review m1 and D3: H14's failed `ROLLBACK` leaves a transaction open on the shared
    /// connection (as in the reference). A QUERY must not read, and sign, from inside it: it is
    /// refused (silence, as for any store error) and the store is quarantined
    /// (`QueryInTransaction`), so QUERY and ADVANCE stay silent once the transaction is closed.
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
        assert_eq!(store.query("k"), Err(()), "quarantined: still refused once it is closed");
        assert_eq!(health(&store), Health::Quarantined(Reason::QueryInTransaction));
        assert_eq!(permitted(&store, "k", &fields(1)), Err(Advance::Silence), "exact replay");
        assert_eq!(permitted(&store, "j", &fields(1)), Err(Advance::Silence), "fresh");
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- D2/D3 (owner ruling 2026-11-29, spec §12.3): quarantine for the life of the process.

    fn health(store: &Store) -> Health {
        store.inner.lock().unwrap_or_else(PoisonError::into_inner).health
    }

    /// The ADVANCE as the server sees it: the watermark of a permit (a receipt may be signed),
    /// or the unsigned outcome.
    fn permitted(store: &Store, kid: &str, f: &Fields) -> Result<Watermark, Advance> {
        match store.begin_advance(kid, f) {
            Decided::Write(pending) => pending.commit().map(|p| p.row().cloned().expect("a committed row")),
            Decided::Replay(p) => Ok(p.row().cloned().expect("a replayed row")),
            Decided::Done(a) => Err(a),
        }
    }

    fn query_row(store: &Store, kid: &str) -> Option<Option<Watermark>> {
        store.query_permit(kid).map(|p| p.row().cloned())
    }

    fn marker_of(db: &Path) -> PathBuf {
        let mut m = db.as_os_str().to_owned();
        m.push(".quarantined");
        PathBuf::from(m)
    }

    fn wm1(seq: i64) -> Watermark {
        fields_watermark(&fields(seq))
    }

    /// Final review m1 (spec §12.3, §12.5): AuthorizeReceipt checks health itself, under the
    /// guard it is handed. Every shipped caller has checked health earlier under the same guard
    /// (`begin_advance`, `query_permit`), so no behavioural test reached this check. Here the
    /// store is made `Quarantined` on the held guard after those early checks, the state a
    /// refactor that released the guard between them and AuthorizeReceipt would leave:
    /// AuthorizeReceipt itself, and the committed receipt's path through `commit`, must give no
    /// permit. The planted fault `authorize_check_removed` (kernel/mutants/run_witness_faults.py)
    /// disables the check and is caught here, at `VIOLATION:permit_while_quarantined`.
    #[test]
    fn authorize_refuses_a_quarantined_guard() {
        const TAG: &str = "VIOLATION:permit_while_quarantined";
        let dir = scratch("m1-authorize");
        let store = Store::open(&dir.join("w.db")).expect("open");
        assert_eq!(permitted(&store, "k", &fields(1)), Ok(wm1(1)), "healthy: a permit");
        let set = |h: Health| store.inner.lock().unwrap_or_else(PoisonError::into_inner).health = h;

        // AuthorizeReceipt directly, for a receipt's row and for QUERY's "nothing recorded".
        for row in [Some(wm1(1)), None] {
            let mut tx = Tx { g: store.inner.lock().unwrap_or_else(PoisonError::into_inner), armed: false };
            tx.g.health = Health::Quarantined(Reason::Barrier);
            assert!(store.authorize(tx, row.clone()).is_none(), "{TAG}: AuthorizeReceipt gave a permit ({row:?})");
            set(Health::Healthy);
        }

        // The committed receipt's path: COMMIT and the durability barrier succeed, and the
        // store is quarantined on the guard that `commit` carries to AuthorizeReceipt.
        match store.begin_advance("k", &fields(2)) {
            Decided::Write(mut pending) => {
                pending.tx.g.health = Health::Quarantined(Reason::Barrier);
                let got = pending.commit().map(|p| p.row().cloned());
                assert_eq!(got, Err(Advance::Silence), "{TAG}: a permit from commit while quarantined");
            }
            _ => panic!("expected a pending write"),
        }
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Q1, Q2, Q7: a failed barrier gives no receipt and quarantines; once the directory can
    /// be synced again, a fresh commit still gets no permit; another failure keeps the first
    /// reason.
    #[test]
    fn barrier_failure_quarantines_for_life() {
        let dir = scratch("q-barrier");
        let mut store = Store::open(&dir.join("w.db")).expect("open");
        assert_eq!(health(&store), Health::Healthy);
        assert_eq!(permitted(&store, "k", &fields(1)), Ok(wm1(1)));
        let real = std::mem::replace(&mut store.dir, dir.join("no-such-dir"));
        assert_eq!(permitted(&store, "k", &fields(2)), Err(Advance::StorageError), "the faulting request");
        assert_eq!(health(&store), Health::Quarantined(Reason::Barrier));
        store.dir = real;
        assert_eq!(sync_dir(&store.dir).map_err(drop), Ok(()), "the directory syncs again");
        assert_eq!(permitted(&store, "k", &fields(3)), Err(Advance::Silence), "a later sync does not clear it");
        assert_eq!(health(&store), Health::Quarantined(Reason::Barrier));
        store.dir = dir.join("no-such-dir");
        // Q7: the directory fails again; the store is not touched, the first reason stays.
        assert_eq!(permitted(&store, "k", &fields(4)), Err(Advance::Silence));
        assert_eq!(health(&store), Health::Quarantined(Reason::Barrier), "repeated failures keep the first");
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `COMMIT` that returns an error (here: no transaction is active any more) quarantines.
    #[test]
    fn commit_error_quarantines() {
        let dir = scratch("q-commit");
        let store = Store::open(&dir.join("w.db")).expect("open");
        match store.begin_advance("k", &fields(1)) {
            Decided::Write(pending) => {
                pending.tx.execute_batch("ROLLBACK").expect("end the transaction under COMMIT");
                assert_eq!(pending.commit().map(|p| p.row().cloned()), Err(Advance::StorageError));
            }
            _ => panic!("expected a pending write"),
        }
        assert_eq!(health(&store), Health::Quarantined(Reason::Commit));
        assert_eq!(permitted(&store, "k", &fields(2)), Err(Advance::Silence));
        assert_eq!(query_row(&store, "k"), None);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// D3 as an instance of quarantine: after a failed `ROLLBACK`, neither ADVANCE (fresh or
    /// replay) nor QUERY gets a permit, even though the connection is back in autocommit.
    #[test]
    fn failed_rollback_quarantines_advance_and_query() {
        let dir = scratch("q-rollback");
        let store = Store::open(&dir.join("w.db")).expect("open");
        assert_eq!(permitted(&store, "k", &fields(1)), Ok(wm1(1)));
        {
            let mut tx = Tx { g: store.inner.lock().unwrap_or_else(PoisonError::into_inner), armed: false };
            assert!(!store.rollback(&mut tx), "ROLLBACK outside a transaction fails");
            assert!(tx.is_autocommit());
        }
        assert_eq!(health(&store), Health::Quarantined(Reason::Rollback));
        assert_eq!(permitted(&store, "k", &fields(1)), Err(Advance::Silence), "exact replay");
        assert_eq!(permitted(&store, "k", &fields(2)), Err(Advance::Silence), "fresh");
        assert_eq!(query_row(&store, "k"), None, "QUERY");
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Q3: the replay path itself is refused, not only the fresh path (review focus 1).
    #[test]
    fn replay_after_fault_is_silent() {
        let dir = scratch("q-replay");
        let mut store = Store::open(&dir.join("w.db")).expect("open");
        assert_eq!(permitted(&store, "k", &fields(1)), Ok(wm1(1)));
        assert_eq!(permitted(&store, "k", &fields(1)), Ok(wm1(1)), "a replay is permitted while healthy");
        let real = std::mem::replace(&mut store.dir, dir.join("no-such-dir"));
        assert_eq!(permitted(&store, "j", &fields(1)), Err(Advance::StorageError));
        store.dir = real;
        match store.begin_advance("k", &fields(1)) {
            Decided::Done(a) => assert_eq!(a, Advance::Silence, "the replay is silence"),
            Decided::Replay(_) => panic!("a replay permit after the fault"),
            Decided::Write(_) => panic!("a replay writes nothing"),
        }
        // A storage-rule refusal needs the database, which a quarantined store does not touch.
        assert_eq!(permitted(&store, "k", &Fields { h: 0, ..fields(0) }), Err(Advance::Silence));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Q4: a fresh ADVANCE for another key, once the directory syncs again, gets no permit, and
    /// writes nothing.
    #[test]
    fn other_key_after_fault_is_silent() {
        let dir = scratch("q-other");
        let mut store = Store::open(&dir.join("w.db")).expect("open");
        let real = std::mem::replace(&mut store.dir, dir.join("no-such-dir"));
        assert_eq!(permitted(&store, "k", &fields(1)), Err(Advance::StorageError));
        store.dir = real;
        assert_eq!(permitted(&store, "other", &fields(1)), Err(Advance::Silence));
        let g = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(read_row(&g.conn, "other"), Ok(None), "not written");
        drop(g);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Q5/Q6 (review focus 2): a QUERY that arrives while another request holds the mutex
    /// blocks, and sees the quarantine that request's fault entered.
    #[test]
    fn query_after_concurrent_fault_is_silent() {
        let dir = scratch("q-concurrent");
        let mut store = Store::open(&dir.join("w.db")).expect("open");
        assert_eq!(permitted(&store, "k", &fields(1)), Ok(wm1(1)));
        store.dir = dir.join("no-such-dir");
        let store = &store;
        std::thread::scope(|s| {
            let Decided::Write(pending) = store.begin_advance("k", &fields(2)) else { panic!("a write") };
            let (tx, rx) = std::sync::mpsc::channel();
            s.spawn(move || {
                let got = query_row(store, "k");
                tx.send(got).expect("send");
            });
            assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "QUERY waits for the mutex");
            assert_eq!(pending.commit().map(|p| p.row().cloned()), Err(Advance::StorageError));
            assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(None), "no signed answer");
        });
        assert_eq!(health(store), Health::Quarantined(Reason::Barrier));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The marker `<db_path>.quarantined`: `reason=<reason>\ntime=<RFC3339 UTC>\n`.
    #[test]
    fn marker_written_on_quarantine() {
        let dir = scratch("q-marker");
        let db = dir.join("w.db");
        let mut store = Store::open(&db).expect("open");
        assert!(!marker_of(&db).exists());
        store.dir = dir.join("no-such-dir");
        assert_eq!(permitted(&store, "k", &fields(1)), Err(Advance::StorageError));
        let text = std::fs::read_to_string(marker_of(&db)).expect("the marker");
        let (reason, time) = text.split_once('\n').expect("two lines");
        assert_eq!(reason, "reason=barrier");
        let time = time.strip_prefix("time=").expect("time=").strip_suffix('\n').expect("a final newline");
        assert_eq!(time.len(), "2026-11-29T12:00:00Z".len(), "{time}");
        assert!(time.ends_with('Z') && time.as_bytes()[10] == b'T', "{time}");
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review focus 3: the marker cannot be created; the process is quarantined all the same.
    #[test]
    fn marker_write_failure_keeps_quarantine() {
        let dir = scratch("q-marker-fail");
        let store = Store::open(&dir.join("w.db")).expect("open");
        let marker = dir.join("no-such-dir").join("w.db.quarantined");
        let mut g = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.marker = marker.clone();
        store.quarantine(&mut g, Reason::Barrier);
        assert_eq!(g.health, Health::Quarantined(Reason::Barrier));
        drop(g);
        assert!(!marker.exists());
        assert_eq!(query_row(&store, "k"), None);
        assert_eq!(permitted(&store, "k", &fields(1)), Err(Advance::Silence));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_with_marker_refuses() {
        let dir = scratch("q-open-marker");
        let db = dir.join("w.db");
        std::fs::write(marker_of(&db), "reason=barrier\ntime=2026-11-29T00:00:00Z\n").expect("plant");
        assert_eq!(Store::open(&db).err(), Some(OpenError::MarkerPresent(marker_of(&db))));
        assert!(!db.exists(), "refused before the database is opened");
        // Only an operator removes it; then the store opens healthy.
        std::fs::remove_file(marker_of(&db)).expect("operator removal");
        let store = Store::open(&db).expect("open after removal");
        assert_eq!(health(&store), Health::Healthy);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review focus 4: presence is what matters, whatever the marker holds or is.
    #[test]
    fn empty_marker_refuses_start() {
        let dir = scratch("q-empty-marker");
        let db = dir.join("w.db");
        drop(Store::open(&db).expect("create"));
        std::fs::write(marker_of(&db), b"").expect("an empty marker");
        assert_eq!(Store::open(&db).err(), Some(OpenError::MarkerPresent(marker_of(&db))));
        std::fs::remove_file(marker_of(&db)).expect("remove");
        std::fs::create_dir(marker_of(&db)).expect("a directory as the marker");
        assert_eq!(Store::open(&db).err(), Some(OpenError::MarkerPresent(marker_of(&db))));
        std::fs::remove_dir(marker_of(&db)).expect("remove");
        std::os::unix::fs::symlink(dir.join("nowhere"), marker_of(&db)).expect("a dangling symlink");
        assert_eq!(Store::open(&db).err(), Some(OpenError::MarkerPresent(marker_of(&db))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The startup barrier: failure quarantines (StartupBarrier), writes the marker and refuses
    /// to start; the next start then refuses on the marker.
    #[test]
    fn startup_barrier_failure_refuses() {
        let dir = scratch("q-startup");
        let db = dir.join("w.db");
        let failing: fn(&Path) -> std::io::Result<()> = |_| Err(std::io::Error::from_raw_os_error(5));
        assert_eq!(
            Store::open_with(&db, OpenHooks { startup: failing, ..OpenHooks::REAL }).err(),
            Some(OpenError::Quarantined(Reason::StartupBarrier))
        );
        let text = std::fs::read_to_string(marker_of(&db)).expect("the marker");
        assert!(text.starts_with("reason=startup_barrier\ntime="), "{text:?}");
        assert_eq!(Store::open(&db).err(), Some(OpenError::MarkerPresent(marker_of(&db))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// AuthorizeReceipt → Sign is serialized: while a permit is held (here: while signing), a
    /// second thread's `begin_advance` waits for the mutex, and proceeds once it is dropped.
    #[test]
    fn permit_holds_mutex_while_signing() {
        let dir = scratch("q-permit");
        let store = Store::open(&dir.join("w.db")).expect("open");
        std::thread::scope(|s| {
            let Decided::Write(pending) = store.begin_advance("k", &fields(1)) else { panic!("a write") };
            let permit = pending.commit().unwrap_or_else(|a| panic!("{a:?}"));
            let (tx, rx) = std::sync::mpsc::channel();
            let store = &store;
            s.spawn(move || {
                let got = permitted(store, "j", &fields(1));
                tx.send(got).expect("send");
            });
            let waited = permit.sign(|| rx.recv_timeout(Duration::from_millis(300)));
            assert!(waited.is_err(), "the second request ran while the permit was held");
            drop(permit);
            assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(Ok(wm1(1))));
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The child half of the stderr tests: does nothing unless started with
    /// `WOVEN_TEST_Q_MODE` and `WOVEN_TEST_Q_DIR`. Two faults (a failed barrier, then a failed
    /// `ROLLBACK`) and a QUERY. Modes: `closed` (stderr is a pipe whose reader is gone: waits
    /// until a write fails first), `once`, `unwritable` (the marker's directory does not exist),
    /// `present` (a marker is created by hand after the open).
    #[test]
    fn quarantine_stderr_child() {
        use std::io::Write;
        let (Ok(mode), Ok(dir)) = (std::env::var("WOVEN_TEST_Q_MODE"), std::env::var("WOVEN_TEST_Q_DIR")) else {
            return;
        };
        let dir = PathBuf::from(dir);
        if mode == "closed" {
            let until = std::time::Instant::now() + Duration::from_secs(10);
            while std::io::stderr().write_all(b"probe\n").is_ok() {
                assert!(std::time::Instant::now() < until, "stderr never closed");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let db = dir.join("w.db");
        let mut store = Store::open(&db).expect("open");
        if mode == "unwritable" {
            store.inner.lock().unwrap_or_else(PoisonError::into_inner).marker =
                dir.join("no-such-dir").join("w.db.quarantined");
        }
        if mode == "present" {
            std::fs::write(marker_of(&db), b"").expect("a marker made by hand");
        }
        let real = std::mem::replace(&mut store.dir, dir.join("no-such-dir"));
        assert_eq!(permitted(&store, "k", &fields(1)), Err(Advance::StorageError));
        store.dir = real;
        {
            let mut tx = Tx { g: store.inner.lock().unwrap_or_else(PoisonError::into_inner), armed: false };
            assert!(!store.rollback(&mut tx), "a second fault");
        }
        assert_eq!(query_row(&store, "k"), None);
        assert_eq!(health(&store), Health::Quarantined(Reason::Barrier));
        assert_eq!(marker_of(&db).exists(), mode != "unwritable", "{mode}");
    }

    fn q_child(mode: &str, dir: &Path) -> std::process::Command {
        let mut cmd = std::process::Command::new(std::env::current_exe().expect("test binary"));
        cmd.args(["--exact", "store::tests::quarantine_stderr_child", "--nocapture", "--test-threads=1"])
            .env("WOVEN_TEST_Q_MODE", mode)
            .env("WOVEN_TEST_Q_DIR", dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null());
        cmd
    }

    /// Review I1: a stderr that cannot be written (EPIPE: its reader is gone) cannot prevent
    /// the marker, or kill the process.
    #[test]
    fn failing_stderr_cannot_prevent_the_marker() {
        let dir = scratch("q-closed-stderr");
        let mut child = q_child("closed", &dir).stderr(std::process::Stdio::piped()).spawn().expect("spawn");
        drop(child.stderr.take());
        let status = child.wait().expect("wait");
        assert!(status.success(), "child: {status}");
        assert!(marker_of(&dir.join("w.db")).exists(), "the marker was written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review m4 and m5: the exact runtime stderr lines, each printed once across two faults; a
    /// marker that already exists counts as persisted.
    #[test]
    fn quarantine_lines_are_exact_and_printed_once() {
        let q = "woven-witness: quarantined: barrier\n";
        let cases = [
            ("once", q.to_string()),
            ("unwritable", format!("{q}woven-witness: quarantine marker not persisted: No such file or directory (os error 2)\n")),
            ("present", q.to_string()),
        ];
        for (mode, want) in cases {
            let dir = scratch("q-lines");
            let out = q_child(mode, &dir).output().expect("run the child");
            assert!(out.status.success(), "{mode}: {}", out.status);
            assert_eq!(String::from_utf8_lossy(&out.stderr), want, "{mode}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Controller ruling (spec §12.3, fail closed): while quarantined, an ADVANCE does not touch
    /// the database. A new key's row stays absent, read back on an independent connection.
    #[test]
    fn quarantined_advance_writes_nothing() {
        let dir = scratch("q-no-write");
        let db = dir.join("w.db");
        let mut store = Store::open(&db).expect("open");
        let real = std::mem::replace(&mut store.dir, dir.join("no-such-dir"));
        assert_eq!(permitted(&store, "k", &fields(1)), Err(Advance::StorageError), "the faulting request");
        store.dir = real;
        assert_eq!(permitted(&store, "fresh", &fields(1)), Err(Advance::Silence));
        assert_eq!(permitted(&store, "k", &fields(2)), Err(Advance::Silence));
        let c = Connection::open(&db).expect("an independent connection");
        let rows = |kid: &str| -> i64 {
            c.query_row("SELECT count(*) FROM watermarks WHERE key_id=?", [kid], |r| r.get(0)).expect("count")
        };
        assert_eq!(rows("fresh"), 0, "nothing written for the new key");
        assert_eq!(read_row(&c, "k"), Ok(Some(wm1(1))), "the faulting commit's row, unchanged");
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review n1 (spec §12.3): an armed `Tx` dropped inside its transaction (a `PendingCommit`
    /// dropped without `commit`, as on an unwind) whose `ROLLBACK` fails quarantines with
    /// `Rollback`: the marker is written, and every later evidence path is silent. A real
    /// `ROLLBACK` cannot be made to fail inside a transaction, so the drop's statement is
    /// replaced (unit tests only) by one that fails there and leaves the transaction open, as a
    /// failed `ROLLBACK` does.
    #[test]
    fn dropped_tx_with_failed_rollback_quarantines() {
        let dir = scratch("q-drop-rollback");
        let db = dir.join("w.db");
        let store = Store::open(&db).expect("open");
        assert_eq!(permitted(&store, "k", &fields(1)), Ok(wm1(1)));
        DROP_ROLLBACK.with(|s| s.set("ROLLBACK TO no_such_savepoint"));
        match store.begin_advance("k", &fields(2)) {
            Decided::Write(pending) => drop(pending),
            _ => panic!("expected a pending write"),
        }
        DROP_ROLLBACK.with(|s| s.set("ROLLBACK"));
        assert_eq!(health(&store), Health::Quarantined(Reason::Rollback));
        assert!(!store.inner.lock().unwrap_or_else(PoisonError::into_inner).conn.is_autocommit(),
                "the failed ROLLBACK left the transaction open");
        let text = std::fs::read_to_string(marker_of(&db)).expect("the marker");
        assert!(text.starts_with("reason=rollback\ntime="), "{text:?}");
        assert_eq!(permitted(&store, "k", &fields(1)), Err(Advance::Silence), "exact replay");
        assert_eq!(permitted(&store, "k", &fields(3)), Err(Advance::Silence), "fresh");
        assert_eq!(permitted(&store, "j", &fields(1)), Err(Advance::Silence), "another key");
        assert_eq!(query_row(&store, "k"), None, "QUERY");
        assert_eq!(health(&store), Health::Quarantined(Reason::Rollback), "the first reason stays");
        drop(store);
        assert_eq!(read_row(&Connection::open(&db).expect("open"), "k"), Ok(Some(wm1(1))), "nothing committed");
        assert_eq!(Store::open(&db).err(), Some(OpenError::MarkerPresent(marker_of(&db))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// R1c review I4 (spec §12.3; the controller's no-storage-access ruling): a quarantined
    /// QUERY is silent before any database access, so it cannot trigger SQLite's hot-journal
    /// rollback on the faulted storage. Two proofs: the store's row read is not called (a
    /// counter, unit tests only), and another connection's EXCLUSIVE lock does not delay it (any
    /// read takes a SHARED lock first, and would wait out the 5 s busy timeout).
    #[test]
    fn quarantined_query_touches_no_database() {
        let dir = scratch("q-query-no-read");
        let db = dir.join("w.db");
        let mut store = Store::open(&db).expect("open");
        assert_eq!(permitted(&store, "k", &fields(1)), Ok(wm1(1)));
        let real = std::mem::replace(&mut store.dir, dir.join("no-such-dir"));
        assert_eq!(permitted(&store, "j", &fields(1)), Err(Advance::StorageError));
        store.dir = real;
        assert_eq!(health(&store), Health::Quarantined(Reason::Barrier));
        let holder = Connection::open(&db).expect("another connection");
        holder.execute_batch("BEGIN EXCLUSIVE").expect("an exclusive lock");
        let reads = ROW_READS.with(std::cell::Cell::get);
        let t = std::time::Instant::now();
        assert_eq!(query_row(&store, "k"), None, "QUERY of a recorded key");
        assert_eq!(query_row(&store, "absent"), None, "QUERY of an absent key");
        let took = t.elapsed();
        let reads = ROW_READS.with(std::cell::Cell::get) - reads;
        holder.execute_batch("ROLLBACK").expect("release the lock");
        assert_eq!(reads, 0, "rows read while quarantined");
        assert!(took < Duration::from_secs(1), "QUERY waited on the database's lock: {took:?}");
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review m2: a `PendingCommit` dropped without `commit` (as on an unwind) rolls its write
    /// back and leaves the connection in autocommit and the store healthy.
    #[test]
    fn dropped_pending_commit_rolls_back() {
        let dir = scratch("q-dropped");
        let db = dir.join("w.db");
        let store = Store::open(&db).expect("open");
        match store.begin_advance("k", &fields(1)) {
            Decided::Write(pending) => drop(pending),
            _ => panic!("expected a pending write"),
        }
        let g = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(g.conn.is_autocommit(), "rolled back");
        assert_eq!(read_row(&g.conn, "k"), Ok(None));
        assert_eq!(g.health, Health::Healthy);
        drop(g);
        assert_eq!(read_row(&Connection::open(&db).expect("open"), "k"), Ok(None));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Spec §12.3 (review I2): an error from the synchronous readback at open, or a value other
    /// than 3, quarantines: the marker, `Quarantined(Readback)` (exit 3), then the marker refuses.
    #[test]
    fn readback_failure_quarantines() {
        type Readback = fn(&Connection) -> rusqlite::Result<i64>;
        let cases: [(&str, Readback); 2] =
            [("mismatch", |_| Ok(2)), ("error", |_| Err(rusqlite::Error::InvalidQuery))];
        for (label, synchronous) in cases {
            let dir = scratch("q-readback");
            let db = dir.join("w.db");
            assert_eq!(
                Store::open_with(&db, OpenHooks { synchronous, ..OpenHooks::REAL }).err(),
                Some(OpenError::Quarantined(Reason::Readback)),
                "{label}"
            );
            let text = std::fs::read_to_string(marker_of(&db)).expect("the marker");
            assert!(text.starts_with("reason=readback\ntime="), "{label}: {text:?}");
            assert_eq!(Store::open(&db).err(), Some(OpenError::MarkerPresent(marker_of(&db))), "{label}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Review m3: a mutex poisoned by a thread that unwound while holding it quarantines when it
    /// is next locked (unwind builds only; the release profile aborts on panic).
    #[test]
    fn poisoned_lock_quarantines() {
        let dir = scratch("q-poison");
        let db = dir.join("w.db");
        let store = Store::open(&db).expect("open");
        assert_eq!(permitted(&store, "k", &fields(1)), Ok(wm1(1)));
        let joined = std::thread::scope(|s| {
            s.spawn(|| {
                let _g = store.inner.lock();
                panic!("unwind while holding the store's mutex");
            })
            .join()
        });
        assert!(joined.is_err() && store.inner.is_poisoned());
        assert_eq!(store.health(), Health::Quarantined(Reason::Poisoned));
        assert_eq!(permitted(&store, "k", &fields(1)), Err(Advance::Silence));
        assert_eq!(query_row(&store, "k"), None);
        assert!(marker_of(&db).exists());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reasons_are_snake_case() {
        let all = [
            (Reason::StartupBarrier, "startup_barrier"),
            (Reason::Barrier, "barrier"),
            (Reason::Commit, "commit"),
            (Reason::Rollback, "rollback"),
            (Reason::QueryInTransaction, "query_in_transaction"),
            (Reason::Readback, "readback"),
            (Reason::Poisoned, "poisoned"),
        ];
        for (r, s) in all {
            assert_eq!(r.as_str(), s);
        }
    }

    #[test]
    fn marker_time_is_rfc3339_utc() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_796_041_845), "2026-11-30T12:30:45Z");
        assert_eq!(rfc3339_utc(4_107_542_399), "2100-02-28T23:59:59Z");
    }
}

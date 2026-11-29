//! Task 5: the SQLite store (spec §4.1 H10 to H16 and "Rows outside the parity domain", §5).
//! Every test works in its own unique directory under `std::env::temp_dir()`, removed on drop.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use woven_kernel::pyjson::PyStr;
use woven_kernel::witness::advance::Watermark;
use woven_kernel::witness::handler::Fields;
use woven_witness::store::{Advance, Health, OpenError, Reason, SCHEMA, Store};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// `sqlite_master.sql` of the table after Python's `open_witness_db` (system SQLite 3.53.1,
/// recorded from `python3 -I` on 2026-11-29). SQLite stores the statement without `IF NOT EXISTS`
/// and without the trailing semicolon.
const PYTHON_MASTER_SQL: &str = "CREATE TABLE watermarks (\n    key_id      TEXT PRIMARY KEY,\n    height      INTEGER NOT NULL,\n    max_seq     INTEGER NOT NULL,\n    max_round   INTEGER NOT NULL,\n    lock_round  INTEGER NOT NULL,\n    lock_val    TEXT NOT NULL,\n    op_digest   TEXT NOT NULL\n)";

const D1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const D2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "woven-witness-store-{tag}-{}-{}-{nanos}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        TempDir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .expect("list temp dir")
            .map(|e| e.expect("dir entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        set_mode(&self.0, 0o755);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
}

/// A child process that is killed and reaped however the test ends, so a failing assertion
/// never leaves a process behind.
struct Reaped(std::process::Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// This test binary, run again for one `--exact` test with `envs` set.
fn rerun(test: &str, envs: &[(&str, &Path)]) -> std::process::Command {
    let mut cmd = std::process::Command::new(std::env::current_exe().expect("test binary"));
    cmd.args(["--exact", test, "--nocapture", "--test-threads=1"]);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.stdout(std::process::Stdio::null());
    cmd
}

fn fields(h: i64, seq: i64, mr: i64, lr: i64, lv: &str, digest: &str) -> Fields {
    Fields {
        h,
        seq,
        mr,
        lr,
        lv: PyStr::from_str(lv),
        digest: digest.to_string(),
    }
}

fn wm(h: i64, seq: i64, mr: i64, lr: i64, lv: &str, digest: &str) -> Watermark {
    Watermark {
        height: h,
        max_seq: seq,
        max_round: mr,
        lock_round: lr,
        lock_val: PyStr::from_str(lv),
        op_digest: digest.to_string(),
    }
}

fn open(dir: &TempDir) -> (Store, PathBuf) {
    let path = dir.path("w.db");
    let store = Store::open(&path).unwrap_or_else(|e| panic!("open {}: {e:?}", path.display()));
    (store, path)
}

/// A second, independent connection, as another process would hold it.
fn other(path: &Path) -> Connection {
    Connection::open(path).expect("open a second connection")
}

/// The stored row as SQLite holds it, with the storage class of every column.
type RawRow = (i64, i64, i64, i64, String, String, Vec<String>);

fn raw_row(path: &Path, kid: &str) -> Option<RawRow> {
    let c = other(path);
    let mut stmt = c
        .prepare(
            "SELECT height, max_seq, max_round, lock_round, lock_val, op_digest, \
             typeof(height), typeof(max_seq), typeof(max_round), typeof(lock_round), \
             typeof(lock_val), typeof(op_digest) FROM watermarks WHERE key_id=?",
        )
        .expect("prepare");
    let mut rows = stmt.query([kid]).expect("query");
    let row = rows.next().expect("step")?;
    Some((
        row.get(0).expect("height"),
        row.get(1).expect("max_seq"),
        row.get(2).expect("max_round"),
        row.get(3).expect("lock_round"),
        row.get(4).expect("lock_val"),
        row.get(5).expect("op_digest"),
        (6..12).map(|i| row.get(i).expect("typeof")).collect(),
    ))
}

/// Asserts the row equals `w`, stored as INTEGER ×4 and TEXT ×2.
fn assert_row(path: &Path, kid: &str, w: &Watermark) {
    let (h, seq, mr, lr, lv, d, types) =
        raw_row(path, kid).unwrap_or_else(|| panic!("no row for {kid}"));
    assert_eq!(
        (h, seq, mr, lr, PyStr::from_str(&lv), d),
        (
            w.height,
            w.max_seq,
            w.max_round,
            w.lock_round,
            w.lock_val.clone(),
            w.op_digest.clone()
        ),
        "row of {kid}"
    );
    assert_eq!(
        types,
        ["integer", "integer", "integer", "integer", "text", "text"],
        "storage classes of {kid}"
    );
}

fn count_rows(path: &Path) -> i64 {
    other(path)
        .query_row("SELECT count(*) FROM watermarks", [], |r| r.get(0))
        .expect("count")
}

/// `WITNESS_SCHEMA = """…"""` in the pinned runner, by a delimiter scan.
fn reference_schema() -> String {
    let runner = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../verification/run_p5_multiheight_testnet.py");
    let text = std::fs::read_to_string(&runner).expect("read the runner");
    let open = "\nWITNESS_SCHEMA = \"\"\"";
    let start = text.find(open).expect("WITNESS_SCHEMA in the runner") + open.len();
    let len = text[start..].find("\"\"\"").expect("closing delimiter");
    assert_eq!(
        text.matches(open).count(),
        1,
        "WITNESS_SCHEMA is assigned once"
    );
    text[start..start + len].to_string()
}

#[test]
fn schema_text_equals_reference() {
    // Owner ruling 2026-11-29 (spec §5 Durability): the reference's schema with `synchronous=EXTRA`
    // for its `synchronous=FULL`, and nothing else changed.
    let reference = reference_schema();
    assert_eq!(reference.matches("PRAGMA synchronous=FULL;").count(), 1);
    assert_eq!(SCHEMA, reference.replace("PRAGMA synchronous=FULL;", "PRAGMA synchronous=EXTRA;"));
    let dir = TempDir::new("schema");
    let (_store, path) = open(&dir);
    let c = other(&path);
    let mut stmt = c
        .prepare("SELECT type, name, sql FROM sqlite_master ORDER BY name")
        .expect("prepare");
    let master: Vec<(String, String, Option<String>)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(
        master,
        [
            (
                "index".to_string(),
                "sqlite_autoindex_watermarks_1".to_string(),
                None
            ),
            (
                "table".to_string(),
                "watermarks".to_string(),
                Some(PYTHON_MASTER_SQL.to_string())
            ),
        ]
    );
}

#[test]
fn open_is_idempotent_and_keeps_rows() {
    let dir = TempDir::new("reopen");
    let (store, path) = open(&dir);
    let f = fields(3, 4, 1, 0, "v", D1);
    assert_eq!(
        store.advance("k", &f),
        Advance::Committed(wm(3, 4, 1, 0, "v", D1))
    );
    drop(store);
    let again = Store::open(&path).expect("reopen");
    assert_eq!(again.query("k"), Ok(Some(wm(3, 4, 1, 0, "v", D1))));
}

#[test]
fn open_refuses_db_without_op_digest() {
    let dir = TempDir::new("nodigest");
    let path = dir.path("old.db");
    other(&path)
        .execute_batch(
            "CREATE TABLE watermarks (key_id TEXT PRIMARY KEY, height INTEGER NOT NULL, \
             max_seq INTEGER NOT NULL, max_round INTEGER NOT NULL, lock_round INTEGER NOT NULL, \
             lock_val TEXT NOT NULL);",
        )
        .expect("create a pre-protocol-2 table");
    assert_eq!(Store::open(&path).err(), Some(OpenError::NoOpDigest));
}

/// True if this process can create a file in `dir` despite its mode (root, or
/// CAP_DAC_OVERRIDE): then directory permissions do not bind it, and SQLite will not fail.
fn ignores_dir_permissions(dir: &Path) -> bool {
    let probe = dir.join("probe");
    let created = std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(&probe);
    created
}

#[test]
fn open_refuses_bad_locations() {
    let dir = TempDir::new("badloc");

    // A missing directory.
    let missing = dir.path("missing").join("w.db");
    assert_eq!(Store::open(&missing).err(), Some(OpenError::Open));
    assert!(!dir.path("missing").exists());

    // A path that is a directory.
    let is_dir = dir.path("adir");
    std::fs::create_dir(&is_dir).expect("mkdir");
    assert_eq!(Store::open(&is_dir).err(), Some(OpenError::Open));
    assert!(is_dir.is_dir());

    // A read-only directory.
    let ro = dir.path("ro");
    std::fs::create_dir(&ro).expect("mkdir");
    set_mode(&ro, 0o555);
    let db = ro.join("w.db");
    if ignores_dir_permissions(&ro) {
        // Privileged (uid 0 here): the refusal is checked in a child that drops to uid/gid
        // 65534, where the mode binds, as it does for Python's sqlite3 (measured: "unable to
        // open database file", nothing created).
        use std::os::unix::process::CommandExt;
        set_mode(&dir.0, 0o755);
        let mut cmd = rerun("readonly_dir_child", &[("WOVEN_TEST_RO_DB", &db)]);
        cmd.uid(65534).gid(65534);
        let mut child = Reaped(cmd.spawn().expect("spawn the unprivileged child"));
        let status = child.0.wait().expect("wait");
        assert!(status.success(), "unprivileged child: {status}");
        assert!(!db.exists());
        // In this process the mode does not bind: the witness opens, as Python's sqlite3 does
        // as uid 0 (measured).
        let store = Store::open(&db).expect("a privileged process opens in a 0555 dir");
        drop(store);
        assert!(db.exists());
    } else {
        assert_readonly_refused(&db);
    }
}

fn assert_readonly_refused(db: &Path) {
    assert!(!ignores_dir_permissions(db.parent().expect("parent")), "unprivileged");
    assert_eq!(Store::open(db).err(), Some(OpenError::Open));
    assert!(!db.exists());
}

/// The child half of `open_refuses_bad_locations` for a privileged run: does nothing unless
/// that test started this process with `WOVEN_TEST_RO_DB` set.
#[test]
fn readonly_dir_child() {
    if let Ok(db) = std::env::var("WOVEN_TEST_RO_DB") {
        assert_readonly_refused(Path::new(&db));
    }
}

#[test]
fn file_prefixed_names_are_paths_not_uris() {
    let dir = TempDir::new("uri");
    // A file name that starts with "file:" names that file.
    let path = dir.path("file:x.db");
    let store = Store::open(&path).expect("open file:x.db");
    drop(store);
    assert_eq!(dir.names(), ["file:x.db"]);

    // A relative path that starts with "file:" is relative to the working directory, as
    // Python's sqlite3.connect (uri=False) takes it. As a URI it would name an absolute path:
    // that file must not be created.
    let target = dir.path("y.db");
    let relative = PathBuf::from(format!("file:{}", target.display()));
    assert!(Store::open(&relative).is_err());
    assert!(!target.exists());
    assert_eq!(dir.names(), ["file:x.db"]);
}

#[test]
fn pragmas_read_back() {
    let dir = TempDir::new("pragmas");
    let (store, _path) = open(&dir);
    let s = store.settings().expect("settings");
    assert_eq!(s.journal_mode, "delete");
    assert_eq!(s.synchronous, 3, "EXTRA (owner ruling 2026-11-29, spec §5 Durability)");
    assert_eq!(s.busy_timeout, 5000);
    // Recorded, not set: the bundled build (SQLITE_DEFAULT_FOREIGN_KEYS=1) enables foreign keys;
    // Python's sqlite3 on system SQLite 3.53.1 reports 0 and 0. The schema has no foreign keys
    // and no triggers, so neither setting changes what the witness does.
    assert_eq!(s.foreign_keys, 1);
    assert_eq!(s.recursive_triggers, 0);
}

#[test]
fn advance_rules() {
    let dir = TempDir::new("rules");
    let (store, path) = open(&dir);
    let lv = "lock \u{1F600} \"\\\u{e9}\n";
    let f = fields(5, 7, 2, 1, lv, D1);
    let w = wm(5, 7, 2, 1, lv, D1);

    // Fresh.
    assert_eq!(store.advance("ka", &f), Advance::Committed(w.clone()));
    assert_row(&path, "ka", &w);

    // The same again: a replay, with the row's (equal) watermark.
    assert_eq!(store.advance("ka", &f), Advance::Replay(w.clone()));
    assert_row(&path, "ka", &w);

    // The same (h, seq) with another lock value, rounds or digest.
    for g in [
        fields(5, 7, 2, 1, "other", D1),
        fields(5, 7, 3, 1, lv, D1),
        fields(5, 7, 2, 0, lv, D1),
        fields(5, 7, 2, 1, lv, D2),
    ] {
        assert_eq!(
            store.advance("ka", &g),
            Advance::Refused("conflicting_equal_sequence_advance")
        );
        assert_row(&path, "ka", &w);
    }

    // Lower seq, and lower height at a higher seq.
    for g in [fields(5, 6, 9, 9, lv, D1), fields(4, 8, 2, 1, lv, D1)] {
        assert_eq!(
            store.advance("ka", &g),
            Advance::Refused("monotonic_regression")
        );
        assert_row(&path, "ka", &w);
    }

    // Keys are isolated: another key starts fresh, below ka's watermark.
    let g = fields(1, 1, -1, -1, "Nil", D2);
    assert_eq!(
        store.advance("kb", &g),
        Advance::Committed(wm(1, 1, -1, -1, "Nil", D2))
    );
    assert_row(&path, "kb", &wm(1, 1, -1, -1, "Nil", D2));
    assert_row(&path, "ka", &w);

    // Forward on ka replaces its row, rounds may go down.
    let up = fields(5, 8, 0, -1, "next", D2);
    assert_eq!(
        store.advance("ka", &up),
        Advance::Committed(wm(5, 8, 0, -1, "next", D2))
    );
    assert_row(&path, "ka", &wm(5, 8, 0, -1, "next", D2));
    assert_row(&path, "kb", &wm(1, 1, -1, -1, "Nil", D2));
    assert_eq!(count_rows(&path), 2);

    // QUERY reads what was stored, and nothing for an unknown key.
    assert_eq!(store.query("ka"), Ok(Some(wm(5, 8, 0, -1, "next", D2))));
    assert_eq!(store.query("kc"), Ok(None));
}

#[test]
fn begin_advance_holds_the_write_until_commit() {
    use woven_witness::store::Decided;
    let dir = TempDir::new("pending");
    let (store, path) = open(&dir);
    let f = fields(2, 2, 0, -1, "v", D1);
    match store.begin_advance("k", &f) {
        Decided::Write(pending) => {
            assert_eq!(pending.watermark(), &wm(2, 2, 0, -1, "v", D1));
            assert_eq!(raw_row(&path, "k"), None, "not visible before COMMIT");
            let permit = pending.commit().unwrap_or_else(|a| panic!("not committed: {a:?}"));
            assert_eq!(permit.row(), Some(&wm(2, 2, 0, -1, "v", D1)));
        }
        Decided::Replay(_) => panic!("expected a pending write, got a replay"),
        Decided::Done(a) => panic!("expected a pending write, got {a:?}"),
    }
    assert_row(&path, "k", &wm(2, 2, 0, -1, "v", D1));
    match store.begin_advance("k", &f) {
        Decided::Replay(permit) => assert_eq!(permit.row(), Some(&wm(2, 2, 0, -1, "v", D1))),
        Decided::Done(a) => panic!("expected a replay permit, got {a:?}"),
        Decided::Write(_) => panic!("a replay writes nothing"),
    }
}

#[test]
fn begin_busy_is_silence() {
    let dir = TempDir::new("busy");
    let (store, path) = open(&dir);
    let holder = other(&path);
    holder.execute_batch("BEGIN EXCLUSIVE").expect("hold the lock");
    let start = Instant::now();
    let got = store.advance("k", &fields(1, 1, 0, -1, "v", D1));
    let took = start.elapsed();
    assert_eq!(got, Advance::Silence);
    assert!(
        took >= Duration::from_millis(4500) && took <= Duration::from_millis(5500),
        "BEGIN IMMEDIATE gave up after {took:?}"
    );
    holder.execute_batch("ROLLBACK").expect("release");
    // Nothing was left open: the next request is served.
    assert_eq!(
        store.advance("k", &fields(1, 1, 0, -1, "v", D1)),
        Advance::Committed(wm(1, 1, 0, -1, "v", D1))
    );
}

#[test]
fn commit_busy_is_storage_error() {
    // Another connection keeps SHARED (a read inside its transaction) while COMMIT needs
    // EXCLUSIVE: COMMIT is busy for 5 s, the transaction is still open, so ROLLBACK, then
    // storage_error. The reference measured the same: storage_error after 5.01 s, in_transaction
    // false afterwards, the row unchanged, the next request stored. Owner ruling D2 (spec §12.3):
    // a COMMIT error quarantines, so the next request is silence and nothing is written.
    let dir = TempDir::new("commitbusy");
    let (store, path) = open(&dir);
    let w = wm(1, 1, 0, -1, "v", D1);
    assert_eq!(
        store.advance("k", &fields(1, 1, 0, -1, "v", D1)),
        Advance::Committed(w.clone())
    );
    let holder = other(&path);
    holder.execute_batch("BEGIN").expect("begin");
    let n: i64 = holder
        .query_row("SELECT count(*) FROM watermarks", [], |r| r.get(0))
        .expect("take SHARED");
    assert_eq!(n, 1);
    let start = Instant::now();
    let got = store.advance("k", &fields(1, 2, 0, -1, "v", D1));
    let took = start.elapsed();
    assert_eq!(got, Advance::StorageError);
    assert!(
        took >= Duration::from_millis(4500) && took <= Duration::from_millis(5500),
        "COMMIT gave up after {took:?}"
    );
    holder.execute_batch("COMMIT").expect("release");
    assert_row(&path, "k", &w);
    assert_eq!(store.health(), Health::Quarantined(Reason::Commit));
    assert_eq!(store.advance("k", &fields(1, 2, 0, -1, "v", D1)), Advance::Silence);
    assert_row(&path, "k", &w);
}

#[test]
fn write_failure_is_storage_error() {
    // RAISE(ABORT) and RAISE(FAIL) leave the transaction open (ROLLBACK, then storage_error);
    // RAISE(ROLLBACK) ends it, so no ROLLBACK may be issued (in_transaction is false), and the
    // result is still storage_error, as the reference measured on all three.
    for mode in ["ABORT", "FAIL", "ROLLBACK"] {
        let dir = TempDir::new("writefail");
        let (store, path) = open(&dir);
        let w = wm(1, 1, 0, -1, "v", D1);
        assert_eq!(
            store.advance("k", &fields(1, 1, 0, -1, "v", D1)),
            Advance::Committed(w.clone())
        );
        other(&path)
            .execute_batch(&format!(
                "CREATE TRIGGER planted BEFORE INSERT ON watermarks \
                 BEGIN SELECT RAISE({mode}, 'planted'); END;"
            ))
            .expect("plant the trigger");
        assert_eq!(
            store.advance("k", &fields(1, 2, 0, -1, "v", D1)),
            Advance::StorageError,
            "RAISE({mode})"
        );
        assert_row(&path, "k", &w);
        other(&path)
            .execute_batch("DROP TRIGGER planted;")
            .expect("drop the trigger");
        // The transaction was closed: the store serves the next request.
        assert_eq!(
            store.advance("k", &fields(1, 2, 0, -1, "v", D1)),
            Advance::Committed(wm(1, 2, 0, -1, "v", D1)),
            "after RAISE({mode})"
        );
    }
}

/// Every column of `kid`'s row as `(typeof(c), quote(c))`: the storage class and the exact value.
fn exact_row(c: &Connection, kid: &str) -> Vec<(String, String)> {
    let cols = ["key_id", "height", "max_seq", "max_round", "lock_round", "lock_val", "op_digest"];
    let select: Vec<String> = cols
        .iter()
        .map(|col| format!("typeof({col}), quote({col})"))
        .collect();
    let sql = format!("SELECT {} FROM watermarks WHERE key_id=?", select.join(", "));
    c.query_row(&sql, [kid], |r| {
        (0..cols.len())
            .map(|i| Ok((r.get(2 * i)?, r.get(2 * i + 1)?)))
            .collect()
    })
    .unwrap_or_else(|e| panic!("read {kid}: {e}"))
}

#[test]
fn foreign_row_fails_closed() {
    let dir = TempDir::new("foreign");
    let (store, path) = open(&dir);
    let c = other(&path);
    // A TEXT height, a REAL max_round, a BLOB lock_val, a BLOB op_digest.
    c.execute_batch(&format!(
        "INSERT INTO watermarks VALUES ('kt', 'x', 1, 0, -1, 'v', '{D1}');\
         INSERT INTO watermarks VALUES ('kr', 1, 1, 1.5, -1, 'v', '{D1}');\
         INSERT INTO watermarks VALUES ('kb', 1, 1, 0, -1, X'00', '{D1}');\
         INSERT INTO watermarks VALUES ('kd', 1, 1, 0, -1, 'v', X'00');"
    ))
    .expect("write foreign rows");
    let kids = ["kt", "kr", "kb", "kd"];
    let before: Vec<Vec<(String, String)>> = kids.iter().map(|k| exact_row(&c, k)).collect();
    for kid in kids {
        assert_eq!(store.query(kid), Err(()), "QUERY {kid}");
        assert_eq!(
            store.advance(kid, &fields(2, 2, 0, -1, "v", D1)),
            Advance::StorageError,
            "ADVANCE {kid}"
        );
    }
    // Every foreign row is unchanged, column by column: storage class and exact value.
    for (kid, row) in kids.iter().zip(&before) {
        assert_eq!(&exact_row(&c, kid), row, "the foreign row {kid} is unchanged");
    }
    assert_eq!(
        before[0][1],
        ("text".to_string(), "'x'".to_string()),
        "kt's height is TEXT"
    );
    assert_eq!(before[1][3], ("real".to_string(), "1.5".to_string()));
    assert_eq!(before[2][5], ("blob".to_string(), "X'00'".to_string()));
    assert_eq!(before[3][6], ("blob".to_string(), "X'00'".to_string()));
    assert_eq!(count_rows(&path), 4);
    // Well-formed keys are still served.
    assert_eq!(
        store.advance("ok", &fields(2, 2, 0, -1, "v", D1)),
        Advance::Committed(wm(2, 2, 0, -1, "v", D1))
    );
}

/// The child half of `barrier_b2_blocks_until_go`: does nothing unless that test started this
/// process with `WOVEN_TEST_STORE_DB` set.
#[cfg(feature = "crash-barriers")]
#[test]
fn barrier_b2_child() {
    let Ok(db) = std::env::var("WOVEN_TEST_STORE_DB") else {
        return;
    };
    let store = Store::open(Path::new(&db)).expect("child open");
    assert_eq!(
        store.advance("k", &fields(1, 1, 0, -1, "v", D1)),
        Advance::Committed(wm(1, 1, 0, -1, "v", D1))
    );
}

/// B2 armed: the advance stops after the row read, writes `<dir>/0.B2.hit`, and completes once
/// `<dir>/0.B2.go` exists. The armed process is a child, so the environment is never changed
/// in this one.
#[cfg(feature = "crash-barriers")]
#[test]
fn barrier_b2_blocks_until_go() {
    let dir = TempDir::new("barrier");
    let bdir = dir.path("barriers");
    std::fs::create_dir(&bdir).expect("mkdir");
    let db = dir.path("w.db");
    drop(Store::open(&db).expect("create the db"));
    let mut child = Reaped(
        rerun(
            "barrier_b2_child",
            &[
                ("WOVEN_TEST_STORE_DB", &db),
                ("WOVEN_BARRIER_DIR", &bdir),
                ("WOVEN_BARRIER_ARM", Path::new("B2")),
            ],
        )
        .spawn()
        .expect("spawn the child"),
    );
    let hit = bdir.join("0.B2.hit");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !hit.exists() {
        assert!(Instant::now() < deadline, "no B2 hit");
        assert!(child.0.try_wait().expect("poll").is_none(), "child ended before B2");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(200));
    assert!(child.0.try_wait().expect("poll").is_none(), "B2 did not block");
    assert_eq!(raw_row(&db, "k"), None, "nothing written at B2");
    let names: Vec<String> = std::fs::read_dir(&bdir)
        .expect("list")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["0.B2.hit"], "only the armed barrier is hit");
    std::fs::write(bdir.join("0.B2.go"), b"").expect("release B2");
    let status = child.0.wait().expect("wait");
    assert!(status.success(), "child: {status}");
    assert_row(&db, "k", &wm(1, 1, 0, -1, "v", D1));
}

/// The child half of `barrier_bq_holds_the_mutex`: does nothing unless that test started this
/// process with `WOVEN_TEST_BQ_DB` set (and BQ armed).
#[cfg(feature = "crash-barriers")]
#[test]
fn barrier_bq_child() {
    let (Ok(db), Ok(bdir)) = (std::env::var("WOVEN_TEST_BQ_DB"), std::env::var("WOVEN_BARRIER_DIR")) else {
        return;
    };
    let store = &Store::open(Path::new(&db)).expect("child open");
    let hit = Path::new(&bdir).join("0.BQ.hit");
    std::thread::scope(|s| {
        let a = s.spawn(move || store.advance("k", &fields(1, 1, 0, -1, "v", D1)));
        let deadline = Instant::now() + Duration::from_secs(30);
        while !hit.exists() {
            assert!(Instant::now() < deadline, "no BQ hit");
            std::thread::sleep(Duration::from_millis(5));
        }
        // A is inside AuthorizeReceipt, after COMMIT and the barrier: the row is visible to
        // another connection, and the store's mutex is held, so a QUERY waits.
        assert_row(Path::new(&db), "k", &wm(1, 1, 0, -1, "v", D1));
        let (tx, rx) = std::sync::mpsc::channel();
        s.spawn(move || tx.send(store.query("k")).expect("send"));
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "QUERY ran while A was at BQ");
        std::fs::write(Path::new(&bdir).join("0.BQ.go"), b"").expect("release BQ");
        assert_eq!(a.join().expect("A"), Advance::Committed(wm(1, 1, 0, -1, "v", D1)));
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(Ok(Some(wm(1, 1, 0, -1, "v", D1)))));
    });
}

/// Spec §12.7 (Q6): BQ sits inside AuthorizeReceipt, after `COMMIT` and the barrier, with the
/// store's mutex held.
#[cfg(feature = "crash-barriers")]
#[test]
fn barrier_bq_holds_the_mutex() {
    let dir = TempDir::new("barrier-bq");
    let bdir = dir.path("barriers");
    std::fs::create_dir(&bdir).expect("mkdir");
    let db = dir.path("w.db");
    drop(Store::open(&db).expect("create the db"));
    let mut child = Reaped(
        rerun(
            "barrier_bq_child",
            &[("WOVEN_TEST_BQ_DB", &db), ("WOVEN_BARRIER_DIR", &bdir), ("WOVEN_BARRIER_ARM", Path::new("BQ"))],
        )
        .spawn()
        .expect("spawn the child"),
    );
    let status = child.0.wait().expect("wait");
    assert!(status.success(), "child: {status}");
}

/// The child half of `panic_inside_the_transaction_rolls_back`: B2 is armed with a barrier dir
/// that does not exist, so `hit` panics after BEGIN IMMEDIATE and the row read.
#[cfg(feature = "crash-barriers")]
#[test]
fn panic_child() {
    let Ok(db) = std::env::var("WOVEN_TEST_PANIC_DB") else {
        return;
    };
    let db = Path::new(&db);
    let store = Store::open(db).expect("child open");
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store.advance("k", &fields(1, 1, 0, -1, "v", D1))
    }));
    assert!(unwound.is_err(), "B2 must panic without its dir");
    // The store's transaction was rolled back: another connection takes RESERVED at once.
    let c = other(db);
    c.busy_timeout(Duration::ZERO).expect("no busy wait");
    c.execute_batch("BEGIN IMMEDIATE; ROLLBACK;")
        .expect("no transaction left open by the panic");
    // The unwind poisoned the store's mutex, which quarantines (review m3).
    assert_eq!(store.query("k"), Err(()));
    assert_eq!(store.health(), Health::Quarantined(Reason::Poisoned));
}

/// A panic between BEGIN IMMEDIATE and the pending commit (only a barrier can panic there, and
/// only under this feature) leaves no transaction open on the shared connection.
#[cfg(feature = "crash-barriers")]
#[test]
fn panic_inside_the_transaction_rolls_back() {
    let dir = TempDir::new("panic");
    let db = dir.path("w.db");
    drop(Store::open(&db).expect("create the db"));
    let missing = dir.path("no-such-dir");
    let mut child = Reaped(
        rerun(
            "panic_child",
            &[
                ("WOVEN_TEST_PANIC_DB", &db),
                ("WOVEN_BARRIER_DIR", &missing),
                ("WOVEN_BARRIER_ARM", Path::new("B2")),
            ],
        )
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn the child"),
    );
    let status = child.0.wait().expect("wait");
    assert!(status.success(), "child: {status}");
    assert_eq!(raw_row(&db, "k"), None);
}


/// Every first-party `.rs` file under `kernel/` (not `target`), with its text.
fn kernel_sources() -> Vec<(PathBuf, String)> {
    fn walk(d: &Path, out: &mut Vec<(PathBuf, String)>) {
        for e in std::fs::read_dir(d).expect("read dir") {
            let p = e.expect("entry").path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if p.is_dir() {
                if name != "target" && !name.starts_with('.') {
                    walk(&p, out);
                }
            } else if name.ends_with(".rs") {
                out.push((p.clone(), std::fs::read_to_string(&p).expect("read source")));
            }
        }
    }
    let mut out = Vec::new();
    walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join(".."), &mut out);
    out
}

#[test]
fn durability_markers_are_unique_and_pinned() {
    // The planted-fault runner and Task 11 locate these lines by their markers.
    let lines = |marker: &str| -> Vec<String> {
        kernel_sources()
            .iter()
            .flat_map(|(_, t)| t.lines().map(str::to_owned).collect::<Vec<_>>())
            .filter(|l| l.trim_end().ends_with(marker))
            .collect()
    };
    let sync = lines("// guard:sync_full");
    assert_eq!(sync.len(), 1, "{sync:?}");
    assert!(sync[0].contains("\"PRAGMA synchronous=EXTRA;\""), "{}", sync[0]);
    let readback = lines("// guard:sync_readback");
    assert_eq!(readback.len(), 1, "{readback:?}");
    assert!(readback[0].contains("sync != 3"), "{}", readback[0]);
    let barrier = lines("// guard:durability_barrier");
    assert_eq!(barrier.len(), 1, "{barrier:?}");
    assert!(barrier[0].contains("sync_all()"), "{}", barrier[0]);
    // Spec §12.5: CommitSuccess → BarrierSuccess → AuthorizeReceipt → Sign → Emit.
    let commit = lines("// guard:sqlite_commit");
    assert_eq!(commit.len(), 1, "{commit:?}");
    assert!(commit[0].contains("\"COMMIT\""), "{}", commit[0]);
    let authorize = lines("// guard:authorize_receipt");
    assert_eq!(authorize.len(), 1, "{authorize:?}");
    assert!(authorize[0].contains("Health::Healthy"), "{}", authorize[0]);
    let sign = lines("// guard:sign_under_permit");
    assert_eq!(sign.len(), 1, "{sign:?}");
    assert!(sign[0].contains("f()"), "{}", sign[0]);
    let before_begin = lines("// guard:quarantine_before_begin");
    assert_eq!(before_begin.len(), 1, "{before_begin:?}");
    assert!(before_begin[0].contains("Health::Healthy"), "{}", before_begin[0]);
    // R1c review I4: a quarantined QUERY is silent before any database access.
    let before_read = lines("// guard:quarantine_before_read");
    assert_eq!(before_read.len(), 1, "{before_read:?}");
    assert!(before_read[0].contains("Health::Healthy"), "{}", before_read[0]);
    assert!(lines("// guard:commit_then_sign").is_empty(), "retired by spec §12.5");
}

const D3: &str = "3333333333333333333333333333333333333333333333333333333333333333";

/// The barrier's failure path, in a directory whose mode makes `open(dir, O_RDONLY)` fail but
/// lets SQLite work (0300: write and search, no read). SQLite's own directory syncs fail to open
/// it too, and SQLite ignores that (measured in Task 9); only the barrier notices. Owner ruling
/// D2 (spec §12.3): the store is then quarantined for the life of the process, a later
/// successful sync does not clear it, and a restart refuses on the marker, or on the startup
/// barrier while the directory still fails.
fn assert_barrier_fails_closed(dir: &Path) {
    let path = dir.join("w.db");
    let marker = dir.join("w.db.quarantined");
    let f1 = fields(1, 1, 0, -1, "Nil", D1);
    let f2 = fields(1, 2, 0, -1, "Nil", D2);
    let w1 = wm(1, 1, 0, -1, "Nil", D1);
    let w2 = wm(1, 2, 0, -1, "Nil", D2);
    set_mode(dir, 0o700);
    let store = Store::open(&path).expect("open");
    assert_eq!(store.health(), Health::Healthy);
    assert_eq!(store.advance("k", &f1), Advance::Committed(w1.clone()), "the barrier passes");

    set_mode(dir, 0o300);
    // COMMIT returns, the barrier fails: no receipt, and the row is visible but not durable.
    assert_eq!(store.advance("k", &f2), Advance::StorageError);
    assert_row(&path, "k", &w2);
    assert_eq!(store.health(), Health::Quarantined(Reason::Barrier));
    // The marker file is created; its directory sync fails here, which does not matter.
    assert!(marker.exists(), "the marker is attempted");
    // Quarantined: no receipt path is answered, and the database is not touched, so the
    // storage-rule refusals are silence too.
    assert_eq!(store.advance("k", &f2), Advance::Silence, "exact replay");
    assert_eq!(store.query("k"), Err(()), "QUERY");
    assert_eq!(store.advance("k", &f1), Advance::Silence, "would be monotonic_regression");
    assert_eq!(
        store.advance("k", &fields(1, 2, 0, -1, "Nil", D3)),
        Advance::Silence,
        "would be conflicting_equal_sequence_advance"
    );

    set_mode(dir, 0o700);
    // The barrier succeeds again: still quarantined.
    assert_eq!(store.advance("k", &f2), Advance::Silence, "replay after a good sync");
    assert_eq!(store.advance("j", &f1), Advance::Silence, "another key after a good sync");
    assert_eq!(raw_row(&path, "j"), None, "nothing written while quarantined");
    assert_eq!(store.query("k"), Err(()));
    assert_eq!(store.health(), Health::Quarantined(Reason::Barrier));
    drop(store);

    // A restart refuses while the marker is there.
    assert_eq!(Store::open(&path).err(), Some(OpenError::MarkerPresent(marker.clone())));
    // Operator removal, with the directory still failing: the startup barrier refuses.
    std::fs::remove_file(&marker).expect("operator removal");
    set_mode(dir, 0o300);
    assert_eq!(Store::open(&path).err(), Some(OpenError::Quarantined(Reason::StartupBarrier)));
    set_mode(dir, 0o700);
    assert!(marker.exists(), "the startup barrier's marker");
    std::fs::remove_file(&marker).expect("operator removal");
    // Repaired: healthy, and the stored rows are served.
    let store = Store::open(&path).expect("reopen");
    assert_eq!(store.health(), Health::Healthy);
    assert_eq!(store.query("k"), Ok(Some(w2)));
}

#[test]
fn durability_barrier_fails_closed() {
    let dir = TempDir::new("barrier");
    let inner = dir.path("db");
    std::fs::create_dir(&inner).expect("mkdir");
    set_mode(&inner, 0o300);
    let opens = std::fs::File::open(&inner).is_ok();
    set_mode(&inner, 0o700);
    if opens {
        // Privileged (uid 0 here): the mode does not bind, so the check runs in a child that
        // drops to uid/gid 65534, in a directory it owns.
        use std::os::unix::process::CommandExt;
        set_mode(&dir.0, 0o755);
        std::os::unix::fs::chown(&inner, Some(65534), Some(65534)).expect("chown to 65534");
        let mut cmd = rerun("durability_barrier_child", &[("WOVEN_TEST_BARRIER_DIR", &inner)]);
        cmd.uid(65534).gid(65534);
        let mut child = Reaped(cmd.spawn().expect("spawn the unprivileged child"));
        let status = child.0.wait().expect("wait");
        assert!(status.success(), "unprivileged child: {status}");
    } else {
        assert_barrier_fails_closed(&inner);
    }
}

/// The child half of `durability_barrier_fails_closed` for a privileged run: does nothing
/// unless that test started this process with `WOVEN_TEST_BARRIER_DIR` set.
#[test]
fn durability_barrier_child() {
    if let Ok(d) = std::env::var("WOVEN_TEST_BARRIER_DIR") {
        let d = PathBuf::from(d);
        set_mode(&d, 0o300);
        assert!(std::fs::File::open(&d).is_err(), "the mode must bind in the child");
        assert_barrier_fails_closed(&d);
    }
}

/// Review I1: the barrier syncs the directory SQLite resolved (it follows symlinks and makes a
/// relative name absolute), not the lexical parent of the configured path. For each way of
/// naming the database, the *real* directory is made unreadable (0300) after a first commit:
/// the next commit must give no receipt, and the store is quarantined (owner ruling D2), also
/// once the directory is readable again.
fn assert_barrier_follows_sqlite(base: &Path) {
    let real_dir = |name: &str| {
        let d = base.join(name);
        std::fs::create_dir_all(&d).expect("mkdir");
        set_mode(&d, 0o700);
        d
    };
    // (label, the real directory, the path given to Store::open)
    let mut cases: Vec<(&str, PathBuf, PathBuf)> = Vec::new();
    let r1 = real_dir("real-file");
    let links = real_dir("links");
    drop(Store::open(&r1.join("w.db")).expect("create the real database"));
    std::os::unix::fs::symlink(r1.join("w.db"), links.join("w.db")).expect("symlink the file");
    cases.push(("symlinked file", r1, links.join("w.db")));
    let r2 = real_dir("real-dir");
    std::os::unix::fs::symlink(&r2, base.join("ldir")).expect("symlink the directory");
    cases.push(("symlinked parent directory", r2, base.join("ldir").join("w.db")));
    let r3 = real_dir("real-rel");
    cases.push(("relative path", r3, PathBuf::from("w.db")));
    for (label, real, given) in cases {
        if label == "relative path" {
            std::env::set_current_dir(&real).expect("chdir");
        }
        let f1 = fields(1, 1, 0, -1, "Nil", D1);
        let f2 = fields(1, 2, 0, -1, "Nil", D2);
        let store = Store::open(&given).unwrap_or_else(|e| panic!("{label}: open: {e:?}"));
        assert_eq!(store.advance("k", &f1), Advance::Committed(wm(1, 1, 0, -1, "Nil", D1)), "{label}");
        set_mode(&real, 0o300);
        assert_eq!(store.advance("k", &f2), Advance::StorageError, "{label}: no receipt");
        assert_eq!(store.health(), Health::Quarantined(Reason::Barrier), "{label}");
        assert_eq!(store.advance("k", &f2), Advance::Silence, "{label}: replay while quarantined");
        assert_eq!(store.query("k"), Err(()), "{label}: QUERY while quarantined");
        set_mode(&real, 0o700);
        assert_eq!(store.advance("k", &f2), Advance::Silence, "{label}: still quarantined");
    }
}

#[test]
fn durability_barrier_follows_sqlite_path() {
    let dir = TempDir::new("barrier-path");
    let base = dir.path("base");
    std::fs::create_dir(&base).expect("mkdir");
    set_mode(&base, 0o300);
    let opens = std::fs::File::open(&base).is_ok();
    set_mode(&base, 0o700);
    if opens {
        use std::os::unix::process::CommandExt;
        set_mode(&dir.0, 0o755);
        std::os::unix::fs::chown(&base, Some(65534), Some(65534)).expect("chown to 65534");
        let mut cmd = rerun("durability_barrier_path_child", &[("WOVEN_TEST_BARRIER_BASE", &base)]);
        cmd.uid(65534).gid(65534);
        let mut child = Reaped(cmd.spawn().expect("spawn the unprivileged child"));
        let status = child.0.wait().expect("wait");
        assert!(status.success(), "unprivileged child: {status}");
    } else {
        assert_barrier_follows_sqlite(&base);
    }
}

/// The child half of `durability_barrier_follows_sqlite_path` for a privileged run (it changes
/// its working directory, so it runs alone in its own process).
#[test]
fn durability_barrier_path_child() {
    if let Ok(d) = std::env::var("WOVEN_TEST_BARRIER_BASE") {
        assert_barrier_follows_sqlite(Path::new(&d));
    }
}

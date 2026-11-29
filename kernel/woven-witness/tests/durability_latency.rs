//! Commit latency of FULL, EXTRA and EXTRA with the durability barrier (spec §5 "Latency").
//! Ignored by default; run it, in release, with
//!
//!     WOVEN_LATENCY_OUT=<file.json> [WOVEN_LATENCY_DIRS=<dir>:<dir>] [WOVEN_LATENCY_N=1000] \
//!         cargo test --locked --release -p woven-witness --test durability_latency -- --ignored --nocapture
//!
//! Per directory (default: `std::env::temp_dir()` and `/dev/shm`), each configuration runs N
//! ADVANCEs of increasing seq on its own fresh database, timed from `BEGIN IMMEDIATE` to the
//! return of the last durable step:
//! - `full`: the reference's statements (`BEGIN IMMEDIATE`, the row read, `INSERT OR REPLACE`,
//!   `COMMIT`) on a connection opened with the reference's schema (`synchronous=FULL`);
//! - `extra`: the same with the Rust schema (`synchronous=EXTRA`);
//! - `extra_barrier`: `extra`, then the barrier's directory open and `sync_all`;
//! - `store`: the witness's own `Store::advance` (EXTRA, the barrier, the mutex).
//!
//! The JSON holds p50, p95, p99 and max in microseconds per configuration and directory, with the
//! filesystem type (from /proc/mounts), the SQLite version and N.

use std::path::{Path, PathBuf};
use std::time::Instant;

use rusqlite::{Connection, params};
use woven_kernel::pyjson::PyStr;
use woven_kernel::witness::handler::Fields;
use woven_witness::store::{Advance, SCHEMA, Store};

fn reference_schema() -> String {
    SCHEMA.replace("PRAGMA synchronous=EXTRA;", "PRAGMA synchronous=FULL;")
}

fn digest(seq: i64) -> String {
    format!("{seq:064x}")
}

/// The reference's `witness_store_advance` statements for one fresh write.
fn raw_advance(c: &Connection, seq: i64) {
    c.execute_batch("BEGIN IMMEDIATE").expect("begin");
    let _: Option<i64> = c
        .query_row("SELECT max_seq FROM watermarks WHERE key_id=?", ["k"], |r| r.get(0))
        .ok();
    c.execute(
        "INSERT OR REPLACE INTO watermarks (key_id, height, max_seq, max_round, lock_round, lock_val, op_digest) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        params!["k", 1, seq, 0, -1, "Nil", digest(seq)],
    )
    .expect("insert");
    c.execute_batch("COMMIT").expect("commit");
}

fn barrier(dir: &Path) {
    std::fs::File::open(dir).and_then(|f| f.sync_all()).expect("directory sync");
}

fn percentiles(mut v: Vec<u128>) -> String {
    v.sort_unstable();
    let at = |q: f64| v[((v.len() as f64 * q).ceil() as usize).saturating_sub(1).min(v.len() - 1)];
    format!(
        "{{\"p50_us\": {}, \"p95_us\": {}, \"p99_us\": {}, \"max_us\": {}, \"n\": {}}}",
        at(0.50),
        at(0.95),
        at(0.99),
        v[v.len() - 1],
        v.len()
    )
}

fn fs_type(dir: &Path) -> String {
    let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mut best = (0usize, String::from("unknown"), String::new());
    for line in mounts.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 && canon.starts_with(f[1]) && f[1].len() >= best.0 {
            best = (f[1].len(), f[2].to_string(), format!("{} on {}", f[0], f[1]));
        }
    }
    format!("{} ({})", best.1, best.2)
}

fn measure(dir: &Path, n: i64) -> String {
    let base = dir.join(format!("woven-latency-{}", std::process::id()));
    std::fs::create_dir_all(&base).expect("mkdir");
    let mut out = Vec::new();
    for (name, schema, with_barrier) in [
        ("full", reference_schema(), false),
        ("extra", SCHEMA.to_string(), false),
        ("extra_barrier", SCHEMA.to_string(), true),
    ] {
        let d = base.join(name);
        std::fs::create_dir_all(&d).expect("mkdir");
        let c = Connection::open(d.join("w.db")).expect("open");
        c.execute_batch(&schema).expect("schema");
        let sync: i64 = c.query_row("PRAGMA synchronous", [], |r| r.get(0)).expect("pragma");
        assert_eq!(sync, if name == "full" { 2 } else { 3 }, "{name}");
        raw_advance(&c, 0);
        let mut t = Vec::with_capacity(n as usize);
        for seq in 1..=n {
            let start = Instant::now();
            raw_advance(&c, seq);
            if with_barrier {
                barrier(&d);
            }
            t.push(start.elapsed().as_micros());
        }
        out.push(format!("\"{name}\": {}", percentiles(t)));
    }
    let d = base.join("store");
    std::fs::create_dir_all(&d).expect("mkdir");
    let store = Store::open(&d.join("w.db")).expect("store");
    let mut t = Vec::with_capacity(n as usize);
    for seq in 1..=n {
        let f = Fields { h: 1, seq, mr: 0, lr: -1, lv: PyStr::from_str("Nil"), digest: digest(seq) };
        let start = Instant::now();
        let a = store.advance("k", &f);
        t.push(start.elapsed().as_micros());
        assert!(matches!(a, Advance::Committed(_)), "{a:?}");
    }
    out.push(format!("\"store\": {}", percentiles(t)));
    drop(store);
    let _ = std::fs::remove_dir_all(&base);
    format!(
        "{{\"dir\": \"{}\", \"filesystem\": \"{}\", {}}}",
        dir.display(),
        fs_type(dir),
        out.join(", ")
    )
}

#[test]
#[ignore = "a measurement: run with --ignored in release (see the module doc)"]
fn durability_latency() {
    let n: i64 = std::env::var("WOVEN_LATENCY_N").ok().and_then(|s| s.parse().ok()).unwrap_or(1000);
    assert!(n >= 1000, "at least 1000 ADVANCEs per configuration");
    let dirs: Vec<PathBuf> = match std::env::var("WOVEN_LATENCY_DIRS") {
        Ok(s) => s.split(':').map(PathBuf::from).collect(),
        Err(_) => vec![std::env::temp_dir(), PathBuf::from("/dev/shm")],
    };
    let results: Vec<String> = dirs.iter().filter(|d| d.is_dir()).map(|d| measure(d, n)).collect();
    let json = format!(
        "{{\"sqlite\": \"{}\", \"n_per_configuration\": {n}, \"results\": [{}]}}",
        rusqlite::version(),
        results.join(", ")
    );
    println!("{json}");
    if let Ok(path) = std::env::var("WOVEN_LATENCY_OUT") {
        std::fs::write(path, json + "\n").expect("write the result");
    }
}

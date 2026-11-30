# Rust witness milestone 2 (replace the Python witness): implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `woven-witness`, a Rust executable that takes the Python witness's config file and
replaces it. Its protocol behaviour, authorization boundary and durable state are the same, as
the pinned, unmodified Python client sees them and as the crash, interop, concurrency and
planted-fault tests show them.

**Architecture:**
- `woven-kernel` stays pure. It gains `witness::handler`, the reference handler split at its
  database boundary.
- A new crate, `kernel/woven-witness`, does the I/O:
  - TLS 1.3 through `rustls` and `ring`, with a record-granular reader;
  - SQLite through `rusqlite` (bundled);
  - one thread per connection, with one connection behind a mutex.
- A stdlib Python harness in `verification/witness_m2/` imports the pinned runner. It runs the
  Python and the Rust witness side by side and compares what the runner's own client receives.

**Tech stack:**
- Rust 1.97.0, with `rustls =0.23.46` (`ring` 0.17.14) and `rusqlite =0.41.1` (bundled SQLite
  3.54.1);
- CPython 3.13.18 and 3.12, stdlib only;
- `openssl` CLI and `strace` 6.8 for tests only;
- GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md` (owner's ruling
2026-11-29, builder-checked). §3 to §9 are binding. Executors read the spec's §4 decision table
before touching the handler or the store.

## Global constraints

- **Reference pin.** `verification/run_p5_multiheight_testnet.py`, sha256
  `7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d`.
  - It is never edited.
  - The harness checks the sha256 before importing it.
  - Where Rust and the reference differ, Rust changes. The only exceptions are the differences
    listed in spec §4.4.
- **M1 frozen.** M1 evidence stays as recorded at `a616149`:
  - `kernel/woven-kernel/src/witness/advance.rs`'s `advance()` keeps its signature and results;
  - `verification/test_kernel_parity.py` and `kernel/mutants/run_mutants.py` stay unchanged and
    keep passing, with 7 of 7 caught.
- **Crates.**
  - `rustls = { version = "=0.23.46", default-features = false, features = ["ring", "std"] }`.
  - `rusqlite = { version = "=0.41.1", default-features = false, features = ["bundled"] }`.
  - `ring` is locked at `0.17.14` (`cargo update -p ring --precise 0.17.14`). If `rustls`
    0.23.46 does not accept it, stop and report.
  - There are no other new direct dependencies.
- **Lock.** `kernel/Cargo.lock` is committed.
  - Every build uses `--locked`. The offline check uses `--locked --offline`.
  - Each lock change runs `python3 -I kernel/check_lock_age.py kernel/Cargo.lock` and appends
    the output, the date and the lock's sha256 to `docs/research/probes/witness-m2/lock_age.out`.
- **Unsafe.** `#![forbid(unsafe_code)]` in every first-party crate root.
  - `cargo clippy --locked --all-targets -- -D warnings` must be clean.
  - Never describe the system as entirely memory-safe.
- **Crypto provider.** `rustls::crypto::ring::default_provider()` is passed explicitly through
  `builder_with_provider`. `install_default` is never called.
- **No fault code ships.**
  - Barriers live behind cargo feature `crash-barriers`, off by default and in the release build.
  - Planted faults exist only as source patches applied to a temporary copy.
- **Secrets.**
  - No key material is committed. Certificates and keys are generated at test time with the
    runner's `MeshPKI` or the `openssl` CLI, in temp dirs.
  - Test seeds are fixed hex test values.
- **Python.**
  - Stdlib only.
  - Run with `python3 -I`, never `-O`, with a temp dir as the working directory.
  - Witness processes are reaped in `tearDown`/`finally`. A test leaves no process behind, and
    `test_no_leftover_processes` checks this.
- **Expected outcomes.**
  - Every F, A, C and S case's reference outcome is measured once by
    `verification/witness_m2/record_reference.py` and committed to
    `verification/witness_m2/reference_outcomes.json`, with the Python, OpenSSL and SQLite
    versions.
  - The tests assert that the reference still gives the recorded outcome and that Rust gives the
    same.
  - A changed reference outcome fails the test. It is never re-recorded silently: re-recording
    needs a commit that says why.
- **Process.**
  - A new `.claude/contract.json` for M2 is written at Task 1, after the remediation contract is
    retired.
  - Tests come first in every task, with RED recorded in the task's commit message.
  - `contract-reviewer` runs before M2 is reported.
  - `state.json`, `claims.jsonl` and `sources.json` are edited with the Edit tool only.
- **CI.**
  - A new workflow, `.github/workflows/witness.yml`. `check.yml` and `kernel.yml` are not
    edited.
  - Actions are pinned by SHA (`actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 #
    v7.0.1`, `persist-credentials: false`).
- **Commit trailers.**

  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01LdCQsDhvZV9mANqqVc2Ax2
  ```

## Review Focus

1. **A client that connects and then sends nothing, or stops mid-handshake.** Its thread must
   end at the 2 s handshake deadline. A burst of 50 such clients must leave the witness's thread
   count back at its baseline. Owner: Task 6, `idle_clients_release_threads`.
2. **Start-up on a bad database location.** A missing directory, a read-only directory, or a
   `db_path` that is a directory must make the witness exit non-zero before binding its port. No
   receipt is ever served. Owner: Task 5, `open_refuses_bad_locations`.
3. **The port is already in use.** Both witnesses exit non-zero, and neither serves on a shared
   port. Owner: Task 6, `bind_conflict_exits_nonzero`.
4. **A long `lock_val`.** At the maximum of 4096 UTF-8 bytes, made of astral and escaped
   characters, the receipt bytes over TLS are byte-equal (over 16 KB of `\uXXXX` escapes in the
   line). Owner: Task 7, `test_par_max_lock_val`.
5. **A restart while connections are open.** SIGKILL with three connections mid-request. On
   restart: no receipt names an uncommitted state, the database passes `integrity_check`, and
   service resumes. Owner: Task 9, `test_kill_with_open_connections`.

---

### Task 1: Contract, crate skeleton, dependency policy and supply-chain checks

**Files:**
- Create: `.claude/contract.json` (gitignored); `kernel/woven-witness/Cargo.toml`;
  `kernel/woven-witness/src/{main.rs,lib.rs,buildinfo.rs}`;
  `kernel/woven-witness/tests/policy.rs`; `kernel/check_advisories.py`;
  `kernel/test_check_advisories.py`; `kernel/check_offline_build.sh`;
  `kernel/expected_features.txt`; `docs/research/probes/witness-m2/{lock_age.out,advisories.out,build_info.out}`
- Modify: `kernel/Cargo.toml` (members, workspace deps); `kernel/Cargo.lock`

**Interfaces:**
- Produces:
  - the binary `woven-witness` with `--build-info` (prints `key=value` lines: `sqlite_version`,
    `sqlite_source_id`, `sqlite_compile_options` (comma-joined), `rustls`, `ring`, `rustc`);
  - `woven_witness::buildinfo::lines() -> Vec<(String, String)>`;
  - `python3 -I kernel/check_advisories.py <Cargo.lock> <advisory-db-dir>`, which exits 0 with
    `clean <n> packages, db <commit>` and exits 1 listing `RUSTSEC-… <crate> <version>`.

- [ ] **Step 1: Contract.**
  - Copy the template to `.claude/contract.json`.
  - Goal: the spec §1 sentence.
  - `base`: `git rev-parse HEAD`.
  - `files_to_change`: `kernel/**`, `verification/witness_m2/**`,
    `verification/test_witness_m2*.py`, `.github/workflows/witness.yml`,
    `docs/research/**`, `docs/superpowers/**`, `.claude/state.json`,
    `.claude/harness-map.json`, `CLAUDE.md`, `README.md`.
  - `test_first`: `kernel/woven-witness/tests/policy.rs`.
  - `done_when`: the 12 gates of spec §9, one line each.
  - `checks`: `["npm run check"]`.
- [ ] **Step 2: Write the failing policy test** `kernel/woven-witness/tests/policy.rs`, with
  these tests:
  - `every_crate_forbids_unsafe`: each of `woven-kernel/src/lib.rs`, `woven-diff/src/main.rs`
    and `woven-witness/src/{lib,main}.rs` contains `#![forbid(unsafe_code)]`.
  - `no_install_default`: no `.rs` under `woven-witness/src` contains `install_default`.
  - `features_match_record`: `cargo tree --locked -e features -p woven-witness --prefix none`
    with sorted unique lines equals `kernel/expected_features.txt`.
  - `one_ring_no_aws_lc`: `cargo tree --locked -i ring` shows exactly `ring v0.17.14`, and
    `cargo tree --locked | grep aws-lc` is empty.
  - `toolchain_is_1_97_0`: `rustc -V` starts with `rustc 1.97.0 `.
  - `readme_has_tcb`: `kernel/README.md` contains the heading `## Trusted computing base`.

  Run: `cd kernel && cargo test --locked -p woven-witness --test policy`. Expected: a compile
  error (no crate).
- [ ] **Step 3: Skeleton and dependencies.**
  - Add the crate with `rust-version = "1.97"`, `edition = "2024"`, `publish = false` and
    `[features] crash-barriers = []`, depending on `woven-kernel`, `rustls` and `rusqlite`.
  - Add `[profile.release] panic = "abort"` to the workspace.
  - `main.rs`: `--build-info` prints `buildinfo::lines()`. `--witness <cfg>` is a stub that
    exits 2 until Task 6.
  - Lock `ring` at `0.17.14`.
  - Record `kernel/expected_features.txt` from the first `cargo tree` and check by eye that it
    holds no `aws-lc-rs`, `tls12`, `logging`, `prefer-post-quantum` or `cache`. Write the TCB
    section of `kernel/README.md` from spec §6.
- [ ] **Step 4: Run the policy test.** Expected: PASS (6 tests).
- [ ] **Step 5: Advisory checker, tests first.**
  - `kernel/test_check_advisories.py` builds a synthetic advisory dir in a temp dir:
    `crates/foo/RUSTSEC-2099-0001.md`, with a toml front matter
    ` ```toml [advisory] id=…, package="foo" [versions] patched=[">= 1.2.3"] ``` `.
  - It asserts:
    - `foo 1.2.2` is flagged;
    - `foo 1.2.3` is clean;
    - `unaffected = ["< 1.0.0"]` clears `0.9.0`;
    - an advisory with `withdrawn = "…"` never flags;
    - requirement forms `>=`, `<`, `^`, `=` and comma conjunctions are honoured.

  Write `check_advisories.py` on stdlib `tomllib` to pass them.
- [ ] **Step 6: Run the supply-chain checks and record them.**
  - Lock age: append to `lock_age.out`; expected all packages at least 14 days old.
  - Advisories:
    - shallow-clone `https://github.com/rustsec/advisory-db` into the scratchpad;
    - run the checker;
    - write the output and the db commit and date to `advisories.out`.
  - Offline build:
    - `kernel/check_offline_build.sh` runs `cargo vendor --locked --versioned-dirs` into a temp
      dir and writes a source-replacement `config.toml` into a temp `CARGO_HOME`;
    - then it runs `cargo build --locked --offline --release -p woven-witness` on a temp copy of
      `kernel/`;
    - expected: the build succeeds.
  - `target/release/woven-witness --build-info` goes to `build_info.out`. Expected
    `sqlite_version=3.54.1`.
- [ ] **Step 7: Commit.** `git add kernel docs/research/probes/witness-m2` with message "M2 T1:
  woven-witness skeleton, dependency policy test, advisory checker, offline build (RED: policy
  test did not compile)".

### Task 2: The kernel handler split

**Files:**
- Create: `kernel/woven-kernel/src/witness/handler.rs`; `kernel/woven-kernel/tests/handler.rs`
- Modify: `kernel/woven-kernel/src/witness/{mod.rs,advance.rs}`

**Interfaces:**
- Consumes: M1 `WitnessConfig`, `Watermark`, `Step`, `Outcome`, `read_request`, `pyjson`,
  `canonical`.
- Produces, in `woven_kernel::witness::handler`:

  ```rust
  pub struct Fields { pub h: i64, pub seq: i64, pub mr: i64, pub lr: i64, pub lv: PyStr, pub digest: String }
  pub enum Request { Silence, Excluded, Refusal(&'static str), Ping, Query, Advance(Fields), SeedOp }
  pub enum Store { Write, Replay }
  pub fn classify(cfg: &WitnessConfig, framed: &[u8]) -> Request;         // H4..H9, H17 (SeedOp -> unknown_op by caller)
  pub fn store_rule(prior: Option<&Watermark>, f: &Fields) -> Result<Store, &'static str>;
  pub fn receipt(cfg: &WitnessConfig, w: Watermark) -> Step;
  pub fn refusal_line(code: &str) -> Vec<u8>;                              // json.dumps default + "\n"
  pub const UNAUTHORIZED_PIN_LINE: &[u8] = b"{\"ok\":false,\"error\":\"unauthorized_client_pin\"}\n";
  pub fn ping_line(witness_id: &PyStr) -> Vec<u8>;                        // {"ok": true, "witness_id": …, "tls": "TLSv1.3"}\n
  pub fn query_receipt(cfg: &WitnessConfig, row: Option<&Watermark>) -> Step; // None -> (0,0,-1,-1,"Nil","")
  pub fn fields_watermark(f: &Fields) -> Watermark;
  ```

  - `WitnessConfig` gains `pub fn witness_id(&self) -> &PyStr`.
  - `Request::SeedOp` is returned only for `SEED_CHALLENGE` and `SEED` after the key check. The
    caller answers `unknown_op`.
  - `Request::Query` is returned after the key check, whatever `nonce` holds.

- [ ] **Step 1: Write the failing tests** in `tests/handler.rs`.
  - `advance_equals_composition_on_m1_vectors`: for every step in
    `verification/kernel_parity/vectors/*.jsonl`, `advance(cfg, prior, data)` equals:
    1. `classify(cfg, read_request(data))`;
    2. then, for `Advance(f)`, `store_rule` → `receipt(fields_watermark(f))` or
       `receipt(prior)` for a replay; for `Refusal(c)`, the M1 refusal step;
    3. `Ping`/`Query` map to `OutOfScope`, `Excluded` to `Excluded("depth_cap")`, `Silence` to
       silence.

    The test reads the M1 vector format through a small loader in the test file.
  - `advance_equals_composition_on_mutations`: the same over 100,000 seeded mutations built in
    Rust from the hand-written vectors by byte flips, insertions and deletions (seed `0x4d32`).
  - `ping_line_bytes`: `ping_line(PyStr::from_str("w1"))` is
    `b"{\"ok\": true, \"witness_id\": \"w1\", \"tls\": \"TLSv1.3\"}\n"`, and
    `ping_line(PyStr::from_str("é"))` contains `\\u00e9`.
  - `query_receipt_nothing`: the signed body for no row is
    `{"d":"","h":0,"k":"<kid>","lr":-1,"lv":"Nil","mr":-1,"seq":0,"v":2,"w":"w1"}`.
  - `seed_ops_and_query_nonce`:
    - `{"op":"SEED","key_id":kid}` → `SeedOp`;
    - `{"op":"SEED","key_id":"other"}` → `Refusal("cross_validator_spoof_refused")`;
    - `{"op":"QUERY","key_id":kid,"nonce":"zz"}` → `Query`.

  Run `cd kernel && cargo test --locked -p woven-kernel --test handler`. Expected: compile error.
- [ ] **Step 2: Implement `handler.rs`.**
  - Move M1's `storable`, `store_rule`, `protocol_is_2`, `receipt` and `refuse` into it.
  - Keep every `// guard:<marker>` line exactly once in the workspace, so `run_mutants.py`'s
    `locate()` still finds them.
  - Re-express `advance()` as the composition above.
- [ ] **Step 3: Run** the handler tests, all of `cargo test --locked`, and
  `python3 -I kernel/mutants/run_mutants.py . "$(mktemp -d)"`. Expected: PASS, and `7 of 7
  caught`.
- [ ] **Step 4: Commit** "M2 T2: kernel handler split at the database boundary (RED: …)".

### Task 3: Config

**Files:**
- Create: `kernel/woven-witness/src/config.rs`; tests in-file (`#[cfg(test)]`)

**Interfaces:**
- Produces:

  ```rust
  pub struct Config { pub witness_id: PyStr, pub port: u16, pub db_path: PathBuf, pub seed: [u8; 32],
                      pub pin_to_key: BTreeMap<String, String>, pub srv_crt: PathBuf, pub srv_key: PathBuf, pub ca_crt: PathBuf }
  pub enum ConfigError { Read, Json, Missing(&'static str), Invalid(&'static str), Anchored }
  pub fn load(path: &Path) -> Result<Config, ConfigError>;
  pub fn py_int(v: &Value) -> Option<i64>;        // Python int() on a JSON value
  pub fn py_fromhex(s: &str) -> Option<Vec<u8>>;  // bytes.fromhex
  ```

- [ ] **Step 1: Write the failing tests.**
  - `py_int`:
    - `5000` → 5000; `"5000"` → 5000; `" 5_000 "` → 5000; `"+7"` → 7; `5000.9` → 5000;
      `true` → 1;
    - `"5__0"`, `"0x10"`, `"1e3"`, `NaN`, `[]`, `null` and non-ASCII digits → `None`. Python
      accepts non-ASCII digits; Rust refuses them, and the refusal is listed in §4.4 as an
      invalid config.
  - `py_fromhex`: `"0A ff"` → `[10, 255]`; `"0 A"` → `None`; `" 0a"` → `[10]`.
  - `load`:
    - refuses an `anchor_path` that is not null (`Anchored`) and accepts `"anchor_path": null`;
    - refuses a seed that is not 32 bytes;
    - refuses a non-string `witness_id`;
    - refuses a non-string `pin_to_key` value;
    - refuses a `pin_to_key` value failing `key_id_conforms` (`"None"`, `"1abc"`);
    - refuses a port outside 0..=65535;
    - ignores unknown keys;
    - reads the JSON through `pyjson::loads`, so duplicate keys are last-wins.
- [ ] **Step 2: Implement** to pass them. Run: `cargo test --locked -p woven-witness config`.
  Expected: PASS.
- [ ] **Step 3: Commit** "M2 T3: config with the reference's coercions; invalid configs fail
  closed (RED: …)".

### Task 4: Record-granular TLS stream

**Files:**
- Create: `kernel/woven-witness/src/{tls.rs,framing.rs}`; `kernel/woven-witness/tests/tls_stream.rs`;
  `kernel/woven-witness/tests/common/mod.rs` (an openssl-CLI certificate factory in a temp dir,
  with the same extensions as the runner's `MeshPKI`)

**Interfaces:**
- Consumes: `Config` (cert paths).
- Produces:

  ```rust
  pub fn server_config(ca: &Path, crt: &Path, key: &Path) -> Result<Arc<rustls::ServerConfig>, TlsSetupError>;
  pub struct RecordStream { /* rustls::ServerConnection + TcpStream */ }
  pub enum Recv { Data(Vec<u8>), Eof { ragged: bool } }
  impl RecordStream {
      pub fn accept(cfg: Arc<ServerConfig>, sock: TcpStream, deadline: Duration) -> io::Result<RecordStream>; // whole handshake under one deadline
      pub fn leaf_der(&self) -> Option<&[u8]>;
      pub fn recv(&mut self, max: usize, deadline: Duration) -> io::Result<Recv>;  // one logical recv: <= max bytes from one record
      pub fn send_all(&mut self, data: &[u8], deadline_per_send: Duration) -> io::Result<()>; // Err after a ragged EOF
  }   // Drop closes the socket with no close_notify
  pub fn read_frame(s: &mut RecordStream) -> io::Result<(Vec<u8>, bool /*ragged*/)>;  // the reference loop, 4096 / 65536, 2 s per recv
  ```

  - Records are fed to `read_tls` one at a time, from a slice bounded to the record. `read_tls`
    is called in a loop until the slice is empty, and never on an empty slice.
  - The socket read timeout is set to what is left of the current deadline before every raw read.

- [ ] **Step 1: Write the failing tests,** using a `rustls` client in-process, built with the
  `ring` provider and the factory's certificates.
  - `chunks_are_record_granular`: the client writes records of 4 and 5 bytes before the server
    reads. Two `recv(4096)` calls give 4, then 5.
  - `big_record_chunks`: a 10,001-byte record gives 4096/4096/1809.
  - `recv_deadline_spans_raw_reads`: one record written in 4 pieces 0.9 s apart, at the TCP
    level through a raw socket proxy in the test. `recv` fails with `TimedOut` at 2.0 ± 0.2 s.
  - `handshake_deadline_total`: a ClientHello written in 4 pieces 0.9 s apart. `accept` fails at
    2.0 ± 0.2 s.
  - `whole_records_every_1_5_s`: three records 1.5 s apart, the last ending `\n`. `read_frame`
    returns all three.
  - `ragged_eof`: a request and then a TCP FIN with no `close_notify`. `read_frame` returns
    `(request, true)`, and `send_all` returns `Err`.
  - `clean_eof`: with `close_notify`, the result is `(request, false)` and `send_all` succeeds.
  - `no_read_past_finished`: the client sends 100 bytes immediately after its handshake.
    - The server completes `accept`, then drops without reading.
    - The client's next read sees `ECONNRESET`, because the bytes were still unread.
    - No `close_notify` was received.
  - `frame_cap`: 65,535 bytes in one record, then a 4,096-byte record. The frame is 69,631
    bytes.
  - `newline_at_chunk_boundary`: a newline at offset 4095 in a 9,000-byte record. The frame is
    4,096 bytes.
- [ ] **Step 2: Implement** `tls.rs` and `framing.rs`. Run: `cargo test --locked -p
  woven-witness --test tls_stream`. Expected: 10 PASS.
- [ ] **Step 3: Commit** "M2 T4: record-granular TLS stream with the reference's deadlines (RED:
  …)".

### Task 5: Store

**Files:**
- Create: `kernel/woven-witness/src/{store.rs,barrier.rs}`; `kernel/woven-witness/tests/store.rs`

**Interfaces:**
- Consumes: `Fields`, `Watermark`, `store_rule`, `fields_watermark`.
- Produces:

  ```rust
  pub const SCHEMA: &str;   // verbatim from the runner's WITNESS_SCHEMA, built from consts (PRAGMA_JOURNAL, PRAGMA_SYNC, CREATE_WATERMARKS)
  pub enum OpenError { Open, Schema, NoOpDigest, Pragma(&'static str) }
  pub struct Store { /* Mutex<Connection>, path */ }
  pub enum Advance { Committed(Watermark), Replay(Watermark), Refused(&'static str), StorageError, Silence }
  pub enum Decided<'a> { Write(PendingCommit<'a>), Done(Advance) }   // Done: replay, refusal, storage error, silence
  pub struct PendingCommit<'a> { /* holds the MutexGuard and the open transaction */ }
  impl PendingCommit<'_> {
      pub fn watermark(&self) -> &Watermark;
      pub fn commit(self) -> Advance;   // hits B4, then COMMIT; Committed(w) or StorageError (H14); releases the mutex
  }
  impl Store {
      pub fn open(path: &Path) -> Result<Store, OpenError>;     // flags READ_WRITE|CREATE, no URI; busy 5000 ms; batch; op_digest check; read-back journal_mode=delete, synchronous=2
      pub fn begin_advance(&self, kid: &str, f: &Fields) -> Decided<'_>;  // spec §5 up to the write: H10 to H14
      pub fn advance(&self, kid: &str, f: &Fields) -> Advance;  // begin_advance, then commit: used by the tests
      pub fn query(&self, kid: &str) -> Result<Option<Watermark>, ()>;  // Err -> silence (H16); foreign storage classes -> Err
  }
  pub fn hit(name: &str);   // barrier.rs: no-op unless feature crash-barriers
  ```

  The server calls `begin_advance` and then `commit()`, and signs only the watermark that
  `commit()` returns. The `commit()` call line in `server.rs` carries
  `// guard:commit_then_sign`. That line is the seam for the planted fault
  `receipt_before_commit`: in the fault, the receipt is signed from `watermark()` and sent before
  `commit()`, so it leaves before B4.

  - Barrier names, in order inside `advance`:
    - `B0` after the mutex is taken, before `BEGIN IMMEDIATE`;
    - `B1` after `BEGIN`;
    - `B2` after the row read;
    - `B3` after the write;
    - `B4` before `COMMIT`.
  - The server adds three more: `B5` after `COMMIT` (with the mutex released), `B6` after
    signing, and `B7` mid-send, between the two halves of the line. There is also `BR` inside
    the rollback branch of a replay or regression.
  - Barrier protocol under the feature, with `WOVEN_BARRIER_DIR` and `WOVEN_BARRIER_ARM`
    (comma-separated names):
    - at an armed name, write `<dir>/<conn>.<name>.hit`;
    - poll every 5 ms for `<dir>/<conn>.<name>.go`;
    - `<conn>` is the accept counter, passed in by the server through a thread-local.
  - Each of these lines carries a guard marker for Task 11: `// guard:sync_full` on
    `PRAGMA_SYNC`, `// guard:sync_readback`, `// guard:serialize` on the mutex lock, and
    `// guard:read_in_tx` on the row read.

- [ ] **Step 1: Write the failing tests** (temp dirs under `std::env::temp_dir()`, with unique
  names).
  - `schema_text_equals_reference`:
    - read the runner file and extract the `WITNESS_SCHEMA` literal with a simple delimiter
      scan; assert it equals `SCHEMA`;
    - after `open`, the `sqlite_master.sql` text equals the same statement as Python creates it.
      The value is recorded from a Python run in the test fixture as a string constant, not a
      file.
  - `open_refuses_db_without_op_digest` (a table created without the column) and
    `open_refuses_bad_locations` (a missing dir, a read-only dir, a path that is a dir).
  - `pragmas_read_back`: `journal_mode` = `delete`, `synchronous` = 2, `busy_timeout` = 5000.
  - `advance_rules`:
    - fresh → `Committed`;
    - same again → `Replay` with an equal watermark;
    - same (h, seq) with another `lv` → `Refused("conflicting_equal_sequence_advance")`;
    - lower seq → `Refused("monotonic_regression")`;
    - keys are isolated;
    - after each case the row equals the expected state and `typeof()` gives integer ×4 and
      text ×2.
  - `begin_busy_is_silence`: a second connection holds `BEGIN EXCLUSIVE`, and `advance` returns
    `Silence` after 5.0 ± 0.5 s.
  - `write_failure_is_storage_error`: a `BEFORE INSERT` trigger created on the test database
    raises, and `advance` returns `StorageError` with the row unchanged.
  - `foreign_row_fails_closed`: a row with `height` stored as TEXT. `query` returns `Err` and
    `advance` returns `StorageError`.
- [ ] **Step 2: Implement.** Run: `cargo test --locked -p woven-witness --test store`.
  Expected: PASS.
- [ ] **Step 3: Commit** "M2 T5: SQLite store, the reference transaction and error mapping (RED:
  …)".

### Task 6: Server

**Files:**
- Create: `kernel/woven-witness/src/server.rs`; `kernel/woven-witness/tests/server.rs`
- Modify: `kernel/woven-witness/src/main.rs` (`--witness`)

**Interfaces:**
- Consumes: Tasks 2 to 5.
- Produces:
  - `pub fn run(cfg: Config) -> Result<Infallible, StartError>`, which binds `127.0.0.1:port`
    and runs one thread per connection;
  - `woven-witness --witness <cfg>`, which exits 1 with a one-line reason on any `StartError`,
    `ConfigError` or `OpenError`.

  The handler follows spec §4.1 in order:
  1. `accept` under 2 s;
  2. the pin is `hex(sha256(leaf))`. An unknown pin sends `UNAUTHORIZED_PIN_LINE` and drops,
     marked `// guard:pin`;
  3. `read_frame`, then `classify`;
  4. dispatch: `Ping` → `ping_line`, `Query` → `store.query` → `query_receipt`, `Advance` →
     `store.begin_advance`, then `PendingCommit::commit()` (which releases the mutex), then
     `receipt` of the committed watermark, then B5, B6, send, with B7 mid-send. `SeedOp` and
     unknown ops → `unknown_op`; `Excluded`, `Silence` and errors → drop;
  5. after a ragged EOF the request is processed and the reply is not sent.

- [ ] **Step 1: Write the failing tests,** with a `rustls` client in-process and certificates
  from `tests/common`.
  - `ping_query_advance_bytes`: the exact receipt lines equal `woven_kernel` `receipt` and
    `query_receipt` for the same seed, and survive a restart of `run` on the same database.
  - `unknown_pin_line_when_client_reads_first`: the client reads before writing and gets
    exactly `UNAUTHORIZED_PIN_LINE`.
  - `untrusted_cert_silent`: a certificate from another CA. The handshake fails and nothing is
    received.
  - `ragged_eof_commits_without_reply`: no line is received, then QUERY shows the new row.
  - `idle_clients_release_threads`: 50 idle connections. After 3 s, the process thread count
    (from `/proc/self/status`) is back at its baseline + 1 or less.
  - `bind_conflict_exits_nonzero`: the binary started twice on one port. The second exits 1.
  - `release_has_no_barriers`: the release binary contains none of the byte strings
    `WOVEN_BARRIER_DIR` or `.hit`.
- [ ] **Step 2: Implement.** Run: `cargo test --locked -p woven-witness`. Expected: all PASS.
- [ ] **Step 3: Commit** "M2 T6: the witness server, commit before receipt (RED: …)".

### Task 7: Python harness, first acceptance test, parity and the interposed rig

**Files:**
- Create:
  - `verification/witness_m2/__init__.py`;
  - `rig.py`: `load_runner()` (sha256-checked importlib, module name `woven_runner`);
    `Pki(dir, witnesses, validators)` (wraps `MeshPKI`); `write_cfg(...)`, the runner's
    `_write_witness_cfg` format; `start(impl, cfg, *, env=None, strace=None) -> WitnessProc`,
    which waits for the port; `WitnessProc.stop()` (SIGTERM, wait 2 s, then SIGKILL) and
    `.kill()`;
  - `client.py`: `exchange(runner, pki, vid, ep, payload) -> Optional[bytes]` through
    `PinnedMTLSWitnessClient._exchange`; `RawTls`, on `ssl.SSLObject` and `MemoryBIO`, with
    `handshake(split=None)`, `send_record(b)`, `send_raw(b)`, `close_notify()`, `fin()` and
    `read_line(timeout)`;
  - `dbview.py`: `logical(db) -> dict` (`sqlite_master` sql, `table_info`, rows with `typeof`,
    `journal_mode`, `integrity_check`);
- Create also `verification/test_witness_m2.py` (TestAcceptance, TestParity, TestRig,
  `test_no_leftover_processes`).

**Interfaces:**
- Consumes: the binary path from env `WOVEN_WITNESS_BIN`, and the runner at the pin.
- Produces the helpers above, used by Tasks 8 to 11.

- [ ] **Step 1: Write the failing test `TestAcceptance.test_acc_python_client_rust_witness`.**
  1. Start a Python and a Rust witness: `witness_id` `w1`, seed `0x11`×32, the same PKI, four
     validators `A1`–`A4`.
  2. Send the seeded script (seed `0x4d32`) to both through `exchange`. The script is 200
     steps:
     - PING;
     - QUERY with and without a row;
     - ADVANCE fresh, replay, conflict and regression;
     - `bad_request`, `unsupported_protocol` and `unknown_op`;
     - invalid JSON (silence).
  3. Assert that the lists of raw replies are equal, element for element (`bytes` or `None`).
  4. Stop both, restart them on their databases, QUERY every key, and assert equal bytes naming
     the last committed watermark.

  Run: `cd "$(mktemp -d)" && WOVEN_WITNESS_BIN=… python3 -I
  …/verification/test_witness_m2.py TestAcceptance`. Expected before Task 6 is wired: FAIL
  (the binary stub exits 2). Record the RED.
- [ ] **Step 2: Implement** `rig.py`, `client.py` and `dbview.py` until it passes.
- [ ] **Step 3: Parity tests.**
  - `test_par_m1_vectors`: every M1 hand-written vector whose `data` is one request, sent over
    mTLS to both witnesses, gives equal replies.
  - `test_par_mutations`: 2,000 seeded mutations (seed from env `WOVEN_M2_SEED`, default
    `20261129`, printed on failure) give equal replies.
  - `test_par_captured`: the captured C1 to C4 request streams give equal replies.
  - `test_par_max_lock_val`: Review Focus 4.
- [ ] **Step 4: `TestRig.test_rig_c1_all_rust`.**
  - Run the runner's campaign C1 through its own entry point inside this process.
  - `unittest.mock.patch` wraps `subprocess.Popen` in the runner module so that an argv
    `[python, runner, "--witness", cfg]` becomes `[WOVEN_WITNESS_BIN, "--witness", cfg]`; every
    other argv is unchanged.
  - Assert the campaign's `pass` is true and every witness process was the Rust binary.
- [ ] **Step 5: Run** the file. Expected: all PASS. Commit "M2 T7: harness; the pinned client
  against the Rust witness; parity; C1 with Rust witnesses (RED: …)".

### Task 8: Framing and authentication matrices, measured on the reference

**Files:**
- Create: `verification/witness_m2/record_reference.py`;
  `verification/witness_m2/reference_outcomes.json`; `verification/test_witness_m2_wire.py`

**Interfaces:**
- Consumes: `RawTls`, `Pki` and `start` from Task 7.
- Produces `reference_outcomes.json`:

  ```
  {"env": {"python", "openssl", "sqlite"},
   "cases": {"F1": {"reply": "<b64>|null|reset", "committed": bool, "t_s": float|null}, …}}
  ```

  `outcome(case_id, impl) -> dict` lives in `record_reference.py`, and the tests use the same
  function.

- [ ] **Step 1: Write the failing tests.**
  - `test_f1` to `test_f13`, cases as in spec §8.2.
  - `test_a1` to `test_a13`, cases as in spec §8.3. Certificate variants come from the openssl
    CLI with the CA from `Pki`.
  - Each test asserts three things:
    - `outcome(case, "python")` equals the recorded value;
    - `outcome(case, "rust")` equals it, except the cases the recorded file marks
      `"divergence": "<spec §4.4 row>"`: A7 and A8, and any A-case found to diverge;
    - for a divergent case, the Rust outcome equals the recorded `rust` value.
  - Times are compared at ±0.3 s.
  - `test_group_and_tickets`: records the negotiated group and the ticket count from both
    servers. It asserts only that the ticket count is 2 for each.

  Run. Expected: FAIL (no recorded file).
- [ ] **Step 2: Record.**
  - Run `python3 -I verification/witness_m2/record_reference.py --write` once.
  - Read every recorded value against spec §4.2 and §4.3. Any value that contradicts the spec
    (for example F2 reporting a reply) stops the task, and the controller is told.
  - A divergence not listed in spec §4.4 stops the task, and the controller asks the owner.
- [ ] **Step 3: Run** the file. Expected: all PASS. Commit "M2 T8: framing and authentication
  measured on the reference; Rust equal (RED: …)".

### Task 9: Crash cuts, storage faults and the sync audit

**Files:**
- Create: `verification/witness_m2/cuts.py`; `verification/test_witness_m2_crash.py`

**Interfaces:**
- Consumes:
  - env `WOVEN_WITNESS_BARRIER_BIN`, a build with `--features crash-barriers` in target dir
    `target/barriers` (under the ignored `kernel/target/`);
  - `start(..., env={"WOVEN_BARRIER_DIR", "WOVEN_BARRIER_ARM"}, strace=[…])`.
- Produces, in `cuts.py`:
  - `trace_advance(impl) -> list[Syscall]`: the INSERT and COMMIT syscalls, numbered per
    syscall name;
  - `cut(impl, case) -> Recovered`: the logical view, the receipts the client got, the later
    behaviour;
  - `check_R(receipts, committed_history)`.

- [ ] **Step 1: Write the failing tests.**
  - `test_c1` to `test_c11` (C3.n and C5.n as subtests per traced syscall), on Rust through
    barriers and `strace`, and on Python through `strace` only. For each:
    - `integrity_check` = ok;
    - a second open shows the same state;
    - the expected state (spec §7 table);
    - the later behaviour: a byte-identical replay or a fresh store, the conflict refused, QUERY;
    - R holds, and an assertion failure message starts `VIOLATION:receipt_without_commit`.
  - `test_s1` to `test_s6`: the outcome equals `reference_outcomes.json`, and no receipt is
    received for an uncommitted state. This task adds the S cases to `record_reference.py`.
  - `test_sync_audit`: the order of spec §7. The failure message starts
    `VIOLATION:commit_without_fsync`.
  - `test_kill_with_open_connections`: Review Focus 5.
  - Every `strace` case uses a fresh process with one connection.
- [ ] **Step 2: Implement `cuts.py`** and the S cases in `record_reference.py`, recorded with
  the Step 2 rule of Task 8. Run. Expected: all PASS.
- [ ] **Step 3: Commit** "M2 T9: crash-cut matrix, storage faults and sync audit on both
  witnesses (RED: …)".

### Task 10: Interop and concurrency

**Files:**
- Create: `verification/witness_m2/history.py`; `verification/witness_m2/test_history.py`;
  `verification/test_witness_m2_interop.py`

**Interfaces:**
- Produces `admissible(requests, outcomes, final_row, prior) -> Optional[list[int]]`. It returns
  the serial order that `store_rule` replays to the observed outcomes and final row, or `None`.
  It enumerates every order, at most 8! of them.

- [ ] **Step 1: Write the failing checker tests** (`test_history.py`):
  - two identical ADVANCEs, both receipts → admissible;
  - two conflicting at one (h, seq), one receipt and one conflict → admissible;
  - both receipts with different tuples → `None`;
  - a regression refused although no higher write could have preceded it → `None`;
  - an 8-request case runs in under 10 s.
- [ ] **Step 2: Implement `history.py`.** Run. Expected: PASS.
- [ ] **Step 3: Interop tests,** spec §8.5. Each hand-over asserts:
  - the `logical()` views are equal;
  - the replay is byte-equal;
  - conflict and regression are refused;
  - key isolation holds.

  The cases are `test_pp`, `test_rr`, `test_pr`, `test_rp`, `test_alternating_five`,
  `test_interrupted_then_other`, `test_replay_after_cross_restart` and `test_key_isolation`.
- [ ] **Step 4: Concurrency tests,** spec §8.6, on both witnesses, bursts of 2 to 8, 20
  repetitions each, through `exchange` in threads:
  - `test_identical_burst`;
  - `test_conflicting_equal_seq_burst`: an assertion failure message starts
    `VIOLATION:two_accepted_at_one_seq`;
  - `test_competing_seq_burst`;
  - `test_queries_during_writes`: every QUERY receipt names a state that was committed;
  - `test_separate_identities`;
  - `test_interleaving_paused_at_B2`: with the barrier build, the harness holds request 1 at
    `B2` and sends request 2.
    - Request 2 must not reach `B0` within 1 s.
    - Then it releases request 1.
    - A failure message starts `VIOLATION:lost_serialization`.
- [ ] **Step 5: Run.** Expected: all PASS. Commit "M2 T10: bidirectional restart interop and
  serializability (RED: …)".

### Task 11: Planted faults

**Files:**
- Create: `kernel/mutants/run_witness_faults.py`; `kernel/mutants/test_run_witness_faults.py`

**Interfaces:**
- Consumes `locate`, `apply_mutant`, `copy_kernel` and `build` from `run_mutants.py`, by import
  only; that file is unchanged.
- `Fault(name, edits: list[(marker, replacement)], test_id, tag)`.
- A fault is caught only if all of the following hold:
  - the patched copy builds (release and barrier builds);
  - the run of `test_id` on it ends `FAILED (failures=N)`, with no `errors=`;
  - its output contains `tag`;
  - the same `test_id` passes on the unpatched copy.

- [ ] **Step 1: Write the failing self-tests** (`test_run_witness_faults.py`):
  - each fault's markers are located exactly once;
  - each patch changes exactly those lines;
  - the caught predicate rejects an `errors=1` run, a run without the tag, and a run that passes.
- [ ] **Step 2: Implement** with the seven faults of spec §8.7:

  | Fault | Edits | Test | Tag |
  | --- | --- | --- | --- |
  | `receipt_before_commit` | `guard:commit_then_sign`: sign `watermark()` and send, then `commit()` | `test_witness_m2_crash.…test_c4` (kill at B4) | `VIOLATION:receipt_without_commit` |
  | `pin_unenforced` | `guard:pin` binds the first key | `test_witness_m2_wire.…test_a10` | `VIOLATION:unregistered_pin_bound` |
  | `cross_validator` | the key-binding guard is skipped | `…test_a11` | `VIOLATION:cross_validator_accepted` |
  | `equal_seq_accept` | M1's `guard:equal_seq` replacement | `test_witness_m2_interop.…test_conflicting_equal_seq_burst` | `VIOLATION:two_accepted_at_one_seq` |
  | `sync_off` | `guard:sync_full` → `PRAGMA synchronous=OFF;`, `guard:sync_readback` → no-op | `…test_sync_audit` | `VIOLATION:commit_without_fsync` |
  | `query_swap` | `query_receipt` swaps `mr` and `lr` | `test_witness_m2.…test_acc_python_client_rust_witness` | `VIOLATION:query_mismatch` |
  | `lost_serialization` | `guard:serialize` takes a fresh connection, and `guard:read_in_tx` reads before `BEGIN` | `…test_interleaving_paused_at_B2` | `VIOLATION:lost_serialization` |

  Tasks 7 to 10 put the tags in their assertion messages. Check that each named test emits its
  tag on the violation.
- [ ] **Step 3: Run** `python3 -I kernel/mutants/run_witness_faults.py . "$(mktemp -d)"`.
  Expected: `7 of 7 caught`, plus the self-tests. Commit "M2 T11: seven planted faults caught at
  their intended violations (RED: …)".

### Task 12: CI, regression, evidence, maths and review

**Files:**
- Create: `.github/workflows/witness.yml`;
  `docs/research/probes/witness-m2/README.md` (with the results logs)
- Modify: `docs/research/woven-maths-current.md` (§5.13); `docs/research/claims.jsonl`;
  `.claude/state.json`; `.claude/harness-map.json`; `CLAUDE.md`; `kernel/README.md`

- [ ] **Step 1: The `witness.yml` workflow** (ubuntu-24.04, 40 min). The steps:
  1. checkout;
  2. the toolchain from the file;
  3. `apt-get install -y strace`;
  4. the release and barrier builds;
  5. `cargo test --locked -p woven-witness`;
  6. the four `verification/test_witness_m2*.py` files from `$RUNNER_TEMP`;
  7. `run_witness_faults.py`.

  If ptrace is refused on the runner, the `strace` cases skip with the reason printed, and the
  evidence records that they ran locally (spec §11).
- [ ] **Step 2: M1 regression,** gate 11. Run, unchanged:
  - `cargo test --locked`;
  - `test_kernel_parity.py` under python3 and python3.12;
  - `run_mutants.py` (7 of 7);
  - the seeded extended run (seed 1990529179).

  Save each log under `docs/research/probes/witness-m2/`.
- [ ] **Step 3: Evidence README.** Gate-by-gate table: each gate, its test or file, the result
  line. Include the build info, the recorded reference tables, the divergences found, and the
  TCB statement, worded without "entirely memory-safe".
- [ ] **Step 4: Maths §5.13.**
  - Invariant R, and the converse explicitly not required.
  - The transaction as equations over (prior, request) → (row', reply).
  - The framing function: chunks per record, the 4096/65536 rule, the deadlines.
  - The serializability check: the existence of an order π such that replaying `store_rule`
    over π gives every observed outcome and the final row, and the local invariant
    ¬(Accepted(x) ∧ Accepted(y)).
  - The evidence table.
- [ ] **Step 5: State, claims, map, CLAUDE.md.**
  - The decisions: the M2 rulings and the §4.4 differences.
  - Risks: the leaf-policy divergences; `strace` coverage in CI.
  - A claims entry per gate, with `npm run claims` passing.
  - The harness-map rows for the new tests.
  - One line in CLAUDE.md "Where things live" for `kernel/woven-witness` and
    `verification/witness_m2`.
- [ ] **Step 6: Check.** Run `npm run check`, then the `contract-reviewer` agent. Fix every
  BLOCKING item. Commit "M2 T12: CI, regression, evidence, maths §5.13, state and claims", and
  push.

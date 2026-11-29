# M2.1 Acceptance and Durability Closure Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close milestone 2 under the owner ruling of 2026-11-29. The work: harden the pin config; quarantine the witness after any storage fault, serialized with signing; make concurrency admissibility independent; re-anchor the planted faults; record the exceptions; rerun the complete M1 and M2 verification; get a final review. PR #2 merges only after the owner's acceptance review.

**Architecture:**
- `config.rs` gains validation of pin keys.
- `store.rs` replaces the durability-uncertain flag with a `Health` state that, once quarantined, stays quarantined for the life of the process. A `SigningPermit` holds the store mutex across AuthorizeReceipt and Sign. A marker file `<db_path>.quarantined` is checked at start.
- The Python harness adds the Q1–Q8 cases and real-time ordering to `history.py`.
- The fault runner gains two faults.

**Tech Stack:** Rust 1.97.0 (rustls 0.23.46/ring 0.17.14, rusqlite 0.41.1 bundled), Python 3 stdlib, strace.

**Spec:** `docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md` §12 (binding; wins over §1–§11). Contract: `.claude/contract.json` (M2.1).

## Global Constraints

- Never edit:
  - `verification/run_p5_multiheight_testnet.py` (sha256 `7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d`);
  - `verification/test_kernel_parity.py`;
  - `kernel/mutants/run_mutants.py`;
  - `verification/expected/`;
  - `check.yml`;
  - `kernel.yml`.
- No new dependencies. `kernel/Cargo.lock` stays unchanged.
- `#![forbid(unsafe_code)]` stays in every crate root.
- `cargo clippy --locked --all-targets -- -D warnings` must be clean for both the default build and `--features crash-barriers`.
- Reference recordings are never re-recorded. Rust-side recordings change only for D2. Each changed key must be listed in the commit message and in the evidence.
- Tests come first, with RED recorded in the commit message.
- Edit `state.json`, `claims.jsonl` and `sources.json` with the Edit tool only.
- Run Python with `python3 -I` from a temp dir, never with `-O`.
- Commit with explicit paths. Every commit ends with these trailers:
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
  `Claude-Session: https://claude.ai/code/session_01LdCQsDhvZV9mANqqVc2Ax2`
- No model identifier in any file. No history rewrite, no force push, no push to main, no PR change.
- Exit codes:
  - config error → 1, with `woven-witness: config <path>: invalid pin_to_key entry <n>: <reason>`;
  - startup quarantine or marker present → 3, with `woven-witness: quarantine marker <path> present: operator recovery required`, or `woven-witness: quarantined: <reason>` when the startup barrier fails.
- Runtime quarantine: one stderr line `woven-witness: quarantined: <reason>`. The process does not exit.
- Marker path: `<db_path>.quarantined`. It contains `reason=<reason>\ntime=<RFC3339 UTC>\n`. The witness creates it with `create_new` → write → `sync_all` on the file → sync of the directory. A marker write failure goes to stderr as `woven-witness: quarantine marker not persisted: <io error>`.

## Review Focus

1. **A replayed request after quarantine.** A replay must not sign from the stored row: Q3 must exercise the replay path itself, not only the fresh path.
2. **A query arriving while another connection holds the permit.** It must block on the mutex, then see `Quarantined` if the holder's operation faulted. Task 2 adds a unit test, `query_after_concurrent_fault_is_silent`.
3. **The marker cannot be created** (the directory is read-only or full). The in-process state is still quarantined and the stderr line is printed. Task 2 adds `marker_write_failure_keeps_quarantine`.
4. **A marker file left by a previous run that is empty or unreadable.** It still refuses to start (exit 3), because presence is what matters. Task 2 adds `empty_marker_refuses_start`.
5. **Uppercase hex pins written by hand.** They are rejected with the entry index, not silently ignored. Task 1 covers this.

---

### Task 1: D1, pin validation at startup

**Files:**
- Modify: `kernel/woven-witness/src/config.rs` (the pin_to_key parse, ~169-183; tests ~359-370)
- Modify: `kernel/woven-witness/src/main.rs` (`config_reason`)
- Modify: `kernel/woven-witness/tests/` (the existing CLI test file, if one checks the exit code and stderr; otherwise add `tests/config_cli.rs`)

**Interfaces:**
- Produces: `ConfigError::PinEntry { index: usize, reason: PinReason }` with `enum PinReason { Malformed, Duplicate, BadKeyId }`.
  - `config_reason` renders it as `invalid pin_to_key entry <index>: <malformed pin (need 64 lowercase hex)|duplicate pin|invalid key id>`.
  - The existing `ConfigError::Invalid("pin_to_key")` stays for a non-object value.

- [ ] **Step 1: Write failing tests in `config.rs`.** `refuses_malformed_pin` covers keys `"A"`, 63 hex, 65 hex, 64 hex with one uppercase, and 64 chars with a `g`. Each gives `PinEntry{index:0, Malformed}`. `refuses_duplicate_pin` covers the same 64-hex key twice, once with equal values and once with different values: `PinEntry{index:1, Duplicate}`. `accepts_many_pins_one_key` covers two different pins mapping to `k1`. `accepts_empty_pin_map`. Update `refuses_bad_pin_values` so that a bad value gives `PinEntry{index, BadKeyId}`. Existing fixtures that use the pin `"A"` must change to a valid 64-hex pin. This is a branch-new test, so the change is allowed, and the reason goes in the commit message: `"A"` is outside the valid domain.
- [ ] **Step 2: Write a failing CLI test.** `witness_refuses_malformed_pin_before_bind`: start `--witness` with a config holding one malformed pin and a port that is already bound. Assert exit status 1 and stderr equal to `woven-witness: config <path>: invalid pin_to_key entry 0: malformed pin (need 64 lowercase hex)\n`. Assert no bind error appears, which shows the witness exited before binding.
- [ ] **Step 3: Run** `cd kernel && cargo test --locked -p woven-witness config`. Expect the new tests to FAIL. Record that RED.
- [ ] **Step 4: Implement** the validation in the parse loop. Duplicate detection uses the order-preserving item list the parser already has; see the `last_key_wins` marker in M1's pyjson.
- [ ] **Step 5: Run** `cargo test --locked -p woven-witness` and both clippy runs. Expect PASS.
- [ ] **Step 6: Run the wire suite** `verification/test_witness_m2_wire.py` (from a temp dir, with `WOVEN_WITNESS_BIN` set). Expect `N_unexpected=0` for both OpenSSL environments. The rig's configs use real pins, so nothing changes.
- [ ] **Step 7: Commit** `M2.1-01: reject malformed and duplicate pins at startup (RED: …)`.

### Task 2: D2/D3, storage health, permit and marker (Rust)

**Files:**
- Modify: `kernel/woven-witness/src/store.rs`, `server.rs`, `main.rs`, `barrier.rs` (add point `BQ`)
- Test: unit tests in `store.rs`; `kernel/woven-witness/tests/server.rs` or the existing integration test file

**Interfaces:**
- Consumes: Task 1's `ConfigError`. The existing `Store::open`, `begin_advance`, `PendingCommit::commit`, `query` and the `Guarded` struct.
- Produces:
  - `pub enum Health { Healthy, Quarantined(Reason) }`.
  - `pub enum Reason { StartupBarrier, Barrier, Commit, Rollback, QueryInTransaction, Marker }`. Each has `fn as_str(&self) -> &'static str`, in snake_case: `startup_barrier`, `barrier`, `commit`, `rollback`, `query_in_transaction`, `marker`.
  - `Health` replaces `Guarded.uncertain`. The `poisoned` AtomicBool is removed and folded into `Health`.
  - `pub struct SigningPermit<'a>`, holding the `MutexGuard`. Its `fn sign<T>(&self, f: impl FnOnce() -> T) -> T` carries the marker `// guard:sign_under_permit`.
  - `PendingCommit::commit(self) -> Result<SigningPermit<'a>, Advance>`, in the order COMMIT `// guard:sqlite_commit` → barrier `// guard:durability_barrier` → health check `// guard:authorize_receipt`.
  - The replay and query paths return `Option<SigningPermit>`, or a `Result`, the same way.
  - `Store::open(path) -> Result<Store, OpenError>` runs the startup barrier. It gains `OpenError::Quarantined(Reason)` and `OpenError::MarkerPresent(PathBuf)`. `main.rs` maps both to exit 3 with the Global Constraints lines.
  - `fn quarantine(&self, g: &mut Guarded, r: Reason)` sets the state, prints the stderr line once, and attempts the marker. It is called only with the lock held.
  - Barrier point `BQ` is hit inside `authorize` after the health check and before the permit is returned. It exists only in the crash-barriers build.
- `server.rs`: the signing of every receipt and every QUERY answer moves inside `permit.sign(...)`. The permit is dropped before `send_all`. `guard:commit_then_sign` is removed.

- [ ] **Step 1: Write failing unit tests** in `store.rs`:
  - `barrier_failure_quarantines_for_life`: inject the barrier failure through a test hook such as a directory path that cannot be opened. Then an advance gives no permit; after the directory is restored, an advance still gives no permit. Asserts `Health::Quarantined(Reason::Barrier)`.
  - `commit_error_quarantines`.
  - `failed_rollback_quarantines_advance_and_query`.
  - `replay_after_fault_is_silent`.
  - `other_key_after_fault_is_silent`.
  - `query_after_concurrent_fault_is_silent`.
  - `marker_written_on_quarantine`.
  - `marker_write_failure_keeps_quarantine`.
  - `open_with_marker_refuses` and `empty_marker_refuses_start`.
  - `startup_barrier_failure_refuses`.
  - `permit_holds_mutex_while_signing`: a second thread's `begin_advance` blocks until the permit is dropped, shown by a channel and a timeout.

  Delete the tests that encode the old clear-on-retry behaviour, and name each one in the commit message. Their behaviour is superseded by owner ruling D2. They are branch-new tests.
- [ ] **Step 2: Run** `cargo test --locked -p woven-witness`. Expect FAIL (RED).
- [ ] **Step 3: Implement** `Health`, `quarantine`, `SigningPermit`, the startup barrier and the marker, and `BQ`. The planted-fault patches in Task 4 must still be able to build. Keep each marker line unique in the workspace.
- [ ] **Step 4: Run** `cargo test --locked -p woven-witness`, then the same with `--features crash-barriers --target-dir target/barriers`, then both clippy runs. Expect PASS.
- [ ] **Step 5: Run** `verification/test_witness_m2.py` (T-ACC/T-PAR/T-RIG) and `test_witness_m2_wire.py`. Expect PASS with N_unexpected=0.
- [ ] **Step 6: Commit** `M2.1-02/03/06: storage-health quarantine, signing permit and restart marker (RED: …)`.

### Task 3: Q1–Q8 in the crash suite, and the Rust recordings

**Files:**
- Modify: `verification/test_witness_m2_crash.py`, `verification/witness_m2/cuts.py`, `verification/witness_m2/reference_outcomes.json` (Rust-side keys only), `verification/test_witness_m2_interop.py` if interop expectations change

**Interfaces:**
- Consumes: Task 2's behaviour, exit 3, the marker path, the stderr line, and `BQ`.
- Produces: the tests `test_q1_first_failure` … `test_q8_restart_after_fault`, each tagged on failure with `VIOLATION:<row>` (for example `VIOLATION:quarantine_bypass` for Q2, `VIOLATION:signed_after_quarantine` for Q6). These are the tags Task 4 needs.

- [ ] **Step 1: Write failing tests** Q1–Q8 per spec §12.4. Inject a directory-sync EIO with the existing §7 strace injection.
  - Q2 lets the next sync succeed and asserts there is no receipt.
  - Q6 uses the barrier build: pause connection A at `BQ`, start connection B with the next directory sync failing, and wait 2 s. The correct code shows B blocked at the mutex. Then release A. Assert that A's receipt is valid and that B is silent and quarantined. If B's quarantine stderr line appears while A is paused, fail with `VIOLATION:signed_after_quarantine`.
  - Q8 kills the witness and restarts it. Assert exit 3 and the exact stderr line. Then delete the marker and restart: the witness is healthy and a fresh ADVANCE gets a receipt.
- [ ] **Step 2: Update the S7 `.once` expectations** for Rust from "receipt after retry" to quarantined silence. Change only the Rust-side recordings. Write a list of every changed Rust key, with old → new, to `docs/research/probes/witness-m2/m2_1_rust_recording_changes.out`. Assert that the reference keys are byte-identical to `git show f1a3329:verification/witness_m2/reference_outcomes.json`.
- [ ] **Step 3: Run** the crash suite against the Task 2 build, as root from a temp dir. Expect all of Q1–Q8 to pass and `N_unexpected=0`.
- [ ] **Step 4: Run** the interop suite. Expect `N_unexpected=0`. Any durability accepted count that changes must be explained in the commit message.
- [ ] **Step 5: Commit** `M2.1-03: Q1–Q8 quarantine regression; Rust recordings for D2 (RED: …)`.

### Task 4: R16 real-time admissibility, and planted faults to 11 of 11

**Files:**
- Modify: `verification/witness_m2/history.py`, `verification/witness_m2/test_history.py`, the burst code in `verification/test_witness_m2_interop.py` (or wherever bursts are sent), `verification/witness_m2/client.py`
- Modify: `kernel/mutants/run_witness_faults.py`, `kernel/mutants/test_run_witness_faults.py`

**Interfaces:**
- Consumes: Task 3's tags. Task 2's markers, which are `guard:sqlite_commit`, `guard:durability_barrier`, `guard:authorize_receipt` and `guard:sign_under_permit`.
- Produces:
  - `admissible(requests, outcomes, final_row, prior, times=None)`, where `times` is a list of `(t_send_ns, t_done_ns | None)`.
  - `check(..., times=...)` raises `VIOLATION:not_linearizable: …` when every order that `store_rule` explains violates real-time order.

- [ ] **Step 1: Write failing tests** in `test_history.py`:
  - `test_real_time_order_enforced`: two ADVANCEs on one key, where op 1 completed before op 0 was sent, and the outcomes are explained only by the order [0, 1]. Expect `VIOLATION:not_linearizable`.
  - `test_real_time_unconstrained_overlap`: the same requests with overlapping intervals. Accepted.
  - `test_silent_op_imposes_no_order`.
- [ ] **Step 2: Implement** the real-time constraint: prune every order that places b before a when `t_done(a) < t_send(b)` (a has a reply). The bursts record `t_send` before the first byte is written and `t_done` when the reply is complete, using `time.monotonic_ns()`.
- [ ] **Step 3: Rerun the concurrency bursts.** Every class R16 accepted earlier must still be accepted under the real-time criterion. If any class fails, STOP and report it: that is an unexpected result, not a reclassification.
- [ ] **Step 4: Re-anchor the 9 faults** to the new markers:
  - `receipt_before_commit` → the sign moves before `guard:sqlite_commit`;
  - `barrier_removed` → `guard:durability_barrier`.
- [ ] **Step 5: Add two faults:**
  - `quarantine_bypass` replaces the `guard:authorize_receipt` line with one that re-runs the barrier and treats success as Healthy. Intended test: Q2. Tag: `VIOLATION:quarantine_bypass`.
  - `signed_after_quarantine` moves the sign out of the permit: drop the guard, then sign. Intended test: Q6. Tag: `VIOLATION:signed_after_quarantine`.
- [ ] **Step 6: Run the self-tests and the full runner** on a committed tree. Expect `11 of 11 caught`. M1's `run_mutants.py` must still report `7 of 7`.
- [ ] **Step 7: Commit** `M2.1-05: real-time admissibility (R16) and planted faults 11 of 11 (RED: …)`.

### Task 5: Documents, exceptions and state (M2.1-04, -06, -07)

**Files:**
- Modify:
  - spec §4.4 (rows "Invalid configs" and the new "Durability quarantine"; mark the QUERY row as an instance of quarantine);
  - §5 (point to §12.3);
  - §8.7 (11 of 11);
  - `docs/research/woven-maths-current.md` §5.13 (the normative sequence, R over it, and the two quarantine invariants) and the O13 row (a quarantined witness is a third state, distinct from downtime and from Byzantine);
  - `docs/research/probes/witness-m2/README.md` (§11 test-first record now in the two-fact form; a new §13 for M2.1);
  - `.claude/state.json` (Edit only: the owner rulings D1–D4, the acceptance table §12.9, the gh exception, DG-Q risk, R16 criterion);
  - `docs/research/claims.jsonl` (Edit only: one claim per M2.1 gate);
  - `kernel/README.md`.
- Create: `docs/research/probes/witness-m2/m2_1_parent_reproductions.out`

- [ ] **Step 1: Run the parent-revision reproductions.** For each of 7f660bd, 0bdcd88 and 2e32508, run its added or changed test against its parent in `git worktree add <scratch>/p-<sha> <sha>^`, with the test file copied from `<sha>`. Record the command, the result and whether it fails on the parent. For 5d8632d, state that the oracle and its tests were created together, so there is no parent to run against, and cite the after-the-fact control. Record any "not practical" case with its reason.
- [ ] **Step 2: Write the document changes listed above.** The §11 table gets the columns "failing-first at the time" (Missing) and "regression verification afterwards" (Complete, plus its log).
- [ ] **Step 3: Check R4.** Confirm that `tests/policy.rs` runs `cargo tree --locked` and that no fallback path exists. Record that as the R4 fact.
- [ ] **Step 4: Run** `npm run check` and `npm run claims`. Expect a pass.
- [ ] **Step 5: Commit** `M2.1-04/06/07: quarantine and restart-authorization spec, normative sequence, historical exceptions`.

### Task 6: Full verification, CI status and review (M2.1-08, -09, -10)

**Files:**
- Modify: `docs/research/probes/witness-m2/README.md` (§13 results), `.claude/harness-map.json` (Q1–Q8 and the new faults under "The check fails at least once on purpose"), and claims.
- Create: `docs/research/probes/witness-m2/m21_*.out`. Each log names its commit and shows a clean status.

- [ ] **Step 1: Run everything on one committed tree.**
  - `cargo test --locked` (workspace), default and crash-barriers;
  - both clippy runs;
  - `test_kernel_parity.py` under python3 and python3.12;
  - `run_mutants.py` (7 of 7);
  - the seeded extended run (seed 1990529179);
  - the four witness_m2 suites under both Pythons;
  - `test_history.py`, `test_s_a.py`, `test_availability_ctmc.py`;
  - `run_witness_faults.py` (11 of 11);
  - `formal/tlc/run_s1_controls.sh`;
  - `npm run check`.

  Expected: every one passes and `N_unexpected=0` everywhere.
- [ ] **Step 2: Check CI.** List the witness.yml runs for the head with the GitHub MCP tools. Record what you observe: either a run's conclusion and job results, or "no runner assigned" with the run ID. Do not change the workflow because of runner allocation. Do not report CI as passing.
- [ ] **Step 3: Commit** `M2.1-08/09: full verification on <sha>; CI status recorded`. The controller then runs the contract-reviewer and a final review on the most capable model, fixes the findings in one wave, and returns M2.1 to the owner.

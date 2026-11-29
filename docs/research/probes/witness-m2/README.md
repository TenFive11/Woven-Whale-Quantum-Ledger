# Milestone 2 evidence: the Rust witness against the pinned Python witness

The owner's objective for M2: show that Rust can replace a real Python witness without changing
its externally observable protocol behaviour, authorization boundaries or durable state. Design
(the binding spec): `docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md` ("spec"
below). Maths: `docs/research/woven-maths-current.md` §5.13. Claims: `docs/research/claims.jsonl`
c097 to c109 (source `repo:witness-m2-2026-11-29`).

**Status.** Every gate below passes on the stated commits and environments. The labels are the
repository's: the results are **Measured** (tests and runs in this repository), and the
statements of §5.13 are **Argued**; nothing here is Proved. Production is **NO-GO**. O5.1 is on
**HOLD**. Physical power-loss qualification is a separate deployment gate and was not run.

## 1. Provenance

Every log in this directory written by Task 12 starts with the command, the commit it ran on
(`git rev-parse HEAD`), `git status --porcelain` of that checkout, the UTC start time, the CPU
count and the kernel; it ends with the exit status and the wall time. Paths are shown as
`<repo>` (the checkout) and `<workdir>` (the run's temp directory).

- Code commit for the suite, fault and regression runs: `fd9d860`
  (`fd9d860909e0170cfaecdf6ebb745de41657f355`), run in a fresh `git worktree` of that commit
  with a clean status, one run after another, nothing else running on the machine.
- The gate 2 test, added after those runs, ran on `12038cf` (its own log names it).
- Machine: 4 CPUs (Intel Xeon 2.10 GHz VM), Linux 6.18.44, ext4 on a virtio disk.
- Interpreters (the reference's environments): CPython 3.13.18 with OpenSSL 3.5.9 (29 Sep 2026)
  and SQLite 3.53.1; CPython 3.12.3 with OpenSSL 3.0.13 (30 Jan 2024) and SQLite 3.45.1.
- Rust 1.97.0; bundled SQLite 3.54.1; rustls 0.23.46; ring 0.17.14 (`build_info.out`).
- strace 6.8, run as root in this container, where `strace -p` attaches: every strace case ran
  here. In CI (`.github/workflows/witness.yml`) a probe lowers yama's `ptrace_scope` and checks
  an attach; where it is still refused, the strace cases and the planted faults are skipped with
  the reason printed, and this directory's local runs are their evidence. The workflow has not
  yet been observed on a hosted runner.

## 2. Gates

The gates are the contract's `done_when` (spec 9 lists 1 to 12; gate 13 is the contract's). Each
result line is quoted from the committed log in the third column. "Both" means the two
interpreters, CPython 3.13.18 (OpenSSL 3.5.9) and 3.12.3 (OpenSSL 3.0.13), in the `.py313.out`
and `.py312.out` logs.

| Gate | What | Test or file (log) | Result line |
|---|---|---|---|
| 1 | the remediation before M2 code, in separate commits under its own contract | `git log --oneline --reverse 5564b2f~1..883ba6a` (`t12_gates_git.out`) | `22aae53 Credential scan … (assessment finding 4)`, `91bba52 Package scripts … (assessment findings 1 and 3)`, `6f27c2c Maths and state: … (assessment finding 2)`, `be2c417 Secret scan: … (contract-review notes)`, then `883ba6a M2 T1: woven-witness skeleton, …`, M2's first code commit; the commits between are design and plan documents |
| 2 | M1 at `a616149` and the runner sha256 unchanged, checked by test | `verification/test_witness_m2_frozen.py` (`t12_frozen.py313.out`, `t12_frozen.py312.out`, commit `12038cf`); `t12_gates_git.out` | `Ran 5 tests in 0.006s` / `OK` (both); `7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d  verification/run_p5_multiheight_testnet.py`; `git diff --stat a616149 HEAD -- verification/test_kernel_parity.py verification/kernel_parity kernel/mutants/run_mutants.py kernel/mutants/test_run_mutants.py kernel/woven-diff verification/run_p5_multiheight_testnet.py` prints nothing |
| 3 | `--locked --offline` build, lock age, advisory review, policy test (spec 6) | `kernel/check_offline_build.sh` (`t12_offline_build.out`); `lock_age.out`; `advisories.out`; `woven-witness/tests/policy.rs` in `t12_cargo_test.out`; clippy (`t12_clippy.out`) | `vendored 53 crates`, `== built 76e263da…478f  woven-witness`, `# exit status 0`; `checked 53 registry packages at 2026-11-29T01:02:04…` (exit 0, lock `6dbad79c…ec07`, unchanged since `883ba6a`); `clean 53 packages, db 3eebb903ba6c43f60c57dc0e15fa61eef06231d1`; policy `test result: ok. 6 passed; 0 failed`; clippy `# exit status 0` |
| 4 | T-ACC and T-RIG | `verification/test_witness_m2.py` `TestAcceptance.test_acc_python_client_rust_witness`, `TestRig.test_rig_c1_all_rust` (`t12_suite_test_witness_m2.*.out`) | `test_acc_python_client_rust_witness (…) ... ok`; `T-RIG (interposed run, all witnesses Rust): {"C1_CLEAN_AND_EPOCH_ROTATION": {"conflicting_commits": 0, … "heights_finalized": 4, … "pass": true}, "C2_FAIL_CLOSED_UNPINNED_EPOCH": {… "pass": true}, "C3_BYZANTINE_EQUIVOCATION_1W1E": {"conflicting_commits": 0, … "pass": true}, "C4_SIGKILL_CATCHUP_REJOIN": {… "pass": true}, …}`; `Ran 10 tests` / `OK` (both) |
| 5 | T-PAR | `TestParity.test_par_m1_vectors`, `test_par_mutations`, `test_par_captured`, `test_par_max_lock_val` (same logs) | each `... ok` (both). The tests assert no byte difference over 69 M1 hand-written steps, 2,000 seeded mutations (seed 20261129), the 1,660 captured C1 to C4 steps and the 4,096-byte `lock_val` |
| 6 | F1 to F13 and A1 to A13 (run: F1 to F74, A1 to A14) | `verification/test_witness_m2_wire.py` (`t12_suite_test_witness_m2_wire.*.out`) | 3.5.9: `N_total=88 N_exact=44 N_accepted=44 N_unexpected=0`; 3.0.13: `N_total=88 N_exact=39 N_accepted=49 N_unexpected=0`; `Ran 144 tests` / `OK` (both) |
| 7 | C1 to C11 (C3.n and C5.n per syscall), S1 to S6 and the sync audit | `verification/test_witness_m2_crash.py` (`t12_suite_test_witness_m2_crash.*.out`) | `test_c1` to `test_c11`, `test_c3_n`, `test_c5_n`, `test_s1` to `test_s7`, `test_sync_audit`, `test_kill_with_open_connections`: each `ok`; `T9 parity: N_total=75 N_exact=75 N_accepted=0 N_unexpected=0`; `Ran 80 tests` / `OK` (both) |
| 8 | the spec 8.5 sequences | `verification/test_witness_m2_interop.py` `TestInterop`, `TestInterruptedThenOther` (`t12_suite_test_witness_m2_interop.*.out`) | `test_pp`, `test_rr`, `test_pr`, `test_rp`, `test_alternating_five`, `test_interrupted_then_other`, `test_replay_after_cross_restart`, `test_key_isolation`, `test_durability_policy_does_not_travel`: each `ok`; `T10 interop: N_total=55 N_exact=53 N_accepted=2 N_unexpected=0` (both) |
| 9 | spec 8.6 | `TestConcurrency`, `TestInterleaving`, `TestBurstControls`, `TestCI0` (same logs); `verification/witness_m2/test_history.py` (`t12_suite_test_history.*.out`) | the six `T10 concurrency … N_unexpected=0` lines (section 3); `test_interleaving_paused_at_B2 ... ok`; `Ran 29 tests` / `OK` (both); the checker's own tests `Ran 18 tests` / `OK` (both) |
| 10 | spec 8.7: 9 of 9 at their intended violation, on a committed tree | `kernel/mutants/run_witness_faults.py` (`witness_faults.out`; self-tests `t12_faults_selftest.out`) | `# commit fd9d860909e0170cfaecdf6ebb745de41657f355`, `# git status --porcelain: clean`, each fault `=> CAUGHT (caught)`, `9 of 9 caught`; self-tests `Ran 27 tests` / `OK` |
| 11 | spec 8.8: the M1 suite, unchanged | `cargo test --locked` (`t12_cargo_test.out`); `verification/test_kernel_parity.py` (`t12_m1_parity.py313.out`, `t12_m1_parity.py312.out`); `kernel/mutants/run_mutants.py` (`t12_m1_mutants.out`); the extended run (`t12_m1_extended.out`) | 19 `test result: ok.` lines, 134 tests passed, 0 failed; `Ran 80 tests` / `OK` (both), with `compared=72 … disagreements=0`, `compared=1368 … disagreements=0` and `compared=22120 … disagreements=0 signatures_checked=12966 libcrypto_checked=12966`; `7 of 7 mutants caught at their intended comparison`; `seed=1990529179`, `vectors=74000 compared=205174 out_of_scope=77688 excluded=0 bad_exclusions=0 disagreements=0`, `signatures_checked=120280 libcrypto_checked=120280`, line for line equal to `docs/research/probes/kernel-m1/extended.out` |
| 12 | evidence package, maths §5.13, claims | this directory; `docs/research/woven-maths-current.md` §5.13; `docs/research/claims.jsonl` c097 to c109 | `npm run claims` validates the ledger (part of `npm run check`) |
| 13 | the parallel research packages | R1: `docs/research/refinement/` and `verification/refinement/test_s_a.py` (`t12_refinement_s_a.out`); A1/O13: `verification/test_availability_ctmc.py` (`t12_availability_ctmc.out`); S1/O3: `docs/research/probes/s1-induction/README.md` and `controls.out`; L1/O2: `docs/research/probes/l1-liveness/README.md` | R1b: `steps=32354 agree=23560 agree_python_only(PING/QUERY, Rust M1 not projected)=8792 …`, every `disagree=0`, `Ran 14 tests` / `OK`; A1: `Ran 22 tests` / `OK`; S1: `15 of 15 controls as expected`; L1: `Model-checked: violated (counterexample)` for `Live` under the current rules (`trace_r2_cur_live_eager`), the candidate fix `bounded / no result` (an owner proposal) |

**cargo test, first attempt.** The first `cargo test --locked` of the run
(`t12_cargo_test.private-target.out`) failed 3 of 18 store tests: `durability_barrier_fails_closed`,
`durability_barrier_follows_sqlite_path` and `open_refuses_bad_locations`, each with `spawn the
unprivileged child: … Permission denied`. As root, those tests re-run their own test binary as
uid 65534, and that run's worktree and target directory were inside a mode-0700 directory, so
uid 65534 could not execute the binary. The rerun on the same commit and the same clean worktree,
with only `CARGO_TARGET_DIR` moved to a directory uid 65534 can traverse, is `t12_cargo_test.out`
(all 134 pass). No code was changed between them.

## 3. Parity accounting (spec 9)

Every compared case is exact (equal observations), accepted (a spec 4.4 row whose semantic
invariants are checked: authorization, decision, durable state and signed evidence equal; only
the documented transport difference allowed) or unexpected. Accepted divergences are never
counted as exact.

Each line is quoted from the committed log of commit `fd9d860` named in the last column.

| Suite (gate) | OpenSSL 3.5.9 (CPython 3.13.18, SQLite 3.53.1) | OpenSSL 3.0.13 (CPython 3.12.3, SQLite 3.45.1) | Logs |
|---|---|---|---|
| Wire, F and A series (6) | 88 = 44 + 44 + 0 | 88 = 39 + 49 + 0 | `suite_test_witness_m2_wire.py313.out`, `.py312.out` |
| Crash cuts and storage faults (7) | 75 = 75 + 0 + 0 | 75 = 75 + 0 + 0 | `suite_test_witness_m2_crash.py313.out`, `.py312.out` |
| Interop hand-overs and interrupted transactions (8) | 55 = 53 + 2 + 0 | 55 = 53 + 2 + 0 | `suite_test_witness_m2_interop.py313.out`, `.py312.out` |
| Concurrency: identical bursts (9) | 140 = 140 + 0 + 0 | 140 = 140 + 0 + 0 | same |
| Concurrency: conflicting at one (h, seq) (9) | 140 = 140 + 0 + 0 | 140 = 140 + 0 + 0 | same |
| Concurrency: competing at increasing seq (9) | 140 = 113 + 27 + 0 | 140 = 108 + 32 + 0 | same |
| Concurrency: QUERYs during writes (9) | 140 = 97 + 43 + 0 | 140 = 102 + 38 + 0 | same |
| Concurrency: separate identities (9) | 140 = 140 + 0 + 0 | 140 = 140 + 0 + 0 | same |
| Concurrency: burst of 32 (9) | 1 = 1 + 0 + 0 | 1 = 1 + 0 + 0 | same |
| T-ACC, T-PAR (4, 5) | every compared reply byte-equal (the tests assert no difference; no accepted category) | same | `suite_test_witness_m2.py313.out`, `.py312.out` |

Written as N_total = N_exact + N_accepted + N_unexpected. The source lines:

- wire, 3.5.9: `N_total=88 N_exact=44 N_accepted=44 N_unexpected=0`; 3.0.13:
  `N_total=88 N_exact=39 N_accepted=49 N_unexpected=0`;
- crash, both: `T9 parity: N_total=75 N_exact=75 N_accepted=0 N_unexpected=0`;
- interop, both: `T10 interop: N_total=55 N_exact=53 N_accepted=2 N_unexpected=0` (the 2 accepted
  are the two directions of `test_durability_policy_does_not_travel`, under the durability row);
- concurrency, for example 3.5.9: `T10 concurrency competing (Rust against the reference):
  N_total=140 N_exact=113 N_accepted=27 N_unexpected=0`; the accepted burst classes are under the
  scheduling-nondeterminism row (each admitted by the exact checker). These counts vary from run
  to run, because the serial order of a burst is not deterministic; the burst-32 case was
  accepted under the backlog row in Task 10's recording (`t10-interop-concurrency.json`) and is
  exact in this run.

Totals over the table: under 3.5.9, 919 = 803 + 116 + 0; under 3.0.13, 919 = 798 + 121 + 0
(T-ACC and T-PAR are not included: their steps are byte-compared, not classified case by case).

## 4. The recorded reference tables

The reference's outcomes are measured once by `verification/witness_m2/record_reference.py` and
committed in `verification/witness_m2/reference_outcomes.json` with their environment; the suites
assert that the reference still gives them and that Rust gives the same (or the accepted
difference). A changed reference outcome fails; it is never re-recorded silently.

- **Wire (F and A series, 88 cases).** Keyed by OpenSSL version. Under 3.5.9 (the primary
  recording, which Rust is held to): 44 exact, 44 accepted. Under 3.0.13: 39 exact, 49 accepted:
  the five extra accepted cases (F26, F27, F60, F61, F63) are oversize first records, where
  OpenSSL 3.0.13 reads the body before its `record_overflow` alert and closes with a FIN, and
  3.5.9 alerts after the header and resets; the alert bytes are equal and the termination class
  is accepted under the malformed-record row.
- **TLS facts.** Both witnesses send 2 session tickets. Negotiated group with the client: the
  reference X25519MLKEM768 under OpenSSL 3.5.9 and x25519 under 3.0.13; Rust x25519 (the `ring`
  provider has no ML-KEM). No HelloRetryRequest on either.
- **Storage (C and S series).** Keyed by the reference's Python and SQLite build: both
  environments 68 compared, 68 exact, 0 accepted, 0 unexpected.
- **Interop and concurrency (T10).** `t10-interop-concurrency.json`: each accepted burst class
  with one example history and the checker's serial order.

## 5. The accepted divergences found (spec 4.4)

| Row | Cases | What differs (transport only) | Semantic checks that must hold |
|---|---|---|---|
| Ragged EOF | F2, F12, F14 | the reference sends a `decode_error` alert after a bare FIN; Rust sends nothing | the request is processed and the reply withheld in both; F12 commits nothing in either |
| TLS segmentation and unread-data termination | F4, F17, A10 | the reference's reset discards a line or alert that Rust delivers (rustls coalesces both tickets in one record) | no authorization decision, state transition or durable watermark changes; no signed evidence; A10 compared as bounds (reference at most 5 of 20 lines, Rust at least 15 of 20) |
| Malformed-record alerts | 33 cases under 3.5.9 (F25, F31 to F36, F38 to F42, …), 38 under 3.0.13 | the alert, or its absence, on malformed TLS input | refused or closed, no request executed, state unchanged, no receipt |
| Alert descriptions on certificate rejection | A5, A14 | `bad_certificate` (OpenSSL) against `certificate_expired` / `decrypt_error` (rustls) | both reject during the handshake; the client sees silence from each |
| Leaf policy | A7, A8 | `CA:TRUE` leaf: OpenSSL accepts, webpki rejects; `keyEncipherment`-only leaf: OpenSSL rejects, webpki accepts | recorded, not patched (standard verifier ruled); matters only for a certificate chaining to the CA; the rig issues only `CA:FALSE`, `digitalSignature`, `serverAuth,clientAuth` leaves |
| Invalid configs | A13 | Rust refuses to start where the reference starts degraded | fail closed, tested per field |
| Durability | interop hand-overs, sync audit | Rust `synchronous=EXTRA` plus a checked directory-sync barrier; the reference `FULL` | wire and logical state unchanged; the audit requires the directory sync before the receipt |
| Scheduling nondeterminism | concurrency bursts | an outcome class outside the reference's sample of runs | the exact serializability checker admits the history; not both Accepted(x) and Accepted(y) at one (h, seq); every receipt names a committed state |
| Listen backlog 128 against 5 | burst of 32 under py3.12 | some connections of the burst silent on the reference | recorded on both |

Also listed in spec 4.4 and bounded there: the SIGTERM disposition (killed by signal against
`os._exit(0)`), the recursion-limit band (H5), the stderr traceback, the key-exchange group,
session tickets, and foreign rows (Rust fails closed).

## 6. Durability: latency, R_crash and R_power

Commit latency per ADVANCE (`durability-latency.json`, `cargo test --locked --release -p
woven-witness --test durability_latency -- --ignored`, N = 1,000 per configuration), in µs:

| Run | Directory | `full` (reference statements, FULL) | `extra` (EXTRA) | `extra_barrier` (EXTRA, then the barrier) | `store` (Rust `Store::advance`) |
|---|---|---|---|---|---|
| 1 | `/tmp`, ext4 | 1143 / 1977 / 3392 / 7804 | 1346 / 2057 / 3334 / 22944 | 1322 / 2342 / 3565 / 6343 | 1354 / 2289 / 3478 / 5975 |
| 1 | `/dev/shm`, tmpfs | 43 / 66 / 101 / 727 | 41 / 64 / 93 / 996 | 41 / 68 / 92 / 824 | 45 / 70 / 102 / 676 |
| 2 | `/tmp`, ext4 | 1069 / 2095 / 4503 / 7231 | 1227 / 2689 / 4339 / 21968 | 1228 / 2362 / 3521 / 10115 | 1352 / 2510 / 6108 / 48192 |
| 2 | `/dev/shm`, tmpfs | 34 / 57 / 80 / 1026 | 35 / 57 / 81 / 799 | 36 / 56 / 82 / 613 | 27 / 40 / 62 / 537 |

Each cell is p50 / p95 / p99 / max. On tmpfs `fsync` is a no-op, so those rows show the CPU cost
only. The runs were recorded in Task 9, with another TLC run on two of the four CPUs. The store
code measured is that of `a2df434` (the JSON's `commit` field); the barrier's path resolution was
changed afterwards (`69d6539`, the canonical path of the file SQLite opened), and the latency was
not measured again on the Task 12 commit.

These are latencies on a VM's virtio disk, not durability evidence: whether its flush reaches
stable storage is not established here.

- **R_crash** (process crash): ReceiptEmitted(k, x) ⟹ an earlier commit of x visible after a
  SIGKILL. Measured by the crash matrix (C1 to C11, C3.n and C5.n per syscall) on both witnesses.
- **R_power** (power loss): holds only under the storage assumptions of spec 5 (honest `fsync` on
  file and directory, ext4 or xfs with default journaling, SQLite's unix VFS, no ignored
  directory-sync error on SQLite's own descriptor). **A SIGKILL is evidence for a process crash
  only**, not for power loss, a torn sector or a lying flush; R_power is not measured here.
- The reference (`FULL`, DELETE journal) does not sync the directory after the journal unlink, so
  a power loss can roll back a state that already has a receipt (risk register, `.claude/state.json`).
- **Physical power-loss qualification remains a separate deployment gate.**

## 7. Trusted computing base

The witness is memory-safe Rust on top of audited native code and `unsafe` Rust that it trusts.
It trusts:

- first-party Rust (`woven-kernel`, `woven-diff`, `woven-witness`), every crate root
  `#![forbid(unsafe_code)]` (policy test);
- `unsafe` Rust in `ring`, `rustls-pki-types`, `rusqlite`, `libsqlite3-sys` and their support
  crates (`rustls` and `rustls-webpki` contain none);
- C and assembly in `ring` 0.17.14;
- the bundled SQLite C amalgamation 3.54.1 (`libsqlite3-sys` 0.39.1), compiled with
  `SQLITE_ENABLE_LOAD_EXTENSION=1`, extension loading off at run time and never enabled;
- the system C compiler, linker and libc.

The full list is `kernel/README.md`, "Trusted computing base".

## 8. Build, lock and advisories (gate 3)

- `build_info.out`: `woven-witness --build-info` (SQLite version, source id, compile options;
  rustls, ring, rustc) and the `--locked --offline` build from vendored sources;
  `t12_offline_build.out` repeats the offline build on the Task 12 commit.
- `lock_age.out`: every one of the 53 registry crates at least 14 days old; lock sha256
  `6dbad79c…ec07`, the committed lock, unchanged since Task 1 (`git log -- kernel/Cargo.lock`:
  `883ba6a`).
- `advisories.out`: `clean 53 packages, db 3eebb903ba6c43f60c57dc0e15fa61eef06231d1` (RustSec
  advisory-db commit of 2026-11-28), with a positive control that finds 5 advisories in a
  synthetic older lock.

## 9. Logs in this directory

Task 12, commit `fd9d860` unless stated, each log's header naming its commit and clean status:

| Log | What |
|---|---|
| `t12_build.out` | the release and crash-barriers builds, their sha256 and `--build-info` |
| `witness_faults.out`, `t12_faults_selftest.out` | gate 10 (replaces the Task 11 record, which ran on an uncommitted tree) |
| `t12_suite_test_history.*.out`, `t12_suite_test_witness_m2.*.out`, `t12_suite_test_witness_m2_wire.*.out`, `t12_suite_test_witness_m2_crash.*.out`, `t12_suite_test_witness_m2_interop.*.out` | gates 4 to 9, `-v`, under both interpreters |
| `t12_frozen.py313.out`, `t12_frozen.py312.out`, `t12_gates_git.out` | gates 1 and 2, commit `12038cf` |
| `t12_cargo_test.out`, `t12_cargo_test.private-target.out`, `t12_clippy.out`, `t12_offline_build.out` | gates 3 and 11 (see the note under the gate table) |
| `t12_m1_parity.py313.out`, `t12_m1_parity.py312.out`, `t12_m1_mutants.out`, `t12_m1_mutants_selftest.out`, `t12_m1_extended.out` | gate 11 |
| `t12_refinement_s_a.out`, `t12_availability_ctmc.out`, `../s1-induction/controls.out` | gate 13 |
| `build_info.out`, `lock_age.out`, `advisories.out` | gate 3, Task 1 (the lock is unchanged since) |
| `durability-latency.json` | spec 5 latency, Task 9 |
| `t10-interop-concurrency.json` | Task 10's recording of the interop and burst classes |

How the runs were made: a `git worktree` of the commit, the release and crash-barriers builds in
it, then one command after another from a fresh temp directory each, with
`WOVEN_WITNESS_BIN=<repo>/kernel/target/release/woven-witness` and
`WOVEN_WITNESS_BARRIER_BIN=<repo>/kernel/target/barriers/release/woven-witness`, and
`python3 -I -W error::ResourceWarning` (never `-O`); each command line is the log's first line.

## 10. Not established

- Equivalence in general: the results are agreement on the cases exercised, the two OpenSSL
  builds, Linux and the recorded configurations, not over every network environment or client.
- R_power and any physical power-loss behaviour.
- The anchored witness, signature-verification policy (M3), hardware anchoring and protection
  against malicious storage rollback (M5), O5.1 (on hold).
- Constant-time behaviour of the Rust signer.
- CI: `witness.yml` has not been observed on a hosted runner.

# Milestone 2 evidence: the Rust witness against the pinned Python witness

The owner's objective for M2: show that Rust can replace a real Python witness without changing
its externally observable protocol behaviour, authorization boundaries or durable state. Design
(the binding spec): `docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md` ("spec"
below). Maths: `docs/research/woven-maths-current.md` §5.13. Claims: `docs/research/claims.jsonl`
c097 to c109 (source `repo:witness-m2-2026-11-29`); M2.1 (section 13): c110 to c116 (source
`repo:witness-m2-1-2026-11-29`); M2.1-08 to M2.1-10 (section 13.1): c117 to c119 (source
`repo:witness-m2-1-verification-2026-11-30`); the S1 written proof (recorded as existing, not as a project claim of unbounded cross-round safety) and L1 D4: c120 and c121.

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
- **The runs here were as root (uid 0), by indirect evidence: the logs do not record the uid.**
  S2 starts the witness under `setpriv --inh-caps=-all --bounding-set=-all`, which needs
  CAP_SETPCAP and, as a non-root user, fails with `setpriv: apply bounding set: Operation not
  permitted` (exit 127). `test_s2` passes in every `t12_suite_test_witness_m2_crash.*.out`, and
  the S2 outcomes in `verification/witness_m2/reference_outcomes.json` were recorded through the
  same wrapper, so those runs had the capability. Only `t12_crash_account_keys.out` records "as
  root" in its header. The suites assume root for S2. So `.github/workflows/witness.yml` runs the Python suites and the
  planted-fault runner as root (`sudo --preserve-env=…` with the variables they read, and PATH
  passed through `env`), and keeps `cargo test` as the runner user (as root, three store tests
  re-run their test binary as uid 65534, which would then have to traverse the checkout; as
  non-root they take their non-root branches, which have not run locally).
- strace 6.8, where `strace -p` attaches here: every strace case ran here. In CI a probe lowers
  yama's `ptrace_scope` and checks an attach as root. Since the final review (I1, commit
  `a86ba31`), a refused attach **fails** both jobs unless the repository variable
  `WITNESS_ALLOW_PTRACE_SKIP` is `'true'`. Only then are the strace cases and the planted faults
  skipped, each skip printed as a `::warning::` line, with this directory's local runs as their
  evidence. The witness-m2 job also runs the crash-barriers `cargo test` (as the runner user,
  after checking that uid 65534 can reach `target/barriers`) and clippy `-D warnings` on that
  build. The workflow has not yet been observed on a hosted runner.

## 2. Gates

The gates are the contract's `done_when` (spec 9 lists 1 to 12; gate 13 is the contract's). Each
result line is quoted from the committed log in the third column. "Both" means the two
interpreters, CPython 3.13.18 (OpenSSL 3.5.9) and 3.12.3 (OpenSSL 3.0.13), in the `.py313.out`
and `.py312.out` logs.

| Gate | What | Test or file (log) | Result line |
|---|---|---|---|
| 1 | the remediation before M2 code, in separate commits under its own contract | `git log --oneline --reverse 5564b2f~1..883ba6a` (`t12_gates_git.out`) | `22aae53 Credential scan … (assessment finding 4)`, `91bba52 Package scripts … (assessment findings 1 and 3)`, `6f27c2c Maths and state: … (assessment finding 2)`, `be2c417 Secret scan: … (contract-review notes)`, then `883ba6a M2 T1: woven-witness skeleton, …`, M2's first code commit; the commits between are design and plan documents |
| 2 | M1 at `a616149` and the runner sha256 unchanged, checked by test | `verification/test_witness_m2_frozen.py` (`t12_frozen.py313.out`, `t12_frozen.py312.out`, commit `12038cf`); `t12_gates_git.out` | py313 `Ran 5 tests in 0.005s` / `OK`; py312 `Ran 5 tests in 0.006s` / `OK`; `7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d  verification/run_p5_multiheight_testnet.py`; `git diff --stat a616149 HEAD -- verification/test_kernel_parity.py verification/kernel_parity kernel/mutants/run_mutants.py kernel/mutants/test_run_mutants.py kernel/woven-diff verification/run_p5_multiheight_testnet.py` prints nothing |
| 3 | `--locked --offline` build, lock age, advisory review, policy test (spec 6) | `kernel/check_offline_build.sh` (`t12_offline_build.out`); `lock_age.out`; `advisories.out`; `woven-witness/tests/policy.rs` in `t12_cargo_test.out`; clippy (`t12_clippy.out`) | `vendored 53 crates`, `== built 76e263da…478f  woven-witness`, `# exit status 0`; `checked 53 registry packages at 2026-11-29T01:02:04…` (exit 0, lock `6dbad79c…ec07`, unchanged since `883ba6a`); `clean 53 packages, db 3eebb903ba6c43f60c57dc0e15fa61eef06231d1`; policy `test result: ok. 6 passed; 0 failed`; clippy `# exit status 0` |
| 4 | T-ACC and T-RIG | `verification/test_witness_m2.py` `TestAcceptance.test_acc_python_client_rust_witness`, `TestRig.test_rig_c1_all_rust` (`t12_suite_test_witness_m2.*.out`) | `test_acc_python_client_rust_witness (…) ... ok`; `T-RIG (interposed run, all witnesses Rust): {"C1_CLEAN_AND_EPOCH_ROTATION": {"conflicting_commits": 0, … "heights_finalized": 4, … "pass": true}, "C2_FAIL_CLOSED_UNPINNED_EPOCH": {… "pass": true}, "C3_BYZANTINE_EQUIVOCATION_1W1E": {"conflicting_commits": 0, … "pass": true}, "C4_SIGKILL_CATCHUP_REJOIN": {… "pass": true}, …}`; `Ran 10 tests` / `OK` (both) |
| 5 | T-PAR | `TestParity.test_par_m1_vectors`, `test_par_mutations`, `test_par_captured`, `test_par_max_lock_val` (same logs) | each `... ok` (both). The tests assert no byte difference over 69 M1 hand-written steps, 2,000 seeded mutations (seed 20261129), the 1,660 captured C1 to C4 steps and the 4,096-byte `lock_val`. T-PAR leaves out 7 of the 73 hand-written vectors, and the test asserts exactly which (`verification/test_witness_m2.py`, `test_par_m1_vectors`): the depth band (`hw-depth-1001`, `hw-recursion-12000`; decision D2 and the recursion-limit row of spec 4.4) and five framing vectors that are not one request over mTLS (`hw-read-at-cap`, `hw-read-cap`, `hw-read-chunk-boundary`, `hw-sil-empty`, `hw-sil-truncated`; their framing is the wire suite's F-series, gate 6). They are not counted anywhere as exact |
| 6 | F1 to F13 and A1 to A13 (run: F1 to F74, A1 to A14) | `verification/test_witness_m2_wire.py` (`t12_suite_test_witness_m2_wire.*.out`) | 3.5.9: `N_total=88 N_exact=44 N_accepted=44 N_unexpected=0`; 3.0.13: `N_total=88 N_exact=39 N_accepted=49 N_unexpected=0`; `Ran 144 tests` / `OK` (both) |
| 7 | C1 to C11 (C3.n and C5.n per syscall), S1 to S6 and the sync audit | `verification/test_witness_m2_crash.py` (`t12_suite_test_witness_m2_crash.*.out`) | `test_c1` to `test_c11`, `test_c3_n`, `test_c5_n`, `test_s1` to `test_s7`, `test_sync_audit`, `test_kill_with_open_connections`: each `ok`; `T9 parity: N_total=75 N_exact=75 N_accepted=0 N_unexpected=0`; `Ran 80 tests` / `OK` (both) |
| 8 | the spec 8.5 sequences | `verification/test_witness_m2_interop.py` `TestInterop`, `TestInterruptedThenOther` (`t12_suite_test_witness_m2_interop.*.out`) | `test_pp`, `test_rr`, `test_pr`, `test_rp`, `test_alternating_five`, `test_interrupted_then_other`, `test_replay_after_cross_restart`, `test_key_isolation`, `test_durability_policy_does_not_travel`: each `ok`; `T10 interop: N_total=55 N_exact=53 N_accepted=2 N_unexpected=0` (both) |
| 9 | spec 8.6 | `TestConcurrency`, `TestInterleaving`, `TestBurstControls`, `TestCI0` (same logs); `verification/witness_m2/test_history.py` (`t12_suite_test_history.*.out`) | the six `T10 concurrency … N_unexpected=0` lines (section 3); `test_interleaving_paused_at_B2 ... ok`; `Ran 29 tests` / `OK` (both); the checker's own tests `Ran 18 tests` / `OK` (both) |
| 10 | spec 8.7: 9 of 9 at their intended violation, on a committed tree | `kernel/mutants/run_witness_faults.py` (`witness_faults.out`; self-tests `t12_faults_selftest.out`) | `# commit fd9d860909e0170cfaecdf6ebb745de41657f355`, `# git status --porcelain: clean`, each fault `=> CAUGHT (caught)`, `9 of 9 caught`; self-tests `Ran 27 tests` / `OK` |
| 11 | spec 8.8: the M1 suite, unchanged | `cargo test --locked` (`t12_cargo_test.out`); `verification/test_kernel_parity.py` (`t12_m1_parity.py313.out`, `t12_m1_parity.py312.out`); `kernel/mutants/run_mutants.py` (`t12_m1_mutants.out`); the extended run (`t12_m1_extended.out`) | 19 `test result: ok.` lines, 134 tests passed, 0 failed; `Ran 80 tests` / `OK` (both), with `compared=72 … disagreements=0`, `compared=1368 … disagreements=0` and `compared=22120 … disagreements=0 signatures_checked=12966 libcrypto_checked=12966`; `7 of 7 mutants caught at their intended comparison`; `seed=1990529179`, `vectors=74000 compared=205174 out_of_scope=77688 excluded=0 bad_exclusions=0 disagreements=0`, `signatures_checked=120280 libcrypto_checked=120280`; the six record lines of `docs/research/probes/kernel-m1/extended.out` are equal and in order; the log adds a `seed=` line and 37 batch progress lines (stderr interleaved), and its header and footer |
| 12 | evidence package, maths §5.13, claims | this directory; `docs/research/woven-maths-current.md` §5.13; `docs/research/claims.jsonl` c097 to c109 | `npm run claims` validates the ledger (part of `npm run check`) |
| 13 | the parallel research packages | R1: `docs/research/refinement/` and `verification/refinement/test_s_a.py` (`t12_refinement_s_a.out`); A1/O13: `verification/test_availability_ctmc.py` (`t12_availability_ctmc.out`); S1/O3: `docs/research/probes/s1-induction/README.md` and `controls.out`; L1/O2: `docs/research/probes/l1-liveness/README.md` | R1b: `steps=32354 agree=23560 agree_python_only(PING/QUERY, Rust M1 not projected)=8792 …`, every `disagree=0`, `Ran 14 tests` / `OK`; A1: `Ran 22 tests` / `OK`; S1: `15 of 15 controls as expected` (Task 12's record on `fd9d860`; since M2.1 Task 6, `controls.out` holds the record on `88be3d2`, `25 of 25 controls as expected`, section 13.1); L1: `Model-checked: violated (counterexample)` for `Live` under the current rules (`trace_r2_cur_live_eager`), the candidate fix `bounded / no result` (an owner proposal). R1's Rust obligations are pinned to `2f4f9db`, before the T9 durability change: R1.6a's Proved covers the pure transition, and on the merged store its identical-bytes half holds only when the store is certain or the barrier succeeds (R1 §3.6, claim c109) |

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
| Wire, F and A series (6) | 88 = 44 + 44 + 0 | 88 = 39 + 49 + 0 | `t12_suite_test_witness_m2_wire.py313.out`, `.py312.out` |
| Crash cuts and storage faults (7) | 75 = 75 + 0 + 0 | 75 = 75 + 0 + 0 | `t12_suite_test_witness_m2_crash.py313.out`, `.py312.out` |
| Interop hand-overs and interrupted transactions (8) | 55 = 53 + 2 + 0 | 55 = 53 + 2 + 0 | `t12_suite_test_witness_m2_interop.py313.out`, `.py312.out` |
| Concurrency: identical bursts (9) | 140 = 140 + 0 + 0 | 140 = 140 + 0 + 0 | same |
| Concurrency: conflicting at one (h, seq) (9) | 140 = 140 + 0 + 0 | 140 = 140 + 0 + 0 | same |
| Concurrency: competing at increasing seq (9) | 140 = 113 + 27 + 0 | 140 = 108 + 32 + 0 | same |
| Concurrency: QUERYs during writes (9) | 140 = 97 + 43 + 0 | 140 = 102 + 38 + 0 | same |
| Concurrency: separate identities (9) | 140 = 140 + 0 + 0 | 140 = 140 + 0 + 0 | same |
| Concurrency: burst of 32 (9) | 1 = 1 + 0 + 0 | 1 = 1 + 0 + 0 | same |
| T-ACC, T-PAR (4, 5) | every compared reply byte-equal (the tests assert no difference; no accepted category) | same | `t12_suite_test_witness_m2.py313.out`, `.py312.out` |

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
  environments 68 compared, 68 exact, 0 accepted, 0 unexpected. **Why 68 here and 75 in the crash
  suite (section 3):** the 68 is the recorder's accounting stored with the reference outcomes in
  Task 9 (`16b1adf`), when Rust still ran at `FULL`: by subtraction, 55 C cuts (today's 61
  without the 6 below) and 13 S cases. The suite counts 75 = 68 + 6 + 1:
  - 6 Rust C5.n cuts that exist only since the durability ruling: SQLite's directory
    `openat`/`fsync`/`close` after the journal unlink at `EXTRA` (`#2`), and the barrier's three
    calls; each is compared against the reference's outcome for its class (C5.n post-unlink);
  - 1 `kill_with_open_connections`, which the suite classifies and the recorder does not.

  The recorded accounting was not re-recorded (re-recording needs a commit that says why); the
  reference outcomes it stores are unchanged. The 75 keys, listed from the suite's own account
  (`t12_crash_account_keys.out`, on `5b5c9bb`'s kernel/ and verification/): C 61 (C3.n 14, C5.n
  27), S 13, kill 1, with the nine directory calls of Rust's C5.n named.
- **Interop and concurrency (T10).** `t10-interop-concurrency.json`: each accepted burst class
  with one example history and the checker's serial order. It was committed in `1ed65e0`
  (Task 10). It has no commit field, and the tree it was recorded on is not named in it, so it
  is Task 10's record only. The gate 8 and 9 evidence is the Task 12 logs
  `t12_suite_test_witness_m2_interop.*.out` on `fd9d860`.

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
| 1 | ext4 (`/dev/vda`, the root filesystem) | 1195 / 2100 / 2721 / 12587 | 1284 / 2455 / 3520 / 6250 | 1294 / 2440 / 3283 / 12195 | 1315 / 2269 / 3483 / 26351 |
| 1 | `/dev/shm`, tmpfs | 31 / 47 / 71 / 637 | 27 / 46 / 72 / 578 | 29 / 47 / 95 / 757 | 36 / 61 / 102 / 750 |
| 2 | ext4 (`/dev/vda`, the root filesystem) | 1059 / 1973 / 3442 / 6200 | 1260 / 2392 / 3970 / 9445 | 1362 / 2387 / 3982 / 13082 | 1450 / 2657 / 3755 / 16904 |
| 2 | `/dev/shm`, tmpfs | 24 / 35 / 60 / 557 | 26 / 39 / 70 / 821 | 26 / 39 / 62 / 795 | 28 / 40 / 57 / 1121 |

Each cell is p50 / p95 / p99 / max. On tmpfs `fsync` is a no-op, so those rows show the CPU cost
only. **Provenance:** measured in Task 12 on commit `5b5c9bb` in a clean `git worktree` of it
(the JSON's `commit` field), two runs one after the other with nothing else running. This
replaces the Task 9 recording, which named an uncommitted tree (`974913c` plus
`tests/durability_latency.rs`) and measured the store code of `a2df434`, from before the barrier
used the canonical path (`69d6539`).

These are latencies on a VM's virtio disk, not durability evidence: whether its flush reaches
stable storage is not established here.

- **R_crash** (process crash): ReceiptEmitted(k, x) ⟹ an earlier commit of x visible after a
  SIGKILL. Measured by the crash matrix (C1 to C11, C3.n and C5.n per syscall) on both witnesses.
- **R_power** (power loss): holds only under the storage assumptions of spec 5 (honest `fsync` on
  file and directory, ext4 or xfs with default journaling, SQLite's unix VFS, no ignored
  directory-sync error on SQLite's own descriptor, and a sticky directory-sync failure, below).
  **A SIGKILL is evidence for a process crash only**, not for power loss, a torn sector or a
  lying flush; R_power is not measured here.
- **The sticky-failure assumption (final review I2).** After an observed directory-sync failure
  (the barrier's own, or SQLite's post-unlink sync reported through `COMMIT`), `store.rs` clears
  the durability-uncertain flag once a sync on a freshly opened descriptor succeeds, and the
  next replay or QUERY signs. On Linux a descriptor opened after a writeback error does not see
  that error (errseq), so this proves durability only if the filesystem keeps failing after a
  writeback error until it is repaired, as ext4 (journal abort) and xfs (shutdown) do in
  practice. R_power assumes it. **S7 does not evidence it:** strace's `inject=…:error=EIO` fails
  the system call without any writeback failure in the kernel. **OWNER DECISION, not
  implemented:** the stronger option, "after any observed sync failure, refuse every receipt
  until an operator restarts", would turn S7's `.once` expectations for the replay and QUERY
  after the retry from a receipt into `storage_error` and silence.
- The reference (`FULL`, DELETE journal) does not sync the directory after the journal unlink, so
  a power loss can roll back a state that already has a receipt (risk register, `.claude/state.json`).
- **Physical power-loss qualification remains a separate deployment gate.**

## 7. Trusted computing base

First-party code is safe Rust (`#![forbid(unsafe_code)]` in every crate root). The witness as a
whole is not memory-safe by construction: it also runs `unsafe` Rust in its dependencies and
native C and assembly, which it trusts and which this repository has not audited. It trusts:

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

**Provenance of the three Task 1 records.** `build_info.out`, `lock_age.out` and `advisories.out`
were written in Task 1 and committed in `883ba6a`. Their headers give the date and the lock's
sha256 (`6dbad79ca437ec5aea0c78e8d46a8ef2f118499c5be16b2653e1eae776b4ec07`) but no commit. They
are not rewritten. They apply to the Task 12 tree because the lock has not changed since:
`t12_gates_git.out` (commit `12038cf`) shows `git log -- kernel/Cargo.lock` ending at `883ba6a`
and the same sha256 for `kernel/Cargo.lock`. The build facts are confirmed on the Task 12 commit
by `t12_build.out` and `t12_offline_build.out`, which print the same `--build-info` lines.

- `build_info.out`: `woven-witness --build-info` (SQLite version, source id, compile options;
  rustls, ring, rustc) and the `--locked --offline` build from vendored sources;
  `t12_offline_build.out` repeats the offline build on the Task 12 commit.
- `lock_age.out`: every one of the 53 registry crates at least 14 days old; lock sha256
  `6dbad79c…ec07`, the committed lock.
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
| `t12_cargo_test.out`, `t12_cargo_test.private-target.out`, `t12_clippy.out`, `t12_offline_build.out` | gates 3 and 11 (see the note under the gate table; the first line of `t12_cargo_test.out` calls the first attempt `cargo_test.private-target.out`, its name before the `t12_` prefix was added: it is `t12_cargo_test.private-target.out`) |
| `t12_crash_account_keys.out` | the 75 keys of the crash suite's accounting (section 4), commit `5b5c9bb` |
| `t12_r1b_after_the_fact_control.out` | the R1b after-the-fact mutation control (section 11), commit `5b5c9bb` |
| `t12_m1_parity.py313.out`, `t12_m1_parity.py312.out`, `t12_m1_mutants.out`, `t12_m1_mutants_selftest.out`, `t12_m1_extended.out` | gate 11 |
| `t12_refinement_s_a.out`, `t12_availability_ctmc.out`, `../s1-induction/controls.out` | gate 13 |
| `build_info.out`, `lock_age.out`, `advisories.out` | gate 3, Task 1 (the lock is unchanged since) |
| `durability-latency.json` | spec 5 latency, measured again in Task 12 on `5b5c9bb` (its `commit` field) |
| `final_build.out`, `final_cargo_test.out`, `final_cargo_test_barriers.out`, `final_clippy.out`, `final_clippy_barriers.out`, `final_suite_test_witness_m2*.py313.out`, `final_suite_test_witness_m2*.py312.out`, `final_witness_faults.out` | the final review fix wave, commit `a86ba31` (section 12) |
| `t10-interop-concurrency.json` | Task 10's recording of the interop and burst classes, committed in `1ed65e0`, no commit field (section 4) |
| `m21_*.out` (29 logs) | M2.1 Task 6, the complete M1 and M2 rerun on commit `88be3d2` (section 13.1), each header naming that commit and a clean status; `m21_ci_status.out` is the CI observation of M2.1-09, not a run |
| `m21f_*.out` (18 logs) | M2.1 final-review fix wave (section 13.1): the reruns on commit `703d771`, each header naming that commit and a clean status; the RED and investigation records `m21f_m1_red_green.out`, `m21f_faults_selftest_red.out` and `m21f_m5_eintr.out`; `m21f_witness_faults.0237b2d.out` and `m21f_m5_stress.0237b2d.out` on `0237b2d` |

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
- Restart authorization after an observed fault (M2.1, spec 12.3): DG-Q is a deployment gate, and
  the local marker is not proof of recovery (section 13).

## 11. Test-first record

The contract requires tests first in every task, with RED recorded in the commit message. Four
commits since the base do not record RED in their messages. History is not rewritten. **The
constraint 'RED recorded in the commit message' is not met for these four commits; this is a
recorded deviation for the owner.**

**Owner ruling (2026-11-29, spec 12.8): a one-time historical exception.** For each of the four
commits the record states two facts:
- failing-first documentation at the time: **Missing**;
- regression verification afterwards: **Complete**, with its log.

Where practical, the commit's test was run against its parent revision in a temporary worktree
(`m2_1_parent_reproductions.out`, made on 2026-11-30 as root under CPython 3.13.18). Those runs
were made after the fact. **None of them is contemporaneous test-first evidence**, and none is
presented as such. The exception does not change the rule for future work. The disclosed
read-only `gh api` call is a separate one-time exception, and the restriction stands.

| Commit | Task | What it is | Failing-first at the time | Regression verification afterwards | Parent-revision reproduction (2026-11-30, after the fact) |
|---|---|---|---|---|---|
| `7f660bd` | Task 8 (ruling R15) | A10 delivery count compared as bounds, with new controls | **Missing** | **Complete:** `t12_suite_test_witness_m2_wire.py313.out` and `.py312.out` (commit `fd9d860`): `test_a10_delivery_bounds ... ok`, `test_a10_clauses ... ok`, `Ran 144 tests` / `OK` (both) | Run. The parent `69d6539` with `7f660bd`'s test file and the parent's `record_reference.py`: `TestClauseControls` gives `FAILED (failures=1)`. `test_a10_delivery_bounds` fails with `'unexpected' != 'accepted' : (1, 20)`. The same selector on `7f660bd`: `OK`. The changed `test_a10_clauses` assertion (3 → 6) passes on both: the parent rejects any non-zero reference count, so it cannot fail there |
| `0bdcd88` | Task 9 (durability) | commit latency measurement (an ignored test) and the risk register entry | **Missing** | **Complete:** the measurement was repeated in Task 12 on `5b5c9bb` (`durability-latency.json`, its `commit` field), and `t12_cargo_test.out` (`fd9d860`) builds the test (`1 ignored`) | Run, and it **does not fail on the parent**. The parent `974913c` with the new `tests/durability_latency.rs`: `cargo test --locked --offline --release ... --test durability_latency -- --ignored` gives `1 passed`. The commit adds a measurement and changes no non-test code, so no failing state exists to reproduce |
| `2e32508` | Task 9 | the barrier build moved under `kernel/target/barriers` | **Missing** | **Complete:** `t12_suite_test_witness_m2_crash.py313.out` and `.py312.out` (`fd9d860`) run with `WOVEN_WITNESS_BARRIER_BIN=kernel/target/barriers/release/woven-witness`: `Ran 80 tests` / `OK` (both) | Not practical as a failing test, and stated as such. The commit changes only a path in a docstring and in `cuts.barrier_binary`'s error text. The parent with the commit's two files is the commit's tree (empty `git diff --stat`). The only observable difference, recorded on both, is the `RuntimeError` text naming `kernel/target-barriers/…` (parent) or `kernel/target/barriers/…` (commit) |
| `5d8632d` | research R1b | the executable `S_A` oracle (`verification/refinement/s_a.py`) and `test_s_a.py` | **Missing** (its message has no body) | **Complete:** `t12_refinement_s_a.out` (`fd9d860`): every `disagree=0`, `Ran 14 tests`, `OK`; and the after-the-fact control below | Not possible. The oracle and its tests were created together in this commit, so the parent `0b6ea6a` has neither (`git cat-file -e` fails for both, recorded). The after-the-fact mutation control below is cited. It is **not** test-first evidence |

For context, as recorded before the ruling: Task 8's own commits recorded RED for other code.
These are `2bc9bc8`, `2def36c`, `eb4f4c1` and `1996d86`, all before `7f660bd`. Task 9's
durability commits recorded RED for the task, not for `0bdcd88`'s or `2e32508`'s change. These
are `644d9c3`, `974913c`, `a2df434` and `16b1adf`. That RED belongs to the tasks, not to these
four commits.

**R1b: an after-the-fact mutation control, not TDD RED.** To show that `test_s_a.py` can fail
on a wrong `S_A`, one break was planted in a temp copy of `verification/` (a `git archive` of
commit `5b5c9bb`): the equal-seq conflict rule was dropped from `s_a.py` (branch `N2` stores the
request and answers with a receipt, instead of refusing it with
`conflicting_equal_sequence_advance`). The repository's `s_a.py` is unchanged. On that copy
(`t12_r1b_after_the_fact_control.out`):

- `handwritten vectors=73 steps=76 agree=67 agree_python_only=2 out_of_domain=2 disagree=5`;
- `mutated     vectors=8000 steps=30618 agree=21878 agree_python_only=8486 out_of_domain=0 disagree=254`;
- `FAIL: test_both_implementations_refine_s_a_on_all_vectors`, `Ran 14 tests`,
  `FAILED (failures=1)`, exit status 1.

The same file on the unmodified tree passes (`t12_refinement_s_a.out`: every `disagree=0`,
`Ran 14 tests`, `OK`). This shows that the test is sensitive to this break. It does not show
that the test was written before `s_a.py`.

## 12. Final review fix wave (commit `a86ba31`)

The final whole-branch review (`be2c417..a77e088`) found two Important and six Minor items. This
wave changed the code twice:
- m2: the durability-uncertain flag is set before `COMMIT` is issued and cleared only after
  `COMMIT` and the barrier both succeed (`d6e9e6a`);
- m1: QUERY is refused (silence) whenever a transaction is open on the connection or a
  `ROLLBACK` has failed before (`b59dc0e`).

It also made one documentation change (m4, `ee32e9c`) and the CI changes (I1 and m3,
`a86ba31`). The I2 and m6 documentation followed in a later commit, which changes no `kernel/`,
`verification/` or workflow file.

Every run below was made on `a86ba31` (`a86ba3143a6aa3240cda8bc92afa2ef5229a6c7f`), in a fresh
`git worktree` with a clean status, one run after another. The worktree sat under `/var/tmp`,
which uid 65534 can traverse, so as root the three store tests took their uid-65534 child
branch. Each log's header names the commit, the status and the uid (0).

| What | Log | Result line |
|---|---|---|
| release and crash-barriers builds | `final_build.out` | `e8d357c9…93d1  target/release/woven-witness`, `196d35d7…3eb8  target/barriers/release/woven-witness`; `sqlite_version=3.54.1`, `rustls=0.23.46`, `ring=0.17.14`, `rustc 1.97.0`; `# exit status 0` |
| `cargo test --locked -p woven-witness` | `final_cargo_test.out` | 9 `test result: ok.` lines, 76 passed, 0 failed (the lib unit tests are 22: 19 before this wave, plus m2's `commit_and_barrier_leave_the_store_certain` and m1's `query_refuses_inside_an_open_transaction` and `a_failed_rollback_poisons_query`) |
| `cargo test --locked -p woven-witness --features crash-barriers --target-dir target/barriers` | `final_cargo_test_barriers.out` | 9 `test result: ok.` lines, 83 passed, 0 failed (lib 24: the 22 above plus m2's feature-gated `unwind_before_commit_leaves_the_store_uncertain` and its child), including `barriers_order_commit_before_receipt`, `barrier_b2_blocks_until_go`, `panic_inside_the_transaction_rolls_back`, `unwind_before_commit_leaves_the_store_uncertain` (m2), `durability_barrier_fails_closed` and `durability_barrier_follows_sqlite_path` (uid-65534 child) |
| `cargo clippy --locked --all-targets -- -D warnings` | `final_clippy.out` | `# exit status 0` |
| `cargo clippy --locked -p woven-witness --features crash-barriers --all-targets --target-dir target/barriers -- -D warnings` (m3) | `final_clippy_barriers.out` | `# exit status 0`; it was already clean at `a77e088`, so no code changed for m3 |
| T-ACC, T-RIG, T-PAR (`test_witness_m2.py`) | `final_suite_test_witness_m2.py313.out`, `.py312.out` | `test_acc_python_client_rust_witness … ok`; `Ran 10 tests` / `OK` (both) |
| wire (`test_witness_m2_wire.py`) | `final_suite_test_witness_m2_wire.py313.out`, `.py312.out` | 3.5.9: `N_total=88 N_exact=44 N_accepted=44 N_unexpected=0`; 3.0.13: `N_total=88 N_exact=39 N_accepted=49 N_unexpected=0`; `Ran 144 tests` / `OK` (both) |
| crash (`test_witness_m2_crash.py`) | `final_suite_test_witness_m2_crash.py313.out`, `.py312.out` | `T9 parity: N_total=75 N_exact=75 N_accepted=0 N_unexpected=0`; `Ran 80 tests` / `OK` (both) |
| interop and concurrency (`test_witness_m2_interop.py`) | `final_suite_test_witness_m2_interop.py313.out`, `.py312.out` | `T10 interop: N_total=55 N_exact=53 N_accepted=2 N_unexpected=0` (both); competing 102 + 38 (3.5.9) and 111 + 29 (3.0.13); queries 100 + 40 and 103 + 37; identical, conflicting and separate 140 + 0; burst-32 1 + 0; every `N_unexpected=0`; `Ran 29 tests` / `OK` (both) |
| planted faults (`run_witness_faults.py`) | `final_witness_faults.out` | each fault `=> CAUGHT (caught)`, `9 of 9 caught`, `runtime: 1440s`, `# exit status 0` |

Compared with section 3, the only numbers that change are the accepted counts of the two
nondeterministic concurrency classes (competing, queries), which vary from run to run as
section 3 says. Every `N_unexpected` is 0. No reference recording was changed or re-recorded.
The `cargo test` counts are for `-p woven-witness` only. Section 2's 134 is the whole workspace,
which this wave did not re-run (M1 is unchanged; nothing under `kernel/woven-kernel` changed).

m1 changes behaviour only in a state that no measured fault reaches (a transaction left open
by H14's failed `ROLLBACK`). There, QUERY is silence where the reference would read and sign a
row that may never commit. H16 already allows silence on a store error, so no new reply exists
on the wire. m1 holds its poison flag beside the mutex-guarded value, not in it, so the
`lost_serialization` planted fault (which builds a `Guarded` and calls `fail(&tx)`) still
builds unchanged.

## 13. M2.1: acceptance and durability closure (owner ruling 2026-11-29; spec 12)

The owner conditionally accepted M2 and authorized M2.1, a bounded pre-merge tranche (spec 12,
binding; contract `.claude/contract.json`, base `f1a3329`). PR #2 stays on HOLD until M2.1 passes
its final acceptance review, and the merge is the owner's decision. Production stays **NO-GO**
and O5.1 stays on **HOLD**. The L1 candidate is research only and is not adopted (D4).

**Status of this section.** It records M2.1-01 to M2.1-07 from the logs written by each task.
Those logs name the commit they ran on, but not one common commit. The complete M1 and M2 rerun
on one committed tree is M2.1-08, the CI status is M2.1-09, and the final review is M2.1-10. All
three are Task 6 and are recorded in section 13.1, which also re-quotes M2.1-01 to M2.1-07 from
the one-commit rerun (`88be3d2`). Labels are the repository's: suite results are
**Measured**, statements about the code are **Argued**, and statements proved in a model say
so with the model's name (R1c's `S_Q`).

**Provenance of the M2.1 logs.**
- Each `m2_1_*` log starts with its command, commit, `git status`, UTC start time, CPU count,
  kernel and uid (0), and ends with the exit status.
- Several headers say `DIRTY`. They list only tracked L1 research files that another agent was
  editing outside `kernel/` and `verification/` (`docs/research/liveness/l1-spec.md`,
  `docs/research/probes/l1-liveness/README.md`). `m2_1_witness_faults.out` also lists itself,
  because that tracked log was being rewritten by the run.
- `m2_1_t4_m1_mutants.out` names commit `1ac883f`, an L1 research commit made during the run.
  `git diff --stat aca351e 1ac883f -- kernel verification` is empty, so M1's inputs are
  `aca351e`'s.

| Gate | What | Commits (RED in the message) | Evidence (log) | Result |
|---|---|---|---|---|
| M2.1-01 | D1: a malformed or duplicate pin, or a bad key ID, exits 1 before bind with `invalid pin_to_key entry <n>: <reason>` | `7bc4a86` (RED: 3 config tests and 1 CLI test), `06dd348` (RED: 3 config tests) | `config.rs` unit tests (`refuses_malformed_pin`, `refuses_duplicate_pin`, `duplicate_is_reported_before_the_value_is_judged`, `unfinished_scan_fails_closed`, `scan_that_disagrees_with_pyjson_fails_closed`, `accepts_many_pins_one_key`, `accepts_empty_pin_map`, `refuses_bad_pin_values`) and `tests/server.rs` `witness_refuses_malformed_pin_before_bind`, covered by the per-binary totals in `m2_1_t4fix_cargo.out` (`aca351e`; the log lists totals, not test names) | 18 `test result: ok.` lines over both builds, 0 failed; clippy `-D warnings` clean for both builds; `Cargo.lock unchanged since 122b5fb` |
| M2.1-02 | storage health: quarantined for the life of the process after any §12.3 trigger; marker; exit 3 at start | `337ac95` (RED: 52 lib-test and 12 store-test compile errors), `0e7d408` (RED: 3 lib tests), `911e485` (the I4 fix: RED, 2 reads in 10.1 s) | the store unit tests (`barrier_failure_quarantines_for_life`, `commit_error_quarantines`, `failed_rollback_quarantines_advance_and_query`, `marker_written_on_quarantine`, `marker_write_failure_keeps_quarantine`, `open_with_marker_refuses`, `empty_marker_refuses_start`, `startup_barrier_failure_refuses`, `readback_failure_quarantines`, `dropped_tx_with_failed_rollback_quarantines`, `quarantined_query_touches_no_database`, `permit_holds_mutex_while_signing`, and others) covered by the per-binary totals in `m2_1_t4fix_cargo.out` (the log lists no test names); `tests/server.rs` `quarantine_marker_exits_3_before_bind` and `quarantine_marker_exits_3_with_stderr_unwritable` | as above |
| M2.1-03 | Q1 to Q8: no signed evidence while quarantined, on the fresh, replay and QUERY paths | `911e485` (RED on `f1a3329`: Q1 to Q5, Q7 and Q8 fail, Q6 errors), `aca351e` (Q6a to Q6d; RED: Q6a to Q6d error) | `m2_1_t4fix_suite_test_witness_m2_crash.out` (`aca351e`); `m2_1_rust_recording_changes.out` (every changed Rust key, old → new) | `test_q1_first_failure` to `test_q8_restart_after_fault`, with `test_q6a` to `test_q6d`, each `ok`; `T9 parity: N_total=75 N_exact=68 N_accepted=7 N_unexpected=0`; `Ran 95 tests` / `OK`. The reference keys are byte-identical to `f1a3329` (`TestRecorded.test_reference_keys_unchanged_since_f1a3329`). Q9 is M2.1-05 |
| M2.1-04 | the storage-health state machine, restart authorization and DG-Q are specified, with no claim that a local marker solves restart authorization | this section's commit | spec 12.3 (states and reasons, the order at open, triggers and non-triggers, effects, the marker, DG-Q), the spec 4.4 row "Durability quarantine", and spec 5 superseded in place | documents. DG-Q is a deployment gate; RA is **Open** (R1c 4.4) |
| M2.1-05 | R16 real-time admissibility with a failing negative control; planted faults at their intended violation; M1 unchanged | `8bf39b8` (RED: R16 tests error, then 4 of 6 fail; BS not hit; self-tests 3 failures and 4 errors), `aca351e` (RED: self-tests 3 failures and 8 errors; Q6a to Q6d error; 4 faults pass `8bf39b8`'s Q6) | `m2_1_t4_suite_test_history.out`, `m2_1_t4_suite_test_witness_m2_interop.out`, `m2_1_t4_t10-interop-concurrency.json`, `m2_1_t4_bursts60.out` and `.json` (`8bf39b8`); `m2_1_witness_faults.out`, `m2_1_t4fix_faults_selftest.out`, `m2_1_t4fix_q6_red_green.out` (`aca351e`); `m2_1_t4_m1_mutants.out` | history `Ran 24 tests` / `OK`; interop `Ran 30 tests` / `OK`, every concurrency class `N_unexpected=0`; bursts at 60 repetitions: competing `N_total=420 N_exact=375 N_accepted=45 N_unexpected=0`, queries `N_total=420 N_exact=360 N_accepted=60 N_unexpected=0`; faults `16 of 16 caught`, `runtime: 2270s`, exit 0; self-tests `Ran 33 tests` / `OK`; M1 `7 of 7`. The contract's and the ruling's text say 11 of 11; the count is 16 by controller rulings (spec 12.7) |
| M2.1-06 | the normative sequence and its markers replace `guard:commit_then_sign` | `337ac95`, `aca351e` (the server markers) | `tests/store.rs` `durability_markers_are_unique_and_pinned` (in `m2_1_t4fix_cargo.out`); spec 12.5; maths 5.13 | the four spec 12.5 markers and `guard:quarantine_before_begin` and `guard:quarantine_before_read` each occur once, and `guard:commit_then_sign` does not occur |
| M2.1-07 | the four historical test-first exceptions as two facts each, with parent-revision reproductions where practical, and the `gh api` exception | this section's commit | section 11; `m2_1_parent_reproductions.out` | 7f660bd fails on its parent (`failures=1`) and passes on itself; 0bdcd88 passes on its parent (a measurement); 2e32508 is not practical (path text only); 5d8632d has no parent run (created with its tests) |

**What the D2 ruling changed in Rust's recordings.** Seven S cases changed, each listed key by
key in `m2_1_rust_recording_changes.out`: S1.db, S4.sync(journal)#1, S4.sync(journal)#2,
S4.sync(db)#1, S5.once, S5.persist and S6. They are now accepted under spec 4.4 "Durability
quarantine", not exact.
- S5.once's `journal_left` is false → true. The quarantined process touches no storage, so the
  hot journal stays until the operator-authorized restart recovers it. The logical state after
  that recovery equals the reference's, and it is checked.
- S7's `.once` replay and QUERY are receipt → silence, and `.persist`'s replay is
  `storage_error` → silence.
- Not changed: S1.journal, S1.full, S2.file, S2.dir, S3 and S4.sync(dir)#1. Those faults are not
  triggers under the trigger rule of spec 12.3 (controller ruling, pending owner confirmation):
  quarantine follows exactly (a) a failed durability synchronization or (b) an uncertain
  storage outcome.
  - S1 (`ENOSPC`) and S2 (permission errors) are errors before `COMMIT` after which no
    transaction is left open, and S3 is a `BEGIN` error. Each outcome is certain, because
    nothing was committed.
  - S4.sync(dir)#1 is an error SQLite ignores, so it is not observable to the witness. It is a
    recorded residual of R_power (spec 5).

**R4 (spec 12.9), checked on `951fd60`.** `kernel/woven-witness/tests/policy.rs` runs `cargo tree
--locked` three times: in `features_match_record`, and twice in `one_ring_no_aws_lc` (the
inverse `ring` tree, and the full tree searched for `aws-lc`). The helper `run` asserts the
command's success, so a failing `cargo tree` fails the test. There is no fallback path: nothing
else inspects the dependency graph, for example by parsing `Cargo.lock`.

**R16, what is and is not shown (Measured).**
- The real-time criterion is enforced, with failing negative controls (`TestRealTime`,
  `TestBurstControls.test_real_time_violation_is_unexpected`).
- Every burst class observed on either implementation is linearizable.
- Of the 57 classes R16 accepted earlier (python3 record; 49 under python3.12), 39 (33)
  recurred, and all of them are linearizable. The other 18 (16) were not observed again. They
  are **untested** under the real-time criterion, not shown to be linearizable.
- On Rust the criterion binds in 31 to 83 of 140 bursts per kind (175 to 369 real-time pairs).

**Residual limits carried to the owner.**
- *Signing race:* a release and re-lock of the store mutex with no barrier point inside the
  window has no deterministic test (spec 12.7).
- *DG-Q:* restart authorization is a deployment gate. The marker lives on the storage that
  faulted, so it is not proof of recovery.
- *R_power:* not measured. The fresh-descriptor sticky-failure assumption is now used only for a
  start after an observed fault.
- *Reference-side load sensitivity:* the A10 baseline (`m2_1_witness_faults.aborted_run1.out`:
  the reference delivered 6 of 20, above R15's bound of 5) and one F14 timing failure on the
  reference in Task 3.
- *CI:* `witness.yml` has still not been observed on a hosted runner (M2.1-09).

**Doc comments.** `kernel/woven-witness/src/main.rs` (the exit-3 cases now name the readback)
and `OpenError::Pragma` (it now covers `journal_mode` only) changed in comments only, in this
section's commit. `cargo test --locked -p woven-witness` and clippy `-D warnings` pass for both
builds after the change. That is a local run, not a committed log.

### 13.1 M2.1-08 to M2.1-10: the full rerun on one committed tree (Task 6)

**Provenance.** Every `m21_*` log in this directory ran on commit `88be3d2`
(`88be3d27661c895144f9503f35d24c5d615375dd`), the commit that carries the last two non-document
changes of M2.1 (the two-class wording of `cuts.ROW_QUARANTINE`, and in `witness.yml` the
witness-faults job's `timeout-minutes` 60 → 120 plus three comment lines giving the reason).
The runs were made in a fresh `git worktree` of that commit under `/var/tmp` (which uid 65534 can
traverse), as root, one after another, from a fresh temp directory each, with
`python3 -I -W error::ResourceWarning` (never `-O`) and with `WOVEN_WITNESS_BIN` and
`WOVEN_WITNESS_BARRIER_BIN` naming the worktree's release and crash-barriers builds. Nothing else
ran on the machine: no TLC ran before the S1 controls, which ran last, under `nice -n 19`. Each
log's header names the command, the commit, `git status --porcelain: clean`, the UTC start, the CPU
count, the kernel, the uid (0) and the load average; each ends with the exit status and the wall
time. Paths are shown as `<repo>` (the worktree) and `<workdir>` (the run's temp directory). The
S1 record `../s1-induction/controls.out` has the same header, followed by the runner's own.
Interpreters as in section 1: CPython 3.13.18 with OpenSSL 3.5.9 and SQLite 3.53.1; CPython
3.12.3 with OpenSSL 3.0.13 and SQLite 3.45.1. Rust 1.97.0, bundled SQLite 3.54.1, rustls 0.23.46,
ring 0.17.14 (`m21_build.out`).

**Gate 2 and gate 3, added after the contract review.** `m21_frozen.py313.out`, `m21_frozen.py312.out`
and `m21_offline_build.out` were run later the same day (03:54Z), on the same commit `88be3d2`, in
a second fresh worktree with a clean status, in the same header format; `kernel/` and
`verification/` are unchanged between the two worktrees, which are the same commit.

**A10 and F14 (reference side, load-sensitive).** Both passed on the first run under both
interpreters (`A10: ACCEPTED, not exact (TLS segmentation and unread-data termination (spec §4.4);
…)` and `F14: ACCEPTED, not exact (Ragged EOF (spec §4.4); …)`, each followed by `ok`), so no
rerun was needed. The unpatched A10 selector of the fault runner passed as well
(`m21_witness_faults.out`).

**Three-way parity, per suite and per OpenSSL environment** (N_total = N_exact + N_accepted +
N_unexpected), quoted from the `m21_*` logs:

| Suite | OpenSSL 3.5.9 (`.py313.out`) | OpenSSL 3.0.13 (`.py312.out`) |
|---|---|---|
| Wire, F and A series (`m21_suite_test_witness_m2_wire`) | `N_total=88 N_exact=44 N_accepted=44 N_unexpected=0` | `N_total=88 N_exact=39 N_accepted=49 N_unexpected=0` |
| Crash cuts, storage faults and quarantine (`m21_suite_test_witness_m2_crash`) | `T9 parity: N_total=75 N_exact=68 N_accepted=7 N_unexpected=0` | `T9 parity: N_total=75 N_exact=68 N_accepted=7 N_unexpected=0` |
| Interop hand-overs (`m21_suite_test_witness_m2_interop`) | `T10 interop: N_total=55 N_exact=53 N_accepted=2 N_unexpected=0` | `T10 interop: N_total=55 N_exact=53 N_accepted=2 N_unexpected=0` |
| Concurrency: identical | `N_total=140 N_exact=140 N_accepted=0 N_unexpected=0` | `N_total=140 N_exact=140 N_accepted=0 N_unexpected=0` |
| Concurrency: conflicting | `N_total=140 N_exact=140 N_accepted=0 N_unexpected=0` | `N_total=140 N_exact=140 N_accepted=0 N_unexpected=0` |
| Concurrency: competing | `N_total=140 N_exact=109 N_accepted=31 N_unexpected=0` | `N_total=140 N_exact=117 N_accepted=23 N_unexpected=0` |
| Concurrency: queries | `N_total=140 N_exact=98 N_accepted=42 N_unexpected=0` | `N_total=140 N_exact=100 N_accepted=40 N_unexpected=0` |
| Concurrency: separate | `N_total=140 N_exact=140 N_accepted=0 N_unexpected=0` | `N_total=140 N_exact=140 N_accepted=0 N_unexpected=0` |
| Concurrency: burst of 32 | `N_total=1 N_exact=1 N_accepted=0 N_unexpected=0` | `N_total=1 N_exact=1 N_accepted=0 N_unexpected=0` |
| T-ACC, T-PAR, T-RIG (`m21_suite_test_witness_m2`) | byte-compared, no accepted category: `Ran 10 tests` / `OK` | `Ran 10 tests` / `OK` |

Totals: under 3.5.9, 919 = 793 + 126 + 0; under 3.0.13, 919 = 798 + 121 + 0. **N_unexpected = 0
in every suite and both environments.** The concurrency lines are each "(Rust against the
reference)". The competing and queries counts vary from run to run (section 3). The crash suite's
7 accepted cases are the D2 Rust-recording changes (section 13, `m2_1_rust_recording_changes.out`);
no reference recording was changed or re-recorded.

**Gate by gate.**

| Gate | Evidence on `88be3d2` (log) | Result line |
|---|---|---|
| M2.1-01 | `m21_cargo_test.out`, `m21_cargo_test_barriers.out` | `test config::tests::refuses_malformed_pin ... ok`, `test config::tests::refuses_duplicate_pin ... ok`, `test witness_refuses_malformed_pin_before_bind ... ok` (both builds) |
| M2.1-02 | the same; `m21_suite_test_witness_m2_crash.*.out` | `test store::tests::barrier_failure_quarantines_for_life ... ok`, `test store::tests::permit_holds_mutex_while_signing ... ok`, `test quarantine_marker_exits_3_before_bind ... ok`, `test quarantine_marker_exits_3_with_stderr_unwritable ... ok`; `test_q8_restart_after_fault (…) ... ok` (both) |
| M2.1-03 | `m21_suite_test_witness_m2_crash.py313.out`, `.py312.out` | `test_q1_first_failure` to `test_q8_restart_after_fault`, with `test_q6a_concurrent_at_authorize`, `test_q6b_concurrent_at_sign`, `test_q6c_replay_concurrent_at_sign` and `test_q6d_query_concurrent_at_sign`, each `... ok`; `T9 parity: N_total=75 N_exact=68 N_accepted=7 N_unexpected=0`; `Ran 95 tests` / `OK` (both) |
| M2.1-04 | documents (spec 12.3, the 4.4 row "Durability quarantine"); no run | unchanged since Task 5; DG-Q is a deployment gate; RA is **Open** |
| M2.1-05 | `m21_suite_test_history.*.out`; `m21_suite_test_witness_m2_interop.*.out`; `m21_witness_faults.out`, `m21_faults_selftest.out`; `m21_m1_mutants.out` | history `Ran 24 tests` / `OK` (both); interop `Ran 30 tests` / `OK`, every concurrency `N_unexpected=0` (both); faults `16 of 16 caught`, `runtime: 2169s`, `# exit status 0`; self-tests `Ran 33 tests` / `OK`; M1 `7 of 7 mutants caught at their intended comparison` |
| M2.1-06 | `m21_cargo_test.out`, `m21_cargo_test_barriers.out`; `m21_faults_selftest.out` | `test durability_markers_are_unique_and_pinned ... ok`; the runner's self-tests (which include `test_each_marker_is_located_exactly_once`) `Ran 33 tests` / `OK` |
| M2.1-07 | section 11, `m2_1_parent_reproductions.out` (no rerun needed: a record of past commits) | unchanged since Task 5 |
| M2.1-08 | every `m21_*` log below and `../s1-induction/controls.out` | every run `# exit status 0`; **N_unexpected = 0 everywhere** (the parity table above) |
| M2.1-09 | `m21_ci_status.out` (observed with the GitHub MCP tools, 2026-11-30) | **Blocked, not passing.** Two observations, both kept in the log. First (02:15Z), head `e2ac034`: runs `46339157842` (push) and `46339163877` (pull_request, PR #2). Second (03:55Z), after the branch was pushed to `6c2d8b9`: runs `46349433443` (push) and `46349438680` (pull_request, PR #2); the runs at `2c99380` (53, 54) carry `88be3d2`'s witness.yml. In both, every job (`witness-m2`, `witness-faults`, `s1-controls`) is `conclusion: failure` within 1 to 3 s, with `runner_id: 0`, an empty runner name and no steps. No runner was assigned (account level), also with the raised timeout. No owner-approved substitute exists |
| M2.1-10 | the controller's contract review and final independent review | **pending final review**; the merge stays the owner's decision |
| M2.1-09 (owner, 2026-11-30) | owner approval of a substitute | **Met by owner-approved substitute:** the local committed-tree evidence (`m21_*` on `88be3d2`, `m21f_*` on `703d771`) stands in for a hosted CI run. CI itself is still not observed passing; no hosted step has run (c123) |
| M2.1-10 (2026-11-30) | contract review APPROVE at `9497a98`; final review "Ready to merge, with fixes", fix wave accepted at `53d90b2` | **Met:** owner accepted M2.1 on 2026-11-30 (c124). Merging PR #2 is a separate owner action |

**Every run on `88be3d2`.**

| What | Log | Result line |
|---|---|---|
| release and crash-barriers builds; lock | `m21_build.out` | `835285891789810ba993cc4601c61d189a275a40e2187b66e4057b3b4c3d62e8  target/release/woven-witness`, `7221add9bc8aee262531306ea99e55ab2a58820f133750dfdd0e4a5da252692e  target/barriers/release/woven-witness`; `sqlite_version=3.54.1`, `rustls=0.23.46`, `ring=0.17.14`, `rustc 1.97.0`; `6dbad79c…ec07  Cargo.lock`, `Cargo.lock unchanged since f1a3329 (the M2.1 base)`; `# exit status 0` |
| `verification/test_witness_m2_frozen.py` (M2 gate 2: M1 at `a616149`, the runner pinned) | `m21_frozen.py313.out`, `m21_frozen.py312.out` | `test_m1_files_are_as_at_a616149 (…) ... ok`, `test_runner_is_pinned (…) ... ok` and three more; `Ran 5 tests in 0.004s` / `OK` (both) |
| `kernel/check_offline_build.sh` (M2 gate 3: `--locked --offline` from vendored sources) | `m21_offline_build.out` | `vendored 53 crates`; `== built 37036edf85025d7e086b76688c0418ee9c8f9aa76af56a7cd495434dff9644af  woven-witness` (a build in a temp copy with a vendored `CARGO_HOME`; its hash is not compared with `m21_build.out`'s); `# exit status 0 after 55 s` |
| `cargo test --locked` (workspace, M1 and M2) | `m21_cargo_test.out` | 19 `test result: ok.` lines, 169 passed, 0 failed, 2 ignored |
| `cargo test --locked -p woven-witness --features crash-barriers --target-dir target/barriers` | `m21_cargo_test_barriers.out` | 9 `test result: ok.` lines, 116 passed, 0 failed, 2 ignored |
| `cargo clippy --locked --all-targets -- -D warnings` (workspace) | `m21_clippy.out` | `# exit status 0` |
| `cargo clippy --locked -p woven-witness --features crash-barriers --all-targets --target-dir target/barriers -- -D warnings` | `m21_clippy_barriers.out` | `# exit status 0` |
| `verification/test_kernel_parity.py` (M1, unchanged) | `m21_m1_parity.py313.out`, `.py312.out` | `compared=72 out_of_scope=2 excluded=2 bad_exclusions=0 disagreements=0`, `compared=1368 … disagreements=0`, `compared=22120 … disagreements=0 signatures_checked=12966 libcrypto_checked=12966`; `Ran 80 tests` / `OK` (both) |
| `kernel/mutants/run_mutants.py` (M1, unchanged), its self-tests | `m21_m1_mutants.out`, `m21_m1_mutants_selftest.out` | `unmutated: 72 compared, 0 disagreements`; `7 of 7 mutants caught at their intended comparison`; self-tests `Ran 15 tests` / `OK` |
| the seeded extended run | `m21_m1_extended.out` | `seed=1990529179`; `vectors=74000 compared=205174 out_of_scope=77688 excluded=0 bad_exclusions=0 disagreements=0`; `signatures_checked=120280 libcrypto_checked=120280`; the six record lines of `docs/research/probes/kernel-m1/extended.out` are equal and in order (the log adds a second `seed=` line and 37 batch lines) |
| `verification/witness_m2/test_history.py` | `m21_suite_test_history.py313.out`, `.py312.out` | `Ran 24 tests` / `OK` (both) |
| T-ACC, T-RIG, T-PAR (`test_witness_m2.py`) | `m21_suite_test_witness_m2.py313.out`, `.py312.out` | `T-RIG (interposed run, all witnesses Rust): {"C1_CLEAN_AND_EPOCH_ROTATION": {"conflicting_commits": 0, …`; `Ran 10 tests` / `OK` (both) |
| wire | `m21_suite_test_witness_m2_wire.py313.out`, `.py312.out` | the parity table; `Ran 144 tests` / `OK` (both) |
| crash | `m21_suite_test_witness_m2_crash.py313.out`, `.py312.out` | the parity table; `Ran 95 tests` / `OK` (both) |
| interop and concurrency | `m21_suite_test_witness_m2_interop.py313.out`, `.py312.out` | the parity table; `Ran 30 tests` / `OK` (both) |
| R1 oracle `verification/refinement/test_s_a.py` | `m21_refinement_s_a.out` | `handwritten vectors=73 … disagree=0`, `captured vectors=136 … disagree=0`, `mutated vectors=8000 … disagree=0`; `Ran 38 tests` / `OK` |
| A1 / O13 `verification/test_availability_ctmc.py` | `m21_availability_ctmc.out` | `Ran 51 tests` / `OK` |
| `npm run check` | `m21_npm_check.out` | `PASS 116  FAIL 0  SKIP 0  TODO 0`; `# exit status 0` |
| planted-fault runner self-tests | `m21_faults_selftest.out` | `Ran 33 tests` / `OK` |
| `kernel/mutants/run_witness_faults.py` | `m21_witness_faults.out` | `# commit 88be3d27661c895144f9503f35d24c5d615375dd`, `# git status --porcelain: clean`; every unpatched selector `('passed', n)`; each of the 16 faults `=> CAUGHT (caught)` at its intended tag (the table row `receipt_before_commit | ('passed', 1) | ('failed', 3) | yes` to `query_signed_outside_permit | ('passed', 1) | ('failed', 1) | yes`); `16 of 16 caught`, `runtime: 2169s`, `# exit status 0 after 2169 s` (aca351e's run took 2270 s) |
| `nice -n 19 formal/tlc/run_s1_controls.sh` | `../s1-induction/controls.out` | `# commit 88be3d27661c895144f9503f35d24c5d615375dd`, `# git status: clean`, `# WORKERS=1, cap 900s per control`; every row `OK` (16 expected violations, each `Error: Invariant <name> is violated`, and 9 `Model checking completed. No error has been found.`), the 10 rows added on 2026-11-30 run here for the first time (`ind_erased_*` and `ind_lemma_*`, the longest `ind_erased_2x1e_r2_J2.cfg … exit 0; 207s`); `25 of 25 controls as expected`, `# exit status 0 after 939 s` |

**Open items for the owner to decide or confirm.**
1. **The quarantine trigger rule (pending owner confirmation).** Quarantine follows exactly the
   owner's two D2 classes, a failed durability synchronization or an uncertain storage outcome
   (spec 12.3; controller ruling, Task 5 review I1). If D2 meant every observed storage error,
   `ENOSPC` with a clean rollback (S1) and S2's permission errors would have to become triggers,
   at a cost in availability. The code, the spec, the maths and `cuts.ROW_QUARANTINE` (since
   `88be3d2`) state the two-class rule.
2. **DG-Q.** Restart authorization after an observed fault is a deployment gate: the marker lives
   on the storage that faulted and is not proof of recovery (spec 12.3). RA is Open.
3. **The correlated failure-domain constraint (O13).** Witnesses must not share a power or storage
   failure domain in which acknowledged state can be lost silently (maths 6.6, `.claude/state.json`).
4. **Assumption A, open decisions OD-1 to OD-14** (`docs/research/anchoring/assumption-a-requirements.md`
   section 5; `.claude/state.json` next): not decided here.
5. **The L1 candidate** (D4): research only, not adopted. The counterexample is Model-checked:
   violated; the candidate removes it from the round-2 state under eager delivery by the wait
   alone; the wait's timer is Argued; the re-send is a fairness assumption, Open
   (`../l1-liveness/README.md` section 8).
6. **Substitute CI evidence.** No hosted run has executed a step (M2.1-09). The owner may approve
   these committed local runs, or another substitute, as CI evidence, or require a hosted run once
   runners are assigned to the account.
7. **Accept the S1 written proof as a project claim.** A written proof of obligation (2), and of
   `Spec ⇒ □Safety` for every finite set of rounds under H1 and H2, exists
   (`docs/research/probes/s1-induction/proof.md`), with one independent review (2026-11-30) and no
   machine check. Per the owner's directive the project does not claim unbounded cross-round
   safety until the owner accepts this proof or it is machine-checked (TLAPS, which needs H1 as an
   `ASSUME`). H1: `Rounds` a finite set of naturals containing 0, not an `ASSUME` of the core; H2:
   `UNSAFE_UNLOCK = FALSE`.

**Concerns carried.** The residual signing-race limit (a release and re-lock with no barrier point
inside the window has no deterministic test, spec 12.7); R_power not measured; the 18 (16) R16
classes untested under the real-time criterion; A10 and F14 reference-side load sensitivity (not
seen in this run); the recorded `storage.rust_d2` `why` text in `reference_outcomes.json` keeps the
pre-Task 6 wording, because the recording is not re-recorded and no test compares that text.

**Final-review fix wave (m1 to m6), rerun on `703d771`.** The final independent review
(`.superpowers/sdd/2026-11-29-m2-1-acceptance-closure/final-review.md`) found 0 Critical issues,
1 Important issue (I1, CI: an owner action) and 6 Minor ones. The code fixes are in two commits,
`0237b2d` and `703d771` (`703d77151b081ea0c280f03774a4416813377de5`). The documents are in the
commit that adds these logs. Every `m21f_*` log ran on `703d771`, except the RED and
investigation records: `m21f_m1_red_green.out`, `m21f_faults_selftest_red.out`,
`m21f_m5_eintr.out`, and the two runs on `0237b2d`, `m21f_witness_faults.0237b2d.out` and
`m21f_m5_stress.0237b2d.out`:
- **m1.** A lib unit test now reaches AuthorizeReceipt's own health check:
  `store::tests::authorize_refuses_a_quarantined_guard`, `VIOLATION:permit_while_quarantined`.
  The planted fault `authorize_check_removed` is caught by it, which makes 17 faults.
  - RED is `m21f_m1_red_green.out`: a scratch copy with only `guard:authorize_receipt` disabled.
  - The runner runs a lib selector with `cargo test ... --lib -- --exact` in the copy.
- **m2.** The rule that the permit is dropped before Emit is documented on `SigningPermit` and
  `sign`. It is enforced by the server's structure, not by the type.
  - The runner self-test `test_no_send_while_a_permit_is_live` checks server.rs lexically.
  - Five negative controls fire.
- **m3.** Each Q6 finding has its own tag:
  - `...:quarantined_while_paused` ("signature computed after quarantine"), the six signing
    faults' intended reason;
  - `...:other_connection_signed`;
  - `VIOLATION:q6_outcome`;
  - `Q6 SETUP FAILURE (not a violation)`, which carries no tag. The runner never counts a setup
    failure as a catch.

  RED of the self-test against `9497a98` is `m21f_faults_selftest_red.out`.

  `0237b2d` counted a B with no B0 hit after A's release as a setup failure. Under a signing
  fault, though, B runs, quarantines and ends during A's pause. So that run caught 11 of 17: the
  six signing faults were rejected as setup failures (`m21f_witness_faults.0237b2d.out`, the RED
  of `703d771`). `703d771` counts a setup failure only when B hit no barrier point at all.
  Q6's classification is now a pure function, `TestQuarantine.q6_findings`, checked by a
  runner self-test on the three result shapes.
- **m4.** No code change; the order stays (controller ruling). Spec 12.3's DG-Q paragraph and
  a `.claude/state.json` risk now say that a hung marker write suppresses the stderr line, so
  DG-Q alerting must also watch for an unresponsive witness. That needs a liveness check that
  needs the store, such as a QUERY within a deadline. PING does not need the store.
- **m5.** `barriers_order_commit_before_receipt` failed on EINTR, `read: Interrupted system call
  (os error 4)` from `read_for`'s socket read. The test client did not repeat an interrupted
  read; the witness's `tls.rs` already does. This was not an ordering fault: no order assertion
  failed.
  - At `9497a98`, 2 EINTR failures occurred in 190 runs at default `--test-threads`
    (`m21f_m5_eintr.out`).
  - A stop and continue of the test process reproduces it deterministically: RED 10 of 10 at
    `9497a98`, GREEN 10 of 10 after the fix.
  - The interrupting source in unstressed runs is not identified. No handled signal reached the
    test process under strace, and a recv probe beside the load saw 0 EINTR in 63,533 calls.
  - On `703d771` (`m21f_m5_stress.out`), 160 of 160 runs passed:
    - stop/continue: 10 of 10;
    - full crash-barriers `cargo test`: 30 of 30;
    - 4 concurrent server-test copies: 120 of 120.
  - On `0237b2d`, whose `tests/server.rs` is the same, the 4-copy stress gave 119 of 120
    (`m21f_m5_stress.0237b2d.out`). The
    one failure was `InvalidCertificate(BadSignature)`, a `free_port` collision between the
    copies that reached another copy's witness. It is not EINTR, and `9497a98` had the same kind
    in its round 16.
- **m6.** Maths O13 and O16 now read "exact on the model, at illustrative rates (not measured)",
  in place of "(Measured)".

| What (on `703d771`) | Log | Result line |
|---|---|---|
| release and crash-barriers builds; lock | `m21f_build.out` | `6fd01d67…1b8e  target/release/woven-witness`, `9d9bd633…65f0  target/barriers/release/woven-witness`; `Cargo.lock unchanged since f1a3329 (the M2.1 base)`; `# exit status 0` |
| `cargo test --locked` (workspace) | `m21f_cargo_test.out` | 19 `test result: ok.` lines, 170 passed, 0 failed, 2 ignored (one more than at `88be3d2`: the m1 test) |
| `cargo test --locked -p woven-witness --features crash-barriers --target-dir target/barriers` | `m21f_cargo_test_barriers.out` | 9 `test result: ok.` lines, 117 passed, 0 failed, 2 ignored |
| `cargo clippy --locked --all-targets -- -D warnings`; the crash-barriers clippy | `m21f_clippy.out`, `m21f_clippy_barriers.out` | `# exit status 0` (both) |
| m5 stress | `m21f_m5_stress.out` | (a) 10 of 10 `test exit status 0`; (b) 30 of 30 `exit 0, 9 ok result lines, failures: none`; (c) 30 rounds × 4 copies, each `exit 0`; `runs not passing: 0` |
| crash suite (python3, python3.12) | `m21f_suite_test_witness_m2_crash.py313.out`, `.py312.out` | Q1 to Q8 and Q6a to Q6d `... ok`; `T9 parity: N_total=75 N_exact=68 N_accepted=7 N_unexpected=0`; `Ran 95 tests` / `OK` (both) |
| runner self-tests | `m21f_faults_selftest.out`, `m21f_m1_mutants_selftest.out` | `Ran 44 tests` / `OK`; `Ran 15 tests` / `OK` |
| `kernel/mutants/run_witness_faults.py` | `m21f_witness_faults.out` | `# commit 703d77151b081ea0c280f03774a4416813377de5`, `# git status --porcelain: clean`; every unpatched selector `('passed', n)`, the lib selector included (`store::tests::authorize_refuses_a_quarantined_guard -> ('passed', 1)`); each of the 17 faults `=> CAUGHT (caught)`, the six signing faults each at `VIOLATION:signed_after_quarantine:quarantined_while_paused` and `authorize_check_removed` at `VIOLATION:permit_while_quarantined` (`authorize_check_removed \| ('passed', 1) \| ('failed', 1) \| yes`); `17 of 17 caught`, `runtime: 2486s`, `# exit status 0 after 2486 s` |
| `kernel/mutants/run_mutants.py` (M1, unchanged) | `m21f_m1_mutants.out` | `7 of 7 mutants caught at their intended comparison` |
| `npm run check` | `m21f_npm_check.out` | `PASS 116  FAIL 0  SKIP 0  TODO 0`; `# exit status 0` |

The `m21f_*` runs were made like the `m21_*` runs above: a fresh worktree of `703d771` under
`/var/tmp`, as root, one step after another, each from a fresh temp directory, with each header
naming the commit and a clean status. The wire, interop, acceptance, history, parity, extended,
refinement, CTMC, frozen, offline-build and S1 runs were not repeated. None of their test code
changed, and the only change to non-test witness code is two doc comments in `store.rs`.
The two commits also change `store.rs` (one unit test), `tests/server.rs` (the test client), the
fault runner and its self-test, and the crash suite's Q6 reporting. The witness binaries' hashes do
differ from `88be3d2`'s (`m21f_build.out` against `m21_build.out`; `woven-diff` is
byte-identical). Those suites were not run against the new binaries, except where the fault
runner's unpatched selectors run them, and the crash suite.
CI (M2.1-09) is unchanged: blocked, and the owner's action. `witness.yml` is not edited, so its
comments still say "sixteen".

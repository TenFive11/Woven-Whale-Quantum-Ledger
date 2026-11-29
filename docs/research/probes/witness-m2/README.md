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
| 13 | the parallel research packages | R1: `docs/research/refinement/` and `verification/refinement/test_s_a.py` (`t12_refinement_s_a.out`); A1/O13: `verification/test_availability_ctmc.py` (`t12_availability_ctmc.out`); S1/O3: `docs/research/probes/s1-induction/README.md` and `controls.out`; L1/O2: `docs/research/probes/l1-liveness/README.md` | R1b: `steps=32354 agree=23560 agree_python_only(PING/QUERY, Rust M1 not projected)=8792 …`, every `disagree=0`, `Ran 14 tests` / `OK`; A1: `Ran 22 tests` / `OK`; S1: `15 of 15 controls as expected`; L1: `Model-checked: violated (counterexample)` for `Live` under the current rules (`trace_r2_cur_live_eager`), the candidate fix `bounded / no result` (an owner proposal). R1's Rust obligations are pinned to `2f4f9db`, before the T9 durability change: R1.6a's Proved covers the pure transition, and on the merged store its identical-bytes half holds only when the store is certain or the barrier succeeds (R1 §3.6, claim c109) |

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

## 11. Test-first record

The contract requires tests first in every task, with RED recorded in the commit message. Four
commits since the base do not record RED in their messages. History is not rewritten. **The
constraint 'RED recorded in the commit message' is not met for these four commits; this is a
recorded deviation for the owner.**

| Commit | Task | What it is | RED in its message | RED of the same task (not of this commit's change) |
|---|---|---|---|---|
| `7f660bd` | Task 8 (ruling R15) | A10 delivery count compared as bounds, with new controls | no | Task 8's own commits: `2bc9bc8` (`RED: test_witness_m2_wire.py failed at import (ImportError: cannot import name …`) and the fix rounds `2def36c` (`RED: the new controls gave 3 failures and 1 error …`), `eb4f4c1`, `1996d86`. These all come before `7f660bd` and test other code: the new control `test_a10_delivery_bounds` and the changed `exchange_replies` assertion (3 → 6) of `7f660bd` have **no recorded RED anywhere** |
| `0bdcd88` | Task 9 (durability) | commit latency measurement (an ignored test) and the risk register entry | no | Task 9's durability commits: `644d9c3` (`RED: 4 failures in tests/store.rs (schema_text_equals_reference, pragmas_read_back, …`), `974913c` (`RED: 5 failures and 5 errors in TestSyncAuditControls, …`), `a2df434`. That RED belongs to the task, not to this commit's change (the latency test and the risk entry) |
| `2e32508` | Task 9 | the barrier build moved under `kernel/target/barriers` | no | `16b1adf` (`RED: test_witness_m2_crash.py failed at import, ImportError: cannot import name 'cuts' from 'witness_m2', before cuts.py existed`). That RED belongs to the task, not to this commit's change (the barrier build path) |
| `5d8632d` | research R1b | the executable `S_A` oracle (`verification/refinement/s_a.py`) and `test_s_a.py` | no (its message has no body) | **none.** No RED was recorded for R1b, and nothing here claims it was test-first |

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

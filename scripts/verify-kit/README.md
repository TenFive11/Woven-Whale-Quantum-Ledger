# Independent verification kit (V-KIT)

One entry point, `scripts/verify-kit/run-kit.sh`, reruns the M1, M2 and M2.1 verification and the
phase 3 checks on one committed tree, compares every step with the expected result lines in
`scripts/verify-kit/expected.json`, and writes logs, a summary and checksums to an output directory.

**What the kit is and is not.** It reproduces **Measured** results on the operator's machine. It
proves nothing: a model check, a test suite or a planted-fault run that passes there is evidence
about that machine, that commit and those interpreters, within the bounds each check states. It
does not observe hosted CI and never reports CI as passing (section 6). Production stays NO-GO.

## 1. Prerequisites

| What | Version | Why, and where it is pinned |
|---|---|---|
| Linux, x86_64, ext4 or xfs | the recorded runs: Ubuntu 24.04, kernel 6.18, 4 CPUs | durability results assume ext4 or xfs |
| Rust | **1.97.0** with clippy and rustfmt, profile minimal | `kernel/rust-toolchain.toml`; `rustup toolchain install` in `kernel/` installs it. The kit refuses to start unless `cargo --version` in `kernel/` is `cargo 1.97.0` |
| C compiler and linker | any `cc` (recorded: gcc 13.3.0) | the bundled SQLite (`rusqlite`, `bundled`) and `ring`'s C and assembly |
| Python | CPython **3.13.18** (OpenSSL 3.5.9, SQLite 3.53.1) and/or CPython **3.12.3** (OpenSSL 3.0.13, SQLite 3.45.1) | the M2 suites compare against reference outcomes recorded for exactly these two environments (`verification/witness_m2/reference_outcomes.json`). Stdlib only. The OpenSSL Ed25519 backend loads the system `libcrypto.so.3` through ctypes |
| Node | **≥ 22.18** (CI pins 22.23.5) with npm | `package.json` `engines`; `npm ci` installs the exact lock |
| strace | ≥ 6.8, with a working `strace -p` attach | the crash cuts, storage faults and interop cases attach to a running witness |
| setpriv | util-linux (recorded: 2.39.3) | S2 runs the witness with every capability dropped |
| root | uid 0 | S2 needs CAP_SETPCAP; the crash suite and the fault runner run as root, as every recorded run did |
| Java | any JRE that runs tla2tools 1.7.4 (full mode only) | the S1 controls; `formal/tlc/run_core.sh` fetches the jar from github.com and checks its sha256 when `formal/tlc/.tools/tla2tools.jar` is missing |
| Network | crates.io, the npm registry, static.rust-lang.org (rustup), github.com (jar) | `check_lock_age.py` queries crates.io; `npm ci`; the toolchain; the jar. Cargo needs crates.io for the first build unless the registry cache is filled |

Python on a stock Ubuntu 24.04: `/usr/bin/python3.12` is CPython 3.12.3 with OpenSSL 3.0.13 and
SQLite 3.45.1 on the machine where the recordings were made. That this holds on any other Ubuntu
24.04 image is **Argued**, not checked. The 3.13.18 / OpenSSL 3.5.9 environment is a custom build
under `/usr/local`; another operator reproduces that table only if given that build. Which
environments an independent run must reproduce is the owner's decision (section 8).

The kit checks each tool, records its version in `preflight.out`, and marks each interpreter
RECORDED or UNRECORDED. M2 suites run only under RECORDED interpreters, once per distinct
`sys.version`: the kit never re-records a reference outcome.

## 2. Running it

Use a fresh clone or `git worktree` of the commit to verify, on a path every directory above which
grants search to others (`/var/tmp` works; a 0700 parent makes three store tests fail when they
re-run as uid 65534), as root, with nothing else running:

```sh
git clone <repository> /var/tmp/woven && cd /var/tmp/woven && git checkout <commit>
(cd kernel && rustup toolchain install)
scripts/verify-kit/run-kit.sh --out /var/tmp/vkit-out            # full: about 2 to 2.5 hours on 4 CPUs
scripts/verify-kit/run-kit.sh --quick --out /var/tmp/vkit-out-q   # quick: without the four long runners
```

- The kit first records the commit and `git status --porcelain`. A dirty tree is refused (exit 3)
  unless `--allow-dirty` is given, and such a run is not a reproduction.
- `--out` must be new or empty and outside the checkout. The default is a new directory in
  `$TMPDIR` (or `/tmp`).
- Terms (2026-12-07): the **source workspace** is the clean checkout the kit verifies (`--repo`,
  or the checkout holding the script). The **evidence directory** is `--out`: `summary.txt`,
  `preflight.out`, `checksums.out`, `manifest-result.tsv`, `logs/` and `SHA256SUMS`. A record of a
  run names both. The headers of the committed records `full-run-c6370bd.out` and
  `full-run-d5c6520.out` say "evidence directory" for a path that is the source workspace (d5c6520)
  or the parent of both (c6370bd). They are left as committed; their preflight files show both
  paths (`docs/research/m3-int/domain-ruling-2026-12-07.md` section 5).
- `--quick` skips the steps whose mode is `full`: `witness_faults` (the 17 M2.1 planted faults,
  about 40 min), `anchor_sim_full` (the A-IF crash-cut suite, about 17 to 20 min), `m1_extended`
  (about 11 min) and `s1_controls` (about 16 min). Each is listed as `SKIPPED (--quick)`.
- `--only id,id` reruns chosen steps, for example one that failed; every other step is
  `SKIPPED (not in --only)`.
- `--list` prints the steps in order with their mode, needs and title.

Python always runs as `nice -n 19 <interpreter> -I -W error::ResourceWarning` from a fresh
temporary directory, never with `-O` (the checks are `assert`s). Cargo runs with `--locked` from
`kernel/`, under `nice -n 19`. The suite variables `WOVEN_M2_SEED`, `WOVEN_M2_BURST_REPS` and
`WOVEN_P5_TIME_SCALE` are cleared, so the recorded defaults apply. Each step has a time limit
(generous multiples of the recorded times) and any process it leaves under its work directory is
killed afterwards.

The steps, in order (`run-kit.sh --list`; expected lines and sources in `expected.json`):

| Block | Steps |
|---|---|
| Rust | `kernel_build`, `kernel_build_barriers`, `kernel_clippy`, `kernel_clippy_barriers`, `kernel_test`, `kernel_test_barriers` |
| Build policy (SEC-EX-2026-001, M2 gate 3) | `check_backend` (kernel/ and repository-root builds), `check_backend_tests`, `check_offline_build`, `check_lock_age` (network) |
| M1 | `m1_frozen` and `m1_parity` (per interpreter), `m1_mutants_selftest`, `m1_mutants` (7 of 7), `m1_extended` (full) |
| M2 and M2.1 | `m2_history`, `m2_acceptance`, `m2_wire`, `m2_crash` (root, ptrace), `m2_interop` (ptrace), each per interpreter; `refinement_s_a`; `availability_ctmc`; `witness_faults_selftest`; `witness_faults` (full, root, ptrace; 17 of 17) |
| M3 strict Ed25519 | `strict_corpus`, `strict_legacy`, `strict_rust`, `strict_protocol` (M3-PROTO), `strict_mixed` (M3-MIXED), `strict_policy_context` (M3-INT-03/05), `strict_certified` (policy-dispatch contract v1), `strict_policy_node` (M3-INT-04/06), `strict_key_registry` (final ruling 2), `strict_readiness` (final ruling 4), `strict_faults_selftest`, `strict_faults` (15 of 15) |
| O13-F | `o13_full`, `o13_scenarios` |
| A-IF (Assumption A simulator) | `anchor_sim_round2`, `anchor_sim_fixwave`, `anchor_sim_full` (full) |
| S1 | `s1_controls` (full, Java; 25 of 25) |
| App and harness | `npm_check` (`npm ci`, then `npm run check`; network) |

Not in the kit: the P3 to P5 suites of `check.yml` (the gate suites, the P5 testnet and the fence
probes), the L1/O2 model check, `kernel/test_check_advisories.py` (no committed result to compare
with) and the M2.1 m5 stress record, whose script is not committed.

## 3. Reading the output

The output directory holds:

- `preflight.out`: commit, status, machine, every tool version, each interpreter (RECORDED or
  not), root, the ptrace probe, the network probe, the uid 65534 traversal check, the checksum
  total;
- `checksums.out`: the sha256 of the pinned runner (`7fa457b6…eb9d`) and of the 19 M1 files frozen
  at `a616149`, each against `expected.json`;
- `logs/<step>[.py<version>].out`: each step's complete output, headed by the step, `# commit`,
  `# git status --porcelain`, the UTC start, CPUs, kernel, uid and load, the interpreter, and
  ended by `# exit status <rc> after <s> s`;
- `manifest-result.tsv`: one row per expected line: step, interpreter, kind, the expected text,
  found yes/no, and the log line where it was found;
- `summary.txt`: the table below, the totals and the result;
- `SHA256SUMS`: over all of the above; `s1-logs/` (full mode): each TLC control's output.

`summary.txt` has one row per step and interpreter:

| Column | Meaning |
|---|---|
| step | the id in `expected.json` |
| interp | the Python version for per-interpreter steps, `-` otherwise |
| exit | the step's exit status (`124` or `137`: its time limit) |
| expected | the first expected line, and how many more (`(+n)`) |
| found | `yes` when every expected line applicable to that interpreter's OpenSSL was found (and every absent pattern was absent) |
| secs | wall time |
| result | `PASS` (exit 0 and found yes), `FAIL`, or `SKIPPED (<reason>)` |

A step is PASS only when it ran, exited 0 and every expected line was found. A SKIPPED step is
never PASS. The last lines give `# totals: PASS n  FAIL m  SKIPPED k` and `# result:`:

- `REPRODUCED`: full mode, every step PASS, every checksum matches (exit 0);
- `INCOMPLETE`: nothing failed, but at least one step was skipped (quick mode, not root, no ptrace,
  no network, no Java, `--only`) (exit 2);
- `NOT REPRODUCED`: a step failed or a checksum differs (exit 1).

Expected lines are of five kinds: `line` (an exact output line), `re` (a regular expression some
line matches), `absent_re` (no line may match, for example `^test result: FAILED`), `exit`, and
`ordered_lines` (lines 2 to 6 of `docs/research/probes/kernel-m1/extended.out` in order; line 1
records the environment and is not compared, as in `scripts/package/verify.sh`). Lines that vary
between runs are matched by patterns that fix what matters: the interop `competing` and `queries`
counts fix `N_total=140` and `N_unexpected=0`; the Rust test totals and the `npm run check` PASS
count grow with new tests, so `FAIL 0` and the absence of a failed `test result` are fixed
instead. The wire suite's expected parity line depends on the interpreter's OpenSSL.

Each expected line cites its source: a committed log and line number, or, where the current count
has no committed log (the strict corpus and legacy suites, the A-IF suites), the commit message
that recorded it. `scripts/test/verify-kit.test.mjs` checks that every cited line holds the
expected text.

## 4. What counts as a reproduction

A reproduction of commit C is a full-mode run that:

1. ran on a clean checkout of C (`# git status --porcelain: clean` in `preflight.out` and in every
   log header) on a machine the project does not administer;
2. reports `checksums: 20 of 20 files match expected.json`;
3. ran the M2 suites under at least one RECORDED interpreter;
4. ends with `# result: REPRODUCED`, every row `PASS`, every `manifest-result.tsv` row `yes`.

A quick run, or a run with any SKIPPED step, is a partial reproduction: it says which steps
reproduced and which did not run. A failed step is a finding to report with its log, not something
to rerun until it passes. One known load-sensitive case: under heavy CPU load
`test_witness_m2.py`'s `test_unreachable_witness_is_a_harness_error` has failed (an open risk in
`.claude/state.json`), so run the kit with nothing else on the machine and report such a failure
together with the load in its log header.

## 5. Running it on an independent runner

"Independent" means at least a machine the project's own sessions do not run on; a different
administrator and a different person are stronger. Which of these is required is the owner's
decision.

**A plain VM (preferred while hosted CI is blocked).** A throwaway Ubuntu 24.04 VM with 4 or more
CPUs and 16 GB of memory: install the prerequisites (section 1), clone, check out the commit, run
the full kit as root as in section 2.

**A self-hosted GitHub Actions runner.** The workflows say `runs-on: ubuntu-24.04`. Using a
self-hosted runner needs a `runs-on` change in `.github/workflows/*.yml`, which is an edit of the
workflows that the owner approves. Until then a self-hosted runner can run the kit directly from
a job that checks out the commit and calls `scripts/verify-kit/run-kit.sh --out "$RUNNER_TEMP/vkit"`
as root (the runner's host must allow `setpriv` and `strace -p`). A run whose runner is not
assigned, or that never starts a step, is an environmental blocker, never a failed or a passing
check (owner, phase 3 decision 8).

**What to send back.** The whole output directory as a tar archive, plus, kept apart from it, the
sha256 of that archive and of `SHA256SUMS`, and if possible a detached signature of `SHA256SUMS`
with a key the owner knows. Also state who ran it, on which machine (provider, image, CPU model),
and whether anyone from the project had access to that machine.

## 6. Hosted CI status, as observed

**Blocked by account billing; no runner assigned; never reported as passing.**

- On `main` = `5a5e89c` all 7 jobs ended in about 2 s with no step executed. Check-run
  `141920205391`'s annotation reads "The job was not started because recent account payments have
  failed or your spending limit needs to be increased" (claim `c128` in
  `docs/research/claims.jsonl`, read-only GitHub API inspection on 2026-11-30). This is an account
  billing block, an environmental blocker: neither a pass nor a fail of any check.
- Earlier, every `witness.yml` job fetched (`witness-m2`, `witness-faults`, `s1-controls`) ended
  with `conclusion: failure` in 1 to 3 s without steps; six of them show `runner_id: 0` and an
  empty runner name (`docs/research/probes/witness-m2/m21_ci_status.out`). That log covers
  `witness.yml` only.
- For gate M2.1-09 the owner approved the local committed-tree logs (`m21_*` on `88be3d2`,
  `m21f_*` on `703d771`) as a substitute for a hosted run. That approval does not make CI
  observed: no hosted step has ever executed.
- The owner's directive (phase 3 decision 8) is to restore GitHub Actions and prepare an
  independently administered runner. Restoring Actions is an account setting only the owner can
  change. This kit is the runner-independent half of that directive.

When a hosted run does execute, record what it shows (run ID, job, conclusion, steps) as observed;
until then this section stays as above.

## 7. Files

- `run-kit.sh`: the entry point.
- `expected.json`: the steps (mode, needs, per-interpreter), each expected line with its source,
  the pinned runner's and the frozen M1 files' sha256, and the recorded reference environments.
- `scripts/test/verify-kit.test.mjs`: checks `expected.json` and its citations, and `run-kit.sh`
  statically and through `--list` (a full run is not part of `npm test`).
- `docs/research/probes/verify-kit/`: the kit's own runs on this repository's machine. They are
  not independent: they show that the kit runs and what it reports here.

## 8. Open owner decisions

1. Which reference environments an independent run must reproduce: OpenSSL 3.0.13 only (stock
   Ubuntu 24.04), or also 3.5.9 (by supplying the 3.13.18 build).
2. What "independent" means: another machine, another administrator, another person.
3. Whether an independent run re-checks the network-dependent gate 3 records: lock age against
   crates.io (the kit does) and advisories against a pinned `advisory-db` commit (the kit does not:
   on today's advisory-db the lock fails on RUSTSEC-2026-0620, mitigated by SEC-EX-2026-001, not
   closed).
4. Whether the m5 stress script is committed, or `m21f_m5_stress.out` stays a record that cannot be
   reproduced.
5. Whether the L1/O2 model check, the P3 to P5 suites and `kernel/test_check_advisories.py` join
   the kit.
6. Whether to set `WITNESS_ALLOW_PTRACE_SKIP` for hosted runs; the kit has no skip switch and
   reports a refused attach as SKIPPED.

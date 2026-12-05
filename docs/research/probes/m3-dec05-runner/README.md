# M3 compiled qualification: the owner's v3.2 runner on rustc 1.97.0 (2026-12-05)

The owner asked for `hunt/m3_dec05_next/runner.py` from `woven_dec05_v32_research.zip` to be run
on a host with a Rust toolchain. This container has one (`environment.txt`: rustc and cargo
1.97.0, Python 3.13.18), so the controller ran it here. Labels: **Measured** (a named run on this
machine), **Argued**, **Open**.

## 1. Input and isolation

- Archive sha256 `ec1007a5643391ff1aee074546a53fcc5d0d675a2f545d4e57e0cc1f85acd3a6` (the owner's stated value),
  7,412,705 bytes, 1,953 entries, all unique. It has no absolute or `..` paths, no symlinks and no
  CRC errors. All 17 internal `*SHA256SUMS` manifests verify with 0 failures
  (`V32_RESEARCH_SHA256SUMS` 1,952 lines; `M3_DEC05_NEXT_SHA256SUMS` 1,823 lines).
- The untrusted-reader read the runner, the two modules it loads (`run_exact_rust.py`,
  `prior/m3/run_rust.py`), `per_vector_exact.rs` and both Rust crates.
  - Their subprocesses are cargo and rustc only.
  - They write to a temp directory and the output directory only.
  - Builds are offline.
  - The two crates have no `build.rs`, no `unsafe`, and no fs, process, net or env use.
  - Neither crate has `[patch]`, `[replace]` or `[profile]` sections.
  - The reader found no embedded instructions.
- **Vendored dependencies (Measured).** Each of the 24 crates in `prior/m3/vendor.tar.xz` is
  byte-identical to the same version in this container's crates.io registry cache. The only
  differences are VCS dotfiles (`.gitignore`, `.gitattributes`), which `cargo vendor` drops. The
  runner's own `verify_vendor` checks the vendor only against the archive's own `Cargo.lock`, which
  is consistency, not provenance. The comparison here is what establishes the crates.io origin.
- The runner ran under `unshare -n`, with no network interface and no name resolution, and
  `nice -n 19`. Python ran with `-E -s -B` (not `-I`, because `semantic.py` imports `runner` from
  its own directory), and never with `-O`.

## 2. First run, as supplied: exit 2, blocked by a runner defect (Measured)

`first-run/runner.console`, `first-run/report.json`.

- The exact baseline itself passed:
  - `M3_AUDIT decisions=921 mismatches=0 panics=0`;
  - `test per_vector_audited_decisions ... ok`, rc 0;
  - `check_flags` found the serial backend.
- The runner then classified the baseline `INFRASTRUCTURE_OR_EVIDENCE_BLOCKED`, with detail
  `No closing quotation`, and stopped with exit 2.
- **Cause.** `compiler_flags` (runner.py, lines 62-75) calls `shlex.split` on every cargo
  `Running` line before it selects the two dalek crates. `cargo -vv` prints each crate's
  `CARGO_PKG_DESCRIPTION` verbatim, and hybrid-array's description spans three lines, so that
  `Running` line is cut at a newline and its quote never closes. The runner failed closed, which is
  correct behaviour for an unparseable log. But as supplied it cannot qualify any build whose
  dependency graph includes a crate with a multi-line description, and hybrid-array 0.4.15 is in
  this lock.

## 3. The fix and its controls (Measured)

- **The fix** (`runner.fix.diff`, applied to a copy of the tree; the archive is unchanged) adds one
  filter. Lines that do not name `--crate-name curve25519_dalek` or `--crate-name ed25519_dalek`
  are skipped before `shlex`. Every check on the two dalek invocations is unchanged: they must
  parse, both must be present, and neither may carry `feature=legacy_compatibility`.
- **Controls** (`fix_control.out`), on the real compiler log of the first run:
  - the original function raises `ValueError: No closing quotation`;
  - the fixed function returns both crates;
  - with `feature="legacy_compatibility"` injected into a dalek line, it raises
    `active forbidden compiler feature`;
  - with the ed25519_dalek invocation removed, it raises
    `missing fresh compiler evidence for both dalek crates`.
- The archive's own offline checks pass on the fixed tree:
  - `semantic.py`: rc 0, and its 15 outputs are byte-identical to the archive's `model_normal/`;
  - `test_reporting.py`: 16 tests, OK (`fixed-run/test_reporting.out`).

## 4. Fixed run: exit 0, `STANDALONE_CAMPAIGN_PASS_REVIEW_REQUIRED` (Measured)

`fixed-run/runner_fixed.console`, `fixed-run/report.json`, `fixed-run/audit.out`.

| Gate (owner's acceptance table) | Required | Result |
|---|---|---|
| Original Rust smoke tests | 5/5 | 5/5 (`rejects_wrong_length`, `rejects_s_ge_l`, `rejects_identity_public_key`, `positive_roundtrip`, `rfc8032_test1_accepted`) |
| Exact differential decisions | 921/921 | 921 decisions, 0 mismatches, 0 panics |
| Exact decision kills | 4 | 4: `reject_all` (237), `accept_all_sized` (644), `A_subgroup` (3), `equation` (262) |
| Exact panic regression | 1, exactly 40 malformed inputs | 1: `length_guard`, 40 panics, 881 decisions, 0 mismatches |
| Equivalent mutations | 8 | 8: `scalar_guard`, `A_early_identity`, `R_early_identity`, `A_canonical`, `R_canonical`, `A_identity`, `R_identity`, `R_subgroup` |
| Structured stage kills | 12/12 | 12/12 `TARGET_TEST_FAILURE` |
| Unexplained survivors | 0 | 0 (no `UNEXPLAINED_SURVIVOR`, `UNCLASSIFIED_BEHAVIOR` or `BLOCKED`) |
| Forbidden dependency features | 0 | 0 (`cargo metadata` feature graph and compiler lines) |
| Baseline panics | 0 | 0 |

Two further checks, beyond the runner's own:

- **Every row, not only the counts.** For all 14 exact variants, the compiled per-vector stream
  (`exact_<name>.jsonl`) is identical, row for row, to the archive's mathematical model
  (`model_normal/<name>.model.jsonl`): 12,894 rows, 0 differences. This includes `equation`,
  whose classification the runner bases on the count of 262 only. The external report asked for
  exactly this check.
- **Structured runs and thread interleaving.** All 12 structured mutants were classified
  `TARGET_TEST_FAILURE`, so the interleaving of `--nocapture` panic output that the external
  report warned about did not produce a false `UNCLASSIFIED_BEHAVIOR` on this 4-CPU run.
  Single-run evidence; it is not shown to be impossible.
- **Build configuration.** Every build used `--cfg curve25519_dalek_backend="serial"` and
  `-C target-cpu=generic`, with no `target-feature` (`check_flags` on every run, and
  `compiler_flags` on both dalek crates).

## 5. The same 921 vectors through this repository's canonical boundary (Measured)

The runner qualifies the archive's standalone crate `rust_exact`, not this repository's code.
`canonical-probe/m3_dec05_probe.rs.txt` was run as a scratch test in a `git archive` copy of
`kernel/` at `0675603` (the canonical boundary is unchanged since `53bb560`); it is not a committed
test.

- It passes each of the 921 rows through two paths of `woven_kernel::strict`:
  - `conformance::evaluate_bytes`;
  - the production path, `admit_public_key` then `verify_admitted_bytes`.
- **Result** (`canonical-probe/probe.out`): `vectors=921 conformance_mismatches=0
  production_mismatches=0 panics=0`.
- **Reasons.** `canonical-probe/reasons.tsv` gives the canonical reason for each row: 237 `OK`,
  262 `EQUATION`, 118 `A_Y_OUT_OF_RANGE`, 118 `R_Y_OUT_OF_RANGE`, and the other clauses.
- **Negative control** (`canonical-probe/probe-negative.out`): one label flipped (unique575 row 0)
  fails the probe with exit 101 and exactly one mismatch on each path.
- **Inputs.** The three TSV files, unchanged from the archive, have these sha256 values:

  | File | sha256 |
  |---|---|
  | `original_173.tsv` | `17e9d0d4…a109230613` |
  | `unique_173.tsv` | `4eb5091e…80474df` |
  | `unique_575.tsv` | `1d6f85a4…71f4d18c6` |

## 6. What this does and does not establish

- **Measured:**
  - the standalone candidate meets every gate of the owner's compiled-qualification table on
    rustc 1.97.0;
  - this repository's canonical boundary gives the same verdict on the same 921 inputs;
  - both use the serial backend of the vendored curve25519-dalek 5.0.0.
- **The 8 "equivalent" mutants** each remove a guard that the corpus cannot observe, because
  `verify_strict` and the remaining guards reject the same inputs. On this corpus those guards are
  redundant: the campaign does not show that each one is necessary. That they stay redundant after
  a dependency change (for example to 5.1.0) is not shown. The external report says the same.
  - The canonical boundary does not rely on that redundancy. Its own planted-fault campaign
    catches 15 of 15 faults at their intended reason (`docs/research/probes/m3-boundary/`).
- **Open:**
  - RUSTSEC-2026-0620 stays mitigated, not closed (SEC-EX-2026-001; the 5.1.0 decision is the
    owner's);
  - the toolchain is 1.97.0, the minimum the manifests declare, not a separately reviewed newer
    compiler;
  - protocol-level adversarial tests over each path's real signed bytes (the report's integration
    item 3) are not done here;
  - nothing in this run is hosted CI or an independent operator's run.
- Production remains NO-GO.

## 7. Files

- `environment.txt`, `runner.fix.diff`, `fix_control.out`.
- `provenance.out`: the section 1 and 3 checks, recomputed:
  - the archive hash, size and entries;
  - the 17 manifests;
  - the 15 `semantic.py` outputs against `model_normal/`;
  - the 24 vendored crates against the registry cache.
- `first-run/`: console and report of the run as supplied.
- `fixed-run/`: console, report, `audit.out` (the row comparison), `test_reporting.out`.
- `canonical-probe/`: the probe's source, its output, its negative control and per-row reasons.
- **The full results directory** (both runs' raw compiler logs, per-vector JSONL, the model output
  and consoles) is `m3-dec05-runner-results.tar.gz`, sha256
  `7a0f75f6dcc46ef1deefd7a6453dce72143c5ab29b44a948caa86fe6077a30bf` (2,342,660 bytes). It was
  delivered to the owner and is not committed.
- To reproduce:
  1. Extract the archive into an empty directory.
  2. Apply `runner.fix.diff` to `hunt/m3_dec05_next/runner.py`.
  3. From another directory, run
     `unshare -n python3 -E -s -B -W error::ResourceWarning <ROOT>/hunt/m3_dec05_next/runner.py <new out dir>`.

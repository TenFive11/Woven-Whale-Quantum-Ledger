# curve25519-dalek 5.1.0: qualification register for ruling 1 (2026-12-06)

The owner's final M3 ruling of 2026-12-06 (ruling 1) accepts the named 5.1.0 deviations in
principle. It keeps the dependency-age gate, with no bypass, and lists the conditions that must be
confirmed before `=5.1.0` is adopted. This register maps each condition to its evidence or to a
named gap.

**Result: every condition is met as of 2026-12-06 except the age gate, which refuses until
2026-12-13T06:38:12Z. The pin is HELD.** Two conditions are time-bound and must be repeated at
adoption: the advisory review (zero new advisories) and the registry record (not yanked, same
checksum). The repository's `kernel/Cargo.toml`, `kernel/Cargo.lock` and
`kernel/expected_features.txt` were not written (`logs/tracked_before.out`,
`logs/tracked_after.out`, `logs/main_kernel_clean.out`).

Labels:
- **Measured**: a log in this directory, or in the INT directories cited.
- **Argued**: read from source by the controller.
- **Open**: not established.

## 1. The conditions

| # | Ruling 1 condition | Status | Evidence |
|---|---|---|---|
| 1 | The reviewed registry artefact and its package checksum | **Met (Measured), to repeat at adoption** | See §2.1 |
| 2 | A complete reviewed diff inventory | **Met: complete (Measured) and reviewed by the controller (Argued)**. No independent second review is recorded | See §2.2 |
| 3 | Exact campaign parity, including mismatch and panic identities | **Met (Measured)** | See §2.3 |
| 4 | All 12 compiled structured mutations under 5.1.0, on their own | **Met (Measured)**: 12 of 12, plus the structured baseline | See §2.4 |
| 5 | The actual resolved feature graph and the full workspace offline closure | **Met (Measured)** | See §2.5 |
| 6 | A current advisory review | **Met as of the advisory-db of 2026-12-05 (Measured); to repeat at adoption** | See §2.6 |
| 7 | An explicitly qualified backend configuration | **Met (Measured)**: serial only | See §2.7 |
| — | The 14-day dependency-age gate | **Refuses** until 2026-12-13T06:38:12Z (Measured) | See §2.8 |
| — | Prohibited: unrelated dependency upgrades | **None** (Measured): the lock diff is one package | `logs/lock_diff.out`, `logs/metadata_dalek.out` |
| — | Prohibited: removal of strict admission guards | **None**: no repository source changes; the strict suites pass on 5.1.0 | `logs/test_registry.out` (`strict_no_bypass` 13/13, `strict_corpus`, `strict_message_types`) |
| — | Prohibited: unexplained semantic changes | **None found.** Every changed file is classified, and the serial-path refactors are Argued to preserve semantics and Measured consistent (identical outputs) | `../m3-int-01/README.md` §2 to §4 |

## 2. Evidence

### 2.1 Registry artefact and checksum

**Measured.** The package checksum is `94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f`
and it agrees across six sources:
- the crates.io index and a fresh download (`../m3-int-07/provenance.out`);
- the registry-cache crate (`../m3-int-01/README.md` §1);
- the lock (`logs/lock_diff.out`);
- the vendored package (`logs/vendor_dalek_checksum.out`);
- the crates.io API queried today: same checksum, not yanked, created 2026-11-29T06:38:12Z
  (`registry_now.out`).

The package is bound to upstream commit `d0d2dd78` on `main`; the files are identical apart from
packaging (`../m3-int-01/README.md` §1).

**Open**: there is still no upstream release tag. Provenance rests on the commit binding, as the
owner allowed.

### 2.2 Diff inventory

- `../m3-int-01/dalek-5.0.0-to-5.1.0.diff` (`diff -ruN`, sha256 `561a7cf5…14dd`) has 30 files.
- `diff_inventory.out` (`tools/diff_inventory.py`) checks that the hunk audit table in
  `../m3-int-01/README.md` §2 gives every file exactly one class: **30 of 30**.
- **Negative control** (`diff_inventory.negative_control.out`): the same check on that README as
  committed at b5314e8 found 2 files unclassified. The table named them only as
  `.../vartime_triple_base.rs`. That cell now names both paths exactly; their class (N + M) and line
  counts are unchanged.
- Named-function identity: 20 of 20 targets are identical, and the controls show as changed
  (`../m3-int-01/named_functions.out`).

The classification is the controller's reading (Argued). Line counts per file are in
`diff_inventory.out`.

### 2.3 Campaign parity, including mismatch and panic identities

- **Rows (INT-02, `../m3-int-02/audit_rows.out`).** v500 and v510 agree row for row in all 14
  exact campaigns, 921 rows each. That includes every per-input outcome, for example the 40 panics
  of `length_guard`. The audit has a negative control.
- **Failure identity (`structured_evidence.out`, `tools/structured_evidence.py`).** For each of
  the 27 build campaigns (14 exact, 13 structured), these are equal between 5.0.0 and 5.1.0:
  - the cargo exit status;
  - the set of failing tests;
  - the list of panic sites (file:line:column).

  The two non-build records (the rustc version query, and `exact_baseline_smoke`, which reruns
  `cargo test --lib` in exact_baseline's built target directory) have equal exit statuses.
- **Negative control (`structured_evidence.negative_control.out`).** On a copy of the records, two
  edits were made: one structured campaign's compiled version was changed to 5.0.0, and one failing
  test was removed from another. Both were reported and the check exited 1.

### 2.4 The 12 structured mutations under 5.1.0, on their own

`structured_evidence.out`, rows `structured_*`. Each of these 13 campaigns, on its own record:
- compiled `curve25519-dalek v5.1.0` and no other version (cargo's own `Compiling` line);
- had cargo metadata resolve 5.1.0;
- failed its target tests with the same identity as under 5.0.0.

The 13 campaigns are the structured baseline plus 12 mutations:
- reject_all, accept_all;
- oversize_A, oversize_signature;
- remove_field_range, remove_reencoding, remove_identity, remove_subgroup;
- remove_A_admission, remove_R_admission;
- remove_scalar, remove_equation.

Results: the baseline passes (rc 0), and all 12 mutations are TARGET_TEST_FAILURE (rc 101). The
raw lines, including each campaign's cargo-metadata resolved version (13 of 13 resolve 5.1.0 under
v510 and 5.0.0 under v500), are in `structured_records.excerpt`, for example `v510/structured_remove_scalar.stderr:
Compiling curve25519-dalek v5.1.0`, its failing `strict::tests::scalar_boundaries` and panic site
`src/strict.rs:57:13`.

The records are the INT-02 run: its consoles, `rc.txt` and both `report.json` files are
byte-identical to those committed in `../m3-int-02/results/`. `int02_records.SHA256SUMS` lists every
raw record file of both profiles. The raw files (19 MB) are not committed.

### 2.5 Feature graph and full workspace offline closure

`tools/dryrun.sh`: a copy of `kernel/` (without `target/`) with the one manifest line changed to
`=5.1.0`, then `cargo update -p curve25519-dalek --precise 5.1.0 --offline`.

- **Manifest** (`logs/manifest_diff.out`): one line.
- **Lock** (`logs/lock_diff.out`): one package, its version and checksum.
- **Resolved graph** (`logs/metadata_dalek.out`, `tools/metadata_summary.py`):
  - 56 packages on both sides.
  - curve25519-dalek has the features `digest`, `precomputed-tables` and `zeroize`, on both
    versions.
  - ed25519-dalek 3.0.0 has `default`, `fast` and `zeroize`.
  - No package has `legacy_compatibility`.
  - Only 3 packages differ, and only by the curve25519-dalek version: the crate itself, and the
    dependency edge from ed25519-dalek and from woven-kernel.
- **Feature tree of the whole workspace**
  (`cargo tree --workspace -e features,normal,build,dev --target all`, `logs/features_workspace_*`):
  - 181 lines each.
  - They differ in exactly 2 lines.
  - With only `curve25519-dalek v5.0.0` renamed to `v5.1.0`, they are identical.
  - `kernel/expected_features.txt` (woven-witness only) therefore needs exactly its 2 version lines
    regenerated at adoption (`../m3-int-07/features_tree_diff.out`).
- **Offline closure.** `cargo vendor --locked --offline` put all 53 registry packages of the lock in
  a vendor directory. The other 3 of 56 packages are the workspace members. Then, with an empty
  `CARGO_HOME` whose only source is that directory, and `[net] offline = true`:
  - `cargo build --locked --offline --release --workspace --all-targets`: exit 0
    (`logs/offline_build_release.out`; `off` in the logs is that environment);
  - the crash-barriers build: exit 0;
  - `cargo clippy --workspace --all-targets -- -D warnings`: exit 0;
  - the built `woven-witness --build-info` runs (`logs/offline_build_info.out`).
- **Tests on the 5.1.0 lock** (`tools/worktree_tests.sh`), in a detached worktree of the whole
  repository, removed afterwards:
  - `logs/test_registry.out`: **221 passed, 1 failed, 2 ignored**. The failure is
    `features_match_record`, the expected record mismatch above, the same as INT-07.
  - `logs/test_vendored.out` (vendored and offline): 220 passed, 2 failed, 2 ignored. The extra failure is
    `strict_no_bypass::negative_controls_non_registry_sources_patch_and_replace`. That negative
    control builds a `file://` git fixture, which an offline cargo home cannot check out
    ("you are in the offline mode"). It is an artefact of the offline harness, not of 5.1.0.
- **A run that is not evidence of 5.1.0 behaviour** (`logs/offline_test.out`, 212 passed and 10
  failed). It ran on the `kernel/`-only copy in the scratch directory, which caused 9 of the
  failures:
  - 5 tests read files outside `kernel/` (the corpus, the M1 vectors, the runner);
  - 3 store tests could not start their unprivileged child under that path;
  - 1 is the `file://` fixture above.

  The worktree runs replace it. It is kept for completeness.

### 2.6 Advisory review

`kernel/check_advisories.py` against the RustSec advisory-db at
`7720381ba9643c278c87f0a39c94c5e129d1522d` (2026-12-05), fetched today. INT-07 used `8cfccd2c` of
2026-11-30.
- 5.1.0 lock: 1,597 advisories read, **clean**, 53 packages (`logs/advisories_510.out`).
- Control, the canonical 5.0.0 lock: RUSTSEC-2026-0620, exit 1 (`logs/advisories_500_control.out`).
- The db still lists RUSTSEC-2024-0344 and RUSTSEC-2026-0620 for curve25519-dalek, and
  RUSTSEC-2022-0093 for ed25519-dalek. None affects 5.1.0 or 3.0.0.

"Zero new advisories" must be checked again on the day of adoption.

### 2.7 Backend configuration

The qualified configuration is:
- the **serial** backend, selected by `kernel/.cargo/config.toml`
  (`--cfg curve25519_dalek_backend="serial"`);
- no `RUSTFLAGS` override;
- no AVX-512 and no native-CPU flags (SEC-EX-2026-001 stays in force).

`check_backend.py --from-dir <copy> --scan-outputs <offline target> -- --release`:
`clean: backend serial for 1 of 1 resolved curve25519-dalek copies (5.1.0)`, and every scanned build
output says serial (`logs/check_backend.out`).

The AVX-512 IFMA path, the only one the RUSTSEC-2026-0620 fix changes, is **not** qualified, and is
not compiled (`../m3-int-07/README.md` step 5).

### 2.8 The age gate

`kernel/check_lock_age.py` on the 5.1.0 lock: `OFFENDER TOO NEW curve25519-dalek 5.1.0 (age 7
days)`, exit 1 (`logs/lock_age_510.out`). The other 52 registry packages pass. The gate opens 14 days
after 2026-11-29T06:38:12Z, at **2026-12-13T06:38:12Z**. It is not bypassed.

## 3. Adoption, after the gate (not done)

Done on 2026-12-13 (Gate B), at `a3dabda`: `adoption/README.md`. The steps below are kept as
written.

1. Confirm the gate passes: `python3 -I kernel/check_lock_age.py` on the 5.1.0 lock, exit 0.
2. Refresh the advisory-db and run `check_advisories.py` on the 5.1.0 lock. It must be clean, and
   any advisory newer than 7720381 must be reviewed.
3. Repeat `tools/registry_now.py`: same checksum, not yanked.
4. Failing first: with the manifest line and the lock changed, `features_match_record` fails on the
   two version lines. Then regenerate `kernel/expected_features.txt` by its documented `cargo tree`
   path, and only those 2 lines may change.
5. Run `kernel/check_backend.py`, `kernel/check_offline_build.sh`, the full kit and the
   contract-reviewer, then commit the manifest, the lock and the record together.

## 4. Reproduce

```
docs/research/probes/m3-qual-510/tools/dryrun.sh <repo> <new work dir> <advisory-db checkout> <logs>
docs/research/probes/m3-qual-510/tools/worktree_tests.sh <repo> <new worktree path> <work dir> <logs>
python3 -I docs/research/probes/m3-qual-510/tools/structured_evidence.py <INT-02 results dir>
python3 -I docs/research/probes/m3-qual-510/tools/diff_inventory.py \
  docs/research/probes/m3-int-01/dalek-5.0.0-to-5.1.0.diff docs/research/probes/m3-int-01/README.md
python3 -I docs/research/probes/m3-qual-510/tools/registry_now.py 94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f
```

- `dryrun.sh` needs a warm cargo registry cache and crates.io access (for the age check only).
- The worktree for `worktree_tests.sh` must be on a world-traversable path (`/var/tmp` here),
  because the store tests drop privileges.
- The logs replace machine paths with `<repo>`, `<work>`, `<wt>`, `<scratch>` and `<advisory-db>`.

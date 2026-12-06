# M3-INT-07: engineering qualification of curve25519-dalek 5.1.0 (2026-12-06)

**Result: qualification, not adoption.** In a throwaway worktree of 6f5a3c7, with the repository's
enforced serial configuration, curve25519-dalek 5.1.0 builds, lints clean, passes every suite run
here, and gives byte-identical output to the canonical 5.0.0 build on all 3,028 corpus vectors
(conformance and `--production` paths). The advisory check is clean on the 5.1.0 lock. One check
failed, and it is the expected one: `features_match_record` compares the feature tree with
`kernel/expected_features.txt`, which records the version string `curve25519-dalek v5.0.0`. Nothing
in the canonical tree was changed: the main checkout's `kernel/Cargo.lock`, `kernel/Cargo.toml` and
`.cargo` configs are untouched, and the worktree has been removed (`worktree_remove.out`).

Scope: the owner's ruling of 2026-12-06 approves engineering qualification of 5.1.0 (the
RUSTSEC-2026-0620 fix). Promotion into the canonical lock remains conditional and is the owner's
decision. Method: the one in `../sec-ex-2026-001/README.md`, repeated for 5.1.0.

Labels: **Measured** (a log in this directory), **Argued** (reasoning from source or records),
**Open** (not established here).

## Setup

- Worktree: `git worktree add --detach /var/tmp/m3-int-07-wt HEAD` at
  6f5a3c79c414919908a8a46e0ac52c4a98e7ef7a. No branch was created. Logs show it as `<wt>`, the main
  checkout as `<repo>` and this session's scratch directory as `<scratch>`.
- Each log starts with its command, its working directory, the worktree's commit and
  `git status --porcelain`, the UTC start time, the CPU count, the kernel, the uid (0) and the load
  average. Each log ends with the exit status and duration. `runs.tsv` lists every command with its
  exit code and log file. `tools/` holds the helper scripts that produced the logs (`run.sh` is the
  logging wrapper).
- `environment.txt`: host, rustc/cargo 1.97.0, Python 3.13.18 (OpenSSL 3.5.9) and 3.12.3
  (OpenSSL 3.0.13), lock and corpus sha256s, and the sha256 of every binary from both versions.
- No `RUSTFLAGS`, `CARGO_*RUSTFLAGS`, `RUSTC*` or `CARGO_CFG_*` variable was set, except in the
  secondary build below.
- The main checkout's HEAD moved from 6f5a3c7 to f85b387 during these runs (another session's commit
  at 14:58:32Z). f85b387 changes nothing under `kernel/`
  (`git diff --quiet 6f5a3c7 HEAD -- kernel`). So the 5.0.0 binaries built in the main checkout are
  the 6f5a3c7 kernel.

## Deviation: the manifest pin (Measured)

`cargo update -p curve25519-dalek --precise 5.1.0` is refused on the unchanged tree
(`cargo_update_precise.out`, exit 101):

```
error: failed to select a version for the requirement `curve25519-dalek = "=5.0.0"`
candidate versions found which didn't match: 5.1.0
location searched: crates.io index
required by package `woven-kernel v0.1.0 (<wt>/kernel/woven-kernel)`
```

The workspace pins `curve25519-dalek = { version = "=5.0.0", default-features = false }` (M3-07,
the strict boundary's direct edge). In the **worktree only**, that line was changed to `=5.1.0`
(`manifest_pin.diff.out`), and the update then succeeded (`cargo_update_precise_after_pin.out`:
`Updating curve25519-dalek v5.0.0 -> v5.1.0`). An adoption would need this manifest line as well as
the lock change.

## Step 1: lock, provenance, features (Measured)

| Log | Result |
|---|---|
| `lock_diff.out` | The **whole** lock diff is one package: `curve25519-dalek` `5.0.0` → `5.1.0`, checksum `b5eed333…bc23` → `94c1aa5a…516f`. Its dependency list does not change, and no other package is added, removed or changed. Lock sha256 `5839c220…a0c3` → `50421bed…dbdd6` |
| `provenance.out` | Sparse index today: 5.1.0 `cksum 94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f`, not yanked, rust_version 1.85.0. A fresh `.crate` download into a new scratch directory: sha256 `94c1aa5a…516f`, 366,637 bytes. **Index, download, lock and the SEC-EX record all agree.** The cargo cache copy (2026-11-30, from the scout build) has the same sha256. ed25519-dalek 3.0.0 in the index requires `curve25519-dalek ^5.0.0`, so 5.1.0 satisfies it |
| `registry_src_check.out` | Cargo does not re-verify sources it has already unpacked. The unpacked `~/.cargo/registry/src/.../curve25519-dalek-5.1.0` (from 2026-11-30) was compared with `diff -r` against a fresh `tar -x` of the verified crate: **identical**, 78 files (plus cargo's `.cargo-ok`) |
| `metadata_features.out` | `cargo metadata --locked --offline`: one copy of each crate. curve25519-dalek 5.1.0 has `['digest', 'precomputed-tables', 'zeroize']`; ed25519-dalek **3.0.0** has `['default', 'fast', 'zeroize']`. **`legacy_compatibility` is absent from both** (0 copies). Dependency edges are unchanged |
| `metadata_features_canonical500.out` | Control (5.0.0): the same features and the same edges |
| `cargo_fetch.out` | `cargo fetch --locked`: exit 0 |

## Step 2: build, lint, tests, backend checks, planted faults (Measured)

| Log | Result |
|---|---|
| `wt_build_release.out`, `wt_build_barriers_release.out` | `cargo build --locked --release`, and the crash-barriers build as witness.yml runs it (`-p woven-witness --features crash-barriers --target-dir target/barriers`): exit 0, `Compiling curve25519-dalek v5.1.0` |
| `wt_clippy.out`, `wt_clippy_barriers.out` | `cargo clippy --locked --all-targets -- -D warnings` (and the same for crash-barriers): exit 0, no warnings |
| `wt_cargo_test.out` | `cargo test --locked`: **exit 101**. It stops at the first failing test binary, `policy`, at `features_match_record` (verbatim below) |
| `wt_cargo_test_no_fail_fast.out` | The same with `--no-fail-fast`, so the whole workspace runs: **221 passed, 1 failed (`features_match_record`), 2 ignored**. `strict_no_bypass` 13/13, `backend_policy` 3/3, `strict_corpus` 2/2, `strict_message_types` 2/2, woven-kernel lib 30/30, the other 5 `policy` tests and every store test pass |
| `canonical_cargo_test_control.out` | Control, the main checkout (5.0.0): 222 passed, 0 failed, 2 ignored |
| `wt_cargo_test_barriers.out` | crash-barriers `cargo test --no-fail-fast`: 119 passed, 1 failed (`features_match_record`, same diff), 2 ignored |
| `features_tree_diff.out` | The `cargo tree -e features` output that `policy.rs` reads, against `expected_features.txt`: 126 lines each. They differ in exactly 2 lines, and with only `curve25519-dalek v5.0.0` renamed to `v5.1.0` (in memory) they are **identical**. The resolved feature set is unchanged |
| `wt_check_backend_{kernel,barriers,debug,root,scan_outputs}.out` | `check_backend.py` on the release, crash-barriers release, debug and repo-root builds, and with `--scan-outputs` over both target dirs: `clean: backend serial for 1 of 1 resolved curve25519-dalek copies (5.1.0)`, exit 0. Every scanned build output says `serial` |
| `canonical_check_backend.out` | Control, the main checkout: `clean: backend serial for 1 of 1 ... (5.0.0)` |
| `wt_test_check_backend.out` | `test_check_backend.py`: 39 tests OK (this includes its real-build positive and avx512 negative controls, which run on the 5.1.0 lock) |
| `wt_test_run_strict_faults.out` | `test_run_strict_faults.py`: 11 tests OK |
| `wt_strict_faults.out` | `run_strict_faults.py <wt> <scratch>/strict-faults/work`: the unpatched copy passes 14 of 14 direct selectors and the corpus; each fault ends `=> CAUGHT`; **`15 of 15 strict faults caught at their intended reason`**, runtime 54 s, exit 0 |
| `wt_strict_faults_dalek_version.out` | The fault copies used the 5.1.0 lock and compiled the `curve25519-dalek-5.1.0/` sources, with the `serial` backend |

The one failure, verbatim (`wt_cargo_test.out`):

```
thread 'features_match_record' (13107) panicked at woven-witness/tests/policy.rs:110:5:
feature tree differs from expected_features.txt
extra: [
    "curve25519-dalek v5.1.0",
    "curve25519-dalek v5.1.0 (*)",
]
missing: [
    "curve25519-dalek v5.0.0",
    "curve25519-dalek v5.0.0 (*)",
]
```

**Argued:** this failure is a record mismatch and not a regression. The check pins the dependency
graph, including the versions, on purpose, and `features_tree_diff.out` shows that nothing else
differs. Adoption would regenerate that record through its documented `cargo tree` path. The SEC-EX
README already lists "the expected-features version lines" among the adoption steps. Under the task
rules, neither the record nor the test was edited.

## Step 3: Python suites against the 5.1.0 binaries (Measured)

Each suite ran with `python3 -I` (never `-O`) from a fresh temp directory under `<scratch>`. The
binary variables named the worktree's 5.1.0 serial release builds: `WOVEN_STRICT_DIFF_BIN`,
`KERNEL_DIFF_BIN`, `WOVEN_WITNESS_BIN` and `WOVEN_WITNESS_BARRIER_BIN`.

| Log | Result |
|---|---|
| `wt_suite_test_ed25519_strict_rust.out` | 12 tests OK (every vector's verdict and reason match the model, legacy-arm measurements, the production path, the malformed-line fail-closed test) |
| `wt_suite_test_ed25519_strict_protocol.out` | 16 tests OK, no arm skipped |
| `wt_suite_test_ed25519_strict_mixed.out` | `nice -n 19`, `-W error::ResourceWarning`: 11 tests OK (87 s) |
| `wt_suite_test_kernel_parity.out` | `WOVEN_ED25519_BACKEND=openssl`, `KERNEL_DIFF_BIN=<wt>/.../woven-diff`, `-W error::ResourceWarning`: 80 tests OK. Hand-written: 72 compared. Captured: 1,368. Mutated (seed 20261128): 22,120. **0 disagreements** in each. 12,966 mutated and 1,368 captured receipt signatures were checked against libcrypto. These are the same figures as SEC-EX `green_parity` |
| `wt_suite_test_witness_m2_frozen.py31{3,2}.out` | 5/5 OK on both |
| `wt_suite_test_history.py31{3,2}.out` | 24/24 OK on both |
| `wt_suite_test_witness_m2.py31{3,2}.out` | 10/10 OK on both. The known-flaky `TestReachability.test_unreachable_witness_is_a_harness_error` **passed** on both, so no rerun was needed |
| `wt_suite_test_witness_m2_wire.py31{3,2}.out` | 144 OK; `N_total=88 N_exact=44 N_accepted=44 N_unexpected=0` (3.13), `N_exact=39 N_accepted=49` (3.12), the same as SEC-EX |
| `wt_suite_test_witness_m2_crash.py31{3,2}.out` | 95 OK; `N_total=75 N_exact=68 N_accepted=7 N_unexpected=0` on both, the same as SEC-EX |
| `wt_suite_test_witness_m2_interop.py31{3,2}.out` | 30 OK; T10 `N_total=55 N_exact=53 N_accepted=2 N_unexpected=0` on both. Every concurrency class has `N_unexpected=0`. Its exact/accepted split varies from run to run, by design |

The witness suites ran as the SEC-EX README ran them: as root, one after another, with `nice -n 19`
and `-W error::ResourceWarning`, on 3.13 and 3.12 (`tools/m2.sh`). Load average was about 1 to 2 on
4 CPUs.

## Step 4: version differential, 5.0.0 vs 5.1.0, both serial (Measured)

`differential_500_vs_510_serial.out` (`tools/differential.py`):

- Input: all 3,028 vectors of `verification/ed25519_strict/corpus.json` (sha256 `02d89ae2…8005`;
  23 text-layer vectors). Each stdin line is built exactly as `test_ed25519_strict_rust.py`'s
  `vector_line` builds it. The stdin has 3,028 lines (sha256 `5ba4ed60…983e`).
- Binaries: 5.0.0 `<repo>/kernel/target/release/woven-strict-diff` (`09b99fb2…caed`, rebuilt by
  `canonical_build_release.out` and shown serial by `canonical_check_backend.out`), and 5.1.0
  `<wt>/kernel/target/release/woven-strict-diff` (`56190129…b203`).
- **Conformance path: IDENTICAL** (stdout, stderr and exit status byte for byte). 3,028 lines, 2,206
  accepted, stdout sha256 `3999b73c…ce9e` from both.
- **`--production` path: IDENTICAL.** The same 3,028 lines, also `3999b73c…ce9e`. On this corpus the
  production output equals the conformance output, for both versions.
- `--policy`, `--reasons`, `--clauses`: IDENTICAL.

## Step 5 (secondary, OUTSIDE THE CONFIGURED POLICY): 5.1.0 with default backend selection

This is a measurement only. It is not a policy pass, and it was not run through `check_backend.py`.

- `secondary_default_backend_build.out`: in the worktree, `env RUSTFLAGS= cargo build --locked
  --release -vv -p woven-kernel --bin woven-strict-diff --target-dir <scratch>/default-target`. An
  empty `RUSTFLAGS` replaces `build.rustflags` from both `.cargo/config.toml` files. This is the
  override mechanism `test_check_backend.py` uses: it sets `RUSTFLAGS`. The build script then
  printed `cargo:rustc-cfg=curve25519_dalek_backend="simd"` (Measured).
- `host_cpu_flags.out`: the host has `avx2`, `avx512ifma` and `avx512vl`.
- **Argued, from the 5.1.0 source (`build.rs`, `src/backend.rs`):** the automatic choice is
  `avx512` only if the compile-time target features include `avx512ifma` and `avx512vl`. A default
  x86_64 target does not, so the choice is `simd`. In that build, `get_selected_backend()` can
  return AVX2 or serial at run time. The AVX-512 IFMA path is compiled only under the `avx512` cfg.
  So this measurement exercised the AVX2 vector backend, **not** the AVX-512 code that 5.1.0 fixes.
- `secondary_differential_500_serial_vs_510_default.out` and
  `secondary_differential_510_serial_vs_510_default.out` (binary `8bc20aae…26c4`): **IDENTICAL** on
  the conformance and `--production` paths and on `--policy`, `--reasons` and `--clauses`, against
  both serial builds.

## Step 6: advisory review (Measured)

The method is the SEC-EX one: `python3 -I kernel/check_advisories.py <Cargo.lock> <advisory-db>`,
using the local advisory-db checkout at 8cfccd2c20916f01964332b40623bc7cb8e1f211 (committed
2026-11-30). That is the same commit the SEC-EX logs used.

| Log | Result |
|---|---|
| `advisories_510.out` | 5.1.0 lock: `read 1571 advisories`, `clean 53 packages, db 8cfccd2c…`, **exit 0** |
| `advisories_500_control.out` | Control, the canonical lock: `RUSTSEC-2026-0620 curve25519-dalek 5.0.0`, exit 1 |
| `advisory_0620_text.out` | RUSTSEC-2026-0620: `patched = [">= 5.1.0"]`, `arch = ["x86_64"]`. The db's other advisories for these crates are RUSTSEC-2024-0344 (curve25519-dalek) and RUSTSEC-2022-0093 (ed25519-dalek). The checker finds that neither affects 5.1.0 or 3.0.0 |

## What this does not establish (Open)

- **No upstream tag.** There is still no `curve25519-5.1.0` tag. The caller rechecked today; this
  run did not query GitHub. Provenance rests on the index checksum, the download, the lock and the
  content comparison recorded in SEC-EX against the `main` commit d0d2dd78 (whose `gpgsig` is still
  unverified).
- **The owner's external 921/25 runner was not rerun.** It vendors 5.0.0 and needs a separately
  reviewed configuration (claim c135).
- **No line-by-line source review** of the 20 changed `src/` files between 5.0.0 and 5.1.0. Only the
  issue-934 fix was read in SEC-EX. The ruling's "dependency review" condition is still owed.
- **The advisory db is from 2026-11-30.** It was not refreshed, because this task allowed network
  access to crates.io only. An advisory published after 8cfccd2c would not show here.
- **The AVX-512 backend was not exercised** by any build here (serial by policy; the secondary
  build is `simd`/AVX2). Neither the fix's effect nor its absence is measured on the AVX-512 path.
- The differential shows identical behaviour on the 3,028-vector corpus. It does not prove
  equivalence on all inputs.
- Hosted CI was not observed. These are local runs on one host (4 CPUs, rustc 1.97.0).
- **Promotion is the owner's decision.** Adoption would need the lock change, the `=5.1.0` manifest
  pin, the regenerated `expected_features.txt` version lines and the lock-age/exception records. None
  of these were made.

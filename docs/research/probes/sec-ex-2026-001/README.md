# SEC-EX-2026-001: RUSTSEC-2026-0620 in curve25519-dalek 5.0.0 (2026-11-30)

**Result: 5.1.0 is NOT adopted. The serial-backend mitigation and its checks are in place
(commit 315c469). The advisory check still fails, because a mitigation does not remove the
advisory.** The crate's registry checksum and its contents match the upstream source. But the
owner's ruling names the upstream tag as one of the two provenance checks, and upstream has no
`curve25519-5.1.0` tag (checked twice on 2026-11-30, 16:40Z and after the GREEN runs). Whether
the matching commit can stand in for the tag is a decision for the owner.

## The ruling (owner, 2026-11-30; `.claude/state.json`, "Phase 3 binding decisions", item 1)

- The 14-day lock-age rule is waived for the verified curve25519-dalek security fix of
  RUSTSEC-2026-0620 only.
- 5.1.0 is adopted once the authentic release is obtained and its provenance is verified against
  the registry checksum and the upstream tag. The dependency review and the regression
  verification still apply.
- Until then, research builds select the unaffected `serial` backend, AVX-512 and uncontrolled
  native-CPU flags are forbidden, and a check of the effective build configuration (including
  environment overrides) covers every resolved copy and has a negative control.
- An unrestricted exception for 5.0.0 was rejected. Scope: the named advisory, reviewed
  dependency changes and research use. **Review no later than 2026-12-13.** Production NO-GO.

## The advisory (advisory-db commit 8cfccd2c20916f01964332b40623bc7cb8e1f211)

`RUSTSEC-2026-0620` (date 2026-11-29, category crypto-failure, `arch = ["x86_64"]`, patched
`>= 5.1.0`, unaffected `< 1.1.0`, upstream issue 934). On the AVX-512 backend, Edwards or
Ristretto computations that include a scalar multiplication with an attacker-chosen point can be
incorrect. The advisory states that the `serial`, `fiat` and `simd` (AVX2) backends are not
affected. For 5.0.0, the AVX-512 backend is selected by `--cfg curve25519_dalek_backend="avx512"`,
or by `target_feature=+avx512ifma,+avx512vl` (or `-C target-cpu=native` on an AVX-512 host) on
rustc ≥ 1.89, and the CPU must also have those features. The advisory's own impact statement for
ed25519-dalek: "_may_ be affected, though, in the worst case, a valid signature under an
attacker-chosen public key would appear as invalid". Before this change the repository's builds
selected `simd` (all six build outputs under `kernel/target`, `green_check_backend_default.out`),
not `avx512`. `check_advisories.py` ignores `arch` and the backend condition, and so fails closed.

## Provenance of curve25519-dalek 5.1.0 (`provenance.out`, `tag_recheck.out`)

| Check | Result |
|---|---|
| crates.io sparse index checksum | `94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f`, not yanked, rust_version 1.85.0 |
| Downloaded `.crate` (static.crates.io, new scratch directory) | sha256 `94c1aa5a…516f`, 366,637 bytes: **matches the index** |
| Registry publication (`created_at`) | **2026-11-29T06:38:12.593196Z**, published by `rozbb` (`github_username_matches: true`); the 14-day rule would admit it from 2026-12-13T06:38:12Z |
| `.cargo_vcs_info.json` | `sha1 d0d2dd7863decd4db8e05d7c575c16cdca94b83b`, `path_in_vcs curve25519-dalek` |
| Upstream commit d0d2dd78 | `refs/heads/main` (and `HEAD`) of dalek-cryptography/curve25519-dalek; "curve: Prep v5.1.0 (#935)", committed 2026-11-29T07:32:49+01:00 (5 min 23 s before publication), with a `gpgsig` header (signature not verified here) |
| **Upstream tag `curve25519-5.1.0`** | **absent.** The newest curve25519 tag is `curve25519-5.0.0` (07bef73f) |
| Contents, crate vs `git archive d0d2dd78 curve25519-dalek` | The only differences are publish artifacts: `.cargo_vcs_info.json`, `Cargo.lock` and `Cargo.toml.orig` exist in the crate only, and `Cargo.toml` is normalised; `Cargo.toml.orig` is byte-identical to upstream `Cargo.toml`. `lean/` (597 files) is upstream only and is listed in `exclude`. The other 74 files are identical |
| Control: crate 5.0.0 (`b5eed333…bc23`, the lock's checksum) vs tag `curve25519-5.0.0` | The same four publish-artifact differences and nothing else |

Nothing from the downloaded sources was executed. The comparison used `tar`, `git archive` and
`diff -rq` on separate scratch directories.

Provenance notes (independent security review, M4):

- **The commit signature was not verified.** d0d2dd78 carries a `gpgsig` header, but no
  signing key was fetched or checked.
- **The 20 changed `src/` files from 5.0.0 to 5.1.0 were not reviewed line by line.** Only the
  fix for issue 934 was read. The ruling keeps "dependency review" as a condition of adoption,
  so that review is still owed.
- The upstream and registry reads went through this session's TLS-intercepting proxy.
- **5.1.0 is already in the shared cargo cache but not in `Cargo.lock`.**
  `~/.cargo/registry/cache/.../curve25519-dalek-5.1.0.crate` (2026-11-30T15:02:48, from the
  dependency scout's scratch build) and its unpacked `src` directory sit beside 5.0.0. No locked
  build can pick it up (`fix_m4_cached_510_locked.out`, on a scratch copy of `kernel/`):
  - `cargo tree --locked -i curve25519-dalek --target all` shows only v5.0.0.
  - `cargo update -p curve25519-dalek --precise 5.1.0 --locked --offline` is refused ("cannot
    update the lock file ... because --locked was passed"), and the lock is unchanged
    (`6dbad79c…ec07`).
  - Even a build without `--locked` still resolves `curve25519-dalek@5.0.0` and leaves the lock
    unchanged.

  Only an explicit `cargo update` without `--locked` (or a manifest change that forces
  re-resolution) could move to the cached 5.1.0. Every documented build and CI step uses
  `--locked`.

The fix for issue 934 is PR 933, merged at a2279ee (`git diff 511e2fb a2279ee -- curve25519-dalek/src`).
In `backend/vector/ifma/field.rs`, `F51x4Unreduced::negate_lazy` subtracts from a bias of 32p
instead of 16p (`p_times(32)`), because a product's limbs can exceed the 16p limbs, and the
subtraction then underflowed. The ifma `edwards.rs` comment changes to match. Two regression tests
were added: `mul_output_fits_negate_lazy_bias`, and `vartime_multiscalar_mul_negate_lazy_regression`
in `edwards.rs` (three prime-order points whose sum came out off-curve). In
`backend/serial/u64/field.rs` the `SIXTEEN_P` constant becomes `p_times(16)`. That is numerically
the same: 16(2^51 − 19) = 36028797018963664 and 16(2^51 − 1) = 36028797018963952, the old
literals. The 5.1.0 CHANGELOG lists this security fix, the new decoders
`CompressedEdwardsY::{decompress_rfc8032, decompress_nist_full}`, `vartime_triple_scalar_mul_basepoint`,
`HalfWidthScalar`, a squaring speed-up and Lean verification of the `serial` backend. 5.0.0 to 5.1.0
changes 20 files under `src/` and the manifest (21 files, 1,858 insertions, 219 deletions). That diff has not
been reviewed beyond the fix.

## The mitigation (commit 315c469)

- `kernel/.cargo/config.toml`: `[build] rustflags = ["--cfg", 'curve25519_dalek_backend="serial"']`.
  Cargo reads this file from the working directory. Every documented build, the CI workflows
  (`working-directory: kernel`), `check_offline_build.sh`, the mutant and fault runners
  (`shutil.copytree` of `kernel/`) and the offline package (`git archive`) run cargo inside
  `kernel/` or a copy of it. A cargo run from elsewhere with `--manifest-path` does not see the file.
- `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS` and any target `rustflags` **replace** `build.rustflags`.
  With any of them set, curve25519-dalek chooses its backend automatically again, and both checks
  below then fail.
- Effect on the graph: `Cargo.lock` is unchanged (sha256 `6dbad79c…ec07`). The `serial` cfg
  removes `curve25519-dalek-derive` and its proc-macro dependencies `syn`, `quote`,
  `proc-macro2` and `unicode-ident` from the woven-witness build graph. `kernel/expected_features.txt`
  was regenerated through the documented `cargo tree` path, with deletions only (24 lines). The
  offline build compiled no proc-macro crate (`green_offline_build.out`; the M2.1 record
  `witness-m2/m21_offline_build.out` compiled `syn` and `curve25519-dalek-derive`).
  curve25519-dalek's `backend::vector` module, which holds its SIMD `unsafe` code, is gated on
  `curve25519_dalek_backend = "simd"` and is no longer compiled.

## The checks

- `kernel/check_backend.py` runs in two steps. (1) Static: it reads each flag source on its own
  (`CARGO_ENCODED_RUSTFLAGS`, `RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_TARGET_*_RUSTFLAGS`, and
  `build.rustflags` and `target.*.rustflags` in every `.cargo/config` and `.cargo/config.toml` from
  `kernel/` up to `/` and in `CARGO_HOME`, and, since the fix wave below, every cargo `--config`
  argument). A source fails if it selects a backend other than `serial` (always if `avx512`),
  names `target-cpu=native` in any spelling (`target_cpu` included), or enables a `+avx512*`
  target feature (`target-feature` or `target_feature`). It also fails if `rustc --print cfg`
  with its flags enables an `avx512` target feature (so `target-cpu=icelake-server` fails too).
  Also rejected: an inherited `CARGO_CFG_CURVE25519_DALEK_BACKEND` (the build script reads it), an
  AVX-512 `CARGO_CFG_TARGET_FEATURE`, `[env]` entries that name curve25519, rustflags or
  `CARGO_CFG_`, and every rustc wrapper or replacement compiler (`RUSTC_WRAPPER`,
  `RUSTC_WORKSPACE_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER`,
  `RUSTC`, `CARGO_BUILD_RUSTC`, and `build.rustc`, `build.rustc-wrapper` or
  `build.rustc-workspace-wrapper` in any config; the last three since the fix wave). On any static
  failure nothing is built. (2) Evidence: it runs `cargo build --locked --message-format=json
  [args]`. Every curve25519-dalek copy in `Cargo.lock` (a version from one source; since the fix
  wave, one version from two sources counts as two copies) must have a `build-script-executed`
  message, and every backend cfg in it must be `serial`. It also checks that nothing outside the lock was built. `--scan-outputs DIR` fails on
  any `avx512` build-script output under a target directory, stale ones included.
- `kernel/test_check_backend.py`: 28 tests. The negative controls cover each flag source, the
  legacy `config` name, a parent directory and `CARGO_HOME`, a named AVX-512 CPU (real rustc),
  inherited cfg variables, wrappers, a malformed config, fixture cargo messages (avx512, one bad
  copy of two, a missing copy, a missing cfg, an unlocked copy) and a fixture build output that
  records avx512. There are also end-to-end runs: the script under prohibited environments exits
  1 before building. A **real build** of curve25519-dalek with
  `RUSTFLAGS='--cfg curve25519_dalek_backend="avx512"'` is rejected from cargo's own messages (its
  build script emits `simd` then `avx512`), and the committed configuration is accepted as `serial`.
- `kernel/woven-witness/tests/backend_policy.rs` runs in every `cargo test` (default and
  crash-barriers): this crate's compile-time cfgs must be exactly `serial` with no `avx512f`,
  `avx512ifma` or `avx512vl` target feature, and the profile's build outputs never `avx512`, with
  at least one `serial` output per resolved copy.

## RED (before `kernel/.cargo/config.toml`; `kernel/` as at e558871, unchanged through 5092f7f; lock `6dbad79c…ec07`)

| Log | Result |
|---|---|
| `red_advisories.out` | `check_advisories.py` exit 1: `RUSTSEC-2026-0620 curve25519-dalek 5.0.0`, 1 finding in 53 packages, db 8cfccd2c |
| `red_check_backend.out` | exit 1: `curve25519-dalek 5.0.0: build selected backend 'simd', not 'serial'`; six recorded outputs, all `simd` |
| `red_test_check_backend.out` | 27 pass, 1 fail: the real-build positive control found `simd` |
| `red_backend_policy_rs.out` | 2 of 3 fail: compiled cfgs `[]` instead of `["serial"]`; no `serial` build output |

## GREEN (after, same tree plus 315c469's changes, before the commit; host 4 CPUs, rustc 1.97.0)

| Log | Result |
|---|---|
| `green_build_{debug,release,barriers_debug,barriers_release}.out` | `cargo build --locked` (and `--release`; `-p woven-witness --features crash-barriers --target-dir target/barriers`): exit 0 |
| `green_clippy_{default,barriers}.out` | `cargo clippy --locked --all-targets -- -D warnings`, both builds: exit 0, no warnings |
| `green_test_default.out` | `cargo test --locked`: 173 passed, 0 failed, 2 ignored (as before); `backend_policy` 3/3, `policy` 6/6 (`features_match_record`), store 18/18 in `kernel/target` |
| `green_test_barriers.out` | crash-barriers `cargo test`: 120 passed, 0 failed; `backend_policy` 3/3, `policy` 6/6, store 24/24 |
| `green_check_backend_{default,release,barriers}.out` | `clean: backend serial for 1 of 1 resolved curve25519-dalek copies (5.0.0)`; no recorded output is `avx512` (the six pre-mitigation outputs say `simd`) |
| `green_test_check_backend.out`, `.py312.out` | 28/28 on CPython 3.13.18 and 3.12.3 |
| `green_offline_build.out` | `check_offline_build.sh`: 53 crates vendored, release build, `--build-info`; exit 0 |
| `green_frozen.py313.out`, `.py312.out` | `test_witness_m2_frozen.py`: 5/5 OK (M1 files and the pinned runner unchanged) |
| `green_parity.py313.out`, `.py312.out` | `test_kernel_parity.py` with `WOVEN_ED25519_BACKEND=openssl` against the serial-built `woven-diff` (sha256 `4cd415c2…2129`): hand-written 72 compared, captured 1,368, mutated 22,120 (seed 20261128), **0 disagreements**; 12,966 receipt signatures equal to libcrypto's |
| `green_npm_check.out` | `npm run check`: PASS 116 FAIL 0 |
| `advisories_after.out` | **still exit 1** (RUSTSEC-2026-0620 curve25519-dalek 5.0.0): expected, and the reason the review date matters |

## Follow-up: builds started at the repository root (commit 2326e6c)

Cargo reads config files from the working directory and its parents, not from the manifest's
directory. So `cargo build --locked --release --manifest-path kernel/Cargo.toml`, run from the
repository root, did not see `kernel/.cargo/config.toml` and selected `simd`. The fix is a
repo-root `.cargo/config.toml` with the same table. `kernel/.cargo/config.toml` stays, because
copies of `kernel/` are built outside the repository (`check_offline_build.sh`, the mutant and
fault runners). A build in `kernel/` reads both files, and cargo joins the arrays: `cargo build -v`
shows the serial `--cfg` twice from the configs plus once from the build script. The build script
still reports `serial`, and duplicate `--cfg` flags are harmless to rustc and to `check_backend.py`.
`check_backend.py --from-dir DIR` checks a build started in DIR.

| Log | Result |
|---|---|
| `red_root_test_check_backend.out` | before the root config: 29 of 30, and `test_repo_root_release_build_evidence` fails with `curve25519-dalek 5.0.0: build selected backend 'simd', not 'serial'` |
| `red_root_check_backend.out` | `check_backend.py --from-dir <repo> -- --release --offline`: exit 1 (simd) |
| `green_root_test_check_backend.python3.out`, `.python3.12.out` | after: 30/30 on both, including the RUSTFLAGS avx512 negative control from the root |
| `green_root_check_backend.out` | `clean: backend serial for 1 of 1` from the root |

## Follow-up: M1 and M2 reruns on the serial binaries (commit 2326e6c)

These ran in a fresh `git worktree` of 2326e6c under `/var/tmp` (uid 65534 can traverse it), as
root, one after another, each from a fresh temp directory, with `nice -n 19` and
`python3 -I -W error::ResourceWarning`, never `-O`. `WOVEN_WITNESS_BIN` and
`WOVEN_WITNESS_BARRIER_BIN` named the worktree's serial release and crash-barriers builds. Each
log is headed by its command, the commit, `git status --porcelain: clean`, the UTC start, the CPU
count, the kernel, the uid (0) and the load average. Paths show as `<repo>` and `<workdir>`.
Nothing needed sudo (uid 0), and strace attached, so every case ran. The machine was shared with
other agents' runs (a TLC process at about 115% CPU; 1-minute load about 4.4 to 4.6 on 4 CPUs).

| Log | Result | M2.1 record (`../witness-m2/m21*_*.out`) |
|---|---|---|
| `wt_build_release.out`, `wt_build_barriers_release.out` | exit 0 | |
| `wt_cargo_test.out`, `wt_cargo_test_barriers.out` | 173 and 120 passed, 0 failed, 2 ignored each; as root, the store tests take their uid-65534 branch | |
| `wt_clippy.out`, `wt_clippy_barriers.out` | `-D warnings`, exit 0 | |
| `wt_check_backend_{kernel,barriers,root}.out` | `clean: backend serial for 1 of 1` (release, barriers release, and from the root) | |
| `wt_suite_test_witness_m2_frozen.py313.out`, `.py312.out` | 5/5 OK | same |
| `wt_suite_test_history.py313.out`, `.py312.out` | 24/24 OK | same |
| `wt_suite_test_witness_m2_wire.py313.out`, `.py312.out` | 144 OK; `N_total=88 N_exact=44 N_accepted=44 N_unexpected=0` (3.13), `N_total=88 N_exact=39 N_accepted=49 N_unexpected=0` (3.12) | same |
| `wt_suite_test_witness_m2_crash.py313.out`, `.py312.out` | 95 OK; `T9 parity: N_total=75 N_exact=68 N_accepted=7 N_unexpected=0` (both) | same |
| `wt_suite_test_witness_m2_interop.py313.out`, `.py312.out` | 30 OK; `T10 interop: N_total=55 N_exact=53 N_accepted=2 N_unexpected=0`; every concurrency class `N_unexpected=0` (both) | same |
| `wt_suite_test_witness_m2.py312.out` | 10 OK (T-ACC, T-PAR, T-RIG) | same |
| `wt_suite_test_witness_m2.py313.out` | **FAILED (failures=1)**: `TestReachability.test_unreachable_witness_is_a_harness_error`, `HarnessError not raised`. The other 9 pass | 10 OK |
| `wt_suite_test_witness_m2.py313.rerun.out` | full rerun: 10 OK | |
| `wt_rerun_unreachable.py313.out` | that test alone, 10 times: 9 OK, 1 FAILED | |
| `wt_unreachable_serial_vs_simd.py313.out` | control: the same test, 30 interleaved runs against the serial binary and against a `simd` build of the same commit (built outside the tree): **serial 18 of 30 FAILED, simd 13 of 30 FAILED** | |
| `wt_m1_mutants.out` | unmutated 72 compared, 0 disagreements; `7 of 7 mutants caught at their intended comparison` | same |
| `wt_faults_selftest.out` | `Ran 44 tests` / `OK` | |
| `wt_witness_faults.out` | the 17 planted faults: each `=> CAUGHT (caught)`, `17 of 17 caught`, `runtime: 2682s`, exit 0 | 17 of 17 (`m21f_witness_faults.out`) |
| `main_rebuild_check_backend.out` | the main checkout's `kernel/target` debug, release and barriers builds, rebuilt from `kernel/` after the root-check run: serial for each | |

**The one failure is a load-sensitive harness race, not a backend effect (Measured, Argued for
the cause).** The test plants a client without a certificate. Under TLS 1.3 the client's
handshake completes first, and then the witness alerts and closes. `client.exchange_bytes`
returns `None`, not `HarnessError`, when the request's `send` fails with an `OSError`
(`verification/witness_m2/client.py:260-265`). So if the witness's alert and close arrive before
the send finishes, the test sees `None`. The rejection path is rustls with ring (ECDSA P-256) and
signs nothing, so curve25519-dalek is not on it. The control fails at a similar rate with `simd`
(13 of 30 against 18 of 30). This is the first recorded failure of this test. The earlier records
ran on a quiet machine, and the current failure rate is a property of this run's load. The test
and the harness are protected verification files and were not changed. This is an open item for
the harness owner.

## Fix wave (independent security review, 2026-11-30)

The review (`.superpowers/sdd/2026-11-30-phase3/sec-ex-review.md`, CHANGES REQUIRED, no STOP)
found that `check_backend.py` missed several overrides. They are now covered:

- **I1:** the wrapper and compiler overrides `CARGO_BUILD_RUSTC_WRAPPER`,
  `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER`, `RUSTC`, `CARGO_BUILD_RUSTC` and `build.rustc`.
- **M1:** cargo `--config` arguments, the `target_cpu` and `target_feature` spellings, and
  `+avx512*` features in every source, including `[target.'cfg(...)'] rustflags`.
- **M6:** same-version copies from different sources. These collapsed into one, which today's
  one-copy lock cannot reach.

| Log | Result |
|---|---|
| `fix_red_review_test_check_backend.out` | before the fix, with `static_findings` taking `cargo_args` and ignoring it: 39 tests, **24 failing**. Each of the four new variables, `build.rustc`; every `--config` case including `build.rustc-wrapper` and `build.rustc-workspace-wrapper`; `target_cpu=native` in three spellings; `target_feature=+avx512*`; the cfg-table control; the two copy-key controls; the end-to-end `--config` run |
| `fix_green_review_test_check_backend.python3.out`, `.python3.12.out` | after: 39/39 on both |
| `fix_green_review_check_backend.out` | `clean: backend serial for 1 of 1` for debug, release, crash-barriers release and the root release build |
| `fix_m4_cached_510_locked.out` | the M4 check above |
| `fix_green_npm_check.out` | `npm run check`: PASS 116 FAIL 0 |

Not changed in this wave:

- **M2:** the negative controls are not wired into CI. Hosted CI is billing-blocked (claims
  c128, c129), and a crypto workflow (`crypto.yml`) is a separate task. CI enforcement today is
  `backend_policy.rs` and `features_match_record` inside `cargo test`.
- **M3 and M5:** see the implementer's report. M5 concerns `wt_rerun_unreachable.py313.out`:
  its `exit status 0` is the loop's, and run 5 inside it FAILED. The simd control binary's
  backend was confirmed only by its build-script message at build time, and that binary has
  been deleted.
- Native-CPU on a non-AVX-512 host: `backend_policy.rs` cannot see it (the flags enable no
  `avx512` feature there). `check_backend.py`'s static step now catches every spelling.

## Not done, and open

- **Adoption of 5.1.0** (lock update, the narrow lock-age exception file, the expected-features
  version lines, the `lock_age.out` entry): withheld under the stop rule, because the tag check of
  the ruling cannot be met. Owner decision: accept the evidence above (index checksum, content
  identity with the signed `main` commit that names the release) in place of the tag, wait for a
  tag, or wait until 2026-12-13, when 5.1.0 also passes the 14-day rule.
- The `gpgsig` on d0d2dd78 was not verified (no GitHub key material fetched).
- Hosted CI is not observed (account billing block, claim c128). The local runs above are the
  evidence. A hosted runner that sets `RUSTFLAGS` (for example `-D warnings`) would drop the
  serial cfg, and `backend_policy.rs` would then fail. That is by design.
- Cargo runs from `kernel/` (or a copy of it) and from the repository root are covered (2326e6c).
  A cargo run started outside the repository with `--manifest-path` reads neither file. The
  backend checks fail on such a build, but the Python suites only consume binaries.
- `kernel/target` keeps the stale pre-mitigation `simd` build-script outputs beside the `serial`
  ones (no `avx512`). `backend_policy.rs` and `--scan-outputs` tolerate them; `cargo clean`
  removes them.
- The cost of `serial` against `simd` was not measured (signing only today; M3 verification
  will be the first hot path).
- `TestReachability.test_unreachable_witness_is_a_harness_error` is flaky under load (above),
  independent of the backend.

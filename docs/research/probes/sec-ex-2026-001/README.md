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
  `kernel/` up to `/` and in `CARGO_HOME`). A source fails if it selects a backend other than
  `serial` (always if `avx512`) or names `target-cpu=native` or an `avx512` target feature, or if
  `rustc --print cfg` with its flags enables an `avx512` target feature (so `target-cpu=icelake-server`
  fails too). Also rejected: an inherited `CARGO_CFG_CURVE25519_DALEK_BACKEND` (the build script
  reads it), an AVX-512 `CARGO_CFG_TARGET_FEATURE`, `[env]` entries that name curve25519 or
  rustflags, and rustc wrappers. On any static failure nothing is built. (2) Evidence: it runs
  `cargo build --locked --message-format=json [args]`. Every curve25519-dalek version in
  `Cargo.lock` must have a `build-script-executed` message, and every backend cfg in it must be
  `serial`. It also checks that nothing outside the lock was built. `--scan-outputs DIR` fails on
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
- `kernel/.cargo/config.toml` covers cargo runs from `kernel/` only (see above).
- The cost of `serial` against `simd` was not measured (signing only today; M3 verification
  will be the first hot path).

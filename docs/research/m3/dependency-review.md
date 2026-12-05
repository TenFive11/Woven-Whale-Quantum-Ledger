# M3-09: dependency review of the strict verification boundary

Scope: the Rust workspace under `kernel/` after the WOVEN-ED25519-STRICT-1 boundary (M3-07,
commits `2bed344`, `c91289d`). Labels: **Measured** (a named run), **Assumed**, **Open**. Measured
on 2026-12-01: first at commit `4c37139`, then after the security review's two fix waves at `8170c3e` and `702ca8b`, on one machine (Linux 6.18.44,
`rustc 1.97.0`).

## 1. What changed

| Item | Before M3 (main `5a5e89c`) | After M3-07 | Evidence |
|---|---|---|---|
| Packages in `kernel/Cargo.lock` | 56 `name =` entries | 56: **no package added or removed** | `git diff 5a5e89c HEAD -- kernel/Cargo.lock`: one line |
| `woven-kernel` dependencies | `ed25519-dalek`, `sha2` | adds a **direct** edge to `curve25519-dalek =5.0.0`, `default-features = false` | `kernel/Cargo.toml` (workspace dependency, with its comment); `kernel/woven-kernel/Cargo.toml` |
| `curve25519-dalek` | 5.0.0, reached only through `ed25519-dalek` | the same 5.0.0 package; one resolved copy | `check_backend.py`: "1 of 1 resolved curve25519-dalek copies (5.0.0)" |
| Feature record `kernel/expected_features.txt` | as on main | unchanged by M3-07 (its 24 deleted lines are SEC-EX-2026-001's serial backend, `315c469`) | `features_match_record` passes in `cargo test` |

**No new dependency was added**, so no owner ruling under the contract's dependency constraint
is needed for M3-07. The direct edge exposes APIs of an already-locked crate
(`CompressedEdwardsY::decompress`, `EdwardsPoint::compress`, `IsIdentity`, `is_torsion_free`,
`Scalar::from_canonical_bytes`); no curve arithmetic is written in the repository.

## 2. Checks on the current tree (Measured)

| Check | Result | Record |
|---|---|---|
| `cargo build --locked --release` | exit 0 | `docs/research/probes/m3-boundary/kernel_regression.out` |
| `cargo clippy --locked --all-targets -- -D warnings`, default and `crash-barriers` | exit 0, both | same |
| `cargo test --locked`, default and `crash-barriers` | exit 0, both | same |
| `kernel/check_backend.py` | serial, 1 of 1 copies, exit 0 | same |
| `kernel/check_offline_build.sh` | exit 0 | same |
| `kernel/check_lock_age.py kernel/Cargo.lock` | 53 registry packages, all pass, exit 0 | run 2026-12-01 (not committed as a log) |
| `kernel/check_advisories.py` against advisory-db `8cfccd2c` | **exit 1**: RUSTSEC-2026-0620, curve25519-dalek 5.0.0 | run 2026-12-01 |

The advisory finding is **mitigated, not closed** (SEC-EX-2026-001): the serial backend is forced
by `kernel/.cargo/config.toml` and the repository-root `.cargo/config.toml`, and the shipped
binaries contain no `backend::vector` code (independent security review). Closing it needs the
owner's decision on adopting 5.1.0.

## 3. Native code and trust

| Component | Native code | Used for | Label |
|---|---|---|---|
| `curve25519-dalek` 5.0.0 (serial) | none (pure Rust; no SIMD backend compiled) | the strict boundary's admission predicates and the equation | correctness **Assumed** (C3, C4 in `boundary-correspondence.md`) |
| `ed25519-dalek` 3.0.0 | none | signing, and `verify_strict` for the equation | **Assumed** |
| `ring` 0.17.14 | C and assembly | TLS (`rustls`) and the pin's SHA-256 | **Assumed**. Application-level use is restricted, not excluded: `tests/strict_no_bypass.rs` flags `ring::signature` everywhere, and rustls's raw verification APIs (`verify_signature`, `signature_verification_algorithms`, `ED25519`, ...) outside `woven-witness/src/tls.rs`; `ring_and_webpki_are_reached_only_through_rustls` checks that no first-party crate depends on ring directly. A lexical scan; blind spots in `boundary-correspondence.md` section 5 |
| `rusqlite` 0.41.1 (`bundled`) | SQLite in C | the witness store | **Assumed** |

No first-party code holds `unsafe` (Measured by `kernel/woven-kernel/tests/strict_no_bypass.rs`, after
the re-review's N-1): every non-test target root of every workspace package, as `cargo metadata`
lists them, carries `#![forbid(unsafe_code)]`; the `unsafe` keyword is a finding in every
first-party `.rs` file, which covers the test roots; the workspace is pinned to three reviewed
packages. Every package outside the workspace comes from crates.io, and no `[patch]`
or `[replace]` overrides a source (same test, since `58fb195`).
Since the security review's fix wave (`e50d127` to `92c534b`) no dependency, feature or lock line
changed; the checks of section 2 were rerun on `92c534b` (`docs/research/probes/m3-boundary/`). That
does not make the system memory-safe: the native components above are outside that guarantee.

## 4. Open

- Hosted CI has not run any of these checks: the last observation (2026-11-30, claim c128) was a
  billing block. The strict suites are wired into `.github/workflows/crypto.yml` (faa287c), which
  has not been observed running.
- Constant-time behaviour and side channels of the verification path are not assessed.
- The 5.1.0 decision (SEC-EX-2026-001) is the owner's.
- **Owner item: the lock-age check does not see non-registry packages.** `kernel/check_lock_age.py`
  counts only `registry+` sources, so a git package in `Cargo.lock` is skipped silently, not failed
  (security re-review N-2, `m3-07-fix2-rereview.md`). It is an existing check and is not changed
  here. Since `58fb195`, `kernel/woven-kernel/tests/strict_no_bypass.rs` fails on any `Cargo.lock` or
  `cargo metadata` source other than crates.io and on any `[patch]` or `[replace]`, so the gap is
  covered in `cargo test`; making the lock-age script itself fail closed on such a package needs
  the owner's approval.

# Rust witness kernel (milestones 1 and 2)

A Rust implementation of the witness's **unanchored ADVANCE transition**, checked byte for byte
against the pinned Python handler in `verification/run_p5_multiheight_testnet.py` (runner sha256
`7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d`, commit `cdabdd1`). The
pinned handler is the oracle: where Rust and the reference disagree, Rust changes.

Design: `docs/superpowers/specs/2026-11-28-rust-kernel-design.md`. Plan:
`docs/superpowers/plans/2026-11-28-rust-kernel-m1.md`. Evidence:
`docs/research/probes/kernel-m1/README.md`.

Milestone 1 is a parity kernel, not a deployable witness: `woven-kernel` has no socket, framing,
TLS or database, no signature-verification policy (decision B1) and no anchored witness.
Milestone 2 adds `woven-witness`, the executable that owns all I/O (design:
`docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md`; evidence:
`docs/research/probes/witness-m2/`). It is unanchored only and not for production use.

## Layout

- `woven-kernel/`: the library.
  - `pyjson.rs`: a JSON reader modelled on CPython's `json.loads` (last key wins, 4,300-digit
    integer limit, lone surrogates), with a depth cap of 1,000 and the root container at depth 1
    (decision D2). Agreement with the reference is shown on the parity vectors only (see
    `docs/research/probes/kernel-m1/README.md`).
  - `canonical.rs`: the two writers the reference uses (sorted compact `ensure_ascii` for the
    signed body; Python's default separators for the response line).
  - `keyid.rs`: the key-ID rule (decision D1): `[A-Za-z][A-Za-z0-9_.-]{0,63}`, not `True`,
    `False`, `None`, `nan` or `inf`.
  - `crypto.rs`: Ed25519 signing through `ed25519-dalek`.
  - `strict/`: WOVEN-ED25519-STRICT-1 (M3-07), the mandatory boundary for every application-level
    Ed25519 verification: `admit_public_key`, `verify(policy, &AdmittedKey, TypedMessage<T>, sig)`
    returning `Verified<T>`, the policy-bound cache and the hex-field rule. ed25519-dalek
    `verify_strict` plus explicit curve25519-dalek admission predicates, one named function per
    clause of `verification/ed25519_strict/spec.py`; no curve arithmetic of its own. Direct
    per-clause tests in `strict/tests.rs`; `tests/strict_corpus.rs` runs the 3028 corpus vectors;
    `tests/strict_no_bypass.rs` fails on any verification API named outside `strict/` (TLS is the
    named exclusion). Correspondence: `docs/research/m3/boundary-correspondence.md`.
  - `src/bin/woven-strict-diff.rs`: the boundary's conformance driver for
    `verification/test_ed25519_strict_rust.py` (M3-10).
  - `witness/advance.rs`: the transition (spec §5.1): spoof check, `unknown_op`, every silence
    path, refusals and receipts.
- `woven-diff/`: `woven-diff <vectors.jsonl>` runs each vector through the kernel and prints one
  observation line per step (the six compared fields: `outcome`, `error`, `watermark_after`,
  `signed_body_b64`, `sig_hex`, `response_line_b64`). A nonzero exit is a total failure.
- `woven-witness/`: the M2 witness, unanchored only. `woven-witness --witness <cfg.json>` serves
  the reference's protocol over pinned TLS 1.3 mTLS with SQLite storage (`config`, `tls`,
  `framing`, `store`, `server`; `barrier.rs` exists only under the test feature
  `crash-barriers`). `woven-witness --build-info` prints `key=value` lines for the bundled SQLite
  (`sqlite_version`, `sqlite_source_id`, `sqlite_compile_options`), the locked `rustls` and
  `ring` versions and the `rustc` that built it. `tests/policy.rs` holds the dependency policy
  (spec §6).
  - Exit codes of `--witness`: 1 for a config error, with one line (since M2.1, spec §12.2:
    `invalid pin_to_key entry <n>: <reason>` for a malformed or duplicate pin or a bad key ID),
    or any other start-up failure; 3 for a quarantine at start (spec §12.3: a marker
    `<db_path>.quarantined` present, a failed startup barrier, or a synchronous readback that
    errs or is not `3`).
  - Storage health (owner rulings D2 and D3, spec §12.3): after a failed durability barrier, a
    `COMMIT` error, a failed `ROLLBACK`, or a QUERY that finds a transaction open, the store is
    `Quarantined` for the life of the process. It then answers nothing that needs the store,
    and it signs nothing: every signature is computed under a `SigningPermit` that holds the
    store mutex. It attempts the marker, prints `woven-witness: quarantined: <reason>` once and
    keeps running. Only an operator removes the marker, after recovery validation. Restart
    authorization is the deployment gate DG-Q (do not restart a witness automatically after
    `quarantined:` or exit 3, for example with systemd `RestartPreventExitStatus=3`): the marker
    is on the same storage and is not proof of recovery.
- `expected_features.txt`: the recorded `cargo tree -e features -p woven-witness` set that the
  policy test compares against (path dependencies written as `<kernel>/...`).
- `check_advisories.py`: matches `Cargo.lock` against a RustSec `advisory-db` checkout (stdlib
  only, tests in `test_check_advisories.py`).
- `check_offline_build.sh`: vendors the locked sources and builds `woven-witness` with
  `--locked --offline --release` on a temporary copy of `kernel/`.
- `check_lock_age.py`: checks that every crate in `Cargo.lock` was published at least 14 days ago.
- `.cargo/config.toml`: selects curve25519-dalek's `serial` backend for every build run from
  `kernel/` (SEC-EX-2026-001, below).
- `check_backend.py`: checks the effective curve25519-dalek backend of a build: every flag source
  cargo reads (environment, every `.cargo/config(.toml)` up the tree and in `CARGO_HOME`), then
  the `build-script-executed` messages of `cargo build --message-format=json` for every
  curve25519-dalek version in `Cargo.lock` (stdlib only, tests and negative controls in
  `test_check_backend.py`). `woven-witness/tests/backend_policy.rs` checks the same in every
  `cargo test`.
- `mutants/`: M1's seven planted faults (`run_mutants.py`), the seventeen planted witness faults
  of M2 and M2.1 (`run_witness_faults.py`), and each runner's own tests.

Every first-party crate root (and `woven-witness/build.rs`) is `#![forbid(unsafe_code)]`.

## Pins

- Toolchain `1.97.0` (`rust-toolchain.toml`, with clippy and rustfmt); both packages declare
  `rust-version = "1.97"`. Run cargo from `kernel/` so the toolchain file applies (from the repo
  root, use `cargo +1.97.0 ... --manifest-path kernel/Cargo.toml`).
- Direct dependencies: `ed25519-dalek = "=3.0.0"` and `sha2 = "=0.11.1"` (M1);
  `curve25519-dalek = "=5.1.0"` (default features off; M3-07: already locked through ed25519-dalek,
  so it adds no package and no feature; `docs/research/m3/dependency-review.md`);
  `rustls = "=0.23.46"` (default features off; `ring` and `std`) and `rusqlite = "=0.41.1"`
  (default features off; `bundled`) for `woven-witness`. `ring` is locked at 0.17.14 and comes
  in through `rustls`. Nothing else.
- The release profile uses `panic = "abort"`.
- curve25519-dalek backend `serial` (`.cargo/config.toml`), by the owner's ruling SEC-EX-2026-001
  of 2026-11-30: curve25519-dalek 5.0.0 is affected by RUSTSEC-2026-0620 (AVX-512 backend scalar
  multiplication, x86_64, patched in 5.1.0). The lock now holds 5.1.0 (Gate B, 2026-12-13,
  `docs/research/probes/m3-qual-510/adoption/`), but only the serial backend is qualified, so the
  ruling stays in force: AVX-512 and native-CPU builds (`target-cpu=native`, `avx512*` target features,
  `curve25519_dalek_backend="avx512"`) are forbidden. Setting `RUSTFLAGS`,
  `CARGO_ENCODED_RUSTFLAGS` or target `rustflags` replaces the config's flags, and the backend
  checks then fail. Cargo reads config files from the working directory and its parents, not
  from the manifest's directory, so the repository root has the same table in
  `.cargo/config.toml` for builds started there (`--manifest-path kernel/Cargo.toml`). A build in
  `kernel/` reads both, and rustc gets the `--cfg` twice, which is harmless. `kernel/.cargo/`
  stays because copies of `kernel/` (the offline build, the mutant and fault runners) are built
  outside the repository. `check_backend.py --from-dir <repo>` checks a root build. Review date
  2026-12-13. Evidence: `docs/research/probes/sec-ex-2026-001/README.md`.
- `Cargo.lock` is committed and every build uses `--locked`.
- Every locked crate is at least 14 days old. `check_lock_age.py` queries crates.io and is run
  only when `Cargo.lock` is created or changed; each run is appended to
  `docs/research/probes/kernel-m1/lock_age.out` (M1) or
  `docs/research/probes/witness-m2/lock_age.out` (M2) with the date and the lock's sha256. Routine CI
  does not query publication dates (owner, 2026-11-28).

## Build and test (from `kernel/`)

```sh
cargo build --locked --release
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

When `Cargo.lock` changes:

```sh
python3 -I check_lock_age.py Cargo.lock   # then append the output to the lock-age record
```

## Trusted computing base

First-party code is safe Rust (`#![forbid(unsafe_code)]`). The witness as a whole is not
memory-safe by construction: it also includes `unsafe` Rust in its dependencies and native code
(the bundled SQLite C amalgamation, and `ring`'s C and assembly), which it trusts. What it
trusts:

- **First-party Rust** (`woven-kernel`, `woven-diff`, `woven-witness`): every crate root is
  `#![forbid(unsafe_code)]`, checked by `woven-witness/tests/policy.rs`.
- **`unsafe` Rust in the dependencies.** `ring` (its Rust layer over the C and assembly),
  `rusqlite` and `libsqlite3-sys` (the FFI to SQLite), `rustls-pki-types` (two `unsafe` blocks),
  and the support crates `libc`, `getrandom`, `once_cell`, `smallvec`, `bitflags`, plus the
  M1 signing stack (`curve25519-dalek`, `ed25519-dalek`, `sha2`, `block-buffer`, `hybrid-array`,
  `cpufeatures`, `zeroize`, `subtle`). `rustls` and `rustls-webpki` themselves contain no
  `unsafe` code (`rustls` is `#![forbid(unsafe_code)]`). With the `serial` backend (SEC-EX-2026-001)
  curve25519-dalek's `backend::vector` module, which holds its SIMD `unsafe` code, is not
  compiled (`#[cfg(curve25519_dalek_backend = "simd")]`), and the proc-macro crate
  `curve25519-dalek-derive` is not in the build graph.
- **C and assembly in `ring` 0.17.14**: its cryptographic primitives, built by `cc`.
- **The bundled SQLite C amalgamation**, 3.54.1 in `libsqlite3-sys` 0.39.1, built by `cc`. It is
  compiled with `SQLITE_ENABLE_LOAD_EXTENSION=1`, so extension loading is compiled in; it is off
  at run time and the witness never enables it. `woven-witness --build-info` prints the full
  `PRAGMA compile_options` list (recorded in `docs/research/probes/witness-m2/build_info.out`).
- **The build and run environment**: the system C compiler that `cc` invokes, the linker, and
  libc.

The crypto provider is `rustls::crypto::ring::default_provider()`, passed explicitly through
`builder_with_provider`; `install_default` is never called (policy test). `cargo tree` shows one
`ring` and no `aws-lc` crate (policy test).

## Supply-chain checks (from `kernel/`, when `Cargo.lock` changes)

```sh
python3 -I check_lock_age.py Cargo.lock
git clone --depth 1 https://github.com/rustsec/advisory-db "$DB"
python3 -I check_advisories.py Cargo.lock "$DB"   # exit 0: clean <n> packages, db <commit>
./check_offline_build.sh                         # --locked --offline release build
cargo test --locked -p woven-witness --test policy
python3 -I check_backend.py                      # exit 0: clean: backend serial for <n> of <n> ...
```

`check_backend.py` takes cargo build arguments after `--` (for example
`-- --features crash-barriers -p woven-witness --target-dir target/barriers`) and
`--scan-outputs target` to read every recorded build-script output under a target directory.
Its tests, `python3 -I test_check_backend.py` from a temp dir, include the negative controls: a
prohibited flag in each source is rejected before anything is built, and a real build of
curve25519-dalek with `RUSTFLAGS='--cfg curve25519_dalek_backend="avx512"'` is rejected from
cargo's own build-script messages. When the backend changes, regenerate `expected_features.txt`
(the `serial` backend drops `curve25519-dalek-derive` and its proc-macro dependencies from the
graph):

```sh
cargo tree --locked -e features -p woven-witness --prefix none \
  | sed "s#($PWD/#(<kernel>/#" | LC_ALL=C sort -u > expected_features.txt
```

Records: `docs/research/probes/witness-m2/{lock_age.out,advisories.out,build_info.out}`.

## Parity suite

The suite (`verification/test_kernel_parity.py`) loads the pinned runner by hash, executes the
handler's own source in-process with in-memory SQLite, and compares every in-scope step with
`woven-diff`: the hand-written vectors, the captured C1-C4 requests and at least 20,000 compared
mutated steps (22,120 in the recorded run). Run it from a temp directory, with the release binary built:

```sh
cd "$(mktemp -d)"
WOVEN_ED25519_BACKEND=openssl KERNEL_DIFF_BIN=/path/to/repo/kernel/target/release/woven-diff \
  python3 -I -W error::ResourceWarning /path/to/repo/verification/test_kernel_parity.py
```

`WOVEN_ED25519_BACKEND=openssl` (as in CI) makes the runner fail to load rather than fall back to
pure Python, so every receipt's libcrypto signature is checked too. Each observation records the
signing library (`env.libcrypto`, `env.libcrypto_path`) apart from the `ssl` module's OpenSSL
(`env.ssl_openssl`).

Without `KERNEL_DIFF_BIN` the suite uses `kernel/target/release/woven-diff` and fails (never
skips) when it is missing. On any parity failure it prints the mutation seed and the raw vector
line. Never run it with `-O`.

## Mutants

```sh
python3 -I kernel/mutants/test_run_mutants.py            # the runner's own tests
python3 -I kernel/mutants/run_mutants.py . "$(mktemp -d)" # from the repo root
```

Each mutant replaces one `// guard:<marker>` line in a copy of `kernel/` (the repo's tree is never
touched), builds it with `--locked --offline` and runs the hand-written vectors. It counts as
caught only if the comparison disagrees at its intended (vector, field). Record:
`docs/research/probes/kernel-m1/rust_mutants.out` (7 of 7).

The witness's planted faults (M2, spec 8.7 and the spec 5 "Durability" block) reuse that
runner's `locate`, `apply_mutant`, `copy_kernel` and `build`:

```sh
python3 -I kernel/mutants/test_run_witness_faults.py              # the runner's own tests
python3 -I kernel/mutants/run_witness_faults.py . "$(mktemp -d)"  # from the repo root
```

Each fault patches one or two marker lines in its own copy, builds the release and the
crash-barriers binaries in that copy's own target directories, and runs its intended
`verification/test_witness_m2*.py` test on them. It counts as caught only if the copy builds, the
run ends `FAILED (failures=N)` with no errors, its output carries the fault's `VIOLATION:` tag,
and the same test passes on an unpatched copy; both runs must have run exactly the tests the
selector names. The nine are the seven of spec 8.7 plus
`extra_downgrade` (EXTRA to FULL, caught as `VIOLATION:directory_sync_missing`) and
`barrier_removed` (`VIOLATION:receipt_without_durability_barrier`) from the owner's durability
ruling. Record, run on a committed, clean tree:
`docs/research/probes/witness-m2/witness_faults.out` (9 of 9). M1's runner stays at 7 of 7.

M2.1 (spec §12.7) re-anchors the nine to the normative-sequence markers. `receipt_before_commit`
is planted on `guard:commit_call`, the server's call of `commit()`, and `barrier_removed` on
`guard:durability_barrier`. Seven are added, all caught by the crash suite's `TestQuarantine`:
- `quarantine_bypass` (Q2, `VIOLATION:quarantine_bypass`);
- six forms of the signing race, each caught by Q6's specific reason
  `VIOLATION:signed_after_quarantine:quarantined_while_paused` (since the final review's m3; Q6's
  other findings carry other tags, and a Q6 setup failure carries none and is never a catch):
  - `released_at_authorize` (Q6b);
  - `relocked_without_recheck` (Q6a);
  - `checked_at_emit` (Q6b);
  - `signed_outside_permit` (Q6b);
  - `replay_signed_outside_permit` (Q6c);
  - `query_signed_outside_permit` (Q6d).

Q6a pauses at the crash-barriers point BQ (inside AuthorizeReceipt) and Q6b to Q6d at BS
(immediately before the signature). A release and re-lock with no barrier point inside the
window has no deterministic test. Record: `docs/research/probes/witness-m2/m2_1_witness_faults.out`
(16 of 16, commit `aca351e`).

The final review adds a seventeenth, `authorize_check_removed`: AuthorizeReceipt's own health
check never refuses (the line keeps the text the lexical marker pin checks). No wire test can
reach that check, because every caller checks health earlier under the same guard. It is caught
by the lib unit test `store::tests::authorize_refuses_a_quarantined_guard`
(`VIOLATION:permit_while_quarantined`). The runner runs such a lib selector with `cargo test
--locked --offline -p woven-witness --lib -- --exact <name>` in the copy, in a target directory of
its own. The runner's self-tests also check server.rs lexically: no socket write while a
`SigningPermit` is live (`test_no_send_while_a_permit_is_live`). Record:
`docs/research/probes/witness-m2/m21f_witness_faults.out` (17 of 17, commit `703d771`).

M3-07's fifteen planted faults in the strict boundary reuse the same helpers: one per byte-level
clause (key length, signature length, y range, on the curve, negative zero, re-encoding, scalar
bound, A and R subgroup, A and R identity, equation), the whole canonicality guard (y range and
re-encoding together), the policy-id cache binding and the policy binding of an admitted key. The
encoding clauses are one decoder shared by A and R (as in the model's `decode_strict`), so each
encoding fault removes that clause for both points; every other fault removes exactly one clause.
Re-encoding alone cannot change a verdict or a reason through the decoder once the y-range and
negative-zero clauses hold (Argued: decompress returns the x of the requested sign whenever x != 0,
and compress reproduces y < p and that sign); it is caught only by its direct test, which calls the
clause itself, and its corpus run passes. Each fault replaces `// guard:strict_*` lines in a copy,
runs its direct per-clause unit tests (`cargo test --locked --offline --release -p woven-kernel
--lib -- --exact ...`), which must fail with the clause's `VIOLATION:strict:<REASON>` tag and pass
on the unpatched copy, and reports the corpus run (`VIOLATION:corpus:<REASON>`):

```sh
python3 -I kernel/mutants/test_run_strict_faults.py              # the runner's own tests
python3 -I kernel/mutants/run_strict_faults.py . "$(mktemp -d)"  # from the repo root
```

Record: `docs/research/probes/m3-boundary/strict_faults.out`.

## Extended run

```sh
python3 -I verification/kernel_parity/run_extended.py --steps 200000 [--seed S]
```

It prints the Python version and the library the reference signs with (`libcrypto=`,
`libcrypto_path=`, and `ssl_openssl=` for the `ssl` module), then the seed (random when not given). It takes 6 to
11 minutes (about 11 minutes for the recorded run on this container). Record:
`docs/research/probes/kernel-m1/extended.out`.

## CI

`.github/workflows/kernel.yml`, job `kernel-parity`: the toolchain from `rust-toolchain.toml`, the
three cargo commands above from `kernel/`, the mutant runner's tests, then the parity suite from a
temp directory against the release binary.

`.github/workflows/witness.yml` (M2): job `witness-m2` builds the release and crash-barriers
binaries, runs `cargo test --locked -p woven-witness` (as the runner user), the
`verification/witness_m2` suites from `$RUNNER_TEMP` (as root: S2 drops the bounding set with
`setpriv`, which needs CAP_SETPCAP), the refinement oracle, the availability CTMC and the fault
runner's tests; job `witness-faults` runs the seventeen planted faults (as root); job
`s1-controls` runs `formal/tlc/run_s1_controls.sh`. A ptrace probe checks `strace -p`. Where it
is refused, job `witness-m2` skips the `strace` cases and then fails at its ptrace-gate step, and
job `witness-faults` exits at the probe. Both fail unless the repository variable
`WITNESS_ALLOW_PTRACE_SKIP` is `'true'`. In that case the skips stand, each with a `::warning::`
line, and their evidence is the local run in `docs/research/probes/witness-m2/README.md`. The workflow has not
yet been observed on a hosted runner.

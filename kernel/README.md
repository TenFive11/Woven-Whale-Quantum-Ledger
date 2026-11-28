# Rust witness kernel (milestone 1)

A Rust implementation of the witness's **unanchored ADVANCE transition**, checked byte for byte
against the pinned Python handler in `verification/run_p5_multiheight_testnet.py` (runner sha256
`7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d`, commit `cdabdd1`). The
pinned handler is the oracle: where Rust and the reference disagree, Rust changes.

Design: `docs/superpowers/specs/2026-11-28-rust-kernel-design.md`. Plan:
`docs/superpowers/plans/2026-11-28-rust-kernel-m1.md`. Evidence:
`docs/research/probes/kernel-m1/README.md`.

It is a parity kernel, not a deployable witness. There is no socket, framing, TLS or mTLS here
(milestone 2), no signature-verification policy (decision B1), and no anchored witness.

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
  - `witness/advance.rs`: the transition (spec §5.1): spoof check, `unknown_op`, every silence
    path, refusals and receipts.
- `woven-diff/`: `woven-diff <vectors.jsonl>` runs each vector through the kernel and prints one
  observation line per step (the six compared fields: `outcome`, `error`, `watermark_after`,
  `signed_body_b64`, `sig_hex`, `response_line_b64`). A nonzero exit is a total failure.
- `check_lock_age.py`: checks that every crate in `Cargo.lock` was published at least 14 days ago.
- `mutants/`: the seven planted faults (`run_mutants.py`) and the runner's own tests.

Both crates are `#![forbid(unsafe_code)]`.

## Pins

- Toolchain `1.97.0` (`rust-toolchain.toml`, with clippy and rustfmt); both packages declare
  `rust-version = "1.97"`. Run cargo from `kernel/` so the toolchain file applies (from the repo
  root, use `cargo +1.97.0 ... --manifest-path kernel/Cargo.toml`).
- Direct dependencies: `ed25519-dalek = "=3.0.0"` and `sha2 = "=0.11.1"`, nothing else.
- `Cargo.lock` is committed and every build uses `--locked`.
- Every locked crate is at least 14 days old. `check_lock_age.py` queries crates.io and is run
  only when `Cargo.lock` is created or changed; each run is appended to
  `docs/research/probes/kernel-m1/lock_age.out` with the date and the lock's sha256. Routine CI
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

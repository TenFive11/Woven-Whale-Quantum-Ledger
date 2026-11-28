# Kernel milestone 1: evidence

Rust witness kernel (`kernel/`) against the pinned Python handler, unanchored ADVANCE only.
Design: `docs/superpowers/specs/2026-11-28-rust-kernel-design.md` (§5.7 done-when, §8 decisions).
Plan: `docs/superpowers/plans/2026-11-28-rust-kernel-m1.md`. How to run everything:
`kernel/README.md`.

- Reference: `verification/run_p5_multiheight_testnet.py`, sha256
  `7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d` (commit `cdabdd1`), never
  edited. The adapter loads exactly the hashed bytes and executes the handler's own source and the
  daemon's own `sign_receipt` closure (both extracted from the hashed text).
- Rust: toolchain 1.97.0, `ed25519-dalek =3.0.0`, `sha2 =0.11.1`, `Cargo.lock` sha256
  `2bfa2aa57472a21c335d3c289a22b44c983efecdebdef391ef1b27c2f91dce3a`, `--locked` everywhere.
- Compared fields: `outcome`, `error`, `watermark_after`, `signed_body_b64`, `sig_hex`,
  `response_line_b64`, each by its canonical JSON spelling (sorted keys, compact, ASCII), so a
  height of `true` or `1.0` does not equal `1`. A refusal never equals silence. A step is
  `out_of_scope` by the branch the reference takes (PING, or QUERY with the bound key); such steps
  are counted, not compared.

## Files

| file | what it is |
|---|---|
| `parity.py313.out` | `verification/test_kernel_parity.py`, full stdout and stderr, CPython 3.13.18 |
| `parity.py312.out` | the same on CPython 3.12.3 |
| `extended.out` | `run_extended.py --steps 200000`, full stdout (random seed, printed first) |
| `rust_mutants.out` | `kernel/mutants/run_mutants.py`, the seven planted Rust faults |
| `lock_age.out` | every `check_lock_age.py` run on a lock change (date and lock sha256) |

Both parity logs were run from a temp working directory as
`WOVEN_ED25519_BACKEND=openssl KERNEL_DIFF_BIN=<repo>/kernel/target/release/woven-diff python3.1x -I -W error::ResourceWarning <repo>/verification/test_kernel_parity.py`
(CI sets the same backend variable). Each ends `Ran 80 tests ... OK`.

## Parity, per log

| | `parity.py313.out` | `parity.py312.out` |
|---|---|---|
| Python | 3.13.18 | 3.12.3 |
| signing libcrypto (`env.libcrypto`: `OpenSSL_version(0)` of the library the runner signs with) | OpenSSL 3.0.13 30 Jan 2024 | OpenSSL 3.0.13 30 Jan 2024 |
| its file (`env.libcrypto_path`) | `/lib/x86_64-linux-gnu/libcrypto.so.3` | `/lib/x86_64-linux-gnu/libcrypto.so.3` |
| `ssl` module's OpenSSL (`env.ssl_openssl`, not used for signing) | OpenSSL 3.5.9 29 Sep 2026 | OpenSSL 3.0.13 30 Jan 2024 |
| tests | 80, OK | 80, OK |

The runner signs with the library `ctypes.util.find_library("crypto")` loads, which on this
container is the system libcrypto on both Pythons. **Only one OpenSSL build (3.0.13) was exercised
for signing.** CPython 3.13.18's `ssl` module links OpenSSL 3.5.9, but no signature here came from
3.5.9. (An earlier record of these logs gave `ssl.OPENSSL_VERSION` as the libcrypto, which was
wrong on 3.13.)

The counts are the same on both:

| source | vectors | steps | compared | out_of_scope | excluded (D2) | disagreements | signatures checked |
|---|---|---|---|---|---|---|---|
| hand-written (`vectors/handwritten.jsonl`) | 73 | 76 | 72 | 2 | 2 | 0 | 21 receipts |
| captured C1-C4 (`vectors/captured.jsonl.gz`) | 136 | 1,660 | 1,368 | 292 | 0 | 0 | 1,368 receipts |
| mutated, seed 20261128 (CI gate, at least 20,000 compared) | 8,000 | 30,618 | 22,120 | 8,498 | 0 | 0 | 12,966 receipts |

- Bad exclusions: 0 in every source. The comparator accepts an exclusion only with error
  `depth_cap` and depth over 1,000 within the bytes the reference reads.
- Signatures: on every compared receipt, the pure-Python signature, the reference's `sig_hex`
  and Rust's `sig_hex` are one value, and so is the OpenSSL (libcrypto) signature whenever the
  adapter produced one (`SigningTest` for the hand-written set, `ParityCapturedTest` for every
  captured receipt, `ParityMutatedTest` for every mutated receipt). The logs count the receipts
  where the libcrypto signature was present and compared: hand-written `libcrypto_checked=21` of
  21, captured `libcrypto_checked=1368` of 1,368, mutated `libcrypto_checked=12966` of 12,966,
  on both Pythons. The reference's receipt at depth 1,001 is excluded on the Rust side (D2), so
  it is outside the 21.
- Coverage (hand-written): outcomes `receipt`, `refusal`, `silence`, `out_of_scope`; errors
  `bad_request`, `conflicting_equal_sequence_advance`, `cross_validator_spoof_refused`,
  `monotonic_regression`, `unknown_op`, `unsupported_protocol`. `storage_error` is unreachable with
  in-memory SQLite (documented).
- Captured replay: on the 135 ordered captured vectors, the adapter's reply equals the real
  daemon's recorded reply byte for byte (1,353 in-scope steps, 16 PING, 274 QUERY). One vector is
  unordered (two of its exchanges overlapped), so it is compared Python against Rust but not
  replayed.
- Mutated outcomes: 12,966 receipts, 6,278 refusals, 2,876 silences; all 17 operators used.
- Stubs: the raising stubs for the anchored path (`quiet`, `anchored_answer`, `seed_key`, `nonces`,
  `nonce_lock`) were never called on any vector of any source.

## Mutants (`rust_mutants.out`)

**7 of 7** caught at their intended (vector, field) comparison; the unmutated kernel gives 72
compared, 0 disagreements. Disagreements elsewhere are printed but not counted.

| guard | fault | intended comparison |
|---|---|---|
| `monotonic` | the regression check removed | `hw-reg-seq` `outcome` |
| `equal_seq` | an equal (height, seq) treated as an advance | `hw-conflict-lock_val` `outcome` |
| `last_key_wins` | first value of a duplicate key kept | `hw-dup-seq` `watermark_after` |
| `ensure_ascii` | DEL and non-ASCII written as raw UTF-8 (only controls below 0x20 stay escaped) | `hw-lv-astral-del-solidus` `signed_body_b64` |
| `sort_keys` | insertion order kept | `hw-adv-fresh` `signed_body_b64` |
| `bool_not_int` | a bool accepted as an integer | `hw-bad-height-bool` `outcome` |
| `silence` | silence turned into `Refusal("bad_request")` | `hw-sil-invalid-utf8` `outcome` |

Regenerated for this record after the `ensure_ascii` note was corrected (the earlier note said
DEL stayed escaped; the mutant writes it raw). Only that line of the output changed.

## Extended run (`extended.out`)

Repeated on the final code (generator, parents, comparator, adapter and version line), replacing
the earlier records. Run from the repo root as
`python3 -I verification/kernel_parity/run_extended.py --steps 200000`.

- Version line (printed first): CPython **3.13.18** (not 3.12), `sign_backend=openssl`, signing
  libcrypto **OpenSSL 3.0.13 30 Jan 2024** (`/lib/x86_64-linux-gnu/libcrypto.so.3`); the `ssl`
  module's OpenSSL 3.5.9 was not used for signing.
- Seed **1990529179** (random, printed second).
- 74,000 vectors; **205,174 compared**, 77,688 out of scope, 0 excluded, 0 bad exclusions,
  **0 disagreements**.
- Outcomes: 120,280 receipts, 58,407 refusals, 26,487 silences; all 17 operators used. 120,280
  signatures checked (pure == `sig_hex` == Rust's == libcrypto's): `libcrypto_checked=120280`,
  so the libcrypto signature was present and compared on every receipt.
- About 11 minutes wall clock (the two parity suites ran beside it for about 3 of them).
- Out of scope is much higher than in the first run (seed 1791965952, hand-written parents only:
  201,507 compared, 4,014 out of scope): the captured parents carry the campaigns' PING and QUERY
  steps (292 of their 1,660 steps), and their prefixes keep them.

## Lock age (`lock_age.out`)

Two runs, both 2026-11-28, both on lock creation: the first FAILED (zeroize 1.9.2, 11 days old);
zeroize was pinned to 1.9.1 and the second passed (24 registry packages, each at least 14 days old;
youngest const-oid 0.10.3 at 17 days), lock sha256 `2bfa2aa5...dce3a`, the committed lock. The
lock has not changed since. Routine CI does not query publication dates (owner, 2026-11-28).

## D2 divergence (the one intentional difference)

Owner's decision D2 = (a): parity runs through 1,000 levels of JSON nesting (root container at
depth 1), tested at 999, 1,000 and 1,001. Above 1,000 Rust returns `excluded` with error
`depth_cap`, and the case is recorded outside parity beside the reference's own observation. The
reference itself parses to about 10,000 levels and raises `RecursionError` beyond (silence): so at
1,001 it gives a receipt (`hw-depth-1001`) and at 12,000 silence (`hw-recursion-12000`); those are
the 2 hand-written exclusions. The mutation generator never exceeds depth 1,000, so the captured and
mutated sources have none.

## Rulings and deviations carried into this record

- D1 tightened: bound key IDs match `[A-Za-z][A-Za-z0-9_.-]{0,63}` and are not `True`, `False`,
  `None`, `nan` or `inf`; a non-string request `key_id` is a mismatch
  (`cross_validator_spoof_refused`).
- Mutation prefix rule (Task 8): a parent longer than 8 steps (a captured campaign vector) is
  mutated as a prefix of 1 to 8 steps from step 0.
- `capture.py`: a client's end of stream is passed upstream the way the client ended it
  (close_notify as close_notify, a FIN as a FIN, which the daemon answers with silence, a reset as a
  reset); the module docstring now says so.
- Cargo is run from `kernel/` (or with `+1.97.0`) so the toolchain pin applies; CI uses
  `working-directory: kernel`.
- CI (`.github/workflows/kernel.yml`, job `kernel-parity`) installs the toolchain with
  `rustup toolchain install` (no argument, from `rust-toolchain.toml`) before `rustup show`, because
  rustup 1.28 and later no longer installs from `rustup show`.

## Deferred minors (from the task reviews; none blocks a done-when item)

- T1: `check_lock_age` compares by timestamp, not date (stricter; comment wanted); the whitespace
  test asserts only `is_ok`; `insert` is O(n^2) on bounded input (comment wanted).
- T2: short escapes tested twice in `canonical.rs`; the `sort_keys` guard line holds two
  statements; the guard-count test's `push_unicode_escape` check is weak; one test comment
  overstates its provenance; rustfmt would reflow guard lines (fmt is not a gate).
- T3: `unreachable!()` in the replay arm (`advance.rs`); two inaccurate test comments
  (`tests/advance.rs`).
- T4: no CLI test for `excluded` or `out_of_scope` (verified by hand); `display_id` turns a
  surrogate id into U+FFFD; CLI tests use substring asserts.
- T5: `ed25519_sign_any` is wrapped twice when one module has two `Reference` objects; Rust
  `vector.rs` should refuse a lone-surrogate `initial.lock_val`, as it does for `op_digest`.
- T6: summary prints go to stderr; the libcrypto check is skipped on the excluded receipt; no test
  that a module not from `load_reference` is refused; `compile()` without `dont_inherit=True`;
  `ConnectionCleanupTest` only bites on 3.13.
- T7: `_parse` swallows `RecursionError` (the corpus differs on 3.11, not a target); JSON
  operators re-serialise, which narrows stacked mutations.
- T8: the reset path ends the record early (never happened in this capture); upstream refusals
  are not tied to start-up; the gzip OS byte depends on the Python version (written by 3.13);
  mutation prefixes start at step 0; `ParityCapturedTest` asserts each campaign has a vector, not a
  compared step.
- T9: the mutants' work directory is not cleaned up; `--offline` needs a warm cargo registry (fails
  loudly when cold).

## What is NOT claimed

- **Transport.** No socket framing, TLS 1.3 or pinned mTLS is exercised against Rust: milestone 2.
  The adapter stands in for the socket (PING's `tls` field is stood in as `"TLSv1.3"`).
- **Signature-verification policy.** Only signing is compared. Which signatures a verifier should
  accept waits for decision B1 (milestone 3); OpenSSL and pure Python still differ there (R22).
- **Anchored witnesses.** Only unanchored ADVANCE; anchored ADVANCE, SEED and recovery are later.
- **Correctness or safety of the protocol.** Parity is agreement with the pinned reference on the
  cases exercised (the counts above). It does not show the reference is right, that the protocol
  is safe, or that inputs outside these vectors agree. It closes no open risk: for R6 (Ed25519 not
  constant-time) it is evidence of signing parity only.
- **Constant time.** Nothing here measures timing.
- **Other OpenSSL builds.** Every libcrypto signature here came from one build, OpenSSL 3.0.13
  (30 Jan 2024), the system library on both Pythons; no other OpenSSL version was exercised for
  signing.
- **Exclusion depth check.** The comparator measures depth over the whole read buffer, including
  bytes after a JSON syntax error the reference never parses; not reachable today (the generator
  stays at or below 1,000 and `DepthTest` pins exactly 2 exclusions).

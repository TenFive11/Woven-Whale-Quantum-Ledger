<!-- Template: scripts/package/REPRODUCE.md, copied into the package by build-package.sh, which
refuses a text that does not name the packaged commit. This edition describes a616149, with the
remediation of the independent assessment (failing-first signatures, credential scan, toolchain
companion archive); update the commit, dates and counts at each release. -->

# Woven-Whale-Quantum-Ledger: offline package at commit a616149

Date: 2026-11-28. Branch `claude/superpowers-workflow-install-jfz2iv` (PR #2), commit
`a616149786acd5688d49fa24b1a2dd75c2f7b79b`. It replaces the package at a91ef9d (2026-11-26).
It adds:

- change 37 and its follow-up: one deadline per witness round, and an elapsed-time quiet period;
- the O5.1 recovery design, models and regression tests (on hold, research only);
- **the Rust kernel, milestone 1**, with its differential parity harness against the pinned
  Python reference.

**Disposition: RESEARCH_GO / PRODUCTION_NO_GO.** This is the complete, current package for
reproducing every result recorded here, at another site and offline. It is not a production
release; see "Limits".

## Contents

| File | What it is |
|---|---|
| `woven-ledger-a616149/` | The source tree at a616149 (`git archive`, 617 files): code, tests, models, results, documentation |
| `woven-ledger-a616149.bundle` | Full git history. It holds the PR branch at a616149, `main` (819f492, the merge of PR #1), and the annotated tags `v0.0-pre-p0-baseline` (80ca7c0) and `v0.1-research-baseline` (819f492). Clone with `git clone woven-ledger-a616149.bundle -b claude/superpowers-workflow-install-jfz2iv`. |
| `offline/npm-cache.tar.xz` | The npm cache for `npm ci --offline`. `package-lock.json` is unchanged since the a91ef9d package. |
| `offline/cargo-vendor.tar.xz` | The 24 Rust crates of `kernel/Cargo.lock`, vendored (`cargo vendor --locked --versioned-dirs`), for a build with no network. `ed25519-dalek` 3.0.0 and `sha2` 0.11.1 are the direct dependencies. |
| `offline/tla2tools-1.7.4.jar` | TLC 1.7.4, SHA-256 `936a2620…e88`, the hash the model scripts check |
| `verify.sh` | Runs every check below offline, printing one PASS or FAIL line per step |
| `failing-first.mjs`, `failing-first.json` | The failing-first classifier and the expected failure of each failing-first check (test names and counts), which `verify.sh` applies |
| `secret-scan.mjs` | The credential scanner `verify.sh` runs on the bundle's tree and whole history |
| `DOCUMENTATION.md` | **Where every formula, equation, algorithm, model and log is**, section by section |
| `evidence/` | This package's own `verify.sh` run at the source site (`verify.full.out`, the logs in `verify-logs/`), `head.txt` and the commits since a91ef9d |
| `SHA256SUMS` | SHA-256 of every other file here |

The Rust toolchain is **not** in this package: it is the separate companion archive
`rust-toolchain-1.97.0-x86_64-unknown-linux-gnu.tar.xz`, with its own checksum file (see
"The Rust toolchain, offline").

No secrets: `verify.sh` runs `secret-scan.mjs` on every tracked file and every blob reachable
from every ref of the bundle, for private keys of every kind, AWS, GitHub, GitLab, Slack, Google,
Stripe, OpenAI- and Anthropic-style keys, JWTs, high-entropy values assigned to secret-like names,
and env-style or key files. It prints any finding masked and fails the step; there are none. `src/lib/auth/preview.ts`, which holds a third-party OAuth
secret, has never been committed. TLS keys, witness seeds and anchors are generated at run time
in temporary directories. Vector files carry fixed test seeds only.

## Requirements

- Linux (x86_64 checked) with bash, coreutils, git, tar, xz and patch. macOS should work, but is
  not checked.
- Node ≥ 22.18 and npm (checked with Node 22.23.5 and npm 10.9.9).
- **CPython 3.12 or 3.13**, standard library only (checked with 3.12.3 and 3.13.18). The parity
  suite relies on CPython ≥ 3.11's 4,300-digit integer limit, and its recorded counts come from
  3.12 and 3.13.
- The `openssl` CLI and libcrypto 3.x (checked with OpenSSL 3.0.13 for signing). Ed25519
  acceptance differs between OpenSSL and the pure-Python verifier (§7.1, claim c063).
- **Rust 1.97.0.** `kernel/rust-toolchain.toml` selects 1.97.0, with clippy. On a machine with no
  network, install it from the companion archive first (next section). The crates themselves are
  in the package.
- Java ≥ 11, for TLC. About 4 CPUs and 4 GB of memory. Loopback (127.0.0.1) must work.

## The Rust toolchain, offline

The toolchain ships apart from this package, as a separately checksummed companion archive built
by `scripts/package/build-toolchain.sh` from rustup's installed 1.97.0 toolchain
(`~/.rustup/toolchains/1.97.0-x86_64-unknown-linux-gnu`):

| File | What it is |
|---|---|
| `rust-toolchain-1.97.0-x86_64-unknown-linux-gnu.tar.xz` | The toolchain directory `1.97.0-x86_64-unknown-linux-gnu/` (cargo, rustc, clippy, rustfmt, rust-std), as a deterministic tar |
| `rust-toolchain-1.97.0-x86_64-unknown-linux-gnu.tar.xz.sha256` | SHA-256 of the archive and of the two files below |
| `rust-toolchain-1.97.0-x86_64-unknown-linux-gnu.multirust-channel-manifest.toml` | Provenance: rustup's copy of the official channel manifest of the release (its date, and the SHA-256 of every component download) |
| `rust-toolchain-1.97.0-x86_64-unknown-linux-gnu.components` | The components installed |

Install it with no network:

```sh
sha256sum -c rust-toolchain-1.97.0-x86_64-unknown-linux-gnu.tar.xz.sha256
# Either: into rustup's toolchains, where kernel/rust-toolchain.toml finds it by name
mkdir -p "${RUSTUP_HOME:-$HOME/.rustup}/toolchains"
tar -xJf rust-toolchain-1.97.0-x86_64-unknown-linux-gnu.tar.xz -C "${RUSTUP_HOME:-$HOME/.rustup}/toolchains"
# Or: anywhere, then link it under a custom name and select it (rustup refuses a custom name that
# looks like a release, such as 1.97.0)
tar -xJf rust-toolchain-1.97.0-x86_64-unknown-linux-gnu.tar.xz -C /opt
rustup toolchain link woven-1.97.0 /opt/1.97.0-x86_64-unknown-linux-gnu
export RUSTUP_TOOLCHAIN=woven-1.97.0
# Or, without rustup: put its bin/ first on PATH
export PATH=/opt/1.97.0-x86_64-unknown-linux-gnu/bin:$PATH
```

`verify.sh`'s step `rust_toolchain_1_97_0` checks that `cargo --version` in `kernel/` reports
1.97.0. Each of the three ways was checked at the source site on the installed toolchain directory
(the archive's content), with a fresh `RUSTUP_HOME` and every proxy pointed at a dead port:
`cargo --version` and `cargo clippy --version` report 1.97.0 and clippy 0.1.97. The archive holds
an x86_64 Linux toolchain only; another target needs its own archive.

## Run

```sh
sha256sum -c SHA256SUMS
./verify.sh            # full run: 95 steps, about 85 minutes on 4 CPUs
./verify.sh --quick    # skips the long steps: about 25 minutes
```

`verify.sh`:

- uses a git configuration of its own, so a site's commit signing or hooks cannot change results;
- builds the kernel with a `CARGO_HOME` of its own that points cargo at the vendored crates, with
  `net.offline = true`;
- forces the OpenSSL signing backend for the kernel steps, so a missing libcrypto fails instead
  of being skipped.

The source site ran it with every network proxy pointed at a dead port, so any network access
would have failed: 95 of 95 steps passed (`evidence/verify.full.out`, per-step logs in
`evidence/verify-logs/`).

**A finding from building this package:** `verification/test_p5_recovery_o5_1.py` (O5.1, on hold)
leaves its witness processes running when its tests fail, which they do on the runner by design.
`verify.sh` writes every step's output to a file and stops leftover testnet processes after each
step, so this cannot hang or slow a run. The test file is not changed here, because O5.1 is on
hold.

**Steps:**

1. **Integrity.**
   - The hashes check out.
   - The source tree equals the bundle's HEAD.
   - `git fsck` passes.
   - `main` and both baseline tags point at their commits.
   - The credential scan of the tree and the whole history finds nothing.
   - The reference runner has the pinned hash `7fa457b6…eb9d`.
2. **App and harness**, in the bundle's clone:
   - `npm ci --offline`;
   - `npm run check` (typecheck, lint, 82 tests, build);
   - the claims ledger (96 of 96).
3. **Rust kernel**, offline:
   - toolchain 1.97.0;
   - `Cargo.lock` is the one whose crate ages were recorded;
   - `cargo build --locked --release`, `clippy -D warnings`, `cargo test` (53 tests);
   - the parity suite (80 tests) on each CPython present among `python3`, `python3.12` and
     `python3.13`;
   - the mutant runner's self-tests;
   - **7 of 7 planted faults caught at their intended comparison**;
   - full mode only: the 200,000-step extended run at seed 1990529179, whose counts must equal
     the recorded log line for line.
4. **Verification suites (the Python reference):**
   - the P3/P4 suites, with result files byte-identical to `verification/expected/`;
   - Ed25519 against both backends;
   - availability and adaptive timeouts;
   - P5 liveness, P0 controls, registration, exact target, duplicate signer, peer transport,
     witness anchor, **round deadline (change 37)** and hidden lock;
   - campaigns C1 to C4;
   - the availability JSON, byte for byte;
   - `--require-all-four` exiting 3, which is a PASS by design, because two suites were never
     supplied;
   - **O5.1:** its 32 regression tests fail on the runner by design, and pass on the test oracle
     (applied to a temporary copy only).
   - **Failing first:** each new test file, copied onto the commit before its change, must fail
     there with exactly the assertion failures recorded in `failing-first.json` (the test names
     and counts of the recorded logs). `failing-first.mjs` rejects a run that passes, that fails
     differently, or that fails on an import, dependency or infrastructure error (an
     `ImportError`, a missing module, a missing `openssl`):
     - registration on e7e881d;
     - exact target on ebc0016;
     - harness map on 913f8ec;
     - witness anchor on 5c3fb93;
     - round deadline on 75d3d40 and on 9a4fed9.
5. **Fence probes:**
   - the limits probe (it passes now, and fails on b30f8f2);
   - the stop at commit;
   - the registration race;
   - full mode only: the 826-case crash matrix with registration, unanchored and anchored (0
     anomalies, 42 exact-target waits each), and the fence search (300 schedules, 0 violations).
6. **Models**, with the bundled jar:
   - the rule-of-five, unasking and exact-check models, byte for byte;
   - the ROF-5 / MU-5 probes;
   - the P2 withdrawal runs;
   - the witness fence of change 35;
   - the witness anchor of change 36;
   - O5.1's reachability checks and controls;
   - the promotion-gate model `WitnessRecoveryTime.tla`: reachability checks; and, in full mode
     only, five complete safe runs and three violated controls.

### Optional long runs (not in verify.sh), with the recorded outcomes

Run these from a clone, after `verify.sh` has put the jar in `formal/tlc/.tools/`.

```sh
# Witness fence and anchor (as in the a91ef9d package)
WORKERS=3 formal/witness_fence/run.sh WitnessAnchor.tla cfg/an1_liar_replace.cfg   # 24 min, safe, 37,618,856 states
WORKERS=3 formal/witness_fence/run.sh WitnessFence.tla cfg/x1_f1_wipe_restore.cfg  # 15 min, safe
# O5.1 recovery model
WORKERS=3 formal/witness_fence/run.sh WitnessRecoveryChecks.tla cfg/rck_honest_receipts.cfg  # 17 min, safe
WORKERS=3 formal/witness_fence/run.sh WitnessRecovery.tla cfg/rcq_honest.cfg                  # 12 min, safe
WORKERS=3 formal/witness_fence/run.sh WitnessRecovery.tla cfg/rcx_restore_noanchor.cfg        # 11 min, NoConflict violated (control)
# Promotion gate: the change-37 bound (round window below the quiet period)
WORKERS=3 formal/witness_fence/run.sh WitnessRecoveryTime.tla cfg/rt_adv_spread2.cfg  # 10 min, safe
WORKERS=3 formal/witness_fence/run.sh WitnessRecoveryTime.tla cfg/rt_adv_spread3.cfg  # 15 min, safe
WORKERS=3 formal/witness_fence/run.sh WitnessRecoveryTime.tla cfg/rt_adv_spread4.cfg  # 18 min, NoConflictingStarts violated (the counterexample change 37 fixes)
# O5.1 on the oracle: load matrix and the controlled replay of the 42 baseline stops
python3 -I docs/research/probes/recovery-o5-1/oracle.py verification "$TMPDIR/orc"
python3 -I docs/research/probes/fence-limits/crash_matrix.py "$TMPDIR/orc" "$TMPDIR/m2" --jobs 3 --registration --anchored --recovery
# Kernel: re-capture the C1-C4 traffic and run parity on it (counts vary with timing)
python3 -I verification/kernel_parity/capture.py --out "$TMPDIR/captured.jsonl.gz"
```

Runs that the logs record as time-limited (`rc1_liar_replace`, `rcq_liar`, `rcx_1restore_noanchor`,
`rt_all_ttl3_spread2`, `rt_ttl0_q4_s1` and others: `rc=124` or `exit 124` at the end of the log)
are bounded: no violation was found in the states explored, which is not a proof. Times depend on
the machine; compare outcomes, not seconds.

## Expected results (as recorded at the source site)

| Area | Result |
|---|---|
| `npm run check` | PASS 82 FAIL 0 |
| Claims ledger | 96 of 96 |
| Rust kernel | Build, clippy clean, 53 tests; 24 vendored crates, each at least 14 days old when pinned (`docs/research/probes/kernel-m1/lock_age.out`) |
| Kernel parity (each CPython) | 80 tests OK. Hand-written: 72 compared, 2 out of scope, 2 excluded (D2), 0 disagreements. Captured (C1–C4): 1,368 compared, 292 out of scope, 0. Seeded mutations (seed 20261128): 22,120 compared, 0. Signatures identical (pure Python, OpenSSL 3.0.13, Rust) on every compared receipt |
| Kernel extended run | Seed 1990529179: 74,000 vectors, 205,174 compared, 77,688 out of scope, 0 disagreements, 120,280 signatures checked |
| Planted faults | 7 of 7 caught at the intended (vector, field) |
| P5 suites | Liveness 138, P0 14, registration 12, exact target 22, duplicate signer 6, peer transport 7, witness anchor 43, round deadline 16, hidden lock 15, adaptive timeout 14: all pass |
| O5.1 | Runner: 32 failures (by design, on hold); oracle: OK, 32 |
| Campaigns | C1 to C4 pass; 0 conflicting commits |
| Crash matrices | Registration, unanchored and anchored: 826 stops each, 0 anomalies, 42 exact-target waits |
| Models | Every step's expected outcome is in `verify.sh`, and every config's in `formal/witness_fence/README.md` and `formal/tlc/README.md` |

## Limits (why this is not production)

- **Parity is not proof.** The kernel agrees with the reference on every case exercised. That is
  not an equivalence proof, and not a statement about the protocol's safety. Only the unanchored
  ADVANCE transition is ported:
  - transport (TLS, pins, framing) is milestone 2;
  - signature-verification policy (O12), the anchored witness, and the signer and consensus
    transitions are later milestones.
- **One OpenSSL build** (3.0.13) was exercised for signing.
- **The anchor is simulated.** A file stands in for a TPM 2.0 NV counter or an HSM, and the
  results rest on it never rolling back.
- **Bounded models.** Several model results are bounded only, as listed in the READMEs. Liveness
  is tested, not proved. The TLAPS proof stack was never supplied, so `--require-all-four` exits 3.
- **No independent hosts.** All processes run on one machine over loopback (gate G2). There is no
  wide-area run.
- **O5.1 is on hold.** It has no implementation. The oracle is a test fixture, not an
  implementation.
- **The owner's act:** PR #2 needs the `tests-approved` label (approved at cdabdd1).

Full lists: `.claude/state.json` (26 open risks, next steps) and
`docs/research/woven-maths-current.md` §10 (open items O1 to O20).

## Keeping it safe offline

- Keep `SHA256SUMS` apart from the package, or sign it with `gpg --detach-sign SHA256SUMS`; the
  same for the toolchain archive's `.sha256` file.
- `git clone <bundle> -b claude/superpowers-workflow-install-jfz2iv` gives a working copy with no
  GitHub access.

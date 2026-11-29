# Where everything is: formulas, equations, algorithms, models and evidence

Every path below is relative to `woven-ledger-a616149/`, the source tree in this package. The
same tree is the `claude/superpowers-workflow-install-jfz2iv` branch of the git bundle.

Each established result carries a status label, defined at the top of
`docs/research/woven-maths-current.md`: Proved, Model-checked (complete), Model-checked (bounded),
Measured, Argued, Open.

## 1. The mathematics, in one place

`docs/research/woven-maths-current.md` (updated 2026-11-28) holds every formula, rule and theorem
the protocol and its tests rely on, each with its status:

| § | Contents |
|---|---|
| 1 | System model and notation: the two axes (Warp × Weft), validators, faults, rounds |
| 2 | Quorum arithmetic: intersection, the product rule, placement counts at 4 + 4, behaviour across rounds, the weak certificate for a round skip |
| 3 | Rounds, locks and timeouts: the lock rule, timeout backoff, proposer runs, the adaptive base timeout (change 29), the exact Mann–Whitney test |
| 4 | Withdrawal ("unasking") as a decided value |
| 5.1–5.9 | The witness fence (P5 changes 17 to 35): the watermark, the storage rule, one operation per sequence number, the durable request with three receipts, the start-up continuity decision, Lemma 3, bootstrap registration, model-checked results |
| 5.10 | The witness anchor (change 36): anchor per witness, generations, re-enrolment, seeding, quiet period |
| 5.10a | One deadline per witness round and an elapsed-time quiet period (change 37), with the timing bound `window·(1+ρ) < quiet·(1−ρ)` |
| 5.11 | O5.1 pending-operation recovery (research only, on hold) and its promotion gate |
| **5.12** | **The Rust kernel, milestone 1:** the unanchored ADVANCE transition as equations (read rule, parse rules, dispatch order, the storable predicate, the store rule, the receipt body and line), the D1 equivalence lemma with its proof, the parity relation the harness checks, and the evidence |
| 6 | Availability under correlated failures (exact, per-axis) |
| 7 | Cryptography: Ed25519 (RFC 8032), the two backends and where they disagree, digests and domain prefixes |
| 8 | Statistics used elsewhere |
| 9 | Supplied material and its verdicts |
| 10 | Open items O1 to O20, each with an acceptance criterion |

Longer derivations stay in their own files:

| File | Contents |
|---|---|
| `docs/research/rule-of-five-and-unasking.md` | The rule of five as a stopping rule (proofs), quorum arithmetic of the weave, stalls and their fixes on the testnet, caps on attempts, the three unasking rules, withdrawal as a decided value |
| `docs/research/p5-timeouts-availability-registration.md` | P5 changes 29 to 31: the adaptive-timeout A/B on the testnet, correlated-failure availability, bootstrap registration, OpenSSL Ed25519 |
| `docs/research/2026-11-22-threads.md`, `2026-11-22-swarm-graph.md`, `harness-loop-graph-audit.md` | Research threads and the harness audit |
| `docs/research/claims.jsonl` with `sources.json` | 96 checked claims, each with a verdict and evidence; run `npm run claims` to validate |

## 2. Algorithms and designs

| File | Contents |
|---|---|
| `docs/superpowers/specs/2026-11-28-rust-kernel-design.md` | The Rust kernel and differential harness: the reference transition step by step (§5.1), the Python quirks the kernel reproduces (§5.2), the kernel's structure (§5.3), the adapter (§5.4), the vector and observation formats (§5.5), scope (§5.6), done-when (§5.7), later milestones (§6), the 26 open risks grouped by dependency with acceptance checks (§7), and decisions D1 and D2 (§8) |
| `docs/superpowers/plans/2026-11-28-rust-kernel-m1.md` | The milestone-1 plan: global constraints, **golden values** (exact signed body, signature, response line, escaping, RFC 8032 test 1), review focus, ten tasks with their tests |
| `docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md` | The witness anchor (change 36) |
| `docs/superpowers/specs/2026-11-26-o5-1-recovery-design.md` | O5.1 recovery (on hold) and the interface its regression tests fix |
| `verification/run_p5_multiheight_testnet.py` | The P5 reference implementation: signer, witness daemon, testnet rig and campaigns. Its header lists every numbered change (10 to 37) with its reason |
| `kernel/README.md` | The Rust kernel: what it is, how to build and test it, the pins, the parity suite, the mutants and the extended run |
| `kernel/woven-kernel/src/` | `pyjson.rs` (a JSON reader with CPython `json.loads` semantics), `canonical.rs` (the `json.dumps` writers), `keyid.rs` (D1), `crypto.rs` (Ed25519), `witness/advance.rs` (the transition) |
| `verification/kernel_parity/` | The harness: `vectors.py`, `reference_adapter.py` (runs the pinned handler's own source), `compare.py`, `make_handwritten.py`, `gen_mutations.py` (17 operators), `run_extended.py`, `capture.py` (the recording TLS proxy) |

## 3. Formal models (TLA+, TLC 1.7.4)

| File | Contents |
|---|---|
| `formal/README.md` | Which spec is which. `formal/formal_p2_corrected/WovenP2_Core.tla` is canonical |
| `formal/tlc/README.md` | Every TLC run of the P2 specs (regimes, withdrawal, local cap), complete or bounded, with its config |
| `formal/witness_fence/README.md` | `WitnessFence.tla` (change 35), `WitnessAnchor.tla` (change 36), `WitnessRecovery.tla` and `WitnessRecoveryChecks.tla` (O5.1), `WitnessRecoveryTime.tla` (the O5.1 promotion gate and change 37's bound): every config, its result and what it means |
| `formal/witness_fence/results/*.out` | The TLC log of each run, with the module's hash, the config and the worker count |
| `formal/research_rof5_mu5/README.md` | The ROF-5 / MU-5 research models |

## 4. Evidence (logs and probes)

`docs/research/probes/<name>/README.md`, one per topic. Each states what its logs show and how to
reproduce them:

| Probe | Topic |
|---|---|
| `kernel-m1` | Rust kernel parity: logs per Python version, the extended run, planted faults, crate ages |
| `round-deadline` | Change 37: failing-first and after logs, guard mutations, the regression on the final runner |
| `recovery-o5-1` | O5.1: the 42 waits, the regression tests, the oracle, the controlled replay, the anchored crash matrices |
| `witness-anchor` | Change 36: tests, regression, cost |
| `exact-target` | Change 35 |
| `fence-limits` | The fence's limits, crash matrices, fence search, registration race |
| `availability`, `timeout-ab`, `peer-transport`, `ed25519-speed` | Measurements |
| `rule-of-five`, `rof5-mu5`, `cpc-2026-11-25`, `r3-2026-11-25`, `p0-staged`, `harness-map`, `visual-steering` | Models, assessments of supplied material, the harness |

## 5. Project state

`.claude/state.json` holds the decisions, the rejected approaches (with reasons), the 26 open risks
and the next steps. `CLAUDE.md` gives the project's rules and commands. `README.md` covers the app.

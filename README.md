# Woven-Whale-Quantum-Ledger
Using consensus mechanisms and formulas to ‘weave’ a ‘tapestry/cloth’ of chains, informed by echolocation And the ‘time-bend’ of the whale cortex

## Layout

| Path | Contents |
|------|----------|
| `src/` | Lock desk app (TanStack Start + React + Tailwind): P2/P4 signer-state checker and quorum scans |
| `formal/` | TLA+ models of the P2 dual-axis (Warp × Weft) lock-transfer protocol |
| `docs/research/` | Research notes, the claims ledger, and `rule-of-five-and-unasking.md`: formulas, proofs, model-checking results and models for capping attempts and for withdrawing ("unasking") a question |
| `verification/` | Stdlib-only Python suites (v5.6 telemetry benchmark, P3/P4 gate suite) |

## App

Requires Node ≥ 22.18.

```sh
npm ci
npm run dev      # http://localhost:8080
npm run check    # typecheck, lint, tests, build
```

## Verification suites

```sh
cd "$(mktemp -d)" && python3 /path/to/repo/verification/run_p3_p4_rev3_suite.py
```

Each suite writes a JSON result file to the current directory. Do not run with `python -O`: the checks are `assert` statements.

| Suite | Covers | Status |
|-------|--------|--------|
| `run_p3_p4_rev3_suite.py` | The repaired suite with P4 defects D1–D5 fixed: signer-owned timeout clock, witness refuses same-seq conflicting writes, attested height advance, retransmit re-broadcast, signed witness ADVANCE. Adds controls D1–D5 (27 in all). | Current. Output must match `verification/expected/woven_p3_p4_rev3_results.json` byte for byte (CI checks this). Regression tests: `test_p4_defects.py` (fail on the verbatim copy). Changes listed in its header. |
| `run_p3_p4_repaired_suite.py` | P3 full-action refinement monitor; P4 RFC 8032 Ed25519 signer, SQLite DELETE/FULL, two-phase intents, 4 witness daemons (3-of-4, loopback) | Reference: reproduces the uploaded results byte for byte (`verification/expected/woven_p3_p4_repaired_results.json`, CI checks this). Has defects D1–D5, fixed in rev 3. |
| `run_p3_p4_gate_suite.py` | Rev 2 P3/P4 gate (HMAC signer, in-process witnesses) | Superseded by the repaired suite; kept as a regression baseline. |
| `run_woven_v56_verification.py` | v5.6 telemetry benchmark | Current. |
| `run_p5_multiheight_testnet.py` | P5 loopback testnet: 8–10 validator processes + 4 mTLS witnesses; C1 epoch rotation, C2 fail-closed unpinned epoch, C3 1W+1E equivocation, C4 SIGKILL catch-up | Current. Adds round skip, timeout backoff, the locked-validator fixes, the certificate behind a lock sent on with the precommit, checks on peer messages and witness requests, and a retry when too few witnesses answer, to the supplied Drop B (sixteen changes, listed in its header; rules tested by `test_p5_liveness.py` and `test_p5_hidden_lock.py`). Needs `openssl`. Harness deadlines scale by 4 ÷ usable CPUs (`WOVEN_P5_TIME_SCALE` overrides). |
| `test_p5_hidden_lock.py` | P5 liveness under one Byzantine validator per axis, on the real witness and validator processes with the test playing the Byzantine pair: planted locks (one; two on different values; alternating re-locks) and messages no node should act on (malformed JSON; a signed proposal whose value is not a string, is not UTF-8 text or is too long for a witness; signed votes unfit for a certificate; witness requests the witness cannot store); a witness outage with no attack; two controls | Current, in CI. Regression test for testnet changes 9 to 16: every scenario failed on the testnet before its fix (the file's header quotes each failure). Not covered: a lock taken too late in a round for the next proposer to learn of it. Needs `openssl`. |

Disposition for all suites: `RESEARCH_GO_PRODUCTION_NO_GO`. Gates G2, P2–P7 stay open: loopback witnesses cannot detect a joint rollback of signer and witness hosts.

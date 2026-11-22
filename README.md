# Woven-Whale-Quantum-Ledger
Using consensus mechanisms and formulas to ‘weave’ a ‘tapestry/cloth’ of chains, informed by echolocation And the ‘time-bend’ of the whale cortex

## Layout

| Path | Contents |
|------|----------|
| `src/` | Lock desk app (TanStack Start + React + Tailwind): P2/P4 signer-state checker and quorum scans |
| `formal/` | TLA+ models of the P2 dual-axis (Warp × Weft) lock-transfer protocol |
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
cd "$(mktemp -d)" && python3 /path/to/repo/verification/run_p3_p4_repaired_suite.py
```

Each suite writes a JSON result file to the current directory. Do not run with `python -O`: the checks are `assert` statements.

| Suite | Covers | Status |
|-------|--------|--------|
| `run_p3_p4_repaired_suite.py` | P3 full-action refinement monitor; P4 RFC 8032 Ed25519 signer, SQLite DELETE/FULL, two-phase intents, 4 witness daemons (3-of-4, loopback) | Current. Output must match `verification/expected/woven_p3_p4_repaired_results.json` byte for byte (CI checks this). Known defects: `.claude/state.json` `open_risks`. |
| `run_p3_p4_gate_suite.py` | Rev 2 P3/P4 gate (HMAC signer, in-process witnesses) | Superseded by the repaired suite; kept as a regression baseline. |
| `run_woven_v56_verification.py` | v5.6 telemetry benchmark | Current. |

Disposition for all suites: `RESEARCH_GO_PRODUCTION_NO_GO`. Gates G2, P2–P7 stay open: loopback witnesses cannot detect a joint rollback of signer and witness hosts.

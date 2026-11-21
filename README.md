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
cd "$(mktemp -d)" && python3 /path/to/repo/verification/run_p3_p4_gate_suite.py
```

Each suite writes a JSON result file to the current directory. Do not run with `python -O`: the checks are `assert` statements.

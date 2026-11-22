# Woven-Whale-Quantum-Ledger

Dual-axis (Warp × Weft) BFT lock-transfer protocol: a React lock-desk app, TLA+ models of the P2 protocol, and Python gate suites.

## Run

- App (Node ≥ 22.18): `npm ci`, `npm run dev` (port 8080), `npm run check` (typecheck, lint, tests, build). `check` must pass before you finish.
- TLC: `formal/tlc/run.sh <MC_module.tla> <cfg/...cfg>`. Write long runs to a log file; read `formal/tlc/README.md` first.
- Python suites: `python3 verification/<suite>.py` from a temp dir. Never run them with `-O`: the checks are `assert`s.

## Where things live

- `src/lib/`: quorum and lock logic, with `*.test.ts` (node --test).
- `src/routes/`: TanStack Start routes.
- `formal/`: TLA+ specs. `formal/tlc/` holds the harness, configs and results.
- `verification/`: stdlib-only gate suites.
- `.claude/hooks/`: enforced rules (below), with tests in `.claude/hooks/test/`.
- `.claude/state.json`: decisions, rejected approaches, open risks and next steps. It is loaded at session start.

## Enforced by hooks

- Pushes to `main` or `master` are denied.
- Editing an existing test file or `verification/*.py` needs the user's approval.
- After each edit, ESLint and `tsc` run on TS/JS files, plus syntax checks on Python and JSON files and a schema check on `.claude/state.json`.
- Claude cannot stop while `npm run check` fails on uncommitted app changes. The hook gives up after 3 attempts.

## Rules that need judgment

- Fix the code, not the check. If a test is wrong, say why before changing it.
- Record lasting decisions, rejected approaches (and why) and new risks in `.claude/state.json`. Set `updated` to today.
- Model-checking claims need the config and the TLC result. "No violation within N minutes" is not "safe".
- No secrets in the repo. Pin dependencies to exact versions that are at least two weeks old.

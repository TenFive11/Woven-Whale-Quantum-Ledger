# Woven-Whale-Quantum-Ledger

Dual-axis (Warp × Weft) BFT lock-transfer protocol: a React lock-desk app, TLA+ models of the P2 protocol, and Python gate suites.

## Run

- App (Node ≥ 22.18): `npm ci`, `npm run dev` (port 8080), `npm run check` (typecheck, lint, tests, build).
- Tests print one `ERROR file:line > test > cause` line per failure and a `PASS n FAIL m` summary. Use `npm run test:verbose` for full output.
- TLC: `formal/tlc/run.sh <MC_module.tla> <cfg/...cfg>`. Write long runs to a log file; read `formal/tlc/README.md` first.
  For the canonical spec and the modules that extend it: `formal/tlc/run_core.sh <module.tla> <config.cfg>` (files in `formal/formal_p2_corrected/`).
- Python suites: `python3 verification/<suite>.py` from a temp dir. Never run them with `-O`: the checks are `assert`s.
- Traces: `npm run trace -- 30` shows hook events and per-turn token use from `.claude/traces.jsonl`.

## Where things live

- `src/lib/`: quorum and lock logic, with `*.test.ts` (node --test).
- `src/routes/`: TanStack Start routes.
- `formal/`: TLA+ specs. `formal/tlc/` holds the harness, configs and results.
- `verification/`: stdlib-only gate suites.
- `kernel/woven-witness/`: the Rust M2 witness (unanchored, pinned mTLS, SQLite); its harness is `verification/witness_m2/`, its suites `verification/test_witness_m2*.py`, its CI `.github/workflows/witness.yml`.
- `.claude/hooks/`: enforced rules (below), with tests in `.claude/hooks/test/`.
- `.claude/agents/`:
  - `untrusted-reader`: Read, Grep and Glob only; the only step that reads uploads or external material raw.
  - `contract-reviewer`: read-only; BLOCKING or APPROVE against the contract's `done_when`.

  Tool limits are tested in `scripts/test/agents.test.mjs`.

- `scripts/`: test reporter, CI gate scripts and the credential scan (`scripts/secret-scan.mjs`), with tests in `scripts/test/`.
  `scripts/package/`: build and verify scripts of the offline package and its Rust toolchain companion archive.
- `.claude/state.json`: decisions, rejected approaches, open risks and next steps. It is loaded at session start.
- `AGENTS.md`: the same rules for Codex, Cursor and Antigravity, plus EOS card coordination. EOS runs as a global CLI and user-level MCP server; no EOS code is committed here (AGPL). Setup and pins: `docs/tooling/eos-setup.md`.

## Task contract

For any task that changes more than one file, first copy `.claude/contract.template.json` to `.claude/contract.json` and fill it in:

- goal;
- constraints;
- `files_to_change` (globs);
- `test_first`;
- `done_when`;
- optionally `checks`, the commands that prove it (default `npm run check`);
- optionally `budget_output_tokens`: once the session's output tokens pass it, the finish gate hands over instead of blocking;
- `base`, set to `git rev-parse HEAD` when the task starts. Scope is measured from it, so earlier commits on the branch are not flagged. The template's all-zero value fails the gate until you set it.

The contract is gitignored and validated on every edit. Delete it when the task is merged. A contract is required at stop for multi-file changes: the finish gate counts every file changed since the session started, including changes brought in by a pull or rebase.

## Enforced by hooks and CI

- **Denied:** pushes to `main` or `master`, force pushes, and reading or naming secrets files (`.env*`, keys). Permission deny rules back this up.
- **Asked:** `--force-with-lease`, and editing an existing test or `verification/*.py`.
- **After each edit:** ESLint and `tsc` on TS/JS files, syntax checks on Python and JSON, and schema checks on the state and contract files.
- **Finish gate (Stop hook):** checks the real diff against the merge base with `origin/main`, committed or not, so shell edits count. Claude cannot stop while:
  - an existing check changed other than through an approved Edit;
  - a changed file is outside the contract's `files_to_change`;
  - there is no contract and more than one file changed since the session started (pulls and rebases count);
  - the contract's checks (or `npm run check`) fail.

  The gate hands over to the user after 3 attempts (retry cap), as soon as the same failure repeats (stall exit; digits are ignored when comparing), or once the contract's token budget is spent (budget exit).

- **Traces:** every call of the tools the guard watches (Bash, Read, Grep, Edit, Write, NotebookEdit: its matcher in `.claude/settings.json`; tool and file, never the command text), every edit check and every stop with its token use go to `.claude/traces.jsonl`. Other tools (Glob, agents, web, MCP) are not traced.
- **Map:** `.claude/harness-map.json` lists each harness, loop and graph rule with the tests that enforce it, or why none can. `scripts/test/harness-map.test.mjs` fails if a mapped test or a path named here no longer exists.

- **CI** (`.github/workflows/check.yml`): `npm run check`, the verification suites and the P5 loopback testnet (job `p5-testnet`) on every push. `.github/workflows/secret-scan.yml` scans the tree and every blob in the history for credentials. On a PR, `protected-checks` (its own PR-only workflow) fails if an existing check was edited, unless the PR has the `tests-approved` label.

## Review loop

- `/harness-review` (weekly): group non-green finish-gate exits from the traces, propose one harness addition and one decay-check removal on a branch. It never merges.
- Research notes that shaped the harness: `docs/research/`. Checked claims live in `docs/research/claims.jsonl` (sources in `docs/research/sources.json`); query and validate with `npm run claims -- --thread <t> --verdict <v>`.
- Ingesting uploads, drops or paper threads: follow the `ingest-drop` skill (`.claude/skills/ingest-drop/SKILL.md`).
- Before reporting a multi-file task done, run the `contract-reviewer` agent and fix every BLOCKING item.
- A few exact commands are allow-listed in `.claude/settings.json`: `git status`, `git diff`, `git log --oneline -20`, `npm run check`, `npm test`, `npm run claims` and `npm run trace`, with no arguments. Wildcards are banned by `scripts/test/agents.test.mjs`, because each one tried opened a hole (`node --test *`, `git diff --output`, npm's own `--script-shell`). Deny rules still win.

## Rules that need judgment

- Fix the code, not the check. If a test is wrong, say why before changing it.
- Record lasting decisions, rejected approaches (and why) and new risks in `.claude/state.json`. Set `updated` to today.
- Model-checking claims need the config and the TLC result. "No violation within N minutes" is not "safe".
- No secrets in the repo. Pin dependencies to exact versions that are at least two weeks old.
- When the `eos` MCP server is available, claim a card before starting work and release it when done, as `AGENTS.md` describes. Its checks do not replace the contract's `done_when`.

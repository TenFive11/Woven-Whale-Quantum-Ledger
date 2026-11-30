# Harness, loop, graph: the checklist against this repository (2026-11-26)

The owner pasted a post, "Harness, Loop, Graph: The 3 Layers That Decide If Your AI Agent Works"
(8 Nov). It splits an agent system into three layers:

- the harness: what the agent can do (contract, map, tools, memory, walls, traces);
- the loop: how it knows it is right (a check written first, evidence and not self-report,
  feedback as expected vs saw, a retry cap, a budget, an exit when the same result repeats);
- the graph: what happens next (bounded nodes, real dependencies, separate contexts, frozen
  results, gates priced by the cost of undo).

It ends with a 16-item checklist and two rules that apply to all layers: write every rule twice,
as guidance and as a check; and let every failure upgrade the system.

## How it was used

- **As a checklist, not as evidence.** The post's quoted tweets (Karpathy, Hashimoto, Cherny,
  Steinberger and others) and its asides about vendors were not checked against primary sources,
  and nothing here relies on them, so the ledger has no rows for them. Its recommendations are
  design advice, and each was tested against this repository's harness instead.
- **One file holds the result.** `.claude/harness-map.json` has one entry per item: its layer,
  the mechanism that carries it, and the tests that fail when it breaks. Where no check can
  observe a rule, the entry is marked guide-only or not-applicable, with the reason.
  `scripts/test/harness-map.test.mjs` fails if an item is missing, a named file is gone, or a
  named test no longer exists. That is the post's "write it twice", applied to the map itself.

## Result

| | Enforced by a test | Partial or guide-only (reason in the map) | Not applicable |
|---|---|---|---|
| Harness (6) | contract before the run; map; tool contracts and failure states; decisions in files | **partial:** every call of the six tools the guard is registered for is traced; Glob, agent, web and MCP calls are not (scope kept by the owner; full coverage would be a separate trace-only hook) | sandbox: provided by the environment |
| Loop (5) | expected vs saw; retry cap and token budget; same result twice escalates | green written first, and the check failing once on purpose: no hook can see a test fail on the code before the change, so the contract-reviewer re-runs it on the base | |
| Graph (5) | own context per worker; passed nodes frozen; gates priced by undo | single loop first: a judgement per task | early-start test: the harness has no workflow graph whose edges could be tested |
| All (2) | rules written twice (the map) | every failure upgrades the system: `/harness-review` proposes on a branch, and a human merges | |

## What was missing, and what changed

Before this change, five items were guidance only, or were silently broken:

1. **"Success is defined before the run starts."** CLAUDE.md says a multi-file task needs a
   contract, but no check enforced it.
   - Now session-start records the commit the session began from, first start only, so a
     resume or compaction keeps it.
   - A contract is required at stop for multi-file changes. The gate checks when the agent tries
     to stop, not before work starts. It counts every file changed since the session's start
     point, committed or not, including changes brought in by a pull or rebase.
   - Test: `requires a contract once a session has changed more than one file`.
2. **"Every tool call is traced."** The guard traced only the calls it denied or asked about.
   - Now it traces every call it sees: the tool, and the file for file tools. It never records
     command text, which can carry tokens.
   - It sees only the six tools its matcher in `.claude/settings.json` names (Bash, Read, Grep,
     Edit, Write, NotebookEdit). The first version of this note said "every tool call"; the
     contract review found the gap. The map marks the item partial.
   - The owner kept that scope for this change (2026-11-26). If full tool-call coverage becomes a
     requirement, it is a separate trace-only hook that records tool names and file paths where
     available. It is not a wider guard matcher.
   - A test keeps CLAUDE.md's list equal to the configured matcher.
   - The summary counts calls per tool and keeps them out of its "last N" list.
   - Tests: `traces every allowed call too, ...`, `counts every tool call per tool ...` and
     `the traced tools CLAUDE.md names are exactly the guard's matcher`.
3. **"There's a retry cap and a token budget."** The retry cap existed (3 blocks), but CLAUDE.md
   called it the "budget exit". There was no token budget.
   - Now a contract may set `budget_output_tokens`. Once the session's output tokens pass it, the
     gate hands over with what is not green instead of blocking again. A green finish over budget
     is reported too.
   - It never skips the first block. The agent writes the contract, and the first version let a
     budget of 1 pass a tampered check on the first stop (contract review). After one block it is
     no weaker than the stall exit.
   - The retry cap is now called the retry cap.
   - Tests: `hands over instead of blocking once the token budget is spent (budget exit)`,
     `accepts an optional output-token budget, a positive integer` and `never lets a budget skip
     the first block ...`.
4. **"The root guide is a map."** No check that its paths are real, and one was not:
   CLAUDE.md named `sources.json`, which is at `docs/research/sources.json`. Fixed.
   - The test now checks every path the guide names. Gitignored per-task files are allowed to
     be absent.
   - It also caps CLAUDE.md at 100 lines, so it stays a map.
5. **"Write it twice."** Nothing linked a rule to its check. That is now the harness map and its
   test, described above.

Failing-first: `probes/harness-map/before.out` (committed in 56e890d). The tests of 3bfd88d,
unchanged at 56e890d, were run on a clean copy of 913f8ec, with repository-relative paths only:
`PASS 36 FAIL 10`.

- The 10 failures are all new tests: 5 hook tests and 5 map tests.
- The 33 hook tests that existed at 913f8ec pass.
- Three tests pass there because they need no implementation:
  - the path extractor's negative control;
  - the test-name matcher's negative control;
  - the first-block guard, which the base passes because it rejected the budget key.

On 56e890d, `npm test` passes all 82 tests (79 before the contract review's fixes).

## Limits

- **The contract is required at stop, not before work starts.** The count runs from the
  session's first start. A `git pull`, rebase or branch switch during the session also counts as
  changed files. A container restart
  clears the memo outside the repository and moves the start point to the current commit, which
  only makes the wall more lenient. A session that deletes its contract after a multi-file task
  is blocked until it stops (the retry cap or stall exit then hand over).
- **The token budget is checked when the agent tries to stop, not mid-turn.** No hook can end a
  turn early. It counts the session's output tokens from the transcript, so it is per session,
  not per task.
- **Guide-only items stay guide-only.** Failing-first evidence is a per-task artifact, checked by
  an independent reviewer, not by a hook.

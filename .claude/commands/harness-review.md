---
description: Weekly harness review (loop 3). Turn repeated failures into one permanent harness change, and test whether one existing piece is still needed. Proposes only; never merges.
---

Review how the harness performed and propose at most ONE addition and ONE removal. Do not merge or push anything to `main`.

1. **Evidence.** Run `npm run trace -- 200` and read `.claude/state.json` (`rejected`, `open_risks`). From the traces, list every finish-gate exit that was not green: `stalled`, budget (`BLOCKED(3)` then a give-up), and repeated `PostToolUse` failures. Group them by cause and count each group. Quote the trace lines you used.
2. **One addition.** For the largest group, propose one change, in this order of preference:
   1. a permission deny rule or hook check (a wall);
   2. a lint rule or test (a static check);
   3. a tool or script that shows the agent what it could not see;
   4. one line in `CLAUDE.md`, tied to the specific failure it prevents.
   Write the check first and show it failing on the recorded failure, then make it pass.
3. **One removal (decay check).** Pick one harness piece older than the last model change: a hook rule, a `CLAUDE.md` line or a CI step. Name the failure it was added for. On a branch, remove it, re-run `npm run check` and the affected suites, and report whether anything got worse. Keep it if it did, and say why in `.claude/state.json`.
4. **Hand over.** Put both proposals on a branch with before/after evidence, and record the decision in `.claude/state.json`. A human merges, because a loop that edits its own guardrails can remove them.

If there were no non-green exits since the last review, say so and stop. Do not invent work.

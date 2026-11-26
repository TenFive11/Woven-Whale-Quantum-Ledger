---
description: Weekly harness review (loop 3). Turn repeated failures into one permanent harness change, and test whether one existing piece is still needed. Proposes only; never merges.
---

Review how the harness performed and propose at most ONE addition and ONE removal. Do not merge or push anything to `main`.

1. **Evidence.** Run `npm run trace -- 200` and read `.claude/state.json` (`rejected`, `open_risks`). From the traces, list every finish-gate exit that was not green: `stalled`, the retry cap (`BLOCKED(3)` then a give-up), `OVER-BUDGET` (the contract's token budget spent), `Stop` lines blocked for a missing contract, and repeated `PostToolUse` failures. Group them by cause and count each group. Quote the trace lines you used.
2. **One addition.** For the largest group, propose one change. Write its check first, show it failing on the recorded failure, then make it pass. Order of preference:
   1. a permission deny rule or hook check (a wall);
   2. a lint rule or test (a static check);
   3. a tool or script that shows the agent what it could not see;
   4. one line in `CLAUDE.md`, tied to the specific failure it prevents.
3. **One removal (decay check).** Pick one harness piece older than the last model change: a hook rule, a `CLAUDE.md` line or a CI step. Name the failure it was added for. On a branch, remove it, re-run `npm run check` and the affected suites, and report whether anything got worse. Keep it if it did, and say why in `.claude/state.json`.
4. **Model-dependent probes (only after a model change).** Behaviour measured on one model is not a constant. Re-run each probe under `docs/research/probes/` per its README (for example `visual-steering`: does an irrelevant image steer coding choices?). Compare with the committed results and update the matching `docs/research/claims.jsonl` row (match by claim text). Report effects with counts and p-values. Never trust the agent's own explanation of why it chose something: arXiv 2610.36449 found that reasoning traces deny the steering most of the time.
5. **Hand over.** Put both proposals on a branch with before/after evidence, and record the decision in `.claude/state.json`. A human merges, because a loop that edits its own guardrails can remove them.

If there were no non-green exits since the last review, say so and stop. Do not invent work.

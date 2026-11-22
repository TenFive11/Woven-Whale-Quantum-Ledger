# "300 agents, one graph, and a loop that edits the loop" (Sep 5): digest and fit to this repo

**What it is:** a practitioner build guide (a post, not a study) in 14 steps and four phases:

- **spine** (a loop that finishes and refuses bad work);
- **graph** (memory with a shape);
- **dynamic workflows** (scope chosen from graph state);
- **routines** (a schedule plus a review loop that edits its own instruction files, with human approval).

Its example domain is market research with a Kimi K3 agent swarm.

**Checked claims** (in `docs/research/claims.jsonl`, thread `swarm-graph`; `npm run claims -- --thread swarm-graph`):

- _Up to 300 agents on one problem_: **vendor-only**. Moonshot's help pages give up to 300 sub-agents; the figure dates from K2.6, and K3 now powers the feature. "4.5× faster" is vendor-only too, with no independent benchmark found.
- _A self-reviewing agent approves its own work, so the gate must sit outside_: **corrected**. Lulla et al. (arXiv 2608.21884) list maker/checker verification as a building block and report "verifier theater" from practitioner sources, but measure no self-approval rate. The design rule stands as practice, not as a measured effect.
- _The second run costs a fraction of the first_ and _a market map replaces a four-figure analyst contract_: **unsupported**, asserted without data.

The method is consistent with the measured sources: Loop Engineering's building blocks, and NBER w35275's point that human review is the bottleneck. The business claims are not evidenced.

## The 14 steps against this repo

| #    | Step                                                                     | Here                                                                                                                              | Status                                                 |
| ---- | ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ |
| 1    | Pick a frequent, reversible task                                         | Drop/thread ingestion recurs every session and is reversible (branch, no merge)                                                   | Have                                                   |
| 2    | Stop condition in counts, hard caps                                      | Finish gate: green, budget (3), stall (same failure twice); contract `done_when`                                                  | Have                                                   |
| 3    | Procedure in SKILL.md, with a self-check                                 | `.claude/skills/ingest-drop/SKILL.md` (added 2026-11-22)                                                                          | **Added**                                              |
| 4    | Gate outside the agent, cheapest first                                   | Hooks and scripts (deterministic) → CI → human review; existing checks need approval                                              | Have; the human gate is missing (no branch protection) |
| 5    | Decide what a node is, in writing                                        | Ledger schema: one row = one claim, with verdict, source and evidence                                                             | **Added** (`scripts/claims.mjs`)                       |
| 6    | Alias table before the first launch                                      | `docs/research/sources.json`: canonical source ids; unknown ids are rejected                                                      | **Added**                                              |
| 7    | Fixed return schema                                                      | Contract and state schemas, ledger schema, results JSON with fixed keys                                                           | Have                                                   |
| 8    | Evidence line on every edge                                              | Every ledger claim carries an `evidence` quote; `corrected` requires a `correction`                                               | **Added**                                              |
| 9–11 | Launch is a query; route by state; retry with the failure reason, capped | The gate retries with the failure report, capped by budget and stall; `npm run claims -- --verdict unsupported` lists open claims | Partial: no node-level routing (no swarm here)         |
| 12   | Routine plus event trigger                                               | CI on every push (event). No scheduled routine                                                                                    | Event: have. Schedule: **needs your consent**          |
| 13   | Corrections live in a file                                               | `.claude/state.json` (`rejected` with the refuting data; decisions), loaded at session start                                      | Have                                                   |
| 14   | Weekly meta-loop proposes diffs, a human approves                        | `/harness-review`: one addition plus one decay-check removal, proposals only                                                      | Have                                                   |

## Deliberately not adopted

- **A 300-agent swarm.** The work here (protocol debugging, proofs, harness) is mostly sequential. The earlier loop guide cites a study (Kim et al., _not checked here_) reporting worse results for multi-agent setups on step-by-step tasks. One agent with a strong gate fits this repo.
- **Node-state routing (step 10)** until there is a graph large enough to need it. The ledger has 22 rows.

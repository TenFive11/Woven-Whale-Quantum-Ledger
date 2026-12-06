# EOS (novaspivack/eos): assessment, 2026-12-06

**Input:** an uploaded announcement post (`docs/research/probes/eos/post.txt`, verbatim).
**Primary source:** the repository at `063fc307d1e5331052c5d9c2d2e5e28c4762ce56` (v0.9.0).
**Verdicts:** `docs/research/claims.jsonl`, thread `eos` (c125–c143). **Probes and recorded output:**
`docs/research/probes/eos/`.

## Outcome

Adopted as **Option 1**: a global CLI plus user-level MCP entries for Claude Code, Claude Desktop,
Cursor, Codex and Antigravity. No EOS code is committed. Setup: `docs/tooling/eos-setup.md`.
Install is not before 2026-12-20, under the two-week pin rule.

## What holds

- **Claim lock:** one winner out of 20 concurrent claimers (P1). Over MCP, a second agent's
  `eos_claim` on a held card returns `CardClaimedError`, and release works.
- **`validate --strict`:** catches dependency cycles (P2) and edits to committed decisions (P3,
  with a clean baseline P3a).
- **Dashboard:** refuses non-loopback binds (P4), and its HTML loads nothing remote.
- **Broken spec links:** caught by `validate --strict` (P2b).
- **No LLM in the core:** the only outbound paths are opt-in (P7).
- **Demo:** 16 epics and 152 cards (P6).
- **Layout:** the global runtime on a repository with no `eos/` directory reports `clean_unvendored`
  from `verify-repo --strict`, and init, new, ready, claim, release, render and checkpoint all ran.

## What does not hold as posted

- **"Zero double-claiming" across the four IDEs** holds only on one machine's local disk (the
  vendor's own docs say so). Cloud agents are outside it (c125).
- **"Hash-bound evidence goes stale the moment a file changes"** does not apply to card evidence,
  which is checked for existence only (P5b, c129).
- **"Claimed-card immutability"** is enforced on dashboard edits only. The CLI `status` command
  reassigns a card another agent holds, with no check (P8, c136). `AGENTS.md` forbids it.
- **Codex has no config generator** and cloud agents cannot reach a local stdio MCP server
  (c134).
- **"10 million lines"** and **"60 seconds"** are unsupported (c133, c141).
- **Session capture, assistant chat, the theory module, the onboarding prompt and the
  dashboard views** are vendor-only: the code or files exist, but none was run (c137–c140, c143).

## Risks

- **Maturity:** public history began 2026-12-02, with 97 commits from v0.4.0 to v0.9.0 in four
  days and no tags. Expect breaking changes; re-probe before every re-pin.
- **License:** AGPL-3.0. "Doesn't make your app AGPL" is the vendor's statement (c132), not a
  legal opinion. Keeping EOS code out of this repository avoids mixing licenses; have counsel
  confirm before the repository goes public.
- **Process:** this was a deviation. The repository's `untrusted-reader` agent was not available
  in the session, so the post was extracted by a read-only Explore agent restricted to reading the
  one file. The EOS source code was read directly, outside that agent.

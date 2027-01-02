# EOS claim probes: the recorded run

`post.txt` is the uploaded announcement post, verbatim (sha256 `2abd892c…24d7161`).

`probe_eos.sh <eos_checkout> <empty_scratch_dir>` runs EOS from a checkout of
`novaspivack/eos` at `063fc307d1e5331052c5d9c2d2e5e28c4762ce56` (v0.9.0, 2026-12-06) against a
throwaway git repository in the scratch directory. It never touches this repository and refuses a
scratch directory that is not empty. Exit code = failed checks.

`probe_eos.063fc30.out` is its output (Python 3.13.18, PyYAML 6.0.3, Linux). Two runs from the committed script
were byte-identical (sha256 `e1026643…de6966f`). The script writes only inside the scratch directory.

| Probe | Post claim (line) | Result |
|---|---|---|
| P1 | "guarantees zero double-claiming" (39) | 20 concurrent `claim` processes on one card: exactly 1 winner. Local filesystem only. |
| P2 | catches "dependency cycles" (49) | `validate --strict` reports the cycle S1-04 ↔ S1-05 |
| P2b | catches "broken spec links" (49) | `validate --strict` reports the missing `docs/missing-spec.md` |
| P3a/P3 | catches "edited append-only decisions (diffed against Git HEAD)" (49) | No finding before the edit; after editing a committed decision: `D-20261206-01 was edited since HEAD; decisions are append-only` |
| P4 | dashboard on "127.0.0.1" (53) | `site serve --host 0.0.0.0` exits with `Refusing to bind` |
| P5a | stale evidence (49) | Deleting a card's evidence file: `stale --strict` exits 1 |
| P5b | "hash-bound evidence that goes stale the moment an underlying file changes" (49) | **Does not hold for card evidence:** after the file changes, `stale --strict` still exits 0. SHA-256 binding exists only in the research bindings (`paper_trail.py`, `claim_store`) |
| P8 | "Humans can't accidentally edit running work" (45) | **Not via the CLI:** `status` by a non-holder on a claimed card exits 0 and reassigns it. The lock (HTTP 409) covers dashboard edits only |
| P6 | "16-epic, 152-card" demo (79) | 16 `_eos/` epics, 152 cards |
| P7 | "never calls an LLM" (31) | Read, not run: network code is only in `eos_control.py` (dashboard chat, only when a provider is configured), `epic.py` (`upgrade-check` to api.github.com, off by default) and `eos_chat_store.py` (local model detection, loopback only) |

Probe history: the first draft of P3 used a malformed decision heading and failed for that reason,
not because of EOS. P3a was added so that P3 cannot pass on a baseline finding. P6's first draft
looked in the wrong directory (`specs/epics/` is the demo's layout).

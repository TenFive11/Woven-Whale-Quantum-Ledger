# Revision 3 uploads of 2026-11-25: what was checked and what was done

The owner supplied an independent PR #2 ruling, a source reassessment of the CPC and Dark-flow
material, the "Revision 3" engineering package in parts, and several pasted rulings in the
message itself. The files were attached to the message, so their text reached this session
directly, not only through the `untrusted-reader` agent as `ingest-drop` asks. They were copied
into the scratchpad, none of them was executed, and nothing from them is copied into the
repository. None contains a secret, personal data or text addressed to an AI. The ledger rows are
c062 to c069; the probe is `probes/r3-2026-11-25/r3_checks.py`.

| File | SHA-256 (first 16) | What it is |
|---|---|---|
| WOVEN_PR2_INDEPENDENT_RULING_2026-11-25.md (uploaded twice, identical) | `62ff5c4b82923b1a` | Independent ruling on the 26a2cc2 archive |
| REPORT.md (uploaded twice, identical) | `413c85c868de6668` | Source reassessment of the CPC and Dark-flow PDFs |
| WOVEN_CPC_DARKFLOW_REASSESSMENT_2026-11-25.zip | `ebab6d4680d2ec52` | Its package; not opened (REPORT.md was supplied separately) |
| woven-maths-current.md | `f9c2596d1a08e21d` | This repository's maths document as of b43386a, unchanged |
| woven-maths-current_2.md | `2a3d1924bfab7a84` | "Revision 3" maths: owner-ratified policy O1-32B, O5.1, O17 to O20 |
| O1_32C_MODEL_REVIEW.md | `22a1d84490bb4e9e` | Review of a proposed recovery O1-32C, with a counterexample |
| CPC_ASSESSMENT_R2.md, DARK_FLOW_ASSESSMENT_R2.md | `6f752f2f47d18d67`, `24cc67e9b566b969` | Revised assessments |
| PR3_TRACK_B_O12_CHECKLIST.md | `50efc4aec0194cfb` | Acceptance specification for strict Ed25519 inputs (not implemented) |
| change32B-candidate.diff, diagnostic-on-32B.diff, proposed-protected-test-amendments.diff, state-ruling.diff | `86d9867386c41ed3`, `4ad9c8b4acd3c509`, `ead26629225f1671`, `56b3ad07fb440859` | Patches against 26a2cc2 |
| reproduce_r3.py, r3_math.json | `20392f38d86af1a0`, `741669b4a7ec25a0` | A reproduction script and its output |

## Which ruling governs

The pasted text holds several rulings that disagree. An earlier one says not to narrow change 27
and to apply `tests-approved` at 26a2cc2. Another accepts the O1-32C recovery design. The
Revision 3 ruling, the latest, keeps O1-32B (exact target), rejects O1-32C for promotion until O5,
keeps PR #2 on hold and grants no protected-check label. This repository follows the Revision 3
ruling. No label, tag, merge or PR action was taken.

## What holds

- **The 26a2cc2 archive did not contain change 32 (c062).** The maths document named no commit;
  it now names change 35 and the code it describes.
- **OpenSSL and the Python verifier accept different Ed25519 inputs (c063).** Reproduced on this
  host's OpenSSL 3.0.13; recorded under O12.
- **The Dark-flow denominator (c067) and the CPC gate counts (c068)** reproduce exactly from
  their stated definitions. One label in REPORT.md is wrong (c069).
- **The 32C counterexample (c065)** reads correctly. It needs two faulty witnesses. It could not
  be run as supplied, because reproduce_r3.py imports a `verification/cpc_gate.py` that was not
  supplied.
- **The fence availability term** `B(u) = (1 − u)⁴ + 4u(1 − u)³` reproduces at
  `p = u = 0.01`: 0.998225 for the product quorum and 0.999354 for the flat quorum (maths §9).

## What does not hold as stated

- **"Change 32 leaves all one-fault behaviour unchanged" (c064).** That was true of the pooled
  count, and is false under the exact-target rule. It is withdrawn in maths §5.7.
- **"136 of 138, 138 of 138 with the two amendments" (c066).** The count used a fake witness set
  that still pooled the counts. With a faithful fake, two more signer-level tests change outcome.
- **The 32B candidate diff** applies to 26a2cc2, not to this tree, which already has changes 32
  to 34. It was ported by hand: `verify_continuity`, the diagnostic, the signer field, the retry
  log and the status file. One more invariant check had to change: the crash matrix assumed that
  only the recorded state is ever sent at start-up. It now also allows the journalled request,
  exactly (`crash_matrix.py` header).

## Done in this repository

- **Change 35** (commit 812c72d) implements O1-32B. It has failing-first tests: 12 of 21 fail on
  ebc0016 and all 21 pass after (`probes/exact-target/`). A 22nd test, added after the contract
  review, pins that a witness refusing the repair counts as silent. Three liveness test methods are marked
  `KNOWN_DIFFERENCE_O1_32B`, each with its old expectation; they need the owner's review through
  the protected-checks gate.
- **The full regression ran on the exact commit** (`probes/fence-limits/regression-change35/`).
  The crash matrix now counts exact-target waits instead of hiding them.
- **`WitnessFence.tla` gained an exact-target mode and a receipt history**, so backing is
  checked apart from recording (`formal/witness_fence/README.md`).

## Not done, on purpose

- PR #3 Track B (strict Ed25519 inputs) is queued, as ruled; O12 records the finding and the
  acceptance criterion.
- O5.1 (pending-operation recovery) stays research after O5. No timeout, mixed count or
  genesis-only rule was added.
- O17 to O20 (CPC adapter and gate, Dark-flow observer, Merkle proofs) are recorded as
  application-layer research items. None was ported into the application.
- The state-ruling diff was not applied as a patch. Its decisions are recorded in
  `.claude/state.json` with this repository's evidence.

# formal/: which spec is which

Seven directories. One spec is canonical; the others are kept for the record and are labelled below so nobody builds on the wrong one.

| Directory | What it is | Status |
|-----------|------------|--------|
| `formal_p2_corrected/` | `WovenP2_Core.tla`, and the modules that extend it: `WovenP2_Unask.tla`, `WovenP2_UnaskWeak.tla`, `WovenP2_UnaskProbes.tla`, `WovenP2_LocalCap.tla`, with their configs | **Canonical.** Use this spec. Every TLC result for it is in `tlc/README.md`. |
| `woven_p2_corrected/` | `WovenP2_Corrected.tla`, a minimal rewrite, with the three regime configs | Cross-check only. It lets an honest node precommit a value it did not prevote, so it over-approximates honest behaviour. No refinement mapping to the canonical spec has been checked. |
| `tlc/` | The TLC harness (`run.sh`, `run_core.sh`), reductions and `README.md` with every run, complete or not | Current. |
| `formal_p2_folded/` | An earlier `WovenP2_Core.tla` that folds every Byzantine key into every signer set | **Superseded and defective.** The folding removes abstention; locks are not monotone in that extra power, so a pass there does not transfer. Kept as supplied. Do not use its results. |
| `formal_p2/` | The first supplied `WovenP2_Core.tla` with six configs, and `WovenP2_Proofs.tla` | **Superseded.** No TLC result for this spec is recorded in this repository. `WovenP2_Proofs.tla` is described below. |
| `witness_fence/` | `WitnessFence.tla`: the P5 witness fence (changes 17 to 35) as a model, with 24 configs and their TLC logs (open item O1, 2026-11-25 and 26) | **Model of the code, not of the P2 spec.** Safe and complete with one faulty witness of any kind at one operation, under change 35's exact-target rule and the earlier rules, including that no two operations are ever backed at one sequence number; changes 32 and 35 close the registration race where change 27 fails (in the probe's configuration: single live, clone after the first operation, no crash or resend); the residuals with two faulty witnesses are reproduced as violations under every rule. Every run and what it means is in its `README.md`. |
| `research_rof5_mu5/` | Two TLA+ sketches pasted with the ROF-5 / MU-5 material of 2026-11-24 (kept verbatim in `supplied/`), the smallest repairs that let TLC read them, and a corrected ask/un-ask model | **Research only.** Not the canonical spec and not a refinement of it. Neither sketch can be checked as written; every run is in its `README.md`, and what the runs mean is in `docs/research/rof5-mu5-assessment.md`. Withdrawal in consensus stays in `formal_p2_corrected/WovenP2_Unask.tla`. |

## What `formal_p2/WovenP2_Proofs.tla` does and does not establish

It is a TLAPS proof outline for unbounded rounds. Its own header says it was never run through `tlapm`, and that is still true here: TLAPS is not installed in this repository's environment and there are no proof logs.

- 7 proof obligations are `OMITTED`. They include both halves of the induction: `InitImpliesCore` (the invariant holds initially) and `NextPreservesCore` (every step preserves it).
- What is written out is state-level only: given the invariant, the quorum barrier and Agreement follow (`StateQuorumBarrier`, `StateAgreement`), and those steps are themselves unchecked.

So the file proves nothing as it stands: it is state-level product safety with no next-step proof and no machine check (`STATE_LEVEL_PRODUCT_SAFETY_NO_NEXT_STEP`; the file's header now carries that caveat, added here and marked as such). Gate P2 stays open.

## What is not in this repository

- The TLAPS proof stack and its `tlapm --nofp` logs referred to in reviews of this work (`formal_p2_loom/`, `WovenP2_MultiHeightEpoch.tla`, `WovenP2_UnfoldedRefinement.tla` and the modules around them). They were never supplied here. Nothing in this repository depends on them, and no claim here rests on them.
- Any refinement proof between a spec and the Python suites in `verification/`. The suites' headers name the spec actions they follow; that correspondence is by construction and by test, not by proof.

## Scope of every spec here

This section is about the P2 specs; `research_rof5_mu5/README.md` states the scope of the models in that directory.

Fixed height, fixed roster, safety only. External witnesses, disk rollback, height advance and roster changes are not modelled, and nothing here checks liveness. What is exhaustively checked, per `tlc/README.md`: on the cross-check spec, Regimes 1 and 2 for `MaxRound` 0 and 1 (a reduced model, validated against that spec); on the canonical spec, 4 Warp + 4 Weft with one Byzantine validator per axis for round 0 only (`p2_4x4_1each_r0`), a 1 + 1 crash-and-resume config, and the withdrawal configs listed there. Larger bounds are incomplete runs and are listed as such. "No violation in N minutes" is not "safe".

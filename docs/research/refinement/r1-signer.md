# R1-SIGNER: the validator signer's refinement obligations (interface)

Date: 2026-11-30. Track R-123 of the phase 3 contract. **An interface document only.** No
runtime code, no kernel code, nothing decided. Production is NO-GO. Register:
[`register.md`](register.md), rows R1-S.1 to R1-S.8.

Authority: the owner's ruling, item (7) of the decision "Phase 3 binding decisions" in
`.claude/state.json`: four composition artifacts are authorized, among them R3-CORE ("witness
authorization safety and signer refinement imply honest signing history, over every signing
path") and R1-SIGNER ("interfaces now"). This document is the "signer refinement" half of
R3-CORE, stated as obligations. The witness half is `r1-pure-witness.md` and
`r1c-quarantined-store.md`; the composition is `register.md` §R3.

**Labels** (the repository's ladder): **Specified** means the text of the requirement or of the
abstract side exists in the repository (a model, an owner ruling or a specification) and is
cited; it says nothing about whether any implementation meets it. **Open** means no artifact
establishes it. **Argued**, **Model-checked within bounds** and **Measured** are used only where
the cited artifact exists. Nothing here is proved.

---

## 1. The three systems

| Side | What | Where |
|---|---|---|
| Abstract (consensus) | One honest validator `n` of the core: `HonestPrevoteValue`, `HonestPrevoteNil`, `HonestPrecommitAndLock`, `HonestPrecommitNil`, `HonestAdvanceRound`, `CrashToQuarantine`, `ResumeIncompleteHeight`, over the local state `(curRound, step, lockedVal, lockedRound, rMaxSigned, pvProofHist)` | `formal/formal_p2_corrected/WovenP2_Core.tla` (canonical) |
| Abstract (fence client) | One signer copy of the fence: `Request`, `Back`, `Crash`, `StartCheck` with `StartExact` (change 35), `RegQuery`/`RegSend` | `formal/witness_fence/WitnessFence.tla` lines 126-241 |
| Abstract (interface) | `SignerIface`: one signature per slot, slots in signing order, only a quorum-certified pair is signed | `formal/witness_fence/WitnessFenceR3.tla`; its slot clauses in `formal/formal_p2_corrected/WovenP2_R3Signer.tla` |
| Concrete (reference) | The pinned runner's validator path (`_two_phase_vote`, `_finish_vote`, `verify_continuity`, `register_key`) | `verification/run_p5_multiheight_testnet.py` (sha256 `7fa457b6…eb9d`), effect order in `docs/research/m4/architecture-preparation.md` §3.1 |
| Concrete (target) | The Rust validator signer of Milestone 4 | **does not exist**; components proposed in `docs/research/m4/architecture-preparation.md` §2.1 and §5 |

The abstraction function `α_S` (signer database and memory → the core's local state of `n` and
the fence's `last`, `pending`, `started`) is **not written**. Writing it is R1-S.0.

## 2. Obligations

Each obligation is "concrete ⊑ abstract" for the signer of one validator key.

| # | Obligation | Abstract side | Status |
|---|---|---|---|
| R1-S.0 | **Abstraction function.** `α_S` is defined on every quiescent signer state (database rows `signed_slots`, `lock_history`, `pending_requests`, the intent row, plus `r_max_signed` and the lock in memory) and maps it to the core's local state of `n` and to the fence copy's `(last, pending, started)` | the variables of both models | **Open.** Inputs: M4-A §3.1 (D1-D7) and §4 (crash windows) |
| R1-S.1 | **Vote-rule refinement.** Every signed prevote or precommit is one of the core's honest actions taken from `α_S` of the state before it: the lock rule, the unlock proof `PriorRoundUnlockProofValid` (`vr` with `lockedRound ≤ vr < r` and a prevote QC at `vr`), precommit only on a prevote QC at the current round with the own prevote `Nil` or `v`, and `UNSAFE_UNLOCK = FALSE` (S1's H2) | `WovenP2_Core.tla` `HonestPrevoteValue`, `HonestPrecommitAndLock` | **Specified** (the core is the specification). **Open** at both the reference and the target: no refinement mapping from the reference or the P5 testnet to the core is checked (`docs/research/probes/s1-induction/proof.md`, "Refinement") |
| R1-S.2 | **Slot discipline.** The key signs at most one message per slot `(h, r, phase)`, and only at a slot above every slot it signed before, across crashes (SlotUnique I5 and PostCrashFence I7 of M4-A §3.1) | `SignerIface` slot clauses | **Specified** (`WovenP2_R3Signer.tla`). **Model-checked within bounds** that the core's honest validators meet it, at one validator per axis (`r3/r3c_1x1_crash`, complete; `r3/r3c_4x1_byz_r2_crash` gave no result), register row R3-C.1. That is a consistency check of the interface against the core, not a check of any signer against the core. **Argued** for the reference by reading (M4-A §3.1, P3 and D6). **Open** at the target |
| R1-S.3 | **Crash and resume.** A signer restart maps to `CrashToQuarantine` then `ResumeIncompleteHeight`: the lock is rebuilt from the key's own highest value precommit, and the resume round is above `rMaxSigned` | `WovenP2_Core.tla` `CrashToQuarantine`, `ResumeIncompleteHeight` | **Specified.** **Open** at both sides. A clone that takes over from a recorded state is not this resume (`ResumeIncompleteHeight` resumes only above `rMaxSigned`, `WovenP2_Core.tla` line 219); it is honest only as a continuation from the whole local state, which needs R1-S.0 (`register.md` §4, premise A3). M4-A §4 lists the crash windows; signer database durability (`FULL`/`DELETE` versus the M2.1 discipline) is M4-A decision 3, undecided |
| R1-S.4 | **Fence-client refinement.** Journal first (D1 before D2); a signature only on three receipts from distinct pinned witnesses for the exact tuple (`Back`); the start-up decision is `StartExact` (exact-value counts per target, the pending request first, repair only to honest witnesses behind it, start only on three holders) | `WitnessFence.tla` `Back`, `StartExact` | **Specified.** **Argued by reading** for the reference (`docs/research/woven-maths-current.md` line 399: "rests on reading"); the reference's exact-target client is also transcribed in `docs/research/probes/fence-limits/fence_search.py` and exercised there (**Measured**, randomized, not compared with `StartExact`). **Open** at the target |
| R1-S.5 | **Closed signing paths.** Every signature made with the validator key passes R1-S.1 to R1-S.4. In the reference this is control flow only: `PendingAttempt.finish` is a public closure (open risk (c), `.claude/state.json` `open_risks`) | the premise "every signing path" of R3-CORE | **Open.** The proposed capability boundary CAP-1 to CAP-8 (M4-A §5) is **Open (proposed)**, not owner text |
| R1-S.6 | **Proposals.** Proposals are signed with the same key. The core inlines proposals into `HonestPrevoteValue` and has no proposal message, so the core's safety theorems do not rest on proposer honesty; proposer equivocation is outside the fence today (M4-A decision 6: "proposals bypass everything") | none in the core | **Open.** A statement that proposal signatures cannot break the core's assumptions (they carry no vote) is to be written |
| R1-S.7 | **Message binding.** The signed bytes determine `(n, h, r, phase, v)` injectively, with domain separation from witness receipts and from any future validator-signed witness request (M3-AUTH, O14) | the core's record `[s, r, v]` per phase; S1's modelling assumption M-AUTH (`docs/research/probes/s1-induction/assumptions.md` §3) | **Open.** The strict verification predicate for incoming evidence is **Specified** in `docs/research/m3/strict-policy.md` §2; its production backend is **Open** (that document's §12) |
| R1-S.8 | **Slot to sequence mapping.** The fence's `seq` for this key is a strictly increasing function of the signing slot (height, round, phase) along the key's history, so that one operation per `seq` at the witnesses is one signature per slot at the core | `WitnessFenceR3.tla` mapping `Slot(v) = v.s` | **Argued** for the reference (seq is the next value after the recorded one, M4-A §3.1 P4). **Open** at the target |

## 3. What R1-SIGNER does not cover

- The witness side (R1.1 to R1.12, RQ.1 to RQ.12): `r1-pure-witness.md`, `r1c-quarantined-store.md`.
- Deployment: key custody, storage durability under power loss, failure domains: `r2-deploy.md`.
- Liveness, the round deadline (change 37) and L1-C1 (research only, runtime HOLD).

## 4. Next artifacts (smallest first)

1. Write `α_S` for the reference's validator path (R1-S.0), as a table over the rows of M4-A §3.1.
2. An exhaustive oracle check of the start-up decision: the reference's `verify_continuity`
   decision against a transcription of `StartExact`, over every combination of four answers
   (scout proposal R3-N3; the critic's correction: the exact-target transcription in
   `fence_search.py` exists but is not compared with `StartExact`). That would move R1-S.4's
   client half from Argued to Measured (exhaustive over the answer domain).
3. A per-run refinement monitor from the reference signer's recorded votes to the core's honest
   actions, after the pattern of the rev3 gate P3 monitor (`verification/run_p3_p4_rev3_suite.py`
   `RefinementMonitor`, which checks against its own abstract signer, not the core). That would
   give R1-S.1 to R1-S.3 a Measured label for the reference.
4. For the Rust target, after M4 exists: the same monitor, plus CAP-8's mechanical no-bypass
   checks for R1-S.5.

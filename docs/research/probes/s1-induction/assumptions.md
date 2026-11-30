# S1 assumption ledger

Date 2026-11-30. Every hypothesis of the repository proof (P, `proof.md`), the external proof
(X, `docs/research/external/2026-11-30-four-deliverables-v2/original/01_S1_fixed_roster_proof.md`),
the unbounded-round step (P08, `proof-p08.md`) and the withdrawal invariant (P10,
`proof-p10.md`), stated exactly, with where it is used and a note on circularity.

"Non-circular" means: the hypothesis does not state, and does not entail on its own, the
conclusion it is used for (agreement, the quorum barrier, `NoConflict`, or an invariant being
proved). For each formula the note says what it mentions and which counterexample shows that
the conclusion needs more than it. The owner's rule: H1 may become an `ASSUME` in a sibling
proof module only after a reviewer accepts its non-circularity (`proof-p08.md` §5 is the
argument to review). None of these documents adds an `ASSUME` anywhere.

**Independent review verdict (2026-11-30,
`.superpowers/sdd/2026-11-30-phase3/s1-independent-review.md` §5).** An `ASSUME` of
H1′ == `Rounds ⊆ Nat ∧ 0 ∈ Rounds` is permissible in a sibling proof module, never in the Core.
That review is the independent review the owner set as the non-circularity condition. No such
`ASSUME` has been added to any module; S1 remains unmechanized.

Kinds: **ASSUME** (an `ASSUME` of a module at main); **Constant hypothesis** (a constant formula
that is a hypothesis of a theorem, not an `ASSUME`); **Model fact** (true of the transition
system as written; listed because a proof relies on it); **Modelling assumption** (a claim about
the real system that the model encodes; its truth is a refinement obligation, outside S1).

## 1. Formal hypotheses

| ID | Exact statement | Kind | Used by | Use | Non-circularity |
|---|---|---|---|---|---|
| H0 | `CoreAssumptions` (`WovenP2_Core.tla:31-42`): `Warp ∩ Weft = {}`, both nonempty and finite, `Byzantine ⊆ Warp ∪ Weft`, `Values ≠ {}`, `Nil`, `LockedUnknown`, `ABSENT` distinct and not in `Values`, the four flags Boolean | ASSUME (Core) | P, X (§1), P08, P10 | finiteness of the axes (quorum counting, P's L1, L7); sentinel distinctness (P's L2, A3, A7); `Byzantine ⊆ Validators` (P's L9); nonempty axes (P's L6) | Mentions only constants. TLC evaluates it at the start of every run, so it is consistent (every log in `p10/` starts past it). Agreement fails under H0 alone (`p2_4x4_2byz_dump.cfg`) |
| H0-U | `UnaskAssumptions` (`WovenP2_Unask.tla:40-43`): `Mu ∈ Values`, `CERT_MODE ∈ {"either", "both", "none"}`, `MU_MIN_ROUND ∈ Nat` | ASSUME (Unask) | P10 | Mu is a value (lock recovery, C4, C9); the `CASE` of `RoundCertifiedFailed` is total | Constants only; evaluated by TLC in every `p10/` run. Agreement fails under it with `"none"` (`p10/p10_neg_none_agreement.cfg`) |
| H1 | "`Rounds` is a finite set of natural numbers. Theorem 1 also needs `0 ∈ Rounds`." (`proof.md:36`). Formula `S1_H1 == IsFiniteSet(Rounds) ∧ Rounds ⊆ Nat ∧ 0 ∈ Rounds` (`WovenP2_S1Mu.tla`) | Constant hypothesis of P's theorems; **not** an ASSUME | P (Theorems 1 to 4); P08 Route F (per bound `K`) | U1 to U6 of `proof-p08.md` §2: rounds `≥ 0`, `-1` and `-2` not rounds, a greatest element in L3, a least element in Theorem 3(c), rounds comparable, `0 ∈ Rounds` for `Init` | `proof-p08.md` §5: constant formula in `Rounds` only; consistent with H0, H2 and the fault bound (TLC evaluated `S1_H1` true in `p10/` runs); Agreement fails in models of H0 ∧ H1 when H2 or the fault bound is dropped; no use is about votes, locks, certificates or decisions; the conclusion holds where H1 is false (`Rounds = Nat`), so H1 is not a restatement of it. Independent review (`.superpowers/sdd/2026-11-30-phase3/s1-independent-review.md` §1, §5): Non-circular; sufficient for every finite `Rounds`, insufficient on its own for `Rounds = Nat` |
| H1′ | `S1_H1prime == Rounds ⊆ Nat ∧ 0 ∈ Rounds` | Constant hypothesis (proposed) | P08 Route D; P10 | as H1, with L3's maximum from C8(c) instead of finiteness | Weaker than `S1_H1` (H1 with `0 ∈ Rounds`, `WovenP2_S1Mu.tla:30`), not than bare H1 (`proof.md:36`): `Rounds = {1, 2}` satisfies bare H1 and not H1′. The same five points apply; the independent review found it Non-circular and sufficient for every step of P. Satisfied by `Nat` and by every repository config |
| H2 | `UNSAFE_UNLOCK = FALSE` (`proof.md:40`; `S1_H2`) | Constant hypothesis | P, X (§1), P08, P10 | P's A1 case D4 (the fourth disjunct of `HonestPrevoteValue`, `Core:128`); the third disjunct of `HonestPrecommitAndLock` (`Core:163`) is not needed by P's A3 | Mentions one flag. Without it C5 is not inductive (`ind_local_J3_r2_v2_unsafe.cfg`) and Agreement fails (`p2_1x1_unsafe.cfg`; `p10/p10_neg_unsafe_*.cfg`), so it is needed, and with the fault bound violated Agreement fails even with H2 (`p2_4x4_2byz_dump.cfg`), so it is not sufficient |
| DFB | `DisjunctiveFaultBound == |Byzantine ∩ Warp| ≤ fw ∨ |Byzantine ∩ Weft| ≤ fe` (`Core:52-53`) | Constant hypothesis of the safety theorems | P (Theorem 3, safety half of 4); X ("one safe axis A*"); P08 | honest overlap (P's L7, L8; X's L1) | Mentions only `Byzantine` and the axes. Not used by P's Theorems 1 and 2 (inductiveness). Needed: Regime 3 (both axes over) forks (`formal/tlc/README.md`, Regime 3; `p2_4x4_2byz_dump.cfg`) |
| MR | `MuRegime == (CERT_MODE = "both" ∧ DFB) ∨ (CERT_MODE = "either" ∧ |Byzantine ∩ Warp| ≤ fw ∧ |Byzantine ∩ Weft| ≤ fe)` (`WovenP2_S1Mu.tla`) | Constant hypothesis | P10 (Lemma F1, Theorem M3); X §5 | the certifying axis is within its bound | Constants only. Not used by Theorem M2. Needed: with `"either"` and one axis over, and with `"none"`, F1 and Agreement fail (`p10/p10_neg_either_w34_*.cfg`, `p10/p10_neg_none_*.cfg`; archive rows in `formal/tlc/README.md`). MR ⇒ DFB |
| E-DUMP | `DUMP_BYZ = FALSE` | Hypothesis of P's Lemma E only | P §4 | erasure commutes with the steps | Lemma E is about reading TLC runs, not part of the safety proof |

## 2. Facts of the model that the proofs rely on

| ID | Statement | Kind | Used by | Where it holds |
|---|---|---|---|---|
| F-HIST | No action removes a record from `prevotes`, `precommits`, `byzPrevotes`, `byzPrecommits` | Model fact | P (L1, L4), X ("histories append-only", I4), P10 (M0) | every action: `∪` or `UNCHANGED` (`Core:115-253`, `Unask:64-92`) |
| F-CRASH | `CrashToQuarantine` keeps every record, `rMaxSigned` and `decided`; a quarantined validator casts no vote | Model fact | P (A7), X (§2), P10 (A7, MR with crash) | `Core:199-205`; voting guards `Core:122`, `138`, `154`, `174`, `Unask:67`, `80` |
| F-BYZ | Byzantine records are signed by members of `Byzantine` only | Model fact (part of C1) | P (L9), X (L2: honest signer ⇒ honest record), P10 (F1) | `Core:228`, `236`, `243`; `Unask:105-106` |
| F-FULL | In `USpec` and `UCSpec` the Byzantine ballot is the full `FullByz` from the first state and never changes | Model fact | P10 (`ByzFull`, the CTI generator) | `Unask:105-106`; no disjunct of `UNext`, `UCNext` writes it |
| F-NIL | `RoundCertifiedFailed` counts every Byzantine identity as a Nil signer | Model fact (an over-approximation of the adversary) | X §5, P10 (F1) | `Unask:51-53`. F1 holds under it; with authenticated Nil certificates the certified set is smaller and F1 holds a fortiori |
| F-HONFIN | The honest record sets are finite in every reachable state | Model fact | X ("finitely many recorded votes", corrected), P08 Lemma B | `Init` empty; at most one honest record per step |
| F-BOUND | The only round boundary is membership in `Rounds`; there is no `MaxRound` constant | Model fact | P08 §3.3 | guard audit G1 to G13 |

## 3. Modelling assumptions (not formulas; refinement obligations)

These are X's §1 assumptions and the Core header's exclusions (`Core:21-22`). The proofs are
about the model; whether a real deployment satisfies them is outside S1 (R1 to R3, O3, P2 to
P5).

| ID | Statement (source) | Encoded as |
|---|---|---|
| M-ROSTER | one domain, epoch, height and roster; fixed during the height (X §1; Core header) | constants `Warp`, `Weft`, `Byzantine` |
| M-AUTH | authentication binds the complete vote to one enrolled identity and slot (X §1) | records carry `s`; only Byzantine identities sign Byzantine records (F-BYZ) |
| M-ADV | Byzantine identities may equivocate, abstain and send out of order (X §1) | Core: single-record actions or the dump; Unask: the full ballot |
| M-DURABLE | honest histories are append-only; crashes may quarantine but never erase (X §1); no disk rollback, no joint restore (Core header) | F-HIST, F-CRASH |
| M-NOCOMP | no key compromise beyond `Byzantine`, no unverified certificate acceptance (X §1) | certificates are computed from the record sets |
| M-NIL | Nil is not a decidable value (X §1) | `Nil ∉ Values` (H0) |
| M-SCOPE | no external witnesses, height advance or dynamic roster (Core header) | not modelled |

## 4. Proof-internal hypotheses that are not assumptions

| Item | Status |
|---|---|
| X's "every finite execution prefix has finitely many recorded votes" | False as stated for `Rounds = Nat` (`x-review.md` G2); replaced by F-HONFIN, which is a fact, not an assumption |
| X's finite-prefix step | Not an assumption: argued in `proof-p08.md` §3 (Argued (written)) |
| Exactness of the CTI generators (`GenHonest`, `GenHonestMu`) | Argued by inspection; used only to read TLC runs, never as a proof step |
| `HonestSymmetry` soundness in the TLC runs | used only for TLC; every checked formula is invariant under permutations of honest validators within an axis |

## 5. What each result assumes

| Result | Assumes | Label |
|---|---|---|
| P, Theorem 4 (`Spec ⇒ □J`) | H0, H1, H2 | Argued (written), independently reviewed; promotion to "reviewed proof within assumptions" awaits the owner |
| P, Theorem 4 (safety) | H0, H1, H2, DFB | same (every finite `Rounds ⊆ Nat` with `0 ∈ Rounds`) |
| P08 Route D (`Rounds = Nat`) | H0, H1′, H2, DFB | Argued (written) |
| P08 Route F | H0, H1′ for `Rounds∞`, H1 per bound (from H1′), H2, DFB, and P's Theorem 4 | Argued (written) |
| P10, Theorem M2 (`J_Mu` inductive) | H0, H0-U, H1′, H2 (any `CERT_MODE`, any `Byzantine`) | Argued (written); Model-checked within bounds on full-Byzantine-ballot states only (`p10/p10_ind_*`) |
| P10, Theorem M4 (safety) | H0, H0-U, H1′, H2, MR | Argued (written); Model-checked within bounds (`p10/p10_uc_*`, `p10/p10_u_*`) |
| X, main theorem | H0, H2, "one safe axis" (DFB), and the modelling assumptions | reviewed in `x-review.md`: Valid with gaps G1 to G5 |
| X, Mu extension | as above, plus MR | Valid with gap G4 |

Nothing in this ledger is mechanically proved.

---------------------------- MODULE WovenP2_Proofs ----------------------------
(*
 * Unbounded-round (Rounds = Nat) TLAPS proof hierarchy for WovenP2_Core.
 * STATUS: NOT YET EXECUTED WITH tlapm. Leaves marked OMITTED require local
 *         TLAPS discharge; Gate P2 remains OPEN until tlapm reports 0 failures
 *         with 0 OMITTED obligations.
 *
 * SCOPE CAVEAT (added in this repository on 2026-11-24; not part of the supplied
 * file): STATE_LEVEL_PRODUCT_SAFETY_NO_NEXT_STEP. What is written out below is
 * state-level only: given CoreInductiveInv, the quorum barrier and Agreement
 * follow. Both halves of the induction, InitImpliesCore and NextPreservesCore,
 * are OMITTED (7 OMITTED obligations in all), and nothing here has been run
 * through tlapm. This file establishes no theorem. This directory is
 * superseded: the canonical spec is ../formal_p2_corrected/WovenP2_Core.tla
 * (see ../README.md).
 *)
EXTENDS WovenP2_Core, NaturalsInduction, TLAPS

ASSUME UnboundedRounds == Rounds = Nat
ASSUME HonestAxisBound == DisjunctiveFaultBound
ASSUME SafeMode        == UNSAFE_UNLOCK = FALSE

\* ---------------------------------------------------------------------------
\* Lemma 1: Product-quorum intersection yields an honest overlap signer.
\* ---------------------------------------------------------------------------
LEMMA QuorumIntersection ==
    \A Q1, Q2 \in SUBSET Validators :
        (Quorum(Q1) /\ Quorum(Q2)) => (\E h \in Honest : h \in Q1 \cap Q2)
PROOF
    \* Requires FiniteSetTheorems (FS_CardinalityType, FS_Union, FS_Subset)
    \* on the bounded axis (|Q1 \cap Q2 \cap A| >= 2*q_a - n_a >= f_a + 1 > b_a).
    OMITTED

\* ---------------------------------------------------------------------------
\* Lemma 2: Same-round prevote QC uniqueness (purely unprimed, state-level).
\* ---------------------------------------------------------------------------
LEMMA SameRoundPrevoteQCUnique ==
    \A r \in Nat, v1, v2 \in Values :
        (Inv_SingleSlotUniqueness /\ HasPrevoteQC(r, v1) /\ HasPrevoteQC(r, v2))
          => v1 = v2
PROOF
    <1>1. SUFFICES ASSUME NEW r \in Nat, NEW v1 \in Values, NEW v2 \in Values,
                          Inv_SingleSlotUniqueness, HasPrevoteQC(r, v1), HasPrevoteQC(r, v2)
                   PROVE  v1 = v2
          OBVIOUS
    <1>2. PrevoteSigners(r, v1) \in SUBSET Validators /\ PrevoteSigners(r, v2) \in SUBSET Validators
          BY DEF PrevoteSigners, TypeOK \* or directly from prevotes typing
    <1>3. \E h \in Honest : h \in PrevoteSigners(r, v1) \cap PrevoteSigners(r, v2)
          BY <1>1, <1>2, QuorumIntersection DEF HasPrevoteQC
    <1>4. QED BY <1>1, <1>3 DEF Inv_SingleSlotUniqueness, PrevoteSigners

\* ---------------------------------------------------------------------------
\* Theorem 1: UNPRIMED State-Level Quorum Barrier (strong induction on d = r - r0).
\* Replaces the broken primed EarliestConflictingPrevoteImpossible lemma.
\* ---------------------------------------------------------------------------
THEOREM StateQuorumBarrier ==
    CoreInductiveInv => Inv_QuorumBarrier
PROOF
    <1>1. SUFFICES ASSUME CoreInductiveInv,
                          NEW r0 \in Nat, NEW v \in Values,
                          HasPrecommitQC(r0, v)
                   PROVE  \A d \in Nat : \A w \in Values : (w # v) =>
                            ~HasPrevoteQC(r0 + d, w) /\ ~HasPrecommitQC(r0 + d, w)
          \* Standard reindexing r = r0 + d for r >= r0 in Nat
          OMITTED
    <1>2. DEFINE P(d) == \A w \in Values : (w # v) =>
                           ~HasPrevoteQC(r0 + d, w) /\ ~HasPrecommitQC(r0 + d, w)
    <1>3. SUFFICES ASSUME NEW d \in Nat,
                          \A k \in Nat : k < d => P(k)
                   PROVE  P(d)
          BY GeneralNatInduction, <1>1
    <1>4. TAKE w \in Values
    <1>5. HAVE w # v
    <1>6. ~HasPrevoteQC(r0 + d, w)
          <2>1. CASE d = 0
                \* QuorumIntersection(PrecommitSigners(r0, v), PrecommitSigners(r0, v))
                \* yields honest h0 with precommit(h0, r0, v), so Inv_LockProvenance gives
                \* HasPrevoteQC(r0, v); SameRoundPrevoteQCUnique contradicts HasPrevoteQC(r0, w).
                OMITTED
          <2>2. CASE d > 0
                \* Assume HasPrevoteQC(r0 + d, w). QuorumIntersection with PrecommitSigners(r0, v)
                \* yields honest h with precommit(h, r0, v) and prevote(h, r0 + d, w).
                \* By Inv_PrevoteRespectsPriorPrecommit (since r0 + d > r0 and w # v),
                \* \E vr \in Nat : r0 <= vr < r0 + d /\ HasPrevoteQC(vr, w).
                \* Setting k = vr - r0 < d contradicts <1>3.
                OMITTED
          <2>3. QED BY <2>1, <2>2
    <1>7. ~HasPrecommitQC(r0 + d, w)
          \* If HasPrecommitQC(r0 + d, w), QuorumIntersection yields honest h1 with
          \* precommit(h1, r0 + d, w), so Inv_LockProvenance gives HasPrevoteQC(r0 + d, w),
          \* contradicting <1>6.
          OMITTED
    <1>8. QED BY <1>6, <1>7

\* ---------------------------------------------------------------------------
\* Theorem 2: UNPRIMED State-Level Agreement.
\* ---------------------------------------------------------------------------
THEOREM StateAgreement ==
    (Inv_DecideProvenance /\ Inv_QuorumBarrier) => Inv_Agreement
PROOF
    <1>1. SUFFICES ASSUME Inv_DecideProvenance, Inv_QuorumBarrier,
                          NEW n1 \in Honest, NEW n2 \in Honest,
                          decided[n1] # Nil, decided[n2] # Nil,
                          decided[n1] # decided[n2]
                   PROVE  FALSE
          BY DEF Inv_Agreement
    <1>2. PICK r1 \in Nat : HasPrecommitQC(r1, decided[n1])
          BY <1>1, UnboundedRounds DEF Inv_DecideProvenance
    <1>3. PICK r2 \in Nat : HasPrecommitQC(r2, decided[n2])
          BY <1>1, UnboundedRounds DEF Inv_DecideProvenance
    <1>4. decided[n1] \in Values /\ decided[n2] \in Values
          BY <1>2, <1>3 DEF HasPrecommitQC
    <1>5. CASE r1 <= r2
          BY <1>1, <1>2, <1>3, <1>4, UnboundedRounds DEF Inv_QuorumBarrier
    <1>6. CASE r2 <= r1
          BY <1>1, <1>2, <1>3, <1>4, UnboundedRounds DEF Inv_QuorumBarrier
    <1>7. QED BY <1>2, <1>3, <1>5, <1>6

\* ---------------------------------------------------------------------------
\* Theorem 3 & 4: Pure 1-step base & inductive preservation of CoreInductiveInv.
\* (No strong induction required here; case split over each Next disjunct.)
\* ---------------------------------------------------------------------------
THEOREM InitImpliesCore == Init => CoreInductiveInv
PROOF OMITTED

THEOREM NextPreservesCore == CoreInductiveInv /\ [Next]_vars => CoreInductiveInv'
PROOF OMITTED

THEOREM InductiveSafety == Spec => []Inv
PROOF
    <1>1. Spec => []CoreInductiveInv
          BY InitImpliesCore, NextPreservesCore, PTL DEF Spec
    <1>2. QED BY <1>1, StateQuorumBarrier, StateAgreement, PTL
                 DEF Inv, CoreInductiveInv
===============================================================================

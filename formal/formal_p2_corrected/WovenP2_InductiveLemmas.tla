---------------------- MODULE WovenP2_InductiveLemmas -----------------------
(*
 * Research S1 / O3: bounded TLC checks of the lemmas used by the written
 * proof in docs/research/probes/s1-induction/proof.md. The proof is written
 * for arbitrary constants; these runs are supporting evidence at the stated
 * constants only.
 *
 *   L1  quorum monotonicity           L1_QuorumMonotone       (constant level)
 *   L2  own record under single slot  L2_OwnSlot              (state level)
 *   L3  the maximum in Resume         L3_ResumeMax            (action property)
 *   L4  frame of every action         L4_Frame                (action property)
 *   L6  axis arithmetic               L6_Arith                (constant level)
 *   L7  honest member of an overlap   L7_Overlap              (constant level)
 *   L8  honest member of a quorum     L8_HonestMember         (constant level)
 * L7 and L8 hold only on an axis within its bound; L7_Unbounded drops that
 * hypothesis and must fail at Regime 3 (negative control).
 *)
EXTENDS WovenP2_Inductive

----------------------------------------------------------------------------
(* Constant-level lemmas, checked as invariants of a one-state model *)

L1_QuorumMonotone ==
    \A S, T \in SUBSET Validators : (S \subseteq T /\ Quorum(S)) => Quorum(T)

L6_Arith ==
    \A k \in 1..60 :
        LET f == (k - 1) \div 3
            q == k - f
        IN  /\ 3 * f <= k - 1
            /\ 2 * q - k >= f + 1
            /\ q - f >= 1

AxisWithinBound(A) == Cardinality(Byzantine \cap A) <= (Cardinality(A) - 1) \div 3

L7_Overlap ==
    \A A \in {Warp, Weft} : AxisWithinBound(A) =>
        \A S1, S2 \in SUBSET Validators :
            (Quorum(S1) /\ Quorum(S2)) => ((S1 \cap S2 \cap A) \ Byzantine) # {}

L8_HonestMember ==
    \A A \in {Warp, Weft} : AxisWithinBound(A) =>
        \A S \in SUBSET Validators : Quorum(S) => ((S \cap A) \ Byzantine) # {}

\* Negative control: without the bound hypothesis (must fail at Regime 3).
L7_Unbounded ==
    \E A \in {Warp, Weft} :
        \A S1, S2 \in SUBSET Validators :
            (Quorum(S1) /\ Quorum(S2)) => ((S1 \cap S2 \cap A) \ Byzantine) # {}

ConstantLemmas == L1_QuorumMonotone /\ L6_Arith /\ L7_Overlap /\ L8_HonestMember

----------------------------------------------------------------------------
(* L2: under single slot, OwnPrevote / OwnPrecommit return the one record. *)

LemInitSlots ==
    /\ prevotes   \in PrevoteSets
    /\ precommits \in SlotSets(Slots, PrevoteOpt)
    /\ curRound     = [n \in Honest |-> CHOOSE r \in Rounds : TRUE]
    /\ step         = [n \in Honest |-> "PROPOSE"]
    /\ lockedVal    = [n \in Honest |-> LockedUnknown]
    /\ lockedRound  = [n \in Honest |-> -2]
    /\ rMaxSigned   = [n \in Honest |-> -1]
    /\ pvProofHist  = [n \in Honest |-> [r \in Rounds |-> -1]]
    /\ decided      = [n \in Honest |-> Nil]
    /\ byzPrevotes  = {}
    /\ byzPrecommits = {}

L2_OwnSlot ==
    \A n \in Honest, r \in Rounds, x \in Values \cup {Nil} :
        /\ ([s |-> n, r |-> r, v |-> x] \in prevotes)   <=> (OwnPrevote(n, r) = x)
        /\ ([s |-> n, r |-> r, v |-> x] \in precommits) <=> (OwnPrecommit(n, r) = x)

----------------------------------------------------------------------------
(* L3: ResumeIncompleteHeight sets the lock to the own value precommit of the
   highest round, or to (Nil, -1) when there is none. Checked on the real
   action from every single-slot precommit set, with the lock unknown. *)

OwnValuePCs(n) == { m \in precommits : m.s = n /\ m.v \in Values }

ResumeMaxOK ==
    \A n \in Honest :
        (lockedVal[n] = LockedUnknown /\ lockedVal'[n] # LockedUnknown) =>
            IF OwnValuePCs(n) = {}
            THEN lockedVal'[n] = Nil /\ lockedRound'[n] = -1
            ELSE /\ [s |-> n, r |-> lockedRound'[n], v |-> lockedVal'[n]] \in precommits
                 /\ \A m \in OwnValuePCs(n) : m.r <= lockedRound'[n]

ResumeNext == \E n \in Honest, r \in Rounds : ResumeIncompleteHeight(n, r)

L3_ResumeMax == [][ResumeMaxOK]_vars

----------------------------------------------------------------------------
(* L4: every step changes one honest validator's components and adds at most
   one record, signed by that validator; or it only adds Byzantine records.
   Checked as an action property on the inductiveness models. *)

HonestFrame(n) ==
    /\ \A m \in Honest \ {n} :
         /\ curRound'[m] = curRound[m]       /\ step'[m] = step[m]
         /\ lockedVal'[m] = lockedVal[m]     /\ lockedRound'[m] = lockedRound[m]
         /\ rMaxSigned'[m] = rMaxSigned[m]   /\ pvProofHist'[m] = pvProofHist[m]
         /\ decided'[m] = decided[m]
    /\ prevotes \subseteq prevotes'
    /\ precommits \subseteq precommits'
    /\ \A x \in (prevotes' \ prevotes) \cup (precommits' \ precommits) : x.s = n
    /\ Cardinality(prevotes' \ prevotes) + Cardinality(precommits' \ precommits) <= 1
    /\ UNCHANGED <<byzPrevotes, byzPrecommits>>

ByzFrame ==
    /\ UNCHANGED <<curRound, step, lockedVal, lockedRound, rMaxSigned,
                   prevotes, precommits, pvProofHist, decided>>
    /\ byzPrevotes \subseteq byzPrevotes'
    /\ byzPrecommits \subseteq byzPrecommits'

FrameOK == (\E n \in Honest : HonestFrame(n)) \/ ByzFrame

L4_Frame == [][FrameOK]_vars
=============================================================================

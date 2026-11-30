---------------------- MODULE WovenP2_InductiveErased -----------------------
(*
 * Research S1 / O3, caveat N1: a literal global check of obligation (2) with
 * two honest validators across rounds, made feasible by erasing the two
 * components that J2 does not read.
 *
 * Erasure E(s): decided := Nil everywhere and byzPrecommits := {}.
 * Lemma E (docs/research/probes/s1-induction/proof.md, section 4, Proved):
 *   J2 /\ Next => J2' holds for every state iff J2 /\ NextErased => J2' holds
 *   from every state with E(s) = s, where NextErased is Next without
 *   HonestDecide and ByzantinePrecommit (and with DUMP_BYZ = FALSE, so
 *   ByzantineDump is disabled). Inv_DecideProvenance is then preserved by the
 *   argument of proof.md, section 3, case A6 and the monotonicity lemma, so J3
 *   is inductive.
 *
 * So IndInitErased_J2 ranges over EVERY subset of Byzantine prevotes (unlike
 * the max-adversary IndInit_ predicates), with the Byzantine precommits and the
 * decisions erased. The generator GenHonest(2, "nil") is exact for
 * TypeOK /\ J2 restricted to decided = Nil (WovenP2_Inductive.tla).
 *
 * The planted bug MutPrecommitAndLock (Warp count only) is reachable through
 * the override HonestPrecommitAndLock <- MutPrecommitAndLock, because
 * NextErased names HonestPrecommitAndLock.
 *)
EXTENDS WovenP2_Inductive

NextErased ==
    \/ \E n \in Honest, v \in Values, vr \in ({-1} \cup Rounds) : HonestPrevoteValue(n, v, vr)
    \/ \E n \in Honest : HonestPrevoteNil(n)
    \/ \E n \in Honest, v \in Values : HonestPrecommitAndLock(n, v)
    \/ \E n \in Honest : HonestPrecommitNil(n)
    \/ \E n \in Honest, r \in Rounds : HonestAdvanceRound(n, r)
    \/ \E n \in Honest : CrashToQuarantine(n)
    \/ \E n \in Honest, r \in Rounds : ResumeIncompleteHeight(n, r)
    \/ \E b \in Byzantine, r \in Rounds, v \in Values : ByzantinePrevote(b, r, v)

\* Every subset of Byzantine prevotes; Byzantine precommits and decisions erased.
IndInitErased_J2 ==
    /\ byzPrevotes \in SUBSET FullByzSet
    /\ byzPrecommits = {}
    /\ GenHonest(2, "nil")
    /\ J2

\* Successors of an erased state under NextErased are erased again; this
\* invariant makes TLC report it if that ever failed.
Erased ==
    /\ byzPrecommits = {}
    /\ \A n \in Honest : decided[n] = Nil
\* Probe for proof.md, section 3, case A3: the precommit action with its
\* lock-rule disjunct removed (only the guard QC(r, v), the single slot and
\* r > lockedRound). The proof of Theorem 2 does not use that disjunct, so J2
\* must stay inductive under the override
\*     HonestPrecommitAndLock <- NoRulePrecommitAndLock
\* This is a probe of the proof, not a proposal to drop the rule.
NoRulePrecommitAndLock(n, v) ==
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ v \in Values
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PREVOTE"
    /\ OwnPrecommit(n, r) = ABSENT
    /\ HasPrevoteQC(r, v)
    /\ r > lockedRound[n]
    /\ precommits'  = precommits \cup {[s |-> n, r |-> r, v |-> v]}
    /\ lockedVal'   = [lockedVal EXCEPT ![n] = v]
    /\ lockedRound' = [lockedRound EXCEPT ![n] = r]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PRECOMMIT"]
    /\ UNCHANGED <<curRound, prevotes, pvProofHist, decided, byzPrevotes, byzPrecommits>>
=============================================================================

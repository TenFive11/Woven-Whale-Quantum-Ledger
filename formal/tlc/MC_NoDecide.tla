---------------------------- MODULE MC_NoDecide ----------------------------
\* Safety-proving abstraction of MC_MaxAdversary (one direction only).
\* Decide is removed, so decidedVal stays Nil and no process ever freezes:
\* every honest message history of the original remains reachable. Every
\* decision needs a precommit QC, so NoConflictingPrecommitQC here implies
\* Agreement in the original. The other invariants never read decidedVal
\* and transfer unchanged. A violation here need NOT be one in the original.
EXTENDS MC_MaxAdversary, TLC

NoDecideNext ==
  \/ \E p \in Correct, v \in Values, vr \in Rounds \cup {NoRound}:
       HonestPrevote(p, v, vr)
  \/ \E p \in Correct: HonestNilPrevote(p)
  \/ \E p \in Correct, v \in Values: HonestPrecommit(p, v)
  \/ \E p \in Correct: HonestNilPrecommit(p)
  \/ \E p \in Correct: Advance(p)

NoDecideSpec == MaxAdvInit /\ [][NoDecideNext]_vars

NoConflictingPrecommitQC ==
  \A r0, r1 \in Rounds, a, b \in Values:
    (HasPrecommitQC(r0, a) /\ HasPrecommitQC(r1, b)) => a = b

Sym ==
  Permutations(CorrectW) \cup Permutations(CorrectE) \cup
  Permutations(FaultyW) \cup Permutations(FaultyE) \cup Permutations(Values)
=============================================================================

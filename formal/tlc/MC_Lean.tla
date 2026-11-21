------------------------------ MODULE MC_Lean ------------------------------
\* Further safety-proving over-approximation of MC_NoDecide (one direction).
\* Honest Nil votes never count toward a QC. Their only effect is to gate the
\* sender: a Nil precommit blocks a value precommit in that round (abstaining
\* covers it), and a Nil prevote enables precommitting without a value
\* prevote. LeanPrecommit drops the Prevoted guard, so every honest value-
\* message history of MC_NoDecide stays reachable (plus some extra ones).
\* Checked here: NoConflictingPrecommitQC, NoDifferentValueLockTransfer,
\* LockWitness. SinglePrevote/SinglePrecommit hold by construction and are
\* checked on the unreduced spec. A violation here need NOT be real.
EXTENDS MC_NoDecide

LeanPrecommit(p, v) ==
  /\ p \in Correct
  /\ v \in Values
  /\ ~Precommitted(p, round[p])
  /\ HasPrevoteQC(round[p], v)
  /\ precommits' = precommits \cup {[src |-> p, r |-> round[p], v |-> v]}
  /\ lockedVal' = [lockedVal EXCEPT ![p] = v]
  /\ lockedRound' = [lockedRound EXCEPT ![p] = round[p]]
  /\ UNCHANGED <<round, decidedVal, prevotes>>

LeanNext ==
  \/ \E p \in Correct, v \in Values, vr \in Rounds \cup {NoRound}:
       HonestPrevote(p, v, vr)
  \/ \E p \in Correct, v \in Values: LeanPrecommit(p, v)
  \/ \E p \in Correct: Advance(p)

LeanSpec == MaxAdvInit /\ [][LeanNext]_vars
=============================================================================

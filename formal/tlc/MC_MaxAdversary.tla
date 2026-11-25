------------------------- MODULE MC_MaxAdversary -------------------------
\* Maximal-adversary reduction of WovenP2_Corrected (original left untouched).
\* All honest guards are monotone in prevotes/precommits, and Byzantine
\* messages never enter honest-only predicates (Prevoted/Precommitted are
\* applied to correct p only). Starting with every Byzantine message already
\* sent therefore enables a superset of honest behaviours, and every state it
\* reaches is reachable in the original (Byzantine sends first). Invariants
\* are either independent of Byzantine messages or anti-monotone in them, so
\* a violation exists in the original iff one exists here.
EXTENDS WovenP2_Corrected

ByzPrevotes ==
  [src : Faulty, r : Rounds, v : Values \cup {Nil}]
ByzPrecommits ==
  [src : Faulty, r : Rounds, v : Values \cup {Nil}]

MaxAdvInit ==
  /\ round = [p \in Correct |-> 0]
  /\ lockedVal = [p \in Correct |-> Nil]
  /\ lockedRound = [p \in Correct |-> NoRound]
  /\ decidedVal = [p \in Correct |-> Nil]
  /\ prevotes = ByzPrevotes
  /\ precommits = ByzPrecommits

HonestNext ==
  \/ \E p \in Correct, v \in Values, vr \in Rounds \cup {NoRound}:
       HonestPrevote(p, v, vr)
  \/ \E p \in Correct: HonestNilPrevote(p)
  \/ \E p \in Correct, v \in Values: HonestPrecommit(p, v)
  \/ \E p \in Correct: HonestNilPrecommit(p)
  \/ \E p \in Correct: Advance(p)
  \/ \E p \in Correct, r \in Rounds, v \in Values: Decide(p, r, v)

MaxAdvSpec == MaxAdvInit /\ [][HonestNext]_vars

HonestView ==
  <<round, lockedVal, lockedRound, decidedVal,
    {m \in prevotes : m.src \in Correct}, {m \in precommits : m.src \in Correct}>>
=============================================================================

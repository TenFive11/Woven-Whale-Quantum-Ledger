------------------------- MODULE WovenP2_Corrected -------------------------
EXTENDS Integers, FiniteSets

\* Corrected dual-axis lock-transfer model.
\* Folding is used only for state reduction of process-local variables.
\* Certificate formation requires real, distinct keys from the declared sets.
\* No phantom key is injected into signer sets.

CONSTANTS
  Warp, Weft, Values, FaultyW, FaultyE, MaxRound

ASSUME /\ Warp \cap Weft = {}
       /\ Warp # {} /\ Weft # {}
       /\ FaultyW \subseteq Warp
       /\ FaultyE \subseteq Weft
       /\ MaxRound \in Nat /\ MaxRound >= 0

Validators == Warp \cup Weft
CorrectW == Warp \ FaultyW
CorrectE == Weft \ FaultyE
Correct == CorrectW \cup CorrectE
Faulty == FaultyW \cup FaultyE
Rounds == 0..MaxRound
Nil == "Nil"
NoRound == -1

FW == (Cardinality(Warp) - 1) \div 3
FE == (Cardinality(Weft) - 1) \div 3
QW == Cardinality(Warp) - FW
QE == Cardinality(Weft) - FE

\* Quorum requires real distinct keys from each axis.
IsWovenQuorum(S) ==
  /\ Cardinality(S \cap Warp) >= QW
  /\ Cardinality(S \cap Weft) >= QE

VARIABLES
  round, lockedVal, lockedRound, decidedVal, prevotes, precommits

vars == <<round, lockedVal, lockedRound, decidedVal, prevotes, precommits>>

PrevoteVoters(r, v) ==
  { m.src : m \in { x \in prevotes : x.r = r /\ x.v = v } }

PrecommitVoters(r, v) ==
  { m.src : m \in { x \in precommits : x.r = r /\ x.v = v } }

HasPrevoteQC(r, v) == v \in Values /\ IsWovenQuorum(PrevoteVoters(r, v))
HasPrecommitQC(r, v) == v \in Values /\ IsWovenQuorum(PrecommitVoters(r, v))

Prevoted(p, r) == \E m \in prevotes : m.src = p /\ m.r = r
Precommitted(p, r) == \E m \in precommits : m.src = p /\ m.r = r

Init ==
  /\ round = [p \in Correct |-> 0]
  /\ lockedVal = [p \in Correct |-> Nil]
  /\ lockedRound = [p \in Correct |-> NoRound]
  /\ decidedVal = [p \in Correct |-> Nil]
  /\ prevotes = {}
  /\ precommits = {}

\* Unlock requires an authenticated prevote QC at a prior round,
\* formed from real distinct keys.
CanPrevote(p, v, vr) ==
  \/ lockedRound[p] = NoRound
  \/ lockedVal[p] = v
  \/ (vr \in Rounds /\ lockedRound[p] <= vr /\ vr < round[p]
      /\ HasPrevoteQC(vr, v))

HonestPrevote(p, v, vr) ==
  /\ p \in Correct
  /\ v \in Values
  /\ vr \in Rounds \cup {NoRound}
  /\ decidedVal[p] = Nil
  /\ ~Prevoted(p, round[p])
  /\ CanPrevote(p, v, vr)
  /\ prevotes' = prevotes \cup {[src |-> p, r |-> round[p], v |-> v]}
  /\ UNCHANGED <<round, lockedVal, lockedRound, decidedVal, precommits>>

HonestNilPrevote(p) ==
  /\ p \in Correct
  /\ decidedVal[p] = Nil
  /\ ~Prevoted(p, round[p])
  /\ prevotes' = prevotes \cup {[src |-> p, r |-> round[p], v |-> Nil]}
  /\ UNCHANGED <<round, lockedVal, lockedRound, decidedVal, precommits>>

HonestPrecommit(p, v) ==
  /\ p \in Correct
  /\ v \in Values
  /\ decidedVal[p] = Nil
  /\ Prevoted(p, round[p])
  /\ ~Precommitted(p, round[p])
  /\ HasPrevoteQC(round[p], v)
  /\ precommits' = precommits \cup {[src |-> p, r |-> round[p], v |-> v]}
  /\ lockedVal' = [lockedVal EXCEPT ![p] = v]
  /\ lockedRound' = [lockedRound EXCEPT ![p] = round[p]]
  /\ UNCHANGED <<round, decidedVal, prevotes>>

HonestNilPrecommit(p) ==
  /\ p \in Correct
  /\ decidedVal[p] = Nil
  /\ Prevoted(p, round[p])
  /\ ~Precommitted(p, round[p])
  /\ precommits' = precommits \cup {[src |-> p, r |-> round[p], v |-> Nil]}
  /\ UNCHANGED <<round, lockedVal, lockedRound, decidedVal, prevotes>>

Advance(p) ==
  /\ p \in Correct
  /\ decidedVal[p] = Nil
  /\ round[p] < MaxRound
  /\ round' = [round EXCEPT ![p] = @ + 1]
  /\ UNCHANGED <<lockedVal, lockedRound, decidedVal, prevotes, precommits>>

Decide(p, r, v) ==
  /\ p \in Correct
  /\ decidedVal[p] = Nil
  /\ r \in Rounds
  /\ v \in Values
  /\ HasPrecommitQC(r, v)
  /\ decidedVal' = [decidedVal EXCEPT ![p] = v]
  /\ UNCHANGED <<round, lockedVal, lockedRound, prevotes, precommits>>

ByzantinePrevote(p, r, v) ==
  /\ p \in Faulty
  /\ r \in Rounds
  /\ v \in Values \cup {Nil}
  /\ [src |-> p, r |-> r, v |-> v] \notin prevotes
  /\ prevotes' = prevotes \cup {[src |-> p, r |-> r, v |-> v]}
  /\ UNCHANGED <<round, lockedVal, lockedRound, decidedVal, precommits>>

ByzantinePrecommit(p, r, v) ==
  /\ p \in Faulty
  /\ r \in Rounds
  /\ v \in Values \cup {Nil}
  /\ [src |-> p, r |-> r, v |-> v] \notin precommits
  /\ precommits' = precommits \cup {[src |-> p, r |-> r, v |-> v]}
  /\ UNCHANGED <<round, lockedVal, lockedRound, decidedVal, prevotes>>

Next ==
  \/ \E p \in Correct, v \in Values, vr \in Rounds \cup {NoRound}:
       HonestPrevote(p, v, vr)
  \/ \E p \in Correct: HonestNilPrevote(p)
  \/ \E p \in Correct, v \in Values: HonestPrecommit(p, v)
  \/ \E p \in Correct: HonestNilPrecommit(p)
  \/ \E p \in Correct: Advance(p)
  \/ \E p \in Correct, r \in Rounds, v \in Values: Decide(p, r, v)
  \/ \E p \in Faulty, r \in Rounds, v \in Values \cup {Nil}:
       ByzantinePrevote(p, r, v)
  \/ \E p \in Faulty, r \in Rounds, v \in Values \cup {Nil}:
       ByzantinePrecommit(p, r, v)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ round \in [Correct -> Rounds]
  /\ lockedVal \in [Correct -> Values \cup {Nil}]
  /\ lockedRound \in [Correct -> Rounds \cup {NoRound}]
  /\ decidedVal \in [Correct -> Values \cup {Nil}]
  /\ prevotes \subseteq [src : Validators, r : Rounds, v : Values \cup {Nil}]
  /\ precommits \subseteq [src : Validators, r : Rounds, v : Values \cup {Nil}]

Agreement ==
  \A p, q \in Correct:
    decidedVal[p] = Nil \/ decidedVal[q] = Nil \/ decidedVal[p] = decidedVal[q]

\* No correct process may hold a lock on value b at round r1 if a
\* precommit QC for a different value a exists at some r0 <= r1.
NoDifferentValueLockTransfer ==
  \A r0, r1 \in Rounds, a, b \in Values:
    (HasPrecommitQC(r0, a) /\ r1 >= r0 /\ a # b)
      => ~HasPrevoteQC(r1, b)

LockWitness ==
  \A p \in Correct:
    lockedVal[p] = Nil \/ HasPrevoteQC(lockedRound[p], lockedVal[p])

SinglePrevote ==
  \A p \in Correct, r \in Rounds:
    Cardinality({ m \in prevotes : m.src = p /\ m.r = r }) <= 1

SinglePrecommit ==
  \A p \in Correct, r \in Rounds:
    Cardinality({ m \in precommits : m.src = p /\ m.r = r }) <= 1

=============================================================================

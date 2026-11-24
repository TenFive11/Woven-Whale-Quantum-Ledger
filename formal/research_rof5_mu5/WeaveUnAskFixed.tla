--------------------------- MODULE WeaveUnAskFixed ---------------------------
(* A corrected version of the supplied WeaveUnAsk sketch (kept beside this file,
   verbatim). It is an application-level model of asking, answering, un-asking
   and superseding, with a budget of Cap asks per (asker, answerer) pair. It is
   not part of the Woven consensus spec and nothing in it argues for consensus
   safety.

   What was wrong in the sketch, each shown with TLC (see README.md):
     1. It does not parse with TLC 1.7.4 (Unicode operators).
     2. Its Rule-of-Five action reads status' before assigning it (TLC stops
        with an error), and it also says status is unchanged: it can never
        withdraw anything.
     3. A question is not tied to the pair that asked it, so "asker only",
        "answerer only" and "this pair's questions" cannot be stated.
     4. Finalize leaves the question in `answered`, so a superseded answer can
        be finalized again and loses its SUPERSEDED status.
     5. Supersede accepts a question that was never asked or answered as the
        replacement, and one that is still pending; answering it afterwards
        turns a finalized question back into ANSWERED.
     6. A question that was never asked starts as MU_WITHDRAWN, MU_REFRAIM is
        never produced, nothing ever sets mutual_reopen, and a refusal does not
        stop further asks.

   Here one status per question is the only record of where it stands, a
   question id is asked at most once (a new ask is a new id: nothing is
   reopened or erased), and Mutant switches in one deliberate fault at a time
   so each property is shown to fail when it should. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Questions, Askers, Answerers,
          Cap,       \* asks allowed per pair before the answerer must reopen (5 in the proposal)
          Mutant     \* "none", or one deliberate fault: see the guards below

Pairs  == Askers \X Answerers
NoPair == <<>>
NoQ    == "none"
ASSUME NoQ \notin Questions /\ Cap \in Nat /\ Cap > 0

Open  == {"PENDING", "ANSWERED"}
Mu    == {"MU_WITHDRAWN", "MU_REFRAME"}
Final == {"FINALIZED", "SUPERSEDED"}

VARIABLES status,      \* [Questions -> one of the seven states]
          pair,        \* [Questions -> the pair that asked it, or NoPair]
          attempts,    \* [Pairs -> asks since the answerer last reopened]
          closed,      \* [Pairs -> the answerer has declined and not reopened]
          successor,   \* [Questions -> the question that superseded it, or NoQ]
          everFinal    \* history: every question that was ever finalized

vars == <<status, pair, attempts, closed, successor, everFinal>>

TypeOK ==
  /\ status \in [Questions -> {"UNASKED"} \cup Open \cup Mu \cup Final]
  /\ pair \in [Questions -> Pairs \cup {NoPair}]
  /\ attempts \in [Pairs -> 0..(Cap + 1)]
  /\ closed \in [Pairs -> BOOLEAN]
  /\ successor \in [Questions -> Questions \cup {NoQ}]
  /\ everFinal \subseteq Questions

Init ==
  /\ status = [q \in Questions |-> "UNASKED"]
  /\ pair = [q \in Questions |-> NoPair]
  /\ attempts = [p \in Pairs |-> 0]
  /\ closed = [p \in Pairs |-> FALSE]
  /\ successor = [q \in Questions |-> NoQ]
  /\ everFinal = {}

\* The asker asks a new question: only while the pair is not closed and has budget left.
Ask(q, p) ==
  /\ status[q] = "UNASKED" \/ (Mutant = "reask" /\ status[q] \in Mu)
  /\ ~closed[p] \/ Mutant = "ask_when_closed"
  /\ attempts[p] < Cap \/ Mutant = "no_cap"
  /\ status' = [status EXCEPT ![q] = "PENDING"]
  /\ pair' = [pair EXCEPT ![q] = p]
  /\ attempts' = [attempts EXCEPT ![p] = IF @ <= Cap THEN @ + 1 ELSE @]
  /\ UNCHANGED <<closed, successor, everFinal>>

Answer(q) ==
  /\ status[q] = "PENDING"
  /\ status' = [status EXCEPT ![q] = "ANSWERED"]
  /\ UNCHANGED <<pair, attempts, closed, successor, everFinal>>

\* The asker withdraws (un-asks) or reframes its own open question. Never a finalized one.
UnAsk(q, how) ==
  /\ how \in Mu
  /\ status[q] \in Open \/ (Mutant = "unask_final" /\ status[q] = "FINALIZED")
  /\ status' = [status EXCEPT ![q] = how]
  /\ UNCHANGED <<pair, attempts, closed, successor, everFinal>>

\* The answerer declines: every open question of the pair is withdrawn and the pair is
\* closed to new asks until the answerer reopens it.
Decline(p) ==
  /\ ~closed[p]
  /\ \E q \in Questions : pair[q] = p
  /\ status' = [q \in Questions |-> IF pair[q] = p /\ status[q] \in Open THEN "MU_WITHDRAWN" ELSE status[q]]
  /\ closed' = [closed EXCEPT ![p] = TRUE]
  /\ UNCHANGED <<pair, attempts, successor, everFinal>>

\* Only the answerer reopens. It grants a new budget; nothing already withdrawn comes back.
Reopen(p) ==
  /\ closed[p] \/ attempts[p] >= Cap
  /\ closed' = [closed EXCEPT ![p] = FALSE]
  /\ attempts' = [attempts EXCEPT ![p] = 0]
  /\ UNCHANGED <<status, pair, successor, everFinal>>

Finalize(q) ==
  /\ status[q] = "ANSWERED" \/ (Mutant = "refinalize" /\ status[q] = "SUPERSEDED")
  /\ status' = [status EXCEPT ![q] = "FINALIZED"]
  /\ everFinal' = everFinal \cup {q}
  /\ UNCHANGED <<pair, attempts, closed, successor>>

\* A later answered question replaces a finalized one. The first stays on record as SUPERSEDED.
Supersede(q, nq) ==
  /\ status[q] = "FINALIZED"
  /\ status[nq] = "ANSWERED"
  /\ status' = [status EXCEPT ![q] = "SUPERSEDED", ![nq] = "FINALIZED"]
  /\ successor' = [successor EXCEPT ![q] = nq]
  /\ everFinal' = everFinal \cup {nq}
  /\ UNCHANGED <<pair, attempts, closed>>

\* The budget is spent and the answerer has not reopened: the pair's unanswered questions are
\* withdrawn. No fault is recorded against anyone, and answered or finalized ones are untouched.
RuleOfFive(p) ==
  /\ attempts[p] >= Cap
  /\ \E q \in Questions : pair[q] = p /\ status[q] = "PENDING"
  /\ status' = [q \in Questions |-> IF pair[q] = p /\ status[q] = "PENDING" THEN "MU_WITHDRAWN" ELSE status[q]]
  /\ UNCHANGED <<pair, attempts, closed, successor, everFinal>>

Next ==
  \/ \E q \in Questions, p \in Pairs : Ask(q, p)
  \/ \E q \in Questions : Answer(q) \/ Finalize(q)
  \/ \E q \in Questions, how \in Mu : UnAsk(q, how)
  \/ \E p \in Pairs : Decline(p) \/ Reopen(p) \/ RuleOfFive(p)
  \/ \E q \in Questions, nq \in Questions : Supersede(q, nq)

Spec == Init /\ [][Next]_vars

\* ---- what must hold ----
AttemptsBound == \A p \in Pairs : attempts[p] <= Cap

\* Un-asking is not un-answering: whatever was finalized stays finalized or superseded.
FinalOnRecord == \A q \in everFinal : status[q] \in Final

AskedHasPair == \A q \in Questions : (status[q] # "UNASKED") <=> (pair[q] # NoPair)

SupersededHasSuccessor ==
  \A q \in Questions :
    /\ (status[q] = "SUPERSEDED") <=> (successor[q] # NoQ)
    /\ successor[q] # NoQ => successor[q] # q /\ successor[q] \in everFinal

ClosedPairHasNothingOpen ==
  \A q \in Questions : (pair[q] # NoPair /\ closed[pair[q]]) => status[q] \notin Open

FinalIsForever ==
  [][\A q \in Questions :
       /\ status[q] \in Final => status'[q] \in Final
       /\ status[q] = "SUPERSEDED" => status'[q] = "SUPERSEDED"]_vars

MuIsTerminal == [][\A q \in Questions : status[q] \in Mu => status'[q] = status[q]]_vars

AskNeedsBudgetAndOpenPair ==
  [][\A q \in Questions :
       (status[q] = "UNASKED" /\ status'[q] = "PENDING") =>
          (~closed[pair'[q]] /\ attempts[pair'[q]] < Cap)]_vars

\* ---- reachability, each stated as an invariant that must FAIL ----
RuleNeverFires   == \A p \in Pairs : ~ENABLED RuleOfFive(p)
NeverReframed    == \A q \in Questions : status[q] # "MU_REFRAME"
NeverSuperseded  == \A q \in Questions : status[q] # "SUPERSEDED"
==============================================================================

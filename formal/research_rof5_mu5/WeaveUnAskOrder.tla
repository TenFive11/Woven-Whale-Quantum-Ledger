---- MODULE WeaveUnAskOrder ----
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Questions, Askers, Answerers

VARIABLES pending, answered, finalized, superseded,
          status, attempts, mutual_reopen

vars == <<pending, answered, finalized, superseded,
          status, attempts, mutual_reopen>>

TypeOK ==
  /\ pending    \subseteq Questions
  /\ answered   \subseteq Questions
  /\ finalized  \subseteq Questions
  /\ superseded \subseteq Questions
  /\ status     \in [Questions -> {"PENDING","ANSWERED",
                               "MU_WITHDRAWN","MU_REFRAIM",
                               "FINALIZED","SUPERSEDED"}]
  /\ attempts   \in [(Askers \X Answerers) -> Nat]
  /\ mutual_reopen \in [(Askers \X Answerers) -> BOOLEAN]

Init ==
  /\ pending    = {}
  /\ answered   = {}
  /\ finalized  = {}
  /\ superseded = {}
  /\ status     = [q \in Questions |-> "MU_WITHDRAWN"]
  /\ attempts   = [p \in (Askers \X Answerers) |-> 0]
  /\ mutual_reopen = [p \in (Askers \X Answerers) |-> FALSE]

Ask(q, a, r) ==
  /\ q \notin pending \cup answered \cup finalized
  /\ attempts[<<a,r>>] < 5 \/ mutual_reopen[<<a,r>>]
  /\ pending'    = pending \cup {q}
  /\ status'     = [status EXCEPT ![q] = "PENDING"]
  /\ attempts'   = [attempts EXCEPT ![<<a,r>>] = @ + 1]
  /\ UNCHANGED <<answered, finalized, superseded, mutual_reopen>>

Answer(q) ==
  /\ q \in pending
  /\ pending'  = pending \ {q}
  /\ answered' = answered \cup {q}
  /\ status'   = [status EXCEPT ![q] = "ANSWERED"]
  /\ UNCHANGED <<finalized, superseded, attempts, mutual_reopen>>

UnAsk(q) ==
  /\ q \in pending \cup answered
  /\ q \notin finalized
  /\ pending'  = pending \ {q}
  /\ answered' = answered \ {q}
  /\ status'   = [status EXCEPT ![q] = "MU_WITHDRAWN"]
  /\ UNCHANGED <<finalized, superseded, attempts, mutual_reopen>>

Withdraw(q) ==
  /\ q \in pending \cup answered
  /\ q \notin finalized
  /\ pending'  = pending \ {q}
  /\ answered' = answered \ {q}
  /\ status'   = [status EXCEPT ![q] = "MU_WITHDRAWN"]
  /\ UNCHANGED <<finalized, superseded, attempts, mutual_reopen>>

Finalize(q) ==
  /\ q \in answered
  /\ finalized' = finalized \cup {q}
  /\ status'    = [status EXCEPT ![q] = "FINALIZED"]
  /\ UNCHANGED <<pending, answered, superseded, attempts, mutual_reopen>>

Supersede(q, new_q) ==
  /\ q \in finalized
  /\ new_q \notin finalized
  /\ superseded' = superseded \cup {q}
  /\ finalized'  = finalized \cup {new_q}
  /\ status'     = [status EXCEPT ![q] = "SUPERSEDED", ![new_q] = "FINALIZED"]
  /\ UNCHANGED <<pending, answered, attempts, mutual_reopen>>

RuleOfFive(pair) ==
  /\ attempts[pair] >= 5
  /\ ~mutual_reopen[pair]
  /\ UNCHANGED <<answered, finalized, superseded, status, attempts, mutual_reopen>>   \* moved up so that TLC can evaluate the next line
  /\ \A q \in pending : status'[q] = "MU_WITHDRAWN"
  /\ pending' = {}
  \* Note: for a real spec, guard pair membership per question.

Next ==
  \/ \E q \in Questions, a \in Askers, r \in Answerers : Ask(q, a, r)
  \/ \E q \in Questions : Answer(q)
  \/ \E q \in Questions : UnAsk(q)
  \/ \E q \in Questions : Withdraw(q)
  \/ \E q \in Questions : Finalize(q)
  \/ \E q \in Questions, nq \in Questions : Supersede(q, nq)
  \/ \E p \in (Askers \X Answerers) : RuleOfFive(p)

Spec == Init /\ [][Next]_vars

\* Safety invariants
NoUnAskFinalized ==
  \A q \in finalized : status[q] # "MU_WITHDRAWN" /\ status[q] # "MU_REFRAIM"

MonotonicFinalized ==
  finalized \subseteq finalized'  \* for stuttering steps, use [][finalized' \supseteq finalized]_vars

SupersedePreserves ==
  superseded \subseteq finalized

UnAskOnlyOpen ==
  \A q \in Questions : status[q] = "MU_WITHDRAWN" =>
    q \notin finalized \/ q \in superseded

THEOREM Safety == Spec => [](
  /\ NoUnAskFinalized
  /\ SupersedePreserves
  /\ UnAskOnlyOpen
)
====

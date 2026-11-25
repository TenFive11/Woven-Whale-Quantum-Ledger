(* SUPERSEDED - FOUND UNSOUND AS WRITTEN. Kept for the record, not deleted (owner's
   decision of 2026-11-25). This is the module as pasted with the ROF-5 / MU-5 material
   of 2026-11-24, verbatim below this comment. It cannot be checked as written (see
   formal/research_rof5_mu5/README.md for the TLC result). Use instead:
   formal/research_rof5_mu5/WeaveUnAskFixed.tla (corrected ask/un-ask model; WeaveUnAskAscii.tla is this file with its Unicode operators in ASCII).
   Assessment: docs/research/rof5-mu5-assessment.md. Research only: not in the testnet,
   the app or the canonical consensus spec. *)
---- MODULE WeaveUnAsk ----
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Questions, Askers, Answerers

VARIABLES pending, answered, finalized, superseded,
          status, attempts, mutual_reopen

vars == <<pending, answered, finalized, superseded,
          status, attempts, mutual_reopen>>

TypeOK ==
  /\ pending    ⊆ Questions
  /\ answered   ⊆ Questions
  /\ finalized  ⊆ Questions
  /\ superseded ⊆ Questions
  /\ status     ∈ [Questions -> {"PENDING","ANSWERED",
                               "MU_WITHDRAWN","MU_REFRAIM",
                               "FINALIZED","SUPERSEDED"}]
  /\ attempts   ∈ [(Askers \X Answerers) -> Nat]
  /\ mutual_reopen ∈ [(Askers \X Answerers) -> BOOLEAN]

Init ==
  /\ pending    = {}
  /\ answered   = {}
  /\ finalized  = {}
  /\ superseded = {}
  /\ status     = [q \in Questions |-> "MU_WITHDRAWN"]
  /\ attempts   = [p \in (Askers \X Answerers) |-> 0]
  /\ mutual_reopen = [p \in (Askers \X Answerers) |-> FALSE]

Ask(q, a, r) ==
  /\ q \notin pending ∪ answered ∪ finalized
  /\ attempts[<<a,r>>] < 5 \/ mutual_reopen[<<a,r>>]
  /\ pending'    = pending ∪ {q}
  /\ status'     = [status EXCEPT ![q] = "PENDING"]
  /\ attempts'   = [attempts EXCEPT ![<<a,r>>] = @ + 1]
  /\ UNCHANGED <<answered, finalized, superseded, mutual_reopen>>

Answer(q) ==
  /\ q ∈ pending
  /\ pending'  = pending \ {q}
  /\ answered' = answered ∪ {q}
  /\ status'   = [status EXCEPT ![q] = "ANSWERED"]
  /\ UNCHANGED <<finalized, superseded, attempts, mutual_reopen>>

UnAsk(q) ==
  /\ q ∈ pending ∪ answered
  /\ q ∉ finalized
  /\ pending'  = pending \ {q}
  /\ answered' = answered \ {q}
  /\ status'   = [status EXCEPT ![q] = "MU_WITHDRAWN"]
  /\ UNCHANGED <<finalized, superseded, attempts, mutual_reopen>>

Withdraw(q) ==
  /\ q ∈ pending ∪ answered
  /\ q ∉ finalized
  /\ pending'  = pending \ {q}
  /\ answered' = answered \ {q}
  /\ status'   = [status EXCEPT ![q] = "MU_WITHDRAWN"]
  /\ UNCHANGED <<finalized, superseded, attempts, mutual_reopen>>

Finalize(q) ==
  /\ q ∈ answered
  /\ finalized' = finalized ∪ {q}
  /\ status'    = [status EXCEPT ![q] = "FINALIZED"]
  /\ UNCHANGED <<pending, answered, superseded, attempts, mutual_reopen>>

Supersede(q, new_q) ==
  /\ q ∈ finalized
  /\ new_q ∉ finalized
  /\ superseded' = superseded ∪ {q}
  /\ finalized'  = finalized ∪ {new_q}
  /\ status'     = [status EXCEPT ![q] = "SUPERSEDED", ![new_q] = "FINALIZED"]
  /\ UNCHANGED <<pending, answered, attempts, mutual_reopen>>

RuleOfFive(pair) ==
  /\ attempts[pair] >= 5
  /\ ~mutual_reopen[pair]
  /\ \A q ∈ pending : status'[q] = "MU_WITHDRAWN"
  /\ pending' = {}
  /\ UNCHANGED <<answered, finalized, superseded, status, attempts, mutual_reopen>>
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
  finalized ⊆ finalized'  \* for stuttering steps, use [][finalized' ⊇ finalized]_vars

SupersedePreserves ==
  superseded ⊆ finalized

UnAskOnlyOpen ==
  \A q \in Questions : status[q] = "MU_WITHDRAWN" =>
    q ∉ finalized \/ q ∈ superseded

THEOREM Safety == Spec => [](
  /\ NoUnAskFinalized
  /\ SupersedePreserves
  /\ UnAskOnlyOpen
)
====

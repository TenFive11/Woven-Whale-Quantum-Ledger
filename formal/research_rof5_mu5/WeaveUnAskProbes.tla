---- MODULE WeaveUnAskProbes ----
(* Probes on the supplied WeaveUnAsk sketch (ASCII transcription, with one conjunct of
   RuleOfFive moved so that TLC can evaluate it; the meaning is unchanged). Each probe is a
   property the sketch's own text asks for. *)
EXTENDS WeaveUnAskOrder

Pairs == Askers \X Answerers

\* "any PENDING question for that pair transitions to MU_WITHDRAWN": the rule should be able to act
\* whenever the budget is spent and something is pending.
RuleCanAct == \A p \in Pairs : (attempts[p] >= 5 /\ pending # {}) => ENABLED RuleOfFive(p)

\* "Finalize ... cannot be undone": a finalized question keeps a final status.
FinalizedKeepsFinalStatus == \A q \in finalized : status[q] \in {"FINALIZED", "SUPERSEDED"}

\* "Original remains ... status[qid] = SUPERSEDED": a superseded answer stays superseded.
SupersededStays == [][\A q \in Questions : status[q] = "SUPERSEDED" => status'[q] = "SUPERSEDED"]_vars

\* The sketch's own MonotonicFinalized (finalized never shrinks), as the temporal property its
\* comment suggests. No supplied text says how to check it; this is that check.
MonotonicFinalizedHolds == [][MonotonicFinalized]_vars

\* A question that is finalized was asked at some point: asks are counted, so there are never
\* more finalized questions than asks.
Asks == LET RECURSIVE Sum(_)
            Sum(S) == IF S = {} THEN 0 ELSE LET p == CHOOSE x \in S : TRUE IN attempts[p] + Sum(S \ {p})
        IN Sum(Pairs)
FinalizedWereAsked == Cardinality(finalized) <= Asks

\* The three statuses the text names for Mu: is each one ever produced by an action?
ReframeNeverProduced == \A q \in Questions : status[q] # "MU_REFRAIM"
ReopenNeverGranted == \A p \in Pairs : ~mutual_reopen[p]
AttemptsBound == \A p \in Pairs : attempts[p] <= 5
====

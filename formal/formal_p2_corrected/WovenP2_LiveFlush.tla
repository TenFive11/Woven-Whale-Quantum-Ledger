------------------------------ MODULE WovenP2_LiveFlush ------------------------------
(* Fair-stop checks for states taken from TLC traces (WovenP2_LiveTrace), run   *)
(* with REDUCE = FALSE. From such a state only honest-message deliveries are   *)
(* taken (votes, proposals, and certificates via DeliverCert(n, FALSE), which   *)
(* would also deliver a certificate sent before GST, a step without fairness;  *)
(* in both checked states every pending certificate was sent after GST, so    *)
(* each delivery taken is fair). Each FairDeliveries step is a Next_L step      *)
(* (ByzReady holds when REDUCE is off), so any state TLC reaches is reachable   *)
(* in Spec_TLC from the trace state. Inv_NoFairStop violated in a reached state means: Pending holds there *)
(* and every action with fairness in Spec_TLC is disabled (AllFairDisabled      *)
(* evaluates ENABLED of the real actions, not of FairDeliveries), so stuttering *)
(* there is a fair behaviour of Spec_TLC in which no one decides.               *)
EXTENDS WovenP2_LiveTrace

FairDeliveries ==
    ByzReady /\ \E n \in Honest : DeliverVote(n) \/ DeliverProposal(n) \/ DeliverCert(n, FALSE)
================================================================================

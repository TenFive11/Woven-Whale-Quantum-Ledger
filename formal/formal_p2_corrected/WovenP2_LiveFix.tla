------------------------------ MODULE WovenP2_LiveFix ------------------------------
(* L1 research (owner ruling D4: research only; the candidate is NOT adopted).  *)
(* The candidate correction for the late-lock liveness counterexample, written *)
(* as a replacement of the responsible action, plus the probes that locate the *)
(* blocking transition. WovenP2_Core.tla and WovenP2_Live.tla are not edited.  *)
(* Results: docs/research/probes/l1-liveness/README.md, section 8.             *)
(*                                                                              *)
(* How the fix is applied: by TLC config substitution, as the S1 mutants are   *)
(*     Propose     <- ProposeFix                                                *)
(*     DeliverCert <- DeliverCertFix                                            *)
(* with LATE_LOCK_WAIT = CERT_RESEND = FALSE, so no flag of WovenP2_Live does   *)
(* any of the work. A substitution replaces the definition everywhere it is    *)
(* used (Next_L, Fair_H, AllFairDisabled), so the fairness conditions and the  *)
(* fair-stop check follow the replaced actions. A config without the two lines *)
(* is the current rules (P5 changes 9-11).                                      *)
(*                                                                              *)
(* The change, against WovenP2_Live:                                            *)
(*  Propose(n), one conjunct:                                                   *)
(*    -  (LATE_LOCK_WAIT /\ PostGSR(r)) => CertsFlushed(n, r)                   *)
(*    +  PostGSR(r) => CertsFlushedFix(n, r)                                    *)
(*  where CertsFlushedFix is CertsFlushed with every certificate below r       *)
(*  waited for (CertsFlushed's (~c.pre \/ CERT_RESEND) filter dropped).         *)
(*  DeliverCert(n, fairOnly): the conjunct (fairOnly => (~c.pre \/ CERT_RESEND))*)
(*  is dropped: every certificate is re-sent, so its delivery carries fairness  *)
(*  (WF of DeliverCert(n, TRUE) in Fair_H). In Next_L DeliverCert is used with  *)
(*  fairOnly = FALSE, where that conjunct is already TRUE: the re-send changes  *)
(*  fairness only, no step.                                                     *)
(* No other action, no guard of WovenP2_Core, and no lock rule (LockAllows,     *)
(* HonestPrevoteValue, HonestPrecommitAndLock) is changed. ProposeFix is      *)
(* Propose with one conjunct added (its guard is stronger), so every step of  *)
(* the fixed Next_L is a step of the current Next_L.                           *)
(*                                                                              *)
(* The semantics equal WovenP2_Live with LATE_LOCK_WAIT = CERT_RESEND = TRUE;  *)
(* the module states the change on its own, as the owner asked.                *)
EXTENDS WovenP2_LiveTrace, WovenP2_Inductive

\* ---- the candidate correction ----
CertsFlushedFix(n, r) ==
    /\ \A m \in Honest : \/ curRound[m] >= r
                         \/ curRound[m] = r - 1 /\ step[m] = "PRECOMMIT"
                         \/ Stuck(m, r - 1)
    /\ \A c \in certs : c.r < r => (c.s = n \/ c \in dlvCert[n])

ProposeFix(n) ==
    LET r == curRound[n] IN
    /\ Playing(n) /\ n = Proposer(r) /\ step[n] = "PROPOSE" /\ proposals[r] = NoProposal
    /\ ~(QUIET_PREFIX /\ r = 0)
    /\ PostGSR(r) => CertsFlushedFix(n, r)                \* the changed conjunct
    /\ proposals' = [proposals EXCEPT ![r] = ChooseProposal(n, r)]
    /\ firstProp' = [firstProp EXCEPT ![n][r] = ChooseProposal(n, r)]
    /\ UNCHANGED <<vars, byzProps, proofs, dlvPv, dlvPc, certs, dlvCert, gst, gsr>>

DeliverCertFix(n, fairOnly) ==                            \* every certificate re-sent
    \E c \in certs : c.s # n /\ c \notin dlvCert[n]
        /\ (REDUCE => FutureProposer(n))
        /\ dlvCert' = [dlvCert EXCEPT ![n] = @ \cup {c}]
        /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPv, dlvPc, certs, gst, gsr>>

\* ---- probes that locate the blocking transition (not part of the specification) ----
\* n holds round r's proposal p, prevoted Nil in r, and its lock refuses p: the ELSE branch of
\* ProcessProposal(n) (HonestPrevoteNil) was taken because LockAllows(n, p, r) is FALSE, i.e.
\* Core's HonestPrevoteValue(n, p.v, vr) is disabled at its lock disjunct.
Refused(n, r) ==
    /\ firstProp[n][r] # NoProposal
    /\ OwnPrevote(n, r) = Nil
    /\ ~LockAllows(n, firstProp[n][r], r)
\* ... in a post-GSR round with an honest proposer (S2: no one may time out there).
HonestRefusal(n, r) == Proposer(r) \in Honest /\ PostGSR(r) /\ Refused(n, r)

Inv_NoHonestRefusal == ~\E n \in Honest, r \in Played : HonestRefusal(n, r)

\* Every fair stop without a decision contains such a refusal.
Inv_StopNeedsRefusal ==
    (Pending /\ AllFairDisabled) => \E n \in Honest, r \in Played : HonestRefusal(n, r)

\* After a refusal in r, the honest prevotes of r form no quorum for any value: a prevote QC,
\* hence a commit, in r needs a Byzantine vote, and Byzantine delivery carries no fairness.
HonestPvSigners(r, v) == {m.s : m \in {x \in prevotes : x.r = r /\ x.v = v}}
Inv_RefusalNeedsByz ==
    \A n \in Honest, r \in Played, v \in Values :
        HonestRefusal(n, r) => ~Quorum(HonestPvSigners(r, v))

\* Action probe: an honest post-GSR proposal is acceptable to every honest lock when it is made.
\* Violated by a step = the Propose step that creates a proposal some honest lock refuses.
NewProposal(r) == proposals[r] = NoProposal /\ proposals'[r] # NoProposal
ProposalAcceptable ==
    \A r \in Played :
        (NewProposal(r) /\ PostGSR(r)) => \A m \in Honest : LockAllows(m, proposals'[r], r)
Act_ProposalAcceptable == [][ProposalAcceptable]_allVars

\* D1 as an action property, for runs that start in a trace state (CoreSpec's Init fails there):
\* every step is a step of WovenP2_Core's Next or leaves its variables unchanged.
Act_CoreStep == [][Next]_vars

\* Every-subset runs with REDUCE on: ByzReady <- ByzAlways drops R1 only (the forced send of the
\* whole Byzantine ballot first), so ByzSend may add w4's votes at any time and in any order, and
\* every subset of the ballot is a reachable state; R2-R5 (delivery reductions) stay. ByzSendFirst
\* is then FALSE. WovenP2_Live's header argues R2-R5 only for the projection on `decided` (Live).
\* For invariants over Core variables the same argument is needed and is only sketched (README
\* section 8.4): R2, R3 and R5 drop deliveries that no guard reads, and R4 postpones a Byzantine
\* delivery to the first state at which it changes a guard. Argued, not written as a lemma.
ByzAlways == TRUE

\* Search probe (review I1): a state at GST in which every honest validator has precommitted in
\* round 0, exactly one of them for a value, on a value other than SCHEDULED, so its certificate
\* was sent before GST and has reached neither post-GSR proposer. From such a state the re-send half of the candidate (fairness of a pre-GST
\* certificate) decides whether the post-GSR proposers learn the lock. Byzantine {w3} (the round-0
\* proposer) is needed for a round-0 lock on a value other than SCHEDULED.
Inv_NoPreCertAtGST ==
    ~(/\ gst
      /\ \A n \in Honest : curRound[n] = 0 /\ step[n] = "PRECOMMIT"
      /\ Cardinality({m \in precommits : m.v \in Values}) = 1
      /\ \E c \in certs : /\ c.pre /\ c.v # SCHEDULED
                         /\ \A q \in {Proposer(1), Proposer(2)} : c.s # q /\ c \notin dlvCert[q])

\* ---- negative control: "liveness by weakening the lock" (a mutant, not a candidate) ----
\* Every proposal is accepted whatever the lock: the refusal of the counterexample cannot happen.
\* Used as  LockAllows <- MutLockAllows,  HonestPrevoteValue <- MutPrevoteValue.
MutLockAllows(n, p, r) == TRUE
MutPrevoteValue(n, v, vr) ==                              \* Core's action without its lock disjunct
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ v \in Values
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PROPOSE"
    /\ OwnPrevote(n, r) = ABSENT
    /\ prevotes'    = prevotes \cup {[s |-> n, r |-> r, v |-> v]}
    /\ pvProofHist' = [pvProofHist EXCEPT ![n][r] = vr]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PREVOTE"]
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, precommits, decided, byzPrevotes, byzPrecommits>>
================================================================================

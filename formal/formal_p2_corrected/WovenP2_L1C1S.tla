------------------------------ MODULE WovenP2_L1C1S ------------------------------
(* L1-C1 research, owner ruling (6) of 2026-11-30: research only, runtime HOLD.  *)
(* S: the ABSTRACT phase-synchronizer specification of one height.              *)
(* WovenP2_Core.tla, WovenP2_Live.tla and WovenP2_LiveFix.tla are not edited.   *)
(* Results and their labels: docs/research/probes/l1-liveness/l1-c1/README.md.  *)
(*                                                                              *)
(* A round gr runs through phases, each closed by a synchronizer step:          *)
(*   ENTER     every undecided honest validator enters gr (any order), or       *)
(*             catches up on a commit certificate; then the proposal step       *)
(*   PREVOTE   a sweep: each honest validator prevotes (Core action)            *)
(*   PRECOMMIT a sweep: each precommits, or is Stuck (holds a QC its lock       *)
(*             refuses: no step, as WovenP2_Live M1)                            *)
(*   DECIDE    a sweep: decide on a local precommit QC                          *)
(* Honest votes of a phase reach every honest validator at its boundary; the    *)
(* adversary shows its votes of the round to a subset of honest validators at   *)
(* the boundary (only where that changes the one predicate that reads them).    *)
(*                                                                              *)
(* The three abstractions L1-C1 replaces by mechanisms (module WovenP2_L1C1D):  *)
(*  A1 closure:     every undecided honest validator is in gr before the        *)
(*                  proposal, so no honest lock below gr can change after it.   *)
(*  A2 collection:  in a post-GST round the honest proposer proposes from a     *)
(*  A3 dissemination  set K of valid certificates that contains the lock of     *)
(*                  every undecided honest validator (an oracle).               *)
(*  Phase overlap (no honest timeout before the proposal) is built in: the      *)
(*  prevote sweep follows the proposal. That is Assumed, not modelled.          *)
(*                                                                              *)
(* Pre-GST rounds (gr < GSR) keep three adversary powers: the honest proposal   *)
(* reaches any subset of honest validators that contains the proposer, a commit *)
(* certificate need not be relayed (catch-up is optional), and the proposer's   *)
(* certificate set K is any set of valid certificates. Honest votes are still   *)
(* flushed at phase boundaries: a restriction of pre-GST behaviour.             *)
(*                                                                              *)
(* Every step is one WovenP2_Core action, or leaves Core's variables unchanged  *)
(* (checked as Act_CoreStep). The whole Byzantine ballot of the played rounds   *)
(* is present from Init (as WovenP2_Live's R1 and formal/tlc's MaxAdversary).   *)
EXTENDS WovenP2_Inductive, Sequences, TLC

CONSTANTS ROTATION,   \* proposer rotation, warp ++ weft, as WovenP2_Live
          ORDER,      \* the honest validators as a tuple: the sweep order of a phase
          HEIGHT, SCHEDULED, MaxRound, GSR, NoProposal

NV == Len(ROTATION)
NH == Len(ORDER)
Proposer(r) == ROTATION[((HEIGHT + r) % NV) + 1]
Prop   == [v : Values, vr : {-1} \cup Rounds]
Cert   == [r : Rounds, v : Values]
Played == {r \in Rounds : r < MaxRound}

ASSUME S_Assumptions ==
    /\ ~DUMP_BYZ /\ ~CRASH_ENABLED /\ UNLOCK_ENABLED
    /\ Rounds = 0..MaxRound /\ MaxRound >= 1 /\ GSR \in 0..MaxRound
    /\ NV = Cardinality(Validators) /\ {ROTATION[i] : i \in 1..NV} = Validators
    /\ NH = Cardinality(Honest) /\ {ORDER[i] : i \in 1..NH} = Honest
    /\ Cardinality(Byzantine \cap Warp) <= fw              \* conjunctive bound
    /\ Cardinality(Byzantine \cap Weft) <= fe              \* (04_L1, WovenP2_Live)
    /\ SCHEDULED \in Values /\ HEIGHT \in 0..(NV - 1)

VARIABLES
    gr,       \* the synchronizer's round
    ph,       \* "ENTER", "PREVOTE", "PRECOMMIT", "DECIDE", "END"
    turn,     \* sweep position in ORDER
    rcvd,     \* [Honest -> Prop \cup {NoProposal}]  proposal received in round gr
    pvSeen,   \* honest validators shown the Byzantine prevotes of gr
    pcSeen,   \* honest validators shown the Byzantine precommits of gr
    allPend   \* history: rounds at whose proposal step no honest validator had decided

sVars == <<gr, ph, turn, rcvd, pvSeen, pcSeen, allPend>>
sAll  == <<vars, sVars>>

\* ---- views ----
HonPv(r, v) == {m.s : m \in {x \in prevotes : x.r = r /\ x.v = v}}
ByzPv(r, v) == {m.s : m \in {x \in byzPrevotes : x.r = r /\ x.v = v}}
HonPc(r, v) == {m.s : m \in {x \in precommits : x.r = r /\ x.v = v}}
ByzPc(r, v) == {m.s : m \in {x \in byzPrecommits : x.r = r /\ x.v = v}}
LocalPvQC(n, v) == v \in Values /\ Quorum(HonPv(gr, v) \cup (IF n \in pvSeen THEN ByzPv(gr, v) ELSE {}))
LocalPcQC(n, v) == v \in Values /\ Quorum(HonPc(gr, v) \cup (IF n \in pcSeen THEN ByzPc(gr, v) ELSE {}))

\* ---- the lock rules, as WovenP2_Live (lines 159-170), with Core's UNSAFE_UNLOCK switch ----
OwnCert(n) == IF lockedVal[n] \in Values THEN {[r |-> lockedRound[n], v |-> lockedVal[n]]} ELSE {}
LockAllows(n, p, r) ==
    \/ UNSAFE_UNLOCK
    \/ lockedVal[n] = Nil
    \/ lockedVal[n] = p.v
    \/ p.vr >= 0 /\ lockedRound[n] <= p.vr /\ p.vr < r /\ HasPrevoteQC(p.vr, p.v)
CoreVr(n, p) ==
    IF lockedVal[n] \in Values /\ lockedVal[n] # p.v
          /\ PriorRoundUnlockProofValid(n, curRound[n], p.v, p.vr)
    THEN p.vr ELSE -1
CorePrecommitOK(n, r, v) ==
    LET u == lockedVal[n]  rl == lockedRound[n]  pv == OwnPrevote(n, r) IN
    /\ r > rl
    /\ \/ (((u = Nil /\ rl = -1) \/ (u = v /\ rl >= 0)) /\ pv \in {Nil, v})
       \/ (pv = v /\ PriorRoundUnlockProofValid(n, r, v, pvProofHist[n][r]))
       \/ (UNSAFE_UNLOCK /\ u \in Values /\ v # u)

\* ---- the proposal (P5 choose_proposal, changes 10 and 11; WovenP2_Live line 152) ----
ChooseFrom(q, r, K) ==
    LET older  == {c \in K \cup OwnCert(q) : c.r < r}
        newest == CHOOSE c \in older : \A d \in older : d.r <= c.r
    IN  IF older # {} THEN [v |-> newest.v, vr |-> newest.r]
        ELSE IF lockedVal[q] \in Values THEN [v |-> lockedVal[q], vr |-> -1]
        ELSE [v |-> SCHEDULED, vr |-> -1]
ValidCertsBelow(r) == {c \in Cert : c.r < r /\ HasPrevoteQC(c.r, c.v)}
\* A1-A3: the locks the oracle hands to the proposer (decided validators no longer vote).
HonestLockCertsBelow(r) ==
    {[r |-> lockedRound[n], v |-> lockedVal[n]] :
        n \in {m \in Honest : decided[m] = Nil /\ lockedVal[m] \in Values /\ lockedRound[m] < r}}
ValidByzProp(r) == {p \in Prop : p.vr = -1 \/ (p.vr < r /\ HasPrevoteQC(p.vr, p.v))}

AllEntered  == \A n \in Honest : decided[n] = Nil => curRound[n] = gr
SomeDecided == \E m \in Honest : decided[m] # Nil
CatchUp(n)  == \E m \in Honest, r \in Rounds : decided[m] # Nil /\ HonestDecide(n, r, decided[m])
NoteProposal == allPend' = IF \A n \in Honest : decided[n] = Nil THEN allPend \cup {gr} ELSE allPend

\* ---- phase ENTER ----
\* Post-GST a commit certificate is relayed (P5 change 5): an honest validator that can
\* decide on one does so instead of entering. Pre-GST the relay may be withheld.
EnterS(n) ==
    /\ ph = "ENTER" /\ n \in Honest /\ decided[n] = Nil /\ curRound[n] < gr
    /\ \/ CatchUp(n)
       \/ (gr < GSR \/ ~SomeDecided) /\ HonestAdvanceRound(n, gr)
    /\ UNCHANGED sVars

ProposeS ==
    /\ ph = "ENTER" /\ AllEntered
    /\ LET q == Proposer(gr) IN
       IF q \in Honest /\ decided[q] = Nil
       THEN \E K \in SUBSET ValidCertsBelow(gr), R \in SUBSET Honest :
              /\ gr >= GSR => HonestLockCertsBelow(gr) \subseteq K      \* A1-A3
              /\ q \in R /\ (gr >= GSR => R = Honest)
              /\ rcvd' = [n \in Honest |-> IF n \in R THEN ChooseFrom(q, gr, K) ELSE NoProposal]
       ELSE IF q \in Honest
            THEN rcvd' = [n \in Honest |-> NoProposal]           \* a decided proposer is silent
            ELSE \E a \in [Honest -> ValidByzProp(gr) \cup {NoProposal}] : rcvd' = a
    /\ NoteProposal
    /\ ph' = "PREVOTE"
    /\ UNCHANGED <<vars, gr, turn, pvSeen, pcSeen>>

\* ---- phase PREVOTE ----
PrevoteStep ==
    /\ ph = "PREVOTE" /\ turn <= NH
    /\ LET n == ORDER[turn]  p == rcvd[n] IN
         IF decided[n] # Nil THEN UNCHANGED vars
         ELSE IF p # NoProposal /\ LockAllows(n, p, gr)
              THEN HonestPrevoteValue(n, p.v, CoreVr(n, p))
              ELSE HonestPrevoteNil(n)
    /\ turn' = turn + 1
    /\ UNCHANGED <<gr, ph, rcvd, pvSeen, pcSeen, allPend>>

PvUseful(n) ==
    LET p == rcvd[n] IN
    /\ decided[n] = Nil /\ p # NoProposal
    /\ ~Quorum(HonPv(gr, p.v)) /\ Quorum(HonPv(gr, p.v) \cup ByzPv(gr, p.v))

PrevoteBound ==
    /\ ph = "PREVOTE" /\ turn = NH + 1
    /\ \E S \in SUBSET {n \in Honest : PvUseful(n)} : pvSeen' = S
    /\ ph' = "PRECOMMIT" /\ turn' = 1
    /\ UNCHANGED <<vars, gr, rcvd, pcSeen, allPend>>

\* ---- phase PRECOMMIT ----
PrecommitStep ==
    /\ ph = "PRECOMMIT" /\ turn <= NH
    /\ LET n == ORDER[turn]  p == rcvd[n] IN
         IF decided[n] # Nil THEN UNCHANGED vars
         ELSE IF p # NoProposal /\ LocalPvQC(n, p.v)
              THEN IF CorePrecommitOK(n, gr, p.v)
                   THEN HonestPrecommitAndLock(n, p.v)
                   ELSE UNCHANGED vars                         \* Stuck (WovenP2_Live M1)
              ELSE HonestPrecommitNil(n)
    /\ turn' = turn + 1
    /\ UNCHANGED <<gr, ph, rcvd, pvSeen, pcSeen, allPend>>

PcUseful(n) ==
    /\ decided[n] = Nil
    /\ \E v \in Values : ~Quorum(HonPc(gr, v)) /\ Quorum(HonPc(gr, v) \cup ByzPc(gr, v))

PrecommitBound ==
    /\ ph = "PRECOMMIT" /\ turn = NH + 1
    /\ \E S \in SUBSET {n \in Honest : PcUseful(n)} : pcSeen' = S
    /\ ph' = "DECIDE" /\ turn' = 1
    /\ UNCHANGED <<vars, gr, rcvd, pvSeen, allPend>>

\* ---- phase DECIDE ----
DecideStep ==
    /\ ph = "DECIDE" /\ turn <= NH
    /\ LET n == ORDER[turn] IN
         IF decided[n] = Nil /\ \E v \in Values : LocalPcQC(n, v)
         THEN \E v \in Values : LocalPcQC(n, v) /\ HonestDecide(n, gr, v)
         ELSE UNCHANGED vars
    /\ turn' = turn + 1
    /\ UNCHANGED <<gr, ph, rcvd, pvSeen, pcSeen, allPend>>

DecideBound ==
    /\ ph = "DECIDE" /\ turn = NH + 1
    /\ gr' = gr + 1
    /\ ph' = IF gr + 1 < MaxRound THEN "ENTER" ELSE "END"
    /\ turn' = 1
    /\ rcvd' = [n \in Honest |-> NoProposal]
    /\ pvSeen' = {} /\ pcSeen' = {}
    /\ UNCHANGED <<vars, allPend>>

Finished == ph = "END" /\ UNCHANGED sAll

\* ---- specification ----
FullByzP == [s : Byzantine, r : Played, v : Values]

Init_S ==
    /\ curRound      = [n \in Honest |-> 0]
    /\ step          = [n \in Honest |-> "PROPOSE"]
    /\ lockedVal     = [n \in Honest |-> Nil]
    /\ lockedRound   = [n \in Honest |-> -1]
    /\ rMaxSigned    = [n \in Honest |-> -1]
    /\ prevotes      = {}
    /\ precommits    = {}
    /\ pvProofHist   = [n \in Honest |-> [r \in Rounds |-> -1]]
    /\ decided       = [n \in Honest |-> Nil]
    /\ byzPrevotes   = FullByzP
    /\ byzPrecommits = FullByzP
    /\ gr = 0 /\ ph = "ENTER" /\ turn = 1
    /\ rcvd = [n \in Honest |-> NoProposal]
    /\ pvSeen = {} /\ pcSeen = {} /\ allPend = {}

Next_S ==
    \/ \E n \in Honest : EnterS(n)
    \/ ProposeS
    \/ PrevoteStep \/ PrevoteBound
    \/ PrecommitStep \/ PrecommitBound
    \/ DecideStep \/ DecideBound
    \/ Finished

Spec_S == Init_S /\ [][Next_S]_sAll

\* The stated fairness: weak fairness of every honest entry and of every synchronizer step.
\* No adversary choice carries fairness (each is an existential inside a step).
Fair_S ==
    /\ \A n \in Honest : WF_sAll(EnterS(n))
    /\ WF_sAll(ProposeS)
    /\ WF_sAll(PrevoteStep)   /\ WF_sAll(PrevoteBound)
    /\ WF_sAll(PrecommitStep) /\ WF_sAll(PrecommitBound)
    /\ WF_sAll(DecideStep)    /\ WF_sAll(DecideBound)

FairSpec_S == Spec_S /\ Fair_S

\* ---- properties ----
Pending   == \E n \in Honest : decided[n] = Nil
Committed == \A n \in Honest : decided[n] # Nil
GoodRound(r) == r >= GSR /\ Proposer(r) \in Honest
GoodRoundInWindow == \E r \in Played : GoodRound(r)
HonestQC(r) == \E v \in Values : Quorum(HonPc(r, v))

\* T-GR, bounded: once a good round is over, every honest validator has decided.
Inv_GoodRoundCommits == \A r \in Played : (r < gr /\ GoodRound(r)) => Committed
\* ... and, if nobody had decided when its proposal was made, by honest precommits alone.
Inv_GoodRoundHonestQC == \A r \in allPend : (r < gr /\ GoodRound(r)) => HonestQC(r)
\* The no-refusal step: in a good round every undecided honest validator holds the
\* proposal and its lock accepts it (checked while the prevotes are being cast).
Inv_GoodProposalAcceptable ==
    (ph = "PREVOTE" /\ GoodRound(gr)) =>
        \A n \in Honest : decided[n] = Nil => (rcvd[n] # NoProposal /\ LockAllows(n, rcvd[n], gr))

\* Progress under Fair_S, for a window that contains a good round.
Progress == GoodRoundInWindow => <>Committed
Termination == <>(ph = "END")

\* D1 of the L1 spec: every step is a WovenP2_Core step or leaves its variables unchanged.
Act_CoreStep == [][Next]_vars

\* Reachability probe (non-vacuity): a late lock, i.e. an honest value precommit and an
\* honest Nil precommit in the same round. Expected VIOLATED where the scenario exists.
Probe_NoLateLock ==
    ~\E x, y \in precommits : x.r = y.r /\ x.v \in Values /\ y.v = Nil
================================================================================

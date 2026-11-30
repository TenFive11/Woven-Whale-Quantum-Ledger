------------------------------ MODULE WovenP2_L1C1D ------------------------------
(* L1-C1 research (owner ruling (6), 2026-11-30): research only, runtime HOLD.   *)
(* D: the detailed model. It replaces S's three abstractions by mechanisms,     *)
(* ONE AT A TIME, selected by LEVEL (each level keeps the ones below it):       *)
(*                                                                              *)
(*  LEVEL 1  durable round closure. A validator sends a round-entry STATUS      *)
(*           carrying its lock certificate. With CLOSE, the status is recorded  *)
(*           atomically with the entry step, which closes every lower-round     *)
(*           signing slot (Core signs only in curRound) and records the floor   *)
(*           closed[n] = gr - 1 (durable: no step lowers it). Without CLOSE     *)
(*           (control) the status for round gr + 1 may be sent while the        *)
(*           validator can still precommit (lock) in gr: the lock-after-status  *)
(*           race. Dissemination and collection stay abstract: the proposer     *)
(*           gets every status of the round.                                    *)
(*  LEVEL 2  + lock-QC re-gossip. Dissemination becomes lossy before GST: a      *)
(*           lock certificate sent once with its precommit (P5 change 11) in a  *)
(*           pre-GST round may be lost (`lost`, chosen at GST). With REGOSSIP,  *)
(*           the status at every round entry re-sends the retained lock QC, and *)
(*           a post-GST status is delivered (Assumed). Without REGOSSIP         *)
(*           (control) the status carries no QC (a lock claim is not authority) *)
(*           and a lost pre-GST certificate is never re-sent. Collection is     *)
(*           still a wait for every deliverable status of the round.            *)
(*  LEVEL 3  + the collection interval. In a post-GST round with an honest      *)
(*           proposer a clock `clk` runs from the round's opening. Honest       *)
(*           validators enter at clk <= SKEW (entry skew), each status reaches  *)
(*           the proposer at a tick in [entry, entry + DELAY] (dissemination     *)
(*           bound), and the proposer proposes exactly at its own entry + W,    *)
(*           W = G with COLLECT, W = 0 without (control), from the statuses    *)
(*           delivered so far. Deliveries at the proposal tick may come after   *)
(*           it, so collection is guaranteed iff G > SKEW + DELAY.              *)
(*                                                                              *)
(* Nothing here changes a lock rule, a threshold or an authorization: every     *)
(* honest signing step is S's, i.e. a WovenP2_Core action (Act_CoreStep). The   *)
(* two mutants below are NEGATIVE CONTROLS only: UNSAFE_UNLOCK (Core's own      *)
(* switch, read by S's lock rules) and TIMEOUT_UNLOCK (a validator that times   *)
(* out in a round drops its lock: not a Core step).                             *)
(*                                                                              *)
(* Refinement: SA is S instantiated with ph mapped; Ref_S == SA!Spec_S is      *)
(* checked by TLC as a PROPERTY. D's own variables are hidden by the mapping.   *)
EXTENDS WovenP2_L1C1S

CONSTANTS LEVEL, CLOSE, REGOSSIP, COLLECT, SKEW, DELAY, G, TIMEOUT_UNLOCK

ASSUME D_Assumptions ==
    /\ LEVEL \in 1..3
    /\ CLOSE \in BOOLEAN /\ REGOSSIP \in BOOLEAN /\ COLLECT \in BOOLEAN
    /\ SKEW \in Nat /\ DELAY \in Nat /\ G \in Nat
    /\ TIMEOUT_UNLOCK \in BOOLEAN

VARIABLES
    stRound,   \* [Honest -> {-1} \cup Rounds]  round of the last status sent
    stCert,    \* [Honest -> SUBSET Cert]        lock certificate it carried (frozen when sent)
    closed,    \* [Honest -> {-1} \cup Rounds]  durable closed-round floor (CLOSE)
    lost,      \* SUBSET Cert                    pre-GST once-sent certificates the network lost
    propMade,  \* BOOLEAN                        the proposal of round gr has been made
    clk,       \* Nat                            ticks since round gr opened (LEVEL 3)
    entAt,     \* [Honest -> Int]                entry tick in round gr, -1 = not entered
    inbox      \* SUBSET Honest                  statuses delivered to Proposer(gr) (LEVEL 3)

dVars == <<stRound, stCert, closed, lost, propMade, clk, entAt, inbox>>
dAll  == <<vars, sVars, dVars>>

W == IF COLLECT THEN G ELSE 0
TimedNow ==
    /\ LEVEL = 3 /\ gr >= GSR
    /\ Proposer(gr) \in Honest /\ decided[Proposer(gr)] = Nil
\* Does certificate c reach the proposer with its holder's status?
Avail(c) == LEVEL = 1 \/ REGOSSIP \/ c.r >= GSR \/ c \notin lost
Sent    == {n \in Honest : stRound[n] = gr}
AllSent == UNION {stCert[n] : n \in Sent}
Collected ==
    LET From == IF LEVEL = 3 /\ gr >= GSR THEN inbox ELSE Sent
    IN  UNION {{c \in stCert[n] : Avail(c)} : n \in From}
StLockRound(n) == IF stCert[n] = {} THEN -1 ELSE (CHOOSE c \in stCert[n] : TRUE).r
PreGSTCerts == {[r |-> m.r, v |-> m.v] : m \in {x \in precommits : x.v \in Values /\ x.r < GSR}}

\* ---- phase ENTER ----
EnterD(n) ==
    /\ ph = "ENTER" /\ n \in Honest /\ decided[n] = Nil /\ curRound[n] < gr
    /\ (TimedNow /\ ~propMade) => clk <= SKEW
    /\ \/ /\ CatchUp(n)
          /\ UNCHANGED dVars
       \/ /\ gr < GSR \/ ~SomeDecided
          /\ HonestAdvanceRound(n, gr)
          /\ entAt' = [entAt EXCEPT ![n] = clk]
          /\ IF stRound[n] = gr                      \* already sent early (no closure)
             THEN UNCHANGED <<stRound, stCert>>
             ELSE /\ stRound' = [stRound EXCEPT ![n] = gr]
                  /\ stCert'  = [stCert EXCEPT ![n] = OwnCert(n)]
          /\ closed' = IF CLOSE THEN [closed EXCEPT ![n] = gr - 1] ELSE closed
          /\ UNCHANGED <<lost, propMade, clk, inbox>>
    /\ UNCHANGED sVars

\* Control only (~CLOSE): the status for the next round, sent before this round is closed.
EarlyStatus(n) ==
    /\ ~CLOSE /\ ph = "PRECOMMIT" /\ n \in Honest /\ decided[n] = Nil
    /\ step[n] = "PREVOTE" /\ OwnPrecommit(n, gr) = ABSENT
    /\ gr + 1 < MaxRound /\ stRound[n] < gr + 1
    /\ stRound' = [stRound EXCEPT ![n] = gr + 1]
    /\ stCert'  = [stCert EXCEPT ![n] = OwnCert(n)]
    /\ UNCHANGED <<vars, sVars, closed, lost, propMade, clk, entAt, inbox>>

DeliverStatus(n) ==
    /\ ph = "ENTER" /\ TimedNow /\ ~propMade
    /\ n \in Honest /\ n # Proposer(gr)
    /\ entAt[n] >= 0 /\ n \notin inbox /\ clk <= entAt[n] + DELAY
    /\ inbox' = inbox \cup {n}
    /\ UNCHANGED <<vars, sVars, stRound, stCert, closed, lost, propMade, clk, entAt>>

Tick ==
    /\ ph = "ENTER" /\ TimedNow /\ ~propMade
    /\ \A n \in Honest : (decided[n] = Nil /\ curRound[n] < gr) => clk < SKEW
    /\ \A n \in Honest \ {Proposer(gr)} : (entAt[n] >= 0 /\ n \notin inbox) => clk < entAt[n] + DELAY
    /\ entAt[Proposer(gr)] >= 0 => clk < entAt[Proposer(gr)] + W
    /\ clk' = clk + 1
    /\ UNCHANGED <<vars, sVars, stRound, stCert, closed, lost, propMade, entAt, inbox>>

ProposeD ==
    /\ ph = "ENTER" /\ ~propMade
    /\ LET q == Proposer(gr) IN
       IF q \in Honest /\ decided[q] = Nil
       THEN /\ IF TimedNow THEN entAt[q] >= 0 /\ clk = entAt[q] + W ELSE AllEntered
            /\ \E K \in (IF gr >= GSR THEN {Collected} ELSE SUBSET AllSent), R \in SUBSET Honest :
                 /\ q \in R /\ (gr >= GSR => R = Honest)
                 /\ rcvd' = [n \in Honest |-> IF n \in R THEN ChooseFrom(q, gr, K) ELSE NoProposal]
       ELSE /\ AllEntered
            /\ IF q \in Honest
               THEN rcvd' = [n \in Honest |-> NoProposal]
               ELSE \E a \in [Honest -> ValidByzProp(gr) \cup {NoProposal}] : rcvd' = a
    /\ NoteProposal
    /\ propMade' = TRUE
    /\ UNCHANGED <<vars, gr, ph, turn, pvSeen, pcSeen, stRound, stCert, closed, lost, clk, entAt, inbox>>

EnterBoundD ==
    /\ ph = "ENTER" /\ propMade /\ AllEntered
    /\ ph' = "PREVOTE"
    /\ UNCHANGED <<vars, gr, turn, rcvd, pvSeen, pcSeen, allPend, dVars>>

\* ---- vote phases: S's steps ----
VoteStepD ==
    /\ \/ PrevoteStep \/ PrevoteBound \/ PrecommitStep \/ PrecommitBound
    /\ UNCHANGED dVars

\* Control only (TIMEOUT_UNLOCK): an undecided validator whose round ended without a
\* local commit drops its lock. Not a WovenP2_Core step.
DecideStepD ==
    IF ~TIMEOUT_UNLOCK THEN DecideStep /\ UNCHANGED dVars
    ELSE /\ ph = "DECIDE" /\ turn <= NH
         /\ LET n == ORDER[turn] IN
              IF decided[n] = Nil /\ \E v \in Values : LocalPcQC(n, v)
              THEN \E v \in Values : LocalPcQC(n, v) /\ HonestDecide(n, gr, v)
              ELSE IF decided[n] = Nil /\ lockedVal[n] \in Values
                   THEN /\ lockedVal'   = [lockedVal EXCEPT ![n] = Nil]
                        /\ lockedRound' = [lockedRound EXCEPT ![n] = -1]
                        /\ UNCHANGED <<curRound, step, rMaxSigned, prevotes, precommits,
                                       pvProofHist, decided, byzPrevotes, byzPrecommits>>
                   ELSE UNCHANGED vars
         /\ turn' = turn + 1
         /\ UNCHANGED <<gr, ph, rcvd, pvSeen, pcSeen, allPend>>
         /\ UNCHANGED dVars

DecideBoundD ==
    /\ DecideBound
    /\ IF gr + 1 = GSR THEN \E L \in SUBSET PreGSTCerts : lost' = L ELSE UNCHANGED lost
    /\ propMade' = FALSE /\ clk' = 0 /\ inbox' = {}
    /\ entAt' = [n \in Honest |-> -1]
    /\ UNCHANGED <<stRound, stCert, closed>>

FinishedD == ph = "END" /\ UNCHANGED dAll

\* ---- specification ----
Init_D ==
    /\ Init_S
    /\ stRound = [n \in Honest |-> -1] /\ stCert = [n \in Honest |-> {}]
    /\ closed = [n \in Honest |-> -1] /\ lost = {}
    /\ propMade = FALSE /\ clk = 0 /\ inbox = {}
    /\ entAt = [n \in Honest |-> 0]

Next_D ==
    \/ \E n \in Honest : EnterD(n) \/ EarlyStatus(n) \/ DeliverStatus(n)
    \/ Tick \/ ProposeD \/ EnterBoundD
    \/ VoteStepD \/ DecideStepD \/ DecideBoundD
    \/ FinishedD

Spec_D == Init_D /\ [][Next_D]_dAll

\* The stated fairness: WF of every honest entry, every status delivery, the clock, the
\* proposal and every synchronizer step. EarlyStatus (the race) has none.
Fair_D ==
    /\ \A n \in Honest : WF_dAll(EnterD(n)) /\ WF_dAll(DeliverStatus(n))
    /\ WF_dAll(Tick) /\ WF_dAll(ProposeD) /\ WF_dAll(EnterBoundD)
    /\ WF_dAll(PrevoteStep /\ UNCHANGED dVars)   /\ WF_dAll(PrevoteBound /\ UNCHANGED dVars)
    /\ WF_dAll(PrecommitStep /\ UNCHANGED dVars) /\ WF_dAll(PrecommitBound /\ UNCHANGED dVars)
    /\ WF_dAll(DecideStepD) /\ WF_dAll(DecideBoundD)

FairSpec_D == Spec_D /\ Fair_D

\* ---- refinement mapping D -> S ----
\* D keeps ph = "ENTER" until every laggard has entered; S's proposal step moves to PREVOTE.
MappedPh == IF ph = "ENTER" /\ propMade THEN "PREVOTE" ELSE ph
SA == INSTANCE WovenP2_L1C1S WITH ph <- MappedPh
Ref_S == SA!Spec_S

\* ---- D's own invariants ----
\* Closure: no honest value precommit in a round below a status it already sent, above the
\* lock that status carried (the lock-after-status race).
Inv_NoLockAfterStatus ==
    \A n \in Honest : stRound[n] >= 0 =>
        ~\E m \in precommits : /\ m.s = n /\ m.v \in Values
                               /\ m.r < stRound[n] /\ m.r > StLockRound(n)
\* The durable floor: an undecided validator is above its closed floor.
Inv_ClosedFloor == CLOSE => \A n \in Honest : decided[n] = Nil => closed[n] < curRound[n]
================================================================================

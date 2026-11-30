------------------------------ MODULE WovenP2_Live ------------------------------
(* Liveness extension of WovenP2_Core (L1, open item O2).                       *)
(* Written from the skeleton in docs/research/liveness/l1-spec.md section 2.4.  *)
(* WovenP2_Core.tla is not edited. Results and the reading of the runs:         *)
(* docs/research/probes/l1-liveness/README.md.                                  *)
(*                                                                              *)
(* Changes from the skeleton, all in the model, none in a protocol rule:       *)
(*  M1. Stuck(m, r): an honest validator in PREVOTE that holds a QC for its     *)
(*      proposal but whose lock refuses the precommit (P5 4029-4051: the QC     *)
(*      branch is taken, the signer refuses, no timeout branch). It can never   *)
(*      precommit in r. The S4 wait and the CertsFlushed wait excuse it, as     *)
(*      P5's timers would; without that both guards deadlock on it (a false    *)
(*      liveness failure for every rule set).                                   *)
(*  M2. S2 also excuses an honest proposer that is Stuck below r (P5's propose  *)
(*      timer fires; the skeleton's guard would deadlock the round).            *)
(*  M3. Byzantine sends and proposals are restricted to played rounds          *)
(*      (r < MaxRound). A vote in the sentinel round cannot complete a weak    *)
(*      certificate or a QC alone, and no honest validator plays it.           *)
(*  M4. EAGER: an optional subset of behaviours in which an honest vote is      *)
(*      delivered to every honest validator in the step that sends it. Lock    *)
(*      certificates, proposals and Byzantine messages keep their own,         *)
(*      adversarial delivery. A violation under EAGER is a real behaviour; a    *)
(*      pass under EAGER is not evidence. The configs say which they use.      *)
(*  M5. The ASSUME on NoProposal is dropped (TLC cannot test a model value     *)
(*      for membership in a set of records); NoProposal is a model value.      *)
(*                                                                              *)
(* REDUCE = TRUE applies reductions argued to keep every behaviour's projection *)
(* on `decided` (so Live's verdict) in both directions. Argued, not checked:    *)
(*  R1. All Byzantine votes of the played rounds are sent first (Core's single  *)
(*      ByzantinePrevote/Precommit steps, so CoreSpec still applies), with WF.  *)
(*      A send only makes global QC predicates true; every such predicate       *)
(*      occurs positively in honest guards, and wherever it selects a branch    *)
(*      (LockAllows, the unlock proof) it is already true for every proposal    *)
(*      that exists. Delivery of those votes stays adversarial and unfair.      *)
(*      Inv_CommitByCutoff reads the global precommit QC, so it is NOT sound   *)
(*      under R1 for a pass; Live is.                                           *)
(*  R2. A prevote, or a Nil precommit, is delivered to n only for a round       *)
(*      >= curRound[n]; older ones are read by no guard of n.                   *)
(*  R3. Lock certificates, and proofs carried by proposals of rounds below      *)
(*      curRound[n], are delivered to n only while n is still to propose in a  *)
(*      played round; nothing else reads dlvCert[n] or proofs[n].               *)
(*  R4. A Byzantine vote is delivered to n only at a moment when it changes one *)
(*      of the predicates that read n's view: LocalPvQC(n, curRound[n], v),     *)
(*      WeakCert(n, t) for t > curRound[n], LocalPcQC(n, r, v). Any delivery can *)
(*      be postponed to the first state at which it would change one of them   *)
(*      (or dropped if there is none, as Byzantine delivery is unfair) without  *)
(*      changing any guard in between, so every enabledness is unchanged except *)
(*      at finitely many transient states. Needs |Byzantine| <= 1: with one     *)
(*      Byzantine signer no predicate needs two Byzantine deliveries jointly.  *)
(*  R5. A proposal is delivered to n only for n's current round (firstProp of   *)
(*      another round is read by no guard), apart from the proofs of R3.       *)
(*                                                                              *)
(* QUIET_PREFIX = TRUE is a search restriction for violations only: round 0     *)
(* has no proposal (every honest validator times out and precommits Nil), and  *)
(* GST comes once all are in PRECOMMIT of round 0. It restricts a finite        *)
(* prefix only, after which every action is the unrestricted one, so a fair     *)
(* behaviour of the restricted model is a fair behaviour of Spec_TLC: a         *)
(* violation found under it is real. A pass under it is not evidence.          *)
(*                                                                              *)
(* ADV_LIMIT = TRUE restricts the adversary only (its actions carry no         *)
(* fairness): at most one Byzantine proposal per round, Byzantine precommits   *)
(* are never delivered, and a Byzantine prevote is delivered to n only for n's  *)
(* current round, while n is in PREVOTE, and for the value n received as its   *)
(* proposal. Violations only, like QUIET_PREFIX.                                *)
(*                                                                              *)
(* LOCKSTEP = TRUE is a search restriction on honest scheduling: a validator   *)
(* leaves round r (AdvanceAfterNil/Value) only once every honest validator has *)
(* precommitted in r, left r, or is Stuck in r, and SkipRound is not used.      *)
(* Unlike the two above it can block honest actions forever, so a trace found  *)
(* under it is accepted only after its last state passes Inv_NoFairStop's      *)
(* check (Pending /\ AllFairDisabled) with LOCKSTEP and the other search flags *)
(* off (see the README): then it is a fair behaviour of Spec_TLC.              *)
EXTENDS WovenP2_Core, Sequences, TLC

CONSTANTS ROTATION, HEIGHT, SCHEDULED, GSR_MAX, K_CUTOFF,
          LATE_LOCK_WAIT, CERT_RESEND, EAGER, REDUCE, QUIET_PREFIX, ADV_LIMIT, LOCKSTEP,
          NoProposal

N        == Len(ROTATION)
MaxRound == GSR_MAX + K_CUTOFF            \* sentinel: may be entered, never played
Max(S)   == CHOOSE x \in S : \A y \in S : y <= x
Played   == {r \in Rounds : r < MaxRound}

ASSUME LiveAssumptions ==
    /\ ~DUMP_BYZ /\ ~CRASH_ENABLED /\ UNLOCK_ENABLED /\ ~UNSAFE_UNLOCK     \* D3, S6
    /\ Rounds = 0..MaxRound
    /\ N = Cardinality(Validators) /\ {ROTATION[i] : i \in 1..N} = Validators
    /\ \A i \in 1..N : (ROTATION[i] \in Warp) <=> (i <= Cardinality(Warp)) \* warp ++ weft
    /\ Cardinality(Byzantine \cap Warp) <= fw                              \* conjunctive bound
    /\ Cardinality(Byzantine \cap Weft) <= fe
    /\ SCHEDULED \in Values /\ Cardinality(Values) >= 2
    /\ HEIGHT \in 0..(N - 1) /\ GSR_MAX >= 1 /\ K_CUTOFF >= 1
    /\ LATE_LOCK_WAIT \in BOOLEAN /\ CERT_RESEND \in BOOLEAN /\ EAGER \in BOOLEAN
    /\ REDUCE \in BOOLEAN /\ QUIET_PREFIX \in BOOLEAN /\ ADV_LIMIT \in BOOLEAN /\ LOCKSTEP \in BOOLEAN
    /\ REDUCE => Cardinality(Byzantine) <= 1                               \* R4

Proposer(r) == ROTATION[((HEIGHT + r) % N) + 1]          \* P5 scheduled_proposer
Prop        == [v : Values, vr : {-1} \cup Rounds]

VARIABLES
    proposals,   \* [Rounds -> Prop \cup {NoProposal}]   honest proposal of each round
    byzProps,    \* SUBSET [r : Rounds, v : Values, vr : {-1} \cup Rounds]
    firstProp,   \* [Honest -> [Rounds -> Prop \cup {NoProposal}]]  first one received
    proofs,      \* [Honest -> SUBSET [r : Rounds, v : Values]]  certificates learned from proofs
    dlvPv,       \* [Honest -> SUBSET vote records]  others' prevotes delivered
    dlvPc,       \* [Honest -> SUBSET vote records]  others' precommits delivered
    certs,       \* SUBSET [s : Honest, r : Rounds, v : Values, pre : BOOLEAN]  lock certificates sent
    dlvCert,     \* [Honest -> SUBSET certs]
    gst,         \* BOOLEAN; Stable == gst
    gsr          \* first round no honest validator had entered at GST (-1 before)

liveVars == <<proposals, byzProps, firstProp, proofs, dlvPv, dlvPc, certs, dlvCert, gst, gsr>>
allVars  == <<vars, liveVars>>

Stable      == gst
PostGSR(r)  == gst /\ r >= gsr
CanEnter(r) == gst \/ r < GSR_MAX                         \* GST comes before round GSR_MAX
Playing(n)  == curRound[n] < MaxRound

\* ---- reductions (REDUCE; see the header) ----
FullByz2   == [s : Byzantine, r : Played, v : Values]
ByzReady   == ~REDUCE \/ (byzPrevotes = FullByz2 /\ byzPrecommits = FullByz2)     \* R1
FutureProposer(n) ==                                      \* R3
    \E r \in Played : r >= curRound[n] /\ Proposer(r) = n /\ proposals[r] = NoProposal
PvRelevant(n, m) == ~REDUCE \/ m.r >= curRound[n]                                \* R2
PcRelevant(n, m) == ~REDUCE \/ m.v \in Values \/ m.r >= curRound[n]              \* R2
PropRelevant(n, r, vr) == ~REDUCE \/ r = curRound[n] \/ (vr >= 0 /\ FutureProposer(n))  \* R3, R5

\* ---- local views (D2) ----
SeenPv(n) == {m \in prevotes : m.s = n} \cup dlvPv[n]
SeenPc(n) == {m \in precommits : m.s = n} \cup dlvPc[n]
LocalPvQC(n, r, v) == v \in Values /\ Quorum({m.s : m \in {x \in SeenPv(n) : x.r = r /\ x.v = v}})
LocalPcQC(n, r, v) == v \in Values /\ Quorum({m.s : m \in {x \in SeenPc(n) : x.r = r /\ x.v = v}})
WeakCert(n, r) ==                                         \* change 1, maths section 2.5
    LET S == {m.s : m \in {x \in SeenPv(n) \cup SeenPc(n) : x.r = r}}
    IN  Cardinality(S \cap Warp) > fw \/ Cardinality(S \cap Weft) > fe
KnownCerts(n) ==                                          \* change 11: own lock, relayed, proofs
    {[r |-> c.r, v |-> c.v] : c \in {x \in certs : x.s = n} \cup dlvCert[n]} \cup proofs[n]

\* R4: does delivering Byzantine vote m (kind "pv" or "pc") to n change a predicate now?
ByzUseful(n, m, kind) ==
    LET Pv  == SeenPv(n) \cup (IF kind = "pv" THEN {m} ELSE {})
        Pc  == SeenPc(n) \cup (IF kind = "pc" THEN {m} ELSE {})
        Sig(S, r, v) == {x.s : x \in {y \in S : y.r = r /\ y.v = v}}
        Wk(A, B, r)  == LET T == {x.s : x \in {y \in A \cup B : y.r = r}}
                        IN  Cardinality(T \cap Warp) > fw \/ Cardinality(T \cap Weft) > fe
    IN  ~REDUCE
        \/ (kind = "pv" /\ m.r = curRound[n] /\ ~LocalPvQC(n, m.r, m.v) /\ Quorum(Sig(Pv, m.r, m.v)))
        \/ (kind = "pc" /\ ~LocalPcQC(n, m.r, m.v) /\ Quorum(Sig(Pc, m.r, m.v)))
        \/ (m.r > curRound[n] /\ ~WeakCert(n, m.r) /\ Wk(Pv, Pc, m.r))

ChooseProposal(n, r) ==                                   \* P5 choose_proposal (changes 10, 11)
    LET older  == {c \in KnownCerts(n) : c.r < r}
        newest == CHOOSE c \in older : \A d \in older : d.r <= c.r
    IN  IF older # {} THEN [v |-> newest.v, vr |-> newest.r]
        ELSE IF lockedVal[n] \in Values THEN [v |-> lockedVal[n], vr |-> -1]
        ELSE [v |-> SCHEDULED, vr |-> -1]

LockAllows(n, p, r) ==                                    \* P5 _lock_refusal, negated
    \/ lockedVal[n] = Nil
    \/ lockedVal[n] = p.v
    \/ p.vr >= 0 /\ lockedRound[n] <= p.vr /\ p.vr < r /\ HasPrevoteQC(p.vr, p.v)
CoreVr(n, p) == IF lockedVal[n] \in Values /\ lockedVal[n] # p.v THEN p.vr ELSE -1

\* Core's HonestPrecommitAndLock guard on the lock (lines 158-163), for v in round r.
CorePrecommitOK(n, r, v) ==
    LET u == lockedVal[n]  rl == lockedRound[n]  pv == OwnPrevote(n, r) IN
    /\ r > rl
    /\ \/ (((u = Nil /\ rl = -1) \/ (u = v /\ rl >= 0)) /\ pv \in {Nil, v})
       \/ (pv = v /\ PriorRoundUnlockProofValid(n, r, v, pvProofHist[n][r]))

\* M1: holds a QC for its proposal in r, its lock refuses the precommit. Stable until n leaves r.
Stuck(n, r) ==
    LET p == firstProp[n][r] IN
    /\ curRound[n] = r /\ step[n] = "PREVOTE" /\ OwnPrecommit(n, r) = ABSENT
    /\ p # NoProposal /\ LocalPvQC(n, r, p.v) /\ ~CorePrecommitOK(n, r, p.v)

\* ---- Stable guards (section 2.3) ----
AllHonestPrevotesIn(n, r) ==                              \* S3
    \A m \in Honest \ {n} :
        \/ \E x \in dlvPv[n] : x.s = m /\ x.r = r
        \/ curRound[m] > r /\ ~\E x \in prevotes : x.s = m /\ x.r = r
AllHonestPrecommitsIn(n, r) ==                            \* S4 (M1: a stuck validator is excused)
    \A m \in Honest \ {n} :
        \/ \E x \in dlvPc[n] : x.s = m /\ x.r = r
        \/ curRound[m] > r /\ ~\E x \in precommits : x.s = m /\ x.r = r
        \/ Stuck(m, r)
CertsFlushed(n, r) ==                                     \* LATE_LOCK_WAIT (T2)
    /\ \A m \in Honest : \/ curRound[m] >= r
                         \/ curRound[m] = r - 1 /\ step[m] = "PRECOMMIT"
                         \/ Stuck(m, r - 1)              \* M1
    /\ \A c \in certs : (c.r < r /\ (~c.pre \/ CERT_RESEND)) => (c.s = n \/ c \in dlvCert[n])
    \* A timed wait cannot wait for a certificate that may never come: one sent once before
    \* GST and lost is not waited for (otherwise this guard would deadlock the round).

Learn(n, r, p) ==                                         \* receipt of a valid proposal
    /\ firstProp' = [firstProp EXCEPT ![n][r] = IF @ = NoProposal THEN p ELSE @]
    /\ proofs' = [proofs EXCEPT ![n] = IF p.vr >= 0 THEN @ \cup {[r |-> p.vr, v |-> p.v]} ELSE @]

\* M4: eager delivery of the honest vote just cast (identity when EAGER = FALSE)
EagerPv(n) == dlvPv' = IF EAGER
                       THEN [k \in Honest |-> IF k = n THEN dlvPv[k] ELSE dlvPv[k] \cup (prevotes' \ prevotes)]
                       ELSE dlvPv
EagerPc(n) == dlvPc' = IF EAGER
                       THEN [k \in Honest |-> IF k = n THEN dlvPc[k] ELSE dlvPc[k] \cup (precommits' \ precommits)]
                       ELSE dlvPc

\* ---- honest actions ----
Propose(n) ==
    LET r == curRound[n] IN
    /\ Playing(n) /\ n = Proposer(r) /\ step[n] = "PROPOSE" /\ proposals[r] = NoProposal
    /\ ~(QUIET_PREFIX /\ r = 0)
    /\ (LATE_LOCK_WAIT /\ PostGSR(r)) => CertsFlushed(n, r)
    /\ proposals' = [proposals EXCEPT ![r] = ChooseProposal(n, r)]
    /\ firstProp' = [firstProp EXCEPT ![n][r] = ChooseProposal(n, r)]
    /\ UNCHANGED <<vars, byzProps, proofs, dlvPv, dlvPc, certs, dlvCert, gst, gsr>>

ProcessProposal(n) ==                                     \* prevote on receipt; change 9
    LET r == curRound[n]  p == firstProp[n][r] IN
    /\ Playing(n) /\ step[n] = "PROPOSE" /\ p # NoProposal
    /\ IF LockAllows(n, p, r) THEN HonestPrevoteValue(n, p.v, CoreVr(n, p))
                              ELSE HonestPrevoteNil(n)
    /\ EagerPv(n)
    /\ UNCHANGED <<proposals, byzProps, firstProp, proofs, dlvPc, certs, dlvCert, gst, gsr>>

TimeoutPropose(n) ==
    LET r == curRound[n]  q == Proposer(r) IN
    /\ Playing(n) /\ step[n] = "PROPOSE" /\ firstProp[n][r] = NoProposal
    /\ PostGSR(r) => IF q \in Byzantine THEN TRUE                   \* S2, M2 (IF: TLC enumerates
                     ELSE curRound[q] < r /\ Stuck(q, curRound[q]) \* both arms of a disjunction)
    /\ HonestPrevoteNil(n)
    /\ EagerPv(n)
    /\ UNCHANGED <<proposals, byzProps, firstProp, proofs, dlvPc, certs, dlvCert, gst, gsr>>

PrecommitOnQC(n) ==                                       \* change 11: certificate rides once
    LET r == curRound[n]  p == firstProp[n][r] IN
    /\ Playing(n) /\ step[n] = "PREVOTE" /\ p # NoProposal /\ LocalPvQC(n, r, p.v)
    /\ HonestPrecommitAndLock(n, p.v)
    /\ certs' = certs \cup {[s |-> n, r |-> r, v |-> p.v, pre |-> ~gst]}
    /\ EagerPc(n)
    /\ UNCHANGED <<proposals, byzProps, firstProp, proofs, dlvPv, dlvCert, gst, gsr>>

TimeoutPrevote(n) ==
    LET r == curRound[n]  p == firstProp[n][r] IN
    /\ Playing(n) /\ step[n] = "PREVOTE"
    /\ ~(p # NoProposal /\ LocalPvQC(n, r, p.v))          \* P5 tries the QC branch first
    /\ PostGSR(r) => AllHonestPrevotesIn(n, r)            \* S3
    /\ HonestPrecommitNil(n)
    /\ EagerPc(n)
    /\ UNCHANGED <<proposals, byzProps, firstProp, proofs, dlvPv, certs, dlvCert, gst, gsr>>

RoundDone(r) == \A m \in Honest : OwnPrecommit(m, r) # ABSENT \/ curRound[m] > r \/ Stuck(m, r)

AdvanceAfterNil(n) ==                                     \* P5 4055-4067: no precommit wait
    LET r == curRound[n] IN
    /\ LOCKSTEP => RoundDone(r)
    /\ Playing(n) /\ step[n] = "PRECOMMIT" /\ OwnPrecommit(n, r) = Nil /\ CanEnter(r + 1)
    /\ HonestAdvanceRound(n, r + 1) /\ UNCHANGED liveVars

AdvanceAfterValue(n) ==                                   \* P5 4069-4073: the 2T(r) wait
    LET r == curRound[n] IN
    /\ LOCKSTEP => RoundDone(r)
    /\ Playing(n) /\ step[n] = "PRECOMMIT" /\ OwnPrecommit(n, r) \in Values /\ CanEnter(r + 1)
    /\ PostGSR(r) => AllHonestPrecommitsIn(n, r)          \* S4
    /\ HonestAdvanceRound(n, r + 1) /\ UNCHANGED liveVars

SkipRound(n) ==                                           \* change 1, any step
    LET T == {t \in Rounds : t > curRound[n] /\ WeakCert(n, t)} IN
    /\ ~LOCKSTEP
    /\ Playing(n) /\ T # {} /\ CanEnter(Max(T))
    /\ HonestAdvanceRound(n, Max(T)) /\ UNCHANGED liveVars

Decide(n) ==
    /\ \E r \in Rounds, v \in Values : LocalPcQC(n, r, v) /\ HonestDecide(n, r, v)
    /\ UNCHANGED liveVars

CatchUp(n) ==                                             \* change 5: commit certificates re-sent
    /\ \E m \in Honest, r \in Rounds : decided[m] # Nil /\ HonestDecide(n, r, decided[m])
    /\ UNCHANGED liveVars

\* ---- delivery ----
DeliverVote(n) ==                                         \* honest votes: re-broadcast (S1)
    \/ \E m \in prevotes : m.s # n /\ m \notin dlvPv[n] /\ PvRelevant(n, m)
         /\ dlvPv' = [dlvPv EXCEPT ![n] = @ \cup {m}]
         /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPc, certs, dlvCert, gst, gsr>>
    \/ \E m \in precommits : m.s # n /\ m \notin dlvPc[n] /\ PcRelevant(n, m)
         /\ dlvPc' = [dlvPc EXCEPT ![n] = @ \cup {m}]
         /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPv, certs, dlvCert, gst, gsr>>

DeliverProposal(n) ==
    \E r \in Rounds : proposals[r] # NoProposal /\ firstProp[n][r] = NoProposal
        /\ PropRelevant(n, r, proposals[r].vr)
        /\ Learn(n, r, proposals[r])
        /\ UNCHANGED <<vars, proposals, byzProps, dlvPv, dlvPc, certs, dlvCert, gst, gsr>>

DeliverCert(n, fairOnly) ==                               \* send-once unless CERT_RESEND
    \E c \in certs : c.s # n /\ c \notin dlvCert[n] /\ (fairOnly => (~c.pre \/ CERT_RESEND))
        /\ (REDUCE => FutureProposer(n))
        /\ dlvCert' = [dlvCert EXCEPT ![n] = @ \cup {c}]
        /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPv, dlvPc, certs, gst, gsr>>

\* ---- adversary and environment: no fairness ----
ByzSend == \E b \in Byzantine, r \in Played, v \in Values :           \* M3
               (ByzantinePrevote(b, r, v) \/ ByzantinePrecommit(b, r, v)) /\ UNCHANGED liveVars

ByzPropose(r, v, vr) ==                                   \* P5 verify_proposal drops the rest
    /\ r \in Played /\ Proposer(r) \in Byzantine
    /\ vr = -1 \/ (vr \in Rounds /\ vr < r /\ HasPrevoteQC(vr, v))
    /\ [r |-> r, v |-> v, vr |-> vr] \notin byzProps
    /\ ADV_LIMIT => ~\E q \in byzProps : q.r = r
    /\ byzProps' = byzProps \cup {[r |-> r, v |-> v, vr |-> vr]}
    /\ UNCHANGED <<vars, proposals, firstProp, proofs, dlvPv, dlvPc, certs, dlvCert, gst, gsr>>

ByzDeliverProp(n) ==
    \E p \in byzProps :
        /\ firstProp[n][p.r] = NoProposal \/ (p.vr >= 0 /\ [r |-> p.vr, v |-> p.v] \notin proofs[n])
        /\ PropRelevant(n, p.r, p.vr)
        /\ Learn(n, p.r, [v |-> p.v, vr |-> p.vr])
        /\ UNCHANGED <<vars, proposals, byzProps, dlvPv, dlvPc, certs, dlvCert, gst, gsr>>

ByzDeliverVote(n) ==                                      \* to one recipient, at any time
    \/ \E m \in byzPrevotes \ dlvPv[n] : PvRelevant(n, m) /\ ByzUseful(n, m, "pv")
         /\ (ADV_LIMIT => (m.r = curRound[n] /\ step[n] = "PREVOTE" /\ firstProp[n][m.r] # NoProposal
                           /\ m.v = firstProp[n][m.r].v))
         /\ dlvPv' = [dlvPv EXCEPT ![n] = @ \cup {m}]
         /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPc, certs, dlvCert, gst, gsr>>
    \/ \E m \in byzPrecommits \ dlvPc[n] : ~ADV_LIMIT /\ ByzUseful(n, m, "pc")
         /\ dlvPc' = [dlvPc EXCEPT ![n] = @ \cup {m}]
         /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPv, certs, dlvCert, gst, gsr>>

EnterGST ==
    /\ ~gst /\ gst' = TRUE
    /\ QUIET_PREFIX => \A n \in Honest : step[n] = "PRECOMMIT"
    /\ gsr' = 1 + Max({curRound[n] : n \in Honest})
    /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPv, dlvPc, certs, dlvCert>>

\* ---- specification ----
Init_L ==
    /\ Init
    /\ proposals = [r \in Rounds |-> NoProposal] /\ byzProps = {}
    /\ firstProp = [n \in Honest |-> [r \in Rounds |-> NoProposal]]
    /\ proofs = [n \in Honest |-> {}]
    /\ dlvPv = [n \in Honest |-> {}] /\ dlvPc = [n \in Honest |-> {}]
    /\ certs = {} /\ dlvCert = [n \in Honest |-> {}]
    /\ gst = FALSE /\ gsr = -1

HonestStep(n) ==
    \/ Propose(n) \/ ProcessProposal(n) \/ TimeoutPropose(n) \/ PrecommitOnQC(n)
    \/ TimeoutPrevote(n) \/ AdvanceAfterNil(n) \/ AdvanceAfterValue(n) \/ SkipRound(n)
    \/ Decide(n) \/ CatchUp(n)

Next_L ==
    \/ ByzReady /\ \E n \in Honest : HonestStep(n) \/ DeliverVote(n) \/ DeliverProposal(n) \/ DeliverCert(n, FALSE)
    \/ ByzSend
    \/ ByzReady /\ \E r \in Rounds, v \in Values, vr \in {-1} \cup Rounds : ByzPropose(r, v, vr)
    \/ ByzReady /\ \E n \in Honest : ByzDeliverProp(n) \/ ByzDeliverVote(n)
    \/ ByzReady /\ EnterGST

ByzSendFirst == REDUCE /\ ~ByzReady /\ ByzSend            \* R1: the forced prefix

Fair_H ==                                                 \* section 2.5: per honest action
    /\ \A n \in Honest :                                     \* (ByzReady is TRUE unless REDUCE)
         /\ WF_allVars(ByzReady /\ Propose(n))         /\ WF_allVars(ByzReady /\ ProcessProposal(n))
         /\ WF_allVars(ByzReady /\ TimeoutPropose(n))  /\ WF_allVars(ByzReady /\ PrecommitOnQC(n))
         /\ WF_allVars(ByzReady /\ TimeoutPrevote(n))  /\ WF_allVars(ByzReady /\ AdvanceAfterNil(n))
         /\ WF_allVars(ByzReady /\ AdvanceAfterValue(n)) /\ WF_allVars(ByzReady /\ SkipRound(n))
         /\ WF_allVars(ByzReady /\ Decide(n))          /\ WF_allVars(ByzReady /\ CatchUp(n))
         /\ WF_allVars(ByzReady /\ DeliverVote(n))     /\ WF_allVars(ByzReady /\ DeliverProposal(n))
         /\ WF_allVars(ByzReady /\ DeliverCert(n, TRUE))

Spec_L   == Init_L /\ [][Next_L]_allVars /\ Fair_H /\ <>[]Stable   \* the owner's shape
Fair_TLC == Fair_H /\ WF_allVars(ByzReady /\ EnterGST) /\ WF_allVars(ByzSendFirst)
Spec_TLC == Init_L /\ [][Next_L]_allVars /\ Fair_TLC
\* EnterGST stays enabled until taken (CanEnter blocks rounds >= GSR_MAX before GST),
\* and gst is never reset, so WF_allVars(EnterGST) implies <>[]Stable.

\* ---- properties ----
Pending   == \E n \in Honest : decided[n] = Nil
Committed == \A n \in Honest : decided[n] # Nil
Live      == Pending ~> Committed                         \* single height; section 2.8 for all h

CommitQCBefore(k) == \E r \in Rounds, v \in Values : r < k /\ HasPrecommitQC(r, v)
Inv_CommitByCutoff ==                                     \* bounded form, a safety property
    (gst /\ \E n \in Honest : curRound[n] >= gsr + K_CUTOFF) => CommitQCBefore(gsr + K_CUTOFF)

CoreSpec == Spec                                          \* D1: checked as a PROPERTY

\* Search constraint: a state where every honest validator has decided satisfies Live for
\* every continuation (decided is stable), so its successors need not be explored.
NotCommitted == ~Committed

\* ---- trace reading aids (not part of the specification) ----
\* A late lock in round r: an honest validator locked in r while some other honest
\* validator precommitted Nil in r (it did not see the QC).
LateLock(r) == \E x \in precommits, y \in precommits :
                   x.r = r /\ y.r = r /\ x.v \in Values /\ y.v = Nil
\* Every action that carries fairness in Spec_TLC is disabled. Every step of Next_L adds to a
\* finite set or raises a finite counter, so every behaviour ends in stuttering on one state,
\* and that stuttering is fair iff AllFairDisabled holds there. So, for Spec_TLC,
\* Live fails iff some reachable state satisfies Pending /\ AllFairDisabled (Inv_NoFairStop).
AllHonestFairDisabled ==
    \A n \in Honest :
        /\ ~ENABLED Propose(n) /\ ~ENABLED ProcessProposal(n) /\ ~ENABLED TimeoutPropose(n)
        /\ ~ENABLED PrecommitOnQC(n) /\ ~ENABLED TimeoutPrevote(n) /\ ~ENABLED AdvanceAfterNil(n)
        /\ ~ENABLED AdvanceAfterValue(n) /\ ~ENABLED SkipRound(n) /\ ~ENABLED Decide(n)
        /\ ~ENABLED CatchUp(n) /\ ~ENABLED DeliverVote(n) /\ ~ENABLED DeliverProposal(n)
        /\ ~ENABLED DeliverCert(n, TRUE)
AllFairDisabled ==
    /\ ByzReady /\ ~ENABLED EnterGST /\ ~ENABLED ByzSendFirst
    /\ AllHonestFairDisabled
Inv_NoFairStop == ~(Pending /\ AllFairDisabled)
\* Probe for the README: two late locks on different values in rounds 1 and 2.
AltLateLocks ==
    /\ LateLock(1) /\ LateLock(2)
    /\ \E x, y \in precommits : x.r = 1 /\ y.r = 2 /\ x.v \in Values /\ y.v \in Values /\ x.v # y.v
Inv_NoFairStopAlt == ~(Pending /\ AllFairDisabled /\ AltLateLocks)
================================================================================

---------------------------- MODULE WovenP2_Core ----------------------------
(*
 * Fixed-height, fixed-roster Woven product-quorum specification.
 *
 * Reductions that are kept:
 *   - Fresh and QC proposals are inlined into HonestPrevoteValue. A proposal
 *     record was only a gate, and every gate was unconditionally addable once
 *     its QC existed. Invariants here do not mention proposals.
 *
 * Reduction that was removed:
 *   - Byzantine keys are NOT unioned into every signer set. That forced every
 *     Byzantine key into every value at every round and deleted abstention.
 *     Locks are not monotone in that extra power, so a pass did not transfer.
 *
 * DUMP_BYZ = TRUE replaces per-record Byzantine actions with one dump of every
 * (b, r, v) prevote and precommit. Those records commute and do not read the
 * honest state, so the post-dump state is reachable by single casts. It does
 * not explore partial ballots. Partial ballots are explored only when
 * DUMP_BYZ = FALSE.
 *
 * Excluded: external witnesses, disk rollback, joint restore, height advance,
 * dynamic roster. Crash/resume keeps the monotonic log.
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    Warp, Weft, Byzantine, Values, Rounds,
    Nil, LockedUnknown, ABSENT,
    UNLOCK_ENABLED, UNSAFE_UNLOCK, CRASH_ENABLED, DUMP_BYZ

ASSUME CoreAssumptions ==
    /\ Warp \cap Weft = {}
    /\ Warp # {} /\ Weft # {}
    /\ IsFiniteSet(Warp) /\ IsFiniteSet(Weft)
    /\ Byzantine \subseteq (Warp \cup Weft)
    /\ Values # {}
    /\ Nil \notin Values /\ LockedUnknown \notin Values /\ ABSENT \notin Values
    /\ Nil # LockedUnknown /\ Nil # ABSENT /\ LockedUnknown # ABSENT
    /\ UNLOCK_ENABLED \in BOOLEAN
    /\ UNSAFE_UNLOCK \in BOOLEAN
    /\ CRASH_ENABLED \in BOOLEAN
    /\ DUMP_BYZ \in BOOLEAN

Validators == Warp \cup Weft
Honest     == Validators \ Byzantine

fw == (Cardinality(Warp) - 1) \div 3
fe == (Cardinality(Weft) - 1) \div 3
qw == Cardinality(Warp) - fw
qe == Cardinality(Weft) - fe

DisjunctiveFaultBound ==
    (Cardinality(Byzantine \cap Warp) <= fw) \/ (Cardinality(Byzantine \cap Weft) <= fe)

Quorum(S) ==
    /\ Cardinality(S \cap Warp) >= qw
    /\ Cardinality(S \cap Weft) >= qe

StepSet == {"PROPOSE", "PREVOTE", "PRECOMMIT"}

VARIABLES
    curRound, step, lockedVal, lockedRound, rMaxSigned,
    prevotes, precommits, pvProofHist, decided,
    byzPrevotes, byzPrecommits

vars == <<curRound, step, lockedVal, lockedRound, rMaxSigned,
          prevotes, precommits, pvProofHist, decided,
          byzPrevotes, byzPrecommits>>

byzUnchanged == <<byzPrevotes, byzPrecommits>>

PrevoteSigners(r, v) ==
    { m.s : m \in { x \in prevotes : x.r = r /\ x.v = v } }
    \cup { m.s : m \in { x \in byzPrevotes : x.r = r /\ x.v = v } }

PrecommitSigners(r, v) ==
    { m.s : m \in { x \in precommits : x.r = r /\ x.v = v } }
    \cup { m.s : m \in { x \in byzPrecommits : x.r = r /\ x.v = v } }

HasPrevoteQC(r, v)   == v \in Values /\ Quorum(PrevoteSigners(r, v))
HasPrecommitQC(r, v) == v \in Values /\ Quorum(PrecommitSigners(r, v))

OwnPrevote(n, r) ==
    IF \E m \in prevotes : m.s = n /\ m.r = r
    THEN (CHOOSE m \in prevotes : m.s = n /\ m.r = r).v
    ELSE ABSENT

OwnPrecommit(n, r) ==
    IF \E m \in precommits : m.s = n /\ m.r = r
    THEN (CHOOSE m \in precommits : m.s = n /\ m.r = r).v
    ELSE ABSENT

PriorRoundUnlockProofValid(n, r, v, vr) ==
    /\ UNLOCK_ENABLED
    /\ lockedVal[n] \in Values
    /\ v \in Values /\ v # lockedVal[n]
    /\ lockedRound[n] >= 0
    /\ vr \in Rounds
    /\ lockedRound[n] <= vr /\ vr < r
    /\ HasPrevoteQC(vr, v)

Init ==
    /\ curRound     = [n \in Honest |-> 0]
    /\ step         = [n \in Honest |-> "PROPOSE"]
    /\ lockedVal    = [n \in Honest |-> Nil]
    /\ lockedRound  = [n \in Honest |-> -1]
    /\ rMaxSigned   = [n \in Honest |-> -1]
    /\ prevotes     = {}
    /\ precommits   = {}
    /\ pvProofHist  = [n \in Honest |-> [r \in Rounds |-> -1]]
    /\ decided      = [n \in Honest |-> Nil]
    /\ byzPrevotes  = {}
    /\ byzPrecommits = {}

HonestPrevoteValue(n, v, vr) ==
    LET r  == curRound[n]
        u  == lockedVal[n]
        rl == lockedRound[n]
    IN
    /\ n \in Honest
    /\ v \in Values
    /\ u # LockedUnknown
    /\ step[n] = "PROPOSE"
    /\ OwnPrevote(n, r) = ABSENT
    /\ \/ (u = Nil /\ rl = -1 /\ vr = -1)
       \/ (u = v /\ rl >= 0 /\ vr = -1)
       \/ PriorRoundUnlockProofValid(n, r, v, vr)
       \/ (UNSAFE_UNLOCK /\ u \in Values /\ v # u /\ vr = -1)
    /\ prevotes'    = prevotes \cup {[s |-> n, r |-> r, v |-> v]}
    /\ pvProofHist' = [pvProofHist EXCEPT ![n][r] = vr]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PREVOTE"]
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, precommits, decided, byzPrevotes, byzPrecommits>>

HonestPrevoteNil(n) ==
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PROPOSE"
    /\ OwnPrevote(n, r) = ABSENT
    /\ prevotes'   = prevotes \cup {[s |-> n, r |-> r, v |-> Nil]}
    /\ rMaxSigned' = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'       = [step EXCEPT ![n] = "PREVOTE"]
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, precommits, pvProofHist, decided, byzPrevotes, byzPrecommits>>

HonestPrecommitAndLock(n, v) ==
    LET r  == curRound[n]
        u  == lockedVal[n]
        rl == lockedRound[n]
        pv == OwnPrevote(n, r)
    IN
    /\ n \in Honest
    /\ v \in Values
    /\ u # LockedUnknown
    /\ step[n] = "PREVOTE"
    /\ OwnPrecommit(n, r) = ABSENT
    /\ HasPrevoteQC(r, v)
    /\ r > rl
    /\ \/ (/\ (u = Nil /\ rl = -1) \/ (u = v /\ rl >= 0)
           /\ pv \in {Nil, v})
       \/ (/\ pv = v
           /\ PriorRoundUnlockProofValid(n, r, v, pvProofHist[n][r]))
       \/ (UNSAFE_UNLOCK /\ u \in Values /\ v # u)
    /\ precommits'  = precommits \cup {[s |-> n, r |-> r, v |-> v]}
    /\ lockedVal'   = [lockedVal EXCEPT ![n] = v]
    /\ lockedRound' = [lockedRound EXCEPT ![n] = r]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PRECOMMIT"]
    /\ UNCHANGED <<curRound, prevotes, pvProofHist, decided, byzPrevotes, byzPrecommits>>

HonestPrecommitNil(n) ==
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PREVOTE"
    /\ OwnPrecommit(n, r) = ABSENT
    /\ precommits' = precommits \cup {[s |-> n, r |-> r, v |-> Nil]}
    /\ rMaxSigned' = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'       = [step EXCEPT ![n] = "PRECOMMIT"]
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, prevotes, pvProofHist, decided, byzPrevotes, byzPrecommits>>

HonestAdvanceRound(n, rNext) ==
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ rNext \in Rounds /\ rNext > curRound[n]
    /\ curRound' = [curRound EXCEPT ![n] = rNext]
    /\ step'     = [step EXCEPT ![n] = "PROPOSE"]
    /\ UNCHANGED <<lockedVal, lockedRound, rMaxSigned, prevotes, precommits, pvProofHist, decided, byzPrevotes, byzPrecommits>>

HonestDecide(n, r, v) ==
    /\ n \in Honest
    /\ v \in Values /\ r \in Rounds
    /\ HasPrecommitQC(r, v)
    /\ decided[n] = Nil
    /\ decided' = [decided EXCEPT ![n] = v]
    /\ UNCHANGED <<curRound, step, lockedVal, lockedRound, rMaxSigned,
                   prevotes, precommits, pvProofHist, byzPrevotes, byzPrecommits>>

CrashToQuarantine(n) ==
    /\ CRASH_ENABLED
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ lockedVal'   = [lockedVal EXCEPT ![n] = LockedUnknown]
    /\ lockedRound' = [lockedRound EXCEPT ![n] = -2]
    /\ UNCHANGED <<curRound, step, rMaxSigned, prevotes, precommits, pvProofHist, decided, byzPrevotes, byzPrecommits>>

ResumeIncompleteHeight(n, rResume) ==
    LET ownPCs == { m \in precommits : m.s = n /\ m.v \in Values }
        hasPC  == ownPCs # {}
        maxR   == IF hasPC THEN CHOOSE r \in { m.r : m \in ownPCs } :
                                 \A m \in ownPCs : m.r <= r
                  ELSE -1
        recVal == IF hasPC THEN (CHOOSE m \in ownPCs : m.r = maxR).v ELSE Nil
    IN
    /\ CRASH_ENABLED
    /\ n \in Honest
    /\ lockedVal[n] = LockedUnknown
    /\ rResume \in Rounds
    /\ rResume > rMaxSigned[n]
    /\ lockedVal'   = [lockedVal EXCEPT ![n] = recVal]
    /\ lockedRound' = [lockedRound EXCEPT ![n] = maxR]
    /\ curRound'    = [curRound EXCEPT ![n] = rResume]
    /\ step'        = [step EXCEPT ![n] = "PROPOSE"]
    /\ UNCHANGED <<rMaxSigned, prevotes, precommits, pvProofHist, decided, byzPrevotes, byzPrecommits>>

ByzantinePrevote(b, r, v) ==
    /\ ~DUMP_BYZ
    /\ b \in Byzantine /\ r \in Rounds /\ v \in Values
    /\ [s |-> b, r |-> r, v |-> v] \notin byzPrevotes
    /\ byzPrevotes' = byzPrevotes \cup {[s |-> b, r |-> r, v |-> v]}
    /\ UNCHANGED <<curRound, step, lockedVal, lockedRound, rMaxSigned,
                   prevotes, precommits, pvProofHist, decided, byzPrecommits>>

ByzantinePrecommit(b, r, v) ==
    /\ ~DUMP_BYZ
    /\ b \in Byzantine /\ r \in Rounds /\ v \in Values
    /\ [s |-> b, r |-> r, v |-> v] \notin byzPrecommits
    /\ byzPrecommits' = byzPrecommits \cup {[s |-> b, r |-> r, v |-> v]}
    /\ UNCHANGED <<curRound, step, lockedVal, lockedRound, rMaxSigned,
                   prevotes, precommits, pvProofHist, decided, byzPrevotes>>

FullByz(phase) ==
    { [s |-> b, r |-> r, v |-> v] : b \in Byzantine, r \in Rounds, v \in Values }

\* One step. Reachable afterwards by single casts because those actions commute
\* and do not read honest state. Does not cover a partial ballot.
ByzantineDump ==
    /\ DUMP_BYZ
    /\ byzPrevotes # FullByz("prevote")
    /\ byzPrevotes'  = FullByz("prevote")
    /\ byzPrecommits' = FullByz("precommit")
    /\ UNCHANGED <<curRound, step, lockedVal, lockedRound, rMaxSigned,
                   prevotes, precommits, pvProofHist, decided>>

Next ==
    \/ \E n \in Honest, v \in Values, vr \in ({-1} \cup Rounds) : HonestPrevoteValue(n, v, vr)
    \/ \E n \in Honest : HonestPrevoteNil(n)
    \/ \E n \in Honest, v \in Values : HonestPrecommitAndLock(n, v)
    \/ \E n \in Honest : HonestPrecommitNil(n)
    \/ \E n \in Honest, r \in Rounds : HonestAdvanceRound(n, r)
    \/ \E n \in Honest, r \in Rounds, v \in Values : HonestDecide(n, r, v)
    \/ \E n \in Honest : CrashToQuarantine(n)
    \/ \E n \in Honest, r \in Rounds : ResumeIncompleteHeight(n, r)
    \/ \E b \in Byzantine, r \in Rounds, v \in Values : ByzantinePrevote(b, r, v)
    \/ \E b \in Byzantine, r \in Rounds, v \in Values : ByzantinePrecommit(b, r, v)
    \/ ByzantineDump

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ curRound \in [Honest -> Rounds]
    /\ step \in [Honest -> StepSet]
    /\ lockedVal \in [Honest -> Values \cup {Nil, LockedUnknown}]
    /\ lockedRound \in [Honest -> {-2, -1} \cup Rounds]
    /\ rMaxSigned \in [Honest -> {-1} \cup Rounds]
    /\ prevotes \subseteq [s: Honest, r: Rounds, v: Values \cup {Nil}]
    /\ precommits \subseteq [s: Honest, r: Rounds, v: Values \cup {Nil}]
    /\ byzPrevotes \subseteq [s: Byzantine, r: Rounds, v: Values]
    /\ byzPrecommits \subseteq [s: Byzantine, r: Rounds, v: Values]
    /\ decided \in [Honest -> Values \cup {Nil}]
    /\ \A n \in Honest :
         /\ (lockedVal[n] = LockedUnknown) <=> (lockedRound[n] = -2)
         /\ (lockedVal[n] = Nil)           <=> (lockedRound[n] = -1)
         /\ (lockedVal[n] \in Values)      <=> (lockedRound[n] \in Rounds)

Inv_RoundDiscipline ==
    \A n \in Honest :
        /\ rMaxSigned[n] <= curRound[n]
        /\ \A m \in prevotes   : m.s = n => m.r <= rMaxSigned[n]
        /\ \A m \in precommits : m.s = n => m.r <= rMaxSigned[n]
        /\ (step[n] = "PROPOSE" /\ lockedVal[n] # LockedUnknown) =>
             /\ \A m \in prevotes   : m.s = n => m.r < curRound[n]
             /\ \A m \in precommits : m.s = n => m.r < curRound[n]

Inv_SingleSlotUniqueness ==
    /\ \A n \in Honest, r \in Rounds, v1, v2 \in (Values \cup {Nil}) :
         ([s |-> n, r |-> r, v |-> v1] \in prevotes /\
          [s |-> n, r |-> r, v |-> v2] \in prevotes) => v1 = v2
    /\ \A n \in Honest, r \in Rounds, v1, v2 \in (Values \cup {Nil}) :
         ([s |-> n, r |-> r, v |-> v1] \in precommits /\
          [s |-> n, r |-> r, v |-> v2] \in precommits) => v1 = v2

Inv_LockProvenance ==
    /\ \A n \in Honest :
         (lockedVal[n] \in Values) =>
           /\ [s |-> n, r |-> lockedRound[n], v |-> lockedVal[n]] \in precommits
           /\ HasPrevoteQC(lockedRound[n], lockedVal[n])
    /\ \A m \in precommits :
         (m.v \in Values) => HasPrevoteQC(m.r, m.v)

Inv_LockMaxPrecommit ==
    \A n \in Honest :
        (lockedVal[n] # LockedUnknown) =>
          \A m \in precommits :
            (m.s = n /\ m.v \in Values) => m.r <= lockedRound[n]

Inv_PrevoteRespectsPriorPrecommit ==
    \A h \in Honest, r0, r \in Rounds, v, w \in Values :
        (/\ [s |-> h, r |-> r0, v |-> v] \in precommits
         /\ [s |-> h, r |-> r,  v |-> w] \in prevotes
         /\ r > r0
         /\ w # v)
        => \E vr \in Rounds : r0 <= vr /\ vr < r /\ HasPrevoteQC(vr, w)

Inv_DecideProvenance ==
    \A n \in Honest :
        (decided[n] # Nil) => \E r \in Rounds : HasPrecommitQC(r, decided[n])

CoreInductiveInv ==
    /\ TypeOK
    /\ Inv_RoundDiscipline
    /\ Inv_SingleSlotUniqueness
    /\ Inv_LockProvenance
    /\ Inv_LockMaxPrecommit
    /\ Inv_PrevoteRespectsPriorPrecommit
    /\ Inv_DecideProvenance

Inv_QuorumBarrier ==
    \A r0, r \in Rounds, v, w \in Values :
        (HasPrecommitQC(r0, v) /\ r >= r0 /\ w # v) =>
          ~HasPrevoteQC(r, w) /\ ~HasPrecommitQC(r, w)

Inv_Agreement ==
    \A n1, n2 \in Honest :
        (decided[n1] # Nil /\ decided[n2] # Nil) => decided[n1] = decided[n2]

Inv == CoreInductiveInv /\ Inv_QuorumBarrier /\ Inv_Agreement
=============================================================================

---------------------------- MODULE WovenP2_Core ----------------------------
(*
 * Fixed-height, fixed-roster Woven Product-Quorum consensus specification.
 *
 * Scope & Non-Claims:
 *   - Fixed single height and fixed disjoint Warp/Weft roster.
 *   - Models Rev 2 two-stage lock transfer, Nil-or-value restricted to
 *     u \in {Nil, v}, exclusion of Nil-prevote backdoor unlocks, active
 *     Byzantine equivocation, and crash/resume into LockedUnknown.
 *   - EXCLUDED SCOPE: prevotes/precommits are a monotonic abstract log;
 *     external anti-rollback witnesses, disk rollback, height advance,
 *     and dynamic roster handoff are NOT modeled here.
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    Warp,            \* Disjoint set of Warp validator IDs
    Weft,            \* Disjoint set of Weft validator IDs
    Byzantine,       \* Subset of Warp \cup Weft controlled by adversary
    Values,          \* Explicit non-empty set of candidate values (e.g. {v1, v2})
    Rounds,          \* Finite 0..MaxR for TLC; Nat for TLAPS
    Nil,             \* Sentinel: unlocked / nil vote
    LockedUnknown,   \* Sentinel: quarantined crash state
    ABSENT,          \* Sentinel: slot unused
    UNLOCK_ENABLED,  \* BOOLEAN: FALSE (current DurableSigner) or TRUE (proof target)
    UNSAFE_UNLOCK    \* BOOLEAN: Negative-control bug switch (FALSE in safe configs)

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

Validators == Warp \cup Weft
Honest     == Validators \ Byzantine

fw == (Cardinality(Warp) - 1) \div 3
fe == (Cardinality(Weft) - 1) \div 3
qw == Cardinality(Warp) - fw
qe == Cardinality(Weft) - fe

\* Disjunctive honest-intersection premise (assumed in WovenP2_Proofs, NOT in ASSUME
\* here so TLC can run the 2-Byz-per-axis negative-control config).
DisjunctiveFaultBound ==
    (Cardinality(Byzantine \cap Warp) <= fw) \/ (Cardinality(Byzantine \cap Weft) <= fe)

Quorum(S) ==
    /\ Cardinality(S \cap Warp) >= qw
    /\ Cardinality(S \cap Weft) >= qe

Weak(S) ==
    \/ Cardinality(S \cap Warp) >= fw + 1
    \/ Cardinality(S \cap Weft) >= fe + 1

StepSet == {"PROPOSE", "PREVOTE", "PRECOMMIT"}

VARIABLES
    curRound,       \* [Honest -> Rounds]
    step,           \* [Honest -> StepSet]
    lockedVal,      \* [Honest -> Values \cup {Nil, LockedUnknown}]
    lockedRound,    \* [Honest -> {-2, -1} \cup Rounds]
    rMaxSigned,     \* [Honest -> {-1} \cup Rounds]
    proposals,      \* SUBSET [r: Rounds, v: Values, vr: {-1} \cup Rounds]
    prevotes,       \* SUBSET [s: Validators, r: Rounds, v: Values \cup {Nil}]
    precommits,     \* SUBSET [s: Validators, r: Rounds, v: Values \cup {Nil}]
    pvProofHist,    \* [Honest -> [Rounds -> {-1} \cup Rounds]]
    decided         \* [Honest -> Values \cup {Nil}]

vars == <<curRound, step, lockedVal, lockedRound, rMaxSigned,
          proposals, prevotes, precommits, pvProofHist, decided>>

PrevoteSigners(r, v)   == { m.s : m \in { x \in prevotes   : x.r = r /\ x.v = v } }
PrecommitSigners(r, v) == { m.s : m \in { x \in precommits : x.r = r /\ x.v = v } }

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

ValidProposalMsg(p) ==
    /\ p \in proposals
    /\ p.v \in Values
    /\ (p.vr = -1 \/ (p.vr \in Rounds /\ p.vr < p.r /\ HasPrevoteQC(p.vr, p.v)))

\* Reusable Stage-1 different-value justification (checked at Stage 1 AND re-checked at Stage 2)
PriorRoundUnlockProofValid(n, r, v, vr) ==
    /\ UNLOCK_ENABLED
    /\ lockedVal[n] \in Values
    /\ v \in Values /\ v # lockedVal[n]
    /\ lockedRound[n] >= 0
    /\ vr \in Rounds
    /\ lockedRound[n] <= vr /\ vr < r
    /\ HasPrevoteQC(vr, v)
    /\ [r |-> r, v |-> v, vr |-> vr] \in proposals

Init ==
    /\ curRound    = [n \in Honest |-> 0]
    /\ step        = [n \in Honest |-> "PROPOSE"]
    /\ lockedVal   = [n \in Honest |-> Nil]
    /\ lockedRound = [n \in Honest |-> -1]
    /\ rMaxSigned  = [n \in Honest |-> -1]
    /\ proposals   = {}
    /\ prevotes    = {}
    /\ precommits  = {}
    /\ pvProofHist = [n \in Honest |-> [r \in Rounds |-> -1]]
    /\ decided     = [n \in Honest |-> Nil]

\* --- Actions ---

ProposeFresh(r, v) ==
    /\ r \in Rounds /\ v \in Values
    /\ [r |-> r, v |-> v, vr |-> -1] \notin proposals
    /\ proposals' = proposals \cup {[r |-> r, v |-> v, vr |-> -1]}
    /\ UNCHANGED <<curRound, step, lockedVal, lockedRound, rMaxSigned,
                   prevotes, precommits, pvProofHist, decided>>

ProposeWithQC(r, v, vr) ==
    /\ r \in Rounds /\ v \in Values /\ vr \in Rounds /\ vr < r
    /\ HasPrevoteQC(vr, v)
    /\ [r |-> r, v |-> v, vr |-> vr] \notin proposals
    /\ proposals' = proposals \cup {[r |-> r, v |-> v, vr |-> vr]}
    /\ UNCHANGED <<curRound, step, lockedVal, lockedRound, rMaxSigned,
                   prevotes, precommits, pvProofHist, decided>>

\* Stage 1: Honest Prevote (old lock ALWAYS retained)
HonestPrevoteValue(n, p) ==
    LET r  == curRound[n]
        u  == lockedVal[n]
        rl == lockedRound[n]
    IN
    /\ n \in Honest
    /\ u # LockedUnknown
    /\ step[n] = "PROPOSE"
    /\ OwnPrevote(n, r) = ABSENT
    /\ p.r = r /\ ValidProposalMsg(p)
    /\ \/ (u = Nil /\ rl = -1)
       \/ (u = p.v /\ rl >= 0)
       \/ PriorRoundUnlockProofValid(n, r, p.v, p.vr)
       \/ (UNSAFE_UNLOCK /\ u \in Values /\ p.v # u)
    /\ prevotes'    = prevotes \cup {[s |-> n, r |-> r, v |-> p.v]}
    /\ pvProofHist' = [pvProofHist EXCEPT ![n][r] = p.vr]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PREVOTE"]
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, proposals, precommits, decided>>

HonestPrevoteNil(n) ==
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PROPOSE"
    /\ OwnPrevote(n, r) = ABSENT
    /\ prevotes'   = prevotes \cup {[s |-> n, r |-> r, v |-> Nil]}
    /\ rMaxSigned' = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'       = [step EXCEPT ![n] = "PREVOTE"]
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, proposals, precommits, pvProofHist, decided>>

\* Stage 2: Honest Precommit & Atomic Lock Installation
HonestPrecommitAndLock(n, p) ==
    LET r  == curRound[n]
        u  == lockedVal[n]
        rl == lockedRound[n]
        pv == OwnPrevote(n, r)
    IN
    /\ n \in Honest
    /\ u # LockedUnknown
    /\ step[n] = "PREVOTE"
    /\ OwnPrecommit(n, r) = ABSENT
    /\ p.r = r /\ ValidProposalMsg(p)
    /\ HasPrevoteQC(r, p.v)
    /\ r > rl
    /\ \/ \* Cases 2a & 2b: Nil-or-value permitted ONLY when u \in {Nil, p.v}
          (/\ (u = Nil /\ rl = -1) \/ (u = p.v /\ rl >= 0)
           /\ pv \in {Nil, p.v})
       \/ \* Case 2c: different-value lock install EXCLUDES pv = Nil and re-checks Stage 1
          (/\ pv = p.v
           /\ PriorRoundUnlockProofValid(n, r, p.v, pvProofHist[n][r]))
       \/ \* Negative control only
          (UNSAFE_UNLOCK /\ u \in Values /\ p.v # u)
    /\ precommits'  = precommits \cup {[s |-> n, r |-> r, v |-> p.v]}
    /\ lockedVal'   = [lockedVal EXCEPT ![n] = p.v]
    /\ lockedRound' = [lockedRound EXCEPT ![n] = r]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PRECOMMIT"]
    /\ UNCHANGED <<curRound, proposals, prevotes, pvProofHist, decided>>

HonestPrecommitNil(n) ==
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PREVOTE"
    /\ OwnPrecommit(n, r) = ABSENT
    /\ precommits' = precommits \cup {[s |-> n, r |-> r, v |-> Nil]}
    /\ rMaxSigned' = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'       = [step EXCEPT ![n] = "PRECOMMIT"]
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, proposals, prevotes, pvProofHist, decided>>

HonestAdvanceRound(n, rNext) ==
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ rNext \in Rounds /\ rNext > curRound[n]
    /\ curRound' = [curRound EXCEPT ![n] = rNext]
    /\ step'     = [step EXCEPT ![n] = "PROPOSE"]
    /\ UNCHANGED <<lockedVal, lockedRound, rMaxSigned, proposals, prevotes, precommits, pvProofHist, decided>>

HonestDecide(n, r, v) ==
    /\ n \in Honest
    /\ v \in Values /\ r \in Rounds
    /\ HasPrecommitQC(r, v)
    /\ decided[n] = Nil
    /\ decided' = [decided EXCEPT ![n] = v]
    /\ UNCHANGED <<curRound, step, lockedVal, lockedRound, rMaxSigned,
                   proposals, prevotes, precommits, pvProofHist>>

\* Abstract crash into LockedUnknown & monotonic-log higher-round resume
\* (Does NOT model external witnesses or local DB rollback.)
CrashToQuarantine(n) ==
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ lockedVal'   = [lockedVal EXCEPT ![n] = LockedUnknown]
    /\ lockedRound' = [lockedRound EXCEPT ![n] = -2]
    /\ UNCHANGED <<curRound, step, rMaxSigned, proposals, prevotes, precommits, pvProofHist, decided>>

ResumeIncompleteHeight(n, rResume) ==
    LET ownPCs == { m \in precommits : m.s = n /\ m.v \in Values }
        hasPC  == ownPCs # {}
        maxR   == IF hasPC THEN CHOOSE r \in { m.r : m \in ownPCs } :
                                 \A m \in ownPCs : m.r <= r
                  ELSE -1
        recVal == IF hasPC THEN (CHOOSE m \in ownPCs : m.r = maxR).v ELSE Nil
    IN
    /\ n \in Honest
    /\ lockedVal[n] = LockedUnknown
    /\ rResume \in Rounds
    /\ rResume > rMaxSigned[n]
    /\ lockedVal'   = [lockedVal EXCEPT ![n] = recVal]
    /\ lockedRound' = [lockedRound EXCEPT ![n] = maxR]
    /\ curRound'    = [curRound EXCEPT ![n] = rResume]
    /\ step'        = [step EXCEPT ![n] = "PROPOSE"]
    /\ UNCHANGED <<rMaxSigned, proposals, prevotes, precommits, pvProofHist, decided>>

\* Active Byzantine equivocation (arbitrary conflicting votes in any slot)
ByzantinePrevote(b, r, v) ==
    /\ b \in Byzantine /\ r \in Rounds /\ v \in (Values \cup {Nil})
    /\ [s |-> b, r |-> r, v |-> v] \notin prevotes
    /\ prevotes' = prevotes \cup {[s |-> b, r |-> r, v |-> v]}
    /\ UNCHANGED <<curRound, step, lockedVal, lockedRound, rMaxSigned,
                   proposals, precommits, pvProofHist, decided>>

ByzantinePrecommit(b, r, v) ==
    /\ b \in Byzantine /\ r \in Rounds /\ v \in (Values \cup {Nil})
    /\ [s |-> b, r |-> r, v |-> v] \notin precommits
    /\ precommits' = precommits \cup {[s |-> b, r |-> r, v |-> v]}
    /\ UNCHANGED <<curRound, step, lockedVal, lockedRound, rMaxSigned,
                   proposals, prevotes, pvProofHist, decided>>

Next ==
    \/ \E r \in Rounds, v \in Values : ProposeFresh(r, v)
    \/ \E r \in Rounds, v \in Values, vr \in Rounds : ProposeWithQC(r, v, vr)
    \/ \E n \in Honest, p \in proposals : HonestPrevoteValue(n, p)
    \/ \E n \in Honest : HonestPrevoteNil(n)
    \/ \E n \in Honest, p \in proposals : HonestPrecommitAndLock(n, p)
    \/ \E n \in Honest : HonestPrecommitNil(n)
    \/ \E n \in Honest, r \in Rounds : HonestAdvanceRound(n, r)
    \/ \E n \in Honest, r \in Rounds, v \in Values : HonestDecide(n, r, v)
    \/ \E n \in Honest : CrashToQuarantine(n)
    \/ \E n \in Honest, r \in Rounds : ResumeIncompleteHeight(n, r)
    \/ \E b \in Byzantine, r \in Rounds, v \in (Values \cup {Nil}) :
          ByzantinePrevote(b, r, v) \/ ByzantinePrecommit(b, r, v)

Spec == Init /\ [][Next]_vars

\* ===========================================================================
\* CORE 1-STEP INDUCTIVE INVARIANT & DERIVED STATE-LEVEL SAFETY INVARIANTS
\* ===========================================================================

TypeOK ==
    /\ curRound \in [Honest -> Rounds]
    /\ step \in [Honest -> StepSet]
    /\ lockedVal \in [Honest -> Values \cup {Nil, LockedUnknown}]
    /\ lockedRound \in [Honest -> {-2, -1} \cup Rounds]
    /\ rMaxSigned \in [Honest -> {-1} \cup Rounds]
    /\ prevotes \subseteq [s: Validators, r: Rounds, v: Values \cup {Nil}]
    /\ precommits \subseteq [s: Validators, r: Rounds, v: Values \cup {Nil}]
    /\ decided \in [Honest -> Values \cup {Nil}]
    /\ IsFiniteSet(precommits)
    /\ \A n \in Honest :
         /\ (lockedVal[n] = LockedUnknown) <=> (lockedRound[n] = -2)
         /\ (lockedVal[n] = Nil)           <=> (lockedRound[n] = -1)
         /\ (lockedVal[n] \in Values)      <=> (lockedRound[n] \in Rounds)

\* Monotonic honest round/slot discipline
Inv_RoundDiscipline ==
    \A n \in Honest :
        /\ rMaxSigned[n] <= curRound[n]
        /\ \A m \in prevotes   : m.s = n => m.r <= rMaxSigned[n]
        /\ \A m \in precommits : m.s = n => m.r <= rMaxSigned[n]
        /\ (step[n] = "PROPOSE" /\ lockedVal[n] # LockedUnknown) =>
             /\ \A m \in prevotes   : m.s = n => m.r < curRound[n]
             /\ \A m \in precommits : m.s = n => m.r < curRound[n]

\* Proof Target A: Single-slot uniqueness
Inv_SingleSlotUniqueness ==
    /\ \A n \in Honest, r \in Rounds, v1, v2 \in (Values \cup {Nil}) :
         ([s |-> n, r |-> r, v |-> v1] \in prevotes /\
          [s |-> n, r |-> r, v |-> v2] \in prevotes) => v1 = v2
    /\ \A n \in Honest, r \in Rounds, v1, v2 \in (Values \cup {Nil}) :
         ([s |-> n, r |-> r, v |-> v1] \in precommits /\
          [s |-> n, r |-> r, v |-> v2] \in precommits) => v1 = v2

\* Proof Target B: Lock and honest non-Nil precommit provenance
Inv_LockProvenance ==
    /\ \A n \in Honest :
         (lockedVal[n] \in Values) =>
           /\ [s |-> n, r |-> lockedRound[n], v |-> lockedVal[n]] \in precommits
           /\ HasPrevoteQC(lockedRound[n], lockedVal[n])
    /\ \A m \in precommits :
         (m.s \in Honest /\ m.v \in Values) => HasPrevoteQC(m.r, m.v)

\* Non-quarantined lock round dominates all prior non-Nil precommits of n
Inv_LockMaxPrecommit ==
    \A n \in Honest :
        (lockedVal[n] # LockedUnknown) =>
          \A m \in precommits :
            (m.s = n /\ m.v \in Values) => m.r <= lockedRound[n]

\* Key 1-step inductive conjunct replacing the broken primed-hypothesis lemma:
\* Every honest prevote w # v in round r > r0 after precommitting v in r0
\* is witnessed by an intervening prevote QC for w in some vr \in [r0, r).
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

\* Derived state-level safety invariants (proved WITHOUT primes from CoreInductiveInv)
Inv_QuorumBarrier ==
    \A r0, r \in Rounds, v, w \in Values :
        (HasPrecommitQC(r0, v) /\ r >= r0 /\ w # v) =>
          ~HasPrevoteQC(r, w) /\ ~HasPrecommitQC(r, w)

Inv_Agreement ==
    \A n1, n2 \in Honest :
        (decided[n1] # Nil /\ decided[n2] # Nil) => decided[n1] = decided[n2]

Inv == CoreInductiveInv /\ Inv_QuorumBarrier /\ Inv_Agreement
=============================================================================

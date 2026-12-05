\* Provenance: pasted by the owner on 2026-12-05 ("12.5.26 - weave m3 continued", section 3), from an
\* external session that staged it but never ran TLC on it ("zero TLC state counts are claimed").
\* Committed verbatim below this comment block; not part of any uploaded archive. Research only
\* (L1 runtime HOLD). Runs and results: docs/research/probes/l1-liveness/l1-v32/README.md.
----------------------- MODULE L1_V32_Composed -----------------------
EXTENDS WovenP2_Core, TLC

CONSTANTS
    MaxSkew,
    Fault,      \* "none" | "nondurable" | "asym" | "nocatch" | "vote" | "early"
    Scoped      \* BOOLEAN: TRUE = <=1 crash per validator per round; FALSE = unrestricted

ASSUME
    /\ MaxSkew \in Nat
    /\ Fault \in {"none", "nondurable", "asym", "nocatch", "vote", "early"}
    /\ Scoped \in BOOLEAN

VARIABLES
    phase,      \* [Honest -> {"A", "D", "C", "P"}]
    floor,      \* [Honest -> Rounds]
    high,       \* [Honest -> Rounds]
    cuts,       \* [Honest -> SUBSET Rounds]
    badVote     \* BOOLEAN

cVars == <<vars, phase, floor, high, cuts, badVote>>

Active == { n \in Honest : phase[n] = "A" }

RoleAndValueSym ==
    { p \in Permutations((Warp \ Byzantine) \cup (Weft \ Byzantine) \cup Values) :
        /\ {p[x] : x \in Warp \ Byzantine} = Warp \ Byzantine
        /\ {p[x] : x \in Weft \ Byzantine} = Weft \ Byzantine
        /\ {p[x] : x \in Values} = Values }

Max(x, y) == IF x > y THEN x ELSE y
Lower(n)  == Max(floor[n], rMaxSigned[n] + 1)

Fit(n, r) ==
    \A m \in Active \ {n} :
        /\ r <= curRound[m] + MaxSkew
        /\ (Fault = "asym" \/ curRound[m] <= r + MaxSkew)

CInit ==
    /\ curRound      = [n \in Honest |-> 0]
    /\ step          = [n \in Honest |-> "PROPOSE"]
    /\ lockedVal     = [n \in Honest |-> Nil]
    /\ lockedRound   = [n \in Honest |-> -1]
    /\ rMaxSigned    = [n \in Honest |-> -1]
    /\ prevotes      = {}
    /\ precommits    = {}
    /\ pvProofHist   = [n \in Honest |-> [r \in Rounds |-> -1]]
    /\ decided       = [n \in Honest |-> Nil]
    /\ byzPrevotes   = IF DUMP_BYZ THEN FullByz("prevote") ELSE {}
    /\ byzPrecommits = IF DUMP_BYZ THEN FullByz("precommit") ELSE {}
    /\ phase         = [n \in Honest |-> "A"]
    /\ floor         = [n \in Honest |-> 0]
    /\ high          = [n \in Honest |-> 0]
    /\ cuts          = [n \in Honest |-> {}]
    /\ badVote       = FALSE

CAdvance(n, r) ==
    /\ n \in Active
    /\ Fit(n, r)
    /\ HonestAdvanceRound(n, r)
    /\ floor' = [floor EXCEPT ![n] = r]
    /\ high'  = [high  EXCEPT ![n] = Max(@, r)]
    /\ UNCHANGED <<phase, cuts, badVote>>

CCrash(n) ==
    /\ CRASH_ENABLED
    /\ phase[n] # "D"
    /\ (~Scoped \/ curRound[n] \notin cuts[n])
    /\ phase' = [phase EXCEPT ![n] = "D"]
    /\ step'  = [step  EXCEPT ![n] = "PROPOSE"]
    /\ cuts'  = IF Scoped THEN [cuts EXCEPT ![n] = @ \cup {curRound[n]}] ELSE cuts
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, rMaxSigned, prevotes,
                   precommits, pvProofHist, decided, byzPrevotes, byzPrecommits,
                   floor, high, badVote>>

CResume(n) ==
    LET r == IF Fault = "nondurable" THEN rMaxSigned[n] + 1 ELSE Lower(n) IN
    /\ CRASH_ENABLED
    /\ phase[n] = "D"
    /\ r \in Rounds
    /\ IF Fault = "nocatch"
       THEN /\ Fit(n, r)
            /\ phase'    = [phase    EXCEPT ![n] = "A"]
            /\ curRound' = [curRound EXCEPT ![n] = r]
            /\ floor'    = [floor    EXCEPT ![n] = r]
            /\ high'     = [high     EXCEPT ![n] = Max(@, r)]
            /\ step'     = [step     EXCEPT ![n] = "PROPOSE"]
       ELSE /\ phase'    = [phase    EXCEPT ![n] = "C"]
            /\ curRound' = [curRound EXCEPT ![n] = r]
            /\ floor'    = IF Fault = "nondurable" THEN [floor EXCEPT ![n] = r] ELSE floor
            /\ high'     = high
            /\ step'     = [step     EXCEPT ![n] = "PROPOSE"]
    /\ UNCHANGED <<lockedVal, lockedRound, rMaxSigned, prevotes, precommits,
                   pvProofHist, decided, byzPrevotes, byzPrecommits, cuts, badVote>>

CPersist(n, r) ==
    /\ phase[n] \in {"C", "P"}
    /\ r \in Rounds
    /\ r >= Lower(n)
    /\ Fit(n, r)
    /\ phase'    = [phase    EXCEPT ![n] = "P"]
    /\ curRound' = [curRound EXCEPT ![n] = r]
    /\ floor'    = [floor    EXCEPT ![n] = r]
    /\ high'     = [high     EXCEPT ![n] = Max(@, r)]
    /\ step'     = [step     EXCEPT ![n] = "PROPOSE"]
    /\ UNCHANGED <<lockedVal, lockedRound, rMaxSigned, prevotes, precommits,
                   pvProofHist, decided, byzPrevotes, byzPrecommits, cuts, badVote>>

CAdmit(n) ==
    /\ phase[n] = "P"
    /\ curRound[n] = floor[n]
    /\ curRound[n] >= Lower(n)
    /\ Fit(n, curRound[n])
    /\ phase' = [phase EXCEPT ![n] = "A"]
    /\ UNCHANGED <<vars, floor, high, cuts, badVote>>

CEarlyAdmit(n, r) ==
    /\ Fault = "early"
    /\ phase[n] = "C"
    /\ r \in Rounds
    /\ r > floor[n]
    /\ r >= Lower(n)
    /\ Fit(n, r)
    /\ phase'    = [phase    EXCEPT ![n] = "A"]
    /\ curRound' = [curRound EXCEPT ![n] = r]
    /\ step'     = [step     EXCEPT ![n] = "PROPOSE"]
    /\ UNCHANGED <<lockedVal, lockedRound, rMaxSigned, prevotes, precommits,
                   pvProofHist, decided, byzPrevotes, byzPrecommits,
                   floor, high, cuts, badVote>>

VoteGate(n) ==
    /\ (n \in Active \/ (Fault = "vote" /\ phase[n] = "C"))
    /\ curRound[n] >= floor[n]
    /\ badVote' = (badVote \/ n \notin Active \/ curRound[n] < high[n])
    /\ UNCHANGED <<phase, floor, high, cuts>>

CPV(n, v, vr) == VoteGate(n) /\ HonestPrevoteValue(n, v, vr)
CPVNil(n)     == VoteGate(n) /\ HonestPrevoteNil(n)
CPC(n, v)     == VoteGate(n) /\ HonestPrecommitAndLock(n, v)
CPCNil(n)     == VoteGate(n) /\ OwnPrevote(n, curRound[n]) # ABSENT /\ HonestPrecommitNil(n)

CDecide(n, r, v) ==
    /\ n \in Active
    /\ HonestDecide(n, r, v)
    /\ UNCHANGED <<phase, floor, high, cuts, badVote>>

CNext ==
    \/ \E n \in Honest, r \in Rounds :
           CAdvance(n, r) \/ CPersist(n, r) \/ CEarlyAdmit(n, r)
    \/ \E n \in Honest :
           CCrash(n) \/ CResume(n) \/ CAdmit(n) \/ CPVNil(n) \/ CPCNil(n)
    \/ \E n \in Honest, v \in Values, vr \in ({-1} \cup Rounds) :
           CPV(n, v, vr)
    \/ \E n \in Honest, v \in Values :
           CPC(n, v)
    \/ \E n \in Honest, r \in Rounds, v \in Values :
           CDecide(n, r, v)

CSpec == CInit /\ [][CNext]_cVars

CTypeOK ==
    /\ TypeOK
    /\ phase \in [Honest -> {"A", "D", "C", "P"}]
    /\ floor \in [Honest -> Rounds]
    /\ high  \in [Honest -> Rounds]
    /\ cuts  \in [Honest -> SUBSET Rounds]
    /\ badVote \in BOOLEAN

Inv_FloorMonotone     == \A n \in Honest : floor[n] >= high[n] /\ curRound[n] >= floor[n]
Inv_AdmittedPersisted == \A n \in Active : curRound[n] = floor[n]
Inv_NoBadVote         == ~badVote
Inv_BoundedActiveSkew == \A n1, n2 \in Active : curRound[n1] <= curRound[n2] + MaxSkew

ComposedSafety ==
    /\ CTypeOK
    /\ Inv_RoundDiscipline
    /\ Inv_SingleSlotUniqueness
    /\ Inv_LockProvenance
    /\ Inv_LockMaxPrecommit
    /\ Inv_PrevoteRespectsPriorPrecommit
    /\ Inv_DecideProvenance
    /\ Inv_QuorumBarrier
    /\ Inv_Agreement
    /\ Inv_FloorMonotone
    /\ Inv_AdmittedPersisted
    /\ Inv_NoBadVote
    /\ Inv_BoundedActiveSkew
=============================================================================

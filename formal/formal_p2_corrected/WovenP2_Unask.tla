---------------------------- MODULE WovenP2_Unask ----------------------------
(*
 * "Unasking" a question as a decided value, on top of the canonical spec.
 *
 * The question: can a height be closed with the answer "withdrawn" (Mu) safely,
 * even when some honest validator is locked on the question itself?
 *
 * The rule modelled here:
 *   - Values = Question \cup {Mu}. Nothing else can be voted on.
 *   - A round is CERTIFIED FAILED by Nil precommits. Three variants (CERT_MODE):
 *       "either"  a Nil-precommit quorum on Warp OR on Weft;
 *       "both"    a Nil-precommit quorum on Warp AND on Weft;
 *       "none"    no certificate at all (negative control).
 *   - An honest validator may prevote Mu in round r only if r >= MU_MIN_ROUND and
 *     every round below r is certified failed. This overrides its lock: it may be
 *     locked on the question and still vote to withdraw it.
 *   - It precommits Mu (and locks on it) on a prevote quorum for Mu, under the same
 *     certificates. Mu is then decided like any value, by a product quorum.
 *   - Votes for the question itself follow the canonical rules unchanged.
 *
 * Why "either" could be enough: a decision needs a quorum on BOTH axes, so a Nil
 * quorum on ONE axis already rules out a decision in that round, provided that axis
 * is within its fault bound. TLC is asked whether that proviso matters.
 *
 * Adversary: every Byzantine prevote and precommit for every round and value exists
 * from the initial state, and every Byzantine validator counts as a Nil precommitter
 * in every round. All honest guards read those sets positively, so this only adds
 * behaviours: a pass here covers every weaker adversary. It does not cover crash and
 * resume, which this module leaves out, and it says nothing about liveness.
 *
 * Canonical invariants that are NOT expected to hold here, by design:
 * Inv_PrevoteRespectsPriorPrecommit and Inv_LockProvenance's reading of unlocks
 * (a validator that precommitted the question may prevote Mu without a prevote
 * quorum for Mu in between). UnaskSafety below is what is checked instead.
 *)
EXTENDS WovenP2_Core, TLC

CONSTANTS Mu, CERT_MODE, MU_MIN_ROUND

ASSUME UnaskAssumptions ==
    /\ Mu \in Values
    /\ CERT_MODE \in {"either", "both", "none"}
    /\ MU_MIN_ROUND \in Nat

Question == Values \ {Mu}

\* Honest validators that signed a Nil precommit in round r.
NilPrecommitters(r) ==
    { m.s : m \in { x \in precommits : x.r = r /\ x.v = Nil } }

\* A Byzantine validator can always add a Nil precommit, so each one counts.
AxisNilQuorum(axis, q, r) ==
    Cardinality((NilPrecommitters(r) \cup Byzantine) \cap axis) >= q

RoundCertifiedFailed(r) ==
    CASE CERT_MODE = "either" -> AxisNilQuorum(Warp, qw, r) \/ AxisNilQuorum(Weft, qe, r)
      [] CERT_MODE = "both"   -> AxisNilQuorum(Warp, qw, r) /\ AxisNilQuorum(Weft, qe, r)
      [] CERT_MODE = "none"   -> TRUE

MuVotable(r) ==
    /\ r >= MU_MIN_ROUND
    /\ \A r0 \in Rounds : r0 < r => RoundCertifiedFailed(r0)

HonestPrevoteMu(n) ==
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PROPOSE"
    /\ OwnPrevote(n, r) = ABSENT
    /\ MuVotable(r)
    /\ prevotes'    = prevotes \cup {[s |-> n, r |-> r, v |-> Mu]}
    /\ pvProofHist' = [pvProofHist EXCEPT ![n][r] = -1]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PREVOTE"]
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, precommits, decided, byzPrevotes, byzPrecommits>>

HonestPrecommitMu(n) ==
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PREVOTE"
    /\ OwnPrecommit(n, r) = ABSENT
    /\ OwnPrevote(n, r) = Mu
    /\ HasPrevoteQC(r, Mu)
    /\ r > lockedRound[n]
    /\ MuVotable(r)
    /\ precommits'  = precommits \cup {[s |-> n, r |-> r, v |-> Mu]}
    /\ lockedVal'   = [lockedVal EXCEPT ![n] = Mu]
    /\ lockedRound' = [lockedRound EXCEPT ![n] = r]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PRECOMMIT"]
    /\ UNCHANGED <<curRound, prevotes, pvProofHist, decided, byzPrevotes, byzPrecommits>>

\* Canonical initial state, except that the whole Byzantine ballot is already cast.
UInit ==
    /\ curRound      = [n \in Honest |-> 0]
    /\ step          = [n \in Honest |-> "PROPOSE"]
    /\ lockedVal     = [n \in Honest |-> Nil]
    /\ lockedRound   = [n \in Honest |-> -1]
    /\ rMaxSigned    = [n \in Honest |-> -1]
    /\ prevotes      = {}
    /\ precommits    = {}
    /\ pvProofHist   = [n \in Honest |-> [r \in Rounds |-> -1]]
    /\ decided       = [n \in Honest |-> Nil]
    /\ byzPrevotes   = FullByz("prevote")
    /\ byzPrecommits = FullByz("precommit")

\* Canonical honest actions for the question; the two Mu actions for the withdrawal.
UNext ==
    \/ \E n \in Honest, v \in Question, vr \in ({-1} \cup Rounds) : HonestPrevoteValue(n, v, vr)
    \/ \E n \in Honest : HonestPrevoteNil(n)
    \/ \E n \in Honest, v \in Question : HonestPrecommitAndLock(n, v)
    \/ \E n \in Honest : HonestPrecommitNil(n)
    \/ \E n \in Honest, r \in Rounds : HonestAdvanceRound(n, r)
    \/ \E n \in Honest, r \in Rounds, v \in Values : HonestDecide(n, r, v)
    \/ \E n \in Honest : HonestPrevoteMu(n)
    \/ \E n \in Honest : HonestPrecommitMu(n)

USpec == UInit /\ [][UNext]_vars

\* What a certificate is for: a round certified failed decided nothing.
Inv_FailedRoundHasNoQC ==
    \A r \in Rounds, v \in Values :
        RoundCertifiedFailed(r) => ~HasPrecommitQC(r, v)

\* No honest validator ever votes for Mu without the certificates.
Inv_MuNeedsCertificates ==
    \A m \in prevotes \cup precommits :
        (m.v = Mu) => MuVotable(m.r)

UnaskSafety ==
    /\ TypeOK
    /\ Inv_SingleSlotUniqueness
    /\ Inv_DecideProvenance
    /\ Inv_QuorumBarrier
    /\ Inv_Agreement

\* Search aid for the full-size negative controls only. A CONSTRAINT prunes behaviours, so
\* a violation found under it is a real one; a pass under it would prove nothing.
NoHonestNilPrevote == \A m \in prevotes : m.v # Nil
NoHonestNil        == \A m \in prevotes \cup precommits : m.v # Nil

\* Honest validators on one axis are interchangeable.
HonestSymmetry == Permutations(Warp \ Byzantine) \cup Permutations(Weft \ Byzantine)
=============================================================================

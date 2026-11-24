-------------------------- MODULE WovenP2_UnaskWeak --------------------------
(*
 * Negative control for WovenP2_Unask.
 *
 * WovenP2_Unask lets an honest validator vote for the withdrawal (Mu) in round r
 * only if EVERY round below r is certified failed. This module replaces that by the
 * weaker rule a first reading suggests: only the rounds from the validator's own
 * lock round on need a certificate (an unlocked validator has lock round -1, so for
 * it the two rules agree).
 *
 * The weaker rule breaks Agreement with no faulty validator at all. A validator
 * that is locked again in a later round no longer has to show that the earlier
 * round, in which the question may have been decided, failed. The shortest trace
 * TLC finds needs four rounds; with three rounds, and with two rounds at
 * 4 Warp + 1 Weft, the two rules cannot be told apart (configs below).
 *
 * Everything else is WovenP2_Unask unchanged: same initial state, same canonical
 * actions for the question, same certificates (CERT_MODE), same invariants.
 * The variant was first written during review of the model.
 *)
EXTENDS WovenP2_Unask

MuVotableOwn(n, r) ==
    /\ r >= MU_MIN_ROUND
    /\ \A r0 \in Rounds : (r0 < r /\ r0 >= lockedRound[n]) => RoundCertifiedFailed(r0)

WeakPrevoteMu(n) ==
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PROPOSE"
    /\ OwnPrevote(n, r) = ABSENT
    /\ MuVotableOwn(n, r)
    /\ prevotes'    = prevotes \cup {[s |-> n, r |-> r, v |-> Mu]}
    /\ pvProofHist' = [pvProofHist EXCEPT ![n][r] = -1]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PREVOTE"]
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, precommits, decided, byzPrevotes, byzPrecommits>>

WeakPrecommitMu(n) ==
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PREVOTE"
    /\ OwnPrecommit(n, r) = ABSENT
    /\ OwnPrevote(n, r) = Mu
    /\ HasPrevoteQC(r, Mu)
    /\ r > lockedRound[n]
    /\ MuVotableOwn(n, r)
    /\ precommits'  = precommits \cup {[s |-> n, r |-> r, v |-> Mu]}
    /\ lockedVal'   = [lockedVal EXCEPT ![n] = Mu]
    /\ lockedRound' = [lockedRound EXCEPT ![n] = r]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PRECOMMIT"]
    /\ UNCHANGED <<curRound, prevotes, pvProofHist, decided, byzPrevotes, byzPrecommits>>

\* UNext with the two Mu actions replaced by their weak forms.
WeakNext ==
    \/ \E n \in Honest, v \in Question, vr \in ({-1} \cup Rounds) : HonestPrevoteValue(n, v, vr)
    \/ \E n \in Honest : HonestPrevoteNil(n)
    \/ \E n \in Honest, v \in Question : HonestPrecommitAndLock(n, v)
    \/ \E n \in Honest : HonestPrecommitNil(n)
    \/ \E n \in Honest, r \in Rounds : HonestAdvanceRound(n, r)
    \/ \E n \in Honest, r \in Rounds, v \in Values : HonestDecide(n, r, v)
    \/ \E n \in Honest : WeakPrevoteMu(n)
    \/ \E n \in Honest : WeakPrecommitMu(n)

WeakSpec == UInit /\ [][WeakNext]_vars
=============================================================================

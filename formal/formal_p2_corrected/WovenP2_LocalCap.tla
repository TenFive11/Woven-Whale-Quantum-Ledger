---------------------------- MODULE WovenP2_LocalCap ----------------------------
(*
 * Negative result: a cap that each validator applies on its own count.
 *
 * The canonical spec plus the proposal "a validator that has itself left K rounds
 * without deciding records the withdrawal (Mu) on its own, with no certificate".
 *   failed[n]  = number of round changes n made (each stands for one local timeout)
 *   LOCK_GUARD = TRUE adds "and I am not locked on a value" to the local rule
 * A validator that has decided casts no further votes at this height.
 *
 * TLC finds two honest validators deciding differently with no faulty validator
 * (configs localcap_*.cfg; results in formal/tlc/README.md). First written by a
 * review agent on 2026-11-23 and re-run before it was added here.
 *)
EXTENDS WovenP2_Core

CONSTANTS K, Mu, LOCK_GUARD
ASSUME Mu \in Values /\ K \in Nat /\ LOCK_GUARD \in BOOLEAN

VARIABLE failed
lvars == <<curRound, step, lockedVal, lockedRound, rMaxSigned, prevotes, precommits,
           pvProofHist, decided, byzPrevotes, byzPrecommits, failed>>

LInit == Init /\ failed = [n \in Honest |-> 0]

LBase ==
    /\ Next
    /\ \A m \in (prevotes' \ prevotes) \cup (precommits' \ precommits) : decided[m.s] = Nil
    /\ failed' = [n \in Honest |-> IF curRound'[n] > curRound[n] THEN failed[n] + 1 ELSE failed[n]]

LocalVoid(n) ==
    /\ n \in Honest
    /\ decided[n] = Nil
    /\ failed[n] >= K
    /\ (LOCK_GUARD => lockedVal[n] = Nil)
    /\ decided' = [decided EXCEPT ![n] = Mu]
    /\ UNCHANGED <<curRound, step, lockedVal, lockedRound, rMaxSigned, prevotes, precommits,
                   pvProofHist, byzPrevotes, byzPrecommits, failed>>

LNext == LBase \/ (\E n \in Honest : LocalVoid(n))
LSpec == LInit /\ [][LNext]_lvars

\* Mu is produced only by the local rule in this design: nobody votes for it.
NoMuVotes == \A m \in prevotes \cup precommits : m.v # Mu
=============================================================================

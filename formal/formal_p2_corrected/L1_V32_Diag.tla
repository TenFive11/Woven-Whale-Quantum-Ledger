------------------------- MODULE L1_V32_Diag -------------------------
(* Diagnostic wrapper for the owner-pasted L1_V32_Composed (2026-12-05), written by the controller.
   V3-T01 found that ComposedSafety fails within 3 steps: CCrash resets step to "PROPOSE" in the same
   round while the lock stays known, which breaks Core's Inv_RoundDiscipline clause for step PROPOSE
   (WovenP2_Core.tla:291-293). Core's own crash (CrashToQuarantine) instead keeps step and marks the
   lock LockedUnknown. DiagSafety checks every other conjunct of ComposedSafety unchanged, and
   Inv_RoundDiscipline in full for validators in phase "A" (active) and only its first three clauses
   for crashed or recovering ones. Nothing here edits L1_V32_Composed or WovenP2_Core. *)
EXTENDS L1_V32_Composed

RoundDisciplineCrashAware ==
    \A n \in Honest :
        /\ rMaxSigned[n] <= curRound[n]
        /\ \A m \in prevotes   : m.s = n => m.r <= rMaxSigned[n]
        /\ \A m \in precommits : m.s = n => m.r <= rMaxSigned[n]
        /\ (n \in Active /\ step[n] = "PROPOSE" /\ lockedVal[n] # LockedUnknown) =>
             /\ \A m \in prevotes   : m.s = n => m.r < curRound[n]
             /\ \A m \in precommits : m.s = n => m.r < curRound[n]

DiagSafety ==
    /\ CTypeOK
    /\ RoundDisciplineCrashAware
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

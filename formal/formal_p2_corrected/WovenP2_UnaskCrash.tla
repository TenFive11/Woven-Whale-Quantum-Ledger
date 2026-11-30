------------------------------ MODULE WovenP2_UnaskCrash ------------------------------
(*
 * Withdrawal (WovenP2_Unask) with crash and resume (2026-11-25).
 *
 * WovenP2_Unask leaves out the canonical crash actions. This module adds them back,
 * unchanged from WovenP2_Core: CrashToQuarantine forgets an honest validator's lock, and
 * ResumeIncompleteHeight rebuilds it from the validator's own highest precommit for a value
 * (Mu is a value, so a lock on the withdrawal is rebuilt like any other) and resumes in a
 * round above every round it signed in. A quarantined validator signs nothing: every honest
 * voting action, the two Mu actions included, needs lockedVal # LockedUnknown.
 * The configs set CRASH_ENABLED = TRUE; with FALSE this is WovenP2_Unask exactly.
 *)
EXTENDS WovenP2_Unask

UCNext ==
    \/ UNext
    \/ \E n \in Honest : CrashToQuarantine(n)
    \/ \E n \in Honest, r \in Rounds : ResumeIncompleteHeight(n, r)

UCSpec == UInit /\ [][UCNext]_vars
=======================================================================================

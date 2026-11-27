#!/usr/bin/env python3
"""Writes the cfg/rt*.cfg configs of WitnessRecoveryTime.tla (run from formal/witness_fence)."""
from pathlib import Path

BASE = dict(X='"A"', Liar='"C"', QUIET=4, TTL=3, SKEW=0, SPREAD=4, TMAX=4, NEED=3, MAX_REC=1,
            MAX_ADV1=0, MAX_ADV2=1, RECOVER="TRUE", RECIPIENT_GEN_CHECK="TRUE", ROSTER_ATOMIC="FALSE",
            ALLOW_REENROL="TRUE", LATE='{"c1"}')
CFGS = {
    # the oracle's conflicting start: expiry extended past the quiet period, recipient's view stale
    "rt_ctl_ttl_long_stale": (dict(TTL=9, SPREAD=2), ["NoConflictingStartsRec"]),
    # the intended bound without skew (ordinary rounds within SPREAD 2), and the boundary above it
    "rt_ttl3_q4_s0": (dict(TTL=3, SPREAD=2), ["NoConflictingStartsRec"]),
    "rt_ttl4_q4_s0": (dict(TTL=4, SPREAD=2), ["NoConflictingStartsRec"]),
    # the same bound with ordinary rounds unbounded in time (spread 4 = the horizon)
    "rt_ttl3_spread_unbounded": (dict(TTL=3, SPREAD=4), ["NoConflictingStartsRec"]),
    # the round-window bound at its edge (SPREAD 3 = QUIET - 1)
    "rt_ttl3_spread3": (dict(TTL=3, SPREAD=3), ["NoConflictingStartsRec"]),
    # with skew (every witness clock within 1 of real time): even expiry 0 fails with QUIET 4
    "rt_ttl0_q4_s1": (dict(TTL=0, SKEW=1, SPREAD=2, TMAX=3), ["NoConflictingStartsRec"]),
    # each recipient check alone
    "rt_gen_only_atomic": (dict(TTL=9, SPREAD=2, ROSTER_ATOMIC="TRUE"), ["NoConflictingStartsRec"]),
    "rt_ttl_only_nogen": (dict(TTL=3, SPREAD=2, RECIPIENT_GEN_CHECK="FALSE"), ["NoConflictingStartsRec"]),
    # no liar: long expiry, stale view, unbounded rounds
    "rt_noliar_ttl_long": (dict(TTL=9, SPREAD=4, Liar='"none"'), ["NoConflictingStartsRec"]),
    # the ordinary path alone (change 36), every start: spread 4 (unbounded), 3, 2
    "rt_adv_spread4": (dict(RECOVER="FALSE", MAX_ADV1=1, SPREAD=4), ["NoConflictingStarts"]),
    "rt_adv_spread3": (dict(RECOVER="FALSE", MAX_ADV1=1, SPREAD=3), ["NoConflictingStarts"]),
    "rt_adv_spread2": (dict(RECOVER="FALSE", MAX_ADV1=1, SPREAD=2), ["NoConflictingStarts"]),
    # both of c1's paths at the bound
    "rt_all_ttl3_spread2": (dict(TTL=3, SPREAD=2, MAX_ADV1=1), ["NoConflictingStarts"]),
    # reachability on the bound config (each must be violated)
    "rtr_recovers": (dict(TTL=3, SPREAD=2), ["NeverRecovers"]),
    "rtr_recovers_after_reenrol": (dict(TTL=3, SPREAD=2), ["NeverRecoversAfterReenrolment"]),
    "rtr_pause_after_apply": (dict(TTL=3, SPREAD=2), ["NeverStartsLongAfterApply"]),
    "rtr_backs_k": (dict(TTL=3, SPREAD=2), ["NeverBacksK"]),
}
for name, (over, invs) in CFGS.items():
    c = dict(BASE, **over)
    lines = [f"\\* {name} (written by cfg/gen_rt.py)", "SPECIFICATION Spec", "CONSTANTS"]
    lines += [f"  {k} = {v}" for k, v in c.items()]
    if not any(i == "NeverStartsLongAfterApply" for i in invs):
        lines.append("VIEW NoHistory")
    lines.append("CHECK_DEADLOCK FALSE")
    lines += ["INVARIANTS"] + [f"  {i}" for i in invs]
    Path(f"cfg/{name}.cfg").write_text("\n".join(lines) + "\n")
print(len(CFGS), "configs")

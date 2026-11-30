#!/usr/bin/env python3
"""A/B of the fixed and the adaptive base timeout (change 29) on the P5 loopback testnet.

Each run starts 4 witness daemons and 8 validator processes (4 Warp + 4 Weft, product quorum
3 + 3) with real mTLS, real SQLite signers and real Ed25519, and waits until every live
validator has committed `--heights` heights. The two arms differ only in the validators'
"adaptive_timeout" option:
  FIXED     base timeout timeout_s = 0.30 s, as in the campaigns;
  ADAPTIVE  starts at 0.30 s, then per-axis Cantelli bound (eps 0.05, k = 7.68), floor 0.05 s, ceiling 5 s.
  ADAPTIVE_K4  the same with k = 4 (Jacobson's constant; eps = 3/17), added with change 33
            (2026-11-25, open item O11); --arms selects arms (default FIXED,ADAPTIVE).
Scenarios inject one-way delays on validator-to-validator messages (harness option "net_delay",
applied by the receiver; witness exchanges are not delayed) or leave proposers dead.
Arms alternate inside every trial (A B, then B A) so drift in the machine's load hits both.

Per run it records: wall time until every live validator reached the target, per-height commit
latency at every live validator, the round each height committed in, Nil votes signed on a
timeout, round skips, the final base timeout, and conflicting commits (any two live validators
with different values at one height). A run that misses its deadline counts as not finished.
The comparison of arms uses one number per run (the median per-height latency over heights
1..H-1), with a two-sided exact Mann-Whitney test over the runs.

What it does not show: anything about a real WAN (delays are injected sleeps on one machine,
TCP and TLS run over loopback), throughput, or other validator counts.

    python3 -I docs/research/probes/timeout-ab/timeout_ab.py --trials 5 --heights 8 --out <dir>
(results of 2026-11-25: summary.json, runs.jsonl and ab.log beside this file)
Stdlib only, plus the openssl CLI used by the testnet's PKI.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "verification"))   # <repo>/verification
import run_p5_multiheight_testnet as m  # noqa: E402

VIDS = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
ROSTER = m.Roster("woven.p5", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
BASE_TIMEOUT_S = 0.30
ADAPTIVE = {"floor_s": 0.05, "ceiling_s": 5.0, "eps": 0.05, "alpha": 0.125, "warmup": 4}
ARM_CFG = {"FIXED": None, "ADAPTIVE": ADAPTIVE, "ADAPTIVE_K4": dict(ADAPTIVE, eps=3.0 / 17.0)}

SCENARIOS: Dict[str, Dict[str, Any]] = {
    "LAN": {"net_delay": None, "dead": ()},
    "DEAD_PROPOSERS": {"net_delay": None, "dead": ("w3", "e3")},
    "WAN_UNIFORM_60": {"net_delay": {"intra_ms": 60, "cross_ms": 60, "jitter_ms": 20}, "dead": ()},
    "WAN_SPLIT_10_90": {"net_delay": {"intra_ms": 10, "cross_ms": 90, "jitter_ms": 30}, "dead": ()},
    "WAN_HEAVY_180": {"net_delay": {"intra_ms": 180, "cross_ms": 180, "jitter_ms": 60}, "dead": ()},
    "SPIKE_20_TO_160": {"net_delay": {"intra_ms": 20, "cross_ms": 20, "jitter_ms": 5, "steps": [[8.0, 8.0]]},
                        "dead": ()},
}


def mann_whitney_exact(a: List[float], b: List[float]) -> Tuple[float, float]:
    """U statistic of a and the exact two-sided p-value by enumerating every split of the pooled
    runs (ties count one half). Small samples only."""
    pooled = a + b
    n_a = len(a)

    def u_of(xs: List[float], ys: List[float]) -> float:
        return sum(1.0 if x > y else 0.5 if x == y else 0.0 for x in xs for y in ys)

    u_obs = u_of(a, b)
    centre = n_a * len(b) / 2.0
    extreme = total = 0
    for idx in itertools.combinations(range(len(pooled)), n_a):
        xs = [pooled[i] for i in idx]
        ys = [pooled[i] for i in range(len(pooled)) if i not in idx]
        total += 1
        if abs(u_of(xs, ys) - centre) >= abs(u_obs - centre) - 1e-12:
            extreme += 1
    return u_obs, extreme / total


def one_run(root: Path, scenario: str, arm: str, heights: int, deadline_s: float) -> Dict[str, Any]:
    spec = SCENARIOS[scenario]
    live = tuple(v for v in VIDS if v not in spec["dead"])
    extra: Dict[str, Any] = {"max_runtime_s": (deadline_s + 10.0) * m.TIME_SCALE}
    if spec["net_delay"] is not None:
        extra["net_delay"] = dict(spec["net_delay"], seed=hashlib.sha256(str(root).encode()).hexdigest()[:8])
    if ARM_CFG[arm] is not None:
        a_cfg = ARM_CFG[arm]
        extra["adaptive_timeout"] = dict(a_cfg, floor_s=a_cfg["floor_s"] * m.TIME_SCALE,
                                         ceiling_s=a_cfg["ceiling_s"] * m.TIME_SCALE)
    rig = m.TestnetRig(root, VIDS)
    try:
        wit_eps = rig.start_witnesses()
        h_vals = {h: f"blk_h{h}_{scenario.lower()}" for h in range(heights)}
        t0 = time.monotonic()
        for v in live:
            rig.start_validator(v, wit_eps, {1: ROSTER}, h_vals, target_heights=heights,
                                timeout_s=BASE_TIMEOUT_S, extra_cfg=extra)
        finished = m._wait_for_condition(
            lambda: all((st := rig.read_status(v)) is not None and st.get("height") == heights for v in live),
            timeout_s=deadline_s)
        wall_s = time.monotonic() - t0
        statuses = {v: rig.read_status(v) or {} for v in live}
    finally:
        rig.stop_all()
    conflicts = 0
    rounds: Dict[int, int] = {}
    for h in range(heights):
        vals = {st["commits"][str(h)]["value"] for st in statuses.values() if str(h) in st.get("commits", {})}
        conflicts += max(0, len(vals) - 1)
        rs = [st["commits"][str(h)]["round"] for st in statuses.values() if str(h) in st.get("commits", {})]
        if rs:
            rounds[h] = max(rs)
    lat_by_h: Dict[int, List[float]] = {}
    for st in statuses.values():
        for h, ms in enumerate(st.get("metrics", {}).get("commit_latencies_ms", [])):
            lat_by_h.setdefault(h, []).append(ms)
    steady = [ms for h, xs in lat_by_h.items() if h >= 1 for ms in xs]
    mt = [st.get("metrics", {}) for st in statuses.values()]
    return {
        "scenario": scenario, "arm": arm, "finished": finished, "wall_s": round(wall_s, 3),
        "conflicting_commits": conflicts,
        "heights_committed_min": min((st.get("height", 0) for st in statuses.values()), default=0),
        "commit_round_by_height": rounds,
        "heights_needing_a_later_round": sum(1 for r in rounds.values() if r > 0),
        "median_latency_ms_h1_on": round(statistics.median(steady), 2) if steady else None,
        "p90_latency_ms_h1_on": round(m._percentile(steady, 90), 2) if steady else None,
        "latency_ms_by_height": {h: sorted(xs) for h, xs in sorted(lat_by_h.items())},
        "nil_votes_on_timeout": sum(x.get("timeouts", 0) for x in mt),
        "round_skips": sum(x.get("round_skips", 0) for x in mt),
        "final_base_timeout_s": sorted(x.get("timeout_base_s", BASE_TIMEOUT_S * m.TIME_SCALE) for x in mt),
        "quarantined": sum(1 for st in statuses.values() if st.get("quarantined")),
    }


def summarise(runs: List[Dict[str, Any]], arm_names: Tuple[str, ...] = ("FIXED", "ADAPTIVE")) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for sc in dict.fromkeys(r["scenario"] for r in runs):
        arms: Dict[str, Any] = {}
        per_run: Dict[str, List[float]] = {}
        for arm in arm_names:
            rs = [r for r in runs if r["scenario"] == sc and r["arm"] == arm]
            meds = [r["median_latency_ms_h1_on"] for r in rs if r["finished"] and r["median_latency_ms_h1_on"] is not None]
            per_run[arm] = meds
            arms[arm] = {
                "runs": len(rs), "finished": sum(r["finished"] for r in rs),
                "conflicting_commits": sum(r["conflicting_commits"] for r in rs),
                "median_of_run_medians_ms": round(statistics.median(meds), 1) if meds else None,
                "run_medians_ms": meds,
                "median_wall_s": round(statistics.median(r["wall_s"] for r in rs), 2) if rs else None,
                "nil_votes_on_timeout_per_run": [r["nil_votes_on_timeout"] for r in rs],
                "heights_needing_a_later_round_per_run": [r["heights_needing_a_later_round"] for r in rs],
            }
        entry: Dict[str, Any] = {"arms": arms}
        for arm in arm_names:
            if arm == "FIXED" or not (per_run.get("FIXED") and per_run.get(arm)):
                continue
            u, p = mann_whitney_exact(per_run[arm], per_run["FIXED"])
            f, a = arms["FIXED"]["median_of_run_medians_ms"], arms[arm]["median_of_run_medians_ms"]
            key = "adaptive_vs_fixed" if arm == "ADAPTIVE" else f"{arm.lower()}_vs_fixed"
            entry[key] = {"median_change_pct": round(100.0 * (a - f) / f, 1) if f else None,
                          "mann_whitney_u": u, "p_two_sided_exact": round(p, 4)}
        out[sc] = entry
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--trials", type=int, default=3)
    ap.add_argument("--heights", type=int, default=8)
    ap.add_argument("--deadline-s", type=float, default=90.0)
    ap.add_argument("--scenarios", default=",".join(SCENARIOS))
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--arms", default="FIXED,ADAPTIVE")
    args = ap.parse_args(argv)
    scenarios = [s for s in args.scenarios.split(",") if s]
    unknown = [s for s in scenarios if s not in SCENARIOS]
    if unknown:
        ap.error(f"unknown scenarios: {unknown}")
    arm_names = tuple(a for a in args.arms.split(",") if a)
    if "FIXED" not in arm_names or any(a not in ARM_CFG for a in arm_names):
        ap.error(f"--arms must include FIXED and name only {sorted(ARM_CFG)}")
    args.out.mkdir(parents=True, exist_ok=True)
    runs: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        for trial in range(args.trials):
            for sc in scenarios:
                order = arm_names if trial % 2 == 0 else tuple(reversed(arm_names))
                for arm in order:
                    r = one_run(Path(tmp) / f"t{trial}_{sc}_{arm}", sc, arm, args.heights, args.deadline_s)
                    r["trial"] = trial
                    runs.append(r)
                    print(f"trial={trial} {sc:16s} {arm:8s} finished={r['finished']} wall={r['wall_s']:6.2f}s "
                          f"med={r['median_latency_ms_h1_on']} p90={r['p90_latency_ms_h1_on']} "
                          f"nil_to={r['nil_votes_on_timeout']} later_rounds={r['heights_needing_a_later_round']} "
                          f"conflicts={r['conflicting_commits']} base={r['final_base_timeout_s'][:1]}..",
                          flush=True)
                    (args.out / "runs.jsonl").open("a", encoding="utf-8").write(json.dumps(r, sort_keys=True) + "\n")
    result = {
        "suite": "WOVEN_P5_TIMEOUT_AB_LOOPBACK",
        "harness": {"usable_cpus": m._usable_cpus(), "time_scale": m.TIME_SCALE, "trials": args.trials,
                    "heights": args.heights, "base_timeout_s": BASE_TIMEOUT_S, "adaptive": ADAPTIVE, "arms": {a: ARM_CFG[a] for a in arm_names},
                    "scenarios": {s: SCENARIOS[s] for s in scenarios}},
        "summary": summarise(runs, arm_names),
        "all_conflicting_commits": sum(r["conflicting_commits"] for r in runs),
        "all_finished": all(r["finished"] for r in runs),
    }
    raw = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (args.out / "summary.json").write_bytes(raw)
    print(json.dumps(result["summary"], indent=1, sort_keys=True))
    print(f"summary.json SHA-256 {hashlib.sha256(raw).hexdigest()}")
    return 0 if result["all_conflicting_commits"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

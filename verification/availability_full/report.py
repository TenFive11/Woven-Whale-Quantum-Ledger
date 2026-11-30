#!/usr/bin/env python3
"""Print (and optionally write as JSON) the O13-F scenario tables.

    nice -n 19 python3 -I verification/availability_full/report.py [--ids a,b] [--json out.json]

Every number is modeled at illustrative rates, not measured. Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from fractions import Fraction
from pathlib import Path
from typing import Dict, List, Optional, Sequence

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from availability_full import LABEL, VERSION  # noqa: E402
    from availability_full import scenarios as SC  # noqa: E402
else:
    from . import LABEL, VERSION
    from . import scenarios as SC

NOTES = (
    "All rates are illustrative model parameters; every number is " + LABEL + ". "
    "Note that structural availability is not consensus liveness: Live (>= 3 of 4 Warp up, >= 3 of 4 "
    "Weft up, >= 3 of 4 witnesses Healthy) is necessary for progress, not sufficient. "
    "P(N_U >= 2) is a stationary occupancy, not a fork probability. "
    "Crash rates are not compromise rates; custody compromise is a separate adversarial model. "
    "A_system and A_system_apparent come from Gauss-Seidel on the full chain; A_W, A_E, A_F, "
    "A_apparent, P(N_U >= 2) and the quorum restore times are exact (Fraction) on the projections."
)


def _jsonable(x: object) -> object:
    if isinstance(x, Fraction):
        return f"{x.numerator}/{x.denominator}"
    if isinstance(x, dict):
        return {str(k): _jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_jsonable(v) for v in x]
    if isinstance(x, float) and x != x:
        return None
    return x


def row_record(r: Dict[str, object]) -> Dict[str, object]:
    """A JSON-safe copy of one scenario result; exact values become "n/d" strings."""
    return _jsonable(r)  # type: ignore[return-value]


def format_table(rows: Sequence[Dict[str, object]]) -> str:
    out: List[str] = [f"O13-F scenario tables ({LABEL})", ""]
    group = None
    for r in rows:
        if r.get("group") != group:
            group = r.get("group")
            out.append(f"== {group} ==")
            out.append(f"{'id':28} {'A_system':>15} {'A_W':>15} {'A_E':>15} {'A_F=A_honest':>15} "
                       f"{'A_apparent':>15} {'P(N_U>=2)':>10} {'down h/yr':>9} {'T_restore':>9} "
                       f"{'T_4Q':>8} {'sweeps':>6} {'res_L1':>8}")
        wq = r["witness_quorum"]
        d = r["diagnostics"]
        out.append(f"{str(r['id']):28} {r['A_system']:15.12f} {r['A_W']:15.12f} {r['A_E']:15.12f} "
                   f"{r['A_F']:15.12f} {r['A_apparent']:15.12f} {r['P_NU_ge_2']:10.3e} "
                   f"{r['down_hours_per_year']:9.3f} {wq['mean_restore_hours']:9.2f} "  # type: ignore[index]
                   f"{wq['restore_from_4Q_hours']:8.2f} {d['sweeps']:6d} {d['residual_l1']:8.1e}")  # type: ignore[index]
    out.append("")
    out.append("T_restore: stationary mean time to restore a 3-of-4 witness quorum (exact); T_4Q: expected time "
               "from all four witnesses quarantined, failures active (exact).")
    return "\n".join(out)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ids", help="comma-separated scenario ids (default: all)")
    ap.add_argument("--json", help="write the results as JSON to this path")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    ids = None
    if args.ids:
        ids = tuple(x.strip() for x in args.ids.split(",") if x.strip())
        unknown = [x for x in ids if x not in SC.SCENARIO_IDS]
        if unknown:
            ap.error(f"unknown scenario ids {unknown}; known: {', '.join(SC.SCENARIO_IDS)}")
    t0 = time.perf_counter()
    progress = None if args.quiet else (lambda s: print(s, file=sys.stderr, flush=True))
    rows = SC.run_all(ids, progress)
    data = {
        "label": LABEL, "version": VERSION, "notes": NOTES,
        "base_rates_per_hour": {"lam_v": "1/990", "mu_v": "1/10", "lam_f": "1/990", "mu_f": "1/10",
                                "kappa": "1/8760", "nu": "1/24", "kappa_D": "0", "eta (extended)": "1/87600",
                                "delta (extended)": "1/720"},
        "python": platform.python_version(),
        "seconds": time.perf_counter() - t0,
        "rows": [row_record(r) for r in rows],
    }
    if args.json:
        Path(args.json).write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    if not args.quiet:
        print(format_table(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())

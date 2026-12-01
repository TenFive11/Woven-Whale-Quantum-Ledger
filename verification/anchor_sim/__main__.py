"""Print the explored-state counts for the stated schedules and the negative controls.

    cd "$(mktemp -d)" && nice -n 19 python3 -I <repo>/verification/anchor_sim [--quick]

Exit status 0 iff every correct configuration violates nothing and every control violates its
intended property. Labels: "Model-checked within bounds (simulator, exhaustive over the stated
schedules)". Stdlib only. Never run with -O.
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import anchor_sim as sim  # noqa: E402

LABEL = "Model-checked within bounds (simulator, exhaustive over the stated schedules)"


def main(argv) -> int:
    schedules = sim.SCHEDULES[:1] if "--quick" in argv else sim.SCHEDULES
    ok = True
    print(f"AdvanceAnchor simulator. {LABEL}.")
    for h, k in schedules:
        for name, overrides, prop in [("correct", {}, None)] + [
                (f"control ({n})", o, p) for n, (_d, o, p) in sorted({**sim.ALL_CONTROLS, **sim.ROUND2_CONTROLS}.items())]:
            cfg = sim.Config(handles=h, attempts=k, **overrides)
            t0 = time.monotonic()
            res = sim.explore(cfg)
            if prop is None:
                good = not res.violations
            else:
                good = res.violations.get(prop, 0) > 0
            ok &= good
            print(f"{'ok  ' if good else 'FAIL'} {name:12} {sim.describe(cfg)}: states={res.states} "
                  f"transitions={res.transitions} terminal={res.terminals} signatures={res.signatures} "
                  f"violations={res.violations} ({time.monotonic() - t0:.1f} s)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

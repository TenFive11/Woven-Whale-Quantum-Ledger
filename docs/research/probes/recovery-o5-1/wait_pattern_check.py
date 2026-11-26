#!/usr/bin/env python3
"""O5.1 availability target: do the crash matrix's exact-target waits all match the recovery pattern?

The proposed recovery (docs/superpowers/specs/2026-11-26-o5-1-recovery-design.md) applies only when a
signer's start-up answers are exactly: its recorded state R from two witnesses, its own journalled
request J (ahead of R) from one, and one witness silent; nothing else. This reads the committed
crash-matrix log, whose EXACT-TARGET WAIT lines give, per stop, the exact count of each target and
the name of the witness that was down ("deadN"), and checks every wait against that pattern.

What the log cannot show, and this script therefore does not claim: that the witnesses were
anchored (the crash matrix runs unanchored witnesses; the rule requires anchored ones), and the
signatures and generations of the answers. Those are preconditions the rule checks at run time.

    python3 -I docs/research/probes/recovery-o5-1/wait_pattern_check.py <crash matrix log>
"""
from __future__ import annotations

import ast
import json
import re
import sys

LINE = re.compile(r"^EXACT-TARGET WAIT (?P<name>\S+) \((?P<sid>s\d+)\): life2 (?P<held>\{.*\})$")


def ahead(j: list, r: list) -> bool:
    """j is ahead of r in the witness order: height and seq each no lower, not both equal."""
    return j[0] >= r[0] and j[1] >= r[1] and (j[0], j[1]) != (r[0], r[1])


def check(name: str, held: dict) -> str:
    dead = [p for p in name.split("/") if p.startswith("dead")]
    if len(dead) != 1:
        return f"not one silent witness ({dead})"
    if len(held) != 2 or sorted(held.values()) != [1, 2]:
        return f"counts are not exactly 2 and 1: {sorted(held.values())}"
    targets = {count: json.loads(t) for t, count in held.items()}
    r, j = targets[2], targets[1]
    if sum(held.values()) + 1 != 4:
        return "the answers and the silent witness are not the four witnesses"
    if not ahead(j, r):
        return f"the once-held target {j[:2]} is not ahead of the twice-held one {r[:2]}"
    return ""


def main() -> int:
    rows = 0
    bad = 0
    with open(sys.argv[1], encoding="utf-8") as f:
        for line in f:
            m = LINE.match(line.rstrip("\n"))
            if not m:
                continue
            rows += 1
            why = check(m["name"], ast.literal_eval(m["held"]))
            if why:
                bad += 1
                print(f"NO MATCH {m['name']} ({m['sid']}): {why}")
            else:
                print(f"match    {m['name']} ({m['sid']})")
    print(f"\n{rows - bad} of {rows} exact-target waits match the recovery pattern (R twice, J once and ahead, one silent)")
    return 0 if rows and not bad else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Summarise a TLC counterexample from a results/*.out log: one line per state, the action and the
variables that changed (shortened). Used to read the WitnessRecoveryTime.tla traces.

usage: python3 -I formal/witness_fence/trace_summary.py <results/x.out> [var ...]
"""
from __future__ import annotations

import re
import sys

KEEP = ("now", "lc", "st", "rep", "start", "via", "cview", "rview", "reenrolled", "seedq", "run2", "down", "chal", "ex")


def main() -> int:
    txt = open(sys.argv[1], encoding="utf-8").read()
    keep = tuple(sys.argv[2:]) or KEEP
    parts = re.split(r"\nState (\d+): <(\w+)[^>]*>\n", txt)
    if len(parts) < 4:
        print("no counterexample in this log")
        return 1
    prev: dict = {}
    for i in range(1, len(parts), 3):
        n, act, body = parts[i], parts[i + 1], parts[i + 2]
        body = body.split("\n\n")[0]
        cur = {m.group(1): " ".join(m.group(2).split())
               for m in re.finditer(r"^/\\ (\w+) = (.*?)(?=^/\\ |\Z)", body, re.S | re.M)}
        diff = {k: v for k, v in cur.items() if k in keep and prev.get(k) != v}
        print(f"{n:>3} {act:<12} " + "; ".join(f"{k}={v[:140]}" for k, v in diff.items()))
        prev = cur
    return 0


if __name__ == "__main__":
    sys.exit(main())

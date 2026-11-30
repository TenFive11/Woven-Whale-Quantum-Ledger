#!/usr/bin/env python3
"""For named crash-matrix stops, print from results.json files (written by crash_matrix.py in its
workdir): life 1's witness replies per ADVANCE request (true = a receipt, false = none; witness
order wit1..wit4) and life 2's start-up outcome. A witness with no receipt for a request either
was down, refused it, or was skipped as still busy with an earlier exchange (change 26).

usage: python3 -I life1_replies.py <label>=<results.json> ... -- <stop name> ...
"""
from __future__ import annotations

import json
import sys

args = sys.argv[1:]
cut = args.index("--")
runs = [a.split("=", 1) for a in args[:cut]]
stops = args[cut + 1:]
for label, path in runs:
    results = {r["name"]: r for r in json.load(open(path))}
    for name in stops:
        c = results[name]
        l1 = [e["ok"] for e in c["lives"][0]["events"] if e["event"] == "advance_replies"]
        req = [e["payload"]["height"] for e in c["lives"][0]["events"] if e["event"] == "advance_request"]
        op = next(e for e in c["lives"][1]["events"] if e["event"] == "open")
        held = (op.get("wait_diag") or {}).get("held_targets")
        print(f"{label}  {name} ({c['sid']})")
        for h, ok in zip(req, l1):
            print(f"    life 1, request for height {h}: receipts {ok}")
        print(f"    life 2: recovery_resumed={op.get('recovery_resumed') is not None} "
              f"quarantined={op['quarantined']} wait held_targets counts={sorted(held.values()) if held else None}")

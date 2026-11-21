#!/usr/bin/env python3
"""Compare honest-state projections of two TLC state dumps.

Usage: project_dump.py <correct-ids-comma-sep> <orig.dump> <reduced.dump>

A state's honest projection is (round, lockedVal, lockedRound, decidedVal,
honest prevotes, honest precommits). Messages whose src is not a correct
process are dropped. Exits 0 iff both dumps yield the same projection set.
"""

import re
import sys

STATE_HDR = re.compile(r"^State \d+:")
VAR_LINE = re.compile(r"^/\\ (\w+) = (.*)$")
RECORD = re.compile(r"\[([^\[\]]*)\]")
FIELD = re.compile(r'(\w+) \|-> ("[^"]*"|-?\d+)')
MSG_VARS = ("prevotes", "precommits")
SCALAR_VARS = ("round", "lockedVal", "lockedRound", "decidedVal")


def parse_states(path):
    states, cur, last = [], None, None
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if STATE_HDR.match(line):
                if cur is not None:
                    states.append(cur)
                cur, last = {}, None
                continue
            if cur is None:
                continue
            m = VAR_LINE.match(line)
            if m:
                last = m.group(1)
                cur[last] = m.group(2).strip()
            elif last is not None and line.strip():
                cur[last] += " " + line.strip()  # wrapped value continuation
    if cur is not None:
        states.append(cur)
    return states


def honest_msgs(value, correct):
    out = []
    for rec in RECORD.findall(value):
        fields = dict(FIELD.findall(rec))
        if set(fields) != {"src", "r", "v"}:
            raise ValueError(f"unexpected message record: [{rec}]")
        if fields["src"].strip('"') in correct:
            out.append((fields["src"], fields["r"], fields["v"]))
    return tuple(sorted(out))


def projections(path, correct):
    states = parse_states(path)
    proj = set()
    for st in states:
        missing = [v for v in SCALAR_VARS + MSG_VARS if v not in st]
        if missing:
            raise ValueError(f"{path}: state missing {missing}")
        proj.add(
            tuple(st[v] for v in SCALAR_VARS)
            + tuple(honest_msgs(st[v], correct) for v in MSG_VARS)
        )
    return len(states), proj


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    correct = set(sys.argv[1].split(","))
    n_o, p_o = projections(sys.argv[2], correct)
    n_r, p_r = projections(sys.argv[3], correct)
    print(f"original: {n_o} states -> {len(p_o)} honest projections")
    print(f"reduced:  {n_r} states -> {len(p_r)} honest projections")
    print(f"only in original: {len(p_o - p_r)}   only in reduced: {len(p_r - p_o)}")
    for label, diff in (("orig-only", p_o - p_r), ("red-only", p_r - p_o)):
        for item in sorted(diff)[:3]:
            print(f"  {label}: {item}")
    sys.exit(0 if p_o == p_r else 1)


if __name__ == "__main__":
    main()

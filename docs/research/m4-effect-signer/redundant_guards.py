#!/usr/bin/env python3
"""Remove each probe-classified signer guard and search again (research probe).

    python3 -I docs/research/m4-effect-signer/redundant_guards.py <verification dir> <empty temp dir>

The cases are the guards that effect_signer.GUARDS classifies as "probe:<case>". For each case,
the probe copies verification/m4_signer and verification/ed25519_strict into its
own directory under the temp dir, deletes one guard from the copy of effect_signer.py by exact text
replacement (the text must occur once), and runs the complete unmutated three-round search on the
copy. Each of these guards refuses steps in the unmutated search (the suite checks its refusal
count). Removing one either lets the search take steps it refused before, or leaves a later guard
to refuse the same steps; the record's state and refusal counts show which.

A control run, "control", searches an unmodified copy first, so that every case can be compared
with a baseline from the same code. Each run prints one JSON record: the case, the guard code,
the text replaced, the configuration (rounds, values, no mutation), the SHA-256 of the modified
copy and of the monitor's files (search.py, abstract_core.py, receipts.py), sys.flags.optimize, distinct states, generated states
(the initial state plus one per edge, duplicates included), whether the queue was exhausted, the
monitor checks applied (search.CHECKS), the violations found, the refusal counts, the seconds
taken and the run's exit status. A case also records:
- guard_trigger_count: the guard's refusals in the control;
- baseline_distinct_states and distinct_state_delta, against the control;
- guard_passes: the steps that reached the removed refusal, split into
  transitions_enabled_by_removal (the step then completed) and passes_refused_by_a_later_guard;
- classification, one of four kinds kept apart: detected mutant (a violation), vacuous (the guard
  is never exercised), behaviourally redundant within the explored configuration (no transition
  enabled and no new state), or invariant-preserving survivor (behaviour changes and the checks
  still hold).

A case with no violation is a surviving mutant: within these bounds no check sees a difference.
That is not proof of redundancy. It may come from genuine redundancy, overlapping enforcement,
restricted reachability or a check that does not discriminate; the README says, per guard, which
retained mechanisms it rests on (Argued). The repository's files are not changed.
Cases run one after another, each in its own process: the largest searches need most of the
memory of a 16 GB machine, and two at once were killed for lack of it.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

# The removed refusal becomes "_probe_pass()", a call that records the pass, so the probe can
# count the steps that reach it: those that then complete (transitions the guard used to refuse) and those that a later
# guard refuses.
PROBE_HOOK = """

_PROBE_HIT = [False]


def _probe_pass() -> None:
    _PROBE_HIT[0] = True
"""
EFFECTS = ("admit", "persist_intent", "attest", "persist_slot", "release", "advance", "duplicate_completion")

CASES = {
    "nil_with_proof": ('raise Refused("NIL_WITH_PROOF")', "_probe_pass()"),
    "precommit_with_proof": ('raise Refused("PRECOMMIT_WITH_PROOF")', "_probe_pass()"),
    "precommit_unlock_mismatch": ('raise Refused("PRECOMMIT_UNLOCK_PREVOTE_MISMATCH")', "_probe_pass()"),
    "nothing_to_release": ('raise Refused("NOTHING_TO_RELEASE")', "_probe_pass()"),
}

CONTROL = "control"  # the unmodified copy


def run_case(name: str, root: Path) -> None:
    sys.path.insert(0, str(root))
    from m4_signer import search  # noqa: E402  (the modified copy)
    from m4_signer import effect_signer as es  # noqa: E402
    old, new = CASES.get(name, (None, None))
    passes = {"enabled": 0, "refused_later": 0}
    if old is not None:
        def wrap(fn):
            def step(*args, **kwargs):
                es._PROBE_HIT[0] = False
                try:
                    out = fn(*args, **kwargs)
                except es.Refused:
                    if es._PROBE_HIT[0]:
                        passes["refused_later"] += 1
                    raise
                if es._PROBE_HIT[0]:
                    passes["enabled"] += 1
                return out
            return step
        for effect in EFFECTS:
            setattr(es, effect, wrap(getattr(es, effect)))
    monitor = {f: hashlib.sha256((root / "m4_signer" / f).read_bytes()).hexdigest()
               for f in ("search.py", "abstract_core.py", "receipts.py")}
    cfg = search.Config(rounds=(0, 1, 2))
    copy = (root / "m4_signer" / "effect_signer.py").read_bytes()
    t = time.time()
    r = search.explore(cfg)
    record = {
        "case": name,
        "guard": re.fullmatch(r'raise Refused\("([A-Z_]+)"\)', old).group(1) if old else None,
        "replaced": [old, new] if old else None,
        "config": {"rounds": list(cfg.rounds), "values": list(cfg.values), "mutation": None},
        "copy_sha256": hashlib.sha256(copy).hexdigest(),
        "distinct_states": r.states,
        "generated_states": r.edges + 1,
        "queue_exhausted": r.complete,
        "checks": list(search.CHECKS),
        "monitor_sha256": monitor,
        "python_optimize": sys.flags.optimize,
        "guard_passes": None if old is None else passes["enabled"] + passes["refused_later"],
        "transitions_enabled_by_removal": None if old is None else passes["enabled"],
        "passes_refused_by_a_later_guard": None if old is None else passes["refused_later"],
        "violations": sorted(r.violations),
        "refusals": dict(sorted(r.refusals.items())),
        "seconds": round(time.time() - t),
    }
    print(json.dumps(record, sort_keys=True), flush=True)


def classify(record: dict) -> str:
    """The four outcomes, kept apart (never collapsed into one score)."""
    if record["violations"]:
        return "detected mutant"
    if record["guard_trigger_count"] == 0:
        return "vacuous: the guard is never exercised"
    if record["transitions_enabled_by_removal"] == 0 and record["distinct_state_delta"] == 0:
        return "behaviourally redundant within the explored configuration"
    return "invariant-preserving survivor: behaviour changes, the checks still hold"


def prepare(name: str, verification: Path, tmp: Path) -> Path:
    root = tmp / name
    ignore = shutil.ignore_patterns("__pycache__")
    shutil.copytree(verification / "m4_signer", root / "m4_signer", ignore=ignore)
    shutil.copytree(verification / "ed25519_strict", root / "ed25519_strict", ignore=ignore)
    if name == CONTROL:
        return root
    target = root / "m4_signer" / "effect_signer.py"
    old, new = CASES[name]
    text = target.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise SystemExit(f"{name}: the guard text occurs {text.count(old)} times, expected once")
    target.write_text(text.replace(old, new) + PROBE_HOOK, encoding="utf-8")
    return root


def main(argv: list) -> int:
    if len(argv) == 4 and argv[1] == "--case":
        run_case(argv[2], Path(argv[3]))
        return 0
    if len(argv) != 3:
        raise SystemExit(__doc__)
    verification, tmp = Path(argv[1]).resolve(), Path(argv[2]).resolve()
    failed = False
    control = None
    for name in (CONTROL, *CASES):
        root = prepare(name, verification, tmp)
        p = subprocess.run([sys.executable, "-I", __file__, "--case", name, str(root)],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
        try:
            record = json.loads(p.stdout)
        except ValueError:
            record = {"case": name, "output": p.stdout}
        record["exit"] = p.returncode
        if name == CONTROL:
            control = record
        elif control is not None and "distinct_states" in record:
            record["baseline_distinct_states"] = control["distinct_states"]
            record["distinct_state_delta"] = record["distinct_states"] - control["distinct_states"]
            record["guard_trigger_count"] = control["refusals"].get(record["guard"], 0)
            record["classification"] = classify(record)
        print(json.dumps(record, sort_keys=True), flush=True)
        failed |= p.returncode != 0 or bool(record.get("violations", True))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

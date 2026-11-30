#!/usr/bin/env python3
"""Why each O5.1 mutation is caught: build every mutation of verification/test_p5_recovery_o5_1.py's
MUTATIONS on a given runner (normally the oracle), run its target tests, and print each failure's
assertion. Then rerun the TTL mutation's target scenario and print what the first copy did.

usage: python3 -I mutation_report.py <repo root> <runner dir (holds run_p5_multiheight_testnet.py)> <work dir>
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT, RUNNER, WORK = (Path(a).resolve() for a in sys.argv[1:4])
os.environ["O51_MODULE_DIR"] = str(RUNNER)
sys.path.insert(0, str(ROOT / "verification"))
import test_p5_recovery_o5_1 as t  # noqa: E402

TEST = ROOT / "verification" / "test_p5_recovery_o5_1.py"

INSPECT = r'''
import sys, unittest
sys.path.insert(0, sys.argv[1])
import test_p5_recovery_o5_1 as t
class X(t.CrossGenerationTest):
    def test_x(self):
        box = self.run_copy1(liar_at_c=True, deliver="after", b_view="stale")
        print("  B's reply to the delayed request:", t.error_of(box["b_late"]["raw"]) or "a receipt")
        print("  copy1:", box.get("copy1"), "| its settle:", box.get("copy1_error", box.get("copy1_settled")))
        print("  copy1 signatures:", len(self.sigs_of("copy1")), "| copy2's K:", box.get("copy2_k"),
              "| copy2 signatures (hs, honest holders):", [(x["hs"], x["holders"]) for x in self.sigs_of("copy2")])
        print("  copy1's ADVANCE replies at settle:",
              [(e["w"], (e["resp"] or {}).get("error") or "receipt") for e in self.ops("copy1", "ADVANCE")])
        self.assert_no_conflict()
        print("  NoConflict over the emitted signatures holds")
unittest.TextTestRunner(verbosity=0, stream=open("/dev/null", "w")).run(unittest.defaultTestLoader.loadTestsFromName("test_x", X))
'''


def main() -> int:
    for name, (hook, replacement, tests) in t.MUTATIONS.items():
        d = WORK / name
        t.mutate(RUNNER, d, hook, replacement)
        print(f"== {name}: {replacement.strip()}")
        p = subprocess.run([sys.executable, "-I", str(TEST), *tests], env=dict(os.environ, O51_MODULE_DIR=str(d)),
                           capture_output=True, text=True, timeout=1800)
        for line in p.stderr.splitlines():
            if line.startswith(("FAIL:", "ERROR:", "AssertionError", "Ran ", "FAILED", "OK")):
                print("  " + line[:300])
    print("== challenge_ttl: what the first copy did")
    p = subprocess.run([sys.executable, "-I", "-c", INSPECT, str(ROOT / "verification")],
                       env=dict(os.environ, O51_MODULE_DIR=str(WORK / "challenge_ttl")), capture_output=True, text=True, timeout=600)
    print(p.stdout.rstrip())
    return 0


if __name__ == "__main__":
    sys.exit(main())

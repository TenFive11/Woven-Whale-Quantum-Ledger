#!/usr/bin/env python3
"""A whole-cluster crash at the moment a height commits, then a restart of all eight validators.

usage: python3 -I cluster_crash_at_commit.py <verification dir> <workdir> resumed|recorded

The state before the crash is one an honest run reaches, and it is produced by real signer
processes against the real witness daemons (crash_driver.py):
  * all eight validators prevoted and precommitted (locked) BLK0 in round 0 of height 0;
  * w1 and w2 assembled the commit certificate and began their height advance:
      resumed  - they were SIGKILLed with the advance journalled and two witnesses holding it;
      recorded - (control) they recorded the advance before the crash;
  * the other six stopped before they processed the certificate.
Then all eight are started as real validator nodes (the module's --validator entry point) and get
20 s (times the harness scale). Honest outcome: w1 and w2 are at height 1 and rebroadcast the commit certificate, the other
six take it, and the chain goes on to the target height 3.
Exits 0 if all eight reach the target height, 1 if not.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
MOD = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(MOD))
import run_p5_multiheight_testnet as m  # noqa: E402

VIDS = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
R1 = m.Roster("woven.rec", 1, VIDS[:4], VIDS[4:])
HV = {0: "BLK0", 1: "BLK1", 2: "BLK2"}
TARGET = 3


def main() -> int:
    root, mode = Path(sys.argv[2]).resolve(), sys.argv[3]
    rig = m.TestnetRig(root, VIDS)
    try:
        eps = rig.start_witnesses()
        for v in VIDS:
            key, crt, _ = rig.pki.validator_certs[v]
            ops = ["valpv:BLK0", "lockpc"]
            crash = None
            if v in ("w1", "w2"):
                ops.append("height:BLK0")
                if mode == "resumed":
                    crash = {"at": 2, "point": "wit", "deliver": [0, 1]}
            cfgp = root / f"prep_{v}.json"
            cfgp.write_text(json.dumps({
                "module_dir": str(MOD), "sid": v, "warp": list(R1.warp), "weft": list(R1.weft), "db": str(root / f"val_{v}.db"), "out": str(root / f"prep_{v}.jsonl"),
                "wit_dbs": [str(root / f"{w}.db") for w in rig.wit_ids], "eps": eps, "dead": [], "dead_port": 1,
                "ca": str(rig.pki.ca_crt), "crt": str(crt), "key": str(key), "ops": ops, "crash": crash, "open_wait_s": 5.0}))
            rc = subprocess.run([sys.executable, "-I", str(HERE / "crash_driver.py"), str(cfgp)], capture_output=True, text=True, timeout=60).returncode
            evs = [json.loads(x) for x in (root / f"prep_{v}.jsonl").read_text().splitlines()]
            done = [e["op"] for e in evs if e["event"] == "op" and "result" in e]
            print(f"[{mode}] before the crash, {v}: signed {done}; process ended rc={rc}")
        procs = {v: rig.start_validator(v, eps, {1: R1}, HV, target_heights=TARGET, timeout_s=0.3) for v in VIDS}
        t0 = time.monotonic()
        heights = {}
        while time.monotonic() - t0 < 20.0 * m.TIME_SCALE:      # harness deadlines scale with 4 / usable CPUs
            heights = {v: (rig.read_status(v) or {}).get("height") for v in VIDS}
            if all(h == TARGET for h in heights.values()):
                break
            time.sleep(0.2)
        took = time.monotonic() - t0
        st = {v: rig.read_status(v) or {} for v in VIDS}
        print(f"[{mode}] module: {MOD.name}; {took:.1f}s after the restart of all eight: heights {heights}")
        for v in VIDS:
            mt = st[v].get("metrics", {})
            print(f"    {v}: height={st[v].get('height')} round={st[v].get('round')} resumed_requests={mt.get('resumed_requests')} "
                  f"commit certificates sent={(mt.get('sent_by_type') or {}).get('COMMIT_CERT', 0)} quarantined={st[v].get('quarantined')} "
                  f"last_reject={str(mt.get('last_reject'))[:90]!r}")
        for v, p in procs.items():
            if p.poll() is not None:
                print(f"    {v} exited rc={p.returncode} stderr={p.stderr.read()[-300:]!r}")
        ok = all(h == TARGET for h in heights.values())
        print(f"[{mode}] chain reached height {TARGET} on all eight validators: {ok}")
        return 0 if ok else 1
    finally:
        rig.stop_all()


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Change 36 (O5): what the witness anchor costs a signer, measured on real processes.

Times one signed operation (a witness ADVANCE backed by three receipts) on four real witness
daemons, unanchored against anchored, alternating the two arms so drift hits both. Loopback on
one machine: the numbers are this host's fsync and process costs, not a deployment's (a TPM NV
write is slower than a file, an HSM varies).

    python3 -I docs/research/probes/witness-anchor/anchor_cost.py <verification dir> [rounds]
"""
from __future__ import annotations

import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
import run_p5_multiheight_testnet as m  # noqa: E402

VIDS = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
ROSTER = m.Roster("woven.p5", 1, VIDS[:4], VIDS[4:])


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def arm(anchored: bool, rounds: int) -> list:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        rig = m.TestnetRig(root / "rig", VIDS, anchored=anchored)
        try:
            eps = rig.start_witnesses()
            key, crt, _ = rig.pki.validator_certs["w1"]
            client = m.PinnedMTLSWitnessClient(tuple(m.WitnessEndpoint(**e) for e in eps), rig.pki.ca_crt, crt, key)
            clock = Clock()
            s = m.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, m.Ed25519Keyring(VIDS), root / "w1.db", client,
                                           timeout_duration_s=0.3, clock=clock, bootstrap_registration=True)
            assert not s.quarantined
            times = []
            for r in range(rounds):
                s.start_step_clock(0, r, "PROPOSE")
                clock.t += m.round_timeout(0.3, r)
                t0 = time.perf_counter()
                s.sign_prevote_nil(r, m.TimeoutEvidence(r, "PROPOSE", clock.t))
                times.append(time.perf_counter() - t0)
                s.start_step_clock(0, r, "PREVOTE")
                clock.t += m.round_timeout(0.3, r)
                t0 = time.perf_counter()
                s.sign_precommit_nil(r, m.TimeoutEvidence(r, "PREVOTE", clock.t))
                times.append(time.perf_counter() - t0)
            s.close()
            return times
        finally:
            rig.stop_all()


def main() -> int:
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    results = {False: [], True: []}
    for _ in range(3):                                   # alternate the arms
        for anchored in (False, True):
            results[anchored] += arm(anchored, rounds)
    for anchored in (False, True):
        xs = sorted(results[anchored])
        p = lambda q: xs[min(len(xs) - 1, int(q * len(xs)))] * 1000  # noqa: E731
        print(f"{'anchored  ' if anchored else 'unanchored'} n={len(xs)} p50={p(0.5):.1f} ms p90={p(0.9):.1f} ms "
              f"mean={statistics.mean(xs) * 1000:.1f} ms")
    d = statistics.median(results[True]) - statistics.median(results[False])
    print(f"median difference (anchored - unanchored): {d * 1000:+.1f} ms per signed operation")
    return 0


if __name__ == "__main__":
    sys.exit(main())

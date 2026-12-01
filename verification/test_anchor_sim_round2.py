#!/usr/bin/env python3
"""Fix round 2 tests for verification/anchor_sim (re-review .superpowers/sdd/2026-11-30-phase3/a-if-fix1-rereview.md).

    cd "$(mktemp -d)" && nice -n 19 python3 -I <repo>/verification/test_anchor_sim_round2.py

Stdlib only. Never run with -O. A new suite beside test_anchor_sim.py and test_anchor_sim_fixwave.py
(neither is edited). Results: "Model-checked within bounds (simulator, exhaustive over the stated
schedules)".

- N1: the reconciliation grant behind S2' is computed by the monitor, not by the client: from the
  handle's ghost of its last unanswered A_next (set when a call ends without an answer: a crash or
  Uncertain), the value read back, and the handle's ghost quarantine state (cleared only by an
  operator-authorized restart). Controls (k1) a reconciler that signs over an external advance,
  (k2) one that treats "not landed" as landed, (k3) one where every read grants: each caught at S2'.
- N2: S6 has its own successor rule in the monitor. A weakened cell rule (control (l), and the
  library's valid_successor patched to accept jumps) is caught by the explorer at S6.
"""
from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verification"))
import anchor_sim as sim  # noqa: E402
import anchor_sim.anchor as anchor_mod  # noqa: E402

LABEL = "Model-checked within bounds (simulator, exhaustive over the stated schedules)"
ROUND2 = ((2, 2), (2, 3))
_CACHE: dict = {}


def run(**kw) -> "sim.Result":
    cfg = sim.Config(**kw)
    if cfg not in _CACHE:
        t0 = time.monotonic()
        res = sim.explore(cfg)
        _CACHE[cfg] = res
        print(f"  [{LABEL}] {sim.describe(cfg)}: {res.states} distinct states, {res.transitions} transitions, "
              f"violations {dict(res.violations)}, {time.monotonic() - t0:.1f} s", file=sys.stderr)
    return _CACHE[cfg]


class ListTest(unittest.TestCase):
    def test_round2_controls(self) -> None:
        self.assertEqual({k: v[2] for k, v in sim.ROUND2_CONTROLS.items()},
                         {"k1": "S2'", "k2": "S2'", "k3": "S2'", "k4": "S2'", "k5": "S3",
                          "l": "S6"})


class MonitoredReconciliationTest(unittest.TestCase):
    """N1."""

    def test_correct_model_monitor_grants_exactly_the_landed_reads(self) -> None:
        for h, k in ROUND2:
            with self.subTest(handles=h, attempts=k):
                res = run(handles=h, attempts=k)
                self.assertEqual(res.violations, {})
                self.assertGreater(res.monitor_grants, 0)
                self.assertEqual(res.monitor_grants, res.reconcile.get("landed", 0))

    def test_k_controls_are_caught_at_s2_prime_only(self) -> None:
        for name in ("k1", "k2", "k3"):
            _desc, overrides, prop = sim.ROUND2_CONTROLS[name]
            for h, k in ROUND2:
                with self.subTest(control=name, handles=h, attempts=k):
                    res = run(handles=h, attempts=k, **overrides)
                    self.assertEqual(set(res.violations), {prop}, res.violations)
                    self.assertTrue(res.examples[prop])


    def test_k4_a_client_written_grant_on_uncertain_is_caught_at_s2_prime(self) -> None:
        # Fix round 3 (re-review a-if-fix2-rereview.md, R-1): only the monitor may set a grant, so a
        # grant the client writes on a call that got no Committed must not let its signature pass S2'.
        _desc, overrides, prop = sim.ROUND2_CONTROLS["k4"]
        for h, k in ROUND2:
            with self.subTest(handles=h, attempts=k):
                res = run(handles=h, attempts=k, **overrides)
                self.assertGreater(res.violations.get(prop, 0), 0, res.violations)
                self.assertTrue(res.examples.get(prop))

    def test_k5_a_client_that_ignores_uncertain_is_caught_at_s3(self) -> None:
        # Fix round 4: S3 must not rest on the client's own `uncertain` flag. k5 receives Uncertain,
        # sets neither that flag nor quarantine, re-reads and later signs in the same process.
        _desc, overrides, prop = sim.ROUND2_CONTROLS["k5"]
        for h, k in ROUND2:
            with self.subTest(handles=h, attempts=k):
                res = run(handles=h, attempts=k, **overrides)
                self.assertGreater(res.violations.get(prop, 0), 0, res.violations)
                self.assertTrue(res.examples.get(prop))


class IndependentSuccessorRuleTest(unittest.TestCase):
    """N2."""

    def test_control_l_weakened_cell_rule_is_caught_at_s6(self) -> None:
        _desc, overrides, prop = sim.ROUND2_CONTROLS["l"]
        for h, k in ROUND2:
            with self.subTest(handles=h, attempts=k):
                res = run(handles=h, attempts=k, **overrides)
                self.assertGreater(res.violations.get(prop, 0), 0, res.violations)

    def test_patching_the_library_successor_rule_does_not_blind_s6(self) -> None:
        # Weaken valid_successor wherever the package binds that name (the cell's module and any
        # module that imported it), as a shared-rule bug would. S6 must still see the jump.
        mods = [m for name, m in sorted(sys.modules.items())
                if name.startswith("anchor_sim") and hasattr(m, "valid_successor")]
        originals = [(m, m.valid_successor) for m in mods]

        def weakened(a, b, c_max=None):
            return b.g == a.g and b.c > a.c and anchor_mod.well_formed_root(b.R) and b.R != a.R

        for m in mods:
            m.valid_successor = weakened
        try:
            res = sim.explore(sim.Config(handles=2, attempts=2))
        finally:
            for m, f in originals:
                m.valid_successor = f
        self.assertGreater(res.violations.get("S6", 0), 0, res.violations)


if __name__ == "__main__":
    unittest.main(verbosity=2)

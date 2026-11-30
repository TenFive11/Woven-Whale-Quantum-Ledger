#!/usr/bin/env python3
"""Fix-wave tests for verification/anchor_sim (A-IF review, .superpowers/sdd/2026-11-30-phase3/a-if-review.md).

    cd "$(mktemp -d)" && nice -n 19 python3 -I <repo>/verification/test_anchor_sim_fixwave.py

Stdlib only. Never run with -O. A new suite beside verification/test_anchor_sim.py (which is not
edited): the new properties and controls are exported as ALL_PROPERTIES and MORE_CONTROLS, so the
first suite's S1 to S5 and controls (a) to (f) keep their meaning.

New properties (specification docs/research/anchoring/advance-anchor-interface.md, section 9):
- S2': every signature by a process over A consumes a Committed for A that this process received
  for its own AdvanceAnchor, or a committed-by-reconciliation decision of this process (I1, I4);
- S6: every durable change of the cell is a valid successor: same g, c plus exactly one (I2; P3, DR-6);
- S7: a handle whose process quarantined (its durable marker is set) restarts only through an
  operator-authorized restart (I3; DG-Q).

New controls: (c') sign after the write, before the acknowledgement -> S2'; (g) restart a
quarantined process without authorization -> S7; (h) device accepts a same-counter rewrite -> S4;
(i) device accepts a counter jump -> S6; (j) device accepts a generation change -> S4.
Results: "Model-checked within bounds (simulator, exhaustive over the stated schedules)".
"""
from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verification"))
import anchor_sim as sim  # noqa: E402

W = "wit1"
LABEL = "Model-checked within bounds (simulator, exhaustive over the stated schedules)"
SMALL = ((2, 2), (2, 3), (3, 2))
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


class PropertyListTest(unittest.TestCase):
    def test_all_properties_and_more_controls(self) -> None:
        self.assertEqual(sim.ALL_PROPERTIES, ("S1", "S2", "S2'", "S3", "S4", "S5", "S6", "S7"))
        self.assertEqual({k: v[2] for k, v in sim.MORE_CONTROLS.items()},
                         {"c'": "S2'", "g": "S7", "h": "S4", "i": "S6", "j": "S4"})
        self.assertEqual(set(sim.ALL_CONTROLS), set(sim.CONTROLS) | set(sim.MORE_CONTROLS))


class S2PrimeTest(unittest.TestCase):
    """I1: sign only after this process received Committed (or reconciled), not merely 'A is durable'."""

    def test_control_c_prime_is_caught_at_s2_prime_where_s2_is_blind(self) -> None:
        for h, k in SMALL:
            with self.subTest(handles=h, attempts=k):
                res = run(handles=h, attempts=k, client="sign_after_write")
                self.assertGreater(res.violations.get("S2'", 0), 0)
                # signatures over anchors the cell durably holds, answered Uncertain or crashed: S2 passes them
                self.assertGreater(res.s2prime_only, 0)

    def test_correct_client_never_violates_s2_prime(self) -> None:
        for h, k in SMALL:
            with self.subTest(handles=h, attempts=k):
                self.assertEqual(run(handles=h, attempts=k).violations, {})

    def test_uncertain_as_success_is_also_caught_at_s2_prime(self) -> None:
        self.assertGreater(run(handles=2, attempts=2, client="uncertain_as_success").violations.get("S2'", 0), 0)


class SuccessorCheckTest(unittest.TestCase):
    """I2: the device's successor check (P2, P3) is exercised by rogue attempts and controls."""

    def test_rogue_attempts_are_rejected_not_successor_by_the_cell(self) -> None:
        res = run(handles=2, attempts=2)
        for fault in ("rogue_same_counter", "rogue_jump", "rogue_generation", "rollback_attempt"):
            self.assertGreater(res.faults.get(fault, 0), 0, fault)
        self.assertGreater(res.rejected_reasons.get("NotSuccessor", 0), 0)
        self.assertGreater(res.rejected_reasons.get("Mismatch", 0), 0)

    def test_device_controls(self) -> None:
        for h, k in SMALL:
            with self.subTest(handles=h, attempts=k):
                self.assertGreater(run(handles=h, attempts=k, device="accepts_same_counter").violations.get("S4", 0), 0)
                jump = run(handles=h, attempts=k, device="accepts_jump").violations
                self.assertGreater(jump.get("S6", 0), 0)
                self.assertNotIn("S4", jump, "a jump raises c, so only S6 sees it")
                self.assertGreater(run(handles=h, attempts=k, device="accepts_generation_change").violations.get("S4", 0), 0)

    def test_device_unit_rejects_with_a_reason(self) -> None:
        a0 = sim.genesis(W, 1)
        a1 = sim.successor(a0, W, "x")
        dev = sim.Device(a0)
        self.assertEqual(dev.advance(a1, sim.successor(a1, W, "y")), sim.REJECTED)
        self.assertEqual(dev.last_reason, "Mismatch")
        self.assertEqual(dev.advance(a0, sim.Anchor(1, 0, a1.R)), sim.REJECTED)
        self.assertEqual(dev.last_reason, "NotSuccessor")
        self.assertEqual(dev.advance(a0, sim.Anchor(1, 2, a1.R)), sim.REJECTED)
        self.assertEqual(dev.last_reason, "NotSuccessor")
        self.assertEqual(dev.advance(a0, sim.Anchor(2, 1, a1.R)), sim.REJECTED)
        self.assertEqual(dev.last_reason, "NotSuccessor")
        self.assertEqual(dev.cur, a0)


class QuarantineRestartTest(unittest.TestCase):
    """I3: restart after quarantine only through an operator-authorized restart (DG-Q)."""

    def test_correct_model_has_operator_restarts_and_signs_only_after_them(self) -> None:
        res = run(handles=2, attempts=2)
        self.assertGreater(res.operator_restarts, 0)
        self.assertGreater(res.reconcile.get("landed_after_operator", 0), 0)
        self.assertGreater(res.antecedents["S7"], 0)

    def test_control_g_unauthorized_restart_is_caught_at_s7_only(self) -> None:
        for h, k in SMALL:
            with self.subTest(handles=h, attempts=k):
                res = run(handles=h, attempts=k, client="auto_restart_quarantined")
                self.assertEqual(set(res.violations), {"S7"}, res.violations)


class ReconciliationTest(unittest.TestCase):
    """I4: the caller journals alpha_next before the call; after a crash or Uncertain the read decides."""

    def test_decision_table_cases_are_all_reached(self) -> None:
        res = run(handles=2, attempts=2)
        for case in ("landed", "not_landed", "external", "landed_after_operator"):
            self.assertGreater(res.reconcile.get(case, 0), 0, case)
        self.assertEqual(res.lost_anchors, 0)

    def test_without_the_journal_safety_holds_but_anchors_are_lost(self) -> None:
        res = run(handles=2, attempts=2, client="no_journal")
        self.assertEqual(res.violations, {})
        self.assertGreater(res.lost_anchors, 0)
        self.assertEqual(res.reconcile.get("landed", 0), 0)


class MinorItemsTest(unittest.TestCase):
    def test_m1_each_property_antecedent_is_reached(self) -> None:
        res = run(handles=2, attempts=2)
        for prop in sim.ALL_PROPERTIES:
            self.assertGreater(res.antecedents.get(prop, 0), 0, prop)

    def test_m2_control_e_breaks_s3_and_s5_only(self) -> None:
        # With link duplicates (M3), a copy of a request built on a guessed expectation lands after
        # its Rejected answer: S5. The compare alone still keeps S1, S2, S2', S4, S6 and S7.
        res = run(handles=2, attempts=3, client="retry_uncertain")
        self.assertEqual(set(res.violations), {"S3", "S5"})
        self.assertIn("late copy", res.examples["S5"][-1])

    def test_m3_identical_retry_is_committed_idempotently_otherwise_rejected(self) -> None:
        a0 = sim.genesis(W, 1)
        a1, b1 = sim.successor(a0, W, "x"), sim.successor(a0, W, "y")
        dev = sim.Device(a0)
        self.assertEqual(dev.advance(a0, a1), sim.COMMITTED)
        self.assertEqual(dev.advance(a0, a1), sim.COMMITTED)
        self.assertEqual(dev.last_reason, "Idempotent")
        self.assertEqual(dev.history, (a0, a1))
        self.assertEqual(dev.advance(a0, b1), sim.REJECTED)
        a2 = sim.successor(a1, W, "z")
        self.assertEqual(dev.advance(a1, a2), sim.COMMITTED)
        self.assertEqual(dev.advance(a0, a1), sim.REJECTED, "a copy arriving after the cell moved on")
        self.assertEqual(dev.history, (a0, a1, a2))

    def test_m3_duplicates_and_adapter_retries_are_explored(self) -> None:
        res = run(handles=2, attempts=2)
        for fault in ("duplicate", "lost_ack_retry"):
            self.assertGreater(res.faults.get(fault, 0), 0, fault)
        self.assertGreater(res.duplicates.get("idempotent", 0), 0)
        self.assertGreater(res.duplicates.get("rejected", 0), 0)
        self.assertEqual(res.duplicates.get("applied", 0), 0, "a copy never changes the cell")

    def test_m4_counter_range_exhaustion_stops_the_client(self) -> None:
        a0 = sim.genesis(W, 1)
        dev = sim.Device(a0, c_max=1)
        a1 = sim.successor(a0, W, "x")
        self.assertEqual(dev.advance(a0, a1), sim.COMMITTED)
        self.assertEqual(dev.advance(a1, sim.successor(a1, W, "y")), sim.REJECTED)
        self.assertEqual(dev.last_reason, "NotSuccessor")
        res = run(handles=2, attempts=2, c_max=2)
        self.assertEqual(res.violations, {})
        self.assertGreater(res.stopped, 0)


class MoreControlsEverySmallScheduleTest(unittest.TestCase):
    def test_each_more_control_violates_its_intended_property(self) -> None:
        for name, (_desc, overrides, prop) in sorted(sim.MORE_CONTROLS.items()):
            for h, k in SMALL:
                with self.subTest(control=name, handles=h, attempts=k):
                    res = run(handles=h, attempts=k, **overrides)
                    self.assertGreater(res.violations.get(prop, 0), 0, (name, res.violations))
                    self.assertTrue(res.examples[prop])


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""Tests for verification/anchor_sim, the AdvanceAnchor compare-and-advance simulator (A-IF).

    cd "$(mktemp -d)" && nice -n 19 python3 -I <repo>/verification/test_anchor_sim.py

Stdlib only. Never run with -O. The interface is specified in
docs/research/anchoring/advance-anchor-interface.md. Results of the exhaustive runs are labelled
"Model-checked within bounds (simulator, exhaustive over the stated schedules)": they say nothing
about any device, and the device behaviours simulated here are requirements, not capabilities.

Safety properties (checked on every transition of every explored state):
- S1: no two different A_next values are both committed from the same A_expected;
- S2: no signature is ever produced over an A that is not durably committed;
- S3: after Uncertain, the process never authorizes new evidence;
- S4: the anchor never goes backwards (every durable change keeps g and raises c);
- S5: Rejected and Unavailable change nothing.

Negative controls, each of which must violate its intended property:
- (a) a device without compare (the pinned reference's two-handle behaviour) -> S1;
- (b) a client that treats Uncertain as success -> S2;
- (c) a client that signs before the acknowledgement -> S2;
- (d) a device that accepts rollback -> S4;
- (e) a client that retries Uncertain under a fresh expectation without reconciliation -> S3;
- (f) (added) a device that applies a write and then reports Unavailable -> S5.
"""
from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verification"))
import anchor_sim as sim  # noqa: E402

RUNNER = REPO / "verification" / "run_p5_multiheight_testnet.py"
W = "wit1"
LABEL = "Model-checked within bounds (simulator, exhaustive over the stated schedules)"
_CACHE: dict = {}


def run(**kw) -> "sim.Result":
    cfg = sim.Config(**kw)
    if cfg not in _CACHE:
        t0 = time.monotonic()
        res = sim.explore(cfg)
        _CACHE[cfg] = res
        print(f"  [{LABEL}] {sim.describe(cfg)}: {res.states} distinct states, {res.transitions} transitions, "
              f"{res.terminals} terminal, violations {dict(res.violations)}, {time.monotonic() - t0:.1f} s",
              file=sys.stderr)
    return _CACHE[cfg]


class AnchorTypeTest(unittest.TestCase):
    def test_genesis_and_successor(self) -> None:
        a0 = sim.genesis(W, 1)
        self.assertEqual((a0.g, a0.c), (1, 0))
        a1 = sim.successor(a0, W, "x")
        self.assertEqual((a1.g, a1.c), (1, 1))
        self.assertNotEqual(a1.R, a0.R)
        self.assertTrue(sim.valid_successor(a0, a1))
        self.assertTrue(sim.is_bound(a1, W, a0, "x"))

    def test_root_binds_witness_generation_counter_parent_and_change(self) -> None:
        a0 = sim.genesis(W, 1)
        a1 = sim.successor(a0, W, "x")
        self.assertFalse(sim.is_bound(a1, "wit2", a0, "x"))
        self.assertFalse(sim.is_bound(a1, W, a0, "y"))
        self.assertFalse(sim.is_bound(a1, W, sim.genesis(W, 2), "x"))
        other = sim.Anchor(a1.g, a1.c, sim.successor(a0, W, "y").R)
        self.assertFalse(sim.is_bound(other, W, a0, "x"))
        self.assertNotEqual(sim.successor(a0, W, "x").R, sim.successor(sim.genesis(W, 2), W, "x").R)

    def test_valid_successor_is_same_generation_and_counter_plus_one(self) -> None:
        a0 = sim.genesis(W, 1)
        a1 = sim.successor(a0, W, "x")
        a2 = sim.successor(a1, W, "y")
        self.assertFalse(sim.valid_successor(a0, a2), "c must rise by exactly one")
        self.assertFalse(sim.valid_successor(a1, a0), "never backwards")
        self.assertFalse(sim.valid_successor(a1, sim.successor(a0, W, "z")), "never sideways (equal c)")
        self.assertFalse(sim.valid_successor(a0, a0), "no same-state advance")
        self.assertFalse(sim.valid_successor(a0, sim.Anchor(2, 1, a1.R)), "g never changes through AdvanceAnchor")
        self.assertFalse(sim.valid_successor(a0, sim.Anchor(1, 1, "not-a-root")), "R must be a well-formed root")

    def test_order(self) -> None:
        a0 = sim.genesis(W, 1)
        a1 = sim.successor(a0, W, "x")
        b1 = sim.successor(a0, W, "y")
        self.assertTrue(sim.anchor_le(a0, a1))
        self.assertTrue(sim.anchor_le(a1, a1))
        self.assertFalse(sim.anchor_le(a1, a0))
        self.assertFalse(sim.anchor_le(a1, b1) or sim.anchor_le(b1, a1), "a fork is incomparable")
        self.assertFalse(sim.anchor_le(a0, sim.genesis(W, 2)), "generations are different anchors")


class DeviceUnitTest(unittest.TestCase):
    def setUp(self) -> None:
        self.a0 = sim.genesis(W, 1)
        self.a1 = sim.successor(self.a0, W, "h0")
        self.b1 = sim.successor(self.a0, W, "h1")

    def test_committed(self) -> None:
        dev = sim.Device(self.a0)
        self.assertEqual(dev.advance(self.a0, self.a1), sim.COMMITTED)
        self.assertEqual(dev.cur, self.a1)

    def test_compare_rejects_a_stale_expectation_and_changes_nothing(self) -> None:
        dev = sim.Device(self.a0)
        dev.advance(self.a0, self.a1)
        self.assertEqual(dev.advance(self.a0, self.b1), sim.REJECTED)
        self.assertEqual(dev.cur, self.a1)
        self.assertEqual(dev.history, (self.a0, self.a1))

    def test_non_successor_and_rollback_rejected(self) -> None:
        dev = sim.Device(self.a0)
        dev.advance(self.a0, self.a1)
        self.assertEqual(dev.advance(self.a1, self.a0), sim.REJECTED)
        self.assertEqual(dev.advance(self.a1, sim.successor(self.a0, W, "z")), sim.REJECTED)
        self.assertEqual(dev.cur, self.a1)

    def test_unavailable_changes_nothing(self) -> None:
        dev = sim.Device(self.a0)
        self.assertEqual(dev.advance(self.a0, self.a1, fault="unavailable"), sim.UNAVAILABLE)
        self.assertEqual(dev.cur, self.a0)

    def test_uncertain_faults_may_or_may_not_apply(self) -> None:
        for fault, applied in (("lost_ack", True), ("timeout_applied", True), ("timeout_not_applied", False),
                               ("eio_applied", True), ("eio_not_applied", False)):
            dev = sim.Device(self.a0)
            self.assertEqual(dev.advance(self.a0, self.a1, fault=fault), sim.UNCERTAIN, fault)
            self.assertEqual(dev.cur, self.a1 if applied else self.a0, fault)

    def test_control_a_no_compare_device_both_handles_reach_counter_one(self) -> None:
        dev = sim.Device(self.a0, kind="no_compare")
        self.assertEqual(dev.advance(self.a0, self.a1), sim.COMMITTED)
        self.assertEqual(dev.advance(self.a0, self.b1), sim.COMMITTED)
        self.assertEqual((self.a1.c, self.b1.c, dev.cur), (1, 1, self.b1))

    def test_control_d_device_accepts_rollback(self) -> None:
        dev = sim.Device(self.a0, kind="accepts_rollback")
        dev.advance(self.a0, self.a1)
        self.assertEqual(dev.advance(self.a1, self.a0), sim.COMMITTED)
        self.assertEqual(dev.cur, self.a0)

    def test_control_f_device_applies_then_reports_unavailable(self) -> None:
        dev = sim.Device(self.a0, kind="unavailable_after_apply")
        self.assertEqual(dev.advance(self.a0, self.a1, fault="unavailable"), sim.UNAVAILABLE)
        self.assertEqual(dev.cur, self.a1)


class ReferenceReproductionTest(unittest.TestCase):
    """Control (a) is aimed at a measured behaviour of the pinned reference (state.json open_risks,
    "Known limitations ... (b)"): two WitnessAnchor handles on one file both advance to counter 1.
    The reference is loaded read-only through the pin-checking adapter and never edited."""

    def test_pinned_reference_two_handles_both_reach_counter_one(self) -> None:
        sys.path.insert(0, str(REPO / "verification" / "kernel_parity"))
        import reference_adapter as ra  # noqa: E402
        ref = ra.load_reference(RUNNER)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "anchor" / "w.json"
            ref.WitnessAnchor.create(path, W, 1)
            h1 = ref.WitnessAnchor.open(path, W, 1)
            h2 = ref.WitnessAnchor.open(path, W, 1)
            got = (h1.advance("k", 1, 1, "11" * 32), h2.advance("k", 1, 1, "22" * 32))
            self.assertEqual(got, (1, 1))
            self.assertNotEqual(h1.record("k")["sd"], ref.WitnessAnchor.open(path, W, 1).record("k")["sd"])
        a0 = sim.genesis(W, 1)
        nc = sim.Device(a0, kind="no_compare")
        cas = sim.Device(a0)
        x, y = sim.successor(a0, W, "h0"), sim.successor(a0, W, "h1")
        self.assertEqual([nc.advance(a0, x), nc.advance(a0, y)], [sim.COMMITTED, sim.COMMITTED])
        self.assertEqual([cas.advance(a0, x), cas.advance(a0, y)], [sim.COMMITTED, sim.REJECTED])


class ExhaustiveSafetyTest(unittest.TestCase):
    def test_schedules_cover_two_to_three_handles_and_attempts(self) -> None:
        self.assertEqual(sorted({h for h, _ in sim.SCHEDULES}), [2, 3])
        self.assertEqual(sorted({k for _, k in sim.SCHEDULES}), [2, 3])
        self.assertEqual(sim.PROPERTIES, ("S1", "S2", "S3", "S4", "S5"))

    def test_correct_interface_and_client_violate_nothing(self) -> None:
        for h, k in sim.SCHEDULES:
            with self.subTest(handles=h, attempts=k):
                res = run(handles=h, attempts=k)
                self.assertEqual(res.violations, {}, res.examples)
                self.assertGreater(res.states, 1000)
                self.assertEqual(res.terminals > 0, True)

    def test_checks_are_not_vacuous(self) -> None:
        res = run(handles=2, attempts=2)
        for outcome in (sim.COMMITTED, sim.REJECTED, sim.UNCERTAIN, sim.UNAVAILABLE):
            self.assertGreater(res.outcomes.get(outcome, 0), 0, outcome)
        for fault in sim.FAULTS:
            self.assertGreater(res.faults.get(fault, 0), 0, fault)
        for prop in sim.PROPERTIES:
            self.assertGreater(res.checks.get(prop, 0), 0, prop)
        self.assertGreater(res.signatures, 0)
        self.assertGreater(res.restarts, 0)
        self.assertGreater(res.deliveries, 0, "a request left in flight is applied later in some run")

    def test_without_faults_every_attempt_but_one_stale_first_call_can_commit(self) -> None:
        res = run(handles=2, attempts=3, max_faults=0, max_restarts=0, rollback_attempts=0)
        self.assertEqual(res.violations, {})
        # Both handles open at A0, so whichever calls second first is Rejected once: 2 * 3 - 1.
        self.assertEqual(res.max_signatures, 5)

    def test_explorer_is_deterministic(self) -> None:
        a = sim.explore(sim.Config(handles=2, attempts=2))
        b = run(handles=2, attempts=2)
        self.assertEqual((a.states, a.transitions, a.terminals, a.outcomes, a.faults),
                         (b.states, b.transitions, b.terminals, b.outcomes, b.faults))


class CrashCutTest(unittest.TestCase):
    """What each crash point may leave behind, as the specification's crash-cut table states it.
    Each leftover is (A_next durably committed, request still in flight, a signature over A_next)."""

    def test_leftovers_match_the_specification(self) -> None:
        res = run(handles=2, attempts=2)
        self.assertEqual(res.crashes["crash_before_write"], {(False, True, False), (False, False, False)})
        self.assertEqual(res.crashes["crash_after_write"], {(True, False, False), (False, False, False)})
        self.assertEqual(res.crashes["crash_after_ack"], {(True, False, False)})

    def test_signing_before_the_acknowledgement_leaves_a_signature_over_an_uncommitted_anchor(self) -> None:
        res = run(handles=2, attempts=2, client="sign_before_ack")
        self.assertIn((False, True, True), res.crashes["crash_before_write"])
        self.assertIn((False, False, True), res.crashes["crash_before_write"])


class NegativeControlTest(unittest.TestCase):
    def test_controls_are_listed(self) -> None:
        self.assertEqual(sorted(sim.CONTROLS), ["a", "b", "c", "d", "e", "f"])
        self.assertEqual({k: v[2] for k, v in sim.CONTROLS.items()},
                         {"a": "S1", "b": "S2", "c": "S2", "d": "S4", "e": "S3", "f": "S5"})

    def test_each_control_violates_its_intended_property_on_every_schedule(self) -> None:
        for name, (_desc, overrides, prop) in sorted(sim.CONTROLS.items()):
            for h, k in sim.SCHEDULES:
                with self.subTest(control=name, handles=h, attempts=k):
                    res = run(handles=h, attempts=k, **overrides)
                    self.assertGreater(res.violations.get(prop, 0), 0, (name, res.violations))
                    self.assertTrue(res.examples[prop], name)

    def test_unmutated_partner_of_each_control_passes(self) -> None:
        self.assertEqual(run(handles=2, attempts=2).violations, {})

    def test_control_a_reproduces_both_handles_committed_at_counter_one(self) -> None:
        res = run(handles=2, attempts=2, device="no_compare")
        self.assertGreater(res.forks_committed_at_one, 0)
        self.assertEqual(run(handles=2, attempts=2).forks_committed_at_one, 0)

    def test_control_e_breaks_s3_and_s5_only(self) -> None:
        # Fix wave (review M3): with link duplicates modelled, a retransmitted copy of a request that (e)
        # built on a guessed expectation can land after that request was answered Rejected, so S5
        # breaks as well. The compare still keeps S1, S2 and S4.
        res = run(handles=2, attempts=2, client="retry_uncertain")
        self.assertEqual(set(res.violations), {"S3", "S5"}, res.violations)

    def test_control_b_signs_an_anchor_that_was_never_committed(self) -> None:
        res = run(handles=2, attempts=2, client="uncertain_as_success")
        self.assertGreater(res.violations.get("S2", 0), 0)
        self.assertGreater(res.violations.get("S3", 0), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)

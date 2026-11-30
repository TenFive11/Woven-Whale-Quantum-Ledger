#!/usr/bin/env python3
"""Change 29 of run_p5_multiheight_testnet.py: the adaptive base timeout and the delay injection.

What is tested here:
  - cantelli_k and the bound it gives, against distributions whose tails are known exactly;
  - AdaptiveTimeoutEstimator against hand-computed means and variances, its warm-up and ceiling;
  - the signer's floor: the node process cannot lower the base below it, and a Nil vote is
    refused before the floor has passed and accepted after;
  - injected_delay_s against hand-computed delays.
The live comparison is docs/research/probes/timeout-ab/timeout_ab.py. Run from any directory, stdlib only:
    python3 -I verification/test_p5_adaptive_timeout.py
"""
from __future__ import annotations

import math
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p5_multiheight_testnet as m  # noqa: E402

ROSTER = m.Roster("woven.test", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))


class StubFence:
    """Witness fence that always attests; enough to test signer-local rules."""

    def verify_continuity(self, *_args: object) -> bool:
        return True

    def attest_advance(self, *_args: object) -> None:
        return None


class ManualClock:
    def __init__(self, t: float = 100.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class CantelliTest(unittest.TestCase):
    def test_k_values(self) -> None:
        self.assertAlmostEqual(m.cantelli_k(0.5), 1.0)
        self.assertAlmostEqual(m.cantelli_k(0.2), 2.0)
        self.assertAlmostEqual(m.cantelli_k(0.05 / 3), math.sqrt(59.0))
        for bad in (0.0, 1.0, -0.1, 1.5):
            with self.assertRaises(ValueError):
                m.cantelli_k(bad)

    def test_bound_holds_for_known_tails(self) -> None:
        for eps in (0.5, 0.2, 0.05, 0.01):
            k = m.cantelli_k(eps)
            # Exponential(1): mu = sigma = 1, P(X >= 1 + k) = exp(-(1 + k)).
            self.assertLessEqual(math.exp(-(1.0 + k)), eps)
            # Uniform(0, 1): mu = 1/2, sigma = 1/sqrt(12).
            self.assertLessEqual(max(0.0, 1.0 - (0.5 + k / math.sqrt(12.0))), eps)
            # The two-point law that makes Cantelli tight: P(X = k) = 1/(1+k^2), else -1/k.
            p = 1.0 / (1.0 + k * k)
            mu = p * k + (1.0 - p) * (-1.0 / k)
            var = p * k * k + (1.0 - p) / (k * k) - mu * mu
            self.assertAlmostEqual(mu, 0.0, places=12)
            self.assertAlmostEqual(var, 1.0, places=12)
            self.assertAlmostEqual(p, eps, places=12)


class EstimatorTest(unittest.TestCase):
    def test_hand_computed_moments(self) -> None:
        est = m.AdaptiveTimeoutEstimator(0.3, 5.0, alpha=0.5, warmup=1)
        est.observe("WARP", 1.0)
        self.assertEqual((est._mu["WARP"], est._var["WARP"]), (1.0, 0.0))
        est.observe("WARP", 3.0)        # d = 2, inc = 1: mu = 2, var = 0.5 * (0 + 2 * 1) = 1
        self.assertAlmostEqual(est._mu["WARP"], 2.0)
        self.assertAlmostEqual(est._var["WARP"], 1.0)
        self.assertAlmostEqual(est.bound("WARP"), 2.0 + est.k * 1.0)
        self.assertIsNone(est.bound("WEFT"))

    def test_initial_until_every_channel_is_warm(self) -> None:
        est = m.AdaptiveTimeoutEstimator(0.3, 5.0, warmup=2)
        for c in ("PROPOSAL", "WARP", "WEFT"):
            est.observe(c, 0.05)
        self.assertEqual(est.base_s(), 0.3)
        est.observe("PROPOSAL", 0.05)
        est.observe("WARP", 0.05)
        self.assertEqual(est.base_s(), 0.3, "WEFT has one sample")
        est.observe("WEFT", 0.08)
        self.assertGreater(est.base_s(), 0.05)
        self.assertLess(est.base_s(), 0.3)

    def test_base_is_the_largest_bound_and_capped(self) -> None:
        est = m.AdaptiveTimeoutEstimator(0.3, 1.0, warmup=1)
        est.observe("PROPOSAL", 0.02)
        est.observe("WARP", 0.04)
        est.observe("WEFT", 0.2)
        self.assertAlmostEqual(est.base_s(), 0.2, msg="one sample per channel: sigma 0, the largest mean")
        est.observe("WEFT", 5.0)
        self.assertEqual(est.base_s(), 1.0, "capped at the ceiling")

    def test_constant_delays_converge_to_the_delay(self) -> None:
        est = m.AdaptiveTimeoutEstimator(0.3, 5.0, warmup=1)
        for c in ("PROPOSAL", "WARP", "WEFT"):
            est.observe(c, 0.5)
            for _ in range(400):
                est.observe(c, 0.1)
        self.assertAlmostEqual(est.base_s(), 0.1, places=6)

    def test_bad_input(self) -> None:
        est = m.AdaptiveTimeoutEstimator(0.3, 5.0)
        with self.assertRaises(ValueError):
            est.observe("PRECOMMIT", 0.1)
        for bad in (float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                est.observe("WARP", bad)
        est.observe("WARP", -3.0)
        self.assertEqual(est._mu["WARP"], 0.0, "a negative delay counts as zero")
        for kwargs in ({"initial_s": 0.0, "ceiling_s": 1.0}, {"initial_s": 0.3, "ceiling_s": 0.2},
                       {"initial_s": 0.3, "ceiling_s": 1.0, "alpha": 0.0},
                       {"initial_s": 0.3, "ceiling_s": 1.0, "warmup": 0}):
            with self.assertRaises(ValueError):
                m.AdaptiveTimeoutEstimator(**kwargs)


class SignerFloorTest(unittest.TestCase):
    def _signer(self, floor: object = None) -> "m.MultiHeightDurableSigner":
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.clock = ManualClock()
        s = m.MultiHeightDurableSigner(
            "w1", 1, {1: ROSTER}, m.Ed25519Keyring(ROSTER.all_validators), Path(tmp.name) / "s.db",
            StubFence(), timeout_duration_s=0.3, clock=self.clock, timeout_floor_s=floor)
        self.addCleanup(s.close)
        return s

    def test_without_the_option_the_base_cannot_be_lowered(self) -> None:
        s = self._signer()
        self.assertEqual(s.timeout_floor_s, 0.3)
        self.assertEqual(s.set_timeout_base(0.01), 0.3)
        self.assertEqual(s.set_timeout_base(0.9), 0.9)

    def test_floor_is_enforced_on_nil_votes(self) -> None:
        s = self._signer(0.05)
        self.assertEqual(s.set_timeout_base(0.0), 0.05, "the node asked for zero; the signer keeps its floor")
        s.start_step_clock(0, 0, "PROPOSE")
        self.clock.t += 0.049
        with self.assertRaises(m.SignerRejection):
            s.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", self.clock.t + 99.0))
        self.clock.t += 0.001
        self.assertEqual(s.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", self.clock.t)).value, "Nil")

    def test_a_raised_base_delays_the_nil_vote(self) -> None:
        s = self._signer(0.05)
        s.start_step_clock(0, 2, "PROPOSE")
        s.set_timeout_base(0.4)
        self.clock.t += m.round_timeout(0.4, 2) - 0.001
        with self.assertRaises(m.SignerRejection):
            s.sign_prevote_nil(2, m.TimeoutEvidence(2, "PROPOSE", self.clock.t))
        self.clock.t += 0.001
        self.assertEqual(s.sign_prevote_nil(2, m.TimeoutEvidence(2, "PROPOSE", self.clock.t)).value, "Nil")

    def test_bad_floor_or_base(self) -> None:
        for bad in (0.0, -1.0, 0.31, float("nan")):
            with self.assertRaises(m.SignerRejection):
                self._signer(bad)
        s = self._signer(0.05)
        for bad in (float("nan"), float("inf")):
            with self.assertRaises(m.SignerRejection):
                s.set_timeout_base(bad)
        self.assertEqual(s.timeout_duration_s, 0.3)


class InjectedDelayTest(unittest.TestCase):
    SPEC = {"intra_ms": 10.0, "cross_ms": 80.0, "jitter_ms": 20.0, "steps": [[5.0, 3.0], [2.0, 2.0]]}

    def test_hand_computed(self) -> None:
        d = m.injected_delay_s
        self.assertAlmostEqual(d(self.SPEC, "W", "W", 0.0, 0.5), 0.010)
        self.assertAlmostEqual(d(self.SPEC, "W", "E", 0.0, 0.5), 0.080)
        self.assertAlmostEqual(d(self.SPEC, "W", "E", 0.0, 0.0), 0.060)
        self.assertAlmostEqual(d(self.SPEC, "W", "E", 0.0, 0.75), 0.090)
        self.assertAlmostEqual(d(self.SPEC, "E", "E", 2.0, 0.5), 0.020, msg="factor 2 from 2 s")
        self.assertAlmostEqual(d(self.SPEC, "E", "W", 6.0, 0.5), 0.240, msg="factor 3 from 5 s (steps unsorted)")
        self.assertAlmostEqual(d(self.SPEC, None, "W", 0.0, 0.5), 0.080, msg="unknown sender counts as cross")
        self.assertEqual(d(self.SPEC, "W", "W", 0.0, 0.0), 0.0, msg="10 - 20 ms clips to zero")
        self.assertEqual(d({}, "W", "E", 0.0, 0.3), 0.0)
        for bad in (-0.1, 1.0):
            with self.assertRaises(ValueError):
                d(self.SPEC, "W", "W", 0.0, bad)


class MannWhitneyTest(unittest.TestCase):
    """The exact test the A/B uses (docs/research/probes/timeout-ab/timeout_ab.py)."""

    def setUp(self) -> None:
        import importlib.util
        path = Path(__file__).resolve().parents[1] / "docs" / "research" / "probes" / "timeout-ab" / "timeout_ab.py"
        spec = importlib.util.spec_from_file_location("timeout_ab", path)
        assert spec is not None and spec.loader is not None
        self.ab = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.ab)

    def test_hand_computed(self) -> None:
        mw = self.ab.mann_whitney_exact
        self.assertEqual(mw([1.0, 2.0, 3.0], [4.0, 5.0, 6.0]), (0.0, 0.1))          # 2 of C(6,3) = 20 splits
        self.assertEqual(mw([4.0, 5.0, 6.0], [1.0, 2.0, 3.0]), (9.0, 0.1))
        self.assertEqual(mw([1.0, 1.0], [1.0, 1.0]), (2.0, 1.0))
        u, p = mw([1.0, 2.0, 3.0, 4.0, 5.0], [6.0, 7.0, 8.0, 9.0, 10.0])
        self.assertEqual(u, 0.0)
        self.assertAlmostEqual(p, 2 / 252)                                           # the smallest p at 5 + 5

    def test_the_harness_runs_as_a_script_on_its_own(self) -> None:
        # Found 2026-11-25: after the harness moved to docs/research/probes/timeout-ab/ it looked for
        # the testnet module one directory too high and failed at import when run as a script; the
        # test above imports it with verification/ already on sys.path, so it did not notice.
        import subprocess
        path = Path(__file__).resolve().parents[1] / "docs" / "research" / "probes" / "timeout-ab" / "timeout_ab.py"
        r = subprocess.run([sys.executable, "-I", str(path), "--help"], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-400:])
        self.assertIn("--arms", r.stdout)


if __name__ == "__main__":
    unittest.main()

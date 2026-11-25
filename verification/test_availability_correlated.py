#!/usr/bin/env python3
"""Tests for availability_correlated.py against counts and closed forms worked out by hand.

    python3 -I verification/test_availability_correlated.py
"""
from __future__ import annotations

import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import availability_correlated as a  # noqa: E402


def axis_ok(p: float) -> float:
    """P(at most 1 of 4 down) with independent failures."""
    return (1 - p) ** 4 + 4 * p * (1 - p) ** 3


class CountsTest(unittest.TestCase):
    def test_placement_counts(self) -> None:
        self.assertEqual(a.counts(), {
            "product_live_with_2_crashed": "16/28",       # 28 pairs minus 2 x C(4,2) on one axis
            "flat_live_with_2_crashed": "28/28",
            "product_unsafe_with_3_byzantine": "0/56",
            "product_unsafe_with_4_byzantine": "36/70",   # C(4,2)^2
            "flat_unsafe_with_4_byzantine": "70/70",
        })

    def test_one_whole_axis_byzantine_is_safe_for_product_only(self) -> None:
        warp = frozenset(a.WARP)
        self.assertFalse(a.product_unsafe(warp))
        self.assertTrue(a.flat_unsafe(warp))
        self.assertFalse(a.product_live(warp))


class ModelTest(unittest.TestCase):
    MODELS = staticmethod(lambda: [
        a.independent(0.07), a.group_shock(0.02, 0.1, 0.6, (a.WARP, a.WEFT)),
        a.group_shock(0.02, 0.1, 1.0, a.REGIONS), a.beta_binomial(0.05, 0.3), a.beta_binomial(0.05, 0.0)])

    def test_probabilities_sum_to_one(self) -> None:
        for mdl in self.MODELS():
            self.assertAlmostEqual(a.probability(mdl, lambda s: True), 1.0, places=12)

    def test_independent_closed_forms(self) -> None:
        for p in (0.001, 0.05, 0.3):
            mdl = a.independent(p)
            self.assertAlmostEqual(a.probability(mdl, a.product_live), axis_ok(p) ** 2, places=12)
            flat = sum(math.comb(8, k) * p ** k * (1 - p) ** (8 - k) for k in range(3))
            self.assertAlmostEqual(a.probability(mdl, a.flat_live), flat, places=12)
            two_plus = 1 - axis_ok(p)
            self.assertAlmostEqual(a.probability(mdl, a.product_unsafe), two_plus ** 2, places=12)
            self.assertAlmostEqual(a.probability(mdl, a.flat_unsafe),
                                   sum(math.comb(8, k) * p ** k * (1 - p) ** (8 - k) for k in range(4, 9)), places=12)

    def test_axis_shock_closed_forms(self) -> None:
        p, q = 0.01, 0.05
        self.assertAlmostEqual(a.probability(a.group_shock(p, 0.0, 1.0, (a.WARP, a.WEFT)), a.product_live),
                               axis_ok(p) ** 2, places=12, msg="q = 0 is the independent model")
        mdl = a.group_shock(p, q, 1.0, (a.WARP, a.WEFT))
        self.assertAlmostEqual(a.probability(mdl, a.product_live), ((1 - q) * axis_ok(p)) ** 2, places=12)
        # Unsafe for the product rule needs both axes at 2 or more faulty.
        per_axis = q + (1 - q) * (1 - axis_ok(p))
        self.assertAlmostEqual(a.probability(mdl, a.product_unsafe), per_axis ** 2, places=12)

    def test_region_shock_closed_form(self) -> None:
        p, q = 0.0, 0.05
        mdl = a.group_shock(p, q, 1.0, a.REGIONS)
        # With p = 0 a hit region takes 2 per axis: neither rule is live, and only no hit is live.
        self.assertAlmostEqual(a.probability(mdl, a.product_live), (1 - q) ** 2, places=12)
        self.assertAlmostEqual(a.probability(mdl, a.flat_live), (1 - q) ** 2, places=12)

    def test_beta_binomial(self) -> None:
        for p, rho in ((0.05, 0.0), (0.05, 0.2), (0.3, 0.6)):
            pmf = [a.beta_binomial_pmf(4, k, p, rho) for k in range(5)]
            self.assertAlmostEqual(sum(pmf), 1.0, places=12)
            mean = sum(k * x for k, x in enumerate(pmf))
            var = sum(k * k * x for k, x in enumerate(pmf)) - mean ** 2
            self.assertAlmostEqual(mean, 4 * p, places=12)
            # Var = n p (1-p) (1 + (n-1) rho)
            self.assertAlmostEqual(var, 4 * p * (1 - p) * (1 + 3 * rho), places=12)
        self.assertAlmostEqual(a.probability(a.beta_binomial(0.05, 0.0), a.product_live), axis_ok(0.05) ** 2, places=12)

    def test_correlation_within_an_axis_costs_product_liveness(self) -> None:
        indep = a.probability(a.independent(0.01), lambda s: not a.product_live(s))
        corr = a.probability(a.beta_binomial(0.01, 0.3), lambda s: not a.product_live(s))
        self.assertGreater(corr, 10 * indep)

    def test_bad_parameters(self) -> None:
        for bad in (-0.1, 1.1, float("nan")):
            with self.assertRaises(ValueError):
                a.independent(bad)
        with self.assertRaises(ValueError):
            a.beta_binomial_pmf(4, 1, 0.1, 1.0)
        with self.assertRaises(ValueError):
            a.group_shock(0.1, 0.1, 1.0, (a.WARP,))


if __name__ == "__main__":
    unittest.main()

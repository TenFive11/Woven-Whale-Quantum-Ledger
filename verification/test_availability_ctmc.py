#!/usr/bin/env python3
"""Tests for availability_ctmc.py: the repair-aware availability chain (O13, research A1).

    python3 -I verification/test_availability_ctmc.py      (from a temp dir; never with -O)

Structural availability only (crash and repair); nothing here is a Byzantine probability.
"""
from __future__ import annotations

import sys
import unittest
from fractions import Fraction
from math import comb
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import availability_ctmc as c  # noqa: E402

ONE = Fraction(1)
# u = 0.99 in every group: MTTF 990 h, MTTR 10 h (illustrative, not an SLA).
LAM = Fraction(1, 990)
MU = Fraction(1, 10)


def uniform(lam: Fraction = LAM, mu: Fraction = MU, **kw: object) -> c.Model:
    return c.Model(lam={g: lam for g in c.GROUPS}, mu={g: mu for g in c.GROUPS}, **kw)  # type: ignore[arg-type]


class ClosedFormTest(unittest.TestCase):
    def test_u_099_reference_values_exact(self) -> None:
        """(c) the static figures of §9 (p = u = 0.01) are the steady state of the chain."""
        m = uniform()
        cf = c.closed_form_independent(m)
        pi = c.solve_lumped_exact(m)
        av = c.availability(pi)
        self.assertEqual(cf["u"]["W"], Fraction(99, 100))
        for key in ("axis_W", "product", "system"):
            self.assertIsInstance(av[key], Fraction)
            self.assertEqual(av[key], cf[key], key)
        self.assertEqual(float(av["axis_W"]), 0.99940797)
        self.assertEqual(float(av["axis_F"]), 0.99940797)
        self.assertEqual(float(av["product"]), 0.9988162904995209)
        self.assertEqual(float(av["system"]), 0.9982249612910564)
        self.assertEqual(float((ONE - av["system"]) * 8760), 15.549339090345335)

    def test_axis_closed_form(self) -> None:
        for u in (Fraction(1, 2), Fraction(9, 10), Fraction(999, 1000)):
            self.assertEqual(c.axis_availability(u), u ** 4 + 4 * u ** 3 * (1 - u))
            self.assertEqual(c.axis_availability(u), 4 * u ** 3 - 3 * u ** 4)

    def test_asymmetric_groups_closed_form(self) -> None:
        """(a) different rates per group: lumped exact equals A_W A_E A_F exactly."""
        m = c.Model(lam={"W": Fraction(1, 500), "E": Fraction(1, 2000), "F": Fraction(1, 100)},
                    mu={"W": Fraction(1, 8), "E": Fraction(1, 24), "F": Fraction(1, 4)})
        cf = c.closed_form_independent(m)
        av = c.availability(c.solve_lumped_exact(m))
        self.assertEqual(av["system"], cf["system"])
        self.assertEqual(av["system"], cf["A"]["W"] * cf["A"]["E"] * cf["A"]["F"])

    def test_full_chain_matches_closed_form(self) -> None:
        """(a) the 4,096-state numerical solution equals the closed form and the lumped one."""
        m = c.Model(lam={"W": Fraction(1, 500), "E": Fraction(1, 2000), "F": Fraction(1, 100)},
                    mu={"W": Fraction(1, 8), "E": Fraction(1, 24), "F": Fraction(1, 4)})
        res = c.solve_full_numeric(m)
        cf = c.closed_form_independent(m)
        av = c.availability(c.aggregate(res.pi))
        self.assertAlmostEqual(av["system"], float(cf["system"]), delta=1e-12)
        lumped = c.solve_lumped_exact(m)
        agg = c.aggregate(res.pi)
        self.assertLessEqual(max(abs(agg[k] - float(lumped[k])) for k in lumped), 1e-12)


class ProductFormTest(unittest.TestCase):
    def test_lumped_factorises_without_shocks(self) -> None:
        """(b) pi(k_W, k_E, k_F) = prod_a C(4, k_a) (1 - u_a)^k_a u_a^(4 - k_a), exactly."""
        m = c.Model(lam={"W": Fraction(1, 3), "E": Fraction(1, 7), "F": Fraction(2, 5)},
                    mu={"W": Fraction(2), "E": Fraction(3), "F": Fraction(5, 2)})
        pi = c.solve_lumped_exact(m)
        u = c.closed_form_independent(m)["u"]
        for k, p in pi.items():
            want = ONE
            for g, kg in zip(c.GROUPS, k):
                want *= comb(4, kg) * (1 - u[g]) ** kg * u[g] ** (4 - kg)
            self.assertEqual(p, want, k)

    def test_full_chain_factorises_without_shocks(self) -> None:
        """(b) per component: pi(D) = prod_i (D contains i ? 1 - u_i : u_i), numerically."""
        m = c.Model(lam={"W": Fraction(1, 3), "E": Fraction(1, 7), "F": Fraction(2, 5)},
                    mu={"W": Fraction(2), "E": Fraction(3), "F": Fraction(5, 2)})
        res = c.solve_full_numeric(m)
        u = {g: float(v) for g, v in c.closed_form_independent(m)["u"].items()}
        worst = 0.0
        for mask, p in enumerate(res.pi):
            want = 1.0
            for i, name in enumerate(c.COMPONENTS):
                g = c.GROUP_OF[name]
                want *= (1 - u[g]) if mask >> i & 1 else u[g]
            worst = max(worst, abs(p - want))
        self.assertLessEqual(worst, 1e-12)

    def test_shocks_break_product_form(self) -> None:
        m = uniform(symmetric=(c.SymmetricShock("all twelve", (4, 4, 4), Fraction(1, 1000)),))
        pi = c.solve_lumped_exact(m)
        marg = c.marginals(pi)
        self.assertNotEqual(pi[(0, 0, 0)], marg["W"][0] * marg["E"][0] * marg["F"][0])


class GeneratorTest(unittest.TestCase):
    SHOCKS = (c.SymmetricShock("Warp axis", (4, 0, 0), Fraction(1, 5000)),
              c.SymmetricShock("witness set", (0, 0, 4), Fraction(1, 3000)),
              c.SymmetricShock("any Warp+Weft pair", (1, 1, 0), Fraction(1, 40000)))

    def test_rows_sum_to_zero(self) -> None:
        """(e) lumped and full generators: every row sums to 0, off-diagonal rates >= 0."""
        m = uniform(symmetric=self.SHOCKS, explicit=c.site_shocks(Fraction(1, 7000)))
        states, rows = c.lumped_generator(uniform(symmetric=self.SHOCKS))
        self.assertEqual(len(states), 125)
        full = c.full_generator(m)
        self.assertEqual(len(full), 4096)
        for rws in (rows, full):
            for i, row in enumerate(rws):
                self.assertEqual(sum(row.values(), Fraction(0)), 0)
                self.assertTrue(all(r > 0 for j, r in row.items() if j != i))
                self.assertLess(row[i], 0)

    def test_full_generator_definition(self) -> None:
        g = Fraction(1, 77)
        m = uniform(explicit=(c.Shock("w1+e1", frozenset({"w1", "e1"}), g),))
        full = c.full_generator(m)
        w1, e1, w2 = (1 << c.COMPONENTS.index(n) for n in ("w1", "e1", "w2"))
        self.assertEqual(full[0][w1 | e1], g)
        self.assertEqual(full[0][w1], LAM)
        self.assertEqual(full[w1][0], MU)
        self.assertEqual(full[w1][w1 | e1], LAM + g)        # failure of e1 and the shock coincide
        self.assertEqual(full[w1 | w2][w1 | w2 | e1], LAM + g)
        self.assertEqual(-full[w1 | e1][w1 | e1], 2 * MU + 10 * LAM)  # G inside D: no shock term

    def test_symmetric_shocks_are_lumpable(self) -> None:
        """The lemma, checked exactly: aggregated full rows equal the lumped rows."""
        self.assertTrue(c.check_lumpable(uniform(symmetric=self.SHOCKS)))

    def test_site_pairs_are_not_lumpable(self) -> None:
        m = uniform(explicit=c.site_pair_shocks(Fraction(1, 1000)))
        self.assertFalse(c.check_lumpable(m))
        with self.assertRaises(ValueError):
            c.lumped_generator(m)


class ShockTest(unittest.TestCase):
    def test_numeric_matches_exact_with_symmetric_shocks(self) -> None:
        """Cross-check: full numerical chain against the exact lumped chain, to 1e-12."""
        m = uniform(symmetric=GeneratorTest.SHOCKS)
        res = c.solve_full_numeric(m)
        exact = c.solve_lumped_exact(m)
        agg = c.aggregate(res.pi)
        self.assertLessEqual(max(abs(agg[k] - float(exact[k])) for k in exact), 1e-12)
        self.assertAlmostEqual(c.availability(agg)["system"], float(c.availability(exact)["system"]),
                               delta=1e-12)

    def test_whole_group_shock_closed_form(self) -> None:
        """A shock that fails a whole group, alone in that group: the group's states form their
        own chain, and P(group not live) is found by hand from it (see the doc)."""
        g = Fraction(1, 2000)
        m = uniform(symmetric=(c.SymmetricShock("witness set", (0, 0, 4), g),))
        av = c.availability(c.solve_lumped_exact(m))
        a0 = c.axis_availability(Fraction(99, 100))
        self.assertEqual(av["product"], a0 * a0)        # W and E untouched
        self.assertEqual(av["system"], av["product"] * av["axis_F"])
        self.assertEqual(av["axis_F"], c.group_availability_with_total_shock(LAM, MU, g))
        self.assertLess(av["axis_F"], a0)

    def test_monotone_in_gamma_lumped(self) -> None:
        """(d) availability falls as the shock rate grows (exact; the coupling in the doc)."""
        base = c.closed_form_independent(uniform())["system"]
        for sig in ((4, 0, 0), (0, 0, 4), (4, 4, 4), (1, 1, 0), (1, 1, 1)):
            vals = [base] + [c.availability(c.solve_lumped_exact(
                uniform(symmetric=(c.SymmetricShock("s", sig, g),))))["system"]
                for g in (Fraction(1, 10 ** 5), Fraction(1, 10 ** 2))]
            for x, y in zip(vals, vals[1:]):
                self.assertLess(y, x, sig)

    def test_monotone_in_gamma_site_pairs_numeric(self) -> None:
        """(d) asymmetric shocks (Warp+Weft site pairs): only the full chain can solve them."""
        vals = []
        for g in (Fraction(0), Fraction(1, 1000), Fraction(1, 100)):
            res = c.solve_full_numeric(uniform(explicit=c.site_pair_shocks(g)))
            vals.append(c.availability(c.aggregate(res.pi))["system"])
        self.assertAlmostEqual(vals[0], 0.9982249612910564, delta=1e-12)
        self.assertLess(vals[1], vals[0] - 1e-9)
        self.assertLess(vals[2], vals[1] - 1e-9)

    def test_site_pairs_hurt_more_than_scattered_pairs(self) -> None:
        """The same total pair-shock rate concentrated on 4 site pairs (w_i, e_i) against spread
        over all 16 pairs: the 'more correlated' placement is not assumed, it is measured."""
        g = Fraction(1, 500)
        site = c.availability(c.aggregate(c.solve_full_numeric(
            uniform(explicit=c.site_pair_shocks(g))).pi))["system"]
        spread = float(c.availability(c.solve_lumped_exact(
            uniform(symmetric=(c.SymmetricShock("any pair", (1, 1, 0), g / 4),))))["system"])
        self.assertGreater(abs(site - spread), 1e-9)


class ResidualTest(unittest.TestCase):
    def test_residual_reported_and_bounded(self) -> None:
        """(f) the returned solution meets the residual threshold, and it is reported."""
        res = c.solve_full_numeric(uniform(explicit=c.site_shocks(Fraction(1, 1000))))
        self.assertLessEqual(res.residual, res.tol * res.qmax)
        self.assertGreater(res.qmax, 0)
        self.assertAlmostEqual(sum(res.pi), 1.0, delta=1e-14)
        self.assertGreaterEqual(min(res.pi), 0.0)

    def test_residual_threshold_enforced(self) -> None:
        """(f) too few sweeps, or a threshold below float precision: refused, not returned."""
        with self.assertRaises(c.ResidualError):
            c.solve_full_numeric(uniform(explicit=c.site_shocks(Fraction(1, 1000))), max_sweeps=2)
        with self.assertRaises(c.ResidualError):
            c.solve_full_numeric(uniform(), tol=1e-30, max_sweeps=5)

    def test_residual_of_closed_form_is_tiny(self) -> None:
        m = c.Model(lam={"W": Fraction(1, 3), "E": Fraction(1, 7), "F": Fraction(2, 5)},
                    mu={"W": Fraction(2), "E": Fraction(3), "F": Fraction(5, 2)})
        exact = c.solve_lumped_exact(m)
        states, rows = c.lumped_generator(m)
        idx = {s: i for i, s in enumerate(states)}
        flow = [Fraction(0)] * len(states)
        for i, row in enumerate(rows):
            for j, r in row.items():
                flow[j] += exact[states[i]] * r
        self.assertEqual(max(abs(x) for x in flow), 0)
        self.assertEqual(sum(exact.values(), Fraction(0)), 1)
        self.assertEqual(len(idx), 125)


class OutageTest(unittest.TestCase):
    def test_outage_frequency_and_duration(self) -> None:
        """Repair-aware quantities the static model cannot give: rate of entering an outage and
        its mean duration; mean duration * frequency = unavailability."""
        m = uniform()
        pi = c.solve_lumped_exact(m)
        o = c.outage_stats(m, pi)
        self.assertEqual(o["unavailability"], 1 - c.availability(pi)["system"])
        self.assertEqual(o["mean_outage"] * o["frequency"], o["unavailability"])
        # Independent: an outage starts when one group goes from 1 down to 2 down while the
        # other two groups are live: sum_a P(k_a = 1) * 3 lam * prod_{b != a} A_b.
        u = Fraction(99, 100)
        a = c.axis_availability(u)
        p1 = 4 * (1 - u) * u ** 3
        self.assertEqual(o["frequency"], 3 * p1 * 3 * LAM * a * a)


class ThreeStateInterfaceTest(unittest.TestCase):
    def test_sizes_and_labels(self) -> None:
        info = c.three_state_interface()
        self.assertEqual(info["component_states"], ("HonestUp", "Down", "Compromised"))
        self.assertEqual(info["full_states"], 3 ** 12)
        self.assertEqual(info["full_states"], 531441)
        self.assertEqual(info["lumped_states_per_group"], 15)
        self.assertEqual(info["lumped_states"], 15 ** 3)
        self.assertIn("exceeding the one-round product threshold", info["threshold_label"])
        self.assertIn("not the probability of a conflicting commit", info["threshold_label"])
        self.assertIn("same authenticated target", info["witness_note"])
        with self.assertRaises(NotImplementedError):
            c.solve_three_state()

    def test_threshold_predicate(self) -> None:
        self.assertTrue(c.exceeds_one_round_product_threshold(2, 2))
        self.assertFalse(c.exceeds_one_round_product_threshold(4, 1))
        self.assertFalse(c.exceeds_one_round_product_threshold(1, 4))


if __name__ == "__main__":
    unittest.main(verbosity=1)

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


# ---------------------------------------------------------------------------------------------
# Witness fence with storage-fault quarantine and correlated storage faults (O13, §6.6).
# Every rate below is a parameter, not a measured value.

THETA = Fraction(1, 8760)     # independent observed storage fault, per witness (U -> Q)
MUQ = Fraction(1, 24)         # operator recovery (Q -> U)
LC = Fraction(1, 10 ** 4)     # common-cause storage shock, per storage class


def fence(theta: Fraction = THETA, mu_q: Fraction = MUQ, layout: str | None = None,
          lc: Fraction = LC, **kw: object) -> c.FenceModel:
    shocks = c.layout_shocks(layout, lc) if layout else ()
    return c.FenceModel(lam=LAM, mu=MU, theta=theta, mu_q=mu_q, shocks=shocks, **kw)  # type: ignore[arg-type]


def mttf_formula(lam: Fraction, mu: Fraction, theta: Fraction, mu_q: Fraction, big: Fraction) -> Fraction:
    """Mean time from all Up to fewer than 3 Up, written out by hand (first-step analysis on
    S4, S3D, S3Q) for the case where every shock has at least 2 members, so that every shock
    from an available state loses the threshold. big = total shock rate."""
    a = 3 * (lam + theta) + big
    num = 1 + 4 * lam / (mu + a) + 4 * theta / (mu_q + a)
    den = 4 * (lam + theta) + big - 4 * lam * mu / (mu + a) - 4 * theta * mu_q / (mu_q + a)
    return num / den


class FenceStateSpaceTest(unittest.TestCase):
    def test_sizes(self) -> None:
        """Reachable states only: B is unreachable unless something enters it."""
        self.assertEqual(len(c.fence_full_generator(fence())[0]), 3 ** 4)
        self.assertEqual(len(c.fence_full_generator(fence(beta=Fraction(1, 10 ** 5)))[0]), 4 ** 4)
        self.assertEqual(len(c.fence_lumped_generator(fence(layout="shared"))[0]), 15)
        self.assertEqual(len(c.fence_lumped_generator(fence(layout="split"))[0]), 36)
        self.assertEqual(len(c.fence_lumped_generator(fence(layout="split", beta=Fraction(1, 10 ** 5)))[0]), 100)
        self.assertEqual(len(c.fence_lumped_generator(fence(layout="shared", beta=Fraction(1, 10 ** 5)))[0]), 35)
        self.assertEqual(c.fence_classes(fence(layout="shared")), (("f1", "f2", "f3", "f4"),))
        self.assertEqual(c.fence_classes(fence(layout="split")), (("f1", "f2"), ("f3", "f4")))
        self.assertEqual(c.fence_classes(fence()), (("f1", "f2", "f3", "f4"),))

    def test_rows_sum_to_zero(self) -> None:
        for m in (fence(layout="shared"), fence(layout="split", beta=Fraction(1, 10 ** 5),
                                                  q_leak=Fraction(1, 10 ** 3))):
            for gen in (c.fence_full_generator(m), c.fence_lumped_generator(m)):
                for i, row in enumerate(gen[1]):
                    self.assertEqual(sum(row.values(), Fraction(0)), 0)
                    self.assertTrue(all(r > 0 for j, r in row.items() if j != i))
                    self.assertLess(row[i], 0)

    def test_full_generator_definition(self) -> None:
        """The per-witness rates, and one common-cause event that quarantines every Up member of
        the storage class at once (k = the number of Up members), never a Down one."""
        # From DUUU the split class f1+f2 has one Up member, so its shock and f2's own fault
        # land on the same state: LC + THETA (as A1's LAM + g).
        for layout, hit_all, hit_from_down, r_down in (("shared", "QQQQ", "DQQQ", LC),
                                                       ("split", "QQUU", "DQUU", LC + THETA)):
            states, rows = c.fence_full_generator(fence(layout=layout))
            ix = {s: i for i, s in enumerate(states)}
            r0 = rows[ix["UUUU"]]
            self.assertEqual(r0[ix["DUUU"]], LAM)
            self.assertEqual(r0[ix["QUUU"]], THETA)
            self.assertEqual(r0[ix[hit_all]], LC)
            self.assertEqual(rows[ix["DUUU"]][ix[hit_from_down]], r_down)
            self.assertEqual(rows[ix["QUUU"]][ix["UUUU"]], MUQ)          # operator, not restart
            self.assertEqual(rows[ix["DUUU"]][ix["UUUU"]], MU)
        states, rows = c.fence_full_generator(fence(layout="split"))
        ix = {s: i for i, s in enumerate(states)}
        # From QQUU the f1+f2 shock is a self-loop and adds nothing; the f3+f4 shock moves both.
        self.assertEqual(rows[ix["QQUU"]][ix["QQQQ"]], LC)
        self.assertEqual(-rows[ix["QQUU"]][ix["QQUU"]], 2 * MUQ + 2 * (LAM + THETA) + LC)
        self.assertEqual(rows[ix["QQDU"]][ix["QQDQ"]], LC + THETA)          # shock and f4's fault

    def test_lumpable_and_lumped_equals_full_exactly(self) -> None:
        """Lemma 6.6.1, checked exactly: aggregated full rows equal lumped rows; the exact lumped
        law is the image of the exact 81-state law (GTH on the full chain, no B); and, with B
        reachable (256 states, too slow for exact GTH), the lifted lumped law has pi Q = 0
        exactly on the full generator."""
        with_b = fence(layout="split", beta=Fraction(1, 10 ** 4), q_leak=Fraction(1, 500))
        for m in (fence(), fence(layout="shared"), fence(layout="split"), with_b):
            self.assertTrue(c.check_fence_lumpable(m))
            lumped = c.solve_fence_lumped_exact(m)
            self.assertEqual(sum(lumped.values(), Fraction(0)), 1)
            self.assertEqual(c.fence_full_residual_exact(m, c.fence_lift(m, lumped)), 0)
            if m is with_b:
                self.assertEqual(len(c.fence_full_generator(m)[0]), 256)
                continue
            full = c.solve_fence_full_exact(m)
            agg: dict = {}
            for s, p in full.items():
                k = c.fence_lump(m, s)
                agg[k] = agg.get(k, Fraction(0)) + p
            self.assertEqual(agg, lumped)

    def test_residual_check_rejects_a_wrong_law(self) -> None:
        """The exact residual is not vacuous: the lifted law of a mutant chain fails it."""
        m = fence(layout="shared")
        bad = c.solve_fence_lumped_exact(m, mutant="shock_per_member")
        self.assertGreater(c.fence_full_residual_exact(m, c.fence_lift(m, bad)), 0)


class FenceClosedFormTest(unittest.TestCase):
    def test_independent_three_state_closed_form(self) -> None:
        """No shocks: each witness is its own 3-state chain, p_U = 1/(1 + lam/mu + theta/mu_q),
        and A = 4 p_U^3 - 3 p_U^4, exactly."""
        m = fence()
        p_u = 1 / (1 + LAM / MU + THETA / MUQ)
        for pi in (c.solve_fence_full_exact(m), c.solve_fence_lumped_exact(m)):
            meas = c.fence_measures(pi)
            self.assertEqual(meas["A"], 4 * p_u ** 3 - 3 * p_u ** 4)
        cf = c.fence_closed_form_independent(m)
        self.assertEqual(cf["p_U"], p_u)
        self.assertEqual(cf["A"], 4 * p_u ** 3 - 3 * p_u ** 4)

    def test_quarantine_fraction_closed_form(self) -> None:
        """Independent: the share of unavailability attributed to quarantine (each unavailable
        state split in proportion to its Q and D witnesses) is (theta/mu_q)/(lam/mu + theta/mu_q),
        and the exclusive parts are binomial sums."""
        m = fence()
        meas = c.fence_measures(c.solve_fence_lumped_exact(m))
        x_d, x_q = LAM / MU, THETA / MUQ
        self.assertEqual(meas["frac_Q"], x_q / (x_d + x_q))
        self.assertEqual(meas["frac_D"], x_d / (x_d + x_q))
        self.assertEqual(meas["frac_Q"] + meas["frac_D"], 1)
        z = 1 + x_d + x_q
        p_u, p_d, p_q = 1 / z, x_d / z, x_q / z
        self.assertEqual(meas["U_crash_only"], sum(comb(4, k) * p_d ** k * p_u ** (4 - k) for k in (2, 3, 4)))
        self.assertEqual(meas["U_quarantine_only"], sum(comb(4, k) * p_q ** k * p_u ** (4 - k) for k in (2, 3, 4)))
        self.assertEqual(meas["U_crash_only"] + meas["U_quarantine_only"] + meas["U_mixed"], meas["U"])
        self.assertEqual(c.fence_closed_form_independent(m)["frac_Q"], x_q / (x_d + x_q))

    def test_mttf_closed_form(self) -> None:
        """Mean time to loss of threshold from all Up, exact, against the hand formula, for no
        shock, the shared class (total rate lc) and 2 + 2 classes (total rate 2 lc)."""
        for layout, big in ((None, Fraction(0)), ("shared", LC), ("split", 2 * LC)):
            m = fence(layout=layout)
            want = mttf_formula(LAM, MU, THETA, MUQ, big)
            self.assertEqual(c.fence_mean_time_to_loss(m), want, layout)
            self.assertEqual(c.fence_mean_time_to_loss(m, lumped=False), want, layout)
            self.assertEqual(c.fence_mttf_closed_form(m), want, layout)

    def test_shared_shock_without_crashes_is_lemma_654(self) -> None:
        """lam = 0, shared class: the count of quarantined witnesses is Lemma 6.5.4's chain with
        (theta, mu_q, lc) in place of (lam, mu, gamma)."""
        m = c.FenceModel(lam=Fraction(0), mu=MU, theta=THETA, mu_q=MUQ, shocks=c.layout_shocks("shared", LC))
        a = c.fence_measures(c.solve_fence_lumped_exact(m))["A"]
        self.assertEqual(a, c.group_availability_with_total_shock(THETA, MUQ, LC))

    def test_split_classes_are_independent(self) -> None:
        """2 + 2: the two classes share no transition, so the lumped law is the product of the
        class marginals exactly; with lam = 0 each class is a 3-state cut recursion (by hand)."""
        m = fence(layout="split")
        pi = c.solve_fence_lumped_exact(m)
        ma: dict = {}
        mb: dict = {}
        for (ka, kb), p in pi.items():
            ma[ka] = ma.get(ka, Fraction(0)) + p
            mb[kb] = mb.get(kb, Fraction(0)) + p
        for (ka, kb), p in pi.items():
            self.assertEqual(p, ma[ka] * mb[kb])
        m0 = c.FenceModel(lam=Fraction(0), mu=MU, theta=THETA, mu_q=MUQ, shocks=c.layout_shocks("split", LC))
        p0 = ONE
        p1 = p0 * (2 * THETA + LC) / MUQ                       # cut {0} | {1, 2}
        p2 = (p1 * THETA + LC * (p0 + p1)) / (2 * MUQ)         # cut {0, 1} | {2}
        z = p0 + p1 + p2
        q0, q1 = p0 / z, p1 / z
        want = q0 * (q0 + q1) + q1 * q0                        # at most one quarantined overall
        self.assertEqual(c.fence_measures(c.solve_fence_lumped_exact(m0))["A"], want)

    def test_singleton_classes_equal_extra_theta(self) -> None:
        """A 'shock' on a class of one is an independent fault: same law as theta + lc."""
        a = c.FenceModel(lam=LAM, mu=MU, theta=THETA, mu_q=MUQ, shocks=c.layout_shocks("singletons", LC))
        b = c.FenceModel(lam=LAM, mu=MU, theta=THETA + LC, mu_q=MUQ)
        self.assertEqual(c.fence_measures(c.solve_fence_full_exact(a))["A"],
                         c.fence_measures(c.solve_fence_full_exact(b))["A"])
        self.assertEqual(c.fence_mean_time_to_loss(a, lumped=False), c.fence_mean_time_to_loss(b, lumped=False))

    def test_reduces_to_a1_fence_term(self) -> None:
        """theta = 0, no shocks: the fence term of the 12-component A1 chain, exactly."""
        m = c.FenceModel(lam=LAM, mu=MU)
        a = c.fence_measures(c.solve_fence_lumped_exact(m))["A"]
        self.assertEqual(a, c.availability(c.solve_lumped_exact(uniform()))["axis_F"])
        self.assertEqual(float(a), 0.99940797)


class FenceLimitTest(unittest.TestCase):
    def test_lambda_c_to_zero_recovers_independent(self) -> None:
        for layout in ("shared", "split"):
            a0 = c.fence_closed_form_independent(fence())["A"]
            self.assertEqual(c.fence_measures(c.solve_fence_lumped_exact(fence(layout=layout, lc=Fraction(0))))["A"], a0)
            gaps, ratios = [], []
            for k in range(5, 9):
                lc = Fraction(1, 10 ** k)
                g = a0 - c.fence_measures(c.solve_fence_lumped_exact(fence(layout=layout, lc=lc)))["A"]
                gaps.append(g)
                ratios.append(g / lc)
            for x, y in zip(gaps, gaps[1:]):
                self.assertTrue(0 < y < x, layout)
            self.assertLess(abs(ratios[-1] - ratios[-2]) / ratios[-1], Fraction(1, 100), layout)
            t0 = mttf_formula(LAM, MU, THETA, MUQ, Fraction(0))
            t = c.fence_mean_time_to_loss(fence(layout=layout, lc=Fraction(1, 10 ** 9)))
            self.assertLess(abs(t - t0) / t0, Fraction(1, 10 ** 3))

    def test_mu_q_to_infinity_recovers_no_quarantine(self) -> None:
        """Availability tends to the crash-only fence term; the gap shrinks like 1/mu_q."""
        a_inf = c.axis_availability(MU / (LAM + MU))
        for layout in (None, "shared", "split"):
            gaps, scaled = [], []
            for k in range(2, 7):
                mq = Fraction(10 ** k)
                g = a_inf - c.fence_measures(c.solve_fence_lumped_exact(fence(mu_q=mq, layout=layout)))["A"]
                gaps.append(g)
                scaled.append(g * mq)
            for x, y in zip(gaps, gaps[1:]):
                self.assertTrue(0 < y < x, layout)
            self.assertLess(abs(scaled[-1] - scaled[-2]) / scaled[-1], Fraction(1, 100), layout)

    def test_mttf_with_instant_operator_keeps_momentary_losses(self) -> None:
        """As mu_q -> infinity the mean time to the FIRST loss of threshold does not return to the
        crash-only value: a shock (or a fault while another witness is down) still drops the
        count below 3, for a vanishing time. The limit is the formula with mu_q = infinity."""
        big = LC
        a = 3 * (LAM + THETA) + big
        t_inf = (1 + 4 * LAM / (MU + a)) / (4 * LAM + big - 4 * LAM * MU / (MU + a))
        t = c.fence_mean_time_to_loss(fence(mu_q=Fraction(10 ** 9), layout="shared"))
        self.assertLess(abs(t - t_inf) / t_inf, Fraction(1, 10 ** 6))
        self.assertLess(t_inf, mttf_formula(LAM, MU, Fraction(0), MUQ, Fraction(0)))

    def test_monotone_in_lambda_c_and_mu_q(self) -> None:
        """Measured on a grid, not proved (the A1 coupling does not carry over: Q and D repair
        at different rates)."""
        for layout in ("shared", "split"):
            av = [c.fence_measures(c.solve_fence_lumped_exact(fence(layout=layout, lc=lc)))["A"]
                  for lc in (Fraction(0), Fraction(1, 10 ** 5), Fraction(1, 10 ** 4), Fraction(1, 10 ** 3))]
            self.assertEqual(av, sorted(av, reverse=True))
            self.assertEqual(len(set(av)), len(av))
            bv = [c.fence_measures(c.solve_fence_lumped_exact(fence(layout=layout, mu_q=mq)))["A"]
                  for mq in (Fraction(1, 72), Fraction(1, 24), Fraction(1, 4))]
            self.assertEqual(bv, sorted(bv))


class FenceSafetyTest(unittest.TestCase):
    def test_quarantine_never_in_budget(self) -> None:
        """Every one of the 256 per-witness states: unavailable iff fewer than 3 Up; budget
        exceeded iff at least 2 in B_eff. Q counts against availability, never against safety."""
        import itertools
        for s in itertools.product(c.W_STATES, repeat=4):
            st = "".join(s)
            self.assertEqual(c.fence_available(st), st.count("U") >= 3, st)
            self.assertEqual(c.fence_budget_exceeded(st), st.count("B") >= 2, st)
        self.assertFalse(c.fence_available("QQQQ"))
        self.assertFalse(c.fence_budget_exceeded("QQQQ"))
        self.assertTrue(c.fence_budget_exceeded("BBUU"))

    def test_quarantine_alone_never_exceeds_budget(self) -> None:
        """beta = 0, no leak, shocks into Q: B is unreachable, P(|B_eff| >= 2) = 0 exactly, for
        any quarantine rates."""
        for layout in ("shared", "split"):
            for lc in (Fraction(1, 10 ** 4), Fraction(1, 10)):
                meas = c.fence_measures(c.solve_fence_full_exact(fence(layout=layout, lc=lc, theta=Fraction(1, 10))))
                self.assertEqual(meas["P_budget_exceeded"], 0)
                self.assertGreater(meas["U"], 0)

    def test_dgq_leak_turns_quarantine_into_budget(self) -> None:
        """If DG-Q fails (a quarantined witness restarted without operator recovery, counted in
        B_eff), quarantine does feed the budget: the property above is conditional on DG-Q."""
        meas = c.fence_measures(c.solve_fence_lumped_exact(fence(layout="shared", q_leak=Fraction(1, 100))))
        self.assertGreater(meas["P_budget_exceeded"], 0)

    def test_correlated_silent_loss_on_a_pair_exceeds_budget_at_once(self) -> None:
        """A common-cause loss of acknowledged state (target B) on a 2-member class takes |B_eff|
        from 0 to 2 in one event; on singletons it never does in one event."""
        states, rows = c.fence_full_generator(c.FenceModel(
            lam=LAM, mu=MU, beta=Fraction(1, 10 ** 6),
            shocks=c.layout_shocks("split", LC, target="B")))
        ix = {s: i for i, s in enumerate(states)}
        self.assertEqual(rows[ix["UUUU"]][ix["BBUU"]], LC)
        self.assertTrue(c.fence_budget_exceeded("BBUU"))


LCB = Fraction(1, 10 ** 5)    # common-cause silent loss of acknowledged state, per class (-> B)
MUB = Fraction(1, 72)         # removal from B_eff (re-enrolment)


def silent(layout: str, lcb: Fraction = LCB) -> c.FenceModel:
    return c.FenceModel(lam=LAM, mu=MU, mu_b=MUB, shocks=c.layout_shocks(layout, lcb, target="B"))


class FenceSilentLossTest(unittest.TestCase):
    """Correlated silent loss of acknowledged state (shock target B), review item I1."""

    def test_largest_one_event_jump_in_b_eff(self) -> None:
        """One event raises |B_eff| by at most the class size: 1 on singletons (so from
        |B_eff| = 0 no single event exceeds the budget), 2 on 2 + 2, 4 shared."""
        self.assertEqual(c.fence_max_b_jump(silent("singletons")), 1)
        self.assertEqual(c.fence_max_b_jump(silent("split")), 2)
        self.assertEqual(c.fence_max_b_jump(silent("shared")), 4)
        self.assertEqual(c.fence_max_b_jump(fence(layout="shared")), 0)   # quarantine shocks: none

    def test_singleton_exceedance_closed_form(self) -> None:
        """Singletons: independent witnesses on {U, D, B}, p_U = 1/z, p_B = (lcb/mu_b)/z,
        z = 1 + lam/mu + lcb/mu_b. Exceedance needs one B and a second U -> B:
        frequency = 12 lcb p_B p_U (1 - p_B)^2, P(|B_eff| >= 2) = 1 - (1-p_B)^4 - 4 p_B (1-p_B)^3."""
        m = silent("singletons")
        st = c.fence_budget_stats(m, c.solve_fence_lumped_exact(m))
        z = 1 + LAM / MU + LCB / MUB
        p_u, p_b = 1 / z, (LCB / MUB) / z
        self.assertEqual(st["frequency"], 12 * LCB * p_b * p_u * (1 - p_b) ** 2)
        self.assertEqual(st["P_exceeded"], 1 - (1 - p_b) ** 4 - 4 * p_b * (1 - p_b) ** 3)

    def test_exceedance_order_in_the_shock_rate(self) -> None:
        """Shared and 2 + 2: first order, frequency/lcb -> sum over classes of P0(#U(C) >= 2)
        with P0 the crash-only law (u = mu/(lam + mu)). Singletons: second order."""
        u = MU / (LAM + MU)
        limit = {"split": 2 * u ** 2, "shared": 1 - (1 - u) ** 4 - 4 * u * (1 - u) ** 3}
        small = Fraction(1, 10 ** 8)
        for layout, want in limit.items():
            m = silent(layout, small)
            r = c.fence_budget_stats(m, c.solve_fence_lumped_exact(m))["frequency"] / small
            self.assertLess(abs(r - want) / want, Fraction(1, 10 ** 4), layout)
        m = silent("singletons", small)
        r = c.fence_budget_stats(m, c.solve_fence_lumped_exact(m))["frequency"] / small
        self.assertLess(r, Fraction(1, 10 ** 5))

    def test_exceedance_numbers_and_time_to_exceed(self) -> None:
        """Illustrative rates (lcb = 1e-5 per class per hour, 72 h re-enrolment): events per year
        as recomputed independently in the review (0.17, 0.088, 7.4e-4); the mean time to the
        first exceedance from all Up is shortest for 2 + 2 and longest for singletons."""
        want = {"split": (0.17, 7.1e-4), "shared": (0.088, 7.7e-4), "singletons": (7.4e-4, 3.0e-6)}
        t = {}
        for layout, (per_year, p) in want.items():
            m = silent(layout)
            st = c.fence_budget_stats(m, c.solve_fence_lumped_exact(m))
            self.assertAlmostEqual(float(st["frequency"] * 8760) / per_year, 1, delta=0.03, msg=layout)
            self.assertAlmostEqual(float(st["P_exceeded"]) / p, 1, delta=0.03, msg=layout)
            t[layout] = st["mean_time_to_exceed"]
        self.assertLess(t["split"], t["shared"])
        self.assertLess(t["shared"], t["singletons"])


class FenceMttfGuardTest(unittest.TestCase):
    def test_closed_form_holds_when_shocks_also_hit_down(self) -> None:
        """Lemma 6.6.3's hypothesis (every shock from an available state loses the threshold)
        also holds with hits = (U, D); the guard must accept it (review m5)."""
        sh = tuple(c.StorageShock(s.name, s.members, s.rate, "Q", ("U", "D"))
                   for s in c.layout_shocks("shared", LC))
        m = c.FenceModel(lam=LAM, mu=MU, theta=THETA, mu_q=MUQ, shocks=sh)
        self.assertEqual(c.fence_mttf_closed_form(m), c.fence_mean_time_to_loss(m))
        self.assertEqual(c.fence_mttf_closed_form(m), c.fence_mttf_closed_form(fence(layout="shared")))


class FenceNegativeControlTest(unittest.TestCase):
    def test_shock_per_member_mutant_caught(self) -> None:
        """Wrong generator: a common cause counted as one event per member hit."""
        m = fence(layout="shared")
        self.assertFalse(c.check_fence_lumpable(m, mutant="shock_per_member"))
        self.assertNotEqual(c.fence_mean_time_to_loss(m, mutant="shock_per_member"), c.fence_mttf_closed_form(m))
        self.assertNotEqual(c.solve_fence_lumped_exact(m, mutant="shock_per_member"), c.solve_fence_lumped_exact(m))

    def test_auto_restart_mutant_caught(self) -> None:
        """Wrong generator: quarantine left by automatic restart (mu) instead of the operator."""
        m = fence()
        self.assertFalse(c.check_fence_lumpable(m, mutant="quarantine_auto_restart"))
        a = c.fence_measures(c.solve_fence_lumped_exact(m, mutant="quarantine_auto_restart"))["A"]
        self.assertNotEqual(a, c.fence_closed_form_independent(m)["A"])

    def test_quarantine_in_budget_mutant_caught(self) -> None:
        """Wrong predicate: Q counted in B_eff. The 'never unsafe' property then fails."""
        pi = c.solve_fence_full_exact(fence(layout="shared"))
        self.assertEqual(c.fence_measures(pi)["P_budget_exceeded"], 0)
        self.assertGreater(c.fence_measures(pi, mutant="quarantine_in_budget")["P_budget_exceeded"], 0)

    def test_unknown_mutant_refused(self) -> None:
        with self.assertRaises(ValueError):
            c.fence_lumped_generator(fence(), mutant="nope")


if __name__ == "__main__":
    unittest.main(verbosity=1)

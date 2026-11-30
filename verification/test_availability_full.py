#!/usr/bin/env python3
"""Tests for verification/availability_full: the full correlated availability CTMC (O13-F).

    nice -n 19 python3 -I verification/test_availability_full.py   (from a temp dir; never -O)

The owner's O13 ruling (state.json, "Phase 3 binding decisions", item 5) fixes the model:
  baseline  X = (W1..W4, E1..E4, F1..F4), validators {H, D}, witnesses {H, D, Q}: 20,736 states;
  extended  witnesses {H, D, Q, U} (silent loss U): 2^8 * 4^4 = 65,536 states.
This file checks the generator, the independent closed form, the limiting cases, the recovery
capacity and four planted errors. Scenario tables and their cross-checks are in
test_availability_full_scenarios.py.

Every rate below is an illustrative model parameter, never a measured value. Structural
availability is not consensus liveness.

Runtime budget (target: well under two minutes on one core). How it is kept:
  - exact checks run on the small projected chains (81 or 256 witness states, 256 validator
    states) or with integer arithmetic, not with Fraction Gaussian elimination on the full chain;
  - the full chains are built once per parameter set and cached in this module (_CACHE);
  - only four full Gauss-Seidel solves run here (24 h, 720 h, the 720 h A1-rule control and one
    correlated solve), each with a sweep cap, so a non-converging solve fails fast;
  - the extended 65,536-state chain is never solved by Gauss-Seidel here: its independent case is
    certified exactly (integer residual), which is both faster and stronger.
"""
from __future__ import annotations

import sys
import time
import unittest
from fractions import Fraction
from pathlib import Path
from typing import Dict, List, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
from availability_full import measures as X  # noqa: E402
from availability_full import model as M  # noqa: E402
from availability_full import solve as S  # noqa: E402

F = Fraction
_T0 = time.perf_counter()

# Illustrative rates (per hour), as maths §6.5 and §6.6: MTTF 990 h, MTTR 10 h (u = 0.99) for
# validators and witness crashes; an observed storage fault once per 8,760 h per witness;
# authorized recovery 24 h. Not measured; not an SLA.
LAM = F(1, 990)
MU = F(1, 10)
KAPPA = F(1, 8760)
NU = F(1, 24)
ETA = F(1, 87600)       # silent loss once per 10 years per witness (illustrative)
DELTA = F(1, 720)       # silent loss detected and quarantined after 30 days on average (illustrative)


def base(**kw: object) -> M.Params:
    args: Dict[str, object] = dict(lam_v=LAM, mu_v=MU, lam_f=LAM, mu_f=MU, kappa=KAPPA, nu=NU)
    args.update(kw)
    return M.Params.make(**args)  # type: ignore[arg-type]


def correlated_events(extended: bool = False) -> tuple:
    """Every owner event type, with overlapping domains: site power (w_i, e_i, f_i) outages,
    a host domain coinciding with site 1, power with uncertain durability on sites 2 and 3,
    shared storage uncertainty on all four witnesses, a Weft-axis partition, and (extended) a
    silent shared domain."""
    ev = list(M.site_events("power", F(1, 10000), kind="outage"))
    ev.append(M.Event("host-1", F(1, 20000), validators=(0, 4), witnesses=(0,), kind="outage"))
    ev.append(M.Event("power-uncertain-2+3", F(1, 50000), validators=(1, 5, 2, 6), witnesses=(1, 2),
                      kind="uncertain"))
    ev.append(M.Event("storage-shared", F(1, 100000), witnesses=(0, 1, 2, 3), kind="uncertain"))
    ev.append(M.Event("partition-weft", F(1, 30000), validators=(4, 5, 6, 7), kind="outage"))
    if extended:
        ev.append(M.Event("silent-2+2", F(1, 200000), witnesses=(2, 3), kind="silent"))
    return tuple(ev)


def correlated(extended: bool = False, **kw: object) -> M.Params:
    extra: Dict[str, object] = dict(events=correlated_events(extended), capacity=2, kappa_D=F(1, 50000))
    if extended:
        extra.update(extended=True, eta=ETA, eta_D=F(1, 175200), delta=DELTA)
    extra.update(kw)
    return base(**extra)


_CACHE: Dict[object, object] = {}


def cached(key: object, fn):  # noqa: ANN001, ANN201
    if key not in _CACHE:
        _CACHE[key] = fn()
    return _CACHE[key]


# ---------------------------------------------------------------------------------------------
# A code-independent reference generator, with the same modelling choices, written state by
# state from the ruling. It shares no generator code with availability_full.model (it reads the
# Params and Event containers and uses the digit codes H, D, Q, U = 0..3), but it encodes the
# same reading of the ruling (U unchanged by outage and uncertain events; capacity on Q -> H
# only). It catches coding errors, not modelling errors.

def reference_rows(p: M.Params, states: Sequence[int]) -> Dict[int, Dict[int, Fraction]]:
    s_count = 4 if p.extended else 3
    out_all: Dict[int, Dict[int, Fraction]] = {}
    cap = p.capacity if p.capacity is not None else 4
    for x in states:
        v, w = x % 256, x // 256
        dig = [(w // s_count ** j) % s_count for j in range(4)]
        out: Dict[int, Fraction] = {}

        def add(v2: int, d2: List[int], r: Fraction) -> None:
            if r == 0:
                return
            y = v2 + 256 * sum(d * s_count ** j for j, d in enumerate(d2))
            if y != x:
                out[y] = out.get(y, F(0)) + r

        for i in range(8):
            if v >> i & 1:
                add(v & ~(1 << i), dig, p.mu_v[i])
            else:
                add(v | (1 << i), dig, p.lam_v[i])
        k = dig.count(2)
        for j in range(4):
            def to(t: int) -> List[int]:
                d2 = list(dig)
                d2[j] = t
                return d2
            s = dig[j]
            if s == 0:
                add(v, to(1), p.lam_f[j])
                add(v, to(2), p.kappa[j])
                if p.extended:
                    add(v, to(3), p.eta[j])
            elif s == 1:
                add(v, to(0), p.mu_f[j])
                add(v, to(2), p.kappa_D[j])
                if p.extended:
                    add(v, to(3), p.eta_D[j])
            elif s == 2:
                add(v, to(0), p.nu[j] * min(k, cap) / k)
            else:
                add(v, to(2), p.delta[j])
        for e in p.events:
            v2 = v
            for i in e.validators:
                v2 |= 1 << i
            d2 = list(dig)
            for j in e.witnesses:
                if e.kind == "outage" and d2[j] == 0:
                    d2[j] = 1
                elif e.kind == "uncertain" and d2[j] in (0, 1):
                    d2[j] = 2
                elif e.kind == "silent" and d2[j] in (0, 1):
                    d2[j] = 3
            add(v2, d2, e.rate)
        out_all[x] = out
    return out_all


def off_diagonal(rows: Sequence[Dict[int, object]], x: int) -> Dict[int, object]:
    return {y: r for y, r in rows[x].items() if y != x}


def reference_mismatches(chain: M.Chain, rows: Sequence[Dict[int, Fraction]], step: int = 1) -> int:
    ref = reference_rows(chain.params, range(0, chain.n, step))
    return sum(1 for x, row in ref.items() if off_diagonal(rows, x) != row)


# ---------------------------------------------------------------------------------------------

class StateSpaceTest(unittest.TestCase):
    def test_state_counts(self) -> None:
        self.assertEqual(M.Chain(base()).n, 20_736)
        self.assertEqual(256 * 3 ** 4, 20_736)
        self.assertEqual(M.Chain(base(extended=True, eta=ETA, delta=DELTA)).n, 65_536)
        self.assertEqual(2 ** 8 * 4 ** 4, 65_536)

    def test_encoding_round_trip(self) -> None:
        for p in (base(), base(extended=True, eta=ETA, delta=DELTA)):
            ch = M.Chain(p)
            for x in range(0, ch.n, 97):
                v, d = ch.decode(x)
                self.assertEqual(ch.encode(v, d), x)
            self.assertEqual(ch.decode(0), (0, (M.H,) * 4))

    def test_reachable_sets(self) -> None:
        self.assertEqual(len(M.Chain(base()).reachable()), 20_736)
        # kappa = 0 and nothing targets Q: the Q states are not reachable from all-healthy.
        self.assertEqual(len(M.Chain(base(kappa=0)).reachable()), 256 * 2 ** 4)
        self.assertEqual(len(M.Chain(base(extended=True, eta=ETA, delta=DELTA)).reachable()), 65_536)

    def test_live_predicate(self) -> None:
        ch = M.Chain(base())
        self.assertTrue(ch.live(ch.encode(0b0001_0001, (M.H, M.H, M.H, M.D))))
        self.assertFalse(ch.live(ch.encode(0b0000_0011, (M.H,) * 4)))           # two Warp down
        self.assertFalse(ch.live(ch.encode(0, (M.H, M.H, M.D, M.Q))))           # two witnesses out
        self.assertFalse(ch.live(ch.encode(0, (M.H, M.H, M.Q, M.Q))))           # Q counts against
        self.assertEqual(sum(1 for x in range(ch.n) if ch.live(x)), 5 * 5 * 9)   # 225 live states

    def test_parameter_validation(self) -> None:
        with self.assertRaises(ValueError):
            base(eta=ETA)                                    # U needs the extended chain
        with self.assertRaises(ValueError):
            base(extended=True, eta=ETA, delta=0)            # U would be absorbing
        with self.assertRaises(ValueError):
            base(lam_v=-LAM)
        with self.assertRaises(ValueError):
            base(capacity=0)
        with self.assertRaises(ValueError):
            base(events=(M.Event("x", F(1), witnesses=(0,), kind="silent"),))   # baseline has no U
        with self.assertRaises(ValueError):
            M.Event("x", F(1), witnesses=(0,), kind="repair")


def corr_rows(extended: bool) -> List[Dict[int, Fraction]]:
    return cached(("rows", extended), lambda: M.Chain(correlated(extended)).rows(Fraction))  # type: ignore[no-any-return]


class GeneratorTest(unittest.TestCase):
    def rows(self, extended: bool) -> List[Dict[int, Fraction]]:
        return corr_rows(extended)

    def test_invariants_exact(self) -> None:
        """Q_ij >= 0 off the diagonal and every row sums to 0, exactly, on both chains."""
        for extended in (False, True):
            rows = self.rows(extended)
            self.assertEqual(len(rows), 65_536 if extended else 20_736)
            for x, row in enumerate(rows):
                for y, r in row.items():
                    if y != x:
                        self.assertGreater(r, 0, (x, y))
                self.assertEqual(sum(row.values(), F(0)), 0, x)
            self.assertEqual(M.check_generator(rows), [])

    def test_float_rows_match_exact(self) -> None:
        ch = M.Chain(correlated())
        exact = self.rows(False)
        flt = ch.rows(float)
        for x in range(0, ch.n, 37):
            self.assertEqual(off_diagonal(flt, x), {y: float(r) for y, r in off_diagonal(exact, x).items()})

    def test_equals_reference_generator_baseline(self) -> None:
        ch = M.Chain(correlated())
        self.assertEqual(reference_mismatches(ch, self.rows(False)), 0)

    def test_equals_reference_generator_extended(self) -> None:
        ch = M.Chain(correlated(True))
        self.assertEqual(reference_mismatches(ch, self.rows(True), step=3), 0)

    def test_rules_hold(self) -> None:
        for extended in (False, True):
            ch = M.Chain(correlated(extended))
            self.assertEqual(M.check_rules(ch, self.rows(extended)), [])

    def test_hand_entries(self) -> None:
        """Coinciding events add: site 1 power and host-1 have the same target from all-healthy."""
        ch = M.Chain(correlated())
        rows = self.rows(False)
        site1 = ch.encode(0b0001_0001, (M.D, M.H, M.H, M.H))
        self.assertEqual(rows[0][site1], F(1, 10000) + F(1, 20000))
        # exit rate of all-healthy, by hand: 8 validator failures, 4 crashes, 4 storage faults,
        # every event (each changes the all-healthy state).
        events = sum((e.rate for e in correlated_events()), F(0))
        self.assertEqual(-rows[0][0], 8 * LAM + 4 * LAM + 4 * KAPPA + events)
        # Storage uncertainty moves D witnesses to Q as well; Q stays Q.
        x = ch.encode(0, (M.H, M.D, M.Q, M.H))
        self.assertEqual(rows[x][ch.encode(0, (M.Q, M.Q, M.Q, M.Q))], F(1, 100000))
        # Outage on site 3 leaves a quarantined witness quarantined (target has f3 = Q, w3, e3 down).
        y = ch.encode(0, (M.H, M.H, M.Q, M.H))
        self.assertEqual(rows[y][ch.encode(0b0100_0100, (M.H, M.H, M.Q, M.H))], F(1, 10000))
        # kappa_D: D -> Q on its own.
        z = ch.encode(0, (M.D, M.H, M.H, M.H))
        self.assertEqual(rows[z][ch.encode(0, (M.Q, M.H, M.H, M.H))], F(1, 50000))

    def test_extended_hand_entries(self) -> None:
        ch = M.Chain(correlated(True))
        rows = self.rows(True)
        x = ch.encode(0, (M.U, M.H, M.H, M.H))
        self.assertEqual(rows[x][ch.encode(0, (M.Q, M.H, M.H, M.H))], DELTA)
        self.assertNotIn(ch.encode(0, (M.H, M.H, M.H, M.H)), rows[x])        # no U -> H
        self.assertNotIn(ch.encode(0, (M.D, M.H, M.H, M.H)), rows[x])        # no U -> D
        self.assertEqual(rows[0][ch.encode(0, (M.U, M.H, M.H, M.H))], ETA)
        d = ch.encode(0, (M.D, M.H, M.H, M.H))
        self.assertEqual(rows[d][ch.encode(0, (M.U, M.H, M.H, M.H))], F(1, 175200))
        # silent shared domain on f3, f4
        self.assertEqual(rows[0][ch.encode(0, (M.H, M.H, M.U, M.U))], F(1, 200000))


class IndependentClosedFormTest(unittest.TestCase):
    def test_pi_h_closed_form(self) -> None:
        """The owner's closed form pi_H = 1 / (1 + lambda/mu + kappa/nu), exactly."""
        cf = X.closed_form(base())
        self.assertEqual(cf["pi_H"], 1 / (1 + LAM / MU + KAPPA / NU))
        law = X.witness_state_law(base(), 0)
        self.assertEqual(law[M.H], 1 / (1 + LAM / MU + KAPPA / NU))
        self.assertEqual(sum(law), 1)
        u = MU / (LAM + MU)
        a = 4 * u ** 3 - 3 * u ** 4
        ph = cf["pi_H"]
        self.assertEqual(cf["A_W"], a)
        self.assertEqual(cf["A_E"], a)
        self.assertEqual(cf["A_F"], 4 * ph ** 3 - 3 * ph ** 4)
        self.assertEqual(cf["A_system"], cf["A_W"] * cf["A_E"] * cf["A_F"])

    def test_product_form_is_certified_exactly(self) -> None:
        """The exact product form satisfies pi Q = 0 as rationals on all 20,736 states, and its
        A_system equals A_W A_E A_F: the independent case needs no tolerance at all."""
        ch = M.Chain(base())
        pi = X.product_form(ch)
        rows = ch.rows(Fraction)
        self.assertEqual(sum(pi, F(0)), 1)
        self.assertEqual(S.exact_residual(rows, pi), 0)
        meas = X.measures(ch, pi)
        cf = X.closed_form(base())
        for key in ("A_system", "A_W", "A_E", "A_F"):
            self.assertEqual(meas[key], cf[key], key)
        self.assertEqual(meas["A_system"], meas["A_W"] * meas["A_E"] * meas["A_F"])

    def test_certificate_is_not_vacuous(self) -> None:
        ch = M.Chain(base())
        pi = X.product_form(ch)
        rows = ch.rows(Fraction)
        pi[5] += F(1, 10 ** 30)
        pi[6] -= F(1, 10 ** 30)
        self.assertGreater(S.exact_residual(rows, pi), 0)

    def test_heterogeneous_independent_is_certified(self) -> None:
        lam_v = [F(1, 990)] * 3 + [F(1, 99)] + [F(1, 500)] * 4
        p = base(lam_v=lam_v, kappa=[KAPPA, KAPPA, 2 * KAPPA, KAPPA], nu=[NU, NU, NU, F(1, 72)])
        ch = M.Chain(p)
        pi = X.product_form(ch)
        self.assertEqual(S.exact_residual(ch.rows(Fraction), pi), 0)
        self.assertEqual(X.measures(ch, pi)["A_system"], X.closed_form(p)["A_system"])

    def test_gauss_seidel_24h(self) -> None:
        """Gauss-Seidel against the exact law at 1/nu = 24 h. Tolerance 1e-15: the critic measured
        |dA| = 1.1e-16 here with the A1 stopping rule; 1e-15 leaves ten times that margin."""
        ch = M.Chain(base())
        sol = cached("gs24", lambda: S.gauss_seidel(ch))
        exact = X.measures(ch, X.product_form(ch))
        got = X.measures(ch, sol.pi)
        for key in ("A_system", "A_W", "A_E", "A_F"):
            self.assertLess(abs(got[key] - float(exact[key])), 1e-15, key)
        d = sol.diagnostics
        self.assertTrue(d["converged"])
        self.assertLessEqual(d["residual_inf"], d["tol"] * d["qmax"])
        self.assertGreater(d["residual_l1"], 0)
        self.assertLess(d["normalisation_error"], 1e-14)
        self.assertGreater(d["min_pi"], 0)
        self.assertGreater(d["sweeps"], 0)
        self.assertEqual(d["states"], 20_736)

    def test_gauss_seidel_stiff_720h(self) -> None:
        """1/nu = 720 h, the stiff case. The critic measured |dA| = 1.67e-12 under the A1 rule
        (||pi Q||_inf <= 1e-14 q_max), 1.9e-14 at 1e-16 and 1.6e-15 at 1e-17. The default is
        1e-17, so the bar is 1e-14 (six times the critic's figure)."""
        p = base(nu=F(1, 720))
        ch = M.Chain(p)
        sol = S.gauss_seidel(ch, max_sweeps=600)
        exact = float(X.closed_form(p)["A_system"])
        self.assertEqual(sol.diagnostics["tol"], S.DEFAULT_TOL)
        self.assertLessEqual(S.DEFAULT_TOL, 1e-17)
        self.assertLess(abs(X.measures(ch, sol.pi)["A_system"] - exact), 1e-14)

    def test_sor_on_the_stiff_case(self) -> None:
        """Over-relaxation (omega = 1.4, used by the scenario tables) reaches the same bound in
        fewer sweeps and is as accurate (scratch: 100 sweeps against 260, |dA| 2.2e-16)."""
        p = base(nu=F(1, 720))
        ch = M.Chain(p)
        sol = S.gauss_seidel(ch, omega=1.4, max_sweeps=600)
        exact = float(X.closed_form(p)["A_system"])
        self.assertLess(abs(X.measures(ch, sol.pi)["A_system"] - exact), 1e-14)
        self.assertLess(sol.diagnostics["sweeps"], 200)
        self.assertEqual(sol.diagnostics["omega"], 1.4)
        self.assertGreater(sol.diagnostics["min_pi"], 0)
        with self.assertRaises(ValueError):
            S.gauss_seidel(ch, omega=2.0)

    def test_a1_rule_is_too_loose_on_the_stiff_case(self) -> None:
        """Negative control: the A1 acceptance rule (1e-14) passes a solution measurably wrong in A
        on the same chain; this is why the default is tighter."""
        p = base(nu=F(1, 720))
        ch = M.Chain(p)
        sol = S.gauss_seidel(ch, tol=1e-14, max_sweeps=600)
        exact = float(X.closed_form(p)["A_system"])
        self.assertTrue(sol.diagnostics["converged"])
        self.assertGreater(abs(X.measures(ch, sol.pi)["A_system"] - exact), 1e-13)

    def test_residual_error_on_too_few_sweeps(self) -> None:
        with self.assertRaises(S.ResidualError):
            S.gauss_seidel(M.Chain(base(nu=F(1, 720))), max_sweeps=10)

    def test_extended_independent_closed_form(self) -> None:
        """Per witness (kappa_D = eta_D = 0): pi_H = 1/(1 + lambda/mu + (kappa+eta)/nu + eta/delta),
        and the product form is certified exactly on all 65,536 states."""
        p = base(extended=True, eta=ETA, delta=DELTA)
        law = X.witness_state_law(p, 0)
        ph = 1 / (1 + LAM / MU + (KAPPA + ETA) / NU + ETA / DELTA)
        self.assertEqual(law[M.H], ph)
        self.assertEqual(law[M.D], ph * LAM / MU)
        self.assertEqual(law[M.Q], ph * (KAPPA + ETA) / NU)
        self.assertEqual(law[M.U], ph * ETA / DELTA)
        ch = M.Chain(p)
        pi = X.product_form(ch)
        self.assertEqual(S.exact_residual(ch.rows(Fraction), pi), 0)
        meas = X.measures(ch, pi)
        cf = X.closed_form(p)
        for key in ("A_system", "A_honest", "A_apparent", "P_NU_ge_2", "A_F"):
            self.assertEqual(meas[key], cf[key], key)
        pu = law[M.U]
        self.assertEqual(cf["P_NU_ge_2"], 1 - (1 - pu) ** 4 - 4 * pu * (1 - pu) ** 3)
        self.assertGreaterEqual(meas["A_apparent"], meas["A_honest"])

    def test_extended_general_per_witness_law(self) -> None:
        """With kappa_D and eta_D: the 4-state per-witness law balances exactly."""
        p = base(extended=True, eta=ETA, eta_D=F(1, 1000), kappa_D=F(1, 777), delta=DELTA)
        law = X.witness_state_law(p, 0)
        lam, mu, k, kd, e, ed, nu, de = LAM, MU, KAPPA, F(1, 777), ETA, F(1, 1000), NU, DELTA
        self.assertEqual(law[M.H] * (lam + k + e), law[M.D] * mu + law[M.Q] * nu)
        self.assertEqual(law[M.D] * (mu + kd + ed), law[M.H] * lam)
        self.assertEqual(law[M.Q] * nu, law[M.H] * k + law[M.D] * kd + law[M.U] * de)
        self.assertEqual(law[M.U] * de, law[M.H] * e + law[M.D] * ed)
        ch = M.Chain(p)
        self.assertEqual(S.exact_residual(ch.rows(Fraction), X.product_form(ch)), 0)


class LimitingCasesTest(unittest.TestCase):
    def test_zero_rate_events_equal_no_events(self) -> None:
        zeroed = tuple(M.Event(e.name, F(0), e.validators, e.witnesses, e.kind) for e in correlated_events())
        a = M.Chain(base(events=zeroed)).rows(Fraction)
        b = M.Chain(base()).rows(Fraction)
        self.assertEqual(a, b)

    def test_no_shared_events_reduces_to_independent(self) -> None:
        """events = () gives the Kronecker sum: the exact product form is its stationary law
        (certified above); here the witness and validator projections agree with it exactly."""
        ch = M.Chain(base())
        pw = X.witness_marginal_exact(ch)
        law = X.witness_state_law(base(), 0)
        for w, mass in enumerate(pw):
            expect = F(1)
            for s in ch.witness_digits(w):
                expect *= law[s]
            self.assertEqual(mass, expect)
        self.assertEqual(X.validator_measures(X.validator_marginal_exact(ch))["A_W"], X.closed_form(base())["A_W"])

    def test_extended_with_no_silent_loss_is_the_baseline(self) -> None:
        """eta = eta_D = 0 (kappa_D = 0 and not): the U states are unreachable, the reachable part
        of the extended generator equals the baseline generator state for state, and the projected
        stationary witness law is the same, exactly."""
        for kd in (F(0), F(1, 50000)):
            pb = correlated(kappa_D=kd)
            pe = correlated(kappa_D=kd, extended=True, eta=0, eta_D=0, delta=DELTA,
                            events=correlated_events(False))
            cb, ce = M.Chain(pb), M.Chain(pe)
            reach = ce.reachable()
            self.assertEqual(len(reach), 20_736)
            emb = {x: ce.encode(*cb.decode(x)) for x in range(cb.n)}
            self.assertEqual(sorted(emb.values()), reach)
            rb, re_ = cb.rows(Fraction), ce.rows(Fraction)
            back = {y: x for x, y in emb.items()}
            for x in range(cb.n):
                self.assertEqual({back[y]: r for y, r in re_[emb[x]].items()}, rb[x], x)
            wb = X.witness_marginal_exact(cb)
            we = X.witness_marginal_exact(ce)
            for w, mass in enumerate(wb):
                self.assertEqual(we[ce.witness_encode(cb.witness_digits(w))], mass)
            self.assertEqual(sum(we, F(0)), 1)
            self.assertEqual(X.witness_measures(ce, we)["P_NU_ge_2"], 0)

    def test_witness_only_events_are_certified_exactly(self) -> None:
        """When no event touches both validators and witnesses (and with capacity 2, which couples
        the witnesses), pi = pi_V (x) pi_W, with both factors solved exactly on the projections:
        certified by the exact residual on all 20,736 states."""
        ev = (M.Event("storage-shared", F(1, 10000), witnesses=(0, 1, 2, 3), kind="uncertain"),
              M.Event("partition-warp", F(1, 30000), validators=(0, 1, 2, 3), kind="outage"))
        ch = M.Chain(base(events=ev, capacity=2))
        pi = X.product_of_marginals(ch)
        self.assertEqual(S.exact_residual(ch.rows(Fraction), pi), 0)

    def test_coupling_event_breaks_the_product(self) -> None:
        """A site event touches both sides: the product of the exact marginals is then NOT the law."""
        ch = M.Chain(base(events=M.site_events("power", F(1, 10000), kind="outage")))
        self.assertGreater(S.exact_residual(ch.rows(Fraction), X.product_of_marginals(ch)), 0)

    def test_projections_are_exact_lumpings(self) -> None:
        """The witness and validator projections are strongly lumpable (Dynkin, checked exactly on
        the full generator) and their lumped rows equal the direct small builders."""
        for extended in (False, True):
            ch = M.Chain(correlated(extended))
            rows = corr_rows(extended)
            _, lw = S.lump(rows, ch.witness_of)
            wr = ch.witness_rows(Fraction)
            self.assertEqual([off_diagonal(lw, i) for i in range(len(lw))],
                             [off_diagonal(wr, i) for i in range(len(wr))])
            _, lv = S.lump(rows, ch.validator_of)
            vr = ch.validator_rows(Fraction)
            self.assertEqual([off_diagonal(lv, i) for i in range(len(lv))],
                             [off_diagonal(vr, i) for i in range(len(vr))])

    def test_existing_fence_chain_agrees(self) -> None:
        """Read-only reduction to availability_ctmc (§6.6): with no validator coupling, parallel
        recovery and a shared storage-uncertainty event that hits H and D, the witness law equals
        the existing fence chain's exact law (U there is H here)."""
        import availability_ctmc as a1
        rate = F(1, 10000)
        ch = M.Chain(base(events=(M.Event("s", rate, witnesses=(0, 1, 2, 3), kind="uncertain"),)))
        fm = a1.FenceModel(lam=LAM, mu=MU, theta=KAPPA, mu_q=NU,
                           shocks=(a1.StorageShock("s", a1.WITNESSES, rate, "Q", ("U", "D")),))
        old = a1.solve_fence_full_exact(fm)
        new = X.witness_marginal_exact(ch)
        letter = {M.H: "U", M.D: "D", M.Q: "Q"}
        for w, mass in enumerate(new):
            key = "".join(letter[s] for s in ch.witness_digits(w))
            self.assertEqual(old.get(key, F(0)), mass, key)

    def test_existing_a1_site_chain_agrees(self) -> None:
        """Read-only reduction to A1 (§6.5): kappa = 0 and site power outages (w_i, e_i, f_i) at
        1e-4/h; the maths table gives 0.997872548667 (A1 numeric)."""
        import availability_ctmc as a1
        p = base(kappa=0, events=M.site_events("power", F(1, 10000), kind="outage"))
        sol = S.gauss_seidel(M.Chain(p))
        got = X.measures(M.Chain(p), sol.pi)["A_system"]
        old = a1.solve_full_numeric(a1.Model(lam={g: LAM for g in a1.GROUPS}, mu={g: MU for g in a1.GROUPS},
                                             explicit=a1.site_shocks(F(1, 10000))))
        self.assertLess(abs(got - a1.availability(a1.aggregate(old.pi))["system"]), 1e-14)
        self.assertEqual(round(got, 12), 0.997872548667)


class RecoveryCapacityTest(unittest.TestCase):
    def test_owner_example_formula(self) -> None:
        """4 quarantined, 24 h service time: capacity 2 -> 36.0 h, serial -> 72.0 h, parallel -> 26.0 h."""
        self.assertEqual(X.quorum_restore_formula(4, NU, 2), 36)
        self.assertEqual(X.quorum_restore_formula(4, NU, 1), 72)
        self.assertEqual(X.quorum_restore_formula(4, NU, None), 26)
        self.assertEqual(X.quorum_restore_formula(4, NU, 4), 26)

    def test_owner_example_from_the_chain(self) -> None:
        """The same three numbers as first-passage times of the CTMC itself: k quarantined, no new
        failures, the others healthy, quorum 3 of 4. Two paths: the full generator restricted to
        its reachable set (validators frozen), and the exact witness projection (validators live)."""
        start = (M.Q, M.Q, M.Q, M.Q)
        for cap, hours in ((2, 36), (1, 72), (None, 26)):
            frozen = M.Chain(base(lam_v=0, lam_f=0, kappa=0, capacity=cap))
            self.assertEqual(X.quorum_restore_time_full(frozen, start), hours)
            live = M.Chain(base(lam_f=0, kappa=0, capacity=cap))
            self.assertEqual(X.quorum_restore_time(live, start), hours)

    def test_formula_matches_chain_for_every_k_and_c(self) -> None:
        for k in range(0, 5):
            start = tuple([M.Q] * k + [M.H] * (4 - k))
            for cap in (1, 2, 3, 4, None):
                ch = M.Chain(base(lam_f=0, kappa=0, capacity=cap, nu=F(1, 24)))
                self.assertEqual(X.quorum_restore_time(ch, start), X.quorum_restore_formula(k, NU, cap), (k, cap))

    def test_lumped_restore_time_equals_unlumped(self) -> None:
        """quorum_restore_time solves symmetric starts on the orbit lumping; it must equal the
        solve on the unlumped witness projection exactly, failures and events active."""
        ev = (M.Event("storage-shared", F(1, 10000), witnesses=(0, 1, 2, 3), kind="uncertain"),)
        # baseline only: the unlumped extended solve (243 transient states, Fraction) takes ~40 s
        for p in (base(events=ev, capacity=2), base(events=ev, capacity=1, kappa_D=F(1, 50000))):
            ch = M.Chain(p)
            start = (M.Q,) * 4
            direct = S.mean_first_passage(ch.witness_rows(Fraction), ch.witness_encode(start),
                                          lambda w: ch.nh[w] >= 3)
            self.assertEqual(X.quorum_restore_time(ch, start), direct)
            self.assertGreater(direct, X.quorum_restore_formula(4, NU, p.capacity))

    def test_per_witness_rate(self) -> None:
        """In a state with k quarantined witnesses each leaves Q at min(k, c) nu / k."""
        for cap in (1, 2, 3, None):
            ch = M.Chain(base(capacity=cap))
            rows = ch.witness_rows(Fraction)
            for k in range(1, 5):
                dig = tuple([M.Q] * k + [M.H] * (4 - k))
                w = ch.witness_encode(dig)
                c = 4 if cap is None else cap
                for j in range(k):
                    tgt = list(dig)
                    tgt[j] = M.H
                    self.assertEqual(rows[w][ch.witness_encode(tuple(tgt))], min(k, c) * NU / k)

    def test_capacity_is_monotone(self) -> None:
        ev = (M.Event("storage-shared", F(1, 10000), witnesses=(0, 1, 2, 3), kind="uncertain"),)
        a = [X.witness_measures(ch, X.witness_marginal_exact(ch))["A_F"]
             for ch in (M.Chain(base(events=ev, capacity=c)) for c in (1, 2, 3, None))]
        self.assertLess(a[0], a[1])
        self.assertLess(a[1], a[2])
        self.assertLess(a[2], a[3])


class NegativeControlsTest(unittest.TestCase):
    """Each planted error is caught by a check that passes on the correct chain."""

    def checks(self, mutant: str | None, extended: bool) -> Dict[str, bool]:
        """Run every check; True means the check passed."""
        p = correlated(extended)
        ch = M.Chain(p, mutant=mutant)
        rows = ch.rows(Fraction)
        indep = base(extended=True, eta=ETA, delta=DELTA) if extended else base()
        ich = M.Chain(indep, mutant=mutant)
        law = X.witness_state_law(indep, 0)
        pw = X.witness_marginal_exact(ich)
        h4 = ich.witness_encode((M.H,) * 4)
        return {
            "rules": M.check_rules(ch, rows) == [],
            "reference": reference_mismatches(ch, rows, step=1 if not extended else 5) == 0,
            "closed_form": pw[h4] == law[M.H] ** 4,
            "exit_rate": -rows[0][0] == (sum(p.lam_v, F(0)) + sum(p.lam_f, F(0)) + sum(p.kappa, F(0))
                                         + (sum(p.eta, F(0)) if extended else 0)
                                         + sum((e.rate for e in p.events), F(0))),
        }

    def test_correct_chain_passes_every_check(self) -> None:
        for extended in (False, True):
            self.assertEqual(self.checks(None, extended),
                             {"rules": True, "reference": True, "closed_form": True, "exit_rate": True})

    def test_wrong_rate_is_caught(self) -> None:
        got = self.checks("wrong_rate", False)
        self.assertFalse(got["closed_form"])
        self.assertFalse(got["reference"])

    def test_dropped_shared_event_term_is_caught(self) -> None:
        got = self.checks("drop_shared_term", False)
        self.assertFalse(got["exit_rate"])
        self.assertFalse(got["reference"])

    def test_outage_that_clears_q_is_caught(self) -> None:
        got = self.checks("outage_clears_q", False)
        self.assertFalse(got["rules"])
        self.assertFalse(got["reference"])

    def test_u_to_h_is_caught(self) -> None:
        got = self.checks("u_to_h", True)
        self.assertFalse(got["rules"])
        self.assertFalse(got["reference"])
        self.assertFalse(got["closed_form"])

    def test_unknown_mutant_refused(self) -> None:
        with self.assertRaises(ValueError):
            M.Chain(base(), mutant="nope")


class HealthyCountTest(unittest.TestCase):
    """U is not Healthy: it counts in A_apparent only, never in N_H, Live or A_honest."""

    def point_mass(self, ch: M.Chain, x: int) -> List[Fraction]:
        pi = [F(0)] * ch.n
        pi[x] = F(1)
        return pi

    def u_checks(self, ch: M.Chain) -> Dict[str, bool]:
        x = ch.encode(0, (M.H, M.H, M.U, M.D))       # N_H = 2, N_U = 1
        y = ch.encode(0, (M.H, M.H, M.H, M.U))       # N_H = 3
        z = ch.encode(0, (M.H, M.H, M.U, M.U))       # N_H = 2, N_U = 2
        mx = X.measures(ch, self.point_mass(ch, x))
        mz = X.measures(ch, self.point_mass(ch, z))
        return {
            "nh": ch.nh[x // 256] == 2 and ch.nh[y // 256] == 3,
            "live": not ch.live(x) and ch.live(y) and not ch.live(z),
            "honest": mx["A_honest"] == 0 and mx["A_system"] == 0 and mz["A_F"] == 0,
            "apparent": mx["A_apparent"] == 1 and mx["A_system_apparent"] == 1 and mz["P_NU_ge_2"] == 1,
        }

    def test_u_is_not_healthy(self) -> None:
        ch = M.Chain(base(extended=True, eta=ETA, delta=DELTA))
        self.assertEqual(self.u_checks(ch), {"nh": True, "live": True, "honest": True, "apparent": True})

    def test_u_counted_as_healthy_is_caught(self) -> None:
        ch = M.Chain(base(extended=True, eta=ETA, delta=DELTA), mutant="u_counts_healthy")
        got = self.u_checks(ch)
        self.assertFalse(got["nh"])
        self.assertFalse(got["live"])
        self.assertFalse(got["honest"])


class NonNegativeTest(unittest.TestCase):
    def test_negative_entries_beyond_tolerance_are_rejected(self) -> None:
        self.assertEqual(S.NEGATIVE_PI_TOL, 1e-30)
        with self.assertRaises(S.NegativeProbabilityError):
            S.check_nonnegative([0.5, 0.5 + 1e-20, -1e-20])
        clipped = [0.5, 0.5, -1e-40]
        self.assertEqual(S.check_nonnegative(clipped), 1)       # one entry clipped to 0
        self.assertEqual(clipped[2], 0.0)
        self.assertEqual(S.check_nonnegative([0.25] * 4), 0)
        self.assertTrue(issubclass(S.NegativeProbabilityError, S.ResidualError))

    def test_solution_reports_clipped_entries(self) -> None:
        sol = cached("gs24", lambda: S.gauss_seidel(M.Chain(base())))
        self.assertEqual(sol.diagnostics["clipped_negative"], 0)  # type: ignore[attr-defined]


class SiteLumpTest(unittest.TestCase):
    """An independent joint check for site-symmetric chains: SL builds the generator on multisets
    of the four site types (w_i, e_i, f_i) (C(15, 4) = 1,365 states) directly from the ruling and
    shares no model code with availability_full.model."""

    def test_shares_no_model_code(self) -> None:
        import availability_full.site_lump as SL
        src = Path(SL.__file__).read_text()
        self.assertNotIn("import model", src)
        self.assertNotIn("from . import model", src)
        self.assertNotIn("from .model", src)
        self.assertNotIn("measures", src)
        self.assertNotIn("symmetry", src)

    def test_generator_shape_and_invariants(self) -> None:
        import availability_full.site_lump as SL
        spec = SL.SiteSpec.from_params(base(events=M.site_events("power", F(1, 10000), "outage")))
        states, rows = SL.generator(spec, Fraction)
        self.assertEqual(len(states), 1_365)
        for i, row in enumerate(rows):
            self.assertEqual(sum(row.values(), F(0)), 0)
            self.assertTrue(all(r > 0 for j, r in row.items() if j != i))

    def test_independent_case_matches_closed_form(self) -> None:
        import availability_full.site_lump as SL
        a = SL.a_system(SL.SiteSpec.from_params(base()))
        self.assertLess(abs(a - float(X.closed_form(base())["A_system"])), 1e-14)

    def test_coupled_site_chain_matches_full_gauss_seidel(self) -> None:
        import availability_full.site_lump as SL
        p = base(events=M.site_events("power", F(1, 10000), "uncertain"), capacity=2)
        ch = M.Chain(p)
        gs = X.measures(ch, S.gauss_seidel(ch).pi)["A_system"]
        self.assertLess(abs(SL.a_system(SL.SiteSpec.from_params(p)) - gs), 1e-13)

    def test_refuses_site_asymmetric_parameters(self) -> None:
        import availability_full.site_lump as SL
        for p in (base(events=(M.Event("host-1", F(1, 20000), (0, 4), (0,), "outage"),)),
                  base(lam_v=[LAM] * 3 + [F(1, 99)] + [LAM] * 4),
                  base(events=(M.Event("pair", F(1, 20000), (0, 5), (), "outage"),)),
                  base(extended=True, eta=ETA, delta=DELTA)):
            with self.assertRaises(ValueError):
                SL.SiteSpec.from_params(p)


class LabelsTest(unittest.TestCase):
    def test_labels(self) -> None:
        import availability_full as pkg
        doc = " ".join((pkg.__doc__ or "").split())
        for phrase in ("modeled at illustrative rates", "not measured",
                       "structural availability is not consensus liveness",
                       "stationary occupancy, not a fork probability"):
            self.assertIn(phrase, doc)
        self.assertIn("modeled at illustrative rates", pkg.LABEL)
        self.assertIn("not measured", pkg.LABEL)


class ZzRuntimeBudgetTest(unittest.TestCase):
    def test_runtime_budget(self) -> None:
        """Runs last (unittest loads classes in name order, hence the Zz prefix). Fails if this
        file has taken more than 300 s, so creeping cost is noticed."""
        self.assertLess(time.perf_counter() - _T0, 300.0)


if __name__ == "__main__":
    unittest.main(verbosity=1)

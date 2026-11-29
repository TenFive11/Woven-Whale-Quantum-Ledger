#!/usr/bin/env python3
"""Repair-aware STRUCTURAL availability of the product quorum and the witness fence (O13, A1).

A continuous-time Markov chain over the set D of failed (crashed, silent) components:
  4 Warp validators W, 4 Weft validators E, 4 witnesses F shared by all validators.
The system is live in D when the product quorum and the fence are both live:
  live(D)  <=>  |W \\ D| >= 3  and  |E \\ D| >= 3  and  |F \\ D| >= 3
(the fence is live for a validator when at least 3 of the 4 shared witnesses are up; since the
witnesses are shared, that is one condition for all validators).

Generator over the 2^12 = 4,096 failed-sets (components i of group a):
  Q[D, D + {i}] = lam_a          (i not in D)       failure
  Q[D, D - {i}] = mu_a           (i in D)           repair
  Q[D, D | G]  += gamma_G        (G not inside D)   common-cause shock on the named set G
  Q[D, D]       = - (row sum of the off-diagonal entries)
A shock whose set G is already inside D is a self-loop and contributes nothing.

Two solvers:
  solve_lumped_exact   exact, fractions.Fraction, on the 125-state chain of failure counts
                       (k_W, k_E, k_F). Valid when every shock is a SymmetricShock: the family of
                       ALL subsets with c_W Warp, c_E Weft and c_F witness members, each at the
                       same rate (a whole group, or a union of whole groups, is the family with
                       counts 4 or 0). Lumpability is the lemma in woven-maths-current.md §6.5;
                       check_lumpable verifies it exactly on the 4,096-state generator.
  solve_full_numeric   floats, Gauss-Seidel on the 4,096-state chain, for any explicit shock
                       list (site pairs (w_i, e_i), site triples (w_i, e_i, f_i), ...). It returns
                       the residual ||pi Q||_inf and refuses (ResidualError) a solution above
                       tol * max exit rate.

What this is NOT. It is crash/repair availability. A crashed validator is silent, not a
double-signer; nothing here is a probability of Byzantine behaviour or of a conflicting commit,
and crash rates must not be used as compromise rates. three_state_interface() describes the
{HonestUp, Down, Compromised} component model only as an interface (it is not solved). Three
witnesses UP is not three witnesses backing the same authenticated target (exact-target waits,
§5.5, are outside this model).

    python3 -I verification/availability_ctmc.py [--json out.json]
Stdlib only.
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys
from dataclasses import dataclass, field
from fractions import Fraction
from math import comb, gcd
from typing import Dict, List, Mapping, Sequence, Tuple

GROUPS = ("W", "E", "F")
GROUP_SIZE = 4
QUORUM = 3
COMPONENTS = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4", "f1", "f2", "f3", "f4")
GROUP_OF = {name: GROUPS[i // GROUP_SIZE] for i, name in enumerate(COMPONENTS)}
GROUP_MASK = {g: sum(1 << i for i, n in enumerate(COMPONENTS) if GROUP_OF[n] == g) for g in GROUPS}
N_FULL = 1 << len(COMPONENTS)

Counts = Tuple[int, int, int]
Rows = List[Dict[int, Fraction]]


class ResidualError(RuntimeError):
    """The numerical solution did not reach the residual threshold."""


@dataclass(frozen=True)
class SymmetricShock:
    """Every subset with counts[a] members of group a fails at once, each subset at `rate`.
    (4, 0, 0) is the whole Warp axis; (0, 0, 4) the whole witness set; (1, 1, 0) the 16 mixed
    Warp+Weft pairs."""
    name: str
    counts: Counts
    rate: Fraction

    def members(self) -> List[frozenset]:
        per_group = [itertools.combinations([n for n in COMPONENTS if GROUP_OF[n] == g], c)
                     for g, c in zip(GROUPS, self.counts)]
        return [frozenset(itertools.chain(*parts)) for parts in itertools.product(*map(list, per_group))]


@dataclass(frozen=True)
class Shock:
    """One named set of components that fails at once at `rate` (need not be symmetric)."""
    name: str
    members: frozenset
    rate: Fraction


@dataclass(frozen=True)
class Model:
    lam: Mapping[str, Fraction]
    mu: Mapping[str, Fraction]
    symmetric: Tuple[SymmetricShock, ...] = ()
    explicit: Tuple[Shock, ...] = ()

    def __post_init__(self) -> None:
        for g in GROUPS:
            assert Fraction(self.lam[g]) >= 0 and Fraction(self.mu[g]) > 0, g
        for s in self.symmetric:
            assert len(s.counts) == 3 and all(0 <= x <= GROUP_SIZE for x in s.counts) and any(s.counts)
            assert Fraction(s.rate) >= 0
        for s in self.explicit:
            assert s.members and s.members <= set(COMPONENTS) and Fraction(s.rate) >= 0


def site_pair_shocks(rate: Fraction, pairs: Sequence[Tuple[str, str]] = (
        ("w1", "e1"), ("w2", "e2"), ("w3", "e3"), ("w4", "e4"))) -> Tuple[Shock, ...]:
    """Warp+Weft validators co-located in pairs (one site each); parameterised list."""
    return tuple(Shock(f"site {a}+{b}", frozenset((a, b)), Fraction(rate)) for a, b in pairs)


def site_shocks(rate: Fraction, sites: Sequence[Tuple[str, ...]] = (
        ("w1", "e1", "f1"), ("w2", "e2", "f2"), ("w3", "e3", "f3"), ("w4", "e4", "f4"))) -> Tuple[Shock, ...]:
    """Common cause between validators AND witnesses: a site hosting one of each."""
    return tuple(Shock("site " + "+".join(s), frozenset(s), Fraction(rate)) for s in sites)


# ---------------------------------------------------------------------------------------------
# Closed form (independent components)

def axis_availability(u: Fraction) -> Fraction:
    """P(at least 3 of 4 up) with each up independently with probability u: 4u^3 - 3u^4."""
    return 4 * u ** 3 - 3 * u ** 4


def closed_form_independent(m: Model) -> Dict[str, object]:
    if m.symmetric or m.explicit:
        raise ValueError("closed form is for the chain without shocks")
    u = {g: Fraction(m.mu[g]) / (Fraction(m.lam[g]) + Fraction(m.mu[g])) for g in GROUPS}
    a = {g: axis_availability(u[g]) for g in GROUPS}
    return {"u": u, "A": a, "axis_W": a["W"], "axis_E": a["E"], "axis_F": a["F"],
            "product": a["W"] * a["E"], "system": a["W"] * a["E"] * a["F"]}


def group_availability_with_total_shock(lam: Fraction, mu: Fraction, gamma: Fraction) -> Fraction:
    """One group of 4 with failures lam, repairs mu and a shock failing all 4 at rate gamma.
    Cut equations between {0..k} and {k+1..4} failed:
      pi_k (4 - k) lam + gamma (pi_0 + ... + pi_k) = pi_{k+1} (k + 1) mu      (k = 0..3)."""
    pi = [Fraction(1)]
    for k in range(GROUP_SIZE):
        pi.append((pi[k] * (GROUP_SIZE - k) * lam + gamma * sum(pi)) / ((k + 1) * mu))
    return (pi[0] + pi[1]) / sum(pi)


# ---------------------------------------------------------------------------------------------
# Lumped chain (exact)

def lumped_states() -> List[Counts]:
    # Most-failed first: GTH then eliminates the likely states first and keeps (4, 4, 4), which
    # every whole-group shock reaches, to the end (fewer and smaller intermediates; measured).
    return sorted(itertools.product(range(GROUP_SIZE + 1), repeat=3), key=lambda k: (-sum(k), k))


def _symmetric_targets(k: Counts, counts: Counts) -> Dict[Counts, int]:
    """For a state with k_a failed in group a: how many subsets G of the family land in each
    count vector. In group a, j of the c_a chosen are already failed in C(k_a, j) C(4-k_a, c_a-j)
    ways, and the new count is k_a + c_a - j."""
    per_group = []
    for ka, ca in zip(k, counts):
        opts = {}
        for j in range(0, ca + 1):
            n = comb(ka, j) * comb(GROUP_SIZE - ka, ca - j)
            if n:
                opts[ka + ca - j] = opts.get(ka + ca - j, 0) + n
        per_group.append(opts)
    out: Dict[Counts, int] = {}
    for combo in itertools.product(*(o.items() for o in per_group)):
        tgt = tuple(t for t, _ in combo)
        n = 1
        for _, x in combo:
            n *= x
        out[tgt] = out.get(tgt, 0) + n  # type: ignore[index]
    return out


def lumped_generator(m: Model) -> Tuple[List[Counts], Rows]:
    if m.explicit:
        raise ValueError("explicit shocks are not known to be lumpable; use solve_full_numeric")
    states = lumped_states()
    idx = {s: i for i, s in enumerate(states)}
    rows: Rows = []
    for k in states:
        row: Dict[int, Fraction] = {}

        def add(t: Counts, r: Fraction) -> None:
            if r and t != k:
                row[idx[t]] = row.get(idx[t], Fraction(0)) + r

        for a, g in enumerate(GROUPS):
            up, down = list(k), list(k)
            up[a] += 1
            down[a] -= 1
            if k[a] < GROUP_SIZE:
                add(tuple(up), (GROUP_SIZE - k[a]) * Fraction(m.lam[g]))  # type: ignore[arg-type]
            if k[a] > 0:
                add(tuple(down), k[a] * Fraction(m.mu[g]))  # type: ignore[arg-type]
        for s in m.symmetric:
            for t, n in _symmetric_targets(k, s.counts).items():
                add(t, n * Fraction(s.rate))
        row[idx[k]] = -sum(row.values(), Fraction(0))
        rows.append(row)
    return states, rows


def _gth(rows: Rows) -> List[Fraction]:
    """Grassmann-Taksar-Heyman state reduction, exact in Fraction (no subtractions, so the
    result is exact and every intermediate is non-negative). Irreducible chains only."""
    n = len(rows)
    out = [{j: r for j, r in row.items() if j != i} for i, row in enumerate(rows)]
    inc: List[set] = [set() for _ in range(n)]
    for i, row in enumerate(out):
        for j in row:
            inc[j].add(i)
    saved: List[Tuple[Fraction, Dict[int, Fraction]]] = [(Fraction(0), {})] * n
    for s in range(n - 1, 0, -1):
        total = sum((r for j, r in out[s].items() if j < s), Fraction(0))
        if total == 0:
            raise ValueError("chain is not irreducible")
        preds = {i: out[i][s] for i in inc[s] if i < s}
        saved[s] = (total, preds)
        succs = [(j, r) for j, r in out[s].items() if j < s]
        for i, a_is in preds.items():
            f = a_is / total
            row_i = out[i]
            for j, r in succs:
                if j != i:
                    row_i[j] = row_i.get(j, Fraction(0)) + f * r
                    inc[j].add(i)
    pi = [Fraction(0)] * n
    pi[0] = Fraction(1)
    for s in range(1, n):
        total, preds = saved[s]
        pi[s] = sum((pi[i] * a for i, a in preds.items()), Fraction(0)) / total
    z = sum(pi, Fraction(0))
    return [p / z for p in pi]


def solve_lumped_exact(m: Model) -> Dict[Counts, Fraction]:
    states, rows = lumped_generator(m)
    # pi is unchanged by a change of time unit: scale every rate to an integer first.
    scale = 1
    for row in rows:
        for r in row.values():
            scale = scale * r.denominator // gcd(scale, r.denominator)
    rows = [{j: Fraction(r.numerator * (scale // r.denominator)) for j, r in row.items()} for row in rows]
    return dict(zip(states, _gth(rows)))


# ---------------------------------------------------------------------------------------------
# Full chain (4,096 states)

def _mask(names: frozenset) -> int:
    return sum(1 << COMPONENTS.index(n) for n in names)


def all_shocks(m: Model) -> List[Tuple[int, Fraction]]:
    out = [(_mask(g), Fraction(s.rate)) for s in m.symmetric for g in s.members()]
    out += [(_mask(s.members), Fraction(s.rate)) for s in m.explicit]
    return [(g, r) for g, r in out if r]


def full_generator(m: Model) -> Rows:
    shocks = all_shocks(m)
    lam = [Fraction(m.lam[GROUP_OF[n]]) for n in COMPONENTS]
    mu = [Fraction(m.mu[GROUP_OF[n]]) for n in COMPONENTS]
    rows: Rows = []
    for d in range(N_FULL):
        row: Dict[int, Fraction] = {}
        for i in range(len(COMPONENTS)):
            t = d ^ (1 << i)
            r = mu[i] if d >> i & 1 else lam[i]
            if r:
                row[t] = row.get(t, Fraction(0)) + r
        for g, r in shocks:
            t = d | g
            if t != d:
                row[t] = row.get(t, Fraction(0)) + r
        row[d] = -sum(row.values(), Fraction(0))
        rows.append(row)
    return rows


def counts_of(d: int) -> Counts:
    return tuple(bin(d & GROUP_MASK[g]).count("1") for g in GROUPS)  # type: ignore[return-value]


def check_lumpable(m: Model) -> bool:
    """Strong lumpability on the count partition, checked exactly on the 4,096-state generator:
    every full state D in a block K has the same total rate into each other block K'. Without
    explicit shocks the common value must also be the lumped generator's rate K -> K'."""
    full = full_generator(m)
    ref: Dict[Counts, Dict[Counts, Fraction]] = {}
    for d, row in enumerate(full):
        k = counts_of(d)
        agg: Dict[Counts, Fraction] = {}
        for t, r in row.items():
            if counts_of(t) != k:
                agg[counts_of(t)] = agg.get(counts_of(t), Fraction(0)) + r
        if ref.setdefault(k, agg) != agg:
            return False
    if not m.explicit:
        states, rows = lumped_generator(m)
        for i, k in enumerate(states):
            if ref[k] != {states[j]: r for j, r in rows[i].items() if j != i}:
                return False
    return True


@dataclass
class NumericResult:
    pi: List[float]
    residual: float          # ||pi Q||_inf, in the model's rate units
    qmax: float              # largest exit rate (the residual's scale)
    tol: float
    sweeps: int
    shocks: int = 0
    notes: List[str] = field(default_factory=list)


def solve_full_numeric(m: Model, tol: float = 1e-14, max_sweeps: int = 5000) -> NumericResult:
    """Gauss-Seidel on pi Q = 0 over the 4,096 states, in floats, normalised each sweep.
    Accepts the result only when ||pi Q||_inf <= tol * qmax; otherwise ResidualError."""
    full = full_generator(m)
    n = len(full)
    inc: List[List[Tuple[int, float]]] = [[] for _ in range(n)]
    out = [0.0] * n
    for i, row in enumerate(full):
        for j, r in row.items():
            if j == i:
                out[i] = -float(r)
            else:
                inc[j].append((i, float(r)))
    qmax = max(out)
    order = sorted(range(n), key=lambda d: (bin(d).count("1"), d))
    pi = [1.0 / n] * n          # uniform start: no use of the product form being tested

    def residual() -> float:
        return max(abs(sum(pi[i] * r for i, r in inc[j]) - pi[j] * out[j]) for j in range(n))

    sweeps = 0
    res = float("inf")
    while sweeps < max_sweeps:
        sweeps += 1
        for j in order:
            pi[j] = sum(pi[i] * r for i, r in inc[j]) / out[j]
        z = sum(pi)
        pi = [p / z for p in pi]
        if sweeps % 5 == 0 or sweeps == max_sweeps:
            res = residual()
            if res <= tol * qmax:
                break
    if res > tol * qmax:
        raise ResidualError(f"residual {res:.3e} > {tol:.1e} * qmax {qmax:.3e} after {sweeps} sweeps")
    return NumericResult(pi=pi, residual=res, qmax=qmax, tol=tol, sweeps=sweeps,
                         shocks=len(all_shocks(m)))


def aggregate(pi_full: Sequence[float]) -> Dict[Counts, float]:
    out: Dict[Counts, float] = {k: 0.0 for k in lumped_states()}
    for d, p in enumerate(pi_full):
        out[counts_of(d)] += p
    return out


# ---------------------------------------------------------------------------------------------
# Measures

def live(k: Counts) -> bool:
    return all(GROUP_SIZE - x >= QUORUM for x in k)


def availability(pi: Mapping[Counts, object]) -> Dict[str, object]:
    """P(live) for the system and its parts. Works on Fraction (exact) or float."""
    zero = next(iter(pi.values())) * 0  # type: ignore[operator]
    ok = GROUP_SIZE - QUORUM

    def p(pred) -> object:  # noqa: ANN001
        return sum((v for k, v in pi.items() if pred(k)), zero)

    return {"axis_W": p(lambda k: k[0] <= ok), "axis_E": p(lambda k: k[1] <= ok),
            "axis_F": p(lambda k: k[2] <= ok),
            "product": p(lambda k: k[0] <= ok and k[1] <= ok), "system": p(live)}


def marginals(pi: Mapping[Counts, Fraction]) -> Dict[str, List[Fraction]]:
    out = {g: [Fraction(0)] * (GROUP_SIZE + 1) for g in GROUPS}
    for k, v in pi.items():
        for g, x in zip(GROUPS, k):
            out[g][x] += v
    return out


def outage_stats(m: Model, pi: Mapping[Counts, Fraction]) -> Dict[str, Fraction]:
    """Frequency of system outages (rate of live -> not live transitions in steady state) and
    the mean outage duration (unavailability / frequency). Exact on the lumped chain."""
    states, rows = lumped_generator(m)
    freq = Fraction(0)
    for i, row in enumerate(rows):
        if live(states[i]):
            freq += pi[states[i]] * sum((r for j, r in row.items() if not live(states[j])), Fraction(0))
    unav = 1 - availability(pi)["system"]  # type: ignore[operator]
    return {"frequency": freq, "unavailability": unav, "mean_outage": unav / freq}


# ---------------------------------------------------------------------------------------------
# Three-state component model: interface only (not solved)

def exceeds_one_round_product_threshold(b_w: int, b_e: int) -> bool:
    """|B n W| >= 2 and |B n E| >= 2: the one-round product threshold (§2.2) is exceeded."""
    return b_w >= 2 and b_e >= 2


def three_state_interface() -> Dict[str, object]:
    per_group = comb(GROUP_SIZE + 2, 2)  # compositions (h, d, c) with h + d + c = 4
    return {
        "component_states": ("HonestUp", "Down", "Compromised"),
        "full_states": 3 ** len(COMPONENTS),
        "lumped_state": "per group the composition (h, d, c), h + d + c = 4",
        "lumped_states_per_group": per_group,
        "lumped_states": per_group ** len(GROUPS),
        "threshold_label": ("P(|B_W| >= 2 and |B_E| >= 2) = probability of exceeding the one-round "
                            "product threshold under the modelled distribution; not the probability "
                            "of a conflicting commit"),
        "witness_note": ("three witnesses up is not three witnesses backing the same authenticated "
                         "target"),
        "status": "interface only: compromise rates need their own evidence; crash rates are not "
                  "compromise rates",
    }


def solve_three_state(*_: object, **__: object) -> None:
    raise NotImplementedError("three-state (HonestUp/Down/Compromised) chain: interface only (O13 remaining)")


# ---------------------------------------------------------------------------------------------
# Report (illustrative parameters; not an SLA)

def report() -> Dict[str, object]:
    per_h = {g: Fraction(1, 990) for g in GROUPS}       # MTTF 990 h
    rep_h = {g: Fraction(1, 10) for g in GROUPS}        # MTTR 10 h -> u = 0.99
    base = Model(lam=per_h, mu=rep_h)
    cases: List[Tuple[str, Model, bool]] = [("independent", base, True)]
    for name, counts in (("Warp axis", (4, 0, 0)), ("witness set", (0, 0, 4)),
                         ("all twelve", (4, 4, 4)), ("any Warp+Weft pair", (1, 1, 0))):
        for g in (Fraction(1, 10 ** 4), Fraction(1, 10 ** 3)):
            cases.append((f"{name} gamma={g}", Model(per_h, rep_h, symmetric=(SymmetricShock(name, counts, g),)), True))
    for g in (Fraction(1, 10 ** 4), Fraction(1, 10 ** 3)):
        cases.append((f"site pairs (w_i,e_i) gamma={g}", Model(per_h, rep_h, explicit=site_pair_shocks(g)), False))
        cases.append((f"sites (w_i,e_i,f_i) gamma={g}", Model(per_h, rep_h, explicit=site_shocks(g)), False))
    rows = []
    for name, m, exact in cases:
        if exact:
            pi = solve_lumped_exact(m)
            av = availability(pi)
            o = outage_stats(m, pi)
            rows.append({"case": name, "method": "lumped exact", "A_system": float(av["system"]),  # type: ignore[arg-type]
                         "A_product": float(av["product"]), "A_fence": float(av["axis_F"]),  # type: ignore[arg-type]
                         "down_h_per_year": float((1 - av["system"]) * 8760),  # type: ignore[operator]
                         "outages_per_year": float(o["frequency"] * 8760), "mean_outage_h": float(o["mean_outage"])})
        else:
            res = solve_full_numeric(m)
            av = availability(aggregate(res.pi))
            rows.append({"case": name, "method": "full numeric", "A_system": av["system"],
                         "A_product": av["product"], "A_fence": av["axis_F"],
                         "down_h_per_year": (1 - av["system"]) * 8760,  # type: ignore[operator]
                         "residual": res.residual, "qmax": res.qmax, "sweeps": res.sweeps})
    return {"parameters": "illustrative: MTTF 990 h, MTTR 10 h for every component (u = 0.99); "
                          "gamma per shock set, per hour; not an SLA", "rows": rows}


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Repair-aware structural availability (O13)")
    ap.add_argument("--json", help="write the report as JSON")
    args = ap.parse_args(argv)
    rep = report()
    print(rep["parameters"])
    for r in rep["rows"]:  # type: ignore[attr-defined]
        extra = f"  residual={r['residual']:.2e} qmax={r['qmax']:.3g} sweeps={r['sweeps']}" if "residual" in r else \
            f"  outages/yr={r['outages_per_year']:.4g} mean={r['mean_outage_h']:.4g} h"
        print(f"{r['case']:<34} {r['method']:<13} A={r['A_system']:.12f} down={r['down_h_per_year']:.6g} h/yr{extra}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())

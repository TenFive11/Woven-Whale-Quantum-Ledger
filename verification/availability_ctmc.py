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


def _integer_rows(rows: Rows) -> Rows:
    """pi is unchanged by a change of time unit: scale every rate to an integer."""
    scale = 1
    for row in rows:
        for r in row.values():
            scale = scale * r.denominator // gcd(scale, r.denominator)
    return [{j: Fraction(r.numerator * (scale // r.denominator)) for j, r in row.items()} for row in rows]


def solve_lumped_exact(m: Model) -> Dict[Counts, Fraction]:
    states, rows = lumped_generator(m)
    return dict(zip(states, _gth(_integer_rows(rows))))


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
# Witness fence with storage-fault quarantine and correlated storage faults (O13, §6.6)
#
# Per witness (spec 2026-11-29-rust-witness-m2-design.md §12.3 and §5):
#   U  up and healthy;
#   D  crashed; restarts by itself at mu;
#   Q  quarantined after an OBSERVED storage fault: reachable, emits no authoritative evidence,
#      left only by operator recovery at mu_q (never by automatic restart);
#   B  in B_eff = B_Byzantine u B_forgetful (optional; unreachable unless beta, q_leak or a
#      shock with target B is positive).
# available(s)       <=> #U(s) >= 3                   (Q, D and B all count as unavailable)
# budget_exceeded(s) <=> #B(s) >= 2 (|B_eff| > 1)     (Q never counts)
# Every rate is a parameter of the model, not a measured value.

WITNESSES: Tuple[str, ...] = COMPONENTS[2 * GROUP_SIZE:]
W_STATES = ("U", "D", "Q", "B")
_WIX = {x: i for i, x in enumerate(W_STATES)}
FENCE_THRESHOLD = QUORUM
B_BUDGET = 1
FENCE_MUTANTS = ("shock_per_member", "quarantine_auto_restart", "quarantine_in_budget")
STORAGE_LAYOUTS: Dict[str, Tuple[Tuple[str, ...], ...]] = {
    "shared": (WITNESSES,),                          # all 4 on one storage class
    "split": (WITNESSES[:2], WITNESSES[2:]),         # 2 + 2 storage classes
    "singletons": tuple((w,) for w in WITNESSES),    # no sharing (a shock is an independent fault)
}

FenceCounts = Tuple[int, int, int, int]
FenceLumped = Tuple[FenceCounts, ...]


@dataclass(frozen=True)
class StorageShock:
    """A common cause on one storage class: at `rate`, every member whose state is in `hits`
    moves to `target` in ONE event. target "Q": an observed storage fault, which every running
    member's store sees and quarantines on (k = the number of Up members hit). target "B": a
    silent loss of acknowledged state (a forgetful witness). A Down member is not hit by
    default: quarantine is entered on an observed fault, and a stopped process observes none."""
    name: str
    members: Tuple[str, ...]
    rate: Fraction
    target: str = "Q"
    hits: Tuple[str, ...] = ("U",)


def layout_shocks(layout: str, rate: Fraction, target: str = "Q") -> Tuple[StorageShock, ...]:
    """One shock per storage class of the named layout, each at `rate` (per class)."""
    return tuple(StorageShock(f"{layout} class " + "+".join(cls), cls, Fraction(rate), target)
                 for cls in STORAGE_LAYOUTS[layout])


@dataclass(frozen=True)
class FenceModel:
    lam: Fraction                     # U -> D   crash
    mu: Fraction                      # D -> U   automatic restart
    theta: Fraction = Fraction(0)     # U -> Q   independent observed storage fault
    mu_q: Fraction = Fraction(1)      # Q -> U   operator recovery
    beta: Fraction = Fraction(0)      # U -> B   independent entry into B_eff
    mu_b: Fraction = Fraction(1)      # B -> U   removal from B_eff (re-enrolment)
    q_leak: Fraction = Fraction(0)    # Q -> B   restart without recovery (DG-Q not enforced)
    shocks: Tuple[StorageShock, ...] = ()

    def __post_init__(self) -> None:
        for r in (self.lam, self.theta, self.beta, self.q_leak):
            assert Fraction(r) >= 0
        for r in (self.mu, self.mu_q, self.mu_b):
            assert Fraction(r) > 0
        for s in self.shocks:
            assert s.members and set(s.members) <= set(WITNESSES) and len(set(s.members)) == len(s.members)
            assert s.target in ("Q", "B") and s.hits and set(s.hits) <= set(W_STATES)
            assert s.target not in s.hits and Fraction(s.rate) >= 0


def _check_mutant(mutant: str | None) -> None:
    if mutant is not None and mutant not in FENCE_MUTANTS:
        raise ValueError(f"unknown mutant {mutant!r}; known: {FENCE_MUTANTS}")


def _witness_moves(m: FenceModel, mutant: str | None = None) -> List[Tuple[str, str, Fraction]]:
    q_exit = Fraction(m.mu) if mutant == "quarantine_auto_restart" else Fraction(m.mu_q)
    moves = [("U", "D", m.lam), ("D", "U", m.mu), ("U", "Q", m.theta), ("Q", "U", q_exit),
             ("U", "B", m.beta), ("B", "U", m.mu_b), ("Q", "B", m.q_leak)]
    return [(a, b, Fraction(r)) for a, b, r in moves if r]


def fence_classes(m: FenceModel) -> Tuple[Tuple[str, ...], ...]:
    """The coarsest partition of the witnesses in which every shock's member set is a union of
    blocks: witnesses grouped by the set of shocks that contain them."""
    key = {w: frozenset(i for i, s in enumerate(m.shocks) if w in s.members) for w in WITNESSES}
    out: Dict[frozenset, List[str]] = {}
    for w in WITNESSES:
        out.setdefault(key[w], []).append(w)
    return tuple(tuple(v) for v in out.values())


def _explore(start: object, trans) -> Tuple[List[object], Rows]:  # noqa: ANN001
    """States reachable from `start`, and the generator rows over them (diagonal included)."""
    seen = {start: trans(start)}
    todo = [start]
    while todo:
        s = todo.pop()
        for t in seen[s]:
            if t not in seen:
                seen[t] = trans(t)
                todo.append(t)
    states = sorted(seen, key=lambda s: (-sum(fence_totals(s)[1:]), str(s)))  # type: ignore[arg-type]
    idx = {s: i for i, s in enumerate(states)}
    rows: Rows = []
    for s in states:
        row = {idx[t]: r for t, r in seen[s].items()}
        row[idx[s]] = -sum(row.values(), Fraction(0))
        rows.append(row)
    return states, rows


def fence_full_generator(m: FenceModel) -> Tuple[List[str], Rows]:
    """Per-witness chain on the strings over {U, D, Q, B} of length 4 (at most 256 states),
    reachable from UUUU. This is the reference: it takes no mutant."""
    moves = _witness_moves(m)
    shocks = [s for s in m.shocks if s.rate]

    def trans(s: str) -> Dict[str, Fraction]:
        out: Dict[str, Fraction] = {}
        for i, x in enumerate(s):
            for a, b, r in moves:
                if x == a:
                    t = s[:i] + b + s[i + 1:]
                    out[t] = out.get(t, Fraction(0)) + r
        for sh in shocks:
            lst = list(s)
            for w in sh.members:
                i = WITNESSES.index(w)
                if lst[i] in sh.hits:
                    lst[i] = sh.target
            t = "".join(lst)
            if t != s:
                out[t] = out.get(t, Fraction(0)) + Fraction(sh.rate)
        return out

    return _explore("U" * len(WITNESSES), trans)  # type: ignore[return-value]


def fence_lump(m: FenceModel, s: str) -> FenceLumped:
    """Full state -> per storage class, the counts (u, d, q, b)."""
    return tuple(tuple(sum(1 for w in cls if s[WITNESSES.index(w)] == x) for x in W_STATES)
                 for cls in fence_classes(m))  # type: ignore[return-value]


def fence_lumped_generator(m: FenceModel, mutant: str | None = None) -> Tuple[List[FenceLumped], Rows]:
    """Lumped chain on per-class compositions (u, d, q, b): 15 states for one class of 4 without
    B, 36 for 2 + 2 without B, 35 and 100 with B. `mutant` plants a deliberate error (negative
    controls only)."""
    _check_mutant(mutant)
    classes = fence_classes(m)
    moves = _witness_moves(m, mutant)
    shocks = [(s, [ci for ci, cls in enumerate(classes) if set(cls) <= set(s.members)])
              for s in m.shocks if s.rate]

    def trans(k: FenceLumped) -> Dict[FenceLumped, Fraction]:
        out: Dict[FenceLumped, Fraction] = {}

        def add(t: FenceLumped, r: Fraction) -> None:
            out[t] = out.get(t, Fraction(0)) + r

        for ci, cnt in enumerate(k):
            for a, b, r in moves:
                n = cnt[_WIX[a]]
                if n:
                    new = list(cnt)
                    new[_WIX[a]] -= 1
                    new[_WIX[b]] += 1
                    add(k[:ci] + (tuple(new),) + k[ci + 1:], n * r)  # type: ignore[arg-type]
        for sh, hit in shocks:
            t = list(k)
            moved = 0
            for ci in hit:
                new = list(t[ci])
                for h in sh.hits:
                    moved += new[_WIX[h]]
                    new[_WIX[sh.target]] += new[_WIX[h]]
                    new[_WIX[h]] = 0
                t[ci] = tuple(new)  # type: ignore[assignment]
            if moved:
                add(tuple(t), Fraction(sh.rate) * (moved if mutant == "shock_per_member" else 1))
        return out

    start = tuple((len(cls), 0, 0, 0) for cls in classes)
    return _explore(start, trans)  # type: ignore[return-value]


def check_fence_lumpable(m: FenceModel, mutant: str | None = None) -> bool:
    """Strong lumpability on the class-composition partition, checked exactly: every full state
    has the lumped generator's rate into every other block."""
    fstates, frows = fence_full_generator(m)
    lstates, lrows = fence_lumped_generator(m, mutant)
    lidx = {k: i for i, k in enumerate(lstates)}
    if {fence_lump(m, s) for s in fstates} != set(lstates):
        return False
    for i, s in enumerate(fstates):
        k = fence_lump(m, s)
        agg: Dict[FenceLumped, Fraction] = {}
        for j, r in frows[i].items():
            t = fence_lump(m, fstates[j])
            if t != k:
                agg[t] = agg.get(t, Fraction(0)) + r
        want = {lstates[j]: r for j, r in lrows[lidx[k]].items() if lstates[j] != k}
        if agg != want:
            return False
    return True


def solve_fence_full_exact(m: FenceModel) -> Dict[str, Fraction]:
    states, rows = fence_full_generator(m)
    return dict(zip(states, _gth(_integer_rows(rows))))


def solve_fence_lumped_exact(m: FenceModel, mutant: str | None = None) -> Dict[FenceLumped, Fraction]:
    states, rows = fence_lumped_generator(m, mutant)
    return dict(zip(states, _gth(_integer_rows(rows))))


def fence_lift(m: FenceModel, pi: Mapping[FenceLumped, Fraction]) -> Dict[str, Fraction]:
    """Spread each block's mass uniformly over its full states. By the symmetry in Lemma 6.6.1
    the full stationary law is uniform on blocks, so this is it iff fence_full_residual_exact
    returns 0 (pi is unique: every reachable state repairs to UUUU)."""
    states, _ = fence_full_generator(m)
    size: Dict[FenceLumped, int] = {}
    for s in states:
        size[fence_lump(m, s)] = size.get(fence_lump(m, s), 0) + 1
    return {s: pi[fence_lump(m, s)] / size[fence_lump(m, s)] for s in states}


def fence_full_residual_exact(m: FenceModel, pi: Mapping[str, Fraction]) -> Fraction:
    """max_j |(pi Q)_j| on the full generator, exact; plus |sum pi - 1|."""
    states, rows = fence_full_generator(m)
    flow = [Fraction(0)] * len(states)
    for i, row in enumerate(rows):
        for j, r in row.items():
            flow[j] += pi[states[i]] * r
    return max(max(abs(x) for x in flow), abs(sum(pi.values(), Fraction(0)) - 1))


def fence_totals(s: object) -> FenceCounts:
    """(#U, #D, #Q, #B) of a full state (string) or a lumped state (per-class counts)."""
    if isinstance(s, str):
        return tuple(s.count(x) for x in W_STATES)  # type: ignore[return-value]
    return tuple(sum(c[i] for c in s) for i in range(len(W_STATES)))  # type: ignore[attr-defined, return-value]


def fence_available(s: object) -> bool:
    return fence_totals(s)[0] >= FENCE_THRESHOLD


def fence_budget_exceeded(s: object, mutant: str | None = None) -> bool:
    _check_mutant(mutant)
    _, _, q, b = fence_totals(s)
    return b + (q if mutant == "quarantine_in_budget" else 0) > B_BUDGET


def fence_measures(pi: Mapping[object, Fraction], mutant: str | None = None) -> Dict[str, object]:
    """Steady-state measures, exact on Fraction input.
      A, U = 1 - A                    availability of the threshold (#U >= 3)
      U_crash_only                    P(unavailable, every non-Up witness Down)
      U_quarantine_only               P(unavailable, every non-Up witness Quarantined)
      U_mixed                         the rest (both, or any B)
      share_X = sum_unavailable pi(s) * #X(s) / #nonUp(s)   (proportional attribution)
      frac_X  = share_X / U           (frac_D + frac_Q + frac_B = 1)
      P_budget_exceeded               P(|B_eff| >= 2)"""
    zero = Fraction(0)
    a = u_d = u_q = zero
    share = {x: zero for x in ("D", "Q", "B")}
    bad = zero
    for s, p in pi.items():
        n_u, n_d, n_q, n_b = fence_totals(s)
        if fence_budget_exceeded(s, mutant):
            bad += p
        if n_u >= FENCE_THRESHOLD:
            a += p
            continue
        down = len(WITNESSES) - n_u
        if n_q == 0 and n_b == 0:
            u_d += p
        if n_d == 0 and n_b == 0:
            u_q += p
        for x, n in (("D", n_d), ("Q", n_q), ("B", n_b)):
            share[x] += p * Fraction(n, down)
    unav = 1 - a
    out: Dict[str, object] = {"A": a, "U": unav, "U_crash_only": u_d, "U_quarantine_only": u_q,
                              "U_mixed": unav - u_d - u_q, "P_budget_exceeded": bad}
    for x in share:
        out["share_" + x] = share[x]
        out["frac_" + x] = share[x] / unav if unav else None
    return out


def _solve_linear(a: List[List[Fraction]], b: List[Fraction]) -> List[Fraction]:
    """Gauss-Jordan elimination in Fraction (exact; small systems only)."""
    n = len(b)
    mat = [row[:] + [b[i]] for i, row in enumerate(a)]
    for col in range(n):
        piv = next(r for r in range(col, n) if mat[r][col] != 0)
        mat[col], mat[piv] = mat[piv], mat[col]
        p = mat[col][col]
        mat[col] = [x / p for x in mat[col]]
        for r in range(n):
            if r != col and mat[r][col] != 0:
                f = mat[r][col]
                mat[r] = [x - f * y for x, y in zip(mat[r], mat[col])]
    return [mat[i][n] for i in range(n)]


def fence_mean_time_to_loss(m: FenceModel, lumped: bool = True, mutant: str | None = None) -> Fraction:
    """Mean time from all Up to the first state with fewer than 3 Up (exact): the solution of
    sum_j (-Q_TT)[i, j] T_j = 1 over the available states T."""
    states, rows = fence_lumped_generator(m, mutant) if lumped else fence_full_generator(m)
    trans = [i for i, s in enumerate(states) if fence_available(s)]
    pos = {i: n for n, i in enumerate(trans)}
    mat = [[Fraction(0)] * len(trans) for _ in trans]
    for n, i in enumerate(trans):
        for j, r in rows[i].items():
            if j in pos:
                mat[n][pos[j]] = -r
    t = _solve_linear(mat, [Fraction(1)] * len(trans))
    start = next(i for i, s in enumerate(states) if fence_totals(s)[0] == len(WITNESSES))
    return t[pos[start]]


def fence_loss_stats(m: FenceModel, pi: Mapping[FenceLumped, Fraction]) -> Dict[str, Fraction]:
    """Steady-state frequency of losses of threshold (available -> unavailable transitions),
    mean loss duration U / frequency and mean available period A / frequency (lumped, exact)."""
    states, rows = fence_lumped_generator(m)
    freq = Fraction(0)
    for i, row in enumerate(rows):
        if fence_available(states[i]):
            freq += pi[states[i]] * sum((r for j, r in row.items() if not fence_available(states[j])), Fraction(0))
    a = fence_measures(pi)["A"]
    return {"frequency": freq, "mean_loss": (1 - a) / freq, "mean_available": a / freq}  # type: ignore[operator]


def fence_max_b_jump(m: FenceModel) -> int:
    """The largest increase of |B_eff| in one transition of the full chain."""
    states, rows = fence_full_generator(m)
    return max((fence_totals(states[j])[3] - fence_totals(s)[3]
                for i, s in enumerate(states) for j in rows[i] if j != i), default=0)


def fence_budget_stats(m: FenceModel, pi: Mapping[FenceLumped, Fraction]) -> Dict[str, Fraction]:
    """Exact, on the lumped chain: P(|B_eff| >= 2), the steady-state frequency of exceedance
    events (transitions from |B_eff| <= 1 to >= 2), and the mean time from all Up to the first
    exceedance."""
    states, rows = fence_lumped_generator(m)
    p = sum((pi[s] for s in states if fence_budget_exceeded(s)), Fraction(0))
    freq = Fraction(0)
    for i, row in enumerate(rows):
        if not fence_budget_exceeded(states[i]):
            freq += pi[states[i]] * sum((r for j, r in row.items() if fence_budget_exceeded(states[j])), Fraction(0))
    ok = [i for i, s in enumerate(states) if not fence_budget_exceeded(s)]
    pos = {i: n for n, i in enumerate(ok)}
    mat = [[Fraction(0)] * len(ok) for _ in ok]
    for n, i in enumerate(ok):
        for j, r in rows[i].items():
            if j in pos:
                mat[n][pos[j]] = -r
    start = next(i for i, s in enumerate(states) if fence_totals(s)[0] == len(WITNESSES))
    t = _solve_linear(mat, [Fraction(1)] * len(ok)) if freq else None
    return {"P_exceeded": p, "frequency": freq,
            "mean_time_to_exceed": t[pos[start]] if t else None}  # type: ignore[dict-item]


def fence_closed_form_independent(m: FenceModel) -> Dict[str, Fraction]:
    """No shocks and no B: each witness is an independent chain on {U, D, Q} with
    p_U = 1/z, p_D = (lam/mu)/z, p_Q = (theta/mu_q)/z, z = 1 + lam/mu + theta/mu_q;
    A = 4 p_U^3 - 3 p_U^4; frac_Q = (theta/mu_q) / (lam/mu + theta/mu_q)."""
    if any(s.rate for s in m.shocks) or m.beta or m.q_leak:
        raise ValueError("closed form is for independent witnesses without B")
    x_d, x_q = Fraction(m.lam) / Fraction(m.mu), Fraction(m.theta) / Fraction(m.mu_q)
    z = 1 + x_d + x_q
    out = {"p_U": 1 / z, "p_D": x_d / z, "p_Q": x_q / z, "A": axis_availability(1 / z)}
    if x_d + x_q:
        out["frac_Q"] = x_q / (x_d + x_q)
        out["frac_D"] = x_d / (x_d + x_q)
    return out


def fence_mttf_closed_form(m: FenceModel) -> Fraction:
    """Mean time to loss of threshold from all Up, when B is unreachable before the loss
    (beta = q_leak = 0) and every shock has at least 2 members and hits Up members (hits U, or
    U and D; target Q or B), so any shock from an available state loses the threshold. With
    a = 3(lam + theta) + L and L the total shock rate:
      T = (1 + 4 lam/(mu + a) + 4 theta/(mu_q + a))
          / (4(lam + theta) + L - 4 lam mu/(mu + a) - 4 theta mu_q/(mu_q + a))."""
    if m.beta or m.q_leak:
        raise ValueError("closed form needs beta = q_leak = 0")
    live = [s for s in m.shocks if s.rate]
    if any(len(s.members) < 2 or "U" not in s.hits or not set(s.hits) <= {"U", "D"} for s in live):
        raise ValueError("closed form needs every shock to hit at least 2 Up members")
    lam, mu, th, mq = (Fraction(x) for x in (m.lam, m.mu, m.theta, m.mu_q))
    big = sum((Fraction(s.rate) for s in live), Fraction(0))
    a = 3 * (lam + th) + big
    return (1 + 4 * lam / (mu + a) + 4 * th / (mq + a)) / \
        (4 * (lam + th) + big - 4 * lam * mu / (mu + a) - 4 * th * mq / (mq + a))


def fence_report() -> Dict[str, object]:
    """Illustrative parameters only; every rate is an assumption, none is measured."""
    lam, mu, theta = Fraction(1, 990), Fraction(1, 10), Fraction(1, 8760)
    rows = []
    cases: List[Tuple[str, FenceModel]] = [("no quarantine (theta = 0)", FenceModel(lam=lam, mu=mu))]
    for mq in (Fraction(1, 24), Fraction(1, 72)):
        tag = f"MTTR_q={1 / mq}h"
        cases.append((f"independent, {tag}", FenceModel(lam=lam, mu=mu, theta=theta, mu_q=mq)))
        for layout in ("shared", "split"):
            for lc in (Fraction(1, 10 ** 5), Fraction(1, 10 ** 4), Fraction(1, 10 ** 3)):
                cases.append((f"{layout} lc={lc}, {tag}",
                              FenceModel(lam=lam, mu=mu, theta=theta, mu_q=mq, shocks=layout_shocks(layout, lc))))
    for name, m in cases:
        pi = solve_fence_lumped_exact(m)
        meas = fence_measures(pi)
        ls = fence_loss_stats(m, pi)
        t = fence_mean_time_to_loss(m)
        rows.append({"case": name, "A": float(meas["A"]),  # type: ignore[arg-type]
                     "down_h_per_year": float(meas["U"] * 8760),  # type: ignore[operator]
                     "mttf_h": float(t), "losses_per_year": float(ls["frequency"] * 8760),
                     "mean_loss_h": float(ls["mean_loss"]),
                     "frac_Q": float(meas["frac_Q"]), "frac_D": float(meas["frac_D"]),  # type: ignore[arg-type]
                     "U_quarantine_only_share": float(meas["U_quarantine_only"] / meas["U"]),  # type: ignore[operator]
                     "U_crash_only_share": float(meas["U_crash_only"] / meas["U"])})  # type: ignore[operator]
    silent = []
    for layout in ("shared", "split", "singletons"):
        m = FenceModel(lam=lam, mu=mu, mu_b=Fraction(1, 72),
                       shocks=layout_shocks(layout, Fraction(1, 10 ** 5), target="B"))
        st = fence_budget_stats(m, solve_fence_lumped_exact(m))
        silent.append({"layout": layout, "P_exceeded": float(st["P_exceeded"]),
                       "events_per_year": float(st["frequency"] * 8760),
                       "mean_time_to_exceed_years": float(st["mean_time_to_exceed"] / 8760),  # type: ignore[operator]
                       "max_one_event_jump": fence_max_b_jump(m)})
    return {"parameters": "illustrative, not measured: crash MTTF 990 h, restart 10 h; observed "
                          "storage fault 1 per 8760 h per witness; operator recovery 24 h or 72 h; "
                          "lc per storage class, per hour; beta = q_leak = 0", "rows": rows,
            "silent_loss_parameters": "illustrative, not measured: shock to B (silent loss of "
                                      "acknowledged state) 1e-5 per class per hour, removal from "
                                      "B_eff 72 h, theta = 0", "silent_loss": silent}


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
    fr = fence_report()
    rep["fence_quarantine"] = fr
    print("\nwitness fence with quarantine (lumped exact): " + str(fr["parameters"]))
    for r in fr["rows"]:  # type: ignore[attr-defined]
        print(f"{r['case']:<38} A={r['A']:.12f} down={r['down_h_per_year']:.5g} h/yr "
              f"MTTF={r['mttf_h']:.5g} h losses/yr={r['losses_per_year']:.4g} mean={r['mean_loss_h']:.4g} h "
              f"fracQ={r['frac_Q']:.4f} Q-only={r['U_quarantine_only_share']:.4f} D-only={r['U_crash_only_share']:.4f}")
    print("\n|B_eff| >= 2 under correlated silent loss: " + str(fr["silent_loss_parameters"]))
    for r in fr["silent_loss"]:  # type: ignore[attr-defined]
        print(f"{r['layout']:<11} P={r['P_exceeded']:.4e} events/yr={r['events_per_year']:.4e} "
              f"mean time to first={r['mean_time_to_exceed_years']:.4g} yr max jump={r['max_one_event_jump']}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())

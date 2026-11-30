"""Solvers for the O13-F chain (stdlib only).

gauss_seidel         floats, sparse incoming form, on the set reachable from all-healthy;
                     stops when ||pi Q||_inf <= tol * q_max (q_max = largest exit rate) and
                     reports the diagnostics the ruling asks for: residual ||pi Q||_1 (and _inf),
                     sweeps, normalisation error |sum pi - 1|, minimum pi, time. Raises
                     ResidualError when the cap on sweeps is reached first.
                     DEFAULT_TOL = 1e-17. Why: on the stiff independent case (1/nu = 720 h) the
                     A1 rule 1e-14 admitted |dA| = 1.67e-12, 1e-16 admitted 1.9e-14 and 1e-17
                     gave 1.6e-15 (scout and critic, Measured in scratch; reproduced by
                     test_availability_full.py).
gth                  Grassmann-Taksar-Heyman state reduction on a small irreducible chain, in
                     Fraction (exact) or float (no subtractions, so accurate to rounding).
exact_residual       ||pi Q||_1 computed exactly with integers: 0 certifies that a rational pi is
                     the stationary law (with sum pi = 1 and irreducibility).
lump                 strong lumpability (Dynkin's condition) checked exactly, and the lumped rows.
mean_first_passage   exact expected hitting time of a target set.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from fractions import Fraction
from math import fsum, lcm
from typing import Callable, Dict, Hashable, List, Optional, Sequence, Tuple

DEFAULT_TOL = 1e-17
DEFAULT_MAX_SWEEPS = 3000
# A converged Gauss-Seidel vector may hold entries below 0 only by rounding (SOR can produce
# them). Entries in [-NEGATIVE_PI_TOL, 0) are clipped to 0 and counted; anything below
# -NEGATIVE_PI_TOL raises NegativeProbabilityError. Stationary masses in the scenario tables are
# at least 1e-27, so a clipped entry cannot hide a probability that matters.
NEGATIVE_PI_TOL = 1e-30

Row = Dict[int, object]


class ResidualError(RuntimeError):
    """The Gauss-Seidel solve did not reach its residual bound within the sweep cap."""

    def __init__(self, msg: str, diagnostics: Optional[Dict[str, object]] = None) -> None:
        super().__init__(msg)
        self.diagnostics = diagnostics or {}


class NegativeProbabilityError(ResidualError):
    """A solution entry is below -NEGATIVE_PI_TOL: not a probability vector."""


def check_nonnegative(pi: List[float], tol: float = NEGATIVE_PI_TOL) -> int:
    """Clip entries in [-tol, 0) to 0 in place and return how many were clipped; raise
    NegativeProbabilityError if any entry is below -tol."""
    worst = min(pi)
    if worst < -tol:
        raise NegativeProbabilityError(f"stationary vector has an entry {worst:.3e} < -{tol:.0e}")
    clipped = 0
    for j, x in enumerate(pi):
        if x < 0:
            pi[j] = 0.0
            clipped += 1
    return clipped


class NotLumpable(ValueError):
    pass


@dataclass
class Solution:
    pi: List[float]
    diagnostics: Dict[str, object] = field(default_factory=dict)


def _closed_class_check(rows: Sequence[Row], states: Sequence[int], home: int) -> None:
    """Every state of `states` must reach `home` (so the reachable set is one recurrent class)."""
    member = set(states)
    preds: Dict[int, List[int]] = {x: [] for x in states}
    for x in states:
        for y, r in rows[x].items():
            if y != x and r:
                if y not in member:
                    raise ValueError(f"state set not closed: {x} -> {y}")
                preds[y].append(x)
    seen = {home}
    todo = [home]
    while todo:
        y = todo.pop()
        for x in preds[y]:
            if x not in seen:
                seen.add(x)
                todo.append(x)
    if len(seen) != len(member):
        raise ValueError(f"{len(member) - len(seen)} reachable states cannot return to the start state:"
                         " the chain is not irreducible on its reachable set (a repair rate is 0?)")


def gauss_seidel(chain: object, tol: float = DEFAULT_TOL, max_sweeps: int = DEFAULT_MAX_SWEEPS,
                 check_every: int = 5, start: Optional[Sequence[float]] = None,
                 rows: Optional[Sequence[Row]] = None, omega: float = 1.0) -> Solution:
    """Stationary law of `chain` (a model.Chain) by Gauss-Seidel on pi Q = 0, normalised every
    sweep, on the states reachable from all-healthy (state 0); pi is 0 elsewhere. `start` is an
    optional warm start over all chain.n states. omega > 1 is successive over-relaxation (SOR):
    the same fixed point and the same residual test, fewer sweeps on stiff chains (omega = 1.4
    cut 260 sweeps to 100 at 1/nu = 720 h and 285 to 110 on the extended chain, with |dA| at or
    below the plain sweep's; scratch measurement reproduced by the tests)."""
    if not 0 < omega < 2:
        raise ValueError("omega must be in (0, 2)")
    t0 = time.perf_counter()
    if rows is None:
        rows = chain.rows(float)  # type: ignore[attr-defined]
    states = chain.reachable(0, rows)  # type: ignore[attr-defined]
    _closed_class_check(rows, states, 0)
    m = len(states)
    loc = {x: i for i, x in enumerate(states)}
    src: List[List[int]] = [[] for _ in range(m)]
    rate: List[List[float]] = [[] for _ in range(m)]
    out = [0.0] * m
    nnz = 0
    for i, x in enumerate(states):
        for y, r in rows[x].items():
            if y == x:
                out[i] = -float(r)  # type: ignore[arg-type]
            elif r:
                j = loc[y]
                src[j].append(i)
                rate[j].append(float(r))  # type: ignore[arg-type]
                nnz += 1
    srct = [tuple(s) for s in src]
    ratet = [tuple(r) for r in rate]
    inv = [1.0 / o for o in out]
    qmax = max(out)
    # damage order: fewest non-healthy components first
    damage = [chain.decode(x) for x in states]  # type: ignore[attr-defined]
    order = sorted(range(m), key=lambda i: (bin(damage[i][0]).count("1") + sum(1 for s in damage[i][1] if s), i))
    if start is None:
        pi = [1.0 / m] * m
    else:
        pi = [float(start[x]) for x in states]
        z = fsum(pi)
        pi = [p / z for p in pi]
    sp = getattr(math, "sumprod", None)
    g = pi.__getitem__
    keep = 1.0 - omega

    def residuals() -> Tuple[float, float]:
        if sp is not None:
            r = [sp(map(g, srct[j]), ratet[j]) - pi[j] * out[j] for j in range(m)]
        else:
            r = [fsum(pi[i] * q for i, q in zip(srct[j], ratet[j])) - pi[j] * out[j] for j in range(m)]
        return max(abs(x) for x in r), fsum(abs(x) for x in r)

    sweeps, res_inf, res_l1, converged = 0, math.inf, math.inf, False
    t1 = time.perf_counter()
    while sweeps < max_sweeps:
        sweeps += 1
        if omega == 1.0:
            if sp is not None:
                for j in order:
                    pi[j] = sp(map(g, srct[j]), ratet[j]) * inv[j]
            else:
                for j in order:
                    pi[j] = sum([pi[i] * q for i, q in zip(srct[j], ratet[j])]) * inv[j]
        elif sp is not None:
            for j in order:
                pi[j] = keep * pi[j] + omega * sp(map(g, srct[j]), ratet[j]) * inv[j]
        else:
            for j in order:
                pi[j] = keep * pi[j] + omega * sum([pi[i] * q for i, q in zip(srct[j], ratet[j])]) * inv[j]
        z = fsum(pi)
        for j in range(m):
            pi[j] /= z
        if sweeps % check_every == 0 or sweeps == max_sweeps:
            res_inf, res_l1 = residuals()
            if res_inf <= tol * qmax:
                converged = True
                break
    min_before = min(pi)
    clipped = check_nonnegative(pi) if converged else 0
    full = [0.0] * chain.n  # type: ignore[attr-defined]
    for i, x in enumerate(states):
        full[x] = pi[i]
    diag: Dict[str, object] = {
        "states": m, "nnz_offdiag": nnz, "qmax": qmax, "tol": tol,
        "criterion": "||pi Q||_inf <= tol * qmax, checked every %d sweeps" % check_every,
        "sweeps": sweeps, "residual_inf": res_inf, "residual_l1": res_l1,
        "bound_fraction": res_inf / (tol * qmax),
        "normalisation_error": abs(fsum(pi) - 1.0), "min_pi": min(pi), "max_pi": max(pi),
        "min_pi_before_clipping": min_before, "clipped_negative": clipped,
        "converged": converged, "solve_seconds": time.perf_counter() - t1,
        "total_seconds": time.perf_counter() - t0,
        "warm_start": start is not None, "omega": omega,
    }
    if not converged:
        raise ResidualError(f"Gauss-Seidel: ||pi Q||_inf = {res_inf:.3e} > {tol:.1e} * {qmax:.3e} "
                            f"after {sweeps} sweeps", diag)
    return Solution(full, diag)


# ---------------------------------------------------------------------------------------------
# Exact and small-chain methods

def gth(rows: Sequence[Row]) -> List[object]:
    """Stationary vector of an irreducible chain given as rows {target: rate} (diagonal ignored),
    by GTH state reduction with a dynamic min-degree elimination order. Exact for Fraction rates;
    for floats it performs no subtraction."""
    n = len(rows)
    out: List[Dict[int, object]] = [{j: r for j, r in row.items() if j != i and r} for i, row in enumerate(rows)]
    inc: List[set] = [set() for _ in range(n)]
    for i, row in enumerate(out):
        for j in row:
            inc[j].add(i)
    alive = set(range(n))
    saved = []
    while len(alive) > 1:
        s = min(alive, key=lambda k: (len(inc[k]) * len(out[k]), k))
        row_s = out[s]
        total = sum(row_s.values())  # type: ignore[arg-type]
        if not total:
            raise ValueError(f"GTH: state {s} has no exit inside the chain (not irreducible)")
        preds = {i: out[i].pop(s) for i in inc[s]}
        for j in row_s:
            inc[j].discard(s)
        items = list(row_s.items())
        for i, a in preds.items():
            f = a / total  # type: ignore[operator]
            ri = out[i]
            for j, r in items:
                if j == i:
                    continue
                if j in ri:
                    ri[j] = ri[j] + f * r  # type: ignore[operator]
                else:
                    ri[j] = f * r  # type: ignore[operator]
                    inc[j].add(i)
        saved.append((s, total, preds))
        alive.discard(s)
        out[s] = {}
        inc[s] = set()
    pi: List[object] = [0] * n
    last = alive.pop()
    one = rows[last][last] / rows[last][last] if rows[last].get(last) else 1  # type: ignore[operator]
    pi[last] = one
    for s, total, preds in reversed(saved):
        pi[s] = sum(pi[i] * a for i, a in preds.items()) / total  # type: ignore[operator]
    z = sum(pi)  # type: ignore[arg-type]
    return [p / z for p in pi]  # type: ignore[operator]


def gth_on_reachable_states(rows: Sequence[Row], start: int = 0) -> List[int]:
    """The states reachable from `start`, sorted."""
    seen = {start}
    todo = [start]
    while todo:
        x = todo.pop()
        for y, r in rows[x].items():
            if y != x and r and y not in seen:
                seen.add(y)
                todo.append(y)
    return sorted(seen)


def gth_on_reachable(rows: Sequence[Row], start: int = 0) -> List[object]:
    """GTH on the states reachable from `start`; 0 elsewhere. Same number type as the rows."""
    states = gth_on_reachable_states(rows, start)
    loc = {x: i for i, x in enumerate(states)}
    sub = [{loc[y]: r for y, r in rows[x].items() if y in loc} for x in states]
    _closed_class_check(sub, list(range(len(states))), loc[start])
    small = gth(sub)
    zero = small[0] * 0  # type: ignore[operator]
    full: List[object] = [zero] * len(rows)
    for i, x in enumerate(states):
        full[x] = small[i]
    return full


def exact_residual(rows: Sequence[Row], pi: Sequence[Fraction]) -> Fraction:
    """||pi Q||_1, exactly. Computed over integers: pi is scaled by the lcm of its denominators
    and the rates by the lcm of theirs."""
    dpi = 1
    for p in pi:
        if p:
            dpi = lcm(dpi, Fraction(p).denominator)
    dq = 1
    for row in rows:
        for r in row.values():
            dq = lcm(dq, Fraction(r).denominator)  # type: ignore[arg-type]
    ipi = [int(Fraction(p) * dpi) for p in pi]
    flow = [0] * len(rows)
    for i, row in enumerate(rows):
        a = ipi[i]
        if not a:
            continue
        for j, r in row.items():
            fr = Fraction(r)  # type: ignore[arg-type]
            flow[j] += a * (fr.numerator * (dq // fr.denominator))
    return Fraction(sum(abs(f) for f in flow), dpi * dq)


def lump(rows: Sequence[Row], key: Callable[[int], Hashable]) -> Tuple[List[Hashable], List[Row]]:
    """Check strong lumpability for the partition given by `key` (every state of a block has the
    same total rate into every other block: exact for Fraction rows, relative 1e-12 for floats)
    and return (blocks, lumped rows with diagonal). Raises NotLumpable naming the first failure."""
    keys = [key(x) for x in range(len(rows))]
    blocks = sorted(set(keys))  # type: ignore[type-var]
    bidx = {b: i for i, b in enumerate(blocks)}
    of = [bidx[k] for k in keys]
    ref: List[Optional[Dict[int, object]]] = [None] * len(blocks)
    who = [-1] * len(blocks)
    for x, row in enumerate(rows):
        b = of[x]
        agg: Dict[int, object] = {}
        for y, r in row.items():
            c = of[y]
            if c != b and r:
                agg[c] = agg[c] + r if c in agg else r  # type: ignore[operator]
        if ref[b] is None:
            ref[b] = agg
            who[b] = x
            continue
        want = ref[b]
        if isinstance(next(iter(row.values())), float):
            same = set(agg) == set(want) and all(  # type: ignore[arg-type]
                abs(agg[c] - want[c]) <= 1e-12 * abs(want[c]) for c in agg)  # type: ignore[operator, index]
        else:
            same = agg == want
        if not same:
            raise NotLumpable(f"states {who[b]} and {x} of block {blocks[b]!r} have different rates into other blocks")
    lumped: List[Row] = []
    for b, agg in enumerate(ref):
        row = dict(agg or {})
        row[b] = -sum(row.values()) if row else 0  # type: ignore[arg-type, operator]
        lumped.append(row)
    return blocks, lumped


def mean_first_passage(rows: Sequence[Row], start: int, target: Callable[[int], bool]) -> object:
    """Expected time to first enter {x : target(x)} from `start`, exactly for Fraction rows:
    solve -Q_TT m = 1 on the states T reachable from `start` before the target. Raises if some
    state of T cannot reach the target (infinite expectation)."""
    if target(start):
        return 0 * rows[start][start]  # type: ignore[operator]
    trans = [start]
    seen = {start}
    i = 0
    while i < len(trans):
        x = trans[i]
        i += 1
        for y, r in rows[x].items():
            if y != x and r and y not in seen and not target(y):
                seen.add(y)
                trans.append(y)
    loc = {x: k for k, x in enumerate(trans)}
    n = len(trans)
    # reachability of the target from every transient state
    hits = set()
    for x in trans:
        if any(y != x and r and target(y) for y, r in rows[x].items()):
            hits.add(x)
    changed = True
    while changed:
        changed = False
        for x in trans:
            if x not in hits and any(y in hits for y, r in rows[x].items() if y != x and r and y in loc):
                hits.add(x)
                changed = True
    if len(hits) != n:
        raise ValueError("some transient state cannot reach the target: infinite expected time")
    # sparse Gaussian elimination on A m = b, A = -Q_TT (diagonally dominant M-matrix)
    a: List[Dict[int, object]] = []
    b: List[object] = []
    one = rows[start][start] / rows[start][start]  # type: ignore[operator]
    for x in trans:
        row: Dict[int, object] = {}
        for y, r in rows[x].items():
            if y in loc and r:
                row[loc[y]] = -r  # type: ignore[operator]
        a.append(row)
        b.append(one)
    for k in range(n):
        piv = a[k][k]
        rk = a[k]
        for i2 in range(k + 1, n):
            ri = a[i2]
            if k not in ri:
                continue
            f = ri.pop(k) / piv  # type: ignore[operator]
            for j, v in rk.items():
                if j > k:
                    ri[j] = ri[j] - f * v if j in ri else -f * v  # type: ignore[operator]
            b[i2] = b[i2] - f * b[k]  # type: ignore[operator]
    m: List[object] = [0] * n
    for k in range(n - 1, -1, -1):
        s = b[k]
        for j, v in a[k].items():
            if j > k:
                s = s - v * m[j]  # type: ignore[operator]
        m[k] = s / a[k][k]  # type: ignore[operator]
    return m[0]

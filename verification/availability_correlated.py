#!/usr/bin/env python3
"""Availability and safety of the product quorum (3 + 3 on 4 Warp + 4 Weft) against a flat
quorum (6 of 8) on the same eight validators, under independent and correlated failures.

Exact: every one of the 2^8 sets of failed validators is enumerated with its probability; no
sampling. Two questions, each with its own predicate:
  live    (crash faults; a silent Byzantine validator counts as crashed)
          product: at least 3 Warp and at least 3 Weft are up.   flat: at least 6 of 8 are up.
  unsafe  (Byzantine faults: the set of faulty validators could make two quorums commit
          different values)
          product: at least 2 faulty on Warp AND at least 2 on Weft (two 3-of-4 quorums share
          2 members on each axis, so one honest member on either axis keeps them apart).
          flat:    at least 4 faulty (two 6-of-8 quorums share 4).
Failure models (p is each validator's own failure probability):
  independent(p)
  group_shock(p, q, c, groups): each group is hit independently with probability q; a validator
          in a hit group fails with probability c on top of p. groups = the two axes ("axis
          shock": one client implementation, one operator or one provider per axis), or two
          mixed regions of 2 Warp + 2 Weft ("region shock").
  beta_binomial(p, rho): failures within an axis are exchangeable with intra-class correlation
          rho (the count on an axis is Beta-Binomial(4, a, b) with mean 4p); axes independent.
What it does not model: repairs and durations (these are probabilities of a state at one
instant), the witness fence (four witnesses, 3-of-4, a separate availability term), or faults
that are partly crash and partly Byzantine at once.

    python3 -I verification/availability_correlated.py [--json out.json]
Stdlib only.
"""
from __future__ import annotations

import argparse
import itertools
import json
import math
import sys
from typing import Callable, Dict, FrozenSet, Iterator, List, Sequence, Tuple

WARP = ("w1", "w2", "w3", "w4")
WEFT = ("e1", "e2", "e3", "e4")
ALL = WARP + WEFT
REGIONS = (("w1", "w2", "e1", "e2"), ("w3", "w4", "e3", "e4"))

State = FrozenSet[str]


def all_states() -> Iterator[State]:
    for bits in range(1 << len(ALL)):
        yield frozenset(v for i, v in enumerate(ALL) if bits >> i & 1)


def product_live(down: State) -> bool:
    return len(set(WARP) - down) >= 3 and len(set(WEFT) - down) >= 3


def flat_live(down: State) -> bool:
    return len(ALL) - len(down) >= 6


def product_unsafe(byz: State) -> bool:
    return len(byz & set(WARP)) >= 2 and len(byz & set(WEFT)) >= 2


def flat_unsafe(byz: State) -> bool:
    return len(byz) >= 4


def independent(p: float) -> Callable[[State], float]:
    _check_prob(p)
    return lambda s: p ** len(s) * (1.0 - p) ** (len(ALL) - len(s))


def group_shock(p: float, q: float, c: float, groups: Sequence[Sequence[str]]) -> Callable[[State], float]:
    """Each group hit with probability q; a validator in a hit group fails with 1-(1-p)(1-c)."""
    for x in (p, q, c):
        _check_prob(x)
    member = {v: i for i, g in enumerate(groups) for v in g}
    if sorted(member) != sorted(ALL) or sum(len(g) for g in groups) != len(ALL):
        raise ValueError("groups must partition the validators")

    def prob(s: State) -> float:
        total = 0.0
        for hit in itertools.product((False, True), repeat=len(groups)):
            ph = math.prod(q if h else 1.0 - q for h in hit)
            if ph == 0.0:
                continue
            pv = 1.0
            for v in ALL:
                f = 1.0 - (1.0 - p) * (1.0 - c) if hit[member[v]] else p
                pv *= f if v in s else 1.0 - f
            total += ph * pv
        return total
    return prob


def beta_binomial_pmf(n: int, k: int, p: float, rho: float) -> float:
    """P(K = k) for K ~ Beta-Binomial(n) with mean n p and intra-class correlation rho."""
    _check_prob(p)
    if not 0.0 <= rho < 1.0:
        raise ValueError(f"rho must be in [0, 1), got {rho}")
    if rho == 0.0 or p in (0.0, 1.0):
        return math.comb(n, k) * p ** k * (1.0 - p) ** (n - k)
    s = (1.0 - rho) / rho                       # a + b
    a, b = p * s, (1.0 - p) * s

    def lbeta(x: float, y: float) -> float:
        return math.lgamma(x) + math.lgamma(y) - math.lgamma(x + y)
    return math.comb(n, k) * math.exp(lbeta(k + a, n - k + b) - lbeta(a, b))


def beta_binomial(p: float, rho: float) -> Callable[[State], float]:
    pmf = [beta_binomial_pmf(4, k, p, rho) for k in range(5)]

    def prob(s: State) -> float:
        kw, ke = len(s & set(WARP)), len(s & set(WEFT))
        return pmf[kw] / math.comb(4, kw) * pmf[ke] / math.comb(4, ke)
    return prob


def probability(model: Callable[[State], float], event: Callable[[State], bool]) -> float:
    return math.fsum(model(s) for s in all_states() if event(s))


def _check_prob(x: float) -> None:
    if not (math.isfinite(x) and 0.0 <= x <= 1.0):
        raise ValueError(f"probability must be in [0, 1], got {x}")


def counts() -> Dict[str, str]:
    """Placement counts (no probabilities), the numbers quoted in the README."""
    def frac(event: Callable[[State], bool], k: int) -> str:
        sets = [s for s in all_states() if len(s) == k]
        return f"{sum(event(s) for s in sets)}/{len(sets)}"
    return {
        "product_live_with_2_crashed": frac(product_live, 2),
        "flat_live_with_2_crashed": frac(flat_live, 2),
        "product_unsafe_with_3_byzantine": frac(product_unsafe, 3),
        "product_unsafe_with_4_byzantine": frac(product_unsafe, 4),
        "flat_unsafe_with_4_byzantine": frac(flat_unsafe, 4),
    }


def table() -> List[Dict[str, object]]:
    rows: List[Dict[str, object]] = []
    for p in (0.001, 0.01, 0.05):
        models: List[Tuple[str, Dict[str, float], Callable[[State], float]]] = [
            ("independent", {}, independent(p))]
        for q in (0.001, 0.01, 0.05):
            models.append(("axis_shock", {"q": q, "c": 1.0}, group_shock(p, q, 1.0, (WARP, WEFT))))
            models.append(("region_shock", {"q": q, "c": 1.0}, group_shock(p, q, 1.0, REGIONS)))
        for rho in (0.1, 0.3):
            models.append(("beta_binomial", {"rho": rho}, beta_binomial(p, rho)))
        for name, params, mdl in models:
            rows.append({
                "model": name, "p": p, **params,
                "product_unavailable": probability(mdl, lambda s: not product_live(s)),
                "flat_unavailable": probability(mdl, lambda s: not flat_live(s)),
                "product_unsafe": probability(mdl, product_unsafe),
                "flat_unsafe": probability(mdl, flat_unsafe),
            })
    return rows


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Exact availability and safety, product vs flat quorum")
    ap.add_argument("--json", help="write the counts and the table to this file")
    args = ap.parse_args(argv)
    c, rows = counts(), table()
    for k, v in c.items():
        print(f"{k:36s} {v}")
    print(f"\n{'model':14s} {'p':>6s} {'q/rho':>6s} {'P(not live) product':>20s} {'flat':>10s}"
          f" {'P(unsafe) product':>18s} {'flat':>10s}")
    for r in rows:
        extra = r.get("q", r.get("rho", ""))
        print(f"{r['model']:14s} {r['p']:6g} {extra!s:>6s} {r['product_unavailable']:20.3e} {r['flat_unavailable']:10.3e}"
              f" {r['product_unsafe']:18.3e} {r['flat_unsafe']:10.3e}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"counts": c, "table": rows}, fh, indent=2, sort_keys=True)
            fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

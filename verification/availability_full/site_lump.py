"""A code-independent joint check for site-symmetric baseline chains (the site lumping).

Site i is the triple (w_i, e_i, f_i). Its local type is (w, e, f) with w, e in {0 up, 1 down}
and f in {H=0, D=1, Q=2}: 12 types. When all Warp validators share rates, all Weft validators
share rates, all witnesses share rates, and every event is invariant under permuting the sites
(one event per site with the same rate and effect, or events on a whole axis or on all
witnesses), the chain is strongly lumpable onto the multisets of four site types:
C(12 + 3, 4) = 1,365 states.

This module builds that lumped generator DIRECTLY from the owner's ruling (item 5). It imports
nothing from this package except the GTH solver in solve.py, and it does not use the full
chain's generator tables or the projection code. It reads
the parameter container by attribute only (SiteSpec.from_params) and refuses any parameter set
that is not site-symmetric. Only the GTH solver (solve.gth) is shared. It covers the baseline
chain only; the coupled site-domain scenario rows are all baseline.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass
from fractions import Fraction
from typing import Callable, Dict, List, Optional, Tuple

from . import solve as S

H, D, Q = 0, 1, 2
TYPES = tuple((w, e, f) for w in (0, 1) for e in (0, 1) for f in (H, D, Q))
SiteType = Tuple[int, int, int]
State = Tuple[SiteType, ...]
# (rate, kind, hits the site's validator w, hits e, hits f) and, for global events,
# (rate, kind, all Warp, all Weft, all witnesses)
EventSig = Tuple[Fraction, str, bool, bool, bool]


@dataclass(frozen=True)
class SiteSpec:
    lam_w: Fraction
    mu_w: Fraction
    lam_e: Fraction
    mu_e: Fraction
    lam_f: Fraction
    mu_f: Fraction
    kappa: Fraction
    nu: Fraction
    kappa_D: Fraction
    capacity: Optional[int]
    site_events: Tuple[EventSig, ...]      # each applies once to EVERY site, at its rate per site
    global_events: Tuple[EventSig, ...]

    @classmethod
    def from_params(cls, p: object) -> "SiteSpec":
        """Read a parameter set (by attribute) and refuse anything not site-symmetric."""
        if getattr(p, "extended"):
            raise ValueError("site lumping covers the baseline chain only")

        def same(vec: Tuple[Fraction, ...], what: str) -> Fraction:
            if len(set(vec)) != 1:
                raise ValueError(f"{what} differ between the sites")
            return Fraction(vec[0])
        lam_v, mu_v = getattr(p, "lam_v"), getattr(p, "mu_v")
        spec_rates = dict(
            lam_w=same(lam_v[:4], "Warp failure rates"), mu_w=same(mu_v[:4], "Warp repair rates"),
            lam_e=same(lam_v[4:], "Weft failure rates"), mu_e=same(mu_v[4:], "Weft repair rates"),
            lam_f=same(getattr(p, "lam_f"), "witness crash rates"), mu_f=same(getattr(p, "mu_f"), "witness restart rates"),
            kappa=same(getattr(p, "kappa"), "kappa"), nu=same(getattr(p, "nu"), "nu"),
            kappa_D=same(getattr(p, "kappa_D"), "kappa_D"))
        warp, weft, wits = frozenset(range(4)), frozenset(range(4, 8)), frozenset(range(4))
        per_site: Dict[EventSig, List[int]] = {}
        glob: List[EventSig] = []
        for e in getattr(p, "events"):
            rate = Fraction(e.rate)
            if not rate:
                continue
            if e.kind not in ("outage", "uncertain"):
                raise ValueError(f"event kind {e.kind!r} is not in the baseline chain")
            vs, ws = frozenset(e.validators), frozenset(e.witnesses)
            if vs in (frozenset(), warp, weft, warp | weft) and ws in (frozenset(), wits):
                glob.append((rate, e.kind, warp <= vs, weft <= vs, bool(ws)))
                continue
            sites = {i % 4 for i in vs} | set(ws)
            if len(sites) != 1:
                raise ValueError(f"event {e.name!r} is neither a single-site nor a global event")
            i = sites.pop()
            sig = (rate, e.kind, i in vs, (4 + i) in vs, i in ws)
            per_site.setdefault(sig, []).append(i)
        site_events: List[EventSig] = []
        for sig, sites_hit in per_site.items():
            counts = [sites_hit.count(i) for i in range(4)]
            if len(set(counts)) != 1:
                raise ValueError(f"site event {sig} is not present equally at every site")
            site_events.extend([sig] * counts[0])
        return cls(capacity=getattr(p, "capacity"), site_events=tuple(site_events),
                   global_events=tuple(glob), **spec_rates)


def _hit(t: SiteType, kind: str, hw: bool, he: bool, hf: bool) -> SiteType:
    w, e, f = t
    if hw:
        w = 1
    if he:
        e = 1
    if hf:
        if kind == "outage" and f == H:
            f = D
        elif kind == "uncertain" and f in (H, D):
            f = Q
    return (w, e, f)


def generator(spec: SiteSpec, conv: Callable[[Fraction], object] = float) -> Tuple[List[State], List[Dict[int, object]]]:
    """The lumped generator on multisets of site types (sorted 4-tuples), diagonal included.
    Rates out of a block are read off one representative assignment of types to sites."""
    states: List[State] = sorted(set(itertools.combinations_with_replacement(TYPES, 4)))
    idx = {s: i for i, s in enumerate(states)}
    cap = 4 if spec.capacity is None else spec.capacity
    rows: List[Dict[int, object]] = []
    for s in states:
        out: Dict[int, Fraction] = {}

        def add(sites: List[SiteType], r: Fraction) -> None:
            t = tuple(sorted(sites))
            if r and t != s:
                j = idx[t]
                out[j] = out.get(j, Fraction(0)) + r
        k = sum(1 for t in s if t[2] == Q)
        for p, (w, e, f) in enumerate(s):
            def put(t: SiteType) -> List[SiteType]:
                new = list(s)
                new[p] = t
                return new
            add(put((1 - w, e, f)), spec.mu_w if w else spec.lam_w)
            add(put((w, 1 - e, f)), spec.mu_e if e else spec.lam_e)
            if f == H:
                add(put((w, e, D)), spec.lam_f)
                add(put((w, e, Q)), spec.kappa)
            elif f == D:
                add(put((w, e, H)), spec.mu_f)
                add(put((w, e, Q)), spec.kappa_D)
            else:
                add(put((w, e, H)), spec.nu * min(k, cap) / k)
            for rate, kind, hw, he, hf in spec.site_events:
                add(put(_hit((w, e, f), kind, hw, he, hf)), rate)
        for rate, kind, aw, ae, af in spec.global_events:
            add([_hit(t, kind, aw, ae, af) for t in s], rate)
        row: Dict[int, object] = {j: conv(r) for j, r in out.items()}
        row[idx[s]] = conv(-sum(out.values(), Fraction(0)))
        rows.append(row)
    return states, rows


def live(s: State) -> bool:
    return (sum(1 for t in s if t[0] == 0) >= 3 and sum(1 for t in s if t[1] == 0) >= 3
            and sum(1 for t in s if t[2] == H) >= 3)


def a_system(spec: SiteSpec) -> float:
    """P(Live) by float GTH (no subtractions) on the lumped chain, from all-healthy."""
    states, rows = generator(spec, float)
    start = states.index(((0, 0, H),) * 4)
    pi = S.gth_on_reachable(rows, start)
    return float(sum(pi[i] for i, s in enumerate(states) if live(s)))  # type: ignore[misc]

"""Exact stationary laws of the small projected chains, using parameter symmetries.

A permutation sigma of components that preserves every per-component rate and maps every
event to an event of the same rate and kind leaves the generator invariant, so the (unique)
stationary law is sigma-invariant and constant on orbits. We do not rely on that argument: the
orbit partition is checked for strong lumpability exactly (solve.lump), the lumped chain is
solved exactly (Fraction GTH), the law is lifted uniformly within orbits, and the lifted law is
CERTIFIED by the exact residual ||pi Q||_1 = 0 on the unlumped chain. If the orbit chain is still
larger than `exact_limit`, the unlumped chain is solved by float GTH instead and the result is
labelled "near-exact (float GTH)".
"""
from __future__ import annotations

import itertools
from collections import Counter
from fractions import Fraction
from typing import Callable, Dict, Hashable, List, Sequence, Tuple

from . import solve as S

EXACT_LIMIT = 120


def param_symmetries(attrs: Sequence[Hashable],
                     events: Sequence[Tuple[frozenset, Hashable]]) -> List[Tuple[int, ...]]:
    """Permutations sigma of range(len(attrs)) with attrs[sigma[t]] == attrs[t] for every t and
    {(sigma(members), tag)} == {(members, tag)} as multisets. `events` lists (local member set,
    tag), the tag carrying rate and kind."""
    k = len(attrs)
    want = Counter(events)
    out = []
    for sig in itertools.permutations(range(k)):
        if any(attrs[sig[t]] != attrs[t] for t in range(k)):
            continue
        if Counter((frozenset(sig[t] for t in m), tag) for m, tag in events) == want:
            out.append(sig)
    return out


def orbit_ids(n: int, decode: Callable[[int], Tuple[int, ...]], encode: Callable[[Sequence[int]], int],
              perms: Sequence[Tuple[int, ...]]) -> List[int]:
    """Orbit index of every state under the permutation group `perms` (acting on positions)."""
    oid = [-1] * n
    nxt = 0
    for a in range(n):
        if oid[a] >= 0:
            continue
        loc = decode(a)
        for sig in perms:
            img = [0] * len(loc)
            for t, s in enumerate(loc):
                img[sig[t]] = s
            oid[encode(img)] = nxt
        oid[a] = nxt
        nxt += 1
    return oid


def solve_with_symmetry(rows: Sequence[Dict[int, object]], decode: Callable[[int], Tuple[int, ...]],
                        encode: Callable[[Sequence[int]], int], perms: Sequence[Tuple[int, ...]],
                        exact_limit: int = EXACT_LIMIT) -> Tuple[List[object], str]:
    """Stationary law of `rows` (Fraction, irreducible on the states reachable from state 0).
    Returns (law, method) with method "exact" or "near-exact (float GTH)"."""
    n = len(rows)
    reach = set(S.gth_on_reachable_states(rows, 0))
    oid = orbit_ids(n, decode, encode, perms or [tuple(range(len(decode(0))))])
    blocks_reach = {oid[x] for x in reach}
    if any(oid[x] in blocks_reach and x not in reach for x in range(n)):
        # an orbit straddles the reachable set: not a symmetry of the reachable chain
        blocks_reach = set()
    if blocks_reach and len(blocks_reach) <= exact_limit:
        idx = sorted(reach)
        loc = {x: i for i, x in enumerate(idx)}
        sub = [{loc[y]: r for y, r in rows[x].items() if y in loc} for x in idx]
        try:
            _, lrows = S.lump(sub, lambda i: oid[idx[i]])
        except S.NotLumpable:
            lrows = []
        if lrows:
            blocks = sorted({oid[x] for x in idx})
            lp = S.gth(lrows)
            size: Dict[int, int] = Counter(oid[x] for x in idx)
            law: List[object] = [Fraction(0)] * n
            for x in idx:
                law[x] = lp[blocks.index(oid[x])] / size[oid[x]]  # type: ignore[operator]
            if sum(law, Fraction(0)) == 1 and S.exact_residual(rows, law) == 0:  # type: ignore[arg-type]
                return law, "exact"
    flo = [{y: float(r) for y, r in row.items()} for row in rows]  # type: ignore[arg-type]
    return S.gth_on_reachable(flo, 0), "near-exact (float GTH)"

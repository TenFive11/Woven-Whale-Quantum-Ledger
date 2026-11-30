"""Closed forms, exact projected marginals and availability measures of the O13-F chain.

Outputs (every number is modeled at illustrative rates, not measured):
  A_system           P(Live): >= 3 Warp up, >= 3 Weft up, >= 3 witnesses H
  A_W, A_E           P(>= 3 Warp up), P(>= 3 Weft up)
  A_F (= A_honest)   P(N_H >= 3)
  A_apparent         P(N_H + N_U >= 3)  (extended: a forgetful witness still answers)
  A_system_apparent  validators live and N_H + N_U >= 3
  P_NU_ge_2          P(N_U >= 2): a stationary occupancy, not a fork probability
  quorum restore     expected time to restore a 3-of-4 witness quorum (N_H >= 3)

Exactness. The witness projection and the validator projection of the chain are Markov (witness
moves never depend on validators and vice versa; an event's effect on each side depends only on
that side), so A_W, A_E, A_F, A_apparent, P_NU_ge_2 and the quorum restore times are computed
EXACTLY (Fraction GTH, Fraction linear solves) on chains of at most 256 states, for every
scenario, including the correlated ones. Only the joint A_system needs the full chain when an
event couples validators and witnesses.
"""
from __future__ import annotations

from fractions import Fraction
from math import fsum
from typing import Dict, List, Optional, Sequence, Tuple

from . import model as M
from . import solve as S
from . import symmetry as SYM

HOURS_PER_YEAR = 8760


def at_least_3_of_4(u: Sequence[object]) -> object:
    """P(at least 3 of 4 independent events), event i with probability u[i]."""
    allup = u[0] * u[1] * u[2] * u[3]  # type: ignore[operator]
    tot = allup
    for j in range(4):
        p = 1 - u[j]  # type: ignore[operator]
        for i in range(4):
            if i != j:
                p = p * u[i]  # type: ignore[operator]
        tot = tot + p  # type: ignore[operator]
    return tot


def _independent(p: M.Params) -> None:
    if any(e.rate for e in p.events):
        raise ValueError("closed form and product form need the independent case: no shared events")
    if p.capacity is not None and p.capacity < M.NF:
        raise ValueError("closed form and product form need parallel recovery: capacity < 4 couples the witnesses")


def witness_law_closed(p: M.Params, j: int) -> List[Fraction]:
    """The per-witness stationary law, in closed form from the balance equations:
      pi_D = pi_H lam / (mu + kappa_D + eta_D)
      pi_U = (pi_H eta + pi_D eta_D) / delta                                   (extended)
      pi_Q = (pi_H kappa + pi_D kappa_D + pi_U delta) / nu
    With kappa_D = 0 and the baseline this is pi_H = 1 / (1 + lam/mu + kappa/nu)."""
    lam, mu, kap, nu = p.lam_f[j], p.mu_f[j], p.kappa[j], p.nu[j]
    kd, eta, ed, de = p.kappa_D[j], p.eta[j], p.eta_D[j], p.delta[j]
    rd = lam / (mu + kd + ed)
    ru = (eta + rd * ed) / de if p.extended and (eta or ed) else Fraction(0)
    rq = (kap + rd * kd + ru * de) / nu
    ph = 1 / (1 + rd + rq + ru)
    law = [ph, ph * rd, ph * rq]
    if p.extended:
        law.append(ph * ru)
    return law


def witness_state_law(p: M.Params, j: int) -> List[Fraction]:
    """The per-witness stationary law by exact GTH on the witness's own 3- or 4-state chain (a
    second route to witness_law_closed)."""
    s = p.states_per_witness
    rows: List[Dict[int, object]] = [dict() for _ in range(s)]

    def add(a: int, b: int, r: Fraction) -> None:
        if r:
            rows[a][b] = rows[a].get(b, Fraction(0)) + r
    add(M.H, M.D, p.lam_f[j])
    add(M.H, M.Q, p.kappa[j])
    add(M.D, M.H, p.mu_f[j])
    add(M.D, M.Q, p.kappa_D[j])
    add(M.Q, M.H, p.nu[j])
    if p.extended:
        add(M.H, M.U, p.eta[j])
        add(M.D, M.U, p.eta_D[j])
        add(M.U, M.Q, p.delta[j])
    for a in range(s):
        rows[a][a] = -sum(rows[a].values(), Fraction(0))
    law = S.gth_on_reachable(rows, M.H)
    return [Fraction(x) for x in law]  # type: ignore[arg-type]


def closed_form(p: M.Params) -> Dict[str, object]:
    """The independent case (no events, parallel recovery), exactly."""
    _independent(p)
    uv = [p.mu_v[i] / (p.lam_v[i] + p.mu_v[i]) for i in range(M.NV)]
    laws = [witness_law_closed(p, j) for j in range(M.NF)]
    ph = [law[M.H] for law in laws]
    out: Dict[str, object] = {
        "laws": laws,
        "pi_H": ph[0] if len(set(ph)) == 1 else tuple(ph),
        "A_W": at_least_3_of_4(uv[:4]), "A_E": at_least_3_of_4(uv[4:]), "A_F": at_least_3_of_4(ph),
    }
    out["A_system"] = out["A_W"] * out["A_E"] * out["A_F"]  # type: ignore[operator]
    out["A_honest"] = out["A_F"]
    if p.extended:
        pu = [law[M.U] for law in laws]
        app = [law[M.H] + law[M.U] for law in laws]
        out["A_apparent"] = at_least_3_of_4(app)
        out["A_system_apparent"] = out["A_W"] * out["A_E"] * out["A_apparent"]  # type: ignore[operator]
        out["P_NU_ge_2"] = 1 - at_least_3_of_4([1 - x for x in pu])  # 1 - P(N_U <= 1)
    else:
        out["A_apparent"] = out["A_F"]
        out["A_system_apparent"] = out["A_system"]
        out["P_NU_ge_2"] = Fraction(0)
    return out


def product_form(chain: M.Chain) -> List[Fraction]:
    """The exact stationary law of the independent case: a product over the 12 components."""
    p = chain.params
    _independent(p)
    pv = [(p.mu_v[i] / (p.lam_v[i] + p.mu_v[i]), p.lam_v[i] / (p.lam_v[i] + p.mu_v[i])) for i in range(M.NV)]
    laws = [witness_law_closed(p, j) for j in range(M.NF)]
    vprob = []
    for v in range(M.NVS):
        x = Fraction(1)
        for i in range(M.NV):
            x *= pv[i][v >> i & 1]
        vprob.append(x)
    wprob = []
    for w in range(chain.NWS):
        x = Fraction(1)
        for j, s in enumerate(chain.witness_digits(w)):
            x *= laws[j][s]
        wprob.append(x)
    return [vprob[v] * wprob[w] for w in range(chain.NWS) for v in range(M.NVS)]


# ---------------------------------------------------------------------------------------------
# Exact projected marginals (valid for every scenario)

def _union_groups(n: int, links: Sequence[Sequence[int]]) -> List[List[int]]:
    parent = list(range(n))

    def find(a: int) -> int:
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a
    for members in links:
        if len(members) > 1:
            r0 = find(members[0])
            for i in members[1:]:
                parent[find(i)] = r0
    groups: Dict[int, List[int]] = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)
    return list(groups.values())


def witness_marginal(chain: M.Chain, exact_limit: int = SYM.EXACT_LIMIT) -> Tuple[List[object], str]:
    """The stationary law of the witness projection (S^4 states; 0 off the reachable set) and the
    method used. Witnesses that share no event (and parallel recovery) are independent: each
    group is solved on its own (a lumping of the projection, checked exactly) with its parameter
    symmetries (certified exactly), and the laws are multiplied."""
    p = chain.params
    links = [list(e.witnesses) for e in p.events if e.rate]
    if p.capacity is not None and p.capacity < M.NF:
        links.append(list(range(M.NF)))
    rows = chain.witness_rows(Fraction)
    law: List[object] = [Fraction(1)] * chain.NWS
    methods = set()
    for members in _union_groups(M.NF, links):
        def gkey(w: int, members: List[int] = members) -> Tuple[int, ...]:
            d = chain.wdig[w]
            return tuple(d[j] for j in members)
        blocks, grows = S.lump(rows, gkey)
        bidx = {b: i for i, b in enumerate(blocks)}
        attrs = [(p.lam_f[j], p.mu_f[j], p.kappa[j], p.nu[j], p.kappa_D[j], p.eta[j], p.eta_D[j], p.delta[j])
                 for j in members]
        evs = []
        for e in p.events:
            loc = frozenset(t for t, j in enumerate(members) if j in e.witnesses)
            if e.rate and loc:
                evs.append((loc, (e.rate, e.kind)))
        perms = SYM.param_symmetries(attrs, evs)
        start = bidx[tuple(M.H for _ in members)]
        if start != 0:
            raise AssertionError("the all-healthy group state must be block 0")
        glaw, method = SYM.solve_with_symmetry(
            grows, lambda i: blocks[i], lambda t: bidx[tuple(t)], perms, exact_limit)  # type: ignore[arg-type, index]
        methods.add(method)
        for w in range(chain.NWS):
            law[w] = law[w] * glaw[bidx[gkey(w)]]  # type: ignore[operator]
    method = "exact" if methods == {"exact"} else "near-exact (float GTH)"
    if method != "exact":
        law = [float(x) for x in law]  # type: ignore[arg-type]
    return law, method


def witness_marginal_exact(chain: M.Chain) -> List[Fraction]:
    """The exact witness law (raises if only a near-exact solution is available)."""
    law, method = witness_marginal(chain)
    if method != "exact":
        raise ValueError("witness projection: no exact solution within the size limit")
    return law  # type: ignore[return-value]


def validator_marginal(chain: M.Chain, exact_limit: int = SYM.EXACT_LIMIT) -> Tuple[List[object], str]:
    """The stationary law of the validator projection (256 states) and the method used.
    Validators that share no event are independent, so the projection is solved per connected
    group, each with its parameter symmetries, and multiplied."""
    p = chain.params
    groups = _union_groups(M.NV, [list(e.validators) for e in p.events if e.rate])
    full: List[object] = [Fraction(1)] * M.NVS
    methods = set()
    for members in groups:
        k = len(members)
        rows: List[Dict[int, object]] = [dict() for _ in range(1 << k)]
        for a in range(1 << k):
            for t, i in enumerate(members):
                r = p.mu_v[i] if a >> t & 1 else p.lam_v[i]
                if r:
                    b = a ^ (1 << t)
                    rows[a][b] = rows[a].get(b, Fraction(0)) + r
            for e in p.events:
                if not e.rate:
                    continue
                b = a
                for t, i in enumerate(members):
                    if i in e.validators:
                        b |= 1 << t
                if b != a:
                    rows[a][b] = rows[a].get(b, Fraction(0)) + e.rate
            rows[a][a] = -sum(rows[a].values(), Fraction(0))
        attrs = [(p.lam_v[i], p.mu_v[i]) for i in members]
        evs = []
        for e in p.events:
            loc = frozenset(t for t, i in enumerate(members) if i in e.validators)
            if e.rate and loc:
                evs.append((loc, (e.rate,)))
        perms = SYM.param_symmetries(attrs, evs)
        glaw, method = SYM.solve_with_symmetry(
            rows, lambda a, k=k: tuple(a >> t & 1 for t in range(k)),
            lambda bits: sum(b << t for t, b in enumerate(bits)), perms, exact_limit)
        methods.add(method)
        for v in range(M.NVS):
            a = sum(((v >> i) & 1) << t for t, i in enumerate(members))
            full[v] = full[v] * glaw[a]  # type: ignore[operator]
    method = "exact" if methods == {"exact"} else "near-exact (float GTH)"
    if method != "exact":
        full = [float(x) for x in full]  # type: ignore[arg-type]
    return full, method


def validator_marginal_exact(chain: M.Chain) -> List[Fraction]:
    """The exact validator law (raises if only a near-exact solution is available)."""
    law, method = validator_marginal(chain)
    if method != "exact":
        raise ValueError("validator projection: no exact solution within the size limit")
    return law  # type: ignore[return-value]


def validator_measures(pv: Sequence[object]) -> Dict[str, object]:
    exact = isinstance(pv[0], Fraction)
    add = (lambda xs: sum(xs, Fraction(0))) if exact else fsum
    a_w = add(pv[v] for v in range(M.NVS) if 4 - M.POP[v & M.WARP_MASK] >= M.QUORUM_W)
    a_e = add(pv[v] for v in range(M.NVS) if 4 - M.POP[v & M.WEFT_MASK] >= M.QUORUM_E)
    a_v = add(pv[v] for v in range(M.NVS)
              if 4 - M.POP[v & M.WARP_MASK] >= M.QUORUM_W and 4 - M.POP[v & M.WEFT_MASK] >= M.QUORUM_E)
    return {"A_W": a_w, "A_E": a_e, "A_validators": a_v}


def witness_measures(chain: M.Chain, pw: Sequence[object]) -> Dict[str, object]:
    exact = isinstance(pw[0], Fraction)
    add = (lambda xs: sum(xs, Fraction(0))) if exact else fsum
    nh, nu = chain.nh, chain.nu_count
    dist_h = [add(pw[w] for w in range(chain.NWS) if nh[w] == k) for k in range(5)]
    dist_u = [add(pw[w] for w in range(chain.NWS) if nu[w] == k) for k in range(5)]
    a_f = add(pw[w] for w in range(chain.NWS) if nh[w] >= M.WITNESS_THRESHOLD)
    return {
        "A_F": a_f, "A_honest": a_f,
        "A_apparent": add(pw[w] for w in range(chain.NWS) if nh[w] + nu[w] >= M.WITNESS_THRESHOLD),
        "P_NU_ge_2": add(pw[w] for w in range(chain.NWS) if nu[w] >= 2),
        "P_NH": dist_h, "P_NU": dist_u,
    }


def measures(chain: M.Chain, pi: Sequence[object]) -> Dict[str, object]:
    """All availability measures of a full stationary vector (float or Fraction)."""
    exact = isinstance(pi[0], Fraction)
    zero: object = Fraction(0) if exact else 0.0
    nvs = M.NVS
    pv = [zero] * nvs
    pw = [zero] * chain.NWS
    live_v = [chain.warp_up[v] >= M.QUORUM_W and chain.weft_up[v] >= M.QUORUM_E for v in range(nvs)]
    sys_parts: List[object] = []
    app_parts: List[object] = []
    for w in range(chain.NWS):
        col = pi[nvs * w: nvs * (w + 1)]
        if exact:
            pw[w] = sum(col, Fraction(0))
            for v in range(nvs):
                pv[v] = pv[v] + col[v]  # type: ignore[operator]
        else:
            pw[w] = fsum(col)  # type: ignore[arg-type]
            for v in range(nvs):
                pv[v] += col[v]  # type: ignore[operator]
        hs = chain.nh[w] >= M.WITNESS_THRESHOLD
        ap = chain.nh[w] + chain.nu_count[w] >= M.WITNESS_THRESHOLD
        if hs or ap:
            live_mass = [col[v] for v in range(nvs) if live_v[v]]
            part = sum(live_mass, Fraction(0)) if exact else fsum(live_mass)  # type: ignore[arg-type]
            if hs:
                sys_parts.append(part)
            if ap:
                app_parts.append(part)
    add = (lambda xs: sum(xs, Fraction(0))) if exact else fsum
    out: Dict[str, object] = {"A_system": add(sys_parts), "A_system_apparent": add(app_parts)}
    out.update(validator_measures(pv))
    out.update(witness_measures(chain, pw))
    out["down_hours_per_year"] = (1 - out["A_system"]) * HOURS_PER_YEAR  # type: ignore[operator]
    return out


def product_of_marginals(chain: M.Chain) -> List[Fraction]:
    """pi_V (x) pi_W from the exact projected marginals. It is the stationary law exactly when no
    event touches both validators and witnesses (certify with solve.exact_residual)."""
    pv = validator_marginal_exact(chain)
    pw = witness_marginal_exact(chain)
    return [pv[v] * pw[w] for w in range(chain.NWS) for v in range(M.NVS)]


# ---------------------------------------------------------------------------------------------
# Witness quorum restoration

def quorum_restore_formula(k: int, nu: object, capacity: Optional[int]) -> Fraction:
    """The owner's analytic expectation: k witnesses quarantined, the others healthy, no new
    failures, quorum 3 of 4: E[T] = sum_{j=2}^{k} 1 / (min(j, c) nu); c = None is parallel."""
    nu = Fraction(nu)  # type: ignore[arg-type]
    total = Fraction(0)
    for j in range(2, k + 1):
        c = j if capacity is None else min(j, capacity)
        total += 1 / (c * nu)
    return total


def _quorum(chain: M.Chain, w: int) -> bool:
    return chain.nh[w] >= M.WITNESS_THRESHOLD


def witness_symmetries(chain: M.Chain) -> List[Tuple[int, ...]]:
    """Permutations of the four witnesses that preserve every witness rate and the events'
    witness parts (the capacity rule depends only on #Q, so it is symmetric)."""
    p = chain.params
    attrs = [(p.lam_f[j], p.mu_f[j], p.kappa[j], p.nu[j], p.kappa_D[j], p.eta[j], p.eta_D[j], p.delta[j])
             for j in range(M.NF)]
    evs = [(frozenset(e.witnesses), (e.rate, e.kind)) for e in p.events if e.rate and e.witnesses]
    return SYM.param_symmetries(attrs, evs)


def quorum_restore_time(chain: M.Chain, start: Sequence[int]) -> Fraction:
    """Exact expected time from witness state `start` until N_H >= 3, on the exact witness
    projection (all the chain's witness rates and events active). When `start` is fixed by the
    witness symmetries, the solve runs on the orbit lumping (strong lumpability checked exactly;
    the target N_H >= 3 is a union of orbits); otherwise on the projection itself."""
    rows = chain.witness_rows(Fraction)
    w0 = chain.witness_encode(start)
    perms = witness_symmetries(chain)
    fixed = all(tuple(start[sig.index(t)] for t in range(M.NF)) == tuple(start) for sig in perms)
    if fixed and len(perms) > 1:
        oid = SYM.orbit_ids(chain.NWS, chain.witness_digits, chain.witness_encode, perms)
        try:
            blocks, lrows = S.lump(rows, lambda w: oid[w])
        except S.NotLumpable:
            blocks = []
        if blocks:
            rep = {oid[w]: w for w in range(chain.NWS)}
            bidx = {b: i for i, b in enumerate(blocks)}
            return S.mean_first_passage(lrows, bidx[oid[w0]],  # type: ignore[return-value]
                                        lambda i: _quorum(chain, rep[blocks[i]]))  # type: ignore[index]
    return S.mean_first_passage(rows, w0, lambda w: _quorum(chain, w))  # type: ignore[return-value]


def quorum_restore_time_full(chain: M.Chain, start: Sequence[int], vmask: int = 0) -> Fraction:
    """The same expectation computed on the FULL generator (from validators `vmask`)."""
    rows = chain.rows(Fraction)
    return S.mean_first_passage(rows, chain.encode(vmask, start),  # type: ignore[return-value]
                                lambda x: _quorum(chain, x // M.NVS))


def quorum_outage_stats(chain: M.Chain, pw: Sequence[Fraction]) -> Dict[str, Fraction]:
    """Stationary witness-quorum outages (N_H < 3), exactly on the witness projection:
    frequency = flux from {N_H < 3} into {N_H >= 3}; mean outage = P(N_H < 3) / frequency (the
    stationary expected time to restore the quorum, averaged over outages)."""
    rows = chain.witness_rows(Fraction)
    out_p = Fraction(0)
    flux = Fraction(0)
    for w in range(chain.NWS):
        if not pw[w] or _quorum(chain, w):
            continue
        out_p += pw[w]
        for t, r in rows[w].items():
            if t != w and _quorum(chain, t):
                flux += pw[w] * r  # type: ignore[operator]
    res: Dict[str, Fraction] = {"P_quorum_lost": out_p, "losses_per_hour": flux}
    res["mean_restore_hours"] = out_p / flux if flux else Fraction(0)
    return res

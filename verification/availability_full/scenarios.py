"""The owner's O13 scenario tables, at illustrative rates (modeled, not measured).

Base rates (per hour), as maths §6.5 and §6.6: validators and witness crashes MTTF 990 h, MTTR
10 h (u = 0.99); an observed storage fault (H -> Q) once per 8,760 h per witness; authorized
recovery 24 h per witness, in parallel unless a capacity c is given; kappa_D = 0. Extended
chain: silent loss (H -> U) once per 87,600 h (10 years) per witness, detection (U -> Q) after
720 h on average. Event rates are per event (per domain), per hour. None of these is measured.

Each scenario is solved by Gauss-Seidel on the full chain (A_system and A_system_apparent), and
every projected quantity is also computed exactly (Fraction) on the witness or validator
projection: A_W, A_E, A_F = A_honest, A_apparent, P(N_U >= 2), the witness-count law and the
quorum restore times. Where every rate and event is symmetric, the joint A_system is also
computed by float GTH on the counts lumping (5 x 5 x 15 or 5 x 5 x 35 blocks).
"""
from __future__ import annotations

import time
from fractions import Fraction
from typing import Callable, Dict, List, Optional, Tuple

from . import LABEL
from . import measures as X
from . import model as M
from . import site_lump as SL
from . import solve as S

F = Fraction
LAM = F(1, 990)
MU = F(1, 10)
KAPPA = F(1, 8760)
NU = F(1, 24)
ETA = F(1, 87600)
DELTA = F(1, 720)

ALL_V = tuple(range(8))
ALL_F = (0, 1, 2, 3)


def base(**kw: object) -> M.Params:
    args: Dict[str, object] = dict(lam_v=LAM, mu_v=MU, lam_f=LAM, mu_f=MU, kappa=KAPPA, nu=NU)
    args.update(kw)
    return M.Params.make(**args)  # type: ignore[arg-type]


def ext(**kw: object) -> M.Params:
    args: Dict[str, object] = dict(extended=True, eta=ETA, delta=DELTA)
    args.update(kw)
    return base(**args)


def storage(rate: object, members: Tuple[int, ...] = ALL_F, name: str = "storage") -> M.Event:
    return M.Event(name, F(rate), witnesses=members, kind="uncertain")  # type: ignore[arg-type]


# (group, id, description, params factory)
SCENARIOS: List[Tuple[str, str, str, Callable[[], M.Params]]] = [
    ("independent", "indep-24h", "independent, recovery 24 h", lambda: base()),
    ("independent", "indep-72h", "independent, recovery 72 h", lambda: base(nu=F(1, 72))),
    ("correlated power", "power-site-1e-4",
     "qualified power outage per site (w_i, e_i, f_i), 1e-4/h per site",
     lambda: base(events=M.site_events("power", F(1, 10000), "outage"))),
    ("correlated power", "power-site-uncertain-1e-4",
     "power with uncertain durability per site (w_i, e_i, f_i), 1e-4/h per site",
     lambda: base(events=M.site_events("power-uncertain", F(1, 10000), "uncertain"))),
    ("correlated power", "power-facility-1e-5",
     "one facility power outage hitting all 12 components, 1e-5/h",
     lambda: base(events=(M.Event("facility", F(1, 100000), ALL_V, ALL_F, "outage"),))),
    ("correlated storage", "storage-shared-1e-5",
     "shared storage uncertainty on all 4 witnesses, 1e-5/h",
     lambda: base(events=(storage(F(1, 100000)),))),
    ("correlated storage", "storage-shared-1e-4",
     "shared storage uncertainty on all 4 witnesses, 1e-4/h",
     lambda: base(events=(storage(F(1, 10000)),))),
    ("correlated storage", "storage-split-1e-4",
     "storage uncertainty in two classes {f1,f2}, {f3,f4}, 1e-4/h per class",
     lambda: base(events=(storage(F(1, 10000), (0, 1), "storage-a"), storage(F(1, 10000), (2, 3), "storage-b")))),
    ("asymmetric axes", "weft-weak",
     "Weft validators MTTF 190 h (u = 0.95), Warp as base",
     lambda: base(lam_v=[LAM] * 4 + [F(1, 190)] * 4)),
    ("asymmetric axes", "weft-partition-1e-4",
     "Weft-axis partition (all 4 Weft down), 1e-4/h",
     lambda: base(events=(M.Event("partition-weft", F(1, 10000), (4, 5, 6, 7), (), "outage"),))),
    ("asymmetric axes", "weft-weak+partition+sites",
     "Weft MTTF 190 h, Weft partition 1e-4/h and site power 1e-4/h per site",
     lambda: base(lam_v=[LAM] * 4 + [F(1, 190)] * 4,
                  events=(M.Event("partition-weft", F(1, 10000), (4, 5, 6, 7), (), "outage"),)
                  + M.site_events("power", F(1, 10000), "outage"))),
    ("silent-loss exposure", "silent-720h", "extended chain: silent loss 1/87,600 h, detection 720 h",
     lambda: ext()),
    ("silent-loss exposure", "silent-168h", "extended chain: silent loss 1/87,600 h, detection 168 h",
     lambda: ext(delta=F(1, 168))),
    ("silent-loss exposure", "silent-720h+storage-1e-4",
     "extended chain, detection 720 h, with shared storage uncertainty 1e-4/h",
     lambda: ext(events=(storage(F(1, 10000)),))),
    ("silent-loss exposure", "silent-shared-domain-1e-5",
     "BEYOND THE RULING'S EVENT TABLE: an unqualified shared power domain that loses acknowledged "
     "state silently on all 4 witnesses (H or D -> U), 1e-5/h; detection 720 h",
     lambda: ext(events=(M.Event("unqualified-power", F(1, 100000), (), ALL_F, "silent"),))),
    ("constrained recovery", "storage-1e-4-parallel",
     "shared storage uncertainty 1e-4/h, recovery 24 h, parallel (c = 4)",
     lambda: base(events=(storage(F(1, 10000)),))),
    ("constrained recovery", "storage-1e-4-c2",
     "shared storage uncertainty 1e-4/h, recovery 24 h, capacity c = 2",
     lambda: base(events=(storage(F(1, 10000)),), capacity=2)),
    ("constrained recovery", "storage-1e-4-serial",
     "shared storage uncertainty 1e-4/h, recovery 24 h, serial (c = 1)",
     lambda: base(events=(storage(F(1, 10000)),), capacity=1)),
    ("constrained recovery", "storage-1e-4-serial-72h",
     "shared storage uncertainty 1e-4/h, recovery 72 h, serial (c = 1)",
     lambda: base(nu=F(1, 72), events=(storage(F(1, 10000)),), capacity=1)),
]

SCENARIO_IDS = tuple(s[1] for s in SCENARIOS)


def counts_key(chain: M.Chain) -> Callable[[int], Tuple[int, ...]]:
    """The counts lumping: (#Warp down, #Weft down, #H, #D, #Q, #U)."""
    def key(x: int) -> Tuple[int, ...]:
        v, w = x % M.NVS, x // M.NVS
        d = chain.wdig[w]
        return (M.POP[v & M.WARP_MASK], M.POP[v & M.WEFT_MASK], d.count(M.H), d.count(M.D), d.count(M.Q), d.count(M.U))
    return key


def lumped_a_system(chain: M.Chain, rows: List[Dict[int, object]]) -> Optional[float]:
    """A_system by float GTH on the counts lumping, or None when the chain is not lumpable."""
    key = counts_key(chain)
    reach = chain.reachable(0, rows)
    member = set(reach)
    sub_key = {x: key(x) for x in reach}
    blocks = sorted(set(sub_key.values()))
    bidx = {b: i for i, b in enumerate(blocks)}
    ref: List[Optional[Dict[int, float]]] = [None] * len(blocks)
    for x in reach:
        b = bidx[sub_key[x]]
        agg: Dict[int, float] = {}
        for y, r in rows[x].items():
            if y == x or y not in member:
                continue
            c = bidx[sub_key[y]]
            if c != b:
                agg[c] = agg.get(c, 0.0) + r  # type: ignore[operator]
        if ref[b] is None:
            ref[b] = agg
        elif set(agg) != set(ref[b]) or any(abs(agg[c] - ref[b][c]) > 1e-12 * ref[b][c] for c in agg):  # type: ignore[index]
            return None
    lrows: List[Dict[int, object]] = []
    for b, agg in enumerate(ref):
        row: Dict[int, object] = dict(agg or {})
        row[b] = -sum(row.values())  # type: ignore[arg-type]
        lrows.append(row)
    pi = S.gth(lrows)
    return float(sum(pi[b] for b, k in enumerate(blocks)  # type: ignore[misc]
                     if 4 - k[0] >= M.QUORUM_W and 4 - k[1] >= M.QUORUM_E and k[2] >= M.WITNESS_THRESHOLD))


# SOR factor for the extended (65,536-state) rows only. Measured (scratch, this package): on the
# extended chain with detection at 720 h, omega = 1.4 needs 110 sweeps against 285; on the
# baseline non-stiff rows it DOUBLES the sweeps (60 against 30), and with a facility-wide event
# (all 12 components) it diverged. So baseline rows use plain Gauss-Seidel, and an extended row
# whose SOR solve fails falls back to plain Gauss-Seidel (recorded as omega_fallback).
OMEGA_EXTENDED = 1.4


def coupled(params: M.Params) -> bool:
    """True when some event touches both validators and witnesses (then the joint law is not the
    product of the two projections)."""
    return any(e.rate and e.validators and e.witnesses for e in params.events)


def run(params: M.Params, start: Optional[List[float]] = None, max_sweeps: int = S.DEFAULT_MAX_SWEEPS,
        lumped_check: bool = True, omega: Optional[float] = None) -> Dict[str, object]:
    """Solve one parameter set and return its measures, exact projections, cross-checks and
    solver diagnostics. Every number is modeled at illustrative rates, not measured.

    Joint cross-check, in order of preference:
      exact      no event couples validators and witnesses: pi = pi_V (x) pi_W from the exact
                 projections, CERTIFIED by the exact residual on the full chain; A_system is then
                 exact (A_validators * A_F);
      lumped     all rates and events symmetric: float GTH on the counts lumping;
      site-lumped  coupled but site-symmetric: float GTH on site_lump's code-independent
                 generator over multisets of site types (1,365 states);
      none       none of these applies: only the residual bound and the exact projections."""
    t0 = time.perf_counter()
    chain = M.Chain(params)
    rows = chain.rows(float)
    problems = M.check_generator(rows)
    if problems:
        raise AssertionError("generator check failed: " + "; ".join(problems[:3]))
    om = omega if omega is not None else (OMEGA_EXTENDED if params.extended else 1.0)
    fallback = False
    try:
        sol = S.gauss_seidel(chain, rows=rows, start=start, max_sweeps=max_sweeps if om == 1.0 else 600, omega=om)
    except S.ResidualError:
        if om == 1.0:
            raise
        fallback = True
        sol = S.gauss_seidel(chain, rows=rows, start=start, max_sweeps=max_sweeps, omega=1.0)
    sol.diagnostics["omega_fallback"] = fallback
    gs = X.measures(chain, sol.pi)
    pw, w_method = X.witness_marginal(chain)
    pv, v_method = X.validator_marginal(chain)
    wm = X.witness_measures(chain, pw)
    vm = X.validator_measures(pv)
    exact: Dict[str, object] = {**vm, **wm}
    keys = ("A_W", "A_E", "A_validators", "A_F", "A_apparent", "P_NU_ge_2")
    dev = {k: abs(float(gs[k]) - float(exact[k])) for k in keys}  # type: ignore[arg-type]
    dev["P_NH"] = max(abs(float(a) - float(b)) for a, b in zip(gs["P_NH"], exact["P_NH"]))  # type: ignore[call-overload]
    joint_exact: Optional[Dict[str, Fraction]] = None
    if not coupled(params) and w_method == "exact" and v_method == "exact":
        pi_ex = [pv[v] * pw[w] for w in range(chain.NWS) for v in range(M.NVS)]  # type: ignore[operator]
        if sum(pi_ex, Fraction(0)) == 1 and S.exact_residual(chain.rows(Fraction), pi_ex) == 0:  # type: ignore[arg-type]
            joint_exact = {"A_system": vm["A_validators"] * wm["A_F"],  # type: ignore[operator]
                           "A_system_apparent": vm["A_validators"] * wm["A_apparent"]}  # type: ignore[operator]
    lumped = lumped_a_system(chain, rows) if lumped_check and joint_exact is None else None
    site_lumped: Optional[float] = None
    if lumped_check and joint_exact is None and lumped is None:
        try:
            spec = SL.SiteSpec.from_params(params)
        except ValueError:
            spec = None
        if spec is not None:
            site_lumped = SL.a_system(spec)
    outage = X.quorum_outage_stats(chain, pw)  # type: ignore[arg-type]
    all_q = (M.Q,) * 4
    t_allq_exact: object = X.quorum_restore_time(chain, all_q)
    t_allq = float(t_allq_exact)  # type: ignore[arg-type]
    nu0 = params.nu[0]
    t_formula = X.quorum_restore_formula(4, nu0, params.capacity)
    exact_out: Dict[str, object] = {k: exact[k] for k in ("A_W", "A_E", "A_validators", "A_F", "A_honest",
                                                           "A_apparent", "P_NU_ge_2", "P_NH")}
    if joint_exact is not None:
        exact_out.update(joint_exact)
    exact_out.update(P_quorum_lost=outage["P_quorum_lost"], losses_per_hour=outage["losses_per_hour"],
                     mean_restore_hours=outage["mean_restore_hours"], restore_from_4Q_hours=t_allq_exact,
                     restore_from_4Q_no_failures_hours=t_formula)
    res: Dict[str, object] = {
        "label": LABEL,
        "chain": "extended (65,536)" if params.extended else "baseline (20,736)",
        "A_system": gs["A_system"],
        "A_system_apparent": gs["A_system_apparent"],
        "A_W": float(exact["A_W"]), "A_E": float(exact["A_E"]),  # type: ignore[arg-type]
        "A_F": float(exact["A_F"]), "A_honest": float(exact["A_honest"]),  # type: ignore[arg-type]
        "A_apparent": float(exact["A_apparent"]), "P_NU_ge_2": float(exact["P_NU_ge_2"]),  # type: ignore[arg-type]
        "P_NH": [float(x) for x in exact["P_NH"]],  # type: ignore[union-attr]
        "down_hours_per_year": gs["down_hours_per_year"],
        "witness_quorum": {
            "P_lost": float(outage["P_quorum_lost"]),
            "losses_per_year": float(outage["losses_per_hour"] * X.HOURS_PER_YEAR),
            "mean_restore_hours": float(outage["mean_restore_hours"]),
            "restore_from_4Q_hours": t_allq,
            "restore_from_4Q_no_failures_hours": float(t_formula),
        },
        "exact": exact_out,
        "projection_methods": {"witness": w_method, "validator": v_method},
        "cross_check": {
            "max_dev_projected_vs_exact": max(dev.values()),
            "deviations": dev,
            "joint_method": "exact" if joint_exact else ("lumped" if lumped is not None else
                                                         ("site-lumped" if site_lumped is not None else "none")),
            "A_system_site_lumped": site_lumped,
            "A_system_dev_site_lumped": None if site_lumped is None else abs(site_lumped - float(gs["A_system"])),  # type: ignore[arg-type]
            "A_system_counts_lumped_gth": lumped,
            "A_system_dev_lumped": None if lumped is None else abs(lumped - float(gs["A_system"])),  # type: ignore[arg-type]
            "A_system_dev_exact": None if joint_exact is None else
            max(abs(float(joint_exact[k]) - float(gs[k])) for k in joint_exact),  # type: ignore[arg-type]
        },
        "diagnostics": sol.diagnostics,
        "seconds": time.perf_counter() - t0,
    }
    if not any(e.rate for e in params.events) and (params.capacity is None or params.capacity >= 4):
        cf = X.closed_form(params)
        res["cross_check"]["A_system_closed_form"] = float(cf["A_system"])  # type: ignore[index, arg-type]
        res["cross_check"]["A_system_dev_closed_form"] = abs(float(cf["A_system"]) - float(gs["A_system"]))  # type: ignore[index, arg-type]
    return res


def run_all(ids: Optional[Tuple[str, ...]] = None, progress: Optional[Callable[[str], None]] = None) -> List[Dict[str, object]]:
    out = []
    for group, sid, desc, factory in SCENARIOS:
        if ids is not None and sid not in ids:
            continue
        r = run(factory())
        r.update(group=group, id=sid, description=desc)
        out.append(r)
        if progress:
            progress(f"{sid}: A_system = {r['A_system']:.12f} ({r['seconds']:.1f} s)")
    return out

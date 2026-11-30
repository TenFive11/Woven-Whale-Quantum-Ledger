"""State space, events and generator of the O13-F availability chain (stdlib only).

State x = v + 256 * w:
  v  bitmask of DOWN validators: bits 0..3 are Warp w1..w4, bits 4..7 are Weft e1..e4;
  w  sum_j s_j * S^j over the four witnesses f1..f4, with s_j in {H=0, D=1, Q=2} (S = 3,
     baseline, 20,736 states) or {H, D, Q, U=3} (S = 4, extended, 65,536 states).

Independent transitions (owner's ruling, item 5), per component:
  validator i   H -> D  lam_v[i]          D -> H  mu_v[i]
  witness j     H -> D  lam_f[j]          D -> H  mu_f[j]       (ordinary outage and restart)
                H -> Q  kappa[j]          D -> Q  kappa_D[j]    (observed storage fault)
                Q -> H  nu[j] * min(k, c) / k                    (authorized recovery; k = #Q,
                                                                  c = recovery capacity;
                                                                  c = None is parallel, c >= 4)
  extended only H -> U  eta[j]            D -> U  eta_D[j]      (silent loss of acknowledged state)
                U -> Q  delta[j]                                 (silent loss detected)
  There is no U -> H and no U -> D: a silently forgetful witness is never repaired directly to H.

Shared failure-domain events (one transition per event, at the event's rate; coinciding targets
add, so overlapping domains add rates; an event may span both axes and the witnesses):
  kind "outage"     partition, host, qualified power: member validators -> D, member witnesses
                    H -> D. An ordinary outage never clears Q (Q stays Q) and leaves U as U.
  kind "uncertain"  power with uncertain durability, shared storage uncertainty: member
                    validators -> D, member witnesses H or D -> Q (Q and U stay).
  kind "silent"     (extended only; beyond the owner's table, used only in the labelled
                    silent-loss exposure rows) an unqualified shared domain that loses
                    acknowledged state silently: member validators -> D, member witnesses
                    H or D -> U.
An event whose effect leaves the state unchanged is a self-loop and contributes nothing.
Custody compromise is not here: it belongs to a separate adversarial model.

Leaving U as U under outage and uncertain events is a modelling choice, not fixed by the ruling.
It raises A_apparent (a U witness never crashes, so it always answers) and keeps more mass in U
(P(N_U >= 2) and the A_honest gap larger). Whether an uncertain-durability event should send U
to Q (it would quarantine every member it touches) is an owner decision.

Planted errors (negative controls only; see MUTANTS): "wrong_rate" (Q -> H at the restart rate
mu_f instead of nu), "drop_shared_term" (coinciding event terms overwrite instead of adding),
"outage_clears_q" (an outage moves Q to D, from where restart returns it to H), "u_to_h"
(U -> H at delta instead of U -> Q), "u_counts_healthy" (a U witness counted in N_H).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
from math import fsum
from typing import Callable, Dict, List, Optional, Sequence, Tuple

H, D, Q, U = 0, 1, 2, 3
STATE_NAMES = ("H", "D", "Q", "U")
NV = 8
NF = 4
NVS = 1 << NV
WARP_MASK = 0x0F
WEFT_MASK = 0xF0
QUORUM_W = 3
QUORUM_E = 3
WITNESS_THRESHOLD = 3
VALIDATORS = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
WITNESSES = ("f1", "f2", "f3", "f4")
KINDS = ("outage", "uncertain", "silent")
MUTANTS = ("wrong_rate", "drop_shared_term", "outage_clears_q", "u_to_h", "u_counts_healthy")
POP = tuple(bin(v).count("1") for v in range(NVS))

Rate = Fraction
Row = Dict[int, object]


def _frac(x: object, what: str) -> Fraction:
    try:
        r = Fraction(x)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{what}: not a rate: {x!r}") from exc
    if r < 0:
        raise ValueError(f"{what}: negative rate {r}")
    return r


@dataclass(frozen=True)
class Event:
    """A shared failure-domain event. validators: indices 0..7 (w1..w4, e1..e4); witnesses:
    indices 0..3 (f1..f4)."""
    name: str
    rate: Fraction
    validators: Tuple[int, ...] = ()
    witnesses: Tuple[int, ...] = ()
    kind: str = "outage"

    def __post_init__(self) -> None:
        object.__setattr__(self, "rate", _frac(self.rate, f"event {self.name}"))
        object.__setattr__(self, "validators", tuple(self.validators))
        object.__setattr__(self, "witnesses", tuple(self.witnesses))
        if self.kind not in KINDS:
            raise ValueError(f"event {self.name}: unknown kind {self.kind!r}; known: {KINDS}")
        if not self.validators and not self.witnesses:
            raise ValueError(f"event {self.name}: no members")
        if len(set(self.validators)) != len(self.validators) or not set(self.validators) <= set(range(NV)):
            raise ValueError(f"event {self.name}: bad validator indices {self.validators}")
        if len(set(self.witnesses)) != len(self.witnesses) or not set(self.witnesses) <= set(range(NF)):
            raise ValueError(f"event {self.name}: bad witness indices {self.witnesses}")

    @property
    def vmask(self) -> int:
        return sum(1 << i for i in self.validators)


def site_events(prefix: str, rate: object, kind: str = "outage") -> Tuple[Event, ...]:
    """One event per site (w_i, e_i, f_i), i = 1..4, each at `rate`."""
    return tuple(Event(f"{prefix}-site{i + 1}", _frac(rate, prefix), (i, 4 + i), (i,), kind) for i in range(4))


def _vec(x: object, n: int, what: str) -> Tuple[Fraction, ...]:
    if isinstance(x, (list, tuple)):
        if len(x) != n:
            raise ValueError(f"{what}: expected {n} rates, got {len(x)}")
        return tuple(_frac(r, what) for r in x)
    return (_frac(x, what),) * n


@dataclass(frozen=True)
class Params:
    lam_v: Tuple[Fraction, ...]
    mu_v: Tuple[Fraction, ...]
    lam_f: Tuple[Fraction, ...]
    mu_f: Tuple[Fraction, ...]
    kappa: Tuple[Fraction, ...]
    nu: Tuple[Fraction, ...]
    kappa_D: Tuple[Fraction, ...]
    eta: Tuple[Fraction, ...]
    eta_D: Tuple[Fraction, ...]
    delta: Tuple[Fraction, ...]
    capacity: Optional[int] = None
    events: Tuple[Event, ...] = field(default_factory=tuple)
    extended: bool = False

    @classmethod
    def make(cls, lam_v: object, mu_v: object, lam_f: object, mu_f: object, kappa: object,
             nu: object, kappa_D: object = 0, eta: object = 0, eta_D: object = 0, delta: object = 0,
             capacity: Optional[int] = None, events: Sequence[Event] = (),
             extended: bool = False) -> "Params":
        """Scalars are broadcast (8 validators, 4 witnesses); every rate becomes a Fraction
        (a float becomes its exact binary value)."""
        return cls(_vec(lam_v, NV, "lam_v"), _vec(mu_v, NV, "mu_v"), _vec(lam_f, NF, "lam_f"),
                   _vec(mu_f, NF, "mu_f"), _vec(kappa, NF, "kappa"), _vec(nu, NF, "nu"),
                   _vec(kappa_D, NF, "kappa_D"), _vec(eta, NF, "eta"), _vec(eta_D, NF, "eta_D"),
                   _vec(delta, NF, "delta"), capacity, tuple(events), bool(extended))

    def __post_init__(self) -> None:
        if self.capacity is not None and (not isinstance(self.capacity, int) or not 1 <= self.capacity):
            raise ValueError(f"capacity must be None (parallel) or an integer >= 1, got {self.capacity!r}")
        silent = any(e.kind == "silent" and e.witnesses for e in self.events)
        uses_u = any(self.eta) or any(self.eta_D) or silent
        if not self.extended:
            if uses_u or any(self.delta):
                raise ValueError("eta, eta_D, delta and silent events need the extended chain (extended=True)")
        elif uses_u and not all(self.delta):
            raise ValueError("U is reachable but some delta is 0: U would be absorbing")

    @property
    def states_per_witness(self) -> int:
        return 4 if self.extended else 3

    def with_(self, **kw: object) -> "Params":
        """A copy with some fields replaced (vector fields broadcast as in make)."""
        args = dict(lam_v=self.lam_v, mu_v=self.mu_v, lam_f=self.lam_f, mu_f=self.mu_f,
                    kappa=self.kappa, nu=self.nu, kappa_D=self.kappa_D, eta=self.eta,
                    eta_D=self.eta_D, delta=self.delta, capacity=self.capacity,
                    events=self.events, extended=self.extended)
        args.update(kw)
        return Params.make(**args)  # type: ignore[arg-type]


class Chain:
    """The generator of one parameter set, as sparse rows. rows(conv) returns, for every state,
    a dict {target: rate} that includes the diagonal entry (minus the exit rate)."""

    def __init__(self, params: Params, mutant: Optional[str] = None) -> None:
        if mutant is not None and mutant not in MUTANTS:
            raise ValueError(f"unknown mutant {mutant!r}; known: {MUTANTS}")
        self.params = params
        self.mutant = mutant
        self.S = params.states_per_witness
        self.NWS = self.S ** NF
        self.n = NVS * self.NWS
        self.pow = tuple(self.S ** j for j in range(NF))
        self.wdig: Tuple[Tuple[int, ...], ...] = tuple(
            tuple((w // self.pow[j]) % self.S for j in range(NF)) for w in range(self.NWS))
        if mutant == "u_counts_healthy":
            self.nh = tuple(d.count(H) + d.count(U) for d in self.wdig)
        else:
            self.nh = tuple(d.count(H) for d in self.wdig)
        self.nu_count = tuple(d.count(U) for d in self.wdig)
        self.warp_up = tuple(4 - POP[v & WARP_MASK] for v in range(NVS))
        self.weft_up = tuple(4 - POP[v & WEFT_MASK] for v in range(NVS))

    # -- encoding ---------------------------------------------------------------------------
    def witness_encode(self, digits: Sequence[int]) -> int:
        if len(digits) != NF or any(not 0 <= s < self.S for s in digits):
            raise ValueError(f"bad witness digits {digits!r} for S = {self.S}")
        return sum(s * self.pow[j] for j, s in enumerate(digits))

    def witness_digits(self, w: int) -> Tuple[int, ...]:
        return self.wdig[w]

    def encode(self, vmask: int, digits: Sequence[int]) -> int:
        if not 0 <= vmask < NVS:
            raise ValueError(f"bad validator mask {vmask}")
        return vmask + NVS * self.witness_encode(digits)

    def decode(self, x: int) -> Tuple[int, Tuple[int, ...]]:
        return x % NVS, self.wdig[x // NVS]

    @staticmethod
    def witness_of(x: int) -> int:
        return x // NVS

    @staticmethod
    def validator_of(x: int) -> int:
        return x % NVS

    def live(self, x: int) -> bool:
        v, w = x % NVS, x // NVS
        return self.warp_up[v] >= QUORUM_W and self.weft_up[v] >= QUORUM_E and self.nh[w] >= WITNESS_THRESHOLD

    # -- transition tables -----------------------------------------------------------------
    def _vmoves(self) -> List[List[Tuple[int, Fraction]]]:
        p = self.params
        out = []
        for v in range(NVS):
            mv = []
            for i in range(NV):
                r = p.mu_v[i] if v >> i & 1 else p.lam_v[i]
                if r:
                    mv.append((v ^ (1 << i), r))
            out.append(mv)
        return out

    def _wmoves(self) -> List[List[Tuple[int, Fraction]]]:
        p, pw = self.params, self.pow
        cap = NF if p.capacity is None else p.capacity
        out = []
        for w in range(self.NWS):
            dig = self.wdig[w]
            k = dig.count(Q)
            mw: List[Tuple[int, Fraction]] = []

            def add(j: int, s: int, t: int, r: Fraction) -> None:
                if r:
                    mw.append((w + (t - s) * pw[j], r))
            for j, s in enumerate(dig):
                if s == H:
                    add(j, H, D, p.lam_f[j])
                    add(j, H, Q, p.kappa[j])
                    if self.S == 4:
                        add(j, H, U, p.eta[j])
                elif s == D:
                    add(j, D, H, p.mu_f[j])
                    add(j, D, Q, p.kappa_D[j])
                    if self.S == 4:
                        add(j, D, U, p.eta_D[j])
                elif s == Q:
                    base = p.mu_f[j] if self.mutant == "wrong_rate" else p.nu[j]
                    add(j, Q, H, base * min(k, cap) / k)
                else:
                    add(j, U, H if self.mutant == "u_to_h" else Q, p.delta[j])
            out.append(mw)
        return out

    def _event_witness_map(self, e: Event) -> Tuple[int, ...]:
        """For every witness state w, the witness state after event e."""
        table = []
        for w in range(self.NWS):
            d2 = list(self.wdig[w])
            for j in e.witnesses:
                s = d2[j]
                if e.kind == "outage":
                    if s == H or (s == Q and self.mutant == "outage_clears_q"):
                        d2[j] = D
                elif e.kind == "uncertain":
                    if s in (H, D):
                        d2[j] = Q
                elif s in (H, D):
                    d2[j] = U
            table.append(sum(s * self.pow[j] for j, s in enumerate(d2)))
        return tuple(table)

    def _events(self) -> List[Tuple[int, Tuple[int, ...], Fraction]]:
        return [(e.vmask, self._event_witness_map(e), e.rate) for e in self.params.events if e.rate]

    # -- generators --------------------------------------------------------------------------
    def rows(self, conv: Callable[[Fraction], object] = Fraction) -> List[Row]:
        """The full generator: one dict per state, diagonal included. Every entry is summed
        exactly in Fraction and then converted, so float rows hold correctly rounded rates."""
        exact = self._rows_exact()
        if conv is Fraction:
            return exact
        return [{y: conv(r) for y, r in row.items()} for row in exact]  # type: ignore[arg-type]

    def _rows_exact(self) -> List[Row]:
        conv: Callable[[Fraction], object] = Fraction
        vm = [[(v2, conv(r)) for v2, r in mv] for mv in self._vmoves()]
        wm = [[(w2, conv(r)) for w2, r in mw] for mw in self._wmoves()]
        ev = [(vmask, wt, conv(r)) for vmask, wt, r in self._events()]
        drop = self.mutant == "drop_shared_term"
        rows: List[Row] = []
        for w in range(self.NWS):
            base = NVS * w
            wmw = wm[w]
            for v in range(NVS):
                x = base + v
                row: Dict[int, object] = {}
                for v2, r in vm[v]:
                    row[base + v2] = r
                for w2, r in wmw:
                    row[NVS * w2 + v] = r
                for vmask, wt, r in ev:
                    t = NVS * wt[w] + (v | vmask)
                    if t != x:
                        row[t] = r if drop or t not in row else row[t] + r  # type: ignore[operator]
                row[x] = -sum(row.values(), Fraction(0))  # type: ignore[arg-type, operator]
                rows.append(row)
        return rows

    def witness_rows(self, conv: Callable[[Fraction], object] = Fraction) -> List[Row]:
        """The witness projection (S^4 states), built directly. Witness transitions never depend
        on the validators, so this is a strong lumping of the full chain (checked exactly in the
        tests with solve.lump)."""
        wm = self._wmoves()
        ev = self._events()
        rows: List[Row] = []
        for w in range(self.NWS):
            row: Dict[int, object] = {}
            for w2, r in wm[w]:
                row[w2] = r
            for _, wt, r in ev:
                t = wt[w]
                if t != w:
                    row[t] = r if t not in row else row[t] + r  # type: ignore[operator]
            row[w] = -sum(row.values(), Fraction(0))  # type: ignore[arg-type, operator]
            rows.append(row)
        if conv is Fraction:
            return rows
        return [{y: conv(r) for y, r in row.items()} for row in rows]  # type: ignore[arg-type]

    def validator_rows(self, conv: Callable[[Fraction], object] = Fraction) -> List[Row]:
        """The validator projection (256 states), built directly (a strong lumping, as above)."""
        vm = self._vmoves()
        ev = self._events()
        rows: List[Row] = []
        for v in range(NVS):
            row: Dict[int, object] = {}
            for v2, r in vm[v]:
                row[v2] = r
            for vmask, _, r in ev:
                t = v | vmask
                if t != v:
                    row[t] = r if t not in row else row[t] + r  # type: ignore[operator]
            row[v] = -sum(row.values(), Fraction(0))  # type: ignore[arg-type, operator]
            rows.append(row)
        if conv is Fraction:
            return rows
        return [{y: conv(r) for y, r in row.items()} for row in rows]  # type: ignore[arg-type]

    def reachable(self, start: int = 0, rows: Optional[Sequence[Row]] = None) -> List[int]:
        """States reachable from `start` (default: everything healthy), sorted."""
        if rows is None:
            vm = self._vmoves()
            wm = self._wmoves()
            ev = self._events()

            def succ(x: int) -> List[int]:
                v, w = x % NVS, x // NVS
                out = [NVS * w + v2 for v2, _ in vm[v]] + [NVS * w2 + v for w2, _ in wm[w]]
                out += [NVS * wt[w] + (v | vmask) for vmask, wt, _ in ev]
                return out
        else:
            def succ(x: int) -> List[int]:
                return [y for y, r in rows[x].items() if y != x and r]
        seen = {start}
        todo = [start]
        while todo:
            x = todo.pop()
            for y in succ(x):
                if y not in seen:
                    seen.add(y)
                    todo.append(y)
        return sorted(seen)


# ---------------------------------------------------------------------------------------------
# Acceptance checks on a generator (they return a list of problems; empty means accepted)

def check_generator(rows: Sequence[Row], float_tol: float = 1e-15) -> List[str]:
    """Q_ij >= 0 off the diagonal and every row sums to 0 (exactly for Fraction rows; within
    float_tol * exit rate for float rows)."""
    bad: List[str] = []
    for x, row in enumerate(rows):
        if x not in row:
            bad.append(f"state {x}: no diagonal entry")
            continue
        for y, r in row.items():
            if y != x and r < 0:  # type: ignore[operator]
                bad.append(f"Q[{x},{y}] = {r} < 0")
        if isinstance(row[x], Fraction):
            if sum(row.values(), Fraction(0)) != 0:  # type: ignore[arg-type]
                bad.append(f"row {x} does not sum to 0")
        elif abs(fsum(row.values())) > float_tol * abs(row[x]):  # type: ignore[arg-type]
            bad.append(f"row {x} does not sum to 0 within tolerance")
        if len(bad) > 20:
            break
    return bad


def check_rules(chain: Chain, rows: Sequence[Row]) -> List[str]:
    """The ruling's structural rules, transition by transition:
      - a repair (validator D -> H, witness D -> H or Q -> H) changes exactly one component;
      - a Q witness leaves Q only to H (authorized recovery), never by an outage or other event;
      - a U witness leaves U only to Q, alone (no U -> H, no U -> D);
      - the baseline chain has no U digit;
      - only the listed per-witness moves occur (H->D, H->Q, H->U, D->H, D->Q, D->U, Q->H, U->Q).
    """
    allowed = {(H, D), (H, Q), (H, U), (D, H), (D, Q), (D, U), (Q, H), (U, Q)}
    bad: List[str] = []
    for x, row in enumerate(rows):
        v, dx = chain.decode(x)
        if chain.S == 3 and U in dx:
            bad.append(f"baseline state {x} has a U digit")
        for y, r in row.items():
            if y == x or not r:
                continue
            v2, dy = chain.decode(y)
            vchg = [(v >> i & 1, v2 >> i & 1) for i in range(NV) if (v ^ v2) >> i & 1]
            wchg = [(a, b) for a, b in zip(dx, dy) if a != b]
            n_changed = len(vchg) + len(wchg)
            for a, b in wchg:
                if (a, b) not in allowed:
                    bad.append(f"{x}->{y}: witness {STATE_NAMES[a]} -> {STATE_NAMES[b]} not allowed")
                if a in (Q, U) and n_changed != 1:
                    bad.append(f"{x}->{y}: {STATE_NAMES[a]} -> {STATE_NAMES[b]} inside a multi-component event")
                if b == H and n_changed != 1:
                    bad.append(f"{x}->{y}: a witness repaired inside a multi-component event")
            for a, b in vchg:
                if a == 1 and b == 0 and n_changed != 1:
                    bad.append(f"{x}->{y}: a validator repaired inside a multi-component event")
            if len(bad) > 20:
                return bad
    return bad

"""Exhaustive explorer: several handles (processes) share one simulated anchor cell.

Specification: docs/research/anchoring/advance-anchor-interface.md, section 5 (crash-cut model) and
section 9 (simulator). Every reachable state of a configuration is visited once (depth-first, with a
visited set); every transition out of it is checked against S1 to S5. A transition that violates a
property is recorded with a trace and not expanded. Results are "Model-checked within bounds
(simulator, exhaustive over the stated schedules)". Stdlib only. Never run with -O.

The world:
- the cell: its durable current anchor, the history of every anchor it ever held durably, the
  transitions it applied (A_expected, A_next, acknowledged as Committed), and requests in flight
  (sent and not yet processed: they may be applied later, or dropped);
- per handle, one process at a time: status (ready, acked, crashed, quarantined), its view (the
  A_expected of its next call, or None when it must read the anchor first), the next attempt, the
  restart count (the incarnation), whether this process saw Uncertain, and the anchor acknowledged
  and not yet signed.

Every handle opens at the genesis anchor (two handles on one anchor, as in the pinned reference).
Each attempt is one AdvanceAnchor call. The fault budget bounds every injected fault together
(crashes, lost acknowledgements, timeouts, EIO, Unavailable on advance or read); rollback attempts
and restarts have bounds of their own; delivering or dropping an in-flight request is free.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

from .anchor import (COMMITTED, REJECTED, UNAVAILABLE, UNCERTAIN, Anchor, DEVICE_KINDS, device_step,
                     genesis, successor)

PROPERTIES = ("S1", "S2", "S3", "S4", "S5")
FAULTS = ("crash_before_write", "crash_after_write", "crash_after_ack", "lost_ack", "timeout", "eio",
          "unavailable", "rollback_attempt")
CRASH_CUTS = ("crash_before_write", "crash_after_write", "crash_after_ack")
CLIENTS = ("correct", "uncertain_as_success", "sign_before_ack", "retry_uncertain")
SCHEDULES = ((2, 2), (2, 3), (3, 2), (3, 3))   # (handles, attempts per handle)

CONTROLS = {
    "a": ("device without compare (the pinned reference's two handles both reach counter 1)",
          {"device": "no_compare"}, "S1"),
    "b": ("client that treats Uncertain as success", {"client": "uncertain_as_success"}, "S2"),
    "c": ("client that signs before the acknowledgement", {"client": "sign_before_ack"}, "S2"),
    "d": ("device that accepts rollback to an older A", {"device": "accepts_rollback"}, "S4"),
    "e": ("client that retries Uncertain under a fresh expectation without reconciliation",
          {"client": "retry_uncertain"}, "S3"),
    "f": ("device that applies a write and then reports Unavailable (added control)",
          {"device": "unavailable_after_apply"}, "S5"),
}


@dataclass(frozen=True)
class Config:
    handles: int = 2
    attempts: int = 2
    device: str = "cas"
    client: str = "correct"
    max_faults: int = 2
    max_restarts: int = 1
    rollback_attempts: int = 1
    witness: str = "wit1"
    generation: int = 1

    def __post_init__(self) -> None:
        if self.device not in DEVICE_KINDS:
            raise ValueError(f"unknown device {self.device!r}")
        if self.client not in CLIENTS:
            raise ValueError(f"unknown client {self.client!r}")
        if self.handles < 1 or self.attempts < 0:
            raise ValueError("bounds")


def describe(cfg: Config) -> str:
    return (f"handles={cfg.handles} attempts={cfg.attempts} device={cfg.device} client={cfg.client} "
            f"faults<={cfg.max_faults} restarts<={cfg.max_restarts} rollbacks<={cfg.rollback_attempts}")


NONE = -1   # "no anchor" in a Proc's view or ack


class Proc(NamedTuple):
    status: str                 # "ready", "acked", "crashed", "quarantined"
    view: int                   # anchor id of the next call's A_expected; NONE: read the anchor first
    attempt: int
    restarts: int               # the incarnation: a restart is a new process
    uncertain: bool             # this process has seen Uncertain
    ack: int                    # anchor id acknowledged Committed and not yet signed, or NONE


class State(NamedTuple):
    """Anchors are interned as small integers (ids into _World.anchors) so that states hash fast."""
    cur: int
    hist: Tuple[int, ...]                       # every anchor the cell held durably, in order
    applied: Tuple[Tuple[int, int, bool], ...]  # (A_expected, A_next, acknowledged Committed), sorted
    pending: Tuple[Tuple[int, int, int], ...]   # requests in flight: (A_expected, A_next, handle), sorted
    procs: Tuple[Proc, ...]
    faults: int
    rollbacks: int


class Info:
    """What one transition did, for the monitor and the tallies."""
    __slots__ = ("outcome", "fault", "signs", "viol", "applies", "s5", "crash", "restart", "delivery", "fork")

    def __init__(self, fault: Optional[str] = None, outcome: Optional[str] = None) -> None:
        self.outcome, self.fault = outcome, fault
        self.signs = self.applies = self.s5 = 0
        self.viol: Optional[List[str]] = None
        self.crash: Optional[Tuple[str, Tuple[bool, bool, bool]]] = None
        self.restart = self.delivery = self.fork = False

    def violate(self, prop: str) -> None:
        if self.viol is None:
            self.viol = []
        self.viol.append(prop)


@dataclass
class Result:
    config: Config
    states: int = 0
    transitions: int = 0
    terminals: int = 0
    max_signatures: int = 0
    signatures: int = 0
    restarts: int = 0
    deliveries: int = 0
    forks_committed_at_one: int = 0
    violations: Dict[str, int] = field(default_factory=dict)
    examples: Dict[str, List[str]] = field(default_factory=dict)
    outcomes: Dict[str, int] = field(default_factory=dict)
    faults: Dict[str, int] = field(default_factory=dict)
    checks: Dict[str, int] = field(default_factory=dict)
    crashes: Dict[str, Set[Tuple[bool, bool, bool]]] = field(default_factory=dict)


class _World:
    """Builds the successors of one state. Every helper returns a new State; labels are tuples,
    rendered only for counterexample traces."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.anchors: List[Anchor] = []
        self.ids: Dict[Anchor, int] = {}
        self._succ: Dict[Tuple[int, str], int] = {}
        self._step: Dict[Tuple[int, int, int], int] = {}

    def intern(self, a: Anchor) -> int:
        i = self.ids.get(a)
        if i is None:
            i = self.ids[a] = len(self.anchors)
            self.anchors.append(a)
        return i

    def successor(self, exp: int, change: str) -> int:
        key = (exp, change)
        r = self._succ.get(key)
        if r is None:
            r = self._succ[key] = self.intern(successor(self.anchors[exp], self.cfg.witness, change))
        return r

    def device(self, cur: int, exp: int, nxt: int) -> int:
        """device_step on ids: the new durable anchor id, or NONE."""
        key = (cur, exp, nxt)
        r = self._step.get(key)
        if r is None:
            new = device_step(self.cfg.device, self.anchors[cur], self.anchors[exp], self.anchors[nxt])
            r = self._step[key] = NONE if new is None else self.intern(new)
        return r

    def render(self, label: tuple) -> str:
        def sh(i: int) -> str:
            if i == NONE:
                return "-"
            a = self.anchors[i]
            return f"(g{a.g},c{a.c},{a.R[:6]})"
        kind = label[0]
        if kind == "sign":
            return f"h{label[1]} sign {sh(label[2])}"
        if kind == "crash_after_ack":
            return f"h{label[1]} crash after ack {sh(label[2])}"
        if kind == "restart":
            return f"h{label[1]} restart ({label[2]}) as a new process"
        if kind == "read":
            return f"h{label[1]} ReadAnchor -> {sh(label[2]) if label[2] != NONE else 'Unavailable'}"
        if kind == "deliver":
            return f"deliver late request of h{label[1]} {sh(label[2])}->{sh(label[3])} applied={label[4]}"
        if kind == "drop":
            return f"drop late request of h{label[1]}"
        if kind == "rollback":
            return f"rogue AdvanceAnchor({sh(label[1])}, {sh(label[2])}) applied={label[3]}"
        _, i, exp, nxt, fault, mode, outcome = label
        return (f"h{i} AdvanceAnchor({sh(exp)}, {sh(nxt)}) fault={fault}" + (f"/{mode}" if mode else "")
                + (f" -> {outcome}" if outcome else " -> process dies"))

    # --- the cell ---------------------------------------------------------------------------------
    def apply(self, s: State, exp: int, nxt: int, acked: bool, info: Info) -> Tuple[State, bool]:
        new = self.device(s.cur, exp, nxt)
        if new == NONE:
            return s, False
        info.applies += 1
        for e, n, ack in s.applied:
            if e == exp and n != nxt:
                info.violate("S1")
                if ack and acked and self.anchors[n].c == 1 and self.anchors[nxt].c == 1:
                    info.fork = True
        a_new, a_cur = self.anchors[new], self.anchors[s.cur]
        if not (a_new.g == a_cur.g and a_new.c > a_cur.c):
            info.violate("S4")
        applied = tuple(sorted(s.applied + ((exp, nxt, acked),)))
        return s._replace(cur=new, hist=s.hist + (new,), applied=applied), True

    @staticmethod
    def sign(s: State, p: Proc, a: int, info: Info) -> None:
        info.signs += 1
        if a not in s.hist:
            info.violate("S2")
        if p.uncertain:
            info.violate("S3")

    @staticmethod
    def check_s5(before: State, after: State, response_signs: int, info: Info) -> None:
        info.s5 += 1
        if (before.cur, before.hist, before.applied) != (after.cur, after.hist, after.applied) or response_signs:
            info.violate("S5")

    @staticmethod
    def put(s: State, i: int, p: Proc) -> State:
        procs = list(s.procs)
        procs[i] = p
        return s._replace(procs=tuple(procs))

    # --- the client's obligations ---------------------------------------------------------------
    def react(self, s: State, p: Proc, nxt: int, outcome: str, info: Info) -> Proc:
        """The caller's obligation for each outcome (specification section 4)."""
        client, nxt_attempt = self.cfg.client, p.attempt + 1
        info.outcome = outcome
        if outcome == COMMITTED:
            if client == "sign_before_ack":
                return p._replace(view=nxt, attempt=nxt_attempt)      # it signed already
            return p._replace(status="acked", view=nxt, attempt=nxt_attempt, ack=nxt)
        if outcome in (REJECTED, UNAVAILABLE):
            return p._replace(view=NONE, attempt=nxt_attempt)         # no signature; re-read first
        assert outcome == UNCERTAIN, outcome
        if client == "uncertain_as_success":                          # control (b)
            p = p._replace(view=nxt, attempt=nxt_attempt, uncertain=True)
            self.sign(s, p, nxt, info)
            return p
        if client == "retry_uncertain":                               # control (e)
            return p._replace(view=nxt, attempt=nxt_attempt, uncertain=True)
        return p._replace(status="quarantined", view=NONE, attempt=nxt_attempt, uncertain=True)

    # --- successors -------------------------------------------------------------------------------
    def steps(self, s: State) -> List[Tuple[tuple, State, Info]]:
        cfg, out = self.cfg, []
        budget = s.faults < cfg.max_faults
        for i, p in enumerate(s.procs):
            if p.status == "acked":
                info = Info()
                self.sign(s, p, p.ack, info)
                out.append((("sign", i, p.ack), self.put(s, i, p._replace(status="ready", ack=NONE)), info))
                if budget:
                    info = Info(fault="crash_after_ack")
                    info.crash = ("crash_after_ack", (p.ack in s.hist, False, False))
                    t = self.put(s, i, p._replace(status="crashed", view=NONE, ack=NONE))
                    out.append((("crash_after_ack", i, p.ack), t._replace(faults=s.faults + 1), info))
                continue
            if p.status in ("crashed", "quarantined"):
                if p.restarts < cfg.max_restarts and p.attempt < cfg.attempts:
                    info = Info()
                    info.restart = True
                    q = Proc("ready", NONE, p.attempt, p.restarts + 1, False, NONE)
                    out.append((("restart", i, p.status), self.put(s, i, q), info))
                continue
            if p.attempt >= cfg.attempts:
                continue
            if p.view == NONE:
                out.append((("read", i, s.cur), self.put(s, i, p._replace(view=s.cur)), Info()))
                if budget:
                    info = Info(fault="unavailable", outcome=UNAVAILABLE)
                    t = s._replace(faults=s.faults + 1)
                    self.check_s5(s, t, 0, info)
                    out.append((("read", i, NONE), t, info))
                continue
            out.extend(self.advance(s, i, p, budget))
        for j, (exp, nxt, h) in enumerate(s.pending):
            rest = s.pending[:j] + s.pending[j + 1:]
            info = Info()
            info.delivery = True
            t, applied = self.apply(s._replace(pending=rest), exp, nxt, False, info)
            out.append((("deliver", h, exp, nxt, applied), t, info))
            out.append((("drop", h), s._replace(pending=rest), Info()))
        if s.rollbacks < cfg.rollback_attempts:
            cur = self.anchors[s.cur]
            older = sorted({a for a in s.hist if self.anchors[a].g == cur.g and self.anchors[a].c < cur.c})
            for o in older:
                info = Info(fault="rollback_attempt")
                t0 = s._replace(rollbacks=s.rollbacks + 1)
                t, applied = self.apply(t0, s.cur, o, False, info)
                if not applied:
                    self.check_s5(t0, t, 0, info)
                out.append((("rollback", s.cur, o, applied), t, info))
        return out

    def advance(self, s: State, i: int, p: Proc, budget: bool) -> List[Tuple[tuple, State, Info]]:
        cfg = self.cfg
        exp = p.view
        nxt = self.successor(exp, f"h{i}a{p.attempt}")
        variants = [("none", None)]
        if budget:
            variants += [("crash_before_write", "in_flight"), ("crash_before_write", "dropped"),
                         ("crash_after_write", None), ("lost_ack", None), ("timeout", "applied"),
                         ("timeout", "in_flight"), ("eio", "applied"), ("eio", "in_flight"), ("unavailable", None)]
        out = []
        for fault, mode in variants:
            info = Info(fault=None if fault == "none" else fault)
            s0 = s if fault == "none" else s._replace(faults=s.faults + 1)
            pre_signed = False
            if cfg.client == "sign_before_ack":                         # control (c): sign at send
                self.sign(s0, p, nxt, info)
                pre_signed = True
            if fault == "none":
                t, applied = self.apply(s0, exp, nxt, True, info)
                outcome = COMMITTED if applied else REJECTED
                q = self.react(t, p, nxt, outcome, info)
                if outcome == REJECTED:
                    self.check_s5(s0, t, info.signs - pre_signed, info)
            elif fault in ("crash_before_write", "crash_after_write"):
                t, in_flight = s0, False
                if fault == "crash_after_write":
                    t, _ = self.apply(s0, exp, nxt, False, info)
                elif mode == "in_flight":
                    t, in_flight = s0._replace(pending=tuple(sorted(s0.pending + ((exp, nxt, i),)))), True
                info.crash = (fault, (nxt in t.hist, in_flight, pre_signed))
                q = p._replace(status="crashed", view=NONE, attempt=p.attempt + 1, ack=NONE)
                outcome = None
            elif fault == "unavailable":
                t = s0
                if cfg.device == "unavailable_after_apply":              # control (f)
                    t, _ = self.apply(s0, exp, nxt, False, info)
                signs_before = info.signs
                q = self.react(t, p, nxt, UNAVAILABLE, info)
                self.check_s5(s0, t, info.signs - signs_before, info)
                outcome = UNAVAILABLE
            else:                                                       # lost_ack, timeout, eio
                if fault == "lost_ack" or mode == "applied":
                    t, _ = self.apply(s0, exp, nxt, False, info)
                else:
                    t = s0._replace(pending=tuple(sorted(s0.pending + ((exp, nxt, i),))))
                q = self.react(t, p, nxt, UNCERTAIN, info)
                outcome = UNCERTAIN
            out.append((("advance", i, exp, nxt, fault, mode, outcome), self.put(t, i, q), info))
        return out


class _Frame:
    __slots__ = ("state", "succ", "idx", "best", "inc", "path")

    def __init__(self, state: State, succ, inc: int, path) -> None:
        self.state, self.succ, self.idx, self.best, self.inc, self.path = state, succ, 0, 0, inc, path


def _trace(world: _World, path) -> List[str]:
    out = []
    while path is not None:
        label, path = path
        out.append(world.render(label))
    return out[::-1]


def initial_state(cfg: Config, world: Optional[_World] = None) -> State:
    world = world or _World(cfg)
    a0 = world.intern(genesis(cfg.witness, cfg.generation))
    procs = tuple(Proc("ready", a0, 0, 0, False, NONE) for _ in range(cfg.handles))
    return State(a0, (a0,), (), (), procs, 0, 0)


def explore(cfg: Config) -> Result:
    """Visit every reachable state of `cfg` once; check S1 to S5 on every transition."""
    world, res = _World(cfg), Result(cfg)
    outcomes, faults, violations = Counter(), Counter(), Counter()
    applies = s5 = 0
    crashes: Dict[str, Set[Tuple[bool, bool, bool]]] = {k: set() for k in CRASH_CUTS}
    init = initial_state(cfg, world)
    best: Dict[State, Optional[int]] = {init: None}
    stack = [_Frame(init, world.steps(init), 0, None)]
    while stack:
        f = stack[-1]
        if f.idx < len(f.succ):
            label, s2, info = f.succ[f.idx]
            f.idx += 1
            res.transitions += 1
            res.signatures += info.signs
            applies += info.applies
            s5 += info.s5
            if info.restart:
                res.restarts += 1
            if info.delivery:
                res.deliveries += 1
            if info.fork:
                res.forks_committed_at_one += 1
            if info.outcome:
                outcomes[info.outcome] += 1
            if info.fault:
                faults[info.fault] += 1
            if info.crash:
                crashes[info.crash[0]].add(info.crash[1])
            if info.viol:
                for prop in sorted(set(info.viol)):
                    violations[prop] += 1
                    if prop not in res.examples:
                        res.examples[prop] = _trace(world, f.path) + [world.render(label)]
                continue
            v = best.get(s2, 0)
            if s2 in best:
                if v is None:
                    raise RuntimeError("cycle in the state graph: " + " / ".join(_trace(world, f.path)))
                if info.signs + v > f.best:
                    f.best = info.signs + v
            else:
                best[s2] = None
                stack.append(_Frame(s2, world.steps(s2), info.signs, (label, f.path)))
        else:
            stack.pop()
            if not f.succ:
                res.terminals += 1
            best[f.state] = f.best
            if stack and f.inc + f.best > stack[-1].best:
                stack[-1].best = f.inc + f.best
    res.states = len(best)
    res.max_signatures = best[init] or 0
    res.violations, res.outcomes, res.faults = dict(violations), dict(outcomes), dict(faults)
    # S1 and S4 are checked at every durable change, S2 and S3 at every signature, S5 at every
    # Rejected or Unavailable answer (and every refused rollback attempt).
    res.checks = {"S1": applies, "S2": res.signatures, "S3": res.signatures, "S4": applies, "S5": s5}
    res.crashes = crashes
    return res

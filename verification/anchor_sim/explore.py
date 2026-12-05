"""Exhaustive explorer: several handles (processes) share one simulated anchor cell.

Specification: docs/research/anchoring/advance-anchor-interface.md, section 6 (crash-cut model), section 8
(the caller) and section 9 (simulator). Every reachable state of a configuration is visited once
(depth-first, with a visited set); every transition out of it is checked against S1 to S7 (with S2').
A transition that violates a property is recorded with a trace and not expanded. Results are
"Model-checked within bounds (simulator, exhaustive over the stated schedules)". Stdlib only.
Never run with -O.

The world:
- the cell: its durable current anchor, the history of every anchor it ever held durably, the
  transitions it applied (A_expected, A_next, acknowledged as Committed), and requests in flight
  (sent and not yet processed, or a retransmitted copy: they may be delivered later, or dropped);
- per handle, durable: the caller's journal (A_expected, A_next) written before every call and
  cleared once the outcome is known, and the quarantine marker (as the M2.1 witness's
  `<db_path>.quarantined`), set when the process quarantines and cleared only by an
  operator-authorized restart;
- per handle, one process at a time: status (ready, acked, crashed, quarantined, stopped, lost), its
  view (the A_expected of its next call, or none when it must read and reconcile first), the next
  attempt, the restart count, whether this process saw Uncertain, the anchor acknowledged and not
  yet signed, the S2' grant (a ghost: the one anchor this process may sign, set by Committed or by a
  committed-by-reconciliation decision and consumed by the signature). A restart is a new process
  whose first step is ReadAnchor and the reconciliation decision; the two are one transition, which
  loses no behaviour because a restart is invisible to every other handle.

Every handle opens at the genesis anchor (two handles on one anchor, as in the pinned reference).
Each attempt is one AdvanceAnchor call. The fault budget bounds every injected fault together
(crashes, lost acknowledgements with or without an adapter retry, timeouts, EIO, Unavailable on an
advance or a read, duplicates); rogue attempts (rollback, same counter, jump, generation) and
restarts have bounds of their own; delivering or dropping a request in flight is free.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

from .anchor import (APPLIED, COMMITTED, IDEMPOTENT, MISMATCH, NOT_SUCCESSOR, REJECTED, UNAVAILABLE, UNCERTAIN,
                     Anchor, DEVICE_KINDS, decide, genesis, root, successor)

PROPERTIES = ("S1", "S2", "S3", "S4", "S5")
ALL_PROPERTIES = ("S1", "S2", "S2'", "S3", "S4", "S5", "S6", "S7")
FAULTS = ("crash_before_write", "crash_after_write", "crash_after_ack", "lost_ack", "lost_ack_retry", "timeout",
          "eio", "unavailable", "duplicate", "rollback_attempt", "rogue_same_counter", "rogue_jump",
          "rogue_generation")
CRASH_CUTS = ("crash_before_write", "crash_after_write", "crash_after_ack")
CLIENTS = ("correct", "uncertain_as_success", "sign_before_ack", "retry_uncertain", "sign_after_write",
           "auto_restart_quarantined", "no_journal", "reconcile_external_signs", "reconcile_not_landed_signs",
           "reconcile_every_read_signs", "uncertain_writes_grant", "uncertain_ignored")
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
MORE_CONTROLS = {
    "c'": ("client that signs after the write, before the acknowledgement", {"client": "sign_after_write"}, "S2'"),
    "g": ("supervisor that restarts a quarantined process without operator authorization",
          {"client": "auto_restart_quarantined"}, "S7"),
    "h": ("device that accepts a same-counter rewrite", {"device": "accepts_same_counter"}, "S4"),
    "i": ("device that accepts a counter jump", {"device": "accepts_jump"}, "S6"),
    "j": ("device that accepts a generation change through AdvanceAnchor", {"device": "accepts_generation_change"},
          "S4"),
}
ALL_CONTROLS = {**CONTROLS, **MORE_CONTROLS}
# Fix round 2 (re-review N1, N2). Kept apart so that ALL_CONTROLS keeps the meaning the earlier suites test.
ROUND2_CONTROLS = {
    "k1": ("reconciler that signs over an external advance", {"client": "reconcile_external_signs"}, "S2'"),
    "k2": ("reconciler that treats 'not landed' as landed", {"client": "reconcile_not_landed_signs"}, "S2'"),
    "k3": ("reconciler in which every read grants", {"client": "reconcile_every_read_signs"}, "S2'"),
    "k4": ("client that writes the S2' grant itself on Uncertain and signs later",
           {"client": "uncertain_writes_grant"}, "S2'"),
    "k5": ("client that receives Uncertain, sets neither its own uncertain flag nor quarantine, and signs later "
           "in the same process", {"client": "uncertain_ignored"}, "S3"),
    "l": ("cas cell whose own successor rule is weakened to accept jumps", {"device": "cas_weakened_rule"}, "S6"),
}
QUARANTINING = ("correct", "sign_before_ack", "sign_after_write", "auto_restart_quarantined", "no_journal",
                "reconcile_external_signs", "reconcile_not_landed_signs", "reconcile_every_read_signs")


@dataclass(frozen=True)
class Config:
    handles: int = 2
    attempts: int = 2
    device: str = "cas"
    client: str = "correct"
    max_faults: int = 2
    max_restarts: int = 1
    rollback_attempts: int = 1     # bound on rogue attempts of every kind
    witness: str = "wit1"
    generation: int = 1
    c_max: Optional[int] = None    # the counter range (FA-8); None: unbounded

    def __post_init__(self) -> None:
        if self.device not in DEVICE_KINDS:
            raise ValueError(f"unknown device {self.device!r}")
        if self.client not in CLIENTS:
            raise ValueError(f"unknown client {self.client!r}")
        if self.handles < 1 or self.attempts < 0:
            raise ValueError("bounds")


def describe(cfg: Config) -> str:
    return (f"handles={cfg.handles} attempts={cfg.attempts} device={cfg.device} client={cfg.client} "
            f"faults<={cfg.max_faults} restarts<={cfg.max_restarts} rogue<={cfg.rollback_attempts}"
            + (f" c_max={cfg.c_max}" if cfg.c_max is not None else ""))


NONE = -1   # "no anchor"


class Proc(NamedTuple):
    status: str                 # "ready", "acked", "crashed", "quarantined", "stopped", "lost"
    view: int                   # anchor id of the next call's A_expected; NONE: read and reconcile first
    attempt: int
    restarts: int               # the incarnation: a restart is a new process
    uncertain: bool             # this process has seen Uncertain
    ack: int                    # anchor id acknowledged Committed (or reconciled) and not yet signed
    grant: int                  # monitor ghost (S2'): the anchor this process may sign once
    jexp: int                   # client's durable journal: A_expected of the call whose outcome is not known
    jnxt: int                   # client's durable journal: its A_next
    marker: bool                # client's durable quarantine marker of the handle
    mu: int                     # monitor ghost: the handle's last A_next that got no answer (crash, Uncertain)
    mq: bool                    # monitor ghost: the handle quarantined and no operator-authorized restart since
    mx: bool                    # monitor ghost (S3): this process received Uncertain from the device's answer


class State(NamedTuple):
    """Anchors are interned as small integers (ids into _World.anchors) so that states hash fast."""
    cur: int
    hist: Tuple[int, ...]                             # every anchor the cell held durably, in order
    applied: Tuple[Tuple[int, int, bool], ...]        # (A_expected, A_next, acknowledged Committed), sorted
    pending: Tuple[Tuple[int, int, int, bool], ...]   # in flight: (A_expected, A_next, handle, copy), sorted
    procs: Tuple[Proc, ...]
    faults: int
    rollbacks: int
    store: Tuple[int, ...]                            # no_journal only: anchors whose state was persisted


class Info:
    """What one transition did, for the monitor and the tallies."""
    __slots__ = ("outcome", "fault", "signs", "viol", "applies", "s5", "crash", "restart", "delivery", "fork",
                 "reason", "ante", "reconcile", "lost", "dup", "stopped", "s2p_only", "operator", "stutter",
                 "monitor_grant")

    def __init__(self, fault: Optional[str] = None, outcome: Optional[str] = None) -> None:
        self.outcome, self.fault = outcome, fault
        self.signs = self.applies = self.s5 = self.s2p_only = 0
        self.viol: Optional[List[str]] = None
        self.crash: Optional[Tuple[str, Tuple[bool, bool, bool]]] = None
        self.restart = self.delivery = self.fork = self.lost = self.stopped = self.operator = False
        self.stutter = False    # check-only: the successor's behaviours are a subset of this state's
        self.monitor_grant = False
        self.reason: Optional[str] = None
        self.ante: Optional[List[str]] = None
        self.reconcile: Optional[List[str]] = None
        self.dup: Optional[str] = None

    def violate(self, prop: str) -> None:
        if self.viol is None:
            self.viol = []
        self.viol.append(prop)

    def antecedent(self, prop: str) -> None:
        if self.ante is None:
            self.ante = []
        self.ante.append(prop)


@dataclass
class Result:
    config: Config
    states: int = 0
    transitions: int = 0
    terminals: int = 0
    max_signatures: int = 0
    signatures: int = 0
    restarts: int = 0
    operator_restarts: int = 0
    deliveries: int = 0
    forks_committed_at_one: int = 0
    lost_anchors: int = 0
    stopped: int = 0
    s2prime_only: int = 0
    monitor_grants: int = 0
    violations: Dict[str, int] = field(default_factory=dict)
    examples: Dict[str, List[str]] = field(default_factory=dict)
    outcomes: Dict[str, int] = field(default_factory=dict)
    faults: Dict[str, int] = field(default_factory=dict)
    checks: Dict[str, int] = field(default_factory=dict)
    antecedents: Dict[str, int] = field(default_factory=dict)
    reconcile: Dict[str, int] = field(default_factory=dict)
    rejected_reasons: Dict[str, int] = field(default_factory=dict)
    duplicates: Dict[str, int] = field(default_factory=dict)
    crashes: Dict[str, Set[Tuple[bool, bool, bool]]] = field(default_factory=dict)


class _World:
    """Builds the successors of one state. Every helper returns a new State; labels are tuples,
    rendered only for counterexample traces."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.anchors: List[Anchor] = []
        self.ids: Dict[Anchor, int] = {}
        self._succ: Dict[Tuple[int, str], int] = {}
        self._decide: Dict[Tuple[int, int, int, int], Tuple[int, str]] = {}
        self._rogue_checked: Set[Tuple[int, int, int]] = set()
        self.genesis = self.intern(genesis(cfg.witness, cfg.generation))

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

    def rogue(self, cur: int, kind: str) -> int:
        a, w = self.anchors[cur], self.cfg.witness
        g, c = {"rogue_same_counter": (a.g, a.c), "rogue_jump": (a.g, a.c + 2),
                "rogue_generation": (a.g + 1, a.c + 1)}[kind]
        return self.intern(Anchor(g, c, root(w, g, c, a.R, kind)))

    def decide(self, s: State, exp: int, nxt: int) -> Tuple[int, str]:
        prev = s.hist[-2] if len(s.hist) > 1 else NONE
        key = (s.cur, prev, exp, nxt)
        r = self._decide.get(key)
        if r is None:
            new, why = decide(self.cfg.device, self.anchors[s.cur], None if prev == NONE else self.anchors[prev],
                              self.anchors[exp], self.anchors[nxt], self.cfg.c_max)
            r = self._decide[key] = (NONE if new is None else self.intern(new), why)
        return r

    def known(self, s: State, a: int) -> bool:
        """Whether the handles' record store holds the state whose root is a's. With the journal
        rule every anchor a correct caller sends was journaled first; without it, only anchors
        persisted after a Committed are."""
        return self.cfg.client != "no_journal" or a == self.genesis or a in s.store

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
            return f"h{label[1]} {label[3]} restart ({label[2]}) as a new process; ReadAnchor: {label[4]}"
        if kind == "read":
            return (f"h{label[1]} ReadAnchor -> {sh(label[2]) if label[2] != NONE else 'Unavailable'}"
                    + (f", reconcile: {label[3]}" if len(label) > 3 else ""))
        if kind == "deliver":
            return f"deliver late {'copy' if label[5] else 'request'} of h{label[1]} {sh(label[2])}->{sh(label[3])}: {label[4]}"
        if kind == "rogue":
            return f"rogue {label[1]} AdvanceAnchor({sh(label[2])}, {sh(label[3])}): {label[4]}"
        _, i, exp, nxt, fault, mode, outcome = label
        return (f"h{i} AdvanceAnchor({sh(exp)}, {sh(nxt)}) fault={fault}" + (f"/{mode}" if mode else "")
                + (f" -> {outcome}" if outcome else " -> process dies"))

    # --- the cell ---------------------------------------------------------------------------------
    def apply(self, s: State, exp: int, nxt: int, acked: bool, info: Info) -> Tuple[State, str]:
        """One request reaches the cell. Returns the new state and the cell's decision."""
        if any(e == exp and n != nxt for e, n, _ in s.applied):
            info.antecedent("S1")       # a competing request from an A_expected that already has a successor
        new, why = self.decide(s, exp, nxt)
        if new == NONE:
            return s, why
        info.applies += 1
        for e, n, ack in s.applied:
            if e == exp and n != nxt:
                info.violate("S1")
                if ack and acked and self.anchors[n].c == 1 and self.anchors[nxt].c == 1:
                    info.fork = True
        a_new, a_cur = self.anchors[new], self.anchors[s.cur]
        if not (a_new.g == a_cur.g and a_new.c > a_cur.c):
            info.violate("S4")
        # S6 has its own rule, written here and shared with no cell: same g, c plus exactly one.
        if not (a_new.g == a_cur.g and a_new.c == a_cur.c + 1):
            info.violate("S6")
        applied = tuple(sorted(s.applied + ((exp, nxt, acked),)))
        return s._replace(cur=new, hist=s.hist + (new,), applied=applied), why

    @staticmethod
    def sign(s: State, p: Proc, a: int, info: Info) -> Proc:
        """A signature over a by process p: S2, S2' (consumes the grant), S3."""
        info.signs += 1
        info.antecedent("S2")
        s2 = a not in s.hist
        if s2:
            info.violate("S2")
        if p.grant != a:
            info.violate("S2'")
            if not s2:
                info.s2p_only += 1
        if p.mx:                        # the monitor's ghost, never the client's own `uncertain` flag
            info.violate("S3")
        return p._replace(grant=NONE)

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
    def react(self, s: State, p: Proc, nxt: int, outcome: str, info: Info, reason: Optional[str] = None
              ) -> Tuple[State, Proc]:
        """The caller's obligation for each outcome (specification section 4)."""
        client, nxt_attempt = self.cfg.client, p.attempt + 1
        info.outcome = outcome
        if outcome == COMMITTED:
            p = p._replace(view=nxt, attempt=nxt_attempt, jexp=NONE, jnxt=NONE)
            if client == "no_journal" and nxt not in s.store:
                s = s._replace(store=tuple(sorted(s.store + (nxt,))))    # the record, written after the ack
            if client in ("sign_before_ack", "sign_after_write"):
                return s, p                                               # it signed already
            return s, p._replace(status="acked", ack=nxt)
        if outcome == REJECTED:
            info.reason = reason
            if reason == NOT_SUCCESSOR:                                   # a bug or exhaustion: fail closed
                info.stopped = True
                return s, p._replace(status="stopped", view=NONE, attempt=nxt_attempt, jexp=NONE, jnxt=NONE)
            return s, p._replace(view=NONE, attempt=nxt_attempt, jexp=NONE, jnxt=NONE)
        if outcome == UNAVAILABLE:
            return s, p._replace(view=NONE, attempt=nxt_attempt, jexp=NONE, jnxt=NONE)
        assert outcome == UNCERTAIN, outcome
        info.antecedent("S3")
        if client == "uncertain_as_success":                              # control (b)
            p = p._replace(view=nxt, attempt=nxt_attempt, uncertain=True)
            return s, self.sign(s, p, nxt, info)
        if client == "retry_uncertain":                                   # control (e)
            return s, p._replace(view=nxt, attempt=nxt_attempt, uncertain=True)
        if client == "uncertain_ignored":                                 # control (k5), fix round 4
            return s, p._replace(view=NONE, attempt=nxt_attempt)
        if client == "uncertain_writes_grant":                            # control (k4), fix round 3
            return s, p._replace(status="acked", ack=nxt, grant=nxt, view=nxt, attempt=nxt_attempt)
        assert client in QUARANTINING, client
        return s, p._replace(status="quarantined", view=NONE, attempt=nxt_attempt, uncertain=True, marker=True)

    def reconcile(self, s: State, i: int, p: Proc, info: Info, operator: bool = False) -> Tuple[str, Proc]:
        """ReadAnchor, then the decision table of specification section 4 against the journal."""
        cur = s.cur
        if not self.known(s, cur):
            info.lost = True
            return "lost anchor", p._replace(status="lost", view=NONE)
        cleared = p._replace(view=cur, jexp=NONE, jnxt=NONE)
        signs = cleared._replace(status="acked", ack=cur)       # the client decides to sign over cur
        client = self.cfg.client
        if p.jnxt != NONE and cur == p.jnxt:
            info.reconcile = ["landed"] + (["landed_after_operator"] if operator else [])
            info.antecedent("S2'")      # a durable anchor that only reconciliation may authorize
            return "landed", signs
        if p.jexp != NONE and cur == p.jexp:
            info.reconcile = ["not_landed"]
            if client in ("reconcile_not_landed_signs", "reconcile_every_read_signs"):     # controls (k2), (k3)
                return "not landed, signed anyway", signs
            return "not landed", cleared
        if p.jnxt != NONE:
            info.reconcile = ["external"]
            if client in ("reconcile_external_signs", "reconcile_every_read_signs"):       # controls (k1), (k3)
                return "external advance, signed anyway", signs
            return "external advance", cleared
        if client == "reconcile_every_read_signs":                                         # control (k3)
            return "read, signed anyway", signs
        return "read", cleared

    @staticmethod
    def monitor_read(s: State, q: Proc, info: Info) -> Proc:
        """The monitor's own reconciliation decision (re-review N1), independent of the client's:
        a read grants a signature over the value read iff that value is the handle's last unanswered
        A_next (ghost mu) and the handle is not under an unrecovered quarantine (ghost mq). Either way
        the unanswered call is resolved by the read."""
        if q.mu != NONE and s.cur == q.mu and not q.mq:
            info.monitor_grant = True
            return q._replace(grant=s.cur, mu=NONE)
        return q._replace(mu=NONE)

    # --- successors -------------------------------------------------------------------------------
    def steps(self, s: State) -> List[Tuple[tuple, State, Info]]:
        cfg, out = self.cfg, []
        budget = s.faults < cfg.max_faults
        for i, p in enumerate(s.procs):
            if p.status == "acked":
                info = Info()
                q = self.sign(s, p, p.ack, info)
                out.append((("sign", i, p.ack), self.put(s, i, q._replace(status="ready", ack=NONE)), info))
                if budget:
                    info = Info(fault="crash_after_ack")
                    info.crash = ("crash_after_ack", (p.ack in s.hist, False, False))
                    t = self.put(s, i, p._replace(status="crashed", view=NONE, ack=NONE, grant=NONE))
                    out.append((("crash_after_ack", i, p.ack), t._replace(faults=s.faults + 1), info))
                continue
            if p.status in ("crashed", "quarantined"):
                if p.restarts < cfg.max_restarts and p.attempt < cfg.attempts:
                    info = Info()
                    info.restart = True
                    operator = p.status == "quarantined" and cfg.client != "auto_restart_quarantined"
                    if p.status == "quarantined":
                        info.antecedent("S7")
                    if p.marker and not operator:
                        info.violate("S7")
                    info.operator = operator
                    q = Proc("ready", NONE, p.attempt, p.restarts + 1, False, NONE, NONE, p.jexp, p.jnxt,
                             p.marker and not operator, p.mu, p.mq and not operator, False)
                    kind = "operator-authorized" if operator else "automatic"
                    decision, q2 = self.reconcile(s, i, q, info, operator)
                    q2 = self.monitor_read(s, q2._replace(grant=NONE), info)
                    out.append((("restart", i, p.status, kind, decision), self.put(s, i, q2), info))
                    if budget:                                  # its first ReadAnchor is Unavailable
                        info2 = Info(fault="unavailable", outcome=UNAVAILABLE)
                        info2.restart, info2.operator, info2.ante = True, operator, info.ante
                        if p.marker and not operator:
                            info2.violate("S7")
                        t = self.put(s, i, q)._replace(faults=s.faults + 1)
                        out.append((("restart", i, p.status, kind, "read Unavailable"), t, info2))
                continue
            if p.status != "ready" or p.attempt >= cfg.attempts:
                continue
            if p.view == NONE:
                info = Info()
                decision, q = self.reconcile(s, i, p, info)
                q = self.monitor_read(s, q._replace(grant=p.grant), info)
                out.append((("read", i, s.cur, decision), self.put(s, i, q), info))
                if budget:
                    info = Info(fault="unavailable", outcome=UNAVAILABLE)
                    t = s._replace(faults=s.faults + 1)
                    self.check_s5(s, t, 0, info)
                    info.stutter = True
                    out.append((("read", i, NONE), t, info))
                continue
            out.extend(self.advance(s, i, p, budget))
        for j, (exp, nxt, h, copy) in enumerate(s.pending):
            rest = s.pending[:j] + s.pending[j + 1:]
            info = Info()
            info.delivery = True
            t0 = s._replace(pending=rest)
            t, why = self.apply(t0, exp, nxt, False, info)
            if copy:
                info.dup = {APPLIED: "applied", IDEMPOTENT: "idempotent"}.get(why, "rejected")
                info.antecedent("S5")
                self.check_s5(t0, t, 0, info)          # a copy never changes the cell
            elif why == APPLIED:
                info.antecedent("S2'")
            info.stutter = t.cur == s.cur and t.hist == s.hist
            out.append((("deliver", h, exp, nxt, why, copy), t, info))
        if s.rollbacks < cfg.rollback_attempts:
            cur = self.anchors[s.cur]
            targets = [("rollback_attempt", o) for o in sorted({a for a in s.hist if self.anchors[a].g == cur.g
                                                                 and self.anchors[a].c < cur.c})]
            targets += [(k, self.rogue(s.cur, k)) for k in ("rogue_same_counter", "rogue_jump", "rogue_generation")]
            prev = s.hist[-2] if len(s.hist) > 1 else NONE
            for kind, o in targets:
                # A refused rogue attempt is a check-only step whose verdict depends on (cur, prev,
                # target) alone: once checked, an identical check adds nothing and is skipped.
                if self.decide(s, s.cur, o)[1] != APPLIED:
                    if (s.cur, prev, o) in self._rogue_checked:
                        continue
                    self._rogue_checked.add((s.cur, prev, o))
                info = Info(fault=kind)
                info.antecedent("S6" if kind in ("rogue_same_counter", "rogue_jump") else "S4")
                t0 = s._replace(rollbacks=s.rollbacks + 1)
                t, why = self.apply(t0, s.cur, o, False, info)
                if why != APPLIED:
                    info.reason = why
                    info.antecedent("S5")
                    self.check_s5(t0, t, 0, info)
                    info.stutter = True
                out.append((("rogue", kind, s.cur, o, why), t, info))
        return out

    def advance(self, s: State, i: int, p: Proc, budget: bool) -> List[Tuple[tuple, State, Info]]:
        cfg = self.cfg
        exp = p.view
        nxt = self.successor(exp, f"h{i}a{p.attempt}")
        if cfg.client != "no_journal":
            p = p._replace(jexp=exp, jnxt=nxt)          # journal alpha_next durably before the call
        variants = [("none", None)]
        if budget:
            variants += [("crash_before_write", "in_flight"), ("crash_before_write", "dropped"),
                         ("crash_after_write", None), ("lost_ack", None), ("lost_ack_retry", None),
                         ("timeout", "applied"), ("timeout", "in_flight"), ("eio", "applied"), ("eio", "in_flight"),
                         ("unavailable", None), ("duplicate", None)]
        out = []
        for fault, mode in variants:
            info = Info(fault=None if fault == "none" else fault)
            s0 = s if fault == "none" else s._replace(faults=s.faults + 1)
            q0, pre_signed = p, 0
            if cfg.client == "sign_before_ack":                         # control (c): sign at send
                q0 = self.sign(s0, q0, nxt, info)
                pre_signed = 1
            outcome: Optional[str] = None
            if fault in ("crash_before_write", "crash_after_write"):
                t, in_flight = s0, False
                if fault == "crash_after_write":
                    t, why = self.apply(s0, exp, nxt, False, info)
                    if why == APPLIED:
                        info.antecedent("S2'")
                    if cfg.client == "sign_after_write":                 # control (c'): sign, then die
                        q0 = self.sign(t, q0, nxt, info)
                        pre_signed = 1
                elif mode == "in_flight":
                    t, in_flight = s0._replace(pending=tuple(sorted(s0.pending + ((exp, nxt, i, False),)))), True
                info.crash = (fault, (nxt in t.hist, in_flight, bool(pre_signed)))
                q = q0._replace(status="crashed", view=NONE, attempt=p.attempt + 1, ack=NONE, grant=NONE)
            else:
                if fault in ("none", "duplicate", "lost_ack", "lost_ack_retry") or mode == "applied":
                    t, why = self.apply(s0, exp, nxt, fault in ("none", "duplicate"), info)
                elif fault == "unavailable" and cfg.device == "unavailable_after_apply":   # control (f)
                    t, why = self.apply(s0, exp, nxt, False, info)
                elif fault == "unavailable":
                    t, why = s0, None
                else:                                                   # timeout or eio, left in flight
                    t, why = s0._replace(pending=tuple(sorted(s0.pending + ((exp, nxt, i, False),)))), None
                if cfg.client == "sign_after_write":                    # control (c'): sign before the answer
                    q0 = self.sign(t, q0, nxt, info)
                    pre_signed = 1
                reason = None
                if fault in ("none", "duplicate"):
                    outcome = COMMITTED if why in (APPLIED, IDEMPOTENT) else REJECTED
                    reason = None if outcome == COMMITTED else why
                    if fault == "duplicate":                             # a retransmitted copy stays in flight
                        t = t._replace(pending=tuple(sorted(t.pending + ((exp, nxt, i, True),))))
                elif fault == "lost_ack_retry":
                    # The adapter retransmits the identical request at once. The copy is Committed only
                    # if the cell holds exactly this transition (Idempotent); a Rejected copy says
                    # nothing about the original, so the adapter must answer Uncertain (DR-5).
                    _, why2 = self.decide(t, exp, nxt)
                    outcome = COMMITTED if why2 == IDEMPOTENT else UNCERTAIN
                    if why == APPLIED and outcome == UNCERTAIN:
                        info.antecedent("S2'")
                elif fault == "unavailable":
                    outcome = UNAVAILABLE
                else:
                    outcome = UNCERTAIN
                    if why == APPLIED:
                        info.antecedent("S2'")
                signs_before = info.signs
                if outcome == UNCERTAIN:
                    # S3 ghost, from the device's answer itself and before the client reacts to it
                    # (a client may sign inside its reaction, control (b)); fix round 4.
                    q0 = q0._replace(mx=True)
                t, q = self.react(t, q0, nxt, outcome, info, reason)
                if outcome in (REJECTED, UNAVAILABLE):
                    if reason == MISMATCH:
                        info.antecedent("S5")
                    self.check_s5(s0, t if t.store == s0.store else t._replace(store=s0.store),
                                  info.signs - signs_before, info)
            # The monitor's ghosts, set from the answer the environment gave, never by the client:
            # Committed grants one signature over A_next; every other outcome (Rejected, Unavailable,
            # Uncertain, a crash) resets the grant, whatever the client's react returned (fix round 3,
            # R-1), so only the monitor ever sets a grant. An answered call resolves the handle's
            # unanswered A_next; a call that ends without an answer (Uncertain, crash) leaves it.
            if outcome == COMMITTED:
                q = q._replace(grant=nxt, mu=NONE)
            elif outcome in (REJECTED, UNAVAILABLE):
                q = q._replace(grant=NONE, mu=NONE)
            else:
                q = q._replace(grant=NONE, mu=nxt, mx=q.mx or outcome == UNCERTAIN)
            if q.status == "quarantined":
                q = q._replace(mq=True)
            out.append((("advance", i, exp, nxt, fault, mode, outcome), self.put(t, i, q), info))
        return out


class _Frame:
    __slots__ = ("state", "succ", "idx", "best", "inc", "path", "terminal")

    def __init__(self, state: State, succ, inc: int, path) -> None:
        self.state, self.succ, self.idx, self.best, self.inc, self.path = state, succ, 0, 0, inc, path
        self.terminal = all(info.stutter and not info.viol for _, _, info in succ)   # only check-only steps left


def _trace(world: _World, path) -> List[str]:
    out = []
    while path is not None:
        label, path = path
        out.append(world.render(label))
    return out[::-1]


def initial_state(cfg: Config, world: Optional[_World] = None) -> State:
    world = world or _World(cfg)
    a0 = world.genesis
    procs = tuple(Proc("ready", a0, 0, 0, False, NONE, NONE, NONE, NONE, False, NONE, False, False)
                  for _ in range(cfg.handles))
    return State(a0, (a0,), (), (), procs, 0, 0, ())


def explore(cfg: Config) -> Result:
    """Visit every reachable state of `cfg` once; check S1 to S7 and S2' on every transition."""
    world, res = _World(cfg), Result(cfg)
    outcomes, faults, violations, antecedents = Counter(), Counter(), Counter(), Counter()
    reconcile, reasons, dups = Counter(), Counter(), Counter()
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
            res.s2prime_only += info.s2p_only
            applies += info.applies
            s5 += info.s5
            if info.restart:
                res.restarts += 1
                if info.operator:
                    res.operator_restarts += 1
            if info.delivery:
                res.deliveries += 1
            if info.fork:
                res.forks_committed_at_one += 1
            if info.lost:
                res.lost_anchors += 1
            if info.stopped:
                res.stopped += 1
            if info.monitor_grant:
                res.monitor_grants += 1
            if info.outcome:
                outcomes[info.outcome] += 1
            if info.fault:
                faults[info.fault] += 1
            if info.reason:
                reasons[info.reason] += 1
            if info.dup:
                dups[info.dup] += 1
            if info.ante:
                antecedents.update(info.ante)
            if info.reconcile:
                reconcile.update(info.reconcile)
            if info.crash:
                crashes[info.crash[0]].add(info.crash[1])
            if info.viol:
                for prop in sorted(set(info.viol)):
                    violations[prop] += 1
                    if prop not in res.examples:
                        res.examples[prop] = _trace(world, f.path) + [world.render(label)]
                continue
            if info.stutter:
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
            if f.terminal:
                res.terminals += 1
            best[f.state] = f.best
            if stack and f.inc + f.best > stack[-1].best:
                stack[-1].best = f.inc + f.best
    res.states = len(best)
    res.max_signatures = best[init] or 0
    res.violations, res.outcomes, res.faults = dict(violations), dict(outcomes), dict(faults)
    res.antecedents, res.reconcile = dict(antecedents), dict(reconcile)
    res.rejected_reasons, res.duplicates = dict(reasons), dict(dups)
    # Monitor evaluations: S1, S4 and S6 at every durable change; S2, S2' and S3 at every signature;
    # S5 at every Rejected or Unavailable answer, refused rogue attempt and delivered copy; S7 at
    # every restart.
    res.checks = {"S1": applies, "S2": res.signatures, "S2'": res.signatures, "S3": res.signatures, "S4": applies,
                  "S5": s5, "S6": applies, "S7": res.restarts}
    res.crashes = crashes
    return res

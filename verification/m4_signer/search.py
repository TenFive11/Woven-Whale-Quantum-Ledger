"""Exhaustive breadth-first search of the signer, with a monitor that checks every edge.

A search state is (signer, qc, ghost):
- signer: effect_signer.Signer (durable slots and journal, and memory);
- qc: the prevote QCs that exist, as sorted (round, value) pairs; it only grows;
- ghost: the core's local state (abstract_core.CoreState), the operations that reached a
  witness or the durable journal per sequence number, the linearized operations, and the
  operations for which an Attest edge accepted a receipt set that the monitor's own check backs
  (an operation leaves that set when its slot is recorded). Releases are checked on the edge that
  makes them and are not kept in the state.

Linearization: a vote takes effect in the core when its intent becomes durable (the journal row
lands, after an OK or an UNCERTAIN write). The monitor then applies the matching honest action of
the core at that point. AdvanceRound maps to HonestAdvanceRound, Crash to CrashToQuarantine (a
stutter when the core is already quarantined), Restart to ResumeIncompleteHeight at the restart
floor (a stutter when the floor is past the last round, which leaves the core quarantined). Every
other edge stutters.

Violation codes:
- REFINEMENT: the abstract action is not enabled, or the vote is at a round the core is not in;
- JOURNAL_FIRST: a request reaches the witnesses while its journal row is not durable;
- ONE_OP_PER_SEQ: two operations under one sequence number reached a witness or the journal;
- RESUME_LOST: a linearized vote is neither recorded nor in the durable journal;
- SLOT_UNIQUE: two different records for one slot;
- UNBACKED: the signer accepts a receipt set that the monitor's own check does not back, or records
  a slot for an operation with no backed receipt set accepted on an earlier Attest edge;
- RELEASE_UNSEALED: a released operation is not durably recorded;
- RELEASE_QUARANTINED: a release while the process is quarantined;
- QUARANTINE_EFFECT: any other effect of the signer (admit, a durable write, attest, a round
  change) while the process is quarantined; a crash ends quarantine, and environment events are
  not effects of the signer;
- ALPHA: at a quiescent point (up, not quarantined, nothing pending, core not quarantined) the
  signer's round, step, lock or highest signed round differs from the core's.

The search continues past a violation (so that later codes are found too) unless `stop_on` names a
code, in which case it stops at the first occurrence of that code.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

from . import abstract_core as core
from . import effect_signer as es
from .receipts import ALL_SETS, DOMAIN, GENERATION, POLICY, ROSTER, THRESHOLD, Receipt

Op = es.Op


@dataclass(frozen=True)
class Config:
    rounds: Tuple[int, ...] = (0, 1)
    values: Tuple[str, ...] = ("A", "B")


@dataclass(frozen=True)
class Ghost:
    core: core.CoreState = core.CoreState()
    seq_ops: Tuple[Tuple[int, Op], ...] = ()
    landed: Tuple[Op, ...] = ()
    backed: Tuple[Op, ...] = ()
    quarantined: bool = False


State = Tuple[es.Signer, Tuple[Tuple[int, str], ...], Ghost]

# The monitor's checks: every code _Edge.flag can raise (the suite checks this against the source).
CHECKS: Tuple[str, ...] = ("REFINEMENT", "JOURNAL_FIRST", "ONE_OP_PER_SEQ", "RESUME_LOST", "SLOT_UNIQUE",
                           "UNBACKED", "RELEASE_UNSEALED", "RELEASE_QUARANTINED", "QUARANTINE_EFFECT",
                           "ALPHA")


@dataclass
class Result:
    states: int = 0
    edges: int = 0
    complete: bool = True
    violations: Dict[str, List[str]] = field(default_factory=dict)
    actions: Counter = field(default_factory=Counter)
    coverage: Counter = field(default_factory=Counter)
    refused_receipt_sets: Counter = field(default_factory=Counter)
    outcomes: Counter = field(default_factory=Counter)
    refusals: Counter = field(default_factory=Counter)


def monitor_backed(receipts: Tuple[Receipt, ...], op: Op) -> bool:
    """The monitor's own receipt check, by exact tuple equality (independent of es.backed)."""
    expected = {Receipt(w, DOMAIN, GENERATION, POLICY, op[0], op) for w in ROSTER}
    return len({rc.witness for rc in receipts if rc in expected}) >= THRESHOLD


def _add(items: Tuple, item) -> Tuple:
    return tuple(sorted(set(items) | {item}))


def _step(slots: Tuple[Op, ...], r: int) -> str:
    """The abstraction of the concrete step, by the monitor's own lookup of the recorded slots."""
    phases = {op[1] for op in slots if op[2] == r}
    if es.PC in phases:
        return "PRECOMMIT"
    if es.PV in phases:
        return "PREVOTE"
    return "PROPOSE"


class _Edge:
    """The monitor's view of one edge: the ghost successor and the violations found on it."""

    def __init__(self, cfg: Config, before: State) -> None:
        self.cfg = cfg
        self.signer, qc, self.ghost = before
        self.qc = frozenset(qc)
        self.codes: List[str] = []
        self.coverage: List[str] = []
        self.action: Optional[str] = None

    def flag(self, code: str) -> None:
        if code not in self.codes:
            self.codes.append(code)

    def abstract(self, name: str, fn, *args) -> None:
        try:
            result = fn(*args)
        except core.RefinementError:
            self.flag("REFINEMENT")
            return
        if isinstance(result, tuple):
            result, branch = result
            if branch == "unlock_proof":
                self.coverage.append("prevote_with_unlock_proof" if name == "HonestPrevoteValue"
                                     else "precommit_by_unlock_proof")
        self.ghost = replace(self.ghost, core=result)
        self.action = name

    def linearize(self, op: Op) -> None:
        g = self.ghost
        self.ghost = replace(g, landed=_add(g.landed, op), seq_ops=_add(g.seq_ops, (op[0], op)))
        c = self.ghost.core
        _seq, phase, r, v, vr = op
        if c.cur_round != r:
            self.flag("REFINEMENT")
            return
        rounds, values = self.cfg.rounds, self.cfg.values
        if phase == es.PV and v == es.NIL:
            self.abstract("HonestPrevoteNil", core.prevote_nil, c)
        elif phase == es.PV:
            self.abstract("HonestPrevoteValue", core.prevote_value, c, v, vr, self.qc, rounds, values)
        elif v == es.NIL:
            self.abstract("HonestPrecommitNil", core.precommit_nil, c)
        else:
            self.abstract("HonestPrecommitAndLock", core.precommit_and_lock, c, v, self.qc, rounds, values)

    def effect(self) -> None:
        """A signer effect other than release and crash: refused while quarantined. The monitor
        keeps its own quarantine bit, from the write outcomes it saw, and never reads the signer's."""
        if self.ghost.quarantined:
            self.flag("QUARANTINE_EFFECT")

    def write(self, outcome: str) -> None:
        """A durable write whose outcome is not OK quarantines the process until it crashes."""
        if outcome != es.OK:
            self.ghost = replace(self.ghost, quarantined=True)

    def witness_send(self, op: Op, journal_on_disk: Optional[Op]) -> None:
        if journal_on_disk != op:
            self.flag("JOURNAL_FIRST")
        self.ghost = replace(self.ghost, seq_ops=_add(self.ghost.seq_ops, (op[0], op)))

    def released(self, op: Op, after: es.Signer) -> None:
        if op not in after.slots:
            self.flag("RELEASE_UNSEALED")
        if self.ghost.quarantined:
            self.flag("RELEASE_QUARANTINED")

    def finish(self, before: es.Signer, after: es.Signer) -> None:
        """Checks common to every edge, on the successor."""
        if after.journal is not None and after.journal != before.journal:
            self.linearize(after.journal)
        for op in after.slots:
            if op not in before.slots:
                twin = [o for o in after.slots if o[1] == op[1] and o[2] == op[2] and o != op]
                if twin:
                    self.flag("SLOT_UNIQUE")
                if op not in self.ghost.backed:
                    self.flag("UNBACKED")
                self.ghost = replace(self.ghost, backed=tuple(o for o in self.ghost.backed if o != op))
        seqs: Dict[int, set] = {}
        for seq, op in self.ghost.seq_ops:
            seqs.setdefault(seq, set()).add(op)
        if any(len(ops) > 1 for ops in seqs.values()):
            self.flag("ONE_OP_PER_SEQ")
        if any(op not in after.slots and op != after.journal for op in self.ghost.landed):
            self.flag("RESUME_LOST")
        c = self.ghost.core
        if (after.up and not self.ghost.quarantined and after.pending is None
                and c.locked_val != core.LOCKED_UNKNOWN):
            self.coverage.append("alpha_checked")
            lock = (c.locked_val, c.locked_round) if c.locked_val != core.NIL else None
            if (after.cur_round, _step(after.slots, after.cur_round), after.lock, after.r_max) != \
                    (c.cur_round, c.step, lock, c.r_max_signed):
                self.flag("ALPHA")


def _successors(cfg: Config, st: State, mutation: Optional[str], res: Result):
    """Yield (label, successor state, edge) for every enabled edge, in a fixed order."""
    signer, qc, ghost = st
    qcs = frozenset(qc)

    def edge() -> _Edge:
        return _Edge(cfg, st)

    # Environment: a new prevote QC.
    for r in cfg.rounds:
        for v in cfg.values:
            if (r, v) not in qcs:
                e = edge()
                yield f"QC({r},{v})", (signer, tuple(sorted(qcs | {(r, v)})), e.ghost), e

    if not signer.up:
        e = edge()
        after = es.restart(signer, mutation)
        if signer.journal is not None:
            e.coverage.append("resume_with_pending_vote")
        if after.cur_round in cfg.rounds:
            e.abstract("ResumeIncompleteHeight", core.resume, e.ghost.core, after.cur_round, cfg.rounds, cfg.values)
        else:
            e.coverage.append("restart_past_last_round")
        e.finish(signer, after)
        yield f"Restart(floor={after.cur_round})", (after, qc, e.ghost), e
        return

    for phase in (es.PV, es.PC):
        for v in cfg.values + (es.NIL,):
            for vr in (-1,) + cfg.rounds:
                try:
                    after, op, retransmit = es.admit(signer, phase, v, vr, qcs, cfg.rounds, mutation)
                except es.Refused as refused:
                    res.refusals[refused.args[0]] += 1
                    continue
                e = edge()
                e.effect()
                label = f"Admit({phase},r={signer.cur_round},{v},vr={vr})"
                if retransmit:
                    e.coverage.append("retransmit_exact")
                    e.released(op, after)
                    label = "RetransmitExact" + label[len("Admit"):]
                e.finish(signer, after)
                yield label, (after, qc, e.ghost), e

    for outcome in es.OUTCOMES:
        try:
            after = es.persist_intent(signer, outcome, mutation)
        except es.Refused as refused:
            res.refusals[refused.args[0]] += 1
            break
        res.outcomes[("PersistIntent", outcome)] += 1
        e = edge()
        e.effect()
        e.write(outcome)
        e.finish(signer, after)
        yield f"PersistIntent({outcome})", (after, qc, e.ghost), e

    for kind in ALL_SETS:
        try:
            after, op, receipts, ok = es.attest(signer, kind, mutation)
        except es.Refused as refused:
            res.refusals[refused.args[0]] += 1
            break
        e = edge()
        e.effect()
        e.witness_send(op, signer.journal)
        if ok:
            if monitor_backed(receipts, op):
                e.ghost = replace(e.ghost, backed=_add(e.ghost.backed, op))
            else:
                e.flag("UNBACKED")
        else:
            res.refused_receipt_sets[kind] += 1
        e.finish(signer, after)
        yield f"Attest({kind})", (after, qc, e.ghost), e

    for outcome in es.OUTCOMES:
        try:
            after = es.persist_slot(signer, outcome, mutation)
        except es.Refused as refused:
            res.refusals[refused.args[0]] += 1
            break
        res.outcomes[("PersistAuthorizedSlot", outcome)] += 1
        e = edge()
        e.effect()
        e.write(outcome)
        e.finish(signer, after)
        yield f"PersistAuthorizedSlot({outcome})", (after, qc, e.ghost), e

    try:
        after, op = es.release(signer, mutation)
    except es.Refused as refused:
        res.refusals[refused.args[0]] += 1
    else:
        e = edge()
        e.released(op, after)
        e.finish(signer, after)
        yield "SignAndRelease", (after, qc, e.ghost), e

    for r_next in cfg.rounds:
        try:
            after = es.advance(signer, r_next, cfg.rounds, mutation)
        except es.Refused as refused:
            res.refusals[refused.args[0]] += 1
            continue
        e = edge()
        e.effect()
        e.abstract("HonestAdvanceRound", core.advance_round, e.ghost.core, r_next, cfg.rounds)
        e.finish(signer, after)
        yield f"AdvanceRound({r_next})", (after, qc, e.ghost), e

    after = es.crash(signer)
    e = edge()
    e.ghost = replace(e.ghost, quarantined=False)
    if e.ghost.core.locked_val != core.LOCKED_UNKNOWN:
        e.abstract("CrashToQuarantine", core.crash, e.ghost.core)
    e.finish(signer, after)
    yield "Crash", (after, qc, e.ghost), e

    # Environment: a delayed duplicate of the last completion. Only a completion that happened can
    # be duplicated, so the event is offered only when there is one.
    if signer.last_completed is None:
        return
    try:
        after = es.duplicate_completion(signer, mutation)
    except es.Refused as refused:
        res.refusals[refused.args[0]] += 1
    else:
        e = edge()
        e.coverage.append("duplicate_completion")
        e.finish(signer, after)
        yield "DuplicateCompletion", (after, qc, e.ghost), e


def _trace(parents: Dict[State, Optional[Tuple[State, str]]], st: State) -> List[str]:
    out: List[str] = []
    cur: Optional[State] = st
    while cur is not None:
        link = parents[cur]
        if link is None:
            break
        cur, label = link
        out.append(label)
    return out[::-1]


@lru_cache(maxsize=None)
def _explore(cfg: Config, mutation: Optional[str], stop_on: Optional[str]) -> Result:
    res = Result()
    init: State = (es.Signer(), (), Ghost())
    parents: Dict[State, Optional[Tuple[State, str]]] = {init: None}
    queue = deque([init])
    while queue:
        st = queue.popleft()
        res.states += 1
        for label, nxt, e in _successors(cfg, st, mutation, res):
            res.edges += 1
            if e.action is not None:
                res.actions[e.action] += 1
            for name in e.coverage:
                res.coverage[name] += 1
            for code in e.codes:
                if code not in res.violations:
                    res.violations[code] = _trace(parents, st) + [label]
            if stop_on is not None and stop_on in e.codes:
                res.complete = False
                return res
            if nxt not in parents:
                parents[nxt] = (st, label)
                queue.append(nxt)
    return res


def explore(cfg: Config, mutation: Optional[str] = None, stop_on: Optional[str] = None) -> Result:
    if mutation is not None and mutation not in es.MUTATIONS:
        raise ValueError(f"unknown mutation {mutation!r}")
    return _explore(cfg, mutation, stop_on)


def _counter(c: Counter) -> Dict[str, int]:
    return {("/".join(k) if isinstance(k, tuple) else k): n for k, n in sorted(c.items())}


@lru_cache(maxsize=None)
def _summary_json() -> str:
    import json
    baseline = {}
    for name, rounds in (("rounds_2", (0, 1)), ("rounds_3", (0, 1, 2))):
        r = explore(Config(rounds=rounds))
        baseline[name] = {
            "rounds": list(rounds),
            "values": list(Config().values),
            "states": r.states,
            "edges": r.edges,
            "complete": r.complete,
            "violations": sorted(r.violations),
            "actions": _counter(r.actions),
            "coverage": _counter(r.coverage),
            "refused_receipt_sets": _counter(r.refused_receipt_sets),
            "outcomes": _counter(r.outcomes),
            "refusals": _counter(r.refusals),
        }
    mutations = {}
    for name, code in es.MUTATIONS.items():
        r = explore(Config(rounds=(0, 1, 2)), mutation=name, stop_on=code)
        mutations[name] = {
            "expected": code,
            "violations": sorted(r.violations),
            "states_at_stop": r.states,
            "edges_at_stop": r.edges,
            "trace": r.violations.get(code, []),
        }
    return json.dumps({"baseline": baseline, "mutations": mutations}, sort_keys=True)


def summary() -> dict:
    """The recorded result: baseline counts and verdicts, and each mutation's detection."""
    import json
    return json.loads(_summary_json())


def main() -> int:
    import json
    import sys
    out = summary()
    json.dump(out, sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
    bad = out["baseline"]["rounds_2"]["violations"] or out["baseline"]["rounds_3"]["violations"]
    missed = [n for n, m in out["mutations"].items() if m["expected"] not in m["violations"]]
    return 1 if bad or missed else 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Randomized search for a safety break of the witness fence (changes 24 to 26).

Usage: python3 -I fence_search.py <verification dir> <first seed> <count> [--old] [--rule27] [--ops N] [--quiet]

The model's start-up check follows change 35 (O1-32B, exact target) by default: each target
(the journalled request, then the recorded state) counted on its own; one target that two hold
exactly is sent to the witnesses behind it. --rule27 keeps the earlier model (changes 25 and 27:
one total for both, the recorded state replayed), which the runs in fence_search.after.out used.

Model: four witnesses, each an in-memory database written by the module's own
witness_store_advance. The network between a signer process and a witness is adversarial:
per request and per witness the request is delivered now (receipt returned), delivered now with
the receipt lost, held "in flight" and delivered at any later moment (after the signer moved
on, advanced its height, restarted, or after another copy acted), or dropped. One witness may be
a liar: it gives a receipt for every request, agrees with every start-up check and stores nothing.
Up to three live signer processes run on copies of one database, copied at any moment
(also while a request is journalled or pending). Processes are stopped at chosen points
(before any witness is asked, after some were asked, after the request was backed but before it
was recorded, while signing) and started again.

Invariants checked on every schedule:
  I0  every signed slot was backed: at least (3 - liar) honest witnesses gave a receipt for
      exactly that request.
  I1  one sequence number, one vote: no two databases hold different signed bytes at one seq.
  I2  one (epoch, height, round, kind), one value: over every vote returned to a caller and
      every signed slot in every database.
  I3  the union of all signed slots is a history one honest signer could have produced:
      heights and rounds never go down, a precommit follows the own prevote of its round, a
      prevote for a value against a lock carries an unlock proof with lock_round <= vr < round,
      a lock round strictly advances.
  I4  one height, one committed value over every database.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import sqlite3
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERIF = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(VERIF))
import run_p5_multiheight_testnet as m  # noqa: E402

OLD = "--old" in sys.argv
QUIET = "--quiet" in sys.argv
OPS = int(sys.argv[sys.argv.index("--ops") + 1]) if "--ops" in sys.argv else 70
RULE27 = "--rule27" in sys.argv          # the start-up check of changes 25 and 27 (before change 35)
DIRECTED = "--directed" in sys.argv      # copies follow the natural order of an honest node and dead copies are replaced

ROSTER = m.Roster("woven.fuzz", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
OTHERS = ("w2", "w3", "w4", "e1", "e2", "e3")
KID = "w1"


class ProcessEnds(Exception):
    pass


class Violation(Exception):
    pass


_MASTER = m.Ed25519Keyring(ROSTER.all_validators)
_SIGN_MEMO: Dict[Tuple[str, bytes], str] = {}


class Keys(m.Ed25519Keyring):
    """The module's keyring with memoized (deterministic) signatures, and a switch that stops
    the process at the moment the validator's own key is used (inside _finish_vote)."""

    def __init__(self) -> None:      # share the master's keys: deriving them costs 30 ms
        self._seeds, self._pubs = _MASTER._seeds, _MASTER._pubs
        self.crash_on_own_sign = False

    def sign_hex(self, vid: str, msg: bytes) -> str:
        if vid == KID and self.crash_on_own_sign:
            self.crash_on_own_sign = False
            raise ProcessEnds("stopped while signing")
        k = (vid, bytes(msg))
        if k not in _SIGN_MEMO:
            _SIGN_MEMO[k] = m.Ed25519Keyring.sign_hex(self, vid, msg)
        return _SIGN_MEMO[k]


KEYS = Keys()


def sv(height: int, rnd: int, kind: str, value: str, vid: str) -> "m.SignedVote":
    u = m.SignedVote(ROSTER.domain, 1, height, rnd, kind, value, vid, "")
    return m.SignedVote(ROSTER.domain, 1, height, rnd, kind, value, vid, KEYS.sign_hex(vid, u.body_bytes()))


def cert(height: int, rnd: int, kind: str, value: str) -> "m.QuorumCert":
    return m.QuorumCert(ROSTER.domain, 1, height, rnd, kind, value, tuple(sv(height, rnd, kind, value, v) for v in OTHERS))


def proposal(height: int, rnd: int, value: str, vr: int = -1) -> "m.SignedProposal":
    who = ROSTER.scheduled_proposer(height, rnd)
    proof = cert(height, vr, "PREVOTE", value) if vr >= 0 else None
    u = m.SignedProposal(ROSTER.domain, 1, height, rnd, value, vr, proof, who, "")
    return m.SignedProposal(ROSTER.domain, 1, height, rnd, value, vr, proof, who, KEYS.sign_hex(who, u.body_bytes()))


class Clock:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


class World:
    def __init__(self, rng: random.Random, liar: Optional[int]) -> None:
        self.rng = rng
        self.liar = liar
        self.conns = []
        for _ in range(4):
            c = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
            c.executescript(m.WITNESS_SCHEMA)
            self.conns.append(c)
        self.lock = threading.Lock()
        self.down: set = set()
        self.inflight: List[Tuple[int, Tuple[Any, ...]]] = []
        self.receipts: Dict[Tuple[Any, ...], set] = {}     # request -> honest witnesses that gave a receipt for it
        self.profile = rng.choice(("calm", "calm", "late", "lossy") if DIRECTED else ("calm", "lossy", "late", "wild"))
        self.stats = {"backed": 0, "shortfall": 0, "late_landed": 0, "late_stored": 0}

    def close(self) -> None:
        for c in self.conns:
            c.close()

    def store(self, i: int, req: Tuple[Any, ...]) -> bool:
        ok = m.witness_store_advance(self.conns[i], self.lock, KID, *req) is None
        if ok:
            self.receipts.setdefault(req, set()).add(i)
        return ok

    def held(self, i: int) -> Tuple[Any, ...]:
        cols = "height, max_seq, max_round, lock_round, lock_val" + ("" if OLD else ", op_digest")
        row = self.conns[i].execute(f"SELECT {cols} FROM watermarks WHERE key_id=?", (KID,)).fetchone()
        if row is not None:
            return tuple(row)
        return (0, 0, -1, -1, "Nil") if OLD else (0, 0, -1, -1, "Nil", "")

    def mode(self) -> str:
        r = self.rng.random()
        p = {"calm": (0.90, 0.02, 0.04), "lossy": (0.55, 0.10, 0.10), "late": (0.50, 0.05, 0.35),
             "wild": (0.40, 0.15, 0.25)}[self.profile]
        if r < p[0]:
            return "now"
        if r < p[0] + p[1]:
            return "now_lost"
        if r < p[0] + p[1] + p[2]:
            return "late"
        return "drop"

    def land(self, k: int = 1) -> None:
        for _ in range(k):
            if not self.inflight:
                return
            i, req = self.inflight.pop(self.rng.randrange(len(self.inflight)))
            self.stats["late_landed"] += 1
            before = self.held(i)
            if self.store(i, req) and self.held(i) != before:
                self.stats["late_stored"] += 1


class Fence:
    """One signer process's view of the four witnesses; decides as the client does (three
    receipts that state exactly the request; start-up: three hold the state or the journalled
    request, a mismatch only if not even the silent ones could make three)."""

    def __init__(self, world: World) -> None:
        self.w = world
        self.stop_at: Optional[str] = None      # "before", "during", "after": stop the process there

    def attest_advance(self, kid: str, *req: Any) -> None:
        w = self.w
        assert kid == KID
        if self.stop_at == "before":
            self.stop_at = None
            raise ProcessEnds("stopped before any witness was asked")
        order = list(range(4))
        w.rng.shuffle(order)
        cut = w.rng.randrange(1, 5) if self.stop_at == "during" else 4
        got = 0
        for n, i in enumerate(order):
            if n >= cut:
                break
            if i == w.liar:
                got += 1 if w.rng.random() < 0.93 else 0
                continue
            if i in w.down:
                continue
            mode = w.mode()
            if got >= 3 and mode == "now" and w.rng.random() < 0.5:
                mode = "late"          # change 26: the request returned on three receipts; the fourth write lands later
            if mode == "now":
                got += 1 if w.store(i, req) else 0
            elif mode == "now_lost":
                w.store(i, req)
            elif mode == "late":
                w.inflight.append((i, req))
        if self.stop_at in ("during", "after"):
            where, self.stop_at = self.stop_at, None
            raise ProcessEnds(f"stopped {where} the request ({got} receipts)")
        if got < 3:
            w.stats["shortfall"] += 1
            raise m.WitnessShortfall(f"fuzz witnesses: {got} < 3")
        w.stats["backed"] += 1

    def verify_continuity(self, kid: str, *args: Any) -> bool:
        w = self.w
        if OLD:
            state, pending = tuple(args[:5]), None
        else:
            state, pending = tuple(args[:6]), (args[6] if len(args) > 6 else None)
        answered = [i for i in range(4) if i not in w.down and w.rng.random() >= 0.05]
        if not OLD and not RULE27:
            return self.exact_target(state, pending, answered)
        fits = [state] + ([tuple(pending)] if pending is not None else [])
        counted = {i for i in answered if i == w.liar or w.held(i) in fits}
        same = len(counted)
        if not OLD and same < 3 and state[5]:
            # Change 27: the signer's last recorded operation is sent again, over the same
            # adversarial network, to each witness that answered with an older state of the key
            # (never to one that holds nothing); such a witness counts if it answers with a
            # receipt for it, and is as good as silent if it does not.
            nothing = (0, 0, -1, -1, "Nil", "")
            for i in list(answered):
                at = w.held(i)
                if i == w.liar or at == nothing:
                    continue
                if not (at[0] <= state[0] and at[1] <= state[1] and at[:2] != state[:2]):
                    continue
                mode = w.mode()
                if mode == "now" and w.store(i, state):
                    same += 1
                    continue
                if mode == "now_lost":
                    w.store(i, state)
                elif mode == "late":
                    w.inflight.append((i, state))
                answered.remove(i)
        silent = 4 - len(answered)
        if same >= 3:
            return True
        if same + silent < 3:
            return False
        raise m.WitnessShortfall("fuzz witnesses: start-up check undecided")

    def exact_target(self, recorded: Tuple[Any, ...], pending: Optional[Any], answered: List[int]) -> bool:
        """Change 35 over the same adversarial network. The liar agrees with every target."""
        w, nothing = self.w, (0, 0, -1, -1, "Nil", "")
        journ = None if pending is None else tuple(pending)
        targets = ([journ] if journ is not None and journ != recorded else []) + [recorded]
        view = {i: w.held(i) for i in answered}

        def count(x: Tuple[Any, ...]) -> int:
            return sum(1 for i in answered if i == w.liar or view[i] == x)

        def behind(x: Tuple[Any, ...]) -> List[int]:
            return [i for i in answered if i != w.liar and view[i] != nothing
                    and view[i][0] <= x[0] and view[i][1] <= x[1] and view[i][:2] != x[:2]]

        if any(count(x) >= 3 for x in targets):
            return True
        chosen = next((x for x in targets if x[5] and count(x) >= 2 and behind(x)), None)
        if chosen is not None:
            for i in behind(chosen):
                mode = w.mode()
                if mode == "now" and w.store(i, chosen):
                    view[i] = chosen
                    continue
                if mode == "now_lost":
                    w.store(i, chosen)
                elif mode == "late":
                    w.inflight.append((i, chosen))
                answered.remove(i)                   # no receipt for exactly the target: silent
            if count(chosen) >= 3:
                return True
        silent = 4 - len(answered)
        for x in targets:
            potential = count(x) + silent
            if potential >= 3 or (x[5] and potential >= 2 and potential + len(behind(x)) >= 3):
                raise m.WitnessShortfall("fuzz witnesses: start-up check undecided (exact target)")
        return False


class Proc:
    """One signer process on one database file."""

    def __init__(self, sched: "Schedule", db: Path) -> None:
        self.s = sched
        self.db = db
        self.fence = Fence(sched.world)
        self.keys = Keys()
        self.signer: Optional[Any] = None
        self.streak = 0                     # shortfalls in a row
        self.open()

    def open(self) -> None:
        try:
            self.signer = m.MultiHeightDurableSigner(KID, 1, {1: ROSTER}, self.keys, self.db, self.fence,
                                                     timeout_duration_s=0.3, clock=self.s.clock)
        except ProcessEnds:
            self.signer = None

    def stop(self) -> None:
        if self.signer is not None:
            self.signer.close()
            self.signer = None


class Schedule:
    def __init__(self, seed: int, root: Path) -> None:
        self.seed = seed
        self.rng = random.Random(seed)
        self.root = root
        self.clock = Clock()
        liar = self.rng.choice((None, None, 0, 1, 2, 3, 3, 3))
        self.world = World(self.rng, liar)
        self.procs: List[Proc] = []
        self.dbs: List[Path] = []
        self.released: Dict[Tuple[int, int, int, str], Dict[str, str]] = {}
        self.log: List[str] = []
        self.n_db = 0
        self.counts = {"released": 0, "copies": 0, "restarts": 0, "stops": 0, "advances": 0, "resumed": 0, "quarantined": 0}
        self.procs.append(Proc(self, self.new_db()))

    def new_db(self, src: Optional[Path] = None) -> Path:
        self.n_db += 1
        p = self.root / f"s{self.seed}_c{self.n_db}.db"
        if src is not None:
            shutil.copyfile(src, p)
        self.dbs.append(p)
        return p

    def note(self, text: str) -> None:
        self.log.append(text)

    # ---- what a caller is handed ------------------------------------------------------------
    def took(self, who: int, result: Any) -> None:
        votes = []
        if isinstance(result, m.SignedVote):
            votes.append(result)
        elif isinstance(result, tuple) and result and result[0] == "VOTE":
            votes.append(result[1])
        elif isinstance(result, tuple) and result and result[0] == "HEIGHT":
            self.counts["advances"] += 1
        elif isinstance(result, tuple) and len(result) == 2 and all(isinstance(x, int) for x in result):
            self.counts["advances"] += 1
        for v in votes:
            if not KEYS.verify_hex(KID, v.body_bytes(), v.sig_hex):
                raise Violation(f"p{who} was handed a vote with a bad signature: {v}")
            slot = (v.epoch, v.height, v.round_num, v.kind)
            seen = self.released.setdefault(slot, {})
            seen.setdefault(v.value, f"p{who}")
            self.counts["released"] += 1
            if len(seen) > 1:
                raise Violation(f"I2: two votes released for {slot}: {seen}")

    # ---- one random action -------------------------------------------------------------------
    def step(self) -> None:
        rng = self.rng
        live = [i for i, p in enumerate(self.procs) if p.signer is not None]
        r = rng.random()
        if r < 0.05 and self.world.inflight:
            self.world.land(rng.randrange(1, 4))
            self.note("land")
            return
        if DIRECTED:
            if self.directed_housekeeping(r):
                return
            r = 0.5 if r < 0.21 else r     # the undirected copy/restart branches are replaced by housekeeping
        if r < 0.09:
            w = self.world
            if w.down and rng.random() < 0.6:
                w.down = set()
            else:
                w.down = set(rng.sample(range(4), rng.choice((1, 1, 2, 2, 3))))
            self.note(f"down={sorted(w.down)}")
            return
        if r < 0.15 and len(self.procs) < 3 and self.dbs:
            # copy a database as it is on disk right now (the source may be open, pending, stopped)
            src = rng.choice(self.dbs)
            p = Proc(self, self.new_db(src))
            self.procs.append(p)
            self.counts["copies"] += 1
            q = p.signer is not None and p.signer.quarantined
            self.note(f"copy {src.name} -> p{len(self.procs) - 1} quarantined={q} resumed={getattr(p.signer, 'resumed_request', None)}")
            return
        if r < 0.21 and self.procs:
            i = rng.randrange(len(self.procs))
            p = self.procs[i]
            p.stop()
            p.open()
            self.counts["restarts"] += 1
            if p.signer is not None and getattr(p.signer, "resumed_request", False):
                self.counts["resumed"] += 1
            if p.signer is not None and p.signer.quarantined:
                self.counts["quarantined"] += 1
            self.note(f"restart p{i} quarantined={p.signer.quarantined if p.signer else None} "
                      f"resumed={getattr(p.signer, 'resumed_request', None)}")
            return
        if not live:
            if self.procs:
                self.procs[rng.randrange(len(self.procs))].open()
            return
        i = rng.choice(live)
        p = self.procs[i]
        s = p.signer
        if s.quarantined:
            if rng.random() < 0.5:
                p.stop()
                p.open()
            return
        # choose a stop point for this call now and then
        x = rng.random()
        if x < 0.05:
            p.fence.stop_at = rng.choice(("before", "during", "during", "after"))
        elif x < 0.07:
            p.keys.crash_on_own_sign = True
        what, call = self.natural_action(i, s) if DIRECTED and rng.random() < 0.8 else self.sign_action(i, s)
        try:
            self.took(i, call())
            p.streak = 0
            self.note(f"p{i} {what} -> ok")
        except ProcessEnds as exc:
            self.counts["stops"] += 1
            p.stop()
            p.open()
            self.note(f"p{i} {what} -> {exc}; reopened quarantined={p.signer.quarantined if p.signer else None} "
                      f"resumed={getattr(p.signer, 'resumed_request', None)}")
        except m.WitnessShortfall:
            p.streak += 1
            self.note(f"p{i} {what} -> shortfall")
        except m.QuarantineHalt:
            self.note(f"p{i} {what} -> quarantined")
        except m.SignerRejection as exc:
            self.note(f"p{i} {what} -> refused: {str(exc)[:50]}")
        finally:
            p.fence.stop_at = None
            p.keys.crash_on_own_sign = False

    def directed_housekeeping(self, r: float) -> bool:
        """Directed mode: keep two or three copies alive and close to each other. A copy that is
        quarantined, or has been refused eight times in a row, is replaced by a copy of the
        database with the most signed slots (or of any database), taken as it is right now."""
        rng = self.rng
        w = self.world
        if r < 0.075:
            if w.down and rng.random() < 0.7:
                w.down = set()
            else:
                w.down = set(rng.sample(range(4), rng.choice((1, 1, 1, 2))))
            self.note(f"down={sorted(w.down)}")
            return True
        dead = [i for i, p in enumerate(self.procs) if p.signer is None or p.signer.quarantined or p.streak >= 8]
        if r < 0.16 and (dead or len(self.procs) < 3):
            def n_slots(db: Path) -> int:
                c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
                try:
                    return c.execute("SELECT COUNT(*) FROM signed_slots").fetchone()[0] * 10 + \
                        c.execute("SELECT COUNT(*) FROM height_commits").fetchone()[0] * 10 + \
                        c.execute("SELECT COUNT(*) FROM precommit_intents WHERE resolved=0").fetchone()[0]
                finally:
                    c.close()
            src = max(self.dbs, key=n_slots) if rng.random() < 0.8 else rng.choice(self.dbs)
            newp = Proc(self, self.new_db(src))
            self.counts["copies"] += 1
            if dead and (len(self.procs) >= 3 or rng.random() < 0.5):
                i = rng.choice(dead)
                self.procs[i].stop()
                self.procs[i] = newp
            else:
                self.procs.append(newp)
                i = len(self.procs) - 1
            self.note(f"copy {src.name} -> p{i} quarantined={newp.signer.quarantined if newp.signer else None} "
                      f"resumed={getattr(newp.signer, 'resumed_request', None)}")
            return True
        if r < 0.185 and self.procs:
            i = rng.randrange(len(self.procs))
            p = self.procs[i]
            p.stop()
            p.open()
            self.counts["restarts"] += 1
            if p.signer is not None and getattr(p.signer, "resumed_request", False):
                self.counts["resumed"] += 1
            if p.signer is not None and p.signer.quarantined:
                self.counts["quarantined"] += 1
            self.note(f"restart p{i} quarantined={p.signer.quarantined if p.signer else None} "
                      f"resumed={getattr(p.signer, 'resumed_request', None)}")
            return True
        return False

    def natural_action(self, i: int, s: Any) -> Tuple[str, Any]:
        """What an honest node would ask next, given what this copy has signed."""
        rng = self.rng
        h = s.height
        if s.pending_attempt() is not None:
            return "settle", s.settle_pending
        if rng.random() < 0.07 and h < 6:
            cr = rng.randrange(0, 3)
            return f"advance h{h}", lambda: s.advance_height(cr, f"blk{h}", cert(h, cr, "PRECOMMIT", f"blk{h}"))
        rm = s.r_max_signed
        pv = s._lookup_slot(rm, "PREVOTE") if rm >= 0 else None
        pc = s._lookup_slot(rm, "PRECOMMIT") if rm >= 0 else None
        locked = s.locked_val if isinstance(s.locked_val, str) else None

        def clock(rnd: int, step: str) -> None:
            try:
                s.start_step_clock(h, rnd, step)
            except m.SignerRejection:
                pass
            self.clock.t += m.round_timeout(0.3, rnd) + 0.01

        if pv is not None and pc is None:
            rnd = rm
            if rng.random() < 0.6:
                value = pv[0] if pv[0] != "Nil" and rng.random() < 0.85 else rng.choice(("V", "W"))
                return (f"precommit h{h} r{rnd} {value}",
                        lambda: s.sign_precommit_and_lock(rnd, proposal(h, rnd, value, -1), cert(h, rnd, "PREVOTE", value)))

            def call() -> Any:
                clock(rnd, "PREVOTE")
                return s.sign_precommit_nil(rnd, m.TimeoutEvidence(rnd, "PREVOTE", self.clock.t))
            return f"precommit-nil h{h} r{rnd}", call
        rnd = max(rm + 1, s.min_new_signing_round, 0) if (pv is not None or rm < 0) else max(rm, 0)
        if rnd > 7:
            cr = rng.randrange(0, 3)
            return f"advance h{h}", lambda: s.advance_height(cr, f"blk{h}", cert(h, cr, "PRECOMMIT", f"blk{h}"))
        a = rng.random()
        value = rng.choice(("V", "W"))
        if a < 0.55:
            vr = -1
            if locked is not None and value != locked and rnd > s.locked_round and rng.random() < 0.8:
                vr = rng.randrange(s.locked_round, rnd)
            elif rnd > 0 and rng.random() < 0.2:
                vr = rng.randrange(-1, rnd)

            def call() -> Any:
                try:
                    s.start_step_clock(h, rnd, "PROPOSE")
                except m.SignerRejection:
                    pass
                return s.sign_prevote_value(rnd, proposal(h, rnd, value, vr))
            return f"prevote h{h} r{rnd} {value} vr={vr}", call
        if a < 0.8:
            def call() -> Any:
                clock(rnd, "PROPOSE")
                return s.sign_prevote_nil(rnd, m.TimeoutEvidence(rnd, "PROPOSE", self.clock.t))
            return f"prevote-nil h{h} r{rnd}", call
        return f"nil-rejected h{h} r{rnd} {value}", lambda: s.sign_prevote_nil_rejected(rnd, proposal(h, rnd, value, -1))

    def sign_action(self, i: int, s: Any) -> Tuple[str, Any]:
        """(description, call) for one random request to signer s."""
        rng = self.rng
        h = s.height
        if s.pending_attempt() is not None and rng.random() < 0.75:
            return "settle", s.settle_pending
        rm = max(s.r_max_signed, 0)
        rnd = min(5, max(0, rm + rng.choice((0, 0, 0, 1, 1, 1, 2, -1))))
        value = rng.choice(("V", "W"))
        vr = rng.randrange(-1, rnd) if rnd > 0 and rng.random() < 0.5 else -1
        a = rng.random()

        def clock(step: str, wait: bool) -> None:
            try:
                s.start_step_clock(h, rnd, step)
            except m.SignerRejection:
                pass
            if wait:
                self.clock.t += m.round_timeout(0.3, rnd) + 0.01

        if a < 0.24:
            def call() -> Any:
                clock("PROPOSE", False)
                return s.sign_prevote_value(rnd, proposal(h, rnd, value, vr))
            return f"prevote h{h} r{rnd} {value} vr={vr}", call
        if a < 0.36:
            def call() -> Any:
                clock("PROPOSE", True)
                return s.sign_prevote_nil(rnd, m.TimeoutEvidence(rnd, "PROPOSE", self.clock.t))
            return f"prevote-nil h{h} r{rnd}", call
        if a < 0.44:
            return (f"nil-rejected h{h} r{rnd} {value} vr={vr}",
                    lambda: s.sign_prevote_nil_rejected(rnd, proposal(h, rnd, value, vr)))
        if a < 0.68:
            return (f"precommit h{h} r{rnd} {value} vr={vr}",
                    lambda: s.sign_precommit_and_lock(rnd, proposal(h, rnd, value, vr), cert(h, rnd, "PREVOTE", value)))
        if a < 0.80:
            def call() -> Any:
                clock("PREVOTE", True)
                return s.sign_precommit_nil(rnd, m.TimeoutEvidence(rnd, "PREVOTE", self.clock.t))
            return f"precommit-nil h{h} r{rnd}", call
        if a < 0.94 and h < 3:
            cr = rng.randrange(0, 3)
            return f"advance h{h}", lambda: s.advance_height(cr, f"blk{h}", cert(h, cr, "PRECOMMIT", f"blk{h}"))
        return "settle", s.settle_pending

    # ---- the invariants ----------------------------------------------------------------------
    def check(self) -> None:
        w = self.world
        need = 3 - (1 if w.liar is not None else 0)
        by_seq: Dict[int, Tuple[bytes, str]] = {}
        slots: Dict[int, Tuple[Any, ...]] = {}
        commits: Dict[int, Tuple[str, str]] = {}
        for db in self.dbs:
            conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            try:
                rows = conn.execute("SELECT seq, epoch, height, round_num, kind, value, body_bytes, sig_hex, proposal_json "
                                    "FROM signed_slots ORDER BY seq").fetchall()
                hcs = conn.execute("SELECT height, value FROM height_commits ORDER BY height").fetchall()
            finally:
                conn.close()
            for seq, ep, h, rn, kind, val, body, sig, prop_json in rows:
                body = bytes(body)
                if not KEYS.verify_hex(KID, body, sig):
                    raise Violation(f"{db.name}: slot {seq} has a bad signature")
                if seq in by_seq and by_seq[seq][0] != body:
                    raise Violation(f"I1: sequence number {seq} holds two votes: {by_seq[seq][0]!r} ({by_seq[seq][1]}) "
                                    f"and {body!r} ({db.name})")
                by_seq.setdefault(seq, (body, db.name))
                slots.setdefault(seq, (ep, h, rn, kind, val, prop_json))
                seen = self.released.setdefault((ep, h, rn, kind), {})
                seen.setdefault(val, db.name)
                if len(seen) > 1:
                    raise Violation(f"I2: two votes for {(ep, h, rn, kind)}: {seen}")
                if not OLD:
                    backers = {wi for req, who in w.receipts.items() if req[0] == h and req[1] == seq
                               and req[5] == m.vote_digest(body) for wi in who}
                    if len(backers) < need:
                        raise Violation(f"I0: {db.name} slot {seq} was signed with receipts from {sorted(backers)} only")
            for h, val in hcs:
                if not OLD:
                    dg = m.advance_digest(ROSTER.domain, 1, h, val, 1, KID)
                    backers = {wi for req, who in w.receipts.items() if req[0] == h + 1 and req[5] == dg for wi in who}
                    if len(backers) < need:
                        raise Violation(f"I0: {db.name} left height {h} with receipts from {sorted(backers)} only")
                if h in commits and commits[h][0] != val:
                    raise Violation(f"I4: height {h} committed as {commits[h]} and as {val} ({db.name})")
                commits.setdefault(h, (val, db.name))
        # I3: the merged history
        last_h, r_max, lock = -1, -1, (-1, "Nil")
        prevoted: Dict[Tuple[int, int], str] = {}
        for seq in sorted(slots):
            ep, h, rn, kind, val, prop_json = slots[seq]
            if h < last_h:
                raise Violation(f"I3: slot {seq} is at height {h} after height {last_h}")
            if h > last_h:
                last_h, r_max, lock = h, -1, (-1, "Nil")
            if rn < r_max:
                raise Violation(f"I3: slot {seq} is in round {rn} after a vote in round {r_max} (height {h})")
            r_max = rn
            if kind == "PREVOTE":
                prevoted[(h, rn)] = val
                if val != "Nil" and lock[0] >= 0 and lock[1] != val:
                    prop = json.loads(prop_json) if prop_json else None
                    vr = prop["valid_round"] if prop else -1
                    if prop is None or prop.get("proof_qc") is None or not (lock[0] <= vr < rn):
                        raise Violation(f"I3: slot {seq} prevotes {val} in round {rn} against lock {lock} without proof (vr={vr})")
            else:
                if (h, rn) not in prevoted:
                    raise Violation(f"I3: slot {seq} precommits in round {rn} of height {h} with no own prevote there")
                if val != "Nil":
                    if rn <= lock[0]:
                        raise Violation(f"I3: slot {seq} locks {val} in round {rn}, not above lock {lock}")
                    pv = prevoted[(h, rn)]
                    free = lock[0] < 0 or lock[1] == val
                    if (free and pv not in ("Nil", val)) or (not free and pv != val):
                        raise Violation(f"I3: slot {seq} precommits {val} in round {rn} after prevoting {pv} (lock {lock})")
                    lock = (rn, val)

    def run(self, ops: int) -> None:
        try:
            for _ in range(ops):
                self.step()
                if self.rng.random() < 0.03:
                    self.world.land(1)
            # the end: every late request lands, every witness is up, everyone tries once more
            self.world.down = set()
            self.world.land(len(self.world.inflight))
            self.check()
        finally:
            for p in self.procs:
                p.stop()
            self.world.close()


def main() -> int:
    first, count = int(sys.argv[2]), int(sys.argv[3])
    total = {"released": 0, "copies": 0, "restarts": 0, "stops": 0, "advances": 0, "resumed": 0, "quarantined": 0,
             "backed": 0, "shortfall": 0, "late_landed": 0, "late_stored": 0}
    bad = 0
    with tempfile.TemporaryDirectory(dir=str(Path(__file__).resolve().parent)) as tmp:
        for seed in range(first, first + count):
            root = Path(tmp) / f"s{seed}"
            root.mkdir()
            sched = Schedule(seed, root)
            try:
                sched.run(OPS)
            except Violation as exc:
                bad += 1
                print(f"VIOLATION seed={seed} liar={sched.world.liar} profile={sched.world.profile}: {exc}")
                if not QUIET:
                    for line in sched.log[-60:]:
                        print("    " + line)
            for k in sched.counts:
                total[k] += sched.counts[k]
            for k in sched.world.stats:
                total[k] += sched.world.stats[k]
            shutil.rmtree(root, ignore_errors=True)
            if (seed - first + 1) % 250 == 0 and seed - first + 1 < count:
                print(f"progress: {seed - first + 1} schedules, violations={bad}, released={total['released']}", flush=True)
    print(f"schedules={count} seeds={first}..{first + count - 1} ops={OPS} old={OLD} rule27={RULE27} directed={DIRECTED} violations={bad} "
          f"totals={json.dumps(total, sort_keys=True)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Crash-recovery driver for P5 change 25. One process = one life of a signer. Started by
crash_matrix.py and cluster_crash_at_commit.py; written during the review of changes 24 to 26.

usage: python3 -I crash_driver.py <cfg.json>

cfg: module_dir (the directory holding run_p5_multiheight_testnet.py), sid, db, out, wit_dbs[4], eps[4], dead[idx...], ca, crt, key, ops[...],
     crash: {"at": op index, "point": name, "deliver": [witness indexes] or null} or null,
     recovery: true to build the client with O5.1 recovery (recovery=True); anchored endpoints carry
     anchor_generation in eps,
     controlled: true to deliver every ADVANCE to every witness (or every one in `only`), one after
     the other, each reply awaited, instead of the client's own round (which returns on three
     receipts and skips a witness still busy); a crash point's own `deliver` list is kept as it is

It opens a MultiHeightDurableSigner for `sid` against the REAL witness daemons (pinned mTLS),
runs `ops`, and kills itself with a real SIGKILL at the configured point. Every step is appended
(fsync) to `out` as one JSON line, so the parent sees what happened before the kill.
"""
from __future__ import annotations

import json
import os
import signal
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

cfg = json.loads(Path(sys.argv[1]).read_text())
sys.path.insert(0, cfg["module_dir"])
import run_p5_multiheight_testnet as m  # noqa: E402

SID: str = cfg["sid"]
OUT = open(cfg["out"], "a", buffering=1)


def log(**ev: Any) -> None:
    OUT.write(json.dumps(ev, sort_keys=True, default=str) + "\n")
    OUT.flush()
    os.fsync(OUT.fileno())


def kill_self(tag: str) -> None:
    log(event="kill", at=tag)
    os.kill(os.getpid(), signal.SIGKILL)
    time.sleep(10)


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


CLK = Clock()
DOMAIN = "woven.rec"
if "warp" in cfg:                                # a given roster (node-level probes); no epoch 2
    R1 = m.Roster(DOMAIN, 1, tuple(cfg["warp"]), tuple(cfg["weft"]))
    R2 = m.Roster(DOMAIN, 2, tuple(cfg["warp"]), tuple(cfg["weft"]))
else:
    R1 = m.Roster(DOMAIN, 1, (SID, "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
    R2 = m.Roster(DOMAIN, 2, (SID, "w2", "w3", "w5"), ("e1", "e2", "e3", "e5"))
ROSTERS = {1: R1, 2: R2}
KEYS = m.Ed25519Keyring(tuple(dict.fromkeys(R1.all_validators + R2.all_validators)))

# ---- instrumentation -------------------------------------------------------------------------
ARMED: Dict[str, Any] = {"point": None, "deliver": None, "seen_delete": False, "seen_pending_insert": False}


def witness_holds(digest: str) -> int:
    n = 0
    for p in cfg["wit_dbs"]:
        try:
            c = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=2.0)
            try:
                row = c.execute("SELECT op_digest FROM watermarks WHERE key_id=?", (SID,)).fetchone()
            finally:
                c.close()
            if row is not None and row[0] == digest:
                n += 1
        except sqlite3.Error:
            pass
    return n


_real_sign = KEYS.sign_hex


def sign_hook(vid: str, msg: bytes) -> str:
    if vid == SID and b'"type":"VOTE"' in msg:
        log(event="sign", body=msg.decode(), held=witness_holds(m.vote_digest(msg)))
    return _real_sign(vid, msg)


class Cur:
    def __init__(self, cur: sqlite3.Cursor) -> None:
        self._cur = cur

    def execute(self, sql: str, *a: Any) -> Any:
        before_sql(sql)
        r = self._cur.execute(sql, *a)
        after_sql(sql)
        return r

    def __getattr__(self, n: str) -> Any:
        return getattr(self._cur, n)


class Conn:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._c = conn

    def execute(self, sql: str, *a: Any) -> Any:
        before_sql(sql)
        r = self._c.execute(sql, *a)
        after_sql(sql)
        return r

    def cursor(self) -> Cur:
        return Cur(self._c.cursor())

    def __getattr__(self, n: str) -> Any:
        return getattr(self._c, n)


def before_sql(sql: str) -> None:
    pt = ARMED["point"]
    if pt == "pre_journal" and sql.startswith("INSERT INTO precommit_intents"):
        kill_self(pt)


def after_sql(sql: str) -> None:
    pt = ARMED["point"]
    if sql.startswith("INSERT INTO pending_requests"):
        ARMED["seen_pending_insert"] = True
    if sql.startswith("DELETE FROM pending_requests"):
        ARMED["seen_delete"] = True
    if pt is None:
        return
    if pt == "mid_journal_a" and sql.startswith("INSERT INTO precommit_intents"):
        kill_self(pt)
    if pt == "mid_journal_b" and sql.startswith("INSERT INTO pending_requests"):
        kill_self(pt)
    if pt == "post_journal" and sql == "COMMIT" and ARMED["seen_pending_insert"]:
        kill_self(pt)
    if pt == "mid_record_a" and (sql.startswith("INSERT INTO signed_slots") or sql.startswith("INSERT INTO height_commits")):
        kill_self(pt)
    if pt == "mid_record_b" and sql.startswith("DELETE FROM pending_requests"):
        kill_self(pt)
    if pt == "post_record" and sql == "COMMIT" and ARMED["seen_delete"]:
        kill_self(pt)


def make_fence() -> m.PinnedMTLSWitnessClient:
    eps = []
    for i, e in enumerate(cfg["eps"]):
        e = dict(e)
        if i in cfg.get("dead", []):
            e["port"] = cfg["dead_port"]          # nothing listens there: this witness is down
        eps.append(m.WitnessEndpoint(**e))
    fence = m.PinnedMTLSWitnessClient(tuple(eps), Path(cfg["ca"]), Path(cfg["crt"]), Path(cfg["key"]),
                                      **({"recovery": True} if cfg.get("recovery") else {}))
    real_rpc_all = fence._rpc_all

    def rpc_all(payload: Dict[str, Any], enough: Any = None, only: Any = None) -> List[Optional[Dict[str, Any]]]:
        if payload.get("op") != "ADVANCE":
            return real_rpc_all(payload, enough, only)
        log(event="advance_request", payload=payload, only=sorted(only) if only is not None else None)
        deliver = ARMED["deliver"]
        if deliver is None and cfg.get("controlled"):
            deliver = list(range(len(fence.endpoints)))      # controlled delivery: every witness, awaited
        if deliver is None:
            res = real_rpc_all(payload, enough, only)
        else:
            res = [None] * len(fence.endpoints)
            for i in deliver:                      # one after the other, so the count is exact
                if only is None or i in only:
                    res[i] = fence.rpc_one(fence.endpoints[i], payload)
        log(event="advance_replies", ok=[r is not None for r in res])
        if ARMED["point"] == "wit":
            kill_self("wit:" + ",".join(str(i) for i in (deliver or [])))
        return res

    fence._rpc_all = rpc_all                      # type: ignore[method-assign]
    return fence


# ---- consensus material ----------------------------------------------------------------------
def qc(roster: m.Roster, h: int, r: int, kind: str, value: str) -> m.QuorumCert:
    votes = []
    for vid in tuple(v for v in roster.warp if v != SID)[:3] + tuple(v for v in roster.weft if v != SID)[:3]:
        u = m.SignedVote(roster.domain, roster.epoch, h, r, kind, value, vid, "")
        votes.append(m.SignedVote(roster.domain, roster.epoch, h, r, kind, value, vid, _real_sign(vid, u.body_bytes())))
    return m.QuorumCert(roster.domain, roster.epoch, h, r, kind, value, tuple(votes))


def proposal(roster: m.Roster, h: int, r: int, value: str, vr: int = -1, proof: Optional[m.QuorumCert] = None) -> m.SignedProposal:
    who = roster.scheduled_proposer(h, r)
    u = m.SignedProposal(roster.domain, roster.epoch, h, r, value, vr, proof, who, "")
    return m.SignedProposal(roster.domain, roster.epoch, h, r, value, vr, proof, who, _real_sign(who, u.body_bytes()))


SKIP = {"n": 0}
FAILS = {"n": 0}


def next_round(s: m.MultiHeightDurableSigner) -> int:
    r = max(s.r_max_signed + 1, s.min_new_signing_round, 0) + SKIP["n"]
    SKIP["n"] = 0
    return r


def do_op(s: m.MultiHeightDurableSigner, op: str) -> Any:
    name, _, arg = op.partition(":")
    h, roster = s.height, s.roster
    if name == "skip":
        SKIP["n"] = int(arg)
        return "ok"
    if name == "settle":
        what, res, lock_qc = s.settle_pending()
        return [what, res.to_dict() if what == "VOTE" else list(res), lock_qc is not None]
    if name == "nilpv":
        r = next_round(s)
        s.start_step_clock(h, r, "PROPOSE")
        CLK.t += m.round_timeout(0.3, r) + 0.01
        return s.sign_prevote_nil(r, m.TimeoutEvidence(r, "PROPOSE", CLK.t)).to_dict()
    if name == "valpv":
        r = next_round(s)
        s.start_step_clock(h, r, "PROPOSE")
        return s.sign_prevote_value(r, proposal(roster, h, r, arg)).to_dict()
    if name == "valpv_unlock":                    # a proposal for another value with the proof that releases the lock
        r = next_round(s)
        vr = s.locked_round if s.locked_round >= 0 else 0
        if r <= vr:
            r = vr + 1
        s.start_step_clock(h, r, "PROPOSE")
        return s.sign_prevote_value(r, proposal(roster, h, r, arg, vr, qc(roster, h, vr, "PREVOTE", arg))).to_dict()
    if name == "nilpc":
        r = s.r_max_signed
        s.start_step_clock(h, r, "PREVOTE")
        CLK.t += m.round_timeout(0.3, r) + 0.01
        return s.sign_precommit_nil(r, m.TimeoutEvidence(r, "PREVOTE", CLK.t)).to_dict()
    if name == "lockpc":
        r = s.r_max_signed
        row = s._conn.execute(
            "SELECT value, proposal_json FROM signed_slots WHERE height=? AND round_num=? AND kind='PREVOTE'", (h, r)).fetchone()
        prop = m.SignedProposal.from_dict(json.loads(row[1]))
        return s.sign_precommit_and_lock(r, prop, qc(roster, h, r, "PREVOTE", row[0])).to_dict()
    if name == "height":
        return list(s.advance_height(0, arg, qc(roster, h, 0, "PRECOMMIT", arg)))
    raise ValueError(op)


def db_state(s: m.MultiHeightDurableSigner) -> Dict[str, Any]:
    c = s._conn
    return {
        "slots": c.execute("SELECT seq, epoch, height, round_num, kind, value FROM signed_slots ORDER BY seq").fetchall(),
        "journal": c.execute("SELECT intent_id, op, height, seq, max_round, lock_round, lock_val, op_digest FROM pending_requests").fetchall(),
        "unresolved": c.execute("SELECT intent_id FROM precommit_intents WHERE resolved=0").fetchall(),
        "heights": c.execute("SELECT height, epoch, value, next_epoch FROM height_commits ORDER BY height").fetchall(),
    }


def main() -> int:
    KEYS.sign_hex = sign_hook                     # type: ignore[method-assign]
    fence = make_fence()

    def make() -> m.MultiHeightDurableSigner:
        return m.MultiHeightDurableSigner(SID, 1, ROSTERS, KEYS, Path(cfg["db"]), fence, timeout_duration_s=0.3, clock=CLK,
                                          **({"bootstrap_registration": True} if cfg.get("registration") else {}))

    t0 = time.monotonic()
    s = m.open_signer_when_witnesses_answer(make, retry_s=0.1, give_up_at=time.monotonic() + float(cfg.get("open_wait_s", 0.0)))
    log(event="open", quarantined=s.quarantined, undecided=s.continuity_undecided, resumed=s.resumed_request,
        pending=s.pending_attempt(), height=s.height, epoch=s.epoch, r_max=s.r_max_signed, min_new=s.min_new_signing_round,
        locked=[str(s.locked_val), s.locked_round], waits=s.startup_waits, open_ms=round((time.monotonic() - t0) * 1000),
        state=db_state(s), wait_diag=getattr(s, "recovery_wait_diagnostic", None),
        recovery_resumed=getattr(s, "recovery_resumed_diagnostic", None))
    if s.quarantined:
        s.close()
        return 3
    s._conn = Conn(s._conn)                       # type: ignore[assignment]
    crash = cfg.get("crash") or {}

    def expand() -> Any:
        """ops, with "workload:N" replaced by N operations of an endless honest cycle (0: for ever)."""
        for op in cfg["ops"]:
            if not op.startswith("workload:"):
                yield op
                continue
            n, done = int(op.split(":")[1]), 0
            while True:
                hh = s.height
                value = f"V{hh}|next_epoch=2" if hh == 1 else f"V{hh}"
                for step in ("nilpv", "nilpc", f"valpv_unlock:{value}", "lockpc", "skip:2", "nilpv", f"height:{value}"):
                    yield step
                    done += 1
                    if n and done >= n:
                        return

    log(event="ready")
    for i, op in enumerate(expand()):
        if crash and crash.get("at") == i:
            ARMED["point"], ARMED["deliver"] = crash.get("point"), crash.get("deliver")
            ARMED["seen_delete"] = ARMED["seen_pending_insert"] = False
        try:
            res = do_op(s, op)
            FAILS["n"] = 0
            log(event="op", i=i, op=op, result=res, pending=s.pending_attempt())
        except m.WitnessShortfall as exc:
            FAILS["n"] += 1
            if FAILS["n"] > 30:
                log(event="giving_up", why="30 operations in a row refused")
                s.close()
                return 4
            time.sleep(0.05)
            log(event="op", i=i, op=op, shortfall=str(exc), pending=s.pending_attempt())
        except m.SignerRejection as exc:
            log(event="op", i=i, op=op, rejected=str(exc), pending=s.pending_attempt())
        except m.QuarantineHalt as exc:
            log(event="op", i=i, op=op, quarantine=str(exc))
        if crash and crash.get("at") == i:
            ARMED["point"], ARMED["deliver"] = None, None
    log(event="end", height=s.height, epoch=s.epoch, r_max=s.r_max_signed, locked=[str(s.locked_val), s.locked_round],
        pending=s.pending_attempt(), state=db_state(s))
    s.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

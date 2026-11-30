#!/usr/bin/env python3
"""O5.1 regression tests, written before the implementation (owner's instruction of 2026-11-27).

The rule (docs/superpowers/specs/2026-11-26-o5-1-recovery-design.md): a signer that recorded R,
journalled its next request J and finds R, R, J and one silent witness at start-up may authorise a
recovery. It applies J at the two R-holders only while they still hold exactly R (or answers for
an exact J already held), and starts only on three exact receipts for J. These tests fix the
interface named in that document's section "The interface the regression tests fix". They run
four real anchored witness processes (change 36) and the real client and signer of validator w1.
They capture the authorisation, the recovery writes, the receipts, the durable witness state
(anchor files) and every signature the signer emits.

Groups (the owner's list):
  1. RecoverWithOneWitnessDownTest: A and B hold R, C holds J, D stays down.
  2. IneligibleClientTest, ForgedRecoverTest: one input varied at a time; zero recovery writes.
  3. RecipientRecheckTest: A moves to a competing op or a newer state before the delayed apply;
     an exact J already held is a replay that leaves A's anchor counter unchanged.
  4. ThreeReceiptsTest: two valid receipts plus a bad third wait; a valid third resumes.
  5. CrashBoundaryTest: real SIGKILL before the first apply, after it, after both; restart with D
     down.
  6. CrossGenerationTest: two live copies across A's re-enrolment, delayed old-generation receipt,
     delayed apply; NoConflict over emitted signatures, SignedBacked for each copy.
  MutationControlTest: the recipient-check and two-receipt mutations (and the challenge-TTL bound)
  must make their target tests fail; the unmutated code must pass them.

On change 36 (064ace2) there is no O5.1 interface and the suite fails: test_the_interface_exists
lists what is missing, and the recovery test fails after its setup reached the R, R, J, silent
wait. Every negative case also runs a positive half (or needs the interface), so none passes on
code that never recovers. The suite is not in CI until O5.1 is promoted.

    python3 -I verification/test_p5_recovery_o5_1.py                     # this code
    O51_MODULE_DIR=<dir> python3 -I verification/test_p5_recovery_o5_1.py # a runner elsewhere
The test oracle (docs/research/probes/recovery-o5-1/oracle.py) builds a runner with the interface
in a temporary directory, to show the tests pass on a correct implementation and catch both
mutations. It is not the implementation.
"""
from __future__ import annotations

import inspect
import json
import os
import shutil
import signal
import socketserver
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
MODULE_DIR = Path(os.environ.get("O51_MODULE_DIR") or HERE).resolve()
sys.path.insert(0, str(MODULE_DIR))
import run_p5_multiheight_testnet as m  # noqa: E402

VIDS = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
ROSTER = m.Roster("woven.p5", 1, VIDS[:4], VIDS[4:])
KID = "w1"
A, B, C, D = "wit1", "wit2", "wit3", "wit4"
WITS = (A, B, C, D)

REQUIRED_NAMES = ("RECOVERY_RECEIPTS_NEEDED", "RECOVERY_CHALLENGE_TTL_S", "recovery_nonce",
                  "recovery_successor_ok", "recovery_recipient_accepts")
CLIENT_TAKES_RECOVERY = "recovery" in inspect.signature(m.PinnedMTLSWitnessClient.__init__).parameters
MISSING = [n for n in REQUIRED_NAMES if not hasattr(m, n)] + \
          ([] if CLIENT_TAKES_RECOVERY else ["PinnedMTLSWitnessClient(..., recovery=...)"])


def sd(state: Tuple[Any, ...]) -> str:
    return m.witness_state_digest(KID, *state)


def loads(raw: Optional[bytes]) -> Optional[Dict[str, Any]]:
    try:
        r = json.loads(raw.decode("utf-8")) if raw else None
        return r if isinstance(r, dict) else None
    except Exception:
        return None


def error_of(raw: Optional[bytes]) -> Optional[str]:
    r = loads(raw)
    return None if r is None or r.get("ok") is not False else r.get("error")


class ManualClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def instrument(c: "m.PinnedMTLSWitnessClient", tag: str, sink: Callable[[Dict[str, Any]], None],
               xhooks: Dict[Tuple[str, str, str], Callable], rhooks: Dict[Tuple[str, str], Callable]) -> None:
    """Record every exchange the client makes (request, raw reply, times) and let a test hook an
    exchange (by tag, op and witness) or a whole _rpc_all round (by tag and op). rpc_one and the
    client's own logic stay the real ones: only the wire (_exchange) and the round are wrapped."""
    real_x, real_r = c._exchange, c._rpc_all

    def exchange(ep: "m.WitnessEndpoint", payload: Dict[str, Any]) -> Optional[bytes]:
        op = str(payload.get("op"))
        ev: Dict[str, Any] = {"tag": tag, "op": op, "w": ep.witness_id, "nonce": payload.get("nonce"),
                              "req": json.loads(json.dumps(payload)), "t0": time.monotonic()}
        hook = xhooks.get((tag, op, ep.witness_id))
        raw = hook(ep, payload, lambda: real_x(ep, payload)) if hook is not None else real_x(ep, payload)
        ev.update(t1=time.monotonic(), raw=raw, resp=loads(raw))
        sink(ev)
        return raw

    def rpc_all(payload: Dict[str, Any], enough: Any = None, only: Any = None) -> List[Optional[Dict[str, Any]]]:
        hook = rhooks.get((tag, str(payload.get("op"))))
        if hook is not None:
            return hook(c, payload, enough, only, real_r)
        return real_r(payload, enough, only)

    c._exchange = exchange                       # type: ignore[method-assign]
    c._rpc_all = rpc_all                         # type: ignore[method-assign]


class LiarWitness:
    """A faulty witness on a real witness's port, certificate and signing key: it answers every
    QUERY with `answer` (bound to the query's nonce, at its pinned generation) and gives a receipt
    for every ADVANCE, storing nothing. `answer` may be changed while it runs."""

    def __init__(self, rig: "m.TestnetRig", w: str, answer: Tuple[Any, ...]) -> None:
        self.answer = answer
        key, crt, _ = rig.pki.witness_certs[w]
        seed, gen = rig.witness_seed(w), rig.wit_gens[w]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        ctx.load_verify_locations(cafile=str(rig.pki.ca_crt))
        ctx.verify_mode = ssl.CERT_REQUIRED
        liar = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                try:
                    s = ctx.wrap_socket(self.request, server_side=True)
                    buf = b""
                    while not buf.endswith(b"\n"):
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    req = json.loads(buf.decode())
                    op = req.get("op")
                    if op == "PING":
                        resp: Dict[str, Any] = {"ok": True, "witness_id": w}
                    elif op == "ADVANCE":
                        t = (req["height"], req["seq"], req["max_round"], req["lock_round"], req["lock_val"], req["op_digest"])
                        resp = m.sign_witness_receipt(seed, w, req["key_id"], t, generation=gen, counter=9)
                    elif op == "QUERY":
                        resp = m.sign_witness_receipt(seed, w, req.get("key_id", ""), liar.answer, generation=gen,
                                                      counter=9, nonce=req.get("nonce"))
                    else:
                        resp = {"ok": False, "error": "unknown_op"}
                    s.sendall((json.dumps(resp) + "\n").encode())
                    s.close()
                except Exception:
                    return

        class Srv(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.srv = Srv(("127.0.0.1", rig.wit_ports[w]), Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


class SentinelTest(unittest.TestCase):
    def test_the_interface_exists(self) -> None:
        self.assertEqual(MISSING, [], f"no O5.1 interface in {m.__file__}: missing {MISSING}")


class PureInterfaceTest(unittest.TestCase):
    def setUp(self) -> None:
        if MISSING:
            self.fail(f"O5.1 interface missing: {MISSING}")

    R = (0, 2, 0, -1, "Nil", "a" * 64)
    J = (0, 3, 1, -1, "Nil", "b" * 64)

    def test_three_receipts_and_a_challenge_shorter_than_the_quiet_period(self) -> None:
        self.assertEqual(m.RECOVERY_RECEIPTS_NEEDED, 3)
        self.assertGreater(m.RECOVERY_CHALLENGE_TTL_S, 0)
        self.assertLess(m.RECOVERY_CHALLENGE_TTL_S, m.ANCHOR_REENROLL_QUIET_S,
                        "the cross-generation bound: a challenge must expire before a re-enrolled witness can be seeded")

    def test_the_nonce_binds_key_challenges_and_both_states(self) -> None:
        ch = {A: "1" * 64, B: "2" * 64}
        n = m.recovery_nonce(KID, ch, sd(self.R), sd(self.J))
        self.assertTrue(m._is_hex64(n))
        self.assertEqual(n, m.recovery_nonce(KID, {B: "2" * 64, A: "1" * 64}, sd(self.R), sd(self.J)))
        for other in (m.recovery_nonce("w2", ch, sd(self.R), sd(self.J)),
                      m.recovery_nonce(KID, {A: "3" * 64, B: "2" * 64}, sd(self.R), sd(self.J)),
                      m.recovery_nonce(KID, {A: "1" * 64, B: "3" * 64}, sd(self.R), sd(self.J)),
                      m.recovery_nonce(KID, {A: "1" * 64, C: "2" * 64}, sd(self.R), sd(self.J)),
                      m.recovery_nonce(KID, ch, sd(self.J), sd(self.J)),
                      m.recovery_nonce(KID, ch, sd(self.R), sd(self.R))):
            self.assertNotEqual(n, other)

    def test_successor(self) -> None:
        ok = m.recovery_successor_ok
        self.assertTrue(ok(self.R, self.J))                                  # a vote: seq + 1
        self.assertTrue(ok(self.R, (1, 2, -1, -1, "Nil", "c" * 64)))         # a height advance: h + 1
        self.assertFalse(ok(self.R, self.R))
        self.assertFalse(ok(self.R, (0, 4, 1, -1, "Nil", "b" * 64)))         # seq + 2
        self.assertFalse(ok(self.R, (1, 3, 1, -1, "Nil", "b" * 64)))         # both
        self.assertFalse(ok(self.R, (0, 1, 1, -1, "Nil", "b" * 64)))         # behind
        self.assertFalse(ok(self.R, (0, 3, 1, -1, "Nil", "B" * 64)))         # not storable
        self.assertFalse(ok(self.R, (0, 3, 1, -1, "Nil")))                   # malformed

    def test_the_recipient_decision(self) -> None:
        f = m.recovery_recipient_accepts
        self.assertEqual(f("r", "r", "j"), "apply")
        self.assertEqual(f("j", "r", "j"), "replay")
        self.assertEqual(f("k", "r", "j"), "refuse")
        self.assertEqual(f(None, "r", "j"), "refuse")


class RecoveryRig(unittest.TestCase):
    """Four real anchored witness daemons, an observer client, instrumented clients and signers."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.rig = m.TestnetRig(self.root / "rig", VIDS, anchored=True)
        self.rig.start_witnesses()
        self.lock = threading.Lock()
        self.events: List[Dict[str, Any]] = []
        self.sigs: List[Dict[str, Any]] = []
        self.xhooks: Dict[Tuple[str, str, str], Callable] = {}
        self.rhooks: Dict[Tuple[str, str], Callable] = {}
        self.liars: Dict[str, LiarWitness] = {}
        self.signers: List[Any] = []
        self.clock = ManualClock()
        self.releases: List[threading.Event] = []
        self.obs = self.make_client(False, "observer")

    def tearDown(self) -> None:
        for ev in self.releases:
            ev.set()
        for s in self.signers:
            try:
                s.close()
            except Exception:
                pass
        for x in self.liars.values():
            x.close()
        self.rig.stop_all()
        self._tmp.cleanup()

    def need_interface(self) -> None:
        if MISSING:
            self.fail(f"O5.1 interface missing: {MISSING}")

    # --- clients and signers -------------------------------------------------------------------
    def sink(self, ev: Dict[str, Any]) -> None:
        with self.lock:
            self.events.append(ev)

    def make_client(self, recovery: bool, tag: str, eps: Optional[List[Dict[str, Any]]] = None,
                    vid: str = KID) -> "m.PinnedMTLSWitnessClient":
        key, crt, _ = self.rig.pki.validator_certs[vid]
        kw = {"recovery": True} if recovery and CLIENT_TAKES_RECOVERY else {}
        c = m.PinnedMTLSWitnessClient(tuple(m.WitnessEndpoint(**e) for e in (eps or self.rig.eps)), self.rig.pki.ca_crt,
                                      crt, key, **kw)
        instrument(c, tag, self.sink, self.xhooks, self.rhooks)
        return c

    def keyring(self, tag: str) -> "m.Ed25519Keyring":
        kr = m.Ed25519Keyring(VIDS)
        real = kr.sign_hex

        def sign_hex(vid: str, msg: bytes) -> str:
            rec = self.sig_record(tag, msg)
            with self.lock:
                self.sigs.append(rec)
            return real(vid, msg)

        kr.sign_hex = sign_hex                   # type: ignore[method-assign]
        return kr

    def open_signer(self, db: str, tag: str, client: "m.PinnedMTLSWitnessClient",
                    clock: Optional[ManualClock] = None) -> "m.MultiHeightDurableSigner":
        s = m.MultiHeightDurableSigner(KID, 1, {1: ROSTER}, self.keyring(tag), self.root / db, client,
                                       timeout_duration_s=0.3, clock=clock or self.clock, bootstrap_registration=True)
        self.signers.append(s)
        return s

    def close(self, s: "m.MultiHeightDurableSigner") -> None:
        s.close()
        self.signers.remove(s)

    @staticmethod
    def starts(s: "m.MultiHeightDurableSigner") -> str:
        if not s.quarantined:
            return "started"
        return "waits" if s.continuity_undecided else "quarantined"

    # --- witnesses -----------------------------------------------------------------------------
    def ep(self, c: "m.PinnedMTLSWitnessClient", w: str) -> "m.WitnessEndpoint":
        return next(e for e in c.endpoints if e.witness_id == w)

    def idx(self, c: "m.PinnedMTLSWitnessClient", w: str) -> int:
        return next(i for i, e in enumerate(c.endpoints) if e.witness_id == w)

    def stop(self, w: str) -> None:
        if w in self.liars:
            self.liars.pop(w).close()
            return
        p = self.rig.wit_procs.pop(w)
        p.terminate()
        p.wait(timeout=5)

    def start(self, w: str) -> None:
        self.rig.wit_procs[w] = subprocess.Popen([sys.executable, m.__file__, "--witness", str(self.rig.root / f"cfg_{w}.json")])
        deadline = time.monotonic() + 10
        while self.obs.rpc_one(self.ep(self.obs, w), {"op": "PING"}, verify_sig=False) is None:
            self.assertLess(time.monotonic(), deadline, f"{w} did not come back")
            time.sleep(0.05)

    def only(self, *up: str) -> None:
        for w in WITS:
            running = w in self.rig.wit_procs or w in self.liars
            if w in up and not running:
                self.start(w)
            elif w not in up and running:
                self.stop(w)

    def liar(self, w: str, answer: Tuple[Any, ...]) -> LiarWitness:
        self.stop(w)
        self.liars[w] = LiarWitness(self.rig, w, answer)
        return self.liars[w]

    def reenroll(self, w: str) -> None:
        self.rig.reenroll_witness(w, wait_quiet=True)
        self.obs = self.make_client(False, "observer")

    def query(self, w: str) -> Optional[Dict[str, Any]]:
        return self.obs.rpc_one(self.ep(self.obs, w), {"op": "QUERY", "key_id": KID})

    def held(self, w: str) -> Tuple[Any, ...]:
        r = self.query(w)
        self.assertIsNotNone(r, f"{w} gave no answer")
        return tuple(m.receipt_states(r)[1:])

    def anchor_rec(self, w: str) -> Optional[Dict[str, Any]]:
        """The durable state: witness w's anchor record for the key (read from its anchor file)."""
        doc = json.loads(self.rig.anchor_path(w).read_text(encoding="utf-8"))
        return doc["keys"].get(KID)

    def assert_anchor_at(self, w: str, state: Tuple[Any, ...], msg: str = "") -> Dict[str, Any]:
        rec = self.anchor_rec(w)
        self.assertIsNotNone(rec, f"{w} anchors nothing for {KID} {msg}")
        assert rec is not None
        self.assertEqual((rec["h"], rec["seq"], rec["sd"]), (state[0], state[1], sd(state)),
                         f"{w}'s anchor is not at {state} {msg}")
        return rec

    def advance(self, w: str, state: Tuple[Any, ...]) -> Optional[Dict[str, Any]]:
        h, seq, mr, lr, lv, d = state
        return self.obs.rpc_one(self.ep(self.obs, w), {"op": "ADVANCE", "v": m.WITNESS_PROTOCOL, "key_id": KID, "height": h,
                                                         "seq": seq, "max_round": mr, "lock_round": lr, "lock_val": lv,
                                                         "op_digest": d})

    def settle(self, seq: int) -> None:
        """Bring every witness level with the request at `seq` (a signer returns on three receipts)."""
        answers = {w: self.query(w) for w in WITS}
        src = next(r for r in answers.values() if r is not None and r.get("max_seq") == seq and not r.get("anchored_only"))
        state = tuple(m.receipt_states(src)[1:])
        for w, r in answers.items():
            if r is None or r.get("max_seq") != seq:
                self.advance(w, state)
        deadline = time.monotonic() + 5
        while any((self.query(w) or {}).get("max_seq") != seq for w in WITS):
            self.assertLess(time.monotonic(), deadline, "witnesses not level")
            time.sleep(0.05)

    # --- signatures ----------------------------------------------------------------------------
    def db_row(self, w: str) -> Optional[Tuple[int, int, str]]:
        p = self.rig.root / f"{w}.db"
        if not p.exists():
            return None
        c = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5.0)
        try:
            row = c.execute("SELECT height, max_seq, op_digest FROM watermarks WHERE key_id=?", (KID,)).fetchone()
        except sqlite3.Error:
            row = None
        finally:
            c.close()
        return None if row is None else (int(row[0]), int(row[1]), str(row[2]))

    def sig_record(self, tag: str, msg: bytes) -> Dict[str, Any]:
        """One emitted signature: which copy, the vote, its digest, which honest witnesses' databases
        held that digest when it was signed, and the (height, seq) they hold it at."""
        body = json.loads(msg.decode("utf-8"))
        digest = m.vote_digest(msg) if body.get("type") == "VOTE" else None
        rows = {w: self.db_row(w) for w in WITS if w not in self.liars}
        holders = sorted(w for w, r in rows.items() if r is not None and digest is not None and r[2] == digest)
        hs = next(((rows[w][0], rows[w][1]) for w in holders), None)
        return {"tag": tag, "body": body, "digest": digest, "holders": holders, "hs": hs, "liars": sorted(self.liars)}

    def sigs_of(self, tag: str) -> List[Dict[str, Any]]:
        return [x for x in self.sigs if x["tag"] == tag]

    def assert_no_conflict(self) -> None:
        """NoConflict over every emitted signature: one digest per (height, seq), one value per vote slot."""
        by_hs: Dict[Any, set] = {}
        by_slot: Dict[Any, set] = {}
        for x in self.sigs:
            if x["hs"] is not None:
                by_hs.setdefault(tuple(x["hs"]), set()).add(x["digest"])
            b = x["body"]
            if b.get("type") == "VOTE":
                by_slot.setdefault((b["epoch"], b["height"], b["round"], b["kind"]), set()).add(b["value"])
        for k, v in by_hs.items():
            self.assertEqual(len(v), 1, f"NoConflict: two operations signed at (height, seq) {k}: {v}; all: {self.sigs}")
        for k, v in by_slot.items():
            self.assertEqual(len(v), 1, f"NoConflict: two values signed for {k}: {v}")

    def assert_signed_backed(self) -> None:
        """SignedBacked for each copy: every signature was made while at least three witnesses,
        less the faulty ones present, held its digest in their databases."""
        for x in self.sigs:
            self.assertGreaterEqual(len(x["holders"]), 3 - len(x["liars"]),
                                    f"SignedBacked: {x['tag']} signed {x['body']} with only {x['holders']} honest holders")

    # --- the scenario --------------------------------------------------------------------------
    def make_r_j(self, c_first: Optional[Tuple[Any, ...]] = None, clone: Optional[str] = None) -> Tuple[Tuple[Any, ...], Tuple[Any, ...]]:
        """R = seq 2 (a Nil round 0) on all four witnesses; J = the round-1 Nil prevote, journalled
        and sent while only C is up. Afterwards A, B and C are up and D is down. With c_first, C was
        sent that state first (so it does not take J). With clone, the signer's database is copied
        at R, before J is journalled (a second copy of the key)."""
        s = self.open_signer("w1.db", "setup", self.make_client(False, "setup"))
        self.assertEqual(self.starts(s), "started")
        s.start_step_clock(0, 0, "PROPOSE")
        self.clock.t += m.round_timeout(0.3, 0)
        s.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", self.clock.t))
        s.start_step_clock(0, 0, "PREVOTE")
        self.clock.t += m.round_timeout(0.3, 0)
        s.sign_precommit_nil(0, m.TimeoutEvidence(0, "PREVOTE", self.clock.t))
        self.settle(2)
        R = self.held(A)
        for w in (B, C, D):
            self.assertEqual(self.held(w), R, f"{w} not at R")
        if clone is not None:
            shutil.copyfile(self.root / "w1.db", self.root / clone)
        if c_first is not None:
            self.assertIsNotNone(self.advance(C, c_first), "C did not take its first state")
        self.only(C)
        s.start_step_clock(0, 1, "PROPOSE")
        self.clock.t += m.round_timeout(0.3, 1)
        with self.assertRaises(m.WitnessShortfall):
            s.sign_prevote_nil(1, m.TimeoutEvidence(1, "PROPOSE", self.clock.t))
        rows = s._conn.execute("SELECT op, height, seq, max_round, lock_round, lock_val, op_digest, payload_json "
                               "FROM pending_requests").fetchall()
        self.assertEqual(len(rows), 1, "J is journalled")
        J = tuple(rows[0][1:7])
        self.journal_body_hex = json.loads(rows[0][7])["body_hex"]
        self.close(s)
        self.only(A, B, C)
        self.assert_anchor_at(A, R)
        self.assert_anchor_at(B, R)
        self.assert_anchor_at(C, c_first if c_first is not None else J)
        self.assert_anchor_at(D, R, "(down)")
        return R, J

    def k_state(self, R: Tuple[Any, ...], J: Tuple[Any, ...]) -> Tuple[Any, ...]:
        """A competing operation at J's sequence number (another round, another digest)."""
        return (J[0], J[1], J[2] + 1, J[3], J[4], "c" * 64)

    def ops(self, tag: str, *names: str) -> List[Dict[str, Any]]:
        return [e for e in self.events if e["tag"] == tag and e["op"] in names]

    def recovery_traffic(self, tag: str) -> List[Dict[str, Any]]:
        return self.ops(tag, "RECOVER_CHALLENGE", "RECOVER")

    def assert_no_recovery(self, tag: str) -> None:
        self.assertEqual([(e["op"], e["w"]) for e in self.recovery_traffic(tag)], [], f"{tag} sent recovery traffic")

    def resumes_exactly_j(self, s: "m.MultiHeightDurableSigner", tag: str, J: Tuple[Any, ...]) -> None:
        """The signer resumed J as its pending request and signs exactly the journalled bytes, once."""
        self.assertTrue(s.resumed_request, "J is resumed")
        self.assertEqual(tuple(s.pending_attempt()), tuple(J[:5]))
        before = len(self.sigs_of(tag))
        what, res, _ = s.settle_pending()
        self.assertEqual(what, "VOTE")
        self.assertEqual(res.body_bytes().hex(), self.journal_body_hex, "the signed vote is the journalled one")
        got = self.sigs_of(tag)[before:]
        self.assertEqual(len(got), 1, "one signature")
        self.assertEqual(got[0]["digest"], J[5])


# =============================================================================
# 1. Recover with one witness down
# =============================================================================
class RecoverWithOneWitnessDownTest(RecoveryRig):
    def test_r_r_j_with_d_down_recovers_the_exact_j(self) -> None:
        R, J = self.make_r_j()
        c_before = self.anchor_rec(C)
        d_before = self.anchor_rec(D)
        s = self.open_signer("w1.db", "copy1", self.make_client(True, "copy1"))
        self.assertEqual(self.starts(s), "started",
                         f"R, R, J with D down must recover; got {self.starts(s)}: {getattr(s, 'recovery_wait_diagnostic', None)}")
        self.need_interface()
        # Authorisation: two challenges, then the three nonce-bound answers, all before any write.
        chal = self.ops("copy1", "RECOVER_CHALLENGE")
        self.assertEqual(sorted(e["w"] for e in chal), [A, B], "challenges from the two R-holders only")
        challenges = {e["w"]: e["resp"]["challenge"] for e in chal}
        nonce = m.recovery_nonce(KID, challenges, sd(R), sd(J))
        auth = [e for e in self.ops("copy1", "QUERY") if e["nonce"] == nonce]
        self.assertEqual(sorted(e["w"] for e in auth), [A, B, C], "authorisation from the three answering witnesses")
        rec = self.ops("copy1", "RECOVER")
        self.assertEqual(sorted(e["w"] for e in rec), [A, B], "recovery writes to A and B only")
        self.assertLessEqual(max(e["t1"] for e in auth), min(e["t0"] for e in rec), "authorisation precedes both writes")
        self.assertLessEqual(max(e["t1"] for e in chal), min(e["t0"] for e in auth))
        for e in rec:
            self.assertEqual(e["req"]["challenges"], challenges)
            self.assertEqual([tuple(e["req"]["recorded"]), tuple(e["req"]["journalled"])], [R, J])
            self.assertEqual(sorted(a["sig_hex"] for a in e["req"]["answers"]), sorted(x["resp"]["sig_hex"] for x in auth))
        self.assertEqual(self.ops("copy1", "ADVANCE"), [], "no ADVANCE before the start")
        # Receipts: three distinct, exact, nonce-bound.
        for e in rec:
            r = m.parse_witness_reply(e["raw"], self.ep(self.obs, e["w"]), True)
            self.assertIsNotNone(r, f"{e['w']} gave no receipt: {e['resp']}")
            self.assertTrue(m.answer_matches(r, (KID,) + J) and r["nonce"] == nonce)
        c_ans = next(e for e in auth if e["w"] == C)
        self.assertTrue(m.answer_matches(c_ans["resp"], (KID,) + J))
        diag = s.recovery_resumed_diagnostic
        self.assertEqual(diag["event"], "RECOVERY_RESUMED")
        self.assertEqual(sorted(diag["receipts"]), [A, B, C])
        self.assertEqual((tuple(diag["recorded"]), tuple(diag["journalled"])), (R, J))
        # Durable witness state: A and B now anchor J; C and D are untouched.
        self.assert_anchor_at(A, J)
        self.assert_anchor_at(B, J)
        self.assertEqual(self.anchor_rec(C), c_before, "C is not written")
        self.assertEqual(self.anchor_rec(D), d_before, "D is not written")
        self.assertEqual(self.sigs_of("copy1"), [], "nothing signed before settle")
        self.resumes_exactly_j(s, "copy1", J)
        self.assert_no_conflict()
        self.assert_signed_backed()


# =============================================================================
# 2. Ineligible authorisation (client side): one input varied at a time
# =============================================================================
class IneligibleClientTest(RecoveryRig):
    def setUp(self) -> None:
        super().setUp()
        self.need_interface()

    def positive_half(self, db: str = "w1.db") -> None:
        """The same scenario with the varied input put back recovers (so the negative is not vacuous)."""
        s = self.open_signer(db, "positive", self.make_client(True, "positive"))
        self.assertEqual(self.starts(s), "started", f"positive half: {getattr(s, 'recovery_wait_diagnostic', None)}")
        self.assertIsNotNone(s.recovery_resumed_diagnostic)
        self.close(s)

    def test_a_mixed_anchored_and_unanchored_set_does_not_recover(self) -> None:
        R, J = self.make_r_j()
        eps = [dict(e) for e in self.rig.eps]
        eps[3]["anchor_generation"] = None               # D pinned as an unanchored witness
        s = self.open_signer("w1.db", "mixed", self.make_client(True, "mixed", eps=eps))
        self.assertEqual(self.starts(s), "waits")
        self.assert_no_recovery("mixed")
        self.assert_anchor_at(A, R)
        self.assert_anchor_at(B, R)
        self.close(s)
        self.positive_half()

    def test_a_missing_journal_does_not_recover(self) -> None:
        R, J = self.make_r_j()
        shutil.copyfile(self.root / "w1.db", self.root / "nojournal.db")
        c = sqlite3.connect(self.root / "nojournal.db")
        c.execute("DELETE FROM pending_requests")
        c.commit()
        c.close()
        s = self.open_signer("nojournal.db", "nojournal", self.make_client(True, "nojournal"))
        self.assertNotEqual(self.starts(s), "started")
        self.assert_no_recovery("nojournal")
        self.assert_anchor_at(A, R)
        self.assert_anchor_at(B, R)
        self.close(s)
        self.positive_half()

    def test_a_journal_entry_that_fails_successor_validation_does_not_recover(self) -> None:
        R, J = self.make_r_j()
        shutil.copyfile(self.root / "w1.db", self.root / "badjournal.db")
        c = sqlite3.connect(self.root / "badjournal.db")
        c.execute("UPDATE pending_requests SET seq = seq + 1")            # no longer the next state of R
        c.commit()
        c.close()
        s = self.open_signer("badjournal.db", "badjournal", self.make_client(True, "badjournal"))
        self.assertEqual(self.starts(s), "quarantined")
        self.assert_no_recovery("badjournal")
        self.assert_anchor_at(A, R)
        self.assert_anchor_at(B, R)
        self.close(s)
        self.positive_half()

    def test_r_r_k_does_not_recover(self) -> None:
        """C holds a competing operation at J's sequence number, not J."""
        K = (0, 3, 2, -1, "Nil", "c" * 64)              # J's height and seq, another round and digest
        R, J = self.make_r_j(c_first=K)
        s = self.open_signer("w1.db", "rrk", self.make_client(True, "rrk"))
        self.assertEqual(self.starts(s), "waits")
        self.assert_no_recovery("rrk")
        self.assert_anchor_at(A, R)
        self.assert_anchor_at(B, R)

    def test_r_r_and_a_newer_state_at_c_does_not_recover(self) -> None:
        """C holds a state newer than J (not R's successor)."""
        N = (0, 4, 2, -1, "Nil", "d" * 64)
        R, J = self.make_r_j(c_first=N)
        s = self.open_signer("w1.db", "rrn", self.make_client(True, "rrn"))
        self.assertNotEqual(self.starts(s), "started")
        self.assert_no_recovery("rrn")
        self.assert_anchor_at(A, R)
        self.assert_anchor_at(B, R)

    def test_two_silent_witnesses_do_not_recover(self) -> None:
        R, J = self.make_r_j()
        self.only(A, B)
        s = self.open_signer("w1.db", "twosilent", self.make_client(True, "twosilent"))
        self.assertEqual(self.starts(s), "waits")
        self.assert_no_recovery("twosilent")
        self.close(s)
        self.only(A, B, C)
        self.positive_half()

    def test_a_fourth_answer_at_r_starts_without_recovery(self) -> None:
        R, J = self.make_r_j()
        self.only(A, B, C, D)
        s = self.open_signer("w1.db", "four", self.make_client(True, "four"))
        self.assertEqual(self.starts(s), "started")
        self.assert_no_recovery("four")
        self.assertIsNone(s.recovery_resumed_diagnostic)


# =============================================================================
# 2. Ineligible authorisation (recipient side): forged RECOVER requests
# =============================================================================
class ForgedRecoverTest(RecoveryRig):
    """A test client speaks the wire protocol to A and B directly. Each forged request varies one
    input of a valid one and must be refused with its code, leaving A's and B's anchors at R. The
    last step sends the valid request, which applies J (the positive half), and replays it, which
    is refused because the challenge is used up."""

    def setUp(self) -> None:
        super().setUp()
        self.need_interface()
        self.R, self.J = self.make_r_j()
        self.w2 = self.make_client(False, "w2", vid="w2")

    def raw(self, w: str, payload: Dict[str, Any], client: Optional["m.PinnedMTLSWitnessClient"] = None) -> Optional[bytes]:
        c = client or self.obs
        return c._exchange(self.ep(c, w), payload)

    def authorise(self, kid: str = KID, J: Optional[Tuple[Any, ...]] = None,
                  client: Optional["m.PinnedMTLSWitnessClient"] = None) -> Dict[str, Any]:
        """A valid authorisation built from the wire: challenges from A and B, then nonce-bound
        answers from A, B and C."""
        J = J or self.J
        ch = {}
        for w in (A, B):
            r = loads(self.raw(w, {"op": "RECOVER_CHALLENGE", "key_id": kid}, client))
            self.assertTrue(r is not None and r.get("ok") is True and m._is_hex64(r.get("challenge")),
                            f"{w} gave no recovery challenge: {r}")
            ch[w] = r["challenge"]
        nonce = m.recovery_nonce(KID, ch, sd(self.R), sd(J))
        answers = []
        for w in (A, B, C):
            a = self.obs.rpc_one(self.ep(self.obs, w), {"op": "QUERY", "key_id": KID, "nonce": nonce})
            self.assertIsNotNone(a, f"{w} gave no nonce-bound answer")
            answers.append(a)
        return {"op": "RECOVER", "key_id": kid, "challenges": ch, "recorded": list(self.R), "journalled": list(J),
                "answers": answers}

    def refused(self, w: str, req: Dict[str, Any], code: str, client: Optional["m.PinnedMTLSWitnessClient"] = None) -> None:
        raw = self.raw(w, req, client)
        self.assertEqual(error_of(raw), code, f"{w} answered {loads(raw)}")
        self.assert_anchor_at(A, self.R, "(after a forged request)")
        self.assert_anchor_at(B, self.R, "(after a forged request)")

    def test_forged_requests_are_refused_and_the_valid_one_applies(self) -> None:
        R, J = self.R, self.J
        with self.subTest("another key's mTLS identity"):
            self.refused(A, self.authorise(), "cross_validator_spoof_refused", client=self.w2)
        with self.subTest("an authorisation about another key"):
            req = self.authorise()
            req2 = self.authorise(kid="w2", client=self.w2)
            req2["answers"] = req["answers"]
            self.refused(A, req2, "recover_wrong_key", client=self.w2)
        with self.subTest("a journalled digest the answers do not state"):
            Jx = J[:5] + ("e" * 64,)
            self.refused(A, self.authorise(J=Jx), "recover_pattern")
        with self.subTest("J not the next state of R"):
            req = self.authorise()
            req["journalled"] = [J[0], J[1] + 1] + list(J[2:])
            self.refused(A, req, "recover_not_successor")
        with self.subTest("duplicate witness"):
            req = self.authorise()
            req["answers"] = [req["answers"][0], req["answers"][0], req["answers"][2]]
            self.refused(A, req, "recover_duplicate_witness")
        with self.subTest("invalid signature"):
            req = self.authorise()
            sig = req["answers"][1]["sig_hex"]
            req["answers"][1]["sig_hex"] = sig[:-1] + ("0" if sig[-1] != "0" else "1")
            self.refused(A, req, "recover_bad_signature")
        with self.subTest("an answer not bound to this nonce"):
            req = self.authorise()
            req["answers"][2] = self.obs.rpc_one(self.ep(self.obs, C), {"op": "QUERY", "key_id": KID, "nonce": "f" * 64})
            self.refused(A, req, "recover_nonce_mismatch")
        with self.subTest("three challenges"):
            req = self.authorise()
            req["challenges"] = dict(req["challenges"], **{C: "0" * 64})
            self.refused(A, req, "recover_challenges")
        with self.subTest("the recipient's own challenge missing"):
            req = self.authorise()
            req["challenges"] = {B: req["challenges"][B], C: "0" * 64}
            self.refused(A, req, "recover_challenges")
        with self.subTest("a stale generation"):
            req = self.authorise()
            self.rig.wit_gens[C] += 1                    # the roster now pins C at the next generation
            self.rig._write_peers()
            try:
                self.refused(A, req, "recover_stale_generation")
            finally:
                self.rig.wit_gens[C] -= 1
                self.rig._write_peers()
        with self.subTest("a mixed set"):
            req = self.authorise()
            peers_p = self.rig.root / "witness_peers.json"
            keep = peers_p.read_text()
            peers = json.loads(keep)
            peers[D]["g"] = None                         # D unanchored
            peers_p.write_text(json.dumps(peers))
            try:
                self.refused(A, req, "recover_set_not_anchored")
            finally:
                peers_p.write_text(keep)
        with self.subTest("a stale challenge: replaced by a newer one"):
            req = self.authorise()
            self.raw(A, {"op": "RECOVER_CHALLENGE", "key_id": KID})
            self.refused(A, req, "recover_unknown_challenge")
        with self.subTest("a stale challenge: used up by an earlier attempt"):
            req = self.authorise()
            bad = json.loads(json.dumps(req))
            bad["answers"][0]["sig_hex"] = "00" * 64
            self.refused(A, bad, "recover_bad_signature")
            self.refused(A, req, "recover_unknown_challenge")
        with self.subTest("a stale challenge: issued before a restart"):
            req = self.authorise()
            self.stop(A)
            self.start(A)
            self.refused(A, req, "recover_unknown_challenge")
        with self.subTest("a stale challenge: expired"):
            req = self.authorise()
            time.sleep(m.RECOVERY_CHALLENGE_TTL_S + 0.3)
            self.refused(A, req, "recover_unknown_challenge")
        # Positive half: the valid request applies J at A, once.
        req = self.authorise()
        raw = self.raw(A, req)
        r = m.parse_witness_reply(raw, self.ep(self.obs, A), True)
        self.assertIsNotNone(r, f"the valid request was refused: {loads(raw)}")
        self.assertTrue(m.answer_matches(r, (KID,) + J))
        self.assertEqual(r["nonce"], m.recovery_nonce(KID, req["challenges"], sd(R), sd(J)))
        rec = self.assert_anchor_at(A, J)
        self.assertEqual(error_of(self.raw(A, req)), "recover_unknown_challenge", "a challenge is used once")
        self.assertEqual(self.anchor_rec(A), rec)
        self.assert_anchor_at(B, R)


# =============================================================================
# 3. Recheck at the recipient
# =============================================================================
class RecipientRecheckTest(RecoveryRig):
    def setUp(self) -> None:
        super().setUp()
        self.need_interface()

    def move_a_then_deliver(self, to: Tuple[Any, ...]) -> Dict[str, Any]:
        """Before the delayed apply reaches A, A moves to `to` (a request another copy sent)."""
        box: Dict[str, Any] = {}

        def hook(ep: Any, payload: Dict[str, Any], forward: Callable[[], Optional[bytes]]) -> Optional[bytes]:
            box["moved"] = self.advance(A, to)
            box["counter_before"] = (self.anchor_rec(A) or {}).get("c")
            raw = forward()
            box["raw"] = raw
            return raw

        self.xhooks[("copy1", "RECOVER", A)] = hook
        return box

    def check_kept(self, to: Tuple[Any, ...]) -> None:
        R, J = self.make_r_j()
        box = self.move_a_then_deliver(to)
        s = self.open_signer("w1.db", "copy1", self.make_client(True, "copy1"))
        self.assertIn("raw", box, "no RECOVER reached A")
        self.assertIsNotNone(box["moved"], "A did not take the other state")
        self.assertEqual(error_of(box["raw"]), "recover_state_moved", f"A answered {loads(box['raw'])}")
        self.assert_anchor_at(A, to, "(A keeps its state)")
        self.assertEqual(self.anchor_rec(A)["c"], box["counter_before"])
        self.assertIsNone(m.parse_witness_reply(box["raw"], self.ep(self.obs, A), True), "zero receipts from A")
        self.assertNotEqual(self.starts(s), "started", "two receipts do not start")
        self.assertEqual(self.sigs_of("copy1"), [], "zero signatures")
        self.assert_no_conflict()

    def test_a_competing_operation_at_js_sequence_is_kept(self) -> None:
        self.check_kept((0, 3, 2, -1, "Nil", "c" * 64))

    def test_a_newer_state_is_kept(self) -> None:
        self.check_kept((0, 4, 2, -1, "Nil", "d" * 64))

    def test_an_exact_j_already_held_is_a_replay(self) -> None:
        R, J = self.make_r_j()
        box = self.move_a_then_deliver(J)
        s = self.open_signer("w1.db", "copy1", self.make_client(True, "copy1"))
        self.assertIn("raw", box, "no RECOVER reached A")
        r = m.parse_witness_reply(box["raw"], self.ep(self.obs, A), True)
        self.assertIsNotNone(r, f"A refused the replay: {loads(box['raw'])}")
        self.assertTrue(m.answer_matches(r, (KID,) + J))
        rec = self.assert_anchor_at(A, J)
        self.assertEqual(rec["c"], box["counter_before"], "the replay leaves A's anchor counter unchanged")
        self.assertEqual(self.starts(s), "started")
        self.resumes_exactly_j(s, "copy1", J)
        self.assert_no_conflict()
        self.assert_signed_backed()


# =============================================================================
# 4. Three exact receipts
# =============================================================================
class ThreeReceiptsTest(RecoveryRig):
    """C's nonce-bound answer and A's receipt are two valid receipts. B is never sent the request;
    its reply is replaced by a bad third, which must leave the signer waiting with zero signatures."""

    def setUp(self) -> None:
        super().setUp()
        self.need_interface()
        self.R, self.J = self.make_r_j()

    def third(self, make: Callable[[Dict[str, Any], "m.PinnedMTLSWitnessClient", List[Any]], Any]) -> "m.MultiHeightDurableSigner":
        def round_hook(c: Any, payload: Dict[str, Any], enough: Any, only: Any, real: Callable) -> List[Any]:
            iA, iB = self.idx(c, A), self.idx(c, B)
            res: List[Any] = [None] * len(c.endpoints)
            res[iA] = c.rpc_one(c.endpoints[iA], payload)
            res[iB] = make(payload, c, res)
            return res

        self.rhooks[("copy1", "RECOVER")] = round_hook
        return self.open_signer("w1.db", "copy1", self.make_client(True, "copy1"))

    def signed_receipt(self, w: str, state: Tuple[Any, ...], nonce: str, generation: int) -> Dict[str, Any]:
        return m.sign_witness_receipt(self.rig.witness_seed(w), w, KID, state, generation, 5, nonce)

    def waits(self, s: "m.MultiHeightDurableSigner") -> None:
        self.assertEqual(len(self.ops("copy1", "RECOVER")), 1, "A alone was sent the request")
        self.assert_anchor_at(A, self.J)
        self.assert_anchor_at(B, self.R)
        self.assertEqual(self.starts(s), "waits", "two valid receipts and a bad third wait")
        self.assertEqual(self.sigs_of("copy1"), [], "zero signatures")

    def test_a_duplicate_third_waits(self) -> None:
        def dup(payload: Dict[str, Any], c: Any, res: List[Any]) -> Any:
            return res[self.idx(c, A)]                   # A's own receipt, again, in B's place

        self.waits(self.third(dup))

    def test_a_third_for_another_digest_waits(self) -> None:
        K = self.k_state(self.R, self.J)

        def other(payload: Dict[str, Any], c: Any, res: List[Any]) -> Any:
            nonce = res[self.idx(c, A)]["nonce"]
            r = self.signed_receipt(B, K, nonce, 0)
            return m.parse_witness_reply((json.dumps(r) + "\n").encode(), self.ep(c, B), True)

        self.waits(self.third(other))

    def test_a_third_of_the_wrong_generation_waits(self) -> None:
        def wrong_gen(payload: Dict[str, Any], c: Any, res: List[Any]) -> Any:
            nonce = res[self.idx(c, A)]["nonce"]
            return self.signed_receipt(B, self.J, nonce, 1)   # B's key, generation 1: as read without the pin

        self.waits(self.third(wrong_gen))

    def test_a_valid_third_from_a_distinct_witness_resumes(self) -> None:
        def real_b(payload: Dict[str, Any], c: Any, res: List[Any]) -> Any:
            return c.rpc_one(c.endpoints[self.idx(c, B)], payload)

        s = self.third(real_b)
        self.assertEqual(self.starts(s), "started")
        self.assertEqual(sorted(s.recovery_resumed_diagnostic["receipts"]), [A, B, C])
        self.resumes_exactly_j(s, "copy1", self.J)
        self.assert_no_conflict()
        self.assert_signed_backed()


# =============================================================================
# 5. Crash at the write boundaries (real SIGKILL)
# =============================================================================
def life_main(cfg_path: str) -> int:
    """One life of the signer in its own process, killed with SIGKILL at a recovery boundary."""
    cfg = json.loads(Path(cfg_path).read_text())
    out = open(cfg["out"], "a", buffering=1)

    def emit(**ev: Any) -> None:
        out.write(json.dumps(ev, sort_keys=True, default=str) + "\n")
        out.flush()
        os.fsync(out.fileno())

    def kill(at: str) -> None:
        emit(event="kill", at=at)
        os.kill(os.getpid(), signal.SIGKILL)
        time.sleep(30)

    eps = []
    for e in cfg["eps"]:
        e = dict(e)
        if e["witness_id"] in cfg["dead"]:
            e["port"] = cfg["dead_port"]
        eps.append(m.WitnessEndpoint(**e))
    kw = {"recovery": True} if CLIENT_TAKES_RECOVERY else {}
    client = m.PinnedMTLSWitnessClient(tuple(eps), Path(cfg["ca"]), Path(cfg["crt"]), Path(cfg["key"]), **kw)
    xhooks: Dict[Tuple[str, str, str], Callable] = {}
    rhooks: Dict[Tuple[str, str], Callable] = {}
    point = cfg["crash"]
    if point == "before_first_apply":
        def before(ep: Any, payload: Any, forward: Callable) -> Optional[bytes]:
            kill(f"before RECOVER to {ep.witness_id}")
            return None
        xhooks[("life", "RECOVER", A)] = xhooks[("life", "RECOVER", B)] = before
    elif point == "after_first_apply":
        def first(ep: Any, payload: Any, forward: Callable) -> Optional[bytes]:
            raw = forward()
            emit(event="applied", w=ep.witness_id, resp=loads(raw))
            kill(f"after {ep.witness_id} applied, before its reply is read")
            return raw

        def held_back(ep: Any, payload: Any, forward: Callable) -> Optional[bytes]:
            time.sleep(30)                           # never sent: the process dies first
            return None
        xhooks[("life", "RECOVER", A)] = first
        xhooks[("life", "RECOVER", B)] = held_back
    elif point == "after_both_applies":
        def both(c: Any, payload: Any, enough: Any, only: Any, real: Callable) -> Any:
            res = real(payload, enough, only)
            emit(event="applied", ok=[r is not None for r in res])
            kill("after both applied, before the start")
            return res
        rhooks[("life", "RECOVER")] = both
    instrument(client, "life", lambda ev: emit(event="x", op=ev["op"], w=ev["w"], resp=ev["resp"]), xhooks, rhooks)
    s = m.MultiHeightDurableSigner(KID, 1, {1: ROSTER}, m.Ed25519Keyring(VIDS), Path(cfg["db"]), client,
                                   timeout_duration_s=0.3, clock=ManualClock(), bootstrap_registration=True)
    emit(event="open", quarantined=s.quarantined, undecided=s.continuity_undecided,
         wait=getattr(s, "recovery_wait_diagnostic", None))
    s.close()
    return 3


class CrashBoundaryTest(RecoveryRig):
    def setUp(self) -> None:
        super().setUp()
        self.need_interface()
        self.R, self.J = self.make_r_j()

    def life(self, point: str) -> List[Dict[str, Any]]:
        key, crt, _ = self.rig.pki.validator_certs[KID]
        out = self.root / f"life_{point}.jsonl"
        cfgp = self.root / f"life_{point}.json"
        cfgp.write_text(json.dumps({"eps": self.rig.eps, "dead": [D], "dead_port": m._free_port(), "ca": str(self.rig.pki.ca_crt),
                                    "crt": str(crt), "key": str(key), "db": str(self.root / "w1.db"), "out": str(out),
                                    "crash": point}))
        env = dict(os.environ, O51_MODULE_DIR=str(MODULE_DIR))
        p = subprocess.run([sys.executable, "-I", __file__, "--life", str(cfgp)], env=env, capture_output=True, text=True,
                           timeout=120)
        evs = [json.loads(x) for x in out.read_text().splitlines()] if out.exists() else []
        self.assertEqual(p.returncode, -signal.SIGKILL, f"life 1 was not killed at {point}: rc={p.returncode} "
                                                        f"events={evs[-3:]} stderr={p.stderr[-400:]}")
        return evs

    def restart_with_d_down(self) -> "m.MultiHeightDurableSigner":
        s = self.open_signer("w1.db", "life2", self.make_client(True, "life2"))
        self.assertEqual(self.starts(s), "started", f"life 2: {getattr(s, 'recovery_wait_diagnostic', None)}")
        return s

    def finish(self, s: "m.MultiHeightDurableSigner") -> None:
        self.resumes_exactly_j(s, "life2", self.J)
        for w in (A, B, C):
            self.assert_anchor_at(w, self.J)
        self.assert_anchor_at(D, self.R, "(down)")
        self.assert_no_conflict()
        self.assert_signed_backed()

    def test_killed_before_the_first_apply(self) -> None:
        self.life("before_first_apply")
        self.assert_anchor_at(A, self.R)
        self.assert_anchor_at(B, self.R)
        s = self.restart_with_d_down()
        self.assertEqual(sorted(e["w"] for e in self.ops("life2", "RECOVER")), [A, B], "a fresh authorisation and apply")
        self.finish(s)

    def test_killed_after_the_first_durable_apply_before_its_reply(self) -> None:
        evs = self.life("after_first_apply")
        self.assertTrue(any(e["event"] == "applied" and e["w"] == A for e in evs))
        self.assert_anchor_at(A, self.J)
        self.assert_anchor_at(B, self.R)
        s = self.restart_with_d_down()
        self.assert_no_recovery("life2")                 # change 35 repairs the remaining witness
        adv = self.ops("life2", "ADVANCE")
        self.assertEqual(sorted(e["w"] for e in adv), [B], "the repair goes to B only")
        self.assertTrue(all((e["req"]["height"], e["req"]["seq"], e["req"]["op_digest"]) == (self.J[0], self.J[1], self.J[5])
                            for e in adv))
        self.finish(s)

    def test_killed_after_both_applies_before_the_start(self) -> None:
        self.life("after_both_applies")
        self.assert_anchor_at(A, self.J)
        self.assert_anchor_at(B, self.J)
        s = self.restart_with_d_down()
        self.assert_no_recovery("life2")
        self.assertEqual(self.ops("life2", "ADVANCE"), [], "three already hold J")
        self.finish(s)


# =============================================================================
# 6. Competing copies across re-enrolment
# =============================================================================
class CrossGenerationTest(RecoveryRig):
    """copy1 recovers J under the old view. A applies J and its old-generation receipt is held;
    the request to B is delayed. While copy1 waits, A is re-enrolled (generation 1) and D comes up;
    copy2, a copy of the key taken at R and pinned at the new view, pursues K at J's sequence number
    (its request to B is lost). The delayed request reaches B and the held receipt reaches copy1
    either before or after copy2 collects its receipts. NoConflict over every signature emitted by
    either copy, SignedBacked for each.

    Two recipient checks refuse the delayed request, and they overlap: the challenge has expired
    (RECOVERY_CHALLENGE_TTL_S < ANCHOR_REENROLL_QUIET_S), and once the roster act has reached B,
    A's answer in the authorisation names a retired generation. With b_view="stale" the delayed
    request reaches B before the roster act does (B's peers file still pins A at generation 0),
    so only the challenge's expiry stands between copy1 and a start on receipts that intersect
    K's only in the liar and a retired generation."""

    def setUp(self) -> None:
        super().setUp()
        self.need_interface()

    def run_copy1(self, liar_at_c: bool, deliver: str, b_view: str = "updated") -> Dict[str, Any]:
        R, J = self.make_r_j(clone="copy2.db")
        if liar_at_c:
            self.liar(C, J)                              # C's answers come from a faulty witness
        suspended, release, box = threading.Event(), threading.Event(), {}
        self.releases.append(release)

        def round_hook(c: Any, payload: Dict[str, Any], enough: Any, only: Any, real: Callable) -> List[Any]:
            iA, iB = self.idx(c, A), self.idx(c, B)
            res: List[Any] = [None] * len(c.endpoints)
            res[iA] = c.rpc_one(c.endpoints[iA], payload)     # A applies J now; the receipt is held
            box["a_receipt"] = res[iA]
            suspended.set()
            release.wait(180)
            # Change 37: the client itself sends nothing after its round's (and start-up check's)
            # deadline. The request here was already on the wire and the network delivers it late,
            # so it bypasses the client's deadline, to test the recipient's own checks.
            tls = c.__dict__.get("_round_tls")
            saved = (getattr(tls, "deadline", None), getattr(tls, "decision", None)) if tls is not None else None
            if tls is not None:
                box["client_refused_late"] = c._exchange(c.endpoints[iB], payload) is None
                tls.deadline = tls.decision = None
            try:
                res[iB] = c.rpc_one(c.endpoints[iB], payload)     # the request reaches B late
            finally:
                if tls is not None and saved is not None:
                    tls.deadline, tls.decision = saved
            return res

        self.rhooks[("copy1", "RECOVER")] = round_hook
        c1 = self.make_client(True, "copy1", eps=[dict(e) for e in self.rig.eps])
        clock1 = ManualClock()

        def copy1() -> None:
            s = None
            try:
                s = self.open_signer("w1.db", "copy1", c1, clock1)
                box["copy1"] = self.starts(s)
                if box["copy1"] == "started":
                    box["copy1_settled"] = s.settle_pending()[0]
            except Exception as exc:                     # reported below
                box["copy1_error"] = repr(exc)
            finally:
                if s is not None:                        # in its own thread; releases the database lock
                    self.close(s)

        t = threading.Thread(target=copy1, daemon=True)
        t.start()
        while not suspended.is_set() and t.is_alive():
            time.sleep(0.05)
        self.assertTrue(suspended.is_set(), f"copy1 sent no RECOVER: {box}")
        self.assert_anchor_at(A, J, "(A applied under generation 0)")
        peers_p = self.rig.root / "witness_peers.json"
        old_peers = peers_p.read_text()
        self.reenroll(A)                                 # A's anchor is lost; generation 1; quiet period waited
        self.start(D)
        if liar_at_c:
            self.liars[C].answer = R
        self.xhooks[("copy2", "ADVANCE", B)] = lambda ep, payload, forward: None   # copy2 cannot reach B

        def release_copy1() -> None:
            release.set()
            t.join(60)
            self.assertFalse(t.is_alive(), "copy1 did not finish")

        if deliver == "before":
            release_copy1()
        c2 = self.make_client(True, "copy2")
        clock2 = ManualClock()
        s2 = self.open_signer("copy2.db", "copy2", c2, clock2)
        box["copy2"] = self.starts(s2)
        if box["copy2"] == "started":
            s2.start_step_clock(0, 2, "PROPOSE")
            clock2.t += m.round_timeout(0.3, 2)
            try:
                s2.sign_prevote_nil(2, m.TimeoutEvidence(2, "PROPOSE", clock2.t))
                box["copy2_k"] = "signed"
            except m.SignerRejection as exc:
                box["copy2_k"] = repr(exc)
        if deliver == "after":
            if b_view == "stale":
                peers_p.write_text(old_peers)            # the roster act has not reached B yet
            release_copy1()
        late = [e for e in self.ops("copy1", "RECOVER") if e["w"] == B]
        box["b_late"] = late[-1] if late else None
        box["R"], box["J"] = R, J
        return box

    def check(self, box: Dict[str, Any]) -> None:
        self.assertNotIn("copy1_error", box)
        if "client_refused_late" in box:                   # change 37: the client sends nothing after its window
            self.assertTrue(box["client_refused_late"], "the client itself sent the request after its deadline")
        self.assertIsNotNone(box["b_late"], "the delayed request never reached B")
        self.assertIn(error_of(box["b_late"]["raw"]), ("recover_unknown_challenge", "recover_stale_generation"),
                      f"B took the delayed request: {box['b_late']['resp']}")
        self.assert_anchor_at(B, box["R"], "(B refused the delayed apply)")
        self.assertNotEqual(box["copy1"], "started", "copy1 must not start on the held old-generation receipt")
        self.assertEqual(self.sigs_of("copy1"), [])
        self.assert_no_conflict()
        self.assert_signed_backed()

    def test_liar_at_c_delayed_receipt_delivered_before_the_new_copy_collects(self) -> None:
        box = self.run_copy1(liar_at_c=True, deliver="before")
        self.check(box)
        self.assertEqual(box.get("copy2_k"), "signed", f"copy2 is the one that may sign at J's sequence number: {box}")

    def test_liar_at_c_delayed_receipt_delivered_after_the_new_copy_collects(self) -> None:
        box = self.run_copy1(liar_at_c=True, deliver="after")
        self.check(box)
        self.assertEqual(box.get("copy2_k"), "signed", f"{box}")

    def test_liar_at_c_delayed_request_reaches_b_before_the_roster_act(self) -> None:
        box = self.run_copy1(liar_at_c=True, deliver="after", b_view="stale")
        self.assertEqual(error_of(box["b_late"]["raw"]), "recover_unknown_challenge",
                         "with B's view not yet updated only the challenge's expiry refuses the delayed request")
        self.check(box)
        self.assertEqual(box.get("copy2_k"), "signed", f"{box}")

    def test_honest_witnesses_recovery_completes_after_reenrolment(self) -> None:
        box = self.run_copy1(liar_at_c=False, deliver="after")
        self.check(box)
        self.assertNotEqual(box["copy2"], "started", "copy2 cannot start: C holds J and A cannot be seeded")
        self.assertEqual(self.sigs_of("copy2"), [])
        # copy1 restarted at the new view recovers J with B and D as recipients.
        s = self.open_signer("w1.db", "copy1b", self.make_client(True, "copy1b"))
        self.assertEqual(self.starts(s), "started", f"{getattr(s, 'recovery_wait_diagnostic', None)}")
        self.assertEqual(sorted(e["w"] for e in self.ops("copy1b", "RECOVER")), [B, D])
        self.resumes_exactly_j(s, "copy1b", box["J"])
        self.assert_no_conflict()
        self.assert_signed_backed()


# =============================================================================
# Mutation negative controls
# =============================================================================
MUTATIONS: Dict[str, Tuple[str, str, List[str]]] = {
    # the recipient no longer checks that a replay holds exactly J (cf. the model's rcx_liar_nocheck)
    "recipient_check": ("def recovery_recipient_accepts(",
                        'def recovery_recipient_accepts(held_sd, recorded_sd, journalled_sd):  # MUTATION\n'
                        '    return "apply" if held_sd == recorded_sd else "replay"\n',
                        ["RecipientRecheckTest.test_a_competing_operation_at_js_sequence_is_kept",
                         "RecipientRecheckTest.test_a_newer_state_is_kept"]),
    # a start on two receipts (cf. the model's two-receipt control)
    "two_receipts": ("RECOVERY_RECEIPTS_NEEDED = ", "RECOVERY_RECEIPTS_NEEDED = 2  # MUTATION\n",
                     ["ThreeReceiptsTest.test_a_duplicate_third_waits",
                      "ThreeReceiptsTest.test_a_third_for_another_digest_waits",
                      "ThreeReceiptsTest.test_a_third_of_the_wrong_generation_waits"]),
    # a challenge that outlives the re-enrolment quiet period (the cross-generation bound). Since
    # change 37 the oracle's witness refuses to start with such a TTL (check_timing_bounds), so
    # the mutation also removes that check, to show the cross-generation test catches the
    # behaviour itself.
    "challenge_ttl": ("RECOVERY_CHALLENGE_TTL_S = ",
                      "RECOVERY_CHALLENGE_TTL_S = 3600.0  # MUTATION\n\n"
                      "def check_timing_bounds(round_limit_s, quiet_s, rate_error):  # MUTATION: bound check removed\n"
                      "    return None\n",
                      ["CrossGenerationTest.test_liar_at_c_delayed_request_reaches_b_before_the_roster_act"]),
}


def run_json(out: str, names: List[str]) -> int:
    """Run the named tests here and write {Class.test: "ok" | "FAIL" | "ERROR" | "skip"} to `out`."""
    res: Dict[str, str] = {}

    def key(t: unittest.TestCase) -> str:
        return ".".join(t.id().split(".")[-2:])

    class Result(unittest.TextTestResult):
        def addSuccess(self, t: Any) -> None:
            super().addSuccess(t)
            res.setdefault(key(t), "ok")

        def addFailure(self, t: Any, err: Any) -> None:
            super().addFailure(t, err)
            res[key(t)] = "FAIL"

        def addError(self, t: Any, err: Any) -> None:
            super().addError(t, err)
            res[key(t)] = "ERROR"

        def addSkip(self, t: Any, reason: str) -> None:
            super().addSkip(t, reason)
            res[key(t)] = "skip"

    suite = unittest.defaultTestLoader.loadTestsFromNames(names, sys.modules[__name__])
    unittest.TextTestRunner(resultclass=Result, verbosity=2).run(suite)
    Path(out).write_text(json.dumps(res))
    return 0


def run_tests(module_dir: Path, tests: List[str]) -> Tuple[Dict[str, str], str]:
    env = dict(os.environ, O51_MODULE_DIR=str(module_dir))
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "status.json"
        p = subprocess.run([sys.executable, "-I", __file__, "--run-json", str(out), *tests], env=env,
                           capture_output=True, text=True, timeout=1800)
        status = json.loads(out.read_text()) if out.exists() else {}
    return status, p.stderr[-4000:]


def mutate(module_dir: Path, dest: Path, hook: str, replacement: str) -> None:
    src = (module_dir / "run_p5_multiheight_testnet.py").read_text(encoding="utf-8")
    lines = src.splitlines(keepends=True)
    if sum(1 for ln in lines if ln.startswith(hook)) != 1:
        raise AssertionError(f"hook {hook!r} not found exactly once at the start of a line in {module_dir}")
    guard = src.rfind('\nif __name__ == "__main__":')
    if guard < 0:
        raise AssertionError("no __main__ guard to insert the mutation before")
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "run_p5_multiheight_testnet.py").write_text(src[:guard] + "\n\n" + replacement + src[guard:], encoding="utf-8")


class MutationControlTest(unittest.TestCase):
    """Each mutation must make every one of its target tests FAIL (an assertion, not an error);
    the same targets must pass on the code under test. Run against the code this suite is given."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.targets = sorted({t for _, _, ts in MUTATIONS.values() for t in ts})
        cls.baseline = run_tests(MODULE_DIR, cls.targets) if not MISSING else ({}, "")

    def setUp(self) -> None:
        if MISSING:
            self.fail(f"O5.1 interface missing: {MISSING} (no hook to mutate)")

    def test_the_targets_pass_unmutated(self) -> None:
        status, tail = self.baseline
        for t in self.targets:
            self.assertEqual(status.get(t), "ok", f"{t} on the unmutated code: {status.get(t)}\n{tail}")

    def caught(self, name: str) -> None:
        hook, replacement, tests = MUTATIONS[name]
        with tempfile.TemporaryDirectory() as d:
            mutate(MODULE_DIR, Path(d), hook, replacement)
            status, tail = run_tests(Path(d), tests)
        for t in tests:
            self.assertEqual(status.get(t), "FAIL", f"mutation {name}: {t} gave {status.get(t)}, not FAIL\n{tail}")

    def test_the_recipient_check_mutation_is_caught(self) -> None:
        self.caught("recipient_check")

    def test_the_two_receipt_mutation_is_caught(self) -> None:
        self.caught("two_receipts")

    def test_the_challenge_ttl_mutation_is_caught(self) -> None:
        self.caught("challenge_ttl")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--life":
        sys.exit(life_main(sys.argv[2]))
    if len(sys.argv) >= 3 and sys.argv[1] == "--run-json":
        sys.exit(run_json(sys.argv[2], sys.argv[3:]))
    unittest.main()

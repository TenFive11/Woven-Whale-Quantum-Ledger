#!/usr/bin/env python3
"""Change 37 of run_p5_multiheight_testnet.py: a whole witness round has one deadline, and the
re-enrolment quiet period is timed on an elapsed-time clock (owner's decision of 2026-11-27).

Found by formal/witness_fence/WitnessRecoveryTime.tla (config rt_adv_spread4, recovery off). The
quiet period (change 36) was argued against a 2.5 s exchange round, but the client started a
round's exchanges in a loop of threads, each with its own 1.5 s deadline, and took the round's
deadline only after that loop. A process pause inside the loop therefore spread one round's
counted receipts beyond the quiet period, and with a liar and a re-enrolment two copies of one
key could both be backed at one sequence number. And the quiet period read wall time
(time.time() against the anchor's enrolled_at), so a forward clock step shortened it.

Regressions, all on real witness processes:
  - a round whose dispatch is paused past its deadline backs nothing; the operation stays
    pending and a retry backs it (RoundDeadlineTest);
  - a reply from an exchange launched on time that arrives after the round's deadline is not
    counted, although the witness applied the request (RoundDeadlineTest);
  - a re-enrolled witness restarted in its quiet period starts it again in full; the quiet period
    does not read wall time (QuietClockTest);
  - two copies across a re-enrolment, one with its round paused: never both backed at one
    sequence number before settlement (CrossGenerationBackingTest). The assertion is on backing
    (receipts counted in a round), not on signatures: change 34's duplicate-signer halt does not
    see this failure, because only one witness refuses.

On 75d3d40 (before change 37) every test here fails: the paused and delayed rounds are backed,
the quiet period is over at once after a restart or a clock step, both copies are backed, and the
timing constants do not exist.

    python3 -I verification/test_p5_round_deadline.py
"""
from __future__ import annotations

import json
import os
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p5_multiheight_testnet as m  # noqa: E402

VIDS = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
ROSTER = m.Roster("woven.p5", 1, VIDS[:4], VIDS[4:])
KID = "w1"
HAS_37 = all(hasattr(m, n) for n in ("WITNESS_ROUND_LIMIT_S", "CLOCK_RATE_ERROR", "round_clock", "check_timing_bounds"))
ROUND_S = getattr(m, "WITNESS_ROUND_LIMIT_S", 2.5)       # change 36's round, for the old code


class ManualClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


# ---- a pause inside a round's dispatch loop ---------------------------------------------------
_REAL_THREAD = threading.Thread


class _PausingThread(_REAL_THREAD):
    """A stand-in for threading.Thread: while armed, the owner thread's (after+1)-th start() first
    waits (a process pause between spawning two exchange threads of one round)."""
    plan: Dict[str, Any] = {}

    def start(self) -> None:
        p = _PausingThread.plan
        if p.get("armed") and threading.current_thread() is p.get("owner"):
            p["n"] = p.get("n", 0) + 1
            if p["n"] == p["after"] + 1:
                p["paused"].set()
                if p.get("release") is not None:
                    p["release"].wait(p.get("max_s", 60))
                else:
                    time.sleep(p["sleep_s"])
        super().start()


class PausedDispatch:
    """Within this context, the given thread's next witness round pauses after `after` exchange
    threads are started: for sleep_s, or until release is set."""

    def __init__(self, owner: threading.Thread, after: int, sleep_s: float = 0.0,
                 release: Optional[threading.Event] = None, max_s: float = 60.0) -> None:
        self.plan = {"armed": True, "owner": owner, "after": after, "sleep_s": sleep_s, "release": release,
                     "max_s": max_s, "paused": threading.Event(), "n": 0}

    def __enter__(self) -> "PausedDispatch":
        _PausingThread.plan = self.plan
        m.threading.Thread = _PausingThread       # the runner resolves threading.Thread at call time
        return self

    def __exit__(self, *exc: Any) -> None:
        self.plan["armed"] = False
        m.threading.Thread = _REAL_THREAD


# ---- a proxy that holds a witness's replies ------------------------------------------------
class ReplyDelayProxy:
    """A witness's stand-in on another port with that witness's own TLS certificate (so the
    client's pin holds): it forwards each request at once to the real witness, over w1's own mTLS
    identity, and holds the witness's signed reply until `delay_s` after it accepted the
    connection. The witness applies the request on time; only its reply is late."""

    def __init__(self, rig: "m.TestnetRig", w: str, delay_s: float) -> None:
        self.delay_s = delay_s
        key, crt, _ = rig.pki.witness_certs[w]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        ctx.load_verify_locations(cafile=str(rig.pki.ca_crt))
        ctx.verify_mode = ssl.CERT_REQUIRED
        vkey, vcrt, _ = rig.pki.validator_certs[KID]
        upstream = m.PinnedMTLSWitnessClient(tuple(m.WitnessEndpoint(**e) for e in rig.eps), rig.pki.ca_crt, vcrt, vkey)
        target = next(e for e in upstream.endpoints if e.witness_id == w)
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                t0 = time.monotonic()
                try:
                    sock = ctx.wrap_socket(self.request, server_side=True)
                    buf = b""
                    while not buf.endswith(b"\n"):
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    raw = upstream._exchange(target, json.loads(buf.decode()))   # the witness applies it now
                    wait = t0 + proxy.delay_s - time.monotonic()
                    if wait > 0:
                        time.sleep(wait)
                    if raw:
                        sock.sendall(raw if raw.endswith(b"\n") else raw + b"\n")
                    sock.close()
                except Exception:
                    return

        class Srv(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.srv = Srv(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        _REAL_THREAD(target=self.srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


class LiarWitness:
    """A faulty witness on a real witness's port, certificate and key: every QUERY is answered with
    `answer` (bound to the query's nonce, at the witness's pinned generation) and every ADVANCE is
    given a receipt; it stores nothing."""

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
        _REAL_THREAD(target=self.srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


class TimingBoundsTest(unittest.TestCase):
    def test_the_constants_and_clocks_of_change_37_exist(self) -> None:
        self.assertTrue(HAS_37, "no change 37 in this code: WITNESS_ROUND_LIMIT_S, CLOCK_RATE_ERROR, round_clock, "
                                "check_timing_bounds")

    def test_the_round_is_strictly_shorter_than_the_quiet_period_after_clock_error(self) -> None:
        if not HAS_37:
            self.fail("no change 37 in this code")
        rho = m.CLOCK_RATE_ERROR
        self.assertGreater(rho, 0)
        self.assertLessEqual(m.WITNESS_EXCHANGE_DEADLINE_S, m.WITNESS_ROUND_LIMIT_S)
        self.assertLess(m.WITNESS_ROUND_LIMIT_S * (1 + rho), m.ANCHOR_REENROLL_QUIET_S * (1 - rho))
        m.check_timing_bounds(m.WITNESS_ROUND_LIMIT_S, m.ANCHOR_REENROLL_QUIET_S, rho)       # the shipped values
        for bad in ((5.0, 5.0, rho), (4.999, 5.0, 0.001), (2.5, 2.5, 0.0)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                m.check_timing_bounds(*bad)

    def test_the_round_clock_counts_suspend_where_the_os_can(self) -> None:
        if not HAS_37:
            self.fail("no change 37 in this code")
        if hasattr(time, "CLOCK_BOOTTIME"):
            self.assertEqual(m.ROUND_CLOCK_NAME, "CLOCK_BOOTTIME")
        a = m.round_clock()
        time.sleep(0.05)
        self.assertGreater(m.round_clock() - a, 0.04)


class Rig(unittest.TestCase):
    """Four real anchored witness daemons and the real client and signer of w1."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.rig = m.TestnetRig(self.root / "rig", VIDS, anchored=True)
        self.rig.start_witnesses()
        self.clock = ManualClock()
        self.signers: List[Any] = []
        self.proxies: List[ReplyDelayProxy] = []
        self.liars: Dict[str, LiarWitness] = {}
        self.obs = self.client()

    def tearDown(self) -> None:
        m.threading.Thread = _REAL_THREAD
        for s in self.signers:
            try:
                s.close()
            except Exception:
                pass
        for x in self.proxies:
            x.close()
        for x in self.liars.values():
            x.close()
        self.rig.stop_all()
        self._tmp.cleanup()

    def client(self, eps: Optional[List[Dict[str, Any]]] = None) -> "m.PinnedMTLSWitnessClient":
        key, crt, _ = self.rig.pki.validator_certs[KID]
        return m.PinnedMTLSWitnessClient(tuple(m.WitnessEndpoint(**e) for e in (eps or self.rig.eps)), self.rig.pki.ca_crt,
                                         crt, key)

    def ep(self, c: "m.PinnedMTLSWitnessClient", w: str) -> "m.WitnessEndpoint":
        return next(e for e in c.endpoints if e.witness_id == w)

    def open(self, db: str = "w1.db", client: Optional["m.PinnedMTLSWitnessClient"] = None,
             clock: Optional[ManualClock] = None) -> "m.MultiHeightDurableSigner":
        s = m.MultiHeightDurableSigner(KID, 1, {1: ROSTER}, m.Ed25519Keyring(VIDS), self.root / db, client or self.client(),
                                       timeout_duration_s=0.3, clock=clock or self.clock, bootstrap_registration=True)
        self.signers.append(s)
        return s

    def close(self, s: "m.MultiHeightDurableSigner") -> None:
        s.close()
        self.signers.remove(s)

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

    def held(self, w: str, c: Optional["m.PinnedMTLSWitnessClient"] = None) -> Optional[Tuple[Any, ...]]:
        c = c or self.obs
        r = c.rpc_one(self.ep(c, w), {"op": "QUERY", "key_id": KID})
        return None if r is None else tuple(m.receipt_states(r)[1:])

    def level(self, seq: int) -> None:
        """Bring every running witness to the request at `seq` (a round returns on three receipts)."""
        src = next(self.held(w) for w in self.rig.wit_ids if (self.held(w) or (0, -1))[1] == seq)
        h, sq, mr, lr, lv, d = src
        for w in self.rig.wit_ids:
            if w in self.rig.wit_procs and (self.held(w) or (0, -1))[1] != seq:
                self.obs.rpc_one(self.ep(self.obs, w), {"op": "ADVANCE", "v": m.WITNESS_PROTOCOL, "key_id": KID, "height": h,
                                                        "seq": sq, "max_round": mr, "lock_round": lr, "lock_val": lv, "op_digest": d})

    def at_r(self) -> "m.MultiHeightDurableSigner":
        """A started signer whose state R is seq 2 (a Nil round 0) on all four witnesses."""
        s = self.open()
        self.assertFalse(s.quarantined)
        s.start_step_clock(0, 0, "PROPOSE")
        self.clock.t += m.round_timeout(0.3, 0)
        s.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", self.clock.t))
        s.start_step_clock(0, 0, "PREVOTE")
        self.clock.t += m.round_timeout(0.3, 0)
        s.sign_precommit_nil(0, m.TimeoutEvidence(0, "PREVOTE", self.clock.t))
        self.level(2)
        return s

    def prevote_nil(self, s: "m.MultiHeightDurableSigner", r: int, clock: Optional[ManualClock] = None) -> "m.SignedVote":
        clock = clock or self.clock
        s.start_step_clock(0, r, "PROPOSE")
        clock.t += m.round_timeout(0.3, r)
        return s.sign_prevote_nil(r, m.TimeoutEvidence(r, "PROPOSE", clock.t))


class RoundDeadlineTest(Rig):
    def test_a_round_paused_in_dispatch_past_its_deadline_backs_nothing(self) -> None:
        s = self.at_r()
        with PausedDispatch(threading.current_thread(), after=2, sleep_s=ROUND_S + 0.6) as pd:
            with self.assertRaises(m.WitnessShortfall, msg="two receipts in time; the rest were dispatched after the deadline"):
                self.prevote_nil(s, 1)
        self.assertTrue(pd.plan["paused"].is_set(), "the round's dispatch was paused")
        pending = s.pending_attempt()
        self.assertIsNotNone(pending, "the operation stays pending")
        self.assertEqual(pending[1], 3)
        time.sleep(0.5)
        for w in ("wit3", "wit4"):
            self.assertEqual(self.held(w)[1], 2, f"{w} was sent nothing after the deadline")
        what, vote, _ = s.settle_pending()                # the retry: the same request, unchanged
        self.assertEqual(what, "VOTE")
        self.assertEqual((vote.round_num, vote.kind, vote.value), (1, "PREVOTE", "Nil"))

    def test_a_reply_delayed_past_the_deadline_from_an_exchange_launched_on_time_is_not_counted(self) -> None:
        s = self.at_r()
        self.stop("wit4")
        proxy = ReplyDelayProxy(self.rig, "wit3", delay_s=1.3)
        self.proxies.append(proxy)
        eps = [dict(e) for e in self.rig.eps]
        eps[2]["port"] = proxy.port
        s.fence = self.client(eps)                        # wit3 reached through the proxy
        launched: Dict[str, float] = {}
        real_rpc_one = s.fence.rpc_one

        def rpc_one(ep: Any, payload: Dict[str, Any], verify_sig: bool = True) -> Any:
            launched.setdefault(ep.witness_id, m.round_clock() if HAS_37 else time.monotonic())
            return real_rpc_one(ep, payload, verify_sig)

        s.fence.rpc_one = rpc_one                         # type: ignore[method-assign]
        t0 = m.round_clock() if HAS_37 else time.monotonic()
        with PausedDispatch(threading.current_thread(), after=2, sleep_s=1.4):
            with self.assertRaises(m.WitnessShortfall, msg="wit3's receipt came after the round's deadline"):
                self.prevote_nil(s, 1)
        self.assertLess(launched["wit3"] - t0, ROUND_S, "wit3's exchange was launched within the round")
        time.sleep(1.0)
        self.assertEqual(self.held("wit3")[1], 3, "wit3 applied the request: it was delivered, its reply was late")
        self.assertEqual(s.pending_attempt()[1], 3, "the operation stays pending")
        proxy.delay_s = 0.0
        what, vote, _ = s.settle_pending()
        self.assertEqual((what, vote.round_num), ("VOTE", 1))


class QuietClockTest(Rig):
    def seed_challenge(self, w: str) -> Optional[str]:
        """The witness's answer to a seeding challenge for w1: "issued", or its refusal code."""
        raw = self.obs._exchange(self.ep(self.obs, w), {"op": "SEED_CHALLENGE", "key_id": KID})
        r = json.loads(raw.decode()) if raw else None
        if r is None:
            return None
        return "issued" if r.get("ok") else r.get("error")

    def test_a_witness_restarted_in_its_quiet_period_starts_it_again(self) -> None:
        self.at_r()
        self.rig.reenroll_witness("wit3", wait_quiet=False)
        self.obs = self.client()
        t_enrol = time.monotonic()
        self.assertEqual(self.seed_challenge("wit3"), "anchor_quiet")
        time.sleep(m.ANCHOR_REENROLL_QUIET_S * 0.6)
        self.stop("wit3")
        self.start("wit3")
        t_restart = time.monotonic()
        time.sleep(max(0.0, t_enrol + m.ANCHOR_REENROLL_QUIET_S + 0.4 - time.monotonic()))
        self.assertEqual(self.seed_challenge("wit3"), "anchor_quiet",
                         "a restart in the quiet period starts it again in full")
        time.sleep(max(0.0, t_restart + m.ANCHOR_REENROLL_QUIET_S + 0.3 - time.monotonic()))
        self.assertEqual(self.seed_challenge("wit3"), "issued")
        # Completed once, the quiet period is recorded: a later restart does not repeat it.
        self.stop("wit3")
        self.start("wit3")
        self.assertEqual(self.seed_challenge("wit3"), "issued")

    def test_the_quiet_period_does_not_read_wall_time(self) -> None:
        self.at_r()
        self.rig.reenroll_witness("wit3", wait_quiet=False)
        self.obs = self.client()
        self.stop("wit3")
        p = self.rig.anchor_path("wit3")
        doc = json.loads(p.read_text())
        doc["enrolled_at"] = doc["enrolled_at"] - 3600.0     # as if the wall clock had stepped an hour ahead
        p.write_text(json.dumps(doc))
        self.start("wit3")
        self.assertEqual(self.seed_challenge("wit3"), "anchor_quiet",
                         "a wall-clock step must not end the quiet period")


class CrossGenerationBackingTest(Rig):
    """c1's ordinary round for J at seq 3 reaches wit1 (A) under generation 0, then its dispatch
    pauses. Meanwhile A is re-enrolled and seeded to R; wit3 (C) is a liar; c2, a copy of the key
    at R pinned at the new generation and cut off from wit2 (B), is backed for K at seq 3 by the new
    A, the liar and wit4 (D). Then c1's round resumes and reaches B, the liar and D. Before change
    37, c1 counts A's old receipt, B's and the liar's: both copies are backed at one sequence number
    (WitnessRecoveryTime.tla, rt_adv_spread4). The assertion is on backing, before any settle."""

    def test_two_copies_are_never_both_backed_at_one_sequence_number_across_a_reenrolment(self) -> None:
        s0 = self.at_r()
        R = self.held("wit1")
        self.close(s0)                                     # c1 reopens w1.db in its own thread (SQLite)
        shutil.copyfile(self.root / "w1.db", self.root / "copy2.db")
        backed: Dict[str, List[Tuple[Any, ...]]] = {"c1": [], "c2": []}

        def watch(tag: str, c: "m.PinnedMTLSWitnessClient") -> None:
            real = c._rpc_all

            def rpc_all(payload: Dict[str, Any], enough: Any = None, only: Any = None) -> Any:
                res = real(payload, enough, only)
                if payload.get("op") == "ADVANCE":
                    want = (payload["key_id"], payload["height"], payload["seq"], payload["max_round"],
                            payload["lock_round"], payload["lock_val"], payload["op_digest"])
                    n = sum(1 for r in res if r is not None and m.receipt_states(r) == want)
                    if n >= c.threshold:
                        backed[tag].append(want)
                return res

            c._rpc_all = rpc_all                          # type: ignore[method-assign]

        c1 = self.client([dict(e) for e in self.rig.eps])     # the old view: A at generation 0
        watch("c1", c1)
        release = threading.Event()
        out: Dict[str, Any] = {}

        def copy1() -> None:
            s1 = m.MultiHeightDurableSigner(KID, 1, {1: ROSTER}, m.Ed25519Keyring(VIDS), self.root / "w1.db", c1,
                                            timeout_duration_s=0.3, clock=self.clock, bootstrap_registration=True)
            try:
                out["c1_started"] = not s1.quarantined
                with PausedDispatch(threading.current_thread(), after=1, release=release, max_s=120) as pd:
                    out["pd"] = pd
                    try:
                        out["vote"] = self.prevote_nil(s1, 1)
                    except m.WitnessShortfall as exc:
                        out["shortfall"] = str(exc)
                out["c1_pending"] = s1.pending_attempt()
            finally:
                s1.close()

        t = _REAL_THREAD(target=copy1, daemon=True)
        t.start()
        deadline = time.monotonic() + 10
        while not (out.get("pd") and out["pd"].plan["paused"].is_set()):
            self.assertLess(time.monotonic(), deadline, "c1's round never paused")
            time.sleep(0.02)
        time.sleep(0.3)                                    # wit1's exchange (A, generation 0) completes
        self.assertEqual(self.held("wit1")[1], 3, "A took J under its old generation")
        try:
            self.rig.reenroll_witness("wit1", wait_quiet=True)
            self.obs = self.client()
            self.stop("wit3")
            self.liars["wit3"] = LiarWitness(self.rig, "wit3", R)
            c2 = self.client()                             # the new view
            watch("c2", c2)
            real_x = c2._exchange

            def cut_b(ep: Any, payload: Dict[str, Any]) -> Optional[bytes]:
                if ep.witness_id == "wit2" and payload.get("op") == "ADVANCE":
                    return None                            # c2 cannot reach B
                return real_x(ep, payload)

            c2._exchange = cut_b                           # type: ignore[method-assign]
            clock2 = ManualClock()
            clock2.t = self.clock.t
            s2 = self.open("copy2.db", c2, clock2)
            self.assertFalse(s2.quarantined, "c2 starts at R (A seeded from B, the liar and D)")
            self.assertEqual(self.held("wit1")[:2], R[:2], "the new A was seeded to R")
            out["k"] = self.prevote_nil(s2, 2, clock2)     # K: another operation at seq 3
        finally:
            release.set()
            t.join(30)
        self.assertFalse(t.is_alive())
        self.assertIn("k", out, "c2 was backed for K (the scenario reached its end)")
        self.assertEqual(len(backed["c2"]), 1)
        self.assertFalse(backed["c1"] and backed["c2"],
                         f"both copies backed at seq 3 before settlement: c1 {backed['c1']}, c2 {backed['c2']}")
        self.assertTrue(out.get("c1_started"), "c1 started at R before the re-enrolment")
        self.assertIn("shortfall", out, "c1's paused round backs nothing")
        self.assertEqual(out["c1_pending"][1], 3, "c1's J stays pending")



class RoundGuardTest(Rig):
    """Each guard of the round on its own: a test fails if that guard is removed."""

    def test_a_reply_returned_after_the_deadline_while_the_round_waits_is_discarded(self) -> None:
        """The in-thread discard: the collecting thread is paused past the deadline (here inside
        `enough`) while an exchange returns after it; the queued late reply must not count."""
        c = self.client()
        calls = {"n": 0}

        def enough(rs: List[Any]) -> bool:
            calls["n"] += 1
            if calls["n"] == 1:
                time.sleep(ROUND_S + 0.6)              # the collecting thread is paused
            return False

        def fake(ep: Any, payload: Dict[str, Any], verify_sig: bool = True) -> Dict[str, Any]:
            if ep.witness_id == "wit1":
                time.sleep(ROUND_S + 0.3)              # returns after the deadline
            return {"witness_id": ep.witness_id}

        c.rpc_one = fake                               # type: ignore[method-assign]
        res = c._rpc_all({"op": "QUERY", "key_id": KID}, enough=enough)
        self.assertIsNone(res[0], "a reply returned after the round's deadline counts for nothing")
        self.assertEqual([r["witness_id"] for r in res[1:]], ["wit2", "wit3", "wit4"])

    def test_a_reply_read_before_but_returned_after_the_deadline_is_no_reply(self) -> None:
        """_exchange's check after the read: a pause between reading the reply and returning it."""
        if not HAS_37:
            self.fail("no change 37 in this code")
        c = self.client()
        real = m.read_reply_line

        def slow_read(sock: Any, deadline_s: float, *a: Any) -> bytes:
            buf = real(sock, deadline_s, *a)
            time.sleep(0.8)                            # paused after the read
            return buf

        tls = c.__dict__.setdefault("_round_tls", threading.local())
        m.read_reply_line = slow_read
        try:
            tls.deadline = m.round_clock() + 0.5
            raw = c._exchange(self.ep(c, "wit1"), {"op": "QUERY", "key_id": KID})
        finally:
            m.read_reply_line = real
            tls.deadline = None
        self.assertIsNone(raw, "a reply returned after the round's deadline is no reply")
        self.assertIsNotNone(c._exchange(self.ep(c, "wit1"), {"op": "QUERY", "key_id": KID}), "outside a round it is read")

    def test_a_misconfigured_round_or_decision_is_refused(self) -> None:
        if not HAS_37:
            self.fail("no change 37 in this code")
        c = self.client()
        keep = m.WITNESS_ROUND_SLACK_S
        m.WITNESS_ROUND_SLACK_S = m.ANCHOR_REENROLL_QUIET_S
        try:
            with self.assertRaises(ValueError):
                c._rpc_all({"op": "QUERY", "key_id": KID})
        finally:
            m.WITNESS_ROUND_SLACK_S = keep
        self.assertTrue(hasattr(m, "WITNESS_DECISION_LIMIT_S"), "no decision window for the start-up check")
        keep = m.WITNESS_DECISION_LIMIT_S
        m.WITNESS_DECISION_LIMIT_S = m.ANCHOR_REENROLL_QUIET_S
        try:
            with self.assertRaises(ValueError):
                c.verify_continuity(KID, 0, 0, -1, -1, "Nil", m.registration_digest(KID))
        finally:
            m.WITNESS_DECISION_LIMIT_S = keep


class StartupWindowTest(Rig):
    """The start-up check counts answers from several rounds (its first query, a re-query after
    seeding, a change-35 repair). c1 journalled J, which reached A (generation 0) and C. Its
    start-up check reads A at J, C at J, B and D at R, and chooses to repair B and D to J; c1 then
    pauses between that first round and the repair round (a pause inside one round's dispatch is
    RoundDeadlineTest's case). Meanwhile A is re-enrolled and seeded to R, C becomes a
    liar, and c2, cut off from B, is backed for K at J's sequence number by the new A, the liar and
    D. Then the repair reaches B. Counting A's old answer, C's and B's receipt, c1 would start on J
    while K is backed: a start-level conflict before settlement (the gate's NoConflictingStarts).
    The whole start-up check must fit one window shorter than the quiet period."""

    def test_a_start_never_counts_answers_from_both_sides_of_a_reenrolment(self) -> None:
        s0 = self.at_r()
        R = self.held("wit1")
        shutil.copyfile(self.root / "w1.db", self.root / "copy2.db")
        for w in ("wit2", "wit4"):
            self.stop(w)
        with self.assertRaises(m.WitnessShortfall):
            self.prevote_nil(s0, 1)                    # J reaches A and C only
        J = s0.pending_attempt()
        self.assertEqual(J[1], 3)
        self.close(s0)
        for w in ("wit2", "wit4"):
            self.start(w)
        self.assertEqual(self.held("wit1")[1], 3)
        self.assertEqual(self.held("wit2")[1], 2)
        release, paused = threading.Event(), threading.Event()
        out: Dict[str, Any] = {}
        c1 = self.client([dict(e) for e in self.rig.eps])     # the old view
        real_round = c1._rpc_all

        def between_rounds(payload: Dict[str, Any], enough: Any = None, only: Any = None) -> Any:
            if payload.get("op") == "ADVANCE" and not paused.is_set():
                paused.set()                           # the repair round is next: c1 pauses here
                release.wait(120)
            return real_round(payload, enough, only)

        c1._rpc_all = between_rounds                   # type: ignore[method-assign]

        def copy1() -> None:
            s1 = m.MultiHeightDurableSigner(KID, 1, {1: ROSTER}, m.Ed25519Keyring(VIDS), self.root / "w1.db", c1,
                                            timeout_duration_s=0.3, clock=self.clock, bootstrap_registration=True)
            try:
                out["c1_started"] = not s1.quarantined
                out["c1_undecided"] = s1.continuity_undecided
                out["c1_pending"] = s1.pending_attempt()
            finally:
                s1.close()

        t = _REAL_THREAD(target=copy1, daemon=True)
        t.start()
        deadline = time.monotonic() + 15
        while not paused.is_set():
            self.assertLess(time.monotonic(), deadline, "c1's start-up check never reached its repair")
            time.sleep(0.02)
        k_backed = False
        try:
            self.rig.reenroll_witness("wit1", wait_quiet=True)
            self.obs = self.client()
            self.stop("wit3")
            self.liars["wit3"] = LiarWitness(self.rig, "wit3", R)
            c2 = self.client()
            real_x = c2._exchange

            def cut_b(ep: Any, payload: Dict[str, Any]) -> Optional[bytes]:
                if ep.witness_id == "wit2" and payload.get("op") == "ADVANCE":
                    return None
                return real_x(ep, payload)

            c2._exchange = cut_b                       # type: ignore[method-assign]
            clock2 = ManualClock()
            clock2.t = self.clock.t
            s2 = self.open("copy2.db", c2, clock2)
            self.assertFalse(s2.quarantined, "c2 starts at R")
            self.prevote_nil(s2, 2, clock2)            # K, backed by the new A, the liar and D
            k_backed = True
        finally:
            release.set()
            t.join(30)
        self.assertFalse(t.is_alive())
        self.assertTrue(k_backed)
        self.assertFalse(out.get("c1_started") and out.get("c1_pending") is not None,
                         f"c1 started on J {out.get('c1_pending')} while K is backed: a conflicting start")
        self.assertTrue(out.get("c1_undecided"), "c1's start-up check ran out of its window: undecided, not a mismatch")
        self.assertEqual(self.held("wit2")[1], 2, "nothing of c1's check was sent after its window: B was not repaired")



class SuspendAwareClockTest(Rig):
    """Follow-up of change 37 (owner's review of 9a4fed9): a round's deadline is only as good as its
    clock. If the signer's host can suspend while a witness's host runs on, a round clock that stops
    during the suspend lets a round outlast a re-enrolled witness's quiet period in real time. So a
    client with any anchored witness refuses to run without a working CLOCK_BOOTTIME; an unanchored
    set keeps the time.monotonic() fallback."""

    def eps_with(self, anchored: Tuple[bool, bool, bool, bool]) -> List[Dict[str, Any]]:
        eps = [dict(e) for e in self.rig.eps]
        for e, a in zip(eps, anchored):
            if not a:
                e["anchor_generation"] = None
        return eps

    def test_the_probe_needs_the_attribute_and_a_working_clock(self) -> None:
        self.assertTrue(hasattr(m, "probe_round_clock"), "no probe_round_clock in this code")
        import types

        def fake(boottime: bool, works: bool) -> Any:
            ns = types.SimpleNamespace(monotonic=time.monotonic)
            if boottime:
                ns.CLOCK_BOOTTIME = 7

                def gettime(clock_id: int) -> float:
                    if not works:
                        raise OSError(22, "Invalid argument")
                    return 123.0
                ns.clock_gettime = gettime
            return ns

        name, fn, aware = m.probe_round_clock(fake(True, True))
        self.assertEqual((name, aware, fn()), ("CLOCK_BOOTTIME", True, 123.0))
        name, fn, aware = m.probe_round_clock(fake(True, False))
        self.assertEqual((name, aware), ("monotonic", False), "a failing clock_gettime is not a working clock")
        name, fn, aware = m.probe_round_clock(fake(False, False))
        self.assertEqual((name, aware), ("monotonic", False))
        self.assertGreater(fn(), 0)
        if hasattr(time, "CLOCK_BOOTTIME"):
            self.assertTrue(m.ROUND_CLOCK_SUSPEND_AWARE, "this host has a working CLOCK_BOOTTIME")

    def test_an_anchored_or_mixed_set_is_refused_with_a_fallback_clock(self) -> None:
        # No hasattr precondition: on code without the flag, setting it changes nothing, and each
        # subtest then records the set it accepted.
        missing = object()
        keep = getattr(m, "ROUND_CLOCK_SUSPEND_AWARE", missing)
        m.ROUND_CLOCK_SUSPEND_AWARE = False
        try:
            for name, flags in (("all anchored", (True, True, True, True)), ("one anchored", (False, False, True, False))):
                with self.subTest(name):
                    try:
                        self.client(self.eps_with(flags))
                    except m.SignerRejection as e:
                        self.assertIn("CLOCK_BOOTTIME", str(e))
                    else:
                        self.fail(f"{name}: accepted with a fallback round clock")
            c = self.client(self.eps_with((False, False, False, False)))      # unanchored: the fallback is kept
            self.assertEqual(len(c.endpoints), 4)
        finally:
            if keep is missing:
                del m.ROUND_CLOCK_SUSPEND_AWARE
            else:
                m.ROUND_CLOCK_SUSPEND_AWARE = keep
        for flags in ((True, True, True, True), (False, False, True, False), (False, False, False, False)):
            self.assertEqual(len(self.client(self.eps_with(flags)).endpoints), 4)   # a working clock: all accepted


class StartupFinalDeadlineTest(Rig):
    """Follow-up of change 37 (owner's review of 9a4fed9): the start-up check must check its window
    before it returns either result. A signer paused after its first query's replies are in, and
    resuming after the window, must stay quarantined and undecided: neither start nor take a final
    mismatch on answers it can no longer vouch for."""

    def opened(self, db: str, pause: bool) -> "m.MultiHeightDurableSigner":
        c = self.client()
        if pause:
            real = c._rpc_all
            done = {"paused": False}
            limit = getattr(m, "WITNESS_DECISION_LIMIT_S", 4.0)

            def paused(payload: Dict[str, Any], enough: Any = None, only: Any = None) -> Any:
                res = real(payload, enough, only)
                if payload.get("op") == "QUERY" and not done["paused"]:
                    done["paused"] = True
                    time.sleep(limit + 0.4)                # the replies are in; the signer pauses past the window
                return res

            c._rpc_all = paused                            # type: ignore[method-assign]
        return self.open(db, c)

    def test_a_start_decided_after_the_window_is_undecided(self) -> None:
        s = self.at_r()
        self.close(s)
        control = self.opened("w1.db", pause=False)
        self.assertFalse(control.quarantined, "control: without the pause it starts")
        self.close(control)
        late = self.opened("w1.db", pause=True)
        self.assertTrue(late.quarantined, "a start decided after the window must not be taken")
        self.assertTrue(late.continuity_undecided, "it stays undecided, to be checked again")

    def test_a_final_mismatch_decided_after_the_window_is_undecided(self) -> None:
        s = self.at_r()
        shutil.copyfile(self.root / "w1.db", self.root / "stale.db")   # recorded: seq 2
        s.start_step_clock(0, 1, "PROPOSE")
        self.clock.t += m.round_timeout(0.3, 1)
        s.sign_prevote_nil(1, m.TimeoutEvidence(1, "PROPOSE", self.clock.t))
        s.start_step_clock(0, 1, "PREVOTE")
        self.clock.t += m.round_timeout(0.3, 1)
        s.sign_precommit_nil(1, m.TimeoutEvidence(1, "PREVOTE", self.clock.t))
        self.level(4)
        self.close(s)
        control = self.opened("stale.db", pause=False)
        self.assertTrue(control.quarantined and not control.continuity_undecided, "control: a final mismatch")
        self.close(control)
        late = self.opened("stale.db", pause=True)
        self.assertTrue(late.quarantined)
        self.assertTrue(late.continuity_undecided, "a mismatch decided after the window is undecided, not final")


if __name__ == "__main__":
    unittest.main()

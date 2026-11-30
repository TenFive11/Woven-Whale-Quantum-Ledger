#!/usr/bin/env python3
"""Change 36 of run_p5_multiheight_testnet.py: a rollback-resistant anchor per witness (open item O5).

Design: docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md. The owner's acceptance test
(maths O5): "two witnesses restored to exactly the stale state, plus a liar or an honest witness
behind it, are refused". The residuals it closes are those of maths section 5.7, all with two
faulty witnesses:
  - two witnesses restored to exactly a stale copy's state, with an honest witness behind it or
    a witness that agrees with everything;
  - a copy taken at the registration state, with a stray registration refilling two wiped
    witnesses;
  - two live copies with two witnesses that forget (not tested here; WitnessAnchor.tla checks it,
    bounded: see formal/witness_fence/README.md).

Each real-process scenario runs twice on the same code: with unanchored witnesses (the control,
which must reproduce the residual: the stale copy starts) and with anchored witnesses (it must not).
The anchor is simulated (a file the tests never restore); that it cannot be rolled back is the
trust assumption a TPM or HSM supplies.

On 5c3fb93 (before change 36) these tests fail: there is no anchor, no protocol 3 and no
anchored rig; test_the_anchor_tests_ran says so.

    python3 -I verification/test_p5_witness_anchor.py
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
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
from typing import Any, Dict, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p5_multiheight_testnet as m  # noqa: E402

VIDS = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
ROSTER = m.Roster("woven.p5", 1, VIDS[:4], VIDS[4:])
HAS_ANCHOR = hasattr(m, "WitnessAnchor")
needs_anchor = unittest.skipUnless(HAS_ANCHOR, "no witness anchor (change 36) in this code")


class ManualClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class SentinelTest(unittest.TestCase):
    def test_the_anchor_tests_ran(self) -> None:
        self.assertTrue(HAS_ANCHOR, "run_p5_multiheight_testnet has no WitnessAnchor: change 36 is missing")


# =============================================================================
# Unit tests: the anchor, the state digest, reconcile, the anchored storage rule, seeding
# =============================================================================

def tup(h: int, seq: int, d: str = "a" * 64, mr: int = 0, lr: int = -1, lv: str = "Nil") -> Tuple[Any, ...]:
    return (h, seq, mr, lr, lv, d)


@needs_anchor
class AnchorUnitTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.path = self.dir / "anchor" / "wit1.anchor"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_records_survive_reopening_and_the_counter_only_goes_up(self) -> None:
        a = m.WitnessAnchor.create(self.path, "wit1", 0)
        c1 = a.advance("w1", 0, 1, "1" * 64)
        c2 = a.advance("w2", 0, 1, "2" * 64)
        c3 = a.advance("w1", 0, 2, "3" * 64)
        self.assertEqual((c1, c2, c3), (1, 2, 3))
        b = m.WitnessAnchor.open(self.path, "wit1", 0)
        self.assertEqual(b.counter, 3)
        self.assertEqual(b.record("w1"), {"c": 3, "h": 0, "seq": 2, "sd": "3" * 64})
        self.assertEqual(b.record("w2"), {"c": 2, "h": 0, "seq": 1, "sd": "2" * 64})
        self.assertIsNone(b.record("w3"))

    def test_a_missing_or_foreign_anchor_is_refused(self) -> None:
        with self.assertRaises(m.AnchorError):
            m.WitnessAnchor.open(self.path, "wit1", 0)              # missing: a lost anchor, never a reset
        m.WitnessAnchor.create(self.path, "wit1", 0)
        with self.assertRaises(m.AnchorError):
            m.WitnessAnchor.create(self.path, "wit1", 0)            # never overwritten
        with self.assertRaises(m.AnchorError):
            m.WitnessAnchor.open(self.path, "wit2", 0)              # another witness's anchor
        with self.assertRaises(m.AnchorError):
            m.WitnessAnchor.open(self.path, "wit1", 1)              # another generation
        self.path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(m.AnchorError):
            m.WitnessAnchor.open(self.path, "wit1", 0)

    def test_an_anchor_whose_records_disagree_with_its_counter_is_refused(self) -> None:
        a = m.WitnessAnchor.create(self.path, "wit1", 0)
        a.advance("w1", 0, 1, "1" * 64)
        doc = json.loads(self.path.read_text(encoding="utf-8"))
        doc["keys"]["w1"]["c"] = 5                                   # a record newer than the counter
        self.path.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaises(m.AnchorError):
            m.WitnessAnchor.open(self.path, "wit1", 0)

    def test_a_reenrolled_anchor_needs_each_listed_key_seeded_once(self) -> None:
        a = m.WitnessAnchor.create(self.path, "wit1", 1, origin="reenrolled", seed_required=("w1", "w2"))
        self.assertEqual((a.needs_seed("w1"), a.needs_seed("w2"), a.needs_seed("w9")), (True, True, False))
        a.advance("w1", 0, 4, "4" * 64)
        b = m.WitnessAnchor.open(self.path, "wit1", 1)
        self.assertEqual((b.origin, b.needs_seed("w1"), b.needs_seed("w2")), ("reenrolled", False, True))

    def test_the_state_digest_covers_every_field_of_the_tuple(self) -> None:
        base = m.witness_state_digest("w1", 0, 2, 0, -1, "Nil", "a" * 64)
        self.assertEqual(len(base), 64)
        for changed in (("w2", 0, 2, 0, -1, "Nil", "a" * 64), ("w1", 1, 2, 0, -1, "Nil", "a" * 64),
                        ("w1", 0, 3, 0, -1, "Nil", "a" * 64), ("w1", 0, 2, 1, -1, "Nil", "a" * 64),
                        ("w1", 0, 2, 0, 0, "Nil", "a" * 64), ("w1", 0, 2, 0, -1, "x", "a" * 64),
                        ("w1", 0, 2, 0, -1, "Nil", "b" * 64)):
            self.assertNotEqual(m.witness_state_digest(*changed), base, changed)


@needs_anchor
class AnchoredStoreUnitTest(unittest.TestCase):
    """The witness's storage rule decided on the anchor, with its database as a cache."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.db_path = self.dir / "wit1.db"
        self.anchor = m.WitnessAnchor.create(self.dir / "a" / "wit1.anchor", "wit1", 0)
        self.conn = m.open_witness_db(str(self.db_path), anchored=True)
        self.lock = threading.Lock()

    def tearDown(self) -> None:
        self.conn.close()
        self._tmp.cleanup()

    def store(self, kid: str, t: Tuple[Any, ...]) -> Optional[str]:
        return m.anchored_store_advance(self.conn, self.lock, self.anchor, kid, *t)[0]

    def state(self, kid: str) -> Dict[str, Any]:
        return m.anchored_state(self.conn, self.lock, self.anchor, kid)

    def reopen(self) -> Dict[str, str]:
        self.conn.close()
        self.anchor = m.WitnessAnchor.open(self.anchor.path, "wit1", 0)
        self.conn = m.open_witness_db(str(self.db_path), anchored=True)
        return m.reconcile_witness_db(self.conn, self.anchor)

    def test_a_restored_database_is_ignored_and_the_anchor_answers(self) -> None:
        self.assertIsNone(self.store("w1", tup(0, 1)))
        backup = self.dir / "backup.db"
        self.conn.close()
        shutil.copyfile(self.db_path, backup)
        self.conn = m.open_witness_db(str(self.db_path), anchored=True)
        self.assertIsNone(self.store("w1", tup(0, 2, "b" * 64)))
        self.conn.close()
        shutil.copyfile(backup, self.db_path)                       # the database goes back one operation
        self.conn = m.open_witness_db(str(self.db_path), anchored=True)
        status = m.reconcile_witness_db(self.conn, self.anchor)
        self.assertEqual(status, {"w1": "plaintext_lost"})
        st = self.state("w1")
        self.assertEqual((st["kind"], st["h"], st["seq"]), ("anchored_only", 0, 2))
        self.assertEqual(st["sd"], m.witness_state_digest("w1", *tup(0, 2, "b" * 64)))
        self.assertEqual(self.store("w1", tup(0, 1)), "monotonic_regression", "decided on the anchor, not the old row")
        self.assertEqual(self.store("w1", tup(0, 2, "c" * 64)), "conflicting_equal_sequence_advance")

    def test_an_exact_replay_heals_the_lost_plaintext(self) -> None:
        self.store("w1", tup(0, 3))
        self.conn.execute("DELETE FROM watermarks")
        self.assertEqual(self.state("w1")["kind"], "anchored_only")
        self.assertIsNone(self.store("w1", tup(0, 3)), "an exact replay is answered")
        st = self.state("w1")
        self.assertEqual((st["kind"], st["tuple"]), ("full", tup(0, 3)))
        self.assertEqual(self.anchor.counter, 1, "a replay does not advance the anchor")

    def test_a_wiped_database_answers_from_the_anchor_never_nothing(self) -> None:
        self.store("w1", tup(0, 0, "r" * 64, mr=-1, lr=-1))           # the registration
        self.store("w1", tup(0, 2))
        self.conn.close()
        self.db_path.unlink()
        self.conn = m.open_witness_db(str(self.db_path), anchored=True)
        m.reconcile_witness_db(self.conn, self.anchor)
        self.assertEqual(self.state("w1")["kind"], "anchored_only")
        self.assertEqual(self.store("w1", tup(0, 0, "r" * 64, mr=-1, lr=-1)), "monotonic_regression",
                         "a stray registration cannot land on a wiped anchored witness")
        self.assertEqual(self.state("w9")["kind"], "nothing", "a key the anchor never held is still nothing")

    def test_a_database_row_ahead_of_the_anchor_is_dropped(self) -> None:
        self.store("w1", tup(0, 1))
        self.conn.execute("UPDATE watermarks SET max_seq=99 WHERE key_id='w1'")
        self.conn.execute("INSERT INTO watermarks VALUES ('w2', 0, 5, 0, -1, 'Nil', ?)", ("e" * 64,))
        status = self.reopen()
        self.assertEqual(status, {"w1": "plaintext_lost", "w2": "dropped_unanchored"})
        self.assertEqual(self.state("w1")["seq"], 1)
        self.assertEqual(self.state("w2")["kind"], "nothing")

    def test_a_crash_before_the_anchor_drops_the_intent(self) -> None:
        self.store("w1", tup(0, 1))
        sd = m.witness_state_digest("w1", *tup(0, 2))
        self.conn.execute("INSERT INTO anchor_intent VALUES ('w1', 2, 0, 2, 0, -1, 'Nil', ?)", ("a" * 64,))
        self.assertEqual(self.reopen(), {"w1": "ok"}, "never anchored, never acknowledged: dropped")
        self.assertEqual(self.state("w1")["tuple"], tup(0, 1))
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM anchor_intent").fetchone()[0], 0)
        self.assertNotEqual(self.anchor.record("w1")["sd"], sd)

    def test_a_crash_after_the_anchor_completes_the_write(self) -> None:
        self.store("w1", tup(0, 1))
        sd = m.witness_state_digest("w1", *tup(0, 2))
        self.conn.execute("INSERT INTO anchor_intent VALUES ('w1', 2, 0, 2, 0, -1, 'Nil', ?)", ("a" * 64,))
        self.anchor.advance("w1", 0, 2, sd)                          # the process dies here
        self.assertEqual(self.reopen(), {"w1": "promoted"})
        self.assertEqual(self.state("w1"), {"kind": "full", "tuple": tup(0, 2), "h": 0, "seq": 2, "sd": sd, "c": 2})

    def test_an_unseeded_key_takes_nothing_and_answers_nothing(self) -> None:
        a = m.WitnessAnchor.create(self.dir / "b" / "wit1.anchor", "wit1", 1, origin="reenrolled", seed_required=("w1",))
        self.assertEqual(m.anchored_state(self.conn, self.lock, a, "w1")["kind"], "unseeded")
        self.assertEqual(m.anchored_store_advance(self.conn, self.lock, a, "w1", *tup(0, 0, "r" * 64, mr=-1, lr=-1))[0],
                         "anchor_unseeded", "not even a registration")
        self.assertEqual(m.anchored_state(self.conn, self.lock, a, "w2")["kind"], "nothing", "an unlisted key is new")


@needs_anchor
class SeedUnitTest(unittest.TestCase):
    """verify_seed_answers: every other witness, its pinned generation and key, the nonce, one state."""

    def setUp(self) -> None:
        self.seeds = {w: hashlib.sha256(f"seed-test:{w}".encode()).digest() for w in ("wit1", "wit2", "wit3", "wit4")}
        self.peers = {w: {"pub": m.ed25519_public_key(s).hex(), "g": 0} for w, s in self.seeds.items()}
        self.peers["wit3"]["g"] = 1                                # wit3 was re-enrolled
        self.nonce = "ab" * 32
        self.state = tup(0, 4)

    def answer(self, w: str, state: Tuple[Any, ...] = None, nonce: Optional[str] = None, kid: str = "w1",
               g: Optional[int] = None, anchored_only: bool = False) -> Dict[str, Any]:
        st = self.state if state is None else state
        return m.sign_witness_receipt(self.seeds[w], w, kid, st, generation=self.peers[w]["g"] if g is None else g,
                                      counter=7, nonce=self.nonce if nonce is None else nonce, anchored_only=anchored_only)

    def check(self, answers: list, state: Tuple[Any, ...] = None) -> Optional[str]:
        return m.verify_seed_answers("wit3", self.peers, "w1", self.nonce, self.state if state is None else state, answers)

    def test_all_other_witnesses_on_one_exact_state_seed(self) -> None:
        self.assertIsNone(self.check([self.answer(w) for w in ("wit1", "wit2", "wit4")]))
        mixed = [self.answer("wit1"), self.answer("wit2", anchored_only=True), self.answer("wit4")]
        self.assertIsNone(self.check(mixed), "an anchored-only answer counts by its state digest")

    def test_two_of_three_do_not_seed(self) -> None:
        self.assertEqual(self.check([self.answer(w) for w in ("wit1", "wit2")]), "seed_needs_every_other_witness")

    def test_answers_that_disagree_do_not_seed(self) -> None:
        answers = [self.answer("wit1"), self.answer("wit2"), self.answer("wit4", state=tup(0, 2))]
        self.assertEqual(self.check(answers), "seed_answers_disagree")

    def test_an_old_answer_without_this_nonce_does_not_seed(self) -> None:
        answers = [self.answer("wit1"), self.answer("wit2"), self.answer("wit4", nonce="cd" * 32)]
        self.assertEqual(self.check(answers), "seed_nonce_mismatch")

    def test_another_generation_key_or_witness_does_not_seed(self) -> None:
        self.assertEqual(self.check([self.answer("wit1", g=1), self.answer("wit2"), self.answer("wit4")]),
                         "seed_bad_signature")
        forged = self.answer("wit4")
        forged["sig_hex"] = self.answer("wit1")["sig_hex"]
        self.assertEqual(self.check([self.answer("wit1"), self.answer("wit2"), forged]), "seed_bad_signature")
        self.assertEqual(self.check([self.answer("wit1"), self.answer("wit2"), self.answer("wit3")]),
                         "seed_needs_every_other_witness", "its own answer is not another witness's")
        self.assertEqual(self.check([self.answer("wit1"), self.answer("wit1"), self.answer("wit4")]),
                         "seed_needs_every_other_witness", "one witness twice is one")

    def test_answers_about_another_key_do_not_seed(self) -> None:
        answers = [self.answer("wit1", kid="w2"), self.answer("wit2"), self.answer("wit4")]
        self.assertEqual(self.check(answers), "seed_answers_disagree")


@needs_anchor
class ProtocolUnitTest(unittest.TestCase):
    def setUp(self) -> None:
        self.seed = hashlib.sha256(b"proto:wit1").digest()
        self.ep = m.WitnessEndpoint("wit1", "127.0.0.1", 1, m.ed25519_public_key(self.seed).hex(), "0" * 64, anchor_generation=2)
        self.ep2 = m.WitnessEndpoint("wit1", "127.0.0.1", 1, m.ed25519_public_key(self.seed).hex(), "0" * 64)

    def raw(self, r: Dict[str, Any]) -> bytes:
        return (json.dumps(r) + "\n").encode()

    def test_a_pinned_generation_refuses_other_generations_and_protocol_2(self) -> None:
        good = m.sign_witness_receipt(self.seed, "wit1", "w1", tup(0, 2), generation=2, counter=3)
        self.assertIsNotNone(m.parse_witness_reply(self.raw(good), self.ep, True))
        old = m.sign_witness_receipt(self.seed, "wit1", "w1", tup(0, 2), generation=1, counter=3)
        self.assertIsNone(m.parse_witness_reply(self.raw(old), self.ep, True), "an old generation is silence")
        v2 = m.sign_witness_receipt(self.seed, "wit1", "w1", tup(0, 2))
        self.assertIsNone(m.parse_witness_reply(self.raw(v2), self.ep, True), "an anchored witness speaks protocol 3")
        self.assertIsNotNone(m.parse_witness_reply(self.raw(v2), self.ep2, True), "an unanchored one protocol 2, unchanged")
        self.assertIsNone(m.parse_witness_reply(self.raw(good), self.ep2, True))

    def test_a_state_digest_that_does_not_match_its_plaintext_is_silence(self) -> None:
        r = m.sign_witness_receipt(self.seed, "wit1", "w1", tup(0, 2), generation=2, counter=3)
        r["lock_val"] = "other"
        self.assertIsNone(m.parse_witness_reply(self.raw(r), self.ep, True), "the signature covers the fields")
        bad = m.sign_witness_receipt(self.seed, "wit1", "w1", tup(0, 2), generation=2, counter=3, state_digest="f" * 64)
        self.assertIsNone(m.parse_witness_reply(self.raw(bad), self.ep, True), "a signed but wrong digest is refused too")

    def test_protocol_2_receipts_are_unchanged(self) -> None:
        r = m.sign_witness_receipt(self.seed, "wit1", "w1", tup(0, 2, "d" * 64))
        body = m.canonical_json({"v": 2, "w": "wit1", "k": "w1", "h": 0, "seq": 2, "mr": 0, "lr": -1, "lv": "Nil", "d": "d" * 64})
        self.assertTrue(m.ed25519_verify_any(m.ed25519_public_key(self.seed), body, bytes.fromhex(r["sig_hex"])))
        self.assertEqual(set(r), {"ok", "v", "witness_id", "key_id", "height", "max_seq", "max_round", "lock_round",
                                  "lock_val", "op_digest", "sig_hex"})

    def test_an_anchored_only_answer_matches_a_target_by_its_digest(self) -> None:
        x = ("w1",) + tup(0, 2)
        r = m.sign_witness_receipt(self.seed, "wit1", "w1", tup(0, 2), generation=2, counter=3, anchored_only=True)
        self.assertIsNotNone(m.parse_witness_reply(self.raw(r), self.ep, True))
        self.assertEqual(m.receipt_states(r), ("w1", 0, 2, None, None, None, None))
        self.assertTrue(m.answer_matches(r, x))
        self.assertFalse(m.answer_matches(r, ("w1",) + tup(0, 2, "b" * 64)))
        self.assertFalse(m.answer_matches(r, ("w1",) + tup(0, 3)))
        v2 = dict(r, v=m.WITNESS_PROTOCOL)
        self.assertFalse(m.answer_matches(v2, x), "the anchored-only flag is signed only in protocol 3")


# =============================================================================
# Real processes: four witness daemons, the pinned mTLS client, the durable signer
# =============================================================================

class LiarWitness:
    """A witness that agrees with everything (a fault): it answers every QUERY with `answer` and
    gives a receipt for every ADVANCE, storing nothing. It holds wit4's real certificate and key."""

    def __init__(self, rig: "m.TestnetRig", w: str, answer: Tuple[Any, ...], generation: Optional[int]) -> None:
        key, crt, _ = rig.pki.witness_certs[w]
        seed = rig.witness_seed(w)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        ctx.load_verify_locations(cafile=str(rig.pki.ca_crt))
        ctx.verify_mode = ssl.CERT_REQUIRED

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
                    if req.get("op") == "PING":
                        resp: Dict[str, Any] = {"ok": True, "witness_id": w}
                    elif req.get("op") == "ADVANCE":
                        t = (req["height"], req["seq"], req["max_round"], req["lock_round"], req["lock_val"], req["op_digest"])
                        resp = m.sign_witness_receipt(seed, w, req["key_id"], t, generation=generation, counter=1)
                    else:
                        resp = m.sign_witness_receipt(seed, w, req.get("key_id", ""), answer, generation=generation,
                                                      counter=1, nonce=req.get("nonce"))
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


class LiveAnchored(unittest.TestCase):
    """Four real witness daemons (anchored or not) and the real client of validator w1."""

    anchored = True

    def setUp(self) -> None:
        if not HAS_ANCHOR:
            self.skipTest("no witness anchor (change 36) in this code")
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.rig = m.TestnetRig(self.root / "rig", VIDS, anchored=self.anchored)
        self.eps = self.rig.start_witnesses()
        self.client = self.make_client()
        self.clock = ManualClock()
        self.signers: list = []
        self.liars: list = []

    def tearDown(self) -> None:
        for s in self.signers:
            s.close()
        for x in self.liars:
            x.close()
        self.rig.stop_all()
        self._tmp.cleanup()

    def make_client(self) -> "m.PinnedMTLSWitnessClient":
        key, crt, _ = self.rig.pki.validator_certs["w1"]
        return m.PinnedMTLSWitnessClient(tuple(m.WitnessEndpoint(**e) for e in self.eps), self.rig.pki.ca_crt, crt, key)

    def ep(self, w: str) -> "m.WitnessEndpoint":
        return next(e for e in self.client.endpoints if e.witness_id == w)

    # --- witnesses -------------------------------------------------------------------------
    def stop(self, w: str) -> None:
        p = self.rig.wit_procs.pop(w)
        p.terminate()
        p.wait(timeout=5)

    def start(self, w: str) -> None:
        self.rig.wit_procs[w] = subprocess.Popen([sys.executable, m.__file__, "--witness", str(self.rig.root / f"cfg_{w}.json")])
        deadline = time.monotonic() + 10
        while self.client.rpc_one(self.ep(w), {"op": "PING"}, verify_sig=False) is None:
            self.assertLess(time.monotonic(), deadline, f"{w} did not come back")
            time.sleep(0.05)

    def db(self, w: str) -> Path:
        return self.rig.root / f"{w}.db"

    def backup(self, w: str) -> Path:
        dest = self.root / f"backup_{w}.db"
        self.stop(w)
        shutil.copyfile(self.db(w), dest)
        self.start(w)
        return dest

    def restore(self, w: str, backup: Path) -> None:
        """The witness's database is put back to an older copy (a fault). The anchor is not touched."""
        self.stop(w)
        shutil.copyfile(backup, self.db(w))
        self.start(w)

    def wipe(self, w: str) -> None:
        self.stop(w)
        self.db(w).unlink()
        self.start(w)

    def query(self, w: str) -> Optional[Dict[str, Any]]:
        return self.client.rpc_one(self.ep(w), {"op": "QUERY", "key_id": "w1"})

    def held(self, w: str) -> tuple:
        r = self.query(w)
        assert r is not None, f"{w} gave no receipt"
        return m.receipt_states(r)[1:]

    def settle(self, seq: int, *up: str) -> None:
        """Bring a witness that missed the last request up to it. A signer returns on three
        receipts and skips a witness still inside an earlier exchange (change 26), so one honest
        witness may legitimately be a request behind; the scenarios below need them level."""
        ws = up or ("wit1", "wit2", "wit3", "wit4")
        answers = {w: self.query(w) for w in ws}
        src = next(r for r in answers.values() if r is not None and r.get("max_seq") == seq and not r.get("anchored_only"))
        h, sq, mr, lr, lv, d = m.receipt_states(src)[1:]
        for w, r in answers.items():
            if r is None or r.get("max_seq") != seq:
                self.client.rpc_one(self.ep(w), {"op": "ADVANCE", "v": m.WITNESS_PROTOCOL, "key_id": "w1", "height": h,
                                                 "seq": sq, "max_round": mr, "lock_round": lr, "lock_val": lv, "op_digest": d})
        for w in ws:
            self.assertEqual(self.wait_for_seq(w, seq)["max_seq"], seq, f"{w} is level")

    def wait_for_seq(self, w: str, seq: int) -> Dict[str, Any]:
        """The signer returns on three receipts (change 26), so the fourth may still be on its way."""
        deadline = time.monotonic() + 5
        r = self.query(w)
        while (r is None or r.get("max_seq") != seq) and time.monotonic() < deadline:
            time.sleep(0.05)
            r = self.query(w)
        assert r is not None, f"{w} gave no receipt"
        return r

    def liar(self, w: str, answer: Tuple[Any, ...]) -> None:
        self.stop(w)
        self.liars.append(LiarWitness(self.rig, w, answer, self.ep(w).anchor_generation))

    # --- the signer -----------------------------------------------------------------------
    def open(self, db: str = "w1.db") -> "m.MultiHeightDurableSigner":
        s = m.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, m.Ed25519Keyring(VIDS), self.root / db, self.client,
                                       timeout_duration_s=0.3, clock=self.clock, bootstrap_registration=True)
        self.signers.append(s)
        return s

    def close(self, s: "m.MultiHeightDurableSigner") -> None:
        s.close()
        self.signers.remove(s)

    def nil_round(self, s: "m.MultiHeightDurableSigner", r: int) -> None:
        s.start_step_clock(0, r, "PROPOSE")
        self.clock.t += m.round_timeout(0.3, r)
        s.sign_prevote_nil(r, m.TimeoutEvidence(r, "PROPOSE", self.clock.t))
        s.start_step_clock(0, r, "PREVOTE")
        self.clock.t += m.round_timeout(0.3, r)
        s.sign_precommit_nil(r, m.TimeoutEvidence(r, "PREVOTE", self.clock.t))

    def starts(self, s: "m.MultiHeightDurableSigner") -> str:
        if not s.quarantined:
            return "started"
        return "waits" if s.continuity_undecided else "quarantined"

    def stale_copy(self) -> str:
        shutil.copyfile(self.root / "w1.db", self.root / "stale.db")
        return "stale.db"

    # --- the residuals of maths 5.7, as scenarios --------------------------------------------
    def exact_restore_honest_behind(self) -> str:
        """Two witnesses restored to exactly a stale copy's state; the fourth is honest and behind it."""
        s = self.open()
        self.assertEqual(self.starts(s), "started")
        self.stop("wit4")                                   # wit4 stays at the registration: behind
        self.nil_round(s, 0)                                # seq 2, backed by wit1, wit2, wit3
        self.settle(2, "wit1", "wit2", "wit3")
        b1, b2 = self.backup("wit1"), self.backup("wit2")
        stale = self.stale_copy()                           # recorded seq 2
        self.nil_round(s, 1)                                # seq 4, backed by wit1, wit2, wit3
        self.settle(4, "wit1", "wit2", "wit3")
        self.close(s)
        self.restore("wit1", b1)
        self.restore("wit2", b2)
        self.start("wit4")
        return self.starts(self.open(stale))

    def exact_restore_with_a_liar(self) -> str:
        """Two witnesses restored to exactly a stale copy's state; the fourth agrees with everything."""
        s = self.open()
        self.nil_round(s, 0)                                # seq 2, all four
        self.settle(2)
        b1, b2 = self.backup("wit1"), self.backup("wit2")
        stale = self.stale_copy()
        at_copy = self.held("wit1")
        self.nil_round(s, 1)                                # seq 4, all four
        self.settle(4)
        self.close(s)
        self.restore("wit1", b1)
        self.restore("wit2", b2)
        self.liar("wit4", at_copy)
        return self.starts(self.open(stale))

    def stray_registration_refill(self) -> str:
        """A copy taken at the registration state; two witnesses wiped; a late registration lands."""
        s = self.open()
        stale = self.stale_copy()                           # recorded: the registration
        self.stop("wit4")                                   # wit4 stays at the registration
        self.nil_round(s, 0)                                # seq 2, wit1 to wit3
        self.settle(2, "wit1", "wit2", "wit3")
        self.close(s)
        self.wipe("wit1")
        self.wipe("wit2")
        # A request keeps protocol 2's format for every witness; only an anchored witness's receipts change.
        reg = {"op": "ADVANCE", "v": m.WITNESS_PROTOCOL,
               "key_id": "w1", "height": 0, "seq": 0, "max_round": -1, "lock_round": -1, "lock_val": "Nil",
               "op_digest": m.registration_digest("w1")}
        for w in ("wit1", "wit2"):                          # the stray registration's late messages
            self.client.rpc_one(self.ep(w), dict(reg))
        self.start("wit4")
        return self.starts(self.open(stale))


class UnanchoredControlTest(LiveAnchored):
    """The same code with unanchored witnesses: each residual is reproduced (the controls)."""

    anchored = False

    def test_control_exact_restore_with_an_honest_witness_behind_starts_the_stale_copy(self) -> None:
        self.assertEqual(self.exact_restore_honest_behind(), "started", "the residual of maths 5.7 (two exact restores)")

    def test_control_exact_restore_with_a_liar_starts_the_stale_copy(self) -> None:
        self.assertEqual(self.exact_restore_with_a_liar(), "started", "the residual of maths 5.7 (two exact restores)")

    def test_control_a_stray_registration_refills_two_wiped_witnesses(self) -> None:
        self.assertEqual(self.stray_registration_refill(), "started", "the residual of maths 5.7 (stray refill)")

    def test_unanchored_witnesses_speak_protocol_2(self) -> None:
        self.assertIsNone(self.ep("wit1").anchor_generation)
        self.open()
        r = self.query("wit1")
        self.assertEqual(r["v"], m.WITNESS_PROTOCOL)
        self.assertNotIn("generation", r)


class AnchoredResidualTest(LiveAnchored):
    """The owner's acceptance test for O5 and the other residuals, with anchored witnesses."""

    def test_two_exact_restores_with_an_honest_witness_behind_are_refused(self) -> None:
        self.assertEqual(self.exact_restore_honest_behind(), "quarantined")
        for w in ("wit1", "wit2"):
            r = self.query(w)
            self.assertTrue(r["anchored_only"], f"{w}'s restored row is not served")
            self.assertEqual((r["height"], r["max_seq"]), (0, 4), f"{w} answers its anchored newest state")

    def test_two_exact_restores_with_a_liar_are_refused(self) -> None:
        self.assertEqual(self.exact_restore_with_a_liar(), "quarantined")

    def test_a_stray_registration_cannot_refill_wiped_anchored_witnesses(self) -> None:
        self.assertEqual(self.stray_registration_refill(), "quarantined")
        for w in ("wit1", "wit2"):
            self.assertEqual(self.held(w)[:2], (0, 2), f"{w} still holds its anchored state, not the registration")

    def test_a_fresh_registration_is_refused_by_wiped_anchored_witnesses(self) -> None:
        s = self.open()
        self.nil_round(s, 0)
        self.close(s)
        for w in ("wit1", "wit2", "wit3", "wit4"):
            self.wipe(w)
        with self.assertRaises(m.RegistrationRefused):
            self.client.register_key("w1", m.registration_digest("w1"))

    def test_the_honest_signer_starts_after_every_database_is_lost_and_heals_them(self) -> None:
        s = self.open()
        self.nil_round(s, 0)
        self.close(s)
        for w in ("wit1", "wit2", "wit3", "wit4"):
            self.wipe(w)
            self.assertTrue(self.query(w)["anchored_only"])
        s = self.open()
        self.assertEqual(self.starts(s), "started", "anchored-only answers count by their state digest")
        self.nil_round(s, 1)
        self.settle(4)
        for w in ("wit1", "wit2", "wit3", "wit4"):
            r = self.query(w)
            self.assertFalse(r["anchored_only"], f"{w}'s plaintext is back after the next operation")
            self.assertEqual(r["max_seq"], 4)

    def test_a_database_tampered_ahead_is_not_served(self) -> None:
        s = self.open()
        self.nil_round(s, 0)
        self.settle(2)
        self.close(s)
        self.stop("wit3")
        conn = sqlite3.connect(str(self.db("wit3")))
        conn.execute("UPDATE watermarks SET max_seq=99 WHERE key_id='w1'")
        conn.commit()
        conn.close()
        self.start("wit3")
        self.assertEqual(self.held("wit3")[:2], (0, 2), "the anchor answers, not the row")

    def test_a_witness_whose_anchor_is_missing_refuses_to_start(self) -> None:
        self.stop("wit2")
        anchor = self.rig.anchor_path("wit2")
        self.assertTrue(anchor.exists())
        anchor.unlink()
        p = subprocess.Popen([sys.executable, m.__file__, "--witness", str(self.rig.root / "cfg_wit2.json")],
                             stderr=subprocess.PIPE, text=True)
        _, err = p.communicate(timeout=20)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("anchor", err)
        self.assertIsNone(self.client.rpc_one(self.ep("wit2"), {"op": "PING"}, verify_sig=False))

    def test_receipts_name_the_generation_and_the_counter(self) -> None:
        s = self.open()
        self.nil_round(s, 0)
        self.settle(2)
        r = self.query("wit1")
        self.assertEqual((r["v"], r["generation"], r["anchored_only"]), (m.WITNESS_PROTOCOL_ANCHORED, 0, False))
        self.assertEqual(r["anchor_counter"], 3, "registration, prevote, precommit")
        self.assertEqual(r["state_digest"], m.witness_state_digest(*m.receipt_states(r)))


class ReenrollmentTest(LiveAnchored):
    """A witness that lost its anchor comes back under a new generation and key, and is seeded."""

    def prepare(self, wait_quiet: bool = True) -> None:
        s = self.open()
        self.nil_round(s, 0)                                # seq 2 on all four
        self.settle(2)
        self.close(s)
        self.old_receipt = self.query("wit3")
        self.eps = self.rig.reenroll_witness("wit3", wait_quiet=wait_quiet)
        self.client = self.make_client()

    def test_a_reenrolled_witness_takes_no_seed_during_its_quiet_period(self) -> None:
        self.assertGreater(m.ANCHOR_REENROLL_QUIET_S, m.WITNESS_EXCHANGE_DEADLINE_S + 1.0,
                           "longer than any exchange round, in which old receipts could still be counted")
        self.prepare(wait_quiet=False)
        self.assertIsNone(self.client.seed_challenge(self.ep("wit3"), "w1"))
        self.assertEqual(self.client.last_refusal(self.ep("wit3"), "w1", op="SEED_CHALLENGE"), "anchor_quiet")
        state = self.held("wit1")
        self.assertIsNone(self.client.send_seed(self.ep("wit3"), "w1", "ab" * 32, state, []))
        self.assertEqual(self.client.last_refusal(self.ep("wit3"), "w1", op="SEED"), "anchor_quiet",
                         "a seed is refused during the quiet period before its nonce is even looked at")
        self.assertEqual(self.client.seed_unseeded("w1"), [])
        time.sleep(m.ANCHOR_REENROLL_QUIET_S + 0.2)
        self.assertEqual(self.client.seed_unseeded("w1"), ["wit3"])

    def test_a_witness_brought_up_by_the_repair_lets_the_seed_happen_in_the_same_start_up(self) -> None:
        s = self.open()
        self.nil_round(s, 0)
        self.settle(2)
        self.stop("wit4")
        self.nil_round(s, 1)                                # seq 4 on wit1 to wit3; wit4 stays at seq 2
        self.settle(4, "wit1", "wit2", "wit3")
        self.close(s)
        self.start("wit4")
        self.eps = self.rig.reenroll_witness("wit3")        # wit3 loses seq 4
        self.client = self.make_client()
        s = self.open()                                     # seeding fails (4, 4, 2), the repair brings wit4 to 4,
        self.assertEqual(self.starts(s), "started")        # then the seed is tried again
        self.assertEqual(self.held("wit3")[:2], (0, 4))

    def test_a_reenrolled_witness_is_silent_until_seeded_then_seeded_at_start_up(self) -> None:
        self.prepare()
        self.assertEqual(self.ep("wit3").anchor_generation, 1)
        self.assertIsNone(self.query("wit3"))
        self.assertEqual(self.client.last_refusal(self.ep("wit3"), "w1"), "anchor_unseeded")
        s = self.open()
        self.assertEqual(self.starts(s), "started")
        r = self.query("wit3")
        self.assertIsNotNone(r, "seeded at start-up from the three other witnesses")
        self.assertEqual((r["generation"], r["height"], r["max_seq"], r["anchored_only"]), (1, 0, 2, False))
        self.nil_round(s, 1)
        self.settle(4)
        self.assertEqual(self.held("wit3")[:2], (0, 4), "and it takes the next operations")

    def test_old_generation_receipts_are_refused(self) -> None:
        self.prepare()
        raw = (json.dumps(self.old_receipt) + "\n").encode()
        self.assertIsNone(m.parse_witness_reply(raw, self.ep("wit3"), True))

    def test_an_unseeded_witness_takes_no_request(self) -> None:
        self.prepare()
        payload = {"op": "ADVANCE", "v": m.WITNESS_PROTOCOL, "key_id": "w1", "height": 0, "seq": 9,
                   "max_round": 0, "lock_round": -1, "lock_val": "Nil", "op_digest": "a" * 64}
        self.assertIsNone(self.client.rpc_one(self.ep("wit3"), payload))
        self.assertEqual(self.client.refused_by(payload, "anchor_unseeded"), ["wit3"])

    def test_seeding_needs_every_other_witness(self) -> None:
        self.prepare()
        self.stop("wit4")
        self.assertEqual(self.client.seed_unseeded("w1"), [], "wit4 is down: no seeding")
        self.assertIsNone(self.query("wit3"))
        s = self.open()
        self.assertEqual(self.starts(s), "waits", "two answer, one unseeded, one down")

    def test_a_seed_from_two_witnesses_or_old_answers_is_refused(self) -> None:
        self.prepare()
        ep3 = self.ep("wit3")
        nonce = self.client.seed_challenge(ep3, "w1")
        self.assertIsNotNone(nonce)
        answers = [self.client.query_nonce(self.ep(w), "w1", nonce) for w in ("wit1", "wit2", "wit4")]
        state = m.receipt_states(answers[0])[1:]
        self.assertIsNone(self.client.send_seed(ep3, "w1", nonce, state, answers[:2]))
        self.assertEqual(self.client.last_refusal(ep3, "w1", op="SEED"), "seed_needs_every_other_witness")
        self.assertIsNone(self.client.send_seed(ep3, "w1", nonce, state, answers), "a nonce is used once")
        self.assertEqual(self.client.last_refusal(ep3, "w1", op="SEED"), "seed_unknown_nonce")
        nonce2 = self.client.seed_challenge(ep3, "w1")
        self.assertIsNone(self.client.send_seed(ep3, "w1", nonce2, state, answers), "answers bound to another nonce")
        self.assertEqual(self.client.last_refusal(ep3, "w1", op="SEED"), "seed_nonce_mismatch")
        nonce3 = self.client.seed_challenge(ep3, "w1")
        fresh = [self.client.query_nonce(self.ep(w), "w1", nonce3) for w in ("wit1", "wit2", "wit4")]
        self.assertIsNotNone(self.client.send_seed(ep3, "w1", nonce3, state, fresh))
        self.assertEqual(self.held("wit3")[:2], (0, 2))

    def test_two_reenrolled_witnesses_cannot_be_seeded(self) -> None:
        self.prepare()
        self.eps = self.rig.reenroll_witness("wit4")
        self.client = self.make_client()
        self.assertEqual(self.client.seed_unseeded("w1"), [])
        self.assertEqual(self.starts(self.open()), "waits", "two current witnesses and two unseeded: a wait, never a start")


if __name__ == "__main__":
    unittest.main(verbosity=2)

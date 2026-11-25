#!/usr/bin/env python3
"""Change 34 of run_p5_multiheight_testnet.py (open item O6): two live copies of one signer.

Two copies that ask for different operations at the same sequence number can split the four
witnesses two and two (change 24 lets each witness back only one operation per sequence
number). Neither request is then ever backed; before change 34 both copies repeated their
requests for ever and signed nothing, silently. With change 34 a copy whose pending request two
distinct witnesses refuse as conflicting_equal_sequence_advance halts: the signer raises
DuplicateSignerDetected, marks itself duplicate_detected and quarantined, and signs nothing more.
One refusal is not enough (one faulty witness must not stop a validator).

Everything is real: four witness daemons, the pinned mTLS client, the durable signer. On the code
before change 34 (b43386a) these tests fail: DuplicateSignerDetected does not exist.
    python3 -I verification/test_p5_duplicate_signer.py
"""
from __future__ import annotations

import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p5_multiheight_testnet as m  # noqa: E402
from test_p5_registration import LiveWitnesses  # noqa: E402

ALL = ("wit1", "wit2", "wit3", "wit4")


class DuplicateSignerTest(LiveWitnesses):
    def two_live_copies(self):
        s = self.open()
        self.close(s)
        shutil.copy(self.root / "w1.db", self.root / "copy.db")
        a, b = self.open(), self.open(db="copy.db")
        self.assertEqual((self.starts(a), self.starts(b)), ("started", "started"), "two copies at one state both start")
        return a, b

    def nil_prevote(self, s, r: int) -> None:
        s.start_step_clock(0, r, "PROPOSE")
        self.clock.t += m.round_timeout(0.3, r)
        s.sign_prevote_nil(r, m.TimeoutEvidence(r, "PROPOSE", self.clock.t))

    def only(self, *up: str) -> None:
        for w in ALL:
            running = w in self.rig.wit_procs
            if w in up and not running:
                self.start(w)
            elif w not in up and running:
                self.stop(w)

    def test_a_two_two_split_halts_both_copies_with_a_diagnosis(self) -> None:
        a, b = self.two_live_copies()
        self.only("wit1", "wit2")
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(a, 0)                       # seq 1 = PREVOTE Nil round 0, on wit1 and wit2
        self.only("wit3", "wit4")
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(b, 1)                       # seq 1 = PREVOTE Nil round 1, on wit3 and wit4
        self.only(*ALL)
        for s in (a, b):
            with self.assertRaises(m.DuplicateSignerDetected):
                s.settle_pending()
            self.assertTrue(s.duplicate_detected)
            self.assertTrue(s.quarantined)
            with self.assertRaises(m.SignerRejection):
                s.settle_pending()                       # halted: nothing is asked or signed any more
        self.assertEqual(self.held("wit1")[:2], (0, 1))
        self.assertEqual(self.held("wit3")[:2], (0, 1))
        self.assertNotEqual(self.held("wit1")[5], self.held("wit3")[5], "the split is real: two digests at seq 1")

    def test_one_refusal_does_not_halt_and_the_request_is_backed(self) -> None:
        a, b = self.two_live_copies()
        self.only("wit4")
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(b, 1)                       # the other copy's operation reaches wit4 only
        self.only(*ALL)
        self.nil_prevote(a, 0)                           # wit1..wit3 back it; wit4 refuses
        self.assertFalse(a.duplicate_detected)
        self.assertFalse(a.quarantined)
        self.assertIsNone(a.pending_attempt())
        self.assertEqual(self.held("wit1")[:2], (0, 1))

    def test_one_refusal_without_a_backing_is_a_plain_shortfall(self) -> None:
        # Contract review of dd60da5: the test above never reaches the refusal count, because its
        # request is backed. Here it is not: wit1 and wit3 back it, wit4 refuses it, wit2 is down.
        a, b = self.two_live_copies()
        self.only("wit4")
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(b, 1)                       # the other copy's operation reaches wit4 only
        self.only("wit1", "wit3", "wit4")
        with self.assertRaises(m.WitnessShortfall) as caught:
            self.nil_prevote(a, 0)
        self.assertIs(type(caught.exception), m.WitnessShortfall, "one refusal must not raise DuplicateSignerDetected")
        self.assertFalse(a.duplicate_detected)
        self.assertIsNotNone(a.pending_attempt(), "the request stays pending and is repeated later")

    def test_a_restarted_halted_copy_is_quarantined(self) -> None:
        # After the 2-2 split a restarted copy finds two witnesses with its pending request and
        # two with the other copy's operation at the same sequence number: never three, so the
        # start-up check is final (quarantined), not a second DUPLICATE_SIGNER_HALT.
        a, b = self.two_live_copies()
        self.only("wit1", "wit2")
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(a, 0)
        self.only("wit3", "wit4")
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(b, 1)
        self.only(*ALL)
        with self.assertRaises(m.DuplicateSignerDetected):
            a.settle_pending()
        self.close(a)
        again = self.open()
        self.assertEqual(self.starts(again), "quarantined")
        self.assertFalse(again.duplicate_detected)

    def test_refusals_are_recorded_per_witness(self) -> None:
        a, b = self.two_live_copies()
        self.only("wit3", "wit4")
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(b, 1)
        self.only("wit1", "wit3", "wit4")
        with self.assertRaises(m.DuplicateSignerDetected) as caught:
            self.nil_prevote(a, 0)                       # wit1 backs it; wit3 and wit4 refuse it
        self.assertIn("wit3", str(caught.exception))
        self.assertIn("wit4", str(caught.exception))


class NodeHaltsTest(LiveWitnesses):
    def test_a_running_validator_whose_copy_was_backed_first_halts_with_exit_code_4(self) -> None:
        # A real validator process (w2, not the round-0 proposer, alone, so its first request is
        # a Nil prevote after its propose timeout). Before that timeout another copy of w2's
        # database, at the same registered state, gets a different operation backed by all four
        # witnesses at the same sequence number. The process's own request is then refused by
        # every witness as conflicting, and it must stop with the diagnosis, not retry for ever.
        import json
        import time
        key, crt, _ = self.rig.pki.validator_certs["w2"]
        client2 = m.PinnedMTLSWitnessClient(tuple(m.WitnessEndpoint(**e) for e in self.eps), self.rig.pki.ca_crt,
                                            crt, key, production_mode=False)
        db = self.rig.root / "val_w2.db"
        boot = m.MultiHeightDurableSigner("w2", 1, {1: m.Roster("woven.p5", 1, ("w1", "w2", "w3", "w4"),
                                                                   ("e1", "e2", "e3", "e4"))},
                                          m.Ed25519Keyring(("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")), db,
                                          client2, timeout_duration_s=0.3, clock=self.clock, bootstrap_registration=True)
        self.assertFalse(boot.quarantined)
        boot.close()
        shutil.copy(db, self.root / "copy_w2.db")
        roster = m.Roster("woven.p5", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
        proc = self.rig.start_validator("w2", self.eps, {1: roster}, {0: "blk0"}, target_heights=1,
                                        timeout_s=3.0, extra_cfg={"max_runtime_s": 40.0})
        status = self.rig.root / "status_w2.json"
        t0 = time.monotonic()
        while not (status.exists() and json.loads(status.read_text() or "{}").get("quarantined") is False):
            self.assertLess(time.monotonic() - t0, 15.0, "the validator did not start")
            time.sleep(0.05)
        other = m.MultiHeightDurableSigner("w2", 1, {1: roster}, m.Ed25519Keyring(("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")),
                                           self.root / "copy_w2.db", client2, timeout_duration_s=0.3, clock=self.clock,
                                           bootstrap_registration=True)
        self.addCleanup(other.close)
        self.nil_prevote(other, 1)                       # backed by all four: seq 1 is the copy's
        rc = proc.wait(timeout=60)
        st = json.loads(status.read_text())
        self.assertEqual(rc, 4, proc.stderr.read()[-800:] if proc.stderr else "")
        self.assertTrue(st["metrics"].get("duplicate_signer_halted"))
        self.assertIn("DUPLICATE_SIGNER_HALT", proc.stdout.read())
        proc.stdout.close()
        proc.stderr.close()

    nil_prevote = DuplicateSignerTest.nil_prevote


if __name__ == "__main__":
    unittest.main()

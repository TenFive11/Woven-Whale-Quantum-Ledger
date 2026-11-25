#!/usr/bin/env python3
"""P4 defects D1-D5 (confirmed by probe on 2026-11-22) as regression tests for rev3.

Run: python3 -I verification/test_p4_defects.py
Each test is written to fail on the verbatim copy of run_p3_p4_repaired_suite.py and to pass
on run_p3_p4_rev3_suite.py. Where the fix needs a new API (D1's signer-owned clock, D3's
attested height advance, D5's signed requests), the D1 claim, D2, D3 resume and D4 tests fall
back to the old API, so the verbatim copy fails on the defect itself. The tests of the new
API's own rules (round ordering, weak or failed height advance, other-epoch signatures) fail
there because the API is missing.
"""

from __future__ import annotations

import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p3_p4_rev3_suite as m  # noqa: E402

ROSTER = m.Roster("woven.main", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
KR = m.Ed25519Keyring(ROSTER.all_validators)
Q33 = ("w1", "w2", "w3", "e1", "e2", "e3")


class FakeClock:
    """Signer-owned monotonic clock for tests; only the test (the signer's owner) moves it."""

    def __init__(self, t: float = 100.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def make_cluster(root: Path) -> "m.WitnessCluster":
    try:
        return m.WitnessCluster(root, validator_keyring=KR, roster=ROSTER)
    except TypeError:
        return m.WitnessCluster(root)


def make_signer(db: Path, cluster: "m.WitnessCluster", clock: FakeClock | None = None, height: int = 1):
    kwargs = {"height": height}
    if clock is not None:
        kwargs["clock"] = clock
    return m.MandatoryDurableSigner("w1", ROSTER, KR, db, cluster.client(), **kwargs)


def rpc(port: int, payload: dict) -> dict:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall((json.dumps(payload) + "\n").encode())
        return json.loads(s.makefile().readline())


def advance(key_id: str, signer_id: str, h: int, seq: int, lr: int, lv: str) -> dict:
    """An ADVANCE request, signed by `signer_id` when rev3's request signing exists."""
    payload = {"op": "ADVANCE", "key_id": key_id, "height": h, "seq": seq,
               "max_round": 0, "lock_round": lr, "lock_val": lv,
               "domain": ROSTER.domain, "epoch": ROSTER.epoch}
    if hasattr(m, "advance_request_body"):
        payload["auth_sig"] = KR.sign_hex(signer_id, m.advance_request_body(payload))
    return payload


class ClusterCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cl = make_cluster(self.root / "cl")
        (self.root / "cl").mkdir()
        self.cl.start_all()

    def tearDown(self) -> None:
        self.cl.stop_all()
        self._tmp.cleanup()


class D1SignerOwnedClock(ClusterCase):
    """D1: timeout evidence must be judged by the signer's own clock, not caller-supplied times."""

    def test_caller_cannot_claim_a_timeout(self) -> None:
        clock = FakeClock(100.0)
        try:
            s = make_signer(self.root / "cl" / "s.db", self.cl, clock=clock)
        except TypeError:  # verbatim copy: no signer clock, so the caller supplies both times
            s = make_signer(self.root / "cl" / "s.db", self.cl)
            try:
                s.start_round_clock(0, 100.0)
                with self.assertRaises(m.SignerRejection, msg="a caller-claimed timeout was signed"):
                    s.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", 1e9))
            finally:
                s.close()
            return
        try:
            s.start_round_clock(0)
            with self.assertRaises(m.SignerRejection):
                s.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", 1e9))  # claims a huge elapsed time
            clock.t = 100.0 + s.timeout_duration_s
            vote = s.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", 0.0))  # observed value is ignored
            self.assertEqual((vote.round_num, vote.value), (0, "Nil"))
        finally:
            s.close()

    def test_starting_a_later_round_early_banks_no_time(self) -> None:
        clock = FakeClock(100.0)
        s = make_signer(self.root / "cl" / "s.db", self.cl, clock=clock)
        try:
            s.start_round_clock(1)
            s.start_round_clock(2)  # started early, while round 1 is still running
            clock.t = 100.0 + s.timeout_duration_s
            with self.assertRaises(m.SignerRejection):
                s.sign_prevote_nil(1, m.TimeoutEvidence(1, "PROPOSE", clock.t))  # superseded round
            with self.assertRaises(m.SignerRejection):
                s.start_round_clock(1)  # rounds only move forward
            self.assertEqual(s.sign_prevote_nil(2, m.TimeoutEvidence(2, "PROPOSE", clock.t)).round_num, 2)
        finally:
            s.close()


class D2WitnessEquivocation(ClusterCase):
    """D2: a witness must not accept a second ADVANCE at the same (height, seq) with another payload."""

    def test_same_seq_conflicting_lock_rejected_identical_retry_accepted(self) -> None:
        port = self.cl.ports["wit1"]
        first = rpc(port, advance("w1", "w1", 1, 7, 0, "A"))
        self.assertTrue(first.get("ok"), first)
        retry = rpc(port, advance("w1", "w1", 1, 7, 0, "A"))
        self.assertTrue(retry.get("ok"), "an identical retry is idempotent")
        conflict = rpc(port, advance("w1", "w1", 1, 7, 0, "B"))
        self.assertFalse(conflict.get("ok"), "same seq with a different lock must be refused")


class D3MultiHeight(ClusterCase):
    """D3: a signer must be able to leave quarantine at height >= 2 after an attested height advance."""

    def test_height_two_resumes_and_height_one_replay_quarantines(self) -> None:
        db = self.root / "cl" / "s.db"
        clock = FakeClock(10.0)
        try:
            s1 = make_signer(db, self.cl, clock=clock, height=1)
        except TypeError:
            s1 = make_signer(db, self.cl, height=1)
        p = m.make_prop(ROSTER, KR, 1, 0, "A")
        s1.sign_prevote_value(0, p)
        s1.sign_precommit_and_lock(0, p, m.make_qc(ROSTER, KR, 1, 0, "PREVOTE", "A", Q33))
        if hasattr(s1, "advance_height"):
            s1.advance_height(m.make_qc(ROSTER, KR, 1, 0, "PRECOMMIT", "A", Q33))
        s1.close()

        try:
            s2 = make_signer(db, self.cl, clock=clock, height=2)
        except TypeError:
            s2 = make_signer(db, self.cl, height=2)
        try:
            self.assertFalse(s2.quarantined, "height 2 must resume after the attested advance")
            p2 = m.make_prop(ROSTER, KR, 2, 0, "B")
            self.assertEqual(s2.sign_prevote_value(0, p2).value, "B")
        finally:
            s2.close()

        stale = make_signer(db, self.cl, height=1) if not hasattr(m.MandatoryDurableSigner, "advance_height") \
            else make_signer(db, self.cl, clock=clock, height=1)
        try:
            self.assertTrue(stale.quarantined, "re-opening a finished height must quarantine")
        finally:
            stale.close()

    def test_height_advance_needs_a_precommit_quorum(self) -> None:
        if not hasattr(m.MandatoryDurableSigner, "advance_height"):
            self.fail("advance_height is missing: the signer has no attested way to change height")
        s = make_signer(self.root / "cl" / "s.db", self.cl, clock=FakeClock())
        try:
            weak = m.make_qc(ROSTER, KR, 1, 0, "PRECOMMIT", "A", ("w1", "w2", "e1", "e2"))
            with self.assertRaises(m.SignerRejection):
                s.advance_height(weak)
        finally:
            s.close()

    def test_failed_height_attestation_quarantines(self) -> None:
        s = make_signer(self.root / "cl" / "s.db", self.cl, clock=FakeClock())
        try:
            self.cl.stop_one("wit3")
            self.cl.stop_one("wit4")  # 2 of 4 left: no 3-of-4 witness quorum
            with self.assertRaises(Exception):
                s.advance_height(m.make_qc(ROSTER, KR, 1, 0, "PRECOMMIT", "A", Q33))
            self.assertEqual(s.height, 1)
            self.assertTrue(s.quarantined, "a partly attested height advance must halt the signer")
        finally:
            s.close()


class D4RetransmitBroadcasts(ClusterCase):
    """D4: after a crash between commit and broadcast, the retransmit must actually broadcast."""

    def test_recovered_vote_is_broadcast_once(self) -> None:
        clock = FakeClock(10.0)
        try:
            s = make_signer(self.root / "cl" / "s.db", self.cl, clock=clock)
            s.start_round_clock(0)
            clock.t += s.timeout_duration_s
            ev = m.TimeoutEvidence(0, "PROPOSE", clock.t)
        except TypeError:
            s = make_signer(self.root / "cl" / "s.db", self.cl)
            s.start_round_clock(0, 10.0)
            ev = m.TimeoutEvidence(0, "PROPOSE", 11.0)
        try:
            s.inject_fail_after_commit_before_broadcast = True
            with self.assertRaises(IOError):
                s.sign_prevote_nil(0, ev)
            s.inject_fail_after_commit_before_broadcast = False
            vote = s.sign_prevote_nil(0, ev)
            self.assertEqual(s.broadcast_log, [vote], "the recovered vote must be broadcast exactly once")
        finally:
            s.close()


class D5AuthenticatedAdvance(ClusterCase):
    """D5: only the key owner may advance its watermark on a witness."""

    def test_unsigned_and_wrong_key_advances_are_refused(self) -> None:
        port = self.cl.ports["wit2"]
        unsigned = {"op": "ADVANCE", "key_id": "w1", "height": 1, "seq": 999,
                    "max_round": 0, "lock_round": -1, "lock_val": "Nil"}
        self.assertFalse(rpc(port, unsigned).get("ok"), "an unsigned ADVANCE must be refused")
        forged = advance("w1", "w2", 1, 999, -1, "Nil")  # signed by w2's key for w1's watermark
        if "auth_sig" not in forged:
            self.fail("ADVANCE requests are not authenticated at all")
        self.assertFalse(rpc(port, forged).get("ok"), "an ADVANCE signed by another key must be refused")
        other = advance("w1", "w1", 1, 1, -1, "Nil")  # a genuine signature, for another epoch
        other["epoch"] = ROSTER.epoch + 1
        other["auth_sig"] = KR.sign_hex("w1", m.advance_request_body(other))
        self.assertFalse(rpc(port, other).get("ok"), "a signature for another epoch must be refused")
        genuine = advance("w1", "w1", 1, 1, -1, "Nil")
        self.assertTrue(rpc(port, genuine).get("ok"), "the key owner's signed ADVANCE is accepted")


if __name__ == "__main__":
    unittest.main()

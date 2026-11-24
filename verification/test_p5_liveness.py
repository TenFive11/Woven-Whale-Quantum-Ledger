#!/usr/bin/env python3
"""Liveness rules for run_p5_multiheight_testnet.py (stdlib unittest).

Round skip (weak certificate): a node at round r jumps to the highest round r' > r
in which votes from the current roster contain at least one honest validator. With at
most fW faulty Warp and fE faulty Weft members, that holds when the signers include
more than fW Warp members or more than fE Weft members. Byzantine votes alone can
never move an honest node.

Timeout backoff: a step in round r waits round_timeout(base, r), which grows with r,
so a round eventually outlasts any fixed message delay. The signer refuses timeout
evidence below the backed-off timeout of its round.

Locks: a validator the lock rule stops from prevoting a proposal prevotes Nil at once; the
prevote certificate behind a lock is relayed, and an honest proposer proposes the value of
the newest certificate it knows, with that certificate as proof.

Messages from peers: a vote is stored only if it could stand in a certificate, a proposal
value must be a string, and a witness stores a request only if its database can hold it.

Run: python3 -I verification/test_p5_liveness.py
"""

from __future__ import annotations

import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p5_multiheight_testnet as m  # noqa: E402

ROSTER = m.Roster("woven.test", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))


class StubFence:
    """Witness fence that always attests; enough to unit-test signer-local rules."""

    def verify_continuity(self, *_args: object) -> bool:
        return True

    def attest_advance(self, *_args: object) -> None:
        return None


class ManualClock:
    """A monotonic clock the test moves; the signer reads it and nothing else (F2)."""

    def __init__(self, t: float = 100.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class ModelWitnesses:
    """Four witnesses without processes: each is an in-memory database written by the daemon's
    own storage function, behind the client's 3-of-4 threshold. `down` holds the indexes that
    do not answer."""

    def __init__(self) -> None:
        self.conns = []
        for _ in range(4):
            conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
            conn.executescript(m.WITNESS_SCHEMA)
            self.conns.append(conn)
        self.lock = threading.Lock()
        self.down: set = set()
        self.requests: list = []                      # (height, seq, max_round, lock_round, lock_val) as sent

    def close(self) -> None:
        for conn in self.conns:
            conn.close()

    def attest_advance(self, kid: str, h: int, seq: int, mr: int, lr: int, lv: str) -> None:
        self.requests.append((h, seq, mr, lr, lv))
        ok = sum(1 for i, conn in enumerate(self.conns)
                 if i not in self.down and m.witness_store_advance(conn, self.lock, kid, h, seq, mr, lr, lv) is None)
        if ok < 3:
            raise m.WitnessShortfall(f"model witness quorum failed: {ok} < 3")

    def watermark(self, i: int, kid: str) -> tuple:
        row = self.conns[i].execute(
            "SELECT height, max_seq, max_round, lock_round, lock_val FROM watermarks WHERE key_id=?", (kid,)).fetchone()
        return tuple(row) if row is not None else (0, 0, -1, -1, "Nil")

    def verify_continuity(self, kid: str, h: int, seq: int, mr: int, lr: int, lv: str) -> bool:
        return sum(1 for i in range(4) if i not in self.down and self.watermark(i, kid) == (h, seq, mr, lr, lv)) >= 3


class RoundTimeoutTest(unittest.TestCase):
    def test_round_zero_is_the_base(self) -> None:
        self.assertAlmostEqual(m.round_timeout(0.3, 0), 0.3)

    def test_grows_strictly_with_round(self) -> None:
        values = [m.round_timeout(0.3, r) for r in range(12)]
        self.assertTrue(all(a < b for a, b in zip(values, values[1:])), values)

    def test_exceeds_any_fixed_delay_eventually(self) -> None:
        self.assertGreater(m.round_timeout(0.3, 40), 5.0)

    def test_rejects_negative_round(self) -> None:
        with self.assertRaises(ValueError):
            m.round_timeout(0.3, -1)


class WeakCertificateTest(unittest.TestCase):
    def test_in_bound_faulty_pair_is_not_enough(self) -> None:
        # One Warp + one Weft member may both be Byzantine (fW = fE = 1).
        self.assertFalse(ROSTER.has_honest_member({"w4", "e4"}))
        self.assertFalse(ROSTER.has_honest_member({"w1", "e1"}))

    def test_more_than_f_on_one_axis_is_enough(self) -> None:
        self.assertTrue(ROSTER.has_honest_member({"w1", "w2"}))
        self.assertTrue(ROSTER.has_honest_member({"e3", "e4"}))

    def test_non_members_do_not_count(self) -> None:
        self.assertFalse(ROSTER.has_honest_member({"w9", "x1", "e9"}))


class SkipTargetRoundTest(unittest.TestCase):
    def test_skips_to_highest_round_with_weak_certificate(self) -> None:
        signers = {1: {"w1", "w2", "w3"}, 5: {"w1", "w2"}, 7: {"w4", "e4"}}
        self.assertEqual(m.skip_target_round(2, signers, ROSTER), 5)

    def test_no_skip_without_evidence_above_current_round(self) -> None:
        self.assertIsNone(m.skip_target_round(2, {}, ROSTER))
        self.assertIsNone(m.skip_target_round(2, {0: {"w1", "w2"}, 2: {"w1", "w2"}}, ROSTER))

    def test_byzantine_only_votes_never_move_a_node(self) -> None:
        self.assertIsNone(m.skip_target_round(0, {9: {"w4", "e4"}, 3: {"w9", "w8"}}, ROSTER))


class CertRebroadcastTest(unittest.TestCase):
    """Rebroadcast only the newest commit certificate each tick; all of them every Nth tick.

    Measured on 2 CPUs (C3): re-sending every certificate every 0.2 s was about half of
    all mTLS sends, starving the CPU and failing 3 of 10 runs.
    """

    def test_newest_only_on_ordinary_ticks(self) -> None:
        self.assertEqual(m.cert_heights_due([0, 1, 2], tick=1, full_every=10), [2])
        self.assertEqual(m.cert_heights_due([2, 0, 1], tick=7, full_every=10), [2])

    def test_all_heights_on_full_ticks(self) -> None:
        self.assertEqual(m.cert_heights_due([2, 0, 1], tick=0, full_every=10), [0, 1, 2])
        self.assertEqual(m.cert_heights_due([0, 1], tick=20, full_every=10), [0, 1])

    def test_no_certificates(self) -> None:
        self.assertEqual(m.cert_heights_due([], tick=0, full_every=10), [])
        self.assertEqual(m.cert_heights_due([], tick=3, full_every=10), [])

    def test_rejects_non_positive_period(self) -> None:
        with self.assertRaises(ValueError):
            m.cert_heights_due([0], tick=0, full_every=0)


class HarnessPortTest(unittest.TestCase):
    """Change 15: harness ports come from outside the kernel's ephemeral range. A port taken
    with bind(0) is in that range, and before the process it was meant for could bind it,
    another process's outgoing connection could be given the same number: the validator
    then failed to start with 'Address already in use'."""

    def test_ports_are_outside_the_ephemeral_range_and_distinct(self) -> None:
        low, high = m._ephemeral_port_range()
        self.assertLess(low, high)
        ports = [m._free_port() for _ in range(40)]
        self.assertEqual(len(set(ports)), len(ports))
        for port in ports:
            self.assertFalse(low <= port <= high, f"{port} is inside the ephemeral range {low}-{high}")
            self.assertTrue(1024 < port < 65536)

    def test_falls_back_when_every_port_is_ephemeral(self) -> None:
        real = m._ephemeral_port_range
        m._ephemeral_port_range = lambda: (1, 65535)
        try:
            self.assertTrue(1024 < m._free_port() < 65536)
        finally:
            m._ephemeral_port_range = real

    def test_a_port_in_use_is_not_handed_out(self) -> None:
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
            held.bind(("127.0.0.1", m._free_port()))
            held.listen(1)
            taken = held.getsockname()[1]
            self.assertNotIn(taken, [m._free_port() for _ in range(40)])


class ConcurrentAttestationTest(unittest.TestCase):
    """Witnesses are contacted concurrently; all are still contacted and the threshold holds.

    Measured in C3 on 2 CPUs: serial attestation took 144 ms p50 / 243 ms max per vote,
    longer than early-round step timeouts with zero honest slack.
    """

    DELAY_S = 0.2

    def _client(self, failing: int = 0) -> "m.PinnedMTLSWitnessClient":
        client = m.PinnedMTLSWitnessClient.__new__(m.PinnedMTLSWitnessClient)
        client.endpoints = tuple(m.WitnessEndpoint(f"wit{i}", "127.0.0.1", 1, "00" * 32, "a" * 64) for i in range(4))
        client.threshold = 3
        client.contacted = []
        fail_ids = {f"wit{i}" for i in range(failing)}

        def fake_rpc(ep: "m.WitnessEndpoint", payload: dict, verify_sig: bool = True) -> object:
            import time as _t
            _t.sleep(self.DELAY_S)
            client.contacted.append(ep.witness_id)
            return None if ep.witness_id in fail_ids else {"ok": True, "height": 0, "max_seq": 0,
                                                            "max_round": -1, "lock_round": -1, "lock_val": "Nil"}

        client.rpc_one = fake_rpc
        return client

    def test_attestation_contacts_witnesses_concurrently(self) -> None:
        import time as _t
        client = self._client()
        t0 = _t.monotonic()
        client.attest_advance("w1", 0, 1, 0, -1, "Nil")
        self.assertLess(_t.monotonic() - t0, 2 * self.DELAY_S)
        self.assertEqual(sorted(client.contacted), ["wit0", "wit1", "wit2", "wit3"])

    def test_threshold_still_enforced(self) -> None:
        self._client(failing=1).attest_advance("w1", 0, 1, 0, -1, "Nil")
        with self.assertRaises(m.SignerRejection):
            self._client(failing=2).attest_advance("w1", 0, 1, 0, -1, "Nil")

    def test_a_shortfall_is_a_rejection_the_node_can_tell_apart(self) -> None:
        # Change 16: the node retries after a witness shortfall and halts on any other refusal
        # of a height advance, so the two must be distinguishable, and a shortfall must still
        # be a SignerRejection for every caller that treats it as one.
        self.assertTrue(issubclass(m.WitnessShortfall, m.SignerRejection))
        with self.assertRaises(m.WitnessShortfall):
            self._client(failing=2).attest_advance("w1", 0, 1, 0, -1, "Nil")

    def test_continuity_checks_witnesses_concurrently(self) -> None:
        import time as _t
        client = self._client()
        t0 = _t.monotonic()
        self.assertTrue(client.verify_continuity("w1", 0, 0, -1, -1, "Nil"))
        self.assertLess(_t.monotonic() - t0, 2 * self.DELAY_S)
        self.assertFalse(self._client(failing=2).verify_continuity("w1", 0, 0, -1, -1, "Nil"))


class SignerBackoffTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        keyring = m.Ed25519Keyring(ROSTER.all_validators)
        self.clock = ManualClock()
        self.signer = m.MultiHeightDurableSigner(
            "w1", 1, {1: ROSTER}, keyring, Path(self._tmp.name) / "s.db", StubFence(),
            timeout_duration_s=0.3, clock=self.clock,
        )
        self.assertFalse(self.signer.quarantined)

    def tearDown(self) -> None:
        self.signer.close()
        self._tmp.cleanup()

    def test_refuses_base_timeout_in_a_later_round(self) -> None:
        self.signer.start_step_clock(0, 4, "PROPOSE")
        self.clock.t += 0.31
        with self.assertRaises(m.SignerRejection):
            self.signer.sign_prevote_nil(4, m.TimeoutEvidence(4, "PROPOSE", self.clock.t))

    def test_accepts_backed_off_timeout(self) -> None:
        self.signer.start_step_clock(0, 4, "PROPOSE")
        self.clock.t += m.round_timeout(0.3, 4)
        vote = self.signer.sign_prevote_nil(4, m.TimeoutEvidence(4, "PROPOSE", self.clock.t))
        self.assertEqual((vote.round_num, vote.value), (4, "Nil"))


class SignerOwnedClockTest(unittest.TestCase):
    """F2 (P4 defect D1 in the P5 signer): a timeout is decided on the signer's own clock. The
    caller supplies neither the start of a step nor the time it claims to have observed."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.clock = ManualClock()
        self.signer = m.MultiHeightDurableSigner(
            "w1", 1, {1: ROSTER}, m.Ed25519Keyring(ROSTER.all_validators), Path(self._tmp.name) / "s.db", StubFence(),
            timeout_duration_s=0.3, clock=self.clock,
        )

    def tearDown(self) -> None:
        self.signer.close()
        self._tmp.cleanup()

    def test_forged_future_evidence_is_refused(self) -> None:
        self.signer.start_step_clock(0, 0, "PROPOSE")
        forged = m.TimeoutEvidence(0, "PROPOSE", self.clock.t + 1_000_000.0)     # "a million seconds have passed"
        with self.assertRaises(m.SignerRejection):
            self.signer.sign_prevote_nil(0, forged)
        self.clock.t += 0.3                                                         # the real timeout does pass
        self.assertEqual(self.signer.sign_prevote_nil(0, forged).value, "Nil")

    def test_the_caller_cannot_supply_or_backdate_the_start(self) -> None:
        with self.assertRaises(TypeError):
            self.signer.start_step_clock(0, 0, "PROPOSE", self.clock.t - 1_000_000.0)
        self.signer.start_step_clock(0, 0, "PROPOSE")
        self.assertEqual(self.signer._step_started[(0, 0, "PROPOSE")], self.clock.t)
        self.clock.t += 0.2
        self.signer.start_step_clock(0, 0, "PROPOSE")                             # starting again does not move it either way
        self.assertEqual(self.signer._step_started[(0, 0, "PROPOSE")], self.clock.t - 0.2)

    def test_time_cannot_be_banked_by_starting_a_later_round_early(self) -> None:
        self.signer.start_step_clock(0, 0, "PROPOSE")
        self.signer.start_step_clock(0, 5, "PROPOSE")                             # pre-start round 5 while still in round 0
        self.clock.t += 0.3
        with self.assertRaises(m.SignerRejection):                                # round 0 is forfeited: a later round has started
            self.signer.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", self.clock.t))
        with self.assertRaises(m.SignerRejection):                                # and round 5 needs its own, longer timeout in full
            self.signer.sign_prevote_nil(5, m.TimeoutEvidence(5, "PROPOSE", self.clock.t))
        self.clock.t += m.round_timeout(0.3, 5) - 0.3
        self.assertEqual(self.signer.sign_prevote_nil(5, m.TimeoutEvidence(5, "PROPOSE", self.clock.t)).round_num, 5)

    def test_an_earlier_round_or_another_height_cannot_be_started(self) -> None:
        self.signer.start_step_clock(0, 3, "PROPOSE")
        with self.assertRaises(m.SignerRejection):
            self.signer.start_step_clock(0, 2, "PROPOSE")
        with self.assertRaises(m.SignerRejection):
            self.signer.start_step_clock(1, 0, "PROPOSE")                         # the signer is at height 0

    def test_a_timeout_without_a_started_clock_is_refused(self) -> None:
        self.clock.t += 10.0
        with self.assertRaises(m.SignerRejection):
            self.signer.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", self.clock.t))

    def test_forged_future_evidence_is_refused_for_a_nil_precommit(self) -> None:
        self.signer.start_step_clock(0, 0, "PROPOSE")
        self.clock.t += 0.3
        self.signer.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", self.clock.t))
        self.signer.start_step_clock(0, 0, "PREVOTE")
        forged = m.TimeoutEvidence(0, "PREVOTE", self.clock.t + 1_000_000.0)
        with self.assertRaises(m.SignerRejection):
            self.signer.sign_precommit_nil(0, forged)
        self.clock.t += 0.3
        vote = self.signer.sign_precommit_nil(0, forged)
        self.assertEqual((vote.kind, vote.value), ("PRECOMMIT", "Nil"))

    def test_the_prevote_clock_starts_only_after_the_prevote_is_signed(self) -> None:
        # Otherwise a caller starts both clocks of a round at once and has the Nil precommit
        # after one timeout instead of two.
        self.signer.start_step_clock(0, 0, "PROPOSE")
        with self.assertRaises(m.SignerRejection):
            self.signer.start_step_clock(0, 0, "PREVOTE")
        self.clock.t += 0.3
        self.signer.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", self.clock.t))
        self.signer.start_step_clock(0, 0, "PREVOTE")
        with self.assertRaises(m.SignerRejection):                                # the prevote step has only just begun
            self.signer.sign_precommit_nil(0, m.TimeoutEvidence(0, "PREVOTE", self.clock.t))

    def test_only_the_two_steps_that_time_out_have_clocks(self) -> None:
        for step in ("PRECOMMIT", "COMMIT", ""):
            with self.assertRaises(m.SignerRejection):
                self.signer.start_step_clock(0, 0, step)


class VoteFitsCertificateTest(unittest.TestCase):
    """Change 13: a node stores a vote only if it could stand in a certificate. Certificates
    are assembled from every stored vote for a (epoch, height, round, value), and one vote
    that fails verification spoils the whole certificate."""

    ROSTERS = {1: ROSTER}

    def vote(self, **over: object) -> "m.SignedVote":
        fields: dict = dict(domain=ROSTER.domain, epoch=1, height=0, round_num=0, kind="PREVOTE", value="X",
                            signer="w1", sig_hex="00")
        fields.update(over)
        return m.SignedVote(**fields)

    def test_well_formed_votes_fit(self) -> None:
        for over in ({}, {"kind": "PRECOMMIT"}, {"value": "Nil"}, {"signer": "e4", "round_num": 9, "height": 3}):
            self.assertTrue(m.vote_fits_certificate(self.vote(**over), self.ROSTERS), over)

    def test_another_domain_does_not_fit(self) -> None:
        self.assertFalse(m.vote_fits_certificate(self.vote(domain="woven.other"), self.ROSTERS))

    def test_a_kind_that_is_neither_prevote_nor_precommit_does_not_fit(self) -> None:
        for kind in ("PRECOMIT", "prevote", "", "PROPOSAL"):
            self.assertFalse(m.vote_fits_certificate(self.vote(kind=kind), self.ROSTERS), kind)

    def test_unpinned_epoch_or_a_stranger_does_not_fit(self) -> None:
        self.assertFalse(m.vote_fits_certificate(self.vote(epoch=2), self.ROSTERS))
        self.assertFalse(m.vote_fits_certificate(self.vote(signer="w9"), self.ROSTERS))

    def test_fields_of_the_wrong_type_do_not_fit(self) -> None:
        for over in ({"value": ["X"]}, {"value": {"X": 1}}, {"value": 7}, {"value": ""}, {"value": None},
                     {"epoch": [1]}, {"epoch": "1"}, {"epoch": True}, {"height": "0"}, {"height": -1},
                     {"round_num": 1.0}, {"round_num": -1}, {"signer": ["w1"]}, {"signer": None},
                     {"domain": None}, {"kind": ["PREVOTE"]}, {"sig_hex": 0}):
            self.assertFalse(m.vote_fits_certificate(self.vote(**over), self.ROSTERS), over)

    def test_why_one_unfit_vote_spoils_a_certificate(self) -> None:
        keys = m.Ed25519Keyring(ROSTER.all_validators)

        def signed(vid: str, domain: str) -> "m.SignedVote":
            unsigned = m.SignedVote(domain, 1, 0, 0, "PREVOTE", "X", vid, "")
            return m.SignedVote(domain, 1, 0, 0, "PREVOTE", "X", vid, keys.sign_hex(vid, unsigned.body_bytes()))

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        signer = m.MultiHeightDurableSigner("e4", 1, {1: ROSTER}, keys, Path(tmp.name) / "e4.db", StubFence())
        self.addCleanup(signer.close)
        good = tuple(signed(v, ROSTER.domain) for v in ("w1", "w3", "w4", "e2", "e3", "e4"))
        signer.verify_qc_for_roster(ROSTER, m.QuorumCert(ROSTER.domain, 1, 0, 0, "PREVOTE", "X", good), 0, 0, "PREVOTE", "X")
        unfit = signed("w2", "woven.other")                              # valid signature, other domain
        self.assertTrue(keys.verify_hex("w2", unfit.body_bytes(), unfit.sig_hex))
        self.assertFalse(m.vote_fits_certificate(unfit, self.ROSTERS))
        with self.assertRaises(m.SignerRejection):
            signer.verify_qc_for_roster(ROSTER, m.QuorumCert(ROSTER.domain, 1, 0, 0, "PREVOTE", "X", good + (unfit,)),
                                        0, 0, "PREVOTE", "X")


class WitnessRequestTest(unittest.TestCase):
    """Change 14: a witness stores an ADVANCE request only if its database can hold it."""

    def test_requests_a_signer_sends_are_storable(self) -> None:
        for fields in ((0, 1, 0, -1, "Nil"), (3, 17, 6, 6, "blk_h3"), (0, 0, -1, -1, "Nil"),
                       (2 ** 63 - 1, 2 ** 63 - 1, 2 ** 63 - 1, 2 ** 63 - 1, "x" * m.WITNESS_LOCK_VAL_MAX)):
            self.assertTrue(m.witness_request_storable(*fields), fields)

    def test_numbers_the_database_cannot_hold_are_refused(self) -> None:
        for fields in ((10 ** 30, 1, 0, -1, "Nil"), (2 ** 63, 1, 0, -1, "Nil"), (1, 2 ** 63, 0, -1, "Nil"),
                       (1, 1, 2 ** 63, -1, "Nil"), (1, 1, 0, 2 ** 63, "Nil"),
                       (-1, 1, 0, -1, "Nil"), (1, -1, 0, -1, "Nil"), (1, 1, -2, -1, "Nil"), (1, 1, 0, -2, "Nil")):
            self.assertFalse(m.witness_request_storable(*fields), fields)

    def test_fields_of_the_wrong_type_are_refused(self) -> None:
        for fields in ((1, [3], 0, -1, "Nil"), ("1", 1, 0, -1, "Nil"), (1, 1, 0.0, -1, "Nil"), (True, 1, 0, -1, "Nil"),
                       (1, 1, 0, None, "Nil"), (None, None, None, None, None), (1, 1, 0, -1, 7), (1, 1, 0, -1, ["Nil"])):
            self.assertFalse(m.witness_request_storable(*fields), fields)

    def test_lock_values_that_are_not_storable_text_are_refused(self) -> None:
        for lock_val in ("", "\ud800", "x" * (m.WITNESS_LOCK_VAL_MAX + 1)):
            self.assertFalse(m.witness_request_storable(1, 1, 0, -1, lock_val), repr(lock_val)[:20])


class WitnessStoreTest(unittest.TestCase):
    """Change 14: the witness's one database connection is never left inside a transaction."""

    def connection(self, schema: str) -> "sqlite3.Connection":
        conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        conn.executescript(schema)
        self.addCleanup(conn.close)
        return conn

    def test_advance_is_stored_and_a_regression_refused(self) -> None:
        conn = self.connection(m.WITNESS_SCHEMA)
        lock = threading.Lock()
        self.assertIsNone(m.witness_store_advance(conn, lock, "w1", 1, 5, 0, -1, "Nil"))
        self.assertIsNone(m.witness_store_advance(conn, lock, "w1", 1, 6, 1, 1, "X"))
        self.assertEqual(m.witness_store_advance(conn, lock, "w1", 1, 5, 0, -1, "Nil"), "monotonic_regression")
        self.assertEqual(conn.execute("SELECT height, max_seq, lock_val FROM watermarks WHERE key_id='w1'").fetchone(), (1, 6, "X"))
        self.assertFalse(conn.in_transaction)

    def test_a_failed_statement_is_rolled_back_and_the_next_request_served(self) -> None:
        # A table that refuses heights of 100 and more stands in for any statement that fails.
        conn = self.connection(m.WITNESS_SCHEMA.replace("height      INTEGER NOT NULL,", "height      INTEGER NOT NULL CHECK (height < 100),"))
        lock = threading.Lock()
        self.assertEqual(m.witness_store_advance(conn, lock, "w2", 500, 1, 0, -1, "Nil"), "storage_error")
        self.assertFalse(conn.in_transaction, "the connection every validator shares was left inside a transaction")
        self.assertIsNone(m.witness_store_advance(conn, lock, "w1", 1, 1, 0, -1, "Nil"))
        self.assertIsNone(conn.execute("SELECT 1 FROM watermarks WHERE key_id='w2'").fetchone())


class WitnessEqualSequenceTest(unittest.TestCase):
    """F1 (P4 defect D2 in the P5 witness): the same (height, seq) again is a replay only if
    nothing else differs. Anything else at that sequence number is a second history."""

    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self.conn.executescript(m.WITNESS_SCHEMA)
        self.addCleanup(self.conn.close)
        self.lock = threading.Lock()
        self.assertIsNone(m.witness_store_advance(self.conn, self.lock, "w1", 1, 5, 2, 1, "X"))

    def watermark(self) -> tuple:
        return tuple(self.conn.execute("SELECT height, max_seq, max_round, lock_round, lock_val FROM watermarks").fetchone())

    def test_conflicting_request_at_an_equal_sequence_is_refused(self) -> None:
        for name, (mr, lr, lv) in (("max_round", (3, 1, "X")), ("lock_round", (2, 2, "X")), ("lock_val", (2, 1, "Y")),
                                   ("unlocked", (2, -1, "Nil"))):
            self.assertEqual(m.witness_store_advance(self.conn, self.lock, "w1", 1, 5, mr, lr, lv),
                             "conflicting_equal_sequence_advance", name)
            self.assertEqual(self.watermark(), (1, 5, 2, 1, "X"), name)
        self.assertFalse(self.conn.in_transaction)

    def test_identical_replay_is_accepted(self) -> None:
        self.assertIsNone(m.witness_store_advance(self.conn, self.lock, "w1", 1, 5, 2, 1, "X"))
        self.assertEqual(self.watermark(), (1, 5, 2, 1, "X"))

    def test_a_higher_sequence_or_height_still_advances(self) -> None:
        self.assertIsNone(m.witness_store_advance(self.conn, self.lock, "w1", 1, 6, 2, 2, "Y"))
        self.assertIsNone(m.witness_store_advance(self.conn, self.lock, "w1", 2, 6, -1, -1, "Nil"))
        self.assertEqual(self.watermark(), (2, 6, -1, -1, "Nil"))

    def test_another_key_is_not_affected(self) -> None:
        self.assertIsNone(m.witness_store_advance(self.conn, self.lock, "e1", 1, 5, 9, 9, "Z"))


class SignerSequenceTest(unittest.TestCase):
    """F1 seen from the signer. A request the witnesses did not back is repeated unchanged, under
    the same sequence number (the next signed slot), and nothing else is signed before it is
    backed. So an honest retry is never an equal-sequence conflict, a failed attempt gains no
    sequence number, and a stale copy of the signer's database is refused however often it tries."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.keys = m.Ed25519Keyring(ROSTER.all_validators)
        self.clock = ManualClock()
        self.witnesses = ModelWitnesses()
        self.addCleanup(self.witnesses.close)
        self.db = Path(self._tmp.name) / "w1.db"
        self.signer = self.open()

    def tearDown(self) -> None:
        self.current.close()

    def open(self, db: Optional[Path] = None) -> "m.MultiHeightDurableSigner":
        """Open (or reopen, after close) the validator's signer on the same database and witnesses."""
        self.current = m.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, self.keys, db or self.db,
                                                  self.witnesses, timeout_duration_s=0.3, clock=self.clock)
        return self.current

    def open_copy(self, name: str) -> "m.MultiHeightDurableSigner":
        """A second signer for the same key on a copy of the database as it is now: the clone or
        restored backup the witnesses exist to stop."""
        copy = Path(self._tmp.name) / name
        shutil.copyfile(self.db, copy)
        clone = m.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, self.keys, copy,
                                           self.witnesses, timeout_duration_s=0.3, clock=self.clock)
        self.addCleanup(clone.close)
        return clone

    def nil_prevote(self, signer: "m.MultiHeightDurableSigner", round_num: int) -> "m.SignedVote":
        signer.start_step_clock(signer.height, round_num, "PROPOSE")
        self.clock.t += m.round_timeout(0.3, round_num)
        return signer.sign_prevote_nil(round_num, m.TimeoutEvidence(round_num, "PROPOSE", self.clock.t))

    def proposal(self, round_num: int, value: str) -> "m.SignedProposal":
        who = ROSTER.scheduled_proposer(0, round_num)
        unsigned = m.SignedProposal(ROSTER.domain, 1, 0, round_num, value, -1, None, who, "")
        return m.SignedProposal(ROSTER.domain, 1, 0, round_num, value, -1, None, who,
                                self.keys.sign_hex(who, unsigned.body_bytes()))

    def certificate(self, height: int, round_num: int, kind: str, value: str, *own: "m.SignedVote") -> "m.QuorumCert":
        votes = list(own)
        for vid in ("w2", "w3", "w4", "e1", "e2", "e3"):
            unsigned = m.SignedVote(ROSTER.domain, 1, height, round_num, kind, value, vid, "")
            votes.append(m.SignedVote(ROSTER.domain, 1, height, round_num, kind, value, vid,
                                      self.keys.sign_hex(vid, unsigned.body_bytes())))
        return m.QuorumCert(ROSTER.domain, 1, height, round_num, kind, value, tuple(votes))

    def marks(self) -> list:
        return [self.witnesses.watermark(i, "w1") for i in range(4)]

    def test_a_retry_repeats_the_same_request(self) -> None:
        self.nil_prevote(self.signer, 0)
        self.witnesses.down = {0, 1}
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 1)
        self.assertEqual(self.signer._lookup_slot(1, "PREVOTE"), None, "a refused attempt signs nothing")
        self.assertEqual(self.signer.pending_attempt(), (0, 2, 1, -1, "Nil"))
        with self.assertRaises(m.WitnessShortfall):
            self.signer.settle_pending()
        self.witnesses.down = set()
        what, vote, lock_cert = self.signer.settle_pending()
        self.assertEqual((what, vote.round_num, vote.kind, vote.value, lock_cert), ("VOTE", 1, "PREVOTE", "Nil", None))
        self.assertTrue(self.keys.verify_hex("w1", vote.body_bytes(), vote.sig_hex))
        self.assertIsNone(self.signer.pending_attempt())
        self.assertEqual(self.witnesses.requests, [(0, 1, 0, -1, "Nil")] + [(0, 2, 1, -1, "Nil")] * 3,
                         "a failed attempt gains no sequence number and the retry changes nothing")
        self.assertEqual(self.marks(), [(0, 2, 1, -1, "Nil")] * 4)

    def test_nothing_else_is_signed_while_an_attempt_awaits_its_witnesses(self) -> None:
        # Two witnesses record the round-0 attempt and two are down, so it fails. The validator is
        # then pulled to round 3 (a round skip). It may not sign there first: the round-0 request
        # comes first, unchanged, so no witness ever sees two requests under one sequence number.
        self.witnesses.down = {0, 1}
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 0)
        self.witnesses.down = set()
        sent = len(self.witnesses.requests)
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 3)
        with self.assertRaises(m.WitnessShortfall):
            self.signer.advance_height(0, "blk", self.certificate(0, 0, "PRECOMMIT", "blk"))
        self.assertEqual(len(self.witnesses.requests), sent, "a refused call asks the witnesses nothing")
        self.assertEqual(self.signer.settle_pending()[1].round_num, 0)
        vote = self.nil_prevote(self.signer, 3)
        self.assertEqual((vote.round_num, vote.value), (3, "Nil"))
        self.assertEqual(self.marks(), [(0, 2, 3, -1, "Nil")] * 4)

    def test_settling_without_a_pending_attempt_is_refused(self) -> None:
        with self.assertRaises(m.SignerRejection):
            self.signer.settle_pending()

    def test_a_stale_copy_of_the_database_is_refused_however_often_it_tries(self) -> None:
        # Both pass the start-up check, then the original signs eight more votes. The copy's next
        # sequence number is behind every witness, and failing must not move it forward.
        self.nil_prevote(self.signer, 0)
        stale = self.open_copy("stale.db")
        self.assertFalse(stale.quarantined)
        for round_num in range(1, 5):
            self.nil_prevote(self.signer, round_num)
            self.signer.start_step_clock(0, round_num, "PREVOTE")
            self.clock.t += m.round_timeout(0.3, round_num)
            self.signer.sign_precommit_nil(round_num, m.TimeoutEvidence(round_num, "PREVOTE", self.clock.t))
        before = self.marks()
        self.assertEqual(before, [(0, 9, 4, -1, "Nil")] * 4)
        sent = len(self.witnesses.requests)
        with self.assertRaises(m.WitnessShortfall):
            stale.sign_prevote_value(1, self.proposal(1, "V"))
        for _ in range(60):
            with self.assertRaises(m.WitnessShortfall):
                stale.settle_pending()
        self.assertEqual(set(self.witnesses.requests[sent:]), {(0, 2, 1, -1, "Nil")}, "every attempt is the same request")
        self.assertIsNone(stale._lookup_slot(1, "PREVOTE"), "the stale copy must never sign")
        self.assertEqual(self.marks(), before, "and it must not move any witness")

    def test_two_copies_cannot_both_precommit_differently(self) -> None:
        # Two live copies at the same state. One prevotes and precommits V in round 1 (and locks);
        # the other must then be unable to precommit Nil there, however often it tries.
        self.nil_prevote(self.signer, 0)
        other = self.open_copy("other.db")
        prop = self.proposal(1, "V")
        self.signer.start_step_clock(0, 1, "PROPOSE")
        own = self.signer.sign_prevote_value(1, prop)
        # Recorded limit, unchanged from the supplied design: a prevote changes no witness field,
        # so the copy's Nil prevote under the same sequence number is a replay to the witnesses.
        self.nil_prevote(other, 1)
        self.signer.sign_precommit_and_lock(1, prop, self.certificate(0, 1, "PREVOTE", "V", own))
        self.assertEqual(self.marks(), [(0, 3, 1, 1, "V")] * 4)
        other.start_step_clock(0, 1, "PREVOTE")
        self.clock.t += m.round_timeout(0.3, 1)
        with self.assertRaises(m.WitnessShortfall):
            other.sign_precommit_nil(1, m.TimeoutEvidence(1, "PREVOTE", self.clock.t))
        for _ in range(60):
            with self.assertRaises(m.WitnessShortfall):
                other.settle_pending()
        self.assertIsNone(other._lookup_slot(1, "PRECOMMIT"), "the second copy must never release a conflicting precommit")
        self.assertEqual(self.marks(), [(0, 3, 1, 1, "V")] * 4, "the witnesses keep the lock they attested")

    def test_restart_after_a_clean_run_is_not_quarantined(self) -> None:
        self.nil_prevote(self.signer, 0)
        self.nil_prevote(self.signer, 1)
        self.signer.close()
        again = self.open()
        self.assertFalse(again.quarantined)
        self.assertEqual(again.min_new_signing_round, 2)

    def test_restart_after_a_shortfall_follows_what_the_witnesses_hold(self) -> None:
        self.nil_prevote(self.signer, 0)
        self.witnesses.down = {0, 1, 2}                       # one witness records the failed attempt
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 1)
        self.witnesses.down = set()
        self.signer.close()
        again = self.open()
        self.assertFalse(again.quarantined, "three witnesses still hold the signer's own state")
        # Nothing was signed for the attempt the restart dropped, so the validator may now vote
        # differently under that sequence number; the one witness that recorded it refuses (F1)
        # and the other three are enough.
        vote = self.nil_prevote(again, 2)
        self.assertEqual((vote.round_num, vote.value), (2, "Nil"))
        self.assertEqual(sorted(self.marks()), [(0, 2, 1, -1, "Nil")] + [(0, 2, 2, -1, "Nil")] * 3)

    def test_restart_is_quarantined_when_too_few_witnesses_match(self) -> None:
        self.nil_prevote(self.signer, 0)
        self.witnesses.down = {0, 1}                          # two witnesses record the failed attempt
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 1)
        self.witnesses.down = set()
        self.signer.close()
        self.assertTrue(self.open().quarantined, "only two witnesses match the signer's state: it cannot prove continuity")

    def test_a_height_advance_refused_by_a_shortfall_is_repeated_and_survives_a_restart(self) -> None:
        self.nil_prevote(self.signer, 0)
        cert = self.certificate(0, 0, "PRECOMMIT", "blk")
        self.witnesses.down = {0, 1}                          # two witnesses record the advance, two are down
        with self.assertRaises(m.WitnessShortfall):
            self.signer.advance_height(0, "blk", cert)
        self.assertEqual(self.signer.height, 0, "a refused advance leaves the signer where it was")
        self.assertEqual(self.signer.pending_attempt(), (1, 1, -1, -1, "Nil"))
        self.witnesses.down = set()
        # A vote at the old height could never be backed now (two witnesses are a height ahead),
        # so it must not be attempted before the advance: it would block the advance for good.
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 1)
        self.assertEqual(self.signer.settle_pending(), ("HEIGHT", (1, 1), None))
        self.assertEqual((self.signer.height, self.signer.epoch), (1, 1))
        self.nil_prevote(self.signer, 0)                      # and it votes at the new height
        self.assertEqual(self.witnesses.requests,
                         [(0, 1, 0, -1, "Nil"), (1, 1, -1, -1, "Nil"), (1, 1, -1, -1, "Nil"), (1, 2, 0, -1, "Nil")])
        self.signer.close()
        again = self.open()
        self.assertFalse(again.quarantined)
        self.assertEqual((again.height, again.min_new_signing_round), (1, 1))

    def test_an_unbacked_attempt_is_recorded_without_touching_the_supplied_intent_schema(self) -> None:
        # The intents table keeps Drop B's CHECK (resolved IN (0, 1)); "not backed yet" is a row elsewhere.
        self.witnesses.down = {0, 1}
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 0)
        rows = self.signer._conn.execute("SELECT intent_id, resolved FROM precommit_intents").fetchall()
        self.assertEqual([resolved for _id, resolved in rows], [0])
        self.assertEqual(self.signer._conn.execute("SELECT intent_id FROM unbacked_intents").fetchall(), [(rows[0][0],)])
        self.assertIn("CHECK (resolved IN (0, 1))", m.SIGNER_SCHEMA)
        self.witnesses.down = set()
        self.signer.settle_pending()
        self.assertEqual(self.signer._conn.execute("SELECT intent_id, resolved FROM precommit_intents").fetchall(),
                         [(rows[0][0], 1)], "the same intent is resolved once the witnesses back it")

    def test_riding_out_a_shortfall_and_carrying_on_survives_a_restart(self) -> None:
        self.nil_prevote(self.signer, 0)
        self.witnesses.down = {0, 1}
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 1)
        self.witnesses.down = set()
        self.signer.settle_pending()                          # the same request, backed this time
        self.nil_prevote(self.signer, 2)
        self.signer.close()
        again = self.open()
        self.assertFalse(again.quarantined)
        self.assertEqual(again.min_new_signing_round, 3)

    def test_a_precommit_that_awaits_its_witnesses_locks_only_when_backed(self) -> None:
        self.nil_prevote(self.signer, 0)
        prop = self.proposal(1, "V")
        self.signer.start_step_clock(0, 1, "PROPOSE")
        own = self.signer.sign_prevote_value(1, prop)
        cert = self.certificate(0, 1, "PREVOTE", "V", own)
        self.witnesses.down = {0, 1}
        with self.assertRaises(m.WitnessShortfall):
            self.signer.sign_precommit_and_lock(1, prop, cert)
        self.assertEqual((self.signer.locked_round, self.signer.lock_proof()), (-1, (-1, None)), "no lock before the witnesses back it")
        self.witnesses.down = set()
        what, vote, lock_cert = self.signer.settle_pending()
        self.assertEqual((what, vote.kind, vote.value), ("VOTE", "PRECOMMIT", "V"))
        self.assertEqual(lock_cert, cert, "the certificate behind the new lock comes back for the node to relay")
        self.assertEqual((self.signer.locked_round, self.signer.locked_val), (1, "V"))
        self.assertEqual(self.marks(), [(0, 3, 1, 1, "V")] * 4)


class ChooseProposalTest(unittest.TestCase):
    """Changes 10 and 11: an honest proposer proposes the value of the newest prevote
    certificate it knows for the height, its own lock's or one relayed to it, with that
    certificate as proof."""

    def cert(self, round_num: int, value: str) -> "m.QuorumCert":
        return m.QuorumCert(ROSTER.domain, 1, 0, round_num, "PREVOTE", value, ())

    def test_nothing_known_proposes_the_scheduled_value(self) -> None:
        self.assertEqual(m.choose_proposal("V", 0, m.NIL, None), ("V", -1, None))
        self.assertEqual(m.choose_proposal("V", 4, m.NIL, None), ("V", -1, None))

    def test_unlocked_proposer_proposes_a_relayed_certificate(self) -> None:
        cert = self.cert(0, "X")
        self.assertEqual(m.choose_proposal("V", 1, m.NIL, cert), ("X", 0, cert))

    def test_locked_proposer_proposes_its_lock_with_the_certificate(self) -> None:
        cert = self.cert(2, "X")
        self.assertEqual(m.choose_proposal("V", 5, "X", cert), ("X", 2, cert))

    def test_newer_certificate_for_another_value_goes_before_the_own_lock(self) -> None:
        newer = self.cert(3, "Y")                                      # the proposer is locked on X from an earlier round
        self.assertEqual(m.choose_proposal("V", 5, "X", newer), ("Y", 3, newer))

    def test_certificate_of_this_round_or_later_is_no_proof(self) -> None:
        for cert_round in (5, 6):
            cert = self.cert(cert_round, "X")
            self.assertEqual(m.choose_proposal("V", 5, m.NIL, cert), ("V", -1, None))
            self.assertEqual(m.choose_proposal("V", 5, "X", cert), ("X", -1, None))

    def test_locked_proposer_without_a_certificate_still_proposes_its_lock(self) -> None:
        self.assertEqual(m.choose_proposal("V", 5, "X", None), ("X", -1, None))


class LockedValidatorTest(unittest.TestCase):
    """Changes 9 and 10: a validator the lock rule stops from prevoting a proposal prevotes Nil
    at once (Tendermint's 'else prevote nil'), and a lock can be shown to others as a proof."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.keys = m.Ed25519Keyring(ROSTER.all_validators)
        self.signers: dict = {}
        self.locked = self.signer("e4")
        # e4 locks on X in round 0: it prevotes X, sees a product quorum of prevotes, precommits.
        self.prop_x = self.proposal(0, "X")
        own = self.locked.sign_prevote_value(0, self.prop_x)
        self.qc_x = self.certificate(0, "X", ("w1", "w2", "w3", "e1", "e2"), own)
        self.locked.sign_precommit_and_lock(0, self.prop_x, self.qc_x)
        self.assertEqual((self.locked.locked_val, self.locked.locked_round), ("X", 0))

    def tearDown(self) -> None:
        for s in self.signers.values():
            s.close()
        self._tmp.cleanup()

    def signer(self, vid: str) -> "m.MultiHeightDurableSigner":
        self.signers[vid] = m.MultiHeightDurableSigner(
            vid, 1, {1: ROSTER}, self.keys, Path(self._tmp.name) / f"{vid}.db", StubFence(), timeout_duration_s=0.3)
        self.assertFalse(self.signers[vid].quarantined)
        return self.signers[vid]

    def proposal(self, round_num: int, value: str, valid_round: int = -1, proof: object = None,
                 proposer: str = "") -> "m.SignedProposal":
        who = proposer or ROSTER.scheduled_proposer(0, round_num)
        unsigned = m.SignedProposal(ROSTER.domain, 1, 0, round_num, value, valid_round, proof, who, "")
        return m.SignedProposal(ROSTER.domain, 1, 0, round_num, value, valid_round, proof, who,
                                self.keys.sign_hex(who, unsigned.body_bytes()))

    def certificate(self, round_num: int, value: str, others: tuple, *own: "m.SignedVote") -> "m.QuorumCert":
        votes = list(own)
        for vid in others:
            unsigned = m.SignedVote(ROSTER.domain, 1, 0, round_num, "PREVOTE", value, vid, "")
            votes.append(m.SignedVote(ROSTER.domain, 1, 0, round_num, "PREVOTE", value, vid,
                                      self.keys.sign_hex(vid, unsigned.body_bytes())))
        return m.QuorumCert(ROSTER.domain, 1, 0, round_num, "PREVOTE", value, tuple(votes))

    def test_nil_at_once_for_a_proposal_the_lock_refuses(self) -> None:
        prop_y = self.proposal(1, "Y")
        with self.assertRaises(m.SignerRejection):
            self.locked.sign_prevote_value(1, prop_y)
        vote = self.locked.sign_prevote_nil_rejected(1, prop_y)       # no step clock, no timeout evidence
        self.assertEqual((vote.round_num, vote.kind, vote.value), (1, "PREVOTE", "Nil"))
        self.assertEqual((self.locked.locked_val, self.locked.locked_round), ("X", 0), "a Nil prevote never moves the lock")

    def test_no_nil_shortcut_for_a_proposal_the_validator_may_vote_for(self) -> None:
        unlocked = self.signer("e3")
        with self.assertRaises(m.SignerRejection):
            unlocked.sign_prevote_nil_rejected(0, self.prop_x)        # not locked: it must vote or time out
        with self.assertRaises(m.SignerRejection):
            self.locked.sign_prevote_nil_rejected(1, self.proposal(1, "X"))   # its own locked value

    def test_no_nil_shortcut_for_an_invalid_proposal(self) -> None:
        forged = self.proposal(1, "Y", proposer="w4")                 # w2 leads round 1
        with self.assertRaises(m.SignerRejection):
            self.locked.sign_prevote_nil_rejected(1, forged)

    def test_no_nil_shortcut_when_the_proof_releases_the_lock(self) -> None:
        qc_y = self.certificate(1, "Y", ("w1", "w2", "w3", "e1", "e2", "e3"))
        prop_y = self.proposal(2, "Y", valid_round=1, proof=qc_y)
        with self.assertRaises(m.SignerRejection):
            self.locked.sign_prevote_nil_rejected(2, prop_y)
        self.assertEqual(self.locked.sign_prevote_value(2, prop_y).value, "Y")

    def test_nil_prevote_is_no_way_round_the_lock(self) -> None:
        # After the Nil prevote, even a full prevote quorum for the other value cannot make
        # this validator precommit it: only a proof carried by the proposal releases a lock.
        prop_y = self.proposal(1, "Y")
        self.locked.sign_prevote_nil_rejected(1, prop_y)
        qc_y = self.certificate(1, "Y", ("w1", "w2", "w3", "e1", "e2", "e3"))
        with self.assertRaises(m.SignerRejection):
            self.locked.sign_precommit_and_lock(1, prop_y, qc_y)
        self.assertEqual((self.locked.locked_val, self.locked.locked_round), ("X", 0))

    def test_quarantined_validator_signs_nothing(self) -> None:
        self.locked._quarantine()
        with self.assertRaises(m.QuarantineHalt):
            self.locked.sign_prevote_nil_rejected(1, self.proposal(1, "Y"))

    def test_lock_proof_is_the_certificate_behind_the_lock(self) -> None:
        self.assertEqual(self.signer("e3").lock_proof(), (-1, None))
        round_num, proof = self.locked.lock_proof()
        self.assertEqual((round_num, proof.value, proof.kind), (0, "X", "PREVOTE"))
        self.locked.verify_qc_for_roster(ROSTER, proof, 0, 0, "PREVOTE", "X")

    def test_a_later_lock_shown_as_proof_releases_an_earlier_one(self) -> None:
        later = self.signer("e3")                                      # e3 locks on Y in round 1
        prop_y = self.proposal(1, "Y")
        own = later.sign_prevote_value(1, prop_y)
        later.sign_precommit_and_lock(1, prop_y, self.certificate(1, "Y", ("w1", "w2", "w3", "e1", "e2"), own))
        valid_round, proof = later.lock_proof()
        reproposal = self.proposal(2, "Y", valid_round=valid_round, proof=proof)
        self.assertEqual(self.locked.sign_prevote_value(2, reproposal).value, "Y")
        with self.assertRaises(m.SignerRejection):                     # the reverse never works: 0 < 1
            later.sign_prevote_value(3, self.proposal(3, "X", valid_round=0, proof=self.qc_x))

    def test_relayed_certificate_is_checked_like_an_unlock_proof(self) -> None:
        # Change 11: any validator can check the certificate behind someone else's lock.
        other = self.signer("e3")
        other.verify_lock_cert(self.qc_x)
        short = self.certificate(0, "X", ("w1", "w2", "w3", "e1", "e2"))            # 3 Warp, 2 Weft
        nil = self.certificate(0, "Nil", ("w1", "w2", "w3", "e1", "e2", "e3"))
        forged = m.QuorumCert(ROSTER.domain, 1, 0, 0, "PREVOTE", "X", self.qc_x.votes[:-1] + (
            m.SignedVote(ROSTER.domain, 1, 0, 0, "PREVOTE", "X", "e3", "00" * 64),))
        precommit = m.QuorumCert(ROSTER.domain, 1, 0, 0, "PRECOMMIT", "X", self.qc_x.votes)
        other_height = m.QuorumCert(ROSTER.domain, 1, 1, 0, "PREVOTE", "X", self.qc_x.votes)
        other_epoch = m.QuorumCert(ROSTER.domain, 2, 0, 0, "PREVOTE", "X", self.qc_x.votes)
        negative_round = m.QuorumCert(ROSTER.domain, 1, 0, -1, "PREVOTE", "X", self.qc_x.votes)
        for name, bad in (("short", short), ("nil", nil), ("forged", forged), ("precommit", precommit),
                          ("other height", other_height), ("other epoch", other_epoch), ("negative round", negative_round)):
            with self.assertRaises(m.SignerRejection, msg=name):
                other.verify_lock_cert(bad)

    def test_proposal_value_must_fit_a_witness(self) -> None:
        # A value an honest validator may lock on has to be one a witness will store as the lock value.
        self.assertLessEqual(m.MAX_PROPOSAL_VALUE_LEN, m.WITNESS_LOCK_VAL_MAX)
        self.locked.verify_proposal(self.proposal(1, "v" * m.MAX_PROPOSAL_VALUE_LEN), 0, 1)
        with self.assertRaises(m.SignerRejection):
            self.locked.verify_proposal(self.proposal(1, "v" * (m.MAX_PROPOSAL_VALUE_LEN + 1)), 0, 1)
        self.assertTrue(m.witness_request_storable(0, 1, 1, 1, "v" * m.MAX_PROPOSAL_VALUE_LEN))

    def test_proposal_value_limit_counts_bytes_of_utf8(self) -> None:
        # The limit is on what travels and is stored. One character outside the Basic
        # Multilingual Plane is 4 bytes of UTF-8 and 12 of JSON, so counting characters would
        # let a value through whose certificate no peer buffer holds.
        four_bytes = "\U0001F600"
        fits, too_long = four_bytes * (m.MAX_PROPOSAL_VALUE_LEN // 4), four_bytes * (m.MAX_PROPOSAL_VALUE_LEN // 4 + 1)
        self.locked.verify_proposal(self.proposal(1, fits), 0, 1)
        self.assertTrue(m.witness_request_storable(0, 1, 1, 1, fits))
        with self.assertRaises(m.SignerRejection):
            self.locked.verify_proposal(self.proposal(1, too_long), 0, 1)
        self.assertFalse(m.witness_request_storable(0, 1, 1, 1, too_long))

    def test_proposal_value_must_be_utf8_text(self) -> None:
        with self.assertRaises(m.SignerRejection):
            self.locked.verify_proposal(self.proposal(1, "blk_\ud800"), 0, 1)

    def test_proposal_value_must_be_a_string(self) -> None:
        # Change 12: a proposal with a valid signature whose value is not a string is no proposal.
        self.locked.verify_proposal(self.proposal(1, "Y"), 0, 1)
        for value in (["X"], {"X": 1}, 7, True):
            with self.assertRaises(m.SignerRejection, msg=repr(value)):
                self.locked.verify_proposal(self.proposal(1, value), 0, 1)


if __name__ == "__main__":
    unittest.main()

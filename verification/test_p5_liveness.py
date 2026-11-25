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

Witness fence (changes 24 to 27): a request and its receipt name the exact vote or height
advance by digest, so one sequence number stands for one operation; the request is journalled
in the signer's database before any witness is asked and resumed unchanged after a restart; a
request returns on three receipts without waiting for a slow fourth witness; and at start-up a
witness that is behind is sent the signer's last recorded operation again.

On the code as it was at commit b30f8f2 most checks for changes 24 to 26 fail on the changed
interfaces (the digest argument) before they reach the behaviour. The behaviour is shown to
fail there by docs/research/probes/fence-limits/limits_probe.py, by three live controls in
test_p0_f1_f2_controls.py and by the fifth check of test_p5_hidden_lock.py.

Run: python3 -I verification/test_p5_liveness.py
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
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
D, D2 = "d" * 64, "e" * 64      # stand-ins for two operation digests (change 24)


class ProcessEnds(Exception):
    """Raised by a test fence where the signer's process is to stop: the signer object is then
    abandoned and its database opened again, as after a crash."""


def bare_client(endpoints: tuple, threshold: int = 3) -> "m.PinnedMTLSWitnessClient":
    """The real client without its TLS context, for tests that replace the exchange itself."""
    client = m.PinnedMTLSWitnessClient.__new__(m.PinnedMTLSWitnessClient)
    client.endpoints, client.threshold, client._busy = endpoints, threshold, {}
    return client


def four_endpoints() -> tuple:
    return tuple(m.WitnessEndpoint(f"wit{i}", "127.0.0.1", 1, "00" * 32, "a" * 64) for i in range(4))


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
    do not answer. `liar` is the index of a witness that backs every request and agrees with
    every start-up check, and stores nothing. With `ends_process` set, a request reaches the
    witnesses that are up and then the signer's process stops (ProcessEnds)."""

    def __init__(self) -> None:
        self.conns = []
        for _ in range(4):
            conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
            conn.executescript(m.WITNESS_SCHEMA)
            self.conns.append(conn)
        self.lock = threading.Lock()
        self.down: set = set()
        self.liar: Optional[int] = None
        self.ends_process = False
        self.requests: list = []                      # (height, seq, max_round, lock_round, lock_val) as sent
        self.digests: list = []                       # the operation digest of each request, in the same order
        self.catch_ups: list = []                     # witnesses sent the signer's last operation again at a start-up

    def close(self) -> None:
        for conn in self.conns:
            conn.close()

    def attest_advance(self, kid: str, h: int, seq: int, mr: int, lr: int, lv: str, digest: str) -> None:
        self.requests.append((h, seq, mr, lr, lv))
        self.digests.append(digest)
        ok = sum(1 for i, conn in enumerate(self.conns) if i not in self.down and (
            i == self.liar or m.witness_store_advance(conn, self.lock, kid, h, seq, mr, lr, lv, digest) is None))
        if self.ends_process:
            raise ProcessEnds(f"the process stops after its request reached {ok} witnesses")
        if ok < 3:
            raise m.WitnessShortfall(f"model witness quorum failed: {ok} < 3")

    def held(self, i: int, kid: str) -> tuple:
        """What witness i holds for the key, with the operation digest."""
        row = self.conns[i].execute(
            "SELECT height, max_seq, max_round, lock_round, lock_val, op_digest FROM watermarks WHERE key_id=?", (kid,)).fetchone()
        return tuple(row) if row is not None else (0, 0, -1, -1, "Nil", "")

    def watermark(self, i: int, kid: str) -> tuple:
        return self.held(i, kid)[:5]

    def verify_continuity(self, kid: str, h: int, seq: int, mr: int, lr: int, lv: str, digest: str,
                          pending: Optional[tuple] = None) -> bool:
        # As the client decides: three that hold the signer's state, or the request it journalled,
        # start the signer; a mismatch only if not even the silent witnesses could make three;
        # otherwise nothing is decided. Change 27: before that, a witness that answers with an
        # older state is sent the signer's last recorded operation again.
        fits = [(h, seq, mr, lr, lv, digest)] + ([tuple(pending)] if pending is not None else [])
        up = [i for i in range(4) if i not in self.down]
        same = sum(1 for i in up if i == self.liar or self.held(i, kid) in fits)
        if digest and same < 3:
            on_own = same
            for i in up:
                at = self.held(i, kid)
                has_nothing = at == (0, 0, -1, -1, "Nil", "")       # change 28: written to only when two hold the state
                if i != self.liar and (not has_nothing or on_own >= 2) and at[0] <= h and at[1] <= seq and at[:2] != (h, seq):
                    self.catch_ups.append(i)
                    same += m.witness_store_advance(self.conns[i], self.lock, kid, h, seq, mr, lr, lv, digest) is None
        silent = len(self.down & {0, 1, 2, 3})
        if same >= 3:
            return True
        if same + silent < 3:
            return False
        raise m.WitnessShortfall(f"model witnesses: {same} agree and {silent} of 4 are silent: the start-up check is undecided")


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
    Change 26: a request returns when three receipts for it are in, without waiting for a
    slower fourth witness, and a witness still busy with an earlier exchange is skipped.

    Measured in C3 on 2 CPUs: serial attestation took 144 ms p50 / 243 ms max per vote,
    longer than early-round step timeouts with zero honest slack.
    """

    DELAY_S = 0.2

    def _client(self, failing: int = 0, delays: Optional[dict] = None) -> "m.PinnedMTLSWitnessClient":
        """The real client with the exchange replaced: each witness answers after DELAY_S, or
        after delays[witness id]; the first `failing` witnesses give no usable answer."""
        client = bare_client(four_endpoints())
        client.contacted = []
        client.fail_ids = {f"wit{i}" for i in range(failing)}

        def fake_rpc(ep: "m.WitnessEndpoint", payload: dict, verify_sig: bool = True) -> object:
            import time as _t
            client.contacted.append(ep.witness_id)
            _t.sleep((delays or {}).get(ep.witness_id, self.DELAY_S))
            if ep.witness_id in client.fail_ids:
                return None
            if payload["op"] == "ADVANCE":            # a witness's receipt states the request it answers
                return {"ok": True, "key_id": payload["key_id"], "height": payload["height"], "max_seq": payload["seq"],
                        "max_round": payload["max_round"], "lock_round": payload["lock_round"],
                        "lock_val": payload["lock_val"], "op_digest": payload["op_digest"]}
            return {"ok": True, "key_id": payload["key_id"], "height": 0, "max_seq": 0,
                    "max_round": -1, "lock_round": -1, "lock_val": "Nil", "op_digest": ""}

        client.rpc_one = fake_rpc
        return client

    def test_attestation_contacts_witnesses_concurrently(self) -> None:
        import time as _t
        client = self._client()
        t0 = _t.monotonic()
        client.attest_advance("w1", 0, 1, 0, -1, "Nil", D)
        self.assertLess(_t.monotonic() - t0, 2 * self.DELAY_S)
        self.assertEqual(sorted(client.contacted), ["wit0", "wit1", "wit2", "wit3"])

    def test_threshold_still_enforced(self) -> None:
        self._client(failing=1).attest_advance("w1", 0, 1, 0, -1, "Nil", D)
        with self.assertRaises(m.SignerRejection):
            self._client(failing=2).attest_advance("w1", 0, 1, 0, -1, "Nil", D)

    def test_a_shortfall_is_a_rejection_the_node_can_tell_apart(self) -> None:
        # Change 16: the node retries after a witness shortfall and halts on any other refusal
        # of a height advance, so the two must be distinguishable, and a shortfall must still
        # be a SignerRejection for every caller that treats it as one.
        self.assertTrue(issubclass(m.WitnessShortfall, m.SignerRejection))
        with self.assertRaises(m.WitnessShortfall):
            self._client(failing=2).attest_advance("w1", 0, 1, 0, -1, "Nil", D)

    def test_continuity_checks_witnesses_concurrently(self) -> None:
        import time as _t
        client = self._client()
        t0 = _t.monotonic()
        self.assertTrue(client.verify_continuity("w1", 0, 0, -1, -1, "Nil", ""))
        self.assertLess(_t.monotonic() - t0, 2 * self.DELAY_S)
        # Change 23: two silent witnesses decide nothing. This line asserted False (a mismatch) before;
        # a mismatch quarantines, and silence must not.
        with self.assertRaises(m.WitnessShortfall):
            self._client(failing=2).verify_continuity("w1", 0, 0, -1, -1, "Nil", "")
        self.assertFalse(self._client().verify_continuity("w1", 0, 5, -1, -1, "Nil", ""), "four answers that differ are a mismatch")

    def test_a_request_returns_on_three_receipts_without_waiting_for_a_slow_witness(self) -> None:
        # Change 26. One witness takes 0.8 s to answer; the other three back the request at once.
        import time as _t
        delays = {"wit0": 0.02, "wit1": 0.02, "wit2": 0.02, "wit3": 0.8}
        client = self._client(delays=delays)
        t0 = _t.monotonic()
        client.attest_advance("w1", 0, 1, 0, -1, "Nil", D)
        took = _t.monotonic() - t0
        self.assertLess(took, 0.4, f"the request waited {took:.2f} s for a witness it did not need")
        self.assertEqual(sorted(client.contacted), ["wit0", "wit1", "wit2", "wit3"], "the slow witness is still asked")
        client = self._client(delays=delays)
        t0 = _t.monotonic()
        self.assertTrue(client.verify_continuity("w1", 0, 0, -1, -1, "Nil", ""))
        took = _t.monotonic() - t0
        self.assertLess(took, 0.4, f"the start-up check waited {took:.2f} s for a witness it did not need")

    def test_too_few_quick_receipts_wait_for_the_slow_witness(self) -> None:
        # Two quick receipts are not three. The request waits for the slow witness, and its receipt makes three.
        import time as _t
        client = self._client(failing=1, delays={"wit0": 0.01, "wit1": 0.01, "wit2": 0.01, "wit3": 0.4})
        t0 = _t.monotonic()
        client.attest_advance("w1", 0, 1, 0, -1, "Nil", D)
        self.assertGreaterEqual(_t.monotonic() - t0, 0.35, "returned before the third receipt could have arrived")

    def test_a_witness_still_busy_is_not_asked_again(self) -> None:
        # Change 26. The slow witness is still inside the first exchange when the next request is
        # made: it is skipped and counts as silent that time, so it holds one thread, not one per
        # request, and never sees two requests out of order.
        import time as _t
        client = self._client(delays={"wit0": 0.05, "wit1": 0.05, "wit2": 0.05, "wit3": 0.6})
        client.attest_advance("w1", 0, 1, 0, -1, "Nil", D)
        client.attest_advance("w1", 0, 2, 0, -1, "Nil", D2)
        self.assertEqual((client.contacted.count("wit3"), len(client.contacted)), (1, 7))
        client.fail_ids = {"wit0"}                    # now one more witness fails: two receipts, and wit3 is not waited for
        with self.assertRaises(m.WitnessShortfall):
            client.attest_advance("w1", 0, 3, 0, -1, "Nil", D)
        self.assertEqual(client.contacted.count("wit3"), 1)
        _t.sleep(0.7)
        client.attest_advance("w1", 0, 3, 0, -1, "Nil", D)
        self.assertEqual(client.contacted.count("wit3"), 2, "once its exchange has ended the witness is asked again")

    def test_a_witness_whose_exchange_raises_counts_as_silent(self) -> None:
        client = self._client()
        answer = client.rpc_one

        def raising(ep: "m.WitnessEndpoint", payload: dict, verify_sig: bool = True) -> object:
            if ep.witness_id in broken:
                raise RuntimeError("anything at all")
            return answer(ep, payload, verify_sig)

        client.rpc_one = raising
        broken = {"wit0"}
        client.attest_advance("w1", 0, 1, 0, -1, "Nil", D)
        broken = {"wit0", "wit1"}
        with self.assertRaises(m.WitnessShortfall):
            client.attest_advance("w1", 0, 1, 0, -1, "Nil", D)

    def test_a_thread_that_cannot_be_started_leaves_no_witness_marked_busy(self) -> None:
        # Found in review: the witness was marked busy before its thread was started, and a start
        # that failed ("can't start new thread") left it marked for good, so it was never asked again.
        client = self._client()
        real_thread, started = m.threading.Thread, []

        class NoFourthThread(real_thread):
            def start(self) -> None:
                started.append(self)
                if len(started) == 4:
                    raise RuntimeError("can't start new thread")
                super().start()

        m.threading.Thread = NoFourthThread
        self.addCleanup(setattr, m.threading, "Thread", real_thread)
        client.attest_advance("w1", 0, 1, 0, -1, "Nil", D)        # three receipts are enough
        self.assertEqual(sorted(client.contacted), ["wit0", "wit1", "wit2"])
        m.threading.Thread = real_thread
        client.attest_advance("w1", 0, 2, 0, -1, "Nil", D2)
        self.assertEqual(client.contacted.count("wit3"), 1, "the witness whose thread could not be started is asked the next time")

    def test_a_witness_that_never_returns_cannot_hold_a_request_past_the_bound(self) -> None:
        # The exchange has its own deadline (change 23). Should a thread outlive it all the same,
        # the request stops waiting one second after that deadline and treats the witness as silent.
        import time as _t
        real_limit = m.WITNESS_EXCHANGE_DEADLINE_S
        self.addCleanup(setattr, m, "WITNESS_EXCHANGE_DEADLINE_S", real_limit)
        m.WITNESS_EXCHANGE_DEADLINE_S = 0.1
        client = self._client(failing=1, delays={"wit0": 0.01, "wit1": 0.01, "wit2": 0.01, "wit3": 4.0})
        t0 = _t.monotonic()
        with self.assertRaises(m.WitnessShortfall):
            client.attest_advance("w1", 0, 1, 0, -1, "Nil", D)
        took = _t.monotonic() - t0
        self.assertTrue(1.0 <= took < 2.0, f"gave up after {took:.2f} s; the bound is the deadline plus one second")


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
            self.assertTrue(m.witness_request_storable(*fields, D), fields)

    def test_numbers_the_database_cannot_hold_are_refused(self) -> None:
        for fields in ((10 ** 30, 1, 0, -1, "Nil"), (2 ** 63, 1, 0, -1, "Nil"), (1, 2 ** 63, 0, -1, "Nil"),
                       (1, 1, 2 ** 63, -1, "Nil"), (1, 1, 0, 2 ** 63, "Nil"),
                       (-1, 1, 0, -1, "Nil"), (1, -1, 0, -1, "Nil"), (1, 1, -2, -1, "Nil"), (1, 1, 0, -2, "Nil")):
            self.assertFalse(m.witness_request_storable(*fields, D), fields)

    def test_fields_of_the_wrong_type_are_refused(self) -> None:
        for fields in ((1, [3], 0, -1, "Nil"), ("1", 1, 0, -1, "Nil"), (1, 1, 0.0, -1, "Nil"), (True, 1, 0, -1, "Nil"),
                       (1, 1, 0, None, "Nil"), (None, None, None, None, None), (1, 1, 0, -1, 7), (1, 1, 0, -1, ["Nil"])):
            self.assertFalse(m.witness_request_storable(*fields, D), fields)

    def test_lock_values_that_are_not_storable_text_are_refused(self) -> None:
        for lock_val in ("", "\ud800", "x" * (m.WITNESS_LOCK_VAL_MAX + 1)):
            self.assertFalse(m.witness_request_storable(1, 1, 0, -1, lock_val, D), repr(lock_val)[:20])

    def test_the_operation_digest_must_be_64_lower_case_hex_digits(self) -> None:
        # Change 24. A real digest passes; anything else is not a request this witness can attest.
        self.assertTrue(m.witness_request_storable(1, 1, 0, -1, "Nil", m.vote_digest(b"any signed bytes")))
        for digest in ("", "d" * 63, "d" * 65, "D" * 64, "g" * 64, " " + "d" * 63, None, 5, ["d" * 64], b"d" * 64):
            self.assertFalse(m.witness_request_storable(1, 1, 0, -1, "Nil", digest), repr(digest)[:24])

    def test_the_two_digests_name_one_operation_each(self) -> None:
        vote = m.SignedVote("woven.test", 1, 0, 1, "PREVOTE", "V", "w1", "")
        nil = m.SignedVote("woven.test", 1, 0, 1, "PREVOTE", "Nil", "w1", "")
        self.assertNotEqual(m.vote_digest(vote.body_bytes()), m.vote_digest(nil.body_bytes()))
        base = ("woven.test", 1, 0, "blk", 1, "w1")
        digests = {m.advance_digest(*base)}
        for i, other in enumerate(("woven.other", 2, 1, "blk2", 2, "w2")):
            digests.add(m.advance_digest(*(base[:i] + (other,) + base[i + 1:])))
        self.assertEqual(len(digests), 7, "each field of a height advance changes its digest")
        self.assertNotEqual(m.advance_digest(*base), m.vote_digest(vote.body_bytes()))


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
        self.assertIsNone(m.witness_store_advance(conn, lock, "w1", 1, 5, 0, -1, "Nil", D))
        self.assertIsNone(m.witness_store_advance(conn, lock, "w1", 1, 6, 1, 1, "X", D))
        self.assertEqual(m.witness_store_advance(conn, lock, "w1", 1, 5, 0, -1, "Nil", D), "monotonic_regression")
        self.assertEqual(conn.execute("SELECT height, max_seq, lock_val FROM watermarks WHERE key_id='w1'").fetchone(), (1, 6, "X"))
        self.assertFalse(conn.in_transaction)

    def test_a_higher_height_does_not_excuse_a_lower_sequence_number(self) -> None:
        # Change 20. Sequence numbers count a key's signatures across heights, so a request that
        # names a higher height with a lower number comes from a signer that is behind.
        conn, lock = self.connection(m.WITNESS_SCHEMA), threading.Lock()
        self.assertIsNone(m.witness_store_advance(conn, lock, "w1", 0, 9, 4, -1, "Nil", D))
        self.assertEqual(m.witness_store_advance(conn, lock, "w1", 1, 1, -1, -1, "Nil", D), "monotonic_regression")
        self.assertEqual(m.witness_store_advance(conn, lock, "w1", 1, 8, -1, -1, "Nil", D), "monotonic_regression")
        self.assertEqual(conn.execute("SELECT height, max_seq FROM watermarks WHERE key_id='w1'").fetchone(), (0, 9))
        self.assertIsNone(m.witness_store_advance(conn, lock, "w1", 1, 9, -1, -1, "Nil", D), "the honest advance keeps the number")
        self.assertIsNone(m.witness_store_advance(conn, lock, "w1", 1, 10, 0, -1, "Nil", D))
        self.assertEqual(m.witness_store_advance(conn, lock, "w1", 0, 11, 5, -1, "Nil", D), "monotonic_regression", "nor a lower height")
        self.assertIsNone(m.witness_store_advance(conn, lock, "w1", 3, 12, 0, -1, "Nil", D), "a witness that missed requests catches up")

    def test_a_failed_statement_is_rolled_back_and_the_next_request_served(self) -> None:
        # A table that refuses heights of 100 and more stands in for any statement that fails.
        conn = self.connection(m.WITNESS_SCHEMA.replace("height      INTEGER NOT NULL,", "height      INTEGER NOT NULL CHECK (height < 100),"))
        lock = threading.Lock()
        self.assertEqual(m.witness_store_advance(conn, lock, "w2", 500, 1, 0, -1, "Nil", D), "storage_error")
        self.assertFalse(conn.in_transaction, "the connection every validator shares was left inside a transaction")
        self.assertIsNone(m.witness_store_advance(conn, lock, "w1", 1, 1, 0, -1, "Nil", D))
        self.assertIsNone(conn.execute("SELECT 1 FROM watermarks WHERE key_id='w2'").fetchone())

    def test_a_database_written_before_the_digest_is_refused(self) -> None:
        # Change 24. There is no migration: a watermark without a digest names no operation, and
        # a made-up digest would attest something no signer asked for.
        with tempfile.TemporaryDirectory() as tmp:
            old = sqlite3.connect(str(Path(tmp) / "old.db"), isolation_level=None)
            old.executescript("CREATE TABLE watermarks (key_id TEXT PRIMARY KEY, height INTEGER NOT NULL, max_seq INTEGER NOT NULL, "
                              "max_round INTEGER NOT NULL, lock_round INTEGER NOT NULL, lock_val TEXT NOT NULL);"
                              "INSERT INTO watermarks VALUES ('w1', 0, 5, 2, -1, 'Nil');")
            old.close()
            with self.assertRaises(RuntimeError) as refused:
                m.open_witness_db(str(Path(tmp) / "old.db"))
            self.assertIn("no migration", str(refused.exception))
            fresh = m.open_witness_db(str(Path(tmp) / "new.db"))
            self.addCleanup(fresh.close)
            self.assertIsNone(m.witness_store_advance(fresh, threading.Lock(), "w1", 0, 1, 0, -1, "Nil", D))
        self.assertEqual(m.WITNESS_PROTOCOL, 2)


class WitnessEqualSequenceTest(unittest.TestCase):
    """F1 (P4 defect D2 in the P5 witness): the same (height, seq) again is a replay only if
    nothing else differs. Anything else at that sequence number is a second history."""

    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self.conn.executescript(m.WITNESS_SCHEMA)
        self.addCleanup(self.conn.close)
        self.lock = threading.Lock()
        self.assertIsNone(m.witness_store_advance(self.conn, self.lock, "w1", 1, 5, 2, 1, "X", D))

    def watermark(self) -> tuple:
        return tuple(self.conn.execute("SELECT height, max_seq, max_round, lock_round, lock_val, op_digest FROM watermarks").fetchone())

    def test_conflicting_request_at_an_equal_sequence_is_refused(self) -> None:
        # Change 24: the last row. The same witness fields for another operation (as a second
        # prevote in the same round has) is a conflict too, not a replay.
        for name, (mr, lr, lv, digest) in (("max_round", (3, 1, "X", D)), ("lock_round", (2, 2, "X", D)),
                                           ("lock_val", (2, 1, "Y", D)), ("unlocked", (2, -1, "Nil", D)),
                                           ("operation", (2, 1, "X", D2))):
            self.assertEqual(m.witness_store_advance(self.conn, self.lock, "w1", 1, 5, mr, lr, lv, digest),
                             "conflicting_equal_sequence_advance", name)
            self.assertEqual(self.watermark(), (1, 5, 2, 1, "X", D), name)
        self.assertFalse(self.conn.in_transaction)

    def test_identical_replay_is_accepted(self) -> None:
        self.assertIsNone(m.witness_store_advance(self.conn, self.lock, "w1", 1, 5, 2, 1, "X", D))
        self.assertEqual(self.watermark(), (1, 5, 2, 1, "X", D))

    def test_a_higher_sequence_or_height_still_advances(self) -> None:
        self.assertIsNone(m.witness_store_advance(self.conn, self.lock, "w1", 1, 6, 2, 2, "Y", D))
        self.assertIsNone(m.witness_store_advance(self.conn, self.lock, "w1", 2, 6, -1, -1, "Nil", D2))
        self.assertEqual(self.watermark(), (2, 6, -1, -1, "Nil", D2), "the watermark names the newest operation")

    def test_another_key_is_not_affected(self) -> None:
        self.assertIsNone(m.witness_store_advance(self.conn, self.lock, "e1", 1, 5, 9, 9, "Z", D))


class SignerSequenceTest(unittest.TestCase):
    """F1 seen from the signer. A request the witnesses did not back is repeated unchanged, under
    the same sequence number (the next signed slot), and nothing else is signed before it is
    backed. So an honest retry is never an equal-sequence conflict and a failed attempt gains no
    sequence number. With change 20 (a witness never lets a key's sequence number go down) a copy
    of the signer's database two or more signatures behind is refused in every vote and every
    height advance. With change 24 (a request names its vote or advance by digest) a copy at
    the same state, or exactly one behind, is refused unless it asks for the very same vote or
    advance (test_two_copies_cannot_release_different_votes). With change 25 the request is in
    the signer's database before any witness is asked, and a restarted signer resumes it."""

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

    def fresh(self, name: str) -> None:
        """A new validator database and four new witnesses, for a test that walks through cases."""
        self.current.close()
        self.witnesses = ModelWitnesses()
        self.addCleanup(self.witnesses.close)
        self.db = Path(self._tmp.name) / name
        self.signer = self.open()

    def reopen_after_stop(self) -> "m.MultiHeightDurableSigner":
        """The process is gone and started again: nothing of the signer survives but its database.
        Every witness answers the new process."""
        self.current.close()
        self.witnesses.ends_process = False
        self.witnesses.down = set()
        return self.open()

    def journal(self, db: Optional[Path] = None) -> list:
        conn = sqlite3.connect(str(db or self.db), isolation_level=None)
        try:
            return conn.execute("SELECT intent_id, op, height, seq, max_round, lock_round, lock_val, op_digest "
                                "FROM pending_requests ORDER BY intent_id").fetchall()
        finally:
            conn.close()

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
        self.assertEqual(self.witnesses.digests[1:], [m.vote_digest(vote.body_bytes())] * 3,
                         "each time the request names the vote that is finally signed (change 24)")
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
        self.assertEqual(self.marks(), before, "and it must not move a witness that holds the original's state")

    def test_two_copies_cannot_release_different_votes(self) -> None:
        # Change 24. Two live copies at the same state. The original prevotes V in round 1. A
        # prevote changes no witness field, so the copy's Nil prevote there used to be a replay
        # to the witnesses and was released. It names another vote: every witness refuses it,
        # however often the copy tries.
        self.nil_prevote(self.signer, 0)
        other, same = self.open_copy("other.db"), self.open_copy("same.db")
        prop = self.proposal(1, "V")
        self.signer.start_step_clock(0, 1, "PROPOSE")
        own = self.signer.sign_prevote_value(1, prop)
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(other, 1)
        for _ in range(60):
            with self.assertRaises(m.WitnessShortfall):
                other.settle_pending()
        self.assertIsNone(other._lookup_slot(1, "PREVOTE"), "the second copy must never release a conflicting prevote")
        self.assertEqual({self.witnesses.held(i, "w1") for i in range(4)},
                         {(0, 2, 1, -1, "Nil", m.vote_digest(own.body_bytes()))}, "no witness moved")
        # A copy that asks for the very same vote is a replay: it is given that vote and no other.
        same.start_step_clock(0, 1, "PROPOSE")
        again = same.sign_prevote_value(1, prop)
        self.assertEqual((again.value, again.sig_hex), ("V", own.sig_hex))
        # The precommit, as before: the original locks V and no copy can precommit Nil in that round.
        self.signer.sign_precommit_and_lock(1, prop, self.certificate(0, 1, "PREVOTE", "V", own))
        self.assertEqual(self.marks(), [(0, 3, 1, 1, "V")] * 4)
        same.start_step_clock(0, 1, "PREVOTE")
        self.clock.t += m.round_timeout(0.3, 1)
        with self.assertRaises(m.WitnessShortfall):
            same.sign_precommit_nil(1, m.TimeoutEvidence(1, "PREVOTE", self.clock.t))
        for _ in range(60):
            with self.assertRaises(m.WitnessShortfall):
                same.settle_pending()
                other.settle_pending()
        self.assertIsNone(same._lookup_slot(1, "PRECOMMIT"), "the second copy must never release a conflicting precommit")
        self.assertEqual(self.marks(), [(0, 3, 1, 1, "V")] * 4, "the witnesses keep the lock they attested")

    def test_two_copies_that_split_the_witnesses_both_sign_nothing(self) -> None:
        # Two witnesses record the original's round-1 prevote for V and the other two the copy's
        # Nil prevote. Neither can reach three, ever: each repeats its own request and the two
        # witnesses that hold the other one refuse it. Safe; the validator's votes stop until
        # an operator removes one copy (recorded as an open limit).
        self.nil_prevote(self.signer, 0)
        other = self.open_copy("other.db")
        self.signer.start_step_clock(0, 1, "PROPOSE")
        self.witnesses.down = {2, 3}
        with self.assertRaises(m.WitnessShortfall):
            self.signer.sign_prevote_value(1, self.proposal(1, "V"))
        self.witnesses.down = {0, 1}
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(other, 1)
        self.witnesses.down = set()
        for _ in range(60):
            for copy in (self.signer, other):
                with self.assertRaises(m.WitnessShortfall):
                    copy.settle_pending()
        self.assertEqual((self.signer._lookup_slot(1, "PREVOTE"), other._lookup_slot(1, "PREVOTE")), (None, None))
        self.assertEqual(len({self.witnesses.held(i, "w1")[5] for i in range(4)}), 2)

    def test_one_witness_that_backs_everything_cannot_give_two_copies_different_votes(self) -> None:
        # Any two sets of three witnesses out of four share two, so they share an honest one even
        # if one witness signs a receipt for whatever it is asked. The copy's Nil prevote reaches
        # two honest witnesses and the liar: backed and released. The original's prevote for V
        # then has one honest witness and the liar, and can never have three.
        self.nil_prevote(self.signer, 0)
        other = self.open_copy("other.db")
        self.witnesses.liar = 3
        self.signer.start_step_clock(0, 1, "PROPOSE")
        self.witnesses.down = {1, 2}
        with self.assertRaises(m.WitnessShortfall):
            self.signer.sign_prevote_value(1, self.proposal(1, "V"))
        self.witnesses.down = {0}
        self.assertEqual(self.nil_prevote(other, 1).value, "Nil")
        self.witnesses.down = set()
        for _ in range(60):
            with self.assertRaises(m.WitnessShortfall):
                self.signer.settle_pending()
        self.assertIsNone(self.signer._lookup_slot(1, "PREVOTE"), "two different votes were released for one slot")

    def test_a_stale_copy_cannot_get_in_through_the_height_advance(self) -> None:
        # Change 20. The copy is three signatures behind and has asked for nothing since. With the
        # commit certificate of height 0 it asks for the height advance, which names a higher
        # height and its own, lower, sequence number.
        self.nil_prevote(self.signer, 0)
        stale = self.open_copy("stale.db")
        for round_num in (1, 2, 3):
            self.nil_prevote(self.signer, round_num)
        before = self.marks()
        self.assertEqual(before, [(0, 4, 3, -1, "Nil")] * 4)
        cert = self.certificate(0, 0, "PRECOMMIT", "blk")
        with self.assertRaises(m.WitnessShortfall, msg="a copy three signatures behind must stay behind"):
            stale.advance_height(0, "blk", cert)
        for _ in range(60):
            with self.assertRaises(m.WitnessShortfall):
                stale.settle_pending()
        self.assertEqual((stale.height, self.marks()), (0, before), "the copy stays at its height and no witness moves")
        self.assertEqual(self.signer.advance_height(0, "blk", cert), (1, 1), "the original advances as before")
        self.assertEqual(self.marks(), [(1, 4, -1, -1, "Nil")] * 4)

    def test_no_new_vote_in_a_round_below_one_already_signed(self) -> None:
        # Change 21. Asked in the order round 0, round 1, round 0, the signer must not take a lock
        # in round 0 after prevoting another value in round 1: seven signers and one Byzantine
        # proposer led that way certified two values for one height (review of 2026-11-24).
        prop0, prop1 = self.proposal(0, "V"), self.proposal(1, "W")
        own0 = self.signer.sign_prevote_value(0, prop0)
        self.signer.sign_prevote_value(1, prop1)
        with self.assertRaises(m.SignerRejection) as refused:
            self.signer.sign_precommit_and_lock(0, prop0, self.certificate(0, 0, "PREVOTE", "V", own0))
        self.assertNotIsInstance(refused.exception, m.WitnessShortfall)
        self.assertEqual((self.signer.locked_round, self.signer._lookup_slot(0, "PRECOMMIT")), (-1, None))
        self.clock.t += 10.0
        with self.assertRaises(m.SignerRejection):
            self.signer.sign_precommit_nil(0, m.TimeoutEvidence(0, "PREVOTE", self.clock.t))
        again = self.signer.sign_prevote_value(0, prop0)
        self.assertEqual(again.sig_hex, own0.sig_hex, "a vote already signed is still handed out again")
        self.signer.sign_precommit_and_lock(1, prop1, self.certificate(0, 1, "PREVOTE", "W", self.signer.sign_prevote_value(1, prop1)))
        self.assertEqual((self.signer.locked_round, self.signer.locked_val), (1, "W"), "the newest round is unaffected")

    def test_a_second_name_for_the_database_does_not_get_past_the_process_lock(self) -> None:
        # Change 22. One database, one live signer: also through a symbolic link or a hard link.
        self.nil_prevote(self.signer, 0)
        for name, make in (("link.db", os.symlink), ("hard.db", os.link)):
            other = Path(self._tmp.name) / name
            make(self.db, other)
            with self.assertRaises(m.SignerRejection, msg=f"a second signer opened the same database as {name}"):
                second = m.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, self.keys, other, self.witnesses,
                                                    timeout_duration_s=0.3, clock=self.clock)
                second.close()
        self.signer.close()
        self.assertFalse(self.open().quarantined, "and the lock is released when the signer closes")

    def test_a_failure_while_recording_keeps_the_request_pending(self) -> None:
        # The witnesses back the request and the signer's database cannot be written at that
        # moment. The request must stay the one thing the signer will send: asking for another
        # vote under its sequence number would be refused by every witness for good.
        self.nil_prevote(self.signer, 0)
        self.signer._conn.execute("PRAGMA busy_timeout=50")
        blocker = sqlite3.connect(str(self.db), isolation_level=None)
        self.addCleanup(blocker.close)
        self.signer.start_step_clock(0, 1, "PROPOSE")
        self.clock.t += m.round_timeout(0.3, 1)
        blocker.execute("BEGIN IMMEDIATE")
        try:
            # the intent itself cannot be recorded: nothing is asked and nothing is pending
            with self.assertRaises(sqlite3.OperationalError):
                self.signer.sign_prevote_nil(1, m.TimeoutEvidence(1, "PROPOSE", self.clock.t))
            self.assertIsNone(self.signer.pending_attempt())
        finally:
            blocker.execute("ROLLBACK")
        sent = len(self.witnesses.requests)

        class LockAfterAsking:
            """Passes requests through, then takes the database's write lock before the signer can record."""
            def __init__(self, inner: ModelWitnesses) -> None:
                self.inner, self.armed = inner, True
            def verify_continuity(self, *args: object) -> bool:
                return self.inner.verify_continuity(*args)
            def attest_advance(self, *args: object) -> None:
                self.inner.attest_advance(*args)
                if self.armed:
                    blocker.execute("BEGIN IMMEDIATE")
        fence = LockAfterAsking(self.witnesses)
        self.signer.fence = fence
        with self.assertRaises(sqlite3.OperationalError):
            self.signer.sign_prevote_nil(1, m.TimeoutEvidence(1, "PROPOSE", self.clock.t))
        self.assertEqual(self.signer.pending_attempt(), (0, 2, 1, -1, "Nil"), "backed by the witnesses but not recorded: still pending")
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 2)
        blocker.execute("ROLLBACK")
        fence.armed = False
        what, vote, _cert = self.signer.settle_pending()
        self.assertEqual((what, vote.round_num, vote.value), ("VOTE", 1, "Nil"))
        self.assertEqual(self.witnesses.requests[sent:], [(0, 2, 1, -1, "Nil")] * 2, "the same request, twice; a replay to the witnesses")
        self.assertIsNone(self.signer.pending_attempt())
        self.nil_prevote(self.signer, 2)
        self.signer.close()
        self.assertFalse(self.open().quarantined)

    def test_nothing_is_signed_before_the_witnesses_back_the_request(self) -> None:
        calls = []
        real_sign = self.keys.sign_hex
        self.keys.sign_hex = lambda vid, body: (calls.append(vid), real_sign(vid, body))[1]   # type: ignore[method-assign]
        self.addCleanup(setattr, self.keys, "sign_hex", real_sign)
        self.witnesses.down = {0, 1}
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 0)
        with self.assertRaises(m.WitnessShortfall):
            self.signer.settle_pending()
        self.assertEqual(calls, [], "no signature may exist, even in memory, for a request the witnesses have not backed")
        self.witnesses.down = set()
        vote = self.signer.settle_pending()[1]
        self.assertEqual(calls, ["w1"])
        self.assertTrue(self.keys.verify_hex("w1", vote.body_bytes(), vote.sig_hex))

    def test_restart_after_a_clean_run_is_not_quarantined(self) -> None:
        self.nil_prevote(self.signer, 0)
        self.nil_prevote(self.signer, 1)
        self.signer.close()
        again = self.open()
        self.assertFalse(again.quarantined)
        self.assertEqual(again.min_new_signing_round, 2)

    def unbacked_then_restart(self, recorded_by: int, down_at_restart: frozenset = frozenset()) -> "m.MultiHeightDurableSigner":
        """A round-1 Nil prevote that only the first `recorded_by` witnesses recorded (fewer than
        three, so it was refused); then the signer is closed and opened again."""
        self.nil_prevote(self.signer, 0)
        self.witnesses.down = set(range(recorded_by, 4))
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 1)
        self.signer.close()
        self.witnesses.down = set(down_at_restart)
        return self.open()

    def assert_resumes_the_round_1_prevote(self, again: "m.MultiHeightDurableSigner") -> None:
        self.assertEqual((again.quarantined, again.resumed_request), (False, True))
        self.assertEqual(again.pending_attempt(), (0, 2, 1, -1, "Nil"), "the journalled request is pending again, unchanged")
        with self.assertRaises(m.WitnessShortfall, msg="nothing else is signed before it"):
            self.nil_prevote(again, 2)
        what, vote, _cert = again.settle_pending()
        self.assertEqual((what, vote.round_num, vote.kind, vote.value), ("VOTE", 1, "PREVOTE", "Nil"))
        self.assertTrue(self.keys.verify_hex("w1", vote.body_bytes(), vote.sig_hex))
        self.assertEqual(set(self.witnesses.digests[1:]), {m.vote_digest(vote.body_bytes())}, "one request, each time")
        self.assertEqual(self.journal(), [], "recorded: the journal row is gone")

    def test_restart_with_one_witness_holding_the_unbacked_request_resumes_it(self) -> None:
        # Change 25. Before it, the restart dropped the request and the validator voted
        # differently under that sequence number, which the one witness refused from then on.
        again = self.unbacked_then_restart(recorded_by=1)
        self.assert_resumes_the_round_1_prevote(again)
        self.assertEqual(self.marks(), [(0, 2, 1, -1, "Nil")] * 4, "no witness is left holding another request")
        self.assertEqual(self.nil_prevote(again, 2).round_num, 2)

    def test_restart_with_two_witnesses_holding_the_unbacked_request_is_not_quarantined(self) -> None:
        # Change 25. Before it, only two witnesses matched the signer's recorded state and the
        # validator was quarantined for good.
        again = self.unbacked_then_restart(recorded_by=2)
        self.assert_resumes_the_round_1_prevote(again)
        self.assertEqual(self.nil_prevote(again, 2).round_num, 2)

    def test_restart_with_one_holding_the_request_and_another_down_still_votes(self) -> None:
        # Change 25. Witness 0 holds the request, witness 3 is down at the restart and stays
        # down. Before, the validator could not vote until the fourth witness returned.
        again = self.unbacked_then_restart(recorded_by=1, down_at_restart=frozenset({3}))
        self.assert_resumes_the_round_1_prevote(again)
        self.assertEqual(self.nil_prevote(again, 2).round_num, 2, "and it carries on with three witnesses")
        self.assertEqual(self.marks()[:3], [(0, 3, 2, -1, "Nil")] * 3)

    def test_a_request_that_lands_late_moves_no_witness_back(self) -> None:
        # Change 26. A request returns on three receipts, so the fourth witness may get it after
        # the signer has moved on. Whatever lands late was backed (the signer sends nothing else
        # but its one pending request): a witness that is behind takes it, in any order, and a
        # witness that already holds something newer refuses it and keeps what it holds.
        self.nil_prevote(self.signer, 0)
        self.witnesses.down = {3}
        for round_num in (1, 2):
            self.nil_prevote(self.signer, round_num)
        late = [(h, seq, mr, lr, lv, d) for (h, seq, mr, lr, lv), d in zip(self.witnesses.requests[1:], self.witnesses.digests[1:])]
        w3, lock = self.witnesses.conns[3], self.witnesses.lock
        self.assertIsNone(m.witness_store_advance(w3, lock, "w1", *late[1]), "the newer one lands first: stored")
        self.assertEqual(m.witness_store_advance(w3, lock, "w1", *late[0]), "monotonic_regression", "the older one after it: refused")
        self.assertEqual(m.witness_store_advance(self.witnesses.conns[0], lock, "w1", *late[0]), "monotonic_regression")
        self.assertEqual({self.witnesses.held(i, "w1") for i in range(4)}, {late[1]}, "all four hold the newest request")
        self.witnesses.down = set()
        self.assertEqual(self.nil_prevote(self.signer, 3).round_num, 3)

    def test_restart_after_three_backed_a_vote_and_one_of_them_is_down(self) -> None:
        # Changes 26 and 27. A request returns on three receipts, so a signer stopped right after
        # recording leaves the fourth witness one operation behind. If one of the three is then
        # down at the restart, two hold the state and one is behind: the signer's last operation
        # is sent again and the witness that missed it takes it.
        self.nil_prevote(self.signer, 0)
        self.witnesses.down = {3}
        self.nil_prevote(self.signer, 1)
        self.signer.close()
        self.witnesses.down = {0}
        again = self.open()
        self.assertEqual((again.quarantined, again.resumed_request, self.witnesses.catch_ups), (False, False, [3]))
        self.assertEqual(self.marks()[1:], [(0, 2, 1, -1, "Nil")] * 3)
        self.assertEqual(self.nil_prevote(again, 2).round_num, 2)

    def test_restart_with_a_witness_behind_and_a_journalled_request(self) -> None:
        # The same with a request pending: witness 3 missed the round-1 prevote, witness 0 alone
        # recorded the round-2 request, and witness 1 is down at the restart. Witness 0 holds the
        # journalled request, witness 2 the recorded state, witness 3 is brought up to it.
        self.nil_prevote(self.signer, 0)
        self.witnesses.down = {3}
        self.nil_prevote(self.signer, 1)
        self.witnesses.down = {1, 2, 3}
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 2)
        self.signer.close()
        self.witnesses.down = {1}
        again = self.open()
        self.assertEqual((again.quarantined, again.resumed_request, self.witnesses.catch_ups), (False, True, [3]))
        self.assertEqual(again.pending_attempt(), (0, 3, 2, -1, "Nil"))
        self.assertEqual(again.settle_pending()[1].round_num, 2)
        self.assertEqual([self.marks()[i] for i in (0, 2, 3)], [(0, 3, 2, -1, "Nil")] * 3)

    def test_restart_is_quarantined_when_too_few_witnesses_match(self) -> None:
        # Two witnesses hold the journalled request. The other two hold a state that is neither
        # the signer's nor that request (as after another copy signed): continuity cannot be shown.
        self.nil_prevote(self.signer, 0)
        self.witnesses.down = {2, 3}
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 1)
        self.signer.close()
        self.witnesses.down = set()
        for conn in self.witnesses.conns[2:]:
            self.assertIsNone(m.witness_store_advance(conn, self.witnesses.lock, "w1", 0, 3, 2, -1, "Nil", D))
        again = self.open()
        self.assertEqual((again.quarantined, again.continuity_undecided, again.resumed_request), (True, False, False))
        with self.assertRaises(m.SignerRejection):
            again.settle_pending()

    def test_a_vote_is_resumed_wherever_the_process_stopped(self) -> None:
        # Change 25. The round-1 Nil prevote is journalled, its request reaches 0 to 4 witnesses,
        # and the process stops before anything is recorded (with 3 or 4 the witnesses have
        # backed it). The next start repeats that request unchanged; the vote is signed once.
        signed: list = []
        real_sign = self.keys.sign_hex
        self.keys.sign_hex = lambda vid, body: (signed.append(body), real_sign(vid, body))[1]   # type: ignore[method-assign]
        self.addCleanup(setattr, self.keys, "sign_hex", real_sign)
        for reached in range(5):
            with self.subTest(witnesses_reached=reached):
                self.fresh(f"vote{reached}.db")
                self.nil_prevote(self.signer, 0)
                del signed[:]
                self.witnesses.down, self.witnesses.ends_process = set(range(reached, 4)), True
                with self.assertRaises(ProcessEnds):
                    self.nil_prevote(self.signer, 1)
                self.assertEqual([row[1:] for row in self.journal()], [("VOTE", 0, 2, 1, -1, "Nil", self.witnesses.digests[-1])])
                again = self.reopen_after_stop()
                self.assertIsNone(again._lookup_slot(1, "PREVOTE"))
                self.assertEqual(signed, [], "no signature before the request is backed and recorded")
                self.assert_resumes_the_round_1_prevote(again)
                self.assertEqual(len(signed), 1)
                self.assertEqual(self.marks(), [(0, 2, 1, -1, "Nil")] * 4)
                again.close()
                last = self.open()
                self.assertEqual((last.quarantined, last.resumed_request, last.min_new_signing_round), (False, False, 2))

    def test_a_height_advance_is_resumed_wherever_the_process_stopped(self) -> None:
        for reached in range(5):
            with self.subTest(witnesses_reached=reached):
                self.fresh(f"height{reached}.db")
                self.nil_prevote(self.signer, 0)
                self.witnesses.down, self.witnesses.ends_process = set(range(reached, 4)), True
                with self.assertRaises(ProcessEnds):
                    self.signer.advance_height(0, "blk", self.certificate(0, 0, "PRECOMMIT", "blk"))
                digest = m.advance_digest(ROSTER.domain, 1, 0, "blk", 1, "w1")
                self.assertEqual([row[1:] for row in self.journal()], [("HEIGHT", 1, 1, -1, -1, "Nil", digest)])
                again = self.reopen_after_stop()
                self.assertEqual((again.quarantined, again.resumed_request, again.height), (False, True, 0))
                self.assertEqual(again.pending_attempt(), (1, 1, -1, -1, "Nil"))
                with self.assertRaises(m.WitnessShortfall, msg="no vote at the old height comes before the advance"):
                    self.nil_prevote(again, 1)
                self.assertEqual(again.settle_pending(), ("HEIGHT", (1, 1), None))
                self.assertEqual({self.witnesses.held(i, "w1") for i in range(4)}, {(1, 1, -1, -1, "Nil", digest)})
                self.assertEqual(self.nil_prevote(again, 0).height, 1)
                again.close()
                last = self.open()
                self.assertEqual((last.quarantined, last.resumed_request, last.height), (False, False, 1))

    def test_a_lock_is_taken_only_when_the_resumed_precommit_is_backed(self) -> None:
        self.nil_prevote(self.signer, 0)
        prop = self.proposal(1, "V")
        self.signer.start_step_clock(0, 1, "PROPOSE")
        own = self.signer.sign_prevote_value(1, prop)
        cert = self.certificate(0, 1, "PREVOTE", "V", own)
        self.witnesses.down, self.witnesses.ends_process = {2, 3}, True
        with self.assertRaises(ProcessEnds):
            self.signer.sign_precommit_and_lock(1, prop, cert)
        again = self.reopen_after_stop()
        self.assertEqual((again.quarantined, again.resumed_request), (False, True))
        self.assertEqual((again.locked_round, again.lock_proof()), (-1, (-1, None)), "no lock before the witnesses back it")
        self.assertEqual(again.pending_attempt(), (0, 3, 1, 1, "V"))
        what, vote, lock_cert = again.settle_pending()
        self.assertEqual((what, vote.kind, vote.value), ("VOTE", "PRECOMMIT", "V"))
        self.assertEqual(lock_cert, cert, "the certificate behind the new lock comes back for the node to relay")
        self.assertEqual((again.locked_round, again.locked_val), (1, "V"))
        again.close()
        last = self.open()
        self.assertEqual((last.quarantined, last.locked_round, last.locked_val), (False, 1, "V"))

    @staticmethod
    def alter_payload(conn: "sqlite3.Connection", **over: object) -> None:
        fields = json.loads(conn.execute("SELECT payload_json FROM pending_requests").fetchone()[0])
        fields.update(over)
        conn.execute("UPDATE pending_requests SET payload_json=?", (json.dumps(fields, sort_keys=True),))

    def assert_altered_journal(self, name: str, journal_it, cases: tuple) -> None:
        """For each case: journal a request that NO witness has seen (all four are down, so all
        four still hold the signer's recorded state and the start-up check passes whatever the
        row says), change the row, and open the signer again. Only the signer's own check of
        the row can refuse it. cases: (name, change(connection), quarantined)."""
        for i, (case, change, quarantined) in enumerate(cases):
            with self.subTest(journal=case):
                self.fresh(f"{name}{i}.db")
                journal_it()
                self.signer.close()
                self.witnesses.down = set()
                self.assertEqual(len(self.journal()), 1)
                conn = sqlite3.connect(str(self.db), isolation_level=None)
                try:
                    change(conn)
                finally:
                    conn.close()
                again = self.open()
                self.assertEqual((again.quarantined, again.resumed_request), (quarantined, not quarantined))
                self.assertEqual(self.marks(), [self.marks()[0]] * 4, "nothing was sent for a row that was refused")

    def test_a_journal_that_does_not_fit_the_signed_slots_quarantines(self) -> None:
        # The journal is checked like everything else the signer reads at start-up, and a row
        # that does not fit fails closed. Each case changes one thing in a journalled round-1
        # Nil prevote.
        payload = self.alter_payload

        def slot_already_signed(conn: "sqlite3.Connection") -> None:
            # A request that is consistent in itself, for the round-0 prevote this validator has signed.
            body = m.SignedVote(ROSTER.domain, 1, 0, 0, "PREVOTE", "Nil", "w1", "").body_bytes()
            payload(conn, round=0, body_hex=body.hex(), new_mr=0)
            conn.execute("UPDATE pending_requests SET max_round=0, op_digest=?", (m.vote_digest(body),))

        other_body = m.SignedVote(ROSTER.domain, 1, 0, 1, "PREVOTE", "V", "w1", "").body_bytes()
        cases = (
            ("nothing changed", lambda c: None, False),
            ("another vote's bytes", lambda c: payload(c, body_hex=other_body.hex()), True),
            ("another value", lambda c: payload(c, value="V"), True),
            ("another kind", lambda c: payload(c, kind="PRECOMMIT"), True),
            ("another height", lambda c: payload(c, height=1), True),
            ("a kind that is no vote", lambda c: payload(c, kind="PROPOSAL"), True),
            ("a lock flag that is not a flag", lambda c: payload(c, update_lock="no"), True),
            ("a lock a prevote cannot take", lambda c: payload(c, update_lock=True), True),
            ("another highest round in the payload", lambda c: payload(c, new_mr=5), True),
            ("another digest", lambda c: c.execute("UPDATE pending_requests SET op_digest=?", (D,)), True),
            ("another sequence number", lambda c: c.execute("UPDATE pending_requests SET seq=3"), True),
            ("another round in the request", lambda c: c.execute("UPDATE pending_requests SET max_round=2"), True),
            ("a lock in the request", lambda c: c.execute("UPDATE pending_requests SET lock_round=1, lock_val='V'"), True),
            ("the other operation", lambda c: c.execute("UPDATE pending_requests SET op='HEIGHT'"), True),
            ("a payload that is not JSON", lambda c: c.execute("UPDATE pending_requests SET payload_json='{'"), True),
            ("a slot already signed", slot_already_signed, True),
            ("no journal row for the unresolved intent", lambda c: c.execute("DELETE FROM pending_requests"), True),
            ("a journal row whose intent is resolved", lambda c: c.execute("UPDATE precommit_intents SET resolved=1"), True),
            ("two journalled requests", lambda c: c.executescript(
                "INSERT INTO precommit_intents (height, round_num, kind, value, resolved) SELECT height, round_num, kind, value, 0 FROM precommit_intents WHERE resolved=0;"
                "INSERT INTO pending_requests SELECT (SELECT MAX(intent_id) FROM precommit_intents), op, height, seq, max_round, lock_round, lock_val, op_digest, payload_json FROM pending_requests;"), True),
        )
        def journal_it() -> None:
            self.nil_prevote(self.signer, 0)
            self.witnesses.down = {0, 1, 2, 3}
            with self.assertRaises(m.WitnessShortfall):
                self.nil_prevote(self.signer, 1)

        self.assert_altered_journal("vote", journal_it, cases)

    def test_a_journalled_vote_below_a_round_already_voted_in_quarantines(self) -> None:
        # Round order (change 21) holds for a journalled request too. The row is consistent in
        # itself, a Nil precommit for round 0, but this validator has since prevoted in round 1.
        def journal_it() -> None:
            self.nil_prevote(self.signer, 0)
            self.nil_prevote(self.signer, 1)
            self.witnesses.down = {0, 1, 2, 3}
            with self.assertRaises(m.WitnessShortfall):
                self.nil_prevote(self.signer, 2)

        def round_0_precommit(conn: "sqlite3.Connection") -> None:
            body = m.SignedVote(ROSTER.domain, 1, 0, 0, "PRECOMMIT", "Nil", "w1", "").body_bytes()
            self.alter_payload(conn, round=0, kind="PRECOMMIT", body_hex=body.hex(), new_mr=1)
            conn.execute("UPDATE pending_requests SET max_round=1, op_digest=?", (m.vote_digest(body),))

        self.assert_altered_journal("order", journal_it, (("nothing changed", lambda c: None, False),
                                                          ("a round below one already voted in", round_0_precommit, True)))

    def test_a_journalled_lock_must_carry_its_certificate(self) -> None:
        def journal_it() -> None:
            self.nil_prevote(self.signer, 0)
            prop = self.proposal(1, "V")
            self.signer.start_step_clock(0, 1, "PROPOSE")
            own = self.signer.sign_prevote_value(1, prop)
            self.witnesses.down = {0, 1, 2, 3}
            with self.assertRaises(m.WitnessShortfall):
                self.signer.sign_precommit_and_lock(1, prop, self.certificate(0, 1, "PREVOTE", "V", own))

        def lock_on_nil(conn: "sqlite3.Connection") -> None:
            # A row consistent in itself that would take a lock on Nil, with a real certificate of Nil prevotes.
            body = m.SignedVote(ROSTER.domain, 1, 0, 1, "PRECOMMIT", "Nil", "w1", "").body_bytes()
            self.alter_payload(conn, value="Nil", body_hex=body.hex(),
                               curr_qc_json=json.dumps(self.certificate(0, 1, "PREVOTE", "Nil").to_dict()))
            conn.execute("UPDATE pending_requests SET lock_val='Nil', op_digest=?", (m.vote_digest(body),))

        def prevote_that_locks(conn: "sqlite3.Connection") -> None:
            # A row consistent in itself: a prevote for V in round 2 that claims the lock, with a
            # real certificate of round-2 prevotes for V. Only a precommit takes a lock.
            body = m.SignedVote(ROSTER.domain, 1, 0, 2, "PREVOTE", "V", "w1", "").body_bytes()
            self.alter_payload(conn, round=2, kind="PREVOTE", body_hex=body.hex(), new_mr=2,
                               curr_qc_json=json.dumps(self.certificate(0, 2, "PREVOTE", "V").to_dict()))
            conn.execute("UPDATE pending_requests SET max_round=2, lock_round=2, op_digest=?", (m.vote_digest(body),))

        other = json.dumps(self.certificate(0, 1, "PREVOTE", "W").to_dict())
        self.assert_altered_journal("lock", journal_it, (
            ("nothing changed", lambda c: None, False),
            ("a certificate for another value", lambda c: self.alter_payload(c, curr_qc_json=other), True),
            ("no certificate", lambda c: self.alter_payload(c, curr_qc_json=None), True),
            ("a lock on Nil", lock_on_nil, True),
            ("a prevote that takes a lock", prevote_that_locks, True),
        ))

    def test_a_journalled_height_advance_that_does_not_fit_quarantines(self) -> None:
        payload = self.alter_payload

        def journal_it() -> None:
            self.nil_prevote(self.signer, 0)
            self.witnesses.down = {0, 1, 2, 3}
            with self.assertRaises(m.WitnessShortfall):
                self.signer.advance_height(0, "blk", self.certificate(0, 0, "PRECOMMIT", "blk"))

        other = json.dumps(self.certificate(0, 0, "PRECOMMIT", "other").to_dict())
        self.assert_altered_journal("height", journal_it, (
            ("nothing changed", lambda c: None, False),
            ("another digest", lambda c: c.execute("UPDATE pending_requests SET op_digest=?", (D,)), True),
            ("another sequence number", lambda c: c.execute("UPDATE pending_requests SET seq=2"), True),
            ("two heights at once", lambda c: c.execute("UPDATE pending_requests SET height=2"), True),
            ("a round in the request", lambda c: c.execute("UPDATE pending_requests SET max_round=0"), True),
            ("a lock in the request", lambda c: c.execute("UPDATE pending_requests SET lock_round=0, lock_val='blk'"), True),
            ("another value", lambda c: payload(c, value="other"), True),
            ("a certificate for another value", lambda c: payload(c, commit_qc_json=other), True),
            ("another round than the certificate's", lambda c: payload(c, round=1), True),
            ("another height left", lambda c: payload(c, old_h=5), True),
            ("another epoch left", lambda c: payload(c, old_e=2), True),
            ("an epoch that does not follow from the value", lambda c: payload(c, next_e=2), True),
            ("the other operation", lambda c: c.execute("UPDATE pending_requests SET op='VOTE'"), True),
        ))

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

    def test_the_request_is_journalled_with_its_intent_before_any_witness_is_asked(self) -> None:
        # Change 25. Seen from the witnesses' side of the first request: the signer's database
        # already holds the request and its unresolved intent. The intents table keeps Drop B's
        # CHECK (resolved IN (0, 1)); the journal is a table of its own.
        seen: list = []
        inner, db = self.witnesses, self.db

        class Peek:
            def verify_continuity(self, *args: object) -> bool:
                return inner.verify_continuity(*args)
            def attest_advance(self, *args: object) -> None:
                conn = sqlite3.connect(str(db), isolation_level=None)
                try:
                    seen.append((conn.execute("SELECT height, seq, max_round, lock_round, lock_val, op_digest FROM pending_requests").fetchall(),
                                 conn.execute("SELECT resolved FROM precommit_intents").fetchall(), args[1:]))
                finally:
                    conn.close()
                inner.attest_advance(*args)

        self.signer.fence = Peek()
        self.witnesses.down = {0, 1}
        with self.assertRaises(m.WitnessShortfall):
            self.nil_prevote(self.signer, 0)
        journalled, intents, asked = seen[0]
        self.assertEqual((journalled, intents), ([asked], [(0,)]), "the journal row is the request, and it was there first")
        self.assertIn("CHECK (resolved IN (0, 1))", m.SIGNER_SCHEMA)
        self.witnesses.down = set()
        vote = self.signer.settle_pending()[1]
        self.assertEqual(asked[5], m.vote_digest(vote.body_bytes()))
        self.assertEqual((self.journal(), self.signer._conn.execute("SELECT resolved FROM precommit_intents").fetchall()),
                         ([], [(1,)]), "one transaction records the vote, resolves the intent and clears the journal")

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


class StartupContinuityTest(unittest.TestCase):
    """Change 23. At start-up the signer compares its state with what the witnesses hold. Too few
    answers decide nothing: the validator waits and asks again. Only answers that differ quarantine."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.keys = m.Ed25519Keyring(ROSTER.all_validators)
        self.clock = ManualClock()
        self.witnesses = ModelWitnesses()
        self.addCleanup(self.witnesses.close)
        self.opened: list = []
        self.addCleanup(lambda: [s.close() for s in self.opened if s._lock_fd and not s._lock_fd.closed])

    def make(self) -> "m.MultiHeightDurableSigner":
        signer = m.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, self.keys, Path(self._tmp.name) / "w1.db",
                                            self.witnesses, timeout_duration_s=0.3, clock=self.clock)
        self.opened.append(signer)
        return signer

    def test_too_few_answers_leave_the_check_undecided(self) -> None:
        self.witnesses.down = {0, 1}
        signer = self.make()
        self.assertTrue(signer.quarantined, "nothing may be signed before the check is decided")
        self.assertTrue(signer.continuity_undecided)
        signer.close()
        self.witnesses.down = set()
        again = self.make()
        self.assertEqual((again.quarantined, again.continuity_undecided), (False, False))

    def test_answers_that_differ_quarantine_at_once(self) -> None:
        first = self.make()
        first.start_step_clock(0, 0, "PROPOSE")
        self.clock.t += 1.0
        first.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", self.clock.t))
        first.close()
        for conn in self.witnesses.conns:                       # the witnesses have seen two more signatures
            m.witness_store_advance(conn, self.witnesses.lock, "w1", 0, 3, 1, -1, "Nil", D)
        signer = self.make()
        self.assertEqual((signer.quarantined, signer.continuity_undecided), (True, False))

    def test_the_node_waits_for_the_witnesses_instead_of_ending(self) -> None:
        self.witnesses.down = {0, 1}
        naps: list = []

        def nap(seconds: float) -> None:
            naps.append(seconds)
            self.clock.t += seconds
            if len(naps) == 3:
                self.witnesses.down = set()                     # the outage ends during the third wait

        signer = m.open_signer_when_witnesses_answer(self.make, retry_s=0.5, give_up_at=self.clock.t + 60.0,
                                                     sleep=nap, clock=self.clock)
        self.assertEqual((signer.quarantined, naps), (False, [0.5, 0.5, 0.5]))
        self.assertEqual(len(self.opened), 4, "each try opens the signer afresh and closes the one before")
        self.assertEqual(signer.startup_waits, 3, "the count of repeated start-up checks is reported")

    def test_the_node_gives_up_after_the_deadline_and_stays_quarantined(self) -> None:
        self.witnesses.down = {0, 1}
        signer = m.open_signer_when_witnesses_answer(self.make, retry_s=0.5, give_up_at=self.clock.t + 2.0,
                                                     sleep=lambda s: setattr(self.clock, "t", self.clock.t + s), clock=self.clock)
        self.assertEqual((signer.quarantined, signer.continuity_undecided), (True, True))

    def test_a_mismatch_is_not_retried(self) -> None:
        for conn in self.witnesses.conns:
            m.witness_store_advance(conn, self.witnesses.lock, "w1", 0, 3, 1, -1, "Nil", D)
        signer = m.open_signer_when_witnesses_answer(self.make, retry_s=0.5, give_up_at=self.clock.t + 60.0,
                                                     sleep=lambda s: self.fail("a mismatch must not be waited out"), clock=self.clock)
        self.assertEqual((signer.quarantined, len(self.opened), signer.startup_waits), (True, 1, 0))

    def test_the_wait_between_tries_is_never_zero(self) -> None:
        self.witnesses.down = {0, 1}
        naps: list = []

        def nap(seconds: float) -> None:
            naps.append(seconds)
            self.clock.t += seconds

        m.open_signer_when_witnesses_answer(self.make, retry_s=0.0, give_up_at=self.clock.t + 0.2, sleep=nap, clock=self.clock)
        self.assertEqual(naps, [0.05, 0.05, 0.05, 0.05], "a configured timeout of 0 must not become a busy loop")

    def signed_twice_the_second_missed_by_witness_3(self) -> None:
        """Two Nil prevotes. All four witnesses backed the first; witness 3 never saw the second. The signer is closed."""
        first = self.make()
        for round_num, down in ((0, set()), (1, {3})):
            first.start_step_clock(0, round_num, "PROPOSE")
            self.clock.t += 2.0
            self.witnesses.down = down
            first.sign_prevote_nil(round_num, m.TimeoutEvidence(round_num, "PROPOSE", self.clock.t))
        first.close()

    def test_a_witness_that_is_behind_is_brought_up_at_start_up(self) -> None:
        # Change 27. At the restart witnesses 1 and 2 hold the signer's state, witness 3 is one
        # operation behind and witness 0 is silent. Before, nothing was decided until witness 0
        # came back (and since change 26 a fourth witness is often behind after a stop, because a
        # request no longer waits for it). The signer's last operation is sent again: witness 3
        # takes it, and three hold the state.
        self.signed_twice_the_second_missed_by_witness_3()
        self.assertEqual(self.witnesses.held(3, "w1")[:2], (0, 1), "witness 3 holds the first operation")
        self.witnesses.down = {0}
        signer = self.make()
        self.assertEqual((signer.quarantined, signer.continuity_undecided, self.witnesses.catch_ups), (False, False, [3]))
        self.assertEqual(self.witnesses.held(3, "w1"), self.witnesses.held(1, "w1"), "witness 3 now holds what the others hold")
        signer.start_step_clock(0, 2, "PROPOSE")
        self.clock.t += 2.0
        self.assertEqual(signer.sign_prevote_nil(2, m.TimeoutEvidence(2, "PROPOSE", self.clock.t)).round_num, 2)

    def test_two_that_agree_one_that_holds_something_else_and_one_silent_decide_nothing(self) -> None:
        # The witness that differs is not behind: it holds another operation under the signer's
        # own sequence number, so sending the signer's operation again changes nothing. The silent
        # witness may hold the signer's state, which would make three: not a mismatch yet.
        self.signed_twice_the_second_missed_by_witness_3()
        self.assertIsNone(m.witness_store_advance(self.witnesses.conns[3], self.witnesses.lock, "w1", 0, 2, 1, -1, "Nil", D))
        self.witnesses.down = {0}
        signer = self.make()
        self.assertEqual((signer.quarantined, signer.continuity_undecided, self.witnesses.catch_ups), (True, True, []))
        self.assertEqual(self.witnesses.held(3, "w1")[5], D, "a witness that holds something else is not overwritten")
        signer.close()
        self.witnesses.down = set()
        self.assertFalse(self.make().quarantined, "three hold the state once the silent witness answers")

    def test_a_signer_that_is_behind_gains_nothing_from_the_catch_up(self) -> None:
        # A copy of the database taken before the last two votes, and one witness (3) that is
        # older still. The copy's last operation is sent to witness 3, which takes it; the other
        # three hold a newer state and are not asked. One witness is not three, with or without
        # a witness that agrees with everything.
        first = self.make()
        self.sign_rounds(first, 0)
        self.witnesses.down = {3}                               # witness 3 misses everything after the first vote
        self.sign_rounds(first, 1)
        stale = Path(self._tmp.name) / "stale.db"
        shutil.copyfile(Path(self._tmp.name) / "w1.db", stale)
        self.sign_rounds(first, 2, 3)
        newest = self.witnesses.held(0, "w1")
        for liar in (None, 0):
            with self.subTest(liar=liar):
                self.witnesses.down, self.witnesses.liar = set(), liar
                self.assertEqual(self.open_copy(stale), (True, False))
                self.assertEqual([self.witnesses.held(i, "w1") for i in (0, 1, 2)], [newest] * 3, "no witness went back")
        self.assertEqual((self.witnesses.catch_ups[0], self.witnesses.held(3, "w1")[:2]), (3, (0, 2)), "(witness 3 did take the copy's operation)")
        self.witnesses.liar = None
        self.sign_rounds(first, 4)
        self.assertEqual(self.witnesses.held(3, "w1"), self.witnesses.held(0, "w1"), "and the original carries on, with all four")

    def test_a_copy_at_its_first_operation_gains_nothing_from_emptied_witnesses(self) -> None:
        # Found by the contract review of commit b619ca4, which still wrote to a witness that held
        # nothing when the signer's own history was one operation long. The copy holds the first
        # operation; witness 1 is honest and still at that operation; witnesses 2 and 3 lost
        # their databases; witness 0 holds the newer state. On b619ca4 the two emptied witnesses
        # took the replay and the copy started with three. Now one holds its state: refused.
        # (This check runs on the model witnesses' copy of the rule. The client's own rule at a
        # first operation is held by test_the_client_never_writes_to_a_witness_that_holds_nothing.)
        first = self.make()
        self.sign_rounds(first, 0)
        stale = Path(self._tmp.name) / "stale.db"
        shutil.copyfile(Path(self._tmp.name) / "w1.db", stale)
        self.witnesses.down = {1}
        self.sign_rounds(first, 1, 2)
        first.close()
        self.witnesses.down = set()
        self.lose_database(2, 3)
        for attempt in (1, 2):
            self.assertEqual(self.open_copy(stale), (True, False), f"attempt {attempt}")
        self.assertEqual(([self.witnesses.held(i, "w1") for i in (2, 3)], self.witnesses.catch_ups), ([self.NOTHING] * 2, []))

    NOTHING = (0, 0, -1, -1, "Nil", "")                         # what a witness holds for a key it has no record of

    def lose_database(self, *witnesses: int) -> None:
        for i in witnesses:
            self.witnesses.conns[i].close()
            self.witnesses.conns[i] = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
            self.witnesses.conns[i].executescript(m.WITNESS_SCHEMA)

    def sign_rounds(self, signer: "m.MultiHeightDurableSigner", *rounds: int) -> None:
        for round_num in rounds:
            signer.start_step_clock(0, round_num, "PROPOSE")
            self.clock.t += 2.0
            signer.sign_prevote_nil(round_num, m.TimeoutEvidence(round_num, "PROPOSE", self.clock.t))

    def open_copy(self, db: Path) -> tuple:
        """Open a signer on `db`, close it again, and say how its start-up check ended: (quarantined, undecided)."""
        copy = m.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, self.keys, db, self.witnesses,
                                          timeout_duration_s=0.3, clock=self.clock)
        self.opened.append(copy)
        outcome = (copy.quarantined, copy.continuity_undecided)
        copy.close()
        return outcome

    def test_witnesses_that_lost_their_databases_do_not_let_a_signer_that_is_behind_start(self) -> None:
        # Found in review of change 27 as first written (commit afa77be), where the replay went
        # to every witness and every witness brought up counted: a witness that lost its database
        # holds nothing, is behind everything and takes whatever is ahead, so with three such
        # witnesses a copy of the signer that was behind started and signed. The code at b30f8f2
        # refused it. A witness that holds nothing is now neither written to nor counted.
        first = self.make()
        self.sign_rounds(first, 0, 1)
        stale = Path(self._tmp.name) / "stale.db"
        shutil.copyfile(Path(self._tmp.name) / "w1.db", stale)   # two operations old
        self.sign_rounds(first, 2, 3)
        first.close()
        self.lose_database(2, 3)
        for attempt in (1, 2, 3):                               # as often as it likes: a refused start writes nothing that helps the next
            self.assertEqual(self.open_copy(stale), (True, False), f"two witnesses without their state, attempt {attempt}")
        self.witnesses.liar = 0
        self.assertEqual(self.open_copy(stale), (True, False), "nor with one more that agrees with everything")
        self.witnesses.liar = None
        self.lose_database(1)
        for attempt in (1, 2, 3):
            self.assertEqual(self.open_copy(stale), (True, False), f"nor with three witnesses without their state, attempt {attempt}")
        self.assertEqual([self.witnesses.held(i, "w1") for i in (1, 2, 3)], [self.NOTHING] * 3, "and none of them was written to")
        self.assertEqual(self.witnesses.catch_ups, [])

    def test_a_restart_with_two_holding_one_empty_and_one_down_starts(self) -> None:
        # Change 28, the case change 27 left open. Two witnesses hold the signer's state, witness
        # 3 holds nothing for its key (it lost its database, or never received a request for this
        # key) and witness 0 is down. Two that hold the state on their own are threshold - 1, so
        # the empty witness is sent the last operation, takes it, and makes three. Before change
        # 28 the validator waited until witness 0 answered.
        first = self.make()
        self.sign_rounds(first, 0, 1)
        first.close()
        self.lose_database(3)
        self.witnesses.down = {0}
        signer = self.make()
        self.assertEqual((signer.quarantined, signer.continuity_undecided, self.witnesses.catch_ups), (False, False, [3]))
        self.assertEqual(self.witnesses.held(3, "w1"), self.witnesses.held(1, "w1"), "witness 3 now holds the state")
        self.sign_rounds(signer, 2)
        self.assertEqual([self.witnesses.watermark(i, "w1") for i in (1, 2, 3)], [self.witnesses.watermark(1, "w1")] * 3)

    def test_a_witness_that_never_received_a_request_is_brought_up_at_start_up(self) -> None:
        # The same with a witness that is empty because it missed every request (it was down for
        # the whole history), not because it lost anything, and one of the three others down.
        first = self.make()
        self.witnesses.down = {3}
        self.sign_rounds(first, 0, 1, 2)
        first.close()
        self.assertEqual(self.witnesses.held(3, "w1"), self.NOTHING)
        self.witnesses.down = {1}
        signer = self.make()
        self.assertEqual((signer.quarantined, self.witnesses.catch_ups), (False, [3]))

    def test_one_holding_and_empty_witnesses_is_not_enough(self) -> None:
        # The condition is two on their own. One that holds the state, two empty witnesses and one
        # down (three faults): a mismatch for an honest signer too, and nothing is written.
        first = self.make()
        self.sign_rounds(first, 0)
        first.close()
        self.lose_database(2, 3)
        self.witnesses.down = {0}
        self.assertEqual(self.open_copy(Path(self._tmp.name) / "w1.db"), (True, False))
        self.assertEqual(([self.witnesses.held(i, "w1") for i in (2, 3)], self.witnesses.catch_ups), ([self.NOTHING] * 2, []))

    def test_an_honest_signer_starts_with_one_witness_down_however_far_the_fourth_is_behind(self) -> None:
        # The last operation was backed by three, so with one of them down two hold it on their
        # own, and the fourth, which holds an older state, is brought up in one step.
        first = self.make()
        self.sign_rounds(first, 0)
        self.witnesses.down = {3}                               # witness 3 misses the next three
        self.sign_rounds(first, 1, 2, 3)
        first.close()
        self.witnesses.down = {0}
        signer = self.make()
        self.assertEqual((signer.quarantined, self.witnesses.catch_ups), (False, [3]))
        self.assertEqual(self.witnesses.held(3, "w1")[:2], (0, 4), "three operations behind, brought up in one step")

    def test_witnesses_put_back_to_an_older_state_are_a_recorded_limit(self) -> None:
        # What the rule does not cover. A witness restored from an old backup holds an older
        # state, not nothing, and looks like a witness that is behind. Two of those and a third
        # that agrees with everything bring a signer that is behind to three. Three faulty
        # witnesses of four: no rule holds against that; before change 27 it took three witnesses
        # at exactly the signer's old state.
        first = self.make()
        self.sign_rounds(first, 0)
        backup = [self.witnesses.held(i, "w1") for i in (2, 3)]     # what two witnesses held after one operation
        self.sign_rounds(first, 1)
        stale = Path(self._tmp.name) / "stale.db"
        shutil.copyfile(Path(self._tmp.name) / "w1.db", stale)
        self.sign_rounds(first, 2, 3)
        first.close()
        self.lose_database(2, 3)
        for i, held in zip((2, 3), backup):
            self.assertIsNone(m.witness_store_advance(self.witnesses.conns[i], self.witnesses.lock, "w1", *held))
        self.assertEqual(self.open_copy(stale), (True, False), "two restored witnesses: two, not three")
        self.witnesses.liar = 0
        self.assertEqual(self.open_copy(stale), (False, False), "recorded limit: two restored witnesses and one that agrees with everything")

    def test_no_reachable_agreement_is_a_mismatch_even_with_silent_witnesses(self) -> None:
        for conn in self.witnesses.conns[:2]:                   # two witnesses hold another state, two are silent
            m.witness_store_advance(conn, self.witnesses.lock, "w1", 0, 3, 1, -1, "Nil", D)
        self.witnesses.down = {2, 3}
        signer = self.make()
        self.assertEqual((signer.quarantined, signer.continuity_undecided), (True, False),
                         "none agree and two are silent: three can never be reached")

    def test_closing_a_signer_twice_is_harmless(self) -> None:
        signer = self.make()
        signer.close()
        signer.close()
        self.assertFalse(self.make().quarantined, "and the locks are free for the next signer")


class WitnessReplyTest(unittest.TestCase):
    """Change 23. Whatever a witness sends back, the client either gets the signed receipt it
    asked for or counts that witness as silent. One faulty witness must not end a validator."""

    def setUp(self) -> None:
        self.seed = hashlib.sha256(b"test-witness").digest()
        self.ep = m.WitnessEndpoint("wit1", "127.0.0.1", 1, m.ed25519_public_key(self.seed).hex(), "a" * 64)

    def receipt(self, **over: object) -> dict:
        body = {"v": 2, "w": "wit1", "k": "w1", "h": 0, "seq": 2, "mr": 0, "lr": -1, "lv": "Nil", "d": D}
        reply = {"ok": True, "v": 2, "witness_id": "wit1", "key_id": "w1", "height": 0, "max_seq": 2, "max_round": 0,
                 "lock_round": -1, "lock_val": "Nil", "op_digest": D,
                 "sig_hex": m.ed25519_sign(self.seed, m.canonical_json(body)).hex()}
        reply.update(over)
        return reply

    def signed(self, **over: object) -> dict:
        """A receipt whose signature covers the changed fields too: this witness's valid statement
        about something other than what was asked."""
        f = {"v": 2, "witness_id": "wit1", "key_id": "w1", "height": 0, "max_seq": 2, "max_round": 0,
             "lock_round": -1, "lock_val": "Nil", "op_digest": D}
        f.update(over)
        body = {"v": f["v"], "w": f["witness_id"], "k": f["key_id"], "h": f["height"], "seq": f["max_seq"],
                "mr": f["max_round"], "lr": f["lock_round"], "lv": f["lock_val"], "d": f["op_digest"]}
        return {"ok": True, **f, "sig_hex": m.ed25519_sign(self.seed, m.canonical_json(body)).hex()}

    def client(self, replies: dict) -> "m.PinnedMTLSWitnessClient":
        """The real client over four endpoints; `replies` maps a witness id to the reply it sends
        (None: silent). Every receipt is signed with the test key and names wit1."""
        client = bare_client(four_endpoints())
        client._exchange = lambda ep, payload: (None if replies[ep.witness_id] is None
                                                else (json.dumps(replies[ep.witness_id]) + "\n").encode())
        real_parse = m.parse_witness_reply
        self.addCleanup(setattr, m, "parse_witness_reply", real_parse)
        m.parse_witness_reply = lambda raw, ep, verify: real_parse(raw, self.ep, verify)
        return client

    def parse(self, reply: object) -> object:
        raw = reply if isinstance(reply, bytes) else (json.dumps(reply) + "\n").encode("utf-8")
        return m.parse_witness_reply(raw, self.ep, True)

    def test_a_receipt_that_names_another_witness_counts_as_no_answer(self) -> None:
        self.assertEqual(self.parse(self.signed()), self.signed())
        self.assertIsNone(self.parse(self.signed(witness_id="wit2")))

    def test_a_receipt_for_another_request_does_not_back_this_one(self) -> None:
        # Asked: ADVANCE (w1, height 0, seq 2, round 0, lock (-1, Nil)). Two witnesses answer with
        # that receipt, one is silent, and the fourth sends a validly signed receipt for something else.
        good = self.signed()
        self.client({"wit0": good, "wit1": good, "wit2": good, "wit3": None}).attest_advance("w1", 0, 2, 0, -1, "Nil", D)
        for what, other in (("another key", {"key_id": "e1"}), ("another height", {"height": 1}),
                            ("an older sequence number", {"max_seq": 1}), ("another round", {"max_round": 5}),
                            ("another lock round", {"lock_round": 0}), ("another lock value", {"lock_val": "V"}),
                            ("another operation", {"op_digest": D2})):
            with self.subTest(receipt_for=what):
                with self.assertRaises(m.WitnessShortfall):
                    self.client({"wit0": good, "wit1": good, "wit2": self.signed(**other), "wit3": None}
                                ).attest_advance("w1", 0, 2, 0, -1, "Nil", D)

    def test_a_receipt_in_another_protocol_version_counts_as_no_answer(self) -> None:
        # Change 24. A receipt states the protocol it was made under, inside what is signed.
        for version in (1, 3, "2", True, None):
            self.assertIsNone(self.parse(self.signed(v=version)), repr(version))
        self.assertIsNone(self.parse(self.receipt(v=3)), "nor does a changed version field pass: the signature covers it")
        self.assertIsNone(self.parse(self.receipt(op_digest=D2)), "nor a changed digest")
        old_body = {"w": "wit1", "k": "w1", "h": 0, "seq": 2, "mr": 0, "lr": -1, "lv": "Nil"}
        old = {"ok": True, "witness_id": "wit1", "key_id": "w1", "height": 0, "max_seq": 2, "max_round": 0, "lock_round": -1,
               "lock_val": "Nil", "sig_hex": m.ed25519_sign(self.seed, m.canonical_json(old_body)).hex()}
        self.assertIsNone(self.parse(old), "a receipt as witnesses signed them before change 24")

    def test_a_reply_cut_into_slow_pieces_ends_at_the_deadline(self) -> None:
        clock = ManualClock()

        class Drip:
            # A witness that sends one byte a second and never the newline.
            def __init__(self) -> None:
                self.timeouts: list = []
                self.sent = 0
            def settimeout(self, seconds: float) -> None:
                self.timeouts.append(round(seconds, 6))
            def recv(self, _n: int) -> bytes:
                clock.t += 1.0
                self.sent += 1
                return b"x"

        drip = Drip()
        self.assertEqual(m.read_reply_line(drip, 1.5, clock), b"", "an unfinished reply is no reply")
        self.assertEqual((drip.sent, drip.timeouts), (2, [1.5, 0.5]), "the second read gets only what is left of the deadline")

        class Whole:
            def settimeout(self, _seconds: float) -> None:
                pass
            def recv(self, _n: int) -> bytes:
                return b'{"ok": true}\n'

        self.assertEqual(m.read_reply_line(Whole(), 1.5, clock), b'{"ok": true}\n')

    def test_one_exchange_with_a_witness_has_one_deadline(self) -> None:
        # A witness slow in the handshake and slow again in its reply: each part alone would be
        # inside the limit, the two together are not. Connecting, the handshake, the request and
        # the reply share one deadline. Real time, through the client's own _exchange.
        import time as _t
        der = b"the witness's certificate"
        ep = m.WitnessEndpoint("wit1", "127.0.0.1", 1, "00" * 32, hashlib.sha256(der).hexdigest())

        class Tls:
            def __init__(self, handshake_s: float, piece_s: float) -> None:
                _t.sleep(handshake_s)
                self.pieces = [b'{"ok": ', b'true}\n']
                self.piece_s = piece_s
                self.timeout = 1.5
            def __enter__(self) -> "Tls":
                return self
            def __exit__(self, *_exc: object) -> bool:
                return False
            def getpeercert(self, binary_form: bool = False) -> bytes:
                return der
            def settimeout(self, seconds: float) -> None:
                self.timeout = seconds
            def sendall(self, _data: bytes) -> None:
                pass
            def recv(self, _n: int) -> bytes:
                if self.piece_s > self.timeout:           # as a socket does: wait out the timeout, then raise
                    _t.sleep(self.timeout)
                    raise TimeoutError("timed out")
                _t.sleep(self.piece_s)
                return self.pieces.pop(0) if self.pieces else b""

        class Raw:
            def __enter__(self) -> "Raw":
                return self
            def __exit__(self, *_exc: object) -> bool:
                return False
            def settimeout(self, _seconds: float) -> None:
                pass

        class Ctx:
            def __init__(self, handshake_s: float, piece_s: float) -> None:
                self.args = (handshake_s, piece_s)
            def wrap_socket(self, _raw: object, server_hostname: object = None) -> Tls:
                return Tls(*self.args)

        def exchange(handshake_s: float, piece_s: float) -> tuple:
            client = m.PinnedMTLSWitnessClient.__new__(m.PinnedMTLSWitnessClient)
            client._ctx = Ctx(handshake_s, piece_s)
            t0 = _t.monotonic()
            reply = client._exchange(ep, {"op": "QUERY", "key_id": "w1"})
            return reply, _t.monotonic() - t0

        self.assertEqual(m.WITNESS_EXCHANGE_DEADLINE_S, 1.5)
        real_connect, real_limit = m.socket.create_connection, m.WITNESS_EXCHANGE_DEADLINE_S
        self.addCleanup(setattr, m.socket, "create_connection", real_connect)
        self.addCleanup(setattr, m, "WITNESS_EXCHANGE_DEADLINE_S", real_limit)
        m.socket.create_connection = lambda _address, timeout=None: Raw()
        m.WITNESS_EXCHANGE_DEADLINE_S = 1.0
        self.assertEqual(exchange(0.0, 0.0)[0], b'{"ok": true}\n')
        ep = dataclasses.replace(ep, tls_cert_sha256=ep.tls_cert_sha256.upper())
        self.assertEqual(exchange(0.0, 0.0)[0], b'{"ok": true}\n', "a pin is the bytes it spells: upper case names the same certificate")
        self.assertEqual(exchange(0.2, 0.0)[0], b'{"ok": true}\n', "a slow handshake alone is inside the limit")
        reply, took = exchange(0.6, 0.3)                  # 0.6 + 0.3 + 0.3 = 1.2 s in all
        self.assertIsNone(reply, f"a witness held the exchange for {took:.2f} s and its reply still counted")
        self.assertLess(took, 1.3, "the exchange must end at its deadline")

    def test_the_start_up_check_is_decided_only_when_the_answers_allow_it(self) -> None:
        # `other` is a witness that holds something newer: one that is behind is sent the signer's
        # operation again (change 27; test_the_client_sends_the_last_operation_to_a_witness_that_is_behind).
        hold, other, about_e1 = self.signed(), self.signed(max_seq=4, max_round=2, op_digest=D2), self.signed(key_id="e1")
        check = lambda a, b, c, d, pending=None: self.client({"wit0": a, "wit1": b, "wit2": c, "wit3": d}).verify_continuity(
            "w1", 0, 2, 0, -1, "Nil", D, pending)
        self.assertTrue(check(hold, hold, hold, None))
        self.assertTrue(check(hold, hold, hold, other))
        self.assertFalse(check(hold, hold, other, other), "two agree and nobody is silent: three cannot be reached")
        self.assertFalse(check(other, other, None, None), "none agree and two are silent: three cannot be reached")
        for name, answers in (("two agree, one differs, one silent", (hold, hold, other, None)),
                              ("two agree, two silent", (hold, hold, None, None)),
                              ("nobody answers", (None, None, None, None)),
                              ("an answer about another key is no answer", (hold, hold, about_e1, other))):
            with self.subTest(answers=name):
                with self.assertRaises(m.WitnessShortfall):
                    check(*answers)
        self.assertFalse(check(hold, self.signed(op_digest=D2), other, other), "the same numbers for another operation do not agree")
        # Change 25: a witness that recorded the journalled request holds the signer's state too.
        ahead, pending = self.signed(max_seq=3, max_round=1, op_digest=D2), (0, 3, 1, -1, "Nil", D2)
        self.assertTrue(check(hold, hold, ahead, None, pending))
        self.assertTrue(check(ahead, ahead, hold, None, pending))
        self.assertTrue(check(ahead, ahead, ahead, ahead, pending), "backed by all four and never recorded")
        with self.assertRaises(m.WitnessShortfall, msg="without the journalled request this decides nothing"):
            check(hold, hold, ahead, None)
        wrong = self.signed(max_seq=3, max_round=1)             # the journalled numbers, another operation
        self.assertFalse(check(hold, hold, wrong, wrong, pending), "the journalled numbers under another digest are another request")

    def continuity(self, holds: dict, takes: tuple = ("wit2",), seq: int = 2, slow: tuple = ()) -> tuple:
        """The real client's start-up check for state (0, seq). Each witness answers a QUERY with
        holds[its id]; a witness in `takes` answers the signer's operation, sent again, with a
        receipt for it (after 0.8 s if it is in `slow`), any other with a refusal. Returns the
        outcome, the witnesses the operation was sent to, and the seconds it took."""
        import time as _t
        receipt = self.signed(max_seq=seq)
        client, sent = bare_client(four_endpoints()), []

        def exchange(ep: "m.WitnessEndpoint", payload: dict) -> object:
            sent.append((payload["op"], ep.witness_id))
            reply = holds[ep.witness_id]
            if payload["op"] == "ADVANCE":
                if ep.witness_id in slow:
                    _t.sleep(0.8)
                reply = receipt if ep.witness_id in takes else {"ok": False, "error": "monotonic_regression"}
            return None if reply is None else (json.dumps(reply) + "\n").encode()

        client._exchange = exchange
        real_parse = m.parse_witness_reply
        m.parse_witness_reply = lambda raw, ep, verify: real_parse(raw, self.ep, verify)
        t0 = _t.monotonic()
        try:
            outcome = client.verify_continuity("w1", 0, seq, 0, -1, "Nil", D)
        except m.WitnessShortfall:
            outcome = "undecided"
        finally:
            m.parse_witness_reply = real_parse
        return outcome, sorted(w for op, w in sent if op == "ADVANCE"), _t.monotonic() - t0

    def test_the_client_sends_the_last_operation_to_a_witness_that_is_behind(self) -> None:
        # Change 27, through the real client.
        hold, older = self.signed(), self.signed(max_seq=1, max_round=-1, op_digest=D2)
        elsewhere = self.signed(max_seq=3, max_round=1, op_digest=D2)
        nothing = self.signed(max_seq=0, max_round=-1, op_digest="")
        check = lambda holds, **kw: self.continuity(holds, **kw)[:2]
        self.assertEqual(check({"wit0": hold, "wit1": hold, "wit2": older, "wit3": None}), (True, ["wit2"]),
                         "sent to the witness that is behind and to no other")
        self.assertEqual(check({"wit0": hold, "wit1": hold, "wit2": older, "wit3": None}, takes=()), ("undecided", ["wit2"]),
                         "a witness that does not take it does not count")
        self.assertEqual(check({"wit0": hold, "wit1": hold, "wit2": older, "wit3": elsewhere}, takes=()), ("undecided", ["wit2"]),
                         "nor is that final: a witness that was sent the operation and gave no receipt may take it the next time")
        self.assertEqual(check({"wit0": hold, "wit1": hold, "wit2": elsewhere, "wit3": None}), ("undecided", []),
                         "nothing is sent when no witness is behind")
        self.assertEqual(check({"wit0": hold, "wit1": hold, "wit2": hold, "wit3": older}), (True, []), "nor when three already hold it")
        self.assertEqual(check({"wit0": elsewhere, "wit1": elsewhere, "wit2": older, "wit3": elsewhere}), (False, ["wit2"]),
                         "one witness brought up is not three")
        self.assertEqual(check({"wit0": hold, "wit1": older, "wit2": older, "wit3": None}, takes=("wit1", "wit2")), (True, ["wit1", "wit2"]),
                         "two that are behind, each with an older state of its own")

    def test_the_client_writes_to_an_empty_witness_only_when_two_hold_the_state(self) -> None:
        # Change 28. A witness with no record for the key may have lost its database, so it is
        # sent the operation only when threshold - 1 witnesses hold the state on their own.
        hold, nothing = self.signed(), self.signed(max_seq=0, max_round=-1, op_digest="")
        everyone = ("wit0", "wit1", "wit2", "wit3")
        check = lambda holds, **kw: self.continuity(holds, takes=everyone, **kw)[:2]
        self.assertEqual(check({"wit0": hold, "wit1": hold, "wit2": nothing, "wit3": None}), (True, ["wit2"]),
                         "two hold it, one is empty, one is down: the case change 27 left waiting")
        self.assertEqual(check({"wit0": hold, "wit1": hold, "wit2": nothing, "wit3": nothing}), (True, ["wit2", "wit3"]))
        self.assertEqual(check({"wit0": hold, "wit1": nothing, "wit2": nothing, "wit3": nothing}), (False, []),
                         "one holds it: empty witnesses are not written to")
        self.assertEqual(check({"wit0": nothing, "wit1": nothing, "wit2": nothing, "wit3": nothing}), (False, []))
        first = self.signed(max_seq=1)                          # a signer whose whole history is one operation
        self.assertEqual(check({"wit0": first, "wit1": first, "wit2": nothing, "wit3": None}, seq=1), (True, ["wit2"]))
        self.assertEqual(check({"wit0": first, "wit1": nothing, "wit2": nothing, "wit3": nothing}, seq=1), (False, []),
                         "the copy of commit b619ca4's review: one holds it, two emptied")
        self.assertEqual(self.continuity({"wit0": hold, "wit1": hold, "wit2": nothing, "wit3": None}, takes=())[:2],
                         ("undecided", ["wit2"]), "an empty witness that does not take it does not count")

    def test_the_replay_returns_on_the_third_receipt(self) -> None:
        # Two hold the state and two are behind; one of those answers at once and the other after
        # 0.8 s. Found in review: the replay waited for every witness it had asked.
        hold, older = self.signed(), self.signed(max_seq=1, max_round=-1, op_digest=D2)
        outcome, sent, took = self.continuity({"wit0": hold, "wit1": hold, "wit2": older, "wit3": older},
                                              takes=("wit2", "wit3"), slow=("wit3",))
        self.assertEqual((outcome, sent), (True, ["wit2", "wit3"]))
        self.assertLess(took, 0.5, f"the start-up check took {took:.2f} s: it waited for a receipt it did not need")

    def test_a_signed_receipt_is_accepted(self) -> None:
        self.assertEqual(self.parse(self.receipt()), self.receipt())

    def test_replies_that_are_not_the_expected_object_count_as_no_answer(self) -> None:
        for name, reply in (
            ("a list", []), ("null", None), ("a number", 5), ("a string", "ok"), ("true", True),
            ("an empty object", {}), ("ok without a receipt", {"ok": True}),
            ("a refusal", {"ok": False, "error": "monotonic_regression"}),
            ("a signature that is a number", self.receipt(sig_hex=5)),
            ("a signature that is not hex", self.receipt(sig_hex="zz")),
            ("a signature by another key", self.receipt(max_seq=3)),
            ("a list where the lock value belongs", self.receipt(lock_val=["Nil"])),
            ("not JSON", b"{\n"), ("not UTF-8", b"\xff\xfe\n"), ("nothing", b""),
            ("nested 10,000 deep", b"[" * 10000 + b"]" * 10000 + b"\n"),
        ):
            with self.subTest(reply=name):
                self.assertIsNone(self.parse(reply))

    def test_one_such_witness_does_not_stop_an_attestation(self) -> None:
        client = bare_client(four_endpoints())
        client._exchange = lambda ep, payload: b"[]\n" if ep.witness_id == "wit3" else (json.dumps(self.receipt()) + "\n").encode()
        real_parse = m.parse_witness_reply
        client_parse = lambda raw, ep, verify: real_parse(raw, self.ep, verify)       # every receipt is signed with the test key
        orig = m.parse_witness_reply
        m.parse_witness_reply = client_parse
        try:
            client.attest_advance("w1", 0, 2, 0, -1, "Nil", D)                       # three receipts are enough
            client.endpoints = client.endpoints[2:]                                  # two witnesses, one of them faulty
            with self.assertRaises(m.WitnessShortfall):
                client.attest_advance("w1", 0, 2, 0, -1, "Nil", D)
        finally:
            m.parse_witness_reply = orig


class StartupCheckExhaustiveTest(unittest.TestCase):
    """Change 28. The client's start-up check (verify_continuity, the real code; only the
    exchange with the four witnesses is replaced by a model of them) over every history of three
    operations, each backed by any three or all four witnesses, every signer state (up to date,
    one operation behind, two behind) and every placement of faults:
      liar   answers a QUERY with any state (the signer's, none, each operation, one ahead of
             everything, or silence) and backs or ignores the replay;
      lost   lost its database after the history: holds nothing and takes what it is sent;
      down   silent throughout.
    An honest witness holds the newest operation it backed and takes a replay only if it is ahead
    of what it holds (witness_store_advance's rule)."""

    OPS = 3
    LIAR_ANSWERS = ("agree", 0, 1, 2, 3, "ahead", None)

    @staticmethod
    def receipt(k: object) -> Optional[dict]:
        if k is None:
            return None
        if k == "ahead":
            return {"ok": True, "key_id": "w1", "height": 0, "max_seq": 9, "max_round": 8, "lock_round": -1,
                    "lock_val": "Nil", "op_digest": "f" * 64}
        return {"ok": True, "key_id": "w1", "height": 0, "max_seq": k, "max_round": k - 1 if k else -1, "lock_round": -1,
                "lock_val": "Nil", "op_digest": hashlib.sha256(bytes([k])).hexdigest() if k else ""}

    def start(self, held: list, faults: dict, signer_at: int) -> object:
        """verify_continuity for a signer whose last recorded operation is `signer_at`."""
        held = list(held)
        client = bare_client(four_endpoints())

        def rpc_all(payload: dict, enough: object = None, only: object = None) -> list:
            out = []
            for i in range(4):
                kind = faults.get(i, ("honest",))
                if (only is not None and i not in only) or kind[0] == "down":
                    out.append(None)
                elif payload["op"] == "QUERY":
                    if kind[0] == "liar":
                        out.append(self.receipt(signer_at if kind[1] == "agree" else kind[1]))
                    else:
                        out.append(self.receipt(held[i]))
                else:
                    k = payload["seq"]
                    if kind[0] == "liar":
                        out.append(self.receipt(k) if kind[2] else None)
                    elif k >= held[i]:
                        held[i] = k
                        out.append(self.receipt(k))
                    else:
                        out.append(None)                         # refused: monotonic_regression
            return out

        client._rpc_all = rpc_all
        r = self.receipt(signer_at)
        try:
            return client.verify_continuity("w1", 0, signer_at, r["max_round"], -1, "Nil", r["op_digest"])
        except m.WitnessShortfall:
            return "undecided"

    def histories(self):
        import itertools
        sets = [frozenset(c) for c in itertools.combinations(range(4), 3)] + [frozenset(range(4))]
        for backing in itertools.product(sets, repeat=self.OPS):
            yield backing, [max([j + 1 for j, b in enumerate(backing) if i in b], default=0) for i in range(4)]

    def fault_kinds(self):
        yield ("lost",)
        yield ("down",)
        for answer in self.LIAR_ANSWERS:
            for backs in (True, False):
                yield ("liar", answer, backs)

    def outcomes(self, faults_per_case: int):
        import itertools
        for backing, held in self.histories():
            for where in itertools.combinations(range(4), faults_per_case):
                for kinds in itertools.product(list(self.fault_kinds()), repeat=faults_per_case):
                    faults = dict(zip(where, kinds))
                    start_held = [0 if faults.get(i, ("honest",))[0] == "lost" else held[i] for i in range(4)]
                    for signer_at in range(1, self.OPS + 1):
                        yield backing, faults, signer_at, self.start(start_held, faults, signer_at)

    def test_no_fault_or_one_fault_of_any_kind(self) -> None:
        cases = stale_starts = current_waits = 0
        for n in (0, 1):
            for backing, faults, signer_at, outcome in self.outcomes(n):
                cases += 1
                if signer_at == self.OPS and outcome is not True:
                    current_waits += 1
                    self.fail(f"an up-to-date signer did not start: backing {backing}, faults {faults}: {outcome}")
                if signer_at < self.OPS and outcome is True:
                    stale_starts += 1
                    self.fail(f"a signer {self.OPS - signer_at} behind started: backing {backing}, faults {faults}")
        self.assertGreater(cases, 15000)

    def test_two_faults_what_is_given_up(self) -> None:
        # Two faults are beyond what three-of-four witnesses are built for (two liars let even the
        # code at b30f8f2 start a stale copy). Counted, and the kinds of the faults that let a stale
        # copy start are pinned, so a change to them is seen.
        stale = current = stale_starts = current_waits = 0
        kinds = set()
        for backing, faults, signer_at, outcome in self.outcomes(2):
            if signer_at < self.OPS:
                stale += 1
                if outcome is True:
                    stale_starts += 1
                    kinds.add(tuple(sorted(f[0] for f in faults.values())))
            else:
                current += 1
                current_waits += outcome is not True
        self.two_fault_counts = (stale, stale_starts, current, current_waits, sorted(kinds))
        print(f"[two faults] stale signers: {stale_starts} of {stale} start; up-to-date signers: {current - current_waits} "
              f"of {current} start; fault pairs that let a stale signer start: {sorted(kinds)}", file=sys.stderr)
        self.assertEqual(sorted(kinds), [("liar", "liar"), ("liar", "lost")])


class WitnessSetTest(unittest.TestCase):
    """Change 24. Three receipts out of four mean something only if the four witnesses are four:
    two entries that share an identity, a signing key or a TLS pin are one witness counted twice."""

    def endpoints(self) -> list:
        return [m.WitnessEndpoint(f"wit{i}", "127.0.0.1", 9000 + i, f"{i + 1:02x}" * 32, f"{i + 1:x}" * 64) for i in range(4)]

    def open_client(self, endpoints: list) -> None:
        nowhere = Path("/nonexistent/woven-test")
        m.PinnedMTLSWitnessClient(tuple(endpoints), nowhere / "ca.crt", nowhere / "node.crt", nowhere / "node.key")

    def test_witnesses_that_share_an_identity_a_key_or_a_pin_are_refused(self) -> None:
        for field in ("witness_id", "ed25519_pub_hex", "tls_cert_sha256"):
            with self.subTest(shared=field):
                eps = self.endpoints()
                eps[3] = dataclasses.replace(eps[3], **{field: getattr(eps[0], field)})
                with self.assertRaises(m.SignerRejection) as refused:
                    self.open_client(eps)
                self.assertIn("not pairwise distinct", str(refused.exception))

    def test_another_spelling_of_one_key_or_pin_is_the_same_key_or_pin(self) -> None:
        # A receipt is verified with bytes.fromhex(key), which reads upper and lower case, and
        # spaces between bytes, as the same key. So does this check.
        for field, respell in (("ed25519_pub_hex", str.upper), ("ed25519_pub_hex", lambda x: " ".join(x[i:i + 2] for i in range(0, 64, 2))),
                               ("tls_cert_sha256", str.upper)):
            with self.subTest(shared=field):
                eps = self.endpoints()
                eps[0] = dataclasses.replace(eps[0], **{field: "ab" * 32})
                eps[3] = dataclasses.replace(eps[3], **{field: respell("ab" * 32)})
                self.assertNotEqual(getattr(eps[0], field), getattr(eps[3], field))
                with self.assertRaises(m.SignerRejection) as refused:
                    self.open_client(eps)
                self.assertIn("not pairwise distinct", str(refused.exception))
        eps = self.endpoints()
        eps[2] = dataclasses.replace(eps[2], tls_cert_sha256="not hexadecimal")
        with self.assertRaises(m.SignerRejection) as refused:
            self.open_client(eps)
        self.assertIn("not hexadecimal", str(refused.exception))

    def test_four_distinct_witnesses_pass_that_check(self) -> None:
        # The set is accepted; the client then fails only because this test gives it no certificates.
        with self.assertRaises(OSError) as failed:
            self.open_client(self.endpoints())
        self.assertNotIsInstance(failed.exception, m.SignerRejection)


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
        self.assertTrue(m.witness_request_storable(0, 1, 1, 1, "v" * m.MAX_PROPOSAL_VALUE_LEN, D))

    def test_proposal_value_limit_counts_bytes_of_utf8(self) -> None:
        # The limit is on what travels and is stored. One character outside the Basic
        # Multilingual Plane is 4 bytes of UTF-8 and 12 of JSON, so counting characters would
        # let a value through whose certificate no peer buffer holds.
        four_bytes = "\U0001F600"
        fits, too_long = four_bytes * (m.MAX_PROPOSAL_VALUE_LEN // 4), four_bytes * (m.MAX_PROPOSAL_VALUE_LEN // 4 + 1)
        self.locked.verify_proposal(self.proposal(1, fits), 0, 1)
        self.assertTrue(m.witness_request_storable(0, 1, 1, 1, fits, D))
        with self.assertRaises(m.SignerRejection):
            self.locked.verify_proposal(self.proposal(1, too_long), 0, 1)
        self.assertFalse(m.witness_request_storable(0, 1, 1, 1, too_long, D))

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

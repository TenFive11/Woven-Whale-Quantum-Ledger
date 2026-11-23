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

Run: python3 -I verification/test_p5_liveness.py
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p5_multiheight_testnet as m  # noqa: E402

ROSTER = m.Roster("woven.test", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))


class StubFence:
    """Witness fence that always attests; enough to unit-test signer-local rules."""

    def verify_continuity(self, *_args: object) -> bool:
        return True

    def attest_advance(self, *_args: object) -> None:
        return None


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
        self.signer = m.MultiHeightDurableSigner(
            "w1", 1, {1: ROSTER}, keyring, Path(self._tmp.name) / "s.db", StubFence(),
            timeout_duration_s=0.3,
        )
        self.assertFalse(self.signer.quarantined)

    def tearDown(self) -> None:
        self.signer.close()
        self._tmp.cleanup()

    def test_refuses_base_timeout_in_a_later_round(self) -> None:
        self.signer.start_step_clock(0, 4, "PROPOSE", 100.0)
        with self.assertRaises(m.SignerRejection):
            self.signer.sign_prevote_nil(4, m.TimeoutEvidence(4, "PROPOSE", 100.0 + 0.31))

    def test_accepts_backed_off_timeout(self) -> None:
        self.signer.start_step_clock(0, 4, "PROPOSE", 100.0)
        observed = 100.0 + m.round_timeout(0.3, 4)
        vote = self.signer.sign_prevote_nil(4, m.TimeoutEvidence(4, "PROPOSE", observed))
        self.assertEqual((vote.round_num, vote.value), (4, "Nil"))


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


if __name__ == "__main__":
    unittest.main()

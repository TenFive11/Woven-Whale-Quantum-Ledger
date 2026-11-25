#!/usr/bin/env python3
"""Change 30 of run_p5_multiheight_testnet.py: bootstrap registration on all four witnesses.

The owner's acceptance criterion for RESTART_WAIT_EMPTY_WITNESS (.claude/state.json, 2026-11-25):
the restart wait changes only with "registration of every key on all four witnesses at bootstrap
so that no honest witness is ever empty for an active key; a failing test would come first."
This file is that test. Everything is real: four witness daemons as processes with their SQLite
databases, the pinned mTLS client, the durable signer and Ed25519. Witnesses are stopped,
restarted and wiped between the signer's lives.

On the code before change 30 (69b81ea, 819f492, e7e881d) the registration tests fail: the signer
takes no bootstrap_registration argument, and without registration the two restart cases end as
recorded (a wait, and a quarantine); the *_unregistered tests check that those recorded behaviours
are still what an unregistered key gets.

    python3 -I verification/test_p5_registration.py
"""
from __future__ import annotations

import inspect
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p5_multiheight_testnet as m  # noqa: E402

VIDS = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
ROSTER = m.Roster("woven.p5", 1, VIDS[:4], VIDS[4:])
HAS_REGISTRATION = "bootstrap_registration" in inspect.signature(m.MultiHeightDurableSigner.__init__).parameters


class ManualClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class LiveWitnesses(unittest.TestCase):
    """Four real witness daemons and the real client of validator w1."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.rig = m.TestnetRig(self.root / "rig", VIDS)
        self.eps = self.rig.start_witnesses()
        key, crt, _ = self.rig.pki.validator_certs["w1"]
        self.client = m.PinnedMTLSWitnessClient(
            tuple(m.WitnessEndpoint(**e) for e in self.eps), self.rig.pki.ca_crt, crt, key, production_mode=False)
        self.clock = ManualClock()
        self.signers: list = []

    def tearDown(self) -> None:
        for s in self.signers:
            s.close()
        self.rig.stop_all()
        self._tmp.cleanup()

    # --- witnesses -------------------------------------------------------------------------
    def stop(self, w: str) -> None:
        p = self.rig.wit_procs.pop(w)
        p.terminate()
        p.wait(timeout=5)

    def start(self, w: str) -> None:
        cfg = self.rig.root / f"cfg_{w}.json"
        self.rig.wit_procs[w] = subprocess.Popen([sys.executable, m.__file__, "--witness", str(cfg)])
        ep = next(e for e in self.client.endpoints if e.witness_id == w)
        deadline = time.monotonic() + 10
        while self.client.rpc_one(ep, {"op": "PING"}, verify_sig=False) is None:
            self.assertLess(time.monotonic(), deadline, f"{w} did not come back")
            time.sleep(0.05)

    def wipe(self, w: str) -> None:
        """The witness loses its database (a fault)."""
        self.stop(w)
        (self.rig.root / f"{w}.db").unlink()
        self.start(w)

    def held(self, w: str) -> tuple:
        ep = next(e for e in self.client.endpoints if e.witness_id == w)
        r = self.client.rpc_one(ep, {"op": "QUERY", "key_id": "w1"})
        assert r is not None, f"{w} gave no receipt"
        return m.receipt_states(r)[1:]

    # --- the signer -----------------------------------------------------------------------
    def open(self, db: str = "w1.db", registration: Optional[bool] = True) -> "m.MultiHeightDurableSigner":
        kwargs = {} if registration is None else {"bootstrap_registration": registration}
        s = m.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, m.Ed25519Keyring(VIDS), self.root / db, self.client,
                                       timeout_duration_s=0.3, clock=self.clock, **kwargs)
        self.signers.append(s)
        return s

    def close(self, s: "m.MultiHeightDurableSigner") -> None:
        s.close()
        self.signers.remove(s)

    def nil_round(self, s: "m.MultiHeightDurableSigner", r: int) -> None:
        """Two operations, each backed by three witnesses: a Nil prevote and a Nil precommit."""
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


class RegistrationRestartTest(LiveWitnesses):
    def _accepted_wait_case(self, registration: Optional[bool]) -> str:
        """Two witnesses hold the state, one never received a request, the fourth is down."""
        s = self.open(registration=registration)
        self.assertEqual(self.starts(s), "started")
        self.stop("wit3")
        self.nil_round(s, 0)                              # backed by wit1, wit2, wit4
        self.close(s)
        self.start("wit3")
        self.stop("wit4")
        return self.starts(self.open(registration=registration))

    def _sibling_case(self, registration: Optional[bool]) -> str:
        """Two hold the state, one lost its database, one never received a request; none down."""
        s = self.open(registration=registration)
        self.stop("wit4")
        self.nil_round(s, 0)                              # backed by wit1, wit2, wit3
        self.close(s)
        self.start("wit4")
        self.wipe("wit3")
        return self.starts(self.open(registration=registration))

    @unittest.skipUnless(HAS_REGISTRATION, "needs change 30")
    def test_accepted_wait_case_starts_when_the_key_was_registered(self) -> None:
        self.assertEqual(self._accepted_wait_case(True), "started")
        self.assertEqual(self.held("wit3")[:2], (0, 2), "the witness that held only the registration was brought up")

    @unittest.skipUnless(HAS_REGISTRATION, "needs change 30")
    def test_sibling_case_starts_when_the_key_was_registered(self) -> None:
        self.assertEqual(self._sibling_case(True), "started")
        self.assertEqual(self.held("wit3"), (0, 0, -1, -1, "Nil", ""), "a wiped witness is still not written to")

    def test_accepted_wait_case_unregistered(self) -> None:
        self.assertEqual(self._accepted_wait_case(False if HAS_REGISTRATION else None), "waits")

    def test_sibling_case_unregistered(self) -> None:
        self.assertEqual(self._sibling_case(False if HAS_REGISTRATION else None), "quarantined")

    def test_the_registration_tests_ran(self) -> None:
        # A skip above is a failure here: these tests exist to fail on the code before change 30.
        self.assertTrue(HAS_REGISTRATION, "MultiHeightDurableSigner has no bootstrap_registration argument")


@unittest.skipUnless(HAS_REGISTRATION, "needs change 30")
class RegistrationSafetyTest(LiveWitnesses):
    def test_registration_needs_all_four_and_records_nothing_until_then(self) -> None:
        self.stop("wit4")
        s = self.open()
        self.assertEqual(self.starts(s), "waits")
        self.assertIsNone(s._conn.execute("SELECT digest FROM key_registration").fetchone())
        self.close(s)
        self.start("wit4")
        s = self.open()
        self.assertEqual(self.starts(s), "started")
        g = m.registration_digest("w1")
        for w in ("wit1", "wit2", "wit3", "wit4"):
            self.assertEqual(self.held(w), (0, 0, -1, -1, "Nil", g))

    def test_a_fresh_database_for_a_key_with_history_never_starts(self) -> None:
        s = self.open()
        self.nil_round(s, 0)
        self.close(s)
        self.wipe("wit4")                                  # one faulty witness that would take a registration
        fresh = self.open(db="fresh.db")
        self.assertEqual(self.starts(fresh), "quarantined", "three witnesses hold history for the key: final")
        self.assertIsNone(fresh._conn.execute("SELECT digest FROM key_registration").fetchone())
        self.assertEqual(self.held("wit4"), (0, 0, -1, -1, "Nil", ""), "nothing was written to the wiped witness")

    def test_a_failed_registration_writes_nothing_so_a_stale_copy_stays_refused(self) -> None:
        # Found by the contract review of cf68550: a registration that failed overall still stored
        # the seq-0 watermark on the witnesses that held nothing; the start-up replay then counted
        # them as behind and brought them up to a stale copy's state, which started.
        s = self.open()
        self.stop("wit4")
        self.nil_round(s, 0)                               # seq 2 on wit1..wit3; wit4 holds the registration
        self.close(s)
        shutil.copy(self.root / "w1.db", self.root / "stale.db")
        s = self.open()
        self.nil_round(s, 1)                               # seq 4 on wit1..wit3
        self.close(s)
        self.start("wit4")
        self.wipe("wit1")
        self.wipe("wit2")                                  # two witnesses lose their databases
        fresh = self.open(db="fresh.db")                   # an empty database for the same key, started once
        self.assertEqual(self.starts(fresh), "quarantined")
        self.close(fresh)
        for w in ("wit1", "wit2"):
            self.assertEqual(self.held(w), (0, 0, -1, -1, "Nil", ""), f"{w} was written to by a failed registration")
        stale = self.open(db="stale.db")
        self.assertEqual(self.starts(stale), "quarantined", "a copy two operations behind must not start")

    def test_a_registration_that_lands_after_two_witnesses_are_wiped_lets_no_stale_copy_start(self) -> None:
        # The race the second contract review found on e7810f1 (registration_race_probe.py): a second
        # copy's registration passes its query, and before its ADVANCE lands the key signs on, a copy
        # is taken at seq 2, the key reaches seq 4 and wit1 and wit2 lose their databases. The
        # ADVANCE puts the registration back on them, so they look behind. Change 32: the start-up
        # replay brings witnesses up only when two already hold the exact state; here none does.
        s = self.open()
        self.close(s)
        orig = self.client._rpc_all
        armed = {"on": True}

        def hooked(payload, enough=None, only=None):
            if armed["on"] and payload.get("op") == "ADVANCE" and payload.get("seq") == 0:
                armed["on"] = False
                self.stop("wit4")
                s1 = self.open()
                self.nil_round(s1, 0)
                self.close(s1)
                shutil.copy(self.root / "w1.db", self.root / "stale.db")
                s1 = self.open()
                self.nil_round(s1, 1)
                self.close(s1)
                self.start("wit4")
                self.wipe("wit1")
                self.wipe("wit2")
            return orig(payload, enough=enough, only=only)

        self.client._rpc_all = hooked
        fresh = self.open(db="fresh.db")
        self.close(fresh)
        self.client._rpc_all = orig
        g = m.registration_digest("w1")
        self.assertEqual(self.held("wit1")[5], g, "the race happened: the registration landed on a wiped witness")
        stale = self.open(db="stale.db")
        self.assertEqual(self.starts(stale), "quarantined", "a copy two operations behind must not start")
        self.assertEqual(self.held("wit1")[:2], (0, 0), "and nothing was replayed to the witnesses it put back")

    def test_a_copy_taken_at_registration_is_refused_after_the_key_signed(self) -> None:
        s = self.open()
        self.close(s)
        shutil.copy(self.root / "w1.db", self.root / "copy.db")
        s = self.open()
        self.nil_round(s, 0)
        self.close(s)
        self.wipe("wit4")
        copy = self.open(db="copy.db")
        self.assertEqual(self.starts(copy), "quarantined",
                         "three witnesses hold newer state and the wiped one holds nothing: a final mismatch")

    def test_a_restart_before_the_first_vote_and_a_repeated_registration(self) -> None:
        s = self.open()
        self.close(s)
        s = self.open()                                    # registered: no second registration is sent
        self.assertEqual(self.starts(s), "started")
        self.nil_round(s, 0)
        self.assertEqual(self.held("wit1")[:2], (0, 2))

    def test_registration_digest_is_per_key_and_not_an_operation_digest(self) -> None:
        g1, g2 = m.registration_digest("w1"), m.registration_digest("w2")
        self.assertNotEqual(g1, g2)
        self.assertEqual(len(g1), 64)
        self.assertTrue(m.witness_request_storable(0, 0, -1, -1, "Nil", g1))


if __name__ == "__main__":
    unittest.main()

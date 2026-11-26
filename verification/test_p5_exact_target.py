#!/usr/bin/env python3
"""Change 35 of run_p5_multiheight_testnet.py: the start-up check counts one exact state at a time.

Owner's decision O1-32B, EXACT_TARGET (Revision 3 ruling, 2026-11-25). At start-up the signer has
its recorded state R and, if a request is journalled, that request J. Before change 35 every
witness holding R or J counted toward one total (change 25: "a witness that already recorded it
holds the signer's state as much as one that did not"), and the replay of changes 27 and 32 sent
R. Now:

- start iff the threshold of witnesses hold one target exactly (the whole tuple: height, seq,
  max round, lock round, lock value, digest);
- otherwise at most one target is repaired, J first: one that two witnesses already hold
  exactly, sent only to the witnesses that hold an older state of the key (never to one that
  holds nothing), and the start needs three exact receipts for it;
- wait (WitnessShortfall, with the diagnostic RECOVERY_WAIT_EXACT_TARGET) iff some target could
  still be reached by the silent witnesses and those behind it; otherwise a final mismatch.

The counts of R and J are never added. Required cases (t = 3; D0 older than D1, D1 older than D2;
"-" silent), from the ruling's table:

    R/J     witnesses        outcome
    D1/D2   D1 D2 D0 -       wait, nothing sent
    D1/D2   D2 D2 D1 -       D1's witness brought up to D2; start on the third exact D2
    D1/D2   D1 D1 D2 -       wait, nothing sent (the new one-fault cost)
    D1/D2   D1 D1 D2 D2      D2 preferred: both D1 witnesses brought up to D2
    D1/-    D1 D0 D0 -       wait, nothing sent
    D1/-    D1 D0 D0 empty   mismatch, nothing sent
    D1/-    D1 D1 D0 newer   D0's witness brought up to D1

On the code before change 35 (ebc0016) the first four rows fail, so do a repair without an exact
receipt, four of the five diagnostic tests (ExactTargetWait does not exist; the mismatch one passes
there, as a mismatch carries no diagnostic either way) and the three real-process tests
(docs/research/probes/exact-target/test_p5_exact_target.before.out). The last three rows and the
rule tests pass on both: they pin behaviour that change 35 keeps.

    python3 -I verification/test_p5_exact_target.py
"""
from __future__ import annotations

import io
import json
import shutil
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p5_multiheight_testnet as m  # noqa: E402
from test_p5_liveness import StubFence, bare_client, four_endpoints  # noqa: E402
from test_p5_registration import LiveWitnesses  # noqa: E402

State = Tuple[int, int, int, int, str, str]
NOTHING: State = (0, 0, -1, -1, "Nil", "")
D0: State = (0, 1, -1, -1, "Nil", "a" * 64)
D1: State = (0, 2, 0, -1, "Nil", "b" * 64)
D2: State = (0, 3, 1, -1, "Nil", "c" * 64)
NEWER: State = (0, 4, 2, -1, "Nil", "f" * 64)
WIT = ("wit0", "wit1", "wit2", "wit3")


class FakeWitnesses:
    """Four witnesses for key w1 that follow the witness storage rule of changes 20 and 24.
    `states` maps a witness to what it holds (None: it does not answer at all). A witness in
    `refuses` answers queries but refuses every request. `writes` records every request sent."""

    def __init__(self, states: Dict[str, Optional[State]], refuses: Tuple[str, ...] = ()) -> None:
        self.states, self.refuses = dict(states), refuses
        self.writes: List[Tuple[str, State]] = []

    @staticmethod
    def receipt(wid: str, s: State) -> dict:
        h, seq, mr, lr, lv, d = s
        return {"ok": True, "v": m.WITNESS_PROTOCOL, "witness_id": wid, "key_id": "w1", "height": h, "max_seq": seq,
                "max_round": mr, "lock_round": lr, "lock_val": lv, "op_digest": d}

    def rpc_one(self, ep: "m.WitnessEndpoint", payload: dict, verify_sig: bool = True) -> Optional[dict]:
        wid, held = ep.witness_id, self.states[ep.witness_id]
        if held is None:
            return None
        if payload["op"] == "QUERY":
            return self.receipt(wid, held)
        req: State = (payload["height"], payload["seq"], payload["max_round"], payload["lock_round"],
                      payload["lock_val"], payload["op_digest"])
        self.writes.append((wid, req))
        if wid in self.refuses:
            return None
        ahead = held == NOTHING or (req[0] >= held[0] and req[1] >= held[1] and req[:2] != held[:2])
        if ahead or req == held:
            self.states[wid] = req
            return self.receipt(wid, req)
        return None

    def client(self) -> "m.PinnedMTLSWitnessClient":
        c = bare_client(four_endpoints())
        c.rpc_one = self.rpc_one
        return c


def check(states: Tuple[Optional[State], ...], recorded: State = D1, pending: Optional[State] = D2,
          refuses: Tuple[str, ...] = ()) -> Tuple[object, List[Tuple[str, State]], Optional[dict]]:
    """The real client's start-up check against FakeWitnesses. Returns (True, False or "wait",
    the requests sent, the wait's diagnostic)."""
    fake = FakeWitnesses(dict(zip(WIT, states)), refuses)
    try:
        outcome: object = fake.client().verify_continuity("w1", *recorded, pending)
        diag = None
    except m.WitnessShortfall as exc:
        outcome, diag = "wait", getattr(exc, "diagnostic", None)
    return outcome, fake.writes, diag


class ExactTargetTableTest(unittest.TestCase):
    """The ruling's table, one test per row."""

    def test_mixed_recorded_and_journalled_states_are_not_added(self) -> None:
        outcome, writes, _ = check((D1, D2, D0, None))
        self.assertEqual((outcome, writes), ("wait", []), "one D1 and one D2 are one each, not two")

    def test_two_exact_journalled_holders_bring_the_recorded_one_up(self) -> None:
        outcome, writes, _ = check((D2, D2, D1, None))
        self.assertEqual((outcome, writes), (True, [("wit2", D2)]))

    def test_a_repair_that_gets_no_exact_receipt_does_not_start(self) -> None:
        outcome, writes, _ = check((D2, D2, D1, None), refuses=("wit2",))
        self.assertEqual((outcome, writes), ("wait", [("wit2", D2)]), "the third exact receipt is required")

    def test_an_honest_partial_pending_write_waits(self) -> None:
        # Two hold R, one holds J, one is silent: neither target has three, and neither may be
        # repaired (R has two but nothing behind it; J has one). The new one-fault cost.
        outcome, writes, _ = check((D1, D1, D2, None))
        self.assertEqual((outcome, writes), ("wait", []))

    def test_the_journalled_state_is_preferred_when_both_have_two(self) -> None:
        outcome, writes, _ = check((D1, D1, D2, D2))
        self.assertEqual(outcome, True)
        self.assertEqual(sorted(writes), [("wit0", D2), ("wit1", D2)])

    def test_one_holder_two_behind_one_silent_waits(self) -> None:
        self.assertEqual(check((D1, D0, D0, None), pending=None)[:2], ("wait", []))

    def test_one_holder_two_behind_one_empty_is_final(self) -> None:
        self.assertEqual(check((D1, D0, D0, NOTHING), pending=None)[:2], (False, []))

    def test_two_holders_bring_one_behind_up(self) -> None:
        self.assertEqual(check((D1, D1, D0, NEWER), pending=None)[:2], (True, [("wit2", D1)]),
                         "the two-exact-restore residual stays reproducible: O5")


class ExactTargetRulesTest(unittest.TestCase):
    def test_equality_is_the_whole_tuple(self) -> None:
        same_digest_other_round = (D1[0], D1[1], 5, D1[3], D1[4], D1[5])
        outcome, writes, _ = check((D1, D1, same_digest_other_round, same_digest_other_round), pending=None)
        self.assertEqual((outcome, writes), (False, []), "a matching digest with another field is not a match")

    def test_a_witness_that_holds_nothing_is_never_written_to(self) -> None:
        outcome, writes, _ = check((D2, D2, NOTHING, None))
        self.assertEqual((outcome, writes), ("wait", []))

    def test_a_conflict_at_the_same_sequence_is_not_repaired(self) -> None:
        conflict = (D1[0], D1[1], D1[2], D1[3], D1[4], "9" * 64)
        outcome, writes, _ = check((D1, D1, conflict, conflict), pending=None)
        self.assertEqual((outcome, writes), (False, []))

    def test_three_exact_holders_start_without_a_write(self) -> None:
        self.assertEqual(check((D2, D2, D2, None))[:2], (True, []))
        self.assertEqual(check((D1, D1, D1, D2))[:2], (True, []))

    def test_a_fresh_unregistered_database_is_unchanged(self) -> None:
        self.assertEqual(check((NOTHING, NOTHING, NOTHING, None), recorded=NOTHING, pending=None)[:2], (True, []))
        self.assertEqual(check((NOTHING, NOTHING, D1, None), recorded=NOTHING, pending=None)[:2], ("wait", []))
        self.assertEqual(check((NOTHING, D1, D1, None), recorded=NOTHING, pending=None)[:2], (False, []),
                         "an empty state is never repaired, so one holder and one silent witness cannot make three")
        self.assertEqual(check((NOTHING, D1, D1, D1), recorded=NOTHING, pending=None)[:2], (False, []))


class DiagnosticTest(unittest.TestCase):
    def test_a_wait_carries_the_exact_counts(self) -> None:
        outcome, _, diag = check((D1, D1, D2, None))
        self.assertEqual(outcome, "wait")
        key = lambda s: json.dumps(list(s), separators=(",", ":"))
        self.assertEqual(diag, {"event": "RECOVERY_WAIT_EXACT_TARGET", "held_targets": {key(D2): 1, key(D1): 2},
                                "silent_witnesses": 1, "journalled_state": list(D2)})

    def test_zero_counts_and_no_journal_are_reported(self) -> None:
        _, _, diag = check((D0, D0, None, None), pending=None)
        self.assertEqual(diag["held_targets"], {json.dumps(list(D1), separators=(",", ":")): 0})
        self.assertIsNone(diag["journalled_state"])
        self.assertEqual(diag["silent_witnesses"], 2)

    def test_a_witness_that_refused_the_repair_counts_as_silent(self) -> None:
        # Contract review: a failed repair replaces that witness's answer with no answer; it does
        # not keep counting as the older state it held.
        outcome, writes, diag = check((D2, D2, D1, None), refuses=("wit2",))
        self.assertEqual((outcome, writes), ("wait", [("wit2", D2)]))
        self.assertEqual(diag["silent_witnesses"], 2)
        self.assertEqual(sorted(diag["held_targets"].values()), [0, 2])

    def test_a_mismatch_carries_no_diagnostic(self) -> None:
        self.assertEqual(check((D1, D0, D0, NOTHING), pending=None), (False, [], None))

    def test_the_signer_keeps_the_diagnostic(self) -> None:
        class WaitingFence(StubFence):
            def verify_continuity(self, *_args: object) -> bool:
                raise m.ExactTargetWait({"x": 1}, 1, None)

        with tempfile.TemporaryDirectory() as tmp:
            vids = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
            s = m.MultiHeightDurableSigner("w1", 1, {1: m.Roster("woven.p5", 1, vids[:4], vids[4:])},
                                           m.Ed25519Keyring(vids), Path(tmp) / "w1.db", WaitingFence())
            try:
                self.assertTrue(s.quarantined and s.continuity_undecided)
                self.assertEqual(s.recovery_wait_diagnostic["event"], "RECOVERY_WAIT_EXACT_TARGET")
                self.assertEqual(s.recovery_wait_diagnostic["held_targets"], {"x": 1})
            finally:
                s.close()

    def test_every_retry_logs_it_and_giving_up_authorises_nothing(self) -> None:
        diag = {"event": "RECOVERY_WAIT_EXACT_TARGET", "held_targets": {}, "silent_witnesses": 1, "journalled_state": None}

        class Waiting:
            quarantined, continuity_undecided, recovery_wait_diagnostic = True, True, diag

            def close(self) -> None:
                pass

        now = [0.0]
        err = io.StringIO()
        with redirect_stderr(err):
            signer = m.open_signer_when_witnesses_answer(lambda: Waiting(), retry_s=1.0, give_up_at=3.5,
                                                         sleep=lambda s: now.__setitem__(0, now[0] + s),
                                                         clock=lambda: now[0])
        lines = [json.loads(x) for x in err.getvalue().splitlines()]
        self.assertEqual(signer.startup_waits, 3)
        self.assertEqual(lines, [diag] * 3, "one line per base-timeout retry")
        self.assertTrue(signer.quarantined, "the retry budget running out grants nothing")


class RealProcessTest(LiveWitnesses):
    """Four real witness daemons, the pinned mTLS client and the durable signer of w1."""

    @property
    def r(self) -> "RealProcessTest":
        return self

    def only(self, *up: str) -> None:
        for w in ("wit1", "wit2", "wit3", "wit4"):
            running = w in self.r.rig.wit_procs
            if w in up and not running:
                self.r.start(w)
            elif w not in up and running:
                self.r.stop(w)

    def two_operations_second_partial(self, reached: Tuple[str, ...]):
        """Seq 1 (a Nil prevote) backed by all four; seq 2 (its Nil precommit) reaches only
        `reached`. Returns (recorded R, journalled J) as the witnesses state them."""
        s = self.r.open()
        self.assertEqual(self.r.starts(s), "started")
        s.start_step_clock(0, 0, "PROPOSE")
        self.r.clock.t += m.round_timeout(0.3, 0)
        s.sign_prevote_nil(0, m.TimeoutEvidence(0, "PROPOSE", self.r.clock.t))
        rec = self.r.held("wit1")
        self.only(*reached)
        s.start_step_clock(0, 0, "PREVOTE")
        self.r.clock.t += m.round_timeout(0.3, 0)
        with self.assertRaises(m.WitnessShortfall):
            s.sign_precommit_nil(0, m.TimeoutEvidence(0, "PREVOTE", self.r.clock.t))
        jour = self.r.held(reached[0])
        self.assertNotEqual(rec, jour)
        self.r.close(s)
        return rec, jour

    def test_an_honest_partial_pending_write_waits_until_a_witness_answers(self) -> None:
        rec, jour = self.two_operations_second_partial(("wit3",))
        self.only("wit1", "wit2", "wit3")                 # R, R, J, silent
        s = self.r.open()
        self.assertEqual(self.r.starts(s), "waits")
        diag = getattr(s, "recovery_wait_diagnostic", None)
        self.assertIsNotNone(diag, "the wait names its exact counts")
        self.assertEqual(sorted(diag["held_targets"].values()), [1, 2])
        self.assertEqual(diag["silent_witnesses"], 1)
        self.assertEqual(self.r.held("wit1"), rec, "nothing was written")
        self.r.close(s)
        self.only("wit1", "wit2", "wit3", "wit4")         # wit4 comes back holding R: three exact
        s = self.r.open()
        self.assertEqual(self.r.starts(s), "started")
        s.settle_pending()
        self.assertEqual(self.r.held("wit4"), jour, "the journalled request then settles")

    def test_an_exact_pending_pair_brings_the_third_witness_up(self) -> None:
        rec, jour = self.two_operations_second_partial(("wit1", "wit2"))
        self.only("wit1", "wit2", "wit3")                 # J, J, R, silent
        s = self.r.open()
        self.assertEqual(self.r.starts(s), "started")
        self.assertEqual(self.r.held("wit3"), jour, "wit3 was brought up to the journalled request")

    def test_a_node_logs_the_diagnostic_on_each_retry(self) -> None:
        self.two_operations_second_partial(("wit3",))
        self.only("wit1", "wit2", "wit3")
        shutil.copy(self.r.root / "w1.db", self.r.rig.root / "val_w1.db")
        vids = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
        proc = self.r.rig.start_validator("w1", self.r.eps, {1: m.Roster("woven.p5", 1, vids[:4], vids[4:])},
                                          {0: "blk0"}, target_heights=1, timeout_s=0.5,
                                          extra_cfg={"max_runtime_s": 3.0})
        rc = proc.wait(timeout=60)
        err = proc.stderr.read() if proc.stderr else ""
        proc.stdout.close()
        proc.stderr.close()
        events = [json.loads(x) for x in err.splitlines() if "RECOVERY_WAIT_EXACT_TARGET" in x]
        self.assertEqual(rc, 3)
        self.assertGreaterEqual(len(events), 2, err[-800:])
        status = json.loads((self.r.rig.root / "status_w1.json").read_text())
        self.assertTrue(status["quarantined"])
        self.assertEqual(status["recovery_wait"]["event"], "RECOVERY_WAIT_EXACT_TARGET")


if __name__ == "__main__":
    unittest.main()

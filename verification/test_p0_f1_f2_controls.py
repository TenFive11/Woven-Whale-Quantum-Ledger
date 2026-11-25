#!/usr/bin/env python3
"""P0 controls against every current signer and witness implementation in this repository.

Run:   python3 -I verification/test_p0_f1_f2_controls.py        (needs openssl; about 20 s)
       python3 -I verification/test_p0_f1_f2_controls.py --require-all-four

Exit codes: 0 when every control passes; 1 when one fails; with --require-all-four, 3 when
the controls pass but the four suites a P0 closure names are not all here with controls. The
run always writes woven_p0_f1_f2_controls_results.json to the current directory, with one
status per suite (PASS, FAIL, NO_CONTROLS or NOT_ON_DISK) and all_four_closed. Today that is
false: two of the four are not in this repository, so the flag makes the run exit 3. CI runs
without the flag and gates on the controls for the suites that are here.

The controls, each a negative control on live processes or live signer instances:
  F1    A witness refuses an ADVANCE whose (height, seq) equals its watermark when the
        max round, the lock round or the lock value differs, and accepts an identical replay.
        (P4 defect D2.) On P5 also: the sequence number never goes down, whatever the height
        (change 20), so a signer that is behind cannot get in through a height advance; and a
        request names its vote or height advance by digest (change 24), so the same fields
        for another operation are refused too, and two live copies of one signer at the same
        state cannot both be given different votes.
  F2    A signer decides a timeout on its own monotonic clock. Evidence that claims a time
        far in the future is refused; after the real timeout has passed, it is accepted.
        (P4 defect D1.)
  TLS   A client that offers at most TLS 1.2 is refused by a witness and by a validator.

What is covered:
  rev3   run_p3_p4_rev3_suite.py           F1 and F2. Its transport is plain loopback TCP with
                                           signed requests, so there is no TLS to test.
                                           The checks are the D1 and D2 classes of
                                           test_p4_defects.py, loaded and run from here, and
                                           F1 on all four witnesses for each field below.
  P5     run_p5_multiheight_testnet.py     F1, F2 and TLS 1.3 (changes 17 to 19 in its header),
                                           that a witness refuses a lower sequence number
                                           whatever the height (change 20), and the operation
                                           digest and witness protocol 2 (change 24).

What is not:
  gate, repaired   run_p3_p4_gate_suite.py and run_p3_p4_repaired_suite.py are the supplied
                   suites, kept verbatim so CI can show the supplied results reproduce byte
                   for byte. They carry defects D1 to D5 by design and are superseded by rev3,
                   which is the repaired suite with those defects fixed. Nothing is claimed
                   for them here.
  SIGKILL/mTLS, multi-height/HSM
                   The P3/P4 SIGKILL/pinned-mTLS suite and the P3/P4 multi-height/HSM suite
                   are not in this repository (their source was never supplied), so they are
                   not tested and nothing is claimed for them.

test_every_suite_in_the_repository_is_accounted_for fails when a suite file is added without
being listed here, so a new signer or witness cannot arrive without its controls.
"""

from __future__ import annotations

import json
import shutil
import socket
import ssl
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_p5_multiheight_testnet as p5  # noqa: E402
import test_p4_defects as rev3_checks  # noqa: E402

WARP = ("w1", "w2", "w3", "w4")
WEFT = ("e1", "e2", "e3", "e4")
VIDS = WARP + WEFT
ROSTER = p5.Roster("woven.p0", 1, WARP, WEFT)

rev3 = rev3_checks.m
SUITES_WITH_CONTROLS = {"run_p3_p4_rev3_suite.py": "F1, F2", "run_p5_multiheight_testnet.py": "F1, F2, TLS 1.3"}
# The four suites a P0 closure names. The last two were never supplied to this repository.
FOUR_SUITES = {"rev3": "run_p3_p4_rev3_suite.py", "p5": "run_p5_multiheight_testnet.py",
               "sigkill_mtls": "run_p3_p4_sigkill_mtls_suite.py", "multiheight_hsm": "run_p3_p4_multiheight_hsm_suite.py"}
SUITES_SUPERSEDED = {"run_p3_p4_gate_suite.py", "run_p3_p4_repaired_suite.py"}        # verbatim, not claimed
SUITES_WITHOUT_SIGNER_OR_WITNESS = {"run_woven_v56_verification.py"}                   # telemetry benchmark


def client_context(rig: "p5.TestnetRig", vid: str, max_version: Optional[ssl.TLSVersion] = None) -> ssl.SSLContext:
    """A TLS client presenting vid's own pinned certificate, optionally capped at an older version."""
    key, crt, _pin = rig.pki.validator_certs[vid]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(rig.pki.ca_crt))
    ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    if max_version is not None:
        ctx.maximum_version = max_version
    return ctx


def witness_rpc(rig: "p5.TestnetRig", witness_id: str, vid: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """One request to a live witness over mTLS, returning its raw answer (errors included)."""
    with socket.create_connection(("127.0.0.1", rig.wit_ports[witness_id]), timeout=3.0) as raw:
        with client_context(rig, vid).wrap_socket(raw, server_hostname="127.0.0.1") as tls:
            tls.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = tls.recv(4096)
                if not chunk:
                    break
                buf += chunk
    return json.loads(buf.decode("utf-8"))


D, D2 = "d" * 64, "e" * 64      # stand-ins for two operation digests (P5 change 24)


def advance(vid: str, h: int, seq: int, mr: int, lr: int, lv: str, digest: str = D) -> Dict[str, Any]:
    """An ADVANCE request in witness protocol 2 (the number is spelt out so that this file also
    runs against a testnet from before change 24, where these controls must fail)."""
    return {"op": "ADVANCE", "v": 2, "key_id": vid, "height": h, "seq": seq, "max_round": mr, "lock_round": lr,
            "lock_val": lv, "op_digest": digest}


def handshake(port: int, ctx: ssl.SSLContext) -> str:
    """The TLS version negotiated with a live server; raises ssl.SSLError or OSError if refused."""
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as raw:
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
            return str(tls.version())


class P5Case(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.rig = p5.TestnetRig(self.root, VIDS)
        self.endpoints = self.rig.start_witnesses()

    def tearDown(self) -> None:
        self.rig.stop_all()
        self._tmp.cleanup()


class P5WitnessEqualSequence(P5Case):
    """F1 on the four live P5 witness daemons."""

    def test_conflicting_equal_sequence_is_refused_and_a_replay_accepted(self) -> None:
        for wit in self.rig.wit_ids:
            first = witness_rpc(self.rig, wit, "w1", advance("w1", 1, 7, 2, 1, "A"))
            self.assertTrue(first.get("ok"), (wit, first))
            for name, payload in (("max_round", advance("w1", 1, 7, 3, 1, "A")),
                                  ("lock_round", advance("w1", 1, 7, 2, 2, "A")),
                                  ("lock_val", advance("w1", 1, 7, 2, 1, "B")),
                                  ("operation digest", advance("w1", 1, 7, 2, 1, "A", D2))):       # change 24
                answer = witness_rpc(self.rig, wit, "w1", payload)
                self.assertEqual((answer.get("ok"), answer.get("error")), (False, "conflicting_equal_sequence_advance"),
                                 f"{wit}: an equal (height, seq) with another {name} must be refused: {answer}")
            replay = witness_rpc(self.rig, wit, "w1", advance("w1", 1, 7, 2, 1, "A"))
            self.assertTrue(replay.get("ok"), f"{wit}: an identical replay is idempotent: {replay}")
            held = witness_rpc(self.rig, wit, "w1", {"op": "QUERY", "key_id": "w1"})
            self.assertEqual((held["height"], held["max_seq"], held["max_round"], held["lock_round"], held["lock_val"],
                              held.get("op_digest")), (1, 7, 2, 1, "A", D), f"{wit}: the watermark must be the first request's")
            later = witness_rpc(self.rig, wit, "w1", advance("w1", 1, 8, 3, 1, "A"))
            self.assertTrue(later.get("ok"), f"{wit}: the next sequence number still advances: {later}")

    def test_the_sequence_number_never_goes_down_whatever_the_height(self) -> None:
        # Change 20. A height advance names the next height and keeps the signer's sequence
        # number. One that names a lower number comes from a signer that is behind: refused
        # (the supplied witness compared height first and accepted it).
        for wit in self.rig.wit_ids:
            self.assertTrue(witness_rpc(self.rig, wit, "w3", advance("w3", 0, 9, 4, -1, "Nil")).get("ok"), wit)
            for seq in (1, 8):
                behind = witness_rpc(self.rig, wit, "w3", advance("w3", 1, seq, -1, -1, "Nil"))
                self.assertEqual((behind.get("ok"), behind.get("error")), (False, "monotonic_regression"),
                                 f"{wit}: height 1 with sequence number {seq} after (0, 9) must be refused: {behind}")
            held = witness_rpc(self.rig, wit, "w3", {"op": "QUERY", "key_id": "w3"})
            self.assertEqual((held["height"], held["max_seq"]), (0, 9), f"{wit}: a refused request must not move the watermark")
            honest = witness_rpc(self.rig, wit, "w3", advance("w3", 1, 9, -1, -1, "Nil"))
            self.assertTrue(honest.get("ok"), f"{wit}: the advance that keeps the number is accepted: {honest}")


    def test_a_request_without_the_protocol_version_or_a_digest_is_refused(self) -> None:
        # Change 24. A request as signers sent them before, or one that names no operation, moves no watermark.
        for wit in self.rig.wit_ids:
            old = advance("w4", 0, 1, 0, -1, "Nil")
            del old["v"], old["op_digest"]
            for name, payload, error in (("no protocol version or digest", old, "unsupported_protocol"),
                                         ("another protocol version", {**advance("w4", 0, 1, 0, -1, "Nil"), "v": 1}, "unsupported_protocol"),
                                         ("no digest", {k: v for k, v in advance("w4", 0, 1, 0, -1, "Nil").items() if k != "op_digest"}, "bad_request"),
                                         ("a digest that is not one", advance("w4", 0, 1, 0, -1, "Nil", "D" * 64), "bad_request")):
                answer = witness_rpc(self.rig, wit, "w4", payload)
                self.assertEqual((answer.get("ok"), answer.get("error")), (False, error), f"{wit}: {name}: {answer}")
            held = witness_rpc(self.rig, wit, "w4", {"op": "QUERY", "key_id": "w4"})
            self.assertEqual((held["height"], held["max_seq"], held.get("op_digest")), (0, 0, ""), f"{wit}: nothing was recorded")


class P5SignerCopies(P5Case):
    """Change 24 on live processes: two signers for one key, on copies of one database, each with
    its own pinned mTLS client to the four witness daemons."""

    def open(self, db: Path) -> "p5.MultiHeightDurableSigner":
        key, crt, _pin = self.rig.pki.validator_certs["w1"]
        fence = p5.PinnedMTLSWitnessClient(tuple(p5.WitnessEndpoint(**e) for e in self.endpoints),
                                           self.rig.pki.ca_crt, crt, key, production_mode=False)
        signer = p5.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, p5.Ed25519Keyring(VIDS), db, fence, timeout_duration_s=0.25)
        self.addCleanup(signer.close)
        self.assertFalse(signer.quarantined)
        return signer

    def nil_prevote(self, signer: "p5.MultiHeightDurableSigner", round_num: int) -> "p5.SignedVote":
        signer.start_step_clock(0, round_num, "PROPOSE")
        time.sleep(p5.round_timeout(0.25, round_num) + 0.02)
        return signer.sign_prevote_nil(round_num, p5.TimeoutEvidence(round_num, "PROPOSE", 0.0))

    def test_two_live_copies_cannot_be_given_different_prevotes(self) -> None:
        keys = p5.Ed25519Keyring(VIDS)
        original = self.open(self.root / "w1.db")
        self.nil_prevote(original, 0)
        shutil.copyfile(self.root / "w1.db", self.root / "w1_copy.db")
        copy = self.open(self.root / "w1_copy.db")
        who = ROSTER.scheduled_proposer(0, 1)
        unsigned = p5.SignedProposal(ROSTER.domain, 1, 0, 1, "V", -1, None, who, "")
        proposal = p5.SignedProposal(ROSTER.domain, 1, 0, 1, "V", -1, None, who, keys.sign_hex(who, unsigned.body_bytes()))
        original.start_step_clock(0, 1, "PROPOSE")
        own = original.sign_prevote_value(1, proposal)
        self.assertEqual((own.round_num, own.kind, own.value), (1, "PREVOTE", "V"))
        released: List[Any] = []
        try:
            released.append(self.nil_prevote(copy, 1))
        except p5.WitnessShortfall:
            for _ in range(5):
                try:
                    released.append(copy.settle_pending())
                except p5.WitnessShortfall:
                    pass
        self.assertEqual(released, [], "two live copies of one signer released different prevotes for one round")
        self.assertIsNone(copy._lookup_slot(1, "PREVOTE"))
        for wit in self.rig.wit_ids:
            held = witness_rpc(self.rig, wit, "w1", {"op": "QUERY", "key_id": "w1"})
            self.assertEqual((held["max_seq"], held.get("op_digest")), (2, p5.vote_digest(own.body_bytes())),
                             f"{wit}: the watermark must name the original's vote")


class P5SignerOwnedClock(P5Case):
    """F2 on a live P5 signer: real witnesses, the real monotonic clock, no test clock."""

    def test_forged_future_evidence_is_refused_and_a_real_timeout_accepted(self) -> None:
        key, crt, _pin = self.rig.pki.validator_certs["w1"]
        fence = p5.PinnedMTLSWitnessClient(tuple(p5.WitnessEndpoint(**e) for e in self.endpoints),
                                           self.rig.pki.ca_crt, crt, key, production_mode=False)
        signer = p5.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, p5.Ed25519Keyring(VIDS), self.root / "w1.db",
                                             fence, timeout_duration_s=0.25)
        try:
            self.assertFalse(signer.quarantined)
            try:
                signer.start_step_clock(0, 0, "PROPOSE")
            except TypeError:                     # the testnet before change 18: the caller supplied the start
                signer.start_step_clock(0, 0, "PROPOSE", time.monotonic())
            started = time.monotonic()
            forged = p5.TimeoutEvidence(0, "PROPOSE", started + 1_000_000.0)
            with self.assertRaises(p5.SignerRejection, msg="evidence claiming a million seconds was signed"):
                signer.sign_prevote_nil(0, forged)
            self.assertIsNone(signer._lookup_slot(0, "PREVOTE"), "a refused timeout signs nothing")
            time.sleep(max(0.0, 0.25 - (time.monotonic() - started)) + 0.02)
            vote = signer.sign_prevote_nil(0, p5.TimeoutEvidence(0, "PROPOSE", 0.0))     # the claimed time is not used
            self.assertEqual((vote.round_num, vote.kind, vote.value), (0, "PREVOTE", "Nil"))
            # The same for the Nil precommit, whose clock is the prevote step's.
            try:
                signer.start_step_clock(0, 0, "PREVOTE")
            except TypeError:
                signer.start_step_clock(0, 0, "PREVOTE", time.monotonic())
            started = time.monotonic()
            with self.assertRaises(p5.SignerRejection, msg="a Nil precommit was signed on evidence claiming a million seconds"):
                signer.sign_precommit_nil(0, p5.TimeoutEvidence(0, "PREVOTE", started + 1_000_000.0))
            self.assertIsNone(signer._lookup_slot(0, "PRECOMMIT"))
            time.sleep(max(0.0, 0.25 - (time.monotonic() - started)) + 0.02)
            vote = signer.sign_precommit_nil(0, p5.TimeoutEvidence(0, "PREVOTE", 0.0))
            self.assertEqual((vote.round_num, vote.kind, vote.value), (0, "PRECOMMIT", "Nil"))
        finally:
            signer.close()


class P5Tls13(P5Case):
    """TLS: the P5 witness and validator servers refuse a client that offers at most TLS 1.2."""

    def test_no_tls_1_2_minimum_left_in_the_source(self) -> None:
        source = (HERE / "run_p5_multiheight_testnet.py").read_text(encoding="utf-8")
        code = "\n".join(line for line in source.splitlines() if "minimum_version" in line)
        self.assertEqual(code.count("ssl.TLSVersion.TLSv1_3"), 4, code)
        self.assertNotIn("TLSv1_2", code)

    def test_witness_refuses_a_tls_1_2_client(self) -> None:
        port = self.rig.wit_ports["wit1"]
        self.assertEqual(handshake(port, client_context(self.rig, "w1")), "TLSv1.3")
        with self.assertRaises((ssl.SSLError, OSError), msg="a witness completed a TLS 1.2 handshake"):
            handshake(port, client_context(self.rig, "w1", ssl.TLSVersion.TLSv1_2))

    def test_validator_refuses_a_tls_1_2_client(self) -> None:
        self.rig.start_validator("w1", self.endpoints, {1: ROSTER}, {0: "blk_h0"}, target_heights=1)
        deadline = time.monotonic() + 15.0 * p5.TIME_SCALE
        while time.monotonic() < deadline and (self.rig.read_status("w1") or {}).get("height") is None:
            time.sleep(0.05)
        self.assertEqual((self.rig.read_status("w1") or {}).get("height"), 0, "validator w1 did not come up")
        port = self.rig.val_ports["w1"]
        self.assertEqual(handshake(port, client_context(self.rig, "w2")), "TLSv1.3")
        with self.assertRaises((ssl.SSLError, OSError), msg="a validator completed a TLS 1.2 handshake"):
            handshake(port, client_context(self.rig, "w2", ssl.TLSVersion.TLSv1_2))


class Rev3WitnessEqualSequence(rev3_checks.ClusterCase):
    """F1 on the four live rev 3 witness daemons, for each field (test_p4_defects.py varies the
    lock value on one witness)."""

    def request(self, h: int, seq: int, mr: int, lr: int, lv: str) -> Dict[str, Any]:
        payload = {"op": "ADVANCE", "key_id": "w1", "height": h, "seq": seq, "max_round": mr, "lock_round": lr,
                   "lock_val": lv, "domain": rev3_checks.ROSTER.domain, "epoch": rev3_checks.ROSTER.epoch}
        payload["auth_sig"] = rev3_checks.KR.sign_hex("w1", rev3.advance_request_body(payload))
        return payload

    def test_conflicting_equal_sequence_is_refused_and_a_replay_accepted(self) -> None:
        self.assertEqual(len(self.cl.ports), 4)
        for wit, port in sorted(self.cl.ports.items()):
            first = rev3_checks.rpc(port, self.request(1, 7, 2, 1, "A"))
            self.assertTrue(first.get("ok"), (wit, first))
            for name, payload in (("max_round", self.request(1, 7, 3, 1, "A")),
                                  ("lock_round", self.request(1, 7, 2, 2, "A")),
                                  ("lock_val", self.request(1, 7, 2, 1, "B"))):
                answer = rev3_checks.rpc(port, payload)
                self.assertEqual((answer.get("ok"), answer.get("error")), (False, "equivocation"),
                                 f"{wit}: an equal (height, seq) with another {name} must be refused: {answer}")
            self.assertTrue(rev3_checks.rpc(port, self.request(1, 7, 2, 1, "A")).get("ok"), f"{wit}: identical replay")


class Scope(unittest.TestCase):
    def test_the_rev3_checks_loaded_from_test_p4_defects_still_exist(self) -> None:
        for case, names in ((rev3_checks.D1SignerOwnedClock, ("test_caller_cannot_claim_a_timeout",
                                                               "test_starting_a_later_round_early_banks_no_time")),
                            (rev3_checks.D2WitnessEquivocation, ("test_same_seq_conflicting_lock_rejected_identical_retry_accepted",))):
            for name in names:
                self.assertTrue(callable(getattr(case, name, None)), f"{case.__name__}.{name} is gone: rev 3 would lose a control")

    def test_every_suite_in_the_repository_is_accounted_for(self) -> None:
        present = {p.name for p in HERE.glob("run_*.py")}
        listed = set(SUITES_WITH_CONTROLS) | SUITES_SUPERSEDED | SUITES_WITHOUT_SIGNER_OR_WITNESS
        self.assertEqual(present, listed, "a suite was added or removed: give it controls here, or list why it has none")


P5_CASES = (P5WitnessEqualSequence, P5SignerCopies, P5SignerOwnedClock, P5Tls13)
REV3_CASES = (rev3_checks.D1SignerOwnedClock, rev3_checks.D2WitnessEquivocation, Rev3WitnessEqualSequence)   # F2, F1, F1


def load_tests(loader: unittest.TestLoader, _standard: unittest.TestSuite, _pattern: Optional[str]) -> unittest.TestSuite:
    suite = unittest.TestSuite()
    for case in P5_CASES + (Scope,) + REV3_CASES:
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


def suite_status(result: unittest.TestResult) -> Dict[str, str]:
    """One status per suite a P0 closure names: PASS or FAIL where it is here with controls,
    NO_CONTROLS where it is here without them, NOT_ON_DISK where it is not here."""
    failed = {type(test).__name__ for test, _trace in list(result.failures) + list(result.errors)}
    cases = {"rev3": REV3_CASES, "p5": P5_CASES}
    status: Dict[str, str] = {}
    for name, filename in FOUR_SUITES.items():
        if not (HERE / filename).exists():
            status[name] = "NOT_ON_DISK"
        elif name not in cases:
            status[name] = "NO_CONTROLS"
        else:
            status[name] = "FAIL" if failed & {c.__name__ for c in cases[name]} else "PASS"
    return status


def main(argv: List[str]) -> int:
    require_all_four = "--require-all-four" in argv
    program = unittest.main(argv=[a for a in argv if a != "--require-all-four"], verbosity=2, exit=False)
    passed = program.result.wasSuccessful()
    status = suite_status(program.result)
    all_four_closed = passed and all(v == "PASS" for v in status.values())
    report = {"suite": "WOVEN_P0_F1_F2_TLS13_CONTROLS", "tests_run": program.result.testsRun, "controls_passed": passed,
              "suites": status, "all_four_closed": all_four_closed,
              "superseded_not_claimed": sorted(SUITES_SUPERSEDED), "disposition": "RESEARCH_GO_PRODUCTION_NO_GO"}
    Path("woven_p0_f1_f2_controls_results.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"[scope] {json.dumps(status, sort_keys=True)} all_four_closed={str(all_four_closed).lower()}; superseded, verbatim, "
          f"not claimed: {', '.join(sorted(SUITES_SUPERSEDED))}", file=sys.stderr)
    if not passed:
        return 1
    return 3 if require_all_four and not all_four_closed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

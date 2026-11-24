#!/usr/bin/env python3
"""P0 controls against every signer and witness implementation in this repository.

Run:   python3 -I verification/test_p0_f1_f2_controls.py        (needs openssl; about 20 s)

The controls, each a negative control on live processes or live signer instances:
  F1    A witness refuses an ADVANCE whose (height, seq) equals its watermark when the
        max round, the lock round or the lock value differs, and accepts an identical replay.
        (P4 defect D2.)
  F2    A signer decides a timeout on its own monotonic clock. Evidence that claims a time
        far in the future is refused; after the real timeout has passed, it is accepted.
        (P4 defect D1.)
  TLS   A client that offers at most TLS 1.2 is refused by a witness and by a validator.

What is covered:
  rev3   run_p3_p4_rev3_suite.py           F1 and F2. Its transport is plain loopback TCP with
                                           signed requests, so there is no TLS to test.
                                           The checks are the D1 and D2 classes of
                                           test_p4_defects.py, loaded and run from here.
  P5     run_p5_multiheight_testnet.py     F1, F2 and TLS 1.3 (changes 17 to 19 in its header).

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
import socket
import ssl
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_p5_multiheight_testnet as p5  # noqa: E402
import test_p4_defects as rev3_checks  # noqa: E402

WARP = ("w1", "w2", "w3", "w4")
WEFT = ("e1", "e2", "e3", "e4")
VIDS = WARP + WEFT
ROSTER = p5.Roster("woven.p0", 1, WARP, WEFT)

SUITES_WITH_CONTROLS = {"run_p3_p4_rev3_suite.py": "F1, F2", "run_p5_multiheight_testnet.py": "F1, F2, TLS 1.3"}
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


def advance(vid: str, h: int, seq: int, mr: int, lr: int, lv: str) -> Dict[str, Any]:
    return {"op": "ADVANCE", "key_id": vid, "height": h, "seq": seq, "max_round": mr, "lock_round": lr, "lock_val": lv}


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
                                  ("lock_val", advance("w1", 1, 7, 2, 1, "B"))):
                answer = witness_rpc(self.rig, wit, "w1", payload)
                self.assertEqual((answer.get("ok"), answer.get("error")), (False, "conflicting_equal_sequence_advance"),
                                 f"{wit}: an equal (height, seq) with another {name} must be refused: {answer}")
            replay = witness_rpc(self.rig, wit, "w1", advance("w1", 1, 7, 2, 1, "A"))
            self.assertTrue(replay.get("ok"), f"{wit}: an identical replay is idempotent: {replay}")
            held = witness_rpc(self.rig, wit, "w1", {"op": "QUERY", "key_id": "w1"})
            self.assertEqual((held["height"], held["max_seq"], held["max_round"], held["lock_round"], held["lock_val"]),
                             (1, 7, 2, 1, "A"), f"{wit}: the watermark must be the first request's")
            later = witness_rpc(self.rig, wit, "w1", advance("w1", 1, 8, 3, 1, "A"))
            self.assertTrue(later.get("ok"), f"{wit}: the next sequence number still advances: {later}")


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


class Scope(unittest.TestCase):
    def test_every_suite_in_the_repository_is_accounted_for(self) -> None:
        present = {p.name for p in HERE.glob("run_*.py")}
        listed = set(SUITES_WITH_CONTROLS) | SUITES_SUPERSEDED | SUITES_WITHOUT_SIGNER_OR_WITNESS
        self.assertEqual(present, listed, "a suite was added or removed: give it controls here, or list why it has none")
        print("\n[scope] controls run on: " + "; ".join(f"{k} ({v})" for k, v in sorted(SUITES_WITH_CONTROLS.items()))
              + "\n[scope] superseded, verbatim, not claimed: " + ", ".join(sorted(SUITES_SUPERSEDED))
              + "\n[scope] not in this repository, not tested: P3/P4 SIGKILL/pinned-mTLS suite, P3/P4 multi-height/HSM suite",
              file=sys.stderr)


def load_tests(loader: unittest.TestLoader, _standard: unittest.TestSuite, _pattern: Optional[str]) -> unittest.TestSuite:
    suite = unittest.TestSuite()
    for case in (P5WitnessEqualSequence, P5SignerOwnedClock, P5Tls13, Scope,
                 rev3_checks.D1SignerOwnedClock, rev3_checks.D2WitnessEquivocation):     # rev3: F2, then F1
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


if __name__ == "__main__":
    unittest.main(verbosity=2)

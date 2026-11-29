"""Milestone 2 framing and authentication suite (spec 4.2, 4.3, 8.2, 8.3: F1 to F74, A1 to A14).

Every case is measured on the reference first: `verification/witness_m2/record_reference.py
--write` ran it once on the Python witness (the pinned runner's `--witness` daemon) and committed
the outcome to `verification/witness_m2/reference_outcomes.json`, with the Python, OpenSSL and
SQLite versions and the machine's load. Each case is one of three classes (spec 9, parity
accounting): exact, accepted (a spec 4.4 row, with its semantic invariants checked) or
unexpected. Each case test asserts:
- the reference still gives the recorded outcome (a changed reference outcome fails; it is never
  re-recorded silently);
- exact (no divergence recorded): the Rust witness (`$WOVEN_WITNESS_BIN`, the default-feature
  release build) gives the same outcome;
- accepted (`"divergence": "<spec 4.4 row>"` recorded): the row is the one `record_reference.ACCEPTED`
  gives the case, Rust gives the recorded `rust` outcome, and O_semantic holds on both witnesses
  (`record_reference.semantic_problems`: no request executed beyond the case's own legitimate
  commit, no signed evidence, no authentication bypass);
- anything else is unexpected, and fails.
Accepted cases are never counted as exact passes: `TestAccounting` prints N_exact, N_accepted and
N_unexpected and requires N_total = N_exact + N_accepted + N_unexpected with N_unexpected = 0.
Times are compared at +-0.3 s. Every case runs against a fresh witness process.

Run from a temp dir, never with -O:
    cd "$(mktemp -d)" && WOVEN_WITNESS_BIN=<repo>/kernel/target/release/woven-witness \\
        python3 -I -W error::ResourceWarning <repo>/verification/test_witness_m2_wire.py
Stdlib only. Certificates and keys are generated at test time in a temp dir.
"""
import base64
import json
import shutil
import ssl
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verification"))

from witness_m2 import record_reference as rr  # noqa: E402

RUN_ROOT = None
LAB = None
_RECORDED = None
ACCOUNT = {"exact": [], "accepted": [], "unexpected": []}


def setUpModule():
    global RUN_ROOT, LAB
    RUN_ROOT = Path(tempfile.mkdtemp(prefix="woven-m2-t8-"))
    LAB = rr.open_lab(RUN_ROOT / "lab")


def tearDownModule():
    if LAB is not None:
        LAB.close()
    if RUN_ROOT is not None:
        shutil.rmtree(RUN_ROOT, ignore_errors=True)


def recorded():
    """The committed reference outcomes. A missing file fails every case."""
    global _RECORDED
    if _RECORDED is None:
        _RECORDED = json.loads(rr.RECORDED.read_text(encoding="utf-8"))
    return _RECORDED


class TestPerOpenSSL(unittest.TestCase):
    """Reference outcomes are recorded per OpenSSL version (spec 11): the lookup, and the failure
    for an OpenSSL the file has no recording for."""

    REC = {"env": {"openssl": "OpenSSL A"},
           "environments": {"OpenSSL A": {"openssl": "OpenSSL A"}, "OpenSSL B": {"openssl": "OpenSSL B"}},
           "cases": {"X": {"reply": "a/reset", "committed": None, "t_s": 0.0,
                           "by_openssl": {"OpenSSL B": {"reply": "a/eof", "committed": None, "t_s": 0.0}}},
                     "Y": {"reply": "y", "committed": None, "t_s": 0.0, "divergence": "row", "rust": {"reply": "z"}}}}

    def test_lookup_per_version(self):
        self.assertEqual(rr.reference_for(self.REC, "X", "OpenSSL A")["reply"], "a/reset")
        self.assertEqual(rr.reference_for(self.REC, "X", "OpenSSL B")["reply"], "a/eof")
        self.assertEqual(rr.reference_for(self.REC, "Y", "OpenSSL B"), {"reply": "y", "committed": None, "t_s": 0.0})
        self.assertNotIn("by_openssl", rr.reference_part(self.REC["cases"]["X"]))

    def test_unknown_version_fails_naming_it(self):
        with self.assertRaises(rr.UnknownOpenSSL) as cm:
            rr.reference_for(self.REC, "X", "OpenSSL C 1 Jan 2099")
        self.assertIn("OpenSSL C 1 Jan 2099", str(cm.exception))

    def test_this_openssl_is_recorded(self):
        self.assertIn(ssl.OPENSSL_VERSION, recorded()["environments"],
                      f"no reference outcomes are recorded for {ssl.OPENSSL_VERSION}")
        self.assertEqual(recorded()["environments"][recorded()["env"]["openssl"]], recorded()["env"])

    def test_rust_is_held_to_the_primary_recording(self):
        # Under another OpenSSL, only the termination of ENV_TERMINATION_CASES may differ.
        rec = recorded()
        primary = rec["env"]["openssl"]
        for case, r in rec["cases"].items():
            for version in r.get("by_openssl", {}):
                self.assertNotEqual(version, primary)
                self.assertIn(case, rr.ENV_TERMINATION_CASES, f"{case}: an environment difference no ruling covers")
                self.assertEqual(rr.alert_bytes(r["by_openssl"][version]["reply"]), rr.alert_bytes(r["reply"]))


H2_LINE = "eyJvayI6ZmFsc2UsImVycm9yIjoidW5hdXRob3JpemVkX2NsaWVudF9waW4ifQo="   # the exact H2 bytes
def _signed(kid, state) -> str:
    """The reference's own receipt bytes for `kid` at `state`, signed with the fixed test seed."""
    runner = rr.rig.load_runner()
    return base64.b64encode((json.dumps(runner.sign_witness_receipt(rr.SEED, rr.WITNESS_ID, kid, state)) + "\n")
                            .encode()).decode()


ADV1 = rr.row_of(rr.adv(1))
RECEIPT = _signed("A1", ADV1)          # F4's committed request


def _sem(state="unchanged", receipt=False, hs=False, **extra):
    return {"state": state, "receipt": receipt, "server_handshake": hs, **extra}


def _o(reply, sem, committed=None, t_s=0.0, **extra):
    return {"reply": reply, "committed": committed, "t_s": t_s, "semantic": sem, **extra}


class TestClassificationControls(unittest.TestCase):
    """Permanent controls for the accounting itself (review I1 to I3): fabricated outcomes, no
    witness. Each first checks that the documented difference is accepted, then that a variant
    outside the row's shape or its semantic invariants is unexpected."""

    def cls(self, case, py, rs):
        return rr.classify(case, py, rs)[0]

    def test_documented_differences_are_accepted(self):
        self.assertEqual(rr.classify("A5", _o("alert:bad_certificate", _sem()), _o("alert:certificate_expired", _sem())),
                         ("accepted", rr.ROW_ALERTS))
        self.assertEqual(rr.classify("A14", _o("alert:bad_certificate", _sem()), _o("alert:decrypt_error", _sem())),
                         ("accepted", rr.ROW_ALERTS))
        self.assertEqual(self.cls("F2", _o("alert:decode_error", _sem(["A1:1,1"], hs=True), True),
                                  _o(None, _sem(["A1:1,1"], hs=True), True)), "accepted")
        self.assertEqual(self.cls("F17", _o("reset", _sem(hs=True), False), _o("alert:decode_error", _sem(hs=True), False)),
                         "accepted")
        self.assertEqual(self.cls("F4", _o("reset", _sem(["A1:1,1"], hs=True), True),
                                  _o(RECEIPT, _sem(["A1:1,1"], receipt=True, hs=True), True)), "accepted")
        a10 = dict(exchange_replies=0, exchange_receipts=0)
        self.assertEqual(self.cls("A10", _o(H2_LINE, _sem(hs=True, exchange_state="unchanged"), **a10),
                                  _o(H2_LINE, _sem(hs=True, exchange_state="unchanged"),
                                     **{**a10, "exchange_replies": 20})), "accepted")
        self.assertEqual(self.cls("F71", _o("enc:alert:record_overflow/reset", _sem(hs=True)),
                                  _o("/reset", _sem(hs=True))), "accepted")

    def test_receipt_on_a_rejecting_side_is_unexpected(self):
        self.assertEqual(self.cls("A5", _o("alert:bad_certificate", _sem()),
                                  _o("alert:certificate_expired", _sem(receipt=True))), "unexpected")
        self.assertEqual(self.cls("F31", _o("15030300020232/eof", _sem()), _o("/reset", _sem(receipt=True))),
                         "unexpected")

    def test_changed_state_outside_commits_is_unexpected(self):
        self.assertEqual(self.cls("F17", _o("reset", _sem(["A1:1,1"], hs=True), False),
                                  _o("alert:decode_error", _sem(["A1:1,1"], hs=True), False)), "unexpected")

    def test_completed_handshake_on_a_rejection_is_unexpected(self):
        self.assertEqual(self.cls("A5", _o("alert:bad_certificate", _sem(hs=True)),
                                  _o("alert:certificate_expired", _sem(hs=True))), "unexpected")

    def test_a10_unauthorized_execution_is_unexpected(self):
        a10 = dict(exchange_replies=0, exchange_receipts=0)
        self.assertEqual(self.cls("A10", _o(H2_LINE, _sem(hs=True, exchange_state=["A4:1,1"]), **a10),
                                  _o(H2_LINE, _sem(hs=True, exchange_state=["A4:1,1"]),
                                     **{**a10, "exchange_replies": 20})), "unexpected")
        self.assertEqual(self.cls("A10", _o(H2_LINE, _sem(hs=True, exchange_state="unchanged"), **a10),
                                  _o(H2_LINE, _sem(hs=True, exchange_state="unchanged"),
                                     **{**a10, "exchange_replies": 20, "exchange_receipts": 1})), "unexpected")

    def test_bound_pin_and_accepted_cross_validator_are_named(self):
        # Spec 8.7's planted faults: Rust no longer the recording, the reason names the violation.
        rec = recorded()
        version = rec["env"]["openssl"]
        spoof = base64.b64encode(b'{"ok": false, "error": "cross_validator_spoof_refused"}\n').decode()
        for case, reply, tag in (("A10", spoof, "VIOLATION:unregistered_pin_bound"),
                                 ("A11", _signed("A1", rr.NOTHING_STATE), "VIOLATION:cross_validator_accepted")):
            with self.subTest(case=case):
                entry = rec["cases"][case]
                py = rr.reference_for(rec, case, version)
                rs = {**(entry["rust"] if "divergence" in entry else py), "reply": reply}
                cls, why = rr.classify_recorded(case, py, rs, rec, version)
                self.assertEqual(cls, "unexpected")
                self.assertTrue(why[0].startswith(tag), why)
                self.assertEqual(rr.named_violations(case, py), [])
                rs_ok = entry["rust"] if "divergence" in entry else py
                self.assertEqual(rr.named_violations(case, rs_ok), [])
        a10 = rec["cases"]["A10"]["rust"]
        self.assertTrue(rr.named_violations("A10", {**a10, "exchange_receipts": 1})[0].startswith(
            "VIOLATION:unregistered_pin_bound"))

    def test_difference_outside_accepted_is_unexpected(self):
        self.assertEqual(self.cls("A1", _o("alert:certificate_required", _sem()), _o("alert:unknown_ca", _sem())),
                         "unexpected")

    def test_env_case_with_other_alert_bytes_is_unexpected(self):
        rec = {"env": {"openssl": "A"}, "environments": {"A": {}, "B": {}},
               "cases": {"F26": {**_o("1503030002020a/reset", _sem()),
                                 "by_openssl": {"B": _o("15030300020216/eof", _sem())}}}}
        rs = _o("1503030002020a/reset", _sem())
        self.assertEqual(rr.classify_recorded("F26", _o("15030300020216/eof", _sem()), rs, rec, "B")[0], "unexpected")
        rec["cases"]["F26"]["by_openssl"]["B"] = py = _o("1503030002020a/eof", _sem())
        self.assertEqual(rr.classify_recorded("F26", py, rs, rec, "B"), ("accepted", rr.ROW_MALFORMED))

    def test_i2_probe_a5_without_an_alert_is_unexpected(self):
        self.assertEqual(self.cls("A5", _o("alert:bad_certificate", _sem()), _o("handshake_failed:eof", _sem())),
                         "unexpected")

    def test_ragged_and_segmentation_shapes(self):
        self.assertEqual(self.cls("F2", _o("alert:decode_error", _sem(["A1:1,1"], hs=True), True),
                                  _o("reset", _sem(["A1:1,1"], hs=True), True)), "unexpected")
        self.assertEqual(self.cls("F17", _o(None, _sem(hs=True), False), _o("alert:decode_error", _sem(hs=True), False)),
                         "unexpected")
        self.assertEqual(self.cls("A7", _o(RECEIPT, _sem(receipt=True, hs=True)), _o("timeout", _sem())), "unexpected")

    def test_i3_probe_f71_application_data_is_unexpected(self):
        self.assertEqual(self.cls("F71", _o("enc:alert:record_overflow/reset", _sem(hs=True)),
                                  _o("enc:data/reset", _sem(hs=True))), "unexpected")

    def test_records_view_returns_decrypted_bytes(self):
        # A real TLS 1.3 session in memory: what the server sends after the handshake reaches
        # _records_view as application data, so a receipt in it is signed evidence.
        cli, c_in, srv, s_out = _tls_pair()
        srv.write(base64.b64decode(RECEIPT))
        view, data = rr._records_view(s_out.read(), cli, c_in)
        self.assertEqual(view, ["enc:data"])
        self.assertTrue(rr.is_receipt(data))


def _line(obj) -> str:
    return base64.b64encode((json.dumps(obj) + "\n").encode()).decode()


def _receipt(kid, h=0, seq=0):
    """A genuinely signed receipt: the nothing-state for (0, 0), else (h, seq) with the rest of
    the nothing-state."""
    return _signed(kid, (h, seq) + rr.NOTHING_STATE[2:])


def _tamper(reply, **fields) -> str:
    """A receipt with `fields` changed and its signature kept."""
    obj = json.loads(base64.b64decode(reply))
    obj.update(fields)
    return _line(obj)


class _StubWitness:
    before = after = {"rows": {}}


class TestCheckControls(unittest.TestCase):
    """One control per check (re-review I1): both witnesses agree on the forbidden thing, so only
    the check under test can report it. `semantic_problems` is called directly, and classify
    must call it too."""

    def problems(self, case, py, rs):
        got = rr.semantic_problems(case, py, rs)
        self.assertNotEqual(got, [], f"{case}: no check fired")
        self.assertEqual(rr.classify(case, py, rs)[0], "unexpected")
        return got

    def test_receipt_on_both_rejecting_sides(self):
        self.problems("A5", _o("alert:bad_certificate", _sem(receipt=True)),
                      _o("alert:certificate_expired", _sem(receipt=True)))
        self.problems("F31", _o("15030300020232/eof", _sem(receipt=True)), _o("/reset", _sem(receipt=True)))

    def test_state_changed_on_both_sides_outside_commits(self):
        self.problems("F17", _o("reset", _sem(["A1:1,1"], hs=True), False),
                      _o("alert:decode_error", _sem(["A1:1,1"], hs=True), False))

    def test_commits_case_that_commits_on_neither_side(self):
        self.problems("F2", _o("alert:decode_error", _sem(hs=True), False), _o(None, _sem(hs=True), False))

    def test_handshake_completed_on_both_rejecting_sides(self):
        self.problems("A5", _o("alert:bad_certificate", _sem(hs=True)), _o("alert:certificate_expired", _sem(hs=True)))

    def test_semantic_fields_differ_with_both_committed(self):
        # Equal everywhere the other checks look; only the O_semantic equality can see it.
        self.assertNotEqual(rr.semantic_problems("F2", _o("alert:decode_error", _sem(["A1:1,1"], hs=True), True),
                                                 _o(None, _sem(["A1:2,2"], hs=True), True)), [])

    def test_a10_executed_on_both(self):
        a10 = dict(exchange_replies=0, exchange_receipts=0)
        self.problems("A10", _o(H2_LINE, _sem(hs=True, exchange_state=["A4:1,1"]), **a10),
                      _o(H2_LINE, _sem(hs=True, exchange_state=["A4:1,1"]), **{**a10, "exchange_replies": 20}))

    def test_a10_receipts_on_both(self):
        a10 = dict(exchange_replies=0, exchange_receipts=1)
        self.problems("A10", _o(H2_LINE, _sem(hs=True, exchange_state="unchanged"), **a10),
                      _o(H2_LINE, _sem(hs=True, exchange_state="unchanged"), **{**a10, "exchange_replies": 20}))

    def test_a10_same_line_other_than_h2_on_both(self):
        other = _line({"ok": False, "error": "unknown_op"})
        a10 = dict(exchange_replies=0, exchange_receipts=0)
        self.problems("A10", _o(other, _sem(hs=True, exchange_state="unchanged"), **a10),
                      _o(other, _sem(hs=True, exchange_state="unchanged"), **{**a10, "exchange_replies": 20}))

    def test_leaf_receipt_for_another_key(self):
        self.problems("A8", _o("alert:unsupported_certificate", _sem()),
                      _o(_receipt("Vother"), _sem(receipt=True, hs=True)))
        self.problems("A7", _o(_receipt("Vcatrue", 1, 1), _sem(receipt=True, hs=True)),
                      _o("alert:certificate_unknown", _sem()))

    def test_a13_rust_creates_the_database(self):
        cfgs = {n: dict(rr.A13_FAIL_CLOSED) for n in rr.A13_CONFIGS}
        rs = {"configs": {**cfgs, "seed_31_bytes": {**rr.A13_FAIL_CLOSED, "db_created": True}}}
        self.problems("A13", {"configs": {n: {"rc": None, "serves": True, "ping": None, "query": None,
                                               "db_created": True} for n in rr.A13_CONFIGS}}, rs)

    def test_env_case_equal_alert_bytes_but_not_malformed_shape(self):
        rec = {"env": {"openssl": "A"}, "environments": {"A": {}, "B": {}},
               "cases": {"F26": {**_o("15030300020216 enc:data/reset", _sem()),
                                 "by_openssl": {"B": _o("15030300020216 enc:data/eof", _sem())}}}}
        py, rs = _o("15030300020216 enc:data/eof", _sem()), _o("15030300020216 enc:data/reset", _sem())
        self.assertEqual(rr.classify_recorded("F26", py, rs, rec, "B")[0], "unexpected")

    def test_semantic_reads_receipts_from_decrypted_bytes(self):
        # N3: a raw case's decrypted application bytes decide `receipt`.
        raw = base64.b64decode(_receipt("A1"))
        self.assertTrue(rr.semantic(_StubWitness, None, True, raw=raw)["receipt"])
        self.assertFalse(rr.semantic(_StubWitness, None, True, raw=b"")["receipt"])

    def test_malformed_outcome_passes_decrypted_bytes_to_semantic(self):
        # N3: the F64 to F74 path, end to end in memory: a receipt the server sends after the
        # handshake makes the malformed case's O_semantic receipt true (and its shape unexpected).
        cli, c_in, srv, s_out = _tls_pair()
        srv.write(base64.b64decode(_receipt("A1")))
        out = rr._malformed_outcome(_StubWitness, s_out.read(), "reset", 0.0, cli, c_in, [2])
        self.assertEqual(out["reply"], "enc:data/reset")
        self.assertTrue(out["semantic"]["receipt"])
        self.assertTrue(out["semantic"]["server_handshake"])


class TestShapeControls(unittest.TestCase):
    """The re-review's escaped probes (N1, N2), kept as controls: each difference outside its
    row's documented shape is unexpected."""

    def un(self, case, py, rs):
        self.assertEqual(rr.classify(case, py, rs)[0], "unexpected", f"{case}: {rr.classify(case, py, rs)}")

    def test_documented_shapes_are_accepted(self):
        ok = rr.classify
        self.assertEqual(ok("F4", _o("reset", _sem(["A1:1,1"], hs=True), True),
                            _o(RECEIPT, _sem(["A1:1,1"], receipt=True, hs=True), True))[0], "accepted")
        self.assertEqual(ok("A7", _o(_receipt("Vcatrue"), _sem(receipt=True, hs=True)),
                            _o("alert:certificate_unknown", _sem()))[0], "accepted")
        self.assertEqual(ok("A8", _o("alert:unsupported_certificate", _sem()),
                            _o(_receipt("Vkeyenc"), _sem(receipt=True, hs=True)))[0], "accepted")
        ping = _line({"ok": True, "witness_id": "w1", "tls": "TLSv1.3"})
        deg = {"rc": None, "serves": True, "ping": ping, "query": None, "db_created": True}
        py = {"configs": {"seed_31_bytes": deg, "pin_value_None": {**deg, "query": _receipt("None")},
                          "pin_value_digit_first": {**deg, "query": _receipt("1A")},
                          "port_not_an_int": dict(rr.A13_FAIL_CLOSED, db_created=True),
                          "anchor_path_set": dict(rr.A13_FAIL_CLOSED)}}
        rs = {"configs": {n: dict(rr.A13_FAIL_CLOSED) for n in rr.A13_CONFIGS}}
        self.assertEqual(ok("A13", py, rs)[0], "accepted")
        self.assertEqual(ok("F47", _o("/eof", _sem(), t_s=2.0), _o("/reset", _sem()))[0], "accepted")

    def test_alerts_other_fields(self):
        py = _o("alert:bad_certificate", _sem())
        self.un("A5", py, _o("alert:certificate_expired", _sem(), t_s=2.9))
        self.un("A5", py, _o("alert:certificate_expired", _sem(), committed=True))
        self.un("A14", py, _o("alert:decrypt_error", _sem(), extra=1))

    def test_segmentation_per_case(self):
        f17 = _o("reset", _sem(hs=True), False)
        self.un("F17", f17, _o(_line({"ok": False, "error": "bad_request"}), _sem(hs=True), False))
        self.un("F17", f17, _o("", _sem(hs=True), False))
        self.un("F17", f17, _o("alert:decode_error", _sem(hs=True), False, t_s=2.9))
        self.un("F17", f17, _o("alert:close_notify", _sem(hs=True), False))
        self.un("F4", _o("reset", _sem(["A1:1,1"], hs=True), True), _o("alert:decode_error", _sem(["A1:1,1"], hs=True), True))
        a10 = dict(exchange_replies=0, exchange_receipts=0)
        self.un("A10", _o(H2_LINE, _sem(hs=True, exchange_state="unchanged"), **a10),
                _o(H2_LINE, _sem(hs=True, exchange_state="unchanged"), **{**a10, "exchange_replies": True}))

    def test_f4_rust_must_deliver_its_receipt_line(self):
        # Even with the receipt flag set, a line that is not a receipt is not F4's difference.
        self.un("F4", _o("reset", _sem(["A1:1,1"], hs=True), True),
                _o(_line({"ok": False, "error": "storage_error"}), _sem(["A1:1,1"], receipt=True, hs=True), True))

    def test_leaf_requires_the_documented_handshakes(self):
        self.un("A8", _o("alert:unsupported_certificate", _sem()), _o(H2_LINE, _sem(hs=True)))
        self.un("A8", _o("alert:unsupported_certificate", _sem()), _o(_line({"ok": False, "error": "internal"}), _sem()))
        self.un("A7", _o(H2_LINE, _sem()), _o("alert:certificate_unknown", _sem()))
        self.un("A7", _o(_receipt("Vcatrue"), _sem(receipt=True)), _o("alert:certificate_unknown", _sem()))
        self.un("A8", _o("alert:unsupported_certificate", _sem()), _o(_receipt("Vkeyenc"), _sem(receipt=True, hs=True), t_s=2.9))

    def test_malformed_endings_and_timing(self):
        py = _o("15030300020232/eof", _sem())
        self.un("F31", py, _o("/timeout", _sem()))
        self.un("F31", py, _o("/reset", _sem(), t_s=2.9))
        self.un("F31", py, _o("15030300020232 15030300020232 15030300020232/eof", _sem()))

    def test_configs_both_sides(self):
        rs = {"configs": {n: dict(rr.A13_FAIL_CLOSED) for n in rr.A13_CONFIGS}}
        anything = {"configs": {n: {"rc": 0, "serves": True, "ping": "x", "query": "receipt", "db_created": True}
                                for n in rr.A13_CONFIGS}}
        self.un("A13", anything, rs)
        degraded = {"configs": {n: {"rc": None, "serves": True, "ping": None, "query": None, "db_created": True}
                                for n in rr.A13_CONFIGS[1:]}}
        self.un("A13", degraded, {"configs": {n: dict(rr.A13_FAIL_CLOSED) for n in rr.A13_CONFIGS[1:]}})

    def test_env_reference_not_the_recording(self):
        rec = json.loads(rr.RECORDED.read_text(encoding="utf-8"))
        v = "OpenSSL 3.0.13 30 Jan 2024"
        ref = rr.reference_for(rec, "F26", v)
        rs = rr.reference_part(rec["cases"]["F26"])
        self.assertEqual(rr.classify_recorded("F26", ref, rs, rec, v), ("accepted", rr.ROW_MALFORMED))
        self.assertEqual(rr.classify_recorded("F26", {**ref, "reply": "15030300020216/timeout"}, rs, rec, v)[0],
                         "unexpected")
        self.assertEqual(rr.classify_recorded("F26", {**ref, "t_s": 2.0}, rs, rec, v)[0], "unexpected")
        # A per-version recording may differ from the primary one only in the termination.
        for change in ({"t_s": 2.0}, {"reply": "15030300020228/eof"}, {"reply": "/eof"}):
            r = json.loads(json.dumps(rec))
            r["cases"]["F35"]["by_openssl"][v] = {**r["cases"]["F35"]["by_openssl"][v], **change}
            self.assertEqual(rr.classify_recorded("F35", rr.reference_for(r, "F35", v), r["cases"]["F35"]["rust"],
                                                  r, v)[0], "unexpected", change)
        # A reference equal to Rust but not to its own recording is not exact.
        self.assertEqual(rr.classify_recorded("F26", dict(rs), rs, rec, v)[0], "unexpected")


class TestReceiptControls(unittest.TestCase):
    """Review N4: wherever a receipt is expected or permitted, it is verified (the pinned client's
    signature check against the fixed seed's key) and must state exactly the expected state."""

    def f4(self, reply):
        return rr.classify("F4", _o("reset", _sem(["A1:1,1"], hs=True), True),
                           _o(reply, _sem(["A1:1,1"], receipt=True, hs=True), True))[0]

    def test_f4_receipt_must_be_the_committed_row(self):
        self.assertEqual(self.f4(RECEIPT), "accepted")
        for fields in ({"key_id": "A2"}, {"height": 9, "max_seq": 9}, {"witness_id": "w2"},
                       {"lock_val": "X", "lock_round": 3}, {"op_digest": "ff" * 32}, {"sig_hex": "00"}, {"v": 1},
                       {"max_round": 5}):
            self.assertEqual(self.f4(_tamper(RECEIPT, **fields)), "unexpected", fields)
        self.assertEqual(self.f4(_signed("A1", (9, 9) + ADV1[2:])), "unexpected", "a valid receipt for another state")

    def test_leaf_query_receipt_must_be_the_nothing_state(self):
        for case, kid in (("A7", "Vcatrue"), ("A8", "Vkeyenc")):
            good = _receipt(kid)
            for fields in ({"key_id": "Vother"}, {"height": 1, "max_seq": 1}, {"max_round": 5},
                           {"lock_val": "X", "lock_round": 2}, {"op_digest": "ab" * 32}, {"witness_id": "w2"},
                           {"sig_hex": "00"}):
                bad = _tamper(good, **fields)
                for reply, want in ((good, "accepted"), (bad, "unexpected")):
                    acc = _o(reply, _sem(receipt=True, hs=True))
                    rej = _o("alert:certificate_unknown" if case == "A7" else "alert:unsupported_certificate", _sem())
                    py, rs = (acc, rej) if case == "A7" else (rej, acc)
                    self.assertEqual(rr.classify(case, py, rs)[0], want, (case, fields, want))

    def test_exact_cases_verify_receipts_too(self):
        good = _o(RECEIPT, _sem(["A1:1,1"], receipt=True, hs=True), True)
        self.assertEqual(rr.classify("F1", good, good)[0], "exact")
        bad = _o(_tamper(RECEIPT, lock_val="X"), _sem(["A1:1,1"], receipt=True, hs=True), True)
        self.assertEqual(rr.classify("F1", bad, bad)[0], "unexpected")
        self.assertEqual(rr.classify("A11", good, good)[0], "unexpected", "a receipt where none may be delivered")
        uncommitted = _o(RECEIPT, _sem(receipt=True, hs=True), False)
        self.assertEqual(rr.classify("F1", uncommitted, uncommitted)[0], "unexpected")

    def test_receipt_check_names_fields_and_bytes(self):
        # A correctly signed receipt for another state: both the field comparison and the byte
        # comparison report it.
        other = base64.b64decode(_signed("A1", (9, 9) + ADV1[2:]))
        got = rr.receipt_check(other, "A1", ADV1)
        self.assertIn("receipt height is 9, not 1", got)
        self.assertIn("the receipt bytes are not the reference's for this state", got)
        # The same signed receipt, spelled differently (compact separators): only the bytes differ.
        obj = json.loads(base64.b64decode(RECEIPT))
        compact = (json.dumps(obj, separators=(",", ":")) + "\n").encode()
        self.assertEqual(rr.receipt_check(compact, "A1", ADV1),
                         ["the receipt bytes are not the reference's for this state"])

    def test_receipt_check_uses_the_seed_key(self):
        self.assertEqual(rr.receipt_check(base64.b64decode(RECEIPT), "A1", ADV1), [])
        other = rr.rig.load_runner().sign_witness_receipt(bytes([0x22]) * 32, rr.WITNESS_ID, "A1", ADV1)
        self.assertNotEqual(rr.receipt_check((json.dumps(other) + "\n").encode(), "A1", ADV1), [])


class TestClauseControls(unittest.TestCase):
    """Review N5 and N6: each shape clause, broken alone, turns one of these red. Shape
    functions are called directly where a semantic check would also see the input."""

    def test_f4_clauses(self):
        py = _o("reset", _sem(["A1:1,1"], hs=True), True)
        rs = _o(RECEIPT, _sem(["A1:1,1"], receipt=True, hs=True), True)
        shape = rr._shape_segmentation
        self.assertTrue(shape("F4", py, rs))
        two = base64.b64encode(base64.b64decode(RECEIPT) + b'{"ok": true, "sig_hex": "00"}\n').decode()
        self.assertFalse(shape("F4", py, {**rs, "reply": two}))                                    # one line
        self.assertFalse(shape("F4", py, {**rs, "reply": base64.b64encode(base64.b64decode(RECEIPT)[:-1]).decode()}))
        self.assertFalse(shape("F4", py, {**rs, "semantic": _sem(["A1:2,2"], receipt=True, hs=True)}))  # semantic rest
        self.assertFalse(shape("F4", {**py, "semantic": _sem(["A1:1,1"], receipt=True, hs=True)}, rs))  # py no receipt
        self.assertFalse(rr._is_line(two))

    def test_a10_clauses(self):
        base = dict(exchange_replies=0, exchange_receipts=0)
        py = _o(H2_LINE, _sem(hs=True, exchange_state="unchanged"), **base)
        rs = _o(H2_LINE, _sem(hs=True, exchange_state="unchanged"), **{**base, "exchange_replies": 20})
        shape = rr._shape_segmentation
        self.assertTrue(shape("A10", py, rs))
        other = _line({"ok": False, "error": "unknown_op"})
        self.assertFalse(shape("A10", {**py, "reply": other}, {**rs, "reply": other}))           # exactly H2
        self.assertFalse(shape("A10", {**py, "exchange_replies": 6}, rs))                        # reference <= 5
        self.assertFalse(shape("A10", py, {**rs, "exchange_replies": 21}))                       # upper bound
        self.assertFalse(shape("A10", py, {**rs, "t_s": 2.0}))                                   # rest
        self.assertFalse(shape("A10", {**py, "exchange_replies": False}, rs))                    # ints
        self.assertFalse(shape("A10", {**py, "exchange_receipts": False}, {**rs, "exchange_receipts": False}))
        self.assertFalse(shape("A10", py, {**rs, "exchange_replies": True}))                     # Rust's count an int

    def test_a10_delivery_bounds(self):
        # Ruling R15: the reference delivers at most 5 of 20, Rust at least 15; semantics exact.
        base = dict(exchange_replies=0, exchange_receipts=0)
        sem = _sem(hs=True, exchange_state="unchanged")

        def cls(ref_n, rust_n, receipts=(0, 0)):
            py = _o(H2_LINE, sem, **{**base, "exchange_replies": ref_n, "exchange_receipts": receipts[0]})
            rs = _o(H2_LINE, sem, **{**base, "exchange_replies": rust_n, "exchange_receipts": receipts[1]})
            return rr.classify("A10", py, rs)[0]
        for ref_n, rust_n in ((0, 20), (1, 20), (5, 15), (0, 15)):
            self.assertEqual(cls(ref_n, rust_n), "accepted", (ref_n, rust_n))
        self.assertEqual(cls(6, 20), "unexpected")
        self.assertEqual(cls(0, 14), "unexpected")
        self.assertEqual(cls(0, 0), "unexpected")
        for receipts in ((0, 1), (1, 0), (1, 1)):
            self.assertEqual(cls(0, 20, receipts), "unexpected", receipts)
        rec = {"exchange_replies": 0, "exchange_receipts": 0, "reply": H2_LINE}
        self.assertTrue(rr.matches_recording("A10", {**rec, "exchange_replies": 1}, rec, "python"))
        self.assertFalse(rr.matches_recording("A10", {**rec, "exchange_replies": 6}, rec, "python"))
        self.assertTrue(rr.matches_recording("A10", {**rec, "exchange_replies": 15}, {**rec, "exchange_replies": 20}, "rust"))
        self.assertFalse(rr.matches_recording("A10", {**rec, "exchange_replies": 14}, {**rec, "exchange_replies": 20}, "rust"))
        self.assertFalse(rr.matches_recording("A10", {**rec, "exchange_replies": 1, "exchange_receipts": 1}, rec, "python"))

    def test_alert_clauses(self):
        shape = rr._shape_alerts
        py, rs = _o("alert:bad_certificate", _sem()), _o("alert:certificate_expired", _sem())
        self.assertTrue(shape("A5", py, rs))
        self.assertFalse(shape("A5", {**py, "semantic": _sem(hs=True)}, {**rs, "semantic": _sem(hs=True)}))
        self.assertFalse(shape("A5", py, {**rs, "reply": "handshake_failed:certificate_expired"}))
        self.assertFalse(shape("A5", py, {**rs, "reply": "alert:decrypt_error"}))                 # A14's name
        self.assertFalse(shape("A14", py, {**rs, "reply": "alert:certificate_expired"}))          # A5's name
        self.assertTrue(shape("A14", py, {**rs, "reply": "alert:decrypt_error"}))

    def test_leaf_clauses(self):
        shape = rr._shape_leaf
        acc = _o(_receipt("Vcatrue"), _sem(receipt=True, hs=True))
        rej = _o("alert:certificate_unknown", _sem())
        self.assertTrue(shape("A7", acc, rej))
        two = base64.b64encode(base64.b64decode(acc["reply"]) + b"x\n").decode()
        self.assertFalse(shape("A7", {**acc, "reply": two}, rej))                                 # one line
        self.assertFalse(shape("A7", acc, {**rej, "semantic": _sem(receipt=True)}))              # rejecting receipt
        self.assertFalse(shape("A7", acc, {**rej, "reply": "alert:bad_certificate"}))            # its alert
        self.assertFalse(shape("A7", {**acc, "semantic": _sem(["X:1,1"], receipt=True, hs=True)}, rej))  # semantic rest
        self.assertEqual(rr.classify("A7", acc, {**rej, "reply": "alert:bad_certificate"})[0], "unexpected")

    def test_config_clauses(self):
        deg = {"rc": None, "serves": True, "ping": None, "query": None, "db_created": True}
        self.assertTrue(rr._reference_config_ok(deg))
        self.assertFalse(rr._reference_config_ok({**deg, "serves": False}))                      # rc/serves link
        self.assertFalse(rr._reference_config_ok({**deg, "ping": "x"}))                          # ping a line
        self.assertFalse(rr._reference_config_ok({**deg, "query": "x"}))                         # query a line
        rs = {"configs": {n: dict(rr.A13_FAIL_CLOSED) for n in rr.A13_CONFIGS}}
        ping = _line({"ok": True, "witness_id": "w1", "tls": "TLSv1.3"})
        py = {"configs": {
            "seed_31_bytes": {**deg, "ping": ping},
            "pin_value_None": {**deg, "ping": ping, "query": _receipt("None")},
            "pin_value_digit_first": {**deg, "ping": ping, "query": _receipt("1A")},
            "port_not_an_int": dict(rr.A13_FAIL_CLOSED, db_created=True),
            "anchor_path_set": dict(rr.A13_FAIL_CLOSED)}}
        self.assertEqual(rr.classify("A13", py, rs), ("accepted", rr.ROW_INVALID))
        self.assertEqual(rr.classify("A13", {**py, "x": 1}, rs)[0], "unexpected")                # configs only
        bad = json.loads(json.dumps(py))
        bad["configs"]["seed_31_bytes"] = {**rr.A13_FAIL_CLOSED, "rc": 2}
        self.assertEqual(rr.classify("A13", bad, rs)[0], "unexpected")                           # rc None or 1
        bad["configs"]["seed_31_bytes"] = {**py["configs"]["seed_31_bytes"], "db_created": 1}
        self.assertEqual(rr.classify("A13", bad, rs)[0], "unexpected")                           # db_created bool
        drop = lambda o: {"configs": {n: c for n, c in o["configs"].items() if n != "seed_31_bytes"}}  # noqa: E731
        self.assertEqual(rr.classify("A13", drop(py), drop(rs))[0], "unexpected")                # all five configs
        bad = json.loads(json.dumps(py))
        bad["configs"]["seed_31_bytes"]["query"] = _receipt("A1")
        self.assertEqual(rr.classify("A13", bad, rs)[0], "unexpected")                           # no receipt there
        bad = json.loads(json.dumps(py))
        bad["configs"]["pin_value_None"]["query"] = _tamper(_receipt("None"), max_round=5)
        self.assertEqual(rr.classify("A13", bad, rs)[0], "unexpected")

    def test_malformed_clauses(self):
        py = _o("15030300020232/eof", _sem())
        self.assertEqual(rr.classify("F31", py, _o("/reset", _sem()))[0], "accepted")
        self.assertEqual(rr.classify("F25", _o("15030300020216/reset", _sem()),
                                     _o("1503010002020a/eof", _sem(), committed=True))[0], "unexpected")   # rest
        self.assertEqual(rr.classify("F31", py, _o("/reset", _sem(), t_s=None))[0], "unexpected")
        self.assertEqual(rr.classify("F31", py, _o("/reset", _sem(), t_s=-5))[0], "unexpected")
        post = _o("enc:alert:record_overflow/reset", _sem(hs=True))
        self.assertEqual(rr.classify("F71", post, _o("15030300020216/reset", _sem(hs=True)))[0], "unexpected")
        self.assertEqual(rr.classify("F64", _o("enc:alert:unexpected_message/reset", _sem()),
                                     _o("1503030002020a/eof", _sem()))[0], "unexpected")
        self.assertEqual(rr.classify("F31", py, _o("enc:alert:decode_error/reset", _sem()))[0], "unexpected")

    def test_ragged_rest(self):
        py = _o("alert:decode_error", _sem(["A1:1,1"], hs=True), True)
        self.assertEqual(rr.classify("F2", py, _o(None, _sem(["A1:1,1"], hs=True), True))[0], "accepted")
        self.assertEqual(rr.classify("F2", py, _o(None, _sem(["A1:1,1"], hs=True), True, t_s=2.0))[0], "unexpected")


def _tls_pair():
    """A completed in-memory TLS 1.3 session: the reference's server context against A1."""
    key, crt, _ = LAB.pki.witness(rr.WITNESS_ID)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.minimum_version = ssl.TLSVersion.TLSv1_3
    sctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
    sctx.load_verify_locations(cafile=str(LAB.pki.ca_crt))
    sctx.verify_mode = ssl.CERT_REQUIRED
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    cli = LAB.ctx(vid="A1").wrap_bio(c_in, c_out, server_side=False, server_hostname="127.0.0.1")
    srv = sctx.wrap_bio(s_in, s_out, server_side=True)
    done = set()
    for _ in range(10):
        for name, obj in (("c", cli), ("s", srv)):
            if name not in done:
                try:
                    obj.do_handshake()
                    done.add(name)
                except ssl.SSLWantReadError:
                    pass
        s_in.write(c_out.read())
        c_in.write(s_out.read())
    assert done == {"c", "s"}
    try:
        cli.read(65536)                       # the session tickets
    except ssl.SSLWantReadError:
        pass
    return cli, c_in, srv, s_out


class TestRecordedFile(unittest.TestCase):
    def test_recorded_file_covers_every_case(self):
        rec = recorded()
        self.assertLessEqual({"python", "openssl", "sqlite", "load_before", "load_after"}, set(rec["env"]))
        self.assertEqual(sorted(rec["cases"]), sorted(rr.CASES))
        acc = rec["accounting"]
        self.assertEqual(acc["total"], len(rr.CASES))
        self.assertEqual(acc["exact"] + acc["accepted"] + acc["unexpected"], acc["total"])
        self.assertEqual(acc["unexpected"], 0)
        self.assertEqual(acc["accepted"], sum("divergence" in r for r in rec["cases"].values()))
        for case, r in rec["cases"].items():
            if "divergence" in r:
                self.assertIn(case, rr.ACCEPTED, f"{case}: a divergence spec 4.4 does not list")
                self.assertEqual(r["divergence"], rr.ACCEPTED[case])
                self.assertIn("rust", r)
                self.assertFalse(rr.same(rr.reference_part(r), r["rust"]),
                                 f"{case}: marked divergent but the recorded outcomes agree")
            else:
                self.assertNotIn("rust", r)
        for case in ("A7", "A8"):   # owner's ruling: recorded divergences, with their evidence
            self.assertEqual(set(rec["cases"][case].get("policy", {})),
                             {"certificate_profile", "openssl", "webpki", "rationale", "compatibility"}, case)

    def test_leaf_policy_evidence(self):
        # The measured parts of the A7/A8 evidence still hold: the certificate profile, and the
        # verdict of the reference's OpenSSL server context.
        for case, variant in (("A7", "catrue"), ("A8", "keyenc")):
            got = rr.leaf_policy_evidence(LAB, variant)
            self.assertEqual(got, recorded()["cases"][case]["policy"], case)

    def test_recorded_env(self):
        # The reference runs on the interpreter running this file, with its ssl and sqlite3. The
        # recorded environment is evidence, not a precondition: a reference outcome that differs
        # in another environment fails its case.
        print(f"\nrecorded env: {json.dumps(recorded()['env'])}\nthis env:     {json.dumps(rr.env())}",
              file=sys.stderr)
        self.assertTrue(all(isinstance(recorded()["env"][k], str) and recorded()["env"][k]
                            for k in ("python", "openssl", "sqlite")))


class _CaseTest(unittest.TestCase):
    maxDiff = None

    def check(self, case):
        try:
            self._check(case)
        except BaseException:
            ACCOUNT["unexpected"].append(case)
            raise

    def _check(self, case):
        rec_all = recorded()
        rec = rec_all["cases"][case]
        version = ssl.OPENSSL_VERSION
        ref = rr.reference_for(rec_all, case, version)     # UnknownOpenSSL names an unrecorded version
        py = rr.outcome(case, "python", LAB)
        self.assertTrue(rr.matches_recording(case, py, ref, "python"), f"{case}: the reference no longer gives the outcome recorded for "
                        f"{version}\n  recorded: {json.dumps(ref)}\n  python:   {json.dumps(py)}")
        rs = rr.outcome(case, "rust", LAB)
        cls, why = rr.classify_recorded(case, py, rs, rec_all, version)
        if "divergence" in rec:
            self.assertEqual(rec["divergence"], rr.ACCEPTED.get(case), f"{case}: not a listed divergence")
            self.assertEqual(cls, "accepted", f"{case}: recorded as accepted ({rec['divergence']}), measured {cls}: "
                             f"{why}\n  rust: {json.dumps(rs)}")
            self.assertEqual(why, rec["divergence"])
            self.assertTrue(rr.matches_recording(case, rs, rec["rust"], "rust"), f"{case} ({rec['divergence']}): Rust is not the recorded "
                            f"Rust outcome\n  recorded rust: {json.dumps(rec['rust'])}\n  rust:          {json.dumps(rs)}")
        if cls == "accepted":
            self.assertEqual(rr.semantic_problems(case, py, rs), [])
            ACCOUNT["accepted"].append(case)
            print(f"\n{case}: ACCEPTED, not exact ({why}; {version})", file=sys.stderr)
        else:
            self.assertEqual(cls, "exact", f"{case}: unexpected under {version} ({why})\n"
                             f"  reference: {json.dumps(ref)}\n  rust:      {json.dumps(rs)}")
            ACCOUNT["exact"].append(case)


class TestFraming(_CaseTest):
    """F1 to F74 (spec 8.2; F14 to F17 by rulings R5 and R6; F18 to F20 and the malformed-record
    cases F21 to F74 from Task 8a)."""


class TestAuthentication(_CaseTest):
    """A1 to A14 (spec 8.3; A14, SHA-1, from the spec 4.3 table)."""


def _add_case_tests():
    for case in rr.CASES:
        def t(self, case=case):
            self.check(case)
        t.__name__ = f"test_{case.lower()}"
        t.__doc__ = f"{case}: {rr.CASES[case]}"
        setattr(TestFraming if case.startswith("F") else TestAuthentication, t.__name__, t)


_add_case_tests()


class TestTls(unittest.TestCase):
    def test_group_and_tickets(self):
        got = {impl: rr.group_and_tickets(impl, LAB) for impl in ("python", "rust")}
        print("\nnegotiated group and session tickets: " + json.dumps(got, sort_keys=True), file=sys.stderr)
        rec = recorded().get("tls", {})
        print("recorded: " + json.dumps(rec, sort_keys=True), file=sys.stderr)
        for impl, g in got.items():
            self.assertEqual(g["tickets"], 2, f"{impl}: {g}")


class TestAccounting(unittest.TestCase):
    """Runs after every case test (load_tests): the three-way totals of this run."""

    def test_accounting(self):
        n = {k: len(v) for k, v in ACCOUNT.items()}
        total = len(rr.CASES)
        version = ssl.OPENSSL_VERSION
        print(f"\nenvironment: {json.dumps(rr.env())}"
              f"\nN_total={total} N_exact={n['exact']} N_accepted={n['accepted']} N_unexpected={n['unexpected']}"
              f"\naccepted: {', '.join(ACCOUNT['accepted'])}"
              f"\nunexpected: {ACCOUNT['unexpected']}", file=sys.stderr)
        self.assertEqual(n["exact"] + n["accepted"] + n["unexpected"], total, "not every case ran")
        self.assertEqual(n["unexpected"], 0, ACCOUNT["unexpected"])
        self.assertFalse(set(ACCOUNT["exact"]) & set(ACCOUNT["accepted"]))
        rec = recorded()["accounting_by_openssl"][version]
        self.assertEqual((n["exact"], n["accepted"]), (rec["exact"], rec["accepted"]), version)


class TestProcesses(unittest.TestCase):
    def test_no_leftover_processes(self):
        mine = str(RUN_ROOT).encode()
        left = []
        for d in Path("/proc").iterdir():
            if not d.name.isdigit():
                continue
            try:
                argv = (d / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if any(mine in a for a in argv):
                left.append((d.name, [a.decode("utf-8", "replace") for a in argv if a]))
        self.assertEqual(left, [], "witness processes of this run are still alive")


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for case in (TestPerOpenSSL, TestClassificationControls, TestCheckControls, TestShapeControls,
                 TestReceiptControls, TestClauseControls,
                 TestRecordedFile, TestFraming, TestAuthentication, TestAccounting, TestTls, TestProcesses):
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


if __name__ == "__main__":
    unittest.main()

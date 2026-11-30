#!/usr/bin/env python3
"""M3-02 and the owner's domain rule: the legacy Ed25519 backends on the WOVEN-ED25519-STRICT-1 corpus.

    python3 -I verification/test_ed25519_strict_legacy.py        (stdlib only; never with -O)

The legacy backends are the pinned runner's (verification/run_p5_multiheight_testnet.py, sha256
7fa457b6...eb9d), loaded read-only through the repository's pinned loader
(verification/witness_m2/rig.py `load_runner`): its pure-Python verifier and its OpenSSL libcrypto
backend. The runner is never modified and never made to pass: it keeps its legacy verification.

The owner's rule (Phase 3 binding decisions, item 2): D_strict is a subset of D_legacy.
  - every vector the strict model accepts, each legacy backend also accepts;
  - every vector a legacy backend accepts and the strict model rejects is listed, by class and
    reason, in verification/ed25519_strict/divergences.json as an intentional security-strengthening
    divergence; a divergence not in the record fails, and so does a vector strict accepts and a
    legacy backend rejects;
  - the record pins its environment (Python, the libcrypto OpenSSL version, the backend selection).
    In another environment a recorded divergence that does not occur is reported, not failed (the
    record is that environment's measurement); a new one still fails.
The libcrypto arm is skipped, with the reason printed, only if libcrypto cannot load.

Text inputs (the corpus's hex layer) reach the legacy backends through `bytes.fromhex`, as the runner
reads hex keys and signatures (runner lines 815-818, 1829, 2063).
"""
from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ed25519_strict import legacy, spec  # noqa: E402

CORPUS_FILE = HERE / "ed25519_strict" / "corpus.json"
RECORD_FILE = HERE / "ed25519_strict" / "divergences.json"
PIN = "7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d"

_STATE = {}


def state():
    if "m" not in _STATE:
        doc = json.loads(CORPUS_FILE.read_text(encoding="utf-8"))
        backends = legacy.load_backends()
        results = legacy.measure(doc["vectors"], backends.arms)
        _STATE.update(doc=doc, b=backends, m=results, record=json.loads(RECORD_FILE.read_text(encoding="utf-8")))
        for name, why in backends.skipped.items():
            print(f"SKIP legacy arm {name}: {why}")
    return _STATE


class Pinned(unittest.TestCase):
    def test_runner_is_loaded_through_the_pin(self):
        s = state()
        self.assertEqual(s["b"].runner._woven_verified_sha256, PIN)
        self.assertEqual(s["b"].env["runner_sha256"], PIN)
        self.assertIn("runner_python", s["b"].arms)

    def test_record_is_for_this_corpus_and_policy(self):
        s = state()
        self.assertEqual(s["record"]["policy"], spec.POLICY_ID)
        self.assertEqual(s["record"]["corpus_sha256"], hashlib.sha256(CORPUS_FILE.read_bytes()).hexdigest())
        for key in ("python", "runner_sha256", "backend_selected", "WOVEN_ED25519_BACKEND",
                    "libcrypto_openssl_version", "ssl_module_openssl_version"):
            self.assertIn(key, s["record"]["environment"], key)

    def test_libcrypto_arm(self):
        s = state()
        if "runner_libcrypto" not in s["b"].arms:
            self.skipTest(f"libcrypto does not load: {s['b'].skipped.get('runner_libcrypto')}")
        self.assertTrue(s["b"].env["libcrypto_openssl_version"].startswith("OpenSSL"))


class DomainRule(unittest.TestCase):
    def test_strict_accepts_imply_legacy_accepts(self):
        """D_strict is a subset of D_legacy: compatibility inside the strict domain."""
        s = state()
        bad = []
        n = 0
        for v in s["doc"]["vectors"]:
            if not v["expect"]["accept"]:
                continue
            n += 1
            for arm, got in s["m"][v["id"]].items():
                if not got:
                    bad.append((v["id"], arm))
        self.assertGreaterEqual(n, 2200)
        self.assertEqual(bad, [], "UNEXPECTED SEMANTIC DIVERGENCE: strict accepts, a legacy backend rejects")

    def test_divergences_are_exactly_the_record(self):
        s = state()
        observed = legacy.divergence_pairs(s["doc"]["vectors"], s["m"])
        recorded = legacy.recorded_pairs(s["record"])
        arms = set(s["b"].arms)
        new = sorted(p for p in observed - recorded)
        self.assertEqual(new, [], "a legacy backend accepts what strict rejects, and the record does not list it")
        missing = sorted(p for p in recorded - observed if p[1] in arms)
        if legacy.same_environment(s["record"]["environment"], s["b"].env):
            self.assertEqual(missing, [], "a recorded divergence no longer occurs in the recorded environment")
        elif missing:
            print(f"NOTE: {len(missing)} recorded divergences do not occur in this environment "
                  f"(recorded {s['record']['environment']}, here {s['b'].env})")

    def test_every_class_is_reviewed(self):
        s = state()
        classes = s["record"]["classes"]
        self.assertTrue(classes)
        for c in classes:
            self.assertIn(c["strict_reason"], spec.REASONS)
            self.assertNotEqual(c["strict_reason"], spec.OK)
            self.assertTrue(c["rationale"] and not c["rationale"].startswith("UNREVIEWED"), c)
            self.assertEqual(c["count"], sum(len(ids) for ids in c["accepted_by"].values()), c)
        # Recomputing the classes from this measurement gives the committed record exactly, when the
        # environment is the recorded one.
        if legacy.same_environment(s["record"]["environment"], s["b"].env):
            self.assertEqual(legacy.make_record(s["doc"], s["b"], s["m"], CORPUS_FILE.read_bytes()), s["record"])

    def test_expected_divergence_classes_present(self):
        """The archive's disagreement and the subgroup gap: both legacy backends accept the identity
        key with R = O and S = 0, and mixed-order A satisfying the cofactorless equation."""
        s = state()
        observed = legacy.divergence_pairs(s["doc"]["vectors"], s["m"])
        for arm in s["b"].arms:
            fams = {vid.split("/")[0] for vid, a in observed if a == arm}
            self.assertIn("identity_key_identity_R_S0", fams, arm)
            self.assertIn("mixed_order_A", fams, arm)


class CheckerControls(unittest.TestCase):
    """The divergence checks themselves catch what they are for (negative controls)."""

    def test_an_unrecorded_divergence_is_found(self):
        s = state()
        record = json.loads(json.dumps(s["record"]))
        dropped = record["classes"].pop(0)
        observed = legacy.divergence_pairs(s["doc"]["vectors"], s["m"])
        new = observed - legacy.recorded_pairs(record)
        self.assertTrue(new)
        self.assertTrue(all(vid.startswith(dropped["family"] + "/") for vid, _arm in new), new)

    def test_a_strict_accept_rejected_by_legacy_is_found(self):
        s = state()
        results = json.loads(json.dumps(s["m"]))
        victim = next(v["id"] for v in s["doc"]["vectors"] if v["family"] == "baseline")
        results[victim]["runner_python"] = False
        self.assertEqual(legacy.unexpected_pairs(s["doc"]["vectors"], results), {(victim, "runner_python")})
        self.assertEqual(legacy.unexpected_pairs(s["doc"]["vectors"], s["m"]), set())

    def test_an_unreviewed_reason_is_flagged(self):
        s = state()
        results = json.loads(json.dumps(s["m"]))
        victim = next(v for v in s["doc"]["vectors"] if v["family"] == "scalar_out_of_range")
        results[victim["id"]]["runner_python"] = True
        record = legacy.make_record(s["doc"], s["b"], results, CORPUS_FILE.read_bytes())
        cls = [c for c in record["classes"] if c["strict_reason"] == spec.S_OUT_OF_RANGE]
        self.assertEqual(len(cls), 1)
        self.assertTrue(cls[0]["rationale"].startswith("UNREVIEWED"))


class Backends(unittest.TestCase):
    def test_selected_backend_agrees_with_its_arm(self):
        s = state()
        sel = s["b"].env["backend_selected"]
        arm = {"python": "runner_python", "openssl": "runner_libcrypto"}[sel]
        verify_any = s["b"].runner.ed25519_verify_any
        for v in s["doc"]["vectors"]:
            if v["layer"] != "bytes" or v["family"] in ("baseline",):
                continue
            got = legacy.call(verify_any, bytes.fromhex(v["key_hex"]), bytes.fromhex(v["msg_hex"]),
                              bytes.fromhex(v["sig_hex"]))
            self.assertEqual(got, s["m"][v["id"]][arm], v["id"])

    def test_signature_bytes_unchanged(self):
        """RFC 8032 tests and the 200 derived keys: the runner's signers give the corpus's bytes."""
        s = state()
        r = s["b"].runner
        n = 0
        for v in s["doc"]["vectors"]:
            if v["family"] not in ("rfc8032", "derived200"):
                continue
            seed, msg = bytes.fromhex(v["seed_hex"]), bytes.fromhex(v["msg_hex"])
            self.assertEqual(r.ed25519_public_key(seed).hex(), v["key_hex"], v["id"])
            self.assertEqual(r.ed25519_sign(seed, msg).hex(), v["sig_hex"], v["id"])
            if r._LIBCRYPTO is not None:
                self.assertEqual(r._LIBCRYPTO.sign(seed, msg).hex(), v["sig_hex"], v["id"])
            n += 1
        self.assertEqual(n, 203)


if __name__ == "__main__":
    unittest.main(verbosity=1)

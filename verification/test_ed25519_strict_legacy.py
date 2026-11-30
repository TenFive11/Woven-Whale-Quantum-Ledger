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
        for line in legacy.skip_banner(backends):
            print(line, file=sys.stderr)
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
                    "libcrypto_openssl_version", "libcrypto_path", "machine", "ssl_module_openssl_version"):
            self.assertIn(key, s["record"]["environment"], key)

    def test_libcrypto_arm(self):
        s = state()
        if "runner_libcrypto" not in s["b"].arms:
            self.skipTest(f"libcrypto does not load: {s['b'].skipped.get('runner_libcrypto')}")
        self.assertTrue(s["b"].env["libcrypto_openssl_version"].startswith("OpenSSL"))

    def test_a_libcrypto_load_failure_names_its_cause(self):
        """M6: a missing libcrypto is a skip of that arm, never silent: the reason names the path and
        the error, and the banner says the domain rule ran on fewer arms."""
        missing = "/nonexistent/woven-m3/libcrypto-missing.so"
        b = legacy.Backends(libcrypto_path=missing)
        self.assertNotIn("runner_libcrypto", b.arms)
        self.assertIn("runner_python", b.arms)
        why = b.skipped["runner_libcrypto"]
        self.assertIn(missing, why)
        self.assertIn("OSError", why)
        banner = "\n".join(legacy.skip_banner(b))
        self.assertIn("NOT MEASURED", banner)
        self.assertIn(missing, banner)
        self.assertIn("runner_python only", banner)
        self.assertEqual(b.env["libcrypto_openssl_version"], None)
        self.assertEqual(legacy.skip_banner(state()["b"]) if not state()["b"].skipped else [], [])

    def test_environment_comparison_covers_path_and_machine(self):
        env = dict(state()["b"].env)
        self.assertTrue(legacy.same_environment(env, dict(env)))
        for key in ("libcrypto_path", "machine", "libcrypto_openssl_version", "backend_selected", "python"):
            other = dict(env, **{key: "something else"})
            self.assertFalse(legacy.same_environment(env, other), key)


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
        # Recomputing the record from this measurement gives the committed file byte for byte, when
        # the environment is the recorded one (M4).
        if legacy.same_environment(s["record"]["environment"], s["b"].env):
            text = legacy.render(legacy.make_record(s["doc"], s["b"], s["m"], CORPUS_FILE.read_bytes()))
            self.assertEqual(text.encode("utf-8"), RECORD_FILE.read_bytes())

    def test_text_layer_divergences_are_not_attributed_to_a_backend(self):
        """M2: the hex divergences come from bytes.fromhex (the runner's text reading), the same for
        every arm; the per-arm backend counts exclude them."""
        s = state()
        rec = s["record"]
        text = rec["text_layer_divergences"]
        self.assertIn("bytes.fromhex", text["attributed_to"])
        self.assertEqual(text["count"], 6)
        self.assertTrue(text["same_for_every_arm"])
        self.assertEqual(sorted(text["reasons"]), [spec.HEX_KEY_MALFORMED, spec.HEX_SIG_MALFORMED])
        for c in rec["classes"]:
            self.assertEqual(c["layer"], "text" if c["strict_reason"].startswith("HEX_") else "bytes", c["family"])
        vectors = {v["id"]: v for v in s["doc"]["vectors"]}
        for arm, summ in rec["summary"].items():
            backend = {vid for vid, a in legacy.recorded_pairs(rec) if a == arm and vectors[vid]["layer"] == "bytes"}
            self.assertEqual(summ["backend_divergences"], len(backend), arm)
        if legacy.same_environment(rec["environment"], s["b"].env):
            self.assertEqual({a: x["backend_divergences"] for a, x in rec["summary"].items()},
                             {"runner_libcrypto": 43, "runner_python": 31})

    def test_each_by_reason_block_sums_to_its_layer_total(self):
        """The bytes-layer by-reason block sums, per arm, to that arm's backend divergences; the
        text-layer block sums, per arm, to the text-layer count. Neither mixes the other layer."""
        rec = state()["record"]
        for arm, summ in rec["summary"].items():
            got = sum(arms.get(arm, 0) for arms in rec["divergences_by_reason"].values())
            self.assertEqual(got, summ["backend_divergences"], arm)
            text = rec["text_layer_divergences"]
            got = sum(arms.get(arm, 0) for arms in text["by_reason"].values())
            self.assertEqual(got, text["count"], arm)
        self.assertFalse(any(r.startswith("HEX_") for r in rec["divergences_by_reason"]))
        self.assertEqual(sorted(rec["text_layer_divergences"]["by_reason"]), sorted(rec["text_layer_divergences"]["reasons"]))

    def test_libcrypto_only_divergences_are_six_keys(self):
        """M1: the libcrypto-only divergences are 6 distinct non-canonical key encodings, each in two
        vectors; 3 of them encode the identity, under which one signature verifies every message."""
        s = state()
        rec = s["record"]
        if not legacy.same_environment(rec["environment"], s["b"].env):
            self.skipTest("the record's environment is not this one")
        keys = rec["noncanonical_keys_accepted"]
        self.assertEqual(len(keys), 6)
        self.assertEqual(sorted(k["decodes_to"] for k in keys),
                         ["identity", "identity", "identity", "order 2", "order 4", "order 4"])
        for k in keys:
            self.assertEqual(k["accepted_by"], ["runner_libcrypto"], k)
            self.assertEqual(len(k["ids"]), 2, k)
            pt = spec.decode_permissive(bytes.fromhex(k["key_hex"]))
            self.assertIsNotNone(pt)
            self.assertEqual(spec.is_identity(pt), k["decodes_to"] == "identity")
            self.assertEqual(spec.decode_strict(bytes.fromhex(k["key_hex"]), "A")[0], None)
        observed = legacy.divergence_pairs(s["doc"]["vectors"], s["m"])
        only_lc = {vid for vid, a in observed if a == "runner_libcrypto"} - {vid for vid, a in observed if a == "runner_python"}
        self.assertEqual(only_lc, {vid for k in keys for vid in k["ids"]})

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
        runner = s["b"].runner
        verify_any = runner.ed25519_verify_any
        before = dict(runner._VERIFY_CACHE)
        # M7: with the python backend selected, ed25519_verify_any fills the runner's in-memory memo;
        # the test leaves that module state as it found it.
        with legacy.isolated_verify_cache(runner):
            for v in s["doc"]["vectors"]:
                if v["layer"] != "bytes" or v["family"] in ("baseline",):
                    continue
                got = legacy.call(verify_any, bytes.fromhex(v["key_hex"]), bytes.fromhex(v["msg_hex"]),
                                  bytes.fromhex(v["sig_hex"]))
                self.assertEqual(got, s["m"][v["id"]][arm], v["id"])
        self.assertEqual(runner._VERIFY_CACHE, before, "the runner's verification memo is unchanged")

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
    prog = unittest.main(verbosity=1, exit=False)
    if "b" in _STATE:
        for line in legacy.skip_banner(_STATE["b"]):    # M6: repeated after the summary, unmistakable
            print(line, file=sys.stderr)
    sys.exit(not prog.result.wasSuccessful())

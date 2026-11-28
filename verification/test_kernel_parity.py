"""Kernel parity suite: reference adapter, vector loader, end-to-end smoke gate (milestone 1).

Run from a temp dir:  python3 -I verification/test_kernel_parity.py
Stdlib only. Never run with -O: some checks are asserts in the reference.
"""
import base64
import contextlib
import io
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verification" / "kernel_parity"))

import compare as cmp  # noqa: E402
import gen_mutations as gm  # noqa: E402
import make_handwritten as mh  # noqa: E402
import reference_adapter as ra  # noqa: E402
import run_extended as rx  # noqa: E402
import vectors as vec  # noqa: E402

RUNNER = REPO / "verification" / "run_p5_multiheight_testnet.py"
SEED = bytes(range(32))
SEED_HEX = SEED.hex()
DIGEST = "ab" * 32
GOLD_BODY = ('{"d":"' + DIGEST + '","h":1,"k":"w1","lr":-1,"lv":"Nil","mr":0,"seq":3,"v":2,"w":"wit1"}').encode()
GOLD_SIG = ("3ec0bc8f71348748f8539e5768010c622d09f095f05856ff3d02d495218d41d9"
            "a728d22a48943a5ee5591f1a08f674972d623c397ad35c84cea21d611e5a4d0f")
GOLD_LINE = ('{"ok": true, "v": 2, "witness_id": "wit1", "key_id": "w1", "height": 1, "max_seq": 3, '
             '"max_round": 0, "lock_round": -1, "lock_val": "Nil", "op_digest": "' + DIGEST +
             '", "sig_hex": "' + GOLD_SIG + '"}\n').encode()
GOLD_STATE = {"height": 1, "max_seq": 3, "max_round": 0, "lock_round": -1, "lock_val": "Nil", "op_digest": DIGEST}
SIX = ("outcome", "error", "watermark_after", "signed_body_b64", "sig_hex", "response_line_b64")


def adv(**kw) -> bytes:
    base = {"op": "ADVANCE", "v": 2, "key_id": "w1", "height": 1, "seq": 3, "max_round": 0,
            "lock_round": -1, "lock_val": "Nil", "op_digest": DIGEST}
    base.update(kw)
    return (json.dumps(base, separators=(",", ":")) + "\n").encode()


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def vector(vid, reqs, initial=None, **kw):
    v = {"id": vid, "source": "handwritten", "provenance": {"note": "test"}, "witness_id": "wit1",
         "bound_key_id": "w1", "seed_hex": SEED_HEX, "initial": initial,
         "steps": [{"request_b64": b64(s)} for s in reqs]}
    v.update(kw)
    return v


def reference(runner=RUNNER, pin=ra.PIN_SHA256):
    module = ra.load_reference(runner, pin)
    return ra.Reference(module, ra.handler_source(Path(runner).read_text(encoding="utf-8")))


class PinTest(unittest.TestCase):
    def test_the_pinned_runner_loads(self):
        self.assertEqual(ra.PIN_SHA256, "7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d")
        module = ra.load_reference(RUNNER)
        self.assertTrue(hasattr(module, "sign_witness_receipt"))

    def test_a_runner_with_another_hash_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "runner.py"
            p.write_bytes(RUNNER.read_bytes() + b"#\n")
            with self.assertRaises(ra.PinError) as cm:
                ra.load_reference(p)
            msg = str(cm.exception)
            self.assertIn(ra.PIN_SHA256, msg)
            self.assertIn(hashlib.sha256(p.read_bytes()).hexdigest(), msg)


class HandlerSourceTest(unittest.TestCase):
    def test_the_handler_is_extracted_whole(self):
        src = ra.handler_source(RUNNER.read_text(encoding="utf-8"))
        self.assertTrue(src.startswith("class Handler(socketserver.BaseRequestHandler):"))
        self.assertIn("def handle(self) -> None:", src)
        self.assertIn("except (ssl.SSLError, OSError, json.JSONDecodeError, KeyError, ValueError, "
                      "TypeError, AttributeError):", src)
        self.assertIn("ssock.close()", src)
        self.assertNotIn("class Srv(", src)


class SignReceiptSourceTest(unittest.TestCase):
    LINE = "        return sign_witness_receipt(seed, witness_id, kid, (h, seq, mr, lr, lv, digest))\n"

    def test_the_daemon_closure_is_extracted_whole(self):
        src = ra.sign_receipt_source(RUNNER.read_text(encoding="utf-8"))
        self.assertTrue(src.startswith("def sign_receipt(kid: str, h: int, seq: int, mr: int, lr: int, lv: str, "
                                       "digest: str) -> Dict[str, Any]:\n"), src[:120])
        self.assertIn(self.LINE.lstrip(), src)
        self.assertEqual(src.count("\ndef ") + src.count("\n    def "), 0, src)   # one function, nothing after it

    def test_a_changed_sign_receipt_line_changes_the_observation(self):
        text = RUNNER.read_text(encoding="utf-8")
        self.assertEqual(text.count(self.LINE), 1)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "runner_sr.py"
            p.write_text(text.replace(self.LINE, self.LINE.replace("witness_id, kid", 'witness_id + "X", kid')),
                         encoding="utf-8")
            changed = reference(p, hashlib.sha256(p.read_bytes()).hexdigest())
            o = changed.run_vector(vector("sr", [adv()]))[0]
        self.assertEqual(o["outcome"], "receipt")
        self.assertIn(b'"w":"wit1X"', base64.b64decode(o["signed_body_b64"]))
        self.assertIn(b'"witness_id": "wit1X"', base64.b64decode(o["response_line_b64"]))
        g = reference().run_vector(vector("sr", [adv()]))[0]
        self.assertEqual(base64.b64decode(g["signed_body_b64"]), GOLD_BODY)


class SigningLibraryTest(unittest.TestCase):
    """env.libcrypto is the library the runner signs with (_LIBCRYPTO), not the ssl module's OpenSSL."""

    @staticmethod
    def _reported(module):
        import ctypes
        f = module._LIBCRYPTO._lib["OpenSSL_version"]
        f.restype, f.argtypes = ctypes.c_char_p, [ctypes.c_int]
        return f(0).decode("ascii")

    def test_env_libcrypto_is_the_signing_library(self):
        import ssl
        module = ra.load_reference(RUNNER)
        ref = ra.Reference(module, ra.handler_source(RUNNER.read_text(encoding="utf-8")))
        env = ref.run_vector(vector("lib", [adv()]))[0]["env"]
        self.assertEqual(env["ssl_openssl"], ssl.OPENSSL_VERSION)
        if module.ED25519_BACKEND != "openssl":
            self.assertIsNone(module._LIBCRYPTO)
            self.assertEqual((env["libcrypto"], env["libcrypto_path"]), (None, None))
            self.skipTest("signing backend is pure Python here: no signing library to compare")
        want = self._reported(module)
        self.assertTrue(want.startswith("OpenSSL "), want)
        self.assertEqual(env["libcrypto"], want)
        self.assertIsInstance(env["libcrypto_path"], str)
        self.assertIn("crypto", env["libcrypto_path"])
        self.assertTrue(Path(env["libcrypto_path"]).is_file(), env["libcrypto_path"])   # the mapped file
        line = rx.version_line(ref)
        self.assertIn("libcrypto=" + want, line)
        self.assertIn("libcrypto_path=" + env["libcrypto_path"], line)
        self.assertIn("ssl_openssl=" + ssl.OPENSSL_VERSION, line)
        print("signing library python-%s: libcrypto=%s path=%s ssl_openssl=%s" % (
            sys.version.split()[0], env["libcrypto"], env["libcrypto_path"], env["ssl_openssl"]), file=sys.stderr)


class HandlerExecTest(unittest.TestCase):
    def test_a_changed_handler_line_changes_the_observation(self):
        text = RUNNER.read_text(encoding="utf-8")
        self.assertEqual(text.count('"unknown_op"'), 1)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "runner_x.py"
            p.write_text(text.replace('"unknown_op"', '"unknown_opX"'), encoding="utf-8")
            pin = hashlib.sha256(p.read_bytes()).hexdigest()
            changed = reference(p, pin)
            v = vector("seed-op", [b'{"op":"SEED","key_id":"w1"}\n'])
            self.assertEqual(changed.run_vector(v)[0]["error"], "unknown_opX")
        self.assertEqual(reference().run_vector(v)[0]["error"], "unknown_op")

    def test_stubs_are_never_called(self):
        ref = reference()
        vs = [
            vector("a", [adv(), adv(), adv(max_round=1), adv(seq=2)]),
            vector("b", [b'{"op":"QUERY","key_id":"w1"}\n', b'{"op":"PING","key_id":"w1"}\n',
                         b'{"op":"SEED","key_id":"w1"}\n', b'{"op":"SEED_CHALLENGE","key_id":"w1"}\n']),
            vector("c", [adv(key_id="w2"), b"\xff\n", b"[" * 12000 + b"]" * 12000 + b"\n", b""]),
        ]
        for v in vs:
            ref.run_vector(v)
        self.assertEqual(ref.stub_calls, [])

    def test_branches_and_outcomes(self):
        ref = reference()
        obs = ref.run_vector(vector("br", [
            b'{"op":"PING","key_id":"w1"}\n', adv(), b'{"op":"QUERY","key_id":"w1"}\n',
            adv(key_id="w2"), b"\xff\n", adv(seq=2)]))
        got = [(o["branch"], o["outcome"], o["error"]) for o in obs]
        self.assertEqual(got, [
            ("ping", "out_of_scope", None), ("advance_store", "receipt", None),
            ("query", "out_of_scope", None), ("other", "refusal", "cross_validator_spoof_refused"),
            ("other", "silence", None), ("advance_store", "refusal", "monotonic_regression")])
        q = obs[2]
        for k in ("signed_body_b64", "sig_hex", "response_line_b64"):
            self.assertIsNone(q[k])
        self.assertIsNotNone(q["reference_reply_b64"])
        self.assertEqual(obs[3]["response_line_b64"], b64(b'{"ok": false, "error": "cross_validator_spoof_refused"}\n'))
        self.assertIsNone(obs[3]["signed_body_b64"])
        self.assertIsNone(obs[4]["response_line_b64"])
        self.assertEqual(obs[4]["watermark_after"], GOLD_STATE)

    def test_escaped_exception_is_silence_and_recorded(self):
        o = reference().run_vector(vector("deep", [b"[" * 12000 + b"]" * 12000 + b"\n"]))[0]
        self.assertEqual((o["outcome"], o["escaped"]), ("silence", "RecursionError"))
        self.assertIsNone(o["watermark_after"])


class ReferenceGoldenTest(unittest.TestCase):
    def test_the_golden_receipt(self):
        o = reference().run_vector(vector("gold", [adv()]))[0]
        self.assertEqual(o["outcome"], "receipt")
        self.assertIsNone(o["error"])
        self.assertEqual(base64.b64decode(o["signed_body_b64"]), GOLD_BODY)
        self.assertEqual(o["sig_hex"], GOLD_SIG)
        self.assertEqual(base64.b64decode(o["response_line_b64"]), GOLD_LINE)
        self.assertEqual(o["watermark_after"], GOLD_STATE)
        env = o["env"]
        self.assertEqual(env["pure_sig"], o["sig_hex"])
        self.assertEqual(env["libcrypto_sig"], o["sig_hex"])
        self.assertEqual(env["runner_sha256"], ra.PIN_SHA256)
        self.assertTrue(o["impl"].startswith("python-"))
        self.assertIsNone(o["escaped"])


class VectorLoaderTest(unittest.TestCase):
    def test_key_id_conforms_table(self):
        for s in ["w1", "e1", "a", "true", "Nan", "inf1", "A_b.c-d", "a" + "b" * 63]:
            self.assertTrue(vec.key_id_conforms(s), s)
        for s in ["a" + "b" * 64, "", "1a", "-a", "a b", "é", "True", "False", "None", "nan", "inf",
                  "a\n", "_a", "a/b"]:
            self.assertFalse(vec.key_id_conforms(s), repr(s))

    def _load(self, lines):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "v.jsonl"
            p.write_text("".join(vec.dump_vector(v) if isinstance(v, dict) else v for v in lines), encoding="utf-8")
            return vec.load_vectors(p)

    def test_a_valid_file_round_trips(self):
        v = vector("ok-1", [adv()])
        out = self._load([v])
        self.assertEqual(out, [v])
        self.assertEqual(vec.request_bytes(out[0]["steps"][0]), adv())
        self.assertTrue(vec.dump_vector(v).endswith("\n"))

    def test_gz_is_read(self):
        import gzip
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "v.jsonl.gz"
            p.write_bytes(gzip.compress(vec.dump_vector(vector("gz-1", [adv()])).encode()))
            self.assertEqual(vec.load_vectors(p)[0]["id"], "gz-1")

    def test_refusals_name_the_vector(self):
        cases = {
            "badkey": [vector("badkey", [adv()], bound_key_id="True")],
            "dup": [vector("dup", [adv()]), vector("dup", [adv()])],
            "seed63": [vector("seed63", [adv()], seed_hex="0" * 63)],
            "badinit": [vector("badinit", [adv()], initial={"height": 1})],
            "badb64": [vector("badb64", [], **{"steps": [{"request_b64": "!!!"}]})],
            "nosrc": [vector("nosrc", [adv()], source=5)],
        }
        for vid, lines in cases.items():
            with self.assertRaises(vec.VectorError) as cm:
                self._load(lines)
            self.assertIn(vid, str(cm.exception))
        self.assertIsInstance(vec.VectorError("x"), ValueError)


class JsonDepthTest(unittest.TestCase):
    def test_depths(self):
        self.assertEqual(vec.json_depth(b'{"x":[[]]}'), 3)
        self.assertEqual(vec.json_depth(b'"[[["'), 0)
        self.assertEqual(vec.json_depth(b'{"a":"\\"["}'), 1)
        self.assertEqual(vec.json_depth(b'[' * 1000 + b']' * 1000), 1000)


class SmokeParityTest(unittest.TestCase):
    def test_one_receipt_and_one_refusal_end_to_end(self):
        vs = [
            vector("smoke-receipt", [adv()]),
            vector("smoke-regression", [adv(seq=2)], initial=GOLD_STATE),
        ]
        binary = cmp.rust_binary()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "smoke.jsonl"
            p.write_text("".join(vec.dump_vector(v) for v in vs), encoding="utf-8")
            r = subprocess.run([str(binary), str(p)], capture_output=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        rust = {}
        for line in r.stdout.decode().splitlines():
            o = json.loads(line)
            rust[(o["id"], o["step"])] = o
        ref = reference()
        for v in vs:
            py = ref.run_vector(v)
            self.assertEqual(len(py), 1)
            rs = rust[(v["id"], 0)]
            for f in SIX:
                self.assertEqual(py[0][f], rs[f], f"{v['id']} {f}")
            print(f"smoke {v['id']}: " + json.dumps({f: py[0][f] for f in SIX}, sort_keys=True), file=sys.stderr)
        # golden values, field by field
        rcp = ref.run_vector(vs[0])[0]
        self.assertEqual((rcp["outcome"], rcp["error"]), ("receipt", None))
        self.assertEqual(base64.b64decode(rcp["signed_body_b64"]), GOLD_BODY)
        self.assertEqual(rcp["sig_hex"], GOLD_SIG)
        self.assertEqual(base64.b64decode(rcp["response_line_b64"]), GOLD_LINE)
        self.assertEqual(rcp["watermark_after"], GOLD_STATE)
        reg = ref.run_vector(vs[1])[0]
        self.assertEqual((reg["outcome"], reg["error"]), ("refusal", "monotonic_regression"))
        self.assertEqual(base64.b64decode(reg["response_line_b64"]), b'{"ok": false, "error": "monotonic_regression"}\n')
        self.assertIsNone(reg["signed_body_b64"])
        self.assertIsNone(reg["sig_hex"])
        self.assertEqual(reg["watermark_after"], GOLD_STATE)


HW_PATH = REPO / "verification" / "kernel_parity" / "vectors" / "handwritten.jsonl"
_CACHE: dict = {}


def hw():
    """Hand-written vectors with both sides' observations, computed once per process."""
    if not _CACHE:
        vs = vec.load_vectors(HW_PATH)
        ref = reference()
        py = [o for v in vs for o in ref.run_vector(v)]
        rs = cmp.run_rust(cmp.rust_binary(), HW_PATH)
        _CACHE.update(vs=vs, by_id={v["id"]: v for v in vs}, py=py, rs=rs, ref=ref,
                      report=cmp.compare(py, rs, {v["id"]: v for v in vs}))
    return _CACHE


def obs(kind, vid, step=0):
    return next(o for o in hw()[kind] if o["id"] == vid and o["step"] == step)


class CarryInHardeningTest(unittest.TestCase):
    def test_stubs_record_and_raise_on_protocol_use(self):
        import operator
        uses = {
            "nonce_lock.__enter__": lambda st: st.__class__.__enter__(st),
            "nonce_lock.__exit__": lambda st: type(st).__exit__(st, None, None, None),
            "nonce_lock.__getitem__": lambda st: st["k"],
            "nonce_lock.__setitem__": lambda st: operator.setitem(st, "k", 1),
            "nonce_lock.__contains__": lambda st: "k" in st,
            "nonce_lock.__bool__": lambda st: bool(st),
            "nonce_lock": lambda st: st(),
            "nonce_lock.attr": lambda st: st.attr,
        }
        for want, use in uses.items():
            calls = []
            with self.assertRaises(AssertionError, msg=want):
                use(ra._Stub("nonce_lock", calls))
            self.assertEqual(calls, [want], want)
        calls = []
        with self.assertRaises(AssertionError):
            with ra._Stub("nonces", calls):   # the real protocol path
                pass
        self.assertEqual(calls, ["nonces.__enter__"])

    def test_lone_surrogates_in_initial_are_refused(self):
        for field in ("lock_val", "op_digest"):
            init = dict(GOLD_STATE)
            init[field] = "a" + chr(0xD800)
            v = vector("lone-" + field, [adv()], initial=init)
            with tempfile.TemporaryDirectory() as d:
                p = Path(d) / "v.jsonl"
                p.write_text(vec.dump_vector(v), encoding="utf-8")   # json.dumps escapes it as \ud800
                with self.assertRaises(vec.VectorError) as cm:
                    vec.load_vectors(p)
            self.assertIn("lone-" + field, str(cm.exception))

    def test_reference_is_tied_to_the_pin(self):
        module = ra.load_reference(RUNNER)
        good = ra.handler_source(RUNNER.read_text(encoding="utf-8"))
        with self.assertRaises(ra.PinError):
            ra.Reference(module, good.replace('"unknown_op"', '"unknown_opX"'))
        r = ra.Reference(module, good)
        o = r.run_vector(vector("tie", [adv()]))[0]
        self.assertEqual(o["env"]["runner_sha256"], ra.PIN_SHA256)
        self.assertEqual(module._woven_verified_sha256, ra.PIN_SHA256)

    def test_the_adapter_does_not_swallow_base_exceptions(self):
        module = ra.load_reference(RUNNER)
        good = ra.handler_source(RUNNER.read_text(encoding="utf-8"))
        r = ra.Reference(module, good)

        def boom(*a, **k):
            raise KeyboardInterrupt()

        module.witness_request_storable = boom
        with self.assertRaises(KeyboardInterrupt):
            r.run_vector(vector("kbd", [adv()]))


class PinnedBytesTest(unittest.TestCase):
    def test_a_planted_pyc_cannot_change_what_executes(self):
        import importlib.util
        import importlib._bootstrap_external as be
        text = RUNNER.read_text(encoding="utf-8")
        marker = "    if not (all(_is_int(x) for x in (h, seq, mr, lr)) and isinstance(lv, str)):\n"
        self.assertEqual(text.count(marker), 1)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "runner_pyc.py"
            p.write_bytes(RUNNER.read_bytes())
            st = p.stat()
            evil = compile(text.replace(marker, "    return False\n" + marker), str(p), "exec")
            pyc = Path(importlib.util.cache_from_source(str(p)))
            pyc.parent.mkdir(exist_ok=True)
            pyc.write_bytes(be._code_to_timestamp_pyc(evil, int(st.st_mtime), st.st_size))
            old = sys.dont_write_bytecode
            sys.dont_write_bytecode = False
            try:
                ref = reference(p, ra.PIN_SHA256)
                o = ref.run_vector(vector("pyc", [adv()]))[0]
            finally:
                sys.dont_write_bytecode = old
            self.assertEqual((o["outcome"], o["error"]), ("receipt", None))
            self.assertEqual(o["env"]["runner_sha256"], ra.PIN_SHA256)

    def test_the_file_changing_between_hashing_and_execution_is_not_executed(self):
        from unittest import mock
        text = RUNNER.read_text(encoding="utf-8")
        marker = "    if not (all(_is_int(x) for x in (h, seq, mr, lr)) and isinstance(lv, str)):\n"
        evil = text.replace(marker, "    return False\n" + marker)
        orig = Path.read_bytes
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "runner_late.py"
            p.write_bytes(RUNNER.read_bytes())

            def spy(self):
                data = orig(self)
                if self == p:   # the file changes right after it has been read for hashing
                    p.write_text(evil, encoding="utf-8")
                return data

            with mock.patch.object(Path, "read_bytes", spy):
                module = ra.load_reference(p, ra.PIN_SHA256)
            self.assertEqual(p.read_text(encoding="utf-8"), evil)   # the swap really happened
            ref = ra.Reference(module, ra.handler_source(text))
            o = ref.run_vector(vector("late", [adv()]))[0]
            self.assertEqual((o["outcome"], o["error"]), ("receipt", None))


class ConnectionCleanupTest(unittest.TestCase):
    def test_no_resource_warning_when_handle_raises(self):
        import gc
        import warnings
        module = ra.load_reference(RUNNER)
        r = ra.Reference(module, ra.handler_source(RUNNER.read_text(encoding="utf-8")))

        def boom(*a, **k):
            raise KeyboardInterrupt()

        module.witness_request_storable = boom
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            with self.assertRaises(KeyboardInterrupt):
                r.run_vector(vector("leak", [adv()]))
            gc.collect()
        self.assertEqual([str(x.message) for x in w if issubclass(x.category, ResourceWarning)], [])


class HandwrittenFileTest(unittest.TestCase):
    def test_the_committed_file_is_the_generators_output(self):
        self.assertEqual(HW_PATH.read_bytes(), mh.render().encode("utf-8"))
        again = mh.render()
        self.assertEqual(again, mh.render())

    def test_every_vector_follows_the_authoring_rules(self):
        vs = vec.load_vectors(HW_PATH)
        self.assertEqual(len(vs), 73)
        for v in vs:
            self.assertEqual((v["witness_id"], v["bound_key_id"], v["seed_hex"], v["source"]),
                             ("wit1", "w1", SEED_HEX, "handwritten"), v["id"])
            self.assertTrue(v["id"].startswith("hw-"))
            note = v["provenance"].get("note")
            self.assertTrue(isinstance(note, str) and note and "\n" not in note, v["id"])
        for vid in ("hw-depth-999", "hw-depth-1000", "hw-depth-1001", "hw-recursion-12000"):
            v = next(x for x in vs if x["id"] == vid)
            want = int(vid.rsplit("-", 1)[1])
            self.assertEqual(vec.json_depth(vec.request_bytes(v["steps"][0])), want)
            self.assertLess(len(vec.request_bytes(v["steps"][0])), 65536)
        v = next(x for x in vs if x["id"] == "hw-read-chunk-boundary")
        raw = vec.request_bytes(v["steps"][0])
        self.assertEqual(raw[4095:4096], b"\n")
        self.assertGreater(len(raw), 4096)
        v = next(x for x in vs if x["id"] == "hw-read-cap")
        raw = vec.request_bytes(v["steps"][0])
        self.assertEqual((len(raw), b"\n" in raw), (70000, False))
        v = next(x for x in vs if x["id"] == "hw-read-at-cap")
        raw = vec.request_bytes(v["steps"][0])
        self.assertEqual(raw[65536:], b"junk")
        self.assertEqual(raw[65535:65536], b"}")   # the closing brace is byte 65,536 (1-based)
        self.assertNotIn(b"\n", raw)
        cut = vector("cut", [raw[:65535]])   # a cap of 65,535 would see this
        self.assertEqual(hw()["ref"].run_vector(cut)[0]["outcome"], "silence")
        self.assertEqual(hw()["ref"].run_vector(vector("full", [raw]))[0]["outcome"], "receipt")
        self.assertEqual(obs("py", "hw-read-at-cap")["outcome"], "receipt")
        self.assertEqual(obs("rs", "hw-read-at-cap")["outcome"], "receipt")
        for vid, want in (("hw-int-neg4300", "refusal"), ("hw-int-neg4301", "silence")):
            self.assertEqual((obs("py", vid)["outcome"], obs("rs", vid)["outcome"]), (want, want), vid)


class CoverageTest(unittest.TestCase):
    def test_every_outcome_and_error_is_reached(self):
        h = hw()
        py_outcomes = {o["outcome"] for o in h["py"]}
        self.assertTrue({"receipt", "refusal", "silence", "out_of_scope"} <= py_outcomes, py_outcomes)
        self.assertIn("excluded", {o["outcome"] for o in h["rs"]})
        errors = {o["error"] for o in h["py"] if o["error"] is not None}
        self.assertEqual(errors, {"cross_validator_spoof_refused", "unsupported_protocol", "bad_request",
                                  "monotonic_regression", "conflicting_equal_sequence_advance", "unknown_op"})
        self.assertNotIn("storage_error", errors)   # unreachable in memory (spec 5.7)
        self.assertNotIn("storage_error", {o["error"] for o in h["rs"]})
        print("coverage python outcomes=%s errors=%s" % (sorted(py_outcomes), sorted(errors)), file=sys.stderr)


class ParityHandwrittenTest(unittest.TestCase):
    def test_python_and_rust_agree(self):
        h = hw()
        r = h["report"]
        msgs = [cmp.format_failure(d, h["by_id"][d["id"]]) for d in r.disagreements]
        msgs += [cmp.format_failure(d, h["by_id"][d["id"]]) for d in r.bad_exclusions]
        self.assertEqual((r.disagreements, r.bad_exclusions), ([], []), "\n".join(msgs))
        # Pinned: a vector or step silently dropped (or newly out of scope) must fail, not pass.
        self.assertEqual((r.compared, r.out_of_scope, len(r.excluded)), (72, 2, 2))
        print("parity python-%s: compared=%d out_of_scope=%d excluded=%d bad_exclusions=%d disagreements=%d" % (
            sys.version.split()[0], r.compared, r.out_of_scope, len(r.excluded), len(r.bad_exclusions),
            len(r.disagreements)), file=sys.stderr)

    def test_each_vector_has_both_sides_and_stubs_are_untouched(self):
        h = hw()
        steps = {(v["id"], i) for v in h["vs"] for i in range(len(v["steps"]))}
        self.assertEqual({(o["id"], o["step"]) for o in h["py"]}, steps)
        self.assertEqual({(o["id"], o["step"]) for o in h["rs"]}, steps)
        self.assertEqual(h["ref"].stub_calls, [])   # the whole hand-written set (HandlerExecTest)


class MutationGeneratorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parents = vec.load_vectors(HW_PATH)

    def test_deterministic(self):
        a = gm.generate(self.parents, 7, 300)
        b = gm.generate(self.parents, 7, 300)
        self.assertEqual([vec.dump_vector(v) for v in a], [vec.dump_vector(v) for v in b])
        c = gm.generate(self.parents, 8, 300)
        self.assertNotEqual([vec.dump_vector(v) for v in a], [vec.dump_vector(v) for v in c])

    def test_every_operator_is_used(self):
        used = set()
        for v in gm.generate(self.parents, 11, 2000):
            used.update(v["provenance"]["ops"])
        self.assertEqual(set(gm.OPERATORS) - used, set())
        self.assertEqual(len(gm.OPERATORS), len(set(gm.OPERATORS)))

    def test_depth_bound(self):
        deepest = 0
        for v in gm.generate(self.parents, 13, 2000):
            for st in v["steps"]:
                deepest = max(deepest, vec.json_depth(vec.request_bytes(st)))
        self.assertLessEqual(deepest, 1000)

    def test_vector_shape(self):
        by_id = {p["id"]: p for p in self.parents}
        seen = set()
        for n, v in enumerate(gm.generate(self.parents, 5, 200)):
            self.assertEqual(v["id"], "mut-5-%d" % n)
            self.assertNotIn(v["id"], seen)
            seen.add(v["id"])
            self.assertEqual(v["source"], "mutated")
            self.assertEqual(set(v["provenance"]), {"parent", "mutator_seed", "ops"})
            self.assertEqual(v["provenance"]["mutator_seed"], 5)
            par = by_id[v["provenance"]["parent"]]
            for k in ("witness_id", "bound_key_id", "seed_hex", "initial"):
                self.assertEqual(v[k], par[k])
            self.assertTrue(vec.key_id_conforms(v["bound_key_id"]))
            self.assertTrue(set(v["provenance"]["ops"]) <= set(gm.OPERATORS))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.jsonl"
            p.write_text("".join(vec.dump_vector(v) for v in gm.generate(self.parents, 5, 200)), encoding="utf-8")
            self.assertEqual(len(vec.load_vectors(p)), 200)

    def test_sequence_operators_survive_huge_integers(self):
        import random
        big = adv(seq=int("9" * 4300), height=int("9" * 30), max_round=int("9" * 4300))
        for fn in (gm.seq_regression, gm.seq_conflict, gm.seq_replay):
            for i in range(200):
                out = fn(random.Random(i), [big])
                self.assertGreaterEqual(len(out), 2)

    def test_minimise_shrinks_while_the_predicate_holds(self):
        v = vector("m", [adv(), b"x" * 50 + b"NEEDLE" + b"y" * 50, adv(seq=9)])
        needle = lambda c: any(b"NEEDLE" in vec.request_bytes(s) for s in c["steps"])  # noqa: E731
        out = gm.minimise(v, needle)
        self.assertEqual(len(out["steps"]), 1)
        self.assertEqual(vec.request_bytes(out["steps"][0]), b"NEEDLE")
        self.assertEqual(len(v["steps"]), 3)   # the input is not modified

    def test_a_parent_longer_than_max_steps_is_mutated_as_a_prefix(self):
        long = vector("long", [adv(seq=i) for i in range(1, 20)])   # like a captured campaign vector
        vs = gm.generate([long], 3, 300)
        self.assertTrue(all(1 <= len(v["steps"]) <= gm.MAX_STEPS for v in vs))
        self.assertGreaterEqual(sum(1 for v in vs if v["provenance"]["ops"]), 270)   # not passed through whole
        firsts = [vec.request_bytes(v["steps"][0]) for v in vs if not v["provenance"]["ops"]]
        self.assertTrue(all(f == adv(seq=1) for f in firsts))   # a prefix: it starts where the parent does

    def test_minimise_keeps_a_case_that_cannot_shrink(self):
        v = vector("m", [adv()])
        self.assertEqual(gm.minimise(v, lambda c: c["steps"] == v["steps"]), v)


class ParityMutatedTest(unittest.TestCase):
    def test_20000_seeded_steps_agree(self):
        seed = int(os.environ.get("KERNEL_PARITY_SEED", "20261128"))
        steps = int(os.environ.get("KERNEL_PARITY_STEPS", "20000"))
        parents = rx.parent_vectors()
        self.assertLessEqual({v["id"] for v in vec.load_vectors(HW_PATH)}, {v["id"] for v in parents})
        self.assertLessEqual({v["id"] for v in captured()["vs"]}, {v["id"] for v in parents})   # Task 8
        self.assertGreaterEqual(len(parents), 73 + len(captured()["vs"]))
        t0 = time.time()
        ref = reference()
        res = rx.run_steps(parents, seed, steps, ref, cmp.rust_binary())
        r = res.report
        elapsed = time.time() - t0
        total = sum(res.outcomes.values())
        print("mutated python-%s: seed=%d vectors=%d compared=%d out_of_scope=%d excluded=%d "
              "bad_exclusions=%d disagreements=%d signatures_checked=%d libcrypto_checked=%d seconds=%.1f\n"
              "  outcomes=%s\n  operators=%s" % (
                  sys.version.split()[0], seed, res.vectors, r.compared, r.out_of_scope, len(r.excluded),
                  len(r.bad_exclusions), len(r.disagreements), res.sig_checked, res.sig_libcrypto, elapsed,
                  json.dumps(res.outcomes, sort_keys=True), json.dumps(res.op_counts, sort_keys=True)), file=sys.stderr)
        if res.failed:
            self.fail(rx.failure_message(res, seed))
        self.assertGreaterEqual(r.compared, steps)
        self.assertEqual(total, r.compared)
        self.assertEqual(ref.stub_calls, [])
        self.assertEqual(res.sig_checked, res.outcomes["receipt"])
        self.assertLessEqual(res.sig_libcrypto, res.sig_checked)
        for kind in ("receipt", "refusal", "silence"):
            self.assertGreaterEqual(res.outcomes.get(kind, 0) * 20, r.compared,
                                    "%s is under 5%% of compared steps: %s" % (kind, res.outcomes))
        self.assertEqual(set(gm.OPERATORS) - set(res.op_counts), set())


CAP_PATH = REPO / "verification" / "kernel_parity" / "vectors" / "captured.jsonl.gz"
VEC_README = REPO / "verification" / "kernel_parity" / "vectors" / "README.md"
CAMPAIGNS = ("C1", "C2", "C3", "C4")
MAX_SHOWN = 5
_CAPTURED: dict = {}


def captured():
    """Captured vectors (spec 5.5 item 2) with both sides' observations, computed once per process."""
    if not _CAPTURED:
        import gzip
        raw = CAP_PATH.read_bytes()
        vs = vec.load_vectors(CAP_PATH)
        ref = reference()
        py = [o for v in vs for o in ref.run_vector(v)]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "captured.jsonl"   # the Rust runner reads plain JSON lines
            p.write_bytes(gzip.decompress(raw))
            rs = cmp.run_rust(cmp.rust_binary(), p)
        by_id = {v["id"]: v for v in vs}
        _CAPTURED.update(raw=raw, vs=vs, by_id=by_id, py=py, rs=rs, ref=ref, report=cmp.compare(py, rs, by_id))
    return _CAPTURED


def _capture_module():
    import capture
    return capture


class CapturedFileTest(unittest.TestCase):
    def test_every_vector_is_a_captured_exchange_under_the_rigs_test_seed(self):
        m = captured()["ref"].module
        seeds = m.Ed25519Keyring(("wit1", "wit2", "wit3", "wit4"), domain_seed="woven-p5-wit-ed25519")._seeds
        seen = set()
        for v in captured()["vs"]:
            prov = v["provenance"]
            self.assertEqual(v["source"], "captured", v["id"])
            self.assertEqual(set(prov), {"campaign", "rig_index", "ordered"}, v["id"])
            self.assertIn(prov["campaign"], CAMPAIGNS, v["id"])
            self.assertEqual(prov["rig_index"], CAMPAIGNS.index(prov["campaign"]), v["id"])
            self.assertIsInstance(prov["ordered"], bool, v["id"])
            self.assertIsNone(v["initial"], v["id"])   # fresh witness databases
            self.assertTrue(vec.key_id_conforms(v["bound_key_id"]), v["id"])   # D1 (the loader also checks)
            self.assertEqual(v["seed_hex"], seeds[v["witness_id"]].hex(), v["id"])   # the rig's test seed
            self.assertEqual(v["id"], "cap-%s-%s-%s" % (prov["campaign"], v["witness_id"], v["bound_key_id"]))
            key = (prov["campaign"], v["witness_id"], v["bound_key_id"])
            self.assertNotIn(key, seen)   # one vector per (rig, witness, validator)
            seen.add(key)
            self.assertGreater(len(v["steps"]), 0, v["id"])
            for i, st in enumerate(v["steps"]):
                self.assertEqual(set(st), {"request_b64", "expected_response_b64"}, (v["id"], i))
                base64.b64decode(st["expected_response_b64"], validate=True)

    def test_the_gzip_header_has_no_timestamp_and_the_readme_matches_the_file(self):
        cap = _capture_module()
        raw = captured()["raw"]
        self.assertEqual(raw[:3], b"\x1f\x8b\x08")
        self.assertEqual(raw[3] & 0x08, 0)   # no file name
        self.assertEqual(raw[4:8], b"\x00\x00\x00\x00")   # mtime=0
        stats = cap.stats(captured()["vs"], captured()["py"])
        self.assertEqual(VEC_README.read_text(encoding="utf-8"), cap.render_readme(raw, stats))
        self.assertIn(hashlib.sha256(raw).hexdigest(), VEC_README.read_text(encoding="utf-8"))
        if len(raw) > 5 * 1024 * 1024:
            print("captured.jsonl.gz is %d bytes (over 5 MB)" % len(raw), file=sys.stderr)


class CapturedReplayTest(unittest.TestCase):
    def test_the_adapter_reproduces_the_real_daemons_replies(self):
        """For every ordered vector, each step's adapter reply equals the real daemon's reply, byte for
        byte. In scope: response_line_b64 (silence is ""). Out of scope (PING, QUERY with the bound key):
        reference_reply_b64, the bytes the pinned handler sent. A PING reply carries ssock.version():
        the adapter's stand-in says "TLSv1.3", and the real reply must say exactly that (both legs of
        the recording proxy are TLS 1.3 minimum, and TLS 1.3 is the highest version)."""
        c = captured()
        obs_ = {(o["id"], o["step"]): o for o in c["py"]}
        checked = {"in_scope": 0, "ping": 0, "query": 0}
        bad = []
        ordered = [v for v in c["vs"] if v["provenance"]["ordered"]]
        for v in ordered:
            for i, st in enumerate(v["steps"]):
                o = obs_[(v["id"], i)]
                want = st["expected_response_b64"]
                if o["outcome"] == "out_of_scope":
                    self.assertIn(o["branch"], ("ping", "query"), (v["id"], i))
                    if o["branch"] == "ping":
                        tls = json.loads(base64.b64decode(want))["tls"] if want else None
                        if tls != "TLSv1.3":
                            bad.append((v, i, "ping tls %r" % (tls,), o["reference_reply_b64"], want))
                            continue
                    got = o["reference_reply_b64"] or ""
                    checked[o["branch"]] += 1
                else:
                    got = o["response_line_b64"] or ""
                    checked["in_scope"] += 1
                if got != want:
                    bad.append((v, i, o["outcome"], got, want))
        msgs = ["REPLY MISMATCH %s step %d (%s)\n  adapter: %r\n  daemon:  %r\n  vector: %s" % (
            v["id"], i, what, base64.b64decode(got or ""), base64.b64decode(want or ""), vec.dump_vector(v).rstrip())
            for v, i, what, got, want in bad[:MAX_SHOWN]]
        self.assertEqual(len(bad), 0, "%d mismatches\n%s" % (len(bad), "\n".join(msgs)))
        self.assertGreater(checked["in_scope"], 0)
        self.assertEqual(c["ref"].stub_calls, [])
        print("captured replay python-%s: ordered vectors=%d of %d, steps checked in scope=%d ping=%d query=%d" % (
            sys.version.split()[0], len(ordered), len(c["vs"]), checked["in_scope"], checked["ping"],
            checked["query"]), file=sys.stderr)


class ParityCapturedTest(unittest.TestCase):
    def test_python_and_rust_agree_on_captured_requests(self):
        c = captured()
        r = c["report"]
        failures = r.disagreements + r.bad_exclusions
        msgs = [cmp.format_failure(d, c["by_id"][d["id"]]) for d in failures[:MAX_SHOWN]]
        self.assertEqual((len(r.disagreements), len(r.bad_exclusions)), (0, 0),
                         "%d disagreements, %d bad exclusions\n%s" % (len(r.disagreements), len(r.bad_exclusions),
                                                                       "\n".join(msgs)))
        self.assertEqual((r.compared, r.out_of_scope), (1368, 292))   # pinned, as for the hand-written set
        self.assertEqual({v["provenance"]["campaign"] for v in c["vs"]}, set(CAMPAIGNS))
        steps = sum(len(v["steps"]) for v in c["vs"])
        self.assertEqual(r.compared + r.out_of_scope + len(r.excluded), steps)
        self.assertEqual(c["ref"].stub_calls, [])
        print("captured parity python-%s: vectors=%d steps=%d compared=%d out_of_scope=%d excluded=%d "
              "bad_exclusions=%d disagreements=%d unordered_vectors=%d" % (
                  sys.version.split()[0], len(c["vs"]), steps, r.compared, r.out_of_scope, len(r.excluded),
                  len(r.bad_exclusions), len(r.disagreements),
                  sum(1 for v in c["vs"] if not v["provenance"]["ordered"])), file=sys.stderr)

    def test_every_captured_receipt_is_signed_identically_by_both_backends_and_rust(self):
        """Spec 5.7 item 5: on every captured receipt, pure == libcrypto (when present) == sig_hex == Rust's."""
        c = captured()
        bad, checked, with_libcrypto = captured_sig_problems(c["py"], c["rs"])
        self.assertEqual(bad, [], "\n".join(bad[:MAX_SHOWN]))
        self.assertGreater(checked, 0, "no captured receipts: nothing was signed")
        print("captured signatures python-%s: receipts=%d libcrypto_checked=%d" % (
            sys.version.split()[0], checked, with_libcrypto), file=sys.stderr)

    def test_the_signature_check_bites(self):
        c = captured()
        receipt = next(o for o in c["py"] if o["outcome"] == "receipt")
        for key in ("pure_sig", "libcrypto_sig"):
            if key == "libcrypto_sig" and receipt["env"]["libcrypto_sig"] is None:
                continue
            tampered = dict(receipt, env=dict(receipt["env"], **{key: "00" * 64}))
            bad, _, _ = captured_sig_problems([tampered], c["rs"])
            self.assertEqual(len(bad), 1, key)
        rs = [dict(o, sig_hex="00" * 64) if (o["id"], o["step"]) == (receipt["id"], receipt["step"]) else o
              for o in c["rs"]]
        self.assertEqual(len(captured_sig_problems([receipt], rs)[0]), 1)
        rs = [o for o in c["rs"] if (o["id"], o["step"]) != (receipt["id"], receipt["step"])]
        self.assertEqual(len(captured_sig_problems([receipt], rs)[0]), 1)
        self.assertEqual(captured_sig_problems([], c["rs"])[1], 0)


def captured_sig_problems(py, rs):
    """Every Python receipt needs a Rust receipt, and its four signatures must be one value.
    Returns (problems, receipts checked, receipts with a libcrypto signature)."""
    rmap = {(o["id"], o["step"]): o for o in rs}
    bad, checked, with_libcrypto = [], 0, 0
    for p in py:
        if p["outcome"] != "receipt":
            continue
        checked += 1
        r = rmap.get((p["id"], p["step"]))
        if r is None or r["outcome"] != "receipt" or not r.get("sig_hex"):
            bad.append("%s step %d: no Rust receipt (%r)" % (p["id"], p["step"], r and r["outcome"]))
            continue
        env = p["env"]
        sigs = [p["sig_hex"], env["pure_sig"], r["sig_hex"]]
        if env["libcrypto_sig"] is not None:
            sigs.append(env["libcrypto_sig"])
            with_libcrypto += 1
        if len(set(sigs)) != 1:
            bad.append("%s step %d: signatures differ %r" % (p["id"], p["step"], sigs))
    return bad, checked, with_libcrypto


class CaptureOrderingTest(unittest.TestCase):
    def test_steps_follow_start_time_and_an_overlap_marks_the_pair_unordered(self):
        cap = _capture_module()
        X = cap.Exchange
        recs = [X(0, "wit1", "w1", 2.0, 3.0, b"b\n", b""), X(0, "wit1", "w1", 0.0, 1.0, b"a\n", b"r\n"),
                X(1, "wit2", "e1", 0.0, 2.0, b"c\n", b""), X(1, "wit2", "e1", 1.0, 3.0, b"d\n", b""),
                X(1, "wit2", "e2", 0.0, 1.0, b"e\n", b"")]
        seeds = {(0, "wit1"): "11" * 32, (1, "wit2"): "22" * 32}
        vs = {v["id"]: v for v in cap.build_vectors(recs, seeds)}
        self.assertEqual(sorted(vs), ["cap-C1-wit1-w1", "cap-C2-wit2-e1", "cap-C2-wit2-e2"])
        a = vs["cap-C1-wit1-w1"]
        self.assertEqual([vec.request_bytes(s) for s in a["steps"]], [b"a\n", b"b\n"])
        self.assertEqual([s["expected_response_b64"] for s in a["steps"]], [b64(b"r\n"), ""])
        self.assertEqual(a["provenance"], {"campaign": "C1", "rig_index": 0, "ordered": True})
        self.assertEqual((a["seed_hex"], a["initial"], a["source"]), ("11" * 32, None, "captured"))
        self.assertFalse(vs["cap-C2-wit2-e1"]["provenance"]["ordered"])
        self.assertTrue(vs["cap-C2-wit2-e2"]["provenance"]["ordered"])
        with self.assertRaises(ValueError):   # D1: a bound key the loader would refuse is not written
            cap.build_vectors([X(0, "wit1", "True", 0.0, 1.0, b"x", b"")], seeds)


class RecordingProxyTest(unittest.TestCase):
    """The proxy against real witness daemons of a small rig (validators v1 and v2)."""

    @classmethod
    def setUpClass(cls):
        cls.cap = _capture_module()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.m = ra.load_reference(RUNNER)
        cls.rig = cls.m.TestnetRig(Path(cls.tmp.name) / "rig", ("v1", "v2"))
        try:
            cls.rig.start_witnesses()
        except BaseException:
            cls.rig.stop_all()
            cls.tmp.cleanup()
            raise
        cls.pin_to_vid = {cls.rig.pki.validator_certs[v][2]: v for v in ("v1", "v2")}

    @classmethod
    def tearDownClass(cls):
        cls.rig.stop_all()
        cls.tmp.cleanup()

    def proxy(self, upstream_w="wit1"):
        p = self.cap.RecordingProxy("wit1", self.m._free_port(), self.rig.wit_ports[upstream_w], self.rig.pki,
                                    self.pin_to_vid, rig_index=7)
        self.addCleanup(p.close)
        return p

    def client(self, vid, port):
        key, crt, _ = self.rig.pki.validator_certs[vid]
        ep = self.m.WitnessEndpoint(witness_id="wit1", host="127.0.0.1", port=port, ed25519_pub_hex="00" * 32,
                                    tls_cert_sha256=self.rig.pki.witness_certs["wit1"][2])
        return self.m.PinnedMTLSWitnessClient((ep,), self.rig.pki.ca_crt, crt, key), ep

    def raw_tls(self, vid, port):
        import socket
        import ssl
        key, crt, _ = self.rig.pki.validator_certs[vid]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.load_verify_locations(cafile=str(self.rig.pki.ca_crt))
        ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        return ctx.wrap_socket(raw)

    @staticmethod
    def read_all(s):
        """The reply bytes, up to end of stream or a TLS or socket error."""
        out = b""
        while True:
            try:
                chunk = s.recv(4096)
            except OSError:
                return out
            if not chunk:
                return out
            out += chunk

    def exchange(self, vid, port, payload, end):
        """Send payload, end the stream as `end` says ("" keeps it open), read the reply."""
        import socket
        import ssl
        with self.raw_tls(vid, port) as s:
            s.sendall(payload)
            if end == "eof":
                socket.socket.shutdown(s, socket.SHUT_WR)   # a TCP FIN without close_notify
            elif end == "close_notify":
                s.setblocking(False)
                try:
                    s.unwrap()
                except ssl.SSLWantReadError:
                    pass
                s.setblocking(True)
                s.settimeout(5)
            return self.read_all(s)

    def test_each_client_is_forwarded_under_its_own_identity(self):
        p = self.proxy()
        sent = []
        replies = []
        for vid, key in (("v2", "v2"), ("v1", "v2"), ("v1", "v1")):
            cli, ep = self.client(vid, p.listen_port)
            payload = {"op": "ADVANCE", "v": 2, "key_id": key, "height": 1, "seq": 1, "max_round": 0,
                       "lock_round": -1, "lock_val": "Nil", "op_digest": DIGEST}
            sent.append((json.dumps(payload) + "\n").encode())
            replies.append(cli._exchange(ep, payload))
        p.close()
        self.assertTrue(json.loads(replies[0])["ok"])   # v2's key under v2's own certificate: a receipt
        self.assertEqual(json.loads(replies[1]), {"ok": False, "error": "cross_validator_spoof_refused"})
        self.assertTrue(json.loads(replies[2])["ok"])
        recs = sorted(p.records, key=lambda r: r.t_start)
        self.assertEqual([(r.rig_index, r.witness_id, r.vid) for r in recs],
                         [(7, "wit1", "v2"), (7, "wit1", "v1"), (7, "wit1", "v1")])
        self.assertEqual([r.request_bytes for r in recs], sent)
        self.assertEqual([r.response_bytes for r in recs], replies)
        self.assertTrue(all(r.t_start <= r.t_end for r in recs))
        self.assertEqual((p.errors, p.handshake_failures), ([], 0))

    def test_raw_bytes_and_each_end_of_stream_reach_the_daemon_unchanged(self):
        """Through the proxy, the daemon answers exactly as it answers a direct connection, for raw
        bytes and for each way a client can end its stream before the newline."""
        p = self.proxy()
        ping = b'{"ok": true, "witness_id": "wit1", "tls": "TLSv1.3"}\n'
        cases = [
            ("v1", b'{ "op" :"PING",\t"x":[1, 2.50]}  \n', "", ping),
            ("v2", b'{"op":"PING"}', "close_notify", ping),   # the daemon parses what it has at end of stream
            ("v2", b'{"op":"PI', "close_notify", b""),        # truncated: silence
            ("v2", b'{"op":"PING"}', "eof", b""),             # FIN without close_notify: the daemon's TLS fails
        ]
        for vid, payload, end, want in cases:
            direct = self.exchange(vid, self.rig.wit_ports["wit1"], payload, end)
            proxied = self.exchange(vid, p.listen_port, payload, end)
            self.assertEqual((direct, proxied), (want, want), (payload, end))
        deadline = time.time() + 5
        while len(p.records) < len(cases) and time.time() < deadline:
            time.sleep(0.02)
        p.close()
        recs = sorted(p.records, key=lambda r: r.t_start)
        self.assertEqual([(r.vid, r.request_bytes, r.response_bytes, r.client_end) for r in recs],
                         [(vid, payload, want, end) for vid, payload, end, want in cases])
        self.assertEqual((p.errors, p.handshake_failures), ([], 0))
        # The adapter's stand-in ends every stream cleanly, as close_notify does.
        o = reference().run_vector(vector("hc", [c[1] for c in cases[:3]], bound_key_id="v2"))
        self.assertEqual([x["reference_reply_b64"] for x in o], [b64(ping), b64(ping), None])

    def test_a_wrong_upstream_pin_or_an_unknown_client_forwards_nothing(self):
        p = self.proxy(upstream_w="wit2")   # wit2's certificate is not wit1's pin
        cli, ep = self.client("v1", p.listen_port)
        self.assertIsNone(cli._exchange(ep, {"op": "PING"}))
        p.close()
        self.assertEqual(p.records, [])
        self.assertEqual(len(p.errors), 1)
        self.assertIn("pin", p.errors[0])
        q = self.proxy()
        key, crt, _ = self.rig.pki.witness_certs["wit3"]   # signed by the CA, but no validator's
        ep = self.m.WitnessEndpoint(witness_id="wit1", host="127.0.0.1", port=q.listen_port,
                                    ed25519_pub_hex="00" * 32, tls_cert_sha256=self.rig.pki.witness_certs["wit1"][2])
        cli = self.m.PinnedMTLSWitnessClient((ep,), self.rig.pki.ca_crt, crt, key)
        self.assertIsNone(cli._exchange(ep, {"op": "PING"}))
        q.close()
        self.assertEqual(q.records, [])
        self.assertEqual(len(q.errors), 1)
        self.assertIn("client", q.errors[0])

    def test_close_stops_the_listener_and_its_threads(self):
        import socket
        import threading
        before = threading.active_count()
        p = self.proxy()
        cli, ep = self.client("v1", p.listen_port)
        self.assertIsNotNone(cli._exchange(ep, {"op": "PING"}))
        p.close()
        p.close()   # idempotent
        self.assertEqual(threading.active_count(), before)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", p.listen_port), timeout=1).close()


class MutatedFailurePathTest(unittest.TestCase):
    """The harness must fail loudly, with the seed and the vector line, and must end."""
    SEED, BATCH = 4242, 100

    @classmethod
    def setUpClass(cls):
        cls.parents = vec.load_vectors(HW_PATH)
        cls.ref = reference()
        cls.real = staticmethod(cmp.run_rust)
        cls.target = gm.generate(cls.parents, cls.SEED, cls.BATCH)[37]

    def run_with(self, fake, steps=150, **kw):
        old = cmp.run_rust
        cmp.run_rust = fake
        t0 = time.time()
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                res = rx.run_steps(self.parents, self.SEED, steps, self.ref, cmp.rust_binary(),
                                   batch_vectors=self.BATCH, **kw)
        finally:
            cmp.run_rust = old
        self.assertLess(time.time() - t0, 120)
        return res

    def test_a_rust_crash_names_the_seed_and_the_vector(self):
        real = self.real

        def fake(binary, path):
            if any(v["id"] == self.target["id"] for v in vec.load_vectors(path)):
                raise RuntimeError("woven-diff exited 101: panicked")
            return real(binary, path)
        res = self.run_with(fake)
        msg = rx.failure_message(res, self.SEED)
        self.assertTrue(msg.startswith("seed=%d" % self.SEED), msg)
        self.assertIn(vec.dump_vector(self.target).rstrip(), msg)
        self.assertTrue(res.failed)

    def test_a_batch_with_nothing_compared_stops(self):
        real = self.real

        def fake(binary, path):
            out = real(binary, path)
            for o in out:
                o.update(outcome="excluded", error="depth_cap")
            return out
        res = self.run_with(fake)
        self.assertEqual(res.batches, 1)
        self.assertTrue(res.failed)
        self.assertIn("compared 0 steps", rx.failure_message(res, self.SEED))

    def test_a_clean_empty_batch_stops(self):
        old = cmp.compare
        cmp.compare = lambda py, rs, by_id: cmp.Report()
        try:
            res = self.run_with(self.real)
        finally:
            cmp.compare = old
        self.assertEqual(res.batches, 1)
        self.assertIn("compared 0 steps", rx.failure_message(res, self.SEED))

    def test_a_corrupted_field_is_reported_minimised_within_budget(self):
        real = self.real

        def fake(binary, path):
            out = real(binary, path)
            for o in out:
                if o["outcome"] == "refusal":
                    o["error"] = "zzz"
            return out
        res = self.run_with(fake, minimise_calls=60, minimise_seconds=3)
        msg = rx.failure_message(res, self.SEED)
        self.assertTrue(msg.startswith("seed=%d" % self.SEED), msg)
        self.assertIn("DISAGREEMENT", msg)
        self.assertEqual(msg.count("minimised: "), min(5, len(res.minimised)))
        self.assertGreaterEqual(len(res.minimised), 1)
        self.assertEqual(res.batches, 1)   # stops after the first batch with failures
        for d, small in res.minimised:
            self.assertEqual(d["field"], "error")
            self.assertLessEqual(len(small["steps"]), len(res.by_id[d["id"]]["steps"]))

    def test_an_unexpected_observation_is_reported_not_a_keyerror(self):
        real = self.real

        def fake(binary, path):
            out = real(binary, path)
            out.append(dict(out[0], id="not-in-batch"))
            return out
        res = self.run_with(fake)
        msg = rx.failure_message(res, self.SEED)
        self.assertIn("not-in-batch", msg)
        self.assertIn("id not among this batch's vectors", msg)

    def test_minimise_returns_within_its_budget_on_a_large_vector(self):
        v = vector("big", [b"a" * 70000])
        t0 = time.time()
        out = gm.minimise(v, lambda c: True, max_calls=10 ** 9, max_seconds=1.0)
        self.assertLess(time.time() - t0, 3.0)
        self.assertLess(len(vec.request_bytes(out["steps"][0])), 70000)
        t0 = time.time()
        gm.minimise(v, lambda c: True, max_calls=0, max_seconds=0)
        self.assertLess(time.time() - t0, 2.0)

    def test_the_raw_vector_line_is_printed_before_minimising_starts(self):
        real = self.real
        seen = {}

        def fake(binary, path):
            out = real(binary, path)
            for o in out:
                if o["outcome"] == "refusal":
                    o["error"] = "zzz"
            return out

        def spy(vector, still_fails, **kw):
            seen.setdefault("stderr", buf.getvalue())
            seen.setdefault("ids", vector["id"])
            return vector
        buf = io.StringIO()
        old_rust, old_min = cmp.run_rust, gm.minimise
        cmp.run_rust, gm.minimise = fake, spy
        try:
            with contextlib.redirect_stderr(buf):
                res = rx.run_steps(self.parents, self.SEED, 150, self.ref, cmp.rust_binary(), batch_vectors=self.BATCH)
        finally:
            cmp.run_rust, gm.minimise = old_rust, old_min
        d, _ = res.minimised[0]
        self.assertIn("DISAGREEMENT " + d["id"], seen["stderr"])
        self.assertIn(vec.dump_vector(res.by_id[d["id"]]).rstrip(), seen["stderr"])

    def test_a_rust_receipt_without_sig_hex_is_a_signature_error(self):
        real = self.real
        hit = {}

        def fake(binary, path):
            out = real(binary, path)
            for o in out:
                if o["outcome"] == "receipt" and not hit:
                    hit["id"] = o["id"]
                    del o["sig_hex"]
            return out
        res = self.run_with(fake, minimise_calls=5, minimise_seconds=1)
        self.assertTrue(any("signature error at %s" % hit["id"] in e and "no sig_hex" in e for e in res.errors), res.errors)

    def test_malformed_rust_output_with_exit_zero_is_reported_like_a_crash(self):
        with tempfile.TemporaryDirectory() as d:
            w = Path(d) / "wrap.sh"
            w.write_text('#!/bin/sh\nif grep -q \'"%s"\' "$1"; then echo "this is not json"; exit 0; fi\nexec %s "$@"\n'
                         % (self.target["id"], cmp.rust_binary()))
            w.chmod(0o755)
            with contextlib.redirect_stderr(io.StringIO()):
                res = rx.run_steps(self.parents, self.SEED, 150, self.ref, w, batch_vectors=self.BATCH)
        msg = rx.failure_message(res, self.SEED)
        self.assertTrue(msg.startswith("seed=%d" % self.SEED), msg)
        self.assertIn("not JSON", msg)
        self.assertIn("mutator_seed=%d" % self.SEED, msg)
        self.assertIn(vec.dump_vector(self.target).rstrip(), msg)

    def test_run_rust_names_the_bad_line(self):
        with tempfile.TemporaryDirectory() as d:
            w = Path(d) / "wrap.sh"
            w.write_text('#!/bin/sh\necho \'{"a":1}\'\necho oops\n')
            w.chmod(0o755)
            with self.assertRaises(RuntimeError) as cm:
                cmp.run_rust(w, Path(d) / "x.jsonl")
        self.assertIn("line 2", str(cm.exception))

    def test_minimise_obeys_its_budget_and_returns_best_so_far(self):
        v = vector("m", [b"x" * 400 + b"NEEDLE"])
        calls = []

        def pred(c):
            calls.append(1)
            return b"NEEDLE" in vec.request_bytes(c["steps"][0])
        out = gm.minimise(v, pred, max_calls=5)
        self.assertEqual(len(calls), 5)
        self.assertIn(b"NEEDLE", vec.request_bytes(out["steps"][0]))
        out = gm.minimise(v, pred, max_seconds=0)
        self.assertEqual(out, v)


class DepthTest(unittest.TestCase):
    def test_999_1000_1001(self):
        h = hw()
        for vid in ("hw-depth-999", "hw-depth-1000"):
            self.assertEqual((obs("py", vid)["outcome"], obs("rs", vid)["outcome"]), ("receipt", "receipt"), vid)
        self.assertEqual(obs("py", "hw-depth-1001")["outcome"], "receipt")
        self.assertEqual(obs("py", "hw-recursion-12000")["outcome"], "silence")
        self.assertEqual(obs("py", "hw-recursion-12000")["escaped"], "RecursionError")
        ex = {(e["id"], e["step"]) for e in h["report"].excluded}
        for vid in ("hw-depth-1001", "hw-recursion-12000"):
            self.assertEqual(obs("rs", vid)["outcome"], "excluded", vid)
            self.assertIn((vid, 0), ex)
        self.assertEqual(len(ex), 2)


class SigningTest(unittest.TestCase):
    def test_backends_and_rust_sign_identically(self):
        h = hw()
        n = n_lib = 0
        for o in h["py"]:
            if o["outcome"] != "receipt":
                continue
            n += 1
            rs = obs("rs", o["id"], o["step"])
            self.assertEqual(o["env"]["pure_sig"], o["sig_hex"], o["id"])
            if rs["outcome"] == "excluded":   # D2: Rust signs nothing above the depth cap
                n -= 1
                continue
            self.assertEqual(o["sig_hex"], rs["sig_hex"], o["id"])
            if o["env"]["libcrypto_sig"] is not None:
                self.assertEqual(o["env"]["libcrypto_sig"], o["sig_hex"], o["id"])
                n_lib += 1
        self.assertGreater(n, 10)
        print("hand-written signatures python-%s: receipts=%d libcrypto_checked=%d libcrypto=%s" % (
            sys.version.split()[0], n, n_lib, h["py"][0]["env"].get("libcrypto")), file=sys.stderr)

    def test_the_mutated_signature_check_counts_libcrypto_presence(self):
        receipt = next(o for o in hw()["py"] if o["outcome"] == "receipt" and o["env"]["libcrypto_sig"] is not None)
        rust = dict(receipt)
        without = dict(receipt, step=1, env=dict(receipt["env"], libcrypto_sig=None))
        res = rx.Result()
        rx._check_signatures([receipt, without], [rust, dict(rust, step=1)], res)
        self.assertEqual((res.sig_checked, res.sig_libcrypto, res.errors), (2, 1, []))
        res = rx.Result()
        rx._check_signatures([dict(receipt, env=dict(receipt["env"], libcrypto_sig="00" * 64))], [rust], res)
        self.assertEqual((res.sig_checked, res.sig_libcrypto, len(res.errors)), (1, 1, 1))


def _o(oid="x", step=0, outcome="receipt", **kw):
    d = {"id": oid, "step": step, "outcome": outcome, "error": None, "watermark_after": GOLD_STATE,
         "signed_body_b64": "Ym9keQ==", "sig_hex": "aa", "response_line_b64": "bGluZQ=="}
    d.update(kw)
    return d


class ComparatorSelfTest(unittest.TestCase):
    V = {"x": vector("x", [adv()])}

    def test_equal_sides_agree(self):
        r = cmp.compare([_o()], [_o(impl="rust")], self.V)
        self.assertEqual((r.compared, r.out_of_scope, r.excluded, r.bad_exclusions, r.disagreements),
                         (1, 0, [], [], []))

    def test_each_field_change_is_reported(self):
        changes = {"outcome": "refusal", "error": "bad_request", "watermark_after": None,
                   "signed_body_b64": "eA==", "sig_hex": "bb", "response_line_b64": "eA=="}
        self.assertEqual(tuple(changes), cmp.FIELDS)
        for f, val in changes.items():
            r = cmp.compare([_o()], [_o(**{f: val})], self.V)
            self.assertEqual([d["field"] for d in r.disagreements], [f], f)

    def test_watermarks_are_compared_as_canonical_bytes(self):
        """1 == True == 1.0 in Python; a watermark of height true is not a watermark of height 1."""
        for other in (True, 1.0):
            r = cmp.compare([_o()], [_o(watermark_after=dict(GOLD_STATE, height=other))], self.V)
            self.assertEqual([d["field"] for d in r.disagreements], ["watermark_after"], other)
        reordered = dict(reversed(list(GOLD_STATE.items())))   # key order is not a difference
        self.assertEqual(cmp.compare([_o()], [_o(watermark_after=reordered)], self.V).disagreements, [])

    def test_a_refusal_never_equals_silence(self):
        r = cmp.compare([_o(outcome="silence", signed_body_b64=None, sig_hex=None, response_line_b64=None)],
                        [_o(outcome="refusal", error="bad_request", signed_body_b64=None, sig_hex=None,
                            response_line_b64="eA==")], self.V)
        self.assertIn("outcome", [d["field"] for d in r.disagreements])

    def test_a_missing_step_is_reported(self):
        v = {"x": vector("x", [adv(), adv()])}
        r = cmp.compare([_o(step=0), _o(step=1)], [_o(step=0)], v)
        self.assertEqual([(d["step"], d["field"]) for d in r.disagreements], [(1, "missing")])
        r = cmp.compare([_o(step=0)], [_o(step=0), _o(step=1)], v)
        self.assertEqual([(d["step"], d["field"]) for d in r.disagreements], [(1, "missing")])

    def test_excluded_needs_depth_over_1000(self):
        deep = {"x": vector("x", [b"[" * 1001 + b"]" * 1001 + b"\n"])}
        ex = _o(outcome="excluded", error="depth_cap")
        r = cmp.compare([_o(outcome="silence")], [ex], deep)
        self.assertEqual((len(r.excluded), r.bad_exclusions, r.disagreements, r.compared), (1, [], [], 0))
        self.assertEqual(r.excluded[0]["python"]["outcome"], "silence")
        shallow = {"x": vector("x", [b"[[[]]]\n"])}
        r = cmp.compare([_o(outcome="silence")], [ex], shallow)
        self.assertEqual((len(r.bad_exclusions), r.excluded, r.compared), (1, [], 0))

    def test_one_sided_out_of_scope_is_reported(self):
        oos = _o(outcome="out_of_scope", signed_body_b64=None, sig_hex=None, response_line_b64=None)
        for py, rs in ((oos, _o()), (_o(), oos)):
            r = cmp.compare([py], [rs], self.V)
            self.assertEqual([d["field"] for d in r.disagreements], ["outcome"])
            self.assertEqual(r.out_of_scope, 0)
        r = cmp.compare([oos], [dict(oos)], self.V)
        self.assertEqual((r.out_of_scope, r.compared, r.disagreements), (1, 0, []))

    def test_empty_input_and_vacuous_paths_fail(self):
        with self.assertRaises(cmp.CompareError):
            cmp.compare([], [], {})
        with self.assertRaises(cmp.CompareError):
            cmp.compare([_o()], [_o()], {})
        v2 = {"x": vector("x", [adv(), adv()])}   # step 1 missing on BOTH sides
        r = cmp.compare([_o(step=0)], [_o(step=0)], v2)
        self.assertEqual([(d["step"], d["field"]) for d in r.disagreements], [(1, "missing")])
        r = cmp.compare([_o(), _o(oid="zz")], [_o()], self.V)   # unexpected observation
        self.assertIn("unexpected", [d["field"] for d in r.disagreements])

    def test_duplicate_observations_are_rejected(self):
        for py, rs in (([_o(), _o()], [_o()]), ([_o()], [_o(), _o()])):
            with self.assertRaises(cmp.CompareError):
                cmp.compare(py, rs, self.V)

    def test_a_field_absent_on_both_sides_is_reported(self):
        a, b = _o(), _o()
        del a["sig_hex"], b["sig_hex"]
        r = cmp.compare([a], [b], self.V)
        self.assertEqual([d["field"] for d in r.disagreements], ["sig_hex"])

    def test_exclusion_needs_the_depth_cap_error(self):
        deep = {"x": vector("x", [b"[" * 1001 + b"]" * 1001 + b"\n"])}
        r = cmp.compare([_o(outcome="silence")], [_o(outcome="excluded", error="other")], deep)
        self.assertEqual((len(r.bad_exclusions), r.excluded), (1, []))

    def test_depth_only_in_an_unread_tail_is_a_bad_exclusion(self):
        head = b"{}" + b" " * 4093 + b"\n"
        self.assertEqual(len(head), 4096)
        tail = {"x": vector("x", [head + b"[" * 1001 + b"]" * 1001])}
        ex = _o(outcome="excluded", error="depth_cap")
        r = cmp.compare([_o(outcome="silence")], [ex], tail)
        self.assertEqual((len(r.bad_exclusions), r.excluded), (1, []))
        # but depth inside the 65,536 bytes read counts
        inside = {"x": vector("x", [b"[" * 1001 + b"]" * 1001 + b" " * 5000 + b"\n"])}
        r = cmp.compare([_o(outcome="silence")], [ex], inside)
        self.assertEqual((len(r.excluded), r.bad_exclusions), (1, []))

    def test_20000_single_step_vectors_compare_fast(self):
        import time
        n = 20000
        vs = {f"v{i}": vector(f"v{i}", [adv()]) for i in range(n)}
        po = [_o(oid=f"v{i}") for i in range(n)]
        ro = [_o(oid=f"v{i}") for i in range(n)]
        t = time.perf_counter()
        r = cmp.compare(po, ro, vs)
        dt = time.perf_counter() - t
        print("compare 20000 single-step vectors: %.2fs" % dt, file=sys.stderr)
        self.assertEqual((r.compared, r.disagreements), (n, []))
        self.assertLess(dt, 5.0)

    def test_read_rule(self):
        self.assertEqual(cmp.read_buffer(b""), b"")
        self.assertEqual(cmp.read_buffer(b"a" * 4095 + b"\nzz"), b"a" * 4095 + b"\n")
        self.assertEqual(cmp.read_buffer(b"ab\ncd"), b"ab\ncd")
        self.assertEqual(len(cmp.read_buffer(b"a" * 70000)), 65536)

    def test_format_failure_carries_provenance_and_the_vector(self):
        v = vector("x", [adv()], provenance={"note": "n", "mutator_seed": 77})
        r = cmp.compare([_o()], [_o(sig_hex="cc")], {"x": v})
        text = cmp.format_failure(r.disagreements[0], v)
        for needle in ("sig_hex", "mutator_seed", "77", vec.dump_vector(v).strip(), "x"):
            self.assertIn(needle, text)


class RustBinaryTest(unittest.TestCase):
    def test_a_missing_binary_fails_with_the_build_hint(self):
        old = os.environ.get("KERNEL_DIFF_BIN")
        os.environ["KERNEL_DIFF_BIN"] = "/nonexistent/woven-diff"
        try:
            with self.assertRaises(AssertionError) as cm:
                cmp.rust_binary()
        finally:
            if old is None:
                del os.environ["KERNEL_DIFF_BIN"]
            else:
                os.environ["KERNEL_DIFF_BIN"] = old
        self.assertIn("cargo build --locked --release --manifest-path kernel/Cargo.toml", str(cm.exception))

    def test_a_failing_binary_is_a_total_failure(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "v.jsonl"
            p.write_text(vec.dump_vector(vector("bad", [adv()], bound_key_id="True")), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                cmp.run_rust(cmp.rust_binary(), p)


if __name__ == "__main__":
    unittest.main()

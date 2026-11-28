"""Kernel parity suite: reference adapter, vector loader, end-to-end smoke gate (milestone 1).

Run from a temp dir:  python3 -I verification/test_kernel_parity.py
Stdlib only. Never run with -O: some checks are asserts in the reference.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verification" / "kernel_parity"))

import reference_adapter as ra  # noqa: E402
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


def rust_binary() -> Path:
    env = os.environ.get("KERNEL_DIFF_BIN")
    p = Path(env) if env else REPO / "kernel" / "target" / "release" / "woven-diff"
    if not p.is_file():
        raise AssertionError("build with: cargo build --locked --release --manifest-path kernel/Cargo.toml")
    return p


class SmokeParityTest(unittest.TestCase):
    def test_one_receipt_and_one_refusal_end_to_end(self):
        vs = [
            vector("smoke-receipt", [adv()]),
            vector("smoke-regression", [adv(seq=2)], initial=GOLD_STATE),
        ]
        binary = rust_binary()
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


if __name__ == "__main__":
    unittest.main()

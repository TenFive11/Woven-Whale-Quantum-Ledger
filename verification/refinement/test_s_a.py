"""R1b: both implementations measured against the executable S_A (verification/refinement/s_a.py).

For every step of M1's hand-written vectors, the captured C1-C4 vectors and M1's seeded mutations
(mutator seeds 20261128 + b for b = 0..3, 2,000 vectors each: the batches of `run_extended.run_steps`
at its documented default seed), it checks

    β(obs_Python) = β(obs_Rust) = O_semantic(T_A step)   and   the abstract post-states are equal,

where obs_Python comes from M1's reference adapter (the pinned runner's own Handler) and obs_Rust
from M1's woven-diff binary (kernel/target/release/woven-diff). S_A decodes each frame itself.
Out-of-domain steps are classified by reason, not compared. A disagreement fails with the vector
and the three observations. Planted faults in S_A's T_A (monkeypatched, the file is untouched)
must each make the measurement fail.

    cd "$(mktemp -d)" && python3 -I /path/to/verification/refinement/test_s_a.py

Needs the Rust binary: cd kernel && cargo build --locked --release. Stdlib only. Never run with -O.
"""
import ast
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
import s_a  # noqa: E402

sys.path.insert(0, str(REPO / "verification" / "kernel_parity"))
import compare as cmp  # noqa: E402
import gen_mutations as gm  # noqa: E402
import reference_adapter as ra  # noqa: E402
import run_extended as rx  # noqa: E402
import vectors as vec  # noqa: E402

RUNNER = REPO / "verification" / "run_p5_multiheight_testnet.py"
HW_PATH = REPO / "verification" / "kernel_parity" / "vectors" / "handwritten.jsonl"
CAP_PATH = REPO / "verification" / "kernel_parity" / "vectors" / "captured.jsonl.gz"
MUT_SEED = 20261128          # test_kernel_parity.ParityMutatedTest's default KERNEL_PARITY_SEED
MUT_BATCHES = 4              # run_steps' batches: seeds MUT_SEED + b, BATCH_VECTORS vectors each
MAX_SHOWN = 5

# RFC 8032 §7.1 tests 1 to 3: (secret key, public key, message, signature), hex.
RFC8032 = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


def b64d(s):
    return None if s is None else base64.b64decode(s, validate=True)


def strict(x) -> str:
    """One spelling per value, so True, 1 and 1.0 never compare equal (repr keeps the types)."""
    return repr(x)


# ---------------------------------------------------------------- observations from both implementations

def reference():
    module = ra.load_reference(RUNNER, ra.PIN_SHA256)
    ref = ra.Reference(module, ra.handler_source(RUNNER.read_text(encoding="utf-8")))
    orig = ref._observe

    def observe(*a):
        # Observation only: the body the signing closure saw at this step. The adapter reports it for
        # ADVANCE receipts; for QUERY (out of scope in M1) it is read here from the same recording.
        o = orig(*a)
        o["signed_msg_b64"] = base64.b64encode(ref._signed[-1][1]).decode() if ref._signed else None
        return o

    ref._observe = observe
    return ref


def run_python(ref, vs):
    return {(o["id"], o["step"]): o for v in vs for o in ref.run_vector(v)}


def run_rust(vs):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "vectors.jsonl"
        p.write_text("".join(vec.dump_vector(v) for v in vs), encoding="utf-8")
        obs = cmp.run_rust(cmp.rust_binary(), p)
    return {(o["id"], o["step"]): o for o in obs}


def mutated_vectors():
    parents = rx.parent_vectors()
    out = []
    for b in range(MUT_BATCHES):
        out += gm.generate(parents, MUT_SEED + b, rx.BATCH_VECTORS)
    return out


_DATA: dict = {}


def data():
    """All three sources with both implementations' observations, computed once per process."""
    if not _DATA:
        ref = reference()
        for name, vs in (("handwritten", vec.load_vectors(HW_PATH)), ("captured", vec.load_vectors(CAP_PATH)),
                         ("mutated", mutated_vectors())):
            _DATA[name] = {"vs": vs, "py": run_python(ref, vs), "rs": run_rust(vs)}
        _DATA["stub_calls"] = list(ref.stub_calls)
    return _DATA


# ---------------------------------------------------------------- the measurement

@dataclass
class Measure:
    agree: int = 0                 # β_P = β_R = S_A, post-states equal
    agree_python_only: int = 0     # β_P = S_A; Rust M1 does not project PING/QUERY (R1 §2.2)
    out_of_domain: Counter = field(default_factory=Counter)
    disagree: list = field(default_factory=list)
    guards: Counter = field(default_factory=Counter)
    escaped: Counter = field(default_factory=Counter)
    verified: int = 0              # implementation signatures verified on S_A's body (both sides)
    steps: int = 0

    def add(self, o):
        self.agree += o.agree
        self.agree_python_only += o.agree_python_only
        self.out_of_domain += o.out_of_domain
        self.disagree += o.disagree
        self.guards += o.guards
        self.escaped += o.escaped
        self.verified += o.verified
        self.steps += o.steps


def _python_side(k, p):
    """β_P of one reference-adapter observation."""
    dec = s_a.decision_of_python(p)
    if p["branch"] in ("ping", "query"):
        line = b64d(p["reference_reply_b64"])
    else:
        line = b64d(p["response_line_b64"])
    body = sig_hex = None
    if dec == ("receipt",):
        if p["branch"] == "query":
            body = b64d(p["signed_msg_b64"])
            reply = s_a.dec(line) if line else s_a.ERR
            sig_hex = s_a.get(reply, "sig_hex")[1] if reply not in (s_a.ERR, s_a.DEEP) and reply[0] == "obj" \
                and s_a.is_str(s_a.get(reply, "sig_hex")) else None
        else:
            body, sig_hex = b64d(p["signed_body_b64"]), p["sig_hex"]
    return s_a.beta(k, dec, p["watermark_after"], body, sig_hex, line)


def _rust_side(k, r):
    dec = s_a.decision_of_rust(r)
    if dec is None:
        return None
    wm = r["watermark_after"]
    return s_a.beta(k, dec, wm, b64d(r["signed_body_b64"]), r["sig_hex"], b64d(r["response_line_b64"]))


def _fields_differ(a, b):
    return [f for f in ("authorization", "decision", "state", "evidence", "line") if strict(a[f]) != strict(b[f])]


def _show(sem):
    if sem is None:
        return None
    out = dict(sem)
    if sem["evidence"] is not None:
        body, sig = sem["evidence"]
        out["evidence"] = (body, sig.hex() if isinstance(sig, bytes) else sig)
    return out


_VERIFIED: dict = {}


def verify(pk, body, sig):
    """s_a.ed25519_verify, memoised: the same (key, body, signature) recurs across steps and runs."""
    key = (pk, body, sig)
    if key not in _VERIFIED:
        _VERIFIED[key] = s_a.ed25519_verify(pk, body, sig)
    return _VERIFIED[key]


def measure_vector(v, py, rs) -> Measure:
    m = Measure()
    cfg = s_a.Config(v["witness_id"], bytes.fromhex(v["seed_hex"]))
    k = v["bound_key_id"]
    X = {} if v["initial"] is None else {k: s_a.watermark_tuple(v["initial"])}
    after_ood = None
    for i, step in enumerate(v["steps"]):
        m.steps += 1
        p, r = py[(v["id"], i)], rs[(v["id"], i)]
        if p.get("escaped"):
            m.escaped[p["escaped"]] += 1
        f = s_a.frame(b64d(step["request_b64"]))
        J = s_a.dec(f) if f else None
        reason = s_a.in_domain(X, k, J, cfg) or after_ood
        if reason:
            m.out_of_domain[reason] += 1
            rdec = s_a.decision_of_rust(r)
            # R1 §2.2 and K1: Rust's Excluded(depth_cap) is exactly S_A's deep (scan depth > 1000).
            if (J == s_a.DEEP) != (rdec is not None and rdec[0] == "excluded"):
                m.disagree.append({"id": v["id"], "step": i, "why": "Rust exclusion is not S_A's deep",
                                   "s_a": J if J == s_a.DEEP else "in domain", "python": p, "rust": r})
            pw, rw = s_a.watermark_tuple(p["watermark_after"]), s_a.watermark_tuple(r["watermark_after"])
            if strict(pw) == strict(rw) and (pw is None or s_a.in_V(pw)):
                X, after_ood = ({} if pw is None else {k: pw}), None   # both re-enter the domain together
            else:
                after_ood = "after an out-of-domain step: the implementations' states differ"
            continue
        X2, guard, obs = s_a.T_A(X, k, f)
        m.guards[guard] += 1
        a = s_a.semantic(cfg, k, guard, obs, X2.get(k, s_a.BOTTOM))
        bp, br = _python_side(k, p), _rust_side(k, r)
        bad = []
        dp = _fields_differ(bp, a)
        if dp:
            bad.append("python differs from S_A in " + ",".join(dp))
        if br is None:
            if guard not in ("G3", "G6"):
                bad.append("rust out of scope where S_A applied %s (R1 §2.2: only PING and QUERY are)" % guard)
            # not projected, but R-M1 still reports its state: it must be S_A's (X' = X on G3 and G6)
            if strict(s_a.watermark_tuple(r["watermark_after"])) != strict(a["state"]):
                bad.append("rust state differs from S_A on an out-of-scope step")
        else:
            dr = _fields_differ(br, a)
            if dr:
                bad.append("rust differs from S_A in " + ",".join(dr))
        if a["evidence"] is not None:
            body = a["evidence"][0]
            for side, b in (("python", bp), ("rust", br)):
                if b is None:
                    continue
                sig = b["evidence"][1] if b["evidence"] is not None else None
                if isinstance(sig, bytes) and verify(s_a.public_key(cfg.seed), body, sig):
                    m.verified += 1
                else:
                    bad.append("%s signature does not verify on S_A's body under the witness key" % side)
        if bad:
            m.disagree.append({"id": v["id"], "step": i, "why": "; ".join(bad), "guard": guard,
                               "s_a": _show(a), "python": _show(bp), "rust": _show(br)})
        elif br is None:
            m.agree_python_only += 1
        else:
            m.agree += 1
        X = X2
    return m


def measure(vs, py, rs) -> Measure:
    total = Measure()
    for v in vs:
        total.add(measure_vector(v, py, rs))
    return total


def failure_text(m, by_id) -> str:
    out = ["%d disagreement(s) with S_A" % len(m.disagree)]
    for d in m.disagree[:MAX_SHOWN]:
        out.append("DISAGREE %s step %d: %s" % (d["id"], d["step"], d["why"]))
        out.append("  vector: " + vec.dump_vector(by_id[d["id"]]).rstrip()[:4000])
        for side in ("s_a", "python", "rust"):
            out.append("  %-6s %r" % (side + ":", d.get(side)))
    return "\n".join(out)


def check_clean(m, by_id):
    """The acceptance condition of the measurement: no disagreement, and something was compared."""
    assert not m.disagree, failure_text(m, by_id)
    assert m.agree > 0, "nothing was compared"


def all_sources():
    d = data()
    vs, py, rs = [], {}, {}
    for name in ("handwritten", "captured", "mutated"):
        vs += d[name]["vs"]
        py.update(d[name]["py"])
        rs.update(d[name]["rs"])
    return vs, py, rs


# ---------------------------------------------------------------- tests

class IndependenceTest(unittest.TestCase):
    def test_s_a_imports_only_hashlib_and_fractions(self):
        tree = ast.parse((HERE / "s_a.py").read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                names.add((node.module or "").split(".")[0])
        self.assertEqual(names, {"hashlib", "fractions"})
        # No decoding or number conversion borrowed from Python's codecs or json: no json module, no
        # bytes.decode, no float(), int() or str() conversions, no dynamic code.
        code = (HERE / "s_a.py").read_text(encoding="utf-8")
        for pat in (r"\bjson\b", r"\.decode\(", r"(?<![\w.])float\(", r"(?<![\w.])int\(", r"(?<![\w.])str\(",
                    r"__import__", r"(?<![\w.])exec\(", r"(?<![\w.])eval\(", r"importlib"):
            self.assertIsNone(re.search(pat, code), pat)


class EquationsTest(unittest.TestCase):
    """S_A against R1's text, where R1 writes a value out."""

    def test_body_layout_is_r1_1_5(self):
        body = s_a.signed_body("wit1", "w1", s_a.N0)
        self.assertEqual(body, b'{"d":"","h":0,"k":"w1","lr":-1,"lv":"Nil","mr":-1,"seq":0,"v":2,"w":"wit1"}')

    def test_esc(self):
        self.assertEqual(s_a.E_str('"\\\n\r\t\b\f/\x7f\x00\ud800é\U0001F600'),
                         '"\\"\\\\\\n\\r\\t\\b\\f/\\u007f\\u0000\\ud800\\u00e9\\ud83d\\ude00"')

    def test_lines(self):
        self.assertEqual(s_a.refusal_line("bad_request"), b'{"ok": false, "error": "bad_request"}\n')
        self.assertEqual(s_a.ping_line("wit1"), b'{"ok": true, "witness_id": "wit1", "tls": "TLSv1.3"}\n')

    def test_dec_rules(self):
        cases = [
            (b'\xef\xbb\xbf{}', s_a.ERR), (b'{"a":1,"a":2}', ("obj", {"a": ("int", 2)})),
            (b'-0', ("int", 0)), (b'1' * 4300, ("int", int("1" * 4300))), (b'1' * 4301, s_a.ERR),
            (b'-' + b'1' * 4300, ("int", -int("1" * 4300))), (b'"\\ud800"', ("str", "\ud800")),
            (b'"\\ud83d\\ude00"', ("str", "\U0001F600")), (b'"\x1f"', s_a.ERR), (b'"\x7f"', ("str", "\x7f")),
            (b'01', s_a.ERR), (b'1.', s_a.ERR), (b'{} x', s_a.ERR), (b'\x0b{}', s_a.ERR), (b'\xed\xa0\x80', s_a.ERR),
            (b'\xc0\xaf', s_a.ERR), (b'\xf4\x90\x80\x80', s_a.ERR), (b'"\\x"', s_a.ERR),
            (b'[' * 1000 + b']' * 1000, "ok"), (b'[' * 1001 + b']' * 1001, s_a.DEEP),
            (b'[' * 1001 + b'x', s_a.DEEP), (b'x' + b'[' * 1001, s_a.ERR), (b'[]' * 2, s_a.ERR),
        ]
        for f, want in cases:
            got = s_a.dec(f)
            if want == "ok":
                self.assertNotIn(got, (s_a.ERR, s_a.DEEP), f[:20])
            else:
                self.assertEqual(strict(got), strict(want), f[:40])

    def test_proto2_rounding(self):
        def p(text):
            return s_a.proto2(s_a.dec(b'{"v":' + text + b'}'))
        for text, want in ((b"2", True), (b"2.0", True), (b"20e-1", True), (b"0.2e1", True), (b"true", False),
                           (b'"2"', False), (b"2.5", False), (b"NaN", False), (b"Infinity", False), (b"-2.0", False),
                           (b"2.0000000000000001", True), (b"2.0000000000000004", False),
                           (b"1.99999999999999989", True), (b"1.9999999999999997", False), (b"2e999999", False)):
            self.assertEqual(p(text), want, text)

    def test_frame(self):
        self.assertEqual(s_a.frame(b""), b"")
        self.assertEqual(s_a.frame(b"ab\ncd"), b"ab\ncd")              # newline mid-chunk is no boundary
        x = b"a" * 4095 + b"\n" + b"tail"
        self.assertEqual(s_a.frame(x), x[:4096])
        self.assertEqual(len(s_a.frame(b"a" * 70000)), 65536)

    def test_store_rule_table(self):
        v = (2, 5, 0, -1, "Nil", "ab" * 32)
        self.assertEqual(s_a.store_rule(None, v), "W1")
        self.assertEqual(s_a.store_rule(v, v), "P1")
        self.assertEqual(s_a.store_rule(v, (2, 5, 1, -1, "Nil", "ab" * 32)), "N2")
        self.assertEqual(s_a.store_rule(v, (3, 4, 0, -1, "Nil", "ab" * 32)), "N1")   # componentwise (K7)
        self.assertEqual(s_a.store_rule(v, (2, 6, 0, -5 + 4, "Nil", "ab" * 32)), "W2")


class Ed25519Test(unittest.TestCase):
    def test_rfc8032_section_7_1(self):
        for sk, pk, msg, sig in RFC8032:
            sk, pk, msg, sig = (bytes.fromhex(x) for x in (sk, pk, msg, sig))
            self.assertEqual(s_a.public_key(sk), pk)
            self.assertEqual(s_a.ed25519_sign(sk, msg), sig)
            self.assertTrue(s_a.ed25519_verify(pk, msg, sig))
            self.assertFalse(s_a.ed25519_verify(pk, msg + b"x", sig))
            s_big = int.from_bytes(sig[32:], "little") + s_a._L       # RFC 8032 §5.1.7: S must be < L
            self.assertFalse(s_a.ed25519_verify(pk, msg, sig[:32] + s_big.to_bytes(32, "little")))

    def test_verifier_agrees_with_openssl_on_receipts(self):
        """A second, separate verifier (the openssl CLI) on a few S_A receipt signatures."""
        exe = shutil.which("openssl")
        if exe is None:
            self.skipTest("openssl CLI not installed")
        seed = bytes(range(32))
        pk = s_a.public_key(seed)
        spki = bytes.fromhex("302a300506032b6570032100") + pk
        pem = "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % base64.b64encode(spki).decode()
        with tempfile.TemporaryDirectory() as d:
            dp = Path(d)
            (dp / "pub.pem").write_text(pem)
            for u in (s_a.N0, (1, 3, 0, -1, "Nil", "ab" * 32), (7, 9, 2, 1, "\U0001F600é", "cd" * 32)):
                body = s_a.signed_body("wit1", "w1", u)
                for tamper in (False, True):
                    sig = s_a.ed25519_sign(seed, body)
                    (dp / "m").write_bytes(body + (b"x" if tamper else b""))
                    (dp / "s").write_bytes(sig)
                    r = subprocess.run([exe, "pkeyutl", "-verify", "-pubin", "-inkey", str(dp / "pub.pem"), "-rawin",
                                        "-in", str(dp / "m"), "-sigfile", str(dp / "s")], capture_output=True)
                    self.assertEqual(r.returncode == 0, not tamper, r.stdout + r.stderr)
                    self.assertEqual(s_a.ed25519_verify(pk, body + (b"x" if tamper else b""), sig), not tamper)


class MeasuredAgainstSATest(unittest.TestCase):
    def test_both_implementations_refine_s_a_on_all_vectors(self):
        d = data()
        self.assertEqual(d["stub_calls"], [])
        total = Measure()
        lines = []
        for name in ("handwritten", "captured", "mutated"):
            src = d[name]
            m = measure(src["vs"], src["py"], src["rs"])
            total.add(m)
            lines.append("  %-11s vectors=%d steps=%d agree=%d agree_python_only=%d out_of_domain=%d disagree=%d" % (
                name, len(src["vs"]), m.steps, m.agree, m.agree_python_only, sum(m.out_of_domain.values()),
                len(m.disagree)))
        print("s_a python-%s: steps=%d agree=%d agree_python_only(PING/QUERY, Rust M1 not projected)=%d "
              "out_of_domain=%d disagree=%d signatures_verified=%d\n%s\n  out_of_domain by reason: %s\n"
              "  guards: %s\n  escaped (silence): %s" % (
                  sys.version.split()[0], total.steps, total.agree, total.agree_python_only,
                  sum(total.out_of_domain.values()), len(total.disagree), total.verified, "\n".join(lines),
                  json.dumps(dict(total.out_of_domain), sort_keys=True), json.dumps(dict(total.guards), sort_keys=True),
                  json.dumps(dict(total.escaped), sort_keys=True)), file=sys.stderr)
        vs, _, _ = all_sources()
        check_clean(total, {v["id"]: v for v in vs})
        self.assertEqual(total.agree + total.agree_python_only + sum(total.out_of_domain.values()), total.steps)
        # Every guard of T_A that M1's harness can reach is exercised (G0 needs an unknown pin: R-M2 only).
        self.assertEqual(set(total.guards), {"G1", "G2", "G3", "G4", "G5.1", "G5.2", "W1", "N1", "P1", "N2", "W2",
                                             "G6", "G7"})
        self.assertGreaterEqual(total.steps, 20000)


class PlantedFaultTest(unittest.TestCase):
    """Each fault, patched into S_A's T_A for the duration of one measurement, must be caught."""

    def _must_fail(self, target, replacement):
        # The hand-written and captured sources suffice to catch each fault; the mutated set is left out
        # to keep the run short.
        d = data()
        vs, py, rs = [], {}, {}
        for name in ("handwritten", "captured"):
            vs += d[name]["vs"]
            py.update(d[name]["py"])
            rs.update(d[name]["rs"])
        with mock.patch.object(s_a, target, replacement):
            m = measure(vs, py, rs)
        self.assertGreater(len(m.disagree), 0)
        with self.assertRaises(AssertionError):
            check_clean(m, {v["id"]: v for v in vs})
        print("planted %s: %d disagreement(s), first %s step %d: %s" % (
            replacement.__name__, len(m.disagree), m.disagree[0]["id"], m.disagree[0]["step"], m.disagree[0]["why"]),
            file=sys.stderr)
        return m

    def test_drop_regression_check(self):
        orig = s_a.store_rule

        def no_regression_check(v, r):
            b = orig(v, r)
            return "W2" if b == "N1" else b
        m = self._must_fail("store_rule", no_regression_check)
        self.assertIn("hw-reg-height", {d["id"] for d in m.disagree})

    def test_accept_equal_seq_conflict(self):
        orig = s_a.store_rule

        def accept_equal_seq_conflict(v, r):
            b = orig(v, r)
            return "W2" if b == "N2" else b
        m = self._must_fail("store_rule", accept_equal_seq_conflict)
        self.assertIn("hw-conflict-max_round", {d["id"] for d in m.disagree})

    def test_swap_lr_mr_in_body(self):
        orig = s_a.signed_body

        def swap_lr_mr_in_body(W, k, u):
            h, s, mr, lr, lv, d = u
            return orig(W, k, (h, s, lr, mr, lv, d))
        m = self._must_fail("signed_body", swap_lr_mr_in_body)
        self.assertIn("hw-adv-fresh", {d["id"] for d in m.disagree})
        self.assertTrue(all("evidence" in d["why"] or "signature" in d["why"] for d in m.disagree))


if __name__ == "__main__":
    if not __debug__:
        sys.exit("never run with -O: the checks are asserts")
    os.environ.setdefault("PYTHONHASHSEED", "0")
    unittest.main(verbosity=2)

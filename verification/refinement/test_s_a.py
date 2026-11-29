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


# ---------------------------------------------------------------- R1c: S_Q, the quarantined store over S_A
#
# docs/research/refinement/r1c-quarantined-store.md. S_Q (verification/refinement/s_q.py) adds the
# health H, the marker M, the process and fault events to S_A. The checker below reads only the
# trace records S_Q returns, and recomputes T_A itself; it shares no code with S_Q's transitions.

import random  # noqa: E402

Q_CFG = s_a.Config("wit-q", bytes(range(32)))
Q_KEYS = ("w1", "w2")
Q_DIGESTS = ("aa" * 32, "bb" * 32)
Q_SEED = 20261129
Q_TRACES = 400               # generated traces per configuration
Q_EVENTS = 150               # events per generated trace
Q_REASONS = {"startup_barrier", "barrier", "commit", "rollback", "query_in_transaction", "readback", "poisoned"}
Q_STORE_GUARDS = {"W1", "W2", "N1", "N2", "P1", "G6"}
Q_FAULT_EVENTS = {"poisoned", "begin_fail", "select_fail", "insert_fail", "commit_err", "barrier_fail",
                  "rollback_fail", "not_autocommit", "crash_after_commit", "ploss_after_commit"}
# §12.3's quarantine triggers that a request can observe (the start triggers are checked at start).
Q_TRIGGERS = {"poisoned", "commit_err", "barrier_fail", "rollback_fail", "not_autocommit"}
Q_STORE_EVENTS = {"begin", "begin_fail", "select", "select_fail", "insert", "insert_fail", "commit_ok", "commit_err",
                  "barrier_ok", "barrier_fail", "rollback_ok", "rollback_fail"}
Q_SILENCE = ("silence",)
Q_STORAGE_ERROR = ("refusal", "storage_error")


def _sq():
    import s_q  # noqa: E402  (imported here: R1c's tests were written before s_q.py existed)
    return s_q


def q_frame(obj) -> bytes:
    return (json.dumps(obj) + "\n").encode("ascii")


def q_advance(k, h, s, mr=0, d=Q_DIGESTS[0], key_id=None):
    return q_frame({"op": "ADVANCE", "v": 2, "key_id": k if key_id is None else key_id, "height": h, "seq": s,
                    "max_round": mr, "lock_round": -1, "lock_val": "Nil", "op_digest": d})


def q_query(k):
    return q_frame({"op": "QUERY", "key_id": k, "nonce": "n"})


def _kind(e):
    return e[0]


def _idx(events, name, start=0):
    for i in range(start, len(events)):
        if events[i][0] == name:
            return i
    return None


def q_violations(trace, cfg=Q_CFG):
    """The R1c invariants over one trace, from its records alone. Returns [(record index, name, detail)].

    Q1 stable: within a process a quarantined H stays quarantined, with its first reason.
    Q2 no signature in a process at or after its first quarantine event.
    Q3 a request on a quarantined store writes nothing and runs no ADVANCE statement.
    Q4 a start with the marker present does not run.
    RA a start that runs has no observed, unrecovered fault (needs DG-Q: not discharged by code).
    SEQ §12.5: CommitSuccess → BarrierSuccess → AuthorizeReceipt → Sign (writes), ROLLBACK → Authorize → Sign
        (replays), Authorize → Sign (QUERY), each authorization granted on a healthy store; emission later.
    R  a signed (k, u) is the committed and the durably established value of k (N₀: no row).
    LH a healthy store's committed state is durably established (X = D).
    TX a healthy store's connection has no open transaction (R1c §5.3's lemma).
    Q0 every quarantine trigger of §12.3 that a request observes on a healthy store quarantines it.
    I2pp one signed tuple per (k, h, s) with a digest in Dg, over the whole trace.
    REFINE the step against T_A, recomputed here: X' ∈ {X, X₂}; a receipt is T_A's with X' = X₂; any other
        answer is T_A's or unsigned (silence, storage_error); fault-free on a healthy store, exactly T_A.
    RUN_REFINE R1c §4.8's simulation, built here from the records: an S_A state X_A with X_A = D after every
        event; each signed receipt is the one S_A emits from X_A; an unconfirmed write (X ≠ D) is applied to
        X_A when a start or a power loss confirms it, dropped when a power loss loses it, and never
        pending on a healthy store.

    The checker shares no transition code with S_Q, but it calls the same s_a.T_A, and Q2, Q3 and SEQ read
    the events S_Q reports: an S_Q that acted without recording the event would not be seen (R1c §8).
    """
    out = []
    signed_in_epoch = {}          # epoch -> list of (k, u, line) signed and not yet emitted or lost
    quarantined_epochs = set()
    by_pair = {}
    XA, saved = None, None        # RUN_REFINE: S_A's state, and the unconfirmed write (k, f)
    for i, rec in enumerate(trace):
        ev = rec["events"]
        ep = rec["epoch"]
        hb, ha = rec["H_before"], rec["H_after"]
        if XA is None:
            XA = dict(rec["D_before"])
        if ha == ("Healthy",) and rec["T_after"] is not None:
            out.append((i, "TX_open_while_healthy", rec["T_after"]))
        if rec["kind"] == "request" and hb == ("Healthy",) and ha == ("Healthy",) and \
                any(e[0] in Q_TRIGGERS for e in ev):
            out.append((i, "Q0_fault_not_quarantined", [e for e in ev if e[0] in Q_TRIGGERS]))
        if rec["kind"] == "request":
            sg = [e for e in ev if e[0] == "sign"]
            if sg:
                XA2, _, oS = s_a.T_A(XA, rec["k"], rec["f"])
                if oS != ("receipt", sg[0][1], sg[0][2]):
                    out.append((i, "RUN_REFINE", ("signed receipt is not S_A's", sg[0][1:3], oS)))
                XA = XA2
            elif rec["X_after"] != rec["X_before"]:
                if rec["D_after"] == rec["X_after"]:           # committed and confirmed at once
                    XA = s_a.T_A(XA, rec["k"], rec["f"])[0]
                elif saved is None:
                    saved = (rec["k"], rec["f"])
                else:
                    out.append((i, "RUN_REFINE", "a second unconfirmed write"))
        elif rec["kind"] in ("start", "power_loss") and saved is not None:
            if rec["D_after"] != rec["D_before"]:
                XA = s_a.T_A(XA, saved[0], saved[1])[0]        # confirmed: S_A takes the write
                saved = None
            elif rec["kind"] == "power_loss":
                saved = None                                   # lost: S_A never took it
        if XA != rec["D_after"]:
            out.append((i, "RUN_REFINE", ("X_A != D", XA, rec["D_after"])))
            XA = dict(rec["D_after"])
        if saved is not None and ha == ("Healthy",):
            out.append((i, "RUN_REFINE", "an unconfirmed write on a healthy store"))
        if rec["kind"] in ("request", "emit") and hb is not None and hb[0] == "Quarantined" and ha != hb:
            out.append((i, "Q1_stable", (hb, ha)))
        for e in ev:
            if e[0] == "quarantine":
                quarantined_epochs.add(ep)
            if e[0] == "sign" and ep in quarantined_epochs:
                out.append((i, "Q2_sign_after_quarantine", e))
        if rec["kind"] == "request":
            k, f = rec["k"], rec["f"]
            X2, g, oA = s_a.T_A(rec["X_before"], k, f)
            obs = rec["obs"]
            if hb is not None and hb[0] == "Quarantined":
                if rec["X_after"] != rec["X_before"] or rec["D_after"] != rec["D_before"]:
                    out.append((i, "Q3_quarantined_write", g))
                if g != "G6" and any(e[0] in Q_STORE_EVENTS for e in ev):
                    out.append((i, "Q3_quarantined_write", [e for e in ev if e[0] in Q_STORE_EVENTS]))
            if rec["guard"] != g:
                out.append((i, "REFINE", ("guard", rec["guard"], g)))
            if rec["X_after"] not in (rec["X_before"], X2):
                out.append((i, "REFINE", ("state", rec["X_after"])))
            if obs[0] == "receipt" and (obs != oA or rec["X_after"] != X2):
                out.append((i, "REFINE", ("receipt", obs, oA)))
            if obs != oA and obs not in (Q_SILENCE, Q_STORAGE_ERROR):
                out.append((i, "REFINE", ("answer", obs, oA)))
            fired = any(e[0] in Q_FAULT_EVENTS for e in ev)
            if hb == ("Healthy",) and not fired and (obs != oA or rec["X_after"] != X2):
                out.append((i, "REFINE", ("fault-free", obs, oA)))
            if g not in Q_STORE_GUARDS and (obs != oA or rec["X_after"] != rec["X_before"] or ha != hb):
                out.append((i, "REFINE", ("store-free", g, obs, oA)))
            signs = [j for j, e in enumerate(ev) if e[0] == "sign"]
            if (obs[0] == "receipt") != (len(signs) == 1) or len(signs) > 1:
                out.append((i, "SEQ_12_5", ("receipt without exactly one signature", obs, signs)))
            if any(e[0] == "emit" for e in ev):
                out.append((i, "SEQ_12_5", "emitted inside the critical section"))
            for j in signs:
                a = _idx(ev, "authorize")
                if a is None or a > j or not ev[a][1] or ev[a][2] != ("Healthy",) or \
                        any(e[0] == "quarantine" for e in ev[a:j]):
                    out.append((i, "SEQ_12_5", ("sign without a healthy authorization", ev)))
                    continue
                need = {"W1": ("commit_ok", "barrier_ok"), "W2": ("commit_ok", "barrier_ok"),
                        "P1": ("rollback_ok",), "G6": ()}.get(g)
                if need is None:
                    out.append((i, "SEQ_12_5", ("signed on guard", g)))
                    continue
                pos, last = 0, -1
                for name in need:
                    p = _idx(ev, name, pos)
                    if p is None or p < last or p > a:
                        out.append((i, "SEQ_12_5", ("order", g, ev)))
                        break
                    last, pos = p, p + 1
        for e in ev:
            if e[0] == "sign":
                _, k, u, line = e
                X, D = rec["X_after"], rec["D_after"]
                if u == s_a.N0:
                    if k in X or k in D:
                        out.append((i, "R_receipt_durable", ("N0 over a row", k)))
                elif X.get(k) != u or D.get(k) != u:
                    out.append((i, "R_receipt_durable", (k, u, X.get(k), D.get(k))))
                want = s_a.semantic(cfg, k, "G6" if u == s_a.N0 else "P1", ("receipt", k, u), None)["line"]
                if line != want:
                    out.append((i, "R1_6a_bytes", (k, u)))
                if s_a.in_V(u):
                    prev = by_pair.setdefault((k, u[0], u[1]), u)
                    if prev != u:
                        out.append((i, "I2pp", (k, prev, u)))
                signed_in_epoch.setdefault(ep, []).append((k, u, line))
            elif e[0] == "emit":
                _, k, u, line = e
                pend = signed_in_epoch.get(ep, [])
                if (k, u, line) in pend:
                    pend.remove((k, u, line))
                else:
                    out.append((i, "SEQ_12_5", ("emitted unsigned", k, u)))
        if rec["kind"] == "start":
            if rec["M_before"] and ha is not None:
                out.append((i, "Q4_marker_restart", ev))
            if ha == ("Healthy",) and rec["F_before"]:
                out.append((i, "RA_restart_after_fault", ev))
        if rec["kind"] in ("crash", "power_loss") or (rec["kind"] == "request" and ha is None):
            signed_in_epoch.pop(ep, None)       # lost lines: the converse of R is not required
        if ha == ("Healthy",) and rec["X_after"] != rec["D_after"]:
            out.append((i, "LH_healthy_established", (rec["X_after"], rec["D_after"])))
    return out


def q_request_frame(rnd, w):
    """A request for a random key: mostly ADVANCE near the key's committed watermark (replays, conflicts,
    regressions, writes), and QUERY, PING, a spoofed key, a bad request, an unknown op, an unknown pin."""
    k = rnd.choice(Q_KEYS)
    r = rnd.random()
    if r < 0.03:
        return None, q_frame({"op": "PING"})
    if r < 0.18:
        return k, q_query(k)
    if r < 0.21:
        return k, q_frame({"op": "PING"})
    if r < 0.24:
        return k, q_advance(k, 1, 1, key_id="someone-else")
    if r < 0.27:
        return k, q_advance(k, -1, 1)
    if r < 0.30:
        return k, q_frame({"op": "SEED", "key_id": k})
    v = w.X.get(k)
    if v is None:
        return k, q_advance(k, rnd.randrange(0, 3), rnd.randrange(0, 3), rnd.randrange(2), rnd.choice(Q_DIGESTS))
    h, s, mr, _, _, d = v
    c = rnd.random()
    if c < 0.25:
        return k, q_advance(k, h, s, mr, d)                                    # exact replay
    if c < 0.35:
        return k, q_advance(k, h, s, 1 - mr, d)                                # equal-sequence conflict
    if c < 0.45 and (h or s):
        return k, q_advance(k, h - 1 if h else h, s if h else s - 1, mr, d)    # regression
    dh, ds = rnd.choice(((1, 0), (0, 1), (1, 1)))
    return k, q_advance(k, min(h + dh, 4), min(s + ds, 4), rnd.randrange(2), rnd.choice(Q_DIGESTS))


Q_FAULTS = ([{"begin": True}, {"read": True}, {"insert": True}, {"commit": "applied"}, {"commit": "not_applied"},
             {"barrier": True}, {"barrier": True}, {"rollback": 1}, {"rollback": "always"}, {"poisoned": True},
             {"crash_after_commit": True}, {"ploss_after_commit": "keep"}, {"ploss_after_commit": "lose"}])


def q_faults(rnd):
    if rnd.random() >= 0.25:
        return {}
    f = dict(rnd.choice(Q_FAULTS))
    if rnd.random() < 0.3:
        f["marker"] = rnd.choice((True, "partial"))
    if f.get("commit") == "not_applied" and rnd.random() < 0.5:
        f["rollback"] = rnd.choice((1, "always"))         # H14: COMMIT fails, then its ROLLBACK fails
    if rnd.random() < 0.15:
        f.update(rnd.choice(Q_FAULTS))
    return f


def q_start_faults(rnd):
    r = rnd.random()
    f = {"readback": True} if r < 0.05 else {"startup_barrier": True} if r < 0.10 else {}
    if f and rnd.random() < 0.4:
        f["marker"] = rnd.choice((True, "partial"))
    return f


def gen_trace(sq, seed, n=Q_EVENTS, dgq=True, honest=True):
    """One generated run of S_Q: requests with random faults, emissions, crashes, power losses, operator
    recoveries and starts (with startup faults)."""
    rnd = random.Random(seed)
    w = sq.initial()
    trace = []
    for _ in range(n):
        if w.H is None:
            if (w.M or w.F) and rnd.random() < 0.5:
                w, rec = sq.recover(w)
            else:
                w, rec = sq.start(w, q_start_faults(rnd), dgq=dgq)
        else:
            r = rnd.random()
            if r < 0.04:
                w, rec = sq.crash(w)
            elif r < 0.06:
                w, rec = sq.power_loss(w, honest=honest, keep=rnd.random() < 0.5)
            elif r < 0.22 and w.pending:
                w, rec = sq.emit(w)
            else:
                k, f = q_request_frame(rnd, w)
                w, rec = sq.request(w, Q_CFG, k, f, q_faults(rnd))
        trace.append(rec)
    return trace


def q_stats(trace):
    c = Counter()
    quarantined = False
    for rec in trace:
        if rec["kind"] == "start":
            quarantined = False
        for e in rec["events"]:
            if e[0] == "quarantine":
                c["reason:" + e[1]] += 1
                quarantined = True
            elif e[0] in Q_FAULT_EVENTS or e[0] in ("sign", "emit", "stop_quarantined", "marker_present",
                                                     "dgq_blocks"):
                c[e[0]] += 1
            elif e[0] == "marker":
                c["marker_persisted" if e[1] else "marker_not_persisted"] += 1
            if e[0] == "emit" and quarantined:
                c["emitted_after_quarantine"] += 1
        c["kind:" + rec["kind"]] += 1
        if rec["kind"] == "request":
            hb = rec["H_before"]
            c[("healthy:" if hb == ("Healthy",) else "quarantined:") + rec["guard"]] += 1
            if hb != ("Healthy",) and rec["guard"] == "G6" and \
                    any(e[0] in ("select", "select_fail") for e in rec["events"]):
                c["quarantined_query_read"] += 1          # R1c finding F1 (0e7d408)
            if rec["T_after"]:
                c["open_tx_with_write"] += 1
            elif rec["T_after"] is not None:
                c["open_tx"] += 1
            if rec["faults"].get("marker") == "partial" and ("marker", False) in rec["events"]:
                c["marker_partial"] += 1
        if rec["kind"] == "power_loss" and rec["X_before"] != rec["D_before"]:
            c["power_loss_uncertain"] += 1
    return c


def gen_all(sq, dgq=True, honest=True, traces=Q_TRACES, seed=Q_SEED):
    return [gen_trace(sq, seed + i, dgq=dgq, honest=honest) for i in range(traces)]


class QuarantineScenarioTest(unittest.TestCase):
    """S_Q against spec §12.3 and §12.4's rows Q1-Q8, at the model level."""

    def setUp(self):
        self.sq = _sq()

    def run_events(self, steps, w=None):
        sq = self.sq
        w = sq.initial() if w is None else w
        trace = []
        for st in steps:
            w, rec = st(w)
            trace.append(rec)
        return w, trace

    def started(self):
        w, rec = self.sq.start(self.sq.initial(), {}, dgq=True)
        self.assertEqual(w.H, ("Healthy",))
        return w

    def req(self, k, f, faults=None):
        return lambda w: self.sq.request(w, Q_CFG, k, f, faults or {})

    def test_q1_to_q7(self):
        sq = self.sq
        w = self.started()
        w, tr = self.run_events([
            self.req("w1", q_advance("w1", 1, 1)),                          # 0 healthy write
            self.req("w1", q_advance("w1", 1, 2), {"barrier": True}),        # 1 Q1: the faulting request
            self.req("w1", q_advance("w1", 1, 3)),                          # 2 Q2: a later sync would succeed
            self.req("w1", q_advance("w1", 1, 2)),                          # 3 Q3: exact replay of the row
            self.req("w2", q_advance("w2", 5, 5)),                          # 4 Q4: another key
            self.req("w1", q_query("w1")),                                  # 5 Q5: QUERY
            self.req("w1", q_advance("w1", 1, 4), {"commit": "applied"}),   # 6 Q7: another failure
            self.req("w1", q_advance("w1", 0, 0)),                          # 7 a storage-rule refusal
            self.req("w1", q_advance("w1", 1, 1, key_id="w2")),             # 8 refused before the store
            self.req("w1", q_frame({"op": "PING"})),                        # 9 PING
        ], w)
        self.assertEqual(tr[0]["obs"][0], "receipt")
        self.assertEqual(tr[1]["obs"], Q_STORAGE_ERROR)
        self.assertNotIn("sign", [e[0] for e in tr[1]["events"]])
        self.assertEqual(tr[1]["H_after"], ("Quarantined", "barrier"))
        self.assertEqual(tr[1]["X_after"]["w1"][:2], (1, 2), "the commit is visible, not established")
        self.assertNotEqual(tr[1]["D_after"].get("w1"), tr[1]["X_after"]["w1"])
        for i in (2, 3, 4, 5, 6, 7):
            self.assertEqual(tr[i]["obs"], Q_SILENCE, i)
            self.assertEqual(tr[i]["X_after"], tr[i]["X_before"], i)
            self.assertEqual(tr[i]["H_after"], ("Quarantined", "barrier"), i)   # Q7: the first reason stays
        self.assertNotIn("w2", tr[4]["X_after"])
        self.assertEqual(tr[8]["obs"], ("refusal", "cross_validator_spoof_refused"))
        self.assertEqual(tr[9]["obs"], ("ping",))
        self.assertEqual(q_violations(tr), [])
        self.assertTrue(w.M and w.F)

    def test_q6_signed_before_emitted_after(self):
        w = self.started()
        w, tr = self.run_events([
            self.req("w1", q_advance("w1", 1, 1)),
            self.req("w2", q_advance("w2", 1, 1), {"barrier": True}),
            self.sq.emit,
        ], w)
        self.assertEqual(tr[2]["events"][0][0], "emit")
        self.assertEqual(tr[2]["events"][0][1:3], ("w1", (1, 1, 0, -1, "Nil", Q_DIGESTS[0])))
        self.assertEqual(q_violations(tr), [])

    def test_q8_restart(self):
        sq = self.sq
        w = self.started()
        w, tr = self.run_events([
            self.req("w1", q_advance("w1", 1, 1), {"barrier": True}),
            sq.crash,
            lambda w: sq.start(w, {}, dgq=False),          # the marker refuses, with or without DG-Q
            sq.recover,
            lambda w: sq.start(w, {}, dgq=False),
            self.req("w1", q_advance("w1", 1, 1)),          # the visible row, established at start
        ], w)
        self.assertIsNone(tr[2]["H_after"])
        self.assertIn(("exit3", "marker"), tr[2]["events"])
        self.assertEqual(tr[4]["H_after"], ("Healthy",))
        self.assertEqual(tr[5]["obs"][0], "receipt")
        self.assertEqual(q_violations(tr), [])

    def test_marker_not_persisted_needs_dgq(self):
        sq = self.sq
        w = self.started()
        steps = [self.req("w1", q_advance("w1", 1, 1), {"barrier": True, "marker": True}), sq.crash]
        w1, tr = self.run_events(steps + [lambda w: sq.start(w, {}, dgq=False)], w)
        self.assertEqual(tr[-1]["H_after"], ("Healthy",), "no marker: the code lets it start")
        self.assertEqual([v[1] for v in q_violations(tr)], ["RA_restart_after_fault"])
        w2, tr2 = self.run_events(steps + [lambda w: sq.start(w, {}, dgq=True)], w)
        self.assertIsNone(tr2[-1]["H_after"], "DG-Q: the supervisor does not restart it")
        self.assertIn(("dgq_blocks",), tr2[-1]["events"])
        self.assertEqual(q_violations(tr2), [])

    def test_startup_faults(self):
        sq = self.sq
        for fault, reason in (("readback", "readback"), ("startup_barrier", "startup_barrier")):
            w, rec = sq.start(sq.initial(), {fault: True}, dgq=True)
            self.assertIsNone(w.H)
            self.assertIn(("quarantine", reason), rec["events"])
            self.assertIn(("exit3", reason), rec["events"])
            self.assertTrue(w.M and w.F)
            w, rec = sq.start(w, {}, dgq=False)
            self.assertIn(("exit3", "marker"), rec["events"])

    def test_crash_between_commit_and_barrier(self):
        """Review I3: a crash (or power loss) after COMMIT returns and before the barrier (store.rs 299-309).
        No answer, no fault observed (F, M unchanged); the next start's barrier establishes the row."""
        sq = self.sq
        w = self.started()
        w, tr = self.run_events([
            self.req("w1", q_advance("w1", 1, 1)),
            self.req("w1", q_advance("w1", 1, 2), {"crash_after_commit": True}),
            lambda w: sq.start(w, {}, dgq=True),
            self.req("w1", q_advance("w1", 1, 2)),
        ], w)
        rec = tr[1]
        self.assertIsNone(rec["H_after"])
        self.assertEqual(rec["obs"], Q_SILENCE)
        self.assertEqual(rec["X_after"]["w1"][:2], (1, 2))
        self.assertEqual(rec["D_after"]["w1"][:2], (1, 1))
        self.assertFalse(rec["F_after"] or rec["M_after"])
        names = [e[0] for e in rec["events"]]
        self.assertIn("commit_ok", names)
        self.assertNotIn("barrier_ok", names)
        self.assertNotIn("sign", names)
        self.assertEqual(tr[2]["H_after"], ("Healthy",), "no fault was observed: DG-Q does not block")
        self.assertEqual(tr[2]["D_after"], tr[2]["X_after"])
        self.assertEqual((tr[3]["guard"], tr[3]["obs"][0]), ("P1", "receipt"))
        self.assertEqual(q_violations(tr), [])
        for keep, want in (("keep", (1, 2)), ("lose", (1, 1))):
            w2, tr2 = self.run_events([self.req("w1", q_advance("w1", 1, 1)),
                                       self.req("w1", q_advance("w1", 1, 2), {"ploss_after_commit": keep})],
                                      self.started())
            self.assertEqual(w2.X["w1"][:2], want, keep)
            self.assertEqual(w2.D, w2.X)
            self.assertIsNone(w2.H)
            self.assertEqual(q_violations(tr2), [], keep)

    def test_failed_rollback_leaves_the_transaction_open(self):
        """Review I1: a failed ROLLBACK leaves the connection inside its transaction (T). QUERY then stops
        before any read (store.rs 712); ADVANCE stops before BEGIN; a crash ends the transaction."""
        sq = self.sq
        w = self.started()
        w, tr = self.run_events([
            self.req("w1", q_advance("w1", 1, 1)),
            self.req("w1", q_advance("w1", 1, 1), {"read": True, "rollback": "always"}),
            self.req("w1", q_query("w1")),
            self.req("w1", q_advance("w1", 1, 2)),
        ], w)
        self.assertEqual(tr[1]["T_after"], {})
        self.assertEqual(tr[1]["H_after"], ("Quarantined", "rollback"))
        self.assertIn(("not_autocommit",), tr[2]["events"])
        self.assertNotIn(("select",), tr[2]["events"])
        self.assertEqual(tr[2]["obs"], Q_SILENCE)
        self.assertEqual(tr[3]["obs"], Q_SILENCE)
        self.assertEqual(q_violations(tr), [])
        w, tr2 = self.run_events([self.req("w2", q_advance("w2", 1, 1), {"commit": "not_applied", "rollback": 1})],
                                 self.started())
        r = (1, 1, 0, -1, "Nil", Q_DIGESTS[0])
        self.assertEqual(tr2[0]["T_after"], {"w2": r}, "H14: the uncommitted write stays in the open transaction")
        self.assertEqual(tr2[0]["H_after"], ("Quarantined", "commit"))
        self.assertNotIn("w2", w.X)
        w, rec = sq.crash(w)
        self.assertIsNone(w.T)
        self.assertEqual(q_violations(tr2 + [rec]), [])

    def test_partial_marker_refuses_restart(self):
        """Review m4: the marker file was created but its write or sync failed. The code reports it not
        persisted, yet the file is there, so a restart refuses (M' ∈ {M, true} on a marker fault)."""
        sq = self.sq
        w, tr = self.run_events([
            self.req("w1", q_advance("w1", 1, 1), {"barrier": True, "marker": "partial"}),
            sq.crash,
            lambda w: sq.start(w, {}, dgq=False),
        ], self.started())
        self.assertIn(("marker", False), tr[0]["events"])
        self.assertTrue(tr[0]["M_after"])
        self.assertIn(("exit3", "marker"), tr[2]["events"])
        self.assertEqual(q_violations(tr), [])

    def test_r1_6a_on_the_merged_store(self):
        """R1.6a restated (R1c §4): a replay never changes X; it emits exactly receipt(k, v) or no signed
        evidence."""
        sq = self.sq
        w = self.started()
        w, tr = self.run_events([
            self.req("w1", q_advance("w1", 2, 3)),
            self.req("w1", q_advance("w1", 2, 3)),                            # healthy replay
            self.req("w1", q_advance("w1", 2, 3), {"rollback": 1}),           # its ROLLBACK fails once
        ], w)
        line = lambda rec: [e[3] for e in rec["events"] if e[0] == "sign"]   # noqa: E731
        self.assertEqual(tr[1]["guard"], "P1")
        self.assertEqual(line(tr[0]), line(tr[1]), "identical bytes")
        self.assertEqual(tr[2]["obs"], Q_STORAGE_ERROR)
        self.assertEqual(tr[2]["H_after"], ("Quarantined", "rollback"))
        for rec in tr[1:]:
            self.assertEqual(rec["X_after"], rec["X_before"])
        w, tr2 = self.run_events([self.req("w1", q_advance("w1", 2, 3))], w)  # replay while quarantined
        self.assertEqual(tr2[0]["obs"], Q_SILENCE)
        w3 = self.started()
        w3, tr3 = self.run_events([self.req("w1", q_advance("w1", 2, 3)),
                                   self.req("w1", q_advance("w1", 2, 3), {"rollback": "always"})], w3)
        self.assertEqual(tr3[1]["obs"], Q_SILENCE)
        self.assertEqual(q_violations(tr + tr2), [])

    def test_dishonest_power_loss_breaks_receipt_uniqueness(self):
        """R_power is not discharged by code: a power loss that loses an acknowledged commit lets the
        witness sign two tuples at one (k, h, s)."""
        sq = self.sq
        steps = [lambda w: sq.start(w, {}, dgq=True),
                 self.req("w1", q_advance("w1", 1, 1, d=Q_DIGESTS[0])),
                 None,
                 lambda w: sq.start(w, {}, dgq=True),
                 self.req("w1", q_advance("w1", 1, 1, d=Q_DIGESTS[1]))]
        # R1c revision 1: the simulation check (RUN_REFINE) now also catches the lost acknowledged commit.
        for honest, want in ((True, []), (False, ["RUN_REFINE", "I2pp"])):
            st = list(steps)
            st[2] = lambda w, honest=honest: sq.power_loss(w, honest=honest, keep=False)
            _, tr = self.run_events(st)
            self.assertEqual([v[1] for v in q_violations(tr)], want, honest)


class QuarantineGeneratedTest(unittest.TestCase):
    """The R1c invariants over generated fault sequences, and the negative controls."""

    def setUp(self):
        self.sq = _sq()

    def test_invariants_hold_over_generated_faults(self):
        traces = gen_all(self.sq)
        bad, stats = [], Counter()
        for t in traces:
            bad += q_violations(t)
            stats += q_stats(t)
        print("s_q generated: traces=%d events=%d violations=%d\n  %s" % (
            len(traces), sum(len(t) for t in traces), len(bad), json.dumps(dict(sorted(stats.items())))),
            file=sys.stderr)
        self.assertEqual(bad[:MAX_SHOWN], [])
        # Coverage: every reason, every fault, every store guard in both health states, emission after a
        # quarantine of a line signed before it (Q6), marker refusals, DG-Q blocks, uncertain power losses.
        for r in Q_REASONS - {"query_in_transaction"}:
            self.assertGreater(stats["reason:" + r], 0, r)
        # Review I1: with the open transaction T as state, QUERY meets one only after a failed ROLLBACK,
        # which has already quarantined, so query_in_transaction is never the first reason (§5.3's lemma).
        self.assertEqual(stats["reason:query_in_transaction"], 0)
        for e in Q_FAULT_EVENTS:
            self.assertGreater(stats[e], 0, e)
        for g in Q_STORE_GUARDS:
            self.assertGreater(stats["healthy:" + g], 0, g)
            self.assertGreater(stats["quarantined:" + g], 0, g)
        for c in ("emitted_after_quarantine", "dgq_blocks", "marker_not_persisted", "power_loss_uncertain",
                  "stop_quarantined", "sign", "open_tx", "open_tx_with_write", "marker_partial",
                  "quarantined_query_read"):
            self.assertGreater(stats[c], 0, c)

    def test_without_dgq_only_restart_authorization_fails(self):
        """Without DG-Q the only invariant that fails is RA, and only after a marker that was not persisted."""
        names, ra, stats = Counter(), 0, Counter()
        for t in gen_all(self.sq, dgq=False):
            stats += q_stats(t)
            for i, name, _ in q_violations(t):
                names[name] += 1
                if name == "RA_restart_after_fault":
                    ra += 1
                    since = [e for rec in t[:i] for e in rec["events"]]
                    last = max([j for j, e in enumerate(since) if e[0] == "recovered"], default=-1)
                    self.assertIn(("marker", False), since[last + 1:], i)
        print("s_q without DG-Q: %s; marker refusals at start: %d" % (dict(names), stats["marker_present"]),
              file=sys.stderr)
        self.assertGreater(stats["marker_present"], 0, "Q8: a persisted marker refuses the restart")
        self.assertGreater(ra, 0)
        self.assertEqual(set(names), {"RA_restart_after_fault"})

    def test_dishonest_power_loss_generated(self):
        """Review m2: generated runs in which every power loss violates R_power. Something breaks, only the
        simulation (RUN_REFINE) and receipt uniqueness (I2pp), and never before the first such power loss."""
        names = Counter()
        for t in gen_all(self.sq, honest=False):
            vs = q_violations(t)
            names.update(v[1] for v in vs)
            if vs:
                first = min(i for i, rec in enumerate(t) if rec["kind"] == "power_loss")
                self.assertGreaterEqual(vs[0][0], first)
        print("s_q dishonest power loss: %s" % dict(names), file=sys.stderr)
        self.assertGreater(names["RUN_REFINE"], 0)
        self.assertGreater(names["I2pp"], 0)
        self.assertLessEqual(set(names), {"RUN_REFINE", "I2pp"})

    def test_query_health_first(self):
        """Review I4, finding F1 at 0e7d408: a quarantined QUERY runs its SELECT (store.rs 716) before
        AuthorizeReceipt refuses it. With health tested first (the M2.1 fix), no quarantined QUERY reads,
        and every invariant still holds."""
        sq = self.sq
        base = Counter()
        for t in gen_all(sq, traces=100):
            base += q_stats(t)
        self.assertGreater(base["quarantined_query_read"], 0)
        fixed, bad = Counter(), []
        with mock.patch.object(sq, "QUERY_HEALTH_FIRST", True):
            for t in gen_all(sq, traces=100):
                fixed += q_stats(t)
                bad += q_violations(t)
        print("s_q quarantined QUERY reads: at 0e7d408 %d, health first %d" % (
            base["quarantined_query_read"], fixed["quarantined_query_read"]), file=sys.stderr)
        self.assertEqual(fixed["quarantined_query_read"], 0)
        self.assertEqual(bad[:MAX_SHOWN], [])

    def test_negative_control_rollback_not_quarantined(self):
        """Review I1 (the reviewer's mutant): a failed ROLLBACK does not quarantine. The connection is left
        inside a transaction on a healthy store."""
        sq = self.sq
        orig = sq._quarantine

        def skip_rollback(w, reason, ev, faults):
            if reason != "rollback":
                orig(w, reason, ev, faults)
        names = self._mutant({"_quarantine": skip_rollback}, "TX_open_while_healthy")
        self.assertGreater(names["Q0_fault_not_quarantined"], 0)

    def test_negative_control_quarantined_query_signs(self):
        """Review m6: AuthorizeReceipt ignores health, the check before BEGIN intact. QUERY has no other
        health test, so a quarantined QUERY signs."""
        sq = self.sq
        orig = sq._authorize

        def always(w, ev):
            h = w.H
            w.H = sq.HEALTHY
            try:
                return orig(w, ev)
            finally:
                w.H = h
        self._mutant({"_authorize": always}, "Q2_sign_after_quarantine")

    def test_negative_control_read_inside_open_transaction(self):
        """Review I1, the D3 / final-review m1 hazard: neither a failed ROLLBACK nor a COMMIT error
        quarantines, and QUERY does not check autocommit. A healthy QUERY reads the uncommitted write that
        H14 left in the open transaction, and signs it."""
        sq = self.sq
        orig = sq._quarantine

        def skip(w, reason, ev, faults):
            if reason not in ("rollback", "commit"):
                orig(w, reason, ev, faults)
        self._mutant({"_quarantine": skip, "_autocommit_check": lambda w, ev, faults: True}, "R_receipt_durable")

    def _mutant(self, patches, expect, dgq=True):
        """Each mutant S_Q, over the generated sequences, must violate `expect`."""
        sq = self.sq
        with mock.patch.multiple(sq, **patches):
            names = Counter(v[1] for t in gen_all(sq, dgq=dgq, traces=150) for v in q_violations(t))
        print("s_q mutant %s: %s" % ("+".join(sorted(patches)), dict(names)), file=sys.stderr)
        self.assertGreater(names[expect], 0, dict(names))
        return names

    def test_negative_control_retry_clears_quarantine(self):
        """The required control (spec §12.7 quarantine_bypass): a retried barrier that succeeds clears H."""
        sq = self.sq

        def retry_clears(w, ev, faults):
            if w.H != sq.HEALTHY:
                if faults.get("barrier"):
                    ev.append(("barrier_fail",))
                    return False
                ev.append(("barrier_ok",))
                w.H = sq.HEALTHY
                return True
            return True
        names = self._mutant({"_store_gate": retry_clears}, "Q1_stable")
        self.assertGreater(names["Q2_sign_after_quarantine"], 0)

    def test_negative_control_no_check_before_begin(self):
        self._mutant({"_store_gate": lambda w, ev, faults: True}, "Q3_quarantined_write")

    def test_negative_control_authorize_ignores_health(self):
        sq = self.sq
        orig = sq._authorize

        def always(w, ev):
            h = w.H
            w.H = sq.HEALTHY
            try:
                return orig(w, ev)
            finally:
                w.H = h
        self._mutant({"_store_gate": lambda w, ev, faults: True, "_authorize": always}, "Q2_sign_after_quarantine")

    def test_negative_control_signed_after_quarantine(self):
        """Spec §12.7 signed_after_quarantine: the signature is computed at emission, after the permit."""
        sq = self.sq

        def defer(w, ev, k, u, cfg):
            w.pending.append((k, u, None))

        def sign_at_emit(w, ev, item, cfg):
            k, u, _ = item
            line = sq.receipt_line(cfg, k, u)
            ev.append(("sign", k, u, line))
            ev.append(("emit", k, u, line))
        self._mutant({"_sign_under_permit": defer, "_emit_line": sign_at_emit}, "Q2_sign_after_quarantine")

    def test_negative_control_restart_ignores_marker(self):
        """Without DG-Q (under DG-Q, as modelled, the supervisor never starts a witness with a known fault,
        so the marker is not consulted): the code's marker is then the only refusal."""
        self._mutant({"_marker_refuses": lambda w: False}, "Q4_marker_restart", dgq=False)

    def test_negative_control_commit_error_not_quarantined(self):
        """L-H is what lets a healthy replay sign without a barrier: a COMMIT error that does not quarantine
        leaves a healthy store with a committed but unestablished row."""
        sq = self.sq
        orig = sq._quarantine

        def skip_commit(w, reason, ev, faults):
            if reason != "commit":
                orig(w, reason, ev, faults)
        names = self._mutant({"_quarantine": skip_commit}, "LH_healthy_established")
        self.assertGreater(names["R_receipt_durable"], 0)


class QuarantineIndependenceTest(unittest.TestCase):
    def test_s_q_imports_only_s_a(self):
        tree = ast.parse((HERE / "s_q.py").read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                names.add((node.module or "").split(".")[0])
        self.assertEqual(names, {"s_a"})


if __name__ == "__main__":
    if not __debug__:
        sys.exit("never run with -O: the checks are asserts")
    os.environ.setdefault("PYTHONHASHSEED", "0")
    unittest.main(verbosity=2)

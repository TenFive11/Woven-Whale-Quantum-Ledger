"""Milestone 2 acceptance, parity and rig suite (spec 8.1: T-ACC, T-PAR, T-RIG).

The pinned, unmodified Python client (`PinnedMTLSWitnessClient._exchange` in the pinned runner)
talks over pinned mTLS to a Python witness (the runner's own `--witness` daemon) and to the Rust
witness (`woven-witness --witness`, path in env WOVEN_WITNESS_BIN, the default-feature release
build). Every reply is compared byte for byte; silence is None.

Run from a temp dir, never with -O:
    cd "$(mktemp -d)" && WOVEN_WITNESS_BIN=<repo>/kernel/target/release/woven-witness \\
        python3 -I -W error::ResourceWarning <repo>/verification/test_witness_m2.py
Stdlib only. Certificates and keys are generated at test time in a temp dir.
"""
import base64
import gzip
import itertools
import json
import os
import random
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verification"))
sys.path.insert(1, str(REPO / "verification" / "kernel_parity"))

from witness_m2 import client, dbview, rig  # noqa: E402
import collections  # noqa: E402
import compare as m1_compare  # noqa: E402
import gen_mutations as m1_mutations  # noqa: E402
import reference_adapter as m1_reference  # noqa: E402
import vectors as m1_vectors  # noqa: E402

VECTORS_DIR = REPO / "verification" / "kernel_parity" / "vectors"
WITNESS_ID = "w1"
WITNESS_SEED = bytes([0x11]) * 32
ACC_VALIDATORS = ("A1", "A2", "A3", "A4")
ACC_SCRIPT_SEED = 0x4D32
ACC_SCRIPT_STEPS = 200
M2_SEED = int(os.environ.get("WOVEN_M2_SEED", "20261129"))
N_MUTATIONS = 2000
NOTHING = (0, 0, -1, -1, "Nil", "")
LOCK_VALS = ("Nil", "blk_h0_e1", "blk_h1_rot|next_epoch=2", "é", "é", "\U0001F600x", 'a"b\\c',
             "\x7f\x01", " ")
RUN_ROOT = None
_N = itertools.count()


def setUpModule():
    global RUN_ROOT
    RUN_ROOT = Path(tempfile.mkdtemp(prefix="woven-m2-t7-"))


def tearDownModule():
    if RUN_ROOT is not None:
        shutil.rmtree(RUN_ROOT, ignore_errors=True)


def _dir(tag: str) -> Path:
    d = RUN_ROOT / f"{tag}-{next(_N)}"
    d.mkdir(parents=True)
    return d


def _hex64(rng: random.Random) -> str:
    return "%064x" % rng.getrandbits(256)


def _adv(vid, state, **over):
    h, seq, mr, lr, lv, d = state
    p = {"op": "ADVANCE", "v": 2, "key_id": vid, "height": h, "seq": seq, "max_round": mr, "lock_round": lr,
         "lock_val": lv, "op_digest": d}
    p.update(over)
    return p


def acc_script(seed: int = ACC_SCRIPT_SEED, n: int = ACC_SCRIPT_STEPS):
    """The T-ACC script: n steps (kind, validator, payload, expected outcome), from one seeded
    random.Random and a model of the reference's unanchored decision table (spec 4.1). The
    expected outcome is ("ping",), ("receipt", key, state), ("error", code) or ("silence",).
    Each step is sent with the identity of its validator."""
    rng = random.Random(seed)
    rows = {}
    out = []
    kinds = ("ping", "query", "fresh", "replay", "conflict", "regression", "bad_request", "unsupported_protocol",
             "unknown_op", "spoof", "silence")
    weights = (5, 14, 24, 9, 9, 9, 7, 5, 6, 5, 7)
    for i in range(n):
        if i == 0:
            kind = "ping"
        elif i == 1:
            kind = "query"
        else:
            kind = rng.choices(kinds, weights)[0]
        vid = rng.choice(ACC_VALIDATORS)
        row = rows.get(vid)
        if kind in ("replay", "conflict") and row is None:
            kind = "fresh"
        if kind == "regression" and (row is None or row[:2] == (0, 0)):
            kind = "fresh"
        if kind == "ping":
            out.append((kind, vid, {"op": "PING"}, ("ping",)))
        elif kind == "query":
            if i == 1 or rng.random() < 0.3:
                empty = [v for v in ACC_VALIDATORS if v not in rows]
                vid = rng.choice(empty) if empty else vid
            p = {"op": "QUERY", "key_id": vid}
            if rng.random() < 0.3:
                p["nonce"] = rng.choice([_hex64(rng), "not-hex", 7, None])
            out.append((kind, vid, p, ("receipt", vid, rows.get(vid, NOTHING))))
        elif kind == "fresh":
            if row is None:
                h, seq = rng.randint(0, 3), rng.randint(0, 4)
            else:
                h, seq = row[0] + rng.choice((0, 0, 1)), row[1] + rng.randint(1, 3)
            mr = rng.randint(-1, 6)
            st = (h, seq, mr, rng.randint(-1, max(-1, mr)), rng.choice(LOCK_VALS), _hex64(rng))
            rows[vid] = st
            out.append((kind, vid, _adv(vid, st), ("receipt", vid, st)))
        elif kind == "replay":
            out.append((kind, vid, _adv(vid, row), ("receipt", vid, row)))
        elif kind == "conflict":
            field = rng.choice(("max_round", "lock_round", "lock_val", "op_digest"))
            cur = dict(zip(("max_round", "lock_round", "lock_val", "op_digest"), row[2:]))
            new = {"max_round": cur["max_round"] + rng.randint(1, 3), "lock_round": cur["lock_round"] + rng.randint(1, 3),
                   "lock_val": rng.choice([x for x in LOCK_VALS if x != cur["lock_val"]]),
                   "op_digest": _hex64(rng)}[field]
            out.append((kind, vid, _adv(vid, row, **{field: new}), ("error", "conflicting_equal_sequence_advance")))
        elif kind == "regression":
            h, seq = row[:2]
            if seq > 0 and (h == 0 or rng.random() < 0.5):
                h2, seq2 = h + rng.choice((0, 1)), seq - 1          # a lower seq, even at a higher height
            else:
                h2, seq2 = h - 1, seq + rng.randint(0, 2)           # a lower height
            st = (h2, seq2) + tuple(row[2:4]) + (rng.choice(LOCK_VALS), _hex64(rng))
            out.append((kind, vid, _adv(vid, st), ("error", "monotonic_regression")))
        elif kind == "bad_request":
            st = (1, 1, 0, -1, "Nil", _hex64(rng))
            over = rng.choice([{"lock_val": ""}, {"height": -1}, {"op_digest": "AB" * 32}, {"seq": True},
                               {"lock_val": 5}, {"max_round": -2}, {"height": 2 ** 63}, {"lock_val": "a" * 4097},
                               {"op_digest": "ab" * 31}, {"lock_round": 1.5}])
            out.append((kind, vid, _adv(vid, st, **over), ("error", "bad_request")))
        elif kind == "unsupported_protocol":
            p = _adv(vid, (1, 1, 0, -1, "Nil", _hex64(rng)))
            choice = rng.choice(("missing", 3, "2", 1, None))
            if choice == "missing":
                del p["v"]
            else:
                p["v"] = choice
            out.append((kind, vid, p, ("error", "unsupported_protocol")))
        elif kind == "unknown_op":
            op = rng.choice(("SEED", "SEED_CHALLENGE", "NOPE", "ping", None, 7))
            p = {"key_id": vid} if op is None else {"op": op, "key_id": vid}
            out.append((kind, vid, p, ("error", "unknown_op")))
        elif kind == "spoof":
            other = rng.choice([v for v in ACC_VALIDATORS if v != vid])
            p = rng.choice([{"op": "QUERY", "key_id": other},
                            _adv(other, (9, 9, 0, -1, "Nil", _hex64(rng)))])
            out.append((kind, vid, p, ("error", "cross_validator_spoof_refused")))
        else:
            # Not JSON at the witness: a request past the 65,536-byte read cap reaches json.loads
            # truncated ("Unterminated string"); a JSON array has no .get (AttributeError).
            p = rng.choice([{"op": "PING", "pad": "x" * 70000}, ["PING"], [{"op": "PING"}]])
            out.append((kind, vid, p, ("silence",)))
    return out, rows


def classify(raw):
    if raw is None:
        return ("silence",)
    resp = json.loads(raw.decode("utf-8"))
    if resp.get("ok") is True and set(resp) == {"ok", "witness_id", "tls"}:
        return ("ping",)
    if resp.get("ok") is True:
        return ("receipt", resp["key_id"], (resp["height"], resp["max_seq"], resp["max_round"], resp["lock_round"],
                                           resp["lock_val"], resp["op_digest"]))
    return ("error", resp["error"])


def _diff(where, request, py, rs):
    return (f"{where}: replies differ\n  request: {request!r}\n  python:  {py!r}\n  rust:    {rs!r}")


def reply_class(raw) -> str:
    """"silence", "ping", "receipt" or "error:<code>": what one reply is."""
    k = classify(raw)
    return k[0] if k[0] != "error" else "error:" + k[1]


def assert_minimums(case, counts, minimums, where):
    """Every class in `minimums` occurred at least that often in `counts` (the reference's
    replies), so a stream that a harness fault turns into silence cannot pass."""
    short = {k: (counts.get(k, 0), n) for k, n in minimums.items() if counts.get(k, 0) < n}
    case.assertEqual(short, {}, f"{where}: reply classes below their minimum (got, minimum); all: {dict(counts)}")


class _PairCase(unittest.TestCase):
    validators = ACC_VALIDATORS
    witnesses = (WITNESS_ID,)
    pki = None

    @classmethod
    def setUpClass(cls):
        cls.runner = rig.load_runner()
        cls.pki = rig.Pki(_dir(f"pki-{cls.__name__}"), cls.witnesses, cls.validators)

    def pair(self, tag, *, witness_id=WITNESS_ID, seed=WITNESS_SEED, pki=None, initial=None):
        p = rig.Pair(_dir(tag), pki or self.pki, witness_id, seed, initial=initial)
        self.addCleanup(p.stop)
        p.start()
        return p


class TestAcceptance(_PairCase):
    """T-ACC: the first acceptance test."""

    def test_acc_script_is_deterministic_and_covers_the_table(self):
        a, rows_a = acc_script()
        b, rows_b = acc_script()
        self.assertEqual(json.dumps([s[:3] for s in a]), json.dumps([s[:3] for s in b]))
        self.assertEqual(rows_a, rows_b)
        self.assertEqual(len(a), ACC_SCRIPT_STEPS)
        kinds = {s[0] for s in a}
        self.assertEqual(kinds, {"ping", "query", "fresh", "replay", "conflict", "regression", "bad_request",
                                 "unsupported_protocol", "unknown_op", "spoof", "silence"})
        self.assertTrue(any(s[0] == "query" and s[3][2] == NOTHING for s in a), "no QUERY without a row")
        self.assertTrue(any(s[0] == "query" and s[3][2] != NOTHING for s in a), "no QUERY with a row")
        self.assertTrue(any(s[0] == "silence" and isinstance(s[2], dict) for s in a), "no invalid-JSON step")

    def test_acc_python_client_rust_witness(self):
        script, rows = acc_script()
        pair = self.pair("acc")
        py_replies, rs_replies = [], []
        for i, (kind, vid, payload, expect) in enumerate(script):
            py, rs = pair.exchange(vid, payload)
            py_replies.append(py)
            rs_replies.append(rs)
            self.assertEqual(classify(py), expect, f"step {i} ({kind}): the Python witness is not the model")
        # A QUERY reply that differs is spec 8.7's "incorrect QUERY reconstruction".
        diffs = [("VIOLATION:query_mismatch: " if s[0] == "query" else "")
                 + _diff(f"step {i} ({s[0]}, {s[1]})", s[2] if len(json.dumps(s[2])) < 400 else "<long>", p, r)
                 for i, (s, p, r) in enumerate(zip(script, py_replies, rs_replies)) if p != r]
        self.assertEqual(diffs, [], "\n".join(diffs[:5]))
        self.assertEqual(py_replies, rs_replies)
        for raw, (kind, vid, payload, expect) in zip(py_replies, script):
            if expect[0] == "receipt":
                self.assertIsNotNone(self.runner.parse_witness_reply(raw, pair.endpoint("rust"), True),
                                     "a Rust receipt that the pinned client does not verify")

        rcs = pair.stop()
        self.assertEqual(rcs, {"python": 0, "rust": -15}, "SIGTERM: os._exit(0) against the default disposition")
        before = {impl: dbview.logical(pair.db(impl)) for impl in ("python", "rust")}
        self.assertEqual(before["python"], before["rust"])
        self.assertEqual(before["python"]["integrity_check"], ["ok"])
        pair.start()
        for vid in ACC_VALIDATORS:
            py, rs = pair.exchange(vid, {"op": "QUERY", "key_id": vid})
            self.assertEqual(py, rs, "VIOLATION:query_mismatch: " + _diff(f"restart QUERY {vid}", vid, py, rs))
            self.assertEqual(classify(rs), ("receipt", vid, rows.get(vid, NOTHING)),
                             f"{vid}: the restarted witness does not name the last committed watermark")
        pair.stop()
        after = {impl: dbview.logical(pair.db(impl)) for impl in ("python", "rust")}
        self.assertEqual(after, before)


class TestParity(_PairCase):
    """T-PAR: the M1 vectors, seeded mutations and the captured C1 to C4 streams over mTLS."""

    validators = ("w1", "w2", "w3", "w4", "w5", "e1", "e2", "e3", "e4", "e5", "A1")
    witnesses = (WITNESS_ID, "wit1")   # wit1: the M1 hand-written vectors' witness

    @staticmethod
    def one_request(data: bytes) -> bool:
        """Bytes the witness reads whole as one request: they end with the newline that ends the
        read loop and nothing is left unread (no earlier newline at a 4096-byte chunk end, no
        65,536-byte cap). Anything else is framing (Task 8): unread bytes make the close an RST,
        and whether a reply survives it is a race."""
        return data.endswith(b"\n") and m1_compare.read_buffer(data) == data

    def _send_vectors(self, pair, vectors, where, expected=None):
        """Sends every step to both witnesses. Returns (steps sent, differences, the reference's
        reply classes). With `expected` ({vector id: [reply bytes or None per step]}), the
        reference's reply must also be the expected one."""
        diffs, sent, counts = [], 0, collections.Counter()
        for v in vectors:
            for j, step in enumerate(v["steps"]):
                data = m1_vectors.request_bytes(step)
                py, rs = pair.exchange_bytes(v["bound_key_id"], data)
                sent += 1
                counts[reply_class(py)] += 1
                if py != rs:
                    diffs.append(_diff(f"{where} {v['id']} step {j}", base64.b64encode(data)[:300], py, rs))
                if expected is not None and py != expected[v["id"]][j]:
                    diffs.append(f"{where} {v['id']} step {j}: the Python witness is not M1's reference observation\n"
                                 f"  python:   {py!r}\n  observed: {expected[v['id']][j]!r}")
        return sent, diffs, counts

    def test_par_m1_vectors(self):
        vs = m1_vectors.load_vectors(VECTORS_DIR / "handwritten.jsonl")
        eligible = [v for v in vs if all(self.one_request(m1_vectors.request_bytes(s))
                                         and m1_vectors.json_depth(m1_vectors.request_bytes(s)) <= 1000
                                         for s in v["steps"])]
        left_out = sorted(v["id"] for v in vs if v not in eligible)
        # Left out: the depth band (D2, spec 4.4) and the framing vectors (Task 8's F-series).
        self.assertEqual(left_out, ["hw-depth-1001", "hw-read-at-cap", "hw-read-cap", "hw-read-chunk-boundary",
                                    "hw-recursion-12000", "hw-sil-empty", "hw-sil-truncated"])
        # M1's reference observation of each vector: the pinned Handler run by M1's adapter on
        # the vector's own witness id, seed and initial row. Its reply bytes (None for silence)
        # are what the Python witness must send over mTLS; out-of-scope PING and QUERY included.
        ref = m1_reference.Reference(m1_reference.load_reference(rig.RUNNER, rig.PIN_SHA256),
                                     m1_reference.handler_source(rig.RUNNER.read_text(encoding="utf-8")))
        expected, classes = {}, collections.Counter()
        for v in eligible:
            obs = ref.run_vector(v)
            expected[v["id"]] = [None if o["reference_reply_b64"] is None else base64.b64decode(o["reference_reply_b64"])
                                 for o in obs]
            for o in obs:
                if o["outcome"] in ("receipt", "refusal"):
                    self.assertEqual(o["response_line_b64"], o["reference_reply_b64"])
                classes[o["outcome"]] += 1
        self.assertEqual(ref.stub_calls, [])
        self.assertTrue(set(classes) == {"receipt", "refusal", "silence", "out_of_scope"}, classes)
        all_diffs, total, counts = [], 0, collections.Counter()
        for v in eligible:
            init = {v["bound_key_id"]: v["initial"]} if v["initial"] else None
            pair = self.pair(f"m1-{v['id']}", witness_id=v["witness_id"], seed=bytes.fromhex(v["seed_hex"]), initial=init)
            sent, diffs, got = self._send_vectors(pair, [v], "m1", expected)
            total += sent
            all_diffs += diffs
            counts += got
            pair.stop()
        self.assertEqual(all_diffs, [], "\n".join(all_diffs[:5]))
        self.assertEqual(total, 69)
        # The hand-written set is fixed, so its mix is exact (and each reply is M1's above).
        self.assertEqual(dict(counts), {"receipt": 20, "silence": 10, "ping": 1, "error:bad_request": 17,
                                        "error:cross_validator_spoof_refused": 5, "error:unsupported_protocol": 4,
                                        "error:conflicting_equal_sequence_advance": 5,
                                        "error:monotonic_regression": 3, "error:unknown_op": 4})

    def test_par_mutations(self):
        parents = m1_vectors.load_vectors(VECTORS_DIR / "handwritten.jsonl")
        parents += m1_vectors.load_vectors(VECTORS_DIR / "captured.jsonl.gz")
        muts = [v for v in m1_mutations.generate(parents, M2_SEED, 3 * N_MUTATIONS)
                if all(self.one_request(m1_vectors.request_bytes(s)) for s in v["steps"])][:N_MUTATIONS]
        self.assertEqual(len(muts), N_MUTATIONS, f"WOVEN_M2_SEED={M2_SEED}")
        pair = self.pair("mutations")
        sent, diffs, counts = self._send_vectors(pair, muts, "mutation")
        self.assertEqual(diffs, [], f"WOVEN_M2_SEED={M2_SEED}\n" + "\n".join(diffs[:5]))
        self.assertGreaterEqual(sent, N_MUTATIONS)
        # Well below the mix measured at the default seed (7,731 requests: 2,147 receipts,
        # 3,313 monotonic_regression, 555 spoof, 546 silences, 536 bad_request, 382 unknown_op,
        # 141 PING, 80 unsupported_protocol, 31 conflicting_equal_sequence_advance).
        assert_minimums(self, counts, {"receipt": 1000, "error:monotonic_regression": 1000,
                                       "error:cross_validator_spoof_refused": 150, "silence": 100,
                                       "error:bad_request": 150, "error:unknown_op": 100, "ping": 40,
                                       "error:unsupported_protocol": 20,
                                       "error:conflicting_equal_sequence_advance": 5},
                        f"mutations, WOVEN_M2_SEED={M2_SEED}")
        self.assertLess(counts["silence"], sent // 4, f"WOVEN_M2_SEED={M2_SEED}: {dict(counts)}")

    def test_par_captured(self):
        groups = {}
        with gzip.open(VECTORS_DIR / "captured.jsonl.gz", "rt", encoding="utf-8") as f:
            for line in f:
                v = json.loads(line)
                key = (v["provenance"]["campaign"], v["provenance"]["rig_index"], v["witness_id"])
                groups.setdefault(key, []).append(v)
        self.assertEqual(sorted({k[0] for k in groups}), ["C1", "C2", "C3", "C4"])
        diffs, recorded_diffs, steps, counts = [], [], 0, collections.Counter()
        for (camp, idx, wid), vs in sorted(groups.items()):
            seeds = {v["seed_hex"] for v in vs}
            self.assertEqual(len(seeds), 1)
            pki = rig.Pki(_dir(f"pki-{camp}-{wid}"), (wid,), tuple(sorted({v["bound_key_id"] for v in vs})))
            pair = self.pair(f"cap-{camp}-{wid}", witness_id=wid, seed=bytes.fromhex(seeds.pop()), pki=pki)
            for v in vs:
                for j, step in enumerate(v["steps"]):
                    data = m1_vectors.request_bytes(step)
                    payload = json.loads(data)
                    self.assertEqual((json.dumps(payload) + "\n").encode("utf-8"), data,
                                     "a captured request is not the pinned client's own spelling")
                    py, rs = pair.exchange(v["bound_key_id"], payload)
                    steps += 1
                    counts[reply_class(py)] += 1
                    if py != rs:
                        diffs.append(_diff(f"captured {v['id']} step {j}", data[:300], py, rs))
                    want = base64.b64decode(step["expected_response_b64"]) or None
                    if v["provenance"]["ordered"] and py != want:
                        recorded_diffs.append(f"{v['id']} step {j}: python {py!r} recorded {want!r}")
            pair.stop()
        self.assertEqual(diffs, [], "\n".join(diffs[:5]))
        self.assertEqual(recorded_diffs, [], "the reference no longer gives the recorded replies:\n"
                         + "\n".join(recorded_diffs[:5]))
        self.assertEqual(steps, 1660)
        # The recorded stream is 1,644 receipts and 16 PINGs; it has no refusal and no silence.
        assert_minimums(self, counts, {"receipt": 1500, "ping": 10}, "captured C1 to C4")
        self.assertEqual(counts["silence"], 0, dict(counts))

    def test_par_max_lock_val(self):
        # 4096 UTF-8 bytes: 512 astral characters (4 bytes, 12 escaped characters each) and 2048
        # characters that json.dumps escapes as \u00XX (1 byte, 6 characters each).
        controls = [chr(c) for c in itertools.chain(range(0x01, 0x08), (0x0B,), range(0x0E, 0x20), (0x7F,))]
        rng = random.Random(0x4096)
        chars = [chr(rng.randint(0x10000, 0x10FFFF)) for _ in range(512)] + [rng.choice(controls) for _ in range(2048)]
        rng.shuffle(chars)
        lv = "".join(chars)
        self.assertEqual(len(lv.encode("utf-8")), 4096)
        pair = self.pair("max-lock-val")
        st = (3, 7, 2, 1, lv, "cd" * 32)
        py, rs = pair.exchange("A1", _adv("A1", st))
        self.assertEqual(py, rs, _diff("max lock_val ADVANCE", "<4096 bytes>", py, rs))
        self.assertEqual(classify(rs), ("receipt", "A1", st))
        escapes = sum(len(m) for m in re.findall(rb"(?:\\u[0-9a-f]{4})+", rs))
        self.assertGreater(escapes, 16384, "the receipt line must carry over 16 KB of \\uXXXX escapes")
        py, rs = pair.exchange("A1", {"op": "QUERY", "key_id": "A1"})
        self.assertEqual(py, rs, _diff("max lock_val QUERY", "QUERY A1", py, rs))
        self.assertEqual(classify(rs), ("receipt", "A1", st))
        py, rs = pair.exchange("A1", _adv("A1", (3, 8, 2, 1, lv + "\x01", "cd" * 32)))
        self.assertEqual(py, rs)
        self.assertEqual(classify(rs), ("error", "bad_request"))
        pair.stop()
        self.assertEqual(dbview.logical(pair.db("python")), dbview.logical(pair.db("rust")))


class _SubprocessProxy(types.ModuleType):
    """The runner's `subprocess` name, with only Popen replaced."""

    def __init__(self, popen):
        super().__init__("subprocess")
        self.Popen = popen

    def __getattr__(self, name):
        return getattr(subprocess, name)


class TestRig(unittest.TestCase):
    """T-RIG: the runner's own campaigns, with every witness launch rewritten to the Rust binary."""

    def test_rig_c1_all_rust(self):
        runner = rig.load_runner()
        binary = str(rig.rust_binary())
        real_popen = subprocess.Popen
        launched, procs = [], []

        def popen(args, *a, **kw):
            if (isinstance(args, list) and len(args) == 4 and args[0] == sys.executable
                    and args[1] == runner.__file__ and args[2] == "--witness"):
                args = [binary, "--witness", args[3]]
            launched.append(list(args))
            p = real_popen(args, *a, **kw)
            procs.append(p)
            return p

        root = _dir("rig")
        try:
            with mock.patch.object(runner, "subprocess", _SubprocessProxy(popen)), \
                    mock.patch.object(tempfile, "tempdir", str(root)):
                results = runner.run_all_campaigns()
        finally:
            for p in procs:   # the runner reaps its own; this only closes the validators' pipes
                if p.poll() is None:
                    p.kill()
                    p.wait()
                for f in (p.stdout, p.stderr):
                    if f is not None:
                        f.close()
        witnesses = [a for a in launched if "--witness" in a]
        self.assertEqual(len(witnesses), 16, "four witnesses in each of C1 to C4")
        self.assertTrue(all(a[0] == binary and len(a) == 3 for a in witnesses), witnesses)
        self.assertFalse(any(a[:2] == [sys.executable, runner.__file__] and "--witness" in a for a in launched))
        self.assertTrue(all("--validator" in a for a in launched if "--witness" not in a))
        campaigns = ("C1_CLEAN_AND_EPOCH_ROTATION", "C2_FAIL_CLOSED_UNPINNED_EPOCH",
                     "C3_BYZANTINE_EQUIVOCATION_1W1E", "C4_SIGKILL_CATCHUP_REJOIN")
        print("\nT-RIG (interposed run, all witnesses Rust): " + json.dumps(results, sort_keys=True), file=sys.stderr)
        for name in campaigns:   # every campaign ran on Rust witnesses: none may fail unseen
            self.assertIs(results.get(name, {}).get("pass"), True, f"{name}: {results.get(name)}")
        c1 = results["C1_CLEAN_AND_EPOCH_ROTATION"]
        self.assertEqual(c1["heights_finalized"], 4)
        self.assertEqual(c1["conflicting_commits"], 0)


class TestHarness(_PairCase):
    """The raw TLS client that Tasks 8 to 11 build on, against both witnesses."""

    def test_rawtls_controls(self):
        pair = rig.Pair(_dir("rawtls"), self.pki, WITNESS_ID, WITNESS_SEED, validators=("A1", "A2", "A3"))
        self.addCleanup(pair.stop)
        pair.start()
        ping = b'{"op":"PING"}'
        seen = {}
        for impl in rig.IMPLS:
            ep = pair.endpoint(impl)
            got = []
            with client.RawTls.connect(self.pki, "A1", ep.port) as c:
                c.handshake(split=(4, 0.05))
                self.assertEqual(c.pin(), ep.tls_cert_sha256)
                c.send_record(ping + b"\n")
                got.append((c.read_line(3.0), c.end))
            with client.RawTls.connect(self.pki, "A1", ep.port) as c:
                c.handshake()
                c.send_record(ping)
                c.close_notify()
                got.append((c.read_line(3.0), c.end))
            with client.RawTls.connect(self.pki, "A1", ep.port) as c:
                c.handshake()
                c.send_record(ping)
                c.fin()
                got.append((c.read_line(3.0), c.end in ("eof", "alert")))
            # A4 chains to the CA but is not registered, and reads before it sends: H2's bytes
            # (the RST race is only for a client that sends first, as _exchange does).
            with client.RawTls.connect(self.pki, "A4", ep.port) as c:
                c.handshake()
                got.append((c.read_line(3.0), c.end))
            seen[impl] = got
        self.assertEqual(seen["python"], seen["rust"])
        answer = (b'{"ok": true, "witness_id": "w1", "tls": "TLSv1.3"}\n', "newline")
        self.assertEqual(seen["rust"], [answer, answer, (b"", True),
                                        (b'{"ok":false,"error":"unauthorized_client_pin"}\n', "newline")])


class TestReachability(_PairCase):
    """A witness the harness cannot reach is a harness error, never a witness's silence."""

    def test_unreachable_witness_is_a_harness_error(self):
        pair = self.pair("unreachable")
        self.assertEqual(pair.exchange("A1", ["PING"]), (None, None))      # silence: both reached
        self.assertEqual(pair.exchange_bytes("A1", b"[1]\n"), (None, None))
        real_context = client.client_context

        def no_client_cert(pki, vid):   # TLS 1.3: the handshake ends, then the server alerts
            ctx = real_context(pki, vid)
            bare = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            bare.minimum_version, bare.check_hostname = ctx.minimum_version, False
            bare.load_verify_locations(cafile=str(pki.ca_crt))
            return bare

        with mock.patch.object(client, "client_context", no_client_cert):
            for impl in rig.IMPLS:
                with self.assertRaises(client.HarnessError):
                    client.exchange_bytes(self.pki, "A1", pair.endpoint(impl), b'{"op":"PING"}\n')
        pair.procs["rust"].stop()
        with self.assertRaises(client.HarnessError):
            pair.exchange("A1", ["PING"])
        with self.assertRaises(client.HarnessError):
            pair.exchange("A1", {"op": "PING"})
        with self.assertRaises(client.HarnessError):
            pair.exchange_bytes("A1", b'{"op":"PING"}\n')


class TestProcesses(unittest.TestCase):
    def test_no_leftover_processes(self):
        mine = str(RUN_ROOT)
        left = []
        for d in Path("/proc").iterdir():
            if not d.name.isdigit():
                continue
            try:
                argv = (d / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if any(mine.encode() in a for a in argv):
                left.append((d.name, [a.decode("utf-8", "replace") for a in argv if a]))
        self.assertEqual(left, [], "witness or validator processes of this run are still alive")


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for case in (TestAcceptance, TestParity, TestRig, TestHarness, TestReachability, TestProcesses):
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


if __name__ == "__main__":
    unittest.main()

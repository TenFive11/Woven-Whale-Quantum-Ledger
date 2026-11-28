"""Seeded mutation runs against the pinned reference and the Rust diff binary (spec 5.5).

    python3 -I verification/kernel_parity/run_extended.py --steps 200000 [--seed S]

Prints the Python version and the signing library (the runner's own libcrypto), then the seed, then the report; minimised disagreements go to stdout as vector lines.
Stdlib only. Never run with -O.
"""
import argparse
import json
import platform
import random
import ssl
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare as cmp  # noqa: E402
import gen_mutations as gm  # noqa: E402
import reference_adapter as ra  # noqa: E402
import vectors as vec  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
RUNNER = REPO / "verification" / "run_p5_multiheight_testnet.py"
VECTORS_DIR = Path(__file__).resolve().parent / "vectors"
BATCH_VECTORS = 2000
MAX_MINIMISED = 5


@dataclass
class Result:
    report: cmp.Report = field(default_factory=cmp.Report)
    outcomes: Counter = field(default_factory=Counter)
    op_counts: Counter = field(default_factory=Counter)
    vectors: int = 0
    by_id: dict = field(default_factory=dict)
    minimised: list = field(default_factory=list)   # (disagreement, minimised vector or None)
    errors: list = field(default_factory=list)       # run-level failures (crash, empty batch, signature checks)
    sig_checked: int = 0
    sig_libcrypto: int = 0   # of sig_checked, receipts whose libcrypto signature was present and compared
    batches: int = 0

    @property
    def failed(self) -> bool:
        return bool(self.errors or self.report.disagreements or self.report.bad_exclusions)


def _log(msg):
    print(msg, file=sys.stderr, flush=True)


def _rust(binary, vectors_list):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "batch.jsonl"
        p.write_text("".join(vec.dump_vector(v) for v in vectors_list), encoding="utf-8")
        return cmp.run_rust(binary, p)


def _failures(ref, binary, vectors_list):
    py = [o for v in vectors_list for o in ref.run_vector(v)]
    rs = _rust(binary, vectors_list)
    return py, rs, cmp.compare(py, rs, {v["id"]: v for v in vectors_list})


def _outcomes(py, rs):
    """Python outcome of every step that was compared (the comparator's own rule)."""
    rmap = {(o["id"], o["step"]): o for o in rs}
    c = Counter()
    for p in py:
        r = rmap.get((p["id"], p["step"]))
        if r is None or r["outcome"] == "excluded" or "out_of_scope" in (p["outcome"], r["outcome"]):
            continue
        c[p["outcome"]] += 1
    return c


def _check_signatures(py, rs, res):
    """Spec 5.7 items 2 and 5 on every compared receipt: pure == libcrypto (when present) == sig_hex == Rust's."""
    rmap = {(o["id"], o["step"]): o for o in rs}
    for p in py:
        r = rmap.get((p["id"], p["step"]))
        if p["outcome"] != "receipt" or r is None or r["outcome"] != "receipt":
            continue
        env = p["env"]
        if "sig_hex" not in r:
            res.errors.append("signature error at %s step %d: the Rust receipt has no sig_hex" % (p["id"], p["step"]))
            continue
        sigs = [p["sig_hex"], env["pure_sig"], r["sig_hex"]] + ([env["libcrypto_sig"]] if env["libcrypto_sig"] is not None else [])
        if env["libcrypto_sig"] is not None:
            res.sig_libcrypto += 1
        if len(set(sigs)) != 1:
            res.errors.append("signature mismatch at %s step %d: %r" % (p["id"], p["step"], sigs))
        res.sig_checked += 1


def _find_crashers(py, binary, vs, limit=5):
    """Bisect a batch the Rust side (or the comparator) fell over on, down to single vectors."""
    out = []

    def crashes(part):
        ids = {v["id"] for v in part}
        sub = [o for o in py if o["id"] in ids]
        try:
            cmp.compare(sub, _rust(binary, part), {v["id"]: v for v in part})
            return False
        except (RuntimeError, cmp.CompareError):
            return True

    def bis(part):
        if len(out) >= limit or not part or not crashes(part):
            return
        if len(part) == 1:
            out.append(part[0])
            return
        mid = len(part) // 2
        bis(part[:mid])
        bis(part[mid:])

    bis(vs)
    return out


def run_steps(parents, seed, steps, ref, binary, batch_vectors=BATCH_VECTORS,
              minimise_calls=150, minimise_seconds=15.0) -> Result:
    _log("seed=%d" % seed)
    res = Result()
    rep = res.report
    batch = 0
    while rep.compared < steps:
        bseed = seed + batch
        vs = gm.generate(parents, bseed, batch_vectors)
        batch += 1
        res.batches = batch
        res.vectors += len(vs)
        for v in vs:
            res.op_counts.update(v["provenance"]["ops"])
        py = [o for v in vs for o in ref.run_vector(v)]
        try:
            rs = _rust(binary, vs)
            r = cmp.compare(py, rs, {v["id"]: v for v in vs})
        except (RuntimeError, cmp.CompareError) as e:
            res.errors.append("seed=%d batch %d (mutator_seed=%d): %s" % (seed, batch, bseed, e))
            for v in _find_crashers(py, binary, vs):
                res.errors.append("crashing vector: " + vec.dump_vector(v).rstrip())
            break
        rep.compared += r.compared
        rep.out_of_scope += r.out_of_scope
        rep.excluded += r.excluded
        rep.bad_exclusions += r.bad_exclusions
        rep.disagreements += r.disagreements
        res.outcomes.update(_outcomes(py, rs))
        _check_signatures(py, rs, res)
        ids = {d["id"] for d in r.disagreements + r.bad_exclusions}
        res.by_id.update({v["id"]: v for v in vs if v["id"] in ids})
        _log("batch %d (mutator_seed=%d): compared so far %d of %d" % (batch, bseed, rep.compared, steps))
        if r.compared == 0:
            res.errors.append("seed=%d batch %d (mutator_seed=%d) compared 0 steps: out_of_scope=%d excluded=%d "
                              "bad_exclusions=%d" % (seed, batch, bseed, r.out_of_scope, len(r.excluded),
                                                     len(r.bad_exclusions)))
        if r.disagreements or r.bad_exclusions or r.compared == 0:
            break
    if ref.stub_calls:
        res.errors.append("the reference called a stub: %r" % (ref.stub_calls[:5],))
    _minimise_all(res, ref, binary, minimise_calls, minimise_seconds)
    return res


def _minimise_all(res, ref, binary, calls, seconds):
    seen, printed = set(), set()
    todo = res.report.disagreements + res.report.bad_exclusions
    if todo:
        _log("minimising up to %d of %d failures (budget %d calls / %.0fs each)" % (
            MAX_MINIMISED, len(todo), calls, seconds))
    for d in todo[:MAX_MINIMISED * 4]:   # raw lines first: a timeout while minimising must not lose them
        v = res.by_id.get(d["id"])
        if v is not None and d["id"] not in printed:
            printed.add(d["id"])
            if len(printed) <= MAX_MINIMISED:
                _log(cmp.format_failure(d, v))
    for d in todo:
        if len(seen) >= MAX_MINIMISED:
            break
        if d["id"] in seen:
            continue
        seen.add(d["id"])
        v = res.by_id.get(d["id"])
        if v is None or not 0 <= d["step"] < len(v["steps"]):
            res.minimised.append((d, None))
            continue
        cut = dict(v, steps=v["steps"][:d["step"] + 1])   # later steps cannot matter; the failing step is now last
        field_ = d.get("field")
        small = gm.minimise(cut, lambda c: _still_fails(ref, binary, c, field_),
                            max_calls=calls, max_seconds=seconds)
        res.minimised.append((d, small))


def _still_fails(ref, binary, candidate, field_) -> bool:
    """The same failure: a disagreement on the same field (or a bad exclusion) at the last step."""
    try:
        _, _, r = _failures(ref, binary, [candidate])
    except (cmp.CompareError, RuntimeError):
        return False
    last = len(candidate["steps"]) - 1
    if field_ is None:
        return any(b["step"] == last for b in r.bad_exclusions)
    return any(d["step"] == last and d.get("field") == field_ for d in r.disagreements)


def failure_message(res, seed) -> str:
    msgs = ["seed=%d" % seed] + list(res.errors)
    for d, small in res.minimised[:MAX_MINIMISED]:
        v = res.by_id.get(d["id"])
        if v is None:
            msgs.append("DISAGREEMENT %s step %s field %s: id not among this batch's vectors "
                        "(python=%r rust=%r)" % (d["id"], d["step"], d.get("field"), d.get("python"), d.get("rust")))
            continue
        msgs.append(cmp.format_failure(d, v))
        msgs.append("minimised: " + vec.dump_vector(small).rstrip())
    return "\n".join(msgs)


def load_reference():
    module = ra.load_reference(RUNNER, ra.PIN_SHA256)
    return ra.Reference(module, ra.handler_source(RUNNER.read_text(encoding="utf-8")))


def version_line(ref) -> str:
    """The Python and the library the reference signs with (not the ssl module's OpenSSL)."""
    return "python=%s sign_backend=%s libcrypto=%s libcrypto_path=%s ssl_openssl=%s" % (
        platform.python_version(), ref.module.ED25519_BACKEND, ref.libcrypto, ref.libcrypto_path,
        ssl.OPENSSL_VERSION)


def parent_vectors():
    out = []
    for p in sorted(VECTORS_DIR.glob("*.jsonl*")):
        if not p.name.startswith("mutated"):
            out += vec.load_vectors(p)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--steps", type=int, required=True)
    ap.add_argument("--seed", type=int, default=None)
    a = ap.parse_args(argv)
    seed = a.seed if a.seed is not None else random.SystemRandom().randrange(2 ** 31)
    ref = load_reference()
    print(version_line(ref), flush=True)
    print("seed=%d" % seed, flush=True)
    res = run_steps(parent_vectors(), seed, a.steps, ref, cmp.rust_binary())
    r = res.report
    print("vectors=%d compared=%d out_of_scope=%d excluded=%d bad_exclusions=%d disagreements=%d" % (
        res.vectors, r.compared, r.out_of_scope, len(r.excluded), len(r.bad_exclusions), len(r.disagreements)))
    print("outcomes=" + json.dumps(res.outcomes, sort_keys=True))
    print("operators=" + json.dumps(res.op_counts, sort_keys=True))
    print("signatures_checked=%d libcrypto_checked=%d" % (res.sig_checked, res.sig_libcrypto))
    if res.failed:
        print(failure_message(res, seed))
    return 1 if res.failed else 0


if __name__ == "__main__":
    sys.exit(main())

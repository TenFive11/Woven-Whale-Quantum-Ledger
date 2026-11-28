"""Seeded mutation runs against the pinned reference and the Rust diff binary (spec 5.5).

    python3 -I verification/kernel_parity/run_extended.py --steps 200000 [--seed S]

Prints the seed first, then the report; minimised disagreements go to stdout as vector lines.
Stdlib only. Never run with -O.
"""
import argparse
import json
import random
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
    minimised: list = field(default_factory=list)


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


def run_steps(parents, seed, steps, ref, binary, batch_vectors=BATCH_VECTORS) -> Result:
    res = Result()
    rep = res.report
    batch = 0
    while rep.compared < steps:
        vs = gm.generate(parents, seed + batch, batch_vectors)
        batch += 1
        res.vectors += len(vs)
        for v in vs:
            res.op_counts.update(v["provenance"]["ops"])
        py, rs, r = _failures(ref, binary, vs)
        rep.compared += r.compared
        rep.out_of_scope += r.out_of_scope
        rep.excluded += r.excluded
        rep.bad_exclusions += r.bad_exclusions
        rep.disagreements += r.disagreements
        res.outcomes.update(_outcomes(py, rs))
        ids = {d["id"] for d in r.disagreements + r.bad_exclusions}
        res.by_id.update({v["id"]: v for v in vs if v["id"] in ids})
    seen = set()
    for d in rep.disagreements + rep.bad_exclusions:
        if len(seen) >= MAX_MINIMISED:
            break
        if d["id"] in seen:
            continue
        seen.add(d["id"])
        res.minimised.append((d, gm.minimise(res.by_id[d["id"]], lambda c: _still_fails(ref, binary, c))))
    return res


def _still_fails(ref, binary, candidate) -> bool:
    try:
        _, _, r = _failures(ref, binary, [candidate])
    except (cmp.CompareError, RuntimeError):
        return False
    return bool(r.disagreements or r.bad_exclusions)


def load_reference():
    module = ra.load_reference(RUNNER, ra.PIN_SHA256)
    return ra.Reference(module, ra.handler_source(RUNNER.read_text(encoding="utf-8")))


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
    print("seed=%d" % seed, flush=True)
    res = run_steps(parent_vectors(), seed, a.steps, load_reference(), cmp.rust_binary())
    r = res.report
    print("vectors=%d compared=%d out_of_scope=%d excluded=%d bad_exclusions=%d disagreements=%d" % (
        res.vectors, r.compared, r.out_of_scope, len(r.excluded), len(r.bad_exclusions), len(r.disagreements)))
    print("outcomes=" + json.dumps(res.outcomes, sort_keys=True))
    print("operators=" + json.dumps(res.op_counts, sort_keys=True))
    for d, small in res.minimised:
        print(cmp.format_failure(d, res.by_id[d["id"]]))
        print("minimised: " + vec.dump_vector(small), end="")
    return 1 if (r.disagreements or r.bad_exclusions) else 0


if __name__ == "__main__":
    sys.exit(main())

"""Seven seeded faults in the Rust kernel, each of which the parity harness must catch.

    python3 -I kernel/mutants/run_mutants.py <repo> <workdir>

Each mutant replaces exactly one `// guard:<marker>` line in a copy of kernel/ (target/ excluded),
builds the copy (`cargo build --locked --offline --release`, cwd = the copied kernel dir) and runs
woven-diff on the hand-written vectors. A mutant counts as caught ONLY if the comparison report
holds a disagreement on its intended (vector, field); disagreements elsewhere are printed but do
not count. A build failure or a woven-diff crash/nonzero exit is NOT caught. The repo's own kernel/
tree is never touched. Stdlib only. Never run with -O.
"""
import os
import shutil
import subprocess
import sys
import time
from collections import namedtuple
from pathlib import Path

Mutant = namedtuple("Mutant", "marker replacement intended note")

MUTANTS = [
    Mutant("monotonic",
           "    let _ = (h, seq); // guard:monotonic",
           ("hw-reg-seq", "outcome"), "drops the regression check"),
    Mutant("equal_seq",
           "    if (h, seq) == (p.height, p.max_seq) { return Ok(Store::Write); } // guard:equal_seq",
           ("hw-conflict-lock_val", "outcome"), "treats an equal (height, seq) as an advance"),
    Mutant("last_key_wins",
           "        Some(_) => {} // guard:last_key_wins",
           ("hw-dup-seq", "watermark_after"), "keeps the first value of a duplicate key"),
    Mutant("ensure_ascii",
           "        if cp > 0x7e { let mut b = [0u8; 4]; out.extend_from_slice(char::from_u32(cp).unwrap_or('?').encode_utf8(&mut b).as_bytes()); continue; } if !(0x20..=0x7e).contains(&cp) { push_unicode_escape(out, cp); continue; } // guard:ensure_ascii",
           ("hw-lv-astral-del-solidus", "signed_body_b64"), "writes DEL and non-ASCII as raw UTF-8 (only controls below 0x20 stay escaped)"),
    Mutant("sort_keys",
           "    let sorted: Vec<&(&str, Field)> = fields.iter().collect(); // guard:sort_keys",
           ("hw-adv-fresh", "signed_body_b64"), "keeps insertion order"),
    Mutant("bool_not_int",
           "    let v = match v { Some(Value::Bool(b)) => return Some(i64::from(*b)), other => other }; // guard:bool_not_int",
           ("hw-bad-height-bool", "outcome"), "accepts a bool as an integer"),
    Mutant("silence",
           "fn silent(prior: Option<&Watermark>) -> Step { refuse(\"bad_request\", prior) } // guard:silence",
           ("hw-sil-invalid-utf8", "outcome"), 'returns Refusal("bad_request") instead of silence'),
]


class MarkerError(RuntimeError):
    pass


def _lines_with(text, marker):
    tag = "// guard:" + marker
    return [i for i, l in enumerate(text.split("\n")) if l.rstrip().endswith(tag)]


def locate(files, marker):
    """files: {path: text}. The one path holding the marker line, else MarkerError."""
    hits = [(p, len(_lines_with(t, marker))) for p, t in sorted(files.items())]
    hits = [(p, n) for p, n in hits if n]
    if sum(n for _, n in hits) != 1:
        raise MarkerError(f"marker guard:{marker} found {sum(n for _, n in hits)} times (want exactly 1): {hits}")
    return hits[0][0]


def apply_mutant(text, marker, replacement):
    idx = _lines_with(text, marker)
    if len(idx) != 1:
        raise MarkerError(f"marker guard:{marker} found {len(idx)} times (want exactly 1)")
    if not replacement.rstrip().endswith("// guard:" + marker) or "\n" in replacement:
        raise MarkerError(f"replacement for guard:{marker} must be one line ending in its marker")
    lines = text.split("\n")
    if lines[idx[0]] == replacement:
        raise MarkerError(f"replacement for guard:{marker} equals the original line")
    lines[idx[0]] = replacement
    return "\n".join(lines)


def caught(disagreements, intended):
    vid, fld = intended
    return any(d["id"] == vid and d["field"] == fld for d in disagreements)


def others(disagreements, intended):
    vid, fld = intended
    return sum(1 for d in disagreements if not (d["id"] == vid and d["field"] == fld))


def summary(n):
    return f"{n} of {len(MUTANTS)} mutants caught at their intended comparison"


# ---- the part that needs cargo and the pinned reference ----------------------------------

def copy_kernel(repo, dest):
    shutil.copytree(repo / "kernel", dest, ignore=shutil.ignore_patterns("target"))


def build(kdir, target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    r = subprocess.run(["cargo", "build", "--locked", "--offline", "--release"], cwd=kdir, env=env,
                       capture_output=True, text=True, check=False)
    return r.returncode == 0, (r.stdout + r.stderr)[-2000:]


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    repo, work = Path(argv[1]).resolve(), Path(argv[2]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(repo / "verification" / "kernel_parity"))
    import compare as cmp
    import reference_adapter as ra
    import vectors as vec

    runner = repo / "verification" / "run_p5_multiheight_testnet.py"
    vpath = repo / "verification" / "kernel_parity" / "vectors" / "handwritten.jsonl"
    vlist = vec.load_vectors(vpath)
    by_id = {v["id"]: v for v in vlist}
    ref = ra.Reference(ra.load_reference(runner, ra.PIN_SHA256), ra.handler_source(runner.read_text(encoding="utf-8")))
    py = [o for v in vlist for o in ref.run_vector(v)]
    print(f"python observations: {len(py)} steps over {len(vlist)} hand-written vectors")
    target = work / "target"   # shared: dependencies build once, workspace crates rebuild per copy

    def evaluate(name, edit):
        kdir = work / name / "kernel"
        if kdir.parent.exists():
            shutil.rmtree(kdir.parent)
        copy_kernel(repo, kdir)
        if edit:
            files = {str(p.relative_to(kdir)): p.read_text(encoding="utf-8") for p in kdir.rglob("*.rs")}
            rel = locate(files, edit.marker)
            (kdir / rel).write_text(apply_mutant(files[rel], edit.marker, edit.replacement), encoding="utf-8")
        ok, log = build(kdir, target)
        if not ok:
            return None, f"build failed: {log}"
        try:
            rs = cmp.run_rust(target / "release" / "woven-diff", vpath)
        except RuntimeError as e:
            return None, f"woven-diff failed: {str(e)[:300]}"
        return cmp.compare(py, rs, by_id), ""

    t0 = time.time()
    rep, err = evaluate("unmutated", None)
    if rep is None:
        print(f"unmutated copy: {err}")
        return 1
    print(f"unmutated: {rep.compared} compared, {len(rep.disagreements)} disagreements")
    if rep.disagreements or rep.bad_exclusions:
        print("FAIL: the unmutated copy must give 0 disagreements")
        return 1

    n = 0
    for m in MUTANTS:
        print(f"\nmutant guard:{m.marker} ({m.note})")
        print(f"  replacement: {m.replacement.strip()}")
        print(f"  intended: vector {m.intended[0]} field {m.intended[1]}")
        rep, err = evaluate(m.marker, m)
        if rep is None:
            print(f"  NOT CAUGHT: {err}")
            continue
        hit = caught(rep.disagreements, m.intended)
        print(f"  intended comparison disagreed: {'yes' if hit else 'no'}")
        print(f"  other disagreements (not counted): {others(rep.disagreements, m.intended)}")
        for d in rep.disagreements[:5]:
            print(f"    {d['id']} step {d['step']} {d['field']}")
        print(f"  => {'CAUGHT' if hit else 'NOT CAUGHT'}")
        n += hit
    print(f"\n{summary(n)}")
    print(f"runtime: {time.time() - t0:.0f}s")
    return 0 if n == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

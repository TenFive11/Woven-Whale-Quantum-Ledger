"""Byte-for-byte differential of two woven-strict-diff binaries over the full strict corpus.

    python3 -I differential.py <corpus.json> <outdir> <label_a>=<bin_a> <label_b>=<bin_b>

The stdin lines are built exactly as verification/test_ed25519_strict_rust.py's `vector_line`
builds them (copied here, not imported). Each binary is run on the full corpus in the conformance
mode (no argument) and with `--production`, and with `--policy`, `--reasons` and `--clauses`.
Outputs (stdout, stderr, exit status) are saved per binary and compared byte for byte.
Exit 0 only if every pair is identical and each corpus mode printed one line per vector.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

assert __debug__, "run without -O"


def vector_line(v) -> str:
    if v["layer"] == "text":
        key = v["key_text"].encode("utf-8", "surrogatepass").hex()
        sig = v["sig_text"].encode("utf-8", "surrogatepass").hex()
        return "\t".join(("T", v["id"], key, v["msg_hex"], sig))
    return "\t".join(("B", v["id"], v["key_hex"], v["msg_hex"], v["sig_hex"]))


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def main(argv):
    corpus, outdir = Path(argv[1]), Path(argv[2])
    bins = dict(a.split("=", 1) for a in argv[3:5])
    outdir.mkdir(parents=True, exist_ok=True)
    raw = corpus.read_bytes()
    doc = json.loads(raw)
    vectors = doc["vectors"]
    stdin = "".join(vector_line(v) + "\n" for v in vectors).encode()
    (outdir / "stdin.tsv").write_bytes(stdin)
    print(f"corpus {corpus.name} sha256 {sha(raw)}: {len(vectors)} vectors "
          f"({sum(v['layer'] == 'text' for v in vectors)} text layer)")
    print(f"stdin lines {stdin.count(b'\n')}, sha256 {sha(stdin)}")
    for label, b in bins.items():
        print(f"binary {label}: {b} sha256 {sha(Path(b).read_bytes())}")
    modes = [("conformance", [], stdin), ("production", ["--production"], stdin),
             ("policy", ["--policy"], b""), ("reasons", ["--reasons"], b""), ("clauses", ["--clauses"], b"")]
    ok = True
    for mode, args, data in modes:
        res = {}
        for label, b in bins.items():
            r = subprocess.run([b, *args], input=data, capture_output=True, check=False, timeout=900)
            res[label] = r
            (outdir / f"{label}.{mode}.stdout").write_bytes(r.stdout)
            (outdir / f"{label}.{mode}.stderr").write_bytes(r.stderr)
            acc = sum(1 for line in r.stdout.splitlines() if line.split(b"\t")[1:2] == [b"1"]) if data else None
            extra = f", {len(r.stdout.splitlines())} lines, {acc} accepted" if data else ""
            print(f"  {mode:11s} {label}: exit {r.returncode}, stdout sha256 {sha(r.stdout)}{extra}, "
                  f"stderr {len(r.stderr)} bytes")
            if r.returncode != 0:
                ok = False
            if data and len(r.stdout.splitlines()) != len(vectors):
                ok = False
                print(f"  {mode} {label}: line count is not the vector count")
        (a, ra), (bl, rb) = res.items()
        same = ra.stdout == rb.stdout and ra.stderr == rb.stderr and ra.returncode == rb.returncode
        print(f"  {mode:11s} {a} vs {bl}: {'IDENTICAL' if same else 'DIFFERENT'} (stdout, stderr, exit)")
        if not same:
            ok = False
            la, lb = ra.stdout.splitlines(), rb.stdout.splitlines()
            diffs = [(x, y) for x, y in zip(la, lb) if x != y]
            print(f"    {len(diffs)} differing lines; first 20:")
            for x, y in diffs[:20]:
                print(f"    {a}: {x.decode(errors='replace')}\n    {bl}: {y.decode(errors='replace')}")
    print("RESULT:", "IDENTICAL on every mode" if ok else "DIFFERENCE or error (above)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

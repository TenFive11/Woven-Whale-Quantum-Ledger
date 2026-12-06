#!/usr/bin/env python3
"""M3-INT-02 row-for-row audit of the 5.0.0 and 5.1.0 campaign results.

Usage: python3 -I audit_rows.py <model_normal dir> <results v500 dir> <results v510 dir>

For each of the 14 exact campaigns it checks:
  - the v510 JSONL equals the archive's frozen model JSONL row for row (every field);
  - the v500 JSONL equals the model JSONL row for row;
  - v500 and v510 JSONL files are byte-identical.
It also compares both report.json files campaign by campaign, ignoring only
the fields that must differ between profiles (lock and vendor), and checks that
each profile compiled the dalek version it claims and no other.

Exit status 0 only if every check holds.
"""
import hashlib
import json
import pathlib
import re
import sys

EXACT = [
    "A_canonical", "A_early_identity", "A_identity", "A_subgroup",
    "R_canonical", "R_early_identity", "R_identity", "R_subgroup",
    "accept_all_sized", "baseline", "equation", "length_guard",
    "reject_all", "scalar_guard",
]
# Report fields that legitimately differ between the two profiles.
PROFILE_FIELDS = {"lock_sha256", "vendor"}


def rows(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError as e:
                    raise SystemExit(f"{path}:{n}: bad JSON: {e}")
    return out


def compare(a, b):
    """Return (row count a, row count b, list of differing indices)."""
    diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    return len(a), len(b), diffs


def sha(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def dalek_versions(stderr_dir):
    """Every curve25519-dalek version named in a 'Compiling' line of any stderr."""
    found = set()
    for p in sorted(pathlib.Path(stderr_dir).glob("*.stderr")):
        for m in re.finditer(r"Compiling curve25519-dalek v(\d+\.\d+\.\d+)",
                             p.read_text(encoding="utf-8", errors="replace")):
            found.add(m.group(1))
    return sorted(found)


def main(argv):
    if len(argv) != 4:
        raise SystemExit(__doc__)
    model, r500, r510 = (pathlib.Path(a) for a in argv[1:])
    failures = []

    print(f"{'campaign':18} {'model rows':>10} {'v500=model':>10} {'v510=model':>10} {'v500==v510 bytes':>16}  outcomes")
    for name in EXACT:
        m = rows(model / f"{name}.model.jsonl")
        a = rows(r500 / f"exact_{name}.jsonl")
        b = rows(r510 / f"exact_{name}.jsonl")
        la, lm, da = compare(a, m)
        lb, _, db = compare(b, m)
        same_bytes = sha(r500 / f"exact_{name}.jsonl") == sha(r510 / f"exact_{name}.jsonl")
        ok_a = la == lm and not da
        ok_b = lb == lm and not db
        if not (ok_a and ok_b and same_bytes):
            failures.append(name)
        counts = {}
        for r in b:
            counts[r.get("outcome")] = counts.get(r.get("outcome"), 0) + 1
        print(f"{name:18} {lm:>10} {str(ok_a):>10} {str(ok_b):>10} {str(same_bytes):>16}  {dict(sorted(counts.items()))}")
        for label, d in (("v500", da), ("v510", db)):
            for i in d[:3]:
                print(f"    {label} row {i} differs from model")

    rep_a = json.loads((r500 / "report.json").read_text(encoding="utf-8"))
    rep_b = json.loads((r510 / "report.json").read_text(encoding="utf-8"))
    keys = sorted(set(rep_a) | set(rep_b))
    print()
    print("report.json fields compared:", ", ".join(k for k in keys if k not in PROFILE_FIELDS))
    for k in keys:
        if k in PROFILE_FIELDS:
            print(f"  {k}: v500={json.dumps(rep_a.get(k))} v510={json.dumps(rep_b.get(k))} (profile-specific)")
            continue
        if rep_a.get(k) != rep_b.get(k):
            failures.append(f"report.{k}")
            print(f"  DIFFERS {k}")
    if rep_a.get("lock_sha256") == rep_b.get("lock_sha256"):
        failures.append("report.lock_sha256 identical: the profiles are not distinct")

    va, vb = dalek_versions(r500), dalek_versions(r510)
    print()
    print(f"compiled curve25519-dalek versions: v500={va} v510={vb}")
    if va != ["5.0.0"]:
        failures.append(f"v500 compiled {va}")
    if vb != ["5.1.0"]:
        failures.append(f"v510 compiled {vb}")

    print()
    print("FAILURES:", failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

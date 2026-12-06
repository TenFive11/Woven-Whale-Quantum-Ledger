"""Per-campaign evidence of the INT-02 runs, read from the runner's own records.

Usage: python3 -I structured_evidence.py <results dir holding v500/ and v510/>

A build campaign is a record with its own cargo-metadata run: the runner writes
<kind>_<name>.command.json, .stdout and .stderr, and <kind>_<name>_metadata.*. Records without one
(the rustc version query, and exact_baseline_smoke, which reruns `cargo test --lib` in
exact_baseline's already-built target directory) are listed apart, compared by exit status only.
For every build campaign of each profile this prints:
- the curve25519-dalek versions compiled (cargo's "Compiling" lines in the build's stderr);
- the version cargo metadata resolved;
- the cargo exit status;
- the failing test names and the panic sites (file:line, the thread name dropped).

It then compares each campaign of v510 with the same campaign of v500. The identity of a failure
is the exit status, the sorted failing tests and the sorted panic sites.

Exit 0 when:
- each of the two profiles has the same set of campaigns;
- every v510 campaign compiled 5.1.0 only, and resolved 5.1.0;
- every v500 campaign compiled 5.0.0 only;
- each campaign's identity is equal across the two profiles.
Exit 1 otherwise; 2 on a usage error. Stdlib only. Never run it with -O.
"""
import json
import re
import sys
from pathlib import Path

COMPILING = re.compile(r"Compiling curve25519-dalek v(\S+)")
FAILED = re.compile(r"^test (\S+) \.\.\. FAILED$", re.M)
PANIC = re.compile(r"^thread '([^']+)' \(\d+\) panicked at (\S+?):?$", re.M)
RESOLVED = re.compile(r'"name":"curve25519-dalek","version":"([^"]+)"')


def records(profile):
    """(build campaigns, other records) of one profile, each sorted."""
    builds, others = set(), set()
    for f in profile.glob("*.command.json"):
        stem = f.name[: -len(".command.json")]
        if stem.endswith("_metadata") or stem == "cargo":
            continue
        (builds if (profile / f"{stem}_metadata.command.json").exists() else others).add(stem)
    return sorted(builds), sorted(others)


def rc_of(profile, name):
    return json.loads(read(profile / f"{name}.command.json"))["rc"]


def read(path):
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def evidence(profile, name):
    rc = rc_of(profile, name)
    err = read(profile / f"{name}.stderr")
    out = read(profile / f"{name}.stdout")
    meta = read(profile / f"{name}_metadata.stdout")
    return {
        "compiled": sorted(set(COMPILING.findall(err))),
        "resolved": sorted(set(RESOLVED.findall(meta))),
        "rc": rc,
        "failed": sorted(FAILED.findall(out)),
        "panics": sorted(site for _, site in PANIC.findall(err)),
    }


def identity(e):
    return (e["rc"], tuple(e["failed"]), tuple(e["panics"]))


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    root = Path(argv[1])
    v500, v510 = root / "v500", root / "v510"
    (names500, others500), (names510, others510) = records(v500), records(v510)
    ok = True
    if others500 != others510:
        print(f"OTHER RECORDS DIFFER: v500 {others500}, v510 {others510}")
        ok = False
    for name in others510:
        if name in others500:
            same = rc_of(v500, name) == rc_of(v510, name)
            print(f"other record {name}: rc v500={rc_of(v500, name)} v510={rc_of(v510, name)} -> "
                  f"{'SAME' if same else 'PROBLEM: exit status differs'}")
            ok = ok and same
    if names500 != names510:
        print(f"CAMPAIGN SETS DIFFER: only v500 {sorted(set(names500) - set(names510))}, "
              f"only v510 {sorted(set(names510) - set(names500))}")
        ok = False
    counts = {}
    for name in names510:
        a = evidence(v500, name) if name in names500 else None
        b = evidence(v510, name)
        kind = name.split("_", 1)[0]
        problems = []
        if b["compiled"] != ["5.1.0"]:
            problems.append(f"v510 compiled {b['compiled']}")
        if b["resolved"] != ["5.1.0"]:
            problems.append(f"v510 resolved {b['resolved']}")
        if a is not None and a["compiled"] != ["5.0.0"]:
            problems.append(f"v500 compiled {a['compiled']}")
        same = a is not None and identity(a) == identity(b)
        if not same:
            problems.append("identity differs from v500")
        verdict = "SAME" if not problems else "PROBLEM: " + "; ".join(problems)
        counts.setdefault(kind, [0, 0])
        counts[kind][0] += 1
        counts[kind][1] += not problems
        print(f"{name}: compiled={b['compiled']} resolved={b['resolved']} rc={b['rc']} "
              f"failed={b['failed']} panics={b['panics']} -> {verdict}")
        ok = ok and not problems
    for kind, (total, good) in sorted(counts.items()):
        print(f"{kind}: {good} of {total} campaigns compiled and resolved 5.1.0 with the v500 identity")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

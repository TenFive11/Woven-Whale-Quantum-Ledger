"""Summarise the resolved dependency graph of two kernel copies (5.0.0 and 5.1.0).

Usage: python3 -I metadata_summary.py <canonical kernel copy> <5.1.0 kernel copy>
Prints, for each copy: the package count, every dalek crate's version, source checksum-free id and
enabled features, and then every package whose (name, version, features, dependency edges) differ
between the two copies. Stdlib only.
"""
import json
import subprocess
import sys


def graph(kernel):
    out = subprocess.run(
        ["cargo", "metadata", "--locked", "--offline", "--format-version", "1"],
        cwd=kernel, check=True, capture_output=True, text=True,
    ).stdout
    meta = json.loads(out)
    names = {p["id"]: (p["name"], p["version"]) for p in meta["packages"]}
    nodes = {}
    for node in meta["resolve"]["nodes"]:
        name, version = names[node["id"]]
        deps = sorted(f"{names[d['pkg']][0]} {names[d['pkg']][1]}" for d in node["deps"])
        nodes[name] = (version, tuple(sorted(node["features"])), tuple(deps))
    return nodes


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    old, new = graph(argv[1]), graph(argv[2])
    for label, nodes in (("5.0.0 copy", old), ("5.1.0 copy", new)):
        print(f"{label}: {len(nodes)} packages")
        for name in sorted(n for n in nodes if "dalek" in n):
            version, features, _ = nodes[name]
            print(f"  {name} {version} features={list(features)}")
        legacy = sorted(n for n, v in nodes.items() if "legacy_compatibility" in v[1])
        print(f"  packages with legacy_compatibility: {legacy}")
    print("differences (name: 5.0.0 copy -> 5.1.0 copy):")
    changed = 0
    for name in sorted(set(old) | set(new)):
        a, b = old.get(name), new.get(name)
        if a == b:
            continue
        changed += 1
        if a is None or b is None:
            print(f"  {name}: {a} -> {b}")
            continue
        parts = []
        if a[0] != b[0]:
            parts.append(f"version {a[0]} -> {b[0]}")
        if a[1] != b[1]:
            parts.append(f"features {list(a[1])} -> {list(b[1])}")
        if a[2] != b[2]:
            parts.append(f"deps {sorted(set(a[2]) ^ set(b[2]))}")
        print(f"  {name}: " + "; ".join(parts))
    print(f"{changed} package(s) differ")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

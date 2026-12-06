"""Check that the INT-01 hunk audit classifies every file of the 5.0.0 -> 5.1.0 diff.

Usage: python3 -I diff_inventory.py <dalek-5.0.0-to-5.1.0.diff> <m3-int-01 README.md>

Prints one line per file of the diff: its path (relative to the crate root), lines added and removed,
and the class the README's section 2 table gives it. A table cell may name a file directly, or
several with a {a,b} brace group, as the README does. Exit 0 when every file has exactly one class,
1 when one has none or more than one, 2 on a usage error. Stdlib only. Never run it with -O.
"""
import re
import sys
from pathlib import Path

HEADER = re.compile(r"^diff -ruN \S+ 5\.1\.0/curve25519-dalek-5\.1\.0/(\S+)$")


def files_of(diff_text):
    out, current = {}, None
    for line in diff_text.splitlines():
        m = HEADER.match(line)
        if m:
            current = m.group(1)
            out[current] = [0, 0]
        elif current and line.startswith("+") and not line.startswith("+++"):
            out[current][0] += 1
        elif current and line.startswith("-") and not line.startswith("---"):
            out[current][1] += 1
    return out


def expand(cell):
    """`a`, `b/{c,d}.rs` and `{x,y}/z.rs` patterns in one table cell, as concrete paths."""
    paths = []
    for token in re.findall(r"`([^`]+)`", cell):
        stack = [token]
        while stack:
            t = stack.pop()
            m = re.search(r"\{([^{}]*)\}", t)
            if m:
                for alt in m.group(1).split(","):
                    stack.append(t[: m.start()] + alt.strip() + t[m.end():])
            else:
                paths.append(t)
    return paths


def classes_of(readme_text):
    section = readme_text.split("## 2.", 1)[1].split("## 3.", 1)[0]
    out = {}
    for line in section.splitlines():
        cols = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cols) != 4 or cols[0] in ("File", "---"):
            continue
        for path in expand(cols[0]):
            out.setdefault(path, []).append(cols[2].replace("*", ""))
    return out


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    files = files_of(Path(argv[1]).read_text(encoding="utf-8"))
    classes = classes_of(Path(argv[2]).read_text(encoding="utf-8"))
    ok = True
    for path in sorted(files):
        added, removed = files[path]
        got = classes.get(path, [])
        verdict = got[0] if len(got) == 1 else ("UNCLASSIFIED" if not got else f"AMBIGUOUS {got}")
        ok = ok and len(got) == 1
        print(f"{path}\t+{added}/-{removed}\t{verdict}")
    extra = sorted(set(classes) - set(files))
    print(f"files in the diff: {len(files)}; classified: {sum(len(classes.get(p, [])) == 1 for p in files)}; "
          f"table entries naming no file of the diff: {extra}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

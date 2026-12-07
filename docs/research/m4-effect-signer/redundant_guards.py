#!/usr/bin/env python3
"""Remove each probe-classified signer guard and search again (research probe).

    python3 -I docs/research/m4-effect-signer/redundant_guards.py <verification dir> <empty temp dir>

The cases are the guards that effect_signer.GUARDS classifies as "probe:<case>". For each case,
the probe copies verification/m4_signer and verification/ed25519_strict into its
own directory under the temp dir, deletes one guard from the copy of effect_signer.py by exact text
replacement (the text must occur once), and runs the complete unmutated three-round search on the
copy. Each of these guards refuses steps in the unmutated search (the suite checks its refusal
count), so removing it lets the search take steps it refused before. A case with no violation shows that removing the guard changes nothing the monitor can see
within these bounds; the README says, per guard, why. The repository's files are not changed.
Cases run one after another, each in its own process: the largest searches need most of the
memory of a 16 GB machine, and two at once were killed for lack of it.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from pathlib import Path

CASES = {
    "nil_with_proof": ('raise Refused("NIL_WITH_PROOF")', "pass"),
    "precommit_with_proof": ('raise Refused("PRECOMMIT_WITH_PROOF")', "pass"),
    "precommit_unlock_mismatch": ('raise Refused("PRECOMMIT_UNLOCK_PREVOTE_MISMATCH")', "pass"),
    "nothing_to_release": ('raise Refused("NOTHING_TO_RELEASE")', "pass"),
}


def run_case(name: str, root: Path) -> None:
    sys.path.insert(0, str(root))
    from m4_signer import search  # noqa: E402  (the modified copy)
    t = time.time()
    r = search.explore(search.Config(rounds=(0, 1, 2)))
    print(f"{name}: states={r.states} edges={r.edges} complete={r.complete} "
          f"violations={sorted(r.violations)} ({time.time() - t:.0f} s)", flush=True)


def prepare(name: str, verification: Path, tmp: Path) -> Path:
    root = tmp / name
    ignore = shutil.ignore_patterns("__pycache__")
    shutil.copytree(verification / "m4_signer", root / "m4_signer", ignore=ignore)
    shutil.copytree(verification / "ed25519_strict", root / "ed25519_strict", ignore=ignore)
    target = root / "m4_signer" / "effect_signer.py"
    old, new = CASES[name]
    text = target.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise SystemExit(f"{name}: the guard text occurs {text.count(old)} times, expected once")
    target.write_text(text.replace(old, new), encoding="utf-8")
    return root


def main(argv: list) -> int:
    if len(argv) == 4 and argv[1] == "--case":
        run_case(argv[2], Path(argv[3]))
        return 0
    if len(argv) != 3:
        raise SystemExit(__doc__)
    verification, tmp = Path(argv[1]).resolve(), Path(argv[2]).resolve()
    failed = False
    for name in CASES:
        root = prepare(name, verification, tmp)
        p = subprocess.run([sys.executable, "-I", __file__, "--case", name, str(root)],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
        sys.stdout.write(p.stdout)
        if p.returncode != 0:
            sys.stdout.write(f"{name}: exit {p.returncode}\n")
            failed = True
        sys.stdout.flush()
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

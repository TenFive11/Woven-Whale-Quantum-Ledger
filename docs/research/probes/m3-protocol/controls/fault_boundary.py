"""M3-PROTO boundary mutation control: build woven-strict-diff from a copy of kernel/ with planted
faults of kernel/mutants/run_strict_faults.py applied (marker-line replacement), or unpatched.

    python3 -I fault_boundary.py <repo> <workdir> <fault>[+<fault>...]|none

Prints the built binary's path; run the protocol suite with WOVEN_STRICT_DIFF_BIN set to it. The
repository's kernel/ is never touched. Stdlib only; never run with -O.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

repo, work, name = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), sys.argv[3]
sys.path.insert(0, str(repo / "kernel" / "mutants"))
from run_mutants import copy_kernel  # noqa: E402
from run_strict_faults import FAULTS  # noqa: E402
from run_witness_faults import kernel_sources, patch_sources  # noqa: E402

kdir = work / f"kernel-{name}"
copy_kernel(repo, kdir)
if name != "none":
    by_name = {f.name: f for f in FAULTS}
    edits = [e for n in name.split("+") for e in by_name[n].edits]
    for rel, text in patch_sources(kernel_sources(kdir), edits).items():
        (kdir / rel).write_text(text, encoding="utf-8")
        print("patched", rel, file=sys.stderr)
env = dict(os.environ, CARGO_TARGET_DIR=str(work / f"target-{name}"))
r = subprocess.run(["cargo", "build", "--locked", "--offline", "--release", "-p", "woven-kernel",
                    "--bin", "woven-strict-diff", "--message-format=json"], cwd=kdir, env=env,
                   capture_output=True, text=True, check=False)
assert r.returncode == 0, r.stderr[-3000:]
exes = [json.loads(line).get("executable") for line in r.stdout.splitlines() if line.startswith("{")]
exes = [e for e in exes if e and e.endswith("woven-strict-diff")]
assert exes, "cargo reported no woven-strict-diff executable"
print(exes[-1])

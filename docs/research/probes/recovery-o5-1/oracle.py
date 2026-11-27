#!/usr/bin/env python3
"""Build the O5.1 test oracle: a copy of run_p5_multiheight_testnet.py with oracle.patch applied,
in a directory of its own. Used only to show that verification/test_p5_recovery_o5_1.py passes
on an implementation of the interface it fixes and catches the mutations. It is not the
implementation: the runner in verification/ is never patched.

usage: python3 -I oracle.py <verification dir> <out dir>
then:  O51_MODULE_DIR=<out dir> python3 -I verification/test_p5_recovery_o5_1.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    src, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    if (out / "run_p5_multiheight_testnet.py").exists():
        print(f"{out} already holds a runner; give an empty directory", file=sys.stderr)
        return 2
    (out / "verification").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src / "run_p5_multiheight_testnet.py", out / "verification" / "run_p5_multiheight_testnet.py")
    p = subprocess.run(["patch", "-p1", "--forward", "--no-backup-if-mismatch", "-d", str(out), "-i", str(HERE / "oracle.patch")],
                       capture_output=True, text=True)
    if p.returncode != 0:
        print(p.stdout + p.stderr, file=sys.stderr)
        return 1
    shutil.move(str(out / "verification" / "run_p5_multiheight_testnet.py"), str(out / "run_p5_multiheight_testnet.py"))
    (out / "verification").rmdir()
    print(f"oracle runner: {out / 'run_p5_multiheight_testnet.py'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

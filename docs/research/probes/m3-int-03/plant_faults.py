#!/usr/bin/env python3
"""Planted faults for verification/ed25519_strict/policy_context.py (M3-INT-03/05).

    python3 -I plant_faults.py <repo> <workdir>

Copies <repo>/verification into <workdir>/<fault>/, replaces one exact line or block of
policy_context.py per fault, and runs the copy's test_ed25519_strict_policy_context.py from a temp
directory. Every fault must make the suite fail. Exit 0 iff all are caught. The pinned runner is
copied byte for byte (the loader checks its sha256). Never run with -O.
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile

assert __debug__, "run without -O"

FAULTS = {
    "no_downgrade_check": ("        if RANK[nxt.sig_policy] < RANK[prev.sig_policy]:\n", "        if False:\n"),
    "no_strict_admission": ("        if self.sig_policy == STRICT:\n            for vid", "        if False:\n            for vid"),
    "cert_under_successor_policy": ("        policy = self.policy_of(prev.epoch)\n", "        policy = nxt.sig_policy\n"),
    "fallback_on_failure": ("            return False     # not cached",
                            "            ok = bool(self.verifiers.legacy(key, msg, sig)); return ok     # not cached"),
    "stale_epoch_uses_active": ("        if epoch not in self.rosters:\n            return False ",
                                "        if epoch not in self.rosters:\n            epoch = self.active_epoch\n        if False:\n            return False "),
    "claimed_epoch_ignored_mismatch": ("            if not self.trust_claimed_epoch:\n                return False\n",
                                       "            if not self.trust_claimed_epoch:\n                pass\n"),
    "historical_signing_allowed": ("        if epoch != self.active_epoch:\n", "        if False:\n"),
    "digest_without_policy": ('                           "sig_policy": self.sig_policy},', "                           },"),
    "quorum_one": ("        return len(axis) - (len(axis) - 1) // 3", "        return 1"),
    "no_successor_check": ("        if nxt.epoch != prev.epoch + 1:\n", "        if False:\n"),
    "unknown_policy_accepted": ("    if not isinstance(policy, str) or policy not in RANK:\n", "    if False:\n"),
}


def main(repo: pathlib.Path, work: pathlib.Path) -> int:
    missed = 0
    for name, (old, new) in FAULTS.items():
        d = work / name
        shutil.copytree(repo / "verification", d / "verification", ignore=shutil.ignore_patterns("__pycache__"))
        f = d / "verification/ed25519_strict/policy_context.py"
        text = f.read_text(encoding="utf-8")
        assert text.count(old) == 1, f"{name}: marker found {text.count(old)} times"
        f.write_text(text.replace(old, new), encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([sys.executable, "-I", str(d / "verification/test_ed25519_strict_policy_context.py")],
                               cwd=tmp, capture_output=True, text=True, check=False)
        last = [ln for ln in r.stderr.splitlines() if ln.startswith(("OK", "FAILED"))]
        caught = r.returncode != 0 and bool(last) and last[-1].startswith("FAILED")
        missed += not caught
        print(f"{name}\t{'caught' if caught else 'MISSED'}\trc={r.returncode}\t{last[-1] if last else r.stderr[-200:]!r}")
    print(f"{len(FAULTS) - missed} of {len(FAULTS)} planted faults caught")
    return 0 if missed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(pathlib.Path(sys.argv[1]).resolve(), pathlib.Path(sys.argv[2]).resolve()))

"""Milestone 2 gate 2: M1 as recorded at a616149 and the pinned runner are unchanged.

- The pinned runner `verification/run_p5_multiheight_testnet.py` has sha256 `7fa457b6...eb9d`,
  the harness's pin (`witness_m2.rig.PIN_SHA256`) is that value, and `rig.load_runner` refuses a
  copy that differs in one byte (`PinError`).
- Every file of M1's parity suite, vector runner, vectors and mutant runner has the sha256 it had
  at a616149 (recorded below from `git show a616149:<path>`), so the M1 suite applies unchanged.
- `advance()` keeps its M1 signature (its results are held by the rerun M1 parity suite and by
  `kernel/woven-kernel/tests/handler.rs`).

The hashes are constants, so the test needs no git history (CI checks out one commit).
    cd "$(mktemp -d)" && python3 -I <repo>/verification/test_witness_m2_frozen.py
Stdlib only. Never run with -O.
"""
import hashlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verification"))

from witness_m2 import rig  # noqa: E402

RUNNER_SHA256 = "7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d"

# sha256 of each file at a616149 (M1 done).
M1_AT_A616149 = {
    "verification/test_kernel_parity.py": "f60dfbb4624c7372e9c4e66056af36c9c1522beaae13112628d7eeb8db63cc35",
    "verification/kernel_parity/capture.py": "a9d5dff21aea36faf4c81b3ab7afbe76058c8d36f852f31fde1fa7b2541a6009",
    "verification/kernel_parity/compare.py": "3dcaac97f05b92f3defbcd28ffb9355fe961eddd8327169c658994dacf39ffcc",
    "verification/kernel_parity/gen_mutations.py": "5e0c6c9c370fba475af1eae2ae4adfc8527c5590b55264983ae5ef8a684710cf",
    "verification/kernel_parity/make_handwritten.py": "c3b56913b594867da0f72030b4312444a691df3ea7e0bfe8a2637d5c5d56e934",
    "verification/kernel_parity/reference_adapter.py": "1ea0f432067c44f9022bf872894a79aac68708b16bcaaf987666907a171b3d41",
    "verification/kernel_parity/run_extended.py": "12f1a797985861e67efde67a27c6bd430b81665519d96e2b084a3aa69705cde3",
    "verification/kernel_parity/vectors.py": "da2a8ef69fad68b963fb2c3152a5bb5d165d061741a2de99cd4887a65982dbb3",
    "verification/kernel_parity/vectors/README.md": "0f8acf50fefa30265fc21be03b424da4a6a0dbd6db490446e36fac2eed4dc0dd",
    "verification/kernel_parity/vectors/captured.jsonl.gz": "718b74c9a3f3dd9b2ebdbdd602335f31a76c3430fc43223dfc15b0ec735769c0",
    "verification/kernel_parity/vectors/handwritten.jsonl": "6ae0e617e42bf8bb13dcac0f42d736b137e486c464a3d8a8ee70bfaffa082f36",
    "kernel/mutants/run_mutants.py": "613b1395fb0cb8a37f8c3c9c437ad18d97939a29236f6f7ea30c206e40387825",
    "kernel/mutants/test_run_mutants.py": "ebf235c4535ca68d14af9ff80eff3f192c7040ab159f7dc0f631b1d724fcb88d",
    "kernel/woven-diff/Cargo.toml": "e5f93d84042324d24b6de8be9c4c7227005c319e3c6f1701a7b0f2f36c7ceab5",
    "kernel/woven-diff/src/b64.rs": "30eda58a2b2d3fe44d4ff7307ec02edf67c795d7f018a4447d503a5955a0119f",
    "kernel/woven-diff/src/main.rs": "1939142f4d079d023351e197bad52dbabca5c5f47ce5daff1a8d3ee5288f09ae",
    "kernel/woven-diff/src/obs.rs": "07bfa29a756b280796aac1e3548db85fedb2dcdc1cf441767b64b5a2a088b295",
    "kernel/woven-diff/src/vector.rs": "b19085926cf8bb9b698a534d7bf9414f5071ec8db8146da509a372bc34ff2da4",
    "kernel/woven-diff/tests/cli.rs": "925e3fa1b401ded132425d0d158ec3a4985c8998c80cf001f4f93187d71638cc",
}
ADVANCE_SIGNATURE = "pub fn advance(cfg: &WitnessConfig, prior: Option<&Watermark>, data: &[u8]) -> Step {"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestFrozen(unittest.TestCase):
    def test_runner_is_pinned(self):
        self.assertEqual(rig.PIN_SHA256, RUNNER_SHA256)
        self.assertEqual(sha256(REPO / "verification" / "run_p5_multiheight_testnet.py"), RUNNER_SHA256)

    def test_load_runner_refuses_a_changed_copy(self):
        d = Path(tempfile.mkdtemp(prefix="woven-m2-frozen-"))
        try:
            copy = d / "run_p5_multiheight_testnet.py"
            shutil.copyfile(rig.RUNNER, copy)
            with open(copy, "ab") as f:
                f.write(b"\n")
            with self.assertRaises(rig.PinError):
                rig.load_runner(copy)
        finally:
            shutil.rmtree(d)

    def test_m1_files_are_as_at_a616149(self):
        changed = {p: sha256(REPO / p) for p, want in M1_AT_A616149.items()
                   if not (REPO / p).is_file() or sha256(REPO / p) != want}
        self.assertEqual(changed, {}, "M1 files differ from a616149 (gate 2: M1 is frozen)")

    def test_no_m1_file_is_missing_from_the_list(self):
        listed = set(M1_AT_A616149)
        on_disk = {str(p.relative_to(REPO)) for root in ("verification/kernel_parity", "kernel/woven-diff")
                   for p in (REPO / root).rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual(on_disk - listed, set(), "a file was added to M1's harness after a616149")

    def test_advance_keeps_its_signature(self):
        src = (REPO / "kernel" / "woven-kernel" / "src" / "witness" / "advance.rs").read_text(encoding="utf-8")
        self.assertEqual([line for line in src.splitlines() if line.startswith("pub fn advance(")],
                         [ADVANCE_SIGNATURE])


if __name__ == "__main__":
    unittest.main()

"""Read-only probe: what Ed25519Keyring.verify_hex does with a signature that is not text."""
import sys
REPO = "/home/user/Woven-Whale-Quantum-Ledger"
sys.path.insert(0, REPO + "/verification/kernel_parity")
import reference_adapter as ra  # noqa: E402
m = ra.load_reference(REPO + "/verification/run_p5_multiheight_testnet.py", ra.PIN_SHA256)
kr = m.Ed25519Keyring(("w1",))
for bad in (5, None, ["ab"], "zz", "ab", ""):
    try:
        print(repr(bad), "->", kr.verify_hex("w1", b"x", bad))
    except Exception as e:
        print(repr(bad), "-> raises", type(e).__name__)
print("unknown id ->", kr.verify_hex("nobody", b"x", "00" * 64))

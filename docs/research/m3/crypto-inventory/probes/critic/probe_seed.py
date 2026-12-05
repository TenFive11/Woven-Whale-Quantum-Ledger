import sys
REPO="/home/user/Woven-Whale-Quantum-Ledger"
sys.path.insert(0, REPO+"/verification/kernel_parity")
import reference_adapter as ra
from pathlib import Path
m = ra.load_reference(Path(REPO+"/verification/run_p5_multiheight_testnet.py"))
for seed in (bytes(31), bytes(33), b""):
    st = (0,0,-1,-1,"Nil","")
    try:
        r = m.sign_witness_receipt(seed, "wit1", "v1", st); print(len(seed), "any-backend sign ok", r["sig_hex"][:16])
    except Exception as e: print(len(seed), "any-backend", type(e).__name__, e)
    print(len(seed), "pure sign", m.ed25519_sign(seed, b"x").hex()[:16])

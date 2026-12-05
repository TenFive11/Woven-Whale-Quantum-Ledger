import sys, ssl, ctypes.util
REPO="/home/user/Woven-Whale-Quantum-Ledger"
sys.path.insert(0, REPO+"/verification/kernel_parity")
import reference_adapter as ra
from pathlib import Path
m = ra.load_reference(Path(REPO+"/verification/run_p5_multiheight_testnet.py"))
print("ssl module (TLS, T1):", ssl.OPENSSL_VERSION)
print("find_library('crypto'):", ctypes.util.find_library("crypto"))
print("runner Ed25519 libcrypto (B2):", ra.signing_library(m))
import _ssl; print("_ssl file:", _ssl.__file__)

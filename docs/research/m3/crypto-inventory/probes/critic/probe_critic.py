import sys, hashlib
REPO="/home/user/Woven-Whale-Quantum-Ledger"
sys.path.insert(0, REPO+"/verification/kernel_parity")
import reference_adapter as ra
from pathlib import Path
m = ra.load_reference(Path(REPO+"/verification/run_p5_multiheight_testnet.py"))
print("backend", m.ED25519_BACKEND, m._LIBCRYPTO is not None)
kr = m.Ed25519Keyring(("v1","v2"))
msg = b"critic-msg"
sig = bytes.fromhex(kr.sign_hex("v1", msg))
print("cache0", len(m._VERIFY_CACHE))
print("verify_hex", kr.verify_hex("v1", msg, sig.hex()), "cache", len(m._VERIFY_CACHE))
# verify_qc path etc all via verify_any; pure path:
print("pure", m.ed25519_verify(bytes.fromhex(kr.pub_hex("v1")), msg, sig), "cache", len(m._VERIFY_CACHE))
# memo returns stale/independent of backend: poison check - memo keyed only by bytes
# divergence: identity with non-canonical encodings
P = 2**255-19
ident = (1).to_bytes(32,"little")
noncanon_y = (P+1).to_bytes(32,"little")  # y = p+1 == 1 mod p
negzero = bytearray(ident); negzero[31] |= 0x80; negzero = bytes(negzero)
S0 = (0).to_bytes(32,"little")
for name, A, R in [("canon",ident,ident),("A y=p+1",noncanon_y,ident),("A negzero",negzero,ident),("R y=p+1",ident,noncanon_y)]:
    s = R+S0
    print(name, "pure", m._ed25519_verify_uncached(A, b"anything", s), "lib", m._LIBCRYPTO.verify(A, b"anything", s))
# small-order: order-2 point (0,-1): y = p-1
o2 = (P-1).to_bytes(32,"little")
cp=cl=0
for i in range(16):
    mm = bytes([i])
    cp += m._ed25519_verify_uncached(o2, mm, ident+S0); cl += m._LIBCRYPTO.verify(o2, mm, ident+S0)
print("order2 accepted pure", cp, "lib", cl)
for bad in (5, None, ["ab"]):
    try: print(repr(bad), kr.verify_hex("v1", msg, bad))
    except Exception as e: print(repr(bad), type(e).__name__)

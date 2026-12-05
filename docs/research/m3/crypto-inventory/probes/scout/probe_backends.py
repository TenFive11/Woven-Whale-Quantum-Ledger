"""Read-only probe (scout m3-crypto-inventory). Loads the pinned runner through the repository's
own pinned loader (kernel_parity/reference_adapter.load_reference) and observes: the selected
Ed25519 backend, whether the verify memo is reached under it, and a few edge inputs on both
verifiers. Nothing is written to the repository."""
import sys
REPO = "/home/user/Woven-Whale-Quantum-Ledger"
sys.path.insert(0, REPO + "/verification/kernel_parity")
import reference_adapter as ra  # noqa: E402

m = ra.load_reference(REPO + "/verification/run_p5_multiheight_testnet.py", ra.PIN_SHA256)
print("runner_sha256", m._woven_verified_sha256)
print("ED25519_BACKEND", m.ED25519_BACKEND, "libcrypto", ra.signing_library(m))

# 1. Is the memo reached by the selected backend?
seed = bytes(range(32))
pub = m.ed25519_public_key(seed)
msg = b"probe"
sig = m.ed25519_sign(seed, msg)
print("cache_len_before", len(m._VERIFY_CACHE))
print("verify_any", m.ed25519_verify_any(pub, msg, sig), "cache_len_after_verify_any", len(m._VERIFY_CACHE))
print("verify_pure_memo", m.ed25519_verify(pub, msg, sig), "cache_len_after_pure", len(m._VERIFY_CACHE))
print("cache_key_types", [tuple(type(x).__name__ for x in k) + (len(k),) for k in m._VERIFY_CACHE][:1])
kr = m.Ed25519Keyring(("w1",))
n0 = len(m._VERIFY_CACHE)
s = kr.sign_hex("w1", b"x")
print("keyring.verify_hex", kr.verify_hex("w1", b"x", s), "cache_delta", len(m._VERIFY_CACHE) - n0)

# 2. Edge inputs, both verifiers (uncached pure-Python; libcrypto if loaded).
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
ident = (1).to_bytes(32, "little")
ident_noncanon = (P + 1).to_bytes(32, "little")          # y = 2^255 - 18
ident_negzero = ((1) | (1 << 255)).to_bytes(32, "little") # x = 0 with sign bit 1
order2 = (P - 1).to_bytes(32, "little")                  # (0, -1), order 2
zero_s = bytes(32)
lib = m._LIBCRYPTO


def both(label, pk, mg, sg):
    pure = m._ed25519_verify_uncached(pk, mg, sg)
    ossl = lib.verify(pk, mg, sg) if lib is not None else None
    print("%-44s pure=%-5s libcrypto=%s" % (label, pure, ossl))
    return pure, ossl


s_plus_l = (int.from_bytes(sig[32:], "little") + L).to_bytes(32, "little")
both("honest signature", pub, msg, sig)
both("S + L", pub, msg, sig[:32] + s_plus_l)
both("A=identity R=identity S=0", ident, b"any", ident + zero_s)
both("A=identity(y=2^255-18) R=identity S=0", ident_noncanon, b"any", ident + zero_s)
both("A=identity(neg zero) R=identity S=0", ident_negzero, b"any", ident + zero_s)
both("A=identity R=identity(y=2^255-18) S=0", ident, b"any", ident_noncanon + zero_s)
acc = [0, 0]
for i in range(16):
    p_, o_ = m._ed25519_verify_uncached(order2, b"m%d" % i, ident + zero_s), (lib.verify(order2, b"m%d" % i, ident + zero_s) if lib else None)
    acc[0] += bool(p_)
    acc[1] += bool(o_)
print("A=order-2 point R=identity S=0, 16 messages: accepted pure=%d libcrypto=%s" % (acc[0], acc[1] if lib else None))

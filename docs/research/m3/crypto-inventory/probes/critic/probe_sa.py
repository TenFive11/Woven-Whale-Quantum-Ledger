import sys, importlib.util
REPO="/home/user/Woven-Whale-Quantum-Ledger"
spec = importlib.util.spec_from_file_location("s_a_ro", REPO+"/verification/refinement/s_a.py")
s_a = importlib.util.module_from_spec(spec); sys.modules["s_a_ro"]=s_a; spec.loader.exec_module(s_a)
P = 2**255-19
ident = (1).to_bytes(32,"little"); S0=bytes(32)
nc = (P+1).to_bytes(32,"little"); nz = bytearray(ident); nz[31]|=0x80; nz=bytes(nz)
for name,A,R in [("canon",ident,ident),("A y=p+1",nc,ident),("A negzero",nz,ident),("R y=p+1",ident,nc)]:
    try: print(name, "S_A", s_a.ed25519_verify(A, b"anything", R+S0))
    except Exception as e: print(name, "S_A raises", type(e).__name__)
o2=(P-1).to_bytes(32,"little")
print("order2 S_A", sum(bool(s_a.ed25519_verify(o2, bytes([i]), ident+S0)) for i in range(16)))

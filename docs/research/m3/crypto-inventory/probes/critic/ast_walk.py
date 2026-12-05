import ast, sys, subprocess, collections
root = sys.argv[1]
files = subprocess.run(["git","-C",root,"ls-files","*.py"],capture_output=True,text=True).stdout.split()
files = [f for f in files if not f.startswith((".claude/","docs/"))]
CRYPTO_MODS = {"hashlib","hmac","ssl","secrets","ctypes","ctypes.util","cryptography","nacl","base64","random","uuid","zlib","binascii"}
KEYW = ("sign","verif","sha","hash","digest","hmac","ed25519","seed","pub","cert","nonce","urandom","token_","compare_digest","crc","pin","fingerprint","key")
out = collections.defaultdict(list)
imports = collections.defaultdict(set)
for f in files:
    src = open(f"{root}/{f}",encoding="utf-8").read()
    try: t = ast.parse(src)
    except SyntaxError as e: print("SYNTAX",f,e); continue
    for n in ast.walk(t):
        if isinstance(n,(ast.Import,ast.ImportFrom)):
            names = [a.name for a in n.names] if isinstance(n,ast.Import) else [n.module or ""]
            for nm in names:
                if nm.split(".")[0] in {m.split(".")[0] for m in CRYPTO_MODS}:
                    imports[f].add(nm)
        if isinstance(n,ast.Call):
            fn = n.func
            if isinstance(fn,ast.Attribute):
                base = fn.value.id if isinstance(fn.value,ast.Name) else ("<expr>")
                name = f"{base}.{fn.attr}"
            elif isinstance(fn,ast.Name):
                name = fn.id
            else: continue
            low = name.lower()
            if any(k in low for k in KEYW) or name.split(".")[0] in ("hashlib","hmac","secrets","ssl","os") and ("urandom" in low or name.split(".")[0]!="os"):
                out[f].append((n.lineno,name))
for f in sorted(set(out)|set(imports)):
    print(f"== {f} imports={sorted(imports.get(f,()))}")
    c = collections.Counter(nm for _,nm in out[f])
    for nm,k in sorted(c.items()):
        lines = [l for l,x in out[f] if x==nm]
        print(f"   {nm} x{k}: {lines[:12]}{'...' if len(lines)>12 else ''}")

"""Print a TLC error trace of WovenP2_Live as one line per step: what changed.

usage: python3 -I summarize_trace.py <tlc.log>
Stdlib only. Reads the state dumps TLC prints and diffs consecutive states.
"""
import re
import sys

REC = re.compile(r"\[[^\[\]]*\]")


def states(text):
    parts = re.split(r"\nState (\d+): ([^\n]*)\n", text)
    out = []
    for i in range(1, len(parts) - 1, 3):
        num, label, body = parts[i], parts[i + 1], parts[i + 2]
        vars_, cur = {}, None
        for line in body.splitlines():
            m = re.match(r"/\\ (\w+) = (.*)", line)
            if m:
                cur = m.group(1)
                vars_[cur] = m.group(2)
            elif line.startswith(" ") and cur:
                vars_[cur] += " " + line.strip()
            else:
                break
        out.append((int(num), label, vars_))
    return out


def per_key(val):
    """Split a TLC function a :> x @@ b :> y into {a: x}; else None."""
    val = val.strip()
    if val.startswith("("):
        val = val[1:-1]
    if ":>" not in val:
        return None
    res, depth, buf = [], 0, ""
    for ch in val + "@@":
        buf += ch
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>" and not buf.endswith("->") and not buf.endswith(":>"):
            depth -= 1
        if depth == 0 and buf.endswith("@@"):
            res.append(buf[:-2].strip())
            buf = ""
    d = {}
    for item in res:
        if ":>" in item:
            k, v = item.split(":>", 1)
            d[k.strip()] = v.strip()
    return d


def diff(a, b):
    ch = []
    for k in b:
        if a.get(k) == b[k]:
            continue
        if k in ("prevotes", "precommits", "byzPrevotes", "byzPrecommits", "certs", "byzProps"):
            new = sorted(set(REC.findall(b[k])) - set(REC.findall(a.get(k, ""))))
            ch.append(f"{k}+{' '.join(new)}")
            continue
        pa, pb = per_key(a.get(k, "")), per_key(b[k])
        if pa is not None and pb is not None:
            for kk in pb:
                if pa.get(kk) != pb[kk]:
                    if k in ("dlvPv", "dlvPc", "dlvCert", "proofs"):
                        new = sorted(set(REC.findall(pb[kk])) - set(REC.findall(pa.get(kk, ""))))
                        ch.append(f"{k}[{kk}]+{' '.join(new)}")
                    elif k in ("firstProp", "pvProofHist"):
                        ia, ib = per_key(pa.get(kk, "")) or {}, per_key(pb[kk]) or {}
                        for r in ib:
                            if ia.get(r) != ib[r]:
                                ch.append(f"{k}[{kk}][{r}]={ib[r]}")
                    else:
                        ch.append(f"{k}[{kk}]={pb[kk]}")
        else:
            ch.append(f"{k}={b[k]}")
    return "; ".join(ch)


def main():
    text = open(sys.argv[1], encoding="utf-8").read()
    st = states(text)
    for (n0, _, a), (n1, lab, b) in zip(st, st[1:]):
        print(f"{n1:3d}: {diff(a, b)}")


if __name__ == "__main__":
    main()

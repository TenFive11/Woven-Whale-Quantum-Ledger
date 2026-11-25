"""Independent recomputation of the headline numbers in the ROF-5 / MU-5 material of 2026-11-24
(docs/research/rof5-mu5-assessment.md). Nothing here imports the supplied package; each check
would fail if the claim were false. Stdlib only, about 2 s.

Run:   python3 -I docs/research/probes/rof5-mu5/independent_probes.py     compare with independent_probes_output.txt
"""
from fractions import Fraction as F
from itertools import product
from math import ceil

W = (20, 25, 25, 20, 10)
THETA = 70
out = []

def check(name, ok, detail):
    out.append((name, ok, detail))

def gate(states, theta=THETA):
    p = sum(w for w, x in zip(W, states) if x is True)
    u = sum(w for w, x in zip(W, states) if x is None)
    return "ACCEPT" if p >= theta else "REJECT" if p + u < theta else "MU_MISSING"

# 1. 243 patterns: 19 / 115 / 109
counts = {"ACCEPT": 0, "REJECT": 0, "MU_MISSING": 0}
loop = decisive = reversed_ = 0
by_status = {"ACCEPT": 0, "REJECT": 0, "MU_MISSING": 0}
for s in product((True, False, None), repeat=5):
    g = gate(s)
    counts[g] += 1
    holes = [i for i, x in enumerate(s) if x is None]
    for fill in product((True, False), repeat=len(holes)):
        t = list(s)
        for i, v in zip(holes, fill):
            t[i] = v
        loop += 1
        by_status[g] += 1
        if g != "MU_MISSING":
            decisive += 1
            reversed_ += gate(tuple(t)) != g
check("243 patterns give 19 ACCEPT, 115 REJECT, 109 MU_MISSING at threshold 70",
      counts == {"ACCEPT": 19, "REJECT": 115, "MU_MISSING": 109}, counts)
check("completions: 1,024 in all (4^5), of which 356 complete a pattern that was already decided",
      (loop, decisive) == (1024, 356), f"loop={loop} decisive={decisive} by status of the pattern={by_status}")
check("no completion of missing evidence reverses an ACCEPT or a REJECT", reversed_ == 0, f"reversed={reversed_}")
# why: the 668 other 'completions' start from MU_MISSING, where any outcome is allowed, so they test nothing
check("1,024 - 356 = 668 completions start from MU_MISSING and cannot fail the check", loop - decisive == 668 == by_status["MU_MISSING"], loop - decisive)

# 2. threshold 0.80: 7 accepting patterns
check("threshold 80: 7 of 243 patterns accept", sum(gate(s, 80) == "ACCEPT" for s in product((True, False, None), repeat=5)) == 7, "")

# 3. stopping rule, Beta(a, b) prior, benefit S and cost c per attempt
def fail_prob(a, b, k):       # P(first k attempts all fail)
    p = F(1)
    for j in range(k):
        p *= F(b + j, a + b + j)
    return p
def net(a, b, ratio, k):      # expected net gain in units of c, cap of k attempts
    return ratio * (1 - fail_prob(a, b, k)) - sum(fail_prob(a, b, j) for j in range(k))
def argmax_cap(a, b, ratio, upto=200):
    best = max(range(upto), key=lambda k: (net(a, b, ratio, k), -k))
    return best
def formula(a, b, ratio):
    return max(0, ceil(F(a) * ratio - a - b))
table = {r: argmax_cap(1, 1, F(r)) for r in (3, 5, 7, 10, 20)}
check("uniform prior: optimal caps 1, 3, 5, 8, 18 at benefit/cost 3, 5, 7, 10, 20 (by direct maximisation)",
      table == {3: 1, 5: 3, 7: 5, 10: 8, 20: 18}, table)
ok = all(net(a, b, F(r), formula(a, b, F(r))) == max(net(a, b, F(r), k) for k in range(120))
         for a, b in ((1, 1), (1, 3), (3, 1), (2, 5)) for r in (0, 1, 2, 3, 5, 7, 10, 20, 33))
check("K* = max(0, ceil(a S/c - a - b)) attains the maximum for 4 integer priors x 9 ratios", ok, "")
five = [F(n, 20) for n in range(100, 181) if argmax_cap(1, 1, F(n, 20)) == 5 or net(1, 1, F(n, 20), 5) == max(net(1, 1, F(n, 20), k) for k in range(60))]
check("uniform prior: a cap of five is optimal exactly for 6 <= S/c <= 7 (ties at both ends)", (min(five), max(five)) == (6, 7), f"{min(five)}..{max(five)}")
check("ties: caps 4 and 5 at S/c = 6; caps 5 and 6 at S/c = 7",
      net(1, 1, F(6), 4) == net(1, 1, F(6), 5) and net(1, 1, F(7), 5) == net(1, 1, F(7), 6), "")
# two parties with different ratios disagree on the cap: the 'for either side' wording fails
check("ratios 20 and 5 give caps 18 and 3: what one side should stop, the other should not", (formula(1, 1, 20), formula(1, 1, 5)) == (18, 3), "")

# 4. sequential likelihood ratio, 12 flips, q0 = 1/5 vs q1 = 4/5, threshold 20
def ever_cross(q):
    total = F(0)
    for bits in product((0, 1), repeat=12):
        k = hit = 0
        for i, bit in enumerate(bits, 1):
            k += bit
            lr = (F(4, 5) / F(1, 5)) ** k * (F(1, 5) / F(4, 5)) ** (i - k)
            if lr >= 20:
                hit = 1
                break
        if hit:
            p = F(1)
            for bit in bits:
                p *= q if bit else 1 - q
            total += p
    return total
n0, n1 = ever_cross(F(1, 5)), ever_cross(F(4, 5))
check("4,096 paths: P(ever cross | null) = 147193/9765625 and | alternative = 9420352/9765625",
      (n0, n1) == (F(147193, 9765625), F(9420352, 9765625)), f"{n0} ({float(n0):.8f}), {n1} ({float(n1):.8f})")
check("Ville bound holds: null crossing probability <= 1/20", n0 <= F(1, 20), float(n0))

# 5. forged evidence, every re-ask a fresh draw, no missing evidence: per-sensor pass 1 - 0.7^(k+1)
def accept_prob(p):
    return sum(_prob(s, p) for s in product((True, False), repeat=5) if gate(s) == "ACCEPT")
def _prob(s, p):
    r = F(1)
    for x in s:
        r *= p if x else 1 - p
    return r
forged = {k: accept_prob(1 - F(7, 10) ** (k + 1)) for k in (0, 1, 3, 5)}
check("forged acceptance, no missing evidence, every re-ask a fresh draw: 0.0572 at once, 0.9104 after five re-asks (a model, not a measurement)",
      round(float(forged[0]), 4) == 0.0572 and round(float(forged[5]), 4) == 0.9104 and forged[5] == F(455194170180451286393283363249, 500000000000000000000000000000),
      {k: round(float(v), 6) for k, v in forged.items()})

# 6. the two cpc_gate functions pasted in the message
def gate_v1(states, weights=W, threshold=70):
    if len(states) != len(weights) or not all(x is True or x is False or x is None for x in states):
        raise ValueError
    positive = sum(w for w, x in zip(weights, states) if x is True)
    missing = sum(w for w, x in zip(weights, states) if x is None)
    return "ACCEPT" if positive >= threshold else "REJECT" if positive + missing < threshold else "MU_MISSING"
def gate_v2(states, weights=W, threshold=70):
    if len(states) != len(weights) or not all(x in (True, False, None) for x in states):
        raise ValueError
    positive = sum(w for w, x in zip(weights, states) if x is True)
    missing = sum(w for w, x in zip(weights, states) if x is None)
    if positive >= threshold:
        return "ACCEPT"
    if positive + missing < threshold:
        return "REJECT"
    return "MU_MISSING"
same = all(gate_v1(s) == gate_v2(s) == gate(s) for s in product((True, False, None), repeat=5))
check("both pasted cpc_gate functions agree on all 243 proper inputs", same, "")
check("pasted example [True, True, None, None, False] is MU_MISSING", gate_v1([True, True, None, None, False]) == "MU_MISSING", "")
try:
    gate_v1([1, 1, 1, 1, 1]); v1 = "accepted the input"
except ValueError:
    v1 = "ValueError"
v2 = gate_v2([1, 1, 1, 1, 1])
check("DEFECT in the second pasted cpc_gate: five passes written as 1 are let through validation and REJECTED "
      "(1 == True, so `x in (True, False, None)` holds, but `x is True` does not)", (v1, v2) == ("ValueError", "REJECT"), f"first version: {v1}; second version: {v2}")
try:
    gate_v1([True, True, 0, 0, 0]); v1z = "accepted the input"
except ValueError:
    v1z = "ValueError"
v2z = gate_v2([True, True, 0, 0, 0])
check("the same defect takes 0 for a failed attestation without complaint", (v1z, v2z) == ("ValueError", "REJECT"), f"first version: {v1z}; second version: {v2z}")

bad = [o for o in out if not o[1]]
for name, ok, detail in out:
    print(("PASS  " if ok else "FAIL  ") + name + (f"   [{detail}]" if detail != "" else ""))
print(f"PASS {len(out) - len(bad)} FAIL {len(bad)}")
raise SystemExit(1 if bad else 0)

#!/usr/bin/env python3
"""Negative controls: show that the checks in exact_checks.py can fail when the formula is wrong.
Run: python3 -I exact_checks_controls.py /abs/path/to/exact_checks.py"""
import importlib.util, sys
from fractions import Fraction as F
from math import floor, ceil, log, sqrt

spec = importlib.util.spec_from_file_location("r5", sys.argv[1])
r5 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r5)

res = []
def expect_mismatch(name, n_mismatch, n_total):
    ok = n_mismatch > 0
    res.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: wrong formula disagrees with DP in {n_mismatch}/{n_total} cells")

priors = [(F(1), F(1)), (F(1), F(3)), (F(3), F(1)), (F(1, 2), F(1, 2))]
ratios = [3, 5, 7, 10, 20, 50]
dpk = {}
for a, b in priors:
    for r in ratios:
        V, Q = r5.dp(a, b, F(r), F(1), 400)
        dpk[(a, b, r)] = (r5.kstar_from_Q(Q, False)[0], r5.kstar_from_Q(Q, True)[0])

# 1. off-by-one
m = sum(1 for (a, b, r), (kw, ks) in dpk.items() if max(floor(a * r - a - b) + 1, -1) != kw)
expect_mismatch("k* = floor(aS/c - a - b) + 1 (off by one)", m, len(dpk))
# 2. prior strength ignored
m = sum(1 for (a, b, r), (kw, ks) in dpk.items() if max(floor(r - a - b), -1) != kw)
expect_mismatch("k* = floor(S/c - a - b) (ignores a)", m, len(dpk))
# 3. 'always five'
m = sum(1 for (a, b, r), (kw, ks) in dpk.items() if kw + 1 != 5)
expect_mismatch("N* = 5 regardless of parameters (weak convention)", m, len(dpk))
m2 = sum(1 for (a, b, r), (kw, ks) in dpk.items() if ks + 1 != 5)
expect_mismatch("N* = 5 regardless of parameters (strict convention)", m2, len(dpk))
print(f"      cells where the optimal attempt cap is exactly 5: weak {len(dpk)-m}/24, strict {len(dpk)-m2}/24")
# 4. a problem where one-step look-ahead is NOT optimal (front-loaded cost, known p): DP must differ from OSLA
p, S = F(1, 2), F(4)
cost = [F(3)] + [F(1, 10)] * 199
V = F(0); cont = []
for k in range(199, -1, -1):
    q = -cost[k] + p * S + (1 - p) * V
    V = q if q > 0 else F(0)
    cont.append(q > 0)
cont.reverse()
osla = [p * S - cost[k] > 0 for k in range(200)]
ok = cont[0] and not osla[0]
res.append(ok)
print(f"[{'PASS' if ok else 'FAIL'}] control where OSLA is wrong (first move costs 3, later 0.1, p=1/2, S=4): "
      f"DP continues at k=0 ({cont[0]}), OSLA stops ({osla[0]}), V(0)={float(V):.4f}")
# 5. e-value bound without the 1/2
kwrong = ceil(log(1000) / log(sqrt(80)))
ok = kwrong != 5
res.append(ok)
print(f"[{'PASS' if ok else 'FAIL'}] D2 with B = sqrt(N+1) instead of 0.5*sqrt(N+1), N=79: k = {kwrong} (not 5)")
# 6. gate threshold moved to 0.6 -> 3-of-5
pe, fa = r5.gate_enum(5, F(6, 10), F(9, 10))
ok = (pe == r5.tail_ge(5, 3, F(9, 10))) and pe != r5.tail_ge(5, 4, F(9, 10))
res.append(ok)
print(f"[{'PASS' if ok else 'FAIL'}] gate threshold 0.6 gives 3-of-5, not 4-of-5 (exact arithmetic); "
      f"float arithmetic agrees with exact at 0.6: {fa}")
# 7. float pitfall probe: thresholds where 0.2-weight float sums disagree with exact arithmetic
bad = []
for t10 in range(1, 11):
    thr = F(t10, 10)
    _, fa = r5.gate_enum(5, thr, F(1, 2))
    if not fa:
        bad.append(float(thr))
print(f"[INFO] thresholds t/10 at which float score (sum of 0.2s) disagrees with exact score: {bad}")
print(f"PASS {sum(res)} FAIL {len(res) - sum(res)}")
sys.exit(0 if all(res) else 1)

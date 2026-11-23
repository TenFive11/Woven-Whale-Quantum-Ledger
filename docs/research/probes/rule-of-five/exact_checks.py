#!/usr/bin/env python3
"""Rule of five: exact checks (stdlib only, exact rational arithmetic).

Written by a review agent on 2026-11-23 as an independent derivation, and re-checked by a
second one. It covers the stopping rule, the no-learning case, bargaining with delay, five as
an amount of evidence, and k-of-n threshold gates. See ../../rule-of-five-and-unasking.md.

Run:  python3 -I exact_checks.py            (about 25 s; an optional argument is a path for a JSON dump)
Checks are explicit (function check()), not `assert`, so -O cannot silence them.
Exit status is non-zero if any check fails.
"""
from fractions import Fraction as F
from itertools import product
from math import comb, log, ceil, floor, sqrt, lgamma, exp
import json
import sys

CHECKS = []
OUT = {}


def check(name, cond):
    CHECKS.append((name, bool(cond)))
    if not cond:
        print("  !! CHECK FAILED:", name)
    return bool(cond)


def fl(x, nd=6):
    return f"{float(x):.{nd}f}"


def hdr(t):
    print()
    print("=" * 78)
    print(t)
    print("=" * 78)


# --------------------------------------------------------------------------
# A. Search with learning
# --------------------------------------------------------------------------
def pmean(a, b, k):
    """P(next move succeeds | k failures so far), prior Beta(a,b)."""
    return a / (a + b + k)


def kstar_closed(a, b, r, strict):
    """Largest k (failures so far) at which one more move is worth making.
    weak  : p_k * S >= c  <=>  k <= a*r - a - b
    strict: p_k * S >  c  <=>  k <  a*r - a - b
    Returns -1 when not even the first move qualifies."""
    x = a * r - a - b
    k = (ceil(x) - 1) if strict else floor(x)
    return max(k, -1)


def dp(a, b, S, c, N):
    """Bellman backward induction; state k = failures so far; forced stop at N.
    V[k] = max(0, Q[k]),  Q[k] = -c + p_k S + (1-p_k) V[k+1]."""
    V = [F(0)] * (N + 1)
    Q = [None] * N
    for k in range(N - 1, -1, -1):
        p = pmean(a, b, k)
        q = -c + p * S + (1 - p) * V[k + 1]
        Q[k] = q
        V[k] = q if q > 0 else F(0)
    return V, Q


def kstar_from_Q(Q, strict):
    ks = [k for k, q in enumerate(Q) if (q > 0 if strict else q >= 0)]
    if not ks:
        return -1, True
    kmax = max(ks)
    prefix = (ks == list(range(kmax + 1)))  # continuation set is {0..k*}
    return kmax, prefix


def reach(a, b, n):
    """Fk[k] = P(first k moves all fail) for k=0..n."""
    Fk = [F(1)]
    for k in range(n):
        Fk.append(Fk[-1] * (1 - pmean(a, b, k)))
    return Fk


def W_cap(a, b, S, c, n):
    """Exact value of the policy 'make at most n moves'."""
    Fk = reach(a, b, n)
    return sum(Fk[k] * (pmean(a, b, k) * S - c) for k in range(n))


def section_A():
    hdr("A. SEARCH WITH LEARNING (Beta prior, cost c per move, prize S, no discounting)")
    priors = [("Beta(1,1)", F(1), F(1)), ("Beta(1,3)", F(1), F(3)),
              ("Beta(3,1)", F(3), F(1)), ("Beta(1/2,1/2)", F(1, 2), F(1, 2))]
    ratios = [3, 5, 7, 10, 20, 50]
    c = F(1)
    HOR = [300, 1000, 5000]

    # A0: posterior-mean identity a/(a+b+k) checked against Beta-function ratio
    print("\nA0. posterior mean  B(a+1,b+k)/B(a,b+k) = a/(a+b+k)   (lgamma, float check)")
    worst = 0.0
    for _, a, b in priors:
        for k in range(0, 60):
            af, bf = float(a), float(b)
            lB = lambda x, y: lgamma(x) + lgamma(y) - lgamma(x + y)
            lhs = exp(lB(af + 1, bf + k) - lB(af, bf + k))
            worst = max(worst, abs(lhs - float(pmean(a, b, k))))
    print(f"   max |lgamma ratio - a/(a+b+k)| over 4 priors, k<60: {worst:.3e}")
    check("A0 posterior mean identity (float, 1e-12)", worst < 1e-12)

    # A1/A2 table
    print("\nA2. k* = largest number of failures after which one more move is worth making")
    print("    x = a*S/c - a - b ;  weak: k*=floor(x) (move when p_k S >= c) ; "
          "strict: k*=ceil(x)-1 (p_k S > c)")
    print("    N* = k*+1 = cap on attempts ; -1 means 'do not start'. DP horizon 5000, exact fractions.")
    print(f"\n {'prior':<14}{'S/c':>4} {'x':>7} | {'k*weak':>7}{'DP':>5} | {'k*strict':>8}{'DP':>5} |"
          f" {'N*weak':>6}{'N*str':>6} | {'V(0)/c DP':>12} {'=sum':>5} {'tie':>4}")
    table = []
    all_ok = True
    for name, a, b in priors:
        for r in ratios:
            S = F(r) * c
            x = a * r - a - b
            kw, ks = kstar_closed(a, b, F(r), False), kstar_closed(a, b, F(r), True)
            vals = []
            for N in HOR:
                V, Q = dp(a, b, S, c, N)
                kwd, pre_w = kstar_from_Q(Q, False)
                ksd, pre_s = kstar_from_Q(Q, True)
                vals.append((V[0], kwd, ksd, pre_w, pre_s))
            same_h = all(v == vals[0] for v in vals)
            V0, kwd, ksd, pre_w, pre_s = vals[-1]
            # closed-form value: sum of myopic gains up to the strict cap
            Wc = W_cap(a, b, S, c, ks + 1)
            # OSLA decision equals DP decision at every state of the horizon-5000 DP
            osla_eq = all(((pmean(a, b, k) * S - c) > 0) == (Q[k] > 0) for k in range(len(Q)))
            ok = (kw == kwd and ks == ksd and pre_w and pre_s and same_h and Wc == V0 and osla_eq)
            all_ok &= ok
            tie = "yes" if x == floor(x) and x >= 0 else "no"
            table.append(dict(prior=name, S_over_c=r, x=str(x), k_weak=kw, k_weak_dp=kwd,
                              k_strict=ks, k_strict_dp=ksd, N_weak=kw + 1, N_strict=ks + 1,
                              V0=str(V0), V0_float=float(V0)))
            print(f" {name:<14}{r:>4} {float(x):>7.2f} | {kw:>7}{kwd:>5} | {ks:>8}{ksd:>5} |"
                  f" {kw+1:>6}{ks+1:>6} | {float(V0):>12.6f} {'ok' if Wc == V0 else 'NO':>5} {tie:>4}")
    check("A2 closed-form k* (weak and strict) == DP k* for all 24 cells, horizons 300/1000/5000 agree, "
          "continuation set is a prefix, OSLA decision == DP decision at every state, "
          "V(0) == sum of myopic gains", all_ok)
    OUT["A2_table"] = table

    # A1b: brute-force enumeration of ALL 2^12 pure policies on a 12-state horizon
    print("\nA1. Full enumeration of all 2^12 pure stop/continue policies (states k=0..11, forced stop at 12)")
    M = 12
    enum_ok = True
    n_pol = 0
    for name, a, b in priors:
        Fk = reach(a, b, M)
        for r in ratios:
            S = F(r) * c
            gains = [Fk[k] * (pmean(a, b, k) * S - c) for k in range(M)]
            best = None
            best_caps = set()
            for bits in product((0, 1), repeat=M):
                n_pol += 1
                v = F(0)
                cap = 0
                for k in range(M):
                    if not bits[k]:
                        break
                    v += gains[k]
                    cap += 1
                if best is None or v > best:
                    best, best_caps = v, {cap}
                elif v == best:
                    best_caps.add(cap)
            V, Q = dp(a, b, S, c, M)
            ks = min(kstar_closed(a, b, F(r), True) + 1, M)
            kw = min(kstar_closed(a, b, F(r), False) + 1, M)
            ok = (best == V[0]) and (ks in best_caps) and (kw in best_caps) and best_caps <= set(range(ks, kw + 1))
            enum_ok &= ok
    print(f"   policies evaluated: {n_pol} (24 cells x 4096); best value == DP value and "
          f"optimal caps == [N*strict, N*weak] in every cell: {enum_ok}")
    check("A1 enumeration of all 2^12 policies agrees with DP and closed form in all 24 cells", enum_ok)

    # A3: for which S/c is the cap exactly five?
    print("\nA3. S/c for which the cap is exactly five")
    print("    (i)  five ATTEMPTS at most (N*=5, i.e. k*=4):  (a+b+4)/a <= S/c < (a+b+5)/a   [weak]")
    print("    (ii) one more move still worth it after FIVE failures but not six (k*=5, N*=6):"
          "  (a+b+5)/a <= S/c < (a+b+6)/a   [weak]")
    print("    strict convention: same intervals with ( lo, hi ] instead of [ lo, hi )")
    a3 = []
    scan_ok = True
    for name, a, b in priors:
        lo5, hi5 = (a + b + 4) / a, (a + b + 5) / a
        lo6, hi6 = (a + b + 5) / a, (a + b + 6) / a
        # exact scan of S/c on a grid of step 1/60 from 1 to 60, by DP (horizon 250)
        Nw5, Ns5, Kw5, Ks5 = [], [], [], []
        step = F(1, 60)
        r = F(1)
        while r <= 60:
            V, Q = dp(a, b, r * c, c, 250)
            kwd, _ = kstar_from_Q(Q, False)
            ksd, _ = kstar_from_Q(Q, True)
            if kwd + 1 == 5: Nw5.append(r)
            if ksd + 1 == 5: Ns5.append(r)
            if kwd == 5: Kw5.append(r)
            if ksd == 5: Ks5.append(r)
            r += step
        okw = (min(Nw5) == lo5 and max(Nw5) == hi5 - step)
        oks = (min(Ns5) == lo5 + step and max(Ns5) == hi5)
        okkw = (min(Kw5) == lo6 and max(Kw5) == hi6 - step)
        okks = (min(Ks5) == lo6 + step and max(Ks5) == hi6)
        contiguous = all(len(L) == (max(L) - min(L)) / step + 1 for L in (Nw5, Ns5, Kw5, Ks5))
        scan_ok &= okw and oks and okkw and okks and contiguous
        a3.append(dict(prior=name, N5_lo=str(lo5), N5_hi=str(hi5), k5_lo=str(lo6), k5_hi=str(hi6)))
        print(f"   {name:<14} N*=5: [{lo5}, {hi5}) = [{float(lo5):.4f}, {float(hi5):.4f})   "
              f"k*=5: [{lo6}, {hi6}) = [{float(lo6):.4f}, {float(hi6):.4f})   "
              f"DP scan (step 1/60, S/c in [1,60]) matches: {okw and oks and okkw and okks and contiguous}")
    check("A3 intervals for N*=5 and k*=5 match an exact DP scan of S/c on a 1/60 grid (weak and strict)", scan_ok)
    OUT["A3_intervals"] = a3

    # A4: P(success next | five failures), Beta(1,1)
    print("\nA4. Beta(1,1): P(success on next move | five failures)")
    # exact polynomial integration: int p(1-p)^5 dp / int (1-p)^5 dp
    num = sum(F(comb(5, j) * (-1) ** j, j + 2) for j in range(6))
    den = sum(F(comb(5, j) * (-1) ** j, j + 1) for j in range(6))
    p5 = num / den
    print(f"   int p(1-p)^5 dp = {num},  int (1-p)^5 dp = {den},  ratio = {p5} = {float(p5):.6f}")
    check("A4 P(success | 5 failures, uniform prior) == 1/7", p5 == F(1, 7) and pmean(F(1), F(1), 5) == F(1, 7))
    # related: what five failures do and do not show
    ub_freq = 1 - 0.05 ** (1 / 5)
    ub_bayes = 1 - 0.05 ** (1 / 6)
    Fk = reach(F(1), F(1), 10)
    print(f"   P(established within n moves) under uniform prior = n/(n+1): n=5 -> {1 - Fk[5]} = {float(1 - Fk[5]):.4f}")
    print(f"   95% upper bound on p after 5 failures: frequentist 1-0.05^(1/5) = {ub_freq:.4f}; "
          f"Bayes/uniform 1-0.05^(1/6) = {ub_bayes:.4f}")
    check("A4b P(first n fail | uniform) == 1/(n+1) for n<=10", all(Fk[n] == F(1, n + 1) for n in range(11)))
    OUT["A4"] = dict(p_next_after_5=str(p5), ub_freq_95=ub_freq, ub_bayes_95=ub_bayes)

    # A5: two parties
    print("\nA5. Two parties, both must keep going. Beta(1,1). Counter-example to 'not profitable for EITHER side'")
    a, b = F(1), F(1)
    SA, cA = F(13, 2), F(1)
    SB, cB = F(50), F(1)
    p = pmean(a, b, 5)
    gA, gB = p * SA - cA, p * SB - cB
    kA, kB = kstar_closed(a, b, SA / cA, False), kstar_closed(a, b, SB / cB, False)
    VB, QB = dp(a, b, SB, cB, 400)
    VA, QA = dp(a, b, SA, cA, 400)
    kJ = kstar_closed(a, b, (SA + SB) / (cA + cB), False)
    VJ, QJ = dp(a, b, SA + SB, cA + cB, 400)
    WA5, WB5 = W_cap(a, b, SA, cA, 5), W_cap(a, b, SB, cB, 5)
    WBopt = W_cap(a, b, SB, cB, kB + 1)
    WJ5 = WA5 + WB5
    WJopt = W_cap(a, b, SA + SB, cA + cB, kJ + 1)
    print(f"   A: S/c = {float(SA/cA)}  -> k*_A = {kA} (cap {kA+1} attempts). B: S/c = {float(SB/cB)} -> k*_B = {kB} (cap {kB+1}).")
    print(f"   After five failures p = {p}. Expected net gain of move 6:  A: {gA} = {float(gA):+.4f} c   "
          f"B: {gB} = {float(gB):+.4f} c")
    print(f"   DP continuation value at k=5 (if the party could continue alone):  A: {float(VA[5]):.4f}   B: {float(VB[5]):.4f}")
    print(f"   Ex-ante values, joint cap = min = 5 attempts:  A {float(WA5):.4f}  B {float(WB5):.4f}  sum {float(WJ5):.4f}")
    print(f"   B alone at its own cap {kB+1}: {float(WBopt):.4f}  (B loses {float(WBopt-WB5):.4f} because A stops)")
    print(f"   Transferable utility: pooled (S_A+S_B)/(c_A+c_B) = {(SA+SB)/(cA+cB)} -> efficient k* = {kJ}, "
          f"cap {kJ+1}; pooled value {float(WJopt):.4f} vs {float(WJ5):.4f} at cap 5")
    check("A5 counter-example: after 5 failures move 6 is unprofitable for A and profitable for B",
          gA < 0 and gB > 0 and VA[5] == 0 and VB[5] > 0 and kA == 4 and kB == 48)
    check("A5 DP values equal closed-form sums", VB[0] == WBopt and VJ[0] == WJopt and VA[0] == WA5)
    # best-response check: given the other stops at cap n_other, i's best cap is min(n_other, N*_i)
    br_ok = True
    for (S, cc, kst) in ((SA, cA, kA), (SB, cB, kB)):
        for n_other in range(0, 60):
            vals = [W_cap(a, b, S, cc, n) for n in range(0, n_other + 1)]
            br = max(range(len(vals)), key=lambda n: (vals[n], n))
            br_ok &= (br == min(n_other, kst + 1))
    print(f"   Best response to the other side's cap n is min(n, own N*) for n=0..59 (exact): {br_ok}")
    check("A5 best response to the other party's cap is min(n_other, own N*)", br_ok)
    # symmetric case where 'either side' is true
    print("   'Either side' IS true when both ratios are below (a+b+5)/a = 7: e.g. A=B=6.5 -> both stop after 5 failures.")
    OUT["A5"] = dict(p5=str(p), gain_A=str(gA), gain_B=str(gB), kA=kA, kB=kB, VB5=float(VB[5]),
                     WA5=float(WA5), WB5=float(WB5), WBopt=float(WBopt), kJ=kJ, WJopt=float(WJopt), WJ5=float(WJ5))

    # A6: what a fixed cap of 5 costs when the true optimum differs
    print("\nA6. Value of a FIXED cap of 5 attempts against the optimal cap (exact, shown as float)")
    print(f" {'prior':<14}" + "".join(f"{'S/c=' + str(r):>16}" for r in ratios))
    a6 = {}
    for name, a, b in priors:
        row = []
        for r in ratios:
            S = F(r)
            ks = kstar_closed(a, b, F(r), True)
            Wopt = W_cap(a, b, S, c, ks + 1)
            W5 = W_cap(a, b, S, c, 5)
            row.append(f"{float(W5):+.3f}/{float(Wopt):.3f}")
        a6[name] = row
        print(f" {name:<14}" + "".join(f"{s:>16}" for s in row))
    print("   (each cell: W(5)/c  /  W(N*)/c ; N* as in A2. W(5) < W(N*) when five is too few or too many.)")
    # uniform prior closed form: W(n) = S*n/(n+1) - c*H_n ; unlimited attempts cost E[1/p] moves
    H = F(0); cfu = True
    for n in range(0, 201):
        if n: H += F(1, n)
        cfu &= all(W_cap(F(1), F(1), F(r), c, n) == F(r) * F(n, n + 1) - H for r in (3, 7, 50)) if n in (0, 1, 2, 5, 6, 50, 200) else True
    check("A6 uniform prior: W(n) == S*n/(n+1) - c*H_n (exact, n in {0,1,2,5,6,50,200})", cfu)
    w31 = [float(W_cap(F(3), F(1), F(50), c, n)) for n in (5, 147, 2000)]
    wu = [float(W_cap(F(1), F(1), F(50), c, n)) for n in (5, 49, 2000, 20000)]
    print(f"   Never stopping: expected number of moves is E[1/p] = (a+b-1)/(a-1) for a>1 and infinite for a<=1.")
    print(f"   Beta(3,1), S/c=50: W(5)={w31[0]:.6f}, W(147)={w31[1]:.6f}, W(2000)={w31[2]:.6f} -> S - 1.5c = 48.5")
    print(f"   Beta(1,1), S/c=50: W(5)={wu[0]:.4f}, W(49)={wu[1]:.4f}, W(2000)={wu[2]:.4f}, W(20000)={wu[3]:.4f} (falls like -c*ln n)")
    OUT["A6_nocap"] = dict(beta31_S50=w31, beta11_S50=wu)
    OUT["A6"] = a6

    # A7: general prior (two-point) - OSLA still optimal, cap finite iff a bad type is possible
    print("\nA7. Two-point priors (not Beta): posterior mean after k failures is still decreasing; cap by DP vs OSLA")
    a7_ok = True
    for (pl, ph, w, r) in ((F(1, 50), F(1, 2), F(1, 2), 10), (F(1, 5), F(1, 2), F(1, 2), 10),
                           (F(1, 20), F(3, 10), F(1, 4), 8), (F(3, 20), F(3, 5), F(9, 10), 6)):
        N = 3000
        # posterior weight on high type after k failures
        post = []
        wh, wl = w, 1 - w
        for k in range(N):
            m = wh * ph + wl * pl
            post.append(m / (wh + wl))
            wh, wl = wh * (1 - ph), wl * (1 - pl)
            if k % 50 == 49:  # renormalise to keep the fractions small
                s = wh + wl
                wh, wl = wh / s, wl / s
        V = F(0)
        cont = []
        for k in range(N - 1, -1, -1):
            q = -1 + post[k] * r + (1 - post[k]) * V
            V = q if q > 0 else F(0)
            cont.append(q > 0)
        cont.reverse()
        osla = [post[k] * r > 1 for k in range(N)]
        mono = all(post[k + 1] <= post[k] for k in range(N - 1))
        cap = sum(cont) if cont[-1] is False else None
        a7_ok &= (cont == osla) and mono
        tag = f"cap {cap}" if cap is not None else "never stops within horizon (p_low*S > c)"
        print(f"   p in {{{pl},{ph}}}, P(high)={w}, S/c={r}: p_low*S/c={float(pl*r):.2f} -> {tag}; "
              f"DP==OSLA at all {N} states: {cont == osla}")
    check("A7 two-point priors: posterior mean nonincreasing and DP decision == OSLA decision at every state", a7_ok)


# --------------------------------------------------------------------------
# B. No learning
# --------------------------------------------------------------------------
def section_B():
    hdr("B. NO LEARNING (p known): optimal cap is 0 or unlimited")
    print("   W(n) = (pS - c) * (1 - (1-p)^n) / p   -> monotone in n; sign of (pS - c) decides.")
    ok = True
    rows = []
    for p, r in ((F(1, 5), F(3)), (F(1, 5), F(5)), (F(1, 5), F(7)), (F(1, 10), F(7)), (F(1, 2), F(3)),
                 (F(1, 7), F(7)), (F(1, 7), F(13, 2)), (F(1, 7), F(8))):
        c, S = F(1), r
        # direct summation and closed form
        W = [F(0)]
        Fk = F(1)
        for n in range(1, 201):
            W.append(W[-1] + Fk * (p * S - c))
            Fk *= (1 - p)
        closed = all(W[n] == (p * S - c) * (1 - (1 - p) ** n) / p for n in range(201))
        inc = all(W[n + 1] > W[n] for n in range(200))
        dec = all(W[n + 1] < W[n] for n in range(200))
        flat = all(W[n + 1] == W[n] for n in range(200))
        # finite-horizon DP: number of moves the optimal policy is willing to make
        caps = []
        for N in (1, 5, 50, 500):
            V = F(0)
            cont = 0
            for k in range(N):
                q = -c + p * S + (1 - p) * V
                if q > 0:
                    cont += 1
                V = q if q > 0 else F(0)
            caps.append(cont)
        # with per-move discount 0.9 the answer is still 0 or N
        capsd = []
        for N in (1, 5, 50, 500):
            V = F(0); cont = 0
            for k in range(N):
                q = -c + p * S + F(9, 10) * (1 - p) * V
                if q > 0: cont += 1
                V = q if q > 0 else F(0)
            capsd.append(cont)
        sign = "pS>c" if p * S > c else ("pS<c" if p * S < c else "pS=c")
        expect = {"pS>c": [1, 5, 50, 500], "pS<c": [0, 0, 0, 0], "pS=c": [0, 0, 0, 0]}[sign]
        good = closed and ((sign == "pS>c" and inc) or (sign == "pS<c" and dec) or (sign == "pS=c" and flat)) \
            and caps == expect and capsd == expect
        ok &= good
        lim = (p * S - c) / p
        rows.append(dict(p=str(p), S_over_c=str(r), sign=sign, caps=caps, limit=str(lim)))
        shape = "increasing" if inc else ("decreasing" if dec else "flat")
        print(f"   p={str(p):<5} S/c={str(r):<5} {sign}: W(n) {shape:<10} over n=0..200, "
              f"W(5)={float(W[5]):+.4f}, W(inf)=S-c/p={float(lim):+.4f}; "
              f"moves the horizon-N DP makes, N=1,5,50,500: {caps} (discount 0.9: {capsd})")
    check("B known p: W(n) closed form exact; monotone; DP cap is 0 or the whole horizon (also with discounting)", ok)
    OUT["B"] = rows
    # B2: a finite cap without learning needs some other non-stationarity, e.g. escalating cost c_k = g^k
    p, S, g = F(1, 5), F(20), F(3, 2)
    N = 60
    V = F(0); cont = []
    for k in range(N - 1, -1, -1):
        q = -g ** k + p * S + (1 - p) * V
        V = q if q > 0 else F(0)
        cont.append(q > 0)
    cont.reverse()
    cap = sum(cont)
    myopic = sum(1 for k in range(N) if p * S > g ** k)
    print(f"   B2 (contrast): known p=1/5, S=20, cost of move k+1 = 1.5^k: DP makes {cap} moves "
          f"(= number of k with pS > 1.5^k: {myopic}); finite cap from rising cost, not from learning.")
    check("B2 escalating cost gives a finite cap equal to the myopic count", cap == myopic == 4 and cont[:4] == [True] * 4)
    OUT["B2_cap"] = cap


# --------------------------------------------------------------------------
# C. Rubinstein bargaining
# --------------------------------------------------------------------------
def section_C():
    hdr("C. BARGAINING WITH DELAY (alternating offers, common discount factor delta, complete information)")
    deltas = [F(1, 2), F(7, 10), F(4, 5), F(9, 10), F(19, 20), F(99, 100)]
    print("   Finite-horizon alternating offers by exact backward induction (T rounds, pie = 1).")
    print("   Closed form: proposer share x_T = (1 - (-delta)^T)/(1+delta) -> 1/(1+delta); agreement in round 1.")
    ok = True
    rows = []
    TMAX, TG, M = 2000, 60, 1000
    for d in deltas:
        # continuous backward induction
        P, R = F(1), F(0)        # T=1: ultimatum
        imm = True
        cf = True
        for T in range(2, TMAX + 1):
            y = d * P            # least offer the responder accepts (accept on tie)
            accept_pay = 1 - y
            reject_pay = d * R
            imm &= (accept_pay >= reject_pay)
            P, R = accept_pay, y
            if T <= 200 or T == TMAX:
                cf &= (P == (1 - (-d) ** T) / (1 + d))
        gap = abs(P - 1 / (1 + d))
        gap_ok = (gap == d ** TMAX / (1 + d))
        # discretised game: offers on a grid of 1/M, full argmax over the grid at each of TG rounds
        Pg, Rg = F(1), F(0)
        immg = True
        for T in range(2, TG + 1):
            best = None
            for j in range(M + 1):
                y = F(j, M)
                if y >= d * Pg:
                    pay = (1 - y, y, True)
                else:
                    pay = (d * Rg, d * Pg, False)
                if best is None or pay[0] > best[0]:
                    best = pay
            immg &= best[2]
            Pg, Rg = best[0], best[1]
        xTG = (1 - (-d) ** TG) / (1 + d)        # exact finite-horizon value at the same horizon
        gridgap = abs(Pg - xTG)
        grid_bound = F(1, M) / (1 - d)          # rounding error e_T <= d*e_{T-1} + 1/M
        # stationary SPE one-shot-deviation check
        x = 1 / (1 + d)
        osd = (1 - x == d * x)
        good = cf and imm and immg and osd and gap_ok and gridgap <= grid_bound
        ok &= good
        rows.append(dict(delta=str(d), proposer=float(x), responder=float(1 - x), gap_T2000=float(gap),
                         grid_gap_T60=float(gridgap), grid_bound=float(grid_bound)))
        print(f"   delta={float(d):<5} proposer 1/(1+d)={float(x):.6f} responder d/(1+d)={float(1-x):.6f} | "
              f"|x_2000 - 1/(1+d)| = d^2000/(1+d) = {float(gap):.2e} | grid(1/1000) vs exact x_60: {float(gridgap):.2e} "
              f"(bound {float(grid_bound):.1e}) | immediate agreement at every T: {imm and immg}")
    check("C finite-horizon closed form exact (T<=200 and T=2000); gap to 1/(1+delta) is exactly delta^T/(1+delta); "
          "immediate agreement at every horizon; grid game within (1/M)/(1-delta) of the exact x_60; "
          "responder indifference 1-x = delta*x", ok)

    print("\n   Share of the surplus that survives five rounds of delay = delta^5 (exact):")
    surv = []
    for d in deltas:
        s = d ** 5
        nh = log(2) / log(1 / float(d))
        n90 = log(10) / log(1 / float(d))
        surv.append(dict(delta=str(d), survive5=str(s), survive5_float=float(s), lost_half=s <= F(1, 2),
                         lost_90=s <= F(1, 10), rounds_to_half=nh, rounds_to_90=n90))
        print(f"   delta={float(d):<5} delta^5={float(s):.10f}  destroyed={float(1-s):.4f}  "
              f">=half lost: {str(s <= F(1,2)):<5}  >=90% lost: {str(s <= F(1,10)):<5}  "
              f"rounds to lose half={nh:6.2f}  to lose 90%={n90:6.2f}")
    t_half = 0.5 ** 0.2
    t_90 = 0.1 ** 0.2
    # exact rational bracketing of the two thresholds (10 decimal places)
    def bracket(target):
        lo, hi = F(0), F(1)
        for _ in range(60):
            mid = (lo + hi) / 2
            if mid ** 5 <= target: lo = mid
            else: hi = mid
        return lo, hi
    lh, hh = bracket(F(1, 2))
    l9, h9 = bracket(F(1, 10))
    print(f"   delta^5 <= 1/2  <=>  delta <= 2^(-1/5)  = {t_half:.10f}  (exact bisection bracket [{float(lh):.12f}, {float(hh):.12f}])")
    print(f"   delta^5 <= 1/10 <=>  delta <= 10^(-1/5) = {t_90:.10f}  (exact bisection bracket [{float(l9):.12f}, {float(h9):.12f}])")
    check("C thresholds: exact brackets lo^5 <= target < hi^5 with hi-lo = 2^-60, and float roots within 1e-12",
          lh ** 5 <= F(1, 2) < hh ** 5 and l9 ** 5 <= F(1, 10) < h9 ** 5 and
          hh - lh == F(1, 2 ** 60) and h9 - l9 == F(1, 2 ** 60) and
          abs(float(lh) - t_half) < 1e-12 and abs(float(l9) - t_90) < 1e-12)
    check("C which listed deltas lose >= half / >= 90% in five rounds",
          [x["lost_half"] for x in surv] == [True, True, True, False, False, False] and
          [x["lost_90"] for x in surv] == [True, False, False, False, False, False])
    OUT["C"] = dict(spe=rows, survive=surv, thr_half=t_half, thr_90=t_90)


# --------------------------------------------------------------------------
# D. Five as an amount of evidence
# --------------------------------------------------------------------------
def sprt_exact(p0, p1, alpha, beta, ptrue, nmax):
    """Exact distribution of the Wald SPRT stopping time by forward DP on (successes, failures).
    Likelihood ratios and thresholds are compared as exact rationals.
    Returns partial E[N] = sum_{n<nmax} P(N>n), P(accept H1), P(accept H0), residual mass, pmf head."""
    A = (1 - beta) / alpha
    B = beta / (1 - alpha)
    up, dn = p1 / p0, (1 - p1) / (1 - p0)
    live = {(0, 0): F(1)}
    EN, acc1, acc0 = F(0), F(0), F(0)
    maxlive = 1
    stop_pmf = []
    for n in range(nmax):
        EN += sum(live.values())
        new = {}
        stopped = F(0)
        for (s, f), pr in live.items():
            for ds, df, w in ((1, 0, ptrue), (0, 1, 1 - ptrue)):
                s2, f2 = s + ds, f + df
                lr = up ** s2 * dn ** f2
                m = pr * w
                if lr >= A:
                    acc1 += m; stopped += m
                elif lr <= B:
                    acc0 += m; stopped += m
                else:
                    new[(s2, f2)] = new.get((s2, f2), F(0)) + m
        live = new
        maxlive = max(maxlive, len(live))
        if n < 12:
            stop_pmf.append(stopped)
    resid = sum(live.values())
    # rigorous tail bound: from any live state, m_up successes in a row (or m_dn failures) force a stop
    m_up = 1
    while up ** m_up < A / B: m_up += 1
    m_dn = 1
    while dn ** m_dn > B / A: m_dn += 1
    bound = min(m_up / ptrue ** m_up, m_dn / (1 - ptrue) ** m_dn)
    tail = resid * bound
    return EN, acc1, acc0, resid, tail, maxlive, stop_pmf


def section_D():
    hdr("D. FIVE AS AN AMOUNT OF EVIDENCE")
    print("D1. Smallest run k of agreeing fair-coin outcomes with 2^-k below a level (exact)")
    d1 = {}
    for name, lvl in (("0.05", F(1, 20)), ("0.01", F(1, 100)), ("0.001", F(1, 1000))):
        k = 1
        while F(1, 2 ** k) >= lvl: k += 1
        k2 = 1
        while 2 * F(1, 2 ** k2) >= lvl: k2 += 1
        d1[name] = dict(one_sided=k, two_sided=k2)
        print(f"   level {name:<6} one-sided: k={k:<3} (2^-{k-1}={float(F(1,2**(k-1))):.6f} >= level > 2^-{k}={float(F(1,2**k)):.6f})"
              f"   two-sided (run of either kind, 2*2^-k): k={k2}")
    check("D1 k = 5, 7, 10 for 0.05, 0.01, 0.001", [d1[x]["one_sided"] for x in ("0.05", "0.01", "0.001")] == [5, 7, 10])
    # Hubbard-style 'rule of five': P(min < median < max) for n iid continuous draws = 1 - 2*2^-n (enumeration)
    cov = {}
    for n in range(2, 9):
        good = sum(1 for bits in product((0, 1), repeat=n) if 0 < sum(bits) < n)
        cov[n] = F(good, 2 ** n)
    print("   Sample-of-n coverage of the population median, P(min < median < max) = 1 - 2^(1-n) (enumerated): "
          + ", ".join(f"n={n}: {float(v):.4f}" for n, v in cov.items()))
    check("D1b coverage 1-2^(1-n); n=5 gives 15/16 and is the least n with coverage >= 0.9",
          cov[5] == F(15, 16) and cov[4] < F(9, 10) <= cov[5] and all(cov[n] == 1 - F(2, 2 ** n) for n in cov))
    OUT["D1"] = d1
    OUT["D1b"] = {n: str(v) for n, v in cov.items()}

    print("\nD2. Conformal e-value bounded by B = 0.5*sqrt(N+1): least k with B^k >= 1/alpha")
    print("    exact integer test (both sides squared): B^k >= 1/alpha  <=>  (N+1)^k >= 4^k / alpha^2")
    d2 = []

    def least_k(N, inv_alpha):
        k = 1
        # B^k >= inv_alpha  <=>  (N+1)^k >= 4^k * inv_alpha^2   (both sides positive, squared)
        while (N + 1) ** k < 4 ** k * inv_alpha ** 2:
            k += 1
            if k > 10 ** 4: return None
        return k

    for N in (79, 1264):
        for inv_alpha in (20, 100, 1000):
            B = 0.5 * sqrt(N + 1)
            kf = ceil(log(inv_alpha) / log(B))
            ke = least_k(N, inv_alpha)
            d2.append(dict(N=N, alpha=1 / inv_alpha, B=B, k_formula=kf, k_exact=ke,
                           B_pow_km1=B ** (ke - 1), B_pow_k=B ** ke))
            print(f"   N={N:<5} alpha=1/{inv_alpha:<5} B={B:.6f}  ln(1/alpha)/ln(B)={log(inv_alpha)/log(B):.4f}  "
                  f"ceil={kf}  exact={ke}   B^{ke-1}={B**(ke-1):.3f} < {inv_alpha} <= B^{ke}={B**ke:.3f}")
            check(f"D2 N={N} alpha=1/{inv_alpha}: ceil formula == exact integer test", kf == ke)
    Ns5 = [N for N in range(4, 5000) if least_k(N, 1000) == 5]
    Ns3 = [N for N in range(4, 5000) if least_k(N, 1000) == 3]
    Ns4 = [N for N in range(4, 5000) if least_k(N, 1000) == 4]
    print(f"   alpha=0.001: k=5 exactly for N in [{min(Ns5)}, {max(Ns5)}]; k=4 for N in [{min(Ns4)}, {max(Ns4)}]; "
          f"k=3 for N in [{min(Ns3)}, {max(Ns3)}] (scan N=4..4999; B<=1 for N<=3 so no product can grow)")
    check("D2 (79,0.001) -> 5 and (1264,0.001) -> 3", least_k(79, 1000) == 5 and least_k(1264, 1000) == 3)
    check("D2 N-range for k=5 at alpha=0.001 is contiguous [63,125]",
          Ns5 == list(range(63, 126)))
    OUT["D2"] = dict(rows=d2, N_range_k5=[min(Ns5), max(Ns5)], N_range_k4=[min(Ns4), max(Ns4)], N_range_k3_scan=[min(Ns3), max(Ns3)])

    print("\nD3. Wald SPRT, Bernoulli(p0) vs Bernoulli(p1), alpha=beta=0.05, thresholds A=19, B=1/19")
    print("    Wald approximation (ignores overshoot): E1[N] ~ ((1-b)lnA + b lnB)/KL(p1||p0), "
          "E0[N] ~ (a lnA + (1-a) lnB)/(-KL(p0||p1))")
    print("    Exact: forward DP over (successes, failures), rational likelihood ratios, 600 steps, rigorous tail bound.")
    alpha = beta = F(1, 20)
    A, Bt = (1 - beta) / alpha, beta / (1 - alpha)
    d3 = []
    for p0, p1 in ((F(1, 2), F(4, 5)), (F(1, 2), F(9, 10)), (F(1, 5), F(4, 5))):
        f0, f1 = float(p0), float(p1)
        kl10 = f1 * log(f1 / f0) + (1 - f1) * log((1 - f1) / (1 - f0))
        kl01 = f0 * log(f0 / f1) + (1 - f0) * log((1 - f0) / (1 - f1))
        lA, lB = log(float(A)), log(float(Bt))
        w1 = ((1 - float(beta)) * lA + float(beta) * lB) / kl10
        w0 = (float(alpha) * lA + (1 - float(alpha)) * lB) / (-kl01)
        res = {}
        for hyp, pt in (("H1", p1), ("H0", p0)):
            EN, a1, a0, resid, tail, maxlive, pmf = sprt_exact(p0, p1, alpha, beta, pt, 600)
            res[hyp] = (EN, a1, a0, resid, tail, maxlive, pmf)
        e1, e0 = res["H1"], res["H0"]
        row = dict(p0=str(p0), p1=str(p1), wald_E1=w1, wald_E0=w0,
                   exact_E1=float(e1[0]), exact_E0=float(e0[0]),
                   tail_bound_E1=float(e1[4]), tail_bound_E0=float(e0[4]),
                   resid_E1=float(e1[3]), resid_E0=float(e0[3]),
                   beta_realised=float(e1[2]), alpha_realised=float(e0[1]),
                   min_n_accept_H1=None, min_n_accept_H0=None)
        up, dn = p1 / p0, (1 - p1) / (1 - p0)
        m1 = 1
        while up ** m1 < A: m1 += 1
        m0 = 1
        while dn ** m0 > Bt: m0 += 1
        row["min_n_accept_H1"], row["min_n_accept_H0"] = m1, m0
        d3.append(row)
        print(f"   (p0,p1)=({f0},{f1}): KL(p1||p0)={kl10:.5f} KL(p0||p1)={kl01:.5f}")
        print(f"      under H1: Wald approx {w1:7.3f} | exact E[N] = {float(e1[0]):.6f} (+ tail <= {float(e1[4]):.1e}; "
              f"mass still running after 600 steps {float(e1[3]):.1e}); realised beta = {float(e1[2]):.5f}")
        print(f"      under H0: Wald approx {w0:7.3f} | exact E[N] = {float(e0[0]):.6f} (+ tail <= {float(e0[4]):.1e}; "
              f"mass still running after 600 steps {float(e0[3]):.1e}); realised alpha = {float(e0[1]):.5f}")
        print(f"      shortest decisive runs: {m1} successes in a row accept H1 (LR {float(up**m1):.3f}; "
              f"{m1-1} give {float(up**(m1-1)):.3f} < 19); {m0} failures in a row accept H0; max live states {max(e1[5], e0[5])}")
        check(f"D3 ({f0},{f1}) probabilities sum to 1 and tail bound < 1e-9",
              e1[1] + e1[2] + e1[3] == 1 and e0[1] + e0[2] + e0[3] == 1 and e1[4] < F(1, 10 ** 9) and e0[4] < F(1, 10 ** 9))
        check(f"D3 ({f0},{f1}) realised error rates do not exceed nominal 0.05", e1[2] <= beta and e0[1] <= alpha)
        # independent method: enumerate all 2^12 outcome sequences, find each one's stopping time
        enum_ok = True
        for hyp, pt in (("H1", p1), ("H0", p0)):
            pmf = [F(0)] * 12
            for seq in product((1, 0), repeat=12):
                lr = F(1); pr = F(1)
                for n, xbit in enumerate(seq):
                    lr *= up if xbit else dn
                    pr *= pt if xbit else (1 - pt)
                    if lr >= A or lr <= Bt:
                        # this prefix stops at step n+1; weight = probability of the full sequence
                        full = pr
                        for ybit in seq[n + 1:]:
                            full *= pt if ybit else (1 - pt)
                        pmf[n] += full
                        break
            enum_ok &= (pmf == res[hyp][6])
        check(f"D3 ({f0},{f1}) stopping-time pmf for n<=12 from path enumeration (4096 sequences) == DP pmf", enum_ok)
        row["P_stop_by_5_H1"] = float(sum(res["H1"][6][:5])); row["P_stop_by_5_H0"] = float(sum(res["H0"][6][:5]))
        print(f"      P(N <= 5): under H1 {float(sum(res['H1'][6][:5])):.4f}, under H0 {float(sum(res['H0'][6][:5])):.4f}; "
              f"path enumeration of P(N=n), n<=12, equals DP: {enum_ok}")
    # symmetric case closed form: gambler's ruin on {-3..3}
    sym = d3[2]
    EN_sym, acc1, acc0, resid, tail, _, _ = sprt_exact(F(1, 5), F(4, 5), alpha, beta, F(4, 5), 600)
    print(f"   (0.2,0.8) closed form (gambler's ruin, 3 net steps, q/p=1/4): E[N] = 63/13 = {63/13:.6f}, "
          f"error = 1/65 = {1/65:.6f}; DP partial sum differs from 63/13 by {float(F(63,13)-EN_sym):.2e}")
    check("D3 (0.2,0.8): |exact DP - 63/13| <= tail bound, realised error within residual of 1/65",
          0 <= F(63, 13) - EN_sym <= tail and abs(acc0 - F(1, 65)) <= resid)
    OUT["D3"] = d3


# --------------------------------------------------------------------------
# E. Five as a threshold gate
# --------------------------------------------------------------------------
def tail_ge(n, k, p):
    return sum(comb(n, j) * p ** j * (1 - p) ** (n - j) for j in range(k, n + 1))


def gate_enum(n, thr, p, missing=0, weights=None):
    """P(pass) by enumeration of all 2^n attestation patterns, with the real score arithmetic
    (exact Fractions AND floats). `missing` attestations are forced to zero."""
    w = weights or [F(1, n)] * n
    wf = [float(x) for x in w]
    total = F(0)
    float_agrees = True
    live = n - missing
    for bits in product((0, 1), repeat=live):
        full = list(bits) + [0] * missing
        score = sum(wi for wi, bi in zip(w, full) if bi)
        score_f = sum(wi for wi, bi in zip(wf, full) if bi)
        passed = score >= thr
        float_agrees &= ((score_f >= float(thr)) == passed)
        if passed:
            pr = F(1)
            for bi in bits:
                pr *= p if bi else (1 - p)
            total += pr
    return total, float_agrees


def section_E():
    hdr("E. FIVE AS A THRESHOLD GATE (score >= 0.7, equal weights)")
    thr = F(7, 10)
    print("   Equal weights 1/n and threshold 0.7 -> need ceil(0.7 n) positives:")
    need = {}
    for n in range(3, 11):
        need[n] = min(k for k in range(n + 1) if F(k, n) >= thr)
    print("   " + ", ".join(f"n={n}: {k}-of-{n}" for n, k in need.items()))
    check("E gate sizes: 3-of-4, 4-of-5, 5-of-7", need[4] == 3 and need[5] == 4 and need[7] == 5)
    qs = [F(9, 10), F(19, 20), F(99, 100)]
    rs = [F(1, 10), F(3, 10), F(1, 2)]
    gates = [("3-of-4", 4, 3), ("4-of-5", 5, 4), ("5-of-7", 7, 5)]
    ok = True
    table = {}
    print(f"\n   {'gate':<26}" + "".join(f"{'rej|q=' + str(float(q)):>13}" for q in qs)
          + "".join(f"{'acc|r=' + str(float(r)):>13}" for r in rs))
    for name, n, k in gates:
        row_rej, row_acc = [], []
        for q in qs:
            pe, fa = gate_enum(n, thr, q)
            rej = 1 - pe
            ok &= fa and (pe == tail_ge(n, k, q))
            row_rej.append(rej)
        for r in rs:
            pe, fa = gate_enum(n, thr, r)
            ok &= fa and (pe == tail_ge(n, k, r))
            row_acc.append(pe)
        table[name] = dict(reject_genuine=[float(x) for x in row_rej], accept_forged=[float(x) for x in row_acc],
                           reject_genuine_exact=[str(x) for x in row_rej], accept_forged_exact=[str(x) for x in row_acc])
        print(f"   {name:<26}" + "".join(f"{float(x):>13.6f}" for x in row_rej) + "".join(f"{float(x):>13.6f}" for x in row_acc))
    # missing attestation counted as zero
    for name, n, k, miss in (("4-of-5, 1 missing", 5, 4, 1), ("3-of-4, 1 missing", 4, 3, 1),
                             ("5-of-7, 1 missing", 7, 5, 1), ("5-of-7, 2 missing", 7, 5, 2)):
        row_rej, row_acc = [], []
        live = n - miss
        for q in qs:
            pe, fa = gate_enum(n, thr, q, missing=miss)
            ok &= fa and (pe == tail_ge(live, k, q))
            row_rej.append(1 - pe)
        for r in rs:
            pe, fa = gate_enum(n, thr, r, missing=miss)
            ok &= fa and (pe == tail_ge(live, k, r))
            row_acc.append(pe)
        table[name] = dict(reject_genuine=[float(x) for x in row_rej], accept_forged=[float(x) for x in row_acc])
        lab = f"{name}->{k}-of-{live}"
        table[lab] = table.pop(name)
        print(f"   {lab:<26}" + "".join(f"{float(x):>13.6f}" for x in row_rej) + "".join(f"{float(x):>13.6f}" for x in row_acc))
    check("E enumeration over all patterns == binomial tail for every cell; float score arithmetic agrees with exact", ok)
    # closed forms for 4-of-5
    cf_ok = all((1 - tail_ge(5, 4, q)) == 1 - q ** 5 - 5 * q ** 4 * (1 - q) for q in qs) and \
        all(tail_ge(5, 4, r) == 5 * r ** 4 * (1 - r) + r ** 5 for r in rs) and \
        all(gate_enum(5, thr, q, missing=1)[0] == q ** 4 for q in qs + rs)
    check("E closed forms: 4-of-5 reject = 1-q^5-5q^4(1-q), accept = 5r^4(1-r)+r^5; one missing -> q^4 (4-of-4 unanimity)", cf_ok)
    two_missing = gate_enum(5, thr, F(1), missing=2)[0]
    print(f"   4-of-5 with one attestation missing: maximum score 0.8, so all four remaining must be positive (4-of-4).")
    print(f"   4-of-5 with two missing: maximum score 0.6 < 0.7 -> P(pass) = {two_missing} even if every remaining one is positive.")
    check("E two missing -> gate can never pass", two_missing == 0)
    OUT["E"] = table

    # Byzantine reading: largest f with a quorum q that is live (q <= n-f) and safe (2q-n >= f+1)
    print("\n   Byzantine reading (quorum q live: q <= n-f; any two quorums share an honest member: 2q-n >= f+1):")
    bft = {}
    for n in range(3, 11):
        fmax, qbest = 0, None
        for f in range(0, n):
            qs_ok = [q for q in range(1, n + 1) if q <= n - f and 2 * q - n >= f + 1]
            if qs_ok:
                fmax, qbest = f, (min(qs_ok), max(qs_ok))
        bft[n] = (fmax, qbest)
    print("   " + "; ".join(f"n={n}: f={v[0]}, q in [{v[1][0]},{v[1][1]}]" for n, v in bft.items()))
    check("E BFT: f_max = floor((n-1)/3) for n=3..10; n=5 tolerates the same f=1 as n=4; n=7 tolerates 2",
          all(bft[n][0] == (n - 1) // 3 for n in bft) and bft[4][0] == bft[5][0] == 1 and bft[7][0] == 2)
    OUT["E_bft"] = {n: dict(f=v[0], q=v[1]) for n, v in bft.items()}


def main():
    section_A()
    section_B()
    section_C()
    section_D()
    section_E()
    hdr("CHECK SUMMARY")
    bad = [n for n, okk in CHECKS if not okk]
    for n, okk in CHECKS:
        print(f"   [{'PASS' if okk else 'FAIL'}] {n}")
    print(f"\n   PASS {len(CHECKS) - len(bad)} FAIL {len(bad)}")
    OUT["checks"] = [dict(name=n, ok=okk) for n, okk in CHECKS]
    out_path = sys.argv[1] if len(sys.argv) > 1 else None
    if out_path:
        with open(out_path, "w") as fh:
            json.dump(OUT, fh, indent=1, default=str)
        print("   results written to", out_path)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

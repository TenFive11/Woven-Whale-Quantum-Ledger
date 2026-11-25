#!/usr/bin/env python3
"""Numbers quoted in docs/research/rule-of-five-and-unasking.md that no other script here prints.

Review of the write-up found figures with no code behind them. Each is recomputed here with
exact fractions, from the model stated in the section that quotes it, and compared with the
figure in the text. Stdlib only, deterministic, about a second.

Run:   python3 -I docs/research/probes/rule-of-five/review_numbers.py
"""

from __future__ import annotations

import itertools
from fractions import Fraction as F
from functools import lru_cache
from typing import Dict, List, Tuple

PASSED = 0
FAILED = 0


def check(label: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    PASSED += ok
    FAILED += not ok
    print(f"   {'PASS' if ok else 'FAIL'}  {label}" + (f"   [{detail}]" if detail else ""))


def survival(a: F, b: F, k: int) -> F:
    """P(the first k moves all fail) under a Beta(a, b) prior."""
    out = F(1)
    for j in range(k):
        out *= (b + j) / (a + b + j)
    return out


def net(a: F, b: F, ratio: F, cap: int) -> F:
    """Net value of cap K in units of the cost per move (section 2.1)."""
    return ratio * (1 - survival(a, b, cap)) - sum(survival(a, b, k) for k in range(cap))


def section_2_5() -> None:
    print("2.5  Beta(3, 1): never stopping against a cap of five")
    a, b = F(3), F(1)
    never_moves = (a + b - 1) / (a - 1)                       # E[1/p] = 3/2
    for ratio in (F(3), F(4), F(5), F(10)):
        diff = (ratio - never_moves) - net(a, b, ratio, 5)    # Net(no cap) = S/c - E[moves]
        check(f"S/c = {ratio}: Net(no cap) - Net(5) = (S/c)/56 - 1/14 = {diff}", diff == ratio / 56 - F(1, 14))
    check("so never stopping beats a cap of five exactly when S/c > 4", F(4) / 56 - F(1, 14) == 0)

    def best_net(ratio: F) -> F:
        """Net at the best cap, by the increments Net(K+1) - Net(K) = F(K) (ratio a/(a+b+K) - 1) of section 2.3."""
        total, surv, k = F(0), F(1), 0
        while ratio * a / (a + b + k) > 1:
            total += surv * (ratio * a / (a + b + k) - 1)
            surv *= (b + k) / (a + b + k)
            k += 1
        return total

    for ratio in (F(3), F(7), F(20)):
        check(f"S/c = {ratio}: increments agree with Net at the best cap", best_net(ratio) == max(net(a, b, ratio, k) for k in range(70)))
    gaps = {ratio: best_net(ratio) - (ratio - never_moves) for ratio in (F(n, 4) for n in range(12, 201))}
    worst_at = max(gaps, key=lambda r: gaps[r])
    check(f"S/c from 3 to 50 (grid of 1/4): the best cap beats never stopping by at most {float(gaps[worst_at]):.4f} c "
          f"(at S/c = {float(worst_at):g})", f"{float(gaps[worst_at]):.3f}" == "0.018")


def window_caps(ratio: F, rho: F, kmax: int = 80) -> List[int]:
    """Best caps when the prize is S * rho^k after k failures (uniform prior)."""
    vals, val, surv = [F(0)], F(0), F(1)
    for k in range(kmax):
        h = F(1, k + 2)
        val += surv * (ratio * rho ** k * h - 1)
        surv *= 1 - h
        vals.append(val)
    best = max(vals)
    return [k for k, v in enumerate(vals) if v == best]


def section_2_9() -> None:
    print("2.9  Assumptions that move the answer")
    rho = F(4, 5)
    lo, hi = 6 / rho ** 4, 7 / rho ** 5
    grid_ok = all((min(window_caps(F(n, 8), rho)) == 5) == (lo < F(n, 8) <= hi) for n in range(8, 8 * 40))
    check(f"closing window, rho = 0.8: the cap is 5 exactly for {float(lo):.2f} < S/c <= {float(hi):.2f} "
          "(all caps compared, S/c on a grid of 1/8 up to 40)", grid_ok and f"{float(lo):.2f}" == "14.65" and f"{float(hi):.2f}" == "21.36")
    unique_five = 0
    for n_approaches in range(6, 15):
        for num in range(1, 4 * 30):
            ratio, vals, val = F(num, 4), [F(0)], F(0)
            for k in range(n_approaches):                      # one of N works; each failure removes one
                val += F(n_approaches - k, n_approaches) * (ratio * F(1, n_approaches - k) - 1)
                vals.append(val)
            best = [k for k, v in enumerate(vals) if v == max(vals)]
            unique_five += best == [5]
    check("N approaches of which one works (N = 6 to 14, S/c on a grid of 1/4 up to 30): a cap of five is never the "
          "single best", unique_five == 0)
    a = b = F(1)
    delta, ratio = F(9, 10), F(20)

    def discounted(cap: int) -> F:                              # cost and prize of move k both scaled by delta^k
        return sum(delta ** k * survival(a, b, k) * (ratio * a / (a + b + k) - 1) for k in range(cap))

    plain_best = max(range(60), key=lambda k: net(a, b, ratio, k))
    disc_best = max(range(60), key=discounted)
    plain_loss = net(a, b, ratio, plain_best) - net(a, b, ratio, 5)
    disc_loss = discounted(disc_best) - discounted(5)
    check(f"discount 0.9 per move, S/c = 20: best cap stays {plain_best}; lost by using five falls from "
          f"{float(plain_loss):.3f} to {float(disc_loss):.3f}", plain_best == disc_best == 18 and disc_loss < plain_loss)


def section_3() -> None:
    print("3    Runs of a fair coin")
    one_sided = {alpha: next(k for k in range(1, 40) if F(1, 2 ** k) < alpha) for alpha in (F(5, 100), F(1, 100), F(1, 1000))}
    two_sided = {alpha: next(k for k in range(1, 40) if F(2, 2 ** k) < alpha) for alpha in (F(5, 100), F(1, 100), F(1, 1000))}
    check(f"direction named in advance: {list(one_sided.values())} outcomes for 5%, 1%, 0.1%", list(one_sided.values()) == [5, 7, 10])
    check(f"outcomes that merely agree with each other: {list(two_sided.values())}; five agreeing has probability 1/16",
          list(two_sided.values()) == [6, 8, 11] and F(2, 2 ** 5) == F(1, 16))


def section_4() -> None:
    print("4    Timeout cost of failed rounds, in base timeouts")
    for last_round, lo_txt, hi_txt in ((4, "10", "20"), (49, "662.5", "1325")):
        one = sum(1 + F(r, 2) for r in range(last_round + 1))   # one step timeout per round
        check(f"rounds 0..{last_round}: {float(one):g} (proposal seen in every round) to {float(2 * one):g} (never seen)",
              f"{float(one):g}" == lo_txt and f"{float(2 * one):g}" == hi_txt
              and 2 * one == F((last_round + 1) * (last_round + 4), 2))


def section_6_2() -> None:
    print("6.2  Who the withdrawn questions are")

    def axis_of_four(q: F) -> F:
        return q ** 4 + 4 * q ** 3 * (1 - q)                    # at least 3 of 4 accept

    qv = F(95, 100)
    g6, g8 = qv ** 6, axis_of_four(qv) ** 2
    check(f"qv = 0.95: {float(1 - g6):.4f} cannot reach 3 + 3 with six voting; {float((g8 - g6) / (1 - g6)):.3f} of those "
          f"pass with all eight; {float(1 - g8):.4f} of all questions fail with all eight",
          f"{float(1 - g6):.4f}" == "0.2649" and f"{float((g8 - g6) / (1 - g6)):.3f}" == "0.895" and f"{float(1 - g8):.4f}" == "0.0278")
    g99 = axis_of_four(F(99, 100)) ** 2
    shares = [g99 * beta ** 5 / (g99 * beta ** 5 + 1 - g99) for beta in (F(3, 10), F(1, 2))]
    check(f"qv = 0.99, nobody silent: decidable given five failures {float(shares[0]):.3f} (beta 0.3), {float(shares[1]):.3f} (beta 0.5)",
          [f"{float(s):.3f}" for s in shares] == ["0.672", "0.963"])


WEIGHTS: Dict[str, F] = {"geo": F(20, 100), "bio": F(25, 100), "inv": F(25, 100), "env": F(20, 100), "mesh": F(10, 100)}
THETA = F(7, 10)
PASSING: List[Tuple[str, ...]] = [s for n in range(6) for s in itertools.combinations(WEIGHTS, n)
                                  if sum(WEIGHTS[k] for k in s) >= THETA]


def accept_rate(p: F) -> F:
    """P(the positives weigh at least theta) when each attestation is positive independently with p."""
    return sum((p ** len(s) * (1 - p) ** (5 - len(s)) for s in PASSING), F(0))


def section_7_2() -> None:
    print("7.2  A forger that hides failures, when some re-asks are fresh draws")
    forged = F(3, 10)
    check(f"passing sets: {len(PASSING)} (all five, five fours, two triples); accepted at once {accept_rate(forged)}",
          len(PASSING) == 8 and accept_rate(forged) == F(1431, 25000))
    for k, txt in ((0, "0.0572"), (1, "0.2639"), (3, "0.7043"), (5, "0.9104")):
        rate = 1 - (1 - forged) ** (k + 1)
        check(f"every re-ask a fresh draw, {k} re-asks: {float(accept_rate(rate)):.4f}", f"{float(accept_rate(rate)):.4f}" == txt)
    mixed = 1 - (1 - forged) * (1 - F(1, 10) * forged) ** 5     # a hidden failure turns positive only on a fresh draw
    check(f"one re-ask in ten a fresh draw, 5 re-asks: {float(accept_rate(mixed)):.3f} (each attestation positive with "
          f"{float(mixed):.4f})", f"{float(accept_rate(mixed)):.2f}" == "0.13")


def section_7_3() -> None:
    print("7.3  Dead mesh sensor under rule 1: first of five mus or three refusals")
    q = F(95, 100)
    others = [k for k in WEIGHTS if k != "mesh"]
    dist = {"accept": F(0), "reject": F(0), "mu": F(0)}
    for combo in itertools.product((True, False), repeat=4):
        pr = F(1)
        for positive in combo:
            pr *= q if positive else 1 - q
        w_pos = sum((WEIGHTS[k] for k, positive in zip(others, combo) if positive), F(0))
        dist["accept" if w_pos >= THETA else ("reject" if w_pos + WEIGHTS["mesh"] < THETA else "mu")] += pr
    p_mu, p_rej = dist["mu"], dist["reject"]

    @lru_cache(maxsize=None)
    def expected(mu_left: int, rej_left: int) -> F:
        if mu_left == 0 or rej_left == 0:
            return F(0)
        return (1 + p_mu * expected(mu_left - 1, rej_left) + p_rej * expected(mu_left, rej_left - 1)) / (p_mu + p_rej)

    check(f"mu counts as an anomaly: {float(3 / (p_mu + p_rej)):.1f} submissions; refusals only: {float(3 / p_rej):.1f}",
          f"{float(3 / (p_mu + p_rej)):.1f}" == "30.1" and f"{float(3 / p_rej):.1f}" == "214.0")
    check(f"five mus alone: {float(5 / p_mu):.1f}; first of five mus or three refusals: {float(expected(5, 3)):.1f}",
          f"{float(5 / p_mu):.1f}" == "58.3" and f"{float(expected(5, 3)):.1f}" == "56.7")


def section_7_4() -> None:
    print("7.4  Withdrawal with no adversary, and whose votes decide a split question")
    for beta, txt in ((F(1, 10), "0.001%"), (F(3, 10), "0.243%"), (F(1, 2), "3.125%")):
        check(f"beta = {float(beta)}: five honest rounds all fail with {float(100 * beta ** 5):g}%", f"{float(100 * beta ** 5):g}%" == txt)
    half = F(1, 2)
    average = (8 * half ** 5 + 80 * half ** 4 + 40 * half ** 3) / 128
    check(f"beta = 0.5: average with the pair {float(100 * average):.2f}%, of which {float(100 * (average - half ** 5)):.1f} "
          "points are the pair's", f"{float(100 * average):.2f}" == "8.01" and f"{float(100 * (average - half ** 5)):.1f}" == "4.9")
    qv = F(95, 100)
    two_of_three = qv ** 3 + 3 * qv ** 2 * (1 - qv)
    blocked, pivotal = 1 - qv ** 6, two_of_three ** 2 - qv ** 6
    check(f"qv = 0.95: {float(blocked):.4f} of questions fail if the pair abstains; for {float(pivotal):.4f} the pair's votes "
          f"decide; {float(blocked - pivotal):.4f} fail whatever the pair does",
          [f"{float(x):.4f}" for x in (blocked, pivotal, blocked - pivotal)] == ["0.2649", "0.2505", "0.0144"])


def main() -> int:
    for part in (section_2_5, section_2_9, section_3, section_4, section_6_2, section_7_2, section_7_3, section_7_4):
        part()
    print(f"\nPASS {PASSED} FAIL {FAILED}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())

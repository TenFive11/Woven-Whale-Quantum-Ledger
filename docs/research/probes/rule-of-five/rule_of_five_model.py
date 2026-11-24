#!/usr/bin/env python3
"""Rule of fives, applied and modelled. Exploratory model: stdlib only, deterministic.

    python3 -I rule_of_five_model.py [path/to/.claude/traces.jsonl]

The rule: "if a mutually beneficial relationship cannot be established in 5 moves, it is not
profitable for either side", so cap attempts at 5. The outcome of the cap is modelled as mu:
the question is withdrawn, not answered "no".

  A. The rule itself: two parties, unknown chance p of success per move.
  B. The weave: a question (transaction) gets at most K proposal attempts, then a
     quorum-certified Mu record evicts it.
  C. The five-attestation gate (the weights of the CPC gate in material supplied to this
     project, which is not in the repo), with and without a third outcome for missing evidence.
  D. The finish gate: what a cap of 5 instead of 3 would have changed in the recorded runs.

Every probability in A and C is exact (fractions). B gives closed forms and checks them with a
seeded validator-level simulation.
"""
from __future__ import annotations

import itertools
import json
import math
import random
import sys
from fractions import Fraction as F

K_RULE = 5


# ----------------------------------------------------------------------------- A
def survival(a: F, b: F, k: int) -> F:
    """P(the first k moves all fail) when p ~ Beta(a, b)."""
    out = F(1)
    for j in range(k):
        out *= (b + j) / (a + b + j)
    return out


def cap_policy(a: F, b: F, ratio: F, cap: int) -> tuple[F, F, F]:
    """(P(established), expected moves, expected net gain in units of the cost per move)."""
    p_est = 1 - survival(a, b, cap)
    moves = sum((survival(a, b, k) for k in range(cap)), F(0))
    return p_est, moves, ratio * p_est - moves


def best_cap_by_search(a: F, b: F, ratio: F, kmax: int = 300) -> int:
    """Every stopping rule here is 'stop after K failures', so a search over K is exhaustive."""
    best_k, best_net, surv, moves = 0, F(0), F(1), F(0)
    for k in range(1, kmax + 1):
        moves += surv                    # the k-th move is made with probability surv(k-1)
        surv *= (b + k - 1) / (a + b + k - 1)
        net = ratio * (1 - surv) - moves
        if net > best_net:
            best_k, best_net = k, net
    return best_k


def best_cap_closed_form(a: F, b: F, ratio: F) -> int:
    """Move K (after K-1 failures) is worth making iff ratio * a / (a + b + K - 1) > 1."""
    x = ratio * a - a - b + 1            # K < x
    return max(0, math.ceil(x) - 1)


def part_a() -> None:
    print("A. THE RULE ITSELF (exact)")
    print("   S = what one party gains once the relationship exists, c = its cost per move.")
    priors = {"uniform Beta(1,1)": (F(1), F(1)), "pessimistic Beta(1,3)": (F(1), F(3)),
              "optimistic Beta(3,1)": (F(3), F(1)), "all-or-nothing Beta(1/2,1/2)": (F(1, 2), F(1, 2))}
    for name, (a, b) in priors.items():
        print(f"\n   prior {name}")
        print("   S/c   best cap   net at best cap   net at cap 5   lost by using 5   established within 5")
        for ratio in (3, 5, 7, 10, 20, 50):
            r = F(ratio)
            k_search, k_closed = best_cap_by_search(a, b, r), best_cap_closed_form(a, b, r)
            assert k_search == k_closed, (name, ratio, k_search, k_closed)
            _, _, net_best = cap_policy(a, b, r, k_search)
            p5, _, net5 = cap_policy(a, b, r, K_RULE)
            print(f"   {ratio:>3}   {k_search:>8}   {float(net_best):>15.3f}   {float(net5):>12.3f}"
                  f"   {float(net_best - net5):>15.3f}   {float(p5):>19.1%}")
        lo = (K_RULE + a + b - 1) / a          # cap = 5 exactly when lo < S/c <= lo + 1/a
        print(f"   cap is exactly 5 when {float(lo):.3g} < S/c <= {float(lo + 1 / a):.3g}")

    a = b = F(1)
    print("\n   Uniform prior, no knowledge of p:")
    print("   move k succeeds first with probability 1/(k(k+1)):",
          ", ".join(str(survival(a, b, k - 1) - survival(a, b, k)) for k in range(1, 8)))
    print(f"   established within 5 moves: {1 - survival(a, b, 5)}   "
          f"chance the 6th move works after 5 failures: {F(1) / (a + b + 5)}")
    for cap in (5, 10, 100, 1000):
        print(f"   cap {cap:>4}: established {float(1 - survival(a, b, cap)):.4f}, "
              f"expected moves {float(cap_policy(a, b, F(1), cap)[1]):.2f}")
    print("   expected moves with no cap = 1 + 1/2 + 1/3 + ... = unbounded under this prior (as for any Beta(a, b) with")
    print("   a <= 1), so here some cap is needed. For a > 1 the sum is finite, (a + b - 1)/(a - 1): see the write-up, 2.5.")

    print("\n   'Not profitable for either side'? Take S1/c1 = 20 and S2/c2 = 5 (uniform prior).")
    k1, k2 = best_cap_closed_form(a, b, F(20)), best_cap_closed_form(a, b, F(5))
    worth_to_1 = F(20) / (a + b + k2) - 1
    joint = best_cap_closed_form(a, b, F(20 + 5, 2))
    print(f"   party 1 would continue for {k1} moves, party 2 for {k2}; it ends after {k2}.")
    print(f"   At that point one more move is still worth {float(worth_to_1):+.2f}c to party 1.")
    print(f"   If party 1 covers part of party 2's cost, the pair should continue for {joint} moves (joint S/c = 12.5).")
    assert worth_to_1 > 0


# ----------------------------------------------------------------------------- B
WARP = ("w1", "w2", "w3", "w4")
WEFT = ("e1", "e2", "e3", "e4")


def max_faulty_proposer_run(n: int, f: int) -> int:
    """Longest run of consecutive faulty proposers under the repo's rotation
    v[(height + round) % len(v)], v = warp + weft, with at most f faulty per axis."""
    order = [("w", i) for i in range(n)] + [("e", i) for i in range(n)]
    worst = 0
    for fw in itertools.combinations(range(n), f):
        for fe in itertools.combinations(range(n), f):
            bad = [(axis == "w" and i in fw) or (axis == "e" and i in fe) for axis, i in order]
            run = best = 0
            for flag in bad + bad:        # cyclic
                run = run + 1 if flag else 0
                best = max(best, run)
            worst = max(worst, min(best, len(order)))
    return worst


def p_good(qv: F, silent_per_axis: int) -> F:
    """P(a genuine question can reach a product quorum): each voting validator's context check
    accepts it independently with probability qv; quorum is 3 of 4 on each axis."""
    voting = 4 - silent_per_axis
    axis = sum(F(math.comb(voting, k)) * qv ** k * (1 - qv) ** (voting - k) for k in range(3, voting + 1))
    return axis * axis


def simulate(qv: float, beta: float, cap: int | None, silent: tuple[str, ...], n: int, seed: int) -> dict:
    """Validator-level check of the closed forms. One question at a time; proposers rotate;
    an attempt is an honest proposer that accepts the question proposing it."""
    rng, order, ttl = random.Random(seed), WARP + WEFT, 50
    out = {"good": 0, "good_committed": 0, "good_voided": 0, "contested": 0, "contested_attempts": 0,
           "good_attempts": 0, "never_proposed": 0}
    for _ in range(n):
        accepts = {v: rng.random() < qv for v in order}
        voting = [v for v in order if v not in silent]
        feasible = all(sum(accepts[v] for v in voting if v in axis) >= 3 for axis in (WARP, WEFT))
        if not any(accepts[v] for v in voting):
            out["never_proposed"] += 1
            continue
        out["good" if feasible else "contested"] += 1
        failed, slot, limit = 0, rng.randrange(len(order)), cap if cap is not None else ttl
        while failed < limit:
            proposer = order[slot % len(order)]
            slot += 1
            if proposer in silent or not accepts[proposer]:
                continue                  # a wasted or unrelated round, not an attempt on this question
            if feasible and rng.random() >= beta:
                out["good_committed"] += 1
                break
            failed += 1
        else:
            if feasible:
                out["good_voided"] += 1
        out["good_attempts" if feasible else "contested_attempts"] += failed
    return out


def part_b() -> None:
    print("\nB. THE WEAVE: at most K proposal attempts per question, then a certified Mu record")
    print("   Rotation check (exhaustive over which validators are faulty):")
    for n, f in ((4, 1), (5, 1), (7, 2)):
        run = max_faulty_proposer_run(n, f)
        print(f"   {n}x{n}, {f} faulty per axis: at most {run} consecutive rounds can fail from tolerated"
              f" proposer faults, so {run + 1} failed rounds in a row cannot be explained by them.")

    print("\n   A question is 'contested' when the validators' context checks disagree so much that no")
    print("   product quorum can form. With each check accepting a genuine item with probability qv:")
    for qv in (F(99, 100), F(95, 100), F(90, 100)):
        print(f"   qv = {float(qv):.2f}: contested {float(1 - p_good(qv, 0)):.2%} with no silent validator, "
              f"{float(1 - p_good(qv, 1)):.2%} with one silent per axis")

    print("\n   beta = chance one attempt on a good question fails (late messages). Per 1000 questions,")
    print("   one silent validator per axis, qv = 0.95:")
    g = p_good(F(95, 100), 1)
    print("   beta   cap K   wasted attempts   good questions voided   P(question was good | voided at K)")
    for beta in (F(1, 10), F(3, 10), F(1, 2)):
        for cap in (1, 2, 3, 5, 8, 13, None):
            k = 50 if cap is None else cap
            wasted_good = g * beta * (1 - beta ** k) / (1 - beta)      # expected failed attempts, good question
            wasted = 1000 * (wasted_good + (1 - g) * k)
            voided = 1000 * g * beta ** k
            post = g * beta ** k / (g * beta ** k + (1 - g))
            label = "none*" if cap is None else str(cap)
            mark = "  <- rule of 5" if cap == K_RULE else ""
            print(f"   {float(beta):.1f}    {label:>5}   {float(wasted):>15.0f}   {float(voided):>21.2f}   {float(post):>10.4f}{mark}")
        need = {c: math.ceil(math.log(float(g / (1 - g)) * c / (1 - c)) / math.log(1 / float(beta))) for c in (0.95, 0.99)}
        print(f"          failures needed to be 95% / 99% sure the question is the problem: {need[0.95]} / {need[0.99]}")
    print("   * none = retried until a 50-attempt expiry.")

    print("\n   Simulation check of the closed forms (200,000 questions each, seed 5):")
    for beta, cap in ((0.3, 5), (0.5, 5), (0.3, None)):
        s = simulate(0.95, beta, cap, ("w1", "e1"), 200_000, 5)
        k = 50 if cap is None else cap
        share_good = s["good"] / (s["good"] + s["contested"])
        void_rate = s["good_voided"] / s["good"]
        per_contested = s["contested_attempts"] / s["contested"]
        print(f"   beta {beta}, cap {cap}: good share {share_good:.4f} (formula {float(g):.4f}); "
              f"good voided {void_rate:.5f} (formula {beta ** k:.5f}); attempts per contested {per_contested:.2f} (formula {k})")
        assert abs(share_good - float(g)) < 0.005 and abs(void_rate - beta ** k) < 0.002 and abs(per_contested - k) < 1e-9


# ----------------------------------------------------------------------------- C
WEIGHTS = {"geo": F(20, 100), "bio": F(25, 100), "inv": F(25, 100), "env": F(20, 100), "mesh": F(10, 100)}
EQUAL = {k: F(1, 5) for k in WEIGHTS}
THETA = F(7, 10)
POS, NEG, MISSING = "pos", "neg", "missing"


def gate(policy: str, state: dict, w: dict) -> str:
    pos = sum((w[k] for k, s in state.items() if s == POS), F(0))
    present = sum((w[k] for k, s in state.items() if s != MISSING), F(0))
    if policy == "missing = no":                     # guild engine, RMSC as written
        return "accept" if pos >= THETA else "reject"
    if policy == "renormalise":                      # uploaded cpc.ts
        return "accept" if present > 0 and pos / present >= THETA else "reject"
    if policy == "three-valued":                     # yes only if yes however the gaps are filled
        if pos >= THETA:
            return "accept"
        return "reject" if pos + (1 - present) < THETA else "mu"
    raise ValueError(policy)


def outcome_dist(policy: str, w: dict, p_missing: F, p_pos: F) -> dict:
    dist = {"accept": F(0), "reject": F(0), "mu": F(0)}
    for combo in itertools.product((POS, NEG, MISSING), repeat=len(w)):
        pr = F(1)
        for s in combo:
            pr *= p_missing if s == MISSING else (1 - p_missing) * (p_pos if s == POS else 1 - p_pos)
        dist[gate(policy, dict(zip(w, combo)), w)] += pr
    return dist


def forged_accept_with_withholding(policy: str, w: dict, p_pos: F) -> F:
    """The forger sees which of its attestations would come out positive, then submits any subset."""
    total = F(0)
    keys = list(w)
    for combo in itertools.product((POS, NEG), repeat=len(keys)):
        pr = F(1)
        for s in combo:
            pr *= p_pos if s == POS else 1 - p_pos
        wins = False
        for mask in itertools.product((True, False), repeat=len(keys)):
            state = {k: (s if keep else MISSING) for k, s, keep in zip(keys, combo, mask)}
            if gate(policy, state, w) == "accept":
                wins = True
                break
        total += pr if wins else 0
    return total


def reask(w: dict, p_missing: F, p_pos: F, rounds: int) -> dict:
    """Three-valued gate; while the outcome is mu, ask again for the missing attestations only."""
    keys = list(w)
    dist: dict = {}
    for combo in itertools.product((POS, NEG, MISSING), repeat=len(keys)):
        pr = F(1)
        for s in combo:
            pr *= p_missing if s == MISSING else (1 - p_missing) * (p_pos if s == POS else 1 - p_pos)
        dist[combo] = pr
    for _ in range(rounds):
        nxt: dict = {}
        for combo, pr in dist.items():
            if gate("three-valued", dict(zip(keys, combo)), w) != "mu":
                nxt[combo] = nxt.get(combo, F(0)) + pr
                continue
            gaps = [i for i, s in enumerate(combo) if s == MISSING]
            for fill in itertools.product((POS, NEG, MISSING), repeat=len(gaps)):
                p2, new = pr, list(combo)
                for i, s in zip(gaps, fill):
                    new[i] = s
                    p2 *= p_missing if s == MISSING else (1 - p_missing) * (p_pos if s == POS else 1 - p_pos)
                nxt[tuple(new)] = nxt.get(tuple(new), F(0)) + p2
        dist = nxt
    out = {"accept": F(0), "reject": F(0), "mu": F(0)}
    for combo, pr in dist.items():
        out[gate("three-valued", dict(zip(keys, combo)), w)] += pr
    assert sum(out.values()) == 1
    return out


def part_c() -> None:
    print("\nC. THE FIVE-ATTESTATION GATE (exact; weights geo .20, bio .25, inv .25, env .20, mesh .10; accept at 0.7)")
    passing = [tuple(k for k in WEIGHTS if k not in drop) for n in range(0, 4)
               for drop in itertools.combinations(WEIGHTS, n) if 1 - sum(WEIGHTS[k] for k in drop) >= THETA]
    by_size = {n: sum(1 for p in passing if len(p) == n) for n in (5, 4, 3, 2)}
    print(f"   Sets of positive attestations that pass: all 5 ({by_size[5]}), 4 of 5 ({by_size[4]} of 5 ways), "
          f"3 of 5 ({by_size[3]} of 10 ways), 2 of 5 ({by_size[2]}). It is not a 4-of-5 rule.")
    sums = (0.20 + 0.25 + 0.25, 0.25 + 0.25 + 0.20)      # geo+bio+inv and bio+inv+env, in cpc.ts key order
    print(f"   The two 3-sets sit exactly on the threshold; in floating point both sums are {sums[0]!r} and {sums[1]!r}, "
          f"so '>= 0.7' holds: {all(x >= 0.7 for x in sums)}.")
    q, r = F(95, 100), F(30, 100)
    print("\n   Genuine item (each present attestation positive with 0.95); forged item (0.30).")
    print("   missing   policy          genuine: accept  reject    mu     forged accepted: honest   withholding")
    for m in (F(0), F(5, 100), F(20, 100)):
        for policy in ("missing = no", "renormalise", "three-valued"):
            gen = outcome_dist(policy, WEIGHTS, m, q)
            forged = outcome_dist(policy, WEIGHTS, m, r)["accept"]
            adv = forged_accept_with_withholding(policy, WEIGHTS, r)
            print(f"   {float(m):>6.0%}    {policy:<14}  {float(gen['accept']):>14.4f}  {float(gen['reject']):.4f}  "
                  f"{float(gen['mu']):.4f}   {float(forged):>21.4f}   {float(adv):>11.4f}")
    one = gate("renormalise", {"geo": MISSING, "bio": MISSING, "inv": MISSING, "env": MISSING, "mesh": POS}, WEIGHTS)
    print(f"   Renormalise with only the mesh attestation present and positive: {one}.")
    eq = outcome_dist("missing = no", EQUAL, F(20, 100), q)
    print(f"   Equal weights (a true 4-of-5 rule), 20% missing counted as no: genuine rejected {float(eq['reject']):.4f}.")
    print("\n   Rule of 5 applied to the gate, two ways (20% missing, 'missing = no' vs three-valued):")
    gen1 = outcome_dist("missing = no", WEIGHTS, F(20, 100), q)["accept"]
    forg1 = outcome_dist("missing = no", WEIGHTS, F(20, 100), r)["accept"]
    print("   (i) a rejected item may simply be tried again, up to K tries (fresh draws each time):")
    for k in (1, 3, 5):
        print(f"       K = {k}: genuine accepted {float(1 - (1 - gen1) ** k):.4f}, forged accepted {float(1 - (1 - forg1) ** k):.4f}")
    print("   (ii) three-valued gate: 'no' is final; on mu only the missing attestations are asked for again, up to K times:")
    for k in (0, 1, 3, 5):
        g3, f3 = reask(WEIGHTS, F(20, 100), q, k), reask(WEIGHTS, F(20, 100), r, k)
        print(f"       K = {k}: genuine accept {float(g3['accept']):.4f} reject {float(g3['reject']):.4f} mu {float(g3['mu']):.6f}; "
              f"forged accepted {float(f3['accept']):.4f}")


# ----------------------------------------------------------------------------- D
def part_d(path: str | None) -> None:
    print("\nD. THE FINISH GATE (recorded runs)")
    if not path:
        print("   no trace file given")
        return
    rows = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
    stops = [r for r in rows if r.get("event") == "Stop"]
    is_manual = lambda r: str(r.get("session", "")).startswith("manual")   # hand-run hook tests
    real = [r for r in stops if not is_manual(r)]
    blocked = [r for r in stops if not r.get("ok")]
    deepest = max((r.get("blocks") or 0 for r in stops), default=0)
    print(f"   gate runs: {len(stops)} ({len(real)} in real sessions, {len(stops) - len(real)} manual hook tests)")
    print(f"   passed first time: {sum(1 for r in stops if r.get('ok'))}; blocked: {len(blocked)} "
          f"(real sessions: {sum(1 for r in blocked if not is_manual(r))}); deepest attempt reached: {deepest}")
    print(f"   runs that reached the cap of 3: {sum(1 for r in stops if (r.get('blocks') or 0) >= 3)}; "
          f"stall exits: {sum(1 for r in stops if r.get('stalled'))}")
    n = len(stops)
    print(f"   so a cap of 5 would have changed 0 of {n} runs; with 0 of {n} reaching the cap, the 95% upper bound "
          f"on how often the cap matters is {1 - 0.05 ** (1 / n):.1%}.")


if __name__ == "__main__":
    part_a()
    part_b()
    part_c()
    part_d(sys.argv[1] if len(sys.argv) > 1 else None)

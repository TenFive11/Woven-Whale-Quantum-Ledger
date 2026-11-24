#!/usr/bin/env python3
"""The three unasking rules, applied and modelled. Exploratory model: stdlib only, deterministic.

    python3 -I unasking_rules_model.py

Rule 1  Without prejudice: a withdrawn question does not count against whoever asked it.
Rule 2  Ask again only when something has changed, and never re-roll evidence that was
        already available.
Rule 3  Agreed, with proof: a withdrawal is decided like any answer, needs certificates that
        the rounds failed, and only the question or its withdrawal may be voted on.

Part 1  The weave as a queue (rule 2): one question per height, outages that end, and five
        policies for a question that keeps failing. Seeded simulation.
Part 2  Abuse of withdrawal by an in-bound Byzantine pair (rule 3). Exact enumeration.
Part 3  The five-attestation gate and an asker's breaker (rules 1 and 2). Exact.

Assumptions are stated where they are used. The gate arithmetic is reused from
rule_of_five_model.py in this directory. Both models were re-implemented independently by
review agents; what they confirmed and what they overturned is in
../../rule-of-five-and-unasking.md.
"""
from __future__ import annotations

import itertools
import math
import random
import sys
from collections import deque
from fractions import Fraction as F
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rule_of_five_model as r5  # noqa: E402

WARP, WEFT = r5.WARP, r5.WEFT
ORDER = WARP + WEFT                      # proposer rotation of the repo: v[(height + round) % 8]
CAP = 5                                  # rule of five: failed rounds before a question is withdrawn
FAST = 0.5                               # time for a round that commits, in base step timeouts


def failed_round_time(round_num: int) -> float:
    """Two step timeouts with the repo's linear backoff: base * (1 + 0.5 r) each."""
    return 2.0 * (1.0 + 0.5 * round_num)


# ----------------------------------------------------------------------------- Part 1
POLICIES = ("no cap (50-round expiry)", "withdraw for good", "withdraw, ask again at once",
            "withdraw, ask again on any change", "withdraw, ask again when a missing validator is back")


def simulate_queue(policy: str, *, qv: float, beta: float, mean_outage: float, outage_share: float,
                   horizon: float, seed: int, ttl: int = 50, max_asks: int = 5) -> dict:
    """One question per height, always a backlog. During an outage one validator per axis is
    silent. A validator's context check on a question is drawn once and never re-rolled. A round
    commits the question when its proposer is live and accepts it, at least 3 live validators per
    axis accept it, and the round is timely (probability 1 - beta)."""
    rng = random.Random(seed)
    mean_up = mean_outage * (1.0 - outage_share) / outage_share
    t, out, silent = 0.0, False, ()
    next_toggle = rng.expovariate(1.0 / mean_up)
    s = {"asked": 0, "committed": 0, "lost": 0, "lost_avoidable": 0, "withdrawals": 0, "failed_time": 0.0,
         "latency": 0.0, "rounds": 0}

    def drop(q: dict) -> None:
        s["lost"] += 1
        s["lost_avoidable"] += q["ok_all"]          # it would pass with all 8 validators live

    waiting: list = []                   # withdrawn, waiting for a change (rule 2)
    retry: deque = deque()
    cur, height, rnd, mode = None, 0, 0, "ask"
    while t < horizon:
        changed = False
        while next_toggle <= t:
            out = not out
            silent = (rng.choice(WARP), rng.choice(WEFT)) if out else ()
            next_toggle += rng.expovariate(1.0 / (mean_outage if out else mean_up))
            changed = True
        if changed and waiting:
            if policy == POLICIES[4]:    # rule 2, read strictly: only those whose missing validators are all back
                back = [q for q in waiting if not (q["missed"] & set(silent))]
                waiting = [q for q in waiting if q["missed"] & set(silent)]
                retry.extend(back)
            else:
                retry.extend(waiting)
                waiting = []
        if cur is None:
            if retry:
                cur = retry.popleft()
            else:
                acc = {v: rng.random() < qv for v in ORDER}
                cur = {"acc": acc, "asks": 0, "born": t,
                       "ok_all": all(sum(acc[v] for v in axis) >= 3 for axis in (WARP, WEFT))}
            if cur["asks"] == 0:
                s["asked"] += 1
            cur["asks"] += 1
            cur["missed"] = set()        # validators that were silent at some round of this ask
            height, rnd, mode = height + 1, 0, "ask"
        cur["missed"] |= set(silent)
        proposer = ORDER[(height + rnd) % len(ORDER)]
        timely = rng.random() >= beta
        s["rounds"] += 1
        if mode == "mu":                 # the withdrawal record is decided like any value
            if proposer not in silent and timely:
                t += FAST
                s["withdrawals"] += 1
                if policy == POLICIES[2] and cur["asks"] < max_asks:
                    retry.append(cur)
                elif policy == POLICIES[3] and cur["asks"] < max_asks:
                    waiting.append(cur)
                elif policy == POLICIES[4] and cur["asks"] < max_asks and cur["missed"]:
                    waiting.append(cur)  # nothing to wait for if every validator was live: withdrawn for good
                else:
                    drop(cur)
                cur = None
            else:
                dur = failed_round_time(rnd)
                t, rnd = t + dur, rnd + 1
                s["failed_time"] += dur
            continue
        live = [v for v in ORDER if v not in silent]
        feasible = all(sum(cur["acc"][v] for v in live if v in axis) >= 3 for axis in (WARP, WEFT))
        if proposer not in silent and cur["acc"][proposer] and feasible and timely:
            t += FAST
            s["committed"] += 1
            s["latency"] += t - cur["born"]
            cur = None
            continue
        dur = failed_round_time(rnd)
        t, rnd = t + dur, rnd + 1
        s["failed_time"] += dur
        if policy == POLICIES[0]:
            if rnd >= ttl:               # expiry: the question is dropped, no record
                drop(cur)
                cur = None
        elif rnd >= CAP:
            mode = "mu"
    s["pending"] = len(waiting) + len(retry) + (1 if cur is not None else 0)
    s["time"] = t
    return s


def part_1() -> None:
    print("1. THE WEAVE AS A QUEUE (rule 2: ask again only when something has changed)")
    print("   One question per height, as in the P5 testnet, so a stuck question holds up everything behind it.")
    print("   During an outage one validator per axis is silent; outages last 100 time units on average (25 s at the")
    print("   testnet's 0.25 s base timeout). qv = chance one validator's context check accepts a genuine question;")
    print("   a round is timely with probability 0.9. Every question is genuine. Mean of seeds 1-12 (+/- standard error),")
    print("   100,000 time units each. Losses include questions still waiting at the end.")
    print("   ASSUMPTIONS THAT DECIDE THE RANKING (found in review): a validator's 'no' is a fixed property of the question,")
    print("   and validators can tell who was missing. If a 'no' is a passing state, asking again at once is best; if a")
    print("   faulty validator can pose as missing, the last policy falls to the level of 'on any change'.")
    print("   'Avoidable loss' = a question dropped although it would pass with all 8 validators live.")
    for qv, share in ((0.95, 0.1), (0.95, 0.3), (0.99, 0.1), (0.99, 0.3)):
        print(f"\n   qv = {qv}, outages {share:.0%} of the time")
        print("   policy                                                 committed per   avoidable losses     all losses        time in")
        print("                                                          1000 units      per 1000 questions   per 1000          failed rounds")
        for policy in POLICIES:
            runs = [simulate_queue(policy, qv=qv, beta=0.1, mean_outage=100.0, outage_share=share,
                                   horizon=100_000.0, seed=seed) for seed in range(1, 13)]
            mean = lambda xs: sum(xs) / len(xs)
            sem = lambda xs: (sum((x - mean(xs)) ** 2 for x in xs) / (len(xs) - 1) / len(xs)) ** 0.5
            rate = [1000.0 * r["committed"] / r["time"] for r in runs]
            avoid = [1000.0 * r["lost_avoidable"] / r["asked"] for r in runs]
            lost = [1000.0 * (r["lost"] + r["pending"]) / r["asked"] for r in runs]
            failed = [r["failed_time"] / r["time"] for r in runs]
            print(f"   {policy:<53}  {mean(rate):>5.0f} +/- {sem(rate):<4.0f}   {mean(avoid):>8.2f} +/- {sem(avoid):.2f}"
                  f"       {mean(lost):>8.1f}       {mean(failed):>8.1%}")
    print()
    for qv in (F(95, 100), F(99, 100)):
        g_out, g_all = float(r5.p_good(qv, 1)), float(r5.p_good(qv, 0))
        print(f"   qv = {float(qv)}: a genuine question can reach a quorum with probability {g_all:.4f} when all 8 are live and "
              f"{g_out:.4f} during an outage.")
    print("   A 50-round expiry costs", sum(failed_round_time(r) for r in range(50)), "time units per stuck question; five rounds cost",
          sum(failed_round_time(r) for r in range(CAP)), ".")


# ----------------------------------------------------------------------------- Part 2
def placements():
    """Every (start slot, Byzantine Warp member, Byzantine Weft member): 8 * 4 * 4 = 128 equally likely cases."""
    for start in range(len(ORDER)):
        for bw in WARP:
            for be in WEFT:
                yield start, (bw, be)


def abuse_first_slot(beta: F, own_round_can_fail: bool = True) -> F:
    """No proof needed (today's code votes for any value): the pair gets a good question withdrawn
    if one of them holds a proposer slot before the question commits. An honest round commits the
    question when timely (1 - beta); the pair's own round withdraws it when timely, or always if
    own_round_can_fail is False."""
    total = F(0)
    for start, byz in placements():
        p_alive, p_abuse = F(1), F(0)    # p_alive: neither committed nor withdrawn yet
        for rnd in range(4000):
            if ORDER[(start + rnd) % len(ORDER)] in byz:
                win = (1 - beta) if own_round_can_fail else F(1)
                p_abuse += p_alive * win
                p_alive *= 1 - win
            else:
                p_alive *= beta
            if p_alive < F(1, 10 ** 30):
                break
        total += p_abuse
    return total / 128


def abuse_with_cap(beta: F, cap: int) -> F:
    """A cap with no proof: the question is withdrawn if the pair plants a lock in one of its own
    slots before the question commits, or if `cap` rounds fail before either."""
    total = F(0)
    for start, byz in placements():
        p_alive, p_abuse = F(1), F(0)
        for rnd in range(cap):
            if ORDER[(start + rnd) % len(ORDER)] in byz:
                p_abuse += p_alive * (1 - beta)
            p_alive *= beta
        total += p_abuse + p_alive
    return total / 128


def void_with_certificates(beta: F, rounds: int) -> tuple[F, F]:
    """Rule 3: withdrawal needs `rounds` certified failed rounds in a row and nothing but the question
    or its withdrawal can be voted on, so the pair can only make its own proposer rounds fail. Honest
    rounds fail with probability beta. Returns (average, worst alignment)."""
    total, worst = F(0), F(0)
    for start, byz in placements():
        honest = sum(1 for rnd in range(rounds) if ORDER[(start + rnd) % len(ORDER)] not in byz)
        p = beta ** honest
        total, worst = total + p, max(worst, p)
    return total / 128, worst


def part_2() -> None:
    print("\n2. ABUSE OF WITHDRAWAL (rule 3: agreed, with proof). Exact, over all 128 placements of one Byzantine")
    print("   validator per axis and starting proposer slot. The question is good: every honest validator accepts it.")
    print("   Chance that the pair gets it withdrawn, by the chance beta that an honest round fails for network reasons:")
    print()
    print("   rule for withdrawing                                             beta = 0      0.1       0.3       0.5")
    rows = [("no proof (today's code votes for any proposed value)", [abuse_first_slot(b) for b in BETAS]),
            ("  same, if the pair's own round never fails", [abuse_first_slot(b, False) for b in BETAS]),
            ("cap of 5 rounds, no proof (the pair plants a hidden lock)", [abuse_with_cap(b, CAP) for b in BETAS]),
            ("rule 3, 5 certified failed rounds: average", [void_with_certificates(b, 5)[0] for b in BETAS]),
            ("rule 3, 5 certified failed rounds: worst alignment", [void_with_certificates(b, 5)[1] for b in BETAS]),
            ("rule 3, 7 certified failed rounds: worst alignment", [void_with_certificates(b, 7)[1] for b in BETAS])]
    for name, vals in rows:
        print(f"   {name:<62}  " + "  ".join(f"{float(v):>8.4%}" for v in vals))
    print("   Third row: with no rule about what may be voted on, a proposer slot is all the pair needs to plant a lock on")
    print("   a junk value, and five failed rounds then follow by themselves (confirmed on the testnet).")
    for rounds in (5, 7):
        fewest = min(sum(1 for rnd in range(rounds) if ORDER[(start + rnd) % 8] not in byz) for start, byz in placements())
        print(f"   Any {rounds} rounds in a row contain at least {fewest} honest proposers.")
    print()
    print("   FOUND IN REVIEW, rule 3 as written fails when the honest validators are split on a genuine question:")
    for qv in (F(95, 100), F(99, 100)):
        print(f"   qv = {float(qv)}: all six honest validators accept only {float(qv ** 6):.2%} of genuine questions. For the other "
              f"{float(1 - qv ** 6):.2%} the pair's votes decide,")
    print("   and it need only abstain: the honest 'no decision' votes certify the failed rounds and the question is withdrawn.")
    print("   Worse, one faulty validator can plant a lock on the genuine question itself. Then neither the question nor its")
    print("   withdrawal reaches 3 + 3, the lock round cannot be certified as failed, and the height stalls again.")
    print("   In today's code the locked validator signs nothing in rounds it rejects, so 3 + 3 certificates cannot form at all;")
    print("   after the planned fix they form for every round except the lock round, and the lock still blocks the withdrawal.")


BETAS = (F(0), F(1, 10), F(3, 10), F(1, 2))


# ----------------------------------------------------------------------------- Part 3
Q, R, M = F(95, 100), F(30, 100), F(20, 100)     # genuine positive rate, forged positive rate, chance an attestation is missing


def gate_after_reasks(p_pos: F, p_missing: F, k: int, weights=r5.WEIGHTS) -> dict:
    """Three-valued gate after k re-asks, no re-rolling: an attestation's outcome is fixed, and each
    ask it is still missing with probability p_missing, so after k re-asks it is missing with p_missing^(k+1)."""
    return r5.outcome_dist("three-valued", weights, p_missing ** (k + 1), p_pos)


def forger_accept(k: int, reroll: bool) -> F:
    """A forger that hides every attestation it would fail. Without re-rolling, a hidden attestation
    stays negative however often it is asked for. With re-rolling, each re-ask is a fresh draw."""
    rate = 1 - (1 - R) ** (k + 1) if reroll else R
    return accept_at_rate(rate)


def accept_at_rate(rate: F) -> F:
    """Chance the gate accepts when each of the five attestations ends positive with the given rate."""
    return sum((math.prod(rate if s == r5.POS else 1 - rate for s in combo)
                for combo in itertools.product((r5.POS, r5.NEG), repeat=5)
                if sum((w for w, s in zip(r5.WEIGHTS.values(), combo) if s == r5.POS), F(0)) >= r5.THETA), F(0))


def part_3() -> None:
    print("\n3. THE FIVE-ATTESTATION GATE AND THE ASKER'S BREAKER (rules 1 and 2). Exact.")
    print("   Genuine attestations are positive with 0.95, forged with 0.30; an attestation is missing with 0.20 per ask.")
    print("   Third outcome (mu) when the missing evidence could still tip the result; mu is followed by asking again")
    print("   for the missing attestations only.")
    print()
    print("   Rule 2, 'never re-roll'. A forger hides whatever it would fail:")
    print("   re-asks   forged accepted, hidden results stay as they were   forged accepted, each re-ask is a fresh draw")
    for k in (0, 1, 3, 5):
        print(f"   {k:>5}     {float(forger_accept(k, False)):>10.4f}                                      {float(forger_accept(k, True)):>10.4f}")
    print("   Honest asker, same rule:")
    for k in (0, 1, 3, 5):
        d = gate_after_reasks(Q, M, k)
        print(f"   {k:>5}     accepted {float(d['accept']):.4f}   refused {float(d['reject']):.4f}   still mu {float(d['mu']):.6f}")

    print("\n   Rule 1, 'without prejudice'. The guild engine trips an asker's breaker after 3 anomalies.")
    print("   Honest asker: average number of submissions before the breaker trips (3 / chance of an anomaly):")
    no_gap = r5.outcome_dist("missing = no", r5.WEIGHTS, M, Q)
    one_shot = gate_after_reasks(Q, M, 0)
    five = gate_after_reasks(Q, M, 5)
    dead = {k: v for k, v in r5.WEIGHTS.items() if k != "mesh"}          # mesh sensor permanently absent
    dead_dist = {"accept": F(0), "reject": F(0), "mu": F(0)}
    for combo in itertools.product((r5.POS, r5.NEG), repeat=4):
        state = dict(zip(dead, combo)) | {"mesh": r5.MISSING}
        dead_dist[r5.gate("three-valued", state, r5.WEIGHTS)] += math.prod(Q if s == r5.POS else 1 - Q for s in combo)
    rows = [("today: a missing attestation counts as 'no'", no_gap["reject"], None),
            ("third outcome, no re-ask", one_shot["reject"], one_shot["mu"]),
            ("third outcome, up to 5 re-asks", five["reject"], five["mu"]),
            ("third outcome, mesh sensor dead for good", dead_dist["reject"], dead_dist["mu"])]
    print("   gate                                            mu counts as an anomaly   mu does not count (rule 1)")
    for name, rej, mu in rows:
        with_prej = 3 / (rej + (mu or 0))
        without = 3 / rej
        print(f"   {name:<46}  {float(with_prej):>12.1f}              " + (f"{float(without):>12.1f}" if mu is not None else "           -"))

    a = forger_accept(5, False)
    print("\n   Rule 1 has a price. A forger that hides its failures is never refused, only left at mu, so with no")
    print(f"   prejudice it can keep trying: each try is accepted with {float(a):.4f}.")
    print("   limit on the forger                                             chance at least one forgery is accepted")
    for name, n in (("3 strikes, mu counts (no rule 1)", 3), ("rule 1, one shared budget of 5 (mu or refusal)", 5),
                    ("rule 1, cap of 5 mu beside the 3 strikes: best reply uses both", 7),
                    ("rule 1, no cap: after 10 tries", 10), ("rule 1, no cap: after 50 tries", 50)):
        print(f"   {name:<62}  {float(1 - (1 - a) ** n):>8.4f}")
    honest_mu, dead_mu = five["mu"], dead_dist["mu"]
    print(f"   The same cap of 5 on an honest asker: one unresolved mu per {float(1 / honest_mu):,.0f} submissions with a working")
    print(f"   sensor set, so it is never reached; with a dead mesh sensor, one per {float(1 / dead_mu):.1f}, so it is reached after")
    print(f"   about {float(5 / dead_mu):.0f} submissions and the asker is escalated, not blocked.")
    print("   FOUND IN REVIEW: (1) 'never re-roll' cannot be enforced by the gate alone; it needs each result signed by the")
    part_fresh = accept_at_rate(1 - (1 - R) * (1 - F(1, 10) * R) ** 5)      # a hidden failure turns positive only on a fresh draw
    print(f"   sensor and bound to the question. If even 10% of re-asks are fresh draws, forged acceptance at 5 re-asks is {float(part_fresh):.2f}.")
    print("   (2) These limits are bounds only if a success does not reset the count and identities are not cheap.")
    print("   (3) If 1% of an honest asker's submissions fall in an outage that outlasts the re-asks, the cap of 5 is reached")
    print("   after about 500 submissions, not never. (4) The dead-sensor row assumes the other four attestations always arrive.")


if __name__ == "__main__":
    part_1()
    part_2()
    part_3()

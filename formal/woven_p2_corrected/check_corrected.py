#!/usr/bin/env python3
"""Corrected dual-axis lock-transfer checker.

No phantom keys are injected into signer sets.
Quorum membership is counted only from real, distinct validators.
"""

from collections import defaultdict

class CorrectedLedger:
    def __init__(self, warp, weft, faulty_w, faulty_e, values, max_round):
        self.warp = set(warp)
        self.weft = set(weft)
        self.faulty_w = set(faulty_w)
        self.faulty_e = set(faulty_e)
        self.faulty = self.faulty_w | self.faulty_e
        self.correct = (self.warp | self.weft) - self.faulty
        self.values = set(values)
        self.max_round = max_round

        n_w = len(self.warp)
        n_e = len(self.weft)
        self.f_w = (n_w - 1) // 3
        self.f_e = (n_e - 1) // 3
        self.q_w = n_w - self.f_w
        self.q_e = n_e - self.f_e

        self.round = {p: 0 for p in self.correct}
        self.locked_val = {p: None for p in self.correct}
        self.locked_round = {p: -1 for p in self.correct}
        self.decided = {p: None for p in self.correct}
        self.prevotes = defaultdict(set)   # (r, v) -> set of src
        self.precommits = defaultdict(set)

    def is_woven_quorum(self, S):
        return (len(S & self.warp) >= self.q_w and
                len(S & self.weft) >= self.q_e)

    def has_prevote_qc(self, r, v):
        return self.is_woven_quorum(self.prevotes[(r, v)])

    def has_precommit_qc(self, r, v):
        return self.is_woven_quorum(self.precommits[(r, v)])

    def can_prevote(self, p, v, vr):
        if self.locked_round[p] == -1:
            return True
        if self.locked_val[p] == v:
            return True
        if (vr >= 0 and self.locked_round[p] <= vr < self.round[p]
                and self.has_prevote_qc(vr, v)):
            return True
        return False

    def honest_prevote(self, p, v, vr=-1):
        if p not in self.correct or v not in self.values:
            return False
        if self.decided[p] is not None:
            return False
        r = self.round[p]
        if p in self.prevotes[(r, v)] or any(p in self.prevotes[(r, vv)]
                                              for vv in list(self.values) + [None]):
            return False
        if not self.can_prevote(p, v, vr):
            return False
        self.prevotes[(r, v)].add(p)
        return True

    def byzantine_prevote(self, p, r, v):
        if p not in self.faulty or v not in self.values:
            return False
        self.prevotes[(r, v)].add(p)
        return True

    def honest_precommit(self, p, v):
        if p not in self.correct or v not in self.values:
            return False
        r = self.round[p]
        if not self.has_prevote_qc(r, v):
            return False
        self.precommits[(r, v)].add(p)
        self.locked_val[p] = v
        self.locked_round[p] = r
        return True

    def byzantine_precommit(self, p, r, v):
        if p not in self.faulty or v not in self.values:
            return False
        self.precommits[(r, v)].add(p)
        return True

    def advance(self, p):
        if p not in self.correct or self.round[p] >= self.max_round:
            return False
        self.round[p] += 1
        return True

    def decide(self, p, r, v):
        if p not in self.correct or self.decided[p] is not None:
            return False
        if not self.has_precommit_qc(r, v):
            return False
        self.decided[p] = v
        return True

    def check_no_different_value_lock_transfer(self):
        for r0 in range(self.max_round + 1):
            for r1 in range(r0, self.max_round + 1):
                for a in self.values:
                    for b in self.values:
                        if a == b:
                            continue
                        if (self.has_precommit_qc(r0, a) and
                                self.has_prevote_qc(r1, b)):
                            return False
        return True

    def check_agreement(self):
        decided = [v for v in self.decided.values() if v is not None]
        return len(set(decided)) <= 1


def run_regime1():
    """Within bound on both axes. Expect safety holds."""
    L = CorrectedLedger(
        warp=["w1", "w2", "w3", "w4"],
        weft=["e1", "e2", "e3", "e4"],
        faulty_w=["w1"],
        faulty_e=["e1"],
        values=["v1", "v2"],
        max_round=2,
    )
    # Honest path toward v1
    for p in ["w2", "w3", "w4"]:
        L.honest_prevote(p, "v1")
    L.byzantine_prevote("w1", 0, "v1")
    for p in ["e2", "e3", "e4"]:
        L.honest_prevote(p, "v1")
    L.byzantine_prevote("e1", 0, "v1")
    assert L.has_prevote_qc(0, "v1")
    for p in ["w2", "w3", "w4"]:
        L.honest_precommit(p, "v1")
    L.byzantine_precommit("w1", 0, "v1")
    for p in ["e2", "e3", "e4"]:
        L.honest_precommit(p, "v1")
    L.byzantine_precommit("e1", 0, "v1")
    assert L.has_precommit_qc(0, "v1")
    L.decide("w2", 0, "v1")
    return L.check_no_different_value_lock_transfer() and L.check_agreement()


def run_regime3_attempt():
    """Both axes past bound. Expect fork possible if Byzantine double-sign."""
    L = CorrectedLedger(
        warp=["w1", "w2", "w3", "w4"],
        weft=["e1", "e2", "e3", "e4"],
        faulty_w=["w1", "w2"],
        faulty_e=["e1", "e2"],
        values=["v1", "v2"],
        max_round=2,
    )
    # Byzantine double-sign on both values
    for v in ["v1", "v2"]:
        L.byzantine_prevote("w1", 0, v)
        L.byzantine_prevote("w2", 0, v)
        L.byzantine_prevote("e1", 0, v)
        L.byzantine_prevote("e2", 0, v)
    # Honest split
    L.honest_prevote("w3", "v1")
    L.honest_prevote("w4", "v2")
    L.honest_prevote("e3", "v1")
    L.honest_prevote("e4", "v2")
    # Both QCs can form because Byzantine exceed bound
    qc_v1 = L.has_prevote_qc(0, "v1")
    qc_v2 = L.has_prevote_qc(0, "v2")
    return qc_v1 and qc_v2


if __name__ == "__main__":
    r1 = run_regime1()
    r3 = run_regime3_attempt()
    print({
        "regime1_safe": r1,
        "regime3_fork_possible": r3,
        "note": "Quorum counts only real distinct keys; no phantom injection",
    })
    assert r1 and r3
    print("Corrected checker passed")

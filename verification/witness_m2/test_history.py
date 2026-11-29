"""Tests of the serializability checker (`history.py`, spec 8.6): its own controls, including
histories it must reject, and its store rule against the pinned reference's.

Run from a temp dir, never with -O (the checks are asserts):
    cd "$(mktemp -d)" && python3 -I <repo>/verification/witness_m2/test_history.py
Stdlib only.
"""
import contextlib
import itertools
import math
import random
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "verification"))

from witness_m2 import history  # noqa: E402
from witness_m2 import rig  # noqa: E402

KID = "A1"
PRIOR = (1, 1, 0, -1, "Nil", "%064x" % 1)


def adv(seq, digest=None, *, key=KID, h=1, mr=0, lr=-1, lv="Nil"):
    return {"op": "ADVANCE", "v": 2, "key_id": key, "height": h, "seq": seq, "max_round": mr, "lock_round": lr,
            "lock_val": lv, "op_digest": "%064x" % (seq if digest is None else digest)}


def query(key=KID):
    return {"op": "QUERY", "key_id": key}


def state(p):
    return (p["height"], p["seq"], p["max_round"], p["lock_round"], p["lock_val"], p["op_digest"])


def rec(p, key=KID):
    return ("receipt", key, state(p))


CONFLICT = ("error", "conflicting_equal_sequence_advance")
REGRESSION = ("error", "monotonic_regression")


class TestStoreRule(unittest.TestCase):
    def test_decisions(self):
        a = adv(2)
        self.assertEqual(history.store_rule(None, a), (rec(a), state(a)))
        self.assertEqual(history.store_rule(PRIOR, a), (rec(a), state(a)))
        self.assertEqual(history.store_rule(state(a), a), (rec(a), state(a)))
        self.assertEqual(history.store_rule(state(a), adv(2, 7)), (CONFLICT, state(a)))
        self.assertEqual(history.store_rule(state(a), adv(1)), (REGRESSION, state(a)))
        # Neither coordinate may go down: a higher height does not excuse a lower seq.
        self.assertEqual(history.store_rule(state(a), adv(1, h=5)), (REGRESSION, state(a)))
        self.assertEqual(history.store_rule(state(a), adv(9, h=0)), (REGRESSION, state(a)))
        self.assertEqual(history.store_rule(None, query()), (("receipt", KID, history.NOTHING), None))
        self.assertEqual(history.store_rule(PRIOR, query()), (("receipt", KID, PRIOR), PRIOR))

    def test_outside_the_burst_domain_is_refused(self):
        for bad in ({"op": "PING"}, dict(adv(2), v=3), dict(adv(2), height=True), dict(adv(2), op_digest="AB" * 32),
                    dict(adv(2), lock_val="")):
            with self.assertRaises(ValueError, msg=repr(bad)):
                history.store_rule(PRIOR, bad)

    def test_equals_the_reference_store(self):
        """The model against the pinned runner's `witness_store_advance` on a real SQLite
        connection (its own `open_witness_db`), over seeded random request sequences, plus the
        reference daemon's QUERY read."""
        runner = rig.load_runner()
        rng = random.Random(0x7E10)
        with tempfile.TemporaryDirectory() as d:
            for run in range(60):
                db = Path(d) / f"ref{run}.db"
                with contextlib.closing(runner.open_witness_db(str(db))) as conn:
                    lock = threading.Lock()
                    row = None
                    for _ in range(25):
                        h, seq = rng.randint(0, 3), rng.randint(0, 5)
                        if rng.random() < 0.2:
                            p = query()
                            got = conn.execute("SELECT height, max_seq, max_round, lock_round, lock_val, op_digest "
                                               "FROM watermarks WHERE key_id=?", (KID,)).fetchone()
                            ref = ("receipt", KID, tuple(got) if got else history.NOTHING)
                        else:
                            p = adv(seq, rng.randint(0, 2), h=h, mr=rng.choice((0, 1)), lv=rng.choice(("Nil", "x")))
                            err = runner.witness_store_advance(conn, lock, KID, p["height"], p["seq"], p["max_round"],
                                                               p["lock_round"], p["lock_val"], p["op_digest"])
                            ref = rec(p) if err is None else ("error", err)
                        got_row = conn.execute("SELECT height, max_seq, max_round, lock_round, lock_val, op_digest "
                                               "FROM watermarks WHERE key_id=?", (KID,)).fetchone()
                        out, row = history.store_rule(row, p)
                        self.assertEqual(out, ref, f"run {run}: {p}")
                        self.assertEqual(row, None if got_row is None else tuple(got_row), f"run {run}: {p}")


class TestAdmissible(unittest.TestCase):
    """The controls the brief names, then more."""

    def test_two_identical_both_receipts(self):
        a = adv(2)
        self.assertIsNotNone(history.admissible([a, dict(a)], [rec(a), rec(a)], state(a), PRIOR))
        self.assertEqual(len(list(history.admissible_orders([a, dict(a)], [rec(a), rec(a)], state(a), PRIOR))), 2)

    def test_two_conflicting_one_receipt_one_conflict(self):
        a, b = adv(2, 10), adv(2, 11)
        self.assertEqual(history.admissible([a, b], [CONFLICT, rec(b)], state(b), PRIOR), [1, 0])
        self.assertEqual(history.admissible([a, b], [rec(a), CONFLICT], state(a), PRIOR), [0, 1])

    def test_both_receipts_different_tuples_is_rejected(self):
        a, b = adv(2, 10), adv(2, 11)
        for final in (state(a), state(b), PRIOR):
            self.assertIsNone(history.admissible([a, b], [rec(a), rec(b)], final, PRIOR))
        self.assertEqual(history.two_accepted([a, b], [rec(a), rec(b)]),
                         [(KID, 1, 2, sorted([state(a), state(b)]))])
        with self.assertRaises(AssertionError) as cm:
            history.check([a, b], [rec(a), rec(b)], state(b), PRIOR)
        self.assertTrue(str(cm.exception).startswith("VIOLATION:two_accepted_at_one_seq"), str(cm.exception))

    def test_regression_refused_without_a_higher_write_is_rejected(self):
        # prior seq 1; requests at seq 2 and 3. The seq-2 request refused as a regression needs
        # seq 3 written first; seq 3 refused too leaves nothing higher than 2 to precede it.
        a, b = adv(2), adv(3)
        self.assertIsNone(history.admissible([a, b], [REGRESSION, REGRESSION], PRIOR, PRIOR))
        self.assertIsNone(history.admissible([a, b], [REGRESSION, rec(b)], PRIOR, PRIOR))  # wrong final row
        self.assertEqual(history.admissible([a, b], [REGRESSION, rec(b)], state(b), PRIOR), [1, 0])
        self.assertIsNone(history.admissible([adv(2)], [REGRESSION], PRIOR, PRIOR))
        with self.assertRaises(AssertionError) as cm:
            history.check([a, b], [REGRESSION, REGRESSION], PRIOR, PRIOR)
        self.assertTrue(str(cm.exception).startswith("VIOLATION:not_serializable"), str(cm.exception))

    def test_eight_requests_under_ten_seconds(self):
        # Not admissible, so every one of the 8! orders is tried.
        reqs = [adv(2 + i) for i in range(8)]
        outs = [REGRESSION] * 8
        t0 = time.monotonic()
        self.assertIsNone(history.admissible(reqs, outs, state(reqs[-1]), PRIOR))
        n = history.LAST_STATS["orders"]
        took = time.monotonic() - t0
        self.assertEqual(n, math.factorial(8))
        self.assertLess(took, 10.0)

    def test_nine_requests_are_refused(self):
        with self.assertRaises(ValueError):
            history.admissible([adv(2)] * 9, [rec(adv(2))] * 9, state(adv(2)), PRIOR)

    def test_every_order_is_considered(self):
        # Five identical requests: all 5! orders replay to the observation.
        a = adv(2)
        self.assertEqual(len(list(history.admissible_orders([a] * 5, [rec(a)] * 5, state(a), PRIOR))), 120)
        # Five conflicting: exactly the orders with the winner first, 4! of them.
        reqs = [adv(2, 10 + i) for i in range(5)]
        outs = [CONFLICT] * 5
        outs[3] = rec(reqs[3])
        orders = list(history.admissible_orders(reqs, outs, state(reqs[3]), PRIOR))
        self.assertEqual(len(orders), 24)
        self.assertTrue(all(o[0] == 3 for o in orders))

    def test_competing_seqs(self):
        reqs = [adv(2), adv(3), adv(4)]
        # 4 first, then 2 and 3 regress
        self.assertIsNotNone(history.admissible(reqs, [REGRESSION, REGRESSION, rec(reqs[2])], state(reqs[2]), PRIOR))
        # 2, 4, 3
        self.assertIsNotNone(history.admissible(reqs, [rec(reqs[0]), REGRESSION, rec(reqs[2])], state(reqs[2]), PRIOR))
        # the highest seq can never regress
        self.assertIsNone(history.admissible(reqs, [rec(reqs[0]), rec(reqs[1]), REGRESSION], state(reqs[1]), PRIOR))

    def test_query_must_name_a_state_of_the_order(self):
        a, q = adv(2), query()
        self.assertIsNotNone(history.admissible([a, q], [rec(a), ("receipt", KID, PRIOR)], state(a), PRIOR))
        self.assertIsNotNone(history.admissible([a, q], [rec(a), ("receipt", KID, state(a))], state(a), PRIOR))
        never = state(adv(2, 99))
        self.assertIsNone(history.admissible([a, q], [rec(a), ("receipt", KID, never)], state(a), PRIOR))
        # a QUERY of the empty key gives the nothing-state, and only before the first write
        self.assertIsNotNone(history.admissible([a, q], [rec(a), ("receipt", KID, history.NOTHING)], state(a), None))
        self.assertIsNone(history.admissible([a, q], [rec(a), ("receipt", KID, history.NOTHING)], state(a), PRIOR))

    def test_query_sequence_must_fit_one_order(self):
        # Two QUERYs that saw 3 then 2 cannot both fit an order where 2 is written before 3...
        a, b, q1, q2 = adv(2), adv(3), query(), query()
        outs = [rec(a), rec(b), ("receipt", KID, state(a)), ("receipt", KID, state(b))]
        self.assertIsNotNone(history.admissible([a, b, q1, q2], outs, state(b), PRIOR))
        # ...but a QUERY that saw seq 2 after the row was at seq 3 has no order at all.
        outs = [rec(a), rec(b), ("receipt", KID, state(a))]
        self.assertIsNotNone(history.admissible([a, b, q1], outs, state(b), PRIOR))
        outs = [REGRESSION, rec(b), ("receipt", KID, state(a))]
        self.assertIsNone(history.admissible([a, b, q1], outs, state(b), PRIOR))

    def test_silence_and_unknown_outcomes_are_not_admissible(self):
        a = adv(2)
        self.assertIsNone(history.admissible([a], [("silence",)], state(a), PRIOR))
        self.assertIsNone(history.admissible([a], [("error", "storage_error")], PRIOR, PRIOR))

    def test_separate_keys(self):
        a, b = adv(2, key="A1"), adv(5, key="A2")
        prior = {"A1": PRIOR, "A2": None}
        final = {"A1": state(a), "A2": state(b)}
        self.assertIsNotNone(history.admissible([a, b], [rec(a, "A1"), rec(b, "A2")], final, prior))
        # a write that leaked into the other key's row is caught by the final rows
        bad = {"A1": state(a), "A2": state(a)}
        self.assertIsNone(history.admissible([a, b], [rec(a, "A1"), rec(b, "A2")], bad, prior))
        # a receipt naming the other key is not that request's outcome
        self.assertIsNone(history.admissible([a, b], [rec(a, "A2"), rec(b, "A2")], final, prior))

    def test_length_mismatch_is_an_error(self):
        with self.assertRaises(ValueError):
            history.admissible([adv(2)], [], PRIOR, PRIOR)

    def test_two_accepted_ignores_the_nothing_state_and_other_keys(self):
        a = adv(0, key="A1", h=0, mr=-1)
        outs = [("receipt", "A1", state(a)), ("receipt", "A1", history.NOTHING)]
        self.assertEqual(history.two_accepted([a, query()], outs), [])
        b = adv(2, key="A2")
        self.assertEqual(history.two_accepted([adv(2), b], [rec(adv(2)), rec(b, "A2")]), [])

    def test_exhaustive_against_brute_force(self):
        """On random small histories, admissible() agrees with a direct check of every
        permutation written here. This is independent of admissible()'s enumeration, not of
        the rule: it calls history.store_rule, which test_equals_the_reference_store checks
        against the pinned runner."""
        rng = random.Random(0xB0B)
        verdicts = {True: 0, False: 0}
        for _ in range(300):
            n = rng.randint(1, 5)
            reqs = [adv(rng.randint(1, 3), rng.randint(0, 1)) if rng.random() < 0.8 else query() for _ in range(n)]
            order = list(range(n))
            rng.shuffle(order)
            row, outs = PRIOR, [None] * n
            for i in order:
                outs[i], row = history.store_rule(row, reqs[i])
            final = row
            if rng.random() < 0.5:   # perturb one outcome or the final row
                k = rng.randrange(n + 1)
                if k == n:
                    final = state(adv(rng.randint(1, 3), rng.randint(0, 1)))
                else:
                    outs[k] = rng.choice([CONFLICT, REGRESSION, rec(adv(rng.randint(1, 3))),
                                          ("receipt", KID, PRIOR)])
            want = False
            for perm in itertools.permutations(range(n)):
                r, ok = PRIOR, True
                for i in perm:
                    o, r = history.store_rule(r, reqs[i])
                    if o != outs[i]:
                        ok = False
                        break
                if ok and r == final:
                    want = True
                    break
            self.assertEqual(history.admissible(reqs, outs, final, PRIOR) is not None, want, (reqs, outs, final))
            verdicts[want] += 1
        self.assertGreater(min(verdicts.values()), 50, verdicts)   # both verdicts are exercised


class TestRealTime(unittest.TestCase):
    """Spec 12.6 (R16): an order that `store_rule` explains must also respect the real-time
    order of completed operations: if a's reply was complete before b's first byte was sent
    (t_done(a) < t_send(b)), a precedes b. An operation without a reply imposes no order."""

    # seq 2 then seq 3, both stored: only the order [0, 1] explains it (3 first makes 2 regress)
    A, B = adv(2), adv(3)
    OUTS = [rec(A), rec(B)]
    FINAL = state(B)

    def test_real_time_order_enforced(self):
        # op 1 completed (t_done 200) before op 0 was sent (t_send 300): 1 must precede 0
        times = [(300, 400), (100, 200)]
        reqs = [self.A, self.B]
        self.assertEqual(history.admissible(reqs, self.OUTS, self.FINAL, PRIOR), [0, 1])   # serializable
        self.assertIsNone(history.admissible(reqs, self.OUTS, self.FINAL, PRIOR, times=times))
        self.assertEqual(history.check(reqs, self.OUTS, self.FINAL, PRIOR), [0, 1])
        with self.assertRaises(AssertionError) as cm:
            history.check(reqs, self.OUTS, self.FINAL, PRIOR, "rt:", times=times)
        self.assertTrue(str(cm.exception).startswith("VIOLATION:not_linearizable"), str(cm.exception))
        # the same history in its own real-time order is accepted
        self.assertEqual(history.check(reqs, self.OUTS, self.FINAL, PRIOR, times=[(100, 200), (300, 400)]), [0, 1])
        self.assertEqual(history.real_time_pairs(times), [(1, 0)])
        self.assertEqual(history.real_time_pairs([(300, 400), (100, None)]), [])

    def test_real_time_unconstrained_overlap(self):
        reqs = [self.A, self.B]
        for times in ([(300, 400), (100, 350)],     # op 1 still in flight when op 0 was sent
                      [(300, 400), (100, 300)],     # touching is not "before": t_done(1) == t_send(0)
                      [(100, 400), (200, 300)]):    # op 1 inside op 0
            with self.subTest(times=times):
                self.assertEqual(history.admissible(reqs, self.OUTS, self.FINAL, PRIOR, times=times), [0, 1])
                self.assertEqual(history.check(reqs, self.OUTS, self.FINAL, PRIOR, times=times), [0, 1])

    def test_silent_op_imposes_no_order(self):
        reqs = [self.A, self.B]
        # op 1 has no reply time (t_done None): it orders nothing, though it was sent first
        self.assertEqual(history.check(reqs, self.OUTS, self.FINAL, PRIOR, times=[(300, 400), (100, None)]), [0, 1])
        # the control: with a reply time before op 0's send, the same history is rejected
        self.assertIsNone(history.admissible(reqs, self.OUTS, self.FINAL, PRIOR, times=[(300, 400), (100, 200)]))
        # a silent op is still never explained, whatever its times
        self.assertIsNone(history.admissible([self.A], [("silence",)], state(self.A), PRIOR, times=[(0, None)]))
        # the other direction: op 0 (the write) has no reply time, so the QUERY sent after it
        # may still precede it (the QUERY saw the prior row); with a reply time before the
        # QUERY's send, it may not
        q = query()
        reqs = [self.A, q]
        outs = [rec(self.A), ("receipt", KID, PRIOR)]   # the QUERY saw the prior row: [1, 0]
        self.assertEqual(history.check(reqs, outs, state(self.A), PRIOR, times=[(100, None), (300, 400)]), [1, 0])
        self.assertIsNone(history.admissible(reqs, outs, state(self.A), PRIOR, times=[(100, 200), (300, 400)]))

    def test_no_order_at_all_is_not_serializable(self):
        a, b = adv(2), adv(3)
        with self.assertRaises(AssertionError) as cm:
            history.check([a, b], [REGRESSION, REGRESSION], PRIOR, PRIOR, times=[(0, 1), (2, 3)])
        self.assertTrue(str(cm.exception).startswith("VIOLATION:not_serializable"), str(cm.exception))

    def test_times_are_validated(self):
        for bad in ([(0, 1)], [(0, 1), (2, 3), (4, 5)], [(5, 1), (2, 3)], [(None, 1), (2, 3)], [(0, 1), (2.5, 3)]):
            with self.subTest(times=bad), self.assertRaises(ValueError):
                history.admissible([self.A, self.B], self.OUTS, self.FINAL, PRIOR, times=bad)

    def test_real_time_against_brute_force(self):
        """On random small histories with random intervals, admissible(times=...) agrees with a
        direct check of every permutation written here (the store rule, then the real-time
        order of every pair with a reply)."""
        rng = random.Random(0x16)
        verdicts = {True: 0, False: 0}
        for _ in range(300):
            n = rng.randint(2, 5)
            reqs = [adv(rng.randint(1, 4), rng.randint(0, 1)) if rng.random() < 0.8 else query() for _ in range(n)]
            order = list(range(n))
            rng.shuffle(order)
            row, outs = PRIOR, [None] * n
            for i in order:
                outs[i], row = history.store_rule(row, reqs[i])
            times = []
            for _ in range(n):
                t0 = rng.randint(0, 100)
                times.append((t0, None if rng.random() < 0.15 else t0 + rng.randint(0, 40)))
            want = False
            for perm in itertools.permutations(range(n)):
                pos = {i: k for k, i in enumerate(perm)}
                if any(times[a][1] is not None and times[a][1] < times[b][0] and pos[b] < pos[a]
                       for a in range(n) for b in range(n) if a != b):
                    continue
                r, ok = PRIOR, True
                for i in perm:
                    o, r = history.store_rule(r, reqs[i])
                    if o != outs[i]:
                        ok = False
                        break
                if ok and r == row:
                    want = True
                    break
            got = history.admissible(reqs, outs, row, PRIOR, times=times)
            self.assertEqual(got is not None, want, (reqs, outs, times))
            verdicts[want] += 1
        self.assertGreater(min(verdicts.values()), 30, verdicts)   # both verdicts are exercised


if __name__ == "__main__":
    unittest.main()

"""Milestone 2 restart interoperability (spec 8.5, gate 8), concurrency (spec 8.6, gate 9) and
the client invariant CI-0 (docs/research/refinement/r1-pure-witness.md, section 7).

Interop. One database file is owned by one witness at a time, never by two. Each hand-over (the
previous owner stopped and reaped, the next started on the same file) is checked:
- logically, with `dbview.logical` (`sqlite_master` SQL, `table_info`, every row with `typeof`,
  `journal_mode`, `integrity_check`), never by file bytes, before and after the next owner's open,
  and after the behaviour checks; every column keeps the reference's storage class (TEXT key,
  INTEGER x4, TEXT x2); the file header keeps the format both builds write (spec 8.5: bundled
  SQLite against the system one);
- by behaviour: QUERY gives the byte-equal receipt of each row; an exact replay gives the
  byte-equal receipt, equal to the one its writer gave; a conflict at the row's (h, seq) and a
  regression are refused and change nothing; a write for one key leaves every other key's row
  as it was.
Each row is recorded with the implementation that wrote it. The durability policy is the
writer's and does not travel with the file (spec 5 "Durability"): rows written by Rust were
made durable under `synchronous=EXTRA` plus the directory-sync barrier; rows written by the
reference under `FULL`; a file reopened by the reference reverts to FULL for its later
transactions. Interoperability is not evidence of equal durability.

Interrupted transaction, both directions: the Rust witness is SIGKILLed at barriers B3 and B4 (the
crash-barriers build) and by strace at COMMIT's first call, then the reference recovers the file;
the reference is SIGKILLed by strace at COMMIT's first call and at every COMMIT call before the
journal unlink (cuts.py), then Rust recovers it. The recovered state is the previous one, and
integrity_check is ok.

Concurrency. Bursts of 2 to 8 simultaneous connections through the pinned client's `_exchange`,
in threads, 20 repetitions per size, on BOTH witnesses (the reference first: it is the oracle for
admissible behaviour). Each burst's outcomes and final rows must have a linearizable explanation
(`history.check` with each request's `t_send` and `t_done` from `client.exchange_timed`: exact,
every order; an order that explains the history must also respect the real-time order of
completed requests, spec 12.6, ruling R16; and no two receipts for different states at one
(key, h, seq)). Spec 9 accounting of Rust against the reference (ruling R16): N_total = N_exact +
N_accepted + N_unexpected. A sound burst (admitted, no two receipts at one (h, seq), every receipt
naming a committed state) is exact if the reference showed its outcome class in the same run and
accepted under the spec 4.4 row "Scheduling nondeterminism" if not; anything else is unexpected,
and N_unexpected = 0. Reruns for a listen-queue overflow are a harness condition (spec 4.4 backlog
row) and are counted separately. The
interleaving test holds request 1 at B2 with the barrier build and checks that request 2 does
not get the store's mutex (does not reach B0) within 1 s.

Run from a temp dir, never with -O:
    cd "$(mktemp -d)" && WOVEN_WITNESS_BIN=<repo>/kernel/target/release/woven-witness \\
        WOVEN_WITNESS_BARRIER_BIN=<repo>/kernel/target/barriers/release/woven-witness \\
        python3 -I -W error::ResourceWarning <repo>/verification/test_witness_m2_interop.py
WOVEN_M2_BURST_REPS overrides the 20 repetitions; WOVEN_M2_T10_OUT names a JSON file for the
recorded matrix and counts. Stdlib only. Certificates and keys are generated at test time.
"""
import collections
import contextlib
import itertools
import json
import os
import random
import shutil
import socket
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verification"))

from witness_m2 import client, cuts, dbview, history, rig  # noqa: E402
from witness_m2 import record_reference as rr  # noqa: E402

WITNESS_ID = rr.WITNESS_ID
SEED = rr.SEED
WITNESSES = ("w1", "w2", "w3", "w4")
SEEDS = {"w1": SEED, "w2": bytes([0x22]) * 32, "w3": bytes([0x33]) * 32, "w4": bytes([0x44]) * 32}
VALIDATORS = tuple(f"A{i}" for i in range(1, 9))
IMPLS = rig.IMPLS
POLICY = {"python": "synchronous=FULL (the reference)",
          "rust": "synchronous=EXTRA plus the directory-sync barrier (spec 5 Durability)"}
TYPES = ["text", "integer", "integer", "integer", "integer", "text", "text"]
LOCK_VALS = ("Nil", "é", "\U0001F600x", 'a"b\\c', "blk_h1_rot|next_epoch=2", "\x7f\x01")
REPS = int(os.environ.get("WOVEN_M2_BURST_REPS", "20"))
SIZES = range(2, 9)
HOLD_S = 1.0             # request 2 must not reach B0 for this long
TOLERANCE_S = 0.5
WAIT_S = 15.0
NOTHING = history.NOTHING

RUN_ROOT = None
PKI = None
RESULTS = {"interop": [], "interrupted": [], "bursts": {}, "burst32": {}, "interleaving": [], "ci0": [],
           "env": {}, "accounting": {}}
_N = itertools.count()
ROW_DURABILITY = "Durability (spec 4.4): Rust synchronous=EXTRA plus the directory-sync barrier, the reference FULL"
ROW_BACKLOG = "Listen backlog 128 against 5 (spec 4.4)"
ROW_SCHEDULING = "Scheduling nondeterminism (spec 4.4, ruling R16)"
# Spec 9 for interop: every compared hand-over, cross-recovery and policy observation.
INTEROP = {"exact": [], "accepted": [], "unexpected": []}


@contextlib.contextmanager
def compared(name: str, accepted: str = None):
    """Classifies one comparison (spec 9): exact if every check in the block holds, accepted
    (with its spec 4.4 row) if the block holds and the only difference is that row's, else
    unexpected (and the failure is raised)."""
    try:
        yield
    except AssertionError as e:
        INTEROP["unexpected"].append({"name": name, "why": str(e)[:400]})
        raise
    if accepted:
        INTEROP["accepted"].append({"name": name, "row": accepted})
    else:
        INTEROP["exact"].append(name)


def three_way(exact: int, accepted: int, unexpected: int, **named) -> dict:
    out = {"N_exact": exact, "N_accepted": accepted, **named, "N_unexpected": unexpected}
    out["N_total"] = sum(out.values())
    return out


def account_line(what: str, t: dict) -> str:
    rest = "".join(f" {k}={v}" for k, v in t.items() if k not in ("N_total", "N_exact", "N_accepted", "N_unexpected"))
    return (f"T10 {what}: N_total={t['N_total']} N_exact={t['N_exact']} N_accepted={t['N_accepted']}{rest} "
            f"N_unexpected={t['N_unexpected']}")


def setUpModule():
    global RUN_ROOT, PKI
    RUN_ROOT = Path(tempfile.mkdtemp(prefix="woven-m2-t10-"))
    PKI = rig.Pki(RUN_ROOT / "pki", WITNESSES, VALIDATORS)
    RESULTS["env"] = {"python": sys.version.split()[0], "python_sqlite": sqlite3.sqlite_version,
                      "openssl": ssl.OPENSSL_VERSION}


def tearDownModule():
    t = three_way(len(INTEROP["exact"]), len(INTEROP["accepted"]), len(INTEROP["unexpected"]))
    RESULTS["accounting"]["interop"] = dict(t, exact=INTEROP["exact"], accepted=INTEROP["accepted"],
                                            unexpected=INTEROP["unexpected"])
    lines = [account_line("interop", t)]
    for kind, a in sorted(RESULTS["accounting"].get("concurrency", {}).items()):
        lines.append(account_line(f"concurrency {kind} (Rust against the reference)", a["three_way"]))
    print("\n".join(lines), flush=True)
    out = os.environ.get("WOVEN_M2_T10_OUT")
    if out:
        Path(out).write_text(json.dumps(RESULTS, indent=1, sort_keys=True, default=str) + "\n", encoding="utf-8")
    if RUN_ROOT is not None:
        shutil.rmtree(RUN_ROOT, ignore_errors=True)


def _dir(tag: str) -> Path:
    d = RUN_ROOT / f"{next(_N):03d}-{tag}"
    d.mkdir(parents=True)
    return d


def _refusal(code: str) -> bytes:
    return (json.dumps({"ok": False, "error": code}) + "\n").encode()


REFUSAL_CONFLICT = _refusal("conflicting_equal_sequence_advance")
REFUSAL_REGRESSION = _refusal("monotonic_regression")


def _adv(kid, st):
    h, seq, mr, lr, lv, d = st
    return {"op": "ADVANCE", "v": 2, "key_id": kid, "height": h, "seq": seq, "max_round": mr, "lock_round": lr,
            "lock_val": lv, "op_digest": d}


def _state(p):
    return (p["height"], p["seq"], p["max_round"], p["lock_round"], p["lock_val"], p["op_digest"])


def outcome_of(raw):
    """What one reply is, for the checker: ("receipt", key, state) for a receipt that verifies
    with the pinned runner's `parse_witness_reply` (fixed test seed) and is byte-equal to the
    reference's signing of that state; ("error", code) for an exact refusal line; ("silence",);
    else ("other", raw), which the checker never explains."""
    if raw is None:
        return ("silence",)
    with contextlib.suppress(ValueError, UnicodeDecodeError):
        obj = json.loads(raw.decode("utf-8"))
        if isinstance(obj, dict) and obj.get("ok") is False and raw == _refusal(str(obj.get("error"))):
            return ("error", obj["error"])
    if rr.is_receipt(raw):
        runner = rig.load_runner()
        got = runner.parse_witness_reply(raw, rr._witness_endpoint(), True)
        if got is not None:
            st = runner.receipt_states(got)
            if raw == cuts.receipt_bytes(st[0], tuple(st[1:])):
                return ("receipt", st[0], tuple(st[1:]))
    return ("other", raw)


def file_format(db) -> dict:
    """The fields of the SQLite header that say which format the file is in (not its bytes)."""
    h = Path(db).read_bytes()[:100]
    return {"magic": h[:16] == b"SQLite format 3\x00", "page_size": int.from_bytes(h[16:18], "big"),
            "write_version": h[18], "read_version": h[19], "schema_format": int.from_bytes(h[44:48], "big"),
            "text_encoding": int.from_bytes(h[56:60], "big"), "application_id": int.from_bytes(h[68:72], "big")}


FORMAT = {"magic": True, "page_size": 4096, "write_version": 1, "read_version": 1, "schema_format": 4,
          "text_encoding": 1, "application_id": 0}


def rust_build_info() -> dict:
    import subprocess
    out = subprocess.run([str(rig.rust_binary()), "--build-info"], capture_output=True, text=True, check=True).stdout
    info = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    return {k: info.get(k) for k in ("sqlite_version", "sqlite_source_id", "rustls", "ring")}


# ----------------------------------------------------------------------------- interop


class Shared:
    """One database file and the witnesses that own it in turn. Each start gets a fresh config
    (same PKI, witness id w1, seed, validators; a fresh port) on the same `db_path`."""

    def __init__(self, case: unittest.TestCase, tag: str):
        self.case = case
        self.d = _dir(tag)
        self.db = self.d / "witness.db"
        self.runner = rig.load_runner()
        self.w = None
        self.owner = None
        self.writers = {}       # key -> (impl, state)
        self.receipts = {}      # (key, state) -> the receipt its writer gave
        self.seq = collections.Counter()
        self.handovers = []
        self.starts = 0

    def start(self, impl: str, strace=None):
        self.case.assertIsNone(self.w, "two owners at once")
        cfg = rig.write_cfg(self.d / f"cfg{self.starts}.json", PKI, WITNESS_ID, port=rig.free_port(), db_path=self.db,
                            seed=SEED)
        self.starts += 1
        self.w = rig.start(impl, cfg, pki=PKI, vid="A1", strace=strace)
        self.case.addCleanup(self.w.kill)
        self.owner = impl
        return self.w

    def stop(self):
        self.w.stop()
        self.case.assertFalse(self.w.alive())
        self.w, self.owner = None, None

    def ex(self, payload):
        """One request through the pinned client, from the identity of its key."""
        r = client.exchange(self.runner, PKI, payload["key_id"], self.w.endpoint(), payload)
        if r is None:
            ping = client.exchange_bytes(PKI, payload["key_id"], self.w.endpoint(), b'{"op": "PING"}\n')
            if ping is None:
                raise client.HarnessError(f"the {self.owner} witness does not answer PING")
        return r

    def next_state(self, kid: str):
        self.seq[kid] += 1
        n = self.seq[kid]
        off = VALIDATORS.index(kid)
        return (1 + n // 3, n, n % 3, n % 3 - 1, LOCK_VALS[(n + off) % len(LOCK_VALS)], "%064x" % (0xA000 * (off + 1) + n))

    def write(self, kid: str):
        st = self.next_state(kid)
        before = cuts.rows_of(dbview.logical(self.db))
        r = self.ex(_adv(kid, st))
        self.case.assertEqual(r, cuts.receipt_bytes(kid, st), f"{self.owner}: the write of {kid} at {st} gave {r!r}")
        self.writers[kid] = (self.owner, st)
        self.receipts[(kid, st)] = r
        after = cuts.rows_of(dbview.logical(self.db))
        self.case.assertEqual({k: v for k, v in after.items() if k != kid}, {k: v for k, v in before.items() if k != kid},
                              f"{self.owner}: the write of {kid} changed another key's row")
        self.case.assertEqual(after.get(kid), st)
        return st

    def check_logical(self, view, where):
        self.case.assertEqual(view["integrity_check"], ["ok"], where)
        self.case.assertEqual(view["journal_mode"], "delete", where)
        for row in view["rows"].get("watermarks", []):
            self.case.assertEqual([c[0] for c in row], TYPES, f"{where}: storage classes of {row}")
        self.case.assertEqual(cuts.rows_of(view), {k: st for k, (_, st) in self.writers.items()},
                              f"{where}: rows are not those written")
        self.case.assertEqual(file_format(self.db), FORMAT, f"{where}: file format")

    def behaviour(self, where):
        """QUERY, exact replay, conflict, regression on every key with a row; nothing changes."""
        before = dbview.logical(self.db)
        out = {}
        for kid, (writer, st) in sorted(self.writers.items()):
            q = self.ex({"op": "QUERY", "key_id": kid})
            self.case.assertEqual(q, cuts.receipt_bytes(kid, st), f"{where}: QUERY {kid}")
            rep = self.ex(_adv(kid, st))
            self.case.assertEqual(rep, self.receipts[(kid, st)],
                                  f"{where}: the exact replay of {kid} is not byte-equal to the receipt {writer} gave")
            self.case.assertEqual(self.ex(_adv(kid, st[:5] + ("%064x" % 0xC0FFEE,))), REFUSAL_CONFLICT,
                                  f"{where}: conflict on {kid}")
            self.case.assertEqual(self.ex(_adv(kid, (st[0], st[1] - 1) + st[2:])), REFUSAL_REGRESSION,
                                  f"{where}: regression on {kid}")
            out[kid] = "query, replay, conflict, regression"
        self.case.assertEqual(dbview.logical(self.db), before, f"{where}: refusals or replays changed the database")
        # an unwritten key of a registered validator: QUERY gives the nothing-state
        free = next(v for v in VALIDATORS if v not in self.writers)
        self.case.assertEqual(self.ex({"op": "QUERY", "key_id": free}), cuts.receipt_bytes(free, NOTHING), where)
        return out

    def handover(self, impl: str, test: str):
        """Stop the owner (if any), take the logical view, start `impl`, compare, check behaviour."""
        prev = self.owner
        where = f"{test}: {prev} -> {impl} (hand-over {len(self.handovers) + 1})"
        with compared(where):
            if self.w is not None:
                self.stop()
            view0 = dbview.logical(self.db)
            self.check_logical(view0, f"{test}: after {prev} stopped")
            self.start(impl)
            view1 = dbview.logical(self.db)
            self.case.assertEqual(view1, view0, f"{where}: the logical state changed at the hand-over")
            self.check_logical(view1, where)
            self.behaviour(where)
        rec = {"test": test, "from": prev, "to": impl, "logical_equal": True, "format": file_format(self.db),
               "rows": {k: {"state": list(st), "writer": w, "durability_of_writer": POLICY[w]}
                        for k, (w, st) in sorted(self.writers.items())}}
        self.handovers.append(rec)
        RESULTS["interop"].append(rec)
        return rec


class TestInterop(unittest.TestCase):
    """Spec 8.5: P->P, R->R, P->R, R->P, five alternating restarts, exact replay after a
    cross-language restart, key isolation."""

    @classmethod
    def setUpClass(cls):
        RESULTS["env"]["rust_build"] = rust_build_info()

    def sequence(self, impls, test, keys=("A1", "A2")):
        s = Shared(self, test)
        for i, impl in enumerate(impls):
            if i == 0:
                s.start(impl)
            else:
                s.handover(impl, test)
            if i == 0:
                for k in keys:
                    s.write(k)
            else:   # A1, A2, A2, A1, ...: over five owners each key is written by both
                s.write(keys[((i - 1) // 2 + (i - 1)) % len(keys)])
        s.stop()
        s.check_logical(dbview.logical(s.db), f"{test}: at the end")
        RESULTS["interop"].append({"test": test, "end": True, "owners": list(impls),
                                   "rows": {k: {"state": list(st), "writer": w, "durability_of_writer": POLICY[w]}
                                            for k, (w, st) in sorted(s.writers.items())}})
        self.assertEqual(len(s.handovers), len(impls) - 1)
        return s

    def test_pp(self):
        self.sequence(["python", "python"], "test_pp")

    def test_rr(self):
        self.sequence(["rust", "rust"], "test_rr")

    def test_pr(self):
        self.sequence(["python", "rust"], "test_pr")

    def test_rp(self):
        self.sequence(["rust", "python"], "test_rp")

    def test_alternating_five(self):
        s = self.sequence(["python", "rust", "python", "rust", "python"], "test_alternating_five")
        self.assertEqual(s.starts, 5)
        writers = {r["writer"] for h in s.handovers for r in h["rows"].values()}
        self.assertEqual(writers, {"python", "rust"})

    def test_replay_after_cross_restart(self):
        for a, b in (("python", "rust"), ("rust", "python")):
            s = Shared(self, f"replay-{a}-{b}")
            with compared(f"test_replay_after_cross_restart: {a} -> {b}"):
                s.start(a)
                st = s.write("A1")
                first = s.receipts[("A1", st)]
                q1 = s.ex({"op": "QUERY", "key_id": "A1"})
                s.stop()
                before = dbview.logical(s.db)
                s.start(b)
                again = s.ex(_adv("A1", st))
                self.assertEqual(again, first, f"{a} -> {b}: the replay is not byte-equal")
                self.assertEqual(s.ex({"op": "QUERY", "key_id": "A1"}), q1, f"{a} -> {b}: QUERY")
                self.assertEqual(dbview.logical(s.db), before, f"{a} -> {b}: the replay changed the database")
                s.stop()
            RESULTS["interop"].append({"test": "test_replay_after_cross_restart", "from": a, "to": b,
                                       "replay_byte_equal": True, "writer": a, "durability_of_writer": POLICY[a]})

    def test_key_isolation(self):
        s = Shared(self, "isolation")
        s.start("python")
        s.write("A1")
        s.write("A2")
        s.handover("rust", "test_key_isolation")
        for _ in range(2):
            s.write("A1")       # write() asserts that A2's row is unchanged
        s.handover("python", "test_key_isolation")
        s.write("A2")           # and that A1's row is unchanged
        a1 = s.writers["A1"]
        self.assertEqual(a1[0], "rust")
        s.handover("rust", "test_key_isolation")
        s.write("A3")
        self.assertEqual(cuts.rows_of(dbview.logical(s.db))["A1"], a1[1])
        s.stop()

    def test_durability_policy_does_not_travel(self):
        """Spec 5 Durability, Interop: the policy is the committing witness's, not the file's.
        One implementation writes the file; the other reopens it under strace and commits one
        ADVANCE; Task 9's sync audit reads that commit.
        - The reference reopening a Rust-written file commits as FULL: no directory sync between
          the journal unlink and the receipt, so `audit_sync` fails on the directory.
        - Rust reopening a reference-written file commits as EXTRA with the barrier: SQLite's
          directory sync and the barrier's, both after the unlink; `audit_sync` passes.
        The receipts and the rows are the same (O_semantic), so each is an accepted comparison
        under the spec 4.4 Durability row."""
        for writer, reopener in (("rust", "python"), ("python", "rust")):
            name = f"test_durability_policy_does_not_travel: {writer} wrote, {reopener} reopened and committed"
            with compared(name, accepted=ROW_DURABILITY):
                s = Shared(self, f"policy-{writer}-{reopener}")
                s.start(writer)
                s.write("A1")
                s.stop()
                out = s.d / "reopen.strace"
                s.start(reopener, strace=["-f", "-yy", "-o", str(out), "-e", "trace=" + ",".join(cuts.AUDIT_TRACE)])
                st = s.write("A1")
                reply = s.receipts[("A1", st)]
                s.stop()
                text = out.read_text(encoding="utf-8", errors="replace")
                pairs = cuts.post_unlink_dir_syncs(text, s.db)
                if reopener == "python":
                    self.assertEqual(pairs, [], f"{name}: the reference synced the directory after the unlink")
                    with self.assertRaises(AssertionError) as cm:
                        cuts.audit_sync(text, s.db, receipt_len=cuts.receipt_record_len(reply))
                    self.assertTrue(str(cm.exception).startswith("VIOLATION:commit_without_fsync"), str(cm.exception))
                    self.assertIn("directory", str(cm.exception))
                    policy = "FULL: no directory sync after the journal unlink"
                else:
                    self.assertEqual(len(pairs), 2, f"{name}: {pairs}")
                    cuts.audit_sync(text, s.db, receipt_len=cuts.receipt_record_len(reply))
                    policy = "EXTRA plus barrier: 2 directory syncs after the journal unlink"
                s.check_logical(dbview.logical(s.db), name)
            RESULTS["interop"].append({"test": "test_durability_policy_does_not_travel", "writer": writer,
                                       "reopened_by": reopener, "post_unlink_dir_syncs": len(pairs),
                                       "observed_policy_of_reopener": policy, "classified": "accepted",
                                       "row": ROW_DURABILITY})


OTHER_KID = "A2"
OTHER_STATE = (1, 5, 0, -1, "é", "%064x" % 0xA2)
CUT_ROWS = {cuts.KID: cuts.STATE_PREV, OTHER_KID: OTHER_STATE}
CONFLICT_PREV = dict(cuts.PREV, op_digest="%064x" % 0xC0FFEE)


def cross_later(state: str):
    """The requests after a cross-implementation recovery: QUERY; then, on the recovered
    previous row, the exact replay, a conflict at its (h, seq), a regression and a QUERY of the
    second key; then the cut request again (stored fresh), and on a new row its conflict."""
    yield "query", {"op": "QUERY", "key_id": cuts.KID}
    if state == "previous":
        yield "replay_prev", cuts.PREV
        yield "conflict_prev", CONFLICT_PREV
        yield "regression", cuts.REGRESS
        yield "query_other", {"op": "QUERY", "key_id": OTHER_KID}
    yield "same", cuts.NEW
    if state == "new":
        yield "conflict", cuts.CONFLICT


class TestInterruptedThenOther(unittest.TestCase):
    """Spec 8.5: a transaction interrupted on one implementation, recovered by the other."""

    @classmethod
    def setUpClass(cls):
        cls.lab = cuts.CrashLab(RUN_ROOT / "cutlab")

    @classmethod
    def tearDownClass(cls):
        cls.lab.close()

    def run_case(self, impl, case, other):
        where = f"{case.key} on {impl}, recovered by {other}"
        with compared(f"interrupted {where}"):
            return self._run_case(impl, case, other, where)

    def _run_case(self, impl, case, other, where):
        rec = cuts.cut(impl, case, self.lab, recover_with=other, rows=CUT_ROWS, later=cross_later)
        self.assertEqual(rec.recovered_by, other)
        self.assertTrue(rec.cut_verified, f"{where}: the cut is not verified: {rec.killed_at}")
        self.assertEqual(rec.state, "previous", f"{where}: recovered {rec.recovered_rows}")
        self.assertEqual(rec.logical, rec.logical2, f"{where}: two independent opens differ")
        self.assertEqual(rec.logical["integrity_check"], ["ok"], where)
        self.assertEqual(rec.logical["journal_mode"], "delete", where)
        for row in rec.logical["rows"]["watermarks"]:
            self.assertEqual([c[0] for c in row], TYPES, where)
        # A hot journal (first byte non-zero) is rolled back and deleted by the other build's
        # open. A journal whose header SQLite has not written yet (a cut before COMMIT's header
        # write: the database file is untouched) is not hot: it is ignored and stays until the
        # recovering witness's own next write transaction.
        self.assertEqual(rec.journal_after_recovery, rec.journal_left and not rec.journal_hot,
                         f"{where}: journal left {rec.journal_left}, hot {rec.journal_hot}, "
                         f"after recovery {rec.journal_after_recovery}")
        self.assertFalse(rec.journal_at_end, f"{where}: a journal is left after the recovering witness's write")
        self.assertEqual(rec.later_problems(), [], where)
        # Spec 8.5's behaviour set on the recovered file, as for every other hand-over, before
        # the recovering witness stores the request fresh.
        self.assertEqual(rec.recovered_rows, CUT_ROWS, f"{where}: recovered rows")
        self.assertEqual(rec.later.get("replay_prev"), cuts.receipt_bytes(cuts.KID, cuts.STATE_PREV),
                         f"{where}: the exact replay of the recovered row is not byte-equal")
        self.assertEqual(outcome_of(rec.later.get("replay_prev")), ("receipt", cuts.KID, cuts.STATE_PREV), where)
        self.assertEqual(rec.later.get("conflict_prev"), REFUSAL_CONFLICT, f"{where}: conflict at the recovered (h, seq)")
        self.assertEqual(rec.later.get("regression"), REFUSAL_REGRESSION, f"{where}: regression")
        self.assertEqual(rec.later.get("query_other"), cuts.receipt_bytes(OTHER_KID, OTHER_STATE),
                         f"{where}: QUERY of the second key")
        self.assertEqual(rec.final_rows, {cuts.KID: cuts.STATE_NEW, OTHER_KID: OTHER_STATE},
                         f"{where}: key isolation (the second key's row changed) or the fresh write is missing")
        rec.check_R()
        RESULTS["interrupted"].append({"case": case.key, "interrupted": impl, "recovered_by": other,
                                       "killed_at": rec.killed_at, "journal_left": rec.journal_left,
                                       "journal_hot": rec.journal_hot,
                                       "journal_after_recovery": rec.journal_after_recovery,
                                       "state": rec.state, "integrity": rec.logical["integrity_check"],
                                       "later": {k: (outcome_of(v)[0] if v else None) for k, v in rec.later.items()},
                                       "final_writer": other})
        return rec

    def test_interrupted_then_other(self):
        """Rust: barriers B3 (row written, before COMMIT) and B4 (at COMMIT), strace at COMMIT's
        first call (C4) and at every call of COMMIT and the barrier before the journal unlink
        (C5.n pre-unlink, where Rust's journal becomes hot); the reference recovers. The
        reference: strace at C4 and at every C5.n call before the unlink; Rust recovers."""
        def pre_unlink(impl):
            return [c for c in cuts.matrix(impl, self.lab, "C5.n") if c.klass == "C5.n:pre-unlink"]
        rust_cases = cuts.matrix("rust", self.lab, "C4") + pre_unlink("rust")
        self.assertEqual(sorted(c.barrier for c in rust_cases if c.mechanism == "barrier"), ["B3", "B4"])
        py_cases = cuts.matrix("python", self.lab, "C4") + pre_unlink("python")
        self.assertGreaterEqual(len(py_cases), 3)
        for impl, other, cases in (("rust", "python", rust_cases), ("python", "rust", py_cases)):
            for c in cases:
                with self.subTest(case=c.key, direction=f"{impl}->{other}"):
                    self.run_case(impl, c, other)
            got = [r for r in RESULTS["interrupted"] if r["interrupted"] == impl]
            self.assertEqual(len(got), len(cases), f"{impl}: cases that did not complete")
            self.assertTrue(any(r["journal_hot"] and not r["journal_after_recovery"] for r in got),
                            f"{impl} -> {other}: no cut left a hot journal for the other build to roll back")


# ----------------------------------------------------------------------------- concurrency


def listen_overflows():
    """(ListenOverflows, ListenDrops) of this network namespace, or None."""
    with contextlib.suppress(OSError, KeyError, ValueError):
        lines = Path("/proc/net/netstat").read_text().splitlines()
        for a, b in zip(lines[::2], lines[1::2]):
            if a.startswith("TcpExt:"):
                d = dict(zip(a.split()[1:], map(int, b.split()[1:])))
                return d["ListenOverflows"], d["ListenDrops"]
    return None


class BurstWitness:
    """One witness on its own database, every validator's key holding (1, 1, ...) at start."""

    def __init__(self, case, impl: str, tag: str, *, rust_bin=None, env=None):
        self.case, self.impl = case, impl
        self.d = _dir(tag)
        self.db = self.d / "witness.db"
        rig.seed_db(self.db, {v: dict(zip(cuts.COLUMNS, (1, 1, 0, -1, "Nil", "%064x" % (0x100 + i))))
                              for i, v in enumerate(VALIDATORS)})
        self.cfg = rig.write_cfg(self.d / "cfg.json", PKI, WITNESS_ID, port=rig.free_port(), db_path=self.db, seed=SEED)
        self.w = rig.start(impl, self.cfg, pki=PKI, vid="A1", rust_bin=rust_bin, env=env)
        case.addCleanup(self.w.kill)
        self.ep = self.w.endpoint()
        self.runner = rig.load_runner()

    def rows(self):
        return cuts.rows_of(dbview.logical(self.db))

    def send(self, requests):
        """All `requests` at once, one thread and one pinned-client exchange each."""
        n = len(requests)
        go = threading.Barrier(n)
        replies = [None] * n
        self.intervals = [None] * n     # (start, end) of each exchange, for the overlap check
        self.times = [None] * n         # (t_send, t_done) in ns, for the real-time order (spec 12.6)

        def one(i):
            go.wait()
            t0 = time.monotonic()
            replies[i], t_send, t_done = client.exchange_timed(self.runner, PKI, requests[i]["key_id"], self.ep,
                                                               requests[i])
            self.intervals[i] = (t0, time.monotonic())
            self.times[i] = (t_send, t_done)

        ts = [threading.Thread(target=one, args=(i,), daemon=True) for i in range(n)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(30)
        self.case.assertFalse(any(t.is_alive() for t in ts), "a burst client did not finish")
        return replies

    def reachable(self):
        if not self.w.alive():
            raise client.HarnessError(f"the {self.impl} witness exited {self.w.returncode}: {self.w.stderr()[-500:]}")
        if client.exchange_bytes(PKI, "A1", self.ep, b'{"op": "PING"}\n') is None:
            raise client.HarnessError(f"the {self.impl} witness does not answer PING")


_DIGEST = itertools.count(0x10000)


def _d():
    return "%064x" % next(_DIGEST)


def make_burst(kind: str, n: int, rows, rng: random.Random):
    """(requests, keys) for one burst of `kind` and size `n` from the current rows."""
    h, s = rows["A1"][0], rows["A1"][1]
    if kind == "identical":
        p = _adv("A1", (h, s + 1, 0, -1, "Nil", _d()))
        return [dict(p) for _ in range(n)], ["A1"]
    if kind == "conflicting":
        return [_adv("A1", (h, s + 1, 0, -1, rng.choice(LOCK_VALS), _d())) for _ in range(n)], ["A1"]
    if kind == "competing":
        reqs = [_adv("A1", (h, s + 1 + i, 0, -1, "Nil", _d())) for i in range(n)]
        rng.shuffle(reqs)
        return reqs, ["A1"]
    if kind == "queries":
        k = max(1, n // 2)
        reqs = [_adv("A1", (h, s + 1 + i, 0, -1, "Nil", _d())) for i in range(k)] + \
               [{"op": "QUERY", "key_id": "A1"} for _ in range(n - k)]
        rng.shuffle(reqs)
        return reqs, ["A1"]
    if kind == "separate":
        keys = list(VALIDATORS[:n])
        return [_adv(v, (rows[v][0], rows[v][1] + 1, 0, -1, "Nil", _d())) for v in keys], keys
    raise ValueError(kind)


def label(p, o, prior_row):
    """One outcome, relative to the burst's prior row, for the outcome class."""
    base = prior_row[1] if prior_row else 0
    if p["op"] == "QUERY":
        st = o[2] if o[0] == "receipt" else None
        return "Q:" + ("prior" if st == prior_row else f"s+{st[1] - base}" if st else o[0])
    kind = "R" if o[0] == "receipt" else o[1] if o[0] == "error" else o[0]
    return f"s+{p['seq'] - base}:{kind}"


def burst_class(requests, outcomes, prior):
    if any(p["key_id"] != requests[0]["key_id"] for p in requests):
        return tuple(sorted(o[0] if o[0] != "error" else o[1] for o in outcomes))
    return tuple(sorted(label(p, o, prior[p["key_id"]]) for p, o in zip(requests, outcomes)))


def committed_by(order, requests, prior):
    """(key, state) pairs stored in the serial order, with the prior rows."""
    rows = dict(prior)
    out = {(k, v) for k, v in prior.items() if v is not None}
    for i in order:
        p = requests[i]
        _, rows[p["key_id"]] = history.store_rule(rows[p["key_id"]], p)
        if rows[p["key_id"]] is not None:
            out.add((p["key_id"], rows[p["key_id"]]))
    return out


def max_in_flight(intervals) -> int:
    """The largest number of exchanges in flight at one instant."""
    events = sorted([(a, 1) for a, _ in intervals] + [(b, -1) for _, b in intervals], key=lambda e: (e[0], e[1]))
    cur = best = 0
    for _, d in events:
        cur += d
        best = max(best, cur)
    return best


OVERLAP_MIN = 0.5     # the share of bursts with every exchange in flight at once


def overlap_problem(per_burst) -> str:
    """Why the bursts [(n, max in flight)] do not show concurrent requests, or "". A harness
    that sent a burst's requests one after another would leave every burst at 1."""
    full = sum(1 for n, m in per_burst if m == n)
    if not per_burst or full < OVERLAP_MIN * len(per_burst):
        return (f"VIOLATION:bursts_not_concurrent: {full} of {len(per_burst)} bursts had all requests in "
                f"flight at once (at least {OVERLAP_MIN:.0%} required)")
    if any(m < 2 for n, m in per_burst):
        return f"VIOLATION:bursts_not_concurrent: a burst ran one request at a time: {per_burst}"
    return ""


def _jsonable(x):
    return json.loads(json.dumps(x))


def classify_burst(ex, reference_classes):
    """Spec 9 for one Rust burst against the reference's run (ruling R16), from its stored
    (JSON) form: ("exact", None) if the history is sound and the reference showed its outcome
    class; ("accepted", ROW_SCHEDULING) if it is sound and the reference did not; else
    ("unexpected", why). Sound: `history.admissible` accepts it, no two receipts name different
    states at one (key, h, seq), and every receipt names a state committed in that order (or
    the prior row). With the burst's `times` (spec 12.6), the order must also be linearizable."""
    reqs, outs = ex["requests"], ex["outcomes"]
    two = history.two_accepted(reqs, outs)
    if two:
        return "unexpected", f"VIOLATION:two_accepted_at_one_seq: {two}"
    order = history.admissible(reqs, outs, ex["final"], ex["prior"])
    if order is None:
        return "unexpected", f"VIOLATION:not_serializable: {ex.get('where', '')} class {ex['class']}"
    if ex.get("times") is not None:
        order = history.admissible(reqs, outs, ex["final"], ex["prior"], times=ex["times"])
        if order is None:
            return "unexpected", f"VIOLATION:not_linearizable: {ex.get('where', '')} class {ex['class']}"
    prior = {k: None if v is None else tuple(v) for k, v in ex["prior"].items()}
    committed = committed_by(order, reqs, prior)
    for o in outs:
        if o[0] == "receipt" and (o[1], tuple(o[2])) not in committed:
            return "unexpected", f"VIOLATION:receipt_without_commit: {o}"
    if tuple(ex["class"]) in reference_classes:
        return "exact", None
    return "accepted", ROW_SCHEDULING


class Accounting:
    def __init__(self):
        self.bursts = 0
        self.admissible = 0
        self.unexpected = []
        self.overflow_reruns = 0
        self.classes = collections.Counter()
        self.examples = {}      # class -> the first burst that showed it, as stored in the evidence
        self.records = []       # every admissible burst, as stored (JSON form), for the classifier
        self.overlap = []       # (n, max in flight) per burst
        self.silence = 0
        self.rt_pairs = 0       # pairs of requests the real-time order fixed (spec 12.6)
        self.rt_bursts = 0      # bursts with at least one such pair

    def as_dict(self):
        full = sum(1 for n, m in self.overlap if m == n)
        return {"bursts": self.bursts, "admissible": self.admissible, "unexpected": len(self.unexpected),
                "overflow_reruns": self.overflow_reruns, "silent_replies": self.silence,
                "classes": len(self.classes), "bursts_all_in_flight": full,
                "real_time_pairs": self.rt_pairs, "bursts_with_real_time_pairs": self.rt_bursts,
                "min_in_flight": min((m for _, m in self.overlap), default=0)}


def run_bursts(case, kind: str, impl: str, *, reps: int = REPS, on_burst=None) -> Accounting:
    acc = Accounting()
    bw = BurstWitness(case, impl, f"burst-{kind}-{impl}")
    rng = random.Random(f"{kind}-{impl}-20261129")
    for n in SIZES:
        for rep in range(reps):
            for attempt in range(4):
                rows = bw.rows()
                reqs, keys = make_burst(kind, n, rows, rng)
                prior = {k: rows.get(k) for k in keys}
                ov0 = listen_overflows()
                replies = bw.send(reqs)
                ov1 = listen_overflows()
                outs = [outcome_of(r) for r in replies]
                if any(o[0] == "silence" for o in outs):
                    bw.reachable()
                    if ov0 is not None and ov1 != ov0:
                        acc.overflow_reruns += 1
                        continue        # a dropped connection: the listen queue, not the witness
                    acc.silence += sum(o[0] == "silence" for o in outs)
                break
            final_all = bw.rows()
            final = {k: final_all.get(k) for k in keys}
            acc.bursts += 1
            where = f"{impl} {kind} n={n} rep={rep}:"
            try:
                order = history.check(reqs, outs, final, prior, where, times=bw.times)
            except AssertionError as e:
                acc.unexpected.append(str(e))
                continue
            acc.admissible += 1
            acc.overlap.append((n, max_in_flight(bw.intervals)))
            pairs = len(history.real_time_pairs(bw.times))
            acc.rt_pairs += pairs
            acc.rt_bursts += pairs > 0
            cls = burst_class(reqs, outs, prior)
            acc.classes[cls] += 1
            ex = _jsonable({"class": list(cls), "requests": reqs, "outcomes": outs, "prior": prior, "final": final,
                            "times": bw.times, "order": order, "where": where})
            acc.examples.setdefault(cls, ex)
            acc.records.append(ex)
            if on_burst is not None:
                on_burst(reqs, replies, outs, order, prior, acc)
            # nothing outside the burst's keys changed
            others = {k: v for k, v in final_all.items() if k not in keys}
            others0 = {k: v for k, v in rows.items() if k not in keys}
            if others != others0:
                acc.unexpected.append(f"VIOLATION:key_isolation: {where} rows of other keys changed")
    bw.w.stop()
    return acc


class TestConcurrency(unittest.TestCase):
    """Spec 8.6, on both witnesses."""

    def both(self, kind, on_burst=None):
        accs = {}
        for impl in IMPLS:
            accs[impl] = run_bursts(self, kind, impl, on_burst=on_burst)
        ref, rs = accs["python"], accs["rust"]
        RESULTS["bursts"][kind] = {impl: a.as_dict() for impl, a in accs.items()}
        verdicts = collections.Counter()
        bad = list(rs.unexpected)          # bursts history.check already rejected
        for ex in rs.records:
            v, why = classify_burst(ex, set(ref.classes))
            verdicts[v] += 1
            if v == "unexpected":
                bad.append(why)
        t = three_way(verdicts["exact"], verdicts["accepted"], verdicts["unexpected"] + len(rs.unexpected))
        self.assertEqual(t["N_total"], rs.bursts)
        only_rust = self.only(rs, ref, "Rust")
        self.assertEqual(sum(e["count"] for e in only_rust), t["N_accepted"])
        only_ref = self.only(ref, rs, "the reference")
        RESULTS["accounting"].setdefault("concurrency", {})[kind] = {
            "three_way": t, "reference_bursts_admissible": f"{ref.admissible} of {ref.bursts}",
            "note": "exact: a sound Rust burst (admitted by the checker, no two receipts at one (h, seq), every "
                    "receipt names a committed state) whose outcome class the reference also showed in this run; "
                    f"accepted under '{ROW_SCHEDULING}': a sound Rust burst whose class the reference did not show "
                    "(each listed with one example history); unexpected: any other",
            "classes_only_on_rust": only_rust, "classes_only_on_reference": only_ref,
            "classes_seen": {impl: sorted(list(c) for c in a.classes) for impl, a in accs.items()}}
        # The reference is the oracle: a reference history the checker cannot explain is a stop.
        self.assertEqual(ref.unexpected, [], "STOP: the reference produced a history the checker does not admit: "
                         + (ref.unexpected[0] if ref.unexpected else ""))
        if bad:
            self.fail(bad[0])               # the first violation, VIOLATION:<what>: ...
        for impl, a in accs.items():
            self.assertEqual(a.bursts, len(SIZES) * REPS, impl)
            self.assertEqual(a.admissible, a.bursts, impl)
            self.assertEqual(a.silence, 0, f"{impl}: silent replies without a listen-queue overflow")
            problem = overlap_problem(a.overlap)
            self.assertEqual(problem, "", f"{impl} {kind}: {problem}")
        return accs

    def only(self, a: Accounting, b: Accounting, who: str):
        """The outcome classes `a` showed and `b` did not, each with one example history. The
        example is re-checked from its stored (JSON) form: `admissible` must accept it."""
        out = []
        for cls in sorted(set(a.classes) - set(b.classes)):
            ex = a.examples[cls]
            order = history.admissible(ex["requests"], ex["outcomes"], ex["final"], ex["prior"], times=ex["times"])
            self.assertIsNotNone(order, f"a class only {who} showed is not linearizable from its stored example: {cls}")
            verdict = classify_burst(ex, set(b.classes))
            out.append({"class": list(cls), "count": a.classes[cls], "checker": "admissible", "checker_order": order,
                        "classified": verdict[0], "row": verdict[1], "example": ex})
        return out

    def test_identical_burst(self):
        accs = self.both("identical")
        for a in accs.values():
            self.assertTrue(all(set(c) == {c[0]} and c[0].endswith(":R") for c in a.classes), a.classes)

    def test_conflicting_equal_seq_burst(self):
        def one_winner(reqs, replies, outs, order, prior, acc):
            got = [o for o in outs if o[0] == "receipt"]
            if len(got) != 1:
                acc.unexpected.append(f"VIOLATION:two_accepted_at_one_seq: {len(got)} receipts in a conflicting burst")
        accs = self.both("conflicting", one_winner)
        for a in accs.values():
            self.assertTrue(all(sum(x.endswith(":R") for x in c) == 1 for c in a.classes), a.classes)

    def test_competing_seq_burst(self):
        accs = self.both("competing")
        for a in accs.values():   # the highest seq is always stored
            self.assertTrue(all(f"s+{len(c)}:R" in c for c in a.classes), a.classes)

    def test_queries_during_writes(self):
        def queries_committed(reqs, replies, outs, order, prior, acc):
            committed = committed_by(order, reqs, prior)
            qs = [r for p, r in zip(reqs, replies) if p["op"] == "QUERY"]
            try:
                cuts.check_R(qs, committed)
            except AssertionError as e:
                acc.unexpected.append(str(e))
        self.both("queries", queries_committed)

    def test_separate_identities(self):
        accs = self.both("separate")
        for a in accs.values():
            self.assertTrue(all(set(c) == {"receipt"} for c in a.classes), a.classes)

    def test_burst_of_32_recorded(self):
        """Spec 4.4 backlog row: a burst of 32 identical ADVANCEs on both, recorded. Silence is
        permitted here (the reference's listen queue is 5); every reply that arrives is the
        receipt, and the row is the request's."""
        for impl in IMPLS:
            bw = BurstWitness(self, impl, f"burst32-{impl}")
            rows = bw.rows()
            p = _adv("A1", (1, rows["A1"][1] + 1, 0, -1, "Nil", _d()))
            ov0 = listen_overflows()
            outs = [outcome_of(r) for r in bw.send([dict(p) for _ in range(32)])]
            ov1 = listen_overflows()
            bw.reachable()
            kinds = collections.Counter(o[0] for o in outs)
            self.assertEqual(set(kinds) - {"receipt", "silence"}, set(), f"{impl}: {kinds}")
            self.assertTrue(all(o == ("receipt", "A1", _state(p)) for o in outs if o[0] == "receipt"))
            self.assertEqual(bw.rows()["A1"], _state(p))
            RESULTS["burst32"][impl] = {"receipts": kinds["receipt"], "silence": kinds["silence"],
                                        "listen_overflows": None if ov0 is None else ov1[0] - ov0[0],
                                        "max_in_flight": max_in_flight(bw.intervals)}
            bw.w.stop()
        # Spec 9: Rust against the reference. Every reply that arrived is the receipt on both;
        # Rust silent anywhere is unexpected; the reference silent only (its backlog of 5) is
        # the spec 4.4 backlog row.
        py, rs = RESULTS["burst32"]["python"], RESULTS["burst32"]["rust"]
        if rs["silence"]:
            t = three_way(0, 0, 1)
        elif py["silence"]:
            t = three_way(0, 1, 0)
        else:
            t = three_way(1, 0, 0)
        RESULTS["accounting"].setdefault("concurrency", {})["burst32"] = {
            "three_way": t, "row_if_accepted": ROW_BACKLOG, "classes_only_on_rust": [], "classes_only_on_reference": []}
        self.assertEqual(t["N_unexpected"], 0, f"burst of 32: {RESULTS['burst32']}")


class TestBurstControls(unittest.TestCase):
    """The overlap measure and the accounting helpers, on fabricated data."""

    def test_max_in_flight(self):
        self.assertEqual(max_in_flight([(0, 1), (2, 3), (4, 5)]), 1)          # one after another
        self.assertEqual(max_in_flight([(0, 5), (1, 6), (2, 7)]), 3)          # all at once
        self.assertEqual(max_in_flight([(0, 2), (1, 3), (2.5, 4)]), 2)
        self.assertEqual(max_in_flight([(0, 1), (1, 2)]), 1)                  # touching is not overlapping

    def test_serialized_bursts_fail_the_overlap_check(self):
        self.assertTrue(overlap_problem([(n, 1) for n in SIZES]).startswith("VIOLATION:bursts_not_concurrent"))
        self.assertTrue(overlap_problem([(4, 4), (4, 1)]).startswith("VIOLATION:bursts_not_concurrent"))
        self.assertEqual(overlap_problem([(4, 4), (4, 3), (8, 8)]), "")

    def test_three_way(self):
        t = three_way(5, 2, 0)
        self.assertEqual(t["N_total"], 7)
        self.assertEqual(account_line("x", t), "T10 x: N_total=7 N_exact=5 N_accepted=2 N_unexpected=0")

    # Ruling R16: a burst whose outcome class the reference did not show is accepted under the
    # spec 4.4 row "Scheduling nondeterminism" only if the checker admits it, no two receipts
    # name different states at one (h, seq), and every receipt names a committed state.

    PRIOR = (1, 1, 0, -1, "Nil", "%064x" % 1)

    def burst(self, outs_of, final):
        reqs = [_adv("A1", (1, 2, 0, -1, "Nil", "%064x" % 2)), _adv("A1", (1, 3, 0, -1, "Nil", "%064x" % 3))]
        outs = outs_of(reqs)
        prior = {"A1": self.PRIOR}
        return _jsonable({"class": list(burst_class(reqs, outs, prior)), "requests": reqs, "outcomes": outs,
                          "prior": prior, "final": {"A1": final(reqs)}})

    def test_seen_admissible_class_is_exact(self):
        ex = self.burst(lambda r: [("receipt", "A1", _state(r[0])), ("receipt", "A1", _state(r[1]))],
                        lambda r: _state(r[1]))
        self.assertEqual(classify_burst(ex, {tuple(ex["class"])}), ("exact", None))

    def test_unseen_admissible_class_is_accepted_under_the_row(self):
        # seq 3 first, then seq 2 regresses: admissible, but the reference never showed it
        ex = self.burst(lambda r: [("error", "monotonic_regression"), ("receipt", "A1", _state(r[1]))],
                        lambda r: _state(r[1]))
        self.assertEqual(classify_burst(ex, {("s+1:R", "s+2:R")}), ("accepted", ROW_SCHEDULING))

    def test_unseen_not_admissible_class_is_unexpected(self):
        # both refused as regressions: no order explains it
        ex = self.burst(lambda r: [("error", "monotonic_regression")] * 2, lambda r: self.PRIOR)
        verdict, why = classify_burst(ex, set())
        self.assertEqual(verdict, "unexpected")
        self.assertTrue(why.startswith("VIOLATION:not_serializable"), why)
        # a seen class does not excuse a history the checker rejects
        self.assertEqual(classify_burst(ex, {tuple(ex["class"])})[0], "unexpected")

    def test_two_receipts_at_one_seq_is_unexpected(self):
        reqs = [_adv("A1", (1, 2, 0, -1, "Nil", "%064x" % 2)), _adv("A1", (1, 2, 0, -1, "Nil", "%064x" % 9))]
        outs = [("receipt", "A1", _state(reqs[0])), ("receipt", "A1", _state(reqs[1]))]
        prior = {"A1": self.PRIOR}
        ex = _jsonable({"class": list(burst_class(reqs, outs, prior)), "requests": reqs, "outcomes": outs,
                        "prior": prior, "final": {"A1": _state(reqs[1])}})
        verdict, why = classify_burst(ex, set())
        self.assertEqual(verdict, "unexpected")
        self.assertTrue(why.startswith("VIOLATION:two_accepted_at_one_seq"), why)

    def test_real_time_violation_is_unexpected(self):
        """Spec 12.6, the negative control in the accounting: seq 2 then seq 3, both stored, is
        explained only by [0, 1]; with request 1 complete before request 0 was sent, no
        linearizable order exists, so the burst is unexpected even with its class seen."""
        ex = self.burst(lambda r: [("receipt", "A1", _state(r[0])), ("receipt", "A1", _state(r[1]))],
                        lambda r: _state(r[1]))
        self.assertEqual(classify_burst(dict(ex, times=[[100, 200], [300, 400]]), {tuple(ex["class"])}),
                         ("exact", None))
        self.assertEqual(classify_burst(dict(ex, times=[[300, 400], [100, 350]]), {tuple(ex["class"])}),
                         ("exact", None))   # overlapping: unconstrained
        verdict, why = classify_burst(dict(ex, times=[[300, 400], [100, 200]]), {tuple(ex["class"])})
        self.assertEqual(verdict, "unexpected")
        self.assertTrue(why.startswith("VIOLATION:not_linearizable"), why)


class _Hold:
    """The barrier files of one run of the crash-barriers build."""

    def __init__(self, bar: Path):
        self.bar = bar

    def hits(self, name):
        return {int(h.name.split(".")[0]) for h in self.bar.glob(f"*.{name}.hit")}

    def wait_hit(self, name, conn=None, exclude=(), timeout=WAIT_S):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            got = [c for c in self.hits(name) if c not in exclude and (conn is None or c == conn)]
            if got:
                return got[0]
            time.sleep(0.005)
        raise AssertionError(f"barrier {name} (conn {conn}) was not reached in {timeout} s")

    def release(self, conn, name):
        (self.bar / f"{conn}.{name}.go").touch()


def lost_serialization(hold: _Hold, n1: int, done2: bool, second: str):
    """The violation message if, while request 1 (conn `n1`) is held at B2, another connection
    has reached B0 (it took the store's mutex) or request 2 has completed; else None."""
    early = sorted(hold.hits("B0") - {n1})
    if early or done2:
        what = f"reached B0 (conn {early})" if early else "completed"
        return (f"VIOLATION:lost_serialization: request 2 ({second}) {what} while request 1 (conn {n1}) "
                f"held the store at B2")
    return None


class TestInterleaving(unittest.TestCase):
    """Request 1 held at B2 (after its row read, inside BEGIN IMMEDIATE, holding the store's
    mutex); request 2 must not reach B0 (just after taking the mutex) within 1 s. Then request 1
    is released and both complete in that order."""

    def run_pair(self, second):
        bar = _dir("bar") / "bar"
        bar.mkdir()
        bw = BurstWitness(self, "rust", "interleave", rust_bin=cuts.barrier_binary(),
                          env={"WOVEN_BARRIER_DIR": str(bar), "WOVEN_BARRIER_ARM": "B0,B2"})
        hold = _Hold(bar)
        rows = bw.rows()
        prior = {"A1": rows["A1"]}
        h, s = rows["A1"][:2]
        p1 = _adv("A1", (h, s + 1, 0, -1, "Nil", _d()))
        p2 = {"conflict": _adv("A1", (h, s + 1, 0, -1, "Nil", _d())),
              "higher": _adv("A1", (h, s + 2, 0, -1, "Nil", _d())),
              "query": {"op": "QUERY", "key_id": "A1"}}[second]
        c1 = cuts.ClientThread(PKI, "A1", bw.ep.port, p1)
        c1.start()
        n1 = hold.wait_hit("B0")
        hold.release(n1, "B0")
        hold.wait_hit("B2", n1)
        c2 = cuts.ClientThread(PKI, "A1", bw.ep.port, p2)
        c2.start()
        self.assertTrue(c2.sent.wait(WAIT_S) and c2.error is None, f"request 2 was not sent: {c2.error}")
        t_sent = time.monotonic()
        time.sleep(HOLD_S)
        held_for = time.monotonic() - t_sent
        violation = lost_serialization(hold, n1, c2.t_done is not None, second)
        if violation:
            hold.release(n1, "B2")
            for c in sorted(hold.hits("B0") - {n1}):
                hold.release(c, "B0")
                with contextlib.suppress(AssertionError):
                    hold.release(hold.wait_hit("B2", c, timeout=2.0), "B2")
            raise AssertionError(violation)
        self.assertGreaterEqual(held_for, HOLD_S - TOLERANCE_S)
        hold.release(n1, "B2")
        if second != "query":
            n2 = hold.wait_hit("B0", exclude={n1})
            hold.release(n2, "B0")
            hold.wait_hit("B2", n2)
            hold.release(n2, "B2")
        c1.join(WAIT_S)
        c2.join(WAIT_S)
        outs = [outcome_of(c.raw or None) for c in (c1, c2)]
        final = {"A1": bw.rows()["A1"]}
        order = history.check([p1, p2], outs, final, prior, f"interleaving {second}:")
        self.assertEqual(order, [0, 1], f"{second}: {outs}")
        RESULTS["interleaving"].append({"second": second, "held_s": round(held_for, 3), "request2_reached_B0_early": False,
                                        "outcomes": [o[0] if o[0] != "error" else o[1] for o in outs], "order": order})
        bw.w.stop()
        return outs

    def test_interleaving_paused_at_B2(self):
        outs = self.run_pair("conflict")
        self.assertEqual(outs[1], ("error", "conflicting_equal_sequence_advance"))
        outs = self.run_pair("higher")
        self.assertEqual([o[0] for o in outs], ["receipt", "receipt"])
        outs = self.run_pair("query")
        self.assertEqual(outs[1], outs[0])   # the QUERY waited for the commit and names it

    def test_lost_serialization_control(self):
        """The check, on fabricated barrier files (connection numbers matched by suffix): quiet
        while only request 1 (conn 2) has hit B0 and B2; fires when conn 3 hits B0, or when
        request 2 completes, while request 1 is held."""
        bar = _dir("bar-control")
        hold = _Hold(bar)
        (bar / "2.B0.hit").write_text("B0\n")
        (bar / "2.B2.hit").write_text("B2\n")
        (bar / "12.B2.hit").write_text("B2\n")   # another barrier of another conn: not B0
        self.assertIsNone(lost_serialization(hold, 2, False, "conflict"))
        self.assertTrue(lost_serialization(hold, 2, True, "query").startswith("VIOLATION:lost_serialization"))
        (bar / "3.B0.hit").write_text("B0\n")
        msg = lost_serialization(hold, 2, False, "conflict")
        self.assertTrue(msg.startswith("VIOLATION:lost_serialization"), msg)
        self.assertIn("[3]", msg)
        with self.assertRaises(AssertionError):
            hold.wait_hit("B2", 3, timeout=0.05)


# ----------------------------------------------------------------------------- CI-0


class NothingWitness:
    """A faulty witness (in this process): it answers PING, and every QUERY and ADVANCE with its
    signed receipt of the nothing-state (0, 0, -1, -1, "Nil", "") for the request's key, which is
    exactly what an honest witness gives a QUERY for a key it has no row for. It records the ops
    it is sent."""

    def __init__(self, wid: str):
        self.wid, self.seed = wid, SEEDS[wid]
        key, crt, _ = PKI.witness(wid)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        self.ctx.load_verify_locations(cafile=str(PKI.ca_crt))
        self.ctx.verify_mode = ssl.CERT_REQUIRED
        self.port = rig.free_port()
        self.sock = socket.create_server(("127.0.0.1", self.port))
        self.sock.settimeout(0.1)
        self.stopping = threading.Event()
        self.seen = []
        self.lock = threading.Lock()
        self.runner = rig.load_runner()
        self.cfg = {"witness_id": wid, "port": self.port, "seed_hex": self.seed.hex(), "srv_crt": str(crt)}
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def endpoint(self):
        return rig.endpoint_for(self.cfg)

    def serve(self):
        while not self.stopping.is_set():
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, conn):
        with contextlib.suppress(OSError, ssl.SSLError, ValueError), conn:
            conn.settimeout(2.0)
            with self.ctx.wrap_socket(conn, server_side=True) as s:
                buf = b""
                while not buf.endswith(b"\n") and len(buf) < 65536:
                    chunk = s.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                req = json.loads(buf.decode("utf-8"))
                with self.lock:
                    self.seen.append(req.get("op"))
                if req.get("op") == "PING":
                    line = {"ok": True, "witness_id": self.wid, "tls": "TLSv1.3"}
                else:
                    line = self.runner.sign_witness_receipt(self.seed, self.wid, str(req.get("key_id")), NOTHING)
                s.sendall((json.dumps(line) + "\n").encode("utf-8"))

    def ops(self):
        with self.lock:
            return list(self.seen)

    def wait_op(self, op, timeout=5.0):
        """Whether `op` arrives within `timeout` (a round that ends early leaves its late
        exchanges running)."""
        end = time.monotonic() + timeout
        while op not in self.ops():
            if time.monotonic() > end:
                return False
            time.sleep(0.01)
        return True

    def close(self):
        self.stopping.set()
        self.thread.join(5)
        self.sock.close()


class TestCI0(unittest.TestCase):
    """CI-0 (R1 section 7): a receipt whose digest is "" (the QUERY answer of an empty key, at
    (0, 0)) is never counted by the pinned client as backing an operation or a registration, and
    is never a repair target. The pinned runner's `PinnedMTLSWitnessClient`, unmodified:
    `attest_advance` (runner 2408-2414: `receipt_states(r) == want`), `register_key` (2446-2463:
    the nothing-state is only "clean" in the query-first check; backing counts only `want`) and
    the change-35 repair of `verify_continuity` (2554-2597: `behind()` excludes the nothing-state;
    the repair takes only a target with a non-empty digest)."""

    def witnesses(self, spec):
        """`spec`, one letter per witness w1..w4: "p" the reference, "r" Rust (each on a fresh
        database), "n" a NothingWitness. Returns (endpoints, {index: NothingWitness})."""
        eps, faulty = [], {}
        for i, (wid, k) in enumerate(zip(WITNESSES, spec)):
            if k == "n":
                nw = NothingWitness(wid)
                self.addCleanup(nw.close)
                faulty[i] = nw
                eps.append(nw.endpoint())
                continue
            d = _dir(f"ci0-{wid}-{k}")
            cfg = rig.write_cfg(d / "cfg.json", PKI, wid, port=rig.free_port(), db_path=d / "witness.db", seed=SEEDS[wid])
            w = rig.start({"p": "python", "r": "rust"}[k], cfg, pki=PKI, vid="A1")
            self.addCleanup(w.kill)
            eps.append(w.endpoint())
        return tuple(eps), faulty

    def client(self, eps):
        runner = rig.load_runner()
        key, crt, _ = PKI.validator("A1")
        return runner, runner.PinnedMTLSWitnessClient(eps, PKI.ca_crt, crt, key, threshold=3, production_mode=False)

    def record(self, test, spec, outcome):
        RESULTS["ci0"].append({"test": test, "witnesses": spec, "outcome": outcome})

    def test_ci0_nothing_receipt_is_a_valid_receipt(self):
        """Control: the faulty witnesses' answers verify (they are signed receipts the client
        accepts as receipts), so a test below that does not count them shows the client's rule."""
        eps, faulty = self.witnesses("prnn")
        runner, cli = self.client(eps)
        for i in range(4):
            r = cli.rpc_one(eps[i], {"op": "QUERY", "key_id": "A1"})
            self.assertIsNotNone(r, f"w{i + 1}: no verified receipt")
            self.assertEqual(runner.receipt_states(r), ("A1",) + NOTHING)
        r = cli.rpc_one(eps[2], _adv("A1", (0, 0, -1, -1, "Nil", runner.registration_digest("A1"))))
        self.assertEqual(runner.receipt_states(r), ("A1",) + NOTHING)

    def test_ci0_attest_advance(self):
        runner = rig.load_runner()
        reg = (0, 0, -1, -1, "Nil", runner.registration_digest("A1"))
        op = (1, 1, 0, -1, "Nil", runner.advance_digest("woven", 1, 1, "blk", 1, "A1"))
        for spec, want_ok in (("nnnn", 0), ("prnn", 2), ("prpn", 3)):
            eps, faulty = self.witnesses(spec)
            _, cli = self.client(eps)
            for st in (reg, op):
                if want_ok >= 3:
                    cli.attest_advance("A1", *st)       # control: three real receipts back it
                    outcome = "backed"
                else:
                    with self.assertRaises(runner.WitnessShortfall) as cm:
                        cli.attest_advance("A1", *st)
                    self.assertIn(f"{want_ok} < 3", str(cm.exception))
                    outcome = str(cm.exception)
                for nw in faulty.values():
                    self.assertTrue(nw.wait_op("ADVANCE"), "the faulty witness was not asked, so its answer was not tested")
                self.record("attest_advance", spec, outcome)

    def test_ci0_register_key(self):
        runner = rig.load_runner()
        for spec, n_ok in (("prpr", 4), ("prpn", 3), ("nnnn", 0)):
            eps, faulty = self.witnesses(spec)
            _, cli = self.client(eps)
            if n_ok == 4:
                cli.register_key("A1", runner.registration_digest("A1"))   # the nothing-state is "clean"
                outcome = "registered"
            else:
                with self.assertRaises(runner.WitnessShortfall) as cm:
                    cli.register_key("A1", runner.registration_digest("A1"))
                self.assertIn(f"{n_ok} of 4", str(cm.exception))
                self.assertNotIsInstance(cm.exception, runner.RegistrationRefused)
                outcome = str(cm.exception)
                for nw in faulty.values():
                    self.assertEqual(nw.ops()[:1], ["QUERY"])
                    self.assertIn("ADVANCE", nw.ops())
            self.record("register_key", spec, outcome)

    def test_ci0_continuity_repair(self):
        runner = rig.load_runner()
        reg = (0, 0, -1, -1, "Nil", runner.registration_digest("A1"))
        op = (1, 1, 0, -1, "Nil", runner.advance_digest("woven", 1, 1, "blk", 1, "A1"))

        def prepare(eps, i, states):
            _, one = self.client(eps)
            for st in states:
                got = one.rpc_one(eps[i], _adv("A1", st))
                self.assertIsNotNone(got)
                self.assertEqual(runner.receipt_states(got), ("A1",) + st)

        # Two real witnesses at the recorded target, two answering the nothing-state: no repair
        # (the nothing-state is not "behind"), no wait, a final mismatch.
        for target, states in ((reg, [reg]), (op, [reg, op])):
            eps, faulty = self.witnesses("prnn")
            for i in (0, 1):
                prepare(eps, i, states)
            _, cli = self.client(eps)
            self.assertFalse(cli.verify_continuity("A1", *target))
            for nw in faulty.values():
                self.assertNotIn("ADVANCE", nw.ops(), "the nothing-state was made a repair target")
            self.record("verify_continuity", "prnn", f"target seq {target[1]}: mismatch, no repair sent")
        # Control: a real witness that is behind (it holds the registration) is repaired.
        eps, faulty = self.witnesses("prpn")
        for i in (0, 1):
            prepare(eps, i, [reg, op])
        prepare(eps, 2, [reg])
        _, cli = self.client(eps)
        self.assertTrue(cli.verify_continuity("A1", *op))
        self.assertNotIn("ADVANCE", faulty[3].ops())
        self.record("verify_continuity", "prpn", "repair sent to the witness at the registration only; start")
        # Documented legacy boundary (R1 section 7): with the nothing-state as the recorded target
        # itself (no registration row, nothing signed), nothing-state answers are exact holders.
        eps, _ = self.witnesses("nnnn")
        _, cli = self.client(eps)
        self.assertTrue(cli.verify_continuity("A1", *NOTHING))
        self.record("verify_continuity", "nnnn", "recorded target is the nothing-state itself (legacy): start")


class TestProcesses(unittest.TestCase):
    def test_no_leftover_processes(self):
        mine = str(RUN_ROOT).encode()
        left = []
        for d in Path("/proc").iterdir():
            if not d.name.isdigit():
                continue
            try:
                argv = (d / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if any(mine in a for a in argv):
                left.append((d.name, [a.decode("utf-8", "replace") for a in argv if a]))
        self.assertEqual(left, [], "witness processes of this run are still alive")


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for case in (TestInterop, TestInterruptedThenOther, TestBurstControls, TestConcurrency, TestInterleaving, TestCI0,
                 TestProcesses):
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


if __name__ == "__main__":
    unittest.main()

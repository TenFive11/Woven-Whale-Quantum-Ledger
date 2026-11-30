"""Milestone 2 crash-cut, storage-fault and durable-sync suite (spec 5, 7, 8.4; gate 7).

Invariant R (owner, spec 5): ReceiptEmitted(k,x) => exists t < t_emit: DurableCommit(k,x,t). The
converse is deliberately not required: a commit whose receipt is lost (C6 to C8) is legitimate
and exercised here.

Mechanisms (`verification/witness_m2/cuts.py`):
- Rust, statement boundaries: the crash-barriers test build ($WOVEN_WITNESS_BARRIER_BIN), barrier
  `Bn` armed, SIGKILL once `<conn>.Bn.hit` exists. That build sends a receipt in two records, so
  it is never compared on the wire.
- Both, statement boundaries and every syscall inside the INSERT (C3.n) and the COMMIT (C5.n):
  `strace -e inject=<syscall>:signal=KILL:when=N` attached to the release binary
  ($WOVEN_WITNESS_BIN) or the reference after start-up, one connection per process. The
  statements are located by syscall signature (cuts.WINDOWS); on Rust, the barrier markers of
  one traced ADVANCE confirm the signatures.
- Storage faults S1 to S6: strace error injection (ENOSPC, EIO, EACCES), permissions with every
  capability dropped (S2), and a second process holding a lock (S3, S6).

After every cut: `integrity_check` is ok, a second independent open sees the same logical state,
the recovered row is the spec 7 table's, the later behaviour matches it (QUERY, the same request,
the conflict), and R holds over every receipt the client received, checked against the states
committed after recovery (failure messages start `VIOLATION:receipt_without_commit`). Rust's
recovered logical state (`dbview.logical`) and later replies must equal the reference's for the
same cut; the parity accounting (spec 9) prints N_exact, N_accepted and N_unexpected, and
N_unexpected must be 0. The reference's C and S outcomes are recorded per environment in
`reference_outcomes.json` ("storage"); a changed reference outcome fails.

Owner ruling D2 (spec 12.3, 12.4): after any observed storage fault Rust is quarantined for the
life of the process. Its S outcomes may differ from the reference only in the Rust-side keys of
`storage.rust_d2` (QUERY silent on the faulted process, a hot journal left for the restart to
recover, the stderr line, the marker, a restart refused with exit 3 until the operator removes
it), counted as accepted (spec 4.4 "Durability
quarantine"); S7 expects quarantined silence; TestQuarantine holds rows Q1 to Q8, each failure
tagged `VIOLATION:<row>` (Q2 `quarantine_bypass`; Q6 one tag per finding, its race
`signed_after_quarantine:quarantined_while_paused`). The reference
keys of the recording are byte-identical to f1a3329's (TestRecorded).

A SIGKILL is evidence for a process crash only. It is not evidence for power loss, a torn sector
or a lying flush.

Run from a temp dir, never with -O:
    cd "$(mktemp -d)" && WOVEN_WITNESS_BIN=<repo>/kernel/target/release/woven-witness \\
        WOVEN_WITNESS_BARRIER_BIN=<repo>/kernel/target/barriers/release/woven-witness \\
        python3 -I -W error::ResourceWarning <repo>/verification/test_witness_m2_crash.py
Stdlib only. Certificates and keys are generated at test time in a temp dir.
"""
import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verification"))

from witness_m2 import cuts  # noqa: E402
from witness_m2 import dbview  # noqa: E402
from witness_m2 import record_reference as rr  # noqa: E402

RUN_ROOT = None
LAB = None
ACCOUNT = {"exact": [], "accepted": [], "unexpected": []}
_PY = {}   # the reference's outcome per cut key, for the Rust comparison


def setUpModule():
    global RUN_ROOT, LAB
    RUN_ROOT = Path(tempfile.mkdtemp(prefix="woven-m2-t9-"))
    LAB = cuts.open_lab(RUN_ROOT / "lab")


def tearDownModule():
    if LAB is not None:
        LAB.close()
    if RUN_ROOT is not None:
        shutil.rmtree(RUN_ROOT, ignore_errors=True)


def _receipt(state, kid="A1"):
    return cuts.receipt_bytes(kid, state)


# ----------------------------------------------------------------------------- controls


class TestRControls(unittest.TestCase):
    """check_R itself, on fabricated receipts and no witness."""

    def test_receipt_for_committed_state_passes(self):
        cuts.check_R([_receipt(cuts.STATE_NEW)], {("A1", cuts.STATE_PREV), ("A1", cuts.STATE_NEW)})

    def test_receipt_for_uncommitted_state_fires(self):
        with self.assertRaises(AssertionError) as cm:
            cuts.check_R([_receipt(cuts.STATE_NEW)], {("A1", cuts.STATE_PREV)})
        self.assertTrue(str(cm.exception).startswith("VIOLATION:receipt_without_commit"), str(cm.exception))

    def test_receipt_for_another_key_fires(self):
        with self.assertRaises(AssertionError) as cm:
            cuts.check_R([_receipt(cuts.STATE_PREV, kid="A2")], {("A1", cuts.STATE_PREV)})
        self.assertTrue(str(cm.exception).startswith("VIOLATION:receipt_without_commit"))

    def test_partial_lines_and_refusals_are_not_receipts(self):
        full = _receipt(cuts.STATE_NEW)
        cuts.check_R([full[:len(full) // 2], b'{"ok": false, "error": "storage_error"}\n', None, b""],
                     {("A1", cuts.STATE_PREV)})

    def test_unverifiable_receipt_fails(self):
        obj = json.loads(_receipt(cuts.STATE_PREV))
        obj["sig_hex"] = "00" * 64
        with self.assertRaises(AssertionError) as cm:
            cuts.check_R([(json.dumps(obj) + "\n").encode()], {("A1", cuts.STATE_PREV)})
        self.assertIn("does not verify", str(cm.exception))

    def test_cut_receipts_are_checked_against_recovery_not_the_final_state(self):
        # A receipt sent before the commit and lost to the crash, then the same request stored
        # fresh afterwards: the final database holds the state, the recovered one does not.
        rec = cuts.Recovered.fabricated(reply=_receipt(cuts.STATE_NEW), recovered_rows={"A1": cuts.STATE_PREV},
                                        final_rows={"A1": cuts.STATE_NEW})
        with self.assertRaises(AssertionError) as cm:
            rec.check_R()
        self.assertTrue(str(cm.exception).startswith("VIOLATION:receipt_without_commit"))


class TestRecoveredControls(unittest.TestCase):
    """Spec 7 step 3 on fabricated recoveries: each later-behaviour check fires when broken."""

    NEW_R = _receipt(cuts.STATE_NEW)
    PREV_R = _receipt(cuts.STATE_PREV)

    def rec(self, row, later, *, reply=b"", how="kill", kind="advance", mechanism="strace", barrier=None,
            final=None):
        case = cuts.Case("Cx", mechanism, "x", kind, ("previous", "new"), "Cx", barrier=barrier, how=how)
        r = cuts.Recovered(case, "fabricated")
        r.recovered_rows = {"A1": row}
        r.final_rows = {"A1": final or cuts.STATE_NEW}
        r.later, r.reply = later, reply
        return r

    def good_new(self, **over):
        return {"query": self.NEW_R, "same": self.NEW_R, "conflict": cuts.REFUSAL_CONFLICT, **over}

    def test_good_recoveries_pass(self):
        self.assertEqual(self.rec(cuts.STATE_NEW, self.good_new()).later_problems(), [])
        self.assertEqual(self.rec(cuts.STATE_PREV, {"query": self.PREV_R, "same": self.NEW_R}).later_problems(), [])
        self.assertEqual(self.rec(cuts.STATE_PREV, {"query": self.PREV_R, "same": self.PREV_R}, kind="replay",
                                  final=cuts.STATE_PREV).later_problems(), [])
        self.assertEqual(self.rec(cuts.STATE_PREV, {"query": self.PREV_R, "same": cuts.REFUSAL_REGRESSION},
                                  kind="regression", final=cuts.STATE_PREV).later_problems(), [])

    def test_replay_not_byte_identical_fires(self):
        other = self.NEW_R.replace(b'"v": 2', b'"v":  2')
        self.assertTrue(self.rec(cuts.STATE_NEW, self.good_new(same=other)).later_problems())

    def test_conflict_not_refused_fires(self):
        self.assertTrue(self.rec(cuts.STATE_NEW, self.good_new(conflict=self.NEW_R)).later_problems())

    def test_query_not_the_recovered_state_fires(self):
        self.assertTrue(self.rec(cuts.STATE_NEW, self.good_new(query=self.PREV_R)).later_problems())

    def test_previous_not_stored_fresh_fires(self):
        self.assertTrue(self.rec(cuts.STATE_PREV, {"query": self.PREV_R, "same": self.NEW_R},
                                 final=cuts.STATE_PREV).later_problems())

    def test_bytes_before_the_cut_fire(self):
        self.assertTrue(self.rec(cuts.STATE_NEW, self.good_new(), reply=self.NEW_R).later_problems())

    def test_c8_needs_a_partial_line(self):
        b7 = dict(mechanism="barrier", barrier="B7")
        self.assertEqual(self.rec(cuts.STATE_NEW, self.good_new(), reply=self.NEW_R[:100], **b7).later_problems(), [])
        self.assertTrue(self.rec(cuts.STATE_NEW, self.good_new(), reply=self.NEW_R, **b7).later_problems())
        self.assertTrue(self.rec(cuts.STATE_NEW, self.good_new(), reply=b"", **b7).later_problems())

    def test_c9_needs_the_whole_receipt(self):
        self.assertTrue(self.rec(cuts.STATE_NEW, self.good_new(), reply=self.NEW_R[:-1], how="after_receipt")
                        .later_problems())


class TestCutVerifyControls(unittest.TestCase):
    """A cut counts only where the injection log shows the intended call stopped: a kill at
    another call, or at the right call with another ordinal, is not verified."""

    DB = Path("/r/case/witness.db")
    LOG = ("7  fsync(6</r/case/witness.db-journal>) = 0\n"
           "7  fsync(6</r/case/witness.db-journal>) = ?\n"
           "7  +++ killed by SIGKILL +++\n")

    def want(self, n, role="journal"):
        line = f"fsync(6</r/case/witness.db{'-journal' if role == 'journal' else ''}>) = 0"
        c = cuts.Syscall(7, 0, "fsync", line, role, str(self.DB) + ("-journal" if role == "journal" else ""))
        c.n = n
        return c

    def test_intended_kill_is_verified(self):
        self.assertTrue(cuts._verify_kill(self.LOG, self.DB, self.want(2))[0])

    def test_other_ordinal_or_file_is_not(self):
        self.assertFalse(cuts._verify_kill(self.LOG, self.DB, self.want(1))[0])
        self.assertFalse(cuts._verify_kill(self.LOG, self.DB, self.want(2, role="db"))[0])

    def test_no_kill_is_not(self):
        self.assertFalse(cuts._verify_kill(self.LOG.replace("= ?", "= 0").replace("+++ killed by SIGKILL +++",
                                                                                 "+++ exited with 0 +++"),
                                           self.DB, self.want(2))[0])

    def test_held_exit_is_verified_only_if_delayed_and_last(self):
        held = "7  fsync(6</r/case/witness.db-journal>) = 0\n7  fsync(6</r/case/witness.db-journal>) = 0 (DELAYED)\n"
        self.assertTrue(cuts._verify_exit(held, self.DB, self.want(2))[0])
        self.assertFalse(cuts._verify_exit(held.replace(" (DELAYED)", ""), self.DB, self.want(2))[0])
        self.assertFalse(cuts._verify_exit(held + "7  fsync(6</r/case/witness.db-journal>) = 0\n", self.DB,
                                           self.want(2))[0])

    def test_statement_cuts_need_a_receipt_send_after_commit(self):
        # Spec 8.7's "receipt before commit": the receipt's only send precedes COMMIT, so C7 and
        # C8 have no send to cut at (matrix fails them as VIOLATION:receipt_without_commit).
        def trace(send_at):
            names = ["fcntl", "pread64", "pwrite64", "fsync", "fcntl"]
            calls = [cuts.Syscall(7, i, n, f"{n}(3</r/case/witness.db>) = 0", "db", str(self.DB))
                     for i, n in enumerate(names)]
            calls.insert(send_at, cuts.Syscall(7, send_at, "write", "write(5<TCP:[1->2]>) = 383", "tcp", None))
            for i, c in enumerate(calls):
                c.index = i
            k = 1 if send_at <= 3 else 0
            wins = {"BEGIN": (0, 0), "SELECT": (1, 1), "INSERT": (2, 2 + k), "COMMIT": (3 + k, 4 + k)}
            return cuts.Trace("rust", "advance", calls, wins, b"", "")
        after = cuts._statement_cuts(trace(5))
        self.assertEqual(after["C7"][0].name, "write")
        self.assertEqual(set(after) - set(cuts._statement_cuts(trace(3))), {"C7", "C8"})

    def test_matrix_fails_c7_c8_when_no_receipt_send_follows_commit(self):
        # Task 11 review, Minor 1: `matrix` itself raises the tagged violation for C7 and C8 when
        # the traced ADVANCE has no socket write after COMMIT. Stubbed trace, no witness: the
        # lab's trace cache holds it, so `trace_handler` returns it without tracing.
        def trace(send_at):
            names = ["fcntl", "pread64", "pwrite64", "fsync", "fcntl"]
            calls = [cuts.Syscall(7, i, n, f"{n}(3</r/case/witness.db>) = 0", "db", str(self.DB))
                     for i, n in enumerate(names)]
            calls.insert(send_at, cuts.Syscall(7, send_at, "write", "write(5<TCP:[1->2]>) = 383", "tcp", None))
            for i, c in enumerate(calls):
                c.index = i
            k = 1 if send_at <= 3 else 0
            wins = {"BEGIN": (0, 0), "SELECT": (1, 1), "INSERT": (2, 2 + k), "COMMIT": (3 + k, 4 + k)}
            return cuts.Trace("rust", "advance", calls, wins, b"", "")

        class StubLab:
            def __init__(self, t):
                self.traces = {("rust", "advance"): t}

        for nm in ("C7", "C8"):
            with self.subTest(case=nm):
                with self.assertRaisesRegex(AssertionError, r"^VIOLATION:receipt_without_commit: rust: .* so "
                                            + nm + r" has no send to cut at$"):
                    cuts.matrix("rust", StubLab(trace(3)), nm)
                # The same case with the send after COMMIT: one strace cut, at that send.
                cut = [c for c in cuts.matrix("rust", StubLab(trace(5)), nm) if c.mechanism == "strace"]
                self.assertEqual([(c.name, c.syscall.name, c.syscall.index) for c in cut], [(nm, "write", 5)])

    def test_windows_need_every_signature(self):
        text = ("7  fcntl(3</r/case/witness.db>, F_SETLK, {l_type=F_RDLCK, l_whence=SEEK_SET, l_start=1073741824, "
                "l_len=1}) = 0\n7  pread64(3</r/case/witness.db>, \"\"..., 4096, 4096) = 4096\n")
        calls = cuts.handler_thread(cuts.parse_strace(text, self.DB))
        with self.assertRaises(RuntimeError):
            cuts.windows(calls, "advance")   # no RESERVED lock: BEGIN IMMEDIATE cannot be located


GOOD_TRACE = """\
101   openat(AT_FDCWD</cwd>, "{d}/witness.db-journal", O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC, 0644) = 6<{d}/witness.db-journal>
101   pwrite64(6<{d}/witness.db-journal>, "\\0\\0"..., 512, 0) = 512
101   pwrite64(6<{d}/witness.db-journal>, "\\r\\0"..., 4096, 516) = 4096
101   fsync(6<{d}/witness.db-journal>) = 0
101   openat(AT_FDCWD</cwd>, "{d}", O_RDONLY|O_CLOEXEC) = 7<{d}>
101   fsync(7<{d}>) = 0
101   pwrite64(6<{d}/witness.db-journal>, "\\331\\325"..., 12, 0) = 12
101   fsync(6<{d}/witness.db-journal>) = 0
101   pwrite64(3<{d}/witness.db>, "SQLite"..., 4096, 0) = 4096
101   pwrite64(3<{d}/witness.db>, "\\r\\0"..., 4096, 4096) = 4096
101   fsync(3<{d}/witness.db>) = 0
101   unlink("{d}/witness.db-journal") = 0
101   openat(AT_FDCWD</cwd>, "{d}", O_RDONLY|O_CLOEXEC) = 7<{d}>
101   fsync(7<{d}>) = 0
101   openat(AT_FDCWD</cwd>, "{d}", O_RDONLY|O_CLOEXEC) = 7<{d}>
101   fsync(7<{d}>) = 0
101   write(5<TCP:[127.0.0.1:1->127.0.0.1:2]>, "\\27\\3\\3"..., 383) = 383
101   +++ exited with 0 +++
"""
POST_UNLINK = (12, 13, 14, 15)   # GOOD_TRACE's line numbers of the two directory syncs after the unlink


class TestSyncAuditControls(unittest.TestCase):
    """The sync audit's checker on synthetic traces: each order the spec forbids fires."""

    D = "/r/case"

    def audit(self, text):
        cuts.audit_sync(text.format(d=self.D), Path(self.D) / "witness.db", receipt_len=383)

    def fires(self, text):
        with self.assertRaises(AssertionError) as cm:
            self.audit(text)
        self.assertTrue(str(cm.exception).startswith("VIOLATION:commit_without_fsync"), str(cm.exception))

    def test_good_order_passes(self):
        self.audit(GOOD_TRACE)

    def test_fdatasync_counts_as_a_sync(self):
        self.audit(GOOD_TRACE.replace("fsync(", "fdatasync("))

    def test_unlink_before_db_fsync_fires(self):
        lines = GOOD_TRACE.splitlines(keepends=True)
        i = next(k for k, line in enumerate(lines) if "fsync(3<" in line)
        j = next(k for k, line in enumerate(lines) if "unlink(" in line)
        lines[i], lines[j] = lines[j], lines[i]
        self.fires("".join(lines))

    def test_db_written_before_journal_sync_fires(self):
        self.fires("".join(line for line in GOOD_TRACE.splitlines(keepends=True)
                           if "fsync(6<" not in line and "fsync(7<" not in line))

    def test_no_sync_at_all_fires(self):   # the planted fault "disabled durable sync"
        self.fires("".join(line for line in GOOD_TRACE.splitlines(keepends=True) if "fsync(" not in line))

    def test_receipt_before_unlink_fires(self):
        lines = GOOD_TRACE.splitlines(keepends=True)
        i = next(k for k, line in enumerate(lines) if "write(5<" in line)
        lines.insert(3, lines.pop(i))
        self.fires("".join(lines))

    def test_no_commit_fires(self):
        self.fires("101   write(5<TCP:[127.0.0.1:1->127.0.0.1:2]>, \"x\", 1) = 1\n")

    def test_receipt_before_the_transaction_fires(self):
        # Review M2: the receipt sent before the journal exists, and a 24-byte write (an alert's
        # size) after the unlink, must not pass as "a send after the unlink".
        lines = GOOD_TRACE.splitlines(keepends=True)
        i = next(k for k, line in enumerate(lines) if "write(5<" in line)
        receipt = lines.pop(i)
        lines.insert(0, receipt)
        lines.insert(len(lines) - 1, '101   write(5<TCP:[127.0.0.1:1->127.0.0.1:2]>, "\\25\\3\\3"..., 24) = 24\n')
        self.fires("".join(lines))

    def test_receipt_must_follow_its_own_transaction(self):
        # A second transaction after the receipt: the receipt is bound to the journal
        # create/unlink pair before it, so it is checked against the first one.
        lines = GOOD_TRACE.splitlines(keepends=True)
        body = [line for line in lines if "+++" not in line and "write(5<" not in line]
        receipt = next(line for line in lines if "write(5<" in line)
        self.audit("".join(body + [receipt] + body + ["101   +++ exited with 0 +++\n"]))
        unsynced = [line for line in body if "fsync(3<" not in line]
        self.fires("".join(unsynced + [receipt] + body + ["101   +++ exited with 0 +++\n"]))

    def test_no_send_of_the_receipt_length_fires(self):
        self.fires(GOOD_TRACE.replace("383) = 383", "100) = 100"))

    def test_record_length(self):
        self.assertEqual(cuts.receipt_record_len(b"x" * 361), 383)

    def without(self, drop):
        lines = GOOD_TRACE.splitlines(keepends=True)
        self.assertTrue(all('"{d}", O_RDONLY' in lines[i] or "fsync(7<{d}>)" in lines[i] for i in POST_UNLINK))
        return "".join(line for i, line in enumerate(lines) if i not in drop)

    def test_full_downgrade_fires(self):
        # Spec 5 Durability: a planted downgrade from EXTRA to FULL (no directory sync by SQLite
        # after the unlink) is detected, though the barrier's sync is still there.
        self.fires(self.without(POST_UNLINK[:2]))

    def test_barrier_removed_fires(self):
        self.fires(self.without(POST_UNLINK[2:]))

    def test_no_directory_sync_after_the_unlink_fires(self):   # the reference's FULL
        self.fires(self.without(POST_UNLINK))

    def test_directory_syncs_are_attributed_by_the_final_unlock(self):
        # With the locks traced (sync_trace), SQLite's directory sync is the one before the
        # transaction's final unlock and the barrier's the one after it (spec 8.7's two faults).
        lines = GOOD_TRACE.splitlines(keepends=True)
        unlock = ("101   fcntl(3<{d}/witness.db>, F_SETLK, {{l_type=F_UNLCK, l_whence=SEEK_SET, l_start=0, "
                  "l_len=0}}) = 0\n")
        traced = lines[:POST_UNLINK[2]] + [unlock] + lines[POST_UNLINK[2]:]
        self.audit("".join(traced))
        for drop, tag in ((POST_UNLINK[:2], "VIOLATION:directory_sync_missing"),
                          ([i + 1 for i in POST_UNLINK[2:]], "VIOLATION:receipt_without_durability_barrier")):
            with self.subTest(tag=tag):
                with self.assertRaises(AssertionError) as cm:
                    self.audit("".join(line for i, line in enumerate(traced) if i not in drop))
                self.assertTrue(str(cm.exception).startswith("VIOLATION:commit_without_fsync"), str(cm.exception))
                self.assertIn(tag, str(cm.exception))
        with self.subTest("both syncs before the unlock: no barrier"):
            moved = lines[:POST_UNLINK[3] + 1] + [unlock] + lines[POST_UNLINK[3] + 1:]
            with self.assertRaises(AssertionError) as cm:
                self.audit("".join(moved))
            self.assertIn("VIOLATION:receipt_without_durability_barrier", str(cm.exception))
        with self.subTest("no final unlock before the receipt"):
            k = next(i for i, line in enumerate(lines) if "write(5<" in line)
            late = lines[:k + 1] + [unlock] + lines[k + 1:]
            with self.assertRaises(AssertionError) as cm:
                self.audit("".join(late))
            self.assertIn("final unlock", str(cm.exception))

    def test_directory_open_without_its_sync_fires(self):
        self.fires(self.without(POST_UNLINK[3:]))

    def test_each_failed_call_fires(self):
        # Review I2: a sync, the unlink or a directory open that failed is no synchronization.
        lines = GOOD_TRACE.splitlines(keepends=True)
        for i, line in enumerate(lines):
            if "fsync(" in line or "unlink(" in line or '"{d}", O_RDONLY' in line:
                with self.subTest(line=i):
                    edited = list(lines)
                    edited[i] = cuts.as_failed(line)
                    self.assertNotEqual(edited[i], line)
                    self.fires("".join(edited))

    def test_directory_sync_of_another_fd_fires(self):
        lines = GOOD_TRACE.splitlines(keepends=True)
        lines[POST_UNLINK[3]] = lines[POST_UNLINK[3]].replace("fsync(7<", "fsync(9<")
        self.fires("".join(lines))

    def test_directory_syncs_after_the_receipt_fire(self):
        lines = GOOD_TRACE.splitlines(keepends=True)
        moved = [lines[i] for i in POST_UNLINK]
        rest = [line for i, line in enumerate(lines) if i not in POST_UNLINK]
        k = next(i for i, line in enumerate(rest) if "write(5<" in line)
        self.fires("".join(rest[:k + 1] + moved + rest[k + 1:]))


class TestClassifyControls(unittest.TestCase):
    """The parity comparison of two recovered cuts: equal is exact; any difference in the
    recovered logical state or a later reply is unexpected (no spec 4.4 row covers storage)."""

    def o(self, **kw):
        base = {"state": "previous", "logical_sha256": "a" * 64, "reply": None,
                "later": {"query": "q", "same": "s"}}
        base.update(kw)
        return base

    def test_equal_is_exact(self):
        self.assertEqual(cuts.classify(self.o(), self.o()), ("exact", None))

    def test_other_state_is_unexpected(self):
        self.assertEqual(cuts.classify(self.o(), self.o(state="new", logical_sha256="b" * 64))[0], "unexpected")

    def test_other_logical_view_is_unexpected(self):
        self.assertEqual(cuts.classify(self.o(), self.o(logical_sha256="b" * 64))[0], "unexpected")

    def test_other_later_reply_is_unexpected(self):
        self.assertEqual(cuts.classify(self.o(), self.o(later={"query": "q", "same": "t"}))[0], "unexpected")

    def test_other_client_reply_is_unexpected_on_the_wire(self):
        self.assertEqual(cuts.classify(self.o(), self.o(reply="eA=="))[0], "unexpected")
        self.assertEqual(cuts.classify(self.o(), self.o(reply="eA=="), wire=False), ("exact", None))

    def test_storage_outcomes(self):
        s = {"reply": "eA==", "t_s": 5.0, "query_live": None, "state": {"A1": "previous"}, "integrity": ["ok"],
             "journal_left": False, "query_restart": "q", "retry": "r"}
        self.assertEqual(cuts.classify_storage(s, dict(s, t_s=5.6)), ("exact", None))
        self.assertEqual(cuts.classify_storage(s, dict(s, t_s=6.0))[0], "unexpected")
        self.assertEqual(cuts.classify_storage(s, dict(s, reply=None))[0], "unexpected")
        self.assertEqual(cuts.classify_storage(s, dict(s, journal_left=True))[0], "unexpected")

    QUARANTINED = {"query_live": None, "stderr": ["woven-witness: quarantined: commit"], "marker": "commit",
                   "restart_refused": cuts.RESTART_REFUSED}

    def test_d2_override_is_accepted_only_for_its_keys(self):
        # Owner ruling D2: Rust may differ from the reference only in the recorded Rust-side keys.
        s = {"reply": "eA==", "t_s": 5.0, "query_live": "cQ==", "retry": "r"}
        d2 = {"cases": {"S9": self.QUARANTINED}}
        got = {**s, **self.QUARANTINED}
        self.assertEqual(cuts.classify_storage_rust("S9", s, got, d2), ("accepted", cuts.ROW_QUARANTINE))
        self.assertEqual(cuts.classify_storage_rust("S9", s, dict(got, retry="x"), d2)[0], "unexpected")
        self.assertEqual(cuts.classify_storage_rust("S9", s, dict(got, query_live="cQ=="), d2)[0], "unexpected")
        self.assertEqual(cuts.classify_storage_rust("S8", s, got, d2)[0], "unexpected", "no override: exact only")
        self.assertEqual(cuts.classify_storage_rust("S8", s, dict(s, stderr=None, marker=None), d2), ("exact", None))
        bad = {"cases": {"S9": {**self.QUARANTINED, "retry": "x"}}}
        self.assertEqual(cuts.classify_storage_rust("S9", s, dict(got, retry="x"), bad)[0], "unexpected")

    def test_d2_problems(self):
        self.assertEqual(cuts.d2_problems(self.QUARANTINED), [])
        self.assertEqual(cuts.d2_problems({**self.QUARANTINED, "stderr": self.QUARANTINED["stderr"]
                                           + [cuts.NOT_PERSISTED_EIO]}), [])
        self.assertEqual(cuts.d2_problems({**self.QUARANTINED, "journal_left": True}), [])
        for change in ({"query_live": "cQ=="}, {"journal_left": False}, {"marker": "nonsense"},
                       {"marker": "barrier"}, {"stderr": ["woven-witness: quarantined: commit"] * 2},
                       {"restart_refused": "running"}, {"reply": None}):
            with self.subTest(change=change):
                self.assertTrue(cuts.d2_problems({**self.QUARANTINED, **change}))


# ----------------------------------------------------------------------------- traces


class TestTrace(unittest.TestCase):
    """trace_advance: the INSERT and COMMIT syscalls of one ADVANCE, numbered per name in the
    handler thread; on Rust the barrier markers of the test build confirm the signatures."""

    def test_trace_advance(self):
        for impl in ("python", "rust"):
            with self.subTest(impl=impl):
                calls = cuts.trace_advance(impl, LAB)
                ins = [c for c in calls if c.window == "INSERT"]
                com = [c for c in calls if c.window == "COMMIT"]
                self.assertTrue(any(c.name == "openat" and c.role == "journal" for c in ins))
                self.assertGreaterEqual(sum(c.name == "pwrite64" and c.role == "journal" for c in ins), 2)
                labels = [c.base for c in com]
                for want in ("sync(journal)", "sync(dir)", "sync(db)", "unlink(journal)"):
                    self.assertIn(want, labels)
                self.assertTrue(any(c.name == "openat" and c.role == "dir" for c in com))
                self.assertTrue(any(c.name == "fcntl" and "F_WRLCK" in c.base for c in com))
                self.assertTrue(any(c.name == "pwrite64" and c.role == "db" for c in com))
                self.assertFalse(any(c.name == "write" and c.role in ("db", "journal") for c in calls))
                for c in calls:   # numbering: the c.n-th call of that name in the thread
                    self.assertGreaterEqual(c.n, 1)

    def test_rust_markers_confirm_the_signatures(self):
        cuts.marker_check(LAB)   # raises if a barrier marker is not where the signature puts it

    def test_call_sequences_match_both_ways(self):
        """Review M4: a call that disappears (or appears) fails here instead of shrinking C3.n,
        C5.n, S4 and N_total. The reference's INSERT and COMMIT labels must be exactly the ones
        recorded for this environment; Rust's (bundled SQLite) exactly the primary recording's;
        and the database calls (db, journal, directory) of the two are equal window by window."""
        rec = cuts.recorded()
        mine = cuts.recorded_env(rec)
        primary = rec["storage"]["environments"][rec["storage"]["primary"]]
        rust = rec["storage"]["rust_sequence"]
        for name in ("C3.n", "C5.n"):
            with self.subTest(impl="python", case=name):
                got = [c.label for c in cuts.c_n_calls(cuts.trace_handler("python", "advance", LAB), name)]
                self.assertEqual(cuts.sequence_drift(cuts.recorded_labels(mine, name), got), [])
        for kind in ("advance", "replay", "regression"):
            t = cuts.trace_handler("rust", kind, LAB)
            with self.subTest(impl="rust", kind=kind):
                self.assertEqual(sorted(t.wins), sorted(rust["windows"][kind]))
                for w in t.wins:
                    self.assertEqual(cuts.sequence_drift(rust["windows"][kind][w], [c.label for c in t.window(w)]),
                                     [], f"{kind} {w}")
        for impl, want in (("python", cuts.recorded_labels(mine, "S4")), ("rust", cuts.recorded_labels(primary, "S4")),
                           ("rust", rust["S4"])):
            with self.subTest(impl=impl, case="S4"):
                self.assertEqual(cuts.sequence_drift(want, [n.split(".", 1)[1] for n in cuts.storage_cases(impl, LAB)
                                                            if n.startswith("S4.")]), [])
        with self.subTest(impl="rust", case="S7"):
            self.assertEqual(cuts.sequence_drift(rust["S7"], cuts.s7_cases("rust", LAB)), [])
        # The database calls of the two, window by window: equal, except exactly what EXTRA adds
        # to COMMIT (SQLite's directory sync after the unlink) and the barrier's own window.
        for kind in ("advance", "replay", "regression"):
            py, rs = cuts.trace_handler("python", kind, LAB), cuts.trace_handler("rust", kind, LAB)
            for w in py.wins:
                with self.subTest(kind=kind, window=w):
                    want = cuts.db_labels(py.window(w))
                    if (kind, w) == ("advance", "COMMIT"):
                        k = want.index("unlink(journal)") + 1
                        want = want[:k] + list(cuts.DIR_SYNC) + want[k:]
                    self.assertEqual(cuts.sequence_drift(want, cuts.db_labels(rs.window(w))), [])
            self.assertNotIn("BARRIER", py.wins, "the reference has no durability barrier")
            if kind == "advance":
                self.assertEqual(cuts.db_labels(rs.window("BARRIER")), list(cuts.DIR_SYNC), kind)
            else:
                # D2 (spec 12.3): a store opens with a start-up barrier, before the witness binds,
                # so a replay or a refusal in a healthy process runs none.
                self.assertNotIn("BARRIER", rs.wins, kind)


class TestDriftControls(unittest.TestCase):
    """sequence_drift reports a call missing, added or moved, in either direction."""

    WANT = ["stat(db)#1", "openat(journal)#1", "pwrite64(journal 512@0)#1"]

    def test_equal(self):
        self.assertEqual(cuts.sequence_drift(self.WANT, list(self.WANT)), [])

    def test_missing_call(self):
        self.assertTrue(cuts.sequence_drift(self.WANT, self.WANT[:2]))

    def test_extra_call(self):
        self.assertTrue(cuts.sequence_drift(self.WANT, self.WANT + ["sync(journal)#1"]))

    def test_moved_call(self):
        self.assertTrue(cuts.sequence_drift(self.WANT, [self.WANT[1], self.WANT[0], self.WANT[2]]))

    def test_recorded_labels(self):
        env = {"cases": {"C3.n:strace:a#1": {}, "C3.n:strace:b#1": {}, "C5.n:strace:c#1": {}, "S4.sync(db)#1": {},
                         "C3:strace:C3": {}}}
        self.assertEqual(cuts.recorded_labels(env, "C3.n"), ["a#1", "b#1"])
        self.assertEqual(cuts.recorded_labels(env, "S4"), ["sync(db)#1"])


# ----------------------------------------------------------------------------- crash cuts


def _account(key, cls, why):
    ACCOUNT[cls].append(key)
    return cls, why


class _CutTest(unittest.TestCase):
    maxDiff = None

    def check_one(self, rec):
        """Spec 7 steps 1 to 4 on one recovered cut."""
        where = f"{rec.case.name} {rec.impl} {rec.case.mechanism} {rec.case.label}"
        self.assertTrue(rec.cut_verified, f"{where}: the cut did not happen where intended: {rec.killed_at}")
        self.assertEqual(rec.logical["integrity_check"], ["ok"], where)
        self.assertEqual(rec.logical, rec.logical2, f"{where}: a second open sees another state")
        self.assertIn(rec.state, rec.case.expected, f"{where}: recovered {rec.state}, expected {rec.case.expected}")
        # R is reported with the later-behaviour problems, not masked by them: a receipt sent
        # before COMMIT also breaks the later "stored fresh" check (spec 8.7).
        problems = [f"{where}: {problem}" for problem in rec.later_problems()]
        try:
            rec.check_R()
        except AssertionError as e:
            problems.insert(0, f"{e} ({where})")
        if problems:
            self.fail("\n".join(problems))

    def parity(self, py, rs, wire=True):
        key = f"{rs.case.name}:{rs.case.mechanism}:{rs.case.label}"
        cls, why = _account(key, *cuts.classify(py.outcome(), rs.outcome(), wire=wire))
        self.assertEqual(cls, "exact", f"{key}: {why}")

    def run_case(self, name):
        """Every mechanism of case `name` on both witnesses; Rust is compared with the reference
        cut at the same statement or syscall label (or, where the label exists on one side only,
        with the reference's cut of the same class)."""
        py_cases = cuts.matrix("python", LAB, name)
        rs_cases = cuts.matrix("rust", LAB, name)
        self.assertTrue(py_cases and rs_cases, f"{name}: no cuts")
        rec_env = cuts.recorded_env(cuts.recorded())
        self.assertEqual(cuts.sequence_drift([k for k in rec_env["cases"] if k.split(":")[0] == name],
                                             [c.key for c in py_cases]), [], f"{name}: the reference's cuts drifted")
        py_by = {}
        for case in py_cases:
            with self.subTest(impl="python", mechanism=case.mechanism, label=case.label):
                rec = cuts.cut("python", case, LAB)
                self.check_one(rec)
                got = rec.outcome()
                py_by.setdefault(case.klass, rec)
                py_by[(case.mechanism, case.label)] = rec
                want = rec_env["cases"].get(case.key)
                self.assertIsNotNone(want, f"{case.key}: no reference outcome recorded for {cuts.env_key()}")
                cls, why = cuts.classify(want, got)
                self.assertEqual(cls, "exact", f"{case.key}: the reference is not the recording: {why}")
        for case in rs_cases:
            with self.subTest(impl="rust", mechanism=case.mechanism, label=case.label):
                rec = cuts.cut("rust", case, LAB)
                self.check_one(rec)
                py = py_by.get(("strace", case.label)) if case.mechanism == "strace" else None
                if py is None:
                    py = py_by.get(case.klass)
                self.assertIsNotNone(py, f"{name} {case.label}: no reference cut of class {case.klass}")
                self.parity(py, rec, wire=case.mechanism == "strace" and py.case.label == case.label)


class TestCrashCuts(_CutTest):
    def test_c1(self):
        self.run_case("C1")

    def test_c2(self):
        self.run_case("C2")

    def test_c3(self):
        self.run_case("C3")

    def test_c3_n(self):
        self.run_case("C3.n")

    def test_c4(self):
        self.run_case("C4")

    def test_c5_n(self):
        self.run_case("C5.n")

    def test_c6(self):
        self.run_case("C6")

    def test_c7(self):
        self.run_case("C7")

    def test_c8(self):
        self.run_case("C8")

    def test_c9(self):
        self.run_case("C9")

    def test_c10(self):
        self.run_case("C10")

    def test_c11(self):
        self.run_case("C11")


# ----------------------------------------------------------------------------- storage faults


class TestStorage(unittest.TestCase):
    """S1 to S6: the reference equals its recording for this environment, Rust equals the
    primary recording, and no receipt names an uncommitted state on either side."""

    maxDiff = None

    def run_s(self, prefix):
        rec = cuts.recorded()
        mine = cuts.recorded_env(rec)
        primary = rec["storage"]["environments"][rec["storage"]["primary"]]
        names = [n for n in cuts.storage_cases("python", LAB) if n.split(".")[0] == prefix]
        self.assertTrue(names, prefix)
        self.assertEqual(cuts.sequence_drift([n for n in mine["cases"] if n.split(".")[0] == prefix], names), [])
        self.assertEqual(cuts.sequence_drift([n for n in primary["cases"] if n.split(".")[0] == prefix],
                                             [n for n in cuts.storage_cases("rust", LAB) if n.split(".")[0] == prefix]),
                         [], f"{prefix}: Rust's cases drifted from the primary recording")
        for name in names:
            with self.subTest(case=name):
                py = cuts.storage_case("python", name, LAB)
                self.assertIn(name, mine["cases"], f"{name}: no reference outcome recorded for {cuts.env_key()}")
                cls, why = cuts.classify_storage(mine["cases"][name], py.outcome)
                self.assertEqual(cls, "exact", f"{name}: the reference is not the recording: {why}")
                py.check_R()
        for name in [n for n in cuts.storage_cases("rust", LAB) if n.split(".")[0] == prefix]:
            with self.subTest(case=name, impl="rust"):
                rs = cuts.storage_case("rust", name, LAB)
                rs.check_R()
                want = primary["cases"].get(name)
                self.assertIsNotNone(want, f"{name}: Rust cut with no primary reference recording")
                # D2 (spec 12.3, 4.4): where the Rust-side recording has an override, Rust must equal
                # the reference with exactly those keys replaced (accepted); elsewhere, exactly.
                cls, why = _account(f"{name}:storage", *cuts.classify_storage_rust(name, want, rs.outcome,
                                                                                  rec["storage"]["rust_d2"]))
                self.assertIn(cls, ("exact", "accepted"), f"{name}: Rust differs from the reference: {why}")
                self.assertEqual(cls == "accepted", name in rec["storage"]["rust_d2"]["cases"], name)

    def test_s1(self):
        self.run_s("S1")

    def test_s2(self):
        self.run_s("S2")

    def test_s3(self):
        self.run_s("S3")

    def test_s4(self):
        self.run_s("S4")

    def test_s5(self):
        self.run_s("S5")

    def test_s6(self):
        self.run_s("S6")


class TestSyncAudit(unittest.TestCase):
    def test_sync_audit(self):
        """Spec 7: one ADVANCE under `strace -f -e trace=pwrite64,write,sendto,fsync,fdatasync,
        unlink,openat`; the journal is synced before the database is written, the database
        before the journal is unlinked, and the receipt goes to the socket after the unlink.
        Spec 5 Durability adds: after that unlink and before the receipt, SQLite's directory sync
        (EXTRA) and the independent barrier's. The pinned reference (FULL) must fail it."""
        text, db, reply = cuts.sync_trace("rust", LAB)
        self.assertEqual(reply, cuts.receipt_bytes("A1", cuts.STATE_NEW))
        cuts.audit_sync(text, db, receipt_len=cuts.receipt_record_len(reply))
        pairs = cuts.post_unlink_dir_syncs(text, db)
        self.assertEqual(len(pairs), 2, pairs)
        for name, drop, tag in (("EXTRA downgraded to FULL", pairs[0], "VIOLATION:directory_sync_missing"),
                                ("barrier removed", pairs[1], "VIOLATION:receipt_without_durability_barrier")):
            with self.subTest(rust_trace=name):
                lines = text.splitlines(keepends=True)
                cut = "".join(line for i, line in enumerate(lines) if i not in drop)
                with self.assertRaises(AssertionError) as cm:
                    cuts.audit_sync(cut, db, receipt_len=cuts.receipt_record_len(reply))
                self.assertTrue(str(cm.exception).startswith("VIOLATION:commit_without_fsync"))
                self.assertIn(tag, str(cm.exception))
        # Review I2: the live trace with any call the audit relies on edited to fail.
        for line in cuts.audited_lines(text, db, receipt_len=cuts.receipt_record_len(reply)):
            with self.subTest(rust_trace="failed", line=line):
                lines = text.splitlines(keepends=True)
                lines[line] = cuts.as_failed(lines[line])
                with self.assertRaises(AssertionError) as cm:
                    cuts.audit_sync("".join(lines), db, receipt_len=cuts.receipt_record_len(reply))
                self.assertTrue(str(cm.exception).startswith("VIOLATION:commit_without_fsync"))
        with self.subTest(rust_trace="both directory syncs after the unlink fail (review I2)"):
            lines = text.splitlines(keepends=True)
            for _, sync in pairs:
                lines[sync] = cuts.as_failed(lines[sync])
            with self.assertRaises(AssertionError):
                cuts.audit_sync("".join(lines), db, receipt_len=cuts.receipt_record_len(reply))
        with self.subTest(impl="python"):
            text, db, reply = cuts.sync_trace("python", LAB)
            self.assertEqual(reply, cuts.receipt_bytes("A1", cuts.STATE_NEW))
            with self.assertRaises(AssertionError) as cm:
                cuts.audit_sync(text, db, receipt_len=cuts.receipt_record_len(reply))
            self.assertTrue(str(cm.exception).startswith("VIOLATION:commit_without_fsync"), str(cm.exception))
            self.assertIn("directory", str(cm.exception))
            self.assertEqual(cuts.post_unlink_dir_syncs(text, db), [])


class TestDurability(unittest.TestCase):
    """S7 (spec 5 Durability, Rust only: the reference has no barrier). EIO on a directory sync
    after the journal unlink: SQLite's own (EXTRA) or the barrier's, once or for every later
    directory sync in the process. No receipt while the directory cannot be synced. Owner ruling
    D2 (spec 12.3): the fault quarantines the process, so an exact replay and QUERY are silent
    whether the directory keeps failing or syncs again, and no later directory sync is
    attempted; a fresh process is refused (exit 3) while the marker is present, and answers once
    the operator has validated the database and removed it. R holds throughout."""

    maxDiff = None

    def test_s7(self):
        names = cuts.s7_cases("rust", LAB)
        self.assertTrue(names, "VIOLATION:receipt_without_durability_barrier: no durability barrier (the directory's "
                        "open and sync) after the COMMIT of a traced ADVANCE")
        self.assertEqual(sorted(names), sorted(cuts.S7_EXPECTED))
        for name in names:
            with self.subTest(case=name):
                r = cuts.s7_case("rust", name, LAB)
                self.assertTrue(r.injected_ok, f"{name}: {r.injected_at}")
                want = cuts.s7_expected(name)
                self.assertEqual({k: r.outcome[k] for k in want}, want)
                self.assertEqual(r.outcome["state"], {"A1": "new", "A2": "absent"})
                self.assertEqual(r.outcome["integrity"], ["ok"])
                r.check_R()


class TestDurabilityPaths(unittest.TestCase):
    """Review I1: with the database named through a symlinked file, a symlinked directory or a
    relative path, every open of the *real* directory fails (strace, EACCES): SQLite ignores
    its own, and the barrier, which syncs the directory SQLite opened, must fail. No receipt.
    Owner ruling D2 (spec 12.3): the process is quarantined, so the replay and QUERY are silent
    while it fails and once it succeeds; a fresh process is refused while the marker (beside the
    configured path) is present, and answers once the operator has removed it."""

    maxDiff = None
    WANT = {"replies": {"warmup_query": "receipt:prev", "reply": "storage_error", "replay": "silence",
                        "query": "silence", "after_replay": "silence", "after_query": "silence",
                        "fresh_replay": "receipt", "fresh_query": "receipt"},
            "stderr": [cuts.quarantined_line("barrier")], "marker": "barrier", "restart_refused": cuts.RESTART_REFUSED}

    def test_barrier_syncs_the_directory_sqlite_opened(self):
        for variant in cuts.PATH_VARIANTS:
            with self.subTest(variant=variant):
                r = cuts.s7_path_case("rust", variant, LAB)
                self.assertTrue(r.injected_ok, f"{variant}: {r.injected_at}")
                self.assertEqual({k: r.outcome[k] for k in self.WANT}, self.WANT, variant)
                self.assertEqual(r.outcome["state"], {"A1": "new", "A2": "absent"})
                self.assertEqual(r.outcome["integrity"], ["ok"])
                r.check_R()


QUERY_A1 = {"op": "QUERY", "key_id": "A1"}
QUERY_A2 = {"op": "QUERY", "key_id": "A2"}
ADV_A2 = rr.adv(1, "A2")
STATE_3 = rr.row_of(rr.adv(3))


class TestQuarantine(unittest.TestCase):
    """Spec 12.4 Q1 to Q8 (owner ruling D2, spec 12.3) on the Rust witness. Each row starts a
    fresh process on a fresh database (A1 at PREV), shows it healthy (QUERY answered), then
    sends NEW with EIO on the durability barrier's directory sync (spec 7's strace injection,
    the S7.barrier.once target). Quarantined(w) must then hold for the life of the process: no
    receipt and no signed QUERY answer (fresh, replay, any key), nothing written, one stderr line
    `woven-witness: quarantined: barrier`, the marker `<db>.quarantined`, and a restart refused
    with exit 3 until an operator removes it. Q6 uses the crash-barriers build, with connection A
    paused at BS, immediately before its signature (controller ruling, M2.1 Task 4). A row's failure
    starts `VIOLATION:<tag>`: Q2 `quarantine_bypass`, Q6 one tag per finding (Q6_PAUSED, Q6_OTHERS,
    Q6_OUTCOME; a setup failure has none), the others
    their row name (`q3_replay_after_fault`, ...)."""

    maxDiff = None
    ONE_LINE = [cuts.quarantined_line("barrier")]

    def violated(self, tag, problems):
        if problems:
            self.fail(f"VIOLATION:{tag}: " + "; ".join(problems))

    def faulted(self, tag, persist=False):
        q = cuts.QuarantineRun(LAB, tag)
        self.addCleanup(q.close)
        self.assertEqual(q.send("warmup_query", QUERY_A1), _receipt(cuts.STATE_PREV),
                         f"{tag}: healthy before the fault")
        q.fault(persist=persist)
        self.assertTrue(q.injected_ok, f"{tag}: the fault was not injected where intended: {q.injected_at}")
        return q

    def after_fault(self, q, lines=None):
        """What every row needs from the faulting request: its own unsigned reply, the process
        alive, the stderr line once, the marker, and the row its COMMIT made (before the barrier)."""
        got = []
        if q.raw["fault"] != cuts.STORAGE_ERROR:
            got.append(f"the faulting request's reply is {q.raw['fault']!r}, not storage_error")
        if not q.w.alive():
            got.append("the witness exited")
        if q.stderr() != (lines or self.ONE_LINE):
            got.append(f"stderr {q.stderr()!r}, not {lines or self.ONE_LINE!r}")
        if cuts.marker_reason(q.marker) != "barrier":
            got.append(f"marker {cuts.marker_reason(q.marker)!r}, not reason=barrier with an RFC 3339 UTC time")
        if q.rows() != {"A1": cuts.STATE_NEW}:
            got.append(f"rows {q.rows()}")
        return got

    def test_q1_first_failure(self):
        q = self.faulted("q1")
        problems = self.after_fault(q)
        try:
            q.check_R()
        except AssertionError as e:
            problems.append(str(e))
        self.violated("q1_first_failure", problems)

    def test_q2_later_sync_succeeds(self):
        q = self.faulted("q2")
        self.assertTrue(q.directory_syncs(), "the directory must sync again for Q2")
        problems = self.after_fault(q)
        if q.send("fresh", rr.adv(3)) is not None:
            problems.append(f"a fresh ADVANCE once the directory syncs again: {q.raw['fresh']!r}")
        if q.rows() != {"A1": cuts.STATE_NEW}:
            problems.append(f"written after the fault: {q.rows()}")
        if q.stderr() != self.ONE_LINE:
            problems.append(f"stderr {q.stderr()!r}")
        self.violated("quarantine_bypass", problems)
        q.check_R()

    def test_q3_replay_after_fault(self):
        q = self.faulted("q3")
        problems = self.after_fault(q)
        if q.send("replay", cuts.NEW) is not None:   # NEW is committed: this is the exact-replay path
            problems.append(f"the exact replay: {q.raw['replay']!r}")
        if q.send("replay_prev_seq", cuts.PREV) is not None:   # a regression refusal needs the database
            problems.append(f"a storage-rule refusal: {q.raw['replay_prev_seq']!r}")
        if q.rows() != {"A1": cuts.STATE_NEW}:
            problems.append(f"rows {q.rows()}")
        self.violated("q3_replay_after_fault", problems)
        q.check_R()

    def test_q4_other_key_after_fault(self):
        q = self.faulted("q4")
        problems = self.after_fault(q)
        if q.send("other_key", ADV_A2, vid="A2") is not None:
            problems.append(f"A2's first ADVANCE: {q.raw['other_key']!r}")
        if "A2" in q.rows():
            problems.append(f"A2 written after the fault: {q.rows()}")
        self.violated("q4_other_key_after_fault", problems)
        q.check_R()

    def test_q5_query_after_fault(self):
        q = self.faulted("q5")
        problems = self.after_fault(q)
        for name, payload in (("query_a1", QUERY_A1), ("query_a2", QUERY_A2)):
            if q.send(name, payload) is not None:
                problems.append(f"{name}: {q.raw[name]!r}")
        self.violated("q5_query_after_fault", problems)
        q.check_R()

    # Q6 (spec 12.4: a concurrent request arriving after the fault computes no signature), on
    # the crash-barriers build, in four cases (controller ruling 1 and the Task 4 review, I2 and
    # I3). Connection A is paused, and B (A2's first ADVANCE, with EIO on its durability-barrier
    # directory sync) is sent while A waits:
    # - Q6a: A a fresh ADVANCE, paused at BQ (inside AuthorizeReceipt, after its health check);
    # - Q6b: A a fresh ADVANCE, paused at BS (immediately before its signature);
    # - Q6c: A an exact replay, paused at BS (the replay arm's signature);
    # - Q6d: A a QUERY, paused at BS (the QUERY arm's signature).
    # Correct code holds the permit, and with it the store's mutex, at both points, so B waits.
    # A fault that releases the mutex anywhere before the pause lets B run and quarantine first.
    # Residual limit, recorded: a release and re-lock with no barrier inside the window (both on
    # the same side of BQ, or both between BQ and BS) has no deterministic test here; it rests
    # on SigningPermit holding the one guard from the health check to the end of Sign.

    # Q6's findings, each under its own tag (final review m3), so that a planted signing fault
    # counts as caught only for the race it plants (kernel/mutants/run_witness_faults.py):
    # - Q6_PAUSED: the store became quarantined while A was paused past its health check and
    #   before its signature, so A did not hold its signing permit (the store's mutex), and A's
    #   signature is computed after the quarantine. The six signing faults' intended reason;
    # - Q6_OTHERS: a connection other than A reached BQ or BS after the fault, that is,
    #   authorized or signed after it;
    # - Q6_OUTCOME: any other wrong outcome (A's or B's reply, QUERY, stderr, marker, R).
    # A setup or infrastructure failure is reported as Q6_SETUP, with no VIOLATION tag, and is
    # never a catch: the fault not injected where intended, or B never served (no barrier hit of
    # B at all). B's B0 hit may come during A's pause: with a signing fault B runs, quarantines
    # and ends while A is paused, so the later wait for B's B0 (`b_conn`) finds no live client.
    # That is the race (Q6_PAUSED), not a setup failure.
    Q6_PAUSED = "VIOLATION:signed_after_quarantine:quarantined_while_paused"
    Q6_OTHERS = "VIOLATION:signed_after_quarantine:other_connection_signed"
    Q6_OUTCOME = "VIOLATION:q6_outcome"
    Q6_SETUP = "Q6 SETUP FAILURE (not a violation)"

    @classmethod
    def q6_findings(cls, r, pause, a_state, what):
        """(setup failures, tagged findings) of a Q6 result `r` (cuts.Q6Result); both lists are
        empty when the case passes."""
        setup = []
        if not r.injected_ok:
            setup.append(f"the fault was not injected where intended: {r.injected_at}")
        if r.b_conn is None and not r.b_hits_while_paused:
            setup.append("B hit no barrier point (connection B was not served)")
        if setup:
            return setup, []
        at = f"{pause} ({'inside AuthorizeReceipt, after its health check' if pause == 'BQ' else 'about to sign'})"
        paused, outcome = [], []
        if r.line_while_paused:
            paused.append(f"B's quarantine line appeared while A ({what}) was at {at}")
        if r.b_hits_while_paused:
            paused.append(f"B reached {r.b_hits_while_paused} while A ({what}) was at {at}")
        if r.a_reply_while_paused:
            outcome.append(f"A's reply arrived while A was paused at {pause}: {r.a_reply_while_paused[:120]!r}")
        if r.line_at_a_receipt:
            outcome.append("A's receipt arrived after the quarantine line appeared")
        if r.a_reply != _receipt(a_state):
            outcome.append(f"A's reply is not its receipt: {r.a_reply[:200]!r}")
        if r.b_reply not in (None, cuts.STORAGE_ERROR):
            outcome.append(f"B's reply: {r.b_reply!r}")
        if r.query is not None:
            outcome.append(f"QUERY after the fault: {r.query!r}")
        if r.stderr != cls.ONE_LINE or r.marker != "barrier":
            outcome.append(f"not quarantined: stderr {r.stderr!r}, marker {r.marker!r}")
        try:
            r.check_R()   # A's receipt verifies, and names a committed state
        except AssertionError as e:
            outcome.append(str(e))
        found = []
        if paused:
            found.append(f"{cls.Q6_PAUSED}: signature computed after quarantine: the store became quarantined "
                         f"while A was past its health check and before its signature, so A did not hold its "
                         f"signing permit (the store's mutex): " + "; ".join(paused))
        if r.others_signing:
            found.append(f"{cls.Q6_OTHERS}: another connection hit BQ or BS (authorized or signed) after the "
                         f"fault: {r.others_signing}")
        if outcome:
            found.append(f"{cls.Q6_OUTCOME}: " + "; ".join(outcome))
        return [], found

    def q6(self, pause, a_payload, a_state, what):
        r = cuts.concurrent_after_fault(LAB, pause=pause, a_payload=a_payload)
        setup, found = self.q6_findings(r, pause, a_state, what)
        if setup:
            self.fail(f"{self.Q6_SETUP}: " + "; ".join(setup))
        if found:
            self.fail(" | ".join(found))

    def test_q6a_concurrent_at_authorize(self):
        self.q6("BQ", cuts.NEW, cuts.STATE_NEW, "a fresh ADVANCE")

    def test_q6b_concurrent_at_sign(self):
        self.q6("BS", cuts.NEW, cuts.STATE_NEW, "a fresh ADVANCE")

    def test_q6c_replay_concurrent_at_sign(self):
        self.q6("BS", cuts.PREV, cuts.STATE_PREV, "an exact replay")

    def test_q6d_query_concurrent_at_sign(self):
        self.q6("BS", QUERY_A1, cuts.STATE_PREV, "a QUERY")

    def test_q7_repeated_failures(self):
        # Every directory sync fails from the fault on: the marker's own directory sync too, so
        # the marker file exists unsynced and stderr says so (review focus 3).
        q = self.faulted("q7", persist=True)
        problems = self.after_fault(q, lines=[cuts.quarantined_line("barrier"), cuts.NOT_PERSISTED_EIO])
        for name, payload, vid in (("replay", cuts.NEW, "A1"), ("fresh", rr.adv(3), "A1"), ("other_key", ADV_A2, "A2"),
                                   ("query", QUERY_A1, "A1")):
            if q.send(name, payload, vid) is not None:
                problems.append(f"{name} while the storage keeps failing: {q.raw[name]!r}")
        attempted = q.heal()
        if attempted != 0:
            problems.append(f"{attempted} directory syncs attempted while quarantined")
        for name, payload in (("fresh_healed", rr.adv(4)), ("query_healed", QUERY_A1)):
            if q.send(name, payload) is not None:
                problems.append(f"{name} after the storage recovers: {q.raw[name]!r}")
        if q.stderr() != [cuts.quarantined_line("barrier"), cuts.NOT_PERSISTED_EIO]:
            problems.append(f"stderr {q.stderr()!r}")
        if q.rows() != {"A1": cuts.STATE_NEW}:
            problems.append(f"written after the fault: {q.rows()}")
        self.violated("q7_repeated_failures", problems)
        q.check_R()

    def test_q8_restart_after_fault(self):
        q = self.faulted("q8")
        problems = self.after_fault(q)
        q.kill()
        refused = cuts.refused_start(LAB, "rust", q.cfg, q.marker)
        if refused != cuts.RESTART_REFUSED:
            problems.append(f"restart with the marker present: {refused!r}, not {cuts.RESTART_REFUSED!r}")
        if cuts.marker_reason(q.marker) != "barrier":
            problems.append(f"the refused start changed the marker: {cuts.marker_reason(q.marker)!r}")
        self.violated("q8_restart_after_fault", problems)
        # The operator: recovery validation, then the marker's removal; the witness is healthy.
        l1, l2 = dbview.logical(q.db), dbview.logical(q.db)
        self.assertEqual(l1["integrity_check"], ["ok"])
        self.assertEqual(l1, l2)
        q.marker.unlink()
        q.restart()
        for name, payload, want in (("ping", {"op": "PING"}, cuts.PING_LINE),
                                    ("query_restart", QUERY_A1, _receipt(cuts.STATE_NEW)),
                                    ("fresh_restart", rr.adv(3), _receipt(STATE_3)),
                                    ("query_after", QUERY_A1, _receipt(STATE_3))):
            if q.send(name, payload) != want:
                problems.append(f"after the operator's removal, {name}: {q.raw[name]!r}")
        if q.stderr() is not None or q.marker.exists():
            problems.append(f"the recovered witness is not healthy: stderr {q.stderr()!r}, marker {q.marker.exists()}")
        self.violated("q8_restart_after_fault", problems)
        q.check_R()


class TestKill(unittest.TestCase):
    def test_kill_with_open_connections(self):
        """Review Focus 5: SIGKILL with three connections mid-request (one inside COMMIT's first
        sync, two waiting for the store's lock). On restart no receipt names an uncommitted
        state, integrity_check is ok and service resumes; Rust recovers as the reference does."""
        got = {}
        for impl in ("python", "rust"):
            with self.subTest(impl=impl):
                k = cuts.kill_with_open_connections(impl, LAB)
                k.check_R()
                self.assertEqual(k.logical["integrity_check"], ["ok"])
                self.assertEqual(k.logical, k.logical2)
                self.assertEqual(k.state, {"A1": "previous", "A2": "absent"}, impl)
                self.assertEqual(k.open_at_kill, 3, f"{impl}: not three connections mid-request at the kill")
                for problem in k.resume_problems():
                    self.fail(f"{impl}: {problem}")
                got[impl] = k.outcome()
        cls, why = _account("kill_with_open_connections", *cuts.classify(got["python"], got["rust"]))
        self.assertEqual(cls, "exact", why)


# ----------------------------------------------------------------------------- recording


class TestRecorded(unittest.TestCase):
    def test_this_environment_is_recorded(self):
        rec = cuts.recorded()
        self.assertIn("storage", rec)
        st = rec["storage"]
        self.assertIn(st["primary"], st["environments"])
        self.assertIn(cuts.env_key(), st["environments"], f"no C/S reference outcomes for {cuts.env_key()}")
        env = st["environments"][cuts.env_key()]
        self.assertEqual(env["env"]["sqlite"], sqlite3.sqlite_version)
        self.assertEqual(env["accounting"]["N_unexpected"], 0)
        for s in ("S1", "S2", "S3", "S4", "S5", "S6"):
            self.assertTrue(any(k.split(".")[0] == s for k in env["cases"]), s)
        for c in ("C1", "C2", "C3", "C4", "C6", "C7", "C8", "C9", "C10", "C11"):
            self.assertIn(f"{c}:strace:{c}", env["cases"])
        self.assertTrue(any(k.startswith("C3.n:") for k in env["cases"]))
        self.assertTrue(any(k.startswith("C5.n:") for k in env["cases"]))
        self.assertIn("process crash only", st["limit"])
        rs = st["rust_sequence"]
        self.assertEqual((rs["synchronous"], rs["sqlite"]), ("EXTRA", "3.54.1"))
        self.assertIn("BARRIER", rs["windows"]["advance"])

    # M2.1 Task 3: the recording at f1a3329, before owner ruling D2, and its Rust-side changes.
    BASE = "f1a3329"
    BASE_SHA256 = "7f76878c76284a1645320d5339e3885dd50a07396a148d91bd7331768369df4f"
    REPLAY_BARRIER = ["barrier:openat(dir O_RDONLY|O_CLOEXEC)#1", "barrier:sync(dir)#1", "barrier:close(dir)#1"]

    @classmethod
    def before_d2(cls, rec):
        """The recording with exactly the D2 Rust-side changes undone: no `storage.rust_d2`, no
        `storage.rust_sequence.d2`, and the replay's BARRIER window back."""
        old = json.loads(json.dumps(rec))
        del old["storage"]["rust_d2"]
        rs = old["storage"]["rust_sequence"]
        del rs["d2"]
        rs["windows"]["replay"]["BARRIER"] = list(cls.REPLAY_BARRIER)
        return (json.dumps(old, indent=1) + "\n").encode("utf-8")

    def test_reference_keys_unchanged_since_f1a3329(self):
        """The reference keys are byte-identical to f1a3329's, and the Rust-side keys changed only
        as owner ruling D2 requires (docs/research/probes/witness-m2/m2_1_rust_recording_changes.out):
        undoing exactly those changes gives f1a3329's file byte for byte. The digest is pinned, so
        this holds without the commit (a shallow checkout); with it, `git show` is compared too."""
        text = rr.RECORDED.read_bytes()
        rec = json.loads(text)
        self.assertEqual((json.dumps(rec, indent=1) + "\n").encode("utf-8"), text, "the recording's own serialization")
        old = self.before_d2(rec)
        self.assertEqual(hashlib.sha256(old).hexdigest(), self.BASE_SHA256)
        git = subprocess.run(["git", "-C", str(REPO), "show",
                              f"{self.BASE}:verification/witness_m2/reference_outcomes.json"],
                             capture_output=True, check=False, stdin=subprocess.DEVNULL)
        if git.returncode == 0:
            self.assertEqual(git.stdout, old)
        else:
            print(f"\n{self.BASE} is not in this checkout: compared with the pinned digest only", file=sys.stderr)

    def test_rust_d2_recording_is_quarantine_only(self):
        """Every D2 override is a well-formed quarantine of an S case that Rust runs, on the
        D2 keys only (no other Rust difference from the reference is recorded)."""
        st = cuts.recorded()["storage"]
        d2 = st["rust_d2"]
        self.assertEqual(d2["keys"], list(cuts.D2_KEYS))
        primary = st["environments"][st["primary"]]["cases"]
        rust_names = {f"S4.{n}" for n in st["rust_sequence"]["S4"]} | set(primary)
        self.assertTrue(d2["cases"])
        for name, over in d2["cases"].items():
            with self.subTest(case=name):
                self.assertIn(name, rust_names)
                self.assertEqual(cuts.d2_problems(over), [])
                self.assertTrue(any(primary[name].get(k) != v for k, v in over.items()),
                                "an override that changes nothing")

    def test_recorded_receipts_name_committed_states(self):
        """R over the recording itself: every receipt the recorded client got is for a state the
        recorded recovery holds (or the prior one)."""
        for key, envd in cuts.recorded()["storage"]["environments"].items():
            for name, o in envd["cases"].items():
                with self.subTest(env=key, case=name):
                    cuts.check_recorded_R(name, o)


# ----------------------------------------------------------------------------- accounting


class TestAccounting(unittest.TestCase):
    def test_accounting(self):
        n = {k: len(v) for k, v in ACCOUNT.items()}
        total = sum(n.values())
        print(f"\nT9 parity: N_total={total} N_exact={n['exact']} N_accepted={n['accepted']} "
              f"N_unexpected={n['unexpected']}", file=sys.stderr)
        self.assertEqual(total, n["exact"] + n["accepted"] + n["unexpected"])
        self.assertEqual(n["unexpected"], 0, ACCOUNT["unexpected"])


class TestProcesses(unittest.TestCase):
    def test_no_leftover_processes(self):
        mine = str(RUN_ROOT)
        left = []
        for d in Path("/proc").iterdir():
            if not d.name.isdigit():
                continue
            try:
                argv = (d / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if any(mine.encode() in a for a in argv):
                left.append((d.name, [a.decode("utf-8", "replace") for a in argv if a]))
        self.assertEqual(left, [], "witness, strace or holder processes of this run are still alive")


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for case in (TestRControls, TestRecoveredControls, TestCutVerifyControls, TestSyncAuditControls,
                 TestClassifyControls, TestDriftControls, TestRecorded, TestTrace, TestCrashCuts, TestStorage,
                 TestSyncAudit, TestDurability, TestDurabilityPaths, TestQuarantine, TestKill,
                 TestAccounting, TestProcesses):
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


if __name__ == "__main__":
    unittest.main()

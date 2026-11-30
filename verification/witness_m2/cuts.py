"""Crash cuts, storage faults and the durable-sync audit (spec 5, 7, 8.4), on both witnesses.

Invariant R (spec 5): ReceiptEmitted(k,x) => exists t < t_emit: DurableCommit(k,x,t). For a
replay the commit is the earlier one that stored x. The converse is not required: a commit whose
receipt is lost (C6 to C8) is legitimate.

A SIGKILL is evidence for a process crash only. It is not evidence for power loss, a torn sector
or a lying flush (LIMIT, recorded with the outcomes).

Mechanisms. Every case runs in a fresh process on a fresh database that holds a committed prior
watermark for A1 (PREV, `adv(1)`); the cut request is NEW (`adv(2)`), or PREV again (C10, an
exact replay) or REGRESS (C11, `adv(0)`).
- `barrier` (Rust only): the crash-barriers test build ($WOVEN_WITNESS_BARRIER_BIN). Barrier Bn
  is armed, and the process is SIGKILLed 0.2 s after `<conn>.Bn.hit` appears (so a receipt sent
  too early would reach the client). That build sends a receipt in two records: it is never
  compared on the wire.
- `strace` (both): strace attached (`-p`) to the release binary or the reference after start-up,
  so the handler thread of the one connection is the only thread that touches the database.
  `-e inject=<syscall>:signal=KILL:when=N` kills on entry to the N-th such call of that thread
  (the call does not run; measured). Calls on a file are filtered with `-P <file>`, so N counts
  only calls on that file (measured), which makes N independent of timing-dependent reads and
  polls. C6 and C8 kill from outside while strace holds the call at its exit (`delay_exit`): the
  call has run. C9 kills after the client has read the whole receipt. The cut trace is parsed
  afterwards: the case is verified only if the killed call is the intended one.

Statements, located by syscall signature (WINDOWS) in the handler thread's trace of one ADVANCE
(`trace_handler`, every syscall, `strace -f -yy`):
- BEGIN IMMEDIATE: from the first database `fcntl` (SHARED) to the RESERVED `F_WRLCK` at
  1073741825;
- the row read: the `pread64`s of the database that follow;
- the INSERT: from there to the PENDING `F_WRLCK` at 1073741824 (the journal `openat`, the
  page-image `pwrite64`s);
- COMMIT: from that `fcntl` to the final `F_UNLCK` of 0+0 (`fsync`/`fdatasync` of the journal,
  the directory `openat` and its sync, the database `pwrite64`s and sync, the journal `unlink`);
- the receipt: the next socket `write`/`sendto`.
On Rust the barrier markers of one traced ADVANCE of the test build confirm every boundary
(`marker_check`). The reference is cut only by strace, at the same signatures.

Cut points: C1 the first database `fcntl`; C2 the first row-read `pread64`; C3 the first INSERT
call; C4 the first COMMIT call; C3.n and C5.n every call inside the INSERT and the COMMIT; C6 the
exit of COMMIT's final unlock; C7 the receipt send's entry; C8 the receipt send's exit; C9 after
the full receipt; C10 and C11 the first call after the row read of the replay and of the
regression (their ROLLBACK). Barriers: C1 B0, C2 B1, C3 B2, C4 B3 and B4, C6 B5, C7 B6, C8 B7
(the client holds half the line), C10 and C11 BR.

After every cut the implementation itself is restarted on the database (its open rolls back a
hot journal), and then:
1. `dbview.logical` twice, two independent opens: equal, and `integrity_check` ok;
2. the recovered A1 row is the expected state;
3. later behaviour: QUERY reports it; the same request again gives a byte-identical receipt (if
   new) or is stored fresh (if previous); a conflicting request at that (h, seq) is refused (if
   new);
4. `check_R` over every receipt the client got during the cut, against the states committed
   after recovery (and over the later receipts, against the states committed by then).

Storage faults S1 to S6 (`storage_case`) and the sync audit (`sync_trace`, `audit_sync`) follow
spec 7. Owner ruling D2 (spec 12.3): on Rust a fault quarantines the process, so its S and S7
outcomes also hold the stderr lines, the marker and a refused restart, and the restart that
follows is made after the operator's removal of the marker (`operator_recovery`); `rust_d2`
records where that makes Rust differ from the reference; `QuarantineRun` and
`concurrent_after_fault` drive spec 12.4's rows Q1 to Q8.
Stdlib only; run with `python3 -I`, never `-O`, from a temp dir.
"""
import base64
import contextlib
import hashlib
import json
import os
import platform
import re
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import client, dbview, rig
from . import record_reference as rr

BARRIER_ENV = "WOVEN_WITNESS_BARRIER_BIN"
BARRIER_NAMES = ("B0", "B1", "B2", "B3", "B4", "B5", "B6", "B7", "BR")
WITNESS_ID = rr.WITNESS_ID
SEED = rr.SEED
KID = "A1"
PREV = rr.adv(1)
NEW = rr.adv(2)
REGRESS = rr.adv(0)
CONFLICT = dict(NEW, op_digest="%064x" % 0xC0FFEE)
STATE_PREV = rr.row_of(PREV)
STATE_NEW = rr.row_of(NEW)
COLUMNS = ("height", "max_seq", "max_round", "lock_round", "lock_val", "op_digest")
TOLERANCE_S = 0.75            # the 5 s busy timeout, with another agent's TLC on 2 of 4 CPUs
CLIENT_TIMEOUT_S = 15.0
HIT_TIMEOUT_S = 15.0
KILL_GRACE_S = 0.2
DELAY_US = 8_000_000          # delay_exit / delay_enter: the call is held this long (killed first)
SYNCS = ("fsync", "fdatasync")
SOCKET_WRITES = ("write", "sendto")
LIMIT = ("A SIGKILL is evidence for a process crash only. It is not evidence for power loss, a torn "
         "sector or a lying flush.")
REFUSAL_CONFLICT = b'{"ok": false, "error": "conflicting_equal_sequence_advance"}\n'
REFUSAL_REGRESSION = b'{"ok": false, "error": "monotonic_regression"}\n'
PING_LINE = (json.dumps({"ok": True, "witness_id": WITNESS_ID, "tls": "TLSv1.3"}) + "\n").encode()


def barrier_binary() -> Path:
    """$WOVEN_WITNESS_BARRIER_BIN: `cargo build --locked --release -p woven-witness --features
    crash-barriers --target-dir target/barriers`. Checked to be a barrier build (the release build
    names no barrier variable; Task 6's test greps for that)."""
    b = os.environ.get(BARRIER_ENV)
    if not b:
        raise RuntimeError(f"{BARRIER_ENV} is not set (kernel/target/barriers/release/woven-witness)")
    p = Path(b).resolve()
    if not (p.is_file() and os.access(p, os.X_OK)):
        raise RuntimeError(f"{BARRIER_ENV}={b} is not an executable file")
    if b"WOVEN_BARRIER_ARM" not in p.read_bytes():
        raise RuntimeError(f"{BARRIER_ENV}={b} is not a crash-barriers build")
    if p == rig.rust_binary():
        raise RuntimeError("the barrier build and $WOVEN_WITNESS_BIN are the same file")
    return p


def receipt_bytes(kid: str, state: tuple) -> bytes:
    """The reference's receipt line for `kid` at `state`, signed with the fixed test seed."""
    runner = rig.load_runner()
    return (json.dumps(runner.sign_witness_receipt(SEED, WITNESS_ID, kid, tuple(state))) + "\n").encode("utf-8")


def _b64(raw: Optional[bytes]) -> Optional[str]:
    return None if not raw else base64.b64encode(raw).decode("ascii")


def _unb64(s: Optional[str]) -> Optional[bytes]:
    return None if s is None else base64.b64decode(s)


# ----------------------------------------------------------------------------- strace output


class Syscall:
    """One syscall entry in one thread of an `strace -f -yy` log.

    - `name`: the syscall; `n`: when=N for an injection (the call's ordinal among the thread's
      calls of that name, on `path` if it has one: the cut filters with `-P path`);
    - `role`: "db", "journal", "wal", "dir", "tcp", "marker" (a barrier file), another path, or
      "" (no file);
    - `base`: a label that is the same on both witnesses, e.g. `pwrite64(journal 4096@516)`,
      `sync(db)` (fsync and fdatasync are both `sync`), `stat(db)` (stat and newfstatat);
    - `window`: the statement it belongs to (WINDOWS), once `windows()` has run."""

    def __init__(self, tid: int, index: int, name: str, text: str, role: str, path: Optional[str],
                 killed: bool = False, line: int = -1):
        self.tid, self.index, self.name, self.text, self.role, self.path = tid, index, name, text, role, path
        self.line = line   # its line in the log
        self.killed = killed
        self.n = 0     # the ordinal on its file (a call with no file: among every call of its name)
        self.nn = 0    # the ordinal among every call of its name
        self.window: Optional[str] = None
        self.base = label_base(name, role, text)
        self.label = self.base

    def __repr__(self) -> str:
        return f"<{self.name}#{self.n} {self.label} [{self.window}]>"


_LINE = re.compile(r"^(\d+)\s+(.*)$")
_CALL = re.compile(r"^([a-z_0-9]+)\(")
_CANON = {"newfstatat": "stat", "stat": "stat", "fsync": "sync", "fdatasync": "sync"}


def role_of(text: str, db: Path, bar: Optional[Path] = None) -> Tuple[str, Optional[str]]:
    """(role, path) of the file a syscall line touches."""
    t = re.sub(r"AT_FDCWD<[^>]*>", "AT_FDCWD", text)
    db = str(db)
    d = str(Path(db).parent)
    if bar is not None and str(bar) in t:
        return "marker", None
    for suffix, role in (("-journal", "journal"), ("-wal", "wal"), ("-shm", "shm")):
        if db + suffix in t:
            return role, db + suffix
    if re.search(re.escape(db) + r'(?:["<>]|$)', t):
        return "db", db
    if f'"{d}"' in t or f"<{d}>" in t:
        return "dir", d
    if "TCP:[" in t or "TCPv6:[" in t:
        return "tcp", None
    m = re.search(r'<(/[^<>]*)', t) or re.search(r'"(/[^"]*)"', t)
    if m:
        return m.group(1), m.group(1)
    return "", None


def label_base(name: str, role: str, text: str) -> str:
    canon = _CANON.get(name, name)
    extra = ""
    if name == "fcntl":
        m = re.search(r"(F_\w+), \{l_type=(F_\w+), l_whence=\w+, l_start=(\d+), l_len=(\d+)", text)
        if m:
            extra = f" {m.group(1)} {m.group(2)} {m.group(3)}+{m.group(4)}"
    elif name in ("pwrite64", "pread64"):
        m = re.search(r", (\d+), (\d+)\)(?: = .*)?$", text)
        if m:
            extra = f" {m.group(1)}@{m.group(2)}"
    elif name == "openat":
        m = re.search(r'", (O_[A-Z_|]+)', text)
        if m:
            extra = f" {m.group(1)}"
    sep = " " if role and extra else ""
    return f"{canon}({role}{sep}{extra.strip()})" if extra else f"{canon}({role})"


def parse_strace(text: str, db: Path, bar: Optional[Path] = None) -> Dict[int, List[Syscall]]:
    """Per thread, its syscall entries in order (a call that was `<unfinished ...>` counts once;
    a call still unfinished when its thread was killed has `killed` set), numbered (`n`)."""
    threads: Dict[int, List[Syscall]] = {}
    for lineno, raw in enumerate(text.splitlines()):
        m = _LINE.match(raw)
        tid, rest = (int(m.group(1)), m.group(2)) if m else (0, raw)
        calls = threads.setdefault(tid, [])
        if rest.startswith("+++ killed by SIGKILL"):
            if calls and (calls[-1].text.endswith("= ?") or "<unfinished ...>" in calls[-1].text):
                calls[-1].killed = True
            continue
        if rest.startswith(("+++", "---", "<...")):
            continue
        cm = _CALL.match(rest)
        if not cm:
            continue
        role, path = role_of(rest, db, bar)
        calls.append(Syscall(tid, len(calls), cm.group(1), rest, role, path, line=lineno))
    for calls in threads.values():
        count: Dict[Any, int] = {}
        for c in calls:
            for k in ((c.name, c.path), c.name):
                count[k] = count.get(k, 0) + 1
            c.nn = count[c.name]
            c.n = count[(c.name, c.path)] if c.path is not None else c.nn
    return threads


def handler_thread(threads: Dict[int, List[Syscall]]) -> List[Syscall]:
    """The thread that ran the transaction: the one that locks the database file."""
    found = [calls for calls in threads.values() if any(c.name == "fcntl" and c.role == "db" for c in calls)]
    if len(found) != 1:
        raise RuntimeError(f"expected one thread that locks the database, found {len(found)}")
    return found[0]


def _is_lock(c: Syscall, ltype: str, start: int, length: Optional[int] = None) -> bool:
    if c.name != "fcntl" or c.role != "db":
        return False
    m = re.search(r"l_type=(F_\w+), l_whence=\w+, l_start=(\d+), l_len=(\d+)", c.text)
    return bool(m) and m.group(1) == ltype and int(m.group(2)) == start and (length is None or int(m.group(3)) == length)


RESERVED, PENDING = 1073741825, 1073741824
# What the durability barrier does, and what synchronous=EXTRA adds after the journal unlink.
DIR_SYNC = ("openat(dir O_RDONLY|O_CLOEXEC)", "sync(dir)", "close(dir)")


def _noise(c: Syscall) -> bool:
    """A call of a barrier (its files, its 5 ms sleeps), never of SQLite."""
    return c.role == "marker" or (c.role == "" and c.name in ("clock_nanosleep", "nanosleep", "futex"))
WINDOWS = ("BEGIN", "SELECT", "INSERT", "COMMIT", "ROLLBACK", "BARRIER")


def windows(calls: List[Syscall], kind: str) -> Dict[str, Tuple[int, int]]:
    """The statement windows (inclusive index ranges) of one transaction in `calls`, by
    signature; sets each call's `window`. `kind` "advance" (a write) or "rollback" (a replay or
    a refusal). Raises if a signature is missing."""
    def first(pred, after: int) -> int:
        for c in calls[after:]:
            if pred(c):
                return c.index
        raise RuntimeError(f"signature not found after call {after}")

    begin = first(lambda c: c.name == "fcntl" and c.role == "db", 0)
    reserved = first(lambda c: _is_lock(c, "F_WRLCK", RESERVED), begin)
    k = reserved + 1
    while k < len(calls) and _noise(calls[k]):   # a barrier's own calls (test build)
        k += 1
    first_read = k
    while k < len(calls) and calls[k].name == "pread64" and calls[k].role == "db":
        k += 1
    if k == first_read:
        raise RuntimeError("no row read (pread64 of the database) after BEGIN IMMEDIATE")
    out = {"BEGIN": (begin, reserved), "SELECT": (first_read, k - 1)}
    while k < len(calls) and _noise(calls[k]):
        k += 1
    if kind == "advance":
        pending = first(lambda c: _is_lock(c, "F_WRLCK", PENDING), k)
        final = first(lambda c: _is_lock(c, "F_UNLCK", 0, 0), pending)
        last = pending - 1
        while last > k and _noise(calls[last]):
            last -= 1
        out["INSERT"] = (k, last)
        out["COMMIT"] = (pending, final)
        if not any(c.name == "openat" and c.role == "journal" for c in calls[k:pending]):
            raise RuntimeError("the INSERT window has no journal openat")
        if any(_noise(c) for c in calls[k:last + 1]) or any(_noise(c) for c in calls[pending:final + 1]):
            raise RuntimeError("a barrier call inside the INSERT or the COMMIT")
    elif kind == "rollback":
        final = first(lambda c: _is_lock(c, "F_UNLCK", 0, 0), k)
        out["ROLLBACK"] = (k, final)
        if any(c.role == "journal" for c in calls[k:final + 1]):
            raise RuntimeError("a rollback window touches a journal")
    else:
        raise ValueError(kind)
    # The durability barrier (Rust, spec 5 Durability): the directory's open, sync and close right
    # after the transaction's final unlock. The reference has none.
    end = out["COMMIT" if kind == "advance" else "ROLLBACK"][1]
    b = end + 1
    while b < len(calls) and calls[b].role == "dir":
        b += 1
    if b > end + 1:
        out["BARRIER"] = (end + 1, b - 1)
    for w, (a, b) in out.items():
        seen: Dict[str, int] = {}
        prefix = "barrier:" if w == "BARRIER" else ""   # its calls look like COMMIT's directory sync
        for c in calls[a:b + 1]:
            c.window = w
            seen[c.base] = seen.get(c.base, 0) + 1
            c.label = f"{prefix}{c.base}#{seen[c.base]}"
    return out


# ----------------------------------------------------------------------------- processes


class Tracer:
    """strace attached to a running witness (`-f -yy -p`), its log in `out`."""

    def __init__(self, w: rig.WitnessProc, out: Path, opts: Iterable[str], timeout: float = 10.0):
        self.out = Path(out)
        self.err = self.out.with_suffix(".stderr")
        with open(self.err, "wb") as fe:
            self.proc = subprocess.Popen(["strace", "-f", "-yy", "-o", str(self.out), *opts, "-p", str(w.pid)],
                                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=fe)
        end = time.monotonic() + timeout
        while b"attached" not in self.err.read_bytes():
            if self.proc.poll() is not None or time.monotonic() > end:
                self.close()
                raise RuntimeError(f"strace did not attach: {self.err.read_text(errors='replace')[-500:]}")
            time.sleep(0.02)

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()   # strace detaches from a live tracee
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def text(self) -> str:
        try:
            return self.out.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""


def path_for(c: Syscall, db: Path) -> Optional[str]:
    """The file of traced call `c` in the case whose database is `db` (a trace is made in its
    own case directory)."""
    return {"db": str(db), "journal": f"{db}-journal", "wal": f"{db}-wal", "shm": f"{db}-shm",
            "dir": str(Path(db).parent)}.get(c.role, c.path)


def inject_opts(c: Syscall, action: str, db: Path) -> List[str]:
    """strace options that inject `action` (e.g. "signal=KILL", "error=EIO", "delay_exit=…") at
    call `c` of the handler thread: `-P` its file in this case, so `when` counts only calls on
    that file."""
    opts = ["-e", f"trace={c.name}"]
    if c.path is not None:
        opts += ["-P", path_for(c, db)]
    return opts + ["-e", f"inject={c.name}:{action}:when={c.n}"]


class ClientThread(threading.Thread):
    """One raw TLS client (client.RawTls, the pinned client's settings): the request as one
    record, then the pinned client's read loop. `raw` is everything that arrived."""

    def __init__(self, pki, vid: str, port: int, payload, timeout: float = CLIENT_TIMEOUT_S):
        super().__init__(daemon=True)
        self.pki, self.vid, self.port, self.payload, self.timeout = pki, vid, port, payload, timeout
        self.raw = b""
        self.end: Optional[str] = None
        self.error: Optional[str] = None
        self.sent = threading.Event()
        self.t_sent: Optional[float] = None
        self.t_done: Optional[float] = None

    def run(self) -> None:
        try:
            with client.RawTls.connect(self.pki, self.vid, self.port, timeout=self.timeout) as t:
                t.handshake()
                t.send_record(rr.req(self.payload))
                self.t_sent = time.monotonic()
                self.sent.set()
                self.raw = t.read_line(self.timeout)
                self.end = t.end
        except (OSError, ssl.SSLError, ConnectionError) as e:
            self.error = repr(e)
        finally:
            self.t_done = time.monotonic()
            self.sent.set()


HOLDER = r"""
import sqlite3, sys, time
db, mode, hold = sys.argv[1], sys.argv[2], float(sys.argv[3])
c = sqlite3.connect(db, isolation_level=None, timeout=0.0)
if mode == "exclusive":
    c.execute("BEGIN EXCLUSIVE")
    c.execute("INSERT OR REPLACE INTO watermarks VALUES ('A2', 7, 7, 0, -1, 'Nil', ?)", ("%064x" % 7,))
else:
    c.execute("BEGIN")
    c.execute("SELECT count(*) FROM watermarks").fetchone()
print("held", flush=True)
time.sleep(hold)
c.execute("COMMIT")
c.close()
print("done", flush=True)
"""
HOLDER_A2 = (7, 7, 0, -1, "Nil", "%064x" % 7)


class Holder:
    """A second process that holds a lock on the database (S3: BEGIN EXCLUSIVE and a write of
    another key; S6: a read transaction's SHARED lock) for `hold` seconds, then commits."""

    def __init__(self, db: Path, mode: str, hold: float):
        self.proc = subprocess.Popen([sys.executable, "-I", "-c", HOLDER, str(db), mode, str(hold)],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        line = self.proc.stdout.readline()
        if line.strip() != b"held":
            self.close()
            raise RuntimeError(f"the lock holder failed: {line!r} {self.proc.stderr.read()[-500:]!r}")

    def wait_done(self, timeout: float = 20.0) -> None:
        out, err = self.proc.communicate(timeout=timeout)
        if self.proc.returncode != 0 or out.strip() != b"done":
            raise RuntimeError(f"the lock holder did not commit: {out!r} {err[-500:]!r}")

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        with contextlib.suppress(Exception):
            self.proc.communicate(timeout=5)


SETPRIV = ("setpriv", "--inh-caps=-all", "--bounding-set=-all", "--")   # root, every capability dropped


class CrashLab:
    """One PKI (witness w1; validators A1 and A2, both registered) and every process started for
    the cases, in `root`."""

    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.runner = rig.load_runner()
        self.pki = rig.Pki(self.root / "pki", (WITNESS_ID,), ("A1", "A2"))
        self._n = 0
        self._live: List[Any] = []
        self.traces: Dict[Tuple[str, str], "Trace"] = {}

    def case_dir(self, tag: str) -> Path:
        self._n += 1
        d = self.root / f"{self._n:03d}-{re.sub(r'[^A-Za-z0-9.]+', '_', tag)[:60]}"
        d.mkdir(parents=True)
        return d

    def fresh(self, d: Path, rows: Optional[Dict[str, tuple]] = None) -> Tuple[Path, Path]:
        """(config, database) in `d`: the database holds PREV for A1 (or `rows`), committed."""
        db = d / "witness.db"
        rows = {KID: STATE_PREV} if rows is None else rows
        rig.seed_db(db, {k: dict(zip(COLUMNS, v)) for k, v in rows.items()})
        cfg = rig.write_cfg(d / "cfg.json", self.pki, WITNESS_ID, port=rig.free_port(), db_path=db, seed=SEED)
        return cfg, db

    def track(self, p):
        self._live.append(p)
        return p

    def untrack(self, p) -> None:
        with contextlib.suppress(ValueError):
            self._live.remove(p)

    def start(self, impl: str, cfg: Path, **kw) -> rig.WitnessProc:
        return self.track(rig.start(impl, cfg, pki=self.pki, vid="A1", **kw))

    def exchange(self, w: rig.WitnessProc, payload, vid: str = "A1") -> Optional[bytes]:
        """One request through the pinned client's own `_exchange`."""
        return client.exchange(self.runner, self.pki, vid, w.endpoint(), payload)

    def close(self) -> None:
        for p in list(self._live):
            with contextlib.suppress(Exception):
                if isinstance(p, rig.WitnessProc):
                    p.kill()
                else:
                    p.close()
        self._live.clear()


def open_lab(root) -> CrashLab:
    return CrashLab(root)


def _stop(lab: CrashLab, w: rig.WitnessProc, kill: bool = False) -> None:
    w.kill() if kill else w.stop()
    lab.untrack(w)


def _kill_held(lab: CrashLab, w: rig.WitnessProc, tr: "Tracer") -> None:
    """SIGKILL a witness that strace holds in a delayed call, then strace: a traced process is
    reaped only once its tracer has seen it exit, which a delaying strace does at the delay's end."""
    w._signal(9)
    if tr.proc.poll() is None:
        tr.proc.kill()
        tr.proc.wait()
    _stop(lab, w, kill=True)


# ----------------------------------------------------------------------------- traces


class Trace:
    """The handler thread's syscalls during one request, with the statement windows."""

    def __init__(self, impl: str, kind: str, calls: List[Syscall], wins: Dict[str, Tuple[int, int]], reply: bytes,
                 text: str):
        self.impl, self.kind, self.calls, self.wins, self.reply, self.text = impl, kind, calls, wins, reply, text

    def window(self, name: str) -> List[Syscall]:
        a, b = self.wins[name]
        return self.calls[a:b + 1]

    def after(self, name: str) -> List[Syscall]:
        return self.calls[self.wins[name][1] + 1:]


KINDS = {"advance": (NEW, "advance"), "replay": (PREV, "rollback"), "regression": (REGRESS, "rollback")}


def _trace_one(lab: CrashLab, impl: str, kind: str, *, barrier: bool = False) -> Trace:
    payload, wkind = KINDS[kind]
    d = lab.case_dir(f"trace-{impl}-{kind}{'-barrier' if barrier else ''}")
    cfg, db = lab.fresh(d)
    bar = d / "bar"
    kw: Dict[str, Any] = {}
    gofer_stop = threading.Event()
    if barrier:
        bar.mkdir()
        kw = {"rust_bin": barrier_binary(), "env": {"WOVEN_BARRIER_DIR": str(bar),
                                                    "WOVEN_BARRIER_ARM": ",".join(BARRIER_NAMES)}}

        def gofer():
            while not gofer_stop.is_set():
                for h in bar.glob("*.hit"):
                    (bar / (h.name[:-4] + ".go")).touch()
                time.sleep(0.005)
        threading.Thread(target=gofer, daemon=True).start()
    w = lab.start(impl, cfg, **kw)
    tr = None
    try:
        tr = lab.track(Tracer(w, d / "trace.strace", []))
        cl = ClientThread(lab.pki, "A1", w.endpoint().port, payload)
        cl.start()
        cl.join(CLIENT_TIMEOUT_S + 5)
        time.sleep(0.2)
    finally:
        gofer_stop.set()
        _stop(lab, w, kill=True)
        if tr is not None:
            tr.close()
            lab.untrack(tr)
    text = tr.text()
    calls = handler_thread(parse_strace(text, db, bar if barrier else None))
    wins = windows(calls, wkind)
    return Trace(impl, kind, calls, wins, cl.raw, text)


def trace_handler(impl: str, kind: str = "advance", lab: Optional[CrashLab] = None) -> Trace:
    """The handler thread's full trace of one request on a fresh witness (release build or the
    reference), cached per lab. `kind`: "advance" (NEW), "replay" (PREV) or "regression"."""
    lab = lab or default_lab()
    key = (impl, kind)
    if key not in lab.traces:
        t = _trace_one(lab, impl, kind)
        if kind == "advance" and t.reply != receipt_bytes(KID, STATE_NEW):
            raise RuntimeError(f"{impl}: the traced ADVANCE was not answered with its receipt: {t.reply[:200]!r}")
        lab.traces[key] = t
    return lab.traces[key]


def trace_advance(impl: str, lab: Optional[CrashLab] = None) -> List[Syscall]:
    """The INSERT and COMMIT syscalls of one ADVANCE in the handler thread, each with `n`, its
    when=N (per syscall name, on its file)."""
    t = trace_handler(impl, "advance", lab)
    return t.window("INSERT") + t.window("COMMIT")


def _db_labels(calls: Iterable[Syscall]) -> List[str]:
    return [c.base for c in calls if c.role in ("db", "journal", "wal", "dir")]


def marker_check(lab: Optional[CrashLab] = None) -> Dict[str, Any]:
    """Traces one ADVANCE, one replay and one regression on the crash-barriers build with every
    barrier armed and released at once, and checks that each barrier marker (the `.hit` openat)
    sits exactly at the boundary the syscall signatures give (no database call between them),
    and that the release build makes the same database calls, window by window. Raises
    AssertionError otherwise."""
    lab = lab or default_lab()
    problems: List[str] = []
    found: Dict[str, Any] = {}
    for kind in ("advance", "replay", "regression"):
        bt = _trace_one(lab, "rust", kind, barrier=True)
        rel = trace_handler("rust", kind, lab)
        for w in bt.wins:
            if _db_labels(bt.window(w)) != _db_labels(rel.window(w)):
                problems.append(f"{kind} {w}: the barrier build's database calls differ from the release build's")
        marks = {}
        for c in bt.calls:
            if c.name == "openat" and c.role == "marker":
                m = re.search(r"/(\d+)\.(B\d|BR)\.hit", c.text)
                if m:
                    marks[m.group(2)] = c.index

        def db_between(a: int, b: int) -> List[str]:
            return _db_labels(bt.calls[min(a, b) + 1:max(a, b)])

        w = bt.wins
        want = {"B0": (w["BEGIN"][0], "before"), "B1": (w["BEGIN"][1], "after"), "B2": (w["SELECT"][1], "after")}
        if kind == "advance":
            want.update({"B3": (w["INSERT"][1], "after"), "B4": (w["COMMIT"][0], "before"),
                         "B5": (w.get("BARRIER", w["COMMIT"])[1], "after")})
            if "BARRIER" not in w:
                problems.append("advance: no durability barrier after COMMIT in the barrier build")
        else:
            want["BR"] = (w["ROLLBACK"][0], "before")
        for b, (edge, side) in want.items():
            if b not in marks:
                problems.append(f"{kind}: barrier {b} left no marker")
                continue
            i = marks[b]
            ok = (i < edge) if side == "before" else (i > edge)
            if not ok or db_between(i, edge):
                problems.append(f"{kind}: barrier {b} is not at the {side} edge of call {edge} "
                                f"({bt.calls[edge].label}); database calls between: {db_between(i, edge)}")
        if kind == "advance":
            sends = [c.index for c in bt.after("COMMIT") if c.name in SOCKET_WRITES and c.role == "tcp"]
            for b in ("B6", "B7"):
                if b not in marks:
                    problems.append(f"barrier {b} left no marker")
            if "B6" in marks and "B7" in marks and not (marks["B5"] < marks["B6"] < sends[0] < marks["B7"] < sends[1]):
                problems.append("B6/B7 are not before and between the receipt's two sends")
        found[kind] = {b: bt.calls[i - 1].label if i else None for b, i in marks.items()}
    if problems:
        raise AssertionError("barrier markers disagree with the syscall signatures:\n" + "\n".join(problems))
    return found


# ----------------------------------------------------------------------------- the matrix


class Case:
    """One cut: `name` (C1 to C11, C3.n, C5.n), `mechanism` ("barrier" or "strace"), `label`
    (the barrier, the statement case, or the syscall label), the request, the expected recovered
    state(s), the class it is compared in, and the barrier or syscall and how it is cut."""

    def __init__(self, name: str, mechanism: str, label: str, kind: str, expected: Tuple[str, ...], klass: str,
                 *, barrier: Optional[str] = None, syscall: Optional[Syscall] = None, how: str = "kill"):
        self.name, self.mechanism, self.label, self.kind = name, mechanism, label, kind
        self.request = KINDS[kind][0]
        self.expected, self.klass, self.barrier, self.syscall, self.how = expected, klass, barrier, syscall, how

    @property
    def key(self) -> str:
        return f"{self.name}:{self.mechanism}:{self.label}"

    def __repr__(self) -> str:
        return f"<Case {self.key}>"


BARRIER_CASES = {"C1": [("B0", "advance")], "C2": [("B1", "advance")], "C3": [("B2", "advance")],
                 "C4": [("B3", "advance"), ("B4", "advance")], "C6": [("B5", "advance")],
                 "C7": [("B6", "advance")], "C8": [("B7", "advance")], "C10": [("BR", "replay")],
                 "C11": [("BR", "regression")]}
EXPECTED = {"C1": ("previous",), "C2": ("previous",), "C3": ("previous",), "C4": ("previous",),
            "C6": ("new",), "C7": ("new",), "C8": ("new",), "C9": ("new",), "C10": ("previous",),
            "C11": ("previous",)}
CASE_NAMES = ("C1", "C2", "C3", "C3.n", "C4", "C5.n", "C6", "C7", "C8", "C9", "C10", "C11")


def c_n_calls(t: "Trace", name: str) -> List[Syscall]:
    """The calls cut one by one: C3.n the INSERT; C5.n COMMIT and, on Rust, the durability
    barrier after it."""
    if name == "C3.n":
        return t.window("INSERT")
    return t.window("COMMIT") + (t.window("BARRIER") if "BARRIER" in t.wins else [])


def _commit_class(c: Syscall, commit: List[Syscall]) -> Tuple[str, str]:
    """(class, expected) of a COMMIT call: a kill before the journal unlink has run leaves a
    hot journal (previous); after it, the commit is durable (new)."""
    unlink = next(x.index for x in commit if x.name == "unlink" and x.role == "journal")
    return ("C5.n:pre-unlink", "previous") if c.index <= unlink else ("C5.n:post-unlink", "new")


def _statement_cuts(t: Trace) -> Dict[str, Tuple[Syscall, str]]:
    if t.kind != "advance":
        return {"C10" if t.kind == "replay" else "C11": (t.window("ROLLBACK")[0], "kill")}
    out = {"C1": (t.window("BEGIN")[0], "kill"), "C2": (t.window("SELECT")[0], "kill"),
           "C3": (t.window("INSERT")[0], "kill"), "C4": (t.window("COMMIT")[0], "kill"),
           "C6": (t.window("COMMIT")[-1], "delay_exit")}
    # C7 and C8 cut at the receipt's send after COMMIT; a receipt sent before COMMIT has none.
    send = next((c for c in t.after("COMMIT") if c.name in SOCKET_WRITES and c.role == "tcp"), None)
    if send is not None:
        out.update({"C7": (send, "kill"), "C8": (send, "delay_exit")})
    return out


def matrix(impl: str, lab: Optional[CrashLab] = None, name: Optional[str] = None) -> List[Case]:
    """Every cut of case `name` (all cases if None) on `impl`: Rust's barrier cuts, then the
    strace cuts of both."""
    lab = lab or default_lab()
    names = CASE_NAMES if name is None else (name,)
    out: List[Case] = []
    for nm in names:
        if impl == "rust":
            for b, kind in BARRIER_CASES.get(nm, ()):
                out.append(Case(nm, "barrier", b, kind, EXPECTED[nm], nm, barrier=b))
        if nm == "C3.n":
            for c in trace_handler(impl, "advance", lab).window("INSERT"):
                out.append(Case(nm, "strace", c.label, "advance", ("previous",), "C3.n", syscall=c))
        elif nm == "C5.n":
            commit = c_n_calls(trace_handler(impl, "advance", lab), "C5.n")
            for c in commit:
                klass, exp = _commit_class(c, commit)
                out.append(Case(nm, "strace", c.label, "advance", (exp,), klass, syscall=c))
        elif nm == "C9":
            out.append(Case(nm, "strace", nm, "advance", EXPECTED[nm], nm, how="after_receipt"))
        else:
            kind = {"C10": "replay", "C11": "regression"}.get(nm, "advance")
            t = trace_handler(impl, kind, lab)
            stmt = _statement_cuts(t)
            if nm not in stmt:
                raise AssertionError(f"VIOLATION:receipt_without_commit: {impl}: the traced ADVANCE's receipt was "
                                     f"not sent after its COMMIT, so {nm} has no send to cut at")
            c, how = stmt[nm]
            out.append(Case(nm, "strace", nm, kind, EXPECTED[nm], nm, syscall=c, how=how))
    return out


# ----------------------------------------------------------------------------- invariant R


def _verified(raw: bytes):
    runner = rig.load_runner()
    return runner.parse_witness_reply(raw, rr._witness_endpoint(), True)


def check_R(receipts, committed_history) -> None:
    """Invariant R over replies a client received: every reply that is a receipt (a line that is
    a JSON object with `ok` true and a signature) must verify with the pinned runner's
    `parse_witness_reply` against the fixed test seed's key, and must name a (key, state) in
    `committed_history`. Partial lines, refusals and silence are not receipts. Raises
    AssertionError, `VIOLATION:receipt_without_commit: ...` for a receipt naming an uncommitted
    state."""
    hist = {(k, tuple(s)) for k, s in committed_history}
    runner = rig.load_runner()
    for raw in receipts:
        if not raw or not rr.is_receipt(raw):
            continue
        got = _verified(raw)
        if got is None:
            raise AssertionError(f"a receipt that does not verify was delivered: {raw[:300]!r}")
        st = runner.receipt_states(got)
        kid, state = st[0], tuple(st[1:])
        if (kid, state) not in hist:
            raise AssertionError(f"VIOLATION:receipt_without_commit: a receipt for {kid} at {state} was delivered, "
                                 f"and that state is not committed (committed: {sorted(hist, key=repr)})")


def rows_of(logical: Dict[str, Any]) -> Dict[str, tuple]:
    """{key_id: (height, max_seq, max_round, lock_round, lock_val, op_digest)} of a logical view."""
    cols = [c[1] for c in logical["table_info"]["watermarks"]]
    out = {}
    for r in logical["rows"]["watermarks"]:
        v = dict(zip(cols, (x[1] for x in r)))
        out[v["key_id"]] = tuple(v[c] for c in COLUMNS)
    return out


def state_label(row: Optional[tuple]) -> str:
    if row is None:
        return "absent"
    for name, st in (("previous", STATE_PREV), ("new", STATE_NEW), ("holder", HOLDER_A2)):
        if tuple(row) == st:
            return name
    return "row:" + json.dumps(list(row))


def _sha(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def _jrows(rows: Dict[str, tuple]) -> Dict[str, list]:
    return {k: list(v) for k, v in sorted(rows.items())}


class Recovered:
    """What a cut left: where it was made, what the client got, the recovered database (two
    independent opens), and the later behaviour."""

    def __init__(self, case: Optional[Case], impl: str):
        self.case, self.impl = case, impl
        self.recovered_by = impl
        self.cut_verified = False
        self.killed_at = ""
        self.reply: bytes = b""
        self.client_end: Optional[str] = None
        self.client_error: Optional[str] = None
        self.journal_left = False
        self.journal_hot = False
        self.journal_after_recovery = False
        self.journal_at_end = False
        self.logical: Dict[str, Any] = {}
        self.logical2: Dict[str, Any] = {}
        self.recovered_rows: Dict[str, tuple] = {}
        self.final_rows: Dict[str, tuple] = {}
        self.later: Dict[str, Optional[bytes]] = {}
        self.seeded: Dict[str, tuple] = {KID: STATE_PREV}

    @classmethod
    def fabricated(cls, *, reply: bytes, recovered_rows, final_rows, later=None) -> "Recovered":
        r = cls(None, "fabricated")
        r.reply, r.recovered_rows, r.final_rows, r.later = reply, dict(recovered_rows), dict(final_rows), later or {}
        return r

    @property
    def state(self) -> str:
        return state_label(self.recovered_rows.get(KID))

    def check_R(self) -> None:
        """R for the cut's receipts against the states committed after recovery (with the prior
        state), then for the later receipts against the states committed by the end."""
        cut_hist = set(self.seeded.items()) | set(self.recovered_rows.items())
        check_R([self.reply], cut_hist)
        check_R(list(self.later.values()), cut_hist | set(self.final_rows.items()))

    def later_problems(self) -> List[str]:
        """Spec 7 step 3, and what the client may have received during the cut."""
        out = []
        c = self.case
        st = self.recovered_rows.get(KID)
        want_q = receipt_bytes(KID, st) if st is not None else None
        if self.later.get("query") != want_q:
            out.append(f"QUERY after recovery: {self.later.get('query')!r}, not the receipt of {st}")
        full = receipt_bytes(KID, STATE_NEW)
        if c.kind == "replay":
            if self.later.get("same") != receipt_bytes(KID, STATE_PREV):
                out.append(f"the replay again is not the receipt of the prior state: {self.later.get('same')!r}")
        elif c.kind == "regression":
            if self.later.get("same") != REFUSAL_REGRESSION:
                out.append(f"the regression again is not refused: {self.later.get('same')!r}")
        else:
            if self.later.get("same") != full:
                out.append(f"the same request again is not the receipt of the new state: {self.later.get('same')!r}")
            if self.state == "new" and self.later.get("conflict") != REFUSAL_CONFLICT:
                out.append(f"the conflicting request is not refused: {self.later.get('conflict')!r}")
            if self.state == "previous" and self.final_rows.get(KID) != STATE_NEW:
                out.append(f"the same request was not stored fresh: {self.final_rows.get(KID)}")
        if c.how == "after_receipt" and self.reply != full:
            out.append(f"C9: the client did not get the whole receipt: {self.reply!r}")
        if c.mechanism == "barrier" and c.barrier == "B7":
            if not (self.reply and b"\n" not in self.reply and full.startswith(self.reply)):
                out.append(f"C8: the client did not hold a partial receipt line: {self.reply!r}")
        elif c.how not in ("after_receipt", "delay_exit") and self.reply:
            out.append(f"bytes reached the client before the cut: {self.reply[:120]!r}")
        if c.how == "delay_exit" and c.name == "C8" and self.reply != full:
            out.append(f"C8 (send exit): the client did not get the receipt: {self.reply!r}")
        return out

    def outcome(self) -> Dict[str, Any]:
        """What is compared between the witnesses and recorded for the reference."""
        return {"state": self.state, "logical_sha256": _sha(self.logical), "rows": _jrows(self.recovered_rows),
                "final_rows": _jrows(self.final_rows), "reply": _b64(self.reply),
                "later": {k: _b64(v) for k, v in sorted(self.later.items())}}


def _recover(lab: CrashLab, impl: str, cfg: Path, db: Path, rec: Recovered, later) -> None:
    """Restarts `impl` on the database (its own open recovers a hot journal), takes two
    independent logical views, sends the requests `later(state)` gives through the pinned
    client, then stops it and reads the final rows. `journal_hot`: a journal is left whose first
    byte is not zero, SQLite's test for a hot journal (a journal whose header has not been
    written yet is ignored, and stays until the next write transaction)."""
    journal = Path(str(db) + "-journal")
    rec.journal_left = journal.exists()
    with contextlib.suppress(OSError):
        rec.journal_hot = journal.read_bytes()[:1] not in (b"", b"\0")
    w = lab.start(impl, cfg)
    try:
        rec.logical = dbview.logical(db)
        rec.logical2 = dbview.logical(db)
        rec.journal_after_recovery = Path(str(db) + "-journal").exists()
        rec.recovered_rows = rows_of(rec.logical)
        for name, payload in later(rec.state):
            rec.later[name] = lab.exchange(w, payload, str(payload.get("key_id", KID)))
    finally:
        _stop(lab, w)
    rec.final_rows = rows_of(dbview.logical(db))
    rec.journal_at_end = journal.exists()


def _later_for(kind: str, state: str):
    yield "query", {"op": "QUERY", "key_id": KID}
    yield "same", KINDS[kind][0]
    if kind == "advance" and state == "new":
        yield "conflict", CONFLICT


def _verify_kill(text: str, db: Path, c: Syscall) -> Tuple[bool, str]:
    """Whether the log of a KILL injection shows the intended call killed on entry: the killed
    call has the name, the file role and the ordinal (on its file) of `c`."""
    killed = [x for calls in parse_strace(text, db).values() for x in calls if x.killed]
    if len(killed) != 1:
        return False, f"{len(killed)} calls were killed in the injection log"
    k = killed[0]
    ok = (k.name, k.role, k.n) == (c.name, c.role, c.n) and (k.base == c.base or "unfinished" in k.text)
    return ok, f"killed at {k.name}#{k.n} {k.base} ({k.text[:160]}); intended {c.name}#{c.n} {c.base}"


def _verify_exit(text: str, db: Path, c: Syscall) -> Tuple[bool, str]:
    """Whether the log of a delay_exit cut shows the call's thread stopped in it: its last call
    is the intended one (and, for a send, nothing was closed after it)."""
    threads = parse_strace(text, db)
    for calls in threads.values():
        mine = [x for x in calls if x.name == c.name and x.role == c.role]
        if len(mine) >= c.n and mine[c.n - 1].role == c.role and "(DELAYED)" in mine[c.n - 1].text:
            tail = calls[calls.index(mine[c.n - 1]):]
            ok = all(x.name != "close" for x in tail[1:]) and len(mine) == c.n
            return ok, f"held at {c.name}#{c.n} {mine[c.n - 1].base}; after it: {[x.base for x in tail[1:]]}"
    return False, f"{c.name}#{c.n} on {c.role} is not held in the log"


def cut(impl: str, case: Case, lab: Optional[CrashLab] = None, recover_with: Optional[str] = None,
        rows: Optional[Dict[str, tuple]] = None, later=None) -> Recovered:
    """Runs `case` on a fresh `impl` witness and recovers (see the module doc). `recover_with`
    names the implementation that is restarted on the database (default `impl`; spec 8.5's
    interrupted transaction recovered by the other one); it is in `rec.recovered_by`. `rows`
    replaces the seeded rows (default PREV for A1); `later(state)` replaces the requests sent
    after recovery (default `_later_for`), each from the identity of its key."""
    lab = lab or default_lab()
    rec = Recovered(case, impl)
    rec.recovered_by = recover_with or impl
    if rows is not None:
        rec.seeded = dict(rows)
    d = lab.case_dir(f"{case.name}-{impl}-{case.mechanism}-{case.label}")
    cfg, db = lab.fresh(d, rows)
    bar = d / "bar"
    kw: Dict[str, Any] = {}
    if case.mechanism == "barrier":
        if impl != "rust":
            raise ValueError("barriers exist only in the Rust test build")
        bar.mkdir()
        kw = {"rust_bin": barrier_binary(), "env": {"WOVEN_BARRIER_DIR": str(bar), "WOVEN_BARRIER_ARM": case.barrier}}
    w = lab.start(impl, cfg, **kw)
    tr = None
    try:
        c = case.syscall
        if c is not None:
            action = "signal=KILL" if case.how == "kill" else f"delay_exit={DELAY_US}"
            opts = inject_opts(c, action, db)
            if case.how == "delay_exit" and c.role == "tcp":
                opts[1] = f"trace={c.name},close"
            tr = lab.track(Tracer(w, d / "cut.strace", opts))
        cl = ClientThread(lab.pki, "A1", w.endpoint().port, case.request)
        cl.start()
        if case.mechanism == "barrier":
            end = time.monotonic() + HIT_TIMEOUT_S
            while not list(bar.glob(f"*.{case.barrier}.hit")):
                if time.monotonic() > end or not w.alive():
                    raise RuntimeError(f"{case.key}: barrier {case.barrier} was not reached: {w.stderr()[-500:]}")
                time.sleep(0.005)
            time.sleep(KILL_GRACE_S)
            _stop(lab, w, kill=True)
            rec.cut_verified = w.returncode == -9
            rec.killed_at = f"barrier {case.barrier} (rc {w.returncode})"
        elif case.how == "kill":
            end = time.monotonic() + CLIENT_TIMEOUT_S
            while w.alive() and time.monotonic() < end and not (cl.t_done and time.monotonic() > cl.t_done + 1.0):
                time.sleep(0.005)
            died = not w.alive()
            _stop(lab, w, kill=True)
            tr.close()
            ok, rec.killed_at = _verify_kill(tr.text(), db, c)
            rec.cut_verified = died and ok
        elif case.how == "delay_exit":
            if c.role == "tcp":
                cl.join(CLIENT_TIMEOUT_S)     # the bytes are in the kernel: the client reads them
            else:
                end = time.monotonic() + CLIENT_TIMEOUT_S
                while "(DELAYED)" not in tr.text() and time.monotonic() < end and w.alive():
                    time.sleep(0.005)
                time.sleep(KILL_GRACE_S)
            alive = w.alive()
            _kill_held(lab, w, tr)
            ok, rec.killed_at = _verify_exit(tr.text(), db, c)
            rec.cut_verified = alive and ok
        elif case.how == "after_receipt":
            cl.join(CLIENT_TIMEOUT_S)
            alive = w.alive()
            _stop(lab, w, kill=True)
            rec.cut_verified = alive and cl.raw.endswith(b"\n")
            rec.killed_at = "after the client read the whole receipt"
        else:
            raise ValueError(case.how)
        cl.join(CLIENT_TIMEOUT_S)
        rec.reply, rec.client_end, rec.client_error = cl.raw, cl.end, cl.error
    finally:
        _stop(lab, w, kill=True)
        if tr is not None:
            tr.close()
            lab.untrack(tr)
    _recover(lab, rec.recovered_by, cfg, db, rec, later or (lambda state: _later_for(case.kind, state)))
    return rec


# ----------------------------------------------------------------------------- the sync audit


# fcntl: the transaction's final unlock tells SQLite's directory sync from the barrier's (`windows`).
AUDIT_TRACE = ("pwrite64", "write", "sendto", "fsync", "fdatasync", "unlink", "openat", "fcntl")


def sync_trace(impl: str, lab: Optional[CrashLab] = None) -> Tuple[str, Path, bytes]:
    """One ADVANCE (NEW) on a fresh witness started under `strace -f -yy -e trace=pwrite64,
    write,sendto,fsync,fdatasync,unlink,openat,fcntl`: (the log, the database path, the reply). The
    audit is `audit_sync(log, db, receipt_len=receipt_record_len(reply))`."""
    lab = lab or default_lab()
    d = lab.case_dir(f"audit-{impl}")
    cfg, db = lab.fresh(d)
    out = d / "audit.strace"
    w = lab.start(impl, cfg, strace=["-f", "-yy", "-o", str(out), "-e", "trace=" + ",".join(AUDIT_TRACE)])
    try:
        cl = ClientThread(lab.pki, "A1", w.endpoint().port, NEW)
        cl.start()
        cl.join(CLIENT_TIMEOUT_S + 5)
        time.sleep(0.2)
    finally:
        _stop(lab, w)
    return out.read_text(encoding="utf-8", errors="replace"), db, cl.raw


def receipt_record_len(line: bytes) -> int:
    """The bytes on the wire of a reply line sent as one TLS 1.3 record: the 5-byte header, the
    line, the inner content type and the 16-byte AEAD tag (both suites both witnesses use). Both
    release builds send a receipt as one record."""
    return len(line) + 22


def _ret(c: Syscall) -> Optional[int]:
    m = re.search(r"\) = (\d+)(?: \(|$)", c.text)
    return int(m.group(1)) if m else None


def _ok(c: Syscall) -> bool:
    """The call returned (a value of 0 or more): it was not refused, failed or killed."""
    m = re.search(r"\) = (-?\d+)", c.text)
    return bool(m) and int(m.group(1)) >= 0


def _fd(c: Syscall) -> Optional[int]:
    m = re.search(r"\) = (\d+)<", c.text)
    return int(m.group(1)) if m else None


def as_failed(line: str) -> str:
    """A log line edited so that its call failed (a directory open: EACCES; else EIO)."""
    nl = "\n" if line.endswith("\n") else ""
    body = line.rstrip("\n")
    if re.search(r"= \d+<[^>]*>\s*$", body):
        return re.sub(r"= \d+<[^>]*>\s*$", "= -1 EACCES (Permission denied)", body) + nl
    return re.sub(r"= 0\s*$", "= -1 EIO (Input/output error)", body) + nl


def _audited(c: Syscall) -> bool:
    return (c.name in SYNCS or (c.name == "unlink" and c.role == "journal")
            or (c.name == "openat" and c.role == "dir"))


def _receipt_transaction(text: str, db, receipt_len: int):
    """(calls, the journal's creation, its unlink, the receipt send) in the committing thread."""
    db = Path(db)
    fail = "VIOLATION:commit_without_fsync: "
    threads = parse_strace(text, db)
    found = [calls for calls in threads.values()
             if any(c.name == "pwrite64" and c.role == "db" for c in calls)
             or any(c.name == "openat" and c.role == "journal" for c in calls)]
    if len(found) != 1:
        raise AssertionError(fail + f"expected one committing thread, found {len(found)}")
    calls = found[0]
    sends = [c.index for c in calls if c.name in SOCKET_WRITES and c.role == "tcp"]
    receipts = [i for i in sends if _ret(calls[i]) == receipt_len]
    if len(receipts) != 1:
        raise AssertionError(fail + f"expected one send of the receipt's {receipt_len} bytes, found {len(receipts)}")
    r = receipts[0]
    opens = [c.index for c in calls if c.name == "openat" and c.role == "journal" and c.index < r]
    if not opens:
        raise AssertionError(fail + "the receipt was sent before any transaction created its journal")
    j_open = opens[-1]
    unlink = next((c.index for c in calls if c.name == "unlink" and c.role == "journal" and c.index > j_open), None)
    if unlink is None or unlink > r:
        raise AssertionError(fail + "the receipt was sent before its transaction's journal was unlinked")
    return calls, sends, j_open, unlink, r


def audited_lines(text: str, db, receipt_len: int) -> List[int]:
    """The log lines of the calls the audit relies on in the receipt's transaction: every sync,
    the journal unlink and every directory open between the journal's creation and the receipt."""
    calls, _sends, j_open, _unlink, r = _receipt_transaction(text, db, receipt_len)
    return [c.line for c in calls[j_open + 1:r] if _audited(c)]


def audit_sync(text: str, db, receipt_len: int) -> None:
    """Spec 7's order, bound to the transaction the receipt belongs to (review M2), counting only
    calls that succeeded (review I2). In the thread that commits:
    - the receipt is the one socket send of `receipt_len` bytes (`receipt_record_len`);
    - its transaction is the last journal create before it, ended by that journal's unlink, and
      the unlink precedes the receipt;
    0. every sync, the unlink and every directory open in that transaction succeeded;
    1. the journal is synced (fsync or fdatasync) after its last write and before the database
       is first written;
    2. the database is synced after its last write and before the journal is unlinked;
    3. nothing is sent to the client between the journal's creation and the receipt;
    4. (spec 5 Durability) between the unlink and the receipt, the directory is opened and that
       descriptor synced twice: SQLite's synchronous=EXTRA sync and the durability barrier.
       Where the log has the database's locks (`sync_trace` traces fcntl), the transaction's
       final unlock must lie between the unlink and the receipt, and each sync is attributed as
       `windows` does: SQLite's is before that unlock (inside COMMIT), the barrier's after it.
       A missing SQLite sync (a downgrade to FULL) adds `VIOLATION:directory_sync_missing`, a
       missing barrier sync `VIOLATION:receipt_without_durability_barrier`.
    Every write to the database or the journal must be a pwrite64. Raises AssertionError,
    `VIOLATION:commit_without_fsync: ...`."""
    fail = "VIOLATION:commit_without_fsync: "
    calls, sends, j_open, unlink, r = _receipt_transaction(text, db, receipt_len)
    if any(c.name == "write" and c.role in ("db", "journal") for c in calls):
        raise AssertionError(fail + "a write() to the database or journal (the audit sees only pwrite64)")
    failed = [c for c in calls[j_open + 1:r] if _audited(c) and not _ok(c)]
    if failed:
        raise AssertionError(fail + f"{failed[0].base} failed in the receipt's transaction: {failed[0].text[:160]}")
    dbw = [c.index for c in calls if c.name == "pwrite64" and c.role == "db" and j_open < c.index < unlink]
    if not dbw:
        raise AssertionError(fail + "the database was not written between the journal's creation and its unlink")
    jw = [c.index for c in calls if c.name == "pwrite64" and c.role == "journal" and j_open < c.index < dbw[0]]
    last_j = jw[-1] if jw else j_open
    if not any(c.name in SYNCS and c.role == "journal" and last_j < c.index < dbw[0] for c in calls):
        raise AssertionError(fail + "the journal is not synced after its last write and before the database is written")
    if not any(c.name in SYNCS and c.role == "db" and dbw[-1] < c.index < unlink for c in calls):
        raise AssertionError(fail + "the database is not synced after its last write and before the journal is unlinked")
    if any(j_open < i < r for i in sends):
        raise AssertionError(fail + "bytes were sent to the client between the journal's creation and the receipt")
    pairs = _dir_sync_pairs(calls, unlink, r)
    if any(c.name == "fcntl" and c.role == "db" for c in calls):
        final = next((c.index for c in calls[unlink + 1:r] if _is_lock(c, "F_UNLCK", 0, 0)), None)
        if final is None:
            raise AssertionError(fail + "the transaction's final unlock is not between the journal unlink and the receipt")
        if not any(y.index < final for _, y in pairs):
            raise AssertionError(fail + "VIOLATION:directory_sync_missing: SQLite did not sync the directory between the "
                                 "journal unlink and the end of the transaction (synchronous=EXTRA; FULL does not)")
        if not any(o.index > final for o, _ in pairs):
            raise AssertionError(fail + "VIOLATION:receipt_without_durability_barrier: the directory is not synced between "
                                 "the end of the transaction and the receipt (the durability barrier)")
    if len(pairs) < 2:
        raise AssertionError(fail + "the directory is not synced twice between the journal unlink and the receipt "
                             f"(SQLite's synchronous=EXTRA sync and the durability barrier; found {len(pairs)})")


def _dir_sync_pairs(calls: List[Syscall], after: int, before: int) -> List[Tuple[Syscall, Syscall]]:
    """Each successful directory open followed by a successful sync of the descriptor it
    returned, strictly between two calls."""
    out, opened = [], None
    for c in calls[after + 1:before]:
        if c.name == "openat" and c.role == "dir":
            opened = c if _ok(c) else None
        elif c.name in SYNCS and c.role == "dir" and opened is not None:
            fd = _fd(opened)
            if fd is not None and c.text.startswith(f"{c.name}({fd}<") and _ok(c):
                out.append((opened, c))
            opened = None
    return out


def post_unlink_dir_syncs(text: str, db) -> List[List[int]]:
    """The log line numbers of each (directory open, directory sync) between the last journal
    unlink of the committing thread and its next socket send."""
    threads = parse_strace(text, Path(db))
    calls = next((cs for cs in threads.values() if any(c.name == "unlink" and c.role == "journal" for c in cs)), [])
    if not calls:
        return []
    unlink = [c.index for c in calls if c.name == "unlink" and c.role == "journal"][-1]
    send = next((c.index for c in calls[unlink:] if c.name in SOCKET_WRITES and c.role == "tcp"), len(calls))
    return [[o.line, y.line] for o, y in _dir_sync_pairs(calls, unlink, send)]


def db_labels(calls: Iterable[Syscall]) -> List[str]:
    """The labels of the calls on the database, its journal or its directory, in order."""
    return _db_labels(calls)


def sequence_drift(want: List[str], got: List[str]) -> List[str]:
    """Why `got` is not exactly `want` (review M4): calls missing, calls added, or the same calls
    in another order. Empty if equal."""
    if list(want) == list(got):
        return []
    from collections import Counter
    w, g = Counter(want), Counter(got)
    out = [f"missing: {sorted((w - g).elements())}"] if w - g else []
    out += [f"added: {sorted((g - w).elements())}"] if g - w else []
    return out or [f"the same calls in another order: {list(got)}"]


def recorded_labels(env: Dict[str, Any], name: str) -> List[str]:
    """The cut labels recorded for case `name` ("C3.n", "C5.n" or "S4"), in recorded order."""
    if name == "S4":
        return [k.split(".", 1)[1] for k in env["cases"] if k.startswith("S4.")]
    return [k.split(":", 2)[2] for k in env["cases"] if k.split(":")[0] == name]


# ----------------------------------------------------------------------------- D2: quarantine (spec 12.3, 12.4)


QUARANTINE_EXIT = 3
STORAGE_ERROR = b'{"ok": false, "error": "storage_error"}\n'
REASONS = ("startup_barrier", "barrier", "commit", "rollback", "query_in_transaction", "readback", "poisoned")
_MARKER_TEXT = re.compile(r"reason=([a-z_]+)\ntime=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\n")
NOT_PERSISTED_EIO = "woven-witness: quarantine marker not persisted: Input/output error (os error 5)"
ROW_QUARANTINE = ("spec 4.4 'Durability quarantine' (owner ruling D2, spec 12.3): Rust is silent for the rest of "
                  "the process after a quarantine trigger, which is exactly one of the owner's two D2 classes "
                  "(spec 12.3 trigger rule): a failed durability synchronization or an uncertain storage outcome; "
                  "it refuses to start while the marker is present; "
                  "a hot journal left by the faulting COMMIT (S5.once, journal_left false -> true) is not recovered "
                  "by the quarantined process, which touches no storage (R1c review I4), and stays on disk until "
                  "the operator-authorized restart, whose open recovers it; the logical state after that recovery "
                  "equals the reference's and is checked (rows, logical_sha256, integrity_check, the retry)")


def marker_of(db_path) -> Path:
    """`<db_path>.quarantined`, beside the configured database path (spec 12.3)."""
    return Path(f"{db_path}.quarantined")


def quarantined_line(reason: str) -> str:
    return f"woven-witness: quarantined: {reason}"


def marker_present_line(marker) -> str:
    return f"woven-witness: quarantine marker {marker} present: operator recovery required"


RESTART_REFUSED = f"exit {QUARANTINE_EXIT}: " + marker_present_line("<marker>")


def marker_reason(marker: Path) -> Optional[str]:
    """The reason a marker names; None without a marker; `malformed:<text>` unless it reads
    `reason=<r>\\ntime=<RFC 3339 UTC>\\n`."""
    try:
        text = Path(marker).read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return None
    m = _MARKER_TEXT.fullmatch(text)
    return m.group(1) if m else "malformed:" + json.dumps(text)


def witness_lines(stderr: str, marker=None) -> Optional[List[str]]:
    """The witness's own stderr lines (`woven-witness: ...`), the marker's path written
    `<marker>`; None if there are none."""
    out = [ln.replace(str(marker), "<marker>") if marker is not None else ln
           for ln in stderr.splitlines() if ln.startswith("woven-witness: ")]
    return out or None


def _has_quarantine_line(stderr: str) -> bool:
    return any(ln.startswith("woven-witness: quarantined: ") for ln in stderr.splitlines())


# ----------------------------------------------------------------------------- storage faults


class StorageResult:
    def __init__(self, name: str, impl: str):
        self.name, self.impl = name, impl
        self.outcome: Dict[str, Any] = {}
        self.raw: Dict[str, Optional[bytes]] = {}
        self.seeded = {KID: STATE_PREV}
        self.recovered_rows: Dict[str, tuple] = {}
        self.final_rows: Dict[str, tuple] = {}

    def check_R(self) -> None:
        """The faulted request's reply and the live QUERY after it against the states committed
        after the kill and recovery; the replies after the restart against the final states."""
        hist = set(self.seeded.items()) | set(self.recovered_rows.items())
        check_R([self.raw.get("reply"), self.raw.get("query_live")], hist)
        check_R([self.raw.get("query_restart"), self.raw.get("retry")], hist | set(self.final_rows.items()))


def _sync_calls(commit: List[Syscall]) -> List[Syscall]:
    """COMMIT's syncs before the journal unlink (S4). The directory sync that synchronous=EXTRA
    adds after the unlink, and the barrier's, are S7."""
    unlink = next(c.index for c in commit if c.name == "unlink" and c.role == "journal")
    return [c for c in commit if c.name in SYNCS and c.index < unlink]


def storage_cases(impl: str, lab: Optional[CrashLab] = None) -> List[str]:
    """The S subcases on `impl`: S4 has one per sync call in its COMMIT."""
    commit = trace_handler(impl, "advance", lab).window("COMMIT")
    return (["S1.journal", "S1.db", "S1.full", "S2.file", "S2.dir", "S3"]
            + [f"S4.{c.label}" for c in _sync_calls(commit)] + ["S5.once", "S5.persist", "S6"])


def _injection(impl: str, name: str, lab: CrashLab, db: Path) -> List[str]:
    t = trace_handler(impl, "advance", lab)
    ins, commit = t.window("INSERT"), t.window("COMMIT")
    if name in ("S1.journal", "S1.full"):
        c = next(x for x in ins if x.name == "pwrite64" and x.role == "journal")
        opts = inject_opts(c, "error=ENOSPC", db)
        if name == "S1.full":   # every pwrite64 from there on fails, whatever the file
            opts = ["-e", "trace=pwrite64", "-e", f"inject=pwrite64:error=ENOSPC:when={c.nn}+"]
        return opts
    if name == "S1.db":
        return inject_opts(next(x for x in commit if x.name == "pwrite64" and x.role == "db"), "error=ENOSPC", db)
    if name.startswith("S4."):
        c = next(x for x in _sync_calls(commit) if f"S4.{x.label}" == name)
        return inject_opts(c, "error=EIO", db)
    if name.startswith("S5."):
        c = next(x for x in commit if x.name == "unlink" and x.role == "journal")
        opts = inject_opts(c, "error=EACCES", db)
        if name == "S5.persist":
            opts[-1] += "+"
        return opts
    raise ValueError(name)


# Faults that last until the process dies (a full disk, a permission that stays wrong): the
# witness is SIGKILLed with the fault in place, and its restart recovers from what is left.
PERSISTENT = ("S1.full", "S5.persist")


def storage_case(impl: str, name: str, lab: Optional[CrashLab] = None) -> StorageResult:
    """One storage fault on a fresh `impl` witness; NEW is the request.

    The outcome: `reply` (base64, null for silence), `t_s` (send to the end of the read),
    `alive` and `journal_after_reply` (a journal file exists while the fault is in place);
    `query_live`, a QUERY on the same process once the fault is gone (null for a PERSISTENT
    fault, whose process is killed with the fault in place); then the process is SIGKILLed:
    `journal_left` (a journal file exists; SQLite's own notion of hot decides what it means),
    and after a restart `state`, `rows` and `integrity` (two independent opens agree),
    `query_restart`, `retry` (NEW again) and `final_rows`. On Rust (spec 12.3, D2) also
    `stderr` (the faulted process's own lines), `marker` (its reason) and `restart_refused` (a
    start with the marker present, before the operator's validation and removal), each None
    where the fault did not quarantine."""
    lab = lab or default_lab()
    res = StorageResult(name, impl)
    d = lab.case_dir(f"{name}-{impl}")
    cfg, db = lab.fresh(d)
    kw: Dict[str, Any] = {}
    holder = None
    if name == "S2.file":
        db.chmod(0o444)
        kw["wrap"] = list(SETPRIV)
    elif name == "S2.dir":
        d.chmod(0o555)
        kw["wrap"] = list(SETPRIV)
    w = lab.start(impl, cfg, **kw)
    tr = None
    try:
        if name in ("S3", "S6"):
            holder = lab.track(Holder(db, "exclusive" if name == "S3" else "shared", 7.0 if name == "S3" else 8.0))
        elif not name.startswith("S2."):
            tr = lab.track(Tracer(w, d / "fault.strace", _injection(impl, name, lab, db)))
        cl = ClientThread(lab.pki, "A1", w.endpoint().port, NEW)
        cl.start()
        cl.join(CLIENT_TIMEOUT_S + 5)
        res.raw["reply"] = cl.raw or None
        t_s = round(cl.t_done - cl.t_sent, 2) if cl.t_sent and cl.t_done else None
        journal_after_reply = Path(str(db) + "-journal").exists()
        alive = w.alive()
        if tr is not None:
            if "INJECTED" not in tr.text():
                raise RuntimeError(f"{name} {impl}: the fault was not injected: {tr.text()[-800:]}")
            if name in PERSISTENT:   # the fault lasts until the process dies: no live QUERY
                _stop(lab, w, kill=True)
            tr.close()
            lab.untrack(tr)
        if holder is not None:
            holder.wait_done()
            lab.untrack(holder)
        res.raw["query_live"] = lab.exchange(w, {"op": "QUERY", "key_id": KID}) if w.alive() else None
    finally:
        _stop(lab, w, kill=True)
        if tr is not None:
            tr.close()
            lab.untrack(tr)
        if holder is not None:
            holder.close()
            lab.untrack(holder)
        d.chmod(0o755)
        if db.exists():
            db.chmod(0o644)
    journal_left = Path(str(db) + "-journal").exists()
    d2: Dict[str, Any] = {}
    if impl == "rust":
        # Spec 12.3 (D2): the faulted process's own stderr lines and marker; a restart with the
        # marker present is refused (exit 3), and the operator validates and removes it. The
        # restart below is then the reference's (the marker check comes before the open, so the
        # refused start does not touch the database or its journal).
        marker = marker_of(db)
        d2 = {"stderr": witness_lines(w.stderr(), marker), "marker": marker_reason(marker),
              "restart_refused": operator_recovery(lab, impl, cfg, db, marker)}
    w2 = lab.start(impl, cfg)
    try:
        l1 = dbview.logical(db)
        l2 = dbview.logical(db)
        res.recovered_rows = rows_of(l1)
        res.raw["query_restart"] = lab.exchange(w2, {"op": "QUERY", "key_id": KID})
        res.raw["retry"] = lab.exchange(w2, NEW)
    finally:
        _stop(lab, w2)
    res.final_rows = rows_of(dbview.logical(db))
    res.outcome = {
        "reply": _b64(res.raw["reply"]), "t_s": t_s, "alive": alive, "journal_after_reply": journal_after_reply,
        "query_live": _b64(res.raw["query_live"]), "journal_left": journal_left,
        "state": {k: state_label(res.recovered_rows.get(k)) for k in ("A1", "A2")},
        "rows": _jrows(res.recovered_rows), "integrity": l1["integrity_check"] if l1 == l2 else "second open differs",
        "logical_sha256": _sha(l1), "query_restart": _b64(res.raw["query_restart"]),
        "retry": _b64(res.raw["retry"]), "final_rows": _jrows(res.final_rows), **d2,
    }
    return res


# ----------------------------------------------------------------------------- S7: the durability barrier


S7_NAMES = ("S7.sqlite.once", "S7.sqlite.persist", "S7.barrier.once", "S7.barrier.persist")
# Owner ruling D2 (spec 12.3): the first observed fault quarantines the store for the life of the
# process. The faulting request keeps its reply (storage_error); the exact replay and QUERY on
# the same process are silent whether or not the directory syncs again, and touch no storage (a
# persistent fault sees no later directory sync); a fresh process is refused (exit 3) while the
# marker is present, and answers once the operator has validated the database and removed it.
_QUARANTINED = {"warmup_query": "receipt:prev", "reply": "storage_error", "replay": "silence", "query": "silence",
                "fresh_replay": "receipt", "fresh_query": "receipt"}


def _s7_d2(reason: str, persist: bool) -> Dict[str, Any]:
    # A persistent fault also fails the marker's own directory sync: the file exists, unsynced,
    # and stderr says so (spec 12.3; deployment gate DG-Q).
    lines = [quarantined_line(reason)] + ([NOT_PERSISTED_EIO] if persist else [])
    return {"replies": dict(_QUARANTINED), "stderr": lines, "marker": reason, "restart_refused": RESTART_REFUSED,
            "later_dir_syncs": 0 if persist else None}


S7_EXPECTED = {
    # SQLite reports a failed directory sync after the unlink (unixDelete checks it, unlike the
    # sync at the journal's creation): COMMIT fails after the commit point. No receipt; the
    # store is quarantined (reason commit).
    "S7.sqlite.once": _s7_d2("commit", False),
    "S7.sqlite.persist": _s7_d2("commit", True),
    # The barrier fails: no receipt; quarantined (reason barrier).
    "S7.barrier.once": _s7_d2("barrier", False),
    "S7.barrier.persist": _s7_d2("barrier", True),
}


def s7_expected(name: str) -> Dict[str, Any]:
    return json.loads(json.dumps(S7_EXPECTED[name]))


def s7_cases(impl: str, lab: Optional[CrashLab] = None) -> List[str]:
    """S7 needs the directory sync after the unlink and the barrier: Rust only."""
    t = trace_handler(impl, "advance", lab)
    return list(S7_NAMES) if "BARRIER" in t.wins else []


def _s7_target(t: Trace, name: str) -> Syscall:
    if ".sqlite." in name:
        commit = t.window("COMMIT")
        unlink = next(c.index for c in commit if c.name == "unlink" and c.role == "journal")
        return next(c for c in commit if c.name in SYNCS and c.role == "dir" and c.index > unlink)
    return next(c for c in t.window("BARRIER") if c.name in SYNCS)


def _describe(raw: Optional[bytes]) -> str:
    if not raw:
        return "silence"
    if raw == receipt_bytes(KID, STATE_NEW):
        return "receipt"
    if raw == receipt_bytes(KID, STATE_PREV):
        return "receipt:prev"
    if raw == b'{"ok": false, "error": "storage_error"}\n':
        return "storage_error"
    return "other:" + base64.b64encode(raw).decode("ascii")


def _injected(text: str, db: Path) -> List[Syscall]:
    return [c for calls in parse_strace(text, db).values() for c in calls if "(INJECTED)" in c.text]


class S7Result:
    def __init__(self, name: str, impl: str):
        self.name, self.impl = name, impl
        self.raw: Dict[str, Optional[bytes]] = {}
        self.outcome: Dict[str, Any] = {}
        self.injected_ok = False
        self.injected_at = ""
        self.recovered_rows: Dict[str, tuple] = {}

    def check_R(self) -> None:
        check_R(list(self.raw.values()), {(KID, STATE_PREV)} | set(self.recovered_rows.items()))


def s7_case(impl: str, name: str, lab: Optional[CrashLab] = None) -> S7Result:
    """One S7 case on a fresh witness: NEW with EIO on the target directory sync (once, or on it
    and every later directory sync of that thread); then, on the same process, the exact replay
    and QUERY (for a persistent fault, with EIO on every directory sync of the process:
    `later_dir_syncs` counts the ones attempted); then a fresh process without injection, with
    the marker present (`restart_refused`, spec 12.3) and, after the operator's validation and
    removal, the replay and QUERY again, and the recovered rows. `stderr` and `marker` are the
    faulted process's."""
    lab = lab or default_lab()
    res = S7Result(name, impl)
    t = trace_handler(impl, "advance", lab)
    target = _s7_target(t, name)
    persist = name.endswith(".persist")
    d = lab.case_dir(f"{name}-{impl}")
    cfg, db = lab.fresh(d)
    w = lab.start(impl, cfg)
    tr = tr2 = None
    try:
        # Established first: the store is healthy and answers (D2: the start-up barrier ran
        # before the witness bound), so what follows shows the fault's own effect.
        res.raw["warmup_query"] = lab.exchange(w, {"op": "QUERY", "key_id": KID})
        opts = inject_opts(target, "error=EIO", db)
        if persist:
            opts[-1] += "+"
        tr = lab.track(Tracer(w, d / "s7.strace", opts))
        cl = ClientThread(lab.pki, "A1", w.endpoint().port, NEW)
        cl.start()
        cl.join(CLIENT_TIMEOUT_S + 5)
        res.raw["reply"] = cl.raw or None
        tr.close()
        lab.untrack(tr)
        hit = _injected(tr.text(), db)
        res.injected_ok = bool(hit) and (hit[0].name, hit[0].role, hit[0].n) == (target.name, target.role, target.n)
        res.injected_at = f"first injected: {hit[0].name}#{hit[0].n} {hit[0].role}" if hit else "nothing injected"
        if persist:   # every directory sync of the process from now on (each request has its own thread)
            tr2 = lab.track(Tracer(w, d / "s7-after.strace", ["-e", f"trace={target.name}", "-P", str(d), "-e",
                                                              f"inject={target.name}:error=EIO"]))
        res.raw["replay"] = lab.exchange(w, NEW)
        res.raw["query"] = lab.exchange(w, {"op": "QUERY", "key_id": KID})
        later_dir_syncs = None
        if tr2 is not None:
            tr2.close()
            lab.untrack(tr2)
            # Every directory sync attempted after the fault fails; D2: none is attempted.
            later_dir_syncs = sum(1 for ln in tr2.text().splitlines() if f" {target.name}(" in ln)
    finally:
        _stop(lab, w, kill=True)
        for x in (tr, tr2):
            if x is not None:
                x.close()
                lab.untrack(x)
    marker = marker_of(db)
    d2 = {"stderr": witness_lines(w.stderr(), marker), "marker": marker_reason(marker),
          "restart_refused": operator_recovery(lab, impl, cfg, db, marker), "later_dir_syncs": later_dir_syncs}
    w2 = lab.start(impl, cfg)
    try:
        res.raw["fresh_replay"] = lab.exchange(w2, NEW)
        res.raw["fresh_query"] = lab.exchange(w2, {"op": "QUERY", "key_id": KID})
        l1, l2 = dbview.logical(db), dbview.logical(db)
    finally:
        _stop(lab, w2)
    res.recovered_rows = rows_of(l1)
    res.outcome = {"replies": {k: _describe(v) for k, v in res.raw.items()},
                   "state": {k: state_label(res.recovered_rows.get(k)) for k in ("A1", "A2")},
                   "integrity": l1["integrity_check"] if l1 == l2 else "second open differs", **d2}
    return res


PATH_VARIANTS = ("symlinked_file", "symlinked_dir", "relative")


def s7_path_case(impl: str, variant: str, lab: Optional[CrashLab] = None) -> S7Result:
    """Review I1: the database in `<case>/real`, named through a symlinked file
    (`links/witness.db`), a symlinked directory (`ldir/witness.db`) or a path relative to the
    witness's working directory. After a QUERY establishes the store, every open of the real
    directory fails (strace -P <real>, EACCES), on every thread, while NEW, the exact replay and
    QUERY are sent; then strace detaches and the replay and QUERY are sent again; then a fresh
    process is refused while the marker (beside the configured path) is present, and answers
    both once the operator has removed it (spec 12.3)."""
    lab = lab or default_lab()
    res = S7Result(f"S7.path.{variant}", impl)
    d = lab.case_dir(f"S7-path-{variant}-{impl}")
    real = d / "real"
    real.mkdir()
    db = real / "witness.db"
    rig.seed_db(db, {KID: dict(zip(COLUMNS, STATE_PREV))})
    if variant == "symlinked_file":
        (d / "links").mkdir()
        (d / "links" / "witness.db").symlink_to(db)
        given = d / "links" / "witness.db"
    elif variant == "symlinked_dir":
        (d / "ldir").symlink_to(real, target_is_directory=True)
        given = d / "ldir" / "witness.db"
    elif variant == "relative":
        given = Path(os.path.relpath(db))   # the witness inherits this process's working directory
    else:
        raise ValueError(variant)
    cfg = rig.write_cfg(d / "cfg.json", lab.pki, WITNESS_ID, port=rig.free_port(), db_path=given, seed=SEED)
    w = lab.start(impl, cfg)
    tr = None
    try:
        res.raw["warmup_query"] = lab.exchange(w, {"op": "QUERY", "key_id": KID})
        tr = lab.track(Tracer(w, d / "path.strace", ["-e", "trace=openat", "-P", str(real), "-e",
                                                     "inject=openat:error=EACCES"]))
        cl = ClientThread(lab.pki, "A1", w.endpoint().port, NEW)
        cl.start()
        cl.join(CLIENT_TIMEOUT_S + 5)
        res.raw["reply"] = cl.raw or None
        res.raw["replay"] = lab.exchange(w, NEW)
        res.raw["query"] = lab.exchange(w, {"op": "QUERY", "key_id": KID})
        tr.close()
        lab.untrack(tr)
        hits = [c for c in _injected(tr.text(), db) if c.name == "openat"]
        res.injected_ok = len(hits) >= 3
        res.injected_at = f"{len(hits)} opens of {real} refused"
        res.raw["after_replay"] = lab.exchange(w, NEW)
        res.raw["after_query"] = lab.exchange(w, {"op": "QUERY", "key_id": KID})
    finally:
        _stop(lab, w, kill=True)
        if tr is not None:
            tr.close()
            lab.untrack(tr)
    marker = marker_of(given)
    d2 = {"stderr": witness_lines(w.stderr(), marker), "marker": marker_reason(marker),
          "restart_refused": operator_recovery(lab, impl, cfg, db, marker)}
    w2 = lab.start(impl, cfg)
    try:
        res.raw["fresh_replay"] = lab.exchange(w2, NEW)
        res.raw["fresh_query"] = lab.exchange(w2, {"op": "QUERY", "key_id": KID})
        l1, l2 = dbview.logical(db), dbview.logical(db)
    finally:
        _stop(lab, w2)
    res.recovered_rows = rows_of(l1)
    res.outcome = {"replies": {k: _describe(v) for k, v in res.raw.items()},
                   "state": {k: state_label(res.recovered_rows.get(k)) for k in ("A1", "A2")},
                   "integrity": l1["integrity_check"] if l1 == l2 else "second open differs", **d2}
    return res


# ----------------------------------------------------------------------------- D2: refused restart


def refused_start(lab: CrashLab, impl: str, cfg: Path, marker, timeout: float = 10.0, **kw) -> str:
    """Starts `impl` on `cfg` expecting it to exit before it serves (spec 12.3: a marker present
    refuses, exit 3): `exit <rc>: <its stderr lines, ' | '-joined>` with the marker's path
    written `<marker>`, or `running` if it is still running after `timeout` (it is then
    killed)."""
    w = lab.track(rig.start(impl, cfg, wait=False, **kw))
    try:
        end = time.monotonic() + timeout
        while w.alive() and time.monotonic() < end:
            time.sleep(0.02)
        if w.alive():
            return "running"
        return f"exit {w.returncode}: " + " | ".join(witness_lines(w.stderr(), marker) or [])
    finally:
        _stop(lab, w, kill=True)


def operator_recovery(lab: CrashLab, impl: str, cfg: Path, db: Path, marker) -> Optional[str]:
    """Spec 12.3 restart authorization: with a marker present, a start is refused
    (`refused_start`, its result returned), and then the marker is removed, as the operator does
    after recovery validation. None if there is no marker. The validation itself is the
    caller's: the witness's restart on the database (its own open recovers a hot journal, which
    a read-only check could not) is followed by `integrity_check` and a second, independent
    open, as after every cut."""
    marker = Path(marker)
    if not (marker.exists() or marker.is_symlink()):
        return None
    refused = refused_start(lab, impl, cfg, marker)
    marker.unlink()
    return refused


# The Rust-side keys a D2 recording may set (`rust_d2` in the recording), on top of the primary
# reference outcome of an S case: QUERY on the faulted process is silent where the reference
# answers; a hot journal the fault left stays until the restart recovers it (the quarantined
# process does not touch the storage, R1c review I4, where the reference's QUERY read rolls it
# back); the witness's stderr lines, the marker's reason and the refused restart. Every other
# key must still equal the reference's.
D2_KEYS = ("query_live", "journal_left", "stderr", "marker", "restart_refused")


def d2_problems(over: Dict[str, Any]) -> List[str]:
    """What is wrong with one recorded D2 override (an S case's Rust-side keys)."""
    out = [f"{k}: not a D2 key" for k in over if k not in D2_KEYS]
    if "query_live" in over and over["query_live"] is not None:
        out.append("query_live: a quarantined witness answers QUERY with silence")
    if "journal_left" in over and over["journal_left"] is not True:
        out.append("journal_left: a quarantined witness can only leave a journal that the reference recovered")
    reason = over.get("marker")
    if reason not in REASONS:
        out.append(f"marker: {reason!r} is not a quarantine reason")
    elif (over.get("stderr") or [None])[0] != quarantined_line(reason):
        out.append(f"stderr: the first line is not {quarantined_line(reason)!r}: {over.get('stderr')!r}")
    elif any(not ln.startswith("woven-witness: quarantine marker not persisted: ") for ln in over["stderr"][1:]):
        out.append(f"stderr: more than the one quarantine line (and a marker failure): {over['stderr']!r}")
    if over.get("restart_refused") != RESTART_REFUSED:
        out.append(f"restart_refused: {over.get('restart_refused')!r}, not {RESTART_REFUSED!r}")
    return out


def classify_storage_rust(name: str, want: Dict[str, Any], got: Dict[str, Any], d2: Dict[str, Any]):
    """Rust's outcome of S case `name` against the primary reference outcome `want`: where the
    D2 recording `d2` has an override for the case, against `want` with the override's
    Rust-side keys, and "accepted" (ROW_QUARANTINE) if equal; otherwise as `classify_storage`."""
    over = d2.get("cases", {}).get(name)
    if over is None:
        return classify_storage(want, got)
    problems = d2_problems(over)
    if problems:
        return "unexpected", [f"{name}: the D2 recording: {p}" for p in problems]
    cls, why = classify_storage({**want, **over}, got)
    return ("accepted", ROW_QUARANTINE) if cls == "exact" else (cls, why)


def rust_d2(lab: CrashLab) -> Dict[str, Any]:
    """Rust's S outcomes where D2 changes them, as overrides of the primary reference outcome
    (`record_reference.py --write-rust-d2`). Raises if Rust differs from the reference in any
    key other than D2_KEYS, or an override is not a well-formed quarantine."""
    rec = recorded()
    primary = rec["storage"]["environments"][rec["storage"]["primary"]]["cases"]
    cases, problems = {}, []
    for name in storage_cases("rust", lab):
        got = storage_case("rust", name, lab).outcome
        want = primary[name]
        diff = {k: got.get(k) for k in sorted(set(want) | set(got)) if want.get(k) != got.get(k) and k != "t_s"}
        if abs((want.get("t_s") or 0) - (got.get("t_s") or 0)) > TOLERANCE_S:
            problems.append(f"{name}: t_s {want.get('t_s')} against {got.get('t_s')}")
        if diff:
            problems += [f"{name}: {p}" for p in d2_problems(diff)]
            cases[name] = diff
    if problems:
        raise RuntimeError("not recorded:\n" + "\n".join(problems))
    return {"why": ROW_QUARANTINE + ". Each override replaces only these keys of the primary reference outcome; "
                   "every other key (the faulting request's own reply, the recovered rows, QUERY and the retry after "
                   "the operator's removal of the marker) must equal the reference's.",
            "keys": list(D2_KEYS), "cases": cases, "env": env_block()}


class QuarantineRun:
    """One Rust witness for spec 12.4's rows: a fresh database (A1 at PREV), a fresh process,
    and then `fault`: NEW (A1, seq 2) with EIO on the durability barrier's directory sync, the
    S7.barrier.once injection (spec 7). `raw` holds every reply by name."""

    def __init__(self, lab: CrashLab, tag: str, **kw):
        self.lab = lab
        self.target = _s7_target(trace_handler("rust", "advance", lab), "S7.barrier.once")
        self.d = lab.case_dir(f"Q-{tag}-rust")
        self.cfg, self.db = lab.fresh(self.d)
        self.marker = marker_of(self.db)
        self.kw = kw
        self.w: Optional[rig.WitnessProc] = lab.start("rust", self.cfg, **kw)
        self.raw: Dict[str, Optional[bytes]] = {}
        self.injected: List[Syscall] = []
        self.tr: Optional[Tracer] = None
        self.seen: set = set()

    def send(self, name: str, payload, vid: Optional[str] = None) -> Optional[bytes]:
        self.raw[name] = self.lab.exchange(self.w, payload, vid or str(payload.get("key_id", KID)))
        return self.raw[name]

    def fault(self, persist: bool = False) -> Optional[bytes]:
        """NEW with the barrier's directory sync failing. With `persist`, that sync and every
        later directory sync of the handler thread fail, and then (until `heal`) every directory
        sync of the process."""
        opts = inject_opts(self.target, "error=EIO", self.db)
        if persist:
            opts[-1] += "+"
        tr = self.lab.track(Tracer(self.w, self.d / "fault.strace", opts))
        try:
            cl = ClientThread(self.lab.pki, "A1", self.w.endpoint().port, NEW)
            cl.start()
            cl.join(CLIENT_TIMEOUT_S + 5)
            self.raw["fault"] = cl.raw or None
        finally:
            tr.close()
            self.lab.untrack(tr)
        self.injected = _injected(tr.text(), self.db)
        if persist:
            self.tr = self.lab.track(Tracer(self.w, self.d / "persist.strace", [
                "-e", f"trace={self.target.name}", "-P", str(self.d), "-e", f"inject={self.target.name}:error=EIO"]))
        return self.raw["fault"]

    @property
    def injected_ok(self) -> bool:
        t, hit = self.target, self.injected
        return bool(hit) and (hit[0].name, hit[0].role, hit[0].n) == (t.name, t.role, t.n)

    @property
    def injected_at(self) -> str:
        h = self.injected
        return f"first injected: {h[0].name}#{h[0].n} {h[0].role}" if h else "nothing injected"

    def heal(self) -> Optional[int]:
        """Ends a persistent fault: the number of directory syncs the process attempted while it
        lasted (after the faulting request), or None if there was none."""
        if self.tr is None:
            return None
        self.tr.close()
        self.lab.untrack(self.tr)
        n = sum(1 for ln in self.tr.text().splitlines() if f" {self.target.name}(" in ln)
        self.tr = None
        return n

    def directory_syncs(self) -> bool:
        """Whether the database's directory syncs now (the harness opens and syncs it itself)."""
        fd = os.open(self.d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
            return True
        except OSError:
            return False
        finally:
            os.close(fd)

    def stderr(self) -> Optional[List[str]]:
        return witness_lines(self.w.stderr(), self.marker) if self.w is not None else None

    def rows(self) -> Dict[str, tuple]:
        """The rows committed now; every state seen is kept for `check_R`."""
        rows = rows_of(dbview.logical(self.db))
        self.seen |= set(rows.items())
        return rows

    def kill(self) -> None:
        if self.w is not None:
            _stop(self.lab, self.w, kill=True)

    def restart(self) -> None:
        """A new process on the same database and config (it must serve)."""
        self.kill()
        self.w = self.lab.start("rust", self.cfg, **self.kw)

    def check_R(self) -> None:
        """R over every reply, against the states committed at any point the run looked."""
        check_R(list(self.raw.values()), {(KID, STATE_PREV)} | set(self.rows().items()) | self.seen)

    def close(self) -> None:
        if self.tr is not None:
            self.tr.close()
            self.lab.untrack(self.tr)
            self.tr = None
        self.kill()


Q6_PAUSE_S = 2.0


class Q6Result:
    def __init__(self):
        self.a_conn: Optional[str] = None
        self.b_hits_while_paused: List[str] = []
        self.line_while_paused = False
        self.a_reply_while_paused: bytes = b""
        self.a_reply: bytes = b""
        self.line_at_a_receipt = False
        self.b_conn: Optional[str] = None
        self.b_reply: Optional[bytes] = None
        self.b_hits: List[str] = []
        self.others_signing: List[str] = []   # BQ/BS hits of connections other than A
        self.query: Optional[bytes] = None
        self.stderr: Optional[List[str]] = None
        self.marker: Optional[str] = None
        self.injected_ok = False
        self.injected_at = ""
        self.rows: Dict[str, tuple] = {}

    def check_R(self) -> None:
        check_R([self.a_reply, self.b_reply, self.query], {(KID, STATE_PREV)} | set(self.rows.items()))


def _hits(bar: Path) -> List[str]:
    return sorted(h.name for h in bar.glob("*.hit"))


Q6_PAUSES = ("BQ", "BS")


def concurrent_after_fault(lab: Optional[CrashLab] = None, rust_bin=None, *, pause: str = "BS",
                           a_payload=None) -> Q6Result:
    """Q6 (spec 12.4, review focus 2; controller ruling 1 and the Task 4 review, I2 and I3) on the
    crash-barriers build, B0, BQ and BS armed. `pause` is A's pause point: BQ (inside
    AuthorizeReceipt, after its health check) or BS (immediately before the signature; BS is in
    the server's signing function, so it is wherever a fault puts the signature). `a_payload` is
    A's request on A1 (at PREV): NEW (a fresh ADVANCE, the default), PREV (an exact replay) or a
    QUERY, so each signing arm is raced.
    1. connection A sends `a_payload` and is paused at `pause`: correct code holds the permit
       there, and with it the store's mutex. B0 (before BEGIN, after the mutex is taken) is
       released for every connection meanwhile, so a B0 hit shows who held the mutex; the other
       of BQ and BS is always released and recorded; `pause` itself is released for every
       connection but A (so a connection that authorizes or signs after the fault is not left
       waiting, and is seen);
    2. strace makes the next durability-barrier directory sync of a new handler thread fail
       (the S7.barrier.once injection), and connection B (A2's first ADVANCE) is sent;
    3. for Q6_PAUSE_S: whether B's quarantine line appears, or B reaches any barrier, while A
       is paused; then B0 is no longer released, and A is;
    4. once A's client has read its whole reply: whether the quarantine line was already there
       (B, which gets the mutex after A's permit is dropped, waits at B0 meanwhile);
    5. B is released: its reply, every BQ or BS hit of a connection other than A
       (`others_signing`: an authorization or a signature after the fault), the stderr lines,
       the marker, a QUERY after it, and the rows."""
    if pause not in Q6_PAUSES:
        raise ValueError(f"Q6 pauses at one of {Q6_PAUSES}, not {pause!r}")
    other = "BS" if pause == "BQ" else "BQ"
    a_payload = NEW if a_payload is None else a_payload
    lab = lab or default_lab()
    res = Q6Result()
    target = _s7_target(trace_handler("rust", "advance", lab), "S7.barrier.once")
    d = lab.case_dir(f"Q6-{pause}-{a_payload.get('op', 'x').lower()}-rust")
    cfg, db = lab.fresh(d)
    marker = marker_of(db)
    bar = d / "bar"
    bar.mkdir()
    gate = threading.Lock()
    release_b0 = threading.Event()
    release_b0.set()
    stop = threading.Event()
    held = {"a": None}      # A's connection, once it is at `pause`

    def gofer():
        while not stop.is_set():
            with gate:
                for h in bar.glob("*.hit"):
                    conn, name = h.name.split(".")[:2]
                    if (name == other or (name == "B0" and release_b0.is_set())
                            or (name == pause and held["a"] is not None and conn != held["a"])):
                        (bar / (h.name[:-4] + ".go")).touch()
            time.sleep(0.005)

    threading.Thread(target=gofer, daemon=True).start()
    w = lab.start("rust", cfg, rust_bin=rust_bin or barrier_binary(),
                  env={"WOVEN_BARRIER_DIR": str(bar), "WOVEN_BARRIER_ARM": "B0,BQ,BS"})
    tr = None
    try:
        port = w.endpoint().port
        a = ClientThread(lab.pki, "A1", port, a_payload)
        a.start()
        end = time.monotonic() + HIT_TIMEOUT_S
        while not list(bar.glob(f"*.{pause}.hit")):
            if time.monotonic() > end or not w.alive() or not a.is_alive():
                raise RuntimeError(f"Q6: connection A did not reach barrier {pause}: reply "
                                   f"{a.raw[:120]!r}, hits {_hits(bar)}, {w.stderr()[-300:]}")
            time.sleep(0.005)
        res.a_conn = next(bar.glob(f"*.{pause}.hit")).name.split(".")[0]
        with gate:
            held["a"] = res.a_conn
        tr = lab.track(Tracer(w, d / "q6.strace", inject_opts(target, "error=EIO", db)))
        b = ClientThread(lab.pki, "A2", port, rr.adv(1, "A2"))
        b.start()
        b.sent.wait(CLIENT_TIMEOUT_S)
        end = time.monotonic() + Q6_PAUSE_S
        while time.monotonic() < end:
            res.line_while_paused = res.line_while_paused or _has_quarantine_line(w.stderr())
            time.sleep(0.01)
        with gate:
            release_b0.clear()
        res.b_hits_while_paused = [h for h in _hits(bar) if h.split(".")[0] != res.a_conn]
        res.line_while_paused = res.line_while_paused or _has_quarantine_line(w.stderr())
        res.a_reply_while_paused = a.raw
        (bar / f"{res.a_conn}.{pause}.go").touch()
        a.join(CLIENT_TIMEOUT_S)
        res.line_at_a_receipt = _has_quarantine_line(w.stderr())
        res.a_reply = a.raw
        end = time.monotonic() + HIT_TIMEOUT_S
        while res.b_conn is None and time.monotonic() < end and b.is_alive():
            res.b_conn = next((h.name.split(".")[0] for h in bar.glob("*.B0.hit")
                               if h.name.split(".")[0] != res.a_conn), None)
            time.sleep(0.005)
        with gate:
            release_b0.set()
        b.join(CLIENT_TIMEOUT_S + 5)
        res.b_reply = b.raw or None
        tr.close()
        lab.untrack(tr)
        hit = _injected(tr.text(), db)
        res.injected_ok = bool(hit) and (hit[0].name, hit[0].role, hit[0].n) == (target.name, target.role, target.n)
        res.injected_at = f"first injected: {hit[0].name}#{hit[0].n} {hit[0].role}" if hit else "nothing injected"
        res.query = lab.exchange(w, {"op": "QUERY", "key_id": KID})
        res.b_hits = [h for h in _hits(bar) if res.b_conn is not None and h.startswith(f"{res.b_conn}.")]
        res.others_signing = [h for h in _hits(bar) if h.split(".")[0] != res.a_conn
                              and h.split(".")[1] in Q6_PAUSES]
        res.stderr = witness_lines(w.stderr(), marker)
        res.marker = marker_reason(marker)
    finally:
        stop.set()
        _stop(lab, w, kill=True)
        if tr is not None:
            tr.close()
            lab.untrack(tr)
    res.rows = rows_of(dbview.logical(db))
    return res


RUST_SEQUENCE_D2 = ("owner ruling D2 (spec 12.3): a store opens with a start-up barrier, before the witness binds, "
                    "and no longer starts durability-uncertain, so an exact replay in a healthy process runs no "
                    "barrier: the replay's BARRIER window is gone (M2.1 Task 3)")


def rust_sequence(lab: CrashLab) -> Dict[str, Any]:
    """Rust's traced call labels per kind and window, its S4 and S7 cases, for the recording
    (`record_reference.py --write-rust-sequence`)."""
    windows_ = {}
    for kind in KINDS:
        t = trace_handler("rust", kind, lab)
        windows_[kind] = {w: [c.label for c in t.window(w)] for w in t.wins}
    return {"impl": "rust", "sqlite": env_block()["rust_sqlite"], "synchronous": "EXTRA",
            "why": ("owner ruling 2026-11-29 (spec 5 Durability): Rust uses synchronous=EXTRA and an independent "
                    "directory-sync barrier, so its COMMIT has a directory sync after the journal unlink and a "
                    "BARRIER window that the reference's FULL does not; recorded so a missing or added call fails"),
            "d2": RUST_SEQUENCE_D2, "windows": windows_,
            "S4": [n.split(".", 1)[1] for n in storage_cases("rust", lab) if n.startswith("S4.")],
            "S7": s7_cases("rust", lab), "env": env_block()}


# ----------------------------------------------------------------------------- Review Focus 5


class KillResult:
    def __init__(self, impl: str):
        self.impl = impl
        self.replies: List[bytes] = []
        self.open_at_kill = 0
        self.logical: Dict[str, Any] = {}
        self.logical2: Dict[str, Any] = {}
        self.recovered_rows: Dict[str, tuple] = {}
        self.final_rows: Dict[str, tuple] = {}
        self.resume: Dict[str, Optional[bytes]] = {}

    @property
    def state(self) -> Dict[str, str]:
        return {k: state_label(self.recovered_rows.get(k)) for k in ("A1", "A2")}

    def check_R(self) -> None:
        hist = {(KID, STATE_PREV)} | set(self.recovered_rows.items())
        check_R(self.replies, hist)
        check_R(list(self.resume.values()), hist | set(self.final_rows.items()))

    def resume_problems(self) -> List[str]:
        want = {"ping": PING_LINE, "query": receipt_bytes(KID, self.recovered_rows.get(KID, STATE_PREV)),
                "advance_a1": receipt_bytes(KID, STATE_NEW), "advance_a2": receipt_bytes("A2", rr.row_of(rr.adv(1, "A2")))}
        return [f"after the restart, {k}: {self.resume.get(k)!r}" for k, v in want.items() if self.resume.get(k) != v]

    def outcome(self) -> Dict[str, Any]:
        return {"state": self.state, "logical_sha256": _sha(self.logical), "replies": [_b64(r) for r in self.replies],
                "resume": {k: _b64(v) for k, v in sorted(self.resume.items())}, "final_rows": _jrows(self.final_rows)}


def kill_with_open_connections(impl: str, lab: Optional[CrashLab] = None) -> KillResult:
    """Three connections mid-request, then SIGKILL: connection 1 (A1, NEW) is held by strace at
    the entry of COMMIT's first sync (`delay_enter`), with the journal written; connections 2
    (A2's first ADVANCE) and 3 (A1, seq 3) have sent their requests and wait for the store's lock.
    Then a restart: integrity, the recovered rows, R over every reply, and service: PING, QUERY,
    both ADVANCEs."""
    lab = lab or default_lab()
    res = KillResult(impl)
    d = lab.case_dir(f"kill3-{impl}")
    cfg, db = lab.fresh(d)
    sync = _sync_calls(trace_handler(impl, "advance", lab).window("COMMIT"))[0]
    w = lab.start(impl, cfg)
    tr = None
    clients: List[ClientThread] = []
    try:
        tr = lab.track(Tracer(w, d / "hold.strace", ["-e", f"trace={sync.name}", "-P", path_for(sync, db), "-e",
                                                     f"inject={sync.name}:delay_enter={DELAY_US}:when=1"]))
        port = w.endpoint().port
        c1 = ClientThread(lab.pki, "A1", port, NEW)
        c1.start()
        end = time.monotonic() + CLIENT_TIMEOUT_S
        while sync.name not in tr.text():
            if time.monotonic() > end:
                raise RuntimeError(f"{impl}: connection 1 did not reach COMMIT's first sync")
            time.sleep(0.01)
        c2 = ClientThread(lab.pki, "A2", port, rr.adv(1, "A2"))
        c3 = ClientThread(lab.pki, "A1", port, rr.adv(3))
        clients = [c1, c2, c3]
        for c in (c2, c3):
            c.start()
        for c in (c2, c3):
            c.sent.wait(CLIENT_TIMEOUT_S)
        time.sleep(0.5)
        res.open_at_kill = sum(1 for c in clients if c.is_alive() and c.sent.is_set() and not c.raw)
        _kill_held(lab, w, tr)
        for c in clients:
            c.join(CLIENT_TIMEOUT_S)
        res.replies = [c.raw for c in clients]
    finally:
        _stop(lab, w, kill=True)
        if tr is not None:
            tr.close()
            lab.untrack(tr)
    w2 = lab.start(impl, cfg)
    try:
        res.logical = dbview.logical(db)
        res.logical2 = dbview.logical(db)
        res.recovered_rows = rows_of(res.logical)
        res.resume["ping"] = lab.exchange(w2, {"op": "PING"})
        res.resume["query"] = lab.exchange(w2, {"op": "QUERY", "key_id": KID})
        res.resume["advance_a1"] = lab.exchange(w2, NEW)
        res.resume["advance_a2"] = lab.exchange(w2, rr.adv(1, "A2"), vid="A2")
    finally:
        _stop(lab, w2)
    res.final_rows = rows_of(dbview.logical(db))
    return res


# ----------------------------------------------------------------------------- accounting


def classify(py: Dict[str, Any], rs: Dict[str, Any], wire: bool = True):
    """("exact", None) if the two outcomes are equal (the client's reply only if `wire`), else
    ("unexpected", reasons): no spec 4.4 row covers a difference in recovery."""
    keys = (set(py) | set(rs)) - (set() if wire else {"reply"})
    diff = sorted(k for k in keys if py.get(k) != rs.get(k))
    if not diff:
        return "exact", None
    return "unexpected", [f"{k}: python {json.dumps(py.get(k))[:300]} rust {json.dumps(rs.get(k))[:300]}" for k in diff]


def classify_storage(want: Dict[str, Any], got: Dict[str, Any]):
    """Equal outcomes, with `t_s` within TOLERANCE_S; anything else is unexpected."""
    diff = []
    for k in sorted(set(want) | set(got)):
        a, b = want.get(k), got.get(k)
        if k == "t_s" and isinstance(a, (int, float)) and isinstance(b, (int, float)):
            if abs(a - b) > TOLERANCE_S:
                diff.append(f"t_s: {a} against {b}")
        elif a != b:
            diff.append(f"{k}: {json.dumps(a)[:300]} against {json.dumps(b)[:300]}")
    return ("exact", None) if not diff else ("unexpected", diff)


# ----------------------------------------------------------------------------- recording


def env_key() -> str:
    """Storage outcomes are recorded per Python and SQLite build (the reference's sqlite3)."""
    return f"Python {platform.python_version()} / SQLite {sqlite3.sqlite_version}"


def _first_line(argv) -> Optional[str]:
    with contextlib.suppress(OSError):
        out = subprocess.run(argv, capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL).stdout
        return out.splitlines()[0].strip() if out.strip() else None
    return None


def env_block() -> Dict[str, Any]:
    """The reference's environment, the tools that cut it, the Rust build's SQLite, and the
    machine's load (another agent's TLC may hold 2 of the CPUs)."""
    rust_sqlite = None
    with contextlib.suppress(OSError, RuntimeError):
        info = subprocess.run([str(rig.rust_binary()), "--build-info"], capture_output=True, text=True,
                              check=False, stdin=subprocess.DEVNULL).stdout
        rust_sqlite = next((ln.split("=", 1)[1] for ln in info.splitlines() if ln.startswith("sqlite_version=")), None)
    return {**rr.env(), "kernel": platform.release(), "strace": _first_line(["strace", "-V"]),
            "rust_sqlite": rust_sqlite, "uptime": _first_line(["uptime"]), **rr.load_figures()}


def recorded() -> Dict[str, Any]:
    return json.loads(rr.RECORDED.read_text(encoding="utf-8"))


def recorded_env(rec: Dict[str, Any]) -> Dict[str, Any]:
    envs = rec.get("storage", {}).get("environments", {})
    if env_key() not in envs:
        raise LookupError(f"no C/S reference outcomes are recorded for {env_key()!r} (recorded: {sorted(envs)}); "
                          f"record them with record_reference.py --add-storage-env in a commit that says why")
    return envs[env_key()]


def _rows_hist(rows: Dict[str, list]) -> set:
    return {(k, tuple(v)) for k, v in rows.items()}


def check_recorded_R(name: str, o: Dict[str, Any]) -> None:
    """R over a recorded outcome: the cut's (or fault's) replies against the recovered rows and
    the prior state; the later replies against the final rows too."""
    hist = {(KID, STATE_PREV)} | _rows_hist(o["rows"])
    final = hist | _rows_hist(o.get("final_rows", {}))
    if name.startswith("S"):
        check_R([_unb64(o["reply"]), _unb64(o["query_live"])], hist)
        check_R([_unb64(o["query_restart"]), _unb64(o["retry"])], final)
    else:
        check_R([_unb64(o["reply"])], hist)
        check_R([_unb64(v) for v in o["later"].values()], final)


def measure_reference(lab: CrashLab, check_rust: bool = True) -> Dict[str, Any]:
    """Every C (strace) and S case on the reference, each checked as the tests check it; with
    `check_rust`, Rust is measured too and classified against it. Raises, returning nothing, on
    any failed check or unexpected case."""
    cases: Dict[str, Any] = {}
    problems: List[str] = []
    counts = {"N_exact": 0, "N_accepted": 0, "N_unexpected": 0}
    load_before = env_block()
    py_by: Dict[Any, Any] = {}
    for nm in CASE_NAMES:
        for case in matrix("python", lab, nm):
            r = cut("python", case, lab)
            bad = ([] if r.cut_verified else [f"not cut where intended: {r.killed_at}"]) + r.later_problems()
            if r.logical != r.logical2 or r.logical.get("integrity_check") != ["ok"] or r.state not in case.expected:
                bad.append(f"recovery: state {r.state} (expected {case.expected}), integrity "
                           f"{r.logical.get('integrity_check')}, second open equal {r.logical == r.logical2}")
            try:
                r.check_R()
            except AssertionError as e:
                bad.append(str(e))
            if bad:
                problems.append(f"{case.key}: " + "; ".join(bad))
            cases[case.key] = r.outcome()
            py_by.setdefault(case.klass, r.outcome())
            py_by[(case.mechanism, case.label)] = r.outcome()
            print(f"{case.key} python: {r.state} {r.killed_at[:120]}", file=sys.stderr, flush=True)
        if check_rust:
            for case in matrix("rust", lab, nm):
                r = cut("rust", case, lab)
                same_label = case.mechanism == "strace" and ("strace", case.label) in py_by
                ref = py_by.get(("strace", case.label)) if same_label else py_by.get(case.klass)
                cls, why = classify(ref, r.outcome(), wire=same_label)
                counts["N_" + cls] += 1
                if cls != "exact" or not r.cut_verified:
                    problems.append(f"{case.key} rust: {why or r.killed_at}")
                print(f"{case.key} rust: {r.state} [{cls}]", file=sys.stderr, flush=True)
    for name in storage_cases("python", lab):
        p = storage_case("python", name, lab)
        try:
            p.check_R()
        except AssertionError as e:
            problems.append(f"{name} python: {e}")
        cases[name] = p.outcome
        print(f"{name} python: {json.dumps(p.outcome)[:400]}", file=sys.stderr, flush=True)
        if check_rust:
            r = storage_case("rust", name, lab)
            cls, why = classify_storage_rust(name, p.outcome, r.outcome, recorded()["storage"].get("rust_d2", {}))
            counts["N_" + cls] += 1
            if cls == "unexpected":
                problems.append(f"{name} rust: {why}")
            print(f"{name} rust: [{cls}] {why or ''}", file=sys.stderr, flush=True)
    counts["N_total"] = counts["N_exact"] + counts["N_accepted"] + counts["N_unexpected"]
    print(f"{env_key()}: {json.dumps(counts)}", file=sys.stderr)
    if problems:
        raise RuntimeError("not recorded:\n" + "\n".join(problems))
    return {"env": {**load_before, "load_after": rr.load_figures(), "uptime_after": _first_line(["uptime"])},
            "cases": cases, "accounting": counts}


_DEFAULT_LAB: Optional[CrashLab] = None


def default_lab() -> CrashLab:
    global _DEFAULT_LAB
    if _DEFAULT_LAB is None:
        import tempfile
        _DEFAULT_LAB = CrashLab(tempfile.mkdtemp(prefix="woven-m2-t9-"))
    return _DEFAULT_LAB


__all__ = ["trace_advance", "trace_handler", "marker_check", "matrix", "cut", "check_R", "audit_sync",
           "sync_trace", "storage_case", "storage_cases", "kill_with_open_connections", "classify",
           "classify_storage", "Recovered", "Syscall", "Case", "LIMIT"]

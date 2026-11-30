"""Executable S_Q: the quarantined store, a refinement layer over S_A (R1c).

docs/research/refinement/r1c-quarantined-store.md defines S_Q; section numbers below are R1c's. It
is written from R1c's equations, which restate spec §5 and §12.3 to §12.5 of the M2 design and
`kernel/woven-witness/src/store.rs` at 0e7d408 as an abstract machine. It does not import the
implementation and is not derived from its tests.

S_Q's state (§2) is a `World`:
- X, the committed watermarks: S_A's state (R1 §1.2), α of the committed database;
- D, the durably established image: what a power loss leaves under R_power (a ghost; §2.3);
- H, the health: HEALTHY, ('Quarantined', reason), or None when no process runs;
- T, the shared connection's open transaction: None (autocommit) or the writes it holds, uncommitted
  (review I1: a failed ROLLBACK leaves it open);
- M, the quarantine marker is present (M_synced: and it was fsynced); F, a ghost: a fault was observed and no operator has
  recovered since (the input DG-Q acts on);
- the epoch (one per process start), the lines signed and not yet emitted, and the history of
  established values per key (for the R_power counterexample only).

Every transition returns (world', record). The record lists the abstract events of the step in
order (§3.2), so the invariants of §4 can be checked from records alone.

The decision of a request is S_A's T_A, called unchanged; S_Q only decides what the store does
with it. The helpers `_store_gate`, `_authorize`, `_quarantine`, `_sign_under_permit`,
`_emit_line`, `_autocommit_check` and `_marker_refuses` are module functions so that the negative controls can replace
them. Stdlib only, through s_a. Never run with -O.
"""
import s_a

HEALTHY = ("Healthy",)
REASONS = ("startup_barrier", "barrier", "commit", "rollback", "query_in_transaction", "readback", "poisoned")
STORE_GUARDS = ("W1", "W2", "N1", "N2", "P1", "G6")
SILENCE = ("silence",)
STORAGE_ERROR = ("refusal", "storage_error")

# §3.1 fault inputs of one request. A fault fires only if the step reaches the operation it names.
FAULT_KEYS = {
    "poisoned": (True,),               # the store mutex is found poisoned (unwind builds only)
    "begin": (True,),                  # BEGIN IMMEDIATE fails (H10): busy past 5 s, I/O error
    "read": (True,),                   # the SELECT fails (ADVANCE: in the transaction; QUERY: H16)
    "insert": (True,),                 # the INSERT fails
    "commit": ("applied", "not_applied"),   # COMMIT errs after, or before, its commit point
    "crash_after_commit": (True,),     # the process dies after COMMIT returns, before the barrier (I3)
    "ploss_after_commit": ("keep", "lose"),  # a power loss there; the unestablished write survives or not
    "barrier": (True,),                # the directory sync after COMMIT fails
    "rollback": (1, "always"),         # the first ROLLBACK fails / every ROLLBACK fails
    "marker": (True, "partial"),       # the marker is not created / created but its write or sync fails
}
START_FAULT_KEYS = {"readback": (True,), "startup_barrier": (True,), "marker": (True, "partial")}

# 0e7d408: a quarantined QUERY runs its SELECT before AuthorizeReceipt refuses it (R1c finding F1).
# True models the M2.1 fix: QUERY tests health before any read.
QUERY_HEALTH_FIRST = False


def quarantined(reason):
    assert reason in REASONS, reason
    return ("Quarantined", reason)


class World:
    """The S_Q state (§2.1) with its ghosts. Transitions copy it; a returned World is never changed."""

    def __init__(self, X=None):
        self.X = dict(X or {})
        self.D = dict(self.X)
        self.H = None
        self.T = None
        self.M = False
        self.M_synced = False
        self.F = False
        self.epoch = 0
        self.pending = []
        self.hist = {k: [v] for k, v in self.X.items()}
        self.cfg = None

    def copy(self):
        w = World()
        w.X, w.D, w.H, w.M, w.F, w.epoch = dict(self.X), dict(self.D), self.H, self.M, self.F, self.epoch
        w.T, w.M_synced = (None if self.T is None else dict(self.T)), self.M_synced
        w.pending, w.hist, w.cfg = list(self.pending), {k: list(v) for k, v in self.hist.items()}, self.cfg
        return w


def initial(X=None):
    """No process yet; the database holds X (default: X₀, empty), established."""
    return World(X)


def _check(faults, allowed):
    for key, val in faults.items():
        if key not in allowed or val not in allowed[key]:
            raise ValueError("unknown fault %r=%r" % (key, val))


def _record(kind, w, w2, events, **extra):
    rec = {"kind": kind, "epoch": w2.epoch, "events": events,
           "H_before": w.H, "H_after": w2.H, "X_before": dict(w.X), "X_after": dict(w2.X),
           "D_before": dict(w.D), "D_after": dict(w2.D), "M_before": w.M, "M_after": w2.M,
           "T_before": None if w.T is None else dict(w.T), "T_after": None if w2.T is None else dict(w2.T),
           "F_before": w.F, "F_after": w2.F}
    rec.update(extra)
    return rec


def receipt_line(cfg, k, u):
    """S_A's L(k, u), with σ = Sign_s(B(k, u)) (R1 §1.5)."""
    body = s_a.signed_body(cfg.W, k, u)
    return s_a.response_line(cfg.W, k, u, s_a.sigma(cfg.seed, body))


# ---------------------------------------------------------------- §3.3 the helpers the controls replace

def _quarantine(w, reason, ev, faults):
    """Enter Quarantined(reason): once per process; the state first, then the marker attempt (a marker
    already present counts as persisted). A 'partial' marker fault leaves the file created but unwritten
    or unsynced: reported not persisted, yet present (review m4). F records that a fault was observed."""
    if w.H is not None and w.H != HEALTHY:
        return                                   # the first reason stays
    w.H = quarantined(reason)
    ev.append(("quarantine", reason))
    fault = faults.get("marker")
    persisted = w.M or not fault
    if not w.M and fault == "partial":
        w.M = True
    elif persisted and not w.M:
        w.M = w.M_synced = True
    ev.append(("marker", persisted))
    w.F = True


def _store_gate(w, ev, faults):
    """guard:quarantine_before_begin: while quarantined an ADVANCE stops here, silent, before BEGIN."""
    if w.H != HEALTHY:
        ev.append(("stop_quarantined",))
        return False
    return True


def _authorize(w, ev):
    """AuthorizeReceipt: granted iff the store is healthy now (guard:authorize_receipt)."""
    granted = w.H == HEALTHY
    ev.append(("authorize", granted, w.H))
    return granted


def _sign_under_permit(w, ev, k, u, cfg):
    """Sign while the permit is held (guard:sign_under_permit); the line waits for emission."""
    line = receipt_line(cfg, k, u)
    ev.append(("sign", k, u, line))
    w.pending.append((k, u, line))


def _emit_line(w, ev, item, cfg):
    """Emit, after the permit is dropped: the bytes handed to send_all."""
    ev.append(("emit",) + tuple(item))


def _autocommit_check(w, ev, faults):
    """QUERY never reads inside a transaction (store.rs 712): an open one quarantines, and QUERY is silent."""
    if w.T is None:
        return True
    ev.append(("not_autocommit",))
    _quarantine(w, "query_in_transaction", ev, faults)
    return False


def _marker_refuses(w):
    """The start check: anything at <db_path>.quarantined refuses, before the database is opened."""
    return w.M


# ---------------------------------------------------------------- §3.2 the store under a request

def _rollback_fails(faults, attempt):
    r = faults.get("rollback")
    return r == "always" or (r == 1 and attempt == 0)


def _fail(w, ev, faults, attempt):
    """The reference's except: ROLLBACK if a transaction is open, then storage_error; a failing ROLLBACK
    is silence (H14). It does not quarantine by itself."""
    if _rollback_fails(faults, attempt):
        ev.append(("rollback_fail",))
        return SILENCE                                       # the transaction stays open: T is kept
    ev.append(("rollback_ok",))
    w.T = None
    return STORAGE_ERROR


def _fail_closed(w, ev, faults, attempt):
    """`_fail`; if its ROLLBACK fails, quarantine (rollback)."""
    a = _fail(w, ev, faults, attempt)
    if a == SILENCE:
        _quarantine(w, "rollback", ev, faults)
    return a


def _advance(w, ev, k, guard, X2, obs_A, faults, cfg):
    if not _store_gate(w, ev, faults):
        return SILENCE
    if faults.get("begin") or w.T is not None:
        ev.append(("begin_fail",))                           # H10; or a transaction is already open
        return SILENCE                                       # no new transaction, no quarantine
    ev.append(("begin",))
    w.T = {}
    if faults.get("read"):
        ev.append(("select_fail",))
        return _fail_closed(w, ev, faults, 0)
    ev.append(("select",))
    if guard in ("W1", "W2"):
        r = X2[k]
        if faults.get("insert"):
            ev.append(("insert_fail",))
            return _fail_closed(w, ev, faults, 0)
        ev.append(("insert",))
        w.T = {k: r}
        c = faults.get("commit")
        if c:                                                # guard:sqlite_commit, with an error
            ev.append(("commit_err", c))
            if c == "applied":
                w.X = dict(X2)                               # past the commit point: no transaction left
                w.T = None
                reply = STORAGE_ERROR
            else:
                reply = _fail(w, ev, faults, 0)
            _quarantine(w, "commit", ev, faults)
            return reply
        ev.append(("commit_ok",))                            # CommitSuccess
        w.X = dict(X2)
        w.T = None
        if faults.get("crash_after_commit"):                 # review I3: dies before the barrier
            ev.append(("crash_after_commit",))
            w.H, w.pending = None, []
            return SILENCE
        if faults.get("ploss_after_commit"):                 # a power loss there, under R_power
            keep = faults["ploss_after_commit"] == "keep"
            ev.append(("ploss_after_commit", keep))
            if not keep:
                w.X[k] = w.D[k] if k in w.D else None
                if w.X[k] is None:
                    del w.X[k]
            _power_off(w, keep)
            return SILENCE
        if faults.get("barrier"):                            # guard:durability_barrier, failing
            ev.append(("barrier_fail",))
            _quarantine(w, "barrier", ev, faults)
            return STORAGE_ERROR
        ev.append(("barrier_ok",))                           # BarrierSuccess: r is established
        w.D[k] = r
        w.hist.setdefault(k, []).append(r)
        if not _authorize(w, ev):
            return SILENCE
        _sign_under_permit(w, ev, k, r, cfg)
        return obs_A
    # N1, N2, P1: the transaction held one SELECT; ROLLBACK it.
    if _rollback_fails(faults, 0):
        ev.append(("rollback_fail",))
        _quarantine(w, "rollback", ev, faults)
        return _fail_closed(w, ev, faults, 1)
    ev.append(("rollback_ok",))
    w.T = None
    if guard == "P1":
        if not _authorize(w, ev):
            return SILENCE
        _sign_under_permit(w, ev, k, w.X[k], cfg)
    return obs_A


def _query(w, ev, k, faults, cfg):
    if QUERY_HEALTH_FIRST and w.H != HEALTHY:
        ev.append(("stop_quarantined",))
        return SILENCE
    if not _autocommit_check(w, ev, faults):
        return SILENCE
    if faults.get("read"):
        ev.append(("select_fail",))
        return SILENCE                                       # H16: silence, no quarantine
    ev.append(("select",))     # at the code it may roll back a hot journal: not read-only (R1c F1)
    if not _authorize(w, ev):
        return SILENCE
    visible = dict(w.X)
    visible.update(w.T or {})                                # what the connection reads
    u = visible.get(k, s_a.N0)
    _sign_under_permit(w, ev, k, u, cfg)
    return ("receipt", k, u)


def request(w, cfg, k, f, faults=None):
    """One request on a running witness (§3.2): S_A decides; the store-free guards answer as T_A does in
    either health; a store guard runs one critical section under the store mutex."""
    faults = dict(faults or {})
    _check(faults, FAULT_KEYS)
    if w.H is None:
        raise ValueError("no process: the connection is refused")
    X2, guard, obs_A = s_a.T_A(w.X, k, f)
    w2 = w.copy()
    w2.cfg = cfg
    ev = []
    if guard not in STORE_GUARDS:
        obs = obs_A
    else:
        ev.append(("lock",))
        if faults.get("poisoned"):
            ev.append(("poisoned",))
            _quarantine(w2, "poisoned", ev, faults)
        if guard == "G6":
            obs = _query(w2, ev, k, faults, cfg)
        else:
            obs = _advance(w2, ev, k, guard, X2, obs_A, faults, cfg)
        ev.append(("unlock",))
    return w2, _record("request", w, w2, ev, k=k, f=f, faults=faults, guard=guard, obs=obs)


def emit(w):
    """The oldest signed line is handed to send_all (outside the critical section)."""
    if not w.pending:
        raise ValueError("nothing to emit")
    w2 = w.copy()
    item = w2.pending.pop(0)
    ev = []
    _emit_line(w2, ev, item, w2.cfg)
    return w2, _record("emit", w, w2, ev)


def crash(w):
    """A process crash (SIGKILL; R_crash): the committed state stays, H and the unsent lines are lost."""
    if w.H is None:
        raise ValueError("no process")
    w2 = w.copy()
    ev = [("crash", len(w2.pending))]
    w2.H, w2.pending, w2.T = None, [], None
    return w2, _record("crash", w, w2, ev)


def power_loss(w, honest=True, keep=False, lose_marker=False):
    """A power loss. Honest (R_power holds): an established value survives; a committed value that was
    not established survives iff `keep`; a persisted marker survives. Not honest (R_power fails): each
    key reverts to the established value before its newest one, so an acknowledged commit is lost, and
    the marker is lost if `lose_marker`."""
    w2 = w.copy()
    ev = [("power_loss", honest)]
    X = {}
    for k in set(w.X) | set(w.D):
        if honest:
            v = w.X.get(k) if (keep or w.X.get(k) == w.D.get(k)) else w.D.get(k)
        else:
            h = w2.hist.get(k, [])
            if h:
                h.pop()                       # the newest established value is lost
            v = h[-1] if h else None
        if v is not None:
            X[k] = v
    w2.X, w2.D = X, dict(X)
    _power_off(w2, keep)
    if not honest and lose_marker:
        w2.M = False
    return w2, _record("power_loss", w, w2, ev)


def _power_off(w, keep):
    """The process and the open transaction are gone. A marker that was created but never fsynced survives
    iff `keep` (a power loss chooses); a synced one survives (R_power). D := X: what is on disk now."""
    w.D = dict(w.X)
    w.H, w.pending, w.T = None, [], None
    if w.M and not w.M_synced and not keep:
        w.M = False


def recover(w):
    """Operator recovery (spec §12.3), offline: diagnosis, integrity check, reconciliation; then the
    operator removes the marker. The only transition that clears M and F."""
    if w.H is not None:
        raise ValueError("recovery is offline")
    w2 = w.copy()
    w2.M = w2.M_synced = w2.F = False
    return w2, _record("recover", w, w2, [("recovered",)])


def start(w, faults=None, dgq=False):
    """A process start (§3.4). With `dgq`, the deployment gate DG-Q: a witness with an observed,
    unrecovered fault is not started. Then the code: a marker refuses (exit 3) before the database is
    opened; a synchronous readback error or a failed startup barrier quarantines, attempts the marker
    and exits 3; otherwise Healthy, and the startup barrier establishes what is committed (R_power)."""
    faults = dict(faults or {})
    _check(faults, START_FAULT_KEYS)
    if w.H is not None:
        raise ValueError("already running")
    w2 = w.copy()
    ev = []
    if dgq and w.F:
        ev.append(("dgq_blocks",))
        return w2, _record("start", w, w2, ev)
    w2.epoch += 1
    if _marker_refuses(w2):
        ev += [("marker_present",), ("exit3", "marker")]
        return w2, _record("start", w, w2, ev)
    ev.append(("open",))
    for fault in ("readback", "startup_barrier"):
        if faults.get(fault):
            ev.append((fault + "_fail",))
            _quarantine(w2, fault, ev, faults)
            ev.append(("exit3", fault))
            w2.H = None
            return w2, _record("start", w, w2, ev)
    ev.append(("startup_barrier_ok",))
    w2.H = HEALTHY
    w2.D = dict(w2.X)
    for k, v in w2.X.items():
        if not w2.hist.get(k) or w2.hist[k][-1] != v:
            w2.hist.setdefault(k, []).append(v)
    return w2, _record("start", w, w2, ev)

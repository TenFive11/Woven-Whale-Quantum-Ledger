"""The anchor type A = (g, c, R) and a simulated linearizable compare-and-advance cell.

Specification: docs/research/anchoring/advance-anchor-interface.md (sections 2 to 4). This module is a
model of the interface, not of any device: every device behaviour here is a requirement on a
backing device, and the control kinds break one requirement each. Stdlib only. Never run with -O.
"""
from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from typing import NamedTuple, Optional, Tuple

COMMITTED = "Committed"
REJECTED = "Rejected"
UNCERTAIN = "Uncertain"
UNAVAILABLE = "Unavailable"
OUTCOMES = (COMMITTED, REJECTED, UNCERTAIN, UNAVAILABLE)

# What the cell decided for one request. "Applied" and "Idempotent" answer Committed; the two
# reasons answer Rejected(reason).
APPLIED, IDEMPOTENT, MISMATCH, NOT_SUCCESSOR = "Applied", "Idempotent", "Mismatch", "NotSuccessor"
REJECT_REASONS = (MISMATCH, NOT_SUCCESSOR)

ROOT_DOMAIN = b"woven.anchor-sim.root.v1|"
_HEX = frozenset("0123456789abcdef")

# "cas" is the specified cell. The others are negative controls:
# - "no_compare": a blind write checked only against the caller's own view (the pinned reference's
#   WitnessAnchor.advance, which compares with its in-memory document, never with the file);
# - "accepts_rollback": compares, but does not check that A_next is a successor;
# - "unavailable_after_apply": the specified cell, except that the Unavailable fault applies the
#   write and then reports Unavailable;
# - "accepts_same_counter": compares, but accepts c_next = c_expected (a same-counter rewrite);
# - "accepts_jump": compares, but accepts any c_next > c_expected;
# - "accepts_generation_change": compares, but accepts g_next = g_expected + 1;
# - "cas_weakened_rule": the cas cell with its own successor rule weakened to c_next > c_expected
#   (fix round 2, N2: the monitor's S6 must not share the cell's rule).
DEVICE_KINDS = ("cas", "no_compare", "accepts_rollback", "unavailable_after_apply", "accepts_same_counter",
                "accepts_jump", "accepts_generation_change", "cas_weakened_rule")

# Per-call faults of the device link. "*_applied": the device processed the request (its own rule
# decides whether anything changed) and the caller cannot know; "*_not_applied": it never did.
DEVICE_FAULTS = (None, "unavailable", "lost_ack", "timeout_applied", "timeout_not_applied",
                 "eio_applied", "eio_not_applied")


class Anchor(NamedTuple):
    """A = (g, c, R): generation, counter, and R, the root of the witness's whole authenticated state
    at counter c, bound to the witness identity, g, c and the parent root."""
    g: int
    c: int
    R: str


@lru_cache(maxsize=None)
def root(w: str, g: int, c: int, parent_R: str, change: str) -> str:
    """R = SHA-256(domain || canonical [w, g, c, parent R, change]). In the specification the last
    element is the canonical encoding of the whole state; here a change label stands for it."""
    body = json.dumps([w, g, c, parent_R, change], separators=(",", ":"), sort_keys=True).encode()
    return hashlib.sha256(ROOT_DOMAIN + body).hexdigest()


def genesis(w: str, g: int) -> Anchor:
    return Anchor(g, 0, root(w, g, 0, "", "genesis"))


def successor(a: Anchor, w: str, change: str) -> Anchor:
    return Anchor(a.g, a.c + 1, root(w, a.g, a.c + 1, a.R, change))


def is_bound(a_next: Anchor, w: str, a_exp: Anchor, change: str) -> bool:
    """Caller-side check: A_next's root is the root of this change applied to A_expected's state."""
    return a_next == successor(a_exp, w, change)


def well_formed_root(R: object) -> bool:
    return isinstance(R, str) and len(R) == 64 and set(R) <= _HEX


def valid_successor(a: Anchor, b: Anchor, c_max: Optional[int] = None) -> bool:
    """Device-side precondition: the same generation, the counter plus exactly one (within the
    range when one is given), a well-formed root different from the expected one."""
    return (b.g == a.g and b.c == a.c + 1 and (c_max is None or b.c <= c_max)
            and well_formed_root(b.R) and b.R != a.R)


def weakened_valid_successor(a: Anchor, b: Anchor, c_max: Optional[int] = None) -> bool:
    """Control (l): valid_successor with 'plus exactly one' weakened to 'greater'."""
    return (b.g == a.g and b.c > a.c and (c_max is None or b.c <= c_max)
            and well_formed_root(b.R) and b.R != a.R)


def anchor_le(a: Anchor, b: Anchor) -> bool:
    """The anchor order: same generation, and a lower counter or the same anchor."""
    return a.g == b.g and (a.c < b.c or a == b)


def _successor_rule(kind: str, exp: Anchor, nxt: Anchor, c_max: Optional[int]) -> bool:
    if kind == "accepts_rollback":
        return nxt.g == exp.g and well_formed_root(nxt.R) and nxt != exp
    if kind == "accepts_same_counter":
        return (nxt.g == exp.g and nxt.c in (exp.c, exp.c + 1) and well_formed_root(nxt.R)
                and nxt.R != exp.R)
    if kind == "accepts_jump":
        return nxt.g == exp.g and nxt.c > exp.c and well_formed_root(nxt.R) and nxt.R != exp.R
    if kind == "cas_weakened_rule":
        return weakened_valid_successor(exp, nxt, c_max)
    if kind == "accepts_generation_change":
        return (nxt.g in (exp.g, exp.g + 1) and nxt.c == exp.c + 1 and well_formed_root(nxt.R)
                and nxt.R != exp.R)
    return valid_successor(exp, nxt, c_max)


def decide(kind: str, cur: Anchor, prev: Optional[Anchor], exp: Anchor, nxt: Anchor,
           c_max: Optional[int] = None) -> Tuple[Optional[Anchor], str]:
    """The linearization point of one AdvanceAnchor: (new durable state or None, decision).

    An identical copy of the request the cell applied last (cur = A_next and the anchor before it
    = A_expected) is answered Committed and changes nothing (Idempotent). Any other request whose
    expectation is not the current anchor is Rejected(Mismatch); a current expectation with an
    A_next that is not a valid successor is Rejected(NotSuccessor)."""
    if kind not in DEVICE_KINDS:
        raise ValueError(f"unknown device kind {kind!r}")
    if kind != "no_compare" and cur == nxt and prev == exp:
        return None, IDEMPOTENT
    if kind == "no_compare":
        return (nxt, APPLIED) if valid_successor(exp, nxt, c_max) else (None, NOT_SUCCESSOR)
    if cur != exp:
        return None, MISMATCH
    return (nxt, APPLIED) if _successor_rule(kind, exp, nxt, c_max) else (None, NOT_SUCCESSOR)


def device_step(kind: str, cur: Anchor, exp: Anchor, nxt: Anchor) -> Optional[Anchor]:
    """decide() without the previous anchor and the range: the new durable state, or None."""
    return decide(kind, cur, None, exp, nxt)[0]


class Device:
    """One simulated anchor cell, for direct calls. The explorer uses decide() directly."""

    def __init__(self, initial: Anchor, kind: str = "cas", c_max: Optional[int] = None) -> None:
        if kind not in DEVICE_KINDS:
            raise ValueError(f"unknown device kind {kind!r}")
        self.kind, self.c_max = kind, c_max
        self.cur = initial
        self.history: Tuple[Anchor, ...] = (initial,)
        self.last_reason: Optional[str] = None

    @property
    def prev(self) -> Optional[Anchor]:
        return self.history[-2] if len(self.history) > 1 else None

    def _process(self, exp: Anchor, nxt: Anchor) -> str:
        new, why = decide(self.kind, self.cur, self.prev, exp, nxt, self.c_max)
        self.last_reason = why
        if new is not None:
            self.cur = new
            self.history += (new,)
        return why

    def read(self, fault: Optional[str] = None):
        return UNAVAILABLE if fault == "unavailable" else self.cur

    def advance(self, exp: Anchor, nxt: Anchor, fault: Optional[str] = None) -> str:
        if fault not in DEVICE_FAULTS:
            raise ValueError(f"unknown fault {fault!r}")
        if fault is None:
            return COMMITTED if self._process(exp, nxt) in (APPLIED, IDEMPOTENT) else REJECTED
        if fault == "unavailable":
            if self.kind == "unavailable_after_apply":
                self._process(exp, nxt)
            return UNAVAILABLE
        if fault in ("lost_ack", "timeout_applied", "eio_applied"):
            self._process(exp, nxt)
        return UNCERTAIN

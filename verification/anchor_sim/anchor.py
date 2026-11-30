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

ROOT_DOMAIN = b"woven.anchor-sim.root.v1|"
_HEX = frozenset("0123456789abcdef")

# "cas" is the specified cell. The others are negative controls:
# - "no_compare": a blind write checked only against the caller's own view (the pinned reference's
#   WitnessAnchor.advance, which compares with its in-memory document, never with the file);
# - "accepts_rollback": compares, but does not check that A_next is a successor;
# - "unavailable_after_apply": the specified cell, except that the Unavailable fault applies the
#   write and then reports Unavailable.
DEVICE_KINDS = ("cas", "no_compare", "accepts_rollback", "unavailable_after_apply")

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


def valid_successor(a: Anchor, b: Anchor) -> bool:
    """Device-side precondition: the same generation, the counter plus exactly one, a well-formed
    root different from the expected one."""
    return b.g == a.g and b.c == a.c + 1 and well_formed_root(b.R) and b.R != a.R


def anchor_le(a: Anchor, b: Anchor) -> bool:
    """The anchor order: same generation, and a lower counter or the same anchor."""
    return a.g == b.g and (a.c < b.c or a == b)


def device_step(kind: str, cur: Anchor, exp: Anchor, nxt: Anchor) -> Optional[Anchor]:
    """The linearization point of one AdvanceAnchor: the new durable state, or None if unchanged."""
    if kind in ("cas", "unavailable_after_apply"):
        return nxt if cur == exp and valid_successor(exp, nxt) else None
    if kind == "no_compare":
        return nxt if valid_successor(exp, nxt) else None
    if kind == "accepts_rollback":
        return nxt if cur == exp and nxt.g == exp.g and well_formed_root(nxt.R) and nxt != exp else None
    raise ValueError(f"unknown device kind {kind!r}")


class Device:
    """One simulated anchor cell, for direct calls. The explorer uses device_step directly."""

    def __init__(self, initial: Anchor, kind: str = "cas") -> None:
        if kind not in DEVICE_KINDS:
            raise ValueError(f"unknown device kind {kind!r}")
        self.kind = kind
        self.cur = initial
        self.history: Tuple[Anchor, ...] = (initial,)

    def _process(self, exp: Anchor, nxt: Anchor) -> bool:
        new = device_step(self.kind, self.cur, exp, nxt)
        if new is None:
            return False
        self.cur = new
        self.history += (new,)
        return True

    def read(self, fault: Optional[str] = None):
        return UNAVAILABLE if fault == "unavailable" else self.cur

    def advance(self, exp: Anchor, nxt: Anchor, fault: Optional[str] = None) -> str:
        if fault not in DEVICE_FAULTS:
            raise ValueError(f"unknown fault {fault!r}")
        if fault is None:
            return COMMITTED if self._process(exp, nxt) else REJECTED
        if fault == "unavailable":
            if self.kind == "unavailable_after_apply":
                self._process(exp, nxt)
            return UNAVAILABLE
        if fault in ("lost_ack", "timeout_applied", "eio_applied"):
            self._process(exp, nxt)
        return UNCERTAIN

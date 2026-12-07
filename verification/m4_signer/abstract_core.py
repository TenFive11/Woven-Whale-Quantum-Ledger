"""One honest validator of formal/formal_p2_corrected/WovenP2_Core.tla, transcribed.

The local state is (curRound, step, lockedVal, lockedRound, rMaxSigned, pvProofHist) plus the
validator's own prevotes and precommits. HasPrevoteQC is read from the environment `qc`, a set of
(round, value) pairs: the model's over-approximation of every other signer (it may hold a QC for
two values in one round, which the core's quorums exclude; more environments only make the check
stronger). Constants: UNLOCK_ENABLED = TRUE, UNSAFE_UNLOCK = FALSE, CRASH_ENABLED = TRUE.

Each action returns the successor state, or raises RefinementError naming the first guard of the
core that does not hold. Line numbers are those of WovenP2_Core.tla.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import FrozenSet, Optional, Sequence, Tuple

NIL = "Nil"
LOCKED_UNKNOWN = "LockedUnknown"
ABSENT = "ABSENT"
PROPOSE, PREVOTE, PRECOMMIT = "PROPOSE", "PREVOTE", "PRECOMMIT"

QC = FrozenSet[Tuple[int, str]]


class RefinementError(Exception):
    """A concrete step whose abstract action is not enabled."""

    def __init__(self, action: str, reason: str) -> None:
        super().__init__(f"{action}: {reason}")
        self.action = action
        self.reason = reason


@dataclass(frozen=True)
class CoreState:
    cur_round: int = 0
    step: str = PROPOSE
    locked_val: str = NIL
    locked_round: int = -1
    r_max_signed: int = -1
    prevotes: Tuple[Tuple[int, str], ...] = ()      # own (round, value), sorted
    precommits: Tuple[Tuple[int, str], ...] = ()
    pv_proof: Tuple[Tuple[int, int], ...] = ()      # pvProofHist entries that differ from -1


def _own(votes: Sequence[Tuple[int, str]], r: int) -> str:
    """OwnPrevote / OwnPrecommit (lines 83-91)."""
    for vr, v in votes:
        if vr == r:
            return v
    return ABSENT


def _add(votes: Tuple, item: Tuple) -> Tuple:
    return tuple(sorted(set(votes) | {item}))


def _proof(s: CoreState, r: int) -> int:
    for pr, vr in s.pv_proof:
        if pr == r:
            return vr
    return -1


def _set_proof(s: CoreState, r: int, vr: int) -> Tuple[Tuple[int, int], ...]:
    kept = [(pr, x) for pr, x in s.pv_proof if pr != r]
    if vr != -1:
        kept.append((r, vr))
    return tuple(sorted(kept))


def _require(cond: bool, action: str, reason: str) -> None:
    if not cond:
        raise RefinementError(action, reason)


def unlock_proof_valid(s: CoreState, r: int, v: str, vr: int, qc: QC, rounds: Sequence[int],
                       values: Sequence[str]) -> bool:
    """PriorRoundUnlockProofValid (lines 93-100), with UNLOCK_ENABLED = TRUE."""
    return (s.locked_val in values
            and v in values and v != s.locked_val
            and s.locked_round >= 0
            and vr in rounds
            and s.locked_round <= vr < r
            and (vr, v) in qc)


def prevote_value(s: CoreState, v: str, vr: int, qc: QC, rounds: Sequence[int],
                  values: Sequence[str]) -> Tuple[CoreState, str]:
    """HonestPrevoteValue (lines 115-133). Returns the state and the disjunct that held."""
    a = "HonestPrevoteValue"
    r, u, rl = s.cur_round, s.locked_val, s.locked_round
    _require(v in values, a, "v not in Values")
    _require(u != LOCKED_UNKNOWN, a, "lockedVal = LockedUnknown")
    _require(s.step == PROPOSE, a, "step # PROPOSE")
    _require(_own(s.prevotes, r) == ABSENT, a, "own prevote present at this round")
    if u == NIL and rl == -1 and vr == -1:
        branch = "fresh"
    elif u == v and rl >= 0 and vr == -1:
        branch = "locked_value"
    elif unlock_proof_valid(s, r, v, vr, qc, rounds, values):
        branch = "unlock_proof"
    else:
        raise RefinementError(a, "no disjunct of the lock rule holds (UNSAFE_UNLOCK = FALSE)")
    return replace(
        s,
        prevotes=_add(s.prevotes, (r, v)),
        pv_proof=_set_proof(s, r, vr),
        r_max_signed=max(s.r_max_signed, r),
        step=PREVOTE,
    ), branch


def prevote_nil(s: CoreState) -> CoreState:
    """HonestPrevoteNil (lines 135-144)."""
    a = "HonestPrevoteNil"
    r = s.cur_round
    _require(s.locked_val != LOCKED_UNKNOWN, a, "lockedVal = LockedUnknown")
    _require(s.step == PROPOSE, a, "step # PROPOSE")
    _require(_own(s.prevotes, r) == ABSENT, a, "own prevote present at this round")
    return replace(s, prevotes=_add(s.prevotes, (r, NIL)), r_max_signed=max(s.r_max_signed, r), step=PREVOTE)


def precommit_and_lock(s: CoreState, v: str, qc: QC, rounds: Sequence[int],
                       values: Sequence[str]) -> Tuple[CoreState, str]:
    """HonestPrecommitAndLock (lines 146-169). Returns the state and the disjunct that held."""
    a = "HonestPrecommitAndLock"
    r, u, rl = s.cur_round, s.locked_val, s.locked_round
    pv = _own(s.prevotes, r)
    _require(v in values, a, "v not in Values")
    _require(u != LOCKED_UNKNOWN, a, "lockedVal = LockedUnknown")
    _require(s.step == PREVOTE, a, "step # PREVOTE")
    _require(_own(s.precommits, r) == ABSENT, a, "own precommit present at this round")
    _require((r, v) in qc, a, "no prevote QC for (r, v)")
    _require(r > rl, a, "r <= lockedRound")
    if ((u == NIL and rl == -1) or (u == v and rl >= 0)) and pv in (NIL, v):
        branch = "lock_compatible"
    elif pv == v and unlock_proof_valid(s, r, v, _proof(s, r), qc, rounds, values):
        branch = "unlock_proof"
    else:
        raise RefinementError(a, "neither the lock rule nor the unlock proof holds (UNSAFE_UNLOCK = FALSE)")
    return replace(
        s,
        precommits=_add(s.precommits, (r, v)),
        locked_val=v,
        locked_round=r,
        r_max_signed=max(s.r_max_signed, r),
        step=PRECOMMIT,
    ), branch


def precommit_nil(s: CoreState) -> CoreState:
    """HonestPrecommitNil (lines 171-180)."""
    a = "HonestPrecommitNil"
    r = s.cur_round
    _require(s.locked_val != LOCKED_UNKNOWN, a, "lockedVal = LockedUnknown")
    _require(s.step == PREVOTE, a, "step # PREVOTE")
    _require(_own(s.precommits, r) == ABSENT, a, "own precommit present at this round")
    return replace(s, precommits=_add(s.precommits, (r, NIL)), r_max_signed=max(s.r_max_signed, r), step=PRECOMMIT)


def advance_round(s: CoreState, r_next: int, rounds: Sequence[int]) -> CoreState:
    """HonestAdvanceRound (lines 182-188)."""
    a = "HonestAdvanceRound"
    _require(s.locked_val != LOCKED_UNKNOWN, a, "lockedVal = LockedUnknown")
    _require(r_next in rounds and r_next > s.cur_round, a, "rNext not a later round")
    return replace(s, cur_round=r_next, step=PROPOSE)


def crash(s: CoreState) -> CoreState:
    """CrashToQuarantine (lines 199-205)."""
    _require(s.locked_val != LOCKED_UNKNOWN, "CrashToQuarantine", "already LockedUnknown")
    return replace(s, locked_val=LOCKED_UNKNOWN, locked_round=-2)


def resume(s: CoreState, r_resume: int, rounds: Sequence[int], values: Sequence[str]) -> CoreState:
    """ResumeIncompleteHeight (lines 207-224): the lock is the own highest value precommit."""
    a = "ResumeIncompleteHeight"
    _require(s.locked_val == LOCKED_UNKNOWN, a, "lockedVal # LockedUnknown")
    _require(r_resume in rounds, a, "rResume not in Rounds")
    _require(r_resume > s.r_max_signed, a, "rResume <= rMaxSigned")
    own_values = [(r, v) for r, v in s.precommits if v in values]
    rec: Optional[Tuple[int, str]] = max(own_values) if own_values else None
    return replace(
        s,
        locked_val=rec[1] if rec else NIL,
        locked_round=rec[0] if rec else -1,
        cur_round=r_resume,
        step=PROPOSE,
    )

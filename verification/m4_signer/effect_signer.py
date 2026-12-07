"""The concrete signer of one validator key at one height: a state machine over nine effects.

The effects, in the order of one vote (docs/research/m4/architecture-preparation.md section 3.1,
with the record moved before the signature, see below):

    Admit                 P0 to P4: gates, evidence and lock rule, slot lookup (no durable effect)
    PersistIntent         D1: the journal row, written atomically (OK, UNCERTAIN landed, UNCERTAIN lost)
    Attest                D2 and D4: the exact request to the witnesses, then the receipt check
    PersistAuthorizedSlot D6: the slot record, exchanged atomically with the journal row
    SignAndRelease        D5 and D7: sign the recorded operation and release it
    RetransmitExact       a repeated request for a recorded slot releases the recorded operation
    AdvanceRound          a later round, with nothing pending
    Crash                 memory is lost; the disk (slots and journal) survives
    Restart               operator restart: rebuild from the disk, resume a journalled request unchanged

Environment events (not effects of the signer): a duplicate completion of the last record (a
delayed storage callback), and the growth of the prevote-QC environment.

Differences from the reference and from the design pasted on 2026-12-07 (the README lists them):
- Record before sign (D6 before D5). The reference signs in memory, then records (`_finish_vote`).
  Here nothing is signed before the slot is durable, so an UNCERTAIN record never leaves a signature
  in memory.
- An UNCERTAIN durable write (the write may or may not have landed) quarantines the process; only a
  crash and an operator restart leave quarantine, and the restart reads what actually landed.
- A restart resumes a journalled request unchanged (the reference's G2 and G3 behaviour), with the
  round floor above every recorded or journalled round. The pasted design refused to restart with a
  pending request, citing O5.1; O5.1 is HOLD and is not modelled.
- A Nil prevote or precommit needs no justification, as in the core.

Concrete code only: the core's guards are not imported here. The monitor in search.py compares the
two. Operations are (seq, phase, round, value, unlock_round); seq is 2 * round + 1 for a prevote and
2 * round + 2 for a precommit, a strictly increasing function of the slot (R1-S.8).
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Dict, FrozenSet, Optional, Sequence, Tuple

from .receipts import DOMAIN, GENERATION, POLICY, ROSTER, THRESHOLD, Receipt, receipt_set

PV, PC = "PV", "PC"
NIL = "Nil"
OK, UNCERTAIN_LANDED, UNCERTAIN_LOST = "OK", "UNCERTAIN_LANDED", "UNCERTAIN_LOST"
OUTCOMES = (OK, UNCERTAIN_LANDED, UNCERTAIN_LOST)

# Stages of the one pending request (memory).
REQUESTED, JOURNALED, BACKED, SEALED, SEAL_UNCERTAIN = "REQUESTED", "JOURNALED", "BACKED", "SEALED", "SEAL_UNCERTAIN"

Op = Tuple[int, str, int, str, int]

# Planted mutations: each disables one guard; the value is the violation the search must report.
MUTATIONS: Dict[str, str] = {
    "release_before_seal": "RELEASE_UNSEALED",
    "uncertain_intent_as_ok": "JOURNAL_FIRST",
    "uncertain_seal_as_ok": "RELEASE_UNSEALED",
    "duplicate_completion_clears_journal": "RESUME_LOST",
    "quarantine_release_bypass": "RELEASE_QUARANTINED",
    "receipt_threshold_two": "UNBACKED",
    "receipt_op_digest_unchecked": "UNBACKED",
    "receipt_domain_unchecked": "UNBACKED",
    "receipt_witnesses_not_distinct": "UNBACKED",
    "receipt_roster_unchecked": "UNBACKED",
    "receipt_generation_unchecked": "UNBACKED",
    "receipt_policy_unchecked": "UNBACKED",
    "slot_check_skipped": "SLOT_UNIQUE",
    "restart_floor_not_above_max": "REFINEMENT",
    "lock_rule_ignored": "REFINEMENT",
    "unlock_round_below_lock": "REFINEMENT",
    "precommit_without_qc": "REFINEMENT",
    "precommit_prevote_mismatch": "REFINEMENT",
    "one_pending_skipped": "ONE_OP_PER_SEQ",
    "restart_ignores_journal": "ONE_OP_PER_SEQ",
    "certificate_unverified": "REFINEMENT",
    "attest_before_journal": "JOURNAL_FIRST",
    "proof_without_lock_accepted": "REFINEMENT",
    "proof_for_locked_value_accepted": "REFINEMENT",
    "unlock_round_not_below_current": "REFINEMENT",
    "precommit_without_own_prevote": "REFINEMENT",
    "precommit_unlock_unchecked": "REFINEMENT",
    "receipt_seq_unchecked": "UNBACKED",
    "advance_while_pending": "REFINEMENT",
    "seal_without_receipts": "UNBACKED",
    "quarantine_ignored": "QUARANTINE_EFFECT",
    "admit_outside_rounds": "REFINEMENT",
    "advance_not_later": "REFINEMENT",
    "prevote_certificate_unverified": "REFINEMENT",
    "intent_stage_unchecked": "REFINEMENT",
}

# Every refusal site, classified. The suite checks that this covers every Refused(...) in this file,
# that each code occurs once, that each mutation and probe named here exists, and that a code is
# "unreached" exactly when the complete unmutated three-round search never raises it (the search
# counts every refusal it meets):
# - "mutation:<name>": a planted mutation disables it and the search detects it;
# - "probe:<case>": docs/research/m4-effect-signer/redundant_guards.py removes it and the complete
#   three-round search finds no violation of the ten checks: a surviving mutant, not proof of
#   redundancy (README section 2.2.1 classifies each one); the guard is kept;
# - "unreached:<reason>": never raised in the unmutated search, for the reason given (Argued).
GUARDS: Dict[str, Tuple[str, ...]] = {
    "DOWN": ("unreached:the search offers a process that is down only a restart",),
    "QUARANTINED": ("mutation:quarantine_ignored",),
    "ADMIT_PENDING": ("mutation:one_pending_skipped",),
    "ADMIT_ROUND": ("mutation:admit_outside_rounds",),
    "EQUIVOCATION": ("mutation:slot_check_skipped",),
    "NIL_WITH_PROOF": ("probe:nil_with_proof",),
    "PROOF_WITHOUT_LOCK": ("mutation:proof_without_lock_accepted",),
    "PROOF_FOR_LOCKED_VALUE": ("mutation:proof_for_locked_value_accepted",),
    "PREVOTE_UNLOCK_ROUND": ("mutation:unlock_round_below_lock", "mutation:unlock_round_not_below_current",
                             "mutation:lock_rule_ignored"),
    "PREVOTE_CERTIFICATE": ("mutation:prevote_certificate_unverified", "mutation:certificate_unverified"),
    "NO_OWN_PREVOTE": ("mutation:precommit_without_own_prevote",),
    "PRECOMMIT_WITH_PROOF": ("probe:precommit_with_proof",),
    "PRECOMMIT_CERTIFICATE": ("mutation:precommit_without_qc", "mutation:certificate_unverified"),
    "ROUND_NOT_ABOVE_LOCK": ("unreached:a lock is set by a precommit at the current round, whose slot "
                             "then refuses a different precommit there (EQUIVOCATION; the same one is "
                             "an exact retransmit); rounds only rise, and a restart puts the round "
                             "floor above every recorded round",),
    "PRECOMMIT_PREVOTE_MISMATCH": ("mutation:precommit_prevote_mismatch",),
    "PRECOMMIT_UNLOCK_PREVOTE_MISMATCH": ("mutation:precommit_unlock_unchecked", "probe:precommit_unlock_mismatch"),
    "PRECOMMIT_UNLOCK_ROUND": ("unreached:an own prevote for the value passed the prevote unlock guard "
                               "at this round under the same lock, and prevote QCs never disappear",),
    "PHASE": ("unreached:the search offers only the phases PV and PC",),
    "INTENT_STAGE": ("mutation:intent_stage_unchecked",),
    "ATTEST_STAGE": ("mutation:attest_before_journal",),
    "ATTEST_NOTHING_PENDING": ("unreached:a journalled stage always has a pending operation",),
    "SEAL_STAGE": ("mutation:seal_without_receipts",),
    "SEAL_NOTHING_PENDING": ("unreached:a backed stage always has a pending operation",),
    "RELEASE_DOWN": ("unreached:the search offers a process that is down only a restart",),
    "NOTHING_TO_RELEASE": ("probe:nothing_to_release",),
    "NOT_RELEASABLE": ("mutation:release_before_seal", "mutation:uncertain_seal_as_ok",
                       "mutation:quarantine_release_bypass"),
    "ADVANCE_PENDING": ("mutation:advance_while_pending",),
    "ADVANCE_OUTSIDE_ROUNDS": ("unreached:the search offers only rounds of the configuration",),
    "ADVANCE_ROUND": ("mutation:advance_not_later",),
    "CRASH_DOWN": ("unreached:the search offers a crash only to a running process",),
    "RESTART_UP": ("unreached:the search offers a restart only to a process that is down",),
    "NO_COMPLETION": ("unreached:the environment duplicates only a completion that happened, "
                      "of a running process",),
}


class Refused(Exception):
    """The signer refuses the step; nothing changes."""


@dataclass(frozen=True)
class Signer:
    # Durable (survives a crash).
    slots: Tuple[Op, ...] = ()
    journal: Optional[Op] = None
    # Memory.
    up: bool = True
    quarantined: bool = False
    cur_round: int = 0
    lock: Optional[Tuple[str, int]] = None
    r_max: int = -1
    pending: Optional[Op] = None
    stage: str = ""
    last_completed: Optional[Op] = None


def make_op(phase: str, r: int, v: str, vr: int) -> Op:
    return (2 * r + (1 if phase == PV else 2), phase, r, v, vr)


def recorded(slots: Sequence[Op], phase: str, r: int) -> Optional[Op]:
    for op in slots:
        if op[1] == phase and op[2] == r:
            return op
    return None


def step_of(s: Signer) -> str:
    if recorded(s.slots, PC, s.cur_round) is not None:
        return "PRECOMMIT"
    if recorded(s.slots, PV, s.cur_round) is not None:
        return "PREVOTE"
    return "PROPOSE"


def _live(s: Signer, mutation: Optional[str] = None) -> None:
    if not s.up:
        raise Refused("DOWN")
    if s.quarantined and mutation != "quarantine_ignored":
        raise Refused("QUARANTINED")


def admit(s: Signer, phase: str, v: str, vr: int, qc: FrozenSet[Tuple[int, str]],
          rounds: Sequence[int], mutation: Optional[str]) -> Tuple[Signer, Op, bool]:
    """P0 to P4. Returns (state, op, retransmit). A retransmit leaves the state unchanged."""
    _live(s, mutation)
    if s.pending is not None and mutation != "one_pending_skipped":
        raise Refused("ADMIT_PENDING")
    r = s.cur_round
    if r not in rounds and mutation != "admit_outside_rounds":
        raise Refused("ADMIT_ROUND")
    op = make_op(phase, r, v, vr)
    prior = recorded(s.slots, phase, r)
    if prior is not None:
        if prior == op:
            return s, op, True
        if mutation != "slot_check_skipped":
            raise Refused("EQUIVOCATION")

    def verified(cr: int, cv: str) -> bool:
        # VerifyCertificate, in process: the cited prevote QC must exist.
        return (cr, cv) in qc or mutation == "certificate_unverified"

    lock_v, lock_r = s.lock if s.lock is not None else (None, -1)
    if phase == PV:
        if v == NIL:
            if vr != -1:
                raise Refused("NIL_WITH_PROOF")
        elif lock_v is None:
            if vr != -1 and mutation != "proof_without_lock_accepted":
                raise Refused("PROOF_WITHOUT_LOCK")
        elif v == lock_v:
            if vr != -1 and mutation != "proof_for_locked_value_accepted":
                raise Refused("PROOF_FOR_LOCKED_VALUE")
        elif not (vr == -1 and mutation == "lock_rule_ignored"):
            floor = 0 if mutation == "unlock_round_below_lock" else lock_r
            ceiling = r + 1 if mutation == "unlock_round_not_below_current" else r
            if not floor <= vr < ceiling:
                raise Refused("PREVOTE_UNLOCK_ROUND")
            if not (verified(vr, v) or mutation == "prevote_certificate_unverified"):
                raise Refused("PREVOTE_CERTIFICATE")
    elif phase == PC:
        own = recorded(s.slots, PV, r)
        if own is None:
            if mutation != "precommit_without_own_prevote":
                raise Refused("NO_OWN_PREVOTE")
            own = make_op(PV, r, NIL, -1)
        if vr != -1:
            raise Refused("PRECOMMIT_WITH_PROOF")
        if v != NIL:
            if not (verified(r, v) or mutation == "precommit_without_qc"):
                raise Refused("PRECOMMIT_CERTIFICATE")
            if r <= lock_r:
                raise Refused("ROUND_NOT_ABOVE_LOCK")
            own_v, own_vr = own[3], own[4]
            if lock_v is None or lock_v == v:
                if own_v not in (NIL, v) and mutation != "precommit_prevote_mismatch":
                    raise Refused("PRECOMMIT_PREVOTE_MISMATCH")
            elif mutation != "precommit_unlock_unchecked":
                if own_v != v:
                    raise Refused("PRECOMMIT_UNLOCK_PREVOTE_MISMATCH")
                if not (lock_r <= own_vr < r and verified(own_vr, v)):
                    raise Refused("PRECOMMIT_UNLOCK_ROUND")
    else:
        raise Refused("PHASE")
    return replace(s, pending=op, stage=REQUESTED), op, False


def persist_intent(s: Signer, outcome: str, mutation: Optional[str]) -> Signer:
    """D1: the journal row for the pending request."""
    _live(s, mutation)
    if s.stage != REQUESTED and mutation != "intent_stage_unchecked":
        raise Refused("INTENT_STAGE")
    landed = outcome in (OK, UNCERTAIN_LANDED)
    journal = s.pending if landed else s.journal
    if outcome == OK or mutation == "uncertain_intent_as_ok":
        return replace(s, journal=journal, stage=JOURNALED)
    return replace(s, journal=journal, quarantined=True)


def backed(receipts: Sequence[Receipt], op: Op, mutation: Optional[str]) -> bool:
    """D4: at least THRESHOLD distinct pinned witnesses, each stating the exact tuple."""
    accepted = []
    for rc in receipts:
        if rc.domain != DOMAIN and mutation != "receipt_domain_unchecked":
            continue
        if rc.generation != GENERATION and mutation != "receipt_generation_unchecked":
            continue
        if rc.policy != POLICY and mutation != "receipt_policy_unchecked":
            continue
        if rc.seq != op[0] and mutation != "receipt_seq_unchecked":
            continue
        if rc.op != op and mutation != "receipt_op_digest_unchecked":
            continue
        if rc.witness not in ROSTER and mutation != "receipt_roster_unchecked":
            continue
        accepted.append(rc.witness)
    count = len(accepted) if mutation == "receipt_witnesses_not_distinct" else len(set(accepted))
    return count >= (2 if mutation == "receipt_threshold_two" else THRESHOLD)


def attest(s: Signer, kind: str, mutation: Optional[str]) -> Tuple[Signer, Op, Tuple[Receipt, ...], bool]:
    """D2 then D4. The witnesses see the request whether or not the receipts back it."""
    _live(s, mutation)
    if not (s.stage == JOURNALED or (mutation == "attest_before_journal" and s.stage == REQUESTED)):
        raise Refused("ATTEST_STAGE")
    op = s.pending
    if op is None:
        raise Refused("ATTEST_NOTHING_PENDING")
    receipts = receipt_set(kind, op)
    if backed(receipts, op, mutation):
        return replace(s, stage=BACKED), op, receipts, True
    return s, op, receipts, False


def persist_slot(s: Signer, outcome: str, mutation: Optional[str]) -> Signer:
    """D6, before the signature: the slot record and the deletion of its journal row, atomically."""
    _live(s, mutation)
    stages = (BACKED, JOURNALED) if mutation == "seal_without_receipts" else (BACKED,)
    if s.stage not in stages:
        raise Refused("SEAL_STAGE")
    if s.pending is None:
        raise Refused("SEAL_NOTHING_PENDING")
    op = s.pending
    landed = outcome in (OK, UNCERTAIN_LANDED)
    slots = tuple(sorted(set(s.slots) | {op})) if landed else s.slots
    journal = None if landed and s.journal == op else s.journal
    if outcome == OK or mutation == "uncertain_seal_as_ok":
        lock = s.lock
        if op[1] == PC and op[3] != NIL:
            lock = (op[3], op[2])
        return replace(s, slots=slots, journal=journal, r_max=max(s.r_max, op[2]), lock=lock,
                       stage=SEALED, last_completed=op)
    return replace(s, slots=slots, journal=journal, quarantined=True, stage=SEAL_UNCERTAIN)


def release(s: Signer, mutation: Optional[str]) -> Tuple[Signer, Op]:
    """D5 and D7: sign the recorded operation and release it."""
    if not s.up:
        raise Refused("RELEASE_DOWN")
    if s.pending is None:
        raise Refused("NOTHING_TO_RELEASE")
    allowed = s.stage == SEALED and not s.quarantined
    if mutation == "release_before_seal" and s.stage == BACKED and not s.quarantined:
        allowed = True
    if mutation == "quarantine_release_bypass" and s.quarantined and s.stage in (SEALED, SEAL_UNCERTAIN):
        allowed = True
    if not allowed:
        raise Refused("NOT_RELEASABLE")
    op = s.pending
    if s.stage == BACKED:
        return s, op
    return replace(s, pending=None, stage=""), op


def advance(s: Signer, r_next: int, rounds: Sequence[int], mutation: Optional[str]) -> Signer:
    _live(s, mutation)
    if s.pending is not None and mutation != "advance_while_pending":
        raise Refused("ADVANCE_PENDING")
    if r_next not in rounds:
        raise Refused("ADVANCE_OUTSIDE_ROUNDS")
    if r_next <= s.cur_round and mutation != "advance_not_later":
        raise Refused("ADVANCE_ROUND")
    return replace(s, cur_round=r_next)


def crash(s: Signer) -> Signer:
    if not s.up:
        raise Refused("CRASH_DOWN")
    return Signer(slots=s.slots, journal=s.journal, up=False)


def restart(s: Signer, mutation: Optional[str]) -> Signer:
    """Rebuild from the disk. A journalled request is resumed unchanged; the round floor is above
    every recorded or journalled round; the lock is the highest recorded or journalled value
    precommit."""
    if s.up:
        raise Refused("RESTART_UP")
    records = list(s.slots)
    pending = None
    if s.journal is not None and mutation != "restart_ignores_journal":
        records.append(s.journal)
        pending = s.journal
    r_max = max((op[2] for op in records), default=-1)
    value_pcs = [(op[2], op[3]) for op in records if op[1] == PC and op[3] != NIL]
    lock = None
    if value_pcs:
        lr, lv = max(value_pcs)
        lock = (lv, lr)
    floor = max(r_max, 0) if mutation == "restart_floor_not_above_max" else r_max + 1
    return Signer(slots=s.slots, journal=s.journal, up=True, cur_round=floor, lock=lock, r_max=r_max,
                  pending=pending, stage=JOURNALED if pending is not None else "")


def duplicate_completion(s: Signer, mutation: Optional[str]) -> Signer:
    """A delayed, repeated completion of the last record. It must be idempotent."""
    if not s.up or s.last_completed is None:
        raise Refused("NO_COMPLETION")
    op = s.last_completed
    slots = tuple(sorted(set(s.slots) | {op}))
    journal = None if (s.journal == op or mutation == "duplicate_completion_clears_journal") else s.journal
    return replace(s, slots=slots, journal=journal)

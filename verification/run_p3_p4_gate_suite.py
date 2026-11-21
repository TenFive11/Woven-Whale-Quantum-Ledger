#!/usr/bin/env python3
"""
run_p3_p4_gate_suite.py
Executable Gate P3 (Typed Refinement) & Gate P4 (Mandatory Durable Signer +
Certified Incomplete-Height Recovery + 14 Adversarial Negative Controls) suite.

Implements Rev 2 two-stage lock-transfer and incomplete-height recovery rules.
Python 3.10+ standard library only (zero external dependencies).
NOTE: Passing this suite advances local P3/P4 verification; Gates P2-P7 remain
OPEN pending TLAPS discharge, multi-host P5 campaigns, and external audit.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple


# =============================================================================
# 1. CANONICAL TYPES, SENTINELS & PRODUCT-QUORUM PREDICATES
# =============================================================================

class Sentinel:
    """JSON-safe typed sentinel (fixes v0.5.2 LockedUnknown TypeError)."""
    def __init__(self, name: str) -> None:
        self.name = name

    def __repr__(self) -> str:
        return self.name

    def to_json(self) -> str:
        return self.name


NIL = Sentinel("Nil")
LOCKED_UNKNOWN = Sentinel("LockedUnknown")
ABSENT = Sentinel("ABSENT")


class SignerRejection(RuntimeError):
    """Raised when a signing request violates protocol or authorization rules."""


class QuarantineHalt(RuntimeError):
    """Raised when signer is in LockedUnknown quarantine and refuses signing."""


class KernelLeaseViolation(RuntimeError):
    """Raised on unauthorized direct broadcast/decide bypass."""


class RefinementError(AssertionError):
    """Raised when concrete state transition violates alpha(c') = alpha(c) \\/ Next."""


@dataclass(frozen=True)
class Roster:
    domain: str
    epoch: int
    warp: Tuple[str, ...]
    weft: Tuple[str, ...]

    def __post_init__(self) -> None:
        if set(self.warp) & set(self.weft):
            raise ValueError("Warp and Weft axes must be disjoint")
        if not self.warp or not self.weft:
            raise ValueError("Warp and Weft must be non-empty")

    @property
    def fw(self) -> int:
        return (len(self.warp) - 1) // 3

    @property
    def fe(self) -> int:
        return (len(self.weft) - 1) // 3

    @property
    def qw(self) -> int:
        return len(self.warp) - self.fw

    @property
    def qe(self) -> int:
        return len(self.weft) - self.fe

    @property
    def all_validators(self) -> Tuple[str, ...]:
        return self.warp + self.weft

    def scheduled_proposer(self, height: int, round_num: int) -> str:
        v = self.all_validators
        return v[(height + round_num) % len(v)]

    def is_quorum(self, signers: Set[str]) -> bool:
        w_cnt = len(signers & set(self.warp))
        e_cnt = len(signers & set(self.weft))
        return w_cnt >= self.qw and e_cnt >= self.qe

    def is_weak(self, signers: Set[str]) -> bool:
        w_cnt = len(signers & set(self.warp))
        e_cnt = len(signers & set(self.weft))
        return w_cnt >= self.fw + 1 or e_cnt >= self.fe + 1


# =============================================================================
# 2. CRYPTOGRAPHIC BACKEND & AUTHENTICATED ENVELOPES
# =============================================================================

class TestKeyring:
    """
    Deterministic keyed MAC stand-in for offline stdlib testing ONLY.
    Production deployments MUST substitute Ed25519/HSM keys; production_mode
    rejects TestKeyring explicitly.
    """
    def __init__(self, validators: Tuple[str, ...], seed: str = "woven-p4-test") -> None:
        self._keys: Dict[str, bytes] = {
            v: hashlib.sha256(f"{seed}:{v}".encode()).digest() for v in validators
        }

    def sign(self, signer: str, body: bytes) -> str:
        if signer not in self._keys:
            raise SignerRejection(f"Unknown signer key: {signer}")
        return hmac.new(self._keys[signer], body, hashlib.sha256).hexdigest()

    def verify(self, signer: str, body: bytes, sig_hex: str) -> bool:
        if signer not in self._keys:
            return False
        exp = hmac.new(self._keys[signer], body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(exp, sig_hex)


def canonical_json(obj: Any) -> bytes:
    def _default(x: Any) -> Any:
        if isinstance(x, Sentinel):
            return x.to_json()
        raise TypeError(f"Non-serializable object: {type(x)}")
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=_default).encode("utf-8")


@dataclass(frozen=True)
class SignedVote:
    domain: str
    epoch: int
    height: int
    round_num: int
    kind: str  # "PREVOTE" or "PRECOMMIT"
    value: str  # Value string or "Nil"
    signer: str
    sig_hex: str

    def body_bytes(self) -> bytes:
        return canonical_json({
            "type": "VOTE", "domain": self.domain, "epoch": self.epoch,
            "height": self.height, "round": self.round_num,
            "kind": self.kind, "value": self.value, "signer": self.signer,
        })


@dataclass(frozen=True)
class QuorumCert:
    domain: str
    epoch: int
    height: int
    round_num: int
    kind: str  # "PREVOTE" or "PRECOMMIT"
    value: str
    votes: Tuple[SignedVote, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain, "epoch": self.epoch, "height": self.height,
            "round": self.round_num, "kind": self.kind, "value": self.value,
            "votes": [v.__dict__ for v in self.votes],
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "QuorumCert":
        return QuorumCert(
            domain=d["domain"], epoch=d["epoch"], height=d["height"],
            round_num=d["round"], kind=d["kind"], value=d["value"],
            votes=tuple(SignedVote(**v) for v in d["votes"]),
        )


@dataclass(frozen=True)
class SignedProposal:
    domain: str
    epoch: int
    height: int
    round_num: int
    value: str
    valid_round: int  # -1 if fresh
    proof_qc: Optional[QuorumCert]
    proposer: str
    sig_hex: str

    def body_bytes(self) -> bytes:
        return canonical_json({
            "type": "PROPOSAL", "domain": self.domain, "epoch": self.epoch,
            "height": self.height, "round": self.round_num,
            "value": self.value, "valid_round": self.valid_round,
            "proof_qc_hash": hashlib.sha256(canonical_json(self.proof_qc.to_dict())).hexdigest()
            if self.proof_qc is not None else None,
            "proposer": self.proposer,
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain, "epoch": self.epoch, "height": self.height,
            "round_num": self.round_num, "value": self.value,
            "valid_round": self.valid_round,
            "proof_qc": self.proof_qc.to_dict() if self.proof_qc else None,
            "proposer": self.proposer, "sig_hex": self.sig_hex,
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "SignedProposal":
        return SignedProposal(
            domain=d["domain"], epoch=d["epoch"], height=d["height"],
            round_num=d["round_num"], value=d["value"], valid_round=d["valid_round"],
            proof_qc=QuorumCert.from_dict(d["proof_qc"]) if d["proof_qc"] else None,
            proposer=d["proposer"], sig_hex=d["sig_hex"],
        )


# =============================================================================
# 3. EXTERNAL ANTI-ROLLBACK FENCE (HONEST SINGLE-HOST BOUNDARY)
# =============================================================================

@dataclass(frozen=True)
class WatermarkReceipt:
    witness_id: str
    key_id: str
    height: int
    max_seq: int
    max_round: int
    lock_round: int
    lock_val: str
    sig_hex: str


class ExternalAntiRollbackFence:
    """
    3-of-4 independent witness quorum interface.
    Threat-model rule: refuses production_mode=True when backed by local in-process
    or single-host fixtures (explicitly enforcing the Rev 2 threat-model boundary).
    """
    def __init__(
        self,
        witness_ids: Tuple[str, ...] = ("wit1", "wit2", "wit3", "wit4"),
        threshold: int = 3,
        independent_hosts: bool = False,
        production_mode: bool = False,
    ) -> None:
        if production_mode and not independent_hosts:
            raise SignerRejection(
                "PRODUCTION_NO_GO: Co-located witnesses on one host cannot satisfy "
                "ExternalAntiRollbackContinuity against joint rollback."
            )
        self.witness_ids = witness_ids
        self.threshold = threshold
        self.independent_hosts = independent_hosts
        self._wit_keys = TestKeyring(witness_ids, seed="woven-witness-fence")
        # witness_id -> key_id -> highest attested (height, max_seq, max_round, lock_round, lock_val)
        self._state: Dict[str, Dict[str, Tuple[int, int, int, int, str]]] = {
            w: {} for w in witness_ids
        }
        self._offline: Set[str] = set()

    def set_offline(self, witness_id: str, offline: bool = True) -> None:
        if offline:
            self._offline.add(witness_id)
        else:
            self._offline.discard(witness_id)

    def attest_advance(
        self, key_id: str, height: int, seq: int, max_round: int, lock_round: int, lock_val: str
    ) -> List[WatermarkReceipt]:
        receipts: List[WatermarkReceipt] = []
        for w in self.witness_ids:
            if w in self._offline:
                continue
            prev = self._state[w].get(key_id, (0, 0, -1, -1, "Nil"))
            # Monotonic sequence & height enforcement on each witness
            if (height, seq) < (prev[0], prev[1]):
                continue
            self._state[w][key_id] = (height, seq, max_round, lock_round, lock_val)
            body = canonical_json({
                "w": w, "k": key_id, "h": height, "seq": seq,
                "mr": max_round, "lr": lock_round, "lv": lock_val,
            })
            receipts.append(WatermarkReceipt(
                w, key_id, height, seq, max_round, lock_round, lock_val,
                self._wit_keys.sign(w, body),
            ))
        if len(receipts) < self.threshold:
            raise SignerRejection(
                f"Anti-rollback witness quorum unavailable: {len(receipts)} < {self.threshold}"
            )
        return receipts

    def verify_continuity(
        self, key_id: str, height: int, local_seq: int, local_max_round: int,
        local_lock_round: int, local_lock_val: str
    ) -> bool:
        """Verifies >= threshold witnesses confirm local store has NOT been rolled back."""
        matches = 0
        for w in self.witness_ids:
            if w in self._offline:
                continue
            rec = self._state[w].get(key_id)
            if rec is None:
                if local_seq == 0 and local_max_round == -1 and local_lock_round == -1:
                    matches += 1
                continue
            wh, wseq, wmr, wlr, wlv = rec
            if (wh == height and wseq == local_seq and wmr == local_max_round
                    and wlr == local_lock_round and wlv == local_lock_val):
                matches += 1
        return matches >= self.threshold


# =============================================================================
# 4. GATE P4: MANDATORY DURABLE SIGNER (SINGLE TRANSACTIONAL SQLITE + REV 2)
# =============================================================================

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;

CREATE TABLE IF NOT EXISTS signed_slots (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    domain         TEXT NOT NULL,
    epoch          INTEGER NOT NULL,
    height         INTEGER NOT NULL,
    round_num      INTEGER NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('PREVOTE', 'PRECOMMIT')),
    value          TEXT NOT NULL,
    body_bytes     BLOB NOT NULL,
    sig_hex        TEXT NOT NULL,
    proposal_json  TEXT,
    prior_qc_json  TEXT,
    curr_qc_json   TEXT,
    UNIQUE(domain, epoch, height, round_num, kind)
);

CREATE TABLE IF NOT EXISTS lock_history (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    height         INTEGER NOT NULL,
    lock_round     INTEGER NOT NULL,
    lock_val       TEXT NOT NULL,
    qc_json        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS precommit_intents (
    intent_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    height         INTEGER NOT NULL,
    round_num      INTEGER NOT NULL,
    value          TEXT NOT NULL,
    resolved       INTEGER NOT NULL DEFAULT 0 CHECK (resolved IN (0, 1))
);

CREATE TRIGGER IF NOT EXISTS no_update_slots BEFORE UPDATE ON signed_slots
BEGIN SELECT RAISE(ABORT, 'signed_slots is append-only'); END;

CREATE TRIGGER IF NOT EXISTS no_delete_slots BEFORE DELETE ON signed_slots
BEGIN SELECT RAISE(ABORT, 'signed_slots is append-only'); END;

CREATE TRIGGER IF NOT EXISTS no_update_locks BEFORE UPDATE ON lock_history
BEGIN SELECT RAISE(ABORT, 'lock_history is append-only'); END;

CREATE TRIGGER IF NOT EXISTS no_delete_locks BEFORE DELETE ON lock_history
BEGIN SELECT RAISE(ABORT, 'lock_history is append-only'); END;
"""


class MandatoryDurableSigner:
    """
    Single mandatory signing authority enforcing Rev 2 Stages 1-3, single-file
    file-lock exclusivity (prevents dual-process race on one key), atomic
    SQLite commit-before-broadcast, and ExternalAntiRollbackFence continuity.
    """

    def __init__(
        self,
        validator_id: str,
        roster: Roster,
        keyring: TestKeyring,
        db_path: Path,
        fence: ExternalAntiRollbackFence,
        height: int = 1,
        unlock_enabled: bool = False,
        trusted_checkpoint_verified: bool = True,
    ) -> None:
        self.validator_id = validator_id
        self.roster = roster
        self.keyring = keyring
        self.db_path = db_path
        self.fence = fence
        self.height = height
        self.unlock_enabled = unlock_enabled
        self.trusted_checkpoint_verified = trusted_checkpoint_verified

        # Exclusive OS advisory lock preventing dual processes racing on one key (P4.4)
        self._lockfile_path = db_path.with_suffix(".lock")
        self._lock_fd = open(self._lockfile_path, "a+")
        try:
            fcntl.flock(self._lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self._lock_fd.close()
            raise SignerRejection(f"Dual-process key race detected on {self._lockfile_path}") from exc

        self._conn = sqlite3.connect(str(db_path), isolation_level=None)
        self._conn.executescript(SCHEMA_SQL)

        # In-memory state starts in LockedUnknown until Stage 3 reconstruction succeeds
        self.locked_val: Any = LOCKED_UNKNOWN
        self.locked_round: int = -2
        self.r_max_signed: int = -1
        self.min_new_signing_round: int = 0
        self.quarantined: bool = True
        self._active_lease_token: Optional[str] = None
        self.broadcast_log: List[SignedVote] = []

        # Crash-injection test hooks (P4.2 / P4.4)
        self.inject_fail_before_commit: bool = False
        self.inject_fail_after_commit_before_broadcast: bool = False

        # Run Stage 3 startup reconstruction immediately
        self._startup_reconstruct()

    def close(self) -> None:
        try:
            self._conn.close()
        finally:
            try:
                fcntl.flock(self._lock_fd.fileno(), fcntl.LOCK_UN)
            finally:
                self._lock_fd.close()

    # --- Verification helpers ---

    def verify_qc(self, qc: QuorumCert, expected_height: int, expected_round: int,
                  expected_kind: str, expected_value: str) -> None:
        if qc.domain != self.roster.domain or qc.epoch != self.roster.epoch:
            raise SignerRejection("Stale or wrong domain/epoch in QC")
        if qc.height != expected_height or qc.round_num != expected_round:
            raise SignerRejection("Wrong height or round in QC")
        if qc.kind != expected_kind or qc.value != expected_value or expected_value == "Nil":
            raise SignerRejection("Wrong kind or Nil value in QC")
        seen: Set[str] = set()
        for v in qc.votes:
            if v.signer in seen:
                raise SignerRejection(f"Duplicate signer in QC: {v.signer}")
            if (v.domain != qc.domain or v.epoch != qc.epoch or v.height != qc.height
                    or v.round_num != qc.round_num or v.kind != qc.kind or v.value != qc.value):
                raise SignerRejection("Vote inside QC disagrees with QC header")
            if not self.keyring.verify(v.signer, v.body_bytes(), v.sig_hex):
                raise SignerRejection(f"Forged vote signature in QC from {v.signer}")
            seen.add(v.signer)
        if not self.roster.is_quorum(seen):
            raise SignerRejection("QC does not satisfy product quorum (q_w + q_e)")

    def verify_proposal(self, prop: SignedProposal, expected_height: int, expected_round: int) -> None:
        if prop.domain != self.roster.domain or prop.epoch != self.roster.epoch:
            raise SignerRejection("Stale or wrong domain/epoch in Proposal")
        if prop.height != expected_height or prop.round_num != expected_round:
            raise SignerRejection("Wrong height or round in Proposal")
        if prop.value == "Nil" or not prop.value:
            raise SignerRejection("Proposal value cannot be Nil/empty")
        if prop.proposer != self.roster.scheduled_proposer(expected_height, expected_round):
            raise SignerRejection("Proposal signed by non-scheduled proposer")
        if not self.keyring.verify(prop.proposer, prop.body_bytes(), prop.sig_hex):
            raise SignerRejection("Forged proposer signature")
        if prop.valid_round != -1:
            if not (0 <= prop.valid_round < expected_round):
                raise SignerRejection("Proposal valid_round out of bounds (must satisfy 0 <= vr < r)")
            if prop.proof_qc is None:
                raise SignerRejection("Proof-bearing proposal missing proof_qc")
            self.verify_qc(prop.proof_qc, expected_height, prop.valid_round, "PREVOTE", prop.value)

    def _check_prior_round_unlock_proof(
        self, u: str, r_l: int, round_num: int, value: str, prop: SignedProposal
    ) -> None:
        if not self.unlock_enabled:
            raise SignerRejection("Different-value unlock is DISABLED (UNLOCK_ENABLED=False)")
        if prop.valid_round == -1 or prop.proof_qc is None:
            raise SignerRejection("Different-value prevote missing prior-round QC proof")
        if not (r_l <= prop.valid_round < round_num):
            raise SignerRejection(
                f"Prior-round QC round {prop.valid_round} violates r_l ({r_l}) <= vr < r ({round_num})"
            )
        self.verify_proposal(prop, self.height, round_num)
        self.verify_qc(prop.proof_qc, self.height, prop.valid_round, "PREVOTE", value)

    # --- Stage 3: Total Piecewise Lock Reconstruction & Incomplete-Height Recovery ---

    def _startup_reconstruct(self) -> None:
        """
        Implements Rev 2 ReconstructLock(local_store, ext_root, h) total piecewise rule.
        Any gap, rollback, unreconciled intent, or invalid QC forces LockedUnknown quarantine.
        """
        if not self.trusted_checkpoint_verified:
            self._enter_quarantine()
            return

        cur = self._conn.cursor()
        # 1. Check for any unreconciled precommit intent -> LockedUnknown
        unres = cur.execute(
            "SELECT COUNT(*) FROM precommit_intents WHERE height=? AND resolved=0", (self.height,)
        ).fetchone()[0]
        if unres > 0:
            self._enter_quarantine()
            return

        # 2. Check contiguous monotonic seq (no gaps in signed_slots)
        rows = cur.execute(
            "SELECT seq, round_num, kind, value, body_bytes, sig_hex, curr_qc_json "
            "FROM signed_slots WHERE height=? ORDER BY seq ASC",
            (self.height,),
        ).fetchall()

        seqs = [r[0] for r in rows]
        if seqs and seqs != list(range(1, len(seqs) + 1)):
            self._enter_quarantine()
            return

        local_seq = seqs[-1] if seqs else 0
        local_max_r = max((r[1] for r in rows), default=-1)

        # 3. Verify every persisted signature and every non-Nil precommit's QC
        non_nil_pcs: List[Tuple[int, str]] = []
        for _seq, r_num, kind, val, body, sig, curr_qc_json in rows:
            if not self.keyring.verify(self.validator_id, body, sig):
                self._enter_quarantine()
                return
            if kind == "PRECOMMIT" and val != "Nil":
                if not curr_qc_json:
                    self._enter_quarantine()
                    return
                try:
                    qc = QuorumCert.from_dict(json.loads(curr_qc_json))
                    self.verify_qc(qc, self.height, r_num, "PREVOTE", val)
                except SignerRejection:
                    self._enter_quarantine()
                    return
                non_nil_pcs.append((r_num, val))

        # 4. Piecewise lock reconstruction: empty -> (Nil, -1); else unique max-round precommit
        if not non_nil_pcs:
            rec_val: Any = NIL
            rec_round = -1
            rec_val_str = "Nil"
        else:
            max_pc_r = max(r for r, _ in non_nil_pcs)
            at_max = {(v, r) for r, v in non_nil_pcs if r == max_pc_r}
            if len(at_max) != 1:
                self._enter_quarantine()
                return
            rec_val, rec_round = next(iter(at_max))
            rec_val_str = rec_val

        # 5. ExternalAntiRollbackContinuity check against 3-of-4 witnesses
        if not self.fence.verify_continuity(
            self.validator_id, self.height, local_seq, local_max_r, rec_round, rec_val_str
        ):
            self._enter_quarantine()
            return

        # Reconstructed cleanly; enforce strict higher-round fence r_new > r_max for new votes
        self.locked_val = rec_val
        self.locked_round = rec_round
        self.r_max_signed = local_max_r
        self.min_new_signing_round = local_max_r + 1 if local_max_r >= 0 else 0
        self.quarantined = False

    def _enter_quarantine(self) -> None:
        self.locked_val = LOCKED_UNKNOWN
        self.locked_round = -2
        self.quarantined = True

    def _check_not_quarantined(self) -> None:
        if self.quarantined or self.locked_val is LOCKED_UNKNOWN:
            raise QuarantineHalt("Signer is in LockedUnknown quarantine; refusing all signatures")

    def _lookup_existing_slot(self, round_num: int, kind: str) -> Optional[Tuple[str, bytes, str]]:
        row = self._conn.execute(
            "SELECT value, body_bytes, sig_hex FROM signed_slots "
            "WHERE domain=? AND epoch=? AND height=? AND round_num=? AND kind=?",
            (self.roster.domain, self.roster.epoch, self.height, round_num, kind),
        ).fetchone()
        return row if row is not None else None

    def _retransmit_or_reject_existing(self, round_num: int, kind: str, intended_val: str) -> Optional[SignedVote]:
        existing = self._lookup_existing_slot(round_num, kind)
        if existing is None:
            if round_num < self.min_new_signing_round:
                raise SignerRejection(
                    f"Strict post-crash fence: new signing round {round_num} must exceed r_max ({self.r_max_signed})"
                )
            return None
        ex_val, _body, ex_sig = existing
        if ex_val != intended_val:
            raise SignerRejection(
                f"Same-slot equivocation refused: slot ({self.height},{round_num},{kind}) "
                f"already signed '{ex_val}', refused '{intended_val}'"
            )
        # Idempotent retransmit of exact already-signed bytes (P4.4)
        return SignedVote(
            self.roster.domain, self.roster.epoch, self.height, round_num,
            kind, ex_val, self.validator_id, ex_sig,
        )

    # --- Direct Bypass Protection (EnforcedKernel lease) ---

    def bcast_direct(self, vote: SignedVote, lease_token: Optional[str] = None) -> None:
        if lease_token is None or lease_token != self._active_lease_token:
            raise KernelLeaseViolation("Direct Node.bcast rejected without active kernel lease")
        self.broadcast_log.append(vote)

    # --- Stage 1: Authorized Prevote (Value or Nil) ---

    def sign_prevote_nil(self, round_num: int, timeout_authorized: bool) -> SignedVote:
        self._check_not_quarantined()
        if not timeout_authorized:
            raise SignerRejection("Nil prevote requires authorized timeout or invalid-proposal predicate")
        re = self._retransmit_or_reject_existing(round_num, "PREVOTE", "Nil")
        if re is not None:
            return re
        return self._atomic_persist_and_emit(round_num, "PREVOTE", "Nil", None, None, None, update_lock=False)

    def sign_prevote_value(self, round_num: int, prop: SignedProposal) -> SignedVote:
        self._check_not_quarantined()
        self.verify_proposal(prop, self.height, round_num)
        re = self._retransmit_or_reject_existing(round_num, "PREVOTE", prop.value)
        if re is not None:
            return re

        if self.locked_val is NIL and self.locked_round == -1:
            pass  # Case 1a: unlocked
        elif self.locked_val == prop.value and self.locked_round >= 0:
            pass  # Case 1b: same-value lock retention
        else:
            # Case 1c: justified different-value prevote (keeps old lock unchanged)
            self._check_prior_round_unlock_proof(
                self.locked_val, self.locked_round, round_num, prop.value, prop
            )

        return self._atomic_persist_and_emit(
            round_num, "PREVOTE", prop.value, prop, prop.proof_qc, None, update_lock=False
        )

    # --- Stage 2: Authorized Precommit & Atomic Lock Installation ---

    def sign_precommit_nil(self, round_num: int, prevote_timeout_authorized: bool) -> SignedVote:
        self._check_not_quarantined()
        if not prevote_timeout_authorized:
            raise SignerRejection("Nil precommit requires authorized prevote-timeout predicate")
        re = self._retransmit_or_reject_existing(round_num, "PRECOMMIT", "Nil")
        if re is not None:
            return re
        return self._atomic_persist_and_emit(round_num, "PRECOMMIT", "Nil", None, None, None, update_lock=False)

    def sign_precommit_and_lock(
        self, round_num: int, prop: SignedProposal, curr_pv_qc: QuorumCert
    ) -> SignedVote:
        self._check_not_quarantined()
        self.verify_proposal(prop, self.height, round_num)
        self.verify_qc(curr_pv_qc, self.height, round_num, "PREVOTE", prop.value)
        re = self._retransmit_or_reject_existing(round_num, "PRECOMMIT", prop.value)
        if re is not None:
            return re

        if not (round_num > self.locked_round):
            raise SignerRejection(
                f"Lock round must strictly advance: round {round_num} <= locked_round {self.locked_round}"
            )

        # Fetch persisted own prevote for this (height, round)
        pv_row = self._conn.execute(
            "SELECT value, proposal_json FROM signed_slots "
            "WHERE domain=? AND epoch=? AND height=? AND round_num=? AND kind='PREVOTE'",
            (self.roster.domain, self.roster.epoch, self.height, round_num),
        ).fetchone()
        if pv_row is None:
            raise SignerRejection("Non-Nil precommit refused without persisted local prevote admission")
        pv_val, pv_prop_json = pv_row

        # Rev 2 Stage 2 Cases:
        if (self.locked_val is NIL and self.locked_round == -1) or (
            self.locked_val == prop.value and self.locked_round >= 0
        ):
            # Cases 2a & 2b: Nil-or-value clause restricted to u in {Nil, v}
            if pv_val not in ("Nil", prop.value):
                raise SignerRejection(
                    f"Precommit value '{prop.value}' conflicts with persisted local prevote '{pv_val}'"
                )
        else:
            # Case 2c: Different-value lock installation
            # EXCLUDES pv_val == "Nil" even when UNLOCK_ENABLED=True!
            if pv_val != prop.value:
                raise SignerRejection(
                    f"Different-value lock install refused: local prevote was '{pv_val}' "
                    f"(Nil-prevote backdoor unlock is forbidden)"
                )
            if not pv_prop_json:
                raise SignerRejection("Missing persisted Stage 1 proposal evidence for Case 2c re-check")
            persisted_prop = SignedProposal.from_dict(json.loads(pv_prop_json))
            # Re-verify Stage 1 prior-round proof at precommit time (do not trust disk blindly)
            self._check_prior_round_unlock_proof(
                self.locked_val, self.locked_round, round_num, prop.value, persisted_prop
            )

        return self._atomic_persist_and_emit(
            round_num, "PRECOMMIT", prop.value, prop, prop.proof_qc, curr_pv_qc, update_lock=True
        )

    def _atomic_persist_and_emit(
        self,
        round_num: int,
        kind: str,
        value: str,
        prop: Optional[SignedProposal],
        prior_qc: Optional[QuorumCert],
        curr_qc: Optional[QuorumCert],
        update_lock: bool,
    ) -> SignedVote:
        unsigned = SignedVote(
            self.roster.domain, self.roster.epoch, self.height, round_num,
            kind, value, self.validator_id, "",
        )
        body = unsigned.body_bytes()
        sig = self.keyring.sign(self.validator_id, body)
        signed = SignedVote(
            self.roster.domain, self.roster.epoch, self.height, round_num,
            kind, value, self.validator_id, sig,
        )

        new_lock_r = round_num if update_lock else self.locked_round
        new_lock_v = value if update_lock else ("Nil" if self.locked_val is NIL else str(self.locked_val))
        new_max_r = max(self.r_max_signed, round_num)

        cur = self._conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE")
            cur.execute(
                "INSERT INTO signed_slots "
                "(domain, epoch, height, round_num, kind, value, body_bytes, sig_hex, "
                " proposal_json, prior_qc_json, curr_qc_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    self.roster.domain, self.roster.epoch, self.height, round_num,
                    kind, value, body, sig,
                    json.dumps(prop.to_dict()) if prop else None,
                    json.dumps(prior_qc.to_dict()) if prior_qc else None,
                    json.dumps(curr_qc.to_dict()) if curr_qc else None,
                ),
            )
            new_seq = cur.lastrowid
            if update_lock:
                cur.execute(
                    "INSERT INTO lock_history (height, lock_round, lock_val, qc_json) VALUES (?, ?, ?, ?)",
                    (self.height, round_num, value, json.dumps(curr_qc.to_dict())),
                )
            if self.inject_fail_before_commit:
                raise IOError("Injected power-off crash BEFORE SQLite commit")

            # Commit external anti-rollback watermark BEFORE releasing signature
            self.fence.attest_advance(
                self.validator_id, self.height, new_seq, new_max_r, new_lock_r, new_lock_v
            )
            cur.execute("COMMIT")
        except Exception:
            if self._conn.in_transaction:
                cur.execute("ROLLBACK")
            raise

        # Update in-memory state strictly AFTER durable commit
        self.r_max_signed = new_max_r
        if update_lock:
            self.locked_val = value
            self.locked_round = round_num

        if self.inject_fail_after_commit_before_broadcast:
            raise IOError("Injected power-off crash AFTER SQLite commit, BEFORE broadcast")

        lease = hashlib.sha256(f"lease:{sig}".encode()).hexdigest()
        self._active_lease_token = lease
        try:
            self.bcast_direct(signed, lease_token=lease)
        finally:
            self._active_lease_token = None
        return signed


# =============================================================================
# 5. GATE P3: TOTAL TYPED ABSTRACTION MAP & PRIMED-STATE REFINEMENT CHECKER
# =============================================================================

@dataclass(frozen=True)
class AbsState:
    domain: str
    epoch: int
    height: int
    roster_id: str
    validator_id: str
    locked_val: str       # "Nil", "LockedUnknown", or Value
    locked_round: int     # -1, -2, or >= 0
    r_max_signed: int
    quarantined: bool
    signed_slots: Tuple[Tuple[int, str, str], ...]  # ((round, kind, value), ...)

    def to_json(self) -> str:
        return json.dumps(self.__dict__, sort_keys=True)


def alpha_project(signer: MandatoryDurableSigner) -> AbsState:
    """
    Total typed abstraction alpha: concrete MandatoryDurableSigner -> AbsState.
    Never erases LockedUnknown into Nil; strictly validates lock bijection.
    """
    if signer.quarantined or signer.locked_val is LOCKED_UNKNOWN:
        lv, lr = "LockedUnknown", -2
        if signer.locked_round != -2:
            raise RefinementError("Concrete quarantine invariant violated: locked_round != -2")
    elif signer.locked_val is NIL:
        lv, lr = "Nil", -1
        if signer.locked_round != -1:
            raise RefinementError("Concrete unlocked invariant violated: locked_round != -1")
    else:
        lv, lr = str(signer.locked_val), signer.locked_round
        if lr < 0:
            raise RefinementError("Concrete locked invariant violated: locked_round < 0")

    rows = signer._conn.execute(
        "SELECT round_num, kind, value FROM signed_slots WHERE height=? ORDER BY seq ASC",
        (signer.height,),
    ).fetchall()
    roster_id = hashlib.sha256(
        canonical_json({"w": signer.roster.warp, "e": signer.roster.weft})
    ).hexdigest()[:16]

    return AbsState(
        domain=signer.roster.domain,
        epoch=signer.roster.epoch,
        height=signer.height,
        roster_id=roster_id,
        validator_id=signer.validator_id,
        locked_val=lv,
        locked_round=lr,
        r_max_signed=signer.r_max_signed,
        quarantined=signer.quarantined,
        signed_slots=tuple((int(r), str(k), str(v)) for r, k, v in rows),
    )


def verify_step_refinement(pre: AbsState, post: AbsState, action: str) -> None:
    """
    Checks alpha(c') == alpha(c) \\/ Next(alpha(c), alpha(c')) over ALL primed fields.
    """
    # Static identity invariants
    if (pre.domain, pre.epoch, pre.height, pre.roster_id, pre.validator_id) != (
        post.domain, post.epoch, post.height, post.roster_id, post.validator_id
    ):
        raise RefinementError("Fixed-height/roster identity mutated during step")

    # Stuttering step (rejected action or idempotent retransmit)
    if pre == post:
        return

    # Append-only signed_slots prefix check
    if post.signed_slots[: len(pre.signed_slots)] != pre.signed_slots:
        raise RefinementError("signed_slots is not append-only")

    added = post.signed_slots[len(pre.signed_slots):]

    if action == "PREVOTE":
        if pre.quarantined or post.quarantined:
            raise RefinementError("Prevote emitted while quarantined")
        if (post.locked_val, post.locked_round) != (pre.locked_val, pre.locked_round):
            raise RefinementError("Stage 1 violation: prevote modified lock state")
        if len(added) != 1 or added[0][1] != "PREVOTE":
            raise RefinementError(f"Expected exactly 1 PREVOTE added, got {added}")
        if post.r_max_signed != max(pre.r_max_signed, added[0][0]):
            raise RefinementError("r_max_signed failed to update monotonically")

    elif action == "PRECOMMIT_LOCK":
        if pre.quarantined or post.quarantined:
            raise RefinementError("Precommit emitted while quarantined")
        if len(added) != 1 or added[0][1] != "PRECOMMIT" or added[0][2] == "Nil":
            raise RefinementError(f"Expected 1 non-Nil PRECOMMIT, got {added}")
        r_new, _, v_new = added[0]
        if not (r_new > pre.locked_round):
            raise RefinementError("Stage 2 violation: lock round did not strictly advance")
        if (post.locked_val, post.locked_round) != (v_new, r_new):
            raise RefinementError("Stage 2 violation: lock not atomically installed")

    elif action == "PRECOMMIT_NIL":
        if pre.quarantined or len(added) != 1 or added[0][1:] != ("PRECOMMIT", "Nil"):
            raise RefinementError(f"Invalid PRECOMMIT_NIL delta: {added}")
        if (post.locked_val, post.locked_round) != (pre.locked_val, pre.locked_round):
            raise RefinementError("Nil precommit modified lock state")

    elif action == "CRASH_QUARANTINE":
        if not post.quarantined or post.locked_val != "LockedUnknown" or post.locked_round != -2:
            raise RefinementError("Crash did not land in (LockedUnknown, -2)")
        if added:
            raise RefinementError("Crash step emitted votes")

    elif action == "RESUME":
        if not pre.quarantined or post.quarantined or post.locked_val == "LockedUnknown":
            raise RefinementError("Invalid resume state transition")
        if added:
            raise RefinementError("Resume step emitted votes")

    else:
        raise RefinementError(f"Unknown refinement action: {action}")


# =============================================================================
# 6. HELPER BUILDERS & FULL P3 + P4.4 14-CASE ADVERSARIAL TEST SUITE
# =============================================================================

def make_qc(roster: Roster, kr: TestKeyring, height: int, round_num: int,
            kind: str, value: str, signers: Tuple[str, ...]) -> QuorumCert:
    votes = []
    for s in signers:
        v = SignedVote(roster.domain, roster.epoch, height, round_num, kind, value, s, "")
        votes.append(SignedVote(roster.domain, roster.epoch, height, round_num, kind, value, s, kr.sign(s, v.body_bytes())))
    return QuorumCert(roster.domain, roster.epoch, height, round_num, kind, value, tuple(votes))


def make_proposal(roster: Roster, kr: TestKeyring, height: int, round_num: int,
                  value: str, vr: int = -1, proof_qc: Optional[QuorumCert] = None,
                  proposer_override: Optional[str] = None) -> SignedProposal:
    proposer = proposer_override or roster.scheduled_proposer(height, round_num)
    p = SignedProposal(roster.domain, roster.epoch, height, round_num, value, vr, proof_qc, proposer, "")
    return SignedProposal(roster.domain, roster.epoch, height, round_num, value, vr, proof_qc, proposer, kr.sign(proposer, p.body_bytes()))


def run_all_tests() -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    roster = Roster(domain="woven.main", epoch=1, warp=("w1", "w2", "w3", "w4"), weft=("e1", "e2", "e3", "e4"))
    kr = TestKeyring(roster.all_validators)
    q33 = ("w1", "w2", "w3", "e1", "e2", "e3")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # --- T0: Threat-model refusal of single-host production mode ---
        blocked_prod = False
        try:
            ExternalAntiRollbackFence(independent_hosts=False, production_mode=True)
        except SignerRejection:
            blocked_prod = True
        assert blocked_prod
        results["T0_SINGLE_HOST_PROD_REFUSED"] = {"pass": True}

        # --- T1 (Gate P3 Positive Trace): A@0 -> QC(B,1) -> prevote B@2 -> QC(B,2) -> lock B@2 ---
        fence1 = ExternalAntiRollbackFence(independent_hosts=False, production_mode=False)
        s1 = MandatoryDurableSigner("w1", roster, kr, root / "t1.db", fence1, height=1, unlock_enabled=True)
        pre = alpha_project(s1)
        pA0 = make_proposal(roster, kr, 1, 0, "A")
        s1.sign_prevote_value(0, pA0)
        post = alpha_project(s1); verify_step_refinement(pre, post, "PREVOTE"); pre = post
        qcA0 = make_qc(roster, kr, 1, 0, "PREVOTE", "A", q33)
        s1.sign_precommit_and_lock(0, pA0, qcA0)
        post = alpha_project(s1); verify_step_refinement(pre, post, "PRECOMMIT_LOCK"); pre = post
        assert (post.locked_val, post.locked_round) == ("A", 0)

        # Round 1: QC_pv(B, 1) forms; Round 2: justified unlock prevote B@2 keeps lock A@0
        qcB1 = make_qc(roster, kr, 1, 1, "PREVOTE", "B", q33)
        pB2 = make_proposal(roster, kr, 1, 2, "B", vr=1, proof_qc=qcB1)
        s1.sign_prevote_value(2, pB2)
        post = alpha_project(s1); verify_step_refinement(pre, post, "PREVOTE"); pre = post
        assert (post.locked_val, post.locked_round) == ("A", 0)  # Old lock retained!

        # Round 2: current-round QC_pv(B, 2) installs lock B@2 after re-checking Stage 1 proof
        qcB2 = make_qc(roster, kr, 1, 2, "PREVOTE", "B", q33)
        s1.sign_precommit_and_lock(2, pB2, qcB2)
        post = alpha_project(s1); verify_step_refinement(pre, post, "PRECOMMIT_LOCK")
        assert (post.locked_val, post.locked_round) == ("B", 2)
        assert json.loads(post.to_json())["locked_val"] == "B"
        s1.close()
        results["T1_P3_POSITIVE_UNLOCK_TRACE"] = {"pass": True, "final_lock": ("B", 2)}

        # --- T2: Nil-prevote backdoor unlock FORBIDDEN even with UNLOCK_ENABLED=True ---
        fence2 = ExternalAntiRollbackFence()
        s2 = MandatoryDurableSigner("w1", roster, kr, root / "t2.db", fence2, height=1, unlock_enabled=True)
        s2.sign_prevote_value(0, pA0)
        s2.sign_precommit_and_lock(0, pA0, qcA0)  # locked on A@0
        s2.sign_prevote_nil(1, timeout_authorized=True)  # prevoted Nil in round 1
        pB1 = make_proposal(roster, kr, 1, 1, "B")
        nil_backdoor_blocked = False
        try:
            s2.sign_precommit_and_lock(1, pB1, qcB1)  # MUST FAIL: cannot overwrite A@0 via Nil prevote!
        except SignerRejection:
            nil_backdoor_blocked = True
        assert nil_backdoor_blocked and s2.locked_val == "A" and s2.locked_round == 0
        s2.close()
        results["T2_NIL_BACKDOOR_UNLOCK_BLOCKED"] = {"pass": True}

        # --- T3: Nil-or-value SUCCEEDS when unlocked (Case 2a) and same-value locked (Case 2b) ---
        fence3 = ExternalAntiRollbackFence()
        s3 = MandatoryDurableSigner("w1", roster, kr, root / "t3.db", fence3, height=1, unlock_enabled=False)
        s3.sign_prevote_nil(0, timeout_authorized=True)
        s3.sign_precommit_and_lock(0, pA0, qcA0)  # Case 2a: u=Nil, pv=Nil -> locks A@0
        assert (s3.locked_val, s3.locked_round) == ("A", 0)
        s3.sign_prevote_nil(1, timeout_authorized=True)
        pA1 = make_proposal(roster, kr, 1, 1, "A")
        qcA1 = make_qc(roster, kr, 1, 1, "PREVOTE", "A", q33)
        s3.sign_precommit_and_lock(1, pA1, qcA1)  # Case 2b: u=A, pv=Nil -> advances lock to A@1
        assert (s3.locked_val, s3.locked_round) == ("A", 1)
        s3.close()
        results["T3_NIL_OR_VALUE_SAFE_CASES_2A_2B"] = {"pass": True}

        # --- P4.4 14-Case Adversarial Negative-Control Suite ---
        fence4 = ExternalAntiRollbackFence()
        db4 = root / "p44.db"
        s4 = MandatoryDurableSigner("w1", roster, kr, db4, fence4, height=1, unlock_enabled=False)

        def expect_reject(fn, exc_type=SignerRejection) -> bool:
            before_bcast = len(s4.broadcast_log)
            try:
                fn()
                return False
            except exc_type:
                assert len(s4.broadcast_log) == before_bcast
                return True

        # NC-01: Forged / wrong-proposer non-Nil prevote
        bad_prop = make_proposal(roster, kr, 1, 0, "A", proposer_override="w4")
        assert expect_reject(lambda: s4.sign_prevote_value(0, bad_prop))

        # NC-02: Direct Node.bcast without kernel lease
        fake_vote = SignedVote(roster.domain, 1, 1, 0, "PREVOTE", "A", "w1", "deadbeef")
        assert expect_reject(lambda: s4.bcast_direct(fake_vote), KernelLeaseViolation)

        # NC-03: Forged / wrong-round / wrong-value QC
        forged_qc = QuorumCert(roster.domain, 1, 1, 0, "PREVOTE", "A", (fake_vote,))
        assert expect_reject(lambda: s4.verify_qc(forged_qc, 1, 0, "PREVOTE", "A"))
        assert expect_reject(lambda: s4.verify_qc(qcA0, 1, 1, "PREVOTE", "A"))
        assert expect_reject(lambda: s4.verify_qc(qcA0, 1, 0, "PREVOTE", "B"))

        # NC-04: Duplicate signer on QC (weak/under-quorum masked by duplicates)
        v_w1 = SignedVote(roster.domain, 1, 1, 0, "PREVOTE", "A", "w1", "")
        v_w1 = SignedVote(roster.domain, 1, 1, 0, "PREVOTE", "A", "w1", kr.sign("w1", v_w1.body_bytes()))
        dup_qc = QuorumCert(roster.domain, 1, 1, 0, "PREVOTE", "A", (v_w1, v_w1, v_w1, *qcA0.votes[3:]))
        assert expect_reject(lambda: s4.verify_qc(dup_qc, 1, 0, "PREVOTE", "A"))

        # NC-05: Stale / wrong-epoch roster
        stale_roster = Roster("woven.main", 99, roster.warp, roster.weft)
        stale_prop = make_proposal(stale_roster, kr, 1, 0, "A")
        assert expect_reject(lambda: s4.sign_prevote_value(0, stale_prop))

        # Commit valid A@0 prevote + precommit (locks A@0)
        v_pv0 = s4.sign_prevote_value(0, pA0)
        # Idempotent retransmit of exact same bytes MUST succeed without duplicating slot
        v_pv0_re = s4.sign_prevote_value(0, pA0)
        assert v_pv0_re == v_pv0

        # NC-06: Same-slot differing payload (equivocation in round 0)
        pB0 = make_proposal(roster, kr, 1, 0, "B")
        assert expect_reject(lambda: s4.sign_prevote_value(0, pB0))

        # Lock A@0
        s4.sign_precommit_and_lock(0, pA0, qcA0)

        # NC-07: Unauthorized proof-bearing different-value prevote (UNLOCK_ENABLED=False)
        assert expect_reject(lambda: s4.sign_prevote_value(2, pB2))

        # NC-08: Non-Nil precommit without verified local prevote admission (round 3)
        pA3 = make_proposal(roster, kr, 1, 3, "A")
        qcA3 = make_qc(roster, kr, 1, 3, "PREVOTE", "A", q33)
        assert expect_reject(lambda: s4.sign_precommit_and_lock(3, pA3, qcA3))

        # NC-09: Conflicting lock update (attempt precommit B@1 while locked on A@0)
        s4.sign_prevote_nil(1, timeout_authorized=True)
        assert expect_reject(lambda: s4.sign_precommit_and_lock(1, pB1, qcB1))

        # NC-10: Power-off BEFORE commit -> zero broadcast, slot remains unused
        s4.inject_fail_before_commit = True
        assert expect_reject(lambda: s4.sign_prevote_nil(4, timeout_authorized=True), IOError)
        s4.inject_fail_before_commit = False
        assert s4._lookup_existing_slot(4, "PREVOTE") is None

        # NC-11: Power-off AFTER commit, BEFORE broadcast -> recoverable idempotent retransmit
        s4.inject_fail_after_commit_before_broadcast = True
        bcast_before = len(s4.broadcast_log)
        failed_after = False
        try:
            s4.sign_prevote_nil(4, timeout_authorized=True)
        except IOError:
            failed_after = True
        s4.inject_fail_after_commit_before_broadcast = False
        assert failed_after and len(s4.broadcast_log) == bcast_before
        assert s4._lookup_existing_slot(4, "PREVOTE") is not None
        # Idempotent retransmit recovers exact signed bytes
        re_pv4 = s4.sign_prevote_nil(4, timeout_authorized=True)
        assert re_pv4.value == "Nil"

        # NC-12: Dual-process race on one key (flock exclusivity)
        dual_blocked = False
        try:
            MandatoryDurableSigner("w1", roster, kr, db4, fence4, height=1)
        except SignerRejection:
            dual_blocked = True
        assert dual_blocked

        # Snapshot DB before advancing round 5 to simulate whole-DB rollback later
        backup_db = root / "p44_old_snapshot.db"
        shutil.copy2(db4, backup_db)

        # Advance round 5 cleanly (now local_seq & witness watermark advance)
        s4.sign_prevote_nil(5, timeout_authorized=True)
        s4.close()

        # Verify certified Stage 3 incomplete-height resume & strict higher-round fence (NC-13)
        s4_resumed = MandatoryDurableSigner("w1", roster, kr, db4, fence4, height=1, unlock_enabled=False)
        assert not s4_resumed.quarantined
        assert (s4_resumed.locked_val, s4_resumed.locked_round) == ("A", 0)
        assert s4_resumed.min_new_signing_round == 6  # r_max was 5
        # Late new vote in round 2 (<= r_max) MUST be refused; new vote in round 6 (> r_max) succeeds
        late_refused = False
        try:
            s4_resumed.sign_prevote_nil(2, timeout_authorized=True)
        except SignerRejection:
            late_refused = True
        assert late_refused
        s4_resumed.sign_prevote_nil(6, timeout_authorized=True)
        s4_resumed.close()

        # NC-14a: Complete local DB rollback detected by ExternalAntiRollbackFence -> LockedUnknown quarantine
        shutil.copy2(backup_db, db4)
        s4_rb = MandatoryDurableSigner("w1", roster, kr, db4, fence4, height=1)
        assert s4_rb.quarantined and s4_rb.locked_val is LOCKED_UNKNOWN and s4_rb.locked_round == -2
        abs_q = alpha_project(s4_rb)
        assert json.loads(abs_q.to_json())["locked_val"] == "LockedUnknown"
        quarantine_refused = False
        try:
            s4_rb.sign_prevote_nil(7, timeout_authorized=True)
        except QuarantineHalt:
            quarantine_refused = True
        assert quarantine_refused
        s4_rb.close()

        # NC-14b: Restart with unreconciled precommit intent -> LockedUnknown quarantine
        db_gap = root / "gap.db"
        fence_g = ExternalAntiRollbackFence()
        sg = MandatoryDurableSigner("w1", roster, kr, db_gap, fence_g, height=1)
        sg._conn.execute("INSERT INTO precommit_intents (height, round_num, value, resolved) VALUES (1, 0, 'A', 0)")
        sg._conn.commit()
        sg.close()
        sg2 = MandatoryDurableSigner("w1", roster, kr, db_gap, fence_g, height=1)
        assert sg2.quarantined and sg2.locked_val is LOCKED_UNKNOWN
        sg2.close()

        results["P4_4_ALL_14_NEGATIVE_CONTROLS"] = {"pass": True, "controls_verified": 14}

    return results


def main() -> int:
    res = run_all_tests()
    out_path = Path("woven_p3_p4_gate_results.json")
    payload = (json.dumps({
        "suite": "WOVEN_P3_P4_REV2_GATE_SUITE",
        "disposition": "RESEARCH_GO_PRODUCTION_NO_GO",
        "gates_status": {"P2": "OPEN", "P3": "OPEN", "P4": "OPEN", "P5": "OPEN", "P6_P7": "OPEN"},
        "results": res,
    }, indent=2, sort_keys=True) + "\n").encode("utf-8")
    out_path.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    for k, v in res.items():
        print(f"  [{'PASS' if v['pass'] else 'FAIL'}] {k}: {v}")
    print(f"\nArtifact written: {out_path}  SHA-256: {digest}")
    return 0 if all(v["pass"] for v in res.values()) else 1


if __name__ == "__main__":
    sys.exit(main())

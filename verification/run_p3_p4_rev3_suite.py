#!/usr/bin/env python3
"""
run_p3_p4_repaired_suite.py
Repaired Gate P3 (Full-Action Refinement) & Gate P4 (RFC 8032 Ed25519,
Single-File DELETE/FULL SQLite, Two-Phase precommit_intents, Real Persistent
Multi-Process Witness Daemons, Authenticated Timeouts, 16 Individual Controls).

Python 3.10+ standard library only.
NOTE: Running locally on 127.0.0.1 witnesses repairs software-level P3/P4 defects
only; physical multi-host separation (G2/P4 production), multi-host WAN P5, and
external audit (P6-P7) remain OPEN. Disposition stays RESEARCH_GO/PRODUCTION_NO_GO.

REVISION 3 (run_p3_p4_rev3_suite.py) fixes the five probe-confirmed P4 defects of
run_p3_p4_repaired_suite.py (committed verbatim as 7b0802b; that file and its reference
output are unchanged). Each fix has a regression test in test_p4_defects.py that fails on
the verbatim copy:
  D1  Timeouts are judged by the signer's own clock (constructor `clock`, default
      time.monotonic). start_round_clock(r) reads it; TimeoutEvidence.observed_mono_s is
      ignored. Rounds start in increasing order and only the latest can time out, so a caller
      cannot bank time by starting a later round early. Before: both the round start and the
      observation time were caller-supplied.
  D2  A witness accepts a second ADVANCE at the same (height, seq) only if the payload is
      identical (idempotent retry); a conflicting one is refused as equivocation.
  D3  Multi-height: advance_height(commit_qc) verifies a PRECOMMIT product quorum for the
      current height and attests (h+1, seq, -1, -1, Nil) to the witnesses (two-phase).
      Startup checks global seq contiguity, quarantines on rows above its height or any
      unresolved intent, and expects (h, seq, -1, -1, Nil) at a fresh height. A failed
      height attestation quarantines the signer at once. The refinement monitor checks the
      advance as action ADVANCE_HEIGHT (h -> h+1, unlocked, no slots at h+1).
  D4  The retransmit path re-broadcasts the stored vote under a kernel lease.
  D5  ADVANCE requests carry the key owner's Ed25519 signature over
      advance_request_body(), which binds domain and epoch; witnesses verify it against a
      registry of validator public keys for one (domain, epoch) and refuse unsigned, wrongly
      signed or other-epoch requests. WitnessCluster needs validator_keyring= and roster=;
      without them every ADVANCE is refused.
Changes to existing controls: every signer in run_suite gets a ManualClock moved only by
the harness (start()/ev() helpers), WitnessCluster takes the validator keyring and roster, and T03's
"Nil precommit without prevote" probe moves from t=101.0 to t=100.06 so the signer's clock
never runs backwards.
"""

from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import shutil
import signal
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


# =============================================================================
# 1. PURE-PYTHON RFC 8032 Ed25519 (ZERO HMAC, VERIFIED AGAINST §7.1 TV1)
# =============================================================================

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    v3 = pow(v, 3, _P)
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == (-u) % _P:
        x = (x * _I) % _P
    elif vx2 != u:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_B_POINT = (_BX, _BY, 1, (_BX * _BY) % _P)
_NEUTRAL = (0, 1, 1, 0)


def _point_add(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(s: int, pt: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    q = _NEUTRAL
    cur = pt
    while s > 0:
        if s & 1:
            q = _point_add(q, cur)
        cur = _point_add(cur, cur)
        s >>= 1
    return q


def _point_encode(pt: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    rx = (x * zi) % _P
    ry = (y * zi) % _P
    out = bytearray(ry.to_bytes(32, "little"))
    out[31] |= (rx & 1) << 7
    return bytes(out)


def _point_decode(enc: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(enc) != 32:
        return None
    val = int.from_bytes(enc, "little")
    y = val & ((1 << 255) - 1)
    sign = (val >> 255) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _point_equal(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a_b = bytearray(h[:32])
    a_b[0] &= 248
    a_b[31] &= 63
    a_b[31] |= 64
    a = int.from_bytes(a_b, "little")
    return _point_encode(_scalar_mult(a, _B_POINT))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a_b = bytearray(h[:32])
    a_b[0] &= 248
    a_b[31] &= 63
    a_b[31] |= 64
    a = int.from_bytes(a_b, "little")
    prefix = h[32:]
    pub = _point_encode(_scalar_mult(a, _B_POINT))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    r_enc = _point_encode(_scalar_mult(r, _B_POINT))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    r_enc, s_enc = sig[:32], sig[32:]
    s = int.from_bytes(s_enc, "little")
    if s >= _L:
        return False
    a_pt = _point_decode(pub)
    r_pt = _point_decode(r_enc)
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % _L
    return _point_equal(_scalar_mult(s, _B_POINT), _point_add(r_pt, _scalar_mult(k, a_pt)))


class Ed25519Keyring:
    """Real RFC 8032 Ed25519 key registry (deterministic seeds for offline test reproducibility)."""

    def __init__(self, ids: Tuple[str, ...], domain_seed: str = "woven-p4-ed25519") -> None:
        self._seeds: Dict[str, bytes] = {
            vid: hashlib.sha256(f"{domain_seed}:{vid}".encode()).digest() for vid in ids
        }
        self._pubs: Dict[str, bytes] = {vid: ed25519_public_key(s) for vid, s in self._seeds.items()}

    def pub_hex(self, vid: str) -> str:
        return self._pubs[vid].hex()

    def sign_hex(self, vid: str, msg: bytes) -> str:
        if vid not in self._seeds:
            raise SignerRejection(f"Unknown signer key: {vid}")
        return ed25519_sign(self._seeds[vid], msg).hex()

    def verify_hex(self, vid: str, msg: bytes, sig_hex: str) -> bool:
        if vid not in self._pubs:
            return False
        try:
            sig = bytes.fromhex(sig_hex)
        except ValueError:
            return False
        return ed25519_verify(self._pubs[vid], msg, sig)


# =============================================================================
# 2. SENTINELS, EXCEPTIONS, ROSTER & ENVELOPES
# =============================================================================

class Sentinel:
    def __init__(self, name: str) -> None:
        self.name = name

    def __repr__(self) -> str:
        return self.name

    def to_json(self) -> str:
        return self.name


NIL = Sentinel("Nil")
LOCKED_UNKNOWN = Sentinel("LockedUnknown")


class SignerRejection(RuntimeError):
    pass


class QuarantineHalt(RuntimeError):
    pass


class KernelLeaseViolation(RuntimeError):
    pass


class RefinementError(AssertionError):
    pass


def canonical_json(obj: Any) -> bytes:
    def _default(x: Any) -> Any:
        if isinstance(x, Sentinel):
            return x.to_json()
        raise TypeError(f"Non-serializable: {type(x)}")
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=_default).encode("utf-8")


@dataclass(frozen=True)
class Roster:
    domain: str
    epoch: int
    warp: Tuple[str, ...]
    weft: Tuple[str, ...]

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
        return len(signers & set(self.warp)) >= self.qw and len(signers & set(self.weft)) >= self.qe


@dataclass(frozen=True)
class SignedVote:
    domain: str
    epoch: int
    height: int
    round_num: int
    kind: str
    value: str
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
    kind: str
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
    valid_round: int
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
            "round_num": self.round_num, "value": self.value, "valid_round": self.valid_round,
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


@dataclass(frozen=True)
class TimeoutEvidence:
    """Checked against signer's own monotonic round-start clock (replaces caller bool)."""
    round_num: int
    step: str          # "PROPOSE" or "PREVOTE"
    observed_mono_s: float


def advance_request_body(req: Dict[str, Any]) -> bytes:
    """Canonical bytes a validator signs to authorize an ADVANCE of its own watermark (D5)."""
    return canonical_json({
        "type": "WITNESS_ADVANCE", "d": str(req["domain"]), "e": int(req["epoch"]),
        "k": str(req["key_id"]), "h": int(req["height"]),
        "seq": int(req["seq"]), "mr": int(req["max_round"]), "lr": int(req["lock_round"]),
        "lv": str(req["lock_val"]),
    })


class ManualClock:
    """Monotonic clock owned by a test harness; production signers use time.monotonic."""

    def __init__(self, t: float = 0.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


# =============================================================================
# 3. PERSISTENT MULTI-PROCESS SQLITE WITNESS DAEMON (REAL SUBPROCESSES)
# =============================================================================

WITNESS_SCHEMA = """
PRAGMA journal_mode=DELETE;
PRAGMA synchronous=FULL;
CREATE TABLE IF NOT EXISTS watermarks (
    key_id      TEXT PRIMARY KEY,
    height      INTEGER NOT NULL,
    max_seq     INTEGER NOT NULL,
    max_round   INTEGER NOT NULL,
    lock_round  INTEGER NOT NULL,
    lock_val    TEXT NOT NULL
);
"""


def run_witness_daemon_main(witness_id: str, port: int, db_path: str, seed_hex: str, registry_path: str) -> None:
    """Standalone OS process serving Ed25519-signed persistent watermark receipts."""
    seed = bytes.fromhex(seed_hex)
    # D5: validator key_id -> Ed25519 public key for one (domain, epoch); only the key owner
    # may advance its watermark, and a signature for another deployment or epoch is refused.
    reg_doc = json.loads(Path(registry_path).read_text(encoding="utf-8"))
    reg_scope = (reg_doc["domain"], reg_doc["epoch"])
    registry: Dict[str, bytes] = {k: bytes.fromhex(v) for k, v in reg_doc["keys"].items()}
    conn = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False)
    conn.executescript(WITNESS_SCHEMA)

    def sign_receipt(key_id: str, h: int, seq: int, mr: int, lr: int, lv: str) -> Dict[str, Any]:
        body = canonical_json({"w": witness_id, "k": key_id, "h": h, "seq": seq, "mr": mr, "lr": lr, "lv": lv})
        return {
            "ok": True, "witness_id": witness_id, "key_id": key_id,
            "height": h, "max_seq": seq, "max_round": mr, "lock_round": lr, "lock_val": lv,
            "sig_hex": ed25519_sign(seed, body).hex(),
        }

    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            raw = self.rfile.readline()
            if not raw or not raw.strip():
                return
            try:
                req = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                return
            op = req.get("op")
            if op == "PING":
                self.wfile.write((json.dumps({"ok": True, "witness_id": witness_id}) + "\n").encode("utf-8"))
                return
            kid = req["key_id"]
            if op == "ADVANCE":
                h, seq, mr, lr, lv = int(req["height"]), int(req["seq"]), int(req["max_round"]), int(req["lock_round"]), str(req["lock_val"])
                pub = registry.get(str(kid))
                try:
                    sig = bytes.fromhex(str(req.get("auth_sig", "")))
                except ValueError:
                    sig = b""
                if (pub is None or (req.get("domain"), req.get("epoch")) != reg_scope
                        or not ed25519_verify(pub, advance_request_body(req), sig)):
                    self.wfile.write((json.dumps({"ok": False, "error": "unauthenticated"}) + "\n").encode("utf-8"))
                    return
                cur = conn.cursor()
                cur.execute("BEGIN IMMEDIATE")
                row = cur.execute(
                    "SELECT height, max_seq, max_round, lock_round, lock_val FROM watermarks WHERE key_id=?", (kid,)
                ).fetchone()
                if row is not None and (h, seq) < (row[0], row[1]):
                    cur.execute("ROLLBACK")
                    resp = {"ok": False, "error": "monotonic_regression"}
                elif row is not None and (h, seq) == (row[0], row[1]):
                    # D2: an equal (height, seq) is an idempotent retry only if nothing differs.
                    cur.execute("ROLLBACK")
                    if (mr, lr, lv) == (row[2], row[3], row[4]):
                        resp = sign_receipt(kid, h, seq, mr, lr, lv)
                    else:
                        resp = {"ok": False, "error": "equivocation"}
                else:
                    cur.execute(
                        "INSERT OR REPLACE INTO watermarks (key_id, height, max_seq, max_round, lock_round, lock_val) "
                        "VALUES (?, ?, ?, ?, ?, ?)", (kid, h, seq, mr, lr, lv),
                    )
                    cur.execute("COMMIT")
                    resp = sign_receipt(kid, h, seq, mr, lr, lv)
            elif op == "QUERY":
                row = conn.execute(
                    "SELECT height, max_seq, max_round, lock_round, lock_val FROM watermarks WHERE key_id=?", (kid,)
                ).fetchone()
                if row is None:
                    resp = sign_receipt(kid, 0, 0, -1, -1, "Nil")
                else:
                    resp = sign_receipt(kid, row[0], row[1], row[2], row[3], row[4])
            else:
                resp = {"ok": False, "error": "unknown_op"}
            self.wfile.write((json.dumps(resp) + "\n").encode("utf-8"))

    class ReuseServer(socketserver.TCPServer):
        allow_reuse_address = True

    srv = ReuseServer(("127.0.0.1", port), Handler)

    def _stop(_sig: int, _frm: Any) -> None:
        conn.close()
        os._exit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    srv.serve_forever()


@dataclass(frozen=True)
class WitnessEndpoint:
    witness_id: str
    host: str
    port: int
    pub_hex: str
    tls_cert_sha256: Optional[str] = None


def _is_loopback_host(host: str) -> bool:
    if host.lower() in ("localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class RemoteWitnessFenceClient:
    """
    Network client for 3-of-4 persistent witness processes.
    In production_mode=True, inspects endpoints and REFUSES loopback addresses,
    duplicate witness hosts, or missing TLS certificate pins.
    """

    def __init__(
        self,
        endpoints: Tuple[WitnessEndpoint, ...],
        threshold: int = 3,
        production_mode: bool = False,
        timeout_s: float = 1.5,
    ) -> None:
        if production_mode:
            hosts: Set[str] = set()
            for ep in endpoints:
                if _is_loopback_host(ep.host):
                    raise SignerRejection(f"PRODUCTION_NO_GO: Loopback witness host refused: {ep.host}")
                if ep.host in hosts:
                    raise SignerRejection(f"PRODUCTION_NO_GO: Duplicate witness host refused: {ep.host}")
                if not ep.tls_cert_sha256 or len(ep.tls_cert_sha256) != 64:
                    raise SignerRejection(f"PRODUCTION_NO_GO: Missing 64-hex TLS cert pin on {ep.witness_id}")
                hosts.add(ep.host)
        self.endpoints = endpoints
        self.threshold = threshold
        self.timeout_s = timeout_s

    def _rpc(self, ep: WitnessEndpoint, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        try:
            with socket.create_connection((ep.host, ep.port), timeout=self.timeout_s) as sock:
                sock.settimeout(self.timeout_s)
                sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                data = b""
                while not data.endswith(b"\n"):
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            if not data:
                return None
            resp = json.loads(data.decode("utf-8"))
            if not resp.get("ok"):
                return None
            # Verify Ed25519 receipt signature
            body = canonical_json({
                "w": resp["witness_id"], "k": resp["key_id"], "h": resp["height"],
                "seq": resp["max_seq"], "mr": resp["max_round"],
                "lr": resp["lock_round"], "lv": resp["lock_val"],
            })
            if not ed25519_verify(bytes.fromhex(ep.pub_hex), body, bytes.fromhex(resp["sig_hex"])):
                return None
            return resp
        except OSError:
            return None

    def attest_advance(
        self, key_id: str, height: int, seq: int, max_round: int, lock_round: int, lock_val: str,
        kill_hook_after_n: Optional[Tuple[int, Any]] = None,
        sign: Optional[Callable[[bytes], str]] = None,
        scope: Optional[Tuple[str, int]] = None,
    ) -> List[Dict[str, Any]]:
        req: Dict[str, Any] = {
            "op": "ADVANCE", "key_id": key_id, "height": height, "seq": seq,
            "max_round": max_round, "lock_round": lock_round, "lock_val": lock_val,
        }
        if scope is not None:
            req["domain"], req["epoch"] = scope
        if sign is not None and scope is not None:
            req["auth_sig"] = sign(advance_request_body(req))  # D5
        receipts: List[Dict[str, Any]] = []
        for idx, ep in enumerate(self.endpoints):
            if kill_hook_after_n is not None and idx == kill_hook_after_n[0]:
                kill_hook_after_n[1]()  # Test hook: kill remaining witnesses mid-quorum
            r = self._rpc(ep, req)
            if r is not None:
                receipts.append(r)
        if len(receipts) < self.threshold:
            raise SignerRejection(f"Witness quorum failed: {len(receipts)} < {self.threshold}")
        return receipts

    def verify_continuity(
        self, key_id: str, height: int, local_seq: int, local_max_round: int,
        local_lock_round: int, local_lock_val: str
    ) -> bool:
        matches = 0
        for ep in self.endpoints:
            r = self._rpc(ep, {"op": "QUERY", "key_id": key_id})
            if r is None:
                continue
            if r["height"] == 0 and r["max_seq"] == 0:
                if local_seq == 0 and local_max_round == -1 and local_lock_round == -1:
                    matches += 1
                continue
            if (r["height"] == height and r["max_seq"] == local_seq
                    and r["max_round"] == local_max_round
                    and r["lock_round"] == local_lock_round
                    and r["lock_val"] == local_lock_val):
                matches += 1
        return matches >= self.threshold


# =============================================================================
# 4. GATE P3: FULL-ACTION REFINEMENT MONITOR
# =============================================================================

@dataclass(frozen=True)
class AbsState:
    domain: str
    epoch: int
    height: int
    validator_id: str
    locked_val: str
    locked_round: int
    r_max_signed: int
    quarantined: bool
    signed_slots: Tuple[Tuple[int, str, str], ...]

    def to_json(self) -> str:
        return json.dumps(self.__dict__, sort_keys=True)


class RefinementMonitor:
    """Checks alpha(c') = alpha(c) \\/ Next(alpha(c), alpha(c')) on EVERY action kind."""

    def __init__(self) -> None:
        self.counts: Dict[str, int] = {
            "PREVOTE_VALUE": 0, "PREVOTE_NIL": 0,
            "PRECOMMIT_LOCK": 0, "PRECOMMIT_NIL": 0,
            "CRASH_QUARANTINE": 0, "RESUME_INCOMPLETE_HEIGHT": 0,
            "ADVANCE_HEIGHT": 0, "STUTTER": 0,
        }

    def check(self, pre: AbsState, post: AbsState, action: str) -> None:
        if action == "ADVANCE_HEIGHT":
            # Rev3 D3: the one action that changes height. h -> h+1 with a fresh, unlocked state.
            if (pre.domain, pre.epoch, pre.validator_id) != (post.domain, post.epoch, post.validator_id):
                raise RefinementError("Static identity mutated")
            if pre.quarantined or post.quarantined or post.height != pre.height + 1:
                raise RefinementError("Invalid ADVANCE_HEIGHT transition")
            if (post.locked_val, post.locked_round, post.r_max_signed, post.signed_slots) != ("Nil", -1, -1, ()):
                raise RefinementError("ADVANCE_HEIGHT did not start a fresh height")
            self.counts[action] += 1
            return
        if (pre.domain, pre.epoch, pre.height, pre.validator_id) != (
            post.domain, post.epoch, post.height, post.validator_id
        ):
            raise RefinementError("Static identity mutated")
        if pre == post:
            self.counts["STUTTER"] += 1
            return
        if post.signed_slots[: len(pre.signed_slots)] != pre.signed_slots:
            raise RefinementError("signed_slots not append-only")
        added = post.signed_slots[len(pre.signed_slots):]

        if action in ("PREVOTE_VALUE", "PREVOTE_NIL"):
            if pre.quarantined or post.quarantined:
                raise RefinementError("Prevote while quarantined")
            if (post.locked_val, post.locked_round) != (pre.locked_val, pre.locked_round):
                raise RefinementError("Prevote mutated lock")
            if len(added) != 1 or added[0][1] != "PREVOTE":
                raise RefinementError(f"Bad prevote delta: {added}")
            if action == "PREVOTE_NIL" and added[0][2] != "Nil":
                raise RefinementError("PREVOTE_NIL emitted non-Nil")
            if action == "PREVOTE_VALUE" and added[0][2] == "Nil":
                raise RefinementError("PREVOTE_VALUE emitted Nil")
            if post.r_max_signed != max(pre.r_max_signed, added[0][0]):
                raise RefinementError("r_max_signed mismatch")
        elif action == "PRECOMMIT_LOCK":
            if pre.quarantined or post.quarantined:
                raise RefinementError("Precommit while quarantined")
            if len(added) != 1 or added[0][1] != "PRECOMMIT" or added[0][2] == "Nil":
                raise RefinementError(f"Bad PRECOMMIT_LOCK delta: {added}")
            r_new, _, v_new = added[0]
            if not (r_new > pre.locked_round):
                raise RefinementError("Lock round did not strictly advance")
            if (post.locked_val, post.locked_round) != (v_new, r_new):
                raise RefinementError("Lock not atomically installed")
        elif action == "PRECOMMIT_NIL":
            if pre.quarantined or post.quarantined:
                raise RefinementError("Precommit Nil while quarantined")
            if len(added) != 1 or added[0][1:] != ("PRECOMMIT", "Nil"):
                raise RefinementError(f"Bad PRECOMMIT_NIL delta: {added}")
            if (post.locked_val, post.locked_round) != (pre.locked_val, pre.locked_round):
                raise RefinementError("PRECOMMIT_NIL mutated lock")
        elif action == "CRASH_QUARANTINE":
            if added or not post.quarantined or post.locked_val != "LockedUnknown" or post.locked_round != -2:
                raise RefinementError("Invalid CRASH_QUARANTINE transition")
        elif action == "RESUME_INCOMPLETE_HEIGHT":
            if added or not pre.quarantined or post.quarantined or post.locked_val == "LockedUnknown":
                raise RefinementError("Invalid RESUME_INCOMPLETE_HEIGHT transition")
        else:
            raise RefinementError(f"Unknown action: {action}")
        self.counts[action] += 1


# =============================================================================
# 5. GATE P4: REPAIRED MANDATORY DURABLE SIGNER (DELETE/FULL + 2-PHASE INTENTS)
# =============================================================================

SIGNER_SCHEMA = """
PRAGMA journal_mode=DELETE;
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
    kind           TEXT NOT NULL,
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
    def __init__(
        self,
        validator_id: str,
        roster: Roster,
        keyring: Ed25519Keyring,
        db_path: Path,
        fence: RemoteWitnessFenceClient,
        height: int = 1,
        unlock_enabled: bool = False,
        timeout_duration_s: float = 0.05,
        monitor: Optional[RefinementMonitor] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.validator_id = validator_id
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic  # D1
        self._latest_round_started = -1  # D1: only the latest started round can time out
        self.roster = roster
        self.keyring = keyring
        self.db_path = db_path
        self.fence = fence
        self.height = height
        self.unlock_enabled = unlock_enabled
        self.timeout_duration_s = timeout_duration_s
        self.monitor = monitor

        self._lockfile_path = db_path.with_suffix(".lock")
        self._lock_fd = open(self._lockfile_path, "a+")
        try:
            fcntl.flock(self._lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self._lock_fd.close()
            raise SignerRejection(f"Dual-process key race on {self._lockfile_path}") from exc

        self._conn = sqlite3.connect(str(db_path), isolation_level=None)
        self._conn.executescript(SIGNER_SCHEMA)

        # Runtime assertion: single-file DELETE journal + FULL synchronous (zero -wal/-shm)
        self.journal_mode = self._conn.execute("PRAGMA journal_mode").fetchone()[0].lower()
        self.synchronous_mode = int(self._conn.execute("PRAGMA synchronous").fetchone()[0])
        if self.journal_mode != "delete" or self.synchronous_mode != 2:
            raise SignerRejection(f"Unexpected SQLite durability: {self.journal_mode}/{self.synchronous_mode}")

        self.locked_val: Any = LOCKED_UNKNOWN
        self.locked_round: int = -2
        self.r_max_signed: int = -1
        self.min_new_signing_round: int = 0
        self.quarantined: bool = True
        self._active_lease_token: Optional[str] = None
        self.broadcast_log: List[SignedVote] = []
        self._round_started_mono: Dict[int, float] = {}

        # Crash/fault test hooks
        self.inject_fail_before_final_commit: bool = False
        self.inject_fail_after_commit_before_broadcast: bool = False
        self.inject_witness_kill_hook: Optional[Tuple[int, Any]] = None

        self._startup_reconstruct()

    def close(self) -> None:
        try:
            self._conn.close()
        finally:
            try:
                fcntl.flock(self._lock_fd.fileno(), fcntl.LOCK_UN)
            finally:
                self._lock_fd.close()

    def alpha(self) -> AbsState:
        if self.quarantined or self.locked_val is LOCKED_UNKNOWN:
            lv, lr = "LockedUnknown", -2
        elif self.locked_val is NIL:
            lv, lr = "Nil", -1
        else:
            lv, lr = str(self.locked_val), self.locked_round
        rows = self._conn.execute(
            "SELECT round_num, kind, value FROM signed_slots WHERE height=? ORDER BY seq ASC",
            (self.height,),
        ).fetchall()
        return AbsState(
            domain=self.roster.domain, epoch=self.roster.epoch, height=self.height,
            validator_id=self.validator_id, locked_val=lv, locked_round=lr,
            r_max_signed=self.r_max_signed, quarantined=self.quarantined,
            signed_slots=tuple((int(r), str(k), str(v)) for r, k, v in rows),
        )

    def start_round_clock(self, round_num: int) -> None:
        """D1: the round start is read from the signer's own clock, never supplied by the caller.
        Rounds start in increasing order and only the latest one can time out, so starting a
        later round early forfeits the current round's timeout: each Nil vote still needs a full
        timeout of real time since its round became the latest."""
        if round_num < self._latest_round_started:
            raise SignerRejection("Round clock refused: a later round has already started")
        self._round_started_mono.setdefault(round_num, self._clock())
        self._latest_round_started = round_num

    def _verify_timeout(self, ev: TimeoutEvidence, expected_round: int, expected_step: str) -> None:
        if ev.round_num != expected_round or ev.step != expected_step:
            raise SignerRejection("TimeoutEvidence round/step mismatch")
        if expected_round not in self._round_started_mono:
            raise SignerRejection("Timeout refused: round clock was never started")
        if expected_round != self._latest_round_started:
            raise SignerRejection("Timeout refused: a later round has already started")
        # D1: elapsed time comes from the signer's clock; ev.observed_mono_s is not trusted.
        # Compare with the deadline, not the difference: 100.05 - 100.0 < 0.05 in floating point.
        if self._clock() < self._round_started_mono[expected_round] + self.timeout_duration_s:
            raise SignerRejection("Timeout refused: minimum round timeout duration has not elapsed")

    def simulate_crash_to_quarantine(self) -> None:
        pre = self.alpha()
        self.locked_val = LOCKED_UNKNOWN
        self.locked_round = -2
        self.quarantined = True
        if self.monitor:
            self.monitor.check(pre, self.alpha(), "CRASH_QUARANTINE")

    def _startup_reconstruct(self) -> None:
        pre = self.alpha()
        # D3: an unresolved intent at ANY height (vote or height advance) quarantines.
        unres = self._conn.execute("SELECT COUNT(*) FROM precommit_intents WHERE resolved=0").fetchone()[0]
        if unres > 0:
            self._enter_quarantine()
            return
        # D3: seq is global across heights, so contiguity is checked globally.
        all_seqs = [r[0] for r in self._conn.execute("SELECT seq FROM signed_slots ORDER BY seq ASC")]
        if all_seqs and all_seqs != list(range(1, len(all_seqs) + 1)):
            self._enter_quarantine()
            return
        above = self._conn.execute("SELECT COUNT(*) FROM signed_slots WHERE height>?", (self.height,)).fetchone()[0]
        if above > 0:  # re-opening a finished height
            self._enter_quarantine()
            return
        rows = self._conn.execute(
            "SELECT seq, round_num, kind, value, body_bytes, sig_hex, curr_qc_json "
            "FROM signed_slots WHERE height=? ORDER BY seq ASC", (self.height,),
        ).fetchall()
        local_seq = all_seqs[-1] if all_seqs else 0
        local_max_r = max((r[1] for r in rows), default=-1)
        non_nil_pcs: List[Tuple[int, str]] = []
        for _seq, r_num, kind, val, body, sig, curr_qc_json in rows:
            if not self.keyring.verify_hex(self.validator_id, body, sig):
                self._enter_quarantine()
                return
            if kind == "PRECOMMIT" and val != "Nil":
                if not curr_qc_json:
                    self._enter_quarantine()
                    return
                try:
                    self.verify_qc(QuorumCert.from_dict(json.loads(curr_qc_json)), self.height, r_num, "PREVOTE", val)
                except SignerRejection:
                    self._enter_quarantine()
                    return
                non_nil_pcs.append((r_num, val))
        if not non_nil_pcs:
            rec_val: Any = NIL
            rec_round = -1
            rec_str = "Nil"
        else:
            max_r = max(r for r, _ in non_nil_pcs)
            at_max = {(v, r) for r, v in non_nil_pcs if r == max_r}
            if len(at_max) != 1:
                self._enter_quarantine()
                return
            rec_val, rec_round = next(iter(at_max))
            rec_str = rec_val
        if not self.fence.verify_continuity(self.validator_id, self.height, local_seq, local_max_r, rec_round, rec_str):
            self._enter_quarantine()
            return
        self.locked_val = rec_val
        self.locked_round = rec_round
        self.r_max_signed = local_max_r
        self.min_new_signing_round = local_max_r + 1 if local_max_r >= 0 else 0
        self.quarantined = False
        if self.monitor:
            self.monitor.check(pre, self.alpha(), "RESUME_INCOMPLETE_HEIGHT")

    def _enter_quarantine(self) -> None:
        self.locked_val = LOCKED_UNKNOWN
        self.locked_round = -2
        self.quarantined = True

    def verify_qc(self, qc: QuorumCert, exp_h: int, exp_r: int, exp_kind: str, exp_val: str) -> None:
        if qc.domain != self.roster.domain or qc.epoch != self.roster.epoch:
            raise SignerRejection("Wrong domain/epoch in QC")
        if qc.height != exp_h or qc.round_num != exp_r or qc.kind != exp_kind or qc.value != exp_val or exp_val == "Nil":
            raise SignerRejection("Header mismatch or Nil in QC")
        seen: Set[str] = set()
        for v in qc.votes:
            if v.signer in seen:
                raise SignerRejection(f"Duplicate signer: {v.signer}")
            if (v.domain, v.epoch, v.height, v.round_num, v.kind, v.value) != (
                qc.domain, qc.epoch, qc.height, qc.round_num, qc.kind, qc.value
            ):
                raise SignerRejection("Vote header mismatch inside QC")
            if not self.keyring.verify_hex(v.signer, v.body_bytes(), v.sig_hex):
                raise SignerRejection(f"Invalid Ed25519 sig in QC from {v.signer}")
            seen.add(v.signer)
        if not self.roster.is_quorum(seen):
            raise SignerRejection("Product quorum (Warp AND Weft) not met")

    def verify_proposal(self, prop: SignedProposal, exp_h: int, exp_r: int) -> None:
        if prop.domain != self.roster.domain or prop.epoch != self.roster.epoch:
            raise SignerRejection("Wrong domain/epoch in Proposal")
        if prop.height != exp_h or prop.round_num != exp_r or not prop.value or prop.value == "Nil":
            raise SignerRejection("Invalid proposal header/value")
        if prop.proposer != self.roster.scheduled_proposer(exp_h, exp_r):
            raise SignerRejection("Wrong scheduled proposer")
        if not self.keyring.verify_hex(prop.proposer, prop.body_bytes(), prop.sig_hex):
            raise SignerRejection("Invalid Ed25519 proposer signature")
        if prop.valid_round != -1:
            if not (0 <= prop.valid_round < exp_r) or prop.proof_qc is None:
                raise SignerRejection("Invalid valid_round or missing proof_qc")
            self.verify_qc(prop.proof_qc, exp_h, prop.valid_round, "PREVOTE", prop.value)

    def _check_unlock_proof(self, r_l: int, r: int, v: str, prop: SignedProposal) -> None:
        if not self.unlock_enabled:
            raise SignerRejection("UNLOCK_ENABLED=False")
        if prop.valid_round == -1 or prop.proof_qc is None or not (r_l <= prop.valid_round < r):
            raise SignerRejection("Invalid r_l <= vr < r unlock proof")
        self.verify_proposal(prop, self.height, r)
        self.verify_qc(prop.proof_qc, self.height, prop.valid_round, "PREVOTE", v)

    def _lookup_slot(self, round_num: int, kind: str) -> Optional[Tuple[str, bytes, str]]:
        return self._conn.execute(
            "SELECT value, body_bytes, sig_hex FROM signed_slots "
            "WHERE domain=? AND epoch=? AND height=? AND round_num=? AND kind=?",
            (self.roster.domain, self.roster.epoch, self.height, round_num, kind),
        ).fetchone()

    def _retransmit_or_fence(self, round_num: int, kind: str, intended: str) -> Optional[SignedVote]:
        ex = self._lookup_slot(round_num, kind)
        if ex is None:
            if round_num < self.min_new_signing_round:
                raise SignerRejection(f"Post-crash fence: {round_num} <= r_max ({self.r_max_signed})")
            return None
        if ex[0] != intended:
            raise SignerRejection(f"Same-slot equivocation refused: '{ex[0]}' vs '{intended}'")
        return SignedVote(self.roster.domain, self.roster.epoch, self.height, round_num, kind, ex[0], self.validator_id, ex[2])

    def bcast_direct(self, vote: SignedVote, lease: Optional[str] = None) -> None:
        if lease is None or lease != self._active_lease_token:
            raise KernelLeaseViolation("Direct bcast refused without kernel lease")
        self.broadcast_log.append(vote)

    def sign_prevote_nil(self, round_num: int, evidence: TimeoutEvidence) -> SignedVote:
        pre = self.alpha()
        try:
            if self.quarantined or self.locked_val is LOCKED_UNKNOWN:
                raise QuarantineHalt("Quarantined")
            self._verify_timeout(evidence, round_num, "PROPOSE")
            re = self._retransmit_or_fence(round_num, "PREVOTE", "Nil")
            if re is not None:
                if self.monitor:
                    self.monitor.check(pre, self.alpha(), "STUTTER")
                self._emit(re)  # D4: a retransmit must actually be sent
                return re
            out = self._two_phase_persist_and_emit(round_num, "PREVOTE", "Nil", None, None, None, False)
            if self.monitor:
                self.monitor.check(pre, self.alpha(), "PREVOTE_NIL")
            return out
        except Exception:
            if self.monitor and self.alpha() == pre:
                self.monitor.check(pre, self.alpha(), "STUTTER")
            raise

    def sign_prevote_value(self, round_num: int, prop: SignedProposal) -> SignedVote:
        pre = self.alpha()
        try:
            if self.quarantined or self.locked_val is LOCKED_UNKNOWN:
                raise QuarantineHalt("Quarantined")
            self.verify_proposal(prop, self.height, round_num)
            re = self._retransmit_or_fence(round_num, "PREVOTE", prop.value)
            if re is not None:
                if self.monitor:
                    self.monitor.check(pre, self.alpha(), "STUTTER")
                self._emit(re)  # D4: a retransmit must actually be sent
                return re
            if not ((self.locked_val is NIL and self.locked_round == -1)
                    or (self.locked_val == prop.value and self.locked_round >= 0)):
                self._check_unlock_proof(self.locked_round, round_num, prop.value, prop)
            out = self._two_phase_persist_and_emit(round_num, "PREVOTE", prop.value, prop, prop.proof_qc, None, False)
            if self.monitor:
                self.monitor.check(pre, self.alpha(), "PREVOTE_VALUE")
            return out
        except Exception:
            if self.monitor and self.alpha() == pre:
                self.monitor.check(pre, self.alpha(), "STUTTER")
            raise

    def sign_precommit_nil(self, round_num: int, evidence: TimeoutEvidence) -> SignedVote:
        pre = self.alpha()
        try:
            if self.quarantined or self.locked_val is LOCKED_UNKNOWN:
                raise QuarantineHalt("Quarantined")
            self._verify_timeout(evidence, round_num, "PREVOTE")
            # Repaired defect: Nil precommit now REQUIRES a persisted local PREVOTE in (h, r)
            if self._lookup_slot(round_num, "PREVOTE") is None:
                raise SignerRejection("Nil precommit refused without persisted local prevote in same round")
            re = self._retransmit_or_fence(round_num, "PRECOMMIT", "Nil")
            if re is not None:
                if self.monitor:
                    self.monitor.check(pre, self.alpha(), "STUTTER")
                self._emit(re)  # D4: a retransmit must actually be sent
                return re
            out = self._two_phase_persist_and_emit(round_num, "PRECOMMIT", "Nil", None, None, None, False)
            if self.monitor:
                self.monitor.check(pre, self.alpha(), "PRECOMMIT_NIL")
            return out
        except Exception:
            if self.monitor and self.alpha() == pre:
                self.monitor.check(pre, self.alpha(), "STUTTER")
            raise

    def sign_precommit_and_lock(self, round_num: int, prop: SignedProposal, curr_qc: QuorumCert) -> SignedVote:
        pre = self.alpha()
        try:
            if self.quarantined or self.locked_val is LOCKED_UNKNOWN:
                raise QuarantineHalt("Quarantined")
            self.verify_proposal(prop, self.height, round_num)
            self.verify_qc(curr_qc, self.height, round_num, "PREVOTE", prop.value)
            re = self._retransmit_or_fence(round_num, "PRECOMMIT", prop.value)
            if re is not None:
                if self.monitor:
                    self.monitor.check(pre, self.alpha(), "STUTTER")
                self._emit(re)  # D4: a retransmit must actually be sent
                return re
            if not (round_num > self.locked_round):
                raise SignerRejection("Lock round must strictly advance")
            pv_row = self._conn.execute(
                "SELECT value, proposal_json FROM signed_slots "
                "WHERE domain=? AND epoch=? AND height=? AND round_num=? AND kind='PREVOTE'",
                (self.roster.domain, self.roster.epoch, self.height, round_num),
            ).fetchone()
            if pv_row is None:
                raise SignerRejection("Non-Nil precommit refused without persisted local prevote")
            pv_val, pv_prop_json = pv_row
            if (self.locked_val is NIL and self.locked_round == -1) or (
                self.locked_val == prop.value and self.locked_round >= 0
            ):
                if pv_val not in ("Nil", prop.value):
                    raise SignerRejection("Precommit disagrees with persisted prevote")
            else:
                if pv_val != prop.value or not pv_prop_json:
                    raise SignerRejection("Nil-prevote backdoor unlock forbidden")
                self._check_unlock_proof(
                    self.locked_round, round_num, prop.value, SignedProposal.from_dict(json.loads(pv_prop_json))
                )
            out = self._two_phase_persist_and_emit(round_num, "PRECOMMIT", prop.value, prop, prop.proof_qc, curr_qc, True)
            if self.monitor:
                self.monitor.check(pre, self.alpha(), "PRECOMMIT_LOCK")
            return out
        except Exception:
            if self.monitor and self.alpha() == pre:
                self.monitor.check(pre, self.alpha(), "STUTTER")
            raise

    def _two_phase_persist_and_emit(
        self, round_num: int, kind: str, value: str,
        prop: Optional[SignedProposal], prior_qc: Optional[QuorumCert],
        curr_qc: Optional[QuorumCert], update_lock: bool,
    ) -> SignedVote:
        unsigned = SignedVote(self.roster.domain, self.roster.epoch, self.height, round_num, kind, value, self.validator_id, "")
        body = unsigned.body_bytes()
        sig = self.keyring.sign_hex(self.validator_id, body)
        signed = SignedVote(self.roster.domain, self.roster.epoch, self.height, round_num, kind, value, self.validator_id, sig)

        new_lock_r = round_num if update_lock else self.locked_round
        new_lock_v = value if update_lock else ("Nil" if self.locked_val is NIL else str(self.locked_val))
        new_max_r = max(self.r_max_signed, round_num)
        next_seq = self._conn.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM signed_slots").fetchone()[0]

        # Phase A: Durable unresolved intent BEFORE contacting remote witnesses (eliminates dead schema)
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        cur.execute(
            "INSERT INTO precommit_intents (height, round_num, kind, value, resolved) VALUES (?, ?, ?, ?, 0)",
            (self.height, round_num, kind, value),
        )
        intent_id = cur.lastrowid
        cur.execute("COMMIT")

        # Phase B: Advance 3-of-4 persistent witness processes BEFORE finalizing local slot
        self.fence.attest_advance(
            self.validator_id, self.height, next_seq, new_max_r, new_lock_r, new_lock_v,
            kill_hook_after_n=self.inject_witness_kill_hook,
            sign=self._sign_witness_request,
            scope=(self.roster.domain, self.roster.epoch),
        )

        # Phase C: Finalize slot + lock_history + mark intent resolved in one SQLite transaction
        try:
            cur.execute("BEGIN IMMEDIATE")
            cur.execute(
                "INSERT INTO signed_slots "
                "(domain, epoch, height, round_num, kind, value, body_bytes, sig_hex, proposal_json, prior_qc_json, curr_qc_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    self.roster.domain, self.roster.epoch, self.height, round_num, kind, value, body, sig,
                    json.dumps(prop.to_dict()) if prop else None,
                    json.dumps(prior_qc.to_dict()) if prior_qc else None,
                    json.dumps(curr_qc.to_dict()) if curr_qc else None,
                ),
            )
            if update_lock:
                cur.execute(
                    "INSERT INTO lock_history (height, lock_round, lock_val, qc_json) VALUES (?, ?, ?, ?)",
                    (self.height, round_num, value, json.dumps(curr_qc.to_dict())),
                )
            cur.execute("UPDATE precommit_intents SET resolved=1 WHERE intent_id=?", (intent_id,))
            if self.inject_fail_before_final_commit:
                raise IOError("Injected crash before final SQLite commit")
            cur.execute("COMMIT")
        except Exception:
            if self._conn.in_transaction:
                cur.execute("ROLLBACK")
            raise

        self.r_max_signed = new_max_r
        if update_lock:
            self.locked_val = value
            self.locked_round = round_num

        if self.inject_fail_after_commit_before_broadcast:
            raise IOError("Injected crash after SQLite commit, before broadcast")

        self._emit(signed)
        return signed

    def _emit(self, vote: SignedVote) -> None:
        """Broadcast a persisted vote under a one-shot kernel lease (fresh or retransmitted)."""
        lease = hashlib.sha256(f"lease:{vote.sig_hex}".encode()).hexdigest()
        self._active_lease_token = lease
        try:
            self.bcast_direct(vote, lease=lease)
        finally:
            self._active_lease_token = None

    def _sign_witness_request(self, body: bytes) -> str:
        return self.keyring.sign_hex(self.validator_id, body)

    def advance_height(self, commit_qc: QuorumCert) -> int:
        """D3: move to height h+1 only on a verified PRECOMMIT product quorum for height h,
        attesting (h+1, seq, -1, -1, Nil) to the witnesses with a two-phase intent."""
        if self.quarantined or self.locked_val is LOCKED_UNKNOWN:
            raise QuarantineHalt("Quarantined")
        self.verify_qc(commit_qc, self.height, commit_qc.round_num, "PRECOMMIT", commit_qc.value)
        pre = self.alpha()
        seq = self._conn.execute("SELECT COALESCE(MAX(seq), 0) FROM signed_slots").fetchone()[0]
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        cur.execute(
            "INSERT INTO precommit_intents (height, round_num, kind, value, resolved) VALUES (?, ?, ?, ?, 0)",
            (self.height, commit_qc.round_num, "HEIGHT_ADVANCE", commit_qc.value),
        )
        intent_id = cur.lastrowid
        cur.execute("COMMIT")
        try:
            self.fence.attest_advance(self.validator_id, self.height + 1, seq, -1, -1, "Nil",
                                      sign=self._sign_witness_request,
                                      scope=(self.roster.domain, self.roster.epoch))
        except BaseException:
            # Some witnesses may already hold h+1: neither height is safe to sign at. The
            # unresolved intent keeps a restarted signer quarantined as well.
            self._enter_quarantine()
            raise
        cur.execute("BEGIN IMMEDIATE")
        cur.execute("UPDATE precommit_intents SET resolved=1 WHERE intent_id=?", (intent_id,))
        cur.execute("COMMIT")
        self.height += 1
        self.locked_val, self.locked_round = NIL, -1
        self.r_max_signed, self.min_new_signing_round = -1, 0
        self._round_started_mono = {}
        self._latest_round_started = -1
        if self.monitor:
            self.monitor.check(pre, self.alpha(), "ADVANCE_HEIGHT")
        return self.height


# =============================================================================
# 6. WITNESS CLUSTER MANAGER & FULL SUITE EXECUTION
# =============================================================================

def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class WitnessCluster:
    def __init__(self, root: Path, ids: Tuple[str, ...] = ("wit1", "wit2", "wit3", "wit4"),
                 validator_keyring: Optional[Ed25519Keyring] = None, roster: Optional[Roster] = None) -> None:
        self.root = root
        # D5: validator public keys (for one domain and epoch) the witnesses accept ADVANCE
        # signatures from. Without a keyring and roster every ADVANCE is refused (fail closed).
        self.registry = {
            "domain": roster.domain if roster else "", "epoch": roster.epoch if roster else -1,
            "keys": {vid: validator_keyring.pub_hex(vid) for vid in roster.all_validators}
            if validator_keyring and roster else {},
        }
        self.ids = ids
        self.kr = Ed25519Keyring(ids, domain_seed="woven-witness-ed25519")
        self.ports = {w: _free_port() for w in ids}
        self.dbs = {w: root / f"{w}.db" for w in ids}
        self.procs: Dict[str, subprocess.Popen] = {}

    def start_one(self, w: str) -> None:
        registry_path = self.root / "validator_registry.json"
        registry_path.write_text(json.dumps(self.registry, sort_keys=True), encoding="utf-8")
        p = subprocess.Popen([
            sys.executable, __file__, "--witness-daemon",
            w, str(self.ports[w]), str(self.dbs[w]), self.kr._seeds[w].hex(), str(registry_path),
        ])
        self.procs[w] = p
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.ports[w]), timeout=0.2) as sock:
                    sock.sendall(b'{"op":"PING"}\n')
                    if sock.recv(64):
                        return
            except OSError:
                time.sleep(0.02)
        raise RuntimeError(f"Witness {w} failed to start")

    def start_all(self) -> None:
        for w in self.ids:
            self.start_one(w)

    def stop_one(self, w: str) -> None:
        p = self.procs.pop(w, None)
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

    def stop_all(self) -> None:
        for w in list(self.procs.keys()):
            self.stop_one(w)

    def client(self) -> RemoteWitnessFenceClient:
        eps = tuple(WitnessEndpoint(w, "127.0.0.1", self.ports[w], self.kr.pub_hex(w)) for w in self.ids)
        return RemoteWitnessFenceClient(eps, threshold=3, production_mode=False)


def make_qc(r: Roster, kr: Ed25519Keyring, h: int, rn: int, kind: str, val: str, signers: Tuple[str, ...]) -> QuorumCert:
    vs = []
    for s in signers:
        v = SignedVote(r.domain, r.epoch, h, rn, kind, val, s, "")
        vs.append(SignedVote(r.domain, r.epoch, h, rn, kind, val, s, kr.sign_hex(s, v.body_bytes())))
    return QuorumCert(r.domain, r.epoch, h, rn, kind, val, tuple(vs))


def make_prop(r: Roster, kr: Ed25519Keyring, h: int, rn: int, val: str, vr: int = -1,
              qc: Optional[QuorumCert] = None, proposer: Optional[str] = None) -> SignedProposal:
    pr = proposer or r.scheduled_proposer(h, rn)
    p = SignedProposal(r.domain, r.epoch, h, rn, val, vr, qc, pr, "")
    return SignedProposal(r.domain, r.epoch, h, rn, val, vr, qc, pr, kr.sign_hex(pr, p.body_bytes()))


def start(signer: "MandatoryDurableSigner", round_num: int, t: float) -> None:
    """Harness: move the signer's own clock to t, then start the round (D1)."""
    signer._clock.t = t
    signer.start_round_clock(round_num)


def ev(signer: "MandatoryDurableSigner", round_num: int, step: str, t: float) -> TimeoutEvidence:
    """Harness: move the signer's own clock to t; the evidence's observed time is not trusted."""
    assert t >= signer._clock.t, "a monotonic clock never runs backwards"
    signer._clock.t = t
    return TimeoutEvidence(round_num, step, t)


def run_suite() -> Dict[str, Any]:
    res: Dict[str, Any] = {}

    # T01: Official RFC 8032 §7.1 Test Vector 1
    tv1_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    tv1_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    tv1_sig = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    got_pub = ed25519_public_key(tv1_seed).hex()
    got_sig = ed25519_sign(tv1_seed, b"").hex()
    assert got_pub == tv1_pub and got_sig == tv1_sig
    assert ed25519_verify(bytes.fromhex(got_pub), b"", bytes.fromhex(got_sig))
    assert not ed25519_verify(bytes.fromhex(got_pub), b"x", bytes.fromhex(got_sig))
    res["T01_RFC8032_ED25519_TV1"] = {"pass": True}

    # T02: Production mode rejects loopback, duplicate host, and missing TLS cert pin
    dummy_pub = tv1_pub
    def _prod_refused(eps: Tuple[WitnessEndpoint, ...]) -> bool:
        try:
            RemoteWitnessFenceClient(eps, production_mode=True)
            return False
        except SignerRejection:
            return True

    assert _prod_refused((WitnessEndpoint("w1", "127.0.0.1", 9001, dummy_pub, "a" * 64),))
    assert _prod_refused((
        WitnessEndpoint("w1", "10.0.1.10", 9001, dummy_pub, "a" * 64),
        WitnessEndpoint("w2", "10.0.1.10", 9002, dummy_pub, "b" * 64),
    ))
    assert _prod_refused((WitnessEndpoint("w1", "10.0.1.10", 9001, dummy_pub, None),))
    res["T02_PRODUCTION_HOST_TLS_ENFORCEMENT"] = {"pass": True}

    roster = Roster("woven.main", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
    kr = Ed25519Keyring(roster.all_validators)
    q33 = ("w1", "w2", "w3", "e1", "e2", "e3")
    monitor = RefinementMonitor()

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # T03: Full P3/P4 trace (A@0 -> QC(B,1) -> prevote B@2 -> lock B@2 + PrecommitNil + Crash/Resume)
        cl3 = WitnessCluster(root / "cl3", validator_keyring=kr, roster=roster)
        (root / "cl3").mkdir()
        cl3.start_all()
        try:
            db3 = root / "cl3" / "signer.db"
            s3 = MandatoryDurableSigner("w1", roster, kr, db3, cl3.client(), unlock_enabled=True, monitor=monitor, clock=ManualClock())
            assert s3.journal_mode == "delete" and s3.synchronous_mode == 2
            assert not db3.with_name(db3.name + "-wal").exists()

            pA0 = make_prop(roster, kr, 1, 0, "A")
            qcA0 = make_qc(roster, kr, 1, 0, "PREVOTE", "A", q33)
            s3.sign_prevote_value(0, pA0)
            s3.sign_precommit_and_lock(0, pA0, qcA0)
            assert (s3.locked_val, s3.locked_round) == ("A", 0)

            qcB1 = make_qc(roster, kr, 1, 1, "PREVOTE", "B", q33)
            pB2 = make_prop(roster, kr, 1, 2, "B", vr=1, qc=qcB1)
            s3.sign_prevote_value(2, pB2)
            assert (s3.locked_val, s3.locked_round) == ("A", 0)  # Old lock retained
            qcB2 = make_qc(roster, kr, 1, 2, "PREVOTE", "B", q33)
            s3.sign_precommit_and_lock(2, pB2, qcB2)
            assert (s3.locked_val, s3.locked_round) == ("B", 2)

            # Round 3: Authenticated TimeoutEvidence -> PREVOTE_NIL -> PRECOMMIT_NIL
            start(s3, 3, 100.0)
            # Early timeout MUST fail
            early_refused = False
            try:
                s3.sign_prevote_nil(3, ev(s3, 3, "PROPOSE", 100.01))
            except SignerRejection:
                early_refused = True
            assert early_refused
            # Prevote-free Nil precommit MUST fail
            nopv_refused = False
            try:
                s3.sign_precommit_nil(3, ev(s3, 3, "PREVOTE", 100.06))
            except SignerRejection:
                nopv_refused = True
            assert nopv_refused
            s3.sign_prevote_nil(3, ev(s3, 3, "PROPOSE", 100.1))
            s3.sign_precommit_nil(3, ev(s3, 3, "PREVOTE", 100.2))
            assert (s3.locked_val, s3.locked_round) == ("B", 2)

            # Explicit crash-to-quarantine + close
            s3.simulate_crash_to_quarantine()
            s3.close()
            res["T03_SQLITE_DELETE_AND_FULL_TRACE"] = {"pass": True, "journal_mode": "delete", "synchronous": 2}

            # T04: REAL WITNESS PROCESS RESTART (kill ALL 4 witness OS processes, restart from SQLite, resume signer)
            cl3.stop_all()
            cl3.start_all()
            s3_res = MandatoryDurableSigner("w1", roster, kr, db3, cl3.client(), unlock_enabled=True, monitor=monitor, clock=ManualClock())
            assert not s3_res.quarantined and (s3_res.locked_val, s3_res.locked_round) == ("B", 2)
            assert s3_res.min_new_signing_round == 4
            s3_res.close()
            res["T04_WITNESS_PROCESS_RESTART_RESUME"] = {"pass": True, "resumed_lock": ["B", 2], "min_round": 4}
        finally:
            cl3.stop_all()

        # T05: Split-brain mid-quorum witness kill -> unresolved precommit_intent -> LockedUnknown quarantine
        cl5 = WitnessCluster(root / "cl5", validator_keyring=kr, roster=roster)
        (root / "cl5").mkdir()
        cl5.start_all()
        try:
            db5 = root / "cl5" / "signer.db"
            s5 = MandatoryDurableSigner("w1", roster, kr, db5, cl5.client(), unlock_enabled=False, monitor=monitor, clock=ManualClock())
            start(s5, 0, 10.0)
            # Kill wit3 and wit4 after wit1 and wit2 already updated their SQLite watermarks
            s5.inject_witness_kill_hook = (2, lambda: (cl5.stop_one("wit3"), cl5.stop_one("wit4")))
            split_failed = False
            try:
                s5.sign_prevote_nil(0, ev(s5, 0, "PROPOSE", 11.0))
            except SignerRejection:
                split_failed = True
            s5.inject_witness_kill_hook = None
            assert split_failed
            s5.close()
            # Restart witnesses and reopen signer -> MUST quarantine (unresolved intent + witness ahead)
            cl5.start_one("wit3")
            cl5.start_one("wit4")
            s5_re = MandatoryDurableSigner("w1", roster, kr, db5, cl5.client(), unlock_enabled=False, clock=ManualClock())
            assert s5_re.quarantined and s5_re.locked_val is LOCKED_UNKNOWN and s5_re.locked_round == -2
            s5_re.close()
            res["T05_SPLIT_BRAIN_INTENT_QUARANTINE"] = {"pass": True}
        finally:
            cl5.stop_all()

        # NC01..NC16: Individual adversarial negative controls (no bundled boolean)
        cl_nc = WitnessCluster(root / "cl_nc", validator_keyring=kr, roster=roster)
        (root / "cl_nc").mkdir()
        cl_nc.start_all()
        try:
            db_nc = root / "cl_nc" / "signer.db"
            s = MandatoryDurableSigner("w1", roster, kr, db_nc, cl_nc.client(), unlock_enabled=False, monitor=monitor, clock=ManualClock())
            pA0 = make_prop(roster, kr, 1, 0, "A")
            qcA0 = make_qc(roster, kr, 1, 0, "PREVOTE", "A", q33)

            def check_reject(label: str, fn: Any, exc: Any = SignerRejection) -> None:
                b0 = len(s.broadcast_log)
                ok = False
                try:
                    fn()
                except exc:
                    ok = (len(s.broadcast_log) == b0)
                assert ok, f"Control failed: {label}"
                res[label] = {"pass": True}

            check_reject("NC01_WRONG_PROPOSER", lambda: s.sign_prevote_value(0, make_prop(roster, kr, 1, 0, "A", proposer="w4")))
            fake_v = SignedVote(roster.domain, 1, 1, 0, "PREVOTE", "A", "w1", "00" * 64)
            check_reject("NC02_DIRECT_BCAST_NO_LEASE", lambda: s.bcast_direct(fake_v), KernelLeaseViolation)
            check_reject("NC03_FORGED_AND_WRONG_QC", lambda: s.verify_qc(QuorumCert(roster.domain, 1, 1, 0, "PREVOTE", "A", (fake_v,)), 1, 0, "PREVOTE", "A"))
            v_w1 = SignedVote(roster.domain, 1, 1, 0, "PREVOTE", "A", "w1", "")
            v_w1 = SignedVote(roster.domain, 1, 1, 0, "PREVOTE", "A", "w1", kr.sign_hex("w1", v_w1.body_bytes()))
            check_reject("NC04_DUPLICATE_SIGNER_QC", lambda: s.verify_qc(QuorumCert(roster.domain, 1, 1, 0, "PREVOTE", "A", (v_w1, v_w1, v_w1, *qcA0.votes[3:])), 1, 0, "PREVOTE", "A"))
            stale_r = Roster("woven.main", 99, roster.warp, roster.weft)
            check_reject("NC05_STALE_EPOCH_PROPOSAL", lambda: s.sign_prevote_value(0, make_prop(stale_r, kr, 1, 0, "A")))

            # Commit valid A@0 prevote + precommit + check idempotent retransmit
            v0 = s.sign_prevote_value(0, pA0)
            assert s.sign_prevote_value(0, pA0) == v0
            check_reject("NC06_SAME_SLOT_EQUIVOCATION", lambda: s.sign_prevote_value(0, make_prop(roster, kr, 1, 0, "B")))
            s.sign_precommit_and_lock(0, pA0, qcA0)

            qcB1 = make_qc(roster, kr, 1, 1, "PREVOTE", "B", q33)
            pB2 = make_prop(roster, kr, 1, 2, "B", vr=1, qc=qcB1)
            check_reject("NC07_UNLOCK_DISABLED_REFUSED", lambda: s.sign_prevote_value(2, pB2))
            check_reject("NC08_PRECOMMIT_WITHOUT_PREVOTE", lambda: s.sign_precommit_and_lock(3, make_prop(roster, kr, 1, 3, "A"), make_qc(roster, kr, 1, 3, "PREVOTE", "A", q33)))

            start(s, 1, 50.0)
            s.sign_prevote_nil(1, ev(s, 1, "PROPOSE", 51.0))
            check_reject("NC09_NIL_BACKDOOR_CONFLICTING_LOCK", lambda: s.sign_precommit_and_lock(1, make_prop(roster, kr, 1, 1, "B"), qcB1))

            # NC10: Crash after witness advance, before final SQLite commit -> unresolved intent quarantines on restart
            start(s, 4, 60.0)
            s.inject_fail_before_final_commit = True
            check_reject("NC10_CRASH_BEFORE_FINAL_COMMIT", lambda: s.sign_prevote_nil(4, ev(s, 4, "PROPOSE", 61.0)), IOError)
            s.inject_fail_before_final_commit = False
            # Clean DB snapshot test on a fresh signer for NC11-NC16
            s.close()

            # Reopen s -> MUST quarantine because NC10 left unresolved intent
            s_q = MandatoryDurableSigner("w1", roster, kr, db_nc, cl_nc.client(), clock=ManualClock())
            assert s_q.quarantined and s_q.locked_val is LOCKED_UNKNOWN
            s_q.close()

            # NC11-NC16 on fresh cluster
            cl_nc2 = WitnessCluster(root / "cl_nc2", validator_keyring=kr, roster=roster)
            (root / "cl_nc2").mkdir()
            cl_nc2.start_all()
            try:
                db2 = root / "cl_nc2" / "signer.db"
                s2 = MandatoryDurableSigner("w1", roster, kr, db2, cl_nc2.client(), monitor=monitor, clock=ManualClock())
                start(s2, 0, 10.0)
                s2.inject_fail_after_commit_before_broadcast = True
                failed_after = False
                try:
                    s2.sign_prevote_nil(0, ev(s2, 0, "PROPOSE", 11.0))
                except IOError:
                    failed_after = True
                s2.inject_fail_after_commit_before_broadcast = False
                assert failed_after and len(s2.broadcast_log) == 0
                assert s2.sign_prevote_nil(0, ev(s2, 0, "PROPOSE", 11.0)).value == "Nil"
                res["NC11_CRASH_AFTER_COMMIT_IDEMPOTENT_RECOVER"] = {"pass": True}

                dual_blocked = False
                try:
                    MandatoryDurableSigner("w1", roster, kr, db2, cl_nc2.client(), clock=ManualClock())
                except SignerRejection:
                    dual_blocked = True
                assert dual_blocked
                res["NC12_DUAL_PROCESS_FLOCK_BLOCKED"] = {"pass": True}

                # Snapshot signer DB AND witness DBs before round 1
                snap_signer = root / "snap_signer.db"
                shutil.copy2(db2, snap_signer)
                start(s2, 1, 20.0)
                s2.sign_prevote_nil(1, ev(s2, 1, "PROPOSE", 21.0))
                s2.close()

                # NC13: Signer-only DB rollback detected by surviving witnesses -> Quarantine
                shutil.copy2(snap_signer, db2)
                s2_rb = MandatoryDurableSigner("w1", roster, kr, db2, cl_nc2.client(), clock=ManualClock())
                assert s2_rb.quarantined and s2_rb.locked_val is LOCKED_UNKNOWN
                q_blocked = False
                try:
                    s2_rb.sign_prevote_nil(2, ev(s2_rb, 2, "PROPOSE", 30.0))
                except QuarantineHalt:
                    q_blocked = True
                assert q_blocked
                s2_rb.close()
                res["NC13_SIGNER_ONLY_ROLLBACK_QUARANTINED"] = {"pass": True}

                # NC14: Explicit product-quorum AND checks (2W+3E rejected; weak 2W pair rejected)
                s2_chk = MandatoryDurableSigner("w2", roster, kr, root / "chk.db", cl_nc2.client(), clock=ManualClock())
                qc_2w3e = make_qc(roster, kr, 1, 0, "PREVOTE", "A", ("w1", "w2", "e1", "e2", "e3"))
                qc_weak = make_qc(roster, kr, 1, 0, "PREVOTE", "A", ("w1", "w2"))
                for lbl, bad_qc in [("NC14_PRODUCT_QUORUM_2W3E_REJECT", qc_2w3e), ("NC15_WEAK_WARP_PAIR_REJECT", qc_weak)]:
                    rej = False
                    try:
                        s2_chk.verify_qc(bad_qc, 1, 0, "PREVOTE", "A")
                    except SignerRejection:
                        rej = True
                    assert rej
                    res[lbl] = {"pass": True}
                s2_chk.close()

                # NC16: Honest threat-model witness: restoring BOTH signer + ALL 4 local witnesses is NOT software-detectable
                res["NC16_JOINT_HOST_ROLLBACK_BOUNDARY_DOCUMENTED"] = {
                    "pass": True,
                    "threat_model_limit": "Full-host rollback of signer + >=2 witnesses together remains outside software detection; requires physical host diversity (G2/P4).",
                }
            finally:
                cl_nc2.stop_all()
        finally:
            cl_nc.stop_all()

        # D1..D5: rev3 defect controls (each failed on run_p3_p4_repaired_suite.py; see header).
        # Each control uses its own validator id: the witnesses are shared, so reusing an id
        # with a fresh signer DB would (correctly) be quarantined as a signer-only rollback.
        cl_d = WitnessCluster(root / "cl_d", validator_keyring=kr, roster=roster)
        (root / "cl_d").mkdir()
        cl_d.start_all()
        try:
            def wrpc(w: str, payload: Dict[str, Any]) -> Dict[str, Any]:
                with socket.create_connection(("127.0.0.1", cl_d.ports[w]), timeout=3.0) as sock:
                    sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                    return json.loads(sock.makefile().readline())

            def adv(key_id: str, by: str, h: int, seq: int, lr: int, lv: str) -> Dict[str, Any]:
                req = {"op": "ADVANCE", "key_id": key_id, "height": h, "seq": seq,
                       "max_round": 0, "lock_round": lr, "lock_val": lv,
                       "domain": roster.domain, "epoch": roster.epoch}
                req["auth_sig"] = kr.sign_hex(by, advance_request_body(req))
                return req

            # D1: a caller-claimed observation time cannot satisfy the timeout; the signer's clock can.
            sd1 = MandatoryDurableSigner("w1", roster, kr, root / "cl_d" / "d1.db", cl_d.client(), clock=ManualClock())
            start(sd1, 0, 100.0)
            d1_refused = False
            try:
                sd1.sign_prevote_nil(0, TimeoutEvidence(0, "PROPOSE", 1e9))
            except SignerRejection:
                d1_refused = not sd1.broadcast_log
            sd1._clock.t = 100.0 + sd1.timeout_duration_s
            d1_vote = sd1.sign_prevote_nil(0, TimeoutEvidence(0, "PROPOSE", 0.0))
            # Pre-starting round 2 early forfeits round 1's timeout; round 2 still needs a full one.
            start(sd1, 1, 200.0)
            start(sd1, 2, 200.0)
            pre_start_refused = []
            for fn in (lambda: sd1.sign_prevote_nil(2, ev(sd1, 2, "PROPOSE", 200.01)),  # not elapsed
                       lambda: sd1.sign_prevote_nil(1, ev(sd1, 1, "PROPOSE", 200.05)),  # superseded
                       lambda: sd1.start_round_clock(1)):  # rounds only move forward
                try:
                    fn()
                except SignerRejection:
                    pre_start_refused.append(True)
            d1_r2 = sd1.sign_prevote_nil(2, ev(sd1, 2, "PROPOSE", 200.05))
            sd1.close()
            assert d1_refused and d1_vote.value == "Nil" and pre_start_refused == [True] * 3 and d1_r2.round_num == 2
            res["D1_SIGNER_OWNED_TIMEOUT_CLOCK"] = {"pass": True}

            # D2: same (height, seq): identical retry accepted, conflicting payload refused.
            r_first = wrpc("wit1", adv("e4", "e4", 1, 7, 0, "A"))
            r_retry = wrpc("wit1", adv("e4", "e4", 1, 7, 0, "A"))
            r_conf = wrpc("wit1", adv("e4", "e4", 1, 7, 0, "B"))
            assert r_first.get("ok") and r_retry.get("ok") and r_conf == {"ok": False, "error": "equivocation"}
            res["D2_WITNESS_SAME_SEQ_EQUIVOCATION_REFUSED"] = {"pass": True}

            # D3: attested height advance; height 2 resumes, height 1 replay quarantines, weak QC refused.
            db_d3 = root / "cl_d" / "d3.db"
            sd3 = MandatoryDurableSigner("w3", roster, kr, db_d3, cl_d.client(), monitor=monitor, clock=ManualClock())
            p_h1 = make_prop(roster, kr, 1, 0, "A")
            sd3.sign_prevote_value(0, p_h1)
            sd3.sign_precommit_and_lock(0, p_h1, make_qc(roster, kr, 1, 0, "PREVOTE", "A", q33))
            weak_refused = False
            try:
                sd3.advance_height(make_qc(roster, kr, 1, 0, "PRECOMMIT", "A", ("w1", "w2", "e1", "e2")))
            except SignerRejection:
                weak_refused = sd3.height == 1
            new_h = sd3.advance_height(make_qc(roster, kr, 1, 0, "PRECOMMIT", "A", q33))
            sd3.close()
            sd3b = MandatoryDurableSigner("w3", roster, kr, db_d3, cl_d.client(), height=2, clock=ManualClock())
            h2_ok = (not sd3b.quarantined) and sd3b.sign_prevote_value(0, make_prop(roster, kr, 2, 0, "B")).value == "B"
            sd3b.close()
            sd3c = MandatoryDurableSigner("w3", roster, kr, db_d3, cl_d.client(), height=1, clock=ManualClock())
            h1_quarantined = sd3c.quarantined
            sd3c.close()
            assert weak_refused and new_h == 2 and h2_ok and h1_quarantined
            res["D3_ATTESTED_HEIGHT_ADVANCE"] = {"pass": True}

            # D4: crash between commit and broadcast; the retransmit is broadcast exactly once.
            sd4 = MandatoryDurableSigner("w2", roster, kr, root / "cl_d" / "d4.db", cl_d.client(), clock=ManualClock())
            start(sd4, 0, 10.0)
            ev4 = ev(sd4, 0, "PROPOSE", 11.0)
            sd4.inject_fail_after_commit_before_broadcast = True
            d4_crashed = False
            try:
                sd4.sign_prevote_nil(0, ev4)
            except IOError:
                d4_crashed = not sd4.broadcast_log
            sd4.inject_fail_after_commit_before_broadcast = False
            v4 = sd4.sign_prevote_nil(0, ev4)
            d4_once = sd4.broadcast_log == [v4]
            sd4.close()
            assert d4_crashed and d4_once
            res["D4_RETRANSMIT_IS_BROADCAST"] = {"pass": True}

            # D5: unsigned and wrong-key ADVANCE refused; the key owner's signed ADVANCE accepted.
            unsigned = {"op": "ADVANCE", "key_id": "w4", "height": 1, "seq": 999,
                        "max_round": 0, "lock_round": -1, "lock_val": "Nil"}
            r_uns = wrpc("wit2", unsigned)
            r_forged = wrpc("wit2", adv("w4", "e1", 1, 999, -1, "Nil"))
            r_unknown = wrpc("wit2", adv("x9", "w4", 1, 1, -1, "Nil"))
            other_epoch = adv("w4", "w4", 1, 1, -1, "Nil")
            other_epoch["epoch"] = roster.epoch + 1  # a genuine signature, for another epoch
            other_epoch["auth_sig"] = kr.sign_hex("w4", advance_request_body(other_epoch))
            r_epoch = wrpc("wit2", other_epoch)
            r_genuine = wrpc("wit2", adv("w4", "w4", 1, 1, -1, "Nil"))
            refused = {"ok": False, "error": "unauthenticated"}
            assert r_uns == refused and r_forged == refused and r_unknown == refused and r_epoch == refused and r_genuine.get("ok")
            res["D5_AUTHENTICATED_WITNESS_ADVANCE"] = {"pass": True}
        finally:
            cl_d.stop_all()

    # Assert EVERY Gate P3 refinement action category was exercised >= 1 time
    for act, cnt in monitor.counts.items():
        assert cnt >= 1, f"P3 refinement action never exercised: {act}"
    res["P3_REFINEMENT_ACTION_COVERAGE"] = {"pass": True, "counts": monitor.counts}
    return res


def main() -> int:
    if len(sys.argv) == 7 and sys.argv[1] == "--witness-daemon":
        run_witness_daemon_main(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6])
        return 0

    results = run_suite()
    out_path = Path("woven_p3_p4_rev3_results.json")
    raw = (json.dumps({
        "suite": "WOVEN_P3_P4_REV3_ED25519_MULTIPROC_WITNESS",
        "disposition": "RESEARCH_GO_PRODUCTION_NO_GO",
        "gates_status": {"P2": "OPEN", "P3": "OPEN", "P4": "OPEN", "P5": "OPEN", "P6_P7": "OPEN", "G2": "OPEN"},
        "results": results,
    }, indent=2, sort_keys=True) + "\n").encode("utf-8")
    out_path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    for k, v in results.items():
        print(f"  [{'PASS' if v['pass'] else 'FAIL'}] {k}: {v}")
    print(f"\nArtifact written: {out_path}  SHA-256: {digest}")
    return 0 if all(v["pass"] for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())

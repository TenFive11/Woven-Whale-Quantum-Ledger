"""M3 Policy-Dispatch Contract v1: certified rosters, the trusted genesis, epoch changes and
configuration certificates (owner rulings of 2026-12-06, decisions 1 to 3). Research only.

Formats. Every signed or digested object is a canonical JSON body, with sorted keys, no spaces and
ASCII only, prefixed by its own tag. So a signature or digest of one kind is never valid as another.

| Object                    | Tag                                       | Signed by                             |
|---------------------------|-------------------------------------------|---------------------------------------|
| certified roster          | `WOVEN-M3/certified-roster/v1\\0`         | digested only, bound by an epoch change or the bootstrap |
| epoch change              | `WOVEN-M3/epoch-change/v1\\0`             | the predecessor roster, product quorum, under its policy |
| witness cluster manifest  | `WOVEN-M3/witness-cluster-manifest/v1\\0` | the pinned configuration authority, under STRICT-1 |
| seed-service config       | `WOVEN-M3/seed-service-config/v1\\0`      | the same authority, under STRICT-1 (a separate seed domain) |

Rules. These are decisions 1 and 2:
- `sig_policy` is mandatory everywhere. Empty, null or absent is MISSING_POLICY and an unknown value
  is UNKNOWN_POLICY. Nothing is defaulted.
- The genesis is chosen by a trusted bootstrap configuration, outside the roster. The bootstrap pins
  the genesis digest and policy, and a roster claiming another policy is CONFLICTING_POLICY.
- New genesis rosters are STRICT-1, and every key passes strict admission.
- LEGACY-0 at genesis needs one of two things:
  - the pinned pre-M3 genesis (PRE_M3_GENESIS) with `historical_pre_m3`;
  - a harness domain (`woven-test.` prefix) with `allow_legacy_genesis`, which is refused anywhere
    else.
- An epoch change binds the domain, the predecessor (epoch and digest) and the successor (epoch and
  digest), and carries a domain-separated purpose. Its certificate is verified under the
  predecessor's policy, with the predecessor's product quorum.
- Only monotone transitions are allowed: LEGACY to STRICT, or STRICT to STRICT. STRICT to LEGACY is
  DOWNGRADE.

Scope:
- The pinned runner's wire bytes and its Roster are unchanged. These objects are a sidecar over its
  `pinned_rosters`. G2, dynamic reconfiguration, stays open, and nothing here is a live cutover
  (M3-CUT-08 HOLD).
- `verify_commit_certificate` is a MODEL of a light client: the runner has none.
- The research configuration authority is a fixture and NOT A TRUST ROOT.

Stdlib only. Never run with -O: the checks are asserts.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Type, TypeVar

from . import corpus
from .policy_context import LEGACY, RANK, STRICT, strict_key_reason

assert __debug__, "run without -O: the checks are asserts"

__all__ = ["LEGACY", "STRICT", "RANK", "strict_key_reason"]  # re-exported for callers

FORMAT_VERSION = 1
TAG_ROSTER = b"WOVEN-M3/certified-roster/v1\x00"
TAG_EPOCH_CHANGE = b"WOVEN-M3/epoch-change/v1\x00"
TAG_MANIFEST = b"WOVEN-M3/witness-cluster-manifest/v1\x00"
TAG_SEED_CONFIG = b"WOVEN-M3/seed-service-config/v1\x00"
EPOCH_CHANGE_PURPOSE = "WOVEN-M3 epoch change: authorize the successor roster"
HARNESS_DOMAIN_PREFIX = "woven-test."
ROLES = ("warp", "weft")
WITNESS_COUNT = 4

# Pinned pre-M3 genesis rosters admitted under LEGACY-0 with historical_pre_m3. The only entry is
# the P5 testnet's genesis: domain woven.p5, epoch 1, Warp w1-w4, Weft e1-e4, with the keys of the
# runner's Ed25519Keyring (seed sha256("woven-p5-ed25519:<id>")). The test suite recomputes it from
# the runner.
PRE_M3_GENESIS: Dict[str, str] = {
    "ff40081d64fa22bf6c53d9e44effb7db74d5d5d46219c5e8082303177f379121": "P5 testnet genesis (woven.p5, epoch 1, w1-w4 / e1-e4, runner keyring keys), LEGACY-0",
}

# The research configuration authority: a deterministic fixture key, so tests and the kit can
# reproduce every signed configuration. It is NOT A TRUST ROOT, and a production deployment must
# never pin it.
RESEARCH_CONFIG_AUTHORITY_SEED = hashlib.sha256(
    b"WOVEN-M3 research configuration authority fixture; not a trust root").digest()
RESEARCH_CONFIG_AUTHORITY_LABEL = ("research fixture: NOT A TRUST ROOT; never a production configuration "
                                   "authority (owner ruling 2026-12-06, decision 3)")

# Policy-aware verification: (policy, key, message, signature) -> accepted.
Verify = Callable[[str, bytes, bytes, bytes], bool]


class CertError(Exception):
    """A refusal with a stable code."""

    CODES = ("FORMAT", "MISSING_POLICY", "UNKNOWN_POLICY", "CONFLICTING_POLICY", "ROSTER_MALFORMED",
             "KEY_NOT_ADMITTED", "BOOTSTRAP_MALFORMED", "GENESIS_UNTRUSTED", "LEGACY_GENESIS_FORBIDDEN",
             "CHANGE_MALFORMED", "PURPOSE", "DOMAIN_CHANGED", "PREDECESSOR_MISMATCH", "EPOCH_NOT_SUCCESSOR",
             "SUCCESSOR_MISMATCH", "DOWNGRADE", "CERT_QUORUM", "UNKNOWN_EPOCH", "QC_INVALID",
             "CONFIG_MALFORMED", "MIXED_POLICY", "CONFIG_AUTHORITY", "CONFIG_SIGNATURE", "CONFIG_PIN")

    def __init__(self, code: str, detail: str = "") -> None:
        assert code in self.CODES, code
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


# ----------------------------------------------------------------------------- helpers

def canonical(obj: Any) -> bytes:
    """Canonical JSON: sorted keys, no spaces, ASCII only (the runner's canonical_json form)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _is_int(x: object) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _lower_hex(x: object, nbytes: int) -> Optional[bytes]:
    """Exactly 2*nbytes lowercase hex digits, decoded; else None (one spelling per value)."""
    if not isinstance(x, str) or len(x) != 2 * nbytes or any(c not in "0123456789abcdef" for c in x):
        return None
    return bytes.fromhex(x)


def parse_policy(value: object) -> str:
    if value is None or value == "":
        raise CertError("MISSING_POLICY", repr(value))
    if not isinstance(value, str) or value not in RANK:
        raise CertError("UNKNOWN_POLICY", repr(value))
    return value


def _fields(d: object, fields: Sequence[str], kind: str, code: str) -> Mapping[str, Any]:
    """`d` as a dict with exactly `fields`, of format version 1 and kind `kind` when listed."""
    if not isinstance(d, dict):
        raise CertError(code, f"not an object: {type(d).__name__}")
    if "sig_policy" in fields and "sig_policy" not in d:
        raise CertError("MISSING_POLICY", "sig_policy absent")
    missing, extra = set(fields) - set(d), set(d) - set(fields)
    if missing or extra:
        raise CertError(code, f"missing {sorted(missing)}, unknown {sorted(extra)}")
    if "format_version" in fields and (not _is_int(d["format_version"]) or d["format_version"] != FORMAT_VERSION):
        raise CertError("FORMAT", repr(d["format_version"]))
    if "kind" in fields and d["kind"] != kind:
        raise CertError(code, f"kind {d['kind']!r}, expected {kind!r}")
    return d


def _admit_strict(what: str, key: bytes) -> None:
    reason = strict_key_reason(key)
    if reason is not None:
        raise CertError("KEY_NOT_ADMITTED", f"{what}: {reason}")


# ----------------------------------------------------------------------------- certified roster

@dataclass(frozen=True)
class Member:
    vid: str
    role: str          # "warp" or "weft"
    key: bytes


@dataclass(frozen=True)
class CertifiedRoster:
    """A certified roster v1. Members are in schedule order: the Warp members, then the Weft
    members, exactly the runner's all_validators order. So the runner's proposer schedule is
    determined by the certified body."""

    domain: str
    epoch: int
    members: Tuple[Member, ...]
    quorum_warp: int
    quorum_weft: int
    sig_policy: str

    KIND = "certified-roster"
    FIELDS = ("format_version", "kind", "domain", "epoch", "validators", "quorum", "sig_policy")

    @staticmethod
    def quorum_rule(n: int) -> int:
        """The runner's per-axis quorum n - floor((n - 1) / 3) (Roster.qw and Roster.qe)."""
        return n - (n - 1) // 3

    @property
    def warp(self) -> Tuple[str, ...]:
        return tuple(m.vid for m in self.members if m.role == "warp")

    @property
    def weft(self) -> Tuple[str, ...]:
        return tuple(m.vid for m in self.members if m.role == "weft")

    def key(self, vid: str) -> Optional[bytes]:
        return next((m.key for m in self.members if m.vid == vid), None)

    def validate(self) -> None:
        parse_policy(self.sig_policy)
        bad: List[str] = []
        if not isinstance(self.domain, str) or not self.domain:
            bad.append("domain")
        if not _is_int(self.epoch) or self.epoch < 0:
            bad.append("epoch")
        ids = [m.vid for m in self.members]
        if any(not isinstance(v, str) or not v for v in ids) or len(set(ids)) != len(ids):
            bad.append("validator ids empty or repeated")
        roles = [m.role for m in self.members]
        if any(r not in ROLES for r in roles):
            bad.append("a role is neither warp nor weft")
        elif not self.warp or not self.weft or roles != ["warp"] * len(self.warp) + ["weft"] * len(self.weft):
            bad.append("members are not the Warp members then the Weft members, both non-empty")
        keys = [m.key for m in self.members]
        if any(not isinstance(k, bytes) or len(k) != 32 for k in keys):
            bad.append("a key is not 32 bytes")
        elif len(set(keys)) != len(keys):
            bad.append("two members share a key")
        if not bad and (self.quorum_warp, self.quorum_weft) != (self.quorum_rule(len(self.warp)),
                                                                 self.quorum_rule(len(self.weft))):
            bad.append(f"quorum {(self.quorum_warp, self.quorum_weft)} is not the runner rule")
        if bad:
            raise CertError("ROSTER_MALFORMED", "; ".join(bad))
        if self.sig_policy == STRICT:
            for m in self.members:
                _admit_strict(m.vid, m.key)

    def to_body(self) -> Dict[str, Any]:
        return {"format_version": FORMAT_VERSION, "kind": self.KIND, "domain": self.domain, "epoch": self.epoch,
                "validators": [{"id": m.vid, "role": m.role, "key": m.key.hex()} for m in self.members],
                "quorum": {"warp": self.quorum_warp, "weft": self.quorum_weft}, "sig_policy": self.sig_policy}

    @classmethod
    def from_body(cls, d: object) -> "CertifiedRoster":
        d = _fields(d, cls.FIELDS, cls.KIND, "ROSTER_MALFORMED")
        policy = parse_policy(d["sig_policy"])
        vals, q = d["validators"], d["quorum"]
        if not isinstance(vals, list) or not isinstance(q, dict) or set(q) != {"warp", "weft"} \
                or not all(_is_int(q[a]) for a in ("warp", "weft")) or not _is_int(d["epoch"]):
            raise CertError("ROSTER_MALFORMED", "validators, quorum or epoch of the wrong shape")
        members = []
        for v in vals:
            v = _fields(v, ("id", "role", "key"), "", "ROSTER_MALFORMED")
            key = _lower_hex(v["key"], 32)
            if key is None:
                raise CertError("ROSTER_MALFORMED", f"key of {v['id']!r} is not 64 lowercase hex digits")
            members.append(Member(v["id"], v["role"], key))
        r = cls(d["domain"], d["epoch"], tuple(members), q["warp"], q["weft"], policy)
        r.validate()
        return r

    @classmethod
    def from_runner(cls, runner_roster: Mapping[str, Any], keys: Mapping[str, bytes], sig_policy: str) -> "CertifiedRoster":
        """The certified form of a runner Roster.to_dict(), with each member's key and a policy."""
        warp, weft = tuple(runner_roster["warp"]), tuple(runner_roster["weft"])
        members = tuple(Member(v, "warp", keys[v]) for v in warp) + tuple(Member(v, "weft", keys[v]) for v in weft)
        r = cls(runner_roster["domain"], runner_roster["epoch"], members,
                cls.quorum_rule(len(warp)), cls.quorum_rule(len(weft)), sig_policy)
        r.validate()
        return r

    def runner_dict(self) -> Dict[str, Any]:
        """Exactly the runner's Roster.to_dict() of this roster."""
        return {"domain": self.domain, "epoch": self.epoch, "warp": list(self.warp), "weft": list(self.weft)}

    def signed_bytes(self) -> bytes:
        return TAG_ROSTER + canonical(self.to_body())

    def digest(self) -> str:
        return hashlib.sha256(self.signed_bytes()).hexdigest()


# ----------------------------------------------------------------------------- trusted bootstrap

@dataclass(frozen=True)
class TrustedBootstrap:
    """The node's trusted bootstrap configuration: which genesis to accept, and under which policy.
    It is supplied out of band, never by the roster it selects."""

    domain: str
    genesis_epoch: int
    genesis_roster_digest: str
    genesis_policy: str
    historical_pre_m3: bool
    allow_legacy_genesis: bool

    KIND = "trusted-bootstrap"
    FIELDS = ("format_version", "kind", "domain", "genesis_epoch", "genesis_roster_digest", "genesis_policy",
              "historical_pre_m3", "allow_legacy_genesis")

    def to_body(self) -> Dict[str, Any]:
        return {"format_version": FORMAT_VERSION, "kind": self.KIND, "domain": self.domain,
                "genesis_epoch": self.genesis_epoch, "genesis_roster_digest": self.genesis_roster_digest,
                "genesis_policy": self.genesis_policy, "historical_pre_m3": self.historical_pre_m3,
                "allow_legacy_genesis": self.allow_legacy_genesis}

    @classmethod
    def from_body(cls, d: object) -> "TrustedBootstrap":
        if isinstance(d, dict) and "genesis_policy" not in d:
            raise CertError("MISSING_POLICY", "genesis_policy absent")
        d = _fields(d, cls.FIELDS, cls.KIND, "BOOTSTRAP_MALFORMED")
        policy = parse_policy(d["genesis_policy"])
        if not isinstance(d["domain"], str) or not d["domain"] or not _is_int(d["genesis_epoch"]) \
                or _lower_hex(d["genesis_roster_digest"], 32) is None \
                or not all(isinstance(d[f], bool) for f in ("historical_pre_m3", "allow_legacy_genesis")):
            raise CertError("BOOTSTRAP_MALFORMED", "a field of the wrong type")
        return cls(d["domain"], d["genesis_epoch"], d["genesis_roster_digest"], policy,
                   d["historical_pre_m3"], d["allow_legacy_genesis"])


CHAIN_FAULTS = ("allow_downgrade", "cert_under_successor_policy", "skip_predecessor_digest",
                "genesis_policy_from_roster", "legacy_genesis_unchecked")


def admit_genesis(boot: TrustedBootstrap, roster: CertifiedRoster, fault: Optional[str] = None) -> None:
    """Raise unless `roster` is the genesis `boot` selects, under the genesis rule."""
    policy = parse_policy(boot.genesis_policy)
    roster.validate()
    if roster.sig_policy != policy:
        if fault != "genesis_policy_from_roster":
            raise CertError("CONFLICTING_POLICY", f"bootstrap {policy}, roster {roster.sig_policy}")
    if (roster.domain, roster.epoch) != (boot.domain, boot.genesis_epoch) or roster.digest() != boot.genesis_roster_digest:
        raise CertError("GENESIS_UNTRUSTED", f"{roster.domain}/{roster.epoch}/{roster.digest()[:16]}")
    harness = boot.domain.startswith(HARNESS_DOMAIN_PREFIX)
    if boot.allow_legacy_genesis and not harness:
        raise CertError("LEGACY_GENESIS_FORBIDDEN", f"allow_legacy_genesis outside a harness domain ({boot.domain!r})")
    if boot.historical_pre_m3 and policy != LEGACY:
        raise CertError("BOOTSTRAP_MALFORMED", "historical_pre_m3 names a LEGACY-0 genesis")
    if roster.sig_policy == LEGACY and fault != "legacy_genesis_unchecked":
        if boot.historical_pre_m3:
            if roster.digest() not in PRE_M3_GENESIS:
                raise CertError("LEGACY_GENESIS_FORBIDDEN", "not a pinned pre-M3 genesis")
        elif not boot.allow_legacy_genesis:
            raise CertError("LEGACY_GENESIS_FORBIDDEN", "a new genesis is STRICT-1")


# ----------------------------------------------------------------------------- epoch change

@dataclass(frozen=True)
class EpochChange:
    domain: str
    predecessor_epoch: int
    predecessor_roster_digest: str
    successor_epoch: int
    successor_roster_digest: str

    KIND = "epoch-change"
    BODY_FIELDS = ("format_version", "kind", "purpose", "domain", "predecessor_epoch", "predecessor_roster_digest",
                   "successor_epoch", "successor_roster_digest")

    @classmethod
    def between(cls, prev: CertifiedRoster, nxt: CertifiedRoster) -> "EpochChange":
        return cls(prev.domain, prev.epoch, prev.digest(), nxt.epoch, nxt.digest())

    def body(self) -> Dict[str, Any]:
        return {"format_version": FORMAT_VERSION, "kind": self.KIND, "purpose": EPOCH_CHANGE_PURPOSE,
                "domain": self.domain, "predecessor_epoch": self.predecessor_epoch,
                "predecessor_roster_digest": self.predecessor_roster_digest,
                "successor_epoch": self.successor_epoch, "successor_roster_digest": self.successor_roster_digest}

    def signed_bytes(self) -> bytes:
        return TAG_EPOCH_CHANGE + canonical(self.body())


@dataclass(frozen=True)
class EpochChangeCertificate:
    """An epoch change and its authorization evidence: signatures of predecessor members."""

    change: EpochChange
    signatures: Tuple[Tuple[str, str], ...]      # (validator id, signature hex), sorted by id

    def to_body(self) -> Dict[str, Any]:
        return dict(self.change.body(), authorization={"signatures": dict(self.signatures)})

    @classmethod
    def from_body(cls, d: object) -> "EpochChangeCertificate":
        d = _fields(d, EpochChange.BODY_FIELDS + ("authorization",), EpochChange.KIND, "CHANGE_MALFORMED")
        if d["purpose"] != EPOCH_CHANGE_PURPOSE:
            raise CertError("PURPOSE", repr(d["purpose"]))
        auth = d["authorization"]
        if not isinstance(auth, dict) or set(auth) != {"signatures"} or not isinstance(auth["signatures"], dict) \
                or any(not isinstance(k, str) or not isinstance(v, str) for k, v in auth["signatures"].items()):
            raise CertError("CHANGE_MALFORMED", "authorization")
        if not isinstance(d["domain"], str) or not all(_is_int(d[f]) for f in ("predecessor_epoch", "successor_epoch")) \
                or any(_lower_hex(d[f], 32) is None for f in ("predecessor_roster_digest", "successor_roster_digest")):
            raise CertError("CHANGE_MALFORMED", "a field of the wrong type")
        change = EpochChange(d["domain"], d["predecessor_epoch"], d["predecessor_roster_digest"],
                             d["successor_epoch"], d["successor_roster_digest"])
        return cls(change, tuple(sorted(auth["signatures"].items())))


class CertifiedChain:
    """A node's certified contexts: the genesis its bootstrap selects, then each certified successor.

    `fault` plants one of CHAIN_FAULTS, for the negative controls only."""

    def __init__(self, bootstrap: TrustedBootstrap, genesis: CertifiedRoster, verify: Verify,
                 fault: Optional[str] = None) -> None:
        assert fault is None or fault in CHAIN_FAULTS, fault
        self.fault = fault
        self.verify = verify
        admit_genesis(bootstrap, genesis, fault)
        self.bootstrap = bootstrap
        self.genesis_epoch = genesis.epoch
        self._rosters: Dict[int, CertifiedRoster] = {genesis.epoch: genesis}
        self.active_epoch = genesis.epoch

    @property
    def domain(self) -> str:
        return self._rosters[self.genesis_epoch].domain

    @property
    def epochs(self) -> Tuple[int, ...]:
        return tuple(sorted(self._rosters))

    def roster(self, epoch: int) -> CertifiedRoster:
        if not _is_int(epoch) or epoch not in self._rosters:
            raise CertError("UNKNOWN_EPOCH", repr(epoch))
        return self._rosters[epoch]

    def policy_of(self, epoch: int) -> str:
        return self.roster(epoch).sig_policy

    def certified_signers(self, roster: CertifiedRoster, policy: str, msg: bytes,
                          signatures: Sequence[Tuple[str, str]]) -> set:
        """The members of `roster` whose signature on `msg` verifies under `policy`."""
        good = set()
        for vid, sig_hex in signatures:
            key = roster.key(vid)
            sig = _lower_hex(sig_hex, 64)
            if key is None or sig is None:
                continue
            try:
                ok = bool(self.verify(policy, key, msg, sig))
            except Exception:    # noqa: BLE001  (a verifier failure is a rejection, never a fallback)
                ok = False
            if ok:
                good.add(vid)
        return good

    def apply(self, cert: EpochChangeCertificate, successor: CertifiedRoster) -> None:
        """Accept the successor of the active roster, or raise and change nothing."""
        prev = self._rosters[self.active_epoch]
        ch = cert.change
        if ch.domain != prev.domain:
            raise CertError("DOMAIN_CHANGED", f"{prev.domain!r} -> {ch.domain!r}")
        if ch.predecessor_epoch != prev.epoch or (ch.predecessor_roster_digest != prev.digest()
                                                  and self.fault != "skip_predecessor_digest"):
            raise CertError("PREDECESSOR_MISMATCH", f"names {ch.predecessor_epoch}/{ch.predecessor_roster_digest[:16]}")
        if ch.successor_epoch != prev.epoch + 1:
            raise CertError("EPOCH_NOT_SUCCESSOR", f"{prev.epoch} -> {ch.successor_epoch}")
        successor.validate()
        if successor.domain != prev.domain:
            raise CertError("DOMAIN_CHANGED", f"{prev.domain!r} -> {successor.domain!r}")
        if successor.epoch != ch.successor_epoch or successor.digest() != ch.successor_roster_digest:
            raise CertError("SUCCESSOR_MISMATCH", f"{successor.epoch}/{successor.digest()[:16]}")
        if RANK[successor.sig_policy] < RANK[prev.sig_policy] and self.fault != "allow_downgrade":
            raise CertError("DOWNGRADE", f"{prev.sig_policy} -> {successor.sig_policy}")
        policy = successor.sig_policy if self.fault == "cert_under_successor_policy" else prev.sig_policy
        good = self.certified_signers(prev, policy, ch.signed_bytes(), cert.signatures)
        for axis, need in ((prev.warp, prev.quorum_warp), (prev.weft, prev.quorum_weft)):
            if len(good & set(axis)) < need:
                raise CertError("CERT_QUORUM", f"{sorted(good & set(axis))} of {list(axis)} under {policy}")
        self._rosters[successor.epoch] = successor
        self.active_epoch = successor.epoch

    @classmethod
    def from_sidecar(cls, d: Mapping[str, Any], verify: Verify) -> "CertifiedChain":
        """{"bootstrap", "genesis", "changes": [{"certificate", "successor"}, ...]}, in order."""
        if not isinstance(d, dict) or set(d) != {"bootstrap", "genesis", "changes"} or not isinstance(d["changes"], list):
            raise CertError("CHANGE_MALFORMED", "sidecar chain shape")
        chain = cls(TrustedBootstrap.from_body(d["bootstrap"]), CertifiedRoster.from_body(d["genesis"]), verify)
        for item in d["changes"]:
            if not isinstance(item, dict) or set(item) != {"certificate", "successor"}:
                raise CertError("CHANGE_MALFORMED", "sidecar change shape")
            chain.apply(EpochChangeCertificate.from_body(item["certificate"]), CertifiedRoster.from_body(item["successor"]))
        return chain


def sign_epoch_change(prev: CertifiedRoster, nxt: CertifiedRoster, seeds: Mapping[str, bytes],
                      sign: Callable[[bytes, bytes], bytes] = corpus.sign) -> EpochChangeCertificate:
    """A certificate signed by every member of `prev` whose seed is given (fixture authorization)."""
    change = EpochChange.between(prev, nxt)
    sigs = {vid: sign(seeds[vid], change.signed_bytes()).hex() for vid in prev.warp + prev.weft if vid in seeds}
    return EpochChangeCertificate(change, tuple(sorted(sigs.items())))


# ----------------------------------------------------------------------------- light client (MODELED)

def vote_body(domain: str, epoch: int, height: int, round_num: int, kind: str, value: str, signer: str) -> bytes:
    """The runner's signed VOTE body (SignedVote.body_bytes)."""
    return canonical({"type": "VOTE", "domain": domain, "epoch": epoch, "height": height, "round": round_num,
                      "kind": kind, "value": value, "signer": signer})


def verify_commit_certificate(chain: CertifiedChain, qc: Mapping[str, Any], verify: Verify) -> None:
    """MODELED light client: raise unless `qc` (a runner QuorumCert.to_dict()) is a product quorum of
    valid signatures of its epoch's certified roster, under that epoch's policy."""
    try:
        epoch = qc["epoch"]
        head = (qc["domain"], qc["height"], qc["round"], qc["kind"], qc["value"])
        votes = list(qc["votes"])
    except (KeyError, TypeError) as e:
        raise CertError("QC_INVALID", f"shape: {e}") from None
    roster = chain.roster(epoch)
    policy = roster.sig_policy
    if head[0] != roster.domain:
        raise CertError("QC_INVALID", "domain")
    seen = set()
    for v in votes:
        if not isinstance(v, dict):
            raise CertError("QC_INVALID", "vote shape")
        if (v.get("domain"), v.get("epoch"), v.get("height"), v.get("round_num"), v.get("kind"), v.get("value")) \
                != (head[0], epoch, head[1], head[2], head[3], head[4]):
            raise CertError("QC_INVALID", "vote header")
        signer = v.get("signer")
        if signer in seen:
            raise CertError("QC_INVALID", f"duplicate signer {signer!r}")
        key = roster.key(signer) if isinstance(signer, str) else None
        sig = _lower_hex(v.get("sig_hex"), 64)
        if key is None or sig is None or not verify(policy, key, vote_body(*head[:1], epoch, *head[1:], signer), sig):
            raise CertError("QC_INVALID", f"vote of {signer!r} under {policy}")
        seen.add(signer)
    if len(seen & set(roster.warp)) < roster.quorum_warp or len(seen & set(roster.weft)) < roster.quorum_weft:
        raise CertError("QC_INVALID", "product quorum not met")


# ----------------------------------------------------------------------------- configuration certificates

def research_authority_key() -> bytes:
    return corpus.public_key(RESEARCH_CONFIG_AUTHORITY_SEED)


def _check_record_key(what: str, hex_key: object, bad: List[str]) -> Optional[bytes]:
    key = _lower_hex(hex_key, 32)
    if key is None:
        bad.append(f"{what}: key is not 64 lowercase hex digits")
    return key


@dataclass(frozen=True)
class EndpointRecord:
    """A pinned witness endpoint: the runner's WitnessEndpoint fields, plus the cluster policy."""

    witness_id: str
    host: str
    port: int
    ed25519_pub_hex: str
    tls_cert_sha256: str
    anchor_generation: Optional[int]
    sig_policy: str

    FIELDS = ("witness_id", "host", "port", "ed25519_pub_hex", "tls_cert_sha256", "anchor_generation", "sig_policy")

    def runner_dict(self) -> Dict[str, Any]:
        return {"witness_id": self.witness_id, "host": self.host, "port": self.port,
                "ed25519_pub_hex": self.ed25519_pub_hex, "tls_cert_sha256": self.tls_cert_sha256,
                "anchor_generation": self.anchor_generation}

    def to_body(self) -> Dict[str, Any]:
        return dict(self.runner_dict(), sig_policy=self.sig_policy)


@dataclass(frozen=True)
class PeerRecord:
    """A pinned witness peer of the seed service: the runner's peers-file fields, plus the policy."""

    witness_id: str
    pub_hex: str
    g: int
    sig_policy: str

    FIELDS = ("witness_id", "pub", "g", "sig_policy")

    def to_body(self) -> Dict[str, Any]:
        return {"witness_id": self.witness_id, "pub": self.pub_hex, "g": self.g, "sig_policy": self.sig_policy}


def _uniform_policy(policy: str, records: Sequence[Any], what: str) -> None:
    parse_policy(policy)
    for r in records:
        parse_policy(r.sig_policy)
    mixed = sorted({r.sig_policy for r in records} | {policy})
    if len(mixed) != 1:
        raise CertError("MIXED_POLICY", f"{what}: {mixed}")


@dataclass(frozen=True)
class WitnessClusterManifest:
    """The immutable startup manifest of one validator's witness cluster, at one generation of its
    configuration. It is shared by every witness-evidence check of that validator process."""

    validator_id: str
    generation: int
    sig_policy: str
    endpoints: Tuple[EndpointRecord, ...]

    KIND = "witness-cluster-manifest"
    TAG = TAG_MANIFEST
    FIELDS = ("format_version", "kind", "validator_id", "generation", "sig_policy", "endpoints")

    def validate(self) -> None:
        _uniform_policy(self.sig_policy, self.endpoints, "witness endpoints")
        bad: List[str] = []
        if not isinstance(self.validator_id, str) or not self.validator_id:
            bad.append("validator_id")
        if not _is_int(self.generation) or self.generation < 0:
            bad.append("generation")
        if len(self.endpoints) != WITNESS_COUNT:
            bad.append(f"{len(self.endpoints)} endpoints, not {WITNESS_COUNT}")
        ids = [e.witness_id for e in self.endpoints]
        if any(not isinstance(w, str) or not w for w in ids) or len(set(ids)) != len(ids):
            bad.append("witness ids empty or repeated")
        keys = [_check_record_key(e.witness_id, e.ed25519_pub_hex, bad) for e in self.endpoints]
        if None not in keys and len(set(keys)) != len(keys):
            bad.append("two witnesses share a key")
        for e in self.endpoints:
            if not isinstance(e.host, str) or not e.host or not _is_int(e.port) or not 0 < e.port < 65536 \
                    or _lower_hex(e.tls_cert_sha256, 32) is None \
                    or not (e.anchor_generation is None or (_is_int(e.anchor_generation) and e.anchor_generation >= 0)):
                bad.append(f"{e.witness_id}: host, port, certificate hash or generation")
        if bad:
            raise CertError("CONFIG_MALFORMED", "; ".join(bad))
        if self.sig_policy == STRICT:
            for e, k in zip(self.endpoints, keys):
                _admit_strict(e.witness_id, k)  # type: ignore[arg-type]

    def to_body(self) -> Dict[str, Any]:
        return {"format_version": FORMAT_VERSION, "kind": self.KIND, "validator_id": self.validator_id,
                "generation": self.generation, "sig_policy": self.sig_policy,
                "endpoints": [e.to_body() for e in self.endpoints]}

    @classmethod
    def from_body(cls, d: object) -> "WitnessClusterManifest":
        d = _fields(d, cls.FIELDS, cls.KIND, "CONFIG_MALFORMED")
        if not isinstance(d["endpoints"], list):
            raise CertError("CONFIG_MALFORMED", "endpoints")
        eps = tuple(EndpointRecord(**_fields(e, EndpointRecord.FIELDS, "", "CONFIG_MALFORMED")) for e in d["endpoints"])
        m = cls(d["validator_id"], d["generation"], d["sig_policy"], eps)
        m.validate()
        return m

    def signed_bytes(self) -> bytes:
        return self.TAG + canonical(self.to_body())

    def digest(self) -> str:
        return hashlib.sha256(self.signed_bytes()).hexdigest()

    def endpoint(self, witness_id: str) -> Optional[EndpointRecord]:
        return next((e for e in self.endpoints if e.witness_id == witness_id), None)

    def runner_endpoints(self) -> List[Dict[str, Any]]:
        return [e.runner_dict() for e in self.endpoints]

    def matches_runner(self, eps: Sequence[Mapping[str, Any]]) -> bool:
        """Whether a runner cfg's witness_endpoints are exactly these, in order. An absent
        anchor_generation is the runner's default, None."""
        if not isinstance(eps, (list, tuple)) or len(eps) != len(self.endpoints):
            return False
        for mine, theirs in zip(self.endpoints, eps):
            if not isinstance(theirs, Mapping):
                return False
            t = dict(theirs)
            t.setdefault("anchor_generation", None)
            if t != mine.runner_dict():
                return False
        return True


@dataclass(frozen=True)
class SeedServiceConfig:
    """The immutable startup config of one witness's seed service, at its generation: the peer
    witnesses whose nonce-bound answers it may anchor a seed from (verify_seed_answers)."""

    witness_id: str
    generation: int
    sig_policy: str
    peers: Tuple[PeerRecord, ...]

    KIND = "seed-service-config"
    TAG = TAG_SEED_CONFIG
    FIELDS = ("format_version", "kind", "witness_id", "generation", "sig_policy", "peers")

    def validate(self) -> None:
        _uniform_policy(self.sig_policy, self.peers, "seed peers")
        bad: List[str] = []
        if not isinstance(self.witness_id, str) or not self.witness_id:
            bad.append("witness_id")
        if not _is_int(self.generation) or self.generation < 0:
            bad.append("generation")
        if len(self.peers) != WITNESS_COUNT:
            bad.append(f"{len(self.peers)} peers, not {WITNESS_COUNT}")
        ids = [p.witness_id for p in self.peers]
        if any(not isinstance(w, str) or not w for w in ids) or len(set(ids)) != len(ids):
            bad.append("peer ids empty or repeated")
        me = next((p for p in self.peers if p.witness_id == self.witness_id), None)
        if me is None or me.g != self.generation:
            bad.append("the witness itself is not a peer at its own generation")
        keys = [_check_record_key(p.witness_id, p.pub_hex, bad) for p in self.peers]
        if None not in keys and len(set(keys)) != len(keys):
            bad.append("two peers share a key")
        if any(not _is_int(p.g) or p.g < 0 for p in self.peers):
            bad.append("a peer generation")
        if bad:
            raise CertError("CONFIG_MALFORMED", "; ".join(bad))
        if self.sig_policy == STRICT:
            for p, k in zip(self.peers, keys):
                _admit_strict(p.witness_id, k)  # type: ignore[arg-type]

    def to_body(self) -> Dict[str, Any]:
        return {"format_version": FORMAT_VERSION, "kind": self.KIND, "witness_id": self.witness_id,
                "generation": self.generation, "sig_policy": self.sig_policy,
                "peers": [p.to_body() for p in self.peers]}

    @classmethod
    def from_body(cls, d: object) -> "SeedServiceConfig":
        d = _fields(d, cls.FIELDS, cls.KIND, "CONFIG_MALFORMED")
        if not isinstance(d["peers"], list):
            raise CertError("CONFIG_MALFORMED", "peers")
        peers = []
        for p in d["peers"]:
            p = _fields(p, PeerRecord.FIELDS, "", "CONFIG_MALFORMED")
            peers.append(PeerRecord(p["witness_id"], p["pub"], p["g"], p["sig_policy"]))
        sc = cls(d["witness_id"], d["generation"], d["sig_policy"], tuple(peers))
        sc.validate()
        return sc

    def signed_bytes(self) -> bytes:
        return self.TAG + canonical(self.to_body())

    def digest(self) -> str:
        return hashlib.sha256(self.signed_bytes()).hexdigest()

    def runner_peers(self) -> Dict[str, Dict[str, Any]]:
        """The runner's witness peers file form: {witness id: {"pub", "g"}}."""
        return {p.witness_id: {"pub": p.pub_hex, "g": p.g} for p in self.peers}

    def peer_keys(self, exclude: str) -> frozenset:
        return frozenset(bytes.fromhex(p.pub_hex) for p in self.peers if p.witness_id != exclude)


Config = TypeVar("Config", WitnessClusterManifest, SeedServiceConfig)


def sign_config(cfg: Any, seed: bytes, sign: Callable[[bytes, bytes], bytes] = corpus.sign) -> Dict[str, Any]:
    """The envelope {"body", "authority_key", "sig"} of a configuration signed by the authority `seed`."""
    cfg.validate()
    return {"body": cfg.to_body(), "authority_key": corpus.public_key(seed).hex(),
            "sig": sign(seed, cfg.signed_bytes()).hex()}


def verify_config(cls: Type[Config], envelope: object, authority_key: bytes, verify: Verify,
                  pinned_digest: Optional[str]) -> Config:
    """The configuration in `envelope`, if it is signed by the pinned authority under STRICT-1 over
    its own tag, and (when a pin is given) has the pinned digest. Otherwise raise."""
    env = _fields(envelope, ("body", "authority_key", "sig"), "", "CONFIG_MALFORMED")
    if _lower_hex(env["authority_key"], 32) != authority_key:
        raise CertError("CONFIG_AUTHORITY", "not the pinned configuration authority")
    sig = _lower_hex(env["sig"], 64)
    try:
        signed = cls.TAG + canonical(env["body"])
        ok = sig is not None and bool(verify(STRICT, authority_key, signed, sig))
    except Exception:    # noqa: BLE001  (a verifier failure or an unencodable body is a rejection)
        ok = False
    if not ok:
        raise CertError("CONFIG_SIGNATURE", cls.KIND)
    cfg = cls.from_body(env["body"])
    if cfg.signed_bytes() != signed:
        raise CertError("CONFIG_MALFORMED", "body is not in canonical form")
    if pinned_digest is not None and cfg.digest() != pinned_digest:
        raise CertError("CONFIG_PIN", f"{cfg.digest()[:16]} is not the pinned digest")
    return cfg

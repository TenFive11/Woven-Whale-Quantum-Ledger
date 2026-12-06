"""Certified-context verification-policy dispatch: a research model (M3-INT-03 and M3-INT-05).

The owner's ruling of 2026-12-06 (docs/research/m3-int/ruling-2026-12-06.md) sets the design
direction this module models:

- The verification policy is a field of the certified roster, so the roster's digest commits to it.
- An epoch change is authorized by a certificate over a body binding the domain, the predecessor
  (epoch and digest) and the successor (epoch and digest). The certificate is verified under the
  predecessor's policy, with a product quorum of the predecessor's roster.
- The policy rank never decreases: legacy to strict is allowed, strict to legacy is refused.
- A consensus signature is verified under the policy of the epoch its own signed bytes name. A
  caller-supplied epoch never selects the context; if it differs from the signed one, the input is
  refused.
- Historical contexts remain verifiable, but only the active epoch authorizes new signing.
- An unknown policy, an unknown epoch or a verifier failure is a rejection, never a fallback. The
  cache key starts with the policy identifier (strict-policy.md section 8).

This is a model, not a wire format. The roster body and the epoch-change body are research framings.
Changing a signed format needs a separately authorized, versioned change (strict-policy.md
section 7, rule 1).

`WOVEN-ED25519-LEGACY-0` is a proposed identifier for the pinned runner's verifier; the owner has to
confirm it.

Stdlib only. Never run with -O (the checks are asserts).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional, Tuple

from . import spec

assert __debug__, "run without -O: the checks are asserts"

LEGACY = "WOVEN-ED25519-LEGACY-0"
STRICT = spec.POLICY_ID                      # "WOVEN-ED25519-STRICT-1"
RANK: Dict[str, int] = {LEGACY: 0, STRICT: 1}

ROSTER_FORMAT = "woven-m3int/roster/v2"      # research framing, not a wire format
EPOCH_CHANGE_FORMAT = "woven-m3int/epoch-change/v1"


class PolicyError(Exception):
    """A refusal with a stable code."""

    CODES = ("UNKNOWN_POLICY", "ROSTER_MALFORMED", "KEY_NOT_ADMITTED", "DOWNGRADE",
             "EPOCH_NOT_SUCCESSOR", "DOMAIN_CHANGED", "CERT_QUORUM", "UNKNOWN_EPOCH",
             "RETIRED_CONTEXT", "NO_VERIFIER")

    def __init__(self, code: str, detail: str = "") -> None:
        assert code in self.CODES, code
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def require_known(policy: object) -> str:
    if not isinstance(policy, str) or policy not in RANK:
        raise PolicyError("UNKNOWN_POLICY", repr(policy))
    return policy


# The A clauses of WOVEN-ED25519-STRICT-1, in the policy's order (spec.CLAUSES), which do not
# depend on a signature.
_KEY_CLAUSES = (spec.clause_key_length, spec.clause_a_y_range, spec.clause_a_on_curve,
                spec.clause_a_negative_zero, spec.clause_a_reencoding,
                spec.clause_a_not_identity, spec.clause_a_prime_order)


def strict_key_reason(key: bytes) -> Optional[str]:
    """None if the key passes strict admission, else the first failing clause's reason."""
    c = spec.Candidate(key, b"", bytes(64))
    for clause in _KEY_CLAUSES:
        reason = clause(c)
        if reason is not None:
            return reason
    return None


def _ints_only(x: object) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


@dataclass(frozen=True)
class CertifiedRoster:
    domain: str
    epoch: int
    warp: Tuple[str, ...]
    weft: Tuple[str, ...]
    keys: Tuple[Tuple[str, bytes], ...]      # sorted strictly by validator id
    sig_policy: str                          # mandatory, no default

    def validate(self) -> None:
        require_known(self.sig_policy)
        bad = []
        if not isinstance(self.domain, str) or not self.domain:
            bad.append("domain")
        if not _ints_only(self.epoch) or self.epoch < 0:
            bad.append("epoch")
        members = tuple(self.warp) + tuple(self.weft)
        if not self.warp or not self.weft or len(set(members)) != len(members):
            bad.append("axes (empty, overlapping or duplicated)")
        ids = [vid for vid, _ in self.keys]
        if ids != sorted(set(ids)):
            bad.append("keys not sorted strictly by id")
        if set(ids) != set(members):
            bad.append("key set differs from the members")
        blobs = [k for _, k in self.keys]
        if any(not isinstance(k, bytes) or len(k) != 32 for k in blobs):
            bad.append("a key is not 32 bytes")
        elif len(set(blobs)) != len(blobs):
            bad.append("two members share a key")
        if bad:
            raise PolicyError("ROSTER_MALFORMED", "; ".join(bad))
        if self.sig_policy == STRICT:
            for vid, key in self.keys:
                reason = strict_key_reason(key)
                if reason is not None:
                    raise PolicyError("KEY_NOT_ADMITTED", f"{vid}: {reason}")

    def body(self) -> bytes:
        return json.dumps({"format": ROSTER_FORMAT, "domain": self.domain, "epoch": self.epoch,
                           "warp": list(self.warp), "weft": list(self.weft),
                           "keys": [[vid, k.hex()] for vid, k in self.keys],
                           "sig_policy": self.sig_policy},
                          sort_keys=True, separators=(",", ":")).encode("utf-8")

    def digest(self) -> str:
        return hashlib.sha256(self.body()).hexdigest()

    def key(self, vid: str) -> Optional[bytes]:
        return dict(self.keys).get(vid)

    def quorum(self, axis: Tuple[str, ...]) -> int:
        """The per-axis quorum n - f with f = floor((n - 1) / 3): 3 of 4 in P5."""
        return len(axis) - (len(axis) - 1) // 3


def transition_body(prev: CertifiedRoster, nxt: CertifiedRoster) -> bytes:
    return json.dumps({"format": EPOCH_CHANGE_FORMAT, "domain": prev.domain,
                       "prev_epoch": prev.epoch, "prev_digest": prev.digest(),
                       "next_epoch": nxt.epoch, "next_digest": nxt.digest()},
                      sort_keys=True, separators=(",", ":")).encode("utf-8")


def consensus_epoch(msg: bytes) -> Optional[int]:
    """The epoch named inside a signed VOTE or PROPOSAL body of the runner, else None."""
    try:
        body = json.loads(msg.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if isinstance(body, dict) and body.get("type") in ("VOTE", "PROPOSAL") and _ints_only(body.get("epoch")):
        return body["epoch"]
    return None


def cache_key(policy: str, key: bytes, msg: bytes, sig: bytes) -> bytes:
    """A commitment to (policy, key, message, signature), length-prefixed, policy first."""
    h = hashlib.sha256()
    for part in (policy.encode("utf-8"), key, msg, sig):
        h.update(len(part).to_bytes(8, "big"))
        h.update(part)
    return h.digest()


@dataclass
class Verifiers:
    legacy: Optional[Callable[[bytes, bytes, bytes], bool]]
    strict: Optional[Callable[[bytes, bytes, bytes], Tuple[bool, str]]]


@dataclass
class PolicyContext:
    """A node's certified contexts. Planted-fault switches (`cache_key`, `trust_claimed_epoch`,
    `policy_override`) exist only for the negative controls; their defaults are the design."""

    genesis: CertifiedRoster
    verifiers: Verifiers
    cache_key: Callable[[str, bytes, bytes, bytes], bytes] = cache_key
    trust_claimed_epoch: bool = False
    policy_override: Dict[int, str] = field(default_factory=dict)
    rosters: Dict[int, CertifiedRoster] = field(init=False)
    active_epoch: int = field(init=False)
    _cache: Dict[bytes, bool] = field(init=False, default_factory=dict)

    def __post_init__(self) -> None:
        self.genesis.validate()
        for name in ("legacy", "strict"):
            if getattr(self.verifiers, name) is None:
                raise PolicyError("NO_VERIFIER", name)
        self.rosters = {self.genesis.epoch: self.genesis}
        self.active_epoch = self.genesis.epoch

    # -- contexts
    def policy_of(self, epoch: int) -> str:
        if epoch not in self.rosters:
            raise PolicyError("UNKNOWN_EPOCH", str(epoch))
        return self.policy_override.get(epoch, self.rosters[epoch].sig_policy)

    def apply_epoch_change(self, nxt: CertifiedRoster, sigs: Dict[str, bytes]) -> None:
        """Accept the successor of the active roster, or raise and change nothing."""
        prev = self.rosters[self.active_epoch]
        nxt.validate()
        if nxt.domain != prev.domain:
            raise PolicyError("DOMAIN_CHANGED", f"{prev.domain!r} -> {nxt.domain!r}")
        if nxt.epoch != prev.epoch + 1:
            raise PolicyError("EPOCH_NOT_SUCCESSOR", f"{prev.epoch} -> {nxt.epoch}")
        if RANK[nxt.sig_policy] < RANK[prev.sig_policy]:
            raise PolicyError("DOWNGRADE", f"{prev.sig_policy} -> {nxt.sig_policy}")
        body = transition_body(prev, nxt)
        policy = self.policy_of(prev.epoch)
        good = {vid for vid, sig in sigs.items()
                if prev.key(vid) is not None and self.verify_under(policy, prev.key(vid), body, sig)}
        for axis in (prev.warp, prev.weft):
            if len(good & set(axis)) < prev.quorum(axis):
                raise PolicyError("CERT_QUORUM", f"{sorted(good & set(axis))} of {list(axis)}")
        self.rosters[nxt.epoch] = nxt
        self.active_epoch = nxt.epoch

    def authorize_signing(self, epoch: int) -> None:
        """New signatures only in the active context."""
        if epoch not in self.rosters:
            raise PolicyError("UNKNOWN_EPOCH", str(epoch))
        if epoch != self.active_epoch:
            raise PolicyError("RETIRED_CONTEXT", f"{epoch} (active {self.active_epoch})")

    # -- verification
    def verify_under(self, policy: str, key: bytes, msg: bytes, sig: bytes) -> bool:
        require_known(policy)
        ck = self.cache_key(policy, key, msg, sig)
        if ck in self._cache:
            return self._cache[ck]
        try:
            if policy == STRICT:
                ok = bool(self.verifiers.strict(key, msg, sig)[0])
            else:
                ok = bool(self.verifiers.legacy(key, msg, sig))
        except Exception:    # noqa: BLE001  (a verifier failure is a rejection, never a fallback)
            return False     # not cached: a later call may reach a working provider
        self._cache[ck] = ok
        return ok

    def verify_consensus(self, vid: str, msg: bytes, sig: bytes, claimed_epoch: Optional[int] = None) -> bool:
        """A VOTE or PROPOSAL signature, under the policy of the epoch its signed bytes name."""
        epoch = consensus_epoch(msg)
        if epoch is None:
            return False
        if claimed_epoch is not None and claimed_epoch != epoch:
            if not self.trust_claimed_epoch:
                return False
            epoch = claimed_epoch                       # planted fault only
        if epoch not in self.rosters:
            return False                                # stale or unknown context: no fallback
        key = self.rosters[epoch].key(vid)
        if key is None:
            return False
        return self.verify_under(self.policy_of(epoch), key, msg, sig)

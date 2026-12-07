"""M3 key-policy binding: one signing key, one verification policy (owner's final M3 ruling of
2026-12-06, decision 2, option (i)). Research only.

The rule:

    Bind(K, P1) and Bind(K, P2)  =>  P1 = P2

Extended to the registration domain (owner's M3 final candidate review of 2026-12-07,
M3-AUTH-DOMAIN):

    Bind(K, D1, P1) and Bind(K, D2, P2)  =>  D1 = D2 and P1 = P2

within one registry, that is, one hash chain under the node's pinned head. The signing authority
is not the scope: one authority that signs two chains defeats it (DOM-09). D is the
deployment's authenticated registration domain: the certified chain's domain for a validator,
and a domain pinned in a witness's trusted startup configuration.

Once a witness signing key has been admitted under a verification policy, its policy never
changes, in either direction. A policy change (LEGACY-0 to STRICT-1) therefore uses fresh keys at
a new generation. Protocol-2 receipts carry no policy and no generation, so this binding is what
tells a historical receipt's policy from its key. No wire byte changes: Receipt-2 stays FROZEN.

## The registry

An append-only chain of entries, each signed by the configuration authority under STRICT-1:

    TAG_ENTRY || canonical(body)      body = {format_version, kind, seq, prev, op, ...}

- `seq` is the entry's index, and `prev` the digest of the entry before (64 zeros for the first),
  so the chain cannot be re-ordered, cut in the middle or spliced.
- `op` "admit": one witness-cluster manifest or seed-service config, with its registration
  domain, kind, subject (validator or witness id), generation, policy, digest and its four
  (witness id, key) pairs. Subjects and admissions are per domain: validator "w1" of one
  deployment is not validator "w1" of another.
- `op` "retire": keys that may never be authorized again. A retired key keeps its policy, so
  historical evidence it signed is still judged under that policy.

Every verifier replays the whole chain and refuses it if any entry breaks a rule. So a binding
that the authority signed in breach of the rule is refused by every node, and the binding is
recomputed from signed bytes on every start: losing or replacing any cache cannot change it.

Rules checked on replay (codes of RegistryError):
- DOMAIN_REBIND: a key bound in another registration domain, under whatever witness id;
- REPIN: a key bound to another policy;
- RETIRED_KEY: a retired key admitted again;
- DUPLICATE_KEY: two witnesses of one configuration with one key;
- STALE_GENERATION: a subject's generation that does not grow;
- DOWNGRADE: a subject's policy that falls (STRICT-1 to LEGACY-0);
- KEY_NOT_ADMITTED: a STRICT-1 entry with a key that fails strict admission;
- MISSING_POLICY, UNKNOWN_POLICY: nothing is defaulted;
- ENTRY_MALFORMED, ENTRY_AUTHORITY, ENTRY_SIGNATURE, ENTRY_SEQ, ENTRY_PREV: the chain itself;
- UNKNOWN_KEY, ALREADY_RETIRED: retirements.

## The key

A key is bound by its fingerprint, not its bytes:

    fingerprint(A) = SHA-256(TAG_FINGERPRINT || encode([8]A))

[8]A clears the cofactor, and the encoding is canonical. So two encodings of one point (y and
y + p), or one point with and without a torsion component, are the same key: neither can be used
to pin a LEGACY-0 key again under STRICT-1. A key that does not decode is refused
(KEY_UNDECODABLE). Every small-order key has the fingerprint of the identity, so two of them in
one configuration are DUPLICATE_KEY; STRICT-1 never admits one.

## The node

`startup_admission` is what a policy node runs before the runner starts:
- the registry replays (above);
- it is at least the pinned head of the trusted startup configuration, and agrees with it
  (REGISTRY_ROLLBACK, REGISTRY_FORK);
- it is at least the node's own high-water mark, and agrees with it (same codes);
- the node's pinned configuration is the subject's current admission in the node's own domain
  (NOT_REGISTERED, REGISTRY_MISMATCH, STALE_CONFIG), and none of its keys is retired
  (RETIRED_KEY).

Only then is the high-water mark raised to the registry's head, atomically.

The high-water file survives a restart and a cache loss. A restored backup that rolls back that
file too is Assumption A, the rollback-resistant store of the anchor work (O5): this module
assumes it and does not provide it. Without the file, the pinned head is still a floor.

Non-equivocation of the authority across nodes is not provided here: two nodes shown two signed
forks each accept their own. The owner's ruling names this as a separate obligation of the
production configuration authority.

## The domain's scope

The binding holds within one registry: one hash chain under the node's pinned head. Two chains
cannot see each other's bindings, whether two authorities sign them or one authority signs both:
each admits the same key in its own domain, and a registration receipt (whose signed bytes name no
domain) from one verifies in the other. That is reproduced by DOM-09 in the tests and is a
limitation, not a property: this module claims no cross-deployment exclusion outside one registry
(residual M3-RES-REG-DOMAIN; the cryptographic
closure is the M4 domain-bound receipt preimage).

The writer's `admit` is idempotent: re-admitting a configuration that is already its subject's
current admission in that domain returns its entry and appends nothing. A chain never carries the
same admission twice (the second is STALE_GENERATION).

## Historical context

- `policy_of(K)` is unique for every bound key, retired or not.
- `domain_of(K)` is unique for every bound key.
- `protocol2_generation(v, K, D)` is the manifest generation of validator v in D that included K. A
  protocol-2 receipt does not name its generation. If K served more than one generation, the
  bytes cannot tell which, and the answer is refused (AMBIGUOUS_GENERATION). No consumer of the
  runner asks this today (receipts are checked live only).

The research configuration authority is a fixture and NOT A TRUST ROOT.

Stdlib only. Never run with -O: the checks are asserts.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from . import certified as C
from . import corpus, spec
from .policy_context import RANK, STRICT, strict_key_reason

assert __debug__, "run without -O: the checks are asserts"

FORMAT_VERSION = 2                                         # v2: admissions name their registration domain
ENTRY_KIND = "key-policy-registry-entry"
TAG_ENTRY = b"WOVEN-M3/key-policy-registry-entry/v2\x00"
TAG_FINGERPRINT = b"WOVEN-M3/key-fingerprint/v1\x00"
GENESIS_PREV = "0" * 64
HIGH_WATER_FORMAT = "woven-m3/key-registry-high-water/v1"
CONFIG_KINDS: Dict[str, Any] = {C.WitnessClusterManifest.KIND: C.WitnessClusterManifest,
                                C.SeedServiceConfig.KIND: C.SeedServiceConfig}
ADMIT_FIELDS = ("format_version", "kind", "seq", "prev", "op", "domain", "config_kind", "subject", "generation",
                "sig_policy", "config_digest", "keys")
RETIRE_FIELDS = ("format_version", "kind", "seq", "prev", "op", "keys")
ENVELOPE_FIELDS = ("body", "authority_key", "sig")

# Planted bypasses, for the negative controls only. Each is detected by
# verification/test_ed25519_strict_key_registry.py. Every refusal code is disabled by one of them at
# every site that raises it.
MUTATIONS = ("repin_allowed", "raw_key_binding", "retired_reuse_allowed", "stale_generation_allowed",
             "downgrade_allowed", "duplicate_key_allowed", "skip_entry_signature", "skip_chain_link",
             "skip_registration", "stale_config_allowed", "retired_config_allowed", "skip_head_pin",
             "skip_high_water", "ambiguous_generation_resolved", "policy_defaulted", "skip_fork_check",
             "strict_key_admission_skipped", "foreign_authority_accepted", "seq_unchecked", "shape_unchecked",
             "undecodable_key_bound", "mismatch_unchecked", "unknown_retire_allowed", "double_retire_allowed",
             "pin_ignored", "state_failure_ignored", "unbound_key_defaulted", "domain_rebind_allowed")

Config = Union[C.WitnessClusterManifest, C.SeedServiceConfig]


class RegistryError(Exception):
    """A refusal with a stable code."""

    CODES = ("ENTRY_MALFORMED", "ENTRY_AUTHORITY", "ENTRY_SIGNATURE", "ENTRY_SEQ", "ENTRY_PREV",
             "MISSING_POLICY", "UNKNOWN_POLICY", "KEY_UNDECODABLE", "KEY_NOT_ADMITTED", "REPIN", "RETIRED_KEY",
             "DUPLICATE_KEY", "STALE_GENERATION", "DOWNGRADE", "UNKNOWN_KEY", "ALREADY_RETIRED",
             "NOT_REGISTERED", "REGISTRY_MISMATCH", "STALE_CONFIG", "REGISTRY_ROLLBACK", "REGISTRY_FORK",
             "REGISTRY_STATE", "PIN_MALFORMED", "UNBOUND_KEY", "AMBIGUOUS_GENERATION", "DOMAIN_REBIND")

    def __init__(self, code: str, detail: str = "") -> None:
        assert code in self.CODES, code
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


# ----------------------------------------------------------------------------- keys and bodies

def fingerprint(key: bytes, mutation: Optional[str] = None) -> str:
    """The key's identity for the binding: its cofactor-cleared point, canonically encoded."""
    if mutation == "raw_key_binding":                      # planted: bind the raw bytes
        return hashlib.sha256(TAG_FINGERPRINT + bytes(key)).hexdigest()
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        if mutation == "undecodable_key_bound" and isinstance(key, (bytes, bytearray)):   # planted: bind any bytes
            return hashlib.sha256(TAG_FINGERPRINT + bytes(key)).hexdigest()
        raise RegistryError("KEY_UNDECODABLE", "not 32 bytes")
    point = spec.decode_permissive(bytes(key))
    if point is None:
        if mutation == "undecodable_key_bound":                                           # planted: bind a non-point
            return hashlib.sha256(TAG_FINGERPRINT + bytes(key)).hexdigest()
        raise RegistryError("KEY_UNDECODABLE", bytes(key).hex()[:16])
    return hashlib.sha256(TAG_FINGERPRINT + spec.encode_point(spec.scalar_mult(8, point))).hexdigest()


def config_subject(cfg: Config) -> str:
    return cfg.validator_id if isinstance(cfg, C.WitnessClusterManifest) else cfg.witness_id


def config_keys(cfg: Config) -> List[Dict[str, str]]:
    if isinstance(cfg, C.WitnessClusterManifest):
        return [{"witness_id": e.witness_id, "key": e.ed25519_pub_hex} for e in cfg.endpoints]
    return [{"witness_id": p.witness_id, "key": p.pub_hex} for p in cfg.peers]


def admit_body(seq: int, prev: str, cfg: Config, domain: str) -> Dict[str, Any]:
    """The body of an admission of `cfg` into the registration domain `domain` (unchecked: the
    writer and every replay check it)."""
    return {"format_version": FORMAT_VERSION, "kind": ENTRY_KIND, "seq": seq, "prev": prev, "op": "admit",
            "domain": domain, "config_kind": cfg.KIND, "subject": config_subject(cfg), "generation": cfg.generation,
            "sig_policy": cfg.sig_policy, "config_digest": cfg.digest(), "keys": config_keys(cfg)}


def retire_body(seq: int, prev: str, keys: Sequence[str]) -> Dict[str, Any]:
    return {"format_version": FORMAT_VERSION, "kind": ENTRY_KIND, "seq": seq, "prev": prev, "op": "retire",
            "keys": sorted(keys)}


def signed_bytes(body: Mapping[str, Any]) -> bytes:
    return TAG_ENTRY + C.canonical(body)


def entry_digest(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(signed_bytes(body)).hexdigest()


def sign_entry(body: Mapping[str, Any], seed: bytes) -> Dict[str, Any]:
    """The envelope of `body` signed by the authority `seed` (no rule is checked here)."""
    return {"body": dict(body), "authority_key": corpus.public_key(seed).hex(),
            "sig": corpus.sign(seed, signed_bytes(body)).hex()}


def next_link(envelopes: Sequence[Mapping[str, Any]]) -> Tuple[int, str]:
    """The (seq, prev) of the entry that would follow `envelopes`."""
    if not envelopes:
        return 0, GENESIS_PREV
    return len(envelopes), entry_digest(envelopes[-1]["body"])


def head_pin(envelopes: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """The pin of the last entry, for a trusted startup configuration."""
    seq, prev = next_link(envelopes)
    return {"seq": seq - 1, "digest": prev}


def _is_int(x: object) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _policy(value: object, mutation: Optional[str] = None) -> str:
    if mutation == "policy_defaulted" and (not isinstance(value, str) or value not in RANK):
        return C.LEGACY                                     # planted: default instead of refusing
    if value is None or value == "":
        raise RegistryError("MISSING_POLICY", repr(value))
    if not isinstance(value, str) or value not in RANK:
        raise RegistryError("UNKNOWN_POLICY", repr(value))
    return value


def _exact(d: object, fields: Sequence[str], what: str, mutation: Optional[str] = None) -> Mapping[str, Any]:
    if not isinstance(d, dict):
        if mutation != "shape_unchecked":
            raise RegistryError("ENTRY_MALFORMED", f"{what}: not an object")
        d = dict(d)                                         # planted: coerce a list of pairs
    if "sig_policy" in fields and "sig_policy" not in d:
        if mutation != "policy_defaulted":
            raise RegistryError("MISSING_POLICY", f"{what}: sig_policy absent")
        fields = [f for f in fields if f != "sig_policy"]   # planted: the absent policy is defaulted later
    missing, extra = set(fields) - set(d), set(d) - set(fields)
    if missing or (extra and mutation != "shape_unchecked"):      # planted: unknown fields ignored
        raise RegistryError("ENTRY_MALFORMED", f"{what}: missing {sorted(missing)}, unknown {sorted(extra)}")
    return d


def _key_bytes(x: object, what: str, mutation: Optional[str] = None) -> bytes:
    k = C._lower_hex(x, 32)
    if k is None:
        if mutation == "shape_unchecked" and isinstance(x, str) and len(x) == 64:   # planted: any hex spelling
            try:
                return bytes.fromhex(x)
            except ValueError:
                pass
        raise RegistryError("ENTRY_MALFORMED", f"{what}: a key is not 64 lowercase hex digits")
    return k


# ----------------------------------------------------------------------------- the registry

@dataclass
class _Subject:
    generation: int
    policy: str
    seq: int


@dataclass
class _Binding:
    policy: str
    domain: str
    first_seq: int
    retired_seq: Optional[int] = None
    # (domain, config kind, subject, generation, witness id, seq) for every admission that included the key
    uses: List[Tuple[str, str, str, int, str, int]] = field(default_factory=list)


class KeyPolicyRegistry:
    """A replayed registry. Build it with `replay`, never by hand."""

    def __init__(self, mutation: Optional[str] = None) -> None:
        self.mutation = mutation
        self._bodies: List[Dict[str, Any]] = []
        self._digests: List[str] = []
        self._bind: Dict[str, _Binding] = {}
        self._subjects: Dict[Tuple[str, str, str], _Subject] = {}      # (domain, config kind, subject)
        self._admits: Dict[Tuple[str, str, str], int] = {}             # (domain, config kind, config digest)

    # -- construction

    @classmethod
    def replay(cls, envelopes: object, authority_key: bytes, verify: C.Verify,
               mutation: Optional[str] = None) -> "KeyPolicyRegistry":
        if mutation is not None:
            assert mutation in MUTATIONS, mutation
        if not isinstance(envelopes, list) and mutation != "shape_unchecked":
            raise RegistryError("ENTRY_MALFORMED", "the registry is not a list")
        reg = cls(mutation)
        for i, env in enumerate(envelopes):
            reg._append(i, env, authority_key, verify)
        return reg

    def _append(self, i: int, env: object, authority_key: bytes, verify: C.Verify) -> None:
        env = _exact(env, ENVELOPE_FIELDS, f"entry {i}", self.mutation)
        declared = C._lower_hex(env["authority_key"], 32)
        if declared != authority_key:
            if self.mutation != "foreign_authority_accepted" or declared is None:
                raise RegistryError("ENTRY_AUTHORITY", f"entry {i}: not the pinned configuration authority")
            authority_key = declared                        # planted: trust the envelope's own key
        body = env["body"]
        op = body.get("op") if isinstance(body, dict) else None
        if op not in ("admit", "retire") and self.mutation != "shape_unchecked":
            raise RegistryError("ENTRY_MALFORMED", f"entry {i}: op {op!r}")
        body = _exact(body, ADMIT_FIELDS if op == "admit" else RETIRE_FIELDS, f"entry {i}", self.mutation)
        if (not _is_int(body["format_version"]) or body["format_version"] != FORMAT_VERSION or body["kind"] != ENTRY_KIND) \
                and self.mutation != "shape_unchecked":
            raise RegistryError("ENTRY_MALFORMED", f"entry {i}: format or kind")
        sig = C._lower_hex(env["sig"], 64)
        try:
            ok = sig is not None and bool(verify(STRICT, authority_key, signed_bytes(body), sig))
        except Exception:      # noqa: BLE001  (a verifier failure or an unencodable body is a rejection)
            ok = False
        if not ok and self.mutation != "skip_entry_signature":
            raise RegistryError("ENTRY_SIGNATURE", f"entry {i}")
        if (not _is_int(body["seq"]) or body["seq"] != i) and self.mutation != "seq_unchecked":
            raise RegistryError("ENTRY_SEQ", f"entry {i} names seq {body['seq']!r}")
        prev = self._digests[-1] if self._digests else GENESIS_PREV
        if body["prev"] != prev and self.mutation != "skip_chain_link":
            raise RegistryError("ENTRY_PREV", f"entry {i}")
        if op == "admit":
            self._admit(i, body)
        else:
            self._retire(i, body)
        self._bodies.append(dict(body))
        self._digests.append(entry_digest(body))

    def _admit(self, i: int, b: Mapping[str, Any]) -> None:
        # .get: only the policy_defaulted mutation lets an entry without sig_policy reach here
        policy = _policy(b.get("sig_policy"), self.mutation)
        domain = b["domain"]
        kind, subject, gen, digest = b["config_kind"], b["subject"], b["generation"], b["config_digest"]
        # The guard keeps the rest of this method from raising under shape_unchecked: list or object
        # values are unhashable keys, and a generation is compared. `valid` refuses everything the
        # guard refuses, so the guard alone never decides an outcome.
        guard = not any(isinstance(x, (list, dict)) for x in (domain, kind, subject, digest)) and isinstance(gen, (int, float))
        valid = isinstance(domain, str) and bool(domain) and isinstance(kind, str) and kind in CONFIG_KINDS \
            and isinstance(subject, str) and bool(subject) and _is_int(gen) and gen >= 0 and C._lower_hex(digest, 32) is not None
        if not guard or (not valid and self.mutation != "shape_unchecked"):
            raise RegistryError("ENTRY_MALFORMED", f"entry {i}: domain, kind, subject, generation or digest")
        pairs = b["keys"]
        if not isinstance(pairs, list) or (len(pairs) != C.WITNESS_COUNT and self.mutation != "shape_unchecked"):
            raise RegistryError("ENTRY_MALFORMED", f"entry {i}: {C.WITNESS_COUNT} keys expected")
        fps: List[Tuple[str, str]] = []
        for p in pairs:
            p = _exact(p, ("witness_id", "key"), f"entry {i} key", self.mutation)
            wid = p["witness_id"]
            # Guard: an unhashable id would raise in the set below; the gated check refuses it too.
            if isinstance(wid, (list, dict)) or ((not isinstance(wid, str) or not wid) and self.mutation != "shape_unchecked"):
                raise RegistryError("ENTRY_MALFORMED", f"entry {i}: witness id is not a non-empty string")
            key = _key_bytes(p["key"], f"entry {i}", self.mutation)
            if policy == STRICT and self.mutation != "strict_key_admission_skipped":
                reason = strict_key_reason(key)
                if reason is not None:
                    raise RegistryError("KEY_NOT_ADMITTED", f"entry {i}, {p['witness_id']}: {reason}")
            fps.append((p["witness_id"], fingerprint(key, self.mutation)))
        if len({w for w, _ in fps}) != len(fps) and self.mutation != "shape_unchecked":
            raise RegistryError("ENTRY_MALFORMED", f"entry {i}: a witness id repeats")
        if len({f for _, f in fps}) != len(fps) and self.mutation != "duplicate_key_allowed":
            raise RegistryError("DUPLICATE_KEY", f"entry {i}: two witnesses share a key")
        for w, f in fps:
            bound = self._bind.get(f)
            if bound is None:
                continue
            if bound.retired_seq is not None and self.mutation != "retired_reuse_allowed":
                raise RegistryError("RETIRED_KEY", f"entry {i}, {w}: retired at entry {bound.retired_seq}")
            if bound.domain != domain and self.mutation != "domain_rebind_allowed":
                raise RegistryError("DOMAIN_REBIND", f"entry {i}, {w}: bound to domain {bound.domain!r} at entry {bound.first_seq}")
            if bound.policy != policy and self.mutation != "repin_allowed":
                raise RegistryError("REPIN", f"entry {i}, {w}: bound to {bound.policy} at entry {bound.first_seq}")
        prior = self._subjects.get((domain, kind, subject))
        if prior is not None:
            if gen <= prior.generation and self.mutation != "stale_generation_allowed":
                raise RegistryError("STALE_GENERATION", f"entry {i}: {subject} generation {gen} after {prior.generation}")
            if RANK[policy] < RANK[prior.policy] and self.mutation != "downgrade_allowed":
                raise RegistryError("DOWNGRADE", f"entry {i}: {subject} {prior.policy} to {policy}")
        for w, f in fps:
            bound = self._bind.get(f)
            if bound is None or (self.mutation == "repin_allowed" and bound.policy != policy) \
                    or (self.mutation == "domain_rebind_allowed" and bound.domain != domain):
                uses = bound.uses if bound is not None else []
                bound = self._bind[f] = _Binding(policy, domain, i, None, uses)
            bound.uses.append((domain, kind, subject, gen, w, i))
        self._subjects[(domain, kind, subject)] = _Subject(gen, policy, i)
        self._admits[(domain, kind, b["config_digest"])] = i

    def _retire(self, i: int, b: Mapping[str, Any]) -> None:
        keys = b["keys"]
        if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys) \
                or ((not keys or keys != sorted(set(keys))) and self.mutation != "shape_unchecked"):
            raise RegistryError("ENTRY_MALFORMED", f"entry {i}: retired keys must be a sorted, non-empty set")
        fps = [fingerprint(_key_bytes(k, f"entry {i}", self.mutation), self.mutation) for k in keys]
        for k, f in zip(keys, fps):
            bound = self._bind.get(f)
            if bound is None:
                if self.mutation == "unknown_retire_allowed":        # planted: ignore a key never bound
                    continue
                raise RegistryError("UNKNOWN_KEY", f"entry {i}: {k[:16]}")
            if bound.retired_seq is not None and self.mutation != "double_retire_allowed":
                raise RegistryError("ALREADY_RETIRED", f"entry {i}: {k[:16]} at entry {bound.retired_seq}")
        for f in fps:
            if f in self._bind:                             # always, unless unknown_retire_allowed is planted
                self._bind[f].retired_seq = i

    # -- queries

    @property
    def head(self) -> Tuple[int, str]:
        return (len(self._digests) - 1, self._digests[-1]) if self._digests else (-1, GENESIS_PREV)

    def digest_at(self, seq: int) -> Optional[str]:
        return self._digests[seq] if 0 <= seq < len(self._digests) else None

    def bindings(self) -> Dict[str, Tuple[str, str, Optional[int]]]:
        """{fingerprint: (domain, policy, retired at)}: the whole binding state."""
        return {f: (b.domain, b.policy, b.retired_seq) for f, b in sorted(self._bind.items())}

    def _bound(self, key: bytes) -> _Binding:
        b = self._bind.get(fingerprint(key, self.mutation))
        if b is None:
            if self.mutation == "unbound_key_defaulted":    # planted: an unknown key is taken as LEGACY-0
                return _Binding(C.LEGACY, "", -1)
            raise RegistryError("UNBOUND_KEY", bytes(key).hex()[:16])
        return b

    def policy_of(self, key: bytes) -> str:
        return self._bound(key).policy

    def domain_of(self, key: bytes) -> str:
        return self._bound(key).domain

    def is_retired(self, key: bytes) -> bool:
        return self._bound(key).retired_seq is not None

    def protocol2_generation(self, validator_id: str, key: bytes, domain: str) -> int:
        """The manifest generation of `validator_id` in `domain` that included `key`, if there is
        exactly one."""
        try:
            b = self._bound(key)
        except RegistryError:
            if self.mutation == "unbound_key_defaulted":    # planted: generation 0 for anything
                return 0
            raise RegistryError("UNBOUND_KEY", f"{validator_id}: {bytes(key).hex()[:16]}") from None
        gens = sorted({g for d, kind, subject, g, _w, _i in b.uses
                       if d == domain and kind == C.WitnessClusterManifest.KIND and subject == validator_id})
        if not gens:
            if self.mutation == "unbound_key_defaulted":
                return 0
            raise RegistryError("UNBOUND_KEY", f"{validator_id}: the key served no manifest of this validator in {domain!r}")
        if len(gens) > 1:
            if self.mutation == "ambiguous_generation_resolved":     # planted: guess the latest
                return gens[-1]
            raise RegistryError("AMBIGUOUS_GENERATION",
                                f"{validator_id}: generations {gens}; protocol-2 bytes do not name one")
        return gens[0]

    def require_current(self, cfg: Config, domain: str) -> int:
        """The entry admitting `cfg` into the node's authenticated `domain`, which must be its
        subject's current admission there with no retired key. An admission in another domain
        does not count."""
        seq = self._admits.get((domain, cfg.KIND, cfg.digest())) if isinstance(domain, str) and domain else None
        if seq is None:
            if self.mutation == "skip_registration":
                return -1
            raise RegistryError("NOT_REGISTERED", f"{cfg.KIND} of {config_subject(cfg)}, {cfg.digest()[:16]}, in {domain!r}")
        b = self._bodies[seq]
        if (b["domain"], b["subject"], b["generation"], b.get("sig_policy"), b["keys"]) != \
                (domain, config_subject(cfg), cfg.generation, cfg.sig_policy, config_keys(cfg)) \
                and self.mutation != "mismatch_unchecked":
            raise RegistryError("REGISTRY_MISMATCH", f"entry {seq} does not describe the pinned configuration")
        if self._subjects[(domain, cfg.KIND, b["subject"])].seq != seq and self.mutation != "stale_config_allowed":
            raise RegistryError("STALE_CONFIG", f"{b['subject']}: generation {b['generation']} is superseded")
        if self.mutation != "retired_config_allowed":
            for p in b["keys"]:
                if self.is_retired(bytes.fromhex(p["key"])):
                    raise RegistryError("RETIRED_KEY", f"{b['subject']}, {p['witness_id']}: retired")
        return seq

    def check_admissible(self, cfg: Config, domain: str) -> None:
        """Raise unless `cfg` could be admitted next into `domain`, under every replay rule (a dry
        run: nothing is signed or kept). Used by the STRICT-1 readiness gate before a manifest is
        pinned."""
        cfg.validate()
        trial = copy.deepcopy(self)
        seq, prev = self.head[0] + 1, self.head[1]
        trial._admit(seq, admit_body(seq, prev, cfg, domain))

    def check_floor(self, seq: int, digest: str, what: str) -> None:
        """This registry is at least (seq, digest) and agrees with it."""
        if seq > self.head[0]:
            raise RegistryError("REGISTRY_ROLLBACK", f"{what} is entry {seq}; the registry ends at {self.head[0]}")
        if seq >= 0 and self.digest_at(seq) != digest and self.mutation != "skip_fork_check":
            raise RegistryError("REGISTRY_FORK", f"{what}: entry {seq} differs")


# ----------------------------------------------------------------------------- the authority (fixture)

class RegistryWriter:
    """The research configuration authority's registry. Every append is replayed before it is
    kept, so it never signs an entry that breaks a rule. NOT A TRUST ROOT."""

    def __init__(self, seed: bytes, verify: C.Verify, mutation: Optional[str] = None) -> None:
        self.seed, self.verify, self.mutation = seed, verify, mutation
        self.authority = corpus.public_key(seed)
        self.envelopes: List[Dict[str, Any]] = []

    def _push(self, body: Dict[str, Any]) -> None:
        candidate = self.envelopes + [sign_entry(body, self.seed)]
        KeyPolicyRegistry.replay(candidate, self.authority, self.verify, self.mutation)
        self.envelopes = candidate

    def admit(self, cfg: Config, domain: str) -> int:
        """Admit `cfg` into `domain`, and return its entry. Idempotent: if `cfg` is already its
        subject's current admission in `domain`, that entry is returned and nothing is appended."""
        cfg.validate()
        reg = self.registry()
        seq = reg._admits.get((domain, cfg.KIND, cfg.digest())) if isinstance(domain, str) and domain else None
        if seq is not None and reg._subjects[(domain, cfg.KIND, config_subject(cfg))].seq == seq:
            return seq
        self._push(admit_body(*next_link(self.envelopes), cfg, domain))
        return len(self.envelopes) - 1

    def retire(self, keys: Sequence[str]) -> None:
        self._push(retire_body(*next_link(self.envelopes), keys))

    def registry(self) -> KeyPolicyRegistry:
        return KeyPolicyRegistry.replay(self.envelopes, self.authority, self.verify, self.mutation)


# ----------------------------------------------------------------------------- the node's high-water mark

class HighWater:
    """The node's durable record of the newest registry head it has accepted."""

    def __init__(self, path: Optional[str], mutation: Optional[str] = None) -> None:
        self.mutation = mutation
        self.path: Optional[Path] = None
        if not isinstance(path, str) or not path:
            if mutation != "state_failure_ignored":             # planted: run without a high-water mark
                raise RegistryError("REGISTRY_STATE", "no registry state path")
            return
        self.path = Path(path)

    def load(self) -> Optional[Tuple[int, str]]:
        if self.path is None:
            return None
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except OSError as e:
            if self.mutation == "state_failure_ignored":        # planted: an unreadable mark is no mark
                return None
            raise RegistryError("REGISTRY_STATE", f"unreadable: {e}") from None
        try:
            d = json.loads(text)
        except ValueError:
            if self.mutation == "state_failure_ignored":
                return None
            raise RegistryError("REGISTRY_STATE", "not JSON") from None
        if not isinstance(d, dict) or set(d) != {"format", "seq", "digest"} or d["format"] != HIGH_WATER_FORMAT \
                or not _is_int(d["seq"]) or d["seq"] < 0 or C._lower_hex(d["digest"], 32) is None:
            if self.mutation == "state_failure_ignored":
                return None
            raise RegistryError("REGISTRY_STATE", "malformed")
        return d["seq"], d["digest"]

    def store(self, seq: int, digest: str) -> None:
        if self.path is None:
            return
        tmp = self.path.with_name(self.path.name + ".tmp")
        data = json.dumps({"format": HIGH_WATER_FORMAT, "seq": seq, "digest": digest}, sort_keys=True)
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
            dfd = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError as e:
            if self.mutation == "state_failure_ignored":        # planted: start although the mark is not kept
                return
            raise RegistryError("REGISTRY_STATE", f"cannot write: {e}") from None


def _pin(pin: object, mutation: Optional[str] = None) -> Tuple[int, str]:
    if not isinstance(pin, dict) or set(pin) != {"seq", "digest"} or not _is_int(pin["seq"]) or pin["seq"] < 0 \
            or C._lower_hex(pin["digest"], 32) is None:
        if mutation == "pin_ignored":                           # planted: a malformed pin bounds nothing
            return -1, GENESIS_PREV
        raise RegistryError("PIN_MALFORMED", "registry_head must be {seq, digest} with a lowercase sha256")
    return pin["seq"], pin["digest"]


def startup_admission(cfg: Config, domain: str, envelopes: object, pin: object, authority_key: bytes,
                      verify: C.Verify, state_path: Optional[str], mutation: Optional[str] = None) -> KeyPolicyRegistry:
    """Everything a node checks about its pinned configuration and the registry before it starts.
    `domain` is the node's authenticated registration domain (a validator's certified chain domain;
    a witness's pinned trust domain). On success the high-water mark is raised to the registry's
    head."""
    pin_seq, pin_digest = _pin(pin, mutation)
    hw = HighWater(state_path, mutation)
    stored = hw.load()
    reg = KeyPolicyRegistry.replay(envelopes, authority_key, verify, mutation)
    if mutation != "skip_head_pin":
        reg.check_floor(pin_seq, pin_digest, "the pinned registry head")
    if stored is not None and mutation != "skip_high_water":
        reg.check_floor(stored[0], stored[1], "the node's high-water mark")
    reg.require_current(cfg, domain)
    head_seq, head_digest = reg.head
    if stored is None or head_seq > stored[0]:
        hw.store(head_seq, head_digest)
    return reg

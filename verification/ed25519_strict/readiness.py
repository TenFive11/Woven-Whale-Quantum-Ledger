"""M3 STRICT-1 readiness: the all-witness acceptance gate before a STRICT-1 witness manifest is
pinned (owner's final M3 ruling of 2026-12-06, decision 4). Research only.

Why. A witness whose key passes strict admission can still sign non-canonically (R = identity,
mixed-order R, unreduced S). Strict clients reject its receipts, so it is unavailable to them while
its process and connection stay healthy (measured: docs/research/probes/m3-int-04/ section 3). So a
STRICT-1 manifest is eligible for pinning only when all four witnesses have shown, on real protocol
messages, that strict verification accepts what they sign. Readiness is 4 of 4; the operational
quorum stays 3 of 4.

The gate, in order (`assess`):
1. The candidate manifest names WOVEN-ED25519-STRICT-1 (NOT_STRICT otherwise: a wrong policy).
2. It validates: four endpoints, one policy, and strict admission of every witness key
   (certified.py: KEY_NOT_ADMITTED, MIXED_POLICY, CONFIG_MALFORMED).
3. The key-policy registry would admit it next (key_registry.py, a dry run): no key bound to
   another policy (REPIN), no retired key, a newer generation and no downgrade for its validator.
4. Exactly `n` challenges per witness were issued for this manifest (CHALLENGES_MALFORMED).
5. For each challenge, the witness's reply is bound to it and its signature passes the strict
   boundary, `woven-strict-diff --production`: the Rust kernel's strict::admit_public_key, then
   conformance::verify_admitted_bytes. A boundary that fails rejects; there is no fallback.
6. Ready means every challenge of every one of the four witnesses passed.

Challenges are fresh and context-bound:

    digest = SHA-256(TAG_CHALLENGE || canonical({manifest digest, witness id, index, nonce}))

with a 32-byte random nonce per challenge. They are sent as real protocol messages, over the
runner's own pinned-mTLS witness client, from a dedicated probe identity (PROBE_KID) whose
certificate the witnesses pin like a validator's:
- unanchored witness (protocol 2): ADVANCE for key PROBE_KID at the next sequence number, with
  op_digest = digest. The receipt's signed bytes cover k, h, seq and d.
- anchored witness (protocol 3): QUERY for key PROBE_KID with nonce = digest. This is read-only,
  and the receipt's signed bytes cover the nonce and the generation.

A readiness receipt names PROBE_KID, never a validator, so it can never count as a validator's
receipt. The probe's ADVANCEs change only PROBE_KID's own watermark row.

The probe also passes every raw reply through the policy node's own witness path
(parse_witness_reply under a PolicyNode with the candidate manifest), and records that verdict as
`node_accepted`. The tests require it to agree with the gate; it is not itself a gate rule.

What this does not do: pin or activate anything. No running validator is given the manifest,
M3-CUT-08 stays on HOLD, and readiness does not replace runtime strict verification. One passing
run shows conformance on those messages, not on every future signature.

Stdlib only. Never run with -O: the checks are asserts.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import certified as C
from . import key_registry as R
from .policy_context import STRICT

assert __debug__, "run without -O: the checks are asserts"

PROBE_KID = "m3-readiness-probe"
TAG_CHALLENGE = b"WOVEN-M3/strict-readiness-challenge/v1\x00"
DEFAULT_CHALLENGES = 8
READY_WITNESSES = C.WITNESS_COUNT            # 4 of 4

# Planted bypasses, for the negative controls only. Each is detected by
# verification/test_ed25519_strict_readiness.py.
MUTATIONS = ("three_of_four", "first_challenge_only", "skip_challenge_binding", "fixed_nonce",
             "legacy_fallback", "skip_registry_check", "skip_policy_check")

StrictVerdict = Callable[[bytes, bytes, bytes], Tuple[bool, str]]


class ReadinessError(Exception):
    CODES = ("NOT_STRICT", "CHALLENGES_MALFORMED")

    def __init__(self, code: str, detail: str = "") -> None:
        assert code in self.CODES, code
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class Challenge:
    witness_id: str
    index: int
    nonce: str
    digest: str


@dataclass(frozen=True)
class Evidence:
    challenge: Challenge
    request: Dict[str, Any]
    reply: Optional[Dict[str, Any]]          # the witness's reply object, or None (no usable reply)
    node_accepted: bool                      # the policy node's own witness path accepted the raw reply


@dataclass
class Report:
    ready: bool
    manifest_digest: str
    witnesses: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def summary(self) -> str:
        return " ".join(f"{w}={s['ok']}/{s['of']}{'(' + ','.join(sorted(set(s['reasons']))) + ')' if s['reasons'] else ''}"
                        for w, s in sorted(self.witnesses.items()))


def challenge_digest(manifest_digest: str, witness_id: str, index: int, nonce: str) -> str:
    body = {"manifest": manifest_digest, "witness_id": witness_id, "index": index, "nonce": nonce}
    return hashlib.sha256(TAG_CHALLENGE + C.canonical(body)).hexdigest()


def issue_challenges(manifest: C.WitnessClusterManifest, n: int = DEFAULT_CHALLENGES,
                     mutation: Optional[str] = None) -> List[Challenge]:
    """`n` fresh challenges for each witness of `manifest`."""
    assert mutation is None or mutation in MUTATIONS, mutation
    out = []
    for e in manifest.endpoints:
        for i in range(n):
            if mutation == "fixed_nonce":                       # planted: predictable, repeatable challenges
                nonce = hashlib.sha256(f"{manifest.digest()}|{e.witness_id}|{i}".encode()).hexdigest()
            else:
                nonce = os.urandom(32).hex()
            out.append(Challenge(e.witness_id, i, nonce, challenge_digest(manifest.digest(), e.witness_id, i, nonce)))
    return out


def request_for(m: Any, ep: C.EndpointRecord, ch: Challenge, base_seq: int) -> Dict[str, Any]:
    """The protocol message that carries `ch` to the witness `ep`."""
    if ep.anchor_generation is None:
        return {"op": "ADVANCE", "v": m.WITNESS_PROTOCOL, "key_id": PROBE_KID, "height": 0, "seq": base_seq + ch.index,
                "max_round": -1, "lock_round": -1, "lock_val": "Nil", "op_digest": ch.digest}
    return {"op": "QUERY", "key_id": PROBE_KID, "nonce": ch.digest}


def probe(m: Any, client: Any, manifest: C.WitnessClusterManifest, challenges: Sequence[Challenge],
          node: Any) -> List[Evidence]:
    """Send every challenge over the runner's own pinned-mTLS client (`client`, a
    PinnedMTLSWitnessClient with the probe identity) and collect the replies. `node` is a
    PolicyNode with the candidate manifest, through which each raw reply is also parsed."""
    out: List[Evidence] = []
    for rec in manifest.endpoints:
        ep = m.WitnessEndpoint(**rec.runner_dict())
        base_seq = 1
        if rec.anchor_generation is None:
            # The probe key's watermark at this witness: the challenges continue above it.
            q = client.rpc_one(ep, {"op": "QUERY", "key_id": PROBE_KID}, verify_sig=False)
            if isinstance(q, dict) and isinstance(q.get("max_seq"), int):
                base_seq = q["max_seq"] + 1
        for ch in (c for c in challenges if c.witness_id == rec.witness_id):
            req = request_for(m, rec, ch, base_seq)
            raw = client._exchange(ep, req)
            reply = None
            if raw is not None:
                try:
                    obj = json.loads(raw.decode("utf-8"))
                    reply = obj if isinstance(obj, dict) and obj.get("ok") is True else None
                except (UnicodeDecodeError, ValueError):
                    reply = None
            with node.installed():
                accepted = raw is not None and m.parse_witness_reply(raw, ep, True) is not None
            out.append(Evidence(ch, req, reply, accepted))
    return out


def _bound(m: Any, rec: C.EndpointRecord, ch: Challenge, req: Dict[str, Any],
           reply: Dict[str, Any]) -> bool:
    """Whether `reply` answers exactly the request that carried `ch`."""
    if reply.get("witness_id") != rec.witness_id or reply.get("key_id") != PROBE_KID:
        return False
    if rec.anchor_generation is None:
        return (req.get("op") == "ADVANCE" and req.get("op_digest") == ch.digest
                and reply.get("v") == m.WITNESS_PROTOCOL and reply.get("op_digest") == ch.digest
                and (reply.get("height"), reply.get("max_seq"), reply.get("max_round"), reply.get("lock_round"),
                     reply.get("lock_val")) == (req["height"], req["seq"], req["max_round"], req["lock_round"], req["lock_val"]))
    return (req.get("op") == "QUERY" and req.get("nonce") == ch.digest
            and reply.get("v") == m.WITNESS_PROTOCOL_ANCHORED and reply.get("nonce") == ch.digest
            and reply.get("generation") == rec.anchor_generation)


def assess(m: Any, manifest: C.WitnessClusterManifest, registry: R.KeyPolicyRegistry, challenges: Sequence[Challenge],
           evidence: Sequence[Evidence], strict: StrictVerdict, *, domain: str, mutation: Optional[str] = None) -> Report:
    """The readiness verdict on a candidate STRICT-1 manifest, to be admitted into the registration
    domain `domain`. Raises on a static failure."""
    assert mutation is None or mutation in MUTATIONS, mutation
    if manifest.sig_policy != STRICT and mutation != "skip_policy_check":
        raise ReadinessError("NOT_STRICT", f"{manifest.sig_policy}: readiness is for STRICT-1 manifests")
    manifest.validate()
    if mutation != "skip_registry_check":
        registry.check_admissible(manifest, domain)
    digest = manifest.digest()
    expected = {e.witness_id for e in manifest.endpoints}
    per: Dict[str, List[Challenge]] = {w: [] for w in expected}
    for c in challenges:
        if c.witness_id not in per or c.digest != challenge_digest(digest, c.witness_id, c.index, c.nonce):
            raise ReadinessError("CHALLENGES_MALFORMED", f"{c.witness_id}/{c.index}: not issued for this manifest")
        per[c.witness_id].append(c)
    counts = {len(v) for v in per.values()}
    for w, v in per.items():
        if sorted(c.index for c in v) != list(range(len(v))):
            raise ReadinessError("CHALLENGES_MALFORMED", f"{w}: indexes")
    if len(counts) != 1 or 0 in counts:
        raise ReadinessError("CHALLENGES_MALFORMED", "every witness needs the same, non-zero number of challenges")
    by_slot = {(e.challenge.witness_id, e.challenge.index): e for e in evidence}

    report = Report(False, digest)
    for rec in manifest.endpoints:
        chs = sorted(per[rec.witness_id], key=lambda c: c.index)
        if mutation == "first_challenge_only":                 # planted: one signature taken as proof
            chs = chs[:1]
        ok, reasons = 0, []
        key = bytes.fromhex(rec.ed25519_pub_hex)
        for ch in chs:
            ev = by_slot.get((rec.witness_id, ch.index))
            reason = _judge(m, rec, ch, ev, key, strict, mutation)
            if reason is None:
                ok += 1
            else:
                reasons.append(reason)
        report.witnesses[rec.witness_id] = {"ok": ok, "of": len(chs), "reasons": reasons}
    passing = sum(1 for s in report.witnesses.values() if s["ok"] == s["of"])
    needed = 3 if mutation == "three_of_four" else READY_WITNESSES
    report.ready = passing >= needed
    return report


def _judge(m: Any, rec: C.EndpointRecord, ch: Challenge, ev: Optional[Evidence], key: bytes,
           strict: StrictVerdict, mutation: Optional[str]) -> Optional[str]:
    """None if the evidence for `ch` passes, else the reason."""
    if ev is None or ev.reply is None:
        return "NO_REPLY"
    if mutation != "skip_challenge_binding" and not _bound(m, rec, ch, ev.request, ev.reply):
        return "NOT_BOUND"
    try:
        body = m.receipt_signed_body(ev.reply, rec.anchor_generation)
        sig = bytes.fromhex(ev.reply["sig_hex"])
    except Exception:    # noqa: BLE001  (an unreadable reply is a failed challenge)
        return "MALFORMED_RECEIPT"
    if body is None:
        return "MALFORMED_RECEIPT"
    try:
        accepted, reason = strict(key, body, sig)
    except Exception:    # noqa: BLE001  (a failing boundary is a rejection, never a fallback)
        accepted, reason = False, "VERIFIER_FAILED"
    if not accepted and mutation == "legacy_fallback":     # planted: fall back to the legacy verifier
        accepted = bool(m.ed25519_verify_any(key, body, sig))
    return None if accepted else (reason or "REJECTED")

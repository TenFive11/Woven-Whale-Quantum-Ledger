"""Witness-key provisioning check: one signing key per authorization context C_K = (D, W, V, G, P).

The rule is the owner's of 2026-12-07 (docs/research/m3-int/gate-a-acceptance-2026-12-07.md
section 2): a witness signing key is provisioned for one immutable context and never reused across
differing contexts. This is an inventory check for an eventual production candidate, research
only. It is not enforced by M3 code, it does not touch the P5 fixture (retained as a research
exception), and it says nothing about keys held by separate registries (M3-RES-REG-DOMAIN, OPEN).

Refusals, each with a planted mutation that disables it (MUTATIONS):
- UNKNOWN_POLICY: a policy outside WOVEN-ED25519-LEGACY-0 and WOVEN-ED25519-STRICT-1;
- PREFLIGHT_INVALID: the preflight is not a strict signature by the key over the context and the
  key (proof of possession), or the key does not decode;
- DUPLICATE_CONTEXT: two assignments for one context;
- KEY_REUSE: one key (by its canonical fingerprint, verification/ed25519_strict/key_registry.py)
  in two differing contexts, reported once per key;
- POLICY_DOWNGRADE: for one (D, W, V), a later generation with a lower policy rank.
"""

from __future__ import annotations

from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

from ed25519_strict import key_registry, spec
from ed25519_strict.policy_context import LEGACY, RANK, STRICT

__all__ = ["Assignment", "Context", "LEGACY", "MUTATIONS", "STRICT", "check_inventory", "preflight_message"]

PREFLIGHT_TAG = b"woven-research/m4/key-preflight/v0\x00"

MUTATIONS: Dict[str, str] = {
    "key_reuse_allowed": "KEY_REUSE",
    "downgrade_allowed": "POLICY_DOWNGRADE",
    "unknown_policy_allowed": "UNKNOWN_POLICY",
    "duplicate_context_allowed": "DUPLICATE_CONTEXT",
    "preflight_unchecked": "PREFLIGHT_INVALID",
}


class Context(NamedTuple):
    deployment: str
    witness: str
    validator: str
    generation: int
    policy: str


class Assignment(NamedTuple):
    context: Context
    public_key: bytes
    preflight: bytes


def _text(value: str) -> bytes:
    raw = value.encode("utf-8")
    if not 1 <= len(raw) <= 0xFFFF:
        raise ValueError("text field length outside 1..65535")
    return len(raw).to_bytes(2, "big") + raw


def preflight_message(context: Context, public_key: bytes) -> bytes:
    if isinstance(context.generation, bool) or not isinstance(context.generation, int) \
            or not 0 <= context.generation < 2 ** 64:
        raise ValueError("generation")
    return (PREFLIGHT_TAG + _text(context.deployment) + _text(context.witness) + _text(context.validator)
            + context.generation.to_bytes(8, "big") + _text(context.policy) + bytes(public_key))


def check_inventory(assignments: Sequence[Assignment], mutation: Optional[str] = None) -> List[Tuple[str, str]]:
    """Every refusal as (code, detail), sorted; an empty list accepts the inventory."""
    if mutation is not None and mutation not in MUTATIONS:
        raise ValueError(f"unknown mutation {mutation!r}")
    refusals: List[Tuple[str, str]] = []
    contexts: Dict[Context, int] = {}
    by_key: Dict[str, List[Context]] = {}
    for a in assignments:
        c = a.context
        contexts[c] = contexts.get(c, 0) + 1
        if c.policy not in RANK and mutation != "unknown_policy_allowed":
            refusals.append(("UNKNOWN_POLICY", repr(c)))
        try:
            fp = key_registry.fingerprint(bytes(a.public_key))
        except key_registry.RegistryError:
            refusals.append(("PREFLIGHT_INVALID", f"{c!r}: key does not decode"))
            continue
        if mutation != "preflight_unchecked":
            try:
                msg = preflight_message(c, a.public_key)
                ok = len(a.preflight) == 64 and spec.verify(bytes(a.public_key), msg, bytes(a.preflight))
            except ValueError:
                ok = False
            if not ok:
                refusals.append(("PREFLIGHT_INVALID", repr(c)))
        by_key.setdefault(fp, []).append(c)
    if mutation != "duplicate_context_allowed":
        for c, n in contexts.items():
            if n > 1:
                refusals.append(("DUPLICATE_CONTEXT", repr(c)))
    if mutation != "key_reuse_allowed":
        for fp, cs in by_key.items():
            if len(set(cs)) > 1:
                refusals.append(("KEY_REUSE", f"{fp[:16]} in {len(set(cs))} contexts"))
    if mutation != "downgrade_allowed":
        lines: Dict[Tuple[str, str, str], List[Tuple[int, str]]] = {}
        for c in contexts:
            if c.policy in RANK:
                lines.setdefault((c.deployment, c.witness, c.validator), []).append((c.generation, c.policy))
        for line, gens in lines.items():
            gens.sort()
            for (g1, p1) in gens:
                for (g2, p2) in gens:
                    if g1 < g2 and RANK[p2] < RANK[p1]:
                        refusals.append(("POLICY_DOWNGRADE", f"{line!r}: generation {g1} {p1} to {g2} {p2}"))
    return sorted(refusals)

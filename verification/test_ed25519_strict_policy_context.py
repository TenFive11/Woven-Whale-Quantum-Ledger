#!/usr/bin/env python3
"""M3-INT-03 and M3-INT-05: certified-context verification-policy dispatch, a research model.

    python3 -I verification/test_ed25519_strict_policy_context.py      (stdlib only; never with -O)

The owner's ruling of 2026-12-06 (docs/research/m3-int/ruling-2026-12-06.md) approves the design
direction:

- the verification policy is a field of the certified roster;
- an authenticated epoch change, verified under the predecessor's policy, binds the successor
  roster (policy included);
- legacy to strict is allowed, strict to legacy never;
- every signature is verified under the policy of the context its own signed bytes name;
- historical contexts stay verifiable but authorize no new signing;
- unknown policies, unknown epochs and verifier failures are rejections, never a fallback.

This file tests that design in verification/ed25519_strict/policy_context.py. It covers the
assessment's M3-CUT-01 to M3-CUT-04 and the ruling's negative controls:

- policy substitution;
- an unauthenticated epoch selector;
- a stale roster cache;
- legacy fallback;
- successor downgrade;
- reuse of a historical context for new signing;
- removal of the strict boundary.

It is a model, not an integration. The pinned runner is loaded only for its own vote bytes and its
legacy verifier, and is never edited. The certified roster and the epoch-change body are research
formats. Neither is an authorized wire format (strict-policy.md section 7, rule 1).

The verifiers are:

- legacy: the pinned runner's `ed25519_verify_any`;
- strict: the canonical boundary's production path (`woven-strict-diff --production`).

Key admission for a strict roster uses the specification model's A clauses (the boundary binary
has no key-only entry point).
"""
from __future__ import annotations

import hashlib
import inspect
import sys
import unittest
from pathlib import Path
from typing import Dict, List, Tuple

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ed25519_strict import corpus, spec  # noqa: E402
from ed25519_strict import policy_context as pc  # noqa: E402
from ed25519_strict.strict_node import boundary_verdict, identity_r_signature  # noqa: E402
from witness_m2 import rig  # noqa: E402
import test_ed25519_strict_rust as rust_suite  # noqa: E402  (the boundary binary's build)

DOMAIN = "woven.m3int"
WARP = ("w1", "w2", "w3", "w4")
WEFT = ("e1", "e2", "e3", "e4")
BYZ = "w4"          # signs R = identity: the only strict-only signature of an honest key (M3-PROTO)


def seed(vid: str) -> bytes:
    return hashlib.sha256(f"m3-int:{vid}".encode()).digest()


def pub(vid: str) -> bytes:
    return corpus.public_key(seed(vid))


def roster(epoch: int, policy: str, keys: Dict[str, bytes] = None) -> pc.CertifiedRoster:
    keys = keys or {v: pub(v) for v in WARP + WEFT}
    return pc.CertifiedRoster(DOMAIN, epoch, WARP, WEFT, tuple(sorted(keys.items())), policy)


def sign(vid: str, msg: bytes, identity_r: bool = False) -> bytes:
    return identity_r_signature(seed(vid), msg) if identity_r else corpus.sign(seed(vid), msg)


def certify(prev: pc.CertifiedRoster, nxt: pc.CertifiedRoster, signers=WARP[:3] + WEFT[:3],
            identity_r: Tuple[str, ...] = ()) -> Dict[str, bytes]:
    body = pc.transition_body(prev, nxt)
    return {v: sign(v, body, v in identity_r) for v in signers}


class World:
    """The runner (for vote bytes and the legacy verifier), the boundary binary, call counters."""

    def __init__(self) -> None:
        self.m = rig.load_runner()
        self.binary = str(rust_suite.binary_path())
        self.calls = {"legacy": 0, "strict": 0}
        legacy = self.m.ed25519_verify_any

        def legacy_verify(p: bytes, msg: bytes, sig: bytes) -> bool:
            self.calls["legacy"] += 1
            return bool(legacy(p, msg, sig))

        def strict_verify(p: bytes, msg: bytes, sig: bytes) -> Tuple[bool, str]:
            self.calls["strict"] += 1
            return boundary_verdict(self.binary, p, msg, sig)
        self.verifiers = pc.Verifiers(legacy=legacy_verify, strict=strict_verify)

    def vote_body(self, epoch: int, vid: str, value: str = "v1", rnd: int = 0) -> bytes:
        return self.m.SignedVote(DOMAIN, epoch, 0, rnd, "PREVOTE", value, vid, "").body_bytes()

    def context(self, genesis: pc.CertifiedRoster, **kw) -> pc.PolicyContext:
        return pc.PolicyContext(genesis, self.verifiers, **kw)

    def cut_over(self, **kw) -> pc.PolicyContext:
        """Epoch 1 legacy, then epoch 2 strict through a certified epoch change."""
        r1, r2 = roster(1, pc.LEGACY), roster(2, pc.STRICT)
        ctx = self.context(r1, **kw)
        ctx.apply_epoch_change(r2, certify(r1, r2))
        return ctx


W: World = None


def setUpModule() -> None:
    global W
    W = World()


def historical_violations(ctx: pc.PolicyContext) -> List[str]:
    """M3-CUT-03 as a check that reports violations: the R = identity vote is accepted in legacy
    epoch 1 and rejected in strict epoch 2; an honest epoch-2 vote is accepted."""
    out = []
    b1, b2 = W.vote_body(1, BYZ), W.vote_body(2, BYZ)
    if not ctx.verify_consensus(BYZ, b1, sign(BYZ, b1, identity_r=True)):
        out.append("epoch-1 R = identity vote rejected (historical legacy context lost)")
    if ctx.verify_consensus(BYZ, b2, sign(BYZ, b2, identity_r=True)):
        out.append("epoch-2 R = identity vote accepted (strict context not applied)")
    h2 = W.vote_body(2, "w1")
    if not ctx.verify_consensus("w1", h2, sign("w1", h2)):
        out.append("honest epoch-2 vote rejected")
    return out


def cache_isolation_violations(ctx: pc.PolicyContext) -> List[str]:
    """M3-CUT-04 as a check that reports violations: after the R = identity vote is cached as
    accepted under legacy, a strict lookup of the same bytes must reach the strict verifier and
    reject, and a repeated strict lookup must be a cache hit."""
    out = []
    body = W.vote_body(2, BYZ)
    sig = sign(BYZ, body, identity_r=True)
    if not ctx.verify_under(pc.LEGACY, pub(BYZ), body, sig):
        out.append("legacy rejected the R = identity vote (fixture broken)")
    before = dict(W.calls)
    if ctx.verify_under(pc.STRICT, pub(BYZ), body, sig):
        out.append("strict lookup accepted the R = identity vote")
    if W.calls["strict"] != before["strict"] + 1:
        out.append("a legacy cache entry served a strict lookup")
    before = dict(W.calls)
    if ctx.verify_under(pc.STRICT, pub(BYZ), body, sig):
        out.append("repeated strict lookup accepted the R = identity vote")
    if W.calls != before:
        out.append("a repeated strict lookup was not a cache hit")
    return out


def claimed_epoch_violations(ctx: pc.PolicyContext) -> List[str]:
    """The ruling's unauthenticated-selector control as a check that reports violations: the epoch
    comes from the signed bytes, so a claimed epoch never selects the policy, and one that differs
    from the signed epoch is refused."""
    out = []
    body = W.vote_body(2, BYZ)
    sig = sign(BYZ, body, identity_r=True)
    for claimed in (1, 2):
        if ctx.verify_consensus(BYZ, body, sig, claimed_epoch=claimed):
            out.append(f"epoch-2 R = identity vote accepted with claimed epoch {claimed}")
    h = W.vote_body(2, "w1")
    if ctx.verify_consensus("w1", h, sign("w1", h), claimed_epoch=1):
        out.append("honest epoch-2 vote accepted with a mismatched claimed epoch 1")
    if not ctx.verify_consensus("w1", h, sign("w1", h), claimed_epoch=2):
        out.append("honest epoch-2 vote rejected with its own claimed epoch")
    return out


class Fixtures(unittest.TestCase):
    def test_identity_r_signature_splits_the_verifiers(self):
        body = W.vote_body(1, BYZ)
        sig = sign(BYZ, body, identity_r=True)
        self.assertTrue(W.m.ed25519_verify_any(pub(BYZ), body, sig))
        self.assertEqual(boundary_verdict(W.binary, pub(BYZ), body, sig), (False, "R_IDENTITY"))
        self.assertEqual(boundary_verdict(W.binary, pub(BYZ), body, sign(BYZ, body)), (True, "OK"))

    def test_vote_bodies_are_the_runners_and_name_their_epoch(self):
        for ep in (1, 2, 7):
            self.assertEqual(pc.consensus_epoch(W.vote_body(ep, "w1")), ep)
        self.assertIsNone(pc.consensus_epoch(b"not json"))
        self.assertIsNone(pc.consensus_epoch(b'{"type":"VOTE","epoch":true}'))


class CertifiedRosters(unittest.TestCase):
    """M3-CUT-01 and the roster's structure."""

    def test_honest_rosters_validate_under_both_policies(self):
        roster(1, pc.LEGACY).validate()
        roster(1, pc.STRICT).validate()

    def test_a_strict_roster_refuses_keys_outside_the_prime_order_subgroup(self):
        t8 = next(t for t in corpus.TORSION if corpus.order_of(t) == 8)
        bad = {
            "identity": spec.encode_point(spec.IDENTITY),
            "order_8": spec.encode_point(t8),
            "mixed_order": spec.encode_point(spec.point_add(spec.decode_permissive(pub("w3")), t8)),
            "non_canonical_y": spec.raw_encoding(spec.P + 1, 0),
        }
        for name, key in bad.items():
            keys = dict({v: pub(v) for v in WARP + WEFT}, w3=key)
            with self.subTest(key=name):
                with self.assertRaises(pc.PolicyError) as cm:
                    roster(1, pc.STRICT, keys).validate()
                self.assertEqual(cm.exception.code, "KEY_NOT_ADMITTED")
                self.assertIn("w3", str(cm.exception))
                roster(1, pc.LEGACY, keys).validate()     # control: the legacy policy has no key admission beyond 32 bytes

    def test_unknown_policy_and_malformed_rosters_fail_closed(self):
        with self.assertRaises(pc.PolicyError) as cm:
            roster(1, "WOVEN-ED25519-STRICT-2").validate()
        self.assertEqual(cm.exception.code, "UNKNOWN_POLICY")
        good = {v: pub(v) for v in WARP + WEFT}
        cases = {
            "bool epoch": pc.CertifiedRoster(DOMAIN, True, WARP, WEFT, tuple(sorted(good.items())), pc.STRICT),
            "axes overlap": pc.CertifiedRoster(DOMAIN, 1, WARP, ("w1",) + WEFT[1:], tuple(sorted(good.items())), pc.STRICT),
            "key set differs": pc.CertifiedRoster(DOMAIN, 1, WARP, WEFT, tuple(sorted(good.items()))[:-1], pc.STRICT),
            "keys unsorted": pc.CertifiedRoster(DOMAIN, 1, WARP, WEFT, tuple(reversed(sorted(good.items()))), pc.STRICT),
            "duplicate key": pc.CertifiedRoster(DOMAIN, 1, WARP, WEFT, tuple(sorted(dict(good, e4=good["e3"]).items())), pc.STRICT),
            "empty domain": pc.CertifiedRoster("", 1, WARP, WEFT, tuple(sorted(good.items())), pc.STRICT),
        }
        for name, r in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(pc.PolicyError) as cm:
                    r.validate()
                self.assertEqual(cm.exception.code, "ROSTER_MALFORMED")

    def test_the_digest_commits_to_the_policy(self):
        self.assertNotEqual(roster(2, pc.LEGACY).digest(), roster(2, pc.STRICT).digest())
        self.assertEqual(roster(2, pc.STRICT).digest(), roster(2, pc.STRICT).digest())


class EpochChange(unittest.TestCase):
    """M3-CUT-02, policy substitution, and the predecessor's policy authorizing the transition."""

    def test_legacy_to_strict_to_strict_is_accepted(self):
        ctx = W.cut_over()
        r2, r3 = roster(2, pc.STRICT), roster(3, pc.STRICT)
        ctx.apply_epoch_change(r3, certify(r2, r3))
        self.assertEqual((ctx.active_epoch, ctx.policy_of(1), ctx.policy_of(2), ctx.policy_of(3)),
                         (3, pc.LEGACY, pc.STRICT, pc.STRICT))

    def refused(self, ctx, nxt, sigs) -> str:
        before = (ctx.active_epoch, dict(ctx.rosters))
        with self.assertRaises(pc.PolicyError) as cm:
            ctx.apply_epoch_change(nxt, sigs)
        self.assertEqual((ctx.active_epoch, dict(ctx.rosters)), before, "a refused change altered state")
        return cm.exception.code

    def test_strict_to_legacy_is_refused_even_with_a_valid_certificate(self):
        ctx = W.cut_over()
        r2, r3 = roster(2, pc.STRICT), roster(3, pc.LEGACY)
        self.assertEqual(self.refused(ctx, r3, certify(r2, r3)), "DOWNGRADE")

    def test_successor_rules(self):
        r1 = roster(1, pc.LEGACY)
        ctx = W.context(r1)
        r3 = roster(3, pc.STRICT)
        self.assertEqual(self.refused(ctx, r3, certify(r1, r3)), "EPOCH_NOT_SUCCESSOR")
        other = pc.CertifiedRoster("woven.other", 2, WARP, WEFT, roster(2, pc.STRICT).keys, pc.STRICT)
        self.assertEqual(self.refused(ctx, other, certify(r1, other)), "DOMAIN_CHANGED")
        bad = dict({v: pub(v) for v in WARP + WEFT}, e2=spec.encode_point(spec.IDENTITY))
        r2bad = roster(2, pc.STRICT, bad)
        self.assertEqual(self.refused(ctx, r2bad, certify(r1, r2bad)), "KEY_NOT_ADMITTED")

    def test_a_certificate_needs_a_quorum_on_each_axis(self):
        r1, r2 = roster(1, pc.LEGACY), roster(2, pc.STRICT)
        ctx = W.context(r1)
        short = certify(r1, r2, signers=("w1", "w2", "e1", "e2", "e3", "e4"))   # 2 Warp
        self.assertEqual(self.refused(ctx, r2, short), "CERT_QUORUM")
        outsider = certify(r1, r2, signers=("w1", "w2", "w3", "e1", "e2"))
        outsider["x9"] = sign("x9", pc.transition_body(r1, r2))
        self.assertEqual(self.refused(ctx, r2, outsider), "CERT_QUORUM")

    def test_policy_substitution_breaks_the_certificate(self):
        """The predecessor certified a strict successor; the same signatures presented with a legacy
        successor (a legal legacy-to-legacy step by rank) do not verify, because the digest binds
        the policy."""
        r1, r2s = roster(1, pc.LEGACY), roster(2, pc.STRICT)
        sigs = certify(r1, r2s)
        ctx = W.context(r1)
        self.assertEqual(self.refused(ctx, roster(2, pc.LEGACY), sigs), "CERT_QUORUM")
        ctx.apply_epoch_change(r2s, sigs)                       # control: the certified roster passes
        self.assertEqual(ctx.policy_of(2), pc.STRICT)

    def test_the_predecessor_policy_verifies_the_transition(self):
        """The certificate of epoch E-1 to E is verified under E-1's policy: a legacy predecessor
        counts the R = identity signer, a strict predecessor does not."""
        r1, r2 = roster(1, pc.LEGACY), roster(2, pc.STRICT)
        needs_byz = ("w1", "w2", BYZ, "e1", "e2", "e3")
        ctx = W.context(r1)
        ctx.apply_epoch_change(r2, certify(r1, r2, signers=needs_byz, identity_r=(BYZ,)))
        r3 = roster(3, pc.STRICT)
        self.assertEqual(self.refused(ctx, r3, certify(r2, r3, signers=needs_byz, identity_r=(BYZ,))),
                         "CERT_QUORUM")
        ctx.apply_epoch_change(r3, certify(r2, r3))             # control: an honest quorum passes


class Dispatch(unittest.TestCase):
    """M3-CUT-03 and M3-CUT-04, and the ruling's dispatch controls."""

    def test_historical_context_survives_the_cut_over(self):
        self.assertEqual(historical_violations(W.cut_over()), [])

    def test_before_the_cut_over_the_signer_is_accepted_everywhere(self):
        ctx = W.context(roster(1, pc.LEGACY))
        b1 = W.vote_body(1, BYZ)
        self.assertTrue(ctx.verify_consensus(BYZ, b1, sign(BYZ, b1, identity_r=True)))

    def test_cache_isolation_between_policies(self):
        self.assertEqual(cache_isolation_violations(W.cut_over()), [])

    def test_a_policy_blind_cache_is_detected(self):
        """Planted fault: a cache key without the policy. The legacy verdict then answers the strict
        lookup, and the isolation check reports it."""
        ctx = W.cut_over(cache_key=lambda policy, p, msg, sig: pc.cache_key("", p, msg, sig))
        self.assertEqual(cache_isolation_violations(ctx), [
            "strict lookup accepted the R = identity vote",
            "a legacy cache entry served a strict lookup",
            "repeated strict lookup accepted the R = identity vote",
        ])

    def test_the_signed_epoch_selects_the_policy_not_a_claimed_one(self):
        self.assertEqual(claimed_epoch_violations(W.cut_over()), [])

    def test_an_unauthenticated_epoch_selector_is_detected(self):
        """Planted fault: the claimed epoch selects the context. The R = identity epoch-2 vote then
        passes as epoch 1 (legacy), and the claimed-epoch check reports it."""
        self.assertEqual(claimed_epoch_violations(W.cut_over(trust_claimed_epoch=True)), [
            "epoch-2 R = identity vote accepted with claimed epoch 1",
            "honest epoch-2 vote accepted with a mismatched claimed epoch 1",
        ])

    def test_a_stale_roster_cache_rejects_and_never_falls_back(self):
        ctx = W.context(roster(1, pc.LEGACY))          # never learned epoch 2
        body = W.vote_body(2, "w1")
        before = dict(W.calls)
        self.assertFalse(ctx.verify_consensus("w1", body, sign("w1", body)))
        self.assertEqual(W.calls, before, "an unknown epoch reached a verifier")

    def test_a_failing_strict_verifier_is_a_rejection_not_a_legacy_fallback(self):
        def broken(*_a):
            raise RuntimeError("provider unavailable")
        ctx = pc.PolicyContext(roster(1, pc.LEGACY), pc.Verifiers(legacy=W.verifiers.legacy, strict=broken))
        r1, r2 = roster(1, pc.LEGACY), roster(2, pc.STRICT)
        ctx.apply_epoch_change(r2, certify(r1, r2))
        h = W.vote_body(2, "w1")
        before = dict(W.calls)
        self.assertFalse(ctx.verify_consensus("w1", h, sign("w1", h)))
        self.assertEqual(W.calls["legacy"], before["legacy"], "the strict failure fell back to legacy")
        with self.assertRaises(pc.PolicyError):
            pc.PolicyContext(roster(1, pc.STRICT), pc.Verifiers(legacy=W.verifiers.legacy, strict=None))

    def test_non_members_and_non_consensus_bodies_are_rejected(self):
        ctx = W.cut_over()
        h = W.vote_body(2, "x9")
        self.assertFalse(ctx.verify_consensus("x9", h, sign("x9", h)))
        self.assertFalse(ctx.verify_consensus("w1", b"{}", sign("w1", b"{}")))
        with self.assertRaises(pc.PolicyError) as cm:
            ctx.verify_under("WOVEN-ED25519-STRICT-2", pub("w1"), h, sign("w1", h))
        self.assertEqual(cm.exception.code, "UNKNOWN_POLICY")

    def test_the_api_has_no_caller_chosen_policy_for_consensus(self):
        params = list(inspect.signature(pc.PolicyContext.verify_consensus).parameters)
        self.assertEqual(params, ["self", "vid", "msg", "sig", "claimed_epoch"])


class Signing(unittest.TestCase):
    def test_a_historical_context_authorizes_no_new_signing(self):
        ctx = W.cut_over()
        ctx.authorize_signing(2)
        for ep, code in ((1, "RETIRED_CONTEXT"), (3, "UNKNOWN_EPOCH")):
            with self.subTest(epoch=ep):
                with self.assertRaises(pc.PolicyError) as cm:
                    ctx.authorize_signing(ep)
                self.assertEqual(cm.exception.code, code)


class BoundaryRemoval(unittest.TestCase):
    """The ruling's non-vacuity requirement: removing the strict boundary from the dispatcher must
    produce a detected regression."""

    def test_replacing_the_strict_verifier_with_legacy_is_detected(self):
        def legacy_as_strict(p, msg, sig):
            return W.verifiers.legacy(p, msg, sig), "LEGACY"
        r1, r2 = roster(1, pc.LEGACY), roster(2, pc.STRICT)
        ctx = pc.PolicyContext(r1, pc.Verifiers(legacy=W.verifiers.legacy, strict=legacy_as_strict))
        ctx.apply_epoch_change(r2, certify(r1, r2))
        self.assertEqual(historical_violations(ctx),
                         ["epoch-2 R = identity vote accepted (strict context not applied)"])

    def test_dispatching_strict_epochs_to_legacy_is_detected(self):
        ctx = W.cut_over(policy_override={2: pc.LEGACY})
        self.assertEqual(historical_violations(ctx),
                         ["epoch-2 R = identity vote accepted (strict context not applied)"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

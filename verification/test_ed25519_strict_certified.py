#!/usr/bin/env python3
"""M3 Policy-Dispatch Contract v1, unit level (owner rulings of 2026-12-06, decisions 1 to 3).

    python3 -I verification/test_ed25519_strict_certified.py      (stdlib only; never with -O)

What is tested (verification/ed25519_strict/certified.py):

- The certified roster v1: a mandatory signature policy, an explicit quorum equal to the runner's
  rule, and a domain-separated digest. The runner Roster projection is exact.
- The trusted genesis rule:
  - STRICT-1 by default, with strict key admission;
  - LEGACY-0 only for the pinned pre-M3 genesis or a harness domain with allow_legacy_genesis;
  - no self-selection: the bootstrap pins the digest and the policy.
- Epoch changes:
  - the certificate is verified under the predecessor's policy, with a product quorum of the
    predecessor;
  - the rank is monotone; the predecessor and successor are bound by digest; the purpose is
    domain-separated.
- Configuration certificates: the witness cluster manifest and the seed-service config.
  - Each is signed by a pinned authority and verified under STRICT.
  - Exactly four endpoints or peers, with a uniform policy and strict key admission.
  - The research authority fixture is labelled as not a trust root.
- Planted faults (CHAIN_FAULTS): each one disables one guard, and the scenario that guard refuses
  is shown to be accepted under the fault. So every guard here is observable.
- The light client (`verify_commit_certificate`) is MODELED: the runner has no light-client
  consumer.
"""
from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path
from typing import Dict, Iterable, Optional, Sequence

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ed25519_strict import certified as C  # noqa: E402
from ed25519_strict import corpus, spec  # noqa: E402
from ed25519_strict.strict_node import identity_r_signature  # noqa: E402
from witness_m2 import rig  # noqa: E402

M = rig.load_runner()
WARP = ("w1", "w2", "w3", "w4")
WEFT = ("e1", "e2", "e3", "e4")
HARNESS = "woven-test.unit"


def seed(vid: str) -> bytes:
    """The runner keyring's seed derivation (Ed25519Keyring, runner line 802)."""
    return hashlib.sha256(f"woven-p5-ed25519:{vid}".encode()).digest()


def pub(vid: str) -> bytes:
    return corpus.public_key(seed(vid))


def verify(policy: str, key: bytes, msg: bytes, sig: bytes) -> bool:
    """The two policies: the strict reference (spec.py) and the runner's own legacy verifier."""
    if policy == C.STRICT:
        return spec.verify_spec(key, msg, sig)[0]
    assert policy == C.LEGACY, policy
    return bool(M.ed25519_verify(key, msg, sig))


IDENTITY_KEY = spec.encode_point(spec.IDENTITY)
# A point of order 8. Added to an honest key, it gives a mixed-order key.
T8 = bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")


def mixed_order(key: bytes) -> bytes:
    a = spec.decode_permissive(key)
    t = spec.decode_permissive(T8)
    assert a is not None and t is not None
    return spec.encode_point(spec.point_add(a, t))


def roster(domain: str = HARNESS, epoch: int = 1, warp: Sequence[str] = WARP, weft: Sequence[str] = WEFT,
           policy: str = C.STRICT, keys: Optional[Dict[str, bytes]] = None) -> C.CertifiedRoster:
    keys = dict({v: pub(v) for v in tuple(warp) + tuple(weft)}, **(keys or {}))
    return C.CertifiedRoster.from_runner({"domain": domain, "epoch": epoch, "warp": list(warp), "weft": list(weft)},
                                         keys, policy)


def bootstrap(r: C.CertifiedRoster, *, policy: Optional[str] = None, historical: bool = False,
              allow_legacy: bool = False) -> C.TrustedBootstrap:
    return C.TrustedBootstrap(r.domain, r.epoch, r.digest(), r.sig_policy if policy is None else policy,
                              historical, allow_legacy)


def certificate(prev: C.CertifiedRoster, nxt: C.CertifiedRoster, signers: Iterable[str],
                bad: Iterable[str] = ()) -> C.EpochChangeCertificate:
    """A certificate signed by `signers` with their keyring seeds; those in `bad` sign R = identity."""
    change = C.EpochChange.between(prev, nxt)
    bad = set(bad)
    sigs = {}
    for v in signers:
        sign = identity_r_signature if v in bad else corpus.sign
        sigs[v] = sign(seed(v), change.signed_bytes()).hex()
    return C.EpochChangeCertificate(change, tuple(sorted(sigs.items())))


ALL = WARP + WEFT


class Code:
    """assertRaises with the CertError code."""

    def assertCode(self, code: str, fn, *a, **kw):  # noqa: N802
        with self.assertRaises(C.CertError) as cm:  # type: ignore[attr-defined]
            fn(*a, **kw)
        self.assertEqual(cm.exception.code, code, str(cm.exception))  # type: ignore[attr-defined]


# ----------------------------------------------------------------------------- roster format

class RosterFormat(Code, unittest.TestCase):
    def test_body_round_trips_and_the_digest_is_domain_separated(self):
        r = roster()
        body = r.to_body()
        self.assertEqual(C.CertifiedRoster.from_body(json.loads(json.dumps(body))), r)
        self.assertEqual(r.signed_bytes(), C.TAG_ROSTER + C.canonical(body))
        self.assertEqual(r.digest(), hashlib.sha256(C.TAG_ROSTER + C.canonical(body)).hexdigest())
        self.assertNotEqual(r.digest(), hashlib.sha256(C.canonical(body)).hexdigest())
        self.assertEqual(body["format_version"], 1)
        self.assertEqual(sorted(body), ["domain", "epoch", "format_version", "kind", "quorum", "sig_policy",
                                        "validators"])

    def test_the_policy_field_is_mandatory_and_never_defaulted(self):
        body = roster().to_body()
        missing = {k: v for k, v in body.items() if k != "sig_policy"}
        self.assertCode("MISSING_POLICY", C.CertifiedRoster.from_body, missing)
        for empty in (None, ""):
            self.assertCode("MISSING_POLICY", C.CertifiedRoster.from_body, dict(body, sig_policy=empty))
        for unknown in ("WOVEN-ED25519-STRICT-2", "strict", 1, ["WOVEN-ED25519-STRICT-1"]):
            self.assertCode("UNKNOWN_POLICY", C.CertifiedRoster.from_body, dict(body, sig_policy=unknown))

    def test_unknown_fields_versions_and_kinds_are_refused(self):
        body = roster().to_body()
        self.assertCode("ROSTER_MALFORMED", C.CertifiedRoster.from_body, dict(body, extra=1))
        self.assertCode("FORMAT", C.CertifiedRoster.from_body, dict(body, format_version=2))
        self.assertCode("FORMAT", C.CertifiedRoster.from_body, dict(body, format_version=True))
        self.assertCode("ROSTER_MALFORMED", C.CertifiedRoster.from_body, dict(body, kind="epoch-change"))
        self.assertCode("ROSTER_MALFORMED", C.CertifiedRoster.from_body, dict(body, epoch=True))
        upper = dict(body, validators=[dict(v, key=v["key"].upper()) for v in body["validators"]])
        self.assertCode("ROSTER_MALFORMED", C.CertifiedRoster.from_body, upper)

    def test_the_quorum_is_explicit_and_must_equal_the_runner_rule(self):
        body = roster().to_body()
        self.assertEqual(body["quorum"], {"warp": 3, "weft": 3})
        self.assertCode("ROSTER_MALFORMED", C.CertifiedRoster.from_body, dict(body, quorum={"warp": 2, "weft": 3}))
        self.assertCode("ROSTER_MALFORMED", C.CertifiedRoster.from_body, dict(body, quorum={"warp": 3}))
        five = roster(warp=WARP + ("w5",), weft=WEFT + ("e5",))
        self.assertEqual((five.quorum_warp, five.quorum_weft), (M.Roster("d", 1, WARP + ("w5",), WEFT + ("e5",)).qw, 4))

    def test_membership_order_and_the_runner_projection_are_exact(self):
        r = roster(domain="woven.p5")
        rr = M.Roster("woven.p5", 1, WARP, WEFT)
        self.assertEqual(r.runner_dict(), rr.to_dict())
        self.assertEqual(r.warp + r.weft, rr.all_validators)
        body = r.to_body()
        swapped = dict(body, validators=body["validators"][4:] + body["validators"][:4])
        self.assertCode("ROSTER_MALFORMED", C.CertifiedRoster.from_body, swapped)
        dup = dict(body, validators=body["validators"] + [dict(body["validators"][0])])
        self.assertCode("ROSTER_MALFORMED", C.CertifiedRoster.from_body, dup)
        shared = dict(body, validators=[dict(v, key=body["validators"][0]["key"]) if i == 1 else v
                                        for i, v in enumerate(body["validators"])])
        self.assertCode("ROSTER_MALFORMED", C.CertifiedRoster.from_body, shared)
        bad_role = dict(body, validators=[dict(v, role="both") if i == 0 else v for i, v in enumerate(body["validators"])])
        self.assertCode("ROSTER_MALFORMED", C.CertifiedRoster.from_body, bad_role)

    def test_a_strict_roster_admits_only_strict_keys(self):
        self.assertEqual(C.strict_key_reason(mixed_order(pub("w1"))), spec.A_NOT_PRIME_ORDER)
        for bad, reason in ((IDENTITY_KEY, spec.A_IDENTITY), (mixed_order(pub("w1")), spec.A_NOT_PRIME_ORDER)):
            with self.subTest(reason=reason):
                with self.assertRaises(C.CertError) as cm:
                    roster(keys={"w1": bad})
                self.assertEqual(cm.exception.code, "KEY_NOT_ADMITTED")
                self.assertIn(reason, str(cm.exception))
                roster(policy=C.LEGACY, keys={"w1": bad})        # legacy: no strict admission

    def test_the_policy_is_bound_into_the_digest(self):
        self.assertNotEqual(roster(policy=C.STRICT).digest(), roster(policy=C.LEGACY).digest())


# ----------------------------------------------------------------------------- genesis

class Genesis(Code, unittest.TestCase):
    def chain(self, boot, r, fault=None):
        return C.CertifiedChain(boot, r, verify, fault=fault)

    def test_a_strict_genesis_from_its_bootstrap_is_admitted(self):
        r = roster()
        ch = self.chain(bootstrap(r), r)
        self.assertEqual((ch.genesis_epoch, ch.active_epoch, ch.policy_of(1)), (1, 1, C.STRICT))

    def test_the_bootstrap_pins_digest_domain_and_epoch(self):
        r = roster()
        self.assertCode("GENESIS_UNTRUSTED", self.chain, bootstrap(roster(keys={"w1": pub("w5")})), r)
        self.assertCode("GENESIS_UNTRUSTED", self.chain, C.TrustedBootstrap(r.domain, 2, r.digest(), C.STRICT, False, False), r)
        self.assertCode("GENESIS_UNTRUSTED", self.chain, C.TrustedBootstrap("woven-test.other", 1, r.digest(), C.STRICT, False, False), r)

    def test_the_genesis_policy_comes_from_the_bootstrap_not_the_roster(self):
        legacy = roster(policy=C.LEGACY)
        boot = C.TrustedBootstrap(legacy.domain, 1, legacy.digest(), C.STRICT, False, True)
        self.assertCode("CONFLICTING_POLICY", self.chain, boot, legacy)

    def test_the_bootstrap_policy_is_mandatory(self):
        body = bootstrap(roster()).to_body()
        self.assertEqual(C.TrustedBootstrap.from_body(body), bootstrap(roster()))
        self.assertCode("MISSING_POLICY", C.TrustedBootstrap.from_body, {k: v for k, v in body.items() if k != "genesis_policy"})
        self.assertCode("MISSING_POLICY", C.TrustedBootstrap.from_body, dict(body, genesis_policy=None))
        self.assertCode("UNKNOWN_POLICY", C.TrustedBootstrap.from_body, dict(body, genesis_policy="LEGACY"))
        for flag in ("historical_pre_m3", "allow_legacy_genesis"):
            self.assertCode("BOOTSTRAP_MALFORMED", C.TrustedBootstrap.from_body, {k: v for k, v in body.items() if k != flag})
            self.assertCode("BOOTSTRAP_MALFORMED", C.TrustedBootstrap.from_body, dict(body, **{flag: 0}))

    def test_a_legacy_genesis_is_forbidden_by_default(self):
        r = roster(policy=C.LEGACY)
        self.assertCode("LEGACY_GENESIS_FORBIDDEN", self.chain, bootstrap(r), r)

    def test_allow_legacy_genesis_is_honoured_only_in_a_harness_domain(self):
        r = roster(policy=C.LEGACY)
        self.assertEqual(self.chain(bootstrap(r, allow_legacy=True), r).policy_of(1), C.LEGACY)
        prod = roster(domain="woven.p5", policy=C.LEGACY)
        self.assertCode("LEGACY_GENESIS_FORBIDDEN", self.chain, bootstrap(prod, allow_legacy=True), prod)
        strict_prod = roster(domain="woven.p5")
        self.assertCode("LEGACY_GENESIS_FORBIDDEN", self.chain, bootstrap(strict_prod, allow_legacy=True), strict_prod)

    def p5_genesis(self) -> C.CertifiedRoster:
        kr = M.Ed25519Keyring(ALL)
        return C.CertifiedRoster.from_runner(M.Roster("woven.p5", 1, WARP, WEFT).to_dict(),
                                             {v: bytes.fromhex(kr.pub_hex(v)) for v in ALL}, C.LEGACY)

    def test_the_pinned_pre_m3_genesis_is_the_runner_p5_roster(self):
        g = self.p5_genesis()
        self.assertEqual(set(C.PRE_M3_GENESIS), {g.digest()})
        self.assertEqual(self.chain(bootstrap(g, historical=True), g).policy_of(1), C.LEGACY)

    def test_the_historical_flag_covers_only_the_pinned_genesis(self):
        other = roster(domain="woven.p5", policy=C.LEGACY, keys={"w1": pub("w5")})
        self.assertCode("LEGACY_GENESIS_FORBIDDEN", self.chain, bootstrap(other, historical=True), other)
        strict = roster()
        self.assertCode("BOOTSTRAP_MALFORMED", self.chain, bootstrap(strict, historical=True), strict)


# ----------------------------------------------------------------------------- epoch changes

class EpochChanges(Code, unittest.TestCase):
    def setUp(self):
        self.g_legacy = roster(policy=C.LEGACY)
        self.g_strict = roster()
        self.next_strict = roster(epoch=2, warp=("w1", "w2", "w3", "w5"), weft=("e1", "e2", "e3", "e5"))

    def legacy_chain(self, fault=None):
        return C.CertifiedChain(bootstrap(self.g_legacy, allow_legacy=True), self.g_legacy, verify, fault=fault)

    def strict_chain(self, fault=None):
        return C.CertifiedChain(bootstrap(self.g_strict), self.g_strict, verify, fault=fault)

    def test_legacy_to_strict_with_a_product_quorum(self):
        ch = self.legacy_chain()
        ch.apply(certificate(self.g_legacy, self.next_strict, ALL), self.next_strict)
        self.assertEqual((ch.active_epoch, ch.policy_of(1), ch.policy_of(2)), (2, C.LEGACY, C.STRICT))
        self.assertEqual(ch.roster(2), self.next_strict)

    def test_strict_to_strict(self):
        ch = self.strict_chain()
        ch.apply(certificate(self.g_strict, self.next_strict, ("w1", "w2", "w3", "e1", "e2", "e3")), self.next_strict)
        self.assertEqual(ch.policy_of(2), C.STRICT)

    def test_strict_to_legacy_is_refused(self):
        nxt = roster(epoch=2, policy=C.LEGACY)
        self.assertCode("DOWNGRADE", self.strict_chain().apply, certificate(self.g_strict, nxt, ALL), nxt)

    def test_the_certificate_is_verified_under_the_predecessor_policy(self):
        """w3's R = identity signature is valid under LEGACY-0 and invalid under STRICT-1. Without it the
        Warp axis has two of three."""
        signers = ("w1", "w2", "w3", "e1", "e2", "e3")
        ch = self.legacy_chain()
        ch.apply(certificate(self.g_legacy, self.next_strict, signers, bad=("w3",)), self.next_strict)
        self.assertEqual(ch.active_epoch, 2)
        cert = certificate(self.g_strict, self.next_strict, signers, bad=("w3",))
        self.assertCode("CERT_QUORUM", self.strict_chain().apply, cert, self.next_strict)

    def test_each_axis_needs_its_quorum_and_outsiders_do_not_count(self):
        ch = self.strict_chain()
        self.assertCode("CERT_QUORUM", ch.apply, certificate(self.g_strict, self.next_strict, WARP + ("e1", "e2")),
                        self.next_strict)
        self.assertCode("CERT_QUORUM", ch.apply,
                        certificate(self.g_strict, self.next_strict, ("w1", "w2", "w5", "e1", "e2", "e3")),
                        self.next_strict)
        self.assertEqual(ch.active_epoch, 1)

    def test_predecessor_successor_epoch_domain_and_purpose_are_bound(self):
        ch = self.strict_chain()
        other_prev = roster(keys={"w1": pub("w5")}, policy=C.STRICT)
        self.assertCode("PREDECESSOR_MISMATCH", ch.apply, certificate(other_prev, self.next_strict, ALL), self.next_strict)
        cert = certificate(self.g_strict, self.next_strict, ALL)
        alt = roster(epoch=2, warp=("w1", "w2", "w3", "w5"), weft=("e1", "e2", "e3", "e4"))
        self.assertCode("SUCCESSOR_MISMATCH", ch.apply, cert, alt)
        skip = roster(epoch=3)
        self.assertCode("EPOCH_NOT_SUCCESSOR", ch.apply, certificate(self.g_strict, skip, ALL), skip)
        moved = roster(domain="woven-test.moved", epoch=2)
        self.assertCode("DOMAIN_CHANGED", ch.apply, certificate(self.g_strict, moved, ALL), moved)
        body = cert.to_body()
        self.assertEqual(C.EpochChangeCertificate.from_body(json.loads(json.dumps(body))), cert)
        self.assertCode("PURPOSE", C.EpochChangeCertificate.from_body, dict(body, purpose="sign anything"))
        self.assertCode("CHANGE_MALFORMED", C.EpochChangeCertificate.from_body,
                        {k: v for k, v in body.items() if k != "authorization"})
        self.assertEqual(ch.active_epoch, 1)

    def test_signatures_over_the_untagged_body_do_not_count(self):
        change = C.EpochChange.between(self.g_strict, self.next_strict)
        untagged = C.canonical(change.body())
        cert = C.EpochChangeCertificate(change, tuple((v, corpus.sign(seed(v), untagged).hex()) for v in sorted(ALL)))
        self.assertCode("CERT_QUORUM", self.strict_chain().apply, cert, self.next_strict)

    def test_a_strict_successor_needs_strict_keys(self):
        bad = roster(epoch=2, warp=("w1", "w2", "w3", "w5"), weft=("e1", "e2", "e3", "e5"), policy=C.LEGACY,
                     keys={"w5": mixed_order(pub("w5"))})
        body = dict(bad.to_body(), sig_policy=C.STRICT)
        self.assertCode("KEY_NOT_ADMITTED", C.CertifiedRoster.from_body, body)

    def test_unknown_epochs_and_replays_are_refused(self):
        ch = self.strict_chain()
        self.assertCode("UNKNOWN_EPOCH", ch.policy_of, 2)
        self.assertCode("UNKNOWN_EPOCH", ch.roster, 0)
        cert = certificate(self.g_strict, self.next_strict, ALL)
        ch.apply(cert, self.next_strict)
        self.assertCode("PREDECESSOR_MISMATCH", ch.apply, cert, self.next_strict)

    def test_the_sidecar_form_rebuilds_the_same_chain(self):
        cert = certificate(self.g_legacy, self.next_strict, ALL)
        d = {"bootstrap": bootstrap(self.g_legacy, allow_legacy=True).to_body(), "genesis": self.g_legacy.to_body(),
             "changes": [{"certificate": cert.to_body(), "successor": self.next_strict.to_body()}]}
        ch = C.CertifiedChain.from_sidecar(json.loads(json.dumps(d)), verify)
        self.assertEqual((ch.epochs, ch.policy_of(2)), ((1, 2), C.STRICT))


# ----------------------------------------------------------------------------- planted faults

class PlantedFaults(Code, unittest.TestCase):
    """Each fault disables one guard; the scenario that guard refuses is accepted under it."""

    def scenario(self, fault: Optional[str], name: str) -> None:
        g_strict, g_legacy = roster(), roster(policy=C.LEGACY)
        nxt = roster(epoch=2, warp=("w1", "w2", "w3", "w5"), weft=("e1", "e2", "e3", "e5"))
        if name == "allow_downgrade":
            down = roster(epoch=2, policy=C.LEGACY)
            C.CertifiedChain(bootstrap(g_strict), g_strict, verify, fault=fault).apply(
                certificate(g_strict, down, ALL), down)
        elif name == "cert_under_successor_policy":
            # legacy predecessor, strict successor: the successor's (strict) policy rejects w3's R = identity
            ch = C.CertifiedChain(bootstrap(g_legacy, allow_legacy=True), g_legacy, verify, fault=fault)
            ch.apply(certificate(g_legacy, nxt, ("w1", "w2", "w3", "e1", "e2", "e3"), bad=("w3",)), nxt)
        elif name == "skip_predecessor_digest":
            other = roster(keys={"w1": pub("w5")})
            C.CertifiedChain(bootstrap(g_strict), g_strict, verify, fault=fault).apply(certificate(other, nxt, ALL), nxt)
        elif name == "genesis_policy_from_roster":
            C.CertifiedChain(C.TrustedBootstrap(g_legacy.domain, 1, g_legacy.digest(), C.STRICT, False, True),
                             g_legacy, verify, fault=fault)
        elif name == "legacy_genesis_unchecked":
            C.CertifiedChain(bootstrap(g_legacy), g_legacy, verify, fault=fault)
        else:
            raise AssertionError(name)

    EXPECTED = {"allow_downgrade": "DOWNGRADE", "cert_under_successor_policy": None,
                "skip_predecessor_digest": "PREDECESSOR_MISMATCH", "genesis_policy_from_roster": "CONFLICTING_POLICY",
                "legacy_genesis_unchecked": "LEGACY_GENESIS_FORBIDDEN"}

    def test_every_fault_is_listed(self):
        self.assertEqual(set(C.CHAIN_FAULTS), set(self.EXPECTED))

    def test_each_guard_refuses_and_its_fault_lets_the_scenario_through(self):
        for name, code in self.EXPECTED.items():
            with self.subTest(fault=name):
                if name == "cert_under_successor_policy":
                    # the design accepts (legacy predecessor); the fault wrongly refuses: the guard is the
                    # predecessor-policy rule, observable in the other direction
                    self.scenario(None, name)
                    self.assertCode("CERT_QUORUM", self.scenario, name, name)
                else:
                    self.assertCode(code, self.scenario, None, name)
                    self.scenario(name, name)


# ----------------------------------------------------------------------------- light client (modeled)

class LightClientModeled(Code, unittest.TestCase):
    """MODELED: no light client consumes certified rosters in the runner."""

    def setUp(self):
        g = roster(domain="woven-test.lc", policy=C.LEGACY)
        self.nxt = roster(domain="woven-test.lc", epoch=2, warp=("w1", "w2", "w3", "w5"), weft=("e1", "e2", "e3", "e5"))
        self.ch = C.CertifiedChain(bootstrap(g, allow_legacy=True), g, verify)
        self.ch.apply(certificate(g, self.nxt, ALL), self.nxt)

    def qc(self, epoch: int, signers: Sequence[str], bad: Iterable[str] = ()) -> dict:
        votes = []
        for v in signers:
            sv = M.SignedVote("woven-test.lc", epoch, 5, 0, "PRECOMMIT", "blk", v, "")
            sign = identity_r_signature if v in set(bad) else corpus.sign
            votes.append(M.SignedVote(**dict(sv.to_dict(), sig_hex=sign(seed(v), sv.body_bytes()).hex())))
        return M.QuorumCert("woven-test.lc", epoch, 5, 0, "PRECOMMIT", "blk", tuple(votes)).to_dict()

    def test_the_vote_body_is_the_runners(self):
        sv = M.SignedVote("d", 3, 4, 5, "PREVOTE", "v", "w1", "")
        self.assertEqual(C.vote_body("d", 3, 4, 5, "PREVOTE", "v", "w1"), sv.body_bytes())

    def test_commit_certificates_are_checked_under_their_epochs_policy(self):
        honest = ("w1", "w2", "w3", "e1", "e2", "e3")
        C.verify_commit_certificate(self.ch, self.qc(2, honest), verify)
        C.verify_commit_certificate(self.ch, self.qc(1, ("w1", "w2", "w3", "e1", "e2", "e3"), bad=("w3",)), verify)
        self.assertCode("QC_INVALID", C.verify_commit_certificate, self.ch, self.qc(2, honest, bad=("w3",)), verify)
        self.assertCode("QC_INVALID", C.verify_commit_certificate, self.ch, self.qc(2, ("w1", "w2", "e1", "e2", "e3")), verify)
        self.assertCode("UNKNOWN_EPOCH", C.verify_commit_certificate, self.ch, self.qc(3, honest), verify)
        dup = self.qc(2, honest)
        dup["votes"].append(dict(dup["votes"][0]))
        self.assertCode("QC_INVALID", C.verify_commit_certificate, self.ch, dup, verify)
        self.assertCode("QC_INVALID", C.verify_commit_certificate, self.ch, self.qc(2, ("w1", "w2", "w4", "e1", "e2", "e3")), verify)


# ----------------------------------------------------------------------------- configuration certificates

def endpoint(w: str, policy: str = C.STRICT, key: Optional[bytes] = None, g: Optional[int] = None) -> C.EndpointRecord:
    k = key if key is not None else corpus.public_key(hashlib.sha256(f"woven-p5-wit-ed25519:{w}".encode()).digest())
    return C.EndpointRecord(w, "127.0.0.1", 40000 + int(w[-1]), k.hex(), hashlib.sha256(w.encode()).hexdigest(), g, policy)


WITS = ("wit1", "wit2", "wit3", "wit4")


def manifest(policy: str = C.STRICT, eps: Optional[Sequence[C.EndpointRecord]] = None) -> C.WitnessClusterManifest:
    return C.WitnessClusterManifest("w1", 0, policy, tuple(eps if eps is not None else [endpoint(w, policy) for w in WITS]))


def seed_config(policy: str = C.STRICT, peers: Optional[Sequence[C.PeerRecord]] = None) -> C.SeedServiceConfig:
    if peers is None:
        peers = [C.PeerRecord(w, endpoint(w).ed25519_pub_hex, 0, policy) for w in WITS]
    return C.SeedServiceConfig("wit3", 0, policy, tuple(peers))


class ConfigCertificates(Code, unittest.TestCase):
    AUTH = C.research_authority_key()

    def test_the_research_authority_is_a_labelled_fixture(self):
        self.assertIn("NOT A TRUST ROOT", C.RESEARCH_CONFIG_AUTHORITY_LABEL)
        self.assertIsNone(C.strict_key_reason(self.AUTH))

    def test_a_signed_manifest_verifies_and_is_pinned_by_digest(self):
        man = manifest()
        env = C.sign_config(man, C.RESEARCH_CONFIG_AUTHORITY_SEED)
        got = C.verify_config(C.WitnessClusterManifest, json.loads(json.dumps(env)), self.AUTH, verify, man.digest())
        self.assertEqual(got, man)
        self.assertEqual(man.digest(), hashlib.sha256(C.TAG_MANIFEST + C.canonical(man.to_body())).hexdigest())
        self.assertCode("CONFIG_PIN", C.verify_config, C.WitnessClusterManifest, env, self.AUTH, verify, "0" * 64)
        self.assertCode("CONFIG_AUTHORITY", C.verify_config, C.WitnessClusterManifest, env, pub("w1"), verify, None)
        tampered = dict(env, body=dict(env["body"], generation=1))
        self.assertCode("CONFIG_SIGNATURE", C.verify_config, C.WitnessClusterManifest, tampered, self.AUTH, verify, None)
        self.assertCode("CONFIG_MALFORMED", C.verify_config, C.WitnessClusterManifest, dict(env, extra=1), self.AUTH, verify, None)

    def test_manifest_and_seed_signatures_are_domain_separated(self):
        env = C.sign_config(manifest(), C.RESEARCH_CONFIG_AUTHORITY_SEED)
        self.assertCode("CONFIG_SIGNATURE", C.verify_config, C.SeedServiceConfig, env, self.AUTH, verify, None)
        senv = C.sign_config(seed_config(), C.RESEARCH_CONFIG_AUTHORITY_SEED)
        self.assertEqual(C.verify_config(C.SeedServiceConfig, senv, self.AUTH, verify, None), seed_config())
        self.assertCode("CONFIG_SIGNATURE", C.verify_config, C.WitnessClusterManifest, senv, self.AUTH, verify, None)

    def test_the_authority_signature_is_verified_under_strict(self):
        man = manifest()
        env = {"body": man.to_body(), "authority_key": self.AUTH.hex(),
               "sig": identity_r_signature(C.RESEARCH_CONFIG_AUTHORITY_SEED, man.signed_bytes()).hex()}
        self.assertTrue(verify(C.LEGACY, self.AUTH, man.signed_bytes(), bytes.fromhex(env["sig"])))
        self.assertCode("CONFIG_SIGNATURE", C.verify_config, C.WitnessClusterManifest, env, self.AUTH, verify, None)

    def test_exactly_four_distinct_endpoints(self):
        eps = [endpoint(w) for w in WITS]
        for bad in (eps[:3], eps + [endpoint("wit5")], eps[:3] + [eps[0]],
                    eps[:3] + [C.EndpointRecord("wit4", "127.0.0.1", 1, eps[0].ed25519_pub_hex, "0" * 64, None, C.STRICT)]):
            with self.subTest(n=len(bad)):
                self.assertCode("CONFIG_MALFORMED", manifest(eps=bad).validate)

    def test_the_cluster_policy_is_uniform_and_mandatory(self):
        eps = [endpoint(w) for w in WITS]
        mixed = eps[:3] + [endpoint("wit4", C.LEGACY)]
        self.assertCode("MIXED_POLICY", manifest(eps=mixed).validate)
        self.assertCode("MIXED_POLICY", manifest(C.LEGACY, eps=eps).validate)
        body = manifest().to_body()
        body["endpoints"][2] = {k: v for k, v in body["endpoints"][2].items() if k != "sig_policy"}
        self.assertCode("MISSING_POLICY", C.WitnessClusterManifest.from_body, body)
        self.assertCode("MISSING_POLICY", C.WitnessClusterManifest.from_body,
                        {k: v for k, v in manifest().to_body().items() if k != "sig_policy"})

    def test_strict_witness_keys_need_strict_admission(self):
        bad = [endpoint(w) for w in WITS[:3]] + [endpoint("wit4", key=mixed_order(bytes.fromhex(endpoint("wit4").ed25519_pub_hex)))]
        self.assertCode("KEY_NOT_ADMITTED", manifest(eps=bad).validate)
        legacy = [C.EndpointRecord(**dict(e.__dict__, sig_policy=C.LEGACY)) for e in bad]
        manifest(C.LEGACY, eps=legacy).validate()

    def test_runner_projection_of_the_endpoints(self):
        man = manifest()
        eps = man.runner_endpoints()
        self.assertEqual([M.WitnessEndpoint(**e).witness_id for e in eps], list(WITS))
        self.assertTrue(man.matches_runner(eps))
        self.assertTrue(man.matches_runner([{k: v for k, v in e.items() if k != "anchor_generation"} for e in eps]))
        moved = [dict(e, port=e["port"] + 1) if i == 0 else e for i, e in enumerate(eps)]
        self.assertFalse(man.matches_runner(moved))
        self.assertFalse(man.matches_runner(eps[:3]))
        self.assertFalse(man.matches_runner(eps + [eps[0]]))

    def test_seed_config_peers(self):
        sc = seed_config()
        sc.validate()
        self.assertEqual(sorted(sc.runner_peers()), list(WITS))
        self.assertEqual(sc.runner_peers()["wit1"], {"pub": endpoint("wit1").ed25519_pub_hex, "g": 0})
        peers = list(sc.peers)
        self.assertCode("MIXED_POLICY", seed_config(peers=peers[:3] + [C.PeerRecord(**dict(peers[3].__dict__, sig_policy=C.LEGACY))]).validate)
        self.assertCode("CONFIG_MALFORMED", seed_config(peers=peers[:3]).validate)
        self.assertCode("CONFIG_MALFORMED",
                        C.SeedServiceConfig("wit9", 0, C.STRICT, tuple(peers)).validate)        # self not a peer
        self.assertCode("CONFIG_MALFORMED",
                        C.SeedServiceConfig("wit3", 1, C.STRICT, tuple(peers)).validate)        # own generation differs
        bad = peers[:3] + [C.PeerRecord("wit4", IDENTITY_KEY.hex(), 0, C.STRICT)]
        self.assertCode("KEY_NOT_ADMITTED", seed_config(peers=bad).validate)


if __name__ == "__main__":
    unittest.main(verbosity=2)

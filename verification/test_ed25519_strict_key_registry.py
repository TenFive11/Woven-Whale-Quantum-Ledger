#!/usr/bin/env python3
"""M3 key-policy binding (owner's final M3 ruling of 2026-12-06, decision 2, option (i)).

    python3 -I verification/test_ed25519_strict_key_registry.py      (stdlib only; never with -O)

What is tested (verification/ed25519_strict/key_registry.py, and its use by policy_node.py):

- The binding: Bind(K, P1) and Bind(K, P2) imply P1 = P2. K is a canonical fingerprint of the
  public key (its cofactor-cleared point, canonically encoded), so another encoding of the same
  point, or the same point plus a torsion component, is the same key.
- Refused: re-pinning in either direction, reuse of a retired key, a stale generation, a policy
  downgrade of a subject, two witnesses of one configuration with one key, unknown or missing
  policies, and a registry whose entries are unsigned, re-ordered or spliced.
- The node: its pinned configuration must be the subject's current admission in the registry, with
  no retired key; the registry may not be older than the pinned head or the node's high-water mark,
  nor a fork of either. The binding is recomputed from the signed entries on every start, so it
  survives the loss of every cache.
- Historical context: a key's policy is always unique; a protocol-2 receipt's generation is
  recovered only when the key served one generation, and is refused (AMBIGUOUS_GENERATION) when
  it served more.
- The registration domain (M3-AUTH-DOMAIN, controls DOM-01 to DOM-09): Bind(K, D1, P1) and
  Bind(K, D2, P2) imply D1 = D2 and P1 = P2 within one registry. A key bound in one deployment's
  domain is refused in another (DOMAIN_REBIND), whatever endpoint ids it is listed under, and a
  node finds its configuration's admission only in its own authenticated domain. The scope is one
  registry: one hash chain under the node's pin. Two separate registries, whether of two
  authorities or of one authority signing two chains, cannot enforce this (DOM-09 reproduces that
  limit).
- Every refusal code has a planted mutation (key_registry.MUTATIONS) that disables it at every site
  that raises it, detected here. A code raised at several sites has one case per site: each case is
  refused with that code without the mutation and accepted with it (`sites`).

Fixture level: entries are signed by the research configuration authority (NOT A TRUST ROOT).
"""
from __future__ import annotations

import atexit
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ed25519_strict import certified as C  # noqa: E402
from ed25519_strict import corpus, spec  # noqa: E402
from ed25519_strict import key_registry as R  # noqa: E402
from ed25519_strict import policy_node as PN  # noqa: E402
import test_ed25519_strict_policy_node as pnt  # noqa: E402  (fixtures only: its tests are not collected here)

SEED = C.RESEARCH_CONFIG_AUTHORITY_SEED
AUTH = C.research_authority_key()
WITS = ("wit1", "wit2", "wit3", "wit4")
VERIFY = pnt.ref_verify
# A point of order 8 (the torsion generator used by the corpus).
T8 = spec.decode_permissive(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
_TMP = tempfile.TemporaryDirectory(prefix="woven-key-registry-")
atexit.register(_TMP.cleanup)
# Two deployments' registration domains (M3-AUTH-DOMAIN). In a node, a domain is authenticated: the
# certified chain's domain for a validator, a pinned trust field for a witness.
DOM_A, DOM_B = "deployment-a.woven", "deployment-b.woven"


class Writer(R.RegistryWriter):
    """The research authority's writer, admitting into DOM_A unless told otherwise. The default is
    a fixture convenience: the module never defaults a domain."""

    def admit(self, cfg: Any, domain: str = DOM_A) -> int:  # type: ignore[override]
        return super().admit(cfg, domain)


def admit_body(seq: int, prev: str, cfg: Any, domain: str = DOM_A) -> Dict[str, Any]:
    return R.admit_body(seq, prev, cfg, domain)


def state_path() -> str:
    """A fresh high-water file path (the file does not exist yet)."""
    d = Path(tempfile.mkdtemp(dir=_TMP.name))
    return str(d / "high-water.json")


def kseed(name: str) -> bytes:
    return hashlib.sha256(f"woven-m3-registry-test:{name}".encode()).digest()


def kpub(name: str) -> str:
    return corpus.public_key(kseed(name)).hex()


def torsion_variant(key_hex: str) -> str:
    return spec.encode_point(spec.point_add(spec.decode_permissive(bytes.fromhex(key_hex)), T8)).hex()


def manifest(vid: str, generation: int, policy: str, keys: Optional[Dict[str, str]] = None) -> C.WitnessClusterManifest:
    keys = keys or {w: kpub(f"{w}-g{generation}") for w in WITS}
    recs = tuple(C.EndpointRecord(w, "127.0.0.1", 42000 + i, keys[w], hashlib.sha256(w.encode()).hexdigest(), None, policy)
                 for i, w in enumerate(WITS))
    return C.WitnessClusterManifest(vid, generation, policy, recs)


def seed_config(wid: str, generation: int, policy: str, keys: Dict[str, str]) -> C.SeedServiceConfig:
    return C.SeedServiceConfig(wid, generation, policy, tuple(C.PeerRecord(w, keys[w], generation if w == wid else 0, policy)
                                                             for w in WITS))


def writer(*configs: Any, mutation: Optional[str] = None) -> R.RegistryWriter:
    w = Writer(SEED, VERIFY, mutation=mutation)
    for cfg in configs:
        w.admit(cfg)
    return w


def code(fn: Callable[[], Any]) -> str:
    try:
        fn()
    except (R.RegistryError, C.CertError, PN.StartupError) as e:
        return e.code
    return "OK"


def forced_admit(envelopes: List[Dict[str, Any]], cfg: Any, **change: Any) -> List[Dict[str, Any]]:
    """`envelopes` plus a signed admission of `cfg` that the writer would have refused (so the
    node's own replay is what refuses it)."""
    seq, prev = R.next_link(envelopes)
    body = dict(admit_body(seq, prev, cfg), **change)
    return envelopes + [R.sign_entry(body, SEED)]


def admission(cfg: Any, envelopes: Sequence[Dict[str, Any]], pin: Optional[Dict[str, Any]] = None,
              path: Optional[str] = None, mutation: Optional[str] = None, domain: Optional[str] = None) -> R.KeyPolicyRegistry:
    domain = DOM_A if domain is None else domain
    pin = pin if pin is not None else R.head_pin(envelopes)
    return R.startup_admission(cfg, domain, list(envelopes), pin, AUTH, VERIFY, path or state_path(), mutation=mutation)


# ----------------------------------------------------------------------------- fingerprint

class Fingerprint(unittest.TestCase):
    def test_a_key_is_identified_up_to_encoding_and_torsion(self):
        k = kpub("fp")
        self.assertEqual(R.fingerprint(bytes.fromhex(k)), R.fingerprint(bytes.fromhex(torsion_variant(k))))
        self.assertNotEqual(R.fingerprint(bytes.fromhex(k)), R.fingerprint(bytes.fromhex(kpub("fp2"))))
        # A non-canonical encoding (y + p) of a point whose y is below 19.
        found = None
        for y in range(2, 19):
            for sign in (0, 1):
                x = spec.recover_x(y, sign)
                if x is not None and (x & 1) == sign:
                    found = (y, sign)
                    break
            if found:
                break
        self.assertIsNotNone(found, "a point with y < 19 exists")
        y, sign = found
        canonical = spec.raw_encoding(y, sign)
        non_canonical = spec.raw_encoding(y + spec.P, sign)
        self.assertNotEqual(canonical, non_canonical)
        self.assertEqual(R.fingerprint(canonical), R.fingerprint(non_canonical))

    def test_an_undecodable_key_cannot_be_bound(self):
        bad = next(bytes([i]) + bytes(31) for i in range(2, 256) if spec.decode_permissive(bytes([i]) + bytes(31)) is None)
        self.assertEqual(code(lambda: R.fingerprint(bad)), "KEY_UNDECODABLE")


# ----------------------------------------------------------------------------- the binding

class Binding(unittest.TestCase):
    def test_one_key_one_policy_in_both_directions(self):
        legacy = manifest("v1", 0, C.LEGACY)
        reuse = manifest("v1", 1, C.STRICT, {w: kpub(f"{w}-g0") for w in WITS})
        w = writer(legacy)
        self.assertEqual(code(lambda: w.admit(reuse)), "REPIN")
        self.assertEqual(code(lambda: admission(reuse, forced_admit(w.envelopes, reuse))), "REPIN")
        strict = manifest("v2", 0, C.STRICT)
        back = manifest("v3", 0, C.LEGACY, {w: kpub(f"{w}-g0") for w in WITS})
        w2 = writer(strict)
        self.assertEqual(code(lambda: w2.admit(back)), "REPIN")

    def test_the_migration_path_is_fresh_keys_at_a_new_generation(self):
        w = writer(manifest("v1", 0, C.LEGACY), manifest("v1", 1, C.STRICT))
        reg = w.registry()
        self.assertEqual(reg.policy_of(bytes.fromhex(kpub("wit1-g0"))), C.LEGACY)     # historical, kept
        self.assertEqual(reg.policy_of(bytes.fromhex(kpub("wit1-g1"))), C.STRICT)
        self.assertEqual(code(lambda: reg.policy_of(bytes.fromhex(kpub("never")))), "UNBOUND_KEY")

    def test_a_dry_run_applies_every_rule_and_keeps_nothing(self):
        reg = writer(manifest("v1", 0, C.LEGACY)).registry()
        before = reg.bindings()
        reg.check_admissible(manifest("v1", 1, C.STRICT), DOM_A)
        self.assertEqual(reg.bindings(), before)
        self.assertEqual(code(lambda: reg.check_admissible(manifest("v1", 1, C.STRICT, {w: kpub(f"{w}-g0") for w in WITS}), DOM_A)),
                         "REPIN")
        self.assertEqual(code(lambda: reg.check_admissible(manifest("v1", 0, C.LEGACY, {w: kpub(f"{w}-x") for w in WITS}), DOM_A)),
                         "STALE_GENERATION")

    def test_the_same_key_under_the_same_policy_may_serve_many_subjects(self):
        keys = {w: kpub(f"{w}-shared") for w in WITS}
        w = writer(manifest("v1", 0, C.STRICT, keys), manifest("v2", 0, C.STRICT, keys),
                   seed_config("wit1", 0, C.STRICT, keys))
        self.assertEqual(w.registry().head[0], 2)

    def test_a_torsion_variant_is_the_same_key(self):
        legacy_keys = {w: kpub(f"{w}-tv") for w in WITS}
        legacy_keys["wit2"] = torsion_variant(legacy_keys["wit2"])          # mixed order: LEGACY-0 admits it
        strict_keys = {w: kpub(f"{w}-tv-new") for w in WITS}
        strict_keys["wit2"] = kpub("wit2-tv")                               # its prime-order part: STRICT admits it
        w = writer(manifest("v1", 0, C.LEGACY, legacy_keys))
        self.assertEqual(code(lambda: w.admit(manifest("v1", 1, C.STRICT, strict_keys))), "REPIN")

    def test_two_witnesses_of_one_configuration_cannot_share_a_key(self):
        keys = {w: kpub(f"{w}-dup") for w in WITS}
        keys["wit3"] = torsion_variant(keys["wit2"])
        self.assertEqual(code(lambda: writer(manifest("v1", 0, C.LEGACY, keys))), "DUPLICATE_KEY")

    def test_a_retired_key_is_never_authorized_again_and_keeps_its_policy(self):
        w = writer(manifest("v1", 0, C.STRICT))
        w.retire([kpub("wit4-g0")])
        reg = w.registry()
        self.assertTrue(reg.is_retired(bytes.fromhex(kpub("wit4-g0"))))
        self.assertEqual(reg.policy_of(bytes.fromhex(kpub("wit4-g0"))), C.STRICT)
        keys = {wid: kpub(f"{wid}-g1") for wid in WITS}
        keys["wit4"] = kpub("wit4-g0")
        self.assertEqual(code(lambda: w.admit(manifest("v1", 1, C.STRICT, keys))), "RETIRED_KEY")
        self.assertEqual(code(lambda: w.admit(manifest("v9", 0, C.STRICT, keys))), "RETIRED_KEY")
        self.assertEqual(code(lambda: w.retire([kpub("wit4-g0")])), "ALREADY_RETIRED")
        self.assertEqual(code(lambda: w.retire([kpub("never")])), "UNKNOWN_KEY")

    def test_generations_only_grow_and_policies_never_fall(self):
        w = writer(manifest("v1", 1, C.STRICT))
        self.assertEqual(code(lambda: w.admit(manifest("v1", 1, C.STRICT, {x: kpub(f"{x}-other") for x in WITS}))),
                         "STALE_GENERATION")
        self.assertEqual(code(lambda: w.admit(manifest("v1", 0, C.STRICT, {x: kpub(f"{x}-older") for x in WITS}))),
                         "STALE_GENERATION")
        self.assertEqual(code(lambda: w.admit(manifest("v1", 2, C.LEGACY, {x: kpub(f"{x}-down") for x in WITS}))),
                         "DOWNGRADE")

    def test_the_policy_is_never_missing_unknown_or_defaulted(self):
        cfg = manifest("v1", 0, C.STRICT)
        for value, expected in ((None, "MISSING_POLICY"), ("", "MISSING_POLICY"), ("WOVEN-ED25519-STRICT-2", "UNKNOWN_POLICY")):
            with self.subTest(value=value):
                self.assertEqual(code(lambda: admission(cfg, forced_admit([], cfg, sig_policy=value))), expected)
        env = forced_admit([], cfg)
        body = {k: v for k, v in env[0]["body"].items() if k != "sig_policy"}
        self.assertEqual(code(lambda: admission(cfg, [R.sign_entry(body, SEED)])), "MISSING_POLICY")

    def test_strict_admission_applies_to_strict_entries(self):
        keys = {w: kpub(f"{w}-sa") for w in WITS}
        keys["wit1"] = torsion_variant(keys["wit1"])
        cfg = manifest("v1", 0, C.LEGACY, keys)
        self.assertEqual(code(lambda: admission(cfg, forced_admit([], cfg, sig_policy=C.STRICT))), "KEY_NOT_ADMITTED")

    def test_the_chain_is_signed_ordered_and_linked(self):
        cfgs = [manifest(f"v{i}", 0, C.STRICT, {w: kpub(f"{w}-c{i}") for w in WITS}) for i in range(3)]
        env = writer(*cfgs).envelopes
        tampered = json.loads(json.dumps(env))
        tampered[1]["body"]["generation"] = 7
        self.assertEqual(code(lambda: R.KeyPolicyRegistry.replay(tampered, AUTH, VERIFY)), "ENTRY_SIGNATURE")
        self.assertEqual(code(lambda: R.KeyPolicyRegistry.replay([env[0], env[2]], AUTH, VERIFY)), "ENTRY_SEQ")
        relinked = env[:2] + [R.sign_entry(dict(env[2]["body"], prev="ab" * 32), SEED)]
        self.assertEqual(code(lambda: R.KeyPolicyRegistry.replay(relinked, AUTH, VERIFY)), "ENTRY_PREV")
        self.assertEqual(code(lambda: R.KeyPolicyRegistry.replay(env, bytes.fromhex(kpub("other authority")), VERIFY)),
                         "ENTRY_AUTHORITY")
        extra = [dict(env[0], body=dict(env[0]["body"], note="x"))]
        self.assertEqual(code(lambda: R.KeyPolicyRegistry.replay(extra, AUTH, VERIFY)), "ENTRY_MALFORMED")
        self.assertEqual(R.KeyPolicyRegistry.replay(env, AUTH, VERIFY).head, (2, R.entry_digest(env[2]["body"])))

    def test_values_of_the_wrong_type_are_refused_with_a_stable_code(self):
        # Signed entries whose values have the wrong JSON type: refused, never an uncaught exception.
        env = writer(manifest("v1", 0, C.LEGACY)).envelopes
        prev = R.entry_digest(env[0]["body"])
        cfg = manifest("v2", 0, C.LEGACY, {w: kpub(f"{w}-type") for w in WITS})
        for change in ({"domain": []}, {"domain": None}, {"config_kind": []}, {"config_kind": {}}, {"subject": 7}, {"generation": "0"}, {"keys": {}},
                       {"keys": [[], [], [], []]}, {"config_digest": None}):
            with self.subTest(change=change):
                self.assertEqual(code(lambda: replay(forced_admit(env, cfg, **change))), "ENTRY_MALFORMED")
        for keys in ([{}], [["a"]], [None], "ab"):
            with self.subTest(retire=keys):
                bad = env + [R.sign_entry(dict(R.retire_body(1, prev, []), keys=keys), SEED)]
                self.assertEqual(code(lambda: replay(bad)), "ENTRY_MALFORMED")
        # And an empty retirement, which is well typed but names no key.
        empty = env + [R.sign_entry(R.retire_body(1, prev, []), SEED)]
        self.assertEqual(code(lambda: replay(empty)), "ENTRY_MALFORMED")
        self.assertEqual(code(lambda: replay(empty, "shape_unchecked")), "OK")


# ----------------------------------------------------------------------------- the node

class NodeAdmission(unittest.TestCase):
    def test_the_current_admission_starts_and_raises_the_high_water_mark(self):
        cfg = manifest("v1", 0, C.STRICT)
        env = writer(cfg).envelopes
        path = state_path()
        reg = admission(cfg, env, path=path)
        self.assertEqual(reg.policy_of(bytes.fromhex(kpub("wit1-g0"))), C.STRICT)
        stored = json.loads(Path(path).read_text(encoding="utf-8"))
        self.assertEqual((stored["seq"], stored["digest"]), reg.head)

    def test_an_entry_that_names_the_digest_but_describes_another_configuration_is_refused(self):
        # The authority signed an entry carrying this manifest's digest, but with other keys.
        cfg = manifest("v1", 0, C.STRICT)
        other = {w: kpub(f"{w}-mismatch") for w in WITS}
        env = forced_admit([], manifest("v1", 0, C.STRICT, other), config_digest=cfg.digest())
        self.assertEqual(code(lambda: admission(cfg, env)), "REGISTRY_MISMATCH")
        self.assertEqual(code(lambda: admission(cfg, writer(cfg).envelopes)), "OK")

    def test_an_unregistered_or_superseded_configuration_is_refused(self):
        cfg0, cfg1 = manifest("v1", 0, C.LEGACY), manifest("v1", 1, C.STRICT)
        env = writer(cfg0, cfg1).envelopes
        self.assertEqual(code(lambda: admission(manifest("v2", 0, C.STRICT), env)), "NOT_REGISTERED")
        self.assertEqual(code(lambda: admission(cfg0, env)), "STALE_CONFIG")
        self.assertEqual(admission(cfg1, env).head[0], 1)

    def test_a_configuration_with_a_key_retired_since_is_refused(self):
        cfg = manifest("v1", 0, C.STRICT)
        w = writer(cfg)
        w.retire([kpub("wit2-g0")])
        self.assertEqual(code(lambda: admission(cfg, w.envelopes)), "RETIRED_KEY")

    def test_the_registry_cannot_be_older_than_the_pin_or_fork_from_it(self):
        cfg = manifest("v1", 0, C.STRICT)
        w = writer(cfg, manifest("v2", 0, C.STRICT, {x: kpub(f"{x}-v2") for x in WITS}))
        pin = R.head_pin(w.envelopes)
        self.assertEqual(code(lambda: admission(cfg, w.envelopes[:1], pin)), "REGISTRY_ROLLBACK")
        fork = w.envelopes[:1] + [R.sign_entry(admit_body(1, R.entry_digest(w.envelopes[0]["body"]),
                                                            manifest("v3", 0, C.STRICT, {x: kpub(f"{x}-v3") for x in WITS})), SEED)]
        self.assertEqual(code(lambda: admission(cfg, fork, pin)), "REGISTRY_FORK")

    def test_the_high_water_mark_refuses_rollback_and_fork_after_a_start(self):
        cfg = manifest("v1", 0, C.STRICT)
        w = writer(cfg)
        early_pin = R.head_pin(w.envelopes)
        w.admit(manifest("v2", 0, C.STRICT, {x: kpub(f"{x}-hw") for x in WITS}))
        path = state_path()
        admission(cfg, w.envelopes, path=path)                                   # high-water: seq 1
        self.assertEqual(code(lambda: admission(cfg, w.envelopes[:1], early_pin, path)), "REGISTRY_ROLLBACK")
        fork = w.envelopes[:1] + [R.sign_entry(admit_body(1, R.entry_digest(w.envelopes[0]["body"]),
                                                            manifest("v3", 0, C.STRICT, {x: kpub(f"{x}-f") for x in WITS})), SEED)]
        self.assertEqual(code(lambda: admission(cfg, fork, early_pin, path)), "REGISTRY_FORK")

    def test_losing_every_cache_keeps_the_binding_and_the_pin_floor(self):
        cfg = manifest("v1", 0, C.STRICT)
        w = writer(manifest("v0", 0, C.LEGACY, {x: kpub(f"{x}-old") for x in WITS}), cfg)
        first = R.KeyPolicyRegistry.replay(w.envelopes, AUTH, VERIFY)
        again = R.KeyPolicyRegistry.replay(json.loads(json.dumps(w.envelopes)), AUTH, VERIFY)
        self.assertEqual(first.bindings(), again.bindings())
        pin = R.head_pin(w.envelopes)
        # A fresh, empty state (the cache and the high-water file lost): the pin still bounds rollback.
        self.assertEqual(code(lambda: admission(cfg, w.envelopes[:1], pin, state_path())), "REGISTRY_ROLLBACK")
        # A restart with the same inputs gives the same policy.
        path = state_path()
        a = admission(cfg, w.envelopes, pin, path)
        b = admission(cfg, w.envelopes, pin, path)
        self.assertEqual((a.policy_of(bytes.fromhex(kpub("wit1-g0"))), a.bindings()),
                         (b.policy_of(bytes.fromhex(kpub("wit1-g0"))), b.bindings()))

    def test_a_corrupt_state_file_fails_closed(self):
        cfg = manifest("v1", 0, C.STRICT)
        env = writer(cfg).envelopes
        path = state_path()
        Path(path).write_text("{not json", encoding="utf-8")
        self.assertEqual(code(lambda: admission(cfg, env, path=path)), "REGISTRY_STATE")
        self.assertEqual(code(lambda: R.startup_admission(cfg, DOM_A, env, R.head_pin(env), AUTH, VERIFY, None)), "REGISTRY_STATE")
        self.assertEqual(code(lambda: admission(cfg, env, {"seq": 0, "digest": "AB" * 32})), "PIN_MALFORMED")


# ----------------------------------------------------------------------------- historical context

class Historical(unittest.TestCase):
    def test_a_protocol_2_generation_is_recovered_only_when_unambiguous(self):
        keys = {w: kpub(f"{w}-h") for w in WITS}
        w = writer(manifest("v1", 0, C.LEGACY, keys))
        self.assertEqual(w.registry().protocol2_generation("v1", bytes.fromhex(keys["wit1"]), DOM_A), 0)
        w.admit(manifest("v1", 1, C.LEGACY, keys))                      # the same keys, the same policy, a new generation
        reg = w.registry()
        self.assertEqual(reg.policy_of(bytes.fromhex(keys["wit1"])), C.LEGACY)    # the policy stays unique
        self.assertEqual(code(lambda: reg.protocol2_generation("v1", bytes.fromhex(keys["wit1"]), DOM_A)), "AMBIGUOUS_GENERATION")
        self.assertEqual(code(lambda: reg.protocol2_generation("v2", bytes.fromhex(keys["wit1"]), DOM_A)), "UNBOUND_KEY")
        # Asked from another deployment, the key served no manifest there.
        self.assertEqual(code(lambda: reg.protocol2_generation("v1", bytes.fromhex(keys["wit1"]), DOM_B)), "UNBOUND_KEY")


# ----------------------------------------------------------------------------- registration domain (M3-AUTH-DOMAIN)

def domain_keys(tag: str) -> Dict[str, str]:
    """Witness keys for one deployment: wit1..wit4 -> public key of kseed(f"{w}-{tag}")."""
    return {w: kpub(f"{w}-{tag}") for w in WITS}


def renamed_manifest(vid: str, generation: int, policy: str, keys: Sequence[str]) -> C.WitnessClusterManifest:
    """A manifest whose endpoints have other witness ids, hosts, ports and certificates (DOM-05)."""
    recs = tuple(C.EndpointRecord(f"witB{i + 1}", f"10.9.0.{i + 1}", 43000 + i, k, hashlib.sha256(f"B{i}".encode()).hexdigest(),
                                  None, policy) for i, k in enumerate(keys))
    return C.WitnessClusterManifest(vid, generation, policy, recs)


def registration_receipt(seed_name: str, witness_id: str, validator: str) -> bytes:
    """A witness's protocol-2 bootstrap registration receipt (runner change 30), signed by the
    pinned runner's own code: state (height 0, seq 0, rounds -1, lock Nil) under
    registration_digest(validator). Its signed bytes name no domain."""
    state = (0, 0, -1, -1, "Nil", pnt.M.registration_digest(validator))
    return json.dumps(pnt.M.sign_witness_receipt(kseed(seed_name), witness_id, validator, state)).encode()


def receipt_accepted(cfg: C.WitnessClusterManifest, witness_id: str, raw: bytes) -> bool:
    """Whether the pinned runner's own receipt check accepts `raw` from `witness_id` of `cfg`."""
    rec = cfg.endpoint(witness_id)
    assert rec is not None, witness_id
    return pnt.M.parse_witness_reply(raw, pnt.M.WitnessEndpoint(**rec.runner_dict()), True) is not None


class RegistrationDomain(unittest.TestCase):
    """Bind(K, D1, P1) and Bind(K, D2, P2) imply D1 = D2 and P1 = P2, within one registry (the
    owner's M3 final candidate review of 2026-12-07, M3-AUTH-DOMAIN, controls DOM-01 to DOM-09)."""

    def setUp(self):
        self.keys_a = domain_keys("domA")
        self.cfg_a = manifest("v1", 0, C.STRICT, self.keys_a)
        self.k1 = bytes.fromhex(self.keys_a["wit1"])

    def test_dom01_a_fresh_key_is_accepted_in_its_certified_domain(self):
        w = writer(self.cfg_a)
        reg = admission(self.cfg_a, w.envelopes, domain=DOM_A)
        self.assertEqual((reg.domain_of(self.k1), reg.policy_of(self.k1)), (DOM_A, C.STRICT))
        self.assertTrue(receipt_accepted(self.cfg_a, "wit1", registration_receipt("wit1-domA", "wit1", "v1")))

    def test_dom02_an_exact_re_registration_in_the_same_context_is_idempotent(self):
        w = writer(self.cfg_a)
        before = json.loads(json.dumps(w.envelopes))
        self.assertEqual(w.admit(self.cfg_a, DOM_A), 0)                  # the authority: the same entry, nothing appended
        self.assertEqual(w.envelopes, before)
        path = state_path()
        first = admission(self.cfg_a, w.envelopes, path=path)
        mark = Path(path).read_text(encoding="utf-8")
        again = admission(self.cfg_a, json.loads(json.dumps(w.envelopes)), path=path)   # the node: the same start
        self.assertEqual((first.head, first.bindings()), (again.head, again.bindings()))
        self.assertEqual(Path(path).read_text(encoding="utf-8"), mark)
        raw = registration_receipt("wit1-domA", "wit1", "v1")
        self.assertEqual([receipt_accepted(self.cfg_a, "wit1", raw) for _ in range(2)], [True, True])
        # Idempotence is the authority's and the node's: a chain never carries the admission twice.
        self.assertEqual(code(lambda: replay(forced_admit(w.envelopes, self.cfg_a))), "STALE_GENERATION")

    def test_dom03_the_same_key_in_another_domain_is_refused(self):
        w = writer(self.cfg_a)
        self.assertEqual(code(lambda: w.admit(self.cfg_a, DOM_B)), "DOMAIN_REBIND")          # the same manifest
        one = dict(domain_keys("domB"), wit3=self.keys_a["wit3"])                            # one key reused
        cfg_b = manifest("v1", 0, C.STRICT, one)
        self.assertEqual(code(lambda: w.admit(cfg_b, DOM_B)), "DOMAIN_REBIND")
        self.assertEqual(code(lambda: w.admit(seed_config("wit3", 0, C.STRICT, one), DOM_B)), "DOMAIN_REBIND")
        # A node replays what the authority would not have signed.
        env = forced_admit(w.envelopes, cfg_b, domain=DOM_B)
        self.assertEqual(code(lambda: admission(cfg_b, env, domain=DOM_B)), "DOMAIN_REBIND")
        # Fresh keys in B are admitted, and both deployments start.
        fresh = manifest("v1", 0, C.STRICT, domain_keys("domB"))
        w.admit(fresh, DOM_B)
        self.assertEqual(code(lambda: admission(fresh, w.envelopes, domain=DOM_B)), "OK")
        self.assertEqual(code(lambda: admission(self.cfg_a, w.envelopes, domain=DOM_A)), "OK")
        # A node checks its configuration's admission in its own domain only.
        self.assertEqual(code(lambda: admission(self.cfg_a, w.envelopes, domain=DOM_B)), "NOT_REGISTERED")
        for bad in ("", None, 7, ["deployment-a.woven"]):
            with self.subTest(domain=bad):
                self.assertEqual(code(lambda: R.startup_admission(self.cfg_a, bad, list(w.envelopes), R.head_pin(w.envelopes),
                                                                  AUTH, VERIFY, state_path())), "NOT_REGISTERED")

    def test_dom04_the_same_key_under_another_policy_is_refused(self):
        w = writer(self.cfg_a)
        legacy = manifest("v2", 0, C.LEGACY, self.keys_a)
        self.assertEqual(code(lambda: w.admit(legacy, DOM_A)), "REPIN")                     # same domain
        self.assertEqual(code(lambda: w.admit(legacy, DOM_B)), "DOMAIN_REBIND")             # and another domain

    def test_dom05_a_renamed_endpoint_does_not_hide_a_reused_key(self):
        w = writer(self.cfg_a)
        renamed = renamed_manifest("v7", 0, C.STRICT, [self.keys_a[x] for x in WITS])
        self.assertEqual(code(lambda: w.admit(renamed, DOM_B)), "DOMAIN_REBIND")
        # The same point plus a torsion component (LEGACY-0 admits it): the same key.
        keys = list(domain_keys("domB-tv").values())
        keys[0] = torsion_variant(self.keys_a["wit1"])
        self.assertEqual(code(lambda: w.admit(renamed_manifest("v7", 0, C.LEGACY, keys), DOM_B)), "DOMAIN_REBIND")

    def test_dom06_restoring_an_older_registry_cannot_reassign_a_key(self):
        w = writer(self.cfg_a, manifest("v2", 0, C.STRICT, domain_keys("domA-2")))
        pin = R.head_pin(w.envelopes)
        path_a = state_path()
        admission(self.cfg_a, w.envelopes, pin, path_a, domain=DOM_A)                  # A's node: high-water at 1
        # The authority restored from a backup taken before entry 0, then the key admitted to B.
        restored = writer()
        cfg_b = renamed_manifest("v1", 0, C.STRICT, [self.keys_a[x] for x in WITS])
        restored.admit(cfg_b, DOM_B)
        restored.admit(manifest("v9", 0, C.STRICT, domain_keys("domB-9")), DOM_B)
        # Against the published pin, or A's high-water mark, the restored registry is a fork.
        self.assertEqual(code(lambda: admission(cfg_b, restored.envelopes, pin, domain=DOM_B)), "REGISTRY_FORK")
        self.assertEqual(code(lambda: admission(self.cfg_a, restored.envelopes, R.head_pin(restored.envelopes), path_a,
                                                domain=DOM_A)), "REGISTRY_FORK")
        # Limit (Assumption A and authority non-equivocation, both Open): a node whose trusted pin
        # and high-water file were rolled back together accepts the restored registry.
        self.assertEqual(code(lambda: admission(cfg_b, restored.envelopes, R.head_pin(restored.envelopes),
                                                domain=DOM_B)), "OK")

    def test_dom07_a_registration_receipt_from_another_deployment_is_refused(self):
        w = writer(self.cfg_a)
        raw = registration_receipt("wit1-domA", "wit1", "v1")                  # signed in deployment A
        self.assertTrue(receipt_accepted(self.cfg_a, "wit1", raw))
        reuse = manifest("v1", 0, C.STRICT, self.keys_a)
        self.assertEqual(code(lambda: w.admit(reuse, DOM_B)), "DOMAIN_REBIND")   # B cannot pin A's keys
        fresh = manifest("v1", 0, C.STRICT, domain_keys("domB"))
        w.admit(fresh, DOM_B)
        admission(fresh, w.envelopes, domain=DOM_B)
        self.assertFalse(receipt_accepted(fresh, "wit1", raw))                  # so A's receipt verifies under no B key
        # Without the guard (DOM-08), B pins A's key and A's receipt verifies in B.
        planted = Writer(SEED, VERIFY, mutation="domain_rebind_allowed")
        planted.admit(self.cfg_a, DOM_A)
        planted.admit(reuse, DOM_B)
        admission(reuse, planted.envelopes, domain=DOM_B, mutation="domain_rebind_allowed")
        self.assertTrue(receipt_accepted(reuse, "wit1", raw))

    def test_dom08_removing_the_domain_guard_is_detected(self):
        self.assertFalse(breach(None, "domain_rebind_allowed"))
        self.assertTrue(breach("domain_rebind_allowed", "domain_rebind_allowed"))

    def test_dom09_independent_registries_cannot_enforce_uniqueness_LIMITATION(self):
        """Reproduces the limit: two separate registries each bind the key in their own domain, both
        nodes start, and A's receipt verifies in B. It holds for two authorities and for one authority
        signing two chains. Separate registries are not a global uniqueness property; the binding's
        scope is one registry (one hash chain under the node's pin), and this module claims no more."""
        wa = writer(self.cfg_a)
        seed_b = kseed("independent configuration authority B")
        wb = Writer(seed_b, VERIFY)
        reuse = manifest("v1", 0, C.STRICT, self.keys_a)
        self.assertEqual(wb.admit(reuse, DOM_B), 0)
        reg_a = admission(self.cfg_a, wa.envelopes, domain=DOM_A)
        reg_b = R.startup_admission(reuse, DOM_B, list(wb.envelopes), R.head_pin(wb.envelopes), corpus.public_key(seed_b),
                                    VERIFY, state_path())
        self.assertEqual((reg_a.domain_of(self.k1), reg_b.domain_of(self.k1)), (DOM_A, DOM_B))
        self.assertTrue(receipt_accepted(reuse, "wit1", registration_receipt("wit1-domA", "wit1", "v1")))
        # A node that pins authority A refuses B's registry (ENTRY_AUTHORITY)...
        self.assertEqual(code(lambda: R.startup_admission(reuse, DOM_B, list(wb.envelopes), R.head_pin(wb.envelopes), AUTH,
                                                         VERIFY, state_path())), "ENTRY_AUTHORITY")
        # ...but one authority signing a second chain is the same limit: the authority is not the scope.
        second = writer()
        self.assertEqual(second.admit(reuse, DOM_B), 0)
        reg_b2 = admission(reuse, second.envelopes, domain=DOM_B)
        self.assertEqual((reg_a.domain_of(self.k1), reg_b2.domain_of(self.k1)), (DOM_A, DOM_B))


# ----------------------------------------------------------------------------- the policy node

class PolicyNodeIntegration(unittest.TestCase):
    def setUp(self):
        self.eps = pnt.endpoints()
        self.cfg = pnt.validator_cfg("w1", pnt.TEN, {1: pnt.R_E1.to_dict(), 2: pnt.R_E2.to_dict()}, self.eps)
        self.man = pnt.manifest_for("w1", self.eps, C.STRICT)

    def start(self, sidecar: Dict[str, Any], registry_state: Optional[str] = "fresh", **kw: Any) -> PN.PolicyNode:
        path = state_path() if registry_state == "fresh" else registry_state
        return PN.startup_validator(pnt.M, self.cfg, sidecar, binary=pnt.binary(), log=pnt.Rows().append,
                                    registry_state=path, **kw)

    def test_a_registered_manifest_starts_and_the_node_keeps_the_registry(self):
        node = self.start(pnt.validator_sidecar(pnt.cutover_chain(), self.man))
        self.assertEqual(node.registry.policy_of(bytes.fromhex(pnt.wpub("wit1"))), C.STRICT)

    def test_the_registry_is_mandatory(self):
        other = writer(manifest("w9", 0, C.STRICT)).envelopes
        sc = pnt.validator_sidecar(pnt.cutover_chain(), self.man)
        sc_other = dict(sc, registry=other, trust=dict(sc["trust"], registry_head=R.head_pin(other)))
        self.assertEqual(code(lambda: self.start(sc_other)), "NOT_REGISTERED")
        self.assertEqual(code(lambda: self.start(sc, registry_state=None)), "REGISTRY_STATE")
        no_registry = {k: v for k, v in sc.items() if k != "registry"}
        self.assertEqual(code(lambda: self.start(no_registry)), "SIDECAR_MALFORMED")
        self.assertEqual(code(lambda: self.start(dict(sc, format="woven-m3/policy-node-sidecar/v1"))), "SIDECAR_MALFORMED")

    def test_a_witness_seed_config_must_be_registered_too(self):
        with tempfile.TemporaryDirectory() as td:
            peers = {w: {"pub": pnt.wpub(w), "g": 0} for w in WITS}
            pp = Path(td) / "peers.json"
            pp.write_text(json.dumps(peers), encoding="utf-8")
            cfg = {"witness_id": "wit3", "seed_hex": pnt.wseed("wit3").hex(), "anchor_path": str(Path(td) / "a"),
                   "anchor_generation": 0, "peers_path": str(pp)}
            sc = pnt.seed_config_for("wit3", 0, peers, C.STRICT)
            side = pnt.witness_sidecar(sc)
            node = PN.startup_witness(pnt.M, cfg, side, binary=pnt.binary(), log=pnt.Rows().append, registry_state=state_path())
            self.assertEqual(node.registry.policy_of(bytes.fromhex(pnt.wpub("wit1"))), C.STRICT)
            legacy_first = writer(pnt.manifest_for("w1", pnt.endpoints(), C.LEGACY)).envelopes
            env = forced_admit(legacy_first, sc)
            bad = dict(side, registry=env, trust=dict(side["trust"], registry_head=R.head_pin(env)))
            self.assertEqual(code(lambda: PN.startup_witness(pnt.M, cfg, bad, binary=pnt.binary(), log=pnt.Rows().append,
                                                             registry_state=state_path())), "REPIN")

    def test_a_validator_checks_the_admission_in_its_certified_chain_domain(self):
        chain = pnt.cutover_chain()
        self.assertEqual(chain["bootstrap"]["domain"], pnt.P5_DOMAIN)              # the certified chain's domain
        elsewhere = pnt.registry_with(self.man, domain="woven.other")
        self.assertEqual(code(lambda: self.start(pnt.validator_sidecar(chain, self.man, elsewhere))), "NOT_REGISTERED")
        self.assertEqual(code(lambda: self.start(pnt.validator_sidecar(chain, self.man))), "OK")

    def test_a_validator_uses_its_own_chain_domain_not_a_fixed_one(self):
        # A chain certified in another domain: the admission must be in that domain, not woven.p5.
        roster = pnt.M.Roster("woven-test.alt", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
        g = pnt.certified(roster, C.STRICT, pnt.EIGHT)
        chain = pnt.chain_parts(g, C.TrustedBootstrap("woven-test.alt", 1, g.digest(), C.STRICT, False, False))
        cfg = pnt.validator_cfg("w1", pnt.TEN, {1: roster.to_dict()}, self.eps)

        def start(registry: R.RegistryWriter) -> str:
            return code(lambda: PN.startup_validator(pnt.M, cfg, pnt.validator_sidecar(chain, self.man, registry),
                                                     binary=pnt.binary(), log=pnt.Rows().append, registry_state=state_path()))
        self.assertEqual(start(pnt.registry_with(self.man, domain="woven-test.alt")), "OK")
        self.assertEqual(start(pnt.registry_with(self.man)), "NOT_REGISTERED")              # admitted in woven.p5 only

    def test_a_witness_checks_the_admission_in_its_pinned_domain(self):
        with tempfile.TemporaryDirectory() as td:
            peers = {w: {"pub": pnt.wpub(w), "g": 0} for w in WITS}
            pp = Path(td) / "peers.json"
            pp.write_text(json.dumps(peers), encoding="utf-8")
            cfg = {"witness_id": "wit3", "seed_hex": pnt.wseed("wit3").hex(), "anchor_path": str(Path(td) / "a"),
                   "anchor_generation": 0, "peers_path": str(pp)}
            sc = pnt.seed_config_for("wit3", 0, peers, C.STRICT)

            def start(side: Dict[str, Any]) -> str:
                return code(lambda: PN.startup_witness(pnt.M, cfg, side, binary=pnt.binary(), log=pnt.Rows().append,
                                                       registry_state=state_path()))
            side = pnt.witness_sidecar(sc)
            self.assertEqual(side["trust"]["domain"], pnt.P5_DOMAIN)
            self.assertEqual(start(side), "OK")
            self.assertEqual(start(dict(side, trust=dict(side["trust"], domain="woven.other"))), "NOT_REGISTERED")
            for bad in (None, "", 7):
                with self.subTest(domain=bad):
                    self.assertEqual(start(dict(side, trust=dict(side["trust"], domain=bad))), "SIDECAR_MALFORMED")
            no_domain = dict(side, trust={k: v for k, v in side["trust"].items() if k != "domain"})
            self.assertEqual(start(no_domain), "SIDECAR_MALFORMED")
            # A witness without an anchor has no configuration, registry or domain.
            plain = pnt.witness_sidecar(None)
            self.assertIsNone(plain["trust"]["domain"])
            unanchored = {"witness_id": "wit3", "seed_hex": pnt.wseed("wit3").hex()}
            self.assertEqual(code(lambda: PN.startup_witness(pnt.M, unanchored, dict(plain, trust=dict(plain["trust"], domain=pnt.P5_DOMAIN)),
                                                             binary=pnt.binary(), log=pnt.Rows().append)), "SIDECAR_MALFORMED")

    def test_the_cli_refuses_an_unregistered_manifest_with_exit_status_3(self):
        with tempfile.TemporaryDirectory() as td:
            other = writer(manifest("w9", 0, C.STRICT)).envelopes
            sc = pnt.validator_sidecar(pnt.cutover_chain(), self.man)
            sc = dict(sc, registry=other, trust=dict(sc["trust"], registry_head=R.head_pin(other)))
            cp, sp, lp = Path(td) / "cfg.json", Path(td) / "side.json", Path(td) / "log.jsonl"
            cp.write_text(json.dumps(self.cfg), encoding="utf-8")
            sp.write_text(json.dumps(sc), encoding="utf-8")
            r = subprocess.run([sys.executable, "-I", str(pnt.NODE), "--role", "validator", "--cfg", str(cp), "--sidecar", str(sp),
                                "--bin", pnt.binary(), "--log", str(lp), "--registry-state", str(Path(td) / "hw.json")],
                               capture_output=True, text=True, timeout=120, check=False)
            self.assertEqual(r.returncode, PN.EXIT_REFUSED, r.stderr[-2000:])
            self.assertEqual(json.loads(lp.read_text(encoding="utf-8").splitlines()[-1])["code"], "NOT_REGISTERED")


# ----------------------------------------------------------------------------- mutations

def breach(mutation: Optional[str], name: str) -> bool:
    """True if the property the check `name` protects is breached with `mutation` planted."""
    legacy0 = manifest("v1", 0, C.LEGACY)
    if name == "repin_allowed":
        reuse = manifest("v1", 1, C.STRICT, {w: kpub(f"{w}-g0") for w in WITS})
        env = forced_admit(writer(legacy0).envelopes, reuse)
        return code(lambda: admission(reuse, env, mutation=mutation)) == "OK"
    if name == "domain_rebind_allowed":
        # DOM-08: a key bound in DOM_A, admitted again in DOM_B by a signed entry.
        keys = {w: kpub(f"{w}-rebind") for w in WITS}
        cfg_b = manifest("v1", 0, C.STRICT, keys)
        env = forced_admit(writer(manifest("v1", 0, C.STRICT, keys)).envelopes, cfg_b, domain=DOM_B)
        return sites(mutation, "DOMAIN_REBIND", [lambda: admission(cfg_b, env, domain=DOM_B, mutation=mutation)],
                     [f"bound to domain {DOM_A!r}"])
    if name == "raw_key_binding":
        lk = {w: kpub(f"{w}-raw") for w in WITS}
        lk["wit2"] = torsion_variant(lk["wit2"])
        sk = {w: kpub(f"{w}-raw-new") for w in WITS}
        sk["wit2"] = kpub("wit2-raw")
        strict = manifest("v1", 1, C.STRICT, sk)
        env = forced_admit(writer(manifest("v1", 0, C.LEGACY, lk)).envelopes, strict)
        return code(lambda: admission(strict, env, mutation=mutation)) == "OK"
    if name == "retired_reuse_allowed":
        w = writer(manifest("v1", 0, C.STRICT))
        w.retire([kpub("wit4-g0")])
        keys = {x: kpub(f"{x}-g1") for x in WITS}
        keys["wit4"] = kpub("wit4-g0")
        cfg = manifest("v1", 1, C.STRICT, keys)
        # The replay rule alone: a node's startup also refuses the retired key (retired_config_allowed).
        return code(lambda: R.KeyPolicyRegistry.replay(forced_admit(w.envelopes, cfg), AUTH, VERIFY, mutation=mutation)) == "OK"
    if name == "stale_generation_allowed":
        w = writer(manifest("v1", 1, C.STRICT))
        cfg = manifest("v1", 0, C.STRICT, {x: kpub(f"{x}-older") for x in WITS})
        return code(lambda: admission(cfg, forced_admit(w.envelopes, cfg), mutation=mutation)) == "OK"
    if name == "downgrade_allowed":
        w = writer(manifest("v1", 0, C.STRICT))
        cfg = manifest("v1", 1, C.LEGACY, {x: kpub(f"{x}-down") for x in WITS})
        return code(lambda: admission(cfg, forced_admit(w.envelopes, cfg), mutation=mutation)) == "OK"
    if name == "duplicate_key_allowed":
        keys = {w: kpub(f"{w}-dup") for w in WITS}
        keys["wit3"] = torsion_variant(keys["wit2"])
        cfg = manifest("v1", 0, C.LEGACY, keys)
        return code(lambda: admission(cfg, forced_admit([], cfg), mutation=mutation)) == "OK"
    if name == "skip_entry_signature":
        cfg = manifest("v1", 1, C.STRICT)
        env = json.loads(json.dumps(writer(legacy0).envelopes))
        forged = admit_body(1, R.entry_digest(env[0]["body"]), cfg)
        env.append({"body": forged, "authority_key": AUTH.hex(), "sig": "00" * 64})
        return code(lambda: admission(cfg, env, mutation=mutation)) == "OK"
    if name == "skip_chain_link":
        cfg = manifest("v1", 1, C.STRICT)
        env = writer(legacy0).envelopes + [R.sign_entry(admit_body(1, "ab" * 32, cfg), SEED)]
        return code(lambda: admission(cfg, env, mutation=mutation)) == "OK"
    if name == "skip_registration":
        cfg = manifest("v2", 0, C.STRICT)
        env = writer(legacy0).envelopes
        return code(lambda: admission(cfg, env, mutation=mutation)) == "OK"
    if name == "stale_config_allowed":
        env = writer(legacy0, manifest("v1", 1, C.STRICT)).envelopes
        return code(lambda: admission(legacy0, env, mutation=mutation)) == "OK"
    if name == "retired_config_allowed":
        cfg = manifest("v1", 0, C.STRICT)
        w = writer(cfg)
        w.retire([kpub("wit2-g0")])
        return code(lambda: admission(cfg, w.envelopes, mutation=mutation)) == "OK"
    if name == "skip_head_pin":
        cfg = manifest("v1", 0, C.STRICT)
        w = writer(cfg)
        w.retire([kpub("wit2-g0")])
        return code(lambda: admission(cfg, w.envelopes[:1], R.head_pin(w.envelopes), mutation=mutation)) == "OK"
    if name == "skip_high_water":
        cfg = manifest("v1", 0, C.STRICT)
        w = writer(cfg)
        early = R.head_pin(w.envelopes)
        w.admit(manifest("v2", 0, C.STRICT, {x: kpub(f"{x}-hw2") for x in WITS}))
        path = state_path()
        admission(cfg, w.envelopes, path=path)
        return code(lambda: admission(cfg, w.envelopes[:1], early, path, mutation=mutation)) == "OK"
    if name == "ambiguous_generation_resolved":
        keys = {w: kpub(f"{w}-amb") for w in WITS}
        w = writer(manifest("v1", 0, C.LEGACY, keys), manifest("v1", 1, C.LEGACY, keys))
        reg = R.KeyPolicyRegistry.replay(w.envelopes, AUTH, VERIFY, mutation=mutation)
        return code(lambda: reg.protocol2_generation("v1", bytes.fromhex(keys["wit1"]), DOM_A)) == "OK"
    if name == "policy_defaulted":
        # Signed admissions with a null policy, a policy no node knows, and no policy field at all.
        base = writer(legacy0).envelopes
        cfg = manifest("v1", 1, C.STRICT, {x: kpub(f"{x}-nopol") for x in WITS})
        absent = {k: v for k, v in admit_body(*R.next_link(base), cfg).items() if k != "sig_policy"}
        return sites(mutation, ["MISSING_POLICY", "UNKNOWN_POLICY", "MISSING_POLICY"], [
            lambda: replay(forced_admit(base, cfg, sig_policy=None), mutation),               # _policy: null
            lambda: replay(forced_admit(base, cfg, sig_policy="WOVEN-ED25519-FUTURE-9"), mutation),  # _policy: unknown
            lambda: replay(base + [R.sign_entry(absent, SEED)], mutation),                    # _exact: absent
        ], ["None", "FUTURE-9", "sig_policy absent"])
    if name == "skip_fork_check":
        # Two registries of the same length that differ at entry 1: the pin names the other one.
        cfg = manifest("v1", 0, C.STRICT)
        pinned = writer(cfg, manifest("v2", 0, C.STRICT, {x: kpub(f"{x}-forka") for x in WITS}))
        shown = writer(cfg, manifest("v2", 0, C.STRICT, {x: kpub(f"{x}-forkb") for x in WITS}))
        return code(lambda: admission(cfg, shown.envelopes, R.head_pin(pinned.envelopes), mutation=mutation)) == "OK"
    if name == "strict_key_admission_skipped":
        keys = {w: kpub(f"{w}-ska") for w in WITS}
        keys["wit1"] = torsion_variant(keys["wit1"])                       # mixed order: STRICT-1 refuses it
        cfg = manifest("v1", 0, C.LEGACY, keys)
        return sites(mutation, "KEY_NOT_ADMITTED", [lambda: replay(forced_admit([], cfg, sig_policy=C.STRICT), mutation)])
    if name == "foreign_authority_accepted":
        # A registry signed by a key that is not the pinned configuration authority.
        cfg = manifest("v1", 0, C.STRICT)
        env = [R.sign_entry(admit_body(0, R.GENESIS_PREV, cfg), kseed("rogue authority"))]
        return sites(mutation, "ENTRY_AUTHORITY", [lambda: admission(cfg, env, mutation=mutation)])
    if name == "seq_unchecked":
        env = writer(legacy0).envelopes
        bad = env + [R.sign_entry(admit_body(5, R.entry_digest(env[0]["body"]), manifest("v1", 1, C.STRICT)), SEED)]
        return sites(mutation, "ENTRY_SEQ", [lambda: replay(bad, mutation)])
    if name == "shape_unchecked":
        env = writer(legacy0).envelopes
        prev = R.entry_digest(env[0]["body"])
        bound = sorted(kpub(f"{w}-g0") for w in ("wit1", "wit2"))
        pairs = [{"witness_id": w, "key": kpub(f"{w}-shape")} for w in WITS]
        upper = [dict(pairs[0], key=pairs[0]["key"].upper())] + pairs[1:]
        assert upper[0]["key"] != pairs[0]["key"]

        def admit1(**change: Any) -> List[Dict[str, Any]]:          # a signed admission at seq 1, changed as given
            return forced_admit(env, manifest("v2", 0, C.LEGACY, {p["witness_id"]: p["key"] for p in pairs}), **change)

        def signed1(body: Dict[str, Any]) -> List[Dict[str, Any]]:
            return env + [R.sign_entry(body, SEED)]

        # One case per condition of each site (a site that tests several conditions has several).
        cases: List[Tuple[str, Callable[[], Any]]] = [
            ("the registry is not a list", lambda: replay(tuple(env), mutation)),
            ("entry 0: not an object", lambda: replay([list(env[0].items())], mutation)),
            ("entry 1 key: not an object", lambda: replay(admit1(keys=[list(pairs[0].items())] + pairs[1:]), mutation)),
            ("entry 0: missing [], unknown ['extra']", lambda: replay([dict(env[0], extra="x")], mutation)),   # envelope
            ("entry 0: missing [], unknown ['note']",
             lambda: replay([R.sign_entry(dict(env[0]["body"], note="x"), SEED)], mutation)),                 # body
            ("entry 1 key: missing [], unknown ['comment']",
             lambda: replay(admit1(keys=[dict(pairs[0], comment="x")] + pairs[1:]), mutation)),               # key pair
            ("op 'rotate'", lambda: replay(signed1(dict(R.retire_body(1, prev, bound[:1]), op="rotate")), mutation)),
            ("format or kind", lambda: replay(admit1(format_version=1), mutation)),    # the format before domains
            ("format or kind", lambda: replay(admit1(format_version="1"), mutation)),
            ("format or kind", lambda: replay(admit1(kind="other-entry"), mutation)),
            ("kind, subject, generation or digest", lambda: replay(admit1(domain=""), mutation)),
            ("kind, subject, generation or digest", lambda: replay(admit1(domain=7), mutation)),
            ("kind, subject, generation or digest", lambda: replay(admit1(config_kind="other-config"), mutation)),
            ("kind, subject, generation or digest", lambda: replay(admit1(config_kind=7), mutation)),
            ("kind, subject, generation or digest", lambda: replay(admit1(subject=""), mutation)),
            ("kind, subject, generation or digest", lambda: replay(admit1(subject=7), mutation)),
            ("kind, subject, generation or digest", lambda: replay(admit1(generation=-1), mutation)),
            ("kind, subject, generation or digest", lambda: replay(admit1(generation=True), mutation)),
            ("kind, subject, generation or digest", lambda: replay(admit1(generation=1.5), mutation)),
            ("kind, subject, generation or digest",
             lambda: replay(admit1(config_digest=env[0]["body"]["config_digest"].upper()), mutation)),
            ("kind, subject, generation or digest", lambda: replay(admit1(config_digest=None), mutation)),
            ("keys expected", lambda: replay(admit1(keys=pairs[:3]), mutation)),
            ("witness id is not", lambda: replay(admit1(keys=[dict(pairs[0], witness_id="")] + pairs[1:]), mutation)),
            ("witness id is not", lambda: replay(admit1(keys=[dict(pairs[0], witness_id=7)] + pairs[1:]), mutation)),
            ("a key is not 64 lowercase hex", lambda: replay(admit1(keys=upper), mutation)),
            ("a witness id repeats",
             lambda: replay(admit1(keys=[pairs[0], dict(pairs[1], witness_id="wit1")] + pairs[2:]), mutation)),
            ("retired keys must be", lambda: replay(signed1(dict(R.retire_body(1, prev, bound), keys=bound[::-1])), mutation)),
            ("retired keys must be", lambda: replay(signed1(R.retire_body(1, prev, [])), mutation)),
            ("retired keys must be", lambda: replay(signed1(dict(R.retire_body(1, prev, bound[:1]), keys=bound[:1] * 2)), mutation)),
        ]
        return sites(mutation, "ENTRY_MALFORMED", [c for _, c in cases], [f for f, _ in cases])
    if name == "undecodable_key_bound":
        pairs = [{"witness_id": w, "key": kpub(f"{w}-undec")} for w in WITS]
        pairs[0] = dict(pairs[0], key=undecodable_key().hex())
        return sites(mutation, "KEY_UNDECODABLE", [
            lambda: R.fingerprint(bytes(31), mutation),                                    # not 32 bytes
            lambda: replay(forced_admit([], legacy0, keys=pairs), mutation),               # not a curve point
        ], ["not 32 bytes", undecodable_key().hex()[:16]])
    if name == "mismatch_unchecked":
        cfg = manifest("v1", 0, C.STRICT)
        env = forced_admit([], manifest("v1", 0, C.STRICT, {w: kpub(f"{w}-mismatch") for w in WITS}), config_digest=cfg.digest())
        return sites(mutation, "REGISTRY_MISMATCH", [lambda: admission(cfg, env, mutation=mutation)])
    if name == "unknown_retire_allowed":
        env = writer(legacy0).envelopes
        bad = env + [R.sign_entry(R.retire_body(1, R.entry_digest(env[0]["body"]), [kpub("never")]), SEED)]
        return sites(mutation, "UNKNOWN_KEY", [lambda: replay(bad, mutation)])
    if name == "double_retire_allowed":
        w = writer(legacy0)
        w.retire([kpub("wit4-g0")])
        bad = w.envelopes + [R.sign_entry(R.retire_body(*R.next_link(w.envelopes), [kpub("wit4-g0")]), SEED)]
        return sites(mutation, "ALREADY_RETIRED", [lambda: replay(bad, mutation)])
    if name == "pin_ignored":
        cfg = manifest("v1", 0, C.STRICT)
        env = writer(cfg).envelopes
        return sites(mutation, "PIN_MALFORMED", [
            lambda: admission(cfg, env, {"seq": 0, "digest": "AB" * 32}, mutation=mutation),
            lambda: R.startup_admission(cfg, DOM_A, env, None, AUTH, VERIFY, state_path(), mutation=mutation),
        ], ["registry_head must be", "registry_head must be"])
    if name == "state_failure_ignored":
        cfg = manifest("v1", 0, C.STRICT)
        env = writer(cfg).envelopes
        d = Path(tempfile.mkdtemp(dir=_TMP.name))
        (d / "corrupt.json").write_text("{not json", encoding="utf-8")
        (d / "odd.json").write_text(json.dumps({"format": "other", "seq": 0, "digest": "ab" * 32}), encoding="utf-8")
        return sites(mutation, "REGISTRY_STATE", [
            lambda: R.startup_admission(cfg, DOM_A, env, R.head_pin(env), AUTH, VERIFY, None, mutation=mutation),  # no path
            lambda: admission(cfg, env, path=str(d), mutation=mutation),                     # unreadable (a directory)
            lambda: admission(cfg, env, path=str(d / "corrupt.json"), mutation=mutation),    # not JSON
            lambda: admission(cfg, env, path=str(d / "odd.json"), mutation=mutation),        # malformed
            lambda: admission(cfg, env, path=str(d / "missing" / "hw.json"), mutation=mutation),  # cannot write
        ], ["no registry state path", "unreadable", "not JSON", "malformed", "cannot write"])
    if name == "unbound_key_defaulted":
        keys = {w: kpub(f"{w}-ub") for w in WITS}
        reg = replay(writer(manifest("v1", 0, C.LEGACY, keys)).envelopes, mutation)
        return sites(mutation, "UNBOUND_KEY", [
            lambda: reg.policy_of(bytes.fromhex(kpub("never"))),                          # no binding
            lambda: reg.protocol2_generation("v1", undecodable_key(), DOM_A),                    # not a key at all
            lambda: reg.protocol2_generation("v2", bytes.fromhex(keys["wit1"]), DOM_A),          # no manifest of v2
        ], [kpub("never")[:16], "v1: " + undecodable_key().hex()[:16], "served no manifest"])
    raise AssertionError(name)


def replay(envelopes: Any, mutation: Optional[str] = None) -> R.KeyPolicyRegistry:
    return R.KeyPolicyRegistry.replay(envelopes, AUTH, VERIFY, mutation=mutation)


def undecodable_key() -> bytes:
    """32 bytes that decode to no curve point."""
    return next(bytes([i]) + bytes(31) for i in range(2, 256) if spec.decode_permissive(bytes([i]) + bytes(31)) is None)


def refusal(fn: Callable[[], Any]) -> str:
    """The refusal message (code and detail) of `fn`, or "OK"."""
    try:
        fn()
    except R.RegistryError as e:
        return str(e)
    return "OK"


def sites(mutation: Optional[str], expected: Any, cases: Sequence[Callable[[], Any]],
          details: Optional[Sequence[str]] = None) -> bool:
    """One case per site that raises `expected` (a code, or one code per case). Without the mutation
    every case must be refused with its code, and with its site's detail fragment when `details` is
    given (else AssertionError); the property is breached only if every case is accepted with it."""
    if mutation is None:
        codes = [expected] * len(cases) if isinstance(expected, str) else list(expected)
        frags = list(details) if details is not None else [""] * len(cases)
        assert len(codes) == len(frags) == len(cases)
        got = [refusal(c) for c in cases]
        assert all(g.startswith(f"{c}:") or g == c for g, c in zip(got, codes)), got
        assert all(f in g for g, f in zip(got, frags)), got
        return False
    return [code(c) for c in cases] == ["OK"] * len(cases)


class Mutations(unittest.TestCase):
    def test_every_mutation_has_a_scenario(self):
        for name in R.MUTATIONS:
            with self.subTest(mutation=name):
                self.assertFalse(breach(None, name), "the check holds")
                self.assertTrue(breach(name, name), "the planted bypass is detected")

    def test_the_scenarios_cover_exactly_the_mutations(self):
        import inspect
        src = inspect.getsource(breach)
        named = {line.split('"')[1] for line in src.splitlines() if line.strip().startswith(("if name ==", "if name=="))}
        self.assertEqual(named, set(R.MUTATIONS))

    def test_every_refusal_code_has_a_mutation_with_one_case_per_raising_site(self):
        import inspect
        import re
        src = inspect.getsource(R)
        raised: Dict[str, int] = {}
        for c in re.findall(r'raise RegistryError\("([A-Z_]+)"', src):
            raised[c] = raised.get(c, 0) + 1
        self.assertEqual(set(raised), set(R.RegistryError.CODES), "every code is raised somewhere")
        scen = inspect.getsource(breach)
        for c, n in sorted(raised.items()):
            with self.subTest(code=c):
                mutations = CODE_MUTATIONS[c]
                self.assertTrue(set(mutations) <= set(R.MUTATIONS))
                # Each site is gated: the number of `!= "<mutation>"` / `== "<mutation>"` gates on the
                # mutations of this code, in the module, is at least the number of sites that raise it.
                gates = sum(len(re.findall(rf'mutation\s*[!=]=\s*"{m}"', src)) for m in mutations)
                self.assertGreaterEqual(gates, n if c not in SHARED_GATES else 1, (c, mutations, n, gates))
                self.assertTrue(any(f'name == "{m}"' in scen for m in mutations))


# The mutations that disable each refusal code (several where the code is raised at sites with
# different meanings). RETIRED_KEY: an admission reusing a retired key, and a configuration whose
# key was retired since. REGISTRY_ROLLBACK and REGISTRY_FORK: the pin floor and the high-water
# floor share `check_floor`; each caller has its own mutation, and the fork comparison its own.
CODE_MUTATIONS: Dict[str, Tuple[str, ...]] = {
    "ENTRY_MALFORMED": ("shape_unchecked",),
    "ENTRY_AUTHORITY": ("foreign_authority_accepted",),
    "ENTRY_SIGNATURE": ("skip_entry_signature",),
    "ENTRY_SEQ": ("seq_unchecked",),
    "ENTRY_PREV": ("skip_chain_link",),
    "MISSING_POLICY": ("policy_defaulted",),
    "UNKNOWN_POLICY": ("policy_defaulted",),
    "KEY_UNDECODABLE": ("undecodable_key_bound",),
    "KEY_NOT_ADMITTED": ("strict_key_admission_skipped",),
    "REPIN": ("repin_allowed",),
    "DOMAIN_REBIND": ("domain_rebind_allowed",),
    "RETIRED_KEY": ("retired_reuse_allowed", "retired_config_allowed"),
    "DUPLICATE_KEY": ("duplicate_key_allowed",),
    "STALE_GENERATION": ("stale_generation_allowed",),
    "DOWNGRADE": ("downgrade_allowed",),
    "UNKNOWN_KEY": ("unknown_retire_allowed",),
    "ALREADY_RETIRED": ("double_retire_allowed",),
    "NOT_REGISTERED": ("skip_registration",),
    "REGISTRY_MISMATCH": ("mismatch_unchecked",),
    "STALE_CONFIG": ("stale_config_allowed",),
    "REGISTRY_ROLLBACK": ("skip_head_pin", "skip_high_water"),
    "REGISTRY_FORK": ("skip_fork_check",),
    "REGISTRY_STATE": ("state_failure_ignored",),
    "PIN_MALFORMED": ("pin_ignored",),
    "UNBOUND_KEY": ("unbound_key_defaulted",),
    "AMBIGUOUS_GENERATION": ("ambiguous_generation_resolved",),
}
# Codes whose one raising site is reached from several gated callers (counted once).
SHARED_GATES = frozenset({"REGISTRY_ROLLBACK"})


if __name__ == "__main__":
    unittest.main(verbosity=2)

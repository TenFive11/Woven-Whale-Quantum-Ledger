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
- Every check has a planted mutation (key_registry.MUTATIONS) that breaches it, detected here.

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
    w = R.RegistryWriter(SEED, VERIFY, mutation=mutation)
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
    body = dict(R.admit_body(seq, prev, cfg), **change)
    return envelopes + [R.sign_entry(body, SEED)]


def admission(cfg: Any, envelopes: Sequence[Dict[str, Any]], pin: Optional[Dict[str, Any]] = None,
              path: Optional[str] = None, mutation: Optional[str] = None) -> R.KeyPolicyRegistry:
    pin = pin if pin is not None else R.head_pin(envelopes)
    return R.startup_admission(cfg, list(envelopes), pin, AUTH, VERIFY, path or state_path(), mutation=mutation)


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
        reg.check_admissible(manifest("v1", 1, C.STRICT))
        self.assertEqual(reg.bindings(), before)
        self.assertEqual(code(lambda: reg.check_admissible(manifest("v1", 1, C.STRICT, {w: kpub(f"{w}-g0") for w in WITS}))),
                         "REPIN")
        self.assertEqual(code(lambda: reg.check_admissible(manifest("v1", 0, C.LEGACY, {w: kpub(f"{w}-x") for w in WITS}))),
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
        fork = w.envelopes[:1] + [R.sign_entry(R.admit_body(1, R.entry_digest(w.envelopes[0]["body"]),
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
        fork = w.envelopes[:1] + [R.sign_entry(R.admit_body(1, R.entry_digest(w.envelopes[0]["body"]),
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
        self.assertEqual(code(lambda: R.startup_admission(cfg, env, R.head_pin(env), AUTH, VERIFY, None)), "REGISTRY_STATE")
        self.assertEqual(code(lambda: admission(cfg, env, {"seq": 0, "digest": "AB" * 32})), "PIN_MALFORMED")


# ----------------------------------------------------------------------------- historical context

class Historical(unittest.TestCase):
    def test_a_protocol_2_generation_is_recovered_only_when_unambiguous(self):
        keys = {w: kpub(f"{w}-h") for w in WITS}
        w = writer(manifest("v1", 0, C.LEGACY, keys))
        self.assertEqual(w.registry().protocol2_generation("v1", bytes.fromhex(keys["wit1"])), 0)
        w.admit(manifest("v1", 1, C.LEGACY, keys))                      # the same keys, the same policy, a new generation
        reg = w.registry()
        self.assertEqual(reg.policy_of(bytes.fromhex(keys["wit1"])), C.LEGACY)    # the policy stays unique
        self.assertEqual(code(lambda: reg.protocol2_generation("v1", bytes.fromhex(keys["wit1"]))), "AMBIGUOUS_GENERATION")
        self.assertEqual(code(lambda: reg.protocol2_generation("v2", bytes.fromhex(keys["wit1"]))), "UNBOUND_KEY")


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
        forged = R.admit_body(1, R.entry_digest(env[0]["body"]), cfg)
        env.append({"body": forged, "authority_key": AUTH.hex(), "sig": "00" * 64})
        return code(lambda: admission(cfg, env, mutation=mutation)) == "OK"
    if name == "skip_chain_link":
        cfg = manifest("v1", 1, C.STRICT)
        env = writer(legacy0).envelopes + [R.sign_entry(R.admit_body(1, "ab" * 32, cfg), SEED)]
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
        return code(lambda: reg.protocol2_generation("v1", bytes.fromhex(keys["wit1"]))) == "OK"
    if name == "policy_defaulted":
        # A signed admission with no policy, and one with a policy no node knows: both refused.
        base = writer(legacy0).envelopes
        cfg = manifest("v1", 1, C.STRICT, {x: kpub(f"{x}-nopol") for x in WITS})
        bad = [forced_admit(base, cfg, sig_policy=None), forced_admit(base, cfg, sig_policy="WOVEN-ED25519-FUTURE-9")]
        return all(code(lambda e=e: R.KeyPolicyRegistry.replay(e, AUTH, VERIFY, mutation=mutation)) == "OK" for e in bad)
    if name == "skip_fork_check":
        # Two registries of the same length that differ at entry 1: the pin names the other one.
        cfg = manifest("v1", 0, C.STRICT)
        pinned = writer(cfg, manifest("v2", 0, C.STRICT, {x: kpub(f"{x}-forka") for x in WITS}))
        shown = writer(cfg, manifest("v2", 0, C.STRICT, {x: kpub(f"{x}-forkb") for x in WITS}))
        return code(lambda: admission(cfg, shown.envelopes, R.head_pin(pinned.envelopes), mutation=mutation)) == "OK"
    raise AssertionError(name)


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


if __name__ == "__main__":
    unittest.main(verbosity=2)

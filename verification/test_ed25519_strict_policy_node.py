#!/usr/bin/env python3
"""M3-INT-04 and M3-INT-06: the policy node routes every Ed25519 verification of the pinned runner
by its certified context (owner rulings of 2026-12-06, decisions 3 and 4).

    python3 -I verification/test_ed25519_strict_policy_node.py            (stdlib only; never with -O)
    python3 -I verification/test_ed25519_strict_policy_node.py --report   also print the measured table

Node: verification/ed25519_strict/policy_node.py. Contract: verification/ed25519_strict/certified.py.

## Function level

The pinned runner is loaded in this process, with the node installed and removed around each test.

- **Gate:**
  - a call without a context is refused;
  - a key outside the context is refused;
  - the memo is keyed by policy first;
  - a verifier failure is a rejection.
- **Consensus:**
  - routed by the epoch inside the signed body;
  - membership, domain, signer field and keyring key are checked;
  - an unknown epoch is refused.
- **Quorum certificates:** the runner's own verify_qc_for_roster rejects a certificate carrying an
  R = identity vote of either axis under STRICT-1 and accepts it under LEGACY-0.
- **Witness:**
  - routed by the pinned manifest; a mid-process endpoint mismatch quarantines;
  - a reply cannot choose its policy;
  - unsigned exchanges never reach the gate.
- **Seed:**
  - routed by the pinned seed-service config; a peer-set mismatch quarantines.
- **Startup:**
  - checks the chain against `pinned_rosters`, `genesis_epoch` and the keyring;
  - checks the manifest against `witness_endpoints`, and its pin, policy uniformity and strict key
    admission;
  - checks the seed config against the peers file and the witness's own key.
  - Refusals also run through the CLI (exit status 3).
- **Bypass mutations:** each of policy_node.MUTATIONS breaches its protected property in a scenario
  that holds without it.

## Clusters

These are measured on real loopback runs, using the runner's TestnetRig with a node process per
validator and witness.

- **strict_genesis:**
  - a STRICT-1 genesis, STRICT-1 manifests;
  - w4 (Warp) and e4 (Weft) sign R = identity;
  - then w1 is restarted, for recovery re-verification.
- **strict_witness_startup:** strict_genesis with all validators honest and wit4 signing
  R = identity receipts. The STRICT-1 manifests reject them, so wit4 counts as silent and the fresh
  start stalls (a measured liveness cost). Every validator gives up after max_runtime_s, writing the
  runner's own quarantined, witnesses_silent status, and exits 3.
- **silent_witness_control:** the unwrapped runner, no policy node, with wit4 stopped before any
  validator starts. It stalls the same way, with the same status and exit: the runner's fresh start
  needs every witness (change 23, continuity_undecided; change 30, bootstrap registration).
- **legacy_cutover:**
  - the pinned pre-M3 LEGACY-0 genesis, then a certified epoch change to a STRICT-1 epoch 2, the
    10-validator rotation;
  - w2 signs R = identity;
  - LEGACY-0 manifests, with wit4 signing R = identity receipts.
- **mutant_consensus_legacy:** strict_genesis with every honest node running the
  `consensus_legacy` bypass. This is the control for the invariant audit.
- **seed_strict / seed_legacy:** anchored witnesses; wit3 is re-enrolled and seeded while wit1
  signs R = identity answers.

The invariant is checked on every accepted input, re-derived from the input itself (absence of calls
is not evidence):

    Accept(x) => AuthorizedContext(x)
    Accept(x) and P(C_x) = STRICT => StrictVerify(x)

Here C_x is computed by this test from the signed bytes and the certified material. StrictVerify is
the independent Python reference (spec.py), not the node's verifier.

## Labels

- **Measured:** the cluster runs.
- **Modeled / fixture:**
  - light clients and authenticated caches outside the node. The light client is in
    test_ed25519_strict_certified.py; the node's own policy-keyed memo is tested here.
  - the epoch-change authorization: the runner produces none, so the harness signs it with the
    keyring seeds (fixture).
"""
from __future__ import annotations

import atexit
import hashlib
import json
import subprocess
import sys
import tempfile
import time
import types
import unittest
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ed25519_strict import certified as C  # noqa: E402
from ed25519_strict import key_registry as RG  # noqa: E402
from ed25519_strict import policy_node as PN  # noqa: E402
from ed25519_strict import spec  # noqa: E402
from ed25519_strict.strict_node import consensus_epoch, identity_r_signature  # noqa: E402
from witness_m2 import rig  # noqa: E402
import test_ed25519_strict_rust as rust_suite  # noqa: E402  (the boundary binary's build)

M = rig.load_runner()
NODE = HERE / "ed25519_strict" / "policy_node.py"
EIGHT = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
TEN = ("w1", "w2", "w3", "w4", "w5", "e1", "e2", "e3", "e4", "e5")
WITS = ("wit1", "wit2", "wit3", "wit4")
HEIGHTS = 4
WAIT_S = 25.0
# A stalled validator gives up after the runner's max_runtime_s (25 s times TIME_SCALE) and writes a
# quarantined status (runner lines 3586-3593); this allows 20 s more. Finishing scenarios take 2 to 3 s.
STALL_WAIT_S = 25.0 * M.TIME_SCALE + 20.0
AUTH = C.research_authority_key()
STATE = (0, 2, 0, -1, "Nil", "a" * 64)


def vseed(vid: str) -> bytes:
    return hashlib.sha256(f"woven-p5-ed25519:{vid}".encode()).digest()


def wseed(w: str) -> bytes:
    return hashlib.sha256(f"woven-p5-wit-ed25519:{w}".encode()).digest()


def wpub(w: str) -> str:
    return spec_pub(wseed(w)).hex()


def spec_pub(seed: bytes) -> bytes:
    from ed25519_strict import corpus
    return corpus.public_key(seed)


def ref_verify(policy: str, key: bytes, msg: bytes, sig: bytes) -> bool:
    """Independent of the node: the Python strict reference, or the runner's pure-Python legacy verifier."""
    if policy == C.STRICT:
        return spec.verify_spec(key, msg, sig)[0]
    return bool(M.ed25519_verify(key, msg, sig))


def binary() -> str:
    return str(rust_suite.binary_path())


# ----------------------------------------------------------------------------- certified fixtures

def certified(runner_roster: Any, policy: str, ids: Sequence[str] = TEN) -> C.CertifiedRoster:
    kr = M.Ed25519Keyring(tuple(ids))
    return C.CertifiedRoster.from_runner(runner_roster.to_dict(), {v: bytes.fromhex(kr.pub_hex(v)) for v in ids
                                                                   if v in runner_roster.all_validators}, policy)


R_E1 = M.Roster("woven.p5", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
R_E2 = M.Roster("woven.p5", 2, ("w1", "w2", "w3", "w5"), ("e1", "e2", "e3", "e5"))


def chain_parts(genesis: C.CertifiedRoster, boot: C.TrustedBootstrap,
                successors: Sequence[C.CertifiedRoster] = ()) -> Dict[str, Any]:
    """The sidecar chain: each successor certified by every member of its predecessor (fixture
    authorization: the runner produces none)."""
    changes, prev = [], genesis
    for nxt in successors:
        cert = C.sign_epoch_change(prev, nxt, {v: vseed(v) for v in prev.warp + prev.weft})
        changes.append({"certificate": cert.to_body(), "successor": nxt.to_body()})
        prev = nxt
    return {"bootstrap": boot.to_body(), "genesis": genesis.to_body(), "changes": changes}


def cutover_chain() -> Dict[str, Any]:
    g = certified(R_E1, C.LEGACY)
    return chain_parts(g, C.TrustedBootstrap("woven.p5", 1, g.digest(), C.LEGACY, True, False), [certified(R_E2, C.STRICT)])


def strict_chain() -> Dict[str, Any]:
    g = certified(R_E1, C.STRICT, EIGHT)
    return chain_parts(g, C.TrustedBootstrap("woven.p5", 1, g.digest(), C.STRICT, False, False))


def manifest_for(vid: str, eps: Sequence[Dict[str, Any]], policy: str) -> C.WitnessClusterManifest:
    recs = tuple(C.EndpointRecord(e["witness_id"], e["host"], e["port"], e["ed25519_pub_hex"], e["tls_cert_sha256"],
                                  e.get("anchor_generation"), policy) for e in eps)
    return C.WitnessClusterManifest(vid, 0, policy, recs)


# The P5 testnet's chain domain (cutover_chain, strict_chain): every configuration here is admitted
# to the key-policy registry in it, and a witness's sidecar pins it.
P5_DOMAIN = "woven.p5"


def registry_with(*configs: Any, domain: str = P5_DOMAIN) -> RG.RegistryWriter:
    """The research authority's key-policy registry, admitting `configs` in order into `domain`
    (fixture)."""
    w = RG.RegistryWriter(C.RESEARCH_CONFIG_AUTHORITY_SEED, ref_verify)
    for cfg in configs:
        w.admit(cfg, domain)
    return w


_STATE_DIR = tempfile.TemporaryDirectory(prefix="woven-policy-node-state-")
atexit.register(_STATE_DIR.cleanup)


def state_path() -> str:
    """A fresh path for a node's key-registry high-water file."""
    return str(Path(tempfile.mkdtemp(dir=_STATE_DIR.name)) / "high-water.json")


def validator_sidecar(chain: Dict[str, Any], man: C.WitnessClusterManifest,
                      registry: Optional[RG.RegistryWriter] = None) -> Dict[str, Any]:
    """`registry`, when given, must already admit `man`; otherwise a registry admitting only `man`."""
    env = list((registry or registry_with(man)).envelopes)
    return {"format": PN.SIDECAR_FORMAT, "role": "validator", "chain": chain,
            "trust": {"config_authority_key": AUTH.hex(), "manifest_digest": man.digest(),
                      "registry_head": RG.head_pin(env)},
            "manifest": C.sign_config(man, C.RESEARCH_CONFIG_AUTHORITY_SEED), "registry": env}


def seed_config_for(wid: str, generation: int, peers: Dict[str, Dict[str, Any]], policy: str) -> C.SeedServiceConfig:
    return C.SeedServiceConfig(wid, generation, policy, tuple(C.PeerRecord(w, p["pub"], p["g"], policy)
                                                             for w, p in sorted(peers.items())))


def witness_sidecar(sc: Optional[C.SeedServiceConfig], registry: Optional[RG.RegistryWriter] = None) -> Dict[str, Any]:
    """`registry`, when given, must already admit `sc`; otherwise a registry admitting only `sc`."""
    env = list((registry or registry_with(sc)).envelopes) if sc else None
    return {"format": PN.SIDECAR_FORMAT, "role": "witness",
            "trust": {"config_authority_key": AUTH.hex(), "seed_config_digest": sc.digest() if sc else None,
                      "registry_head": RG.head_pin(env) if env else None, "domain": P5_DOMAIN if sc else None},
            "seed_config": C.sign_config(sc, C.RESEARCH_CONFIG_AUTHORITY_SEED) if sc else None, "registry": env}


def endpoints(anchor: Optional[int] = None) -> List[Dict[str, Any]]:
    return [{"witness_id": w, "host": "127.0.0.1", "port": 41000 + i, "ed25519_pub_hex": wpub(w),
             "tls_cert_sha256": hashlib.sha256(w.encode()).hexdigest(), "anchor_generation": anchor}
            for i, w in enumerate(WITS)]


# ----------------------------------------------------------------------------- function-level harness

class Rows(list):
    def accepted(self, boundary: str) -> List[dict]:
        return [r for r in self if "event" not in r and r["boundary"] == boundary and r["ok"]]

    def rejected(self, boundary: str) -> List[dict]:
        return [r for r in self if "event" not in r and r["boundary"] == boundary and not r["ok"]]

    def events(self, code: Optional[str] = None) -> List[dict]:
        return [r for r in self if "event" in r and (code is None or r.get("code") == code)]


def make_node(rows: Rows, *, chain: Optional[Dict[str, Any]] = None, manifest: Optional[C.WitnessClusterManifest] = None,
              seed_config: Optional[C.SeedServiceConfig] = None, mutation: Optional[str] = None) -> PN.PolicyNode:
    ch = C.CertifiedChain.from_sidecar(chain, ref_verify) if chain is not None else None
    return PN.PolicyNode(M, binary=binary(), log=rows.append, chain=ch, manifest=manifest, seed_config=seed_config,
                         mutation=mutation)


KR = M.Ed25519Keyring(TEN)


def vote(epoch: int, signer: str, bad: bool = False, domain: str = "woven.p5", height: int = 3) -> Tuple[bytes, str]:
    body = M.SignedVote(domain, epoch, height, 0, "PREVOTE", "blk", signer, "").body_bytes()
    sig = identity_r_signature(vseed(signer), body).hex() if bad else KR.sign_hex(signer, body)
    return body, sig


def proposal(epoch: int, proposer: str, bad: bool = False) -> Tuple[bytes, str]:
    body = M.SignedProposal("woven.p5", epoch, 3, 0, "blk", -1, None, proposer, "").body_bytes()
    sig = identity_r_signature(vseed(proposer), body).hex() if bad else KR.sign_hex(proposer, body)
    return body, sig


def wendpoint(w: str, eps: Optional[List[Dict[str, Any]]] = None, **change: Any) -> Any:
    e = next(x for x in (eps or endpoints()) if x["witness_id"] == w)
    return M.WitnessEndpoint(**dict(e, **change))


def receipt(w: str, bad: bool = False, seed: Optional[bytes] = None, generation: Optional[int] = None,
            nonce: Optional[str] = None, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    s = seed if seed is not None else wseed(w)
    r = M.sign_witness_receipt(s, w, "w1", STATE, generation, 0, nonce)
    if bad:
        r["sig_hex"] = identity_r_signature(s, M.receipt_signed_body(r, generation)).hex()
    return dict(r, **(extra or {}))


def raw(r: Dict[str, Any]) -> bytes:
    return (json.dumps(r) + "\n").encode()


# ----------------------------------------------------------------------------- bypass scenarios

def breach(mutation: Optional[str], name: str) -> bool:
    """True if the property protected against `name` is breached with `mutation` planted."""
    rows = Rows()
    if name == "consensus_legacy" or name == "consensus_genesis_epoch":
        node = make_node(rows, chain=cutover_chain(), mutation=mutation)
        body, sig = vote(2, "w2", bad=True)
        with node.installed():
            return KR.verify_hex("w2", body, sig)
    if name in ("witness_legacy", "claimed_policy"):
        node = make_node(rows, manifest=manifest_for("w1", endpoints(), C.STRICT), mutation=mutation)
        extra = {"sig_policy": C.LEGACY} if name == "claimed_policy" else None
        with node.installed():
            return M.parse_witness_reply(raw(receipt("wit4", bad=True, extra=extra)), wendpoint("wit4"), True) is not None
    if name == "skip_manifest_check":
        node = make_node(rows, manifest=manifest_for("w1", endpoints(), C.STRICT), mutation=mutation)
        rogue = hashlib.sha256(b"rogue witness").digest()
        with node.installed():
            return M.parse_witness_reply(raw(receipt("wit4", seed=rogue)), wendpoint("wit4", ed25519_pub_hex=spec_pub(rogue).hex()),
                                         True) is not None
    if name == "seed_legacy":
        peers = {w: {"pub": wpub(w), "g": 0} for w in WITS}
        node = make_node(rows, seed_config=seed_config_for("wit3", 0, peers, C.STRICT), mutation=mutation)
        nonce = "ab" * 32
        answers = [receipt(w, bad=(w == "wit1"), generation=0, nonce=nonce) for w in ("wit1", "wit2", "wit4")]
        with node.installed():
            return M.verify_seed_answers("wit3", peers, "w1", nonce, STATE, answers) is None
    if name == "gate_open":
        node = make_node(rows, chain=strict_chain(), mutation=mutation)
        body, sig = vote(1, "w1")
        with node.installed():
            return M.ed25519_verify_any(bytes.fromhex(KR.pub_hex("w1")), body, bytes.fromhex(sig))
    if name == "cache_without_policy":
        node = make_node(rows, chain=strict_chain(), mutation=mutation)
        body, sig = vote(1, "w1", bad=True)
        key = bytes.fromhex(KR.pub_hex("w1"))
        with node.gate.context(PN.Context("consensus", C.LEGACY, frozenset({key}))):
            assert node.gate.verify(key, body, bytes.fromhex(sig))
        with node.gate.context(PN.Context("consensus", C.STRICT, frozenset({key}))):
            return node.gate.verify(key, body, bytes.fromhex(sig))
    if name == "skip_startup_checks":
        cfg = validator_cfg("w1", EIGHT, {1: R_E1.to_dict()}, endpoints())
        cfg["pinned_rosters"]["1"]["warp"] = ["w1", "w2", "w3", "e4"]
        try:
            PN.startup_validator(M, cfg, validator_sidecar(strict_chain(), manifest_for("w1", endpoints(), C.STRICT)),
                                 binary=binary(), log=rows.append, mutation=mutation, registry_state=state_path())
        except PN.StartupError:
            return False
        return True
    if name == "skip_registry_admission":
        # A validator and an anchored witness whose registries do not admit their pinned configurations.
        started = []
        other = registry_with(manifest_for("w9", [dict(e, ed25519_pub_hex=spec_pub(hashlib.sha256(e["witness_id"].encode()).digest()).hex())
                                                  for e in endpoints()], C.STRICT))
        man = manifest_for("w1", endpoints(), C.STRICT)
        cfg = validator_cfg("w1", TEN, {1: R_E1.to_dict(), 2: R_E2.to_dict()}, endpoints())
        sc = validator_sidecar(cutover_chain(), man)
        sc = dict(sc, registry=list(other.envelopes), trust=dict(sc["trust"], registry_head=RG.head_pin(other.envelopes)))
        try:
            PN.startup_validator(M, cfg, sc, binary=binary(), log=rows.append, mutation=mutation, registry_state=state_path())
            started.append(True)
        except (PN.StartupError, RG.RegistryError) as e:
            assert mutation is not None or e.code == "NOT_REGISTERED", e
            started.append(False)
        with tempfile.TemporaryDirectory() as td:
            peers = {w: {"pub": wpub(w), "g": 0} for w in WITS}
            pp = Path(td) / "peers.json"
            pp.write_text(json.dumps(peers), encoding="utf-8")
            wcfg = {"witness_id": "wit3", "seed_hex": wseed("wit3").hex(), "anchor_path": str(Path(td) / "a"),
                    "anchor_generation": 0, "peers_path": str(pp)}
            side = witness_sidecar(seed_config_for("wit3", 0, peers, C.STRICT))
            side = dict(side, registry=list(other.envelopes), trust=dict(side["trust"], registry_head=RG.head_pin(other.envelopes)))
            try:
                PN.startup_witness(M, wcfg, side, binary=binary(), log=rows.append, mutation=mutation, registry_state=state_path())
                started.append(True)
            except (PN.StartupError, RG.RegistryError) as e:
                assert mutation is not None or e.code == "NOT_REGISTERED", e
                started.append(False)
        return all(started) if mutation is not None else any(started)
    if name == "skip_key_authorization":
        node = make_node(rows, chain=strict_chain(), mutation=mutation)
        body, sig = vote(1, "w2")
        with node.gate.context(PN.Context("consensus", C.STRICT, frozenset({bytes.fromhex(KR.pub_hex("w1"))}))):
            return node.gate.verify(bytes.fromhex(KR.pub_hex("w2")), body, bytes.fromhex(sig))
    if name == "skip_body_binding":
        node = make_node(rows, chain=strict_chain(), mutation=mutation)
        body, _sig = vote(1, "w2")                          # the body names w2; w1 signs it validly
        with node.installed():
            return KR.verify_hex("w1", body, KR.sign_hex("w1", body))
    if name == "keyring_key":
        node = make_node(rows, chain=strict_chain(), mutation=mutation)
        with node.installed():                              # w5 is in the keyring, not in the epoch-1 roster
            return KR.verify_hex("w5", *vote(1, "w5"))
    if name == "trust_presented_peers":
        peers = {w: {"pub": wpub(w), "g": 0} for w in WITS}
        node = make_node(rows, seed_config=seed_config_for("wit3", 0, peers, C.STRICT), mutation=mutation)
        rogue = hashlib.sha256(b"rogue seed peer").digest()
        presented = dict(peers, wit1={"pub": spec_pub(rogue).hex(), "g": 0})
        nonce = "cd" * 32
        answers = [receipt("wit1", seed=rogue, generation=0, nonce=nonce)] + [
            receipt(w, generation=0, nonce=nonce) for w in ("wit2", "wit4")]
        with node.installed():
            return M.verify_seed_answers("wit3", presented, "w1", nonce, STATE, answers) is None
    raise AssertionError(name)


def validator_cfg(vid: str, ids: Sequence[str], pinned: Dict[int, Dict[str, Any]], eps: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {"validator_id": vid, "all_validators": list(ids), "genesis_epoch": 1,
            "pinned_rosters": {str(k): json.loads(json.dumps(v)) for k, v in pinned.items()},
            "witness_endpoints": [{k: v for k, v in e.items() if v is not None or k != "anchor_generation"} for e in eps]}


# ----------------------------------------------------------------------------- function-level tests

class GateTests(unittest.TestCase):
    def test_a_call_outside_a_context_is_refused(self):
        rows = Rows()
        node = make_node(rows, chain=strict_chain())
        body, sig = vote(1, "w1")
        with node.installed():
            self.assertFalse(M.ed25519_verify_any(bytes.fromhex(KR.pub_hex("w1")), body, bytes.fromhex(sig)))
            self.assertTrue(M.ed25519_verify(bytes.fromhex(KR.pub_hex("w1")), body, bytes.fromhex(sig)),
                            "the signature is valid: the refusal is the gate's")
        self.assertEqual([r["code"] for r in rows.events()], ["NO_CONTEXT"])
        self.assertTrue(M.ed25519_verify_any(bytes.fromhex(KR.pub_hex("w1")), body, bytes.fromhex(sig)), "restored")

    def test_a_key_outside_the_context_is_refused(self):
        rows = Rows()
        node = make_node(rows, chain=strict_chain())
        body, sig = vote(1, "w1")
        with node.gate.context(PN.Context("consensus", C.STRICT, frozenset({bytes.fromhex(KR.pub_hex("w2"))}))):
            self.assertFalse(node.gate.verify(bytes.fromhex(KR.pub_hex("w1")), body, bytes.fromhex(sig)))
        self.assertEqual(rows.events()[0]["code"], "KEY_NOT_AUTHORIZED")

    def test_the_memo_is_keyed_by_policy(self):
        rows = Rows()
        node = make_node(rows, chain=strict_chain())
        body, sig = vote(1, "w1", bad=True)
        key = bytes.fromhex(KR.pub_hex("w1"))
        verdicts = []
        for pol in (C.LEGACY, C.STRICT, C.LEGACY, C.STRICT):
            with node.gate.context(PN.Context("consensus", pol, frozenset({key}))):
                verdicts.append(node.gate.verify(key, body, bytes.fromhex(sig)))
        self.assertEqual(verdicts, [True, False, True, False])
        self.assertEqual([r["memo"] for r in rows], [False, False, True, True])
        self.assertEqual(rows[1]["reason"], "R_IDENTITY")

    def test_a_verifier_failure_is_a_rejection_and_is_not_cached(self):
        rows = Rows()
        node = PN.PolicyNode(M, binary="/nonexistent/woven-strict-diff", log=rows.append,
                             chain=C.CertifiedChain.from_sidecar(strict_chain(), ref_verify))
        body, sig = vote(1, "w1")
        key = bytes.fromhex(KR.pub_hex("w1"))
        with node.gate.context(PN.Context("consensus", C.STRICT, frozenset({key}))):
            self.assertFalse(node.gate.verify(key, body, bytes.fromhex(sig)))
            self.assertFalse(node.gate.verify(key, body, bytes.fromhex(sig)))
        self.assertEqual([r["code"] for r in rows.events()], ["VERIFIER_FAILED", "VERIFIER_FAILED"])


class ConsensusRouting(unittest.TestCase):
    def setUp(self):
        self.rows = Rows()
        self.node = make_node(self.rows, chain=cutover_chain())

    def test_votes_and_proposals_take_the_policy_of_their_signed_epoch(self):
        with self.node.installed():
            self.assertTrue(KR.verify_hex("w2", *vote(1, "w2", bad=True)), "LEGACY-0 epoch 1 accepts R = identity")
            self.assertFalse(KR.verify_hex("w2", *vote(2, "w2", bad=True)), "STRICT-1 epoch 2 rejects it")
            self.assertTrue(KR.verify_hex("w2", *vote(2, "w2")))
            self.assertTrue(KR.verify_hex("w1", *proposal(1, "w1", bad=True)))
            self.assertFalse(KR.verify_hex("w1", *proposal(2, "w1", bad=True)))
            self.assertTrue(KR.verify_hex("w5", *proposal(2, "w5")))
        got = [(r["epoch"], r["policy"], r["verifier"], r["ok"], r["reason"]) for r in self.rows]
        self.assertEqual(got, [(1, C.LEGACY, "legacy", True, ""), (2, C.STRICT, "strict-boundary", False, "R_IDENTITY"),
                               (2, C.STRICT, "strict-boundary", True, "OK"), (1, C.LEGACY, "legacy", True, ""),
                               (2, C.STRICT, "strict-boundary", False, "R_IDENTITY"),
                               (2, C.STRICT, "strict-boundary", True, "OK")])

    def test_context_failures_are_refusals_never_fallbacks(self):
        with self.node.installed():
            self.assertFalse(KR.verify_hex("w2", *vote(3, "w2")))                    # uncertified epoch
            self.assertFalse(KR.verify_hex("w4", *vote(2, "w4")))                    # not a member of epoch 2
            self.assertFalse(KR.verify_hex("w5", *vote(1, "w5")))                    # not a member of epoch 1
            self.assertFalse(KR.verify_hex("w2", *vote(2, "w2", domain="woven.other")))
            body, sig = vote(2, "w2")
            self.assertFalse(KR.verify_hex("w3", body, sig))                         # body names another signer
            self.assertFalse(KR.verify_hex("w2", b'{"type":"RECEIPT","epoch":2}', sig))
            other = M.Ed25519Keyring(TEN, domain_seed="another-keyring")
            self.assertFalse(other.verify_hex("w2", body, other.sign_hex("w2", body)))   # keyring key not certified
        self.assertEqual([r["code"] for r in self.rows.events()],
                         ["UNKNOWN_EPOCH", "NOT_MEMBER", "NOT_MEMBER", "BODY_MISMATCH", "BODY_MISMATCH",
                          "NOT_CONSENSUS", "KEYRING_MISMATCH"])
        self.assertEqual([r for r in self.rows if "event" not in r], [], "the gate was never reached")


def precommit_qc(epoch: int, bad: str, ids: Sequence[str] = EIGHT) -> Any:
    """An epoch-`epoch` PRECOMMIT certificate signed by every member of `ids`, `bad` signing R = identity."""
    votes = []
    for v in ids:
        body = M.SignedVote("woven.p5", epoch, 3, 0, "PRECOMMIT", "blk", v, "").body_bytes()
        sig = identity_r_signature(vseed(v), body).hex() if v == bad else KR.sign_hex(v, body)
        votes.append(M.SignedVote("woven.p5", epoch, 3, 0, "PRECOMMIT", "blk", v, sig))
    return M.QuorumCert("woven.p5", epoch, 3, 0, "PRECOMMIT", "blk", tuple(votes))


class QuorumCertificates(unittest.TestCase):
    """The runner's own verify_qc_for_roster on both axes: an R = identity vote of a Warp (w4) or a
    Weft (e4) member makes the certificate invalid under STRICT-1 and not under LEGACY-0. In the
    clusters such votes are dropped at intake, so no certificate carrying one is ever formed there."""

    def check(self, chain: Dict[str, Any], bad: str) -> Tuple[bool, Rows]:
        rows = Rows()
        signer = types.SimpleNamespace(keyring=KR)
        with make_node(rows, chain=chain).installed():
            try:
                M.MultiHeightDurableSigner.verify_qc_for_roster(signer, R_E1, precommit_qc(1, bad), 3, 0, "PRECOMMIT", "blk")
                return True, rows
            except M.SignerRejection:
                return False, rows

    def test_strict_rejects_a_certificate_with_an_r_identity_vote_on_either_axis(self):
        for bad in ("w4", "e4"):
            with self.subTest(bad=bad):
                ok, rows = self.check(strict_chain(), bad)
                self.assertFalse(ok)
                refused = [r for r in rows if "event" not in r and not r["ok"]]
                self.assertEqual({(r["vid"], r["reason"], r["policy"]) for r in refused}, {(bad, "R_IDENTITY", C.STRICT)})
                self.assertTrue(all(category(r["stack"]) == "quorum_certificate" for r in refused), refused)

    def test_legacy_accepts_the_same_certificate(self):
        for bad in ("w4", "e4"):
            with self.subTest(bad=bad):
                ok, rows = self.check(cutover_chain(), bad)
                self.assertTrue(ok)
                self.assertEqual({(r["ok"], r["policy"]) for r in rows if "event" not in r}, {(True, C.LEGACY)})

    def test_a_certificate_of_valid_votes_passes_under_strict(self):
        ok, rows = self.check(strict_chain(), bad="none")
        self.assertTrue(ok)
        self.assertEqual(len([r for r in rows if "event" not in r and r["ok"]]), len(EIGHT))


class WitnessRouting(unittest.TestCase):
    def node(self, policy: str, rows: Rows) -> PN.PolicyNode:
        return make_node(rows, manifest=manifest_for("w1", endpoints(), policy))

    def test_receipts_take_the_manifest_policy(self):
        for policy, bad_ok in ((C.STRICT, False), (C.LEGACY, True)):
            rows = Rows()
            with self.subTest(policy=policy), self.node(policy, rows).installed():
                self.assertIsNotNone(M.parse_witness_reply(raw(receipt("wit1")), wendpoint("wit1"), True))
                self.assertEqual(M.parse_witness_reply(raw(receipt("wit4", bad=True)), wendpoint("wit4"), True) is not None, bad_ok)
            self.assertEqual({r["policy"] for r in rows}, {policy})

    def test_a_reply_cannot_choose_its_policy(self):
        rows = Rows()
        with self.node(C.STRICT, rows).installed():
            claimed = receipt("wit4", bad=True, extra={"sig_policy": C.LEGACY})
            self.assertIsNone(M.parse_witness_reply(raw(claimed), wendpoint("wit4"), True))
        self.assertEqual(rows[-1]["policy"], C.STRICT)

    def test_an_endpoint_that_is_not_the_manifests_quarantines(self):
        rows = Rows()
        rogue = hashlib.sha256(b"rogue witness").digest()
        with self.node(C.STRICT, rows).installed():
            moved = wendpoint("wit4", ed25519_pub_hex=spec_pub(rogue).hex())
            self.assertIsNone(M.parse_witness_reply(raw(receipt("wit4", seed=rogue)), moved, True))
            self.assertIsNone(M.parse_witness_reply(raw(receipt("wit1")), wendpoint("wit1"), True), "quarantined")
            self.assertIsNone(M.parse_witness_reply(raw(receipt("wit1")), wendpoint("wit1", port=1), True))
        self.assertEqual([(r["event"], r["code"]) for r in rows.events()],
                         [("quarantine", "MANIFEST_MISMATCH"), ("refused", "QUARANTINED"), ("refused", "QUARANTINED")])
        self.assertEqual([r for r in rows if "event" not in r], [])

    def test_unsigned_exchanges_never_reach_the_gate(self):
        rows = Rows()
        with self.node(C.STRICT, rows).installed():
            self.assertIsNotNone(M.parse_witness_reply(raw({"ok": True, "witness_id": "wit1"}), wendpoint("wit1"), False))
        self.assertEqual(list(rows), [])


class SeedRouting(unittest.TestCase):
    PEERS = {w: {"pub": wpub(w), "g": 0} for w in WITS}
    NONCE = "ab" * 32

    def answers(self, bad: Sequence[str] = ()) -> List[Dict[str, Any]]:
        return [receipt(w, bad=w in bad, generation=0, nonce=self.NONCE) for w in ("wit1", "wit2", "wit4")]

    def test_seed_answers_take_the_seed_config_policy(self):
        for policy, expect in ((C.STRICT, "seed_bad_signature"), (C.LEGACY, None)):
            rows = Rows()
            node = make_node(rows, seed_config=seed_config_for("wit3", 0, self.PEERS, policy))
            with self.subTest(policy=policy), node.installed():
                self.assertIsNone(M.verify_seed_answers("wit3", self.PEERS, "w1", self.NONCE, STATE, self.answers()))
                self.assertEqual(M.verify_seed_answers("wit3", self.PEERS, "w1", self.NONCE, STATE,
                                                       self.answers(bad=("wit1",))), expect)
            self.assertEqual({r["policy"] for r in rows}, {policy})

    def test_a_peer_set_that_is_not_the_configs_quarantines(self):
        rows = Rows()
        node = make_node(rows, seed_config=seed_config_for("wit3", 0, self.PEERS, C.STRICT))
        changed = dict(self.PEERS, wit4={"pub": self.PEERS["wit4"]["pub"], "g": 1})
        with node.installed():
            self.assertEqual(M.verify_seed_answers("wit3", changed, "w1", self.NONCE, STATE, self.answers()), PN.SEED_QUARANTINE)
            self.assertEqual(M.verify_seed_answers("wit3", self.PEERS, "w1", self.NONCE, STATE, self.answers()), PN.SEED_QUARANTINE)
        self.assertEqual([r["code"] for r in rows.events()], ["SEED_CONFIG_MISMATCH", "QUARANTINED"])

    def test_a_witness_without_a_seed_config_never_seeds(self):
        rows = Rows()
        with make_node(rows).installed():
            self.assertEqual(M.verify_seed_answers("wit3", self.PEERS, "w1", self.NONCE, STATE, self.answers()), PN.SEED_QUARANTINE)


class Startup(unittest.TestCase):
    def setUp(self):
        self.eps = endpoints()
        self.cfg = validator_cfg("w1", TEN, {1: R_E1.to_dict(), 2: R_E2.to_dict()}, self.eps)
        self.man = manifest_for("w1", self.eps, C.STRICT)

    def start(self, cfg=None, sidecar=None):
        return PN.startup_validator(M, cfg or self.cfg, sidecar or validator_sidecar(cutover_chain(), self.man),
                                    binary=binary(), log=Rows().append, registry_state=state_path())

    def code(self, fn) -> str:
        try:
            fn()
        except (PN.StartupError, C.CertError) as e:
            return e.code
        return "STARTED"

    def test_a_consistent_validator_starts(self):
        node = self.start()
        self.assertEqual((node.chain.epochs, node.chain.policy_of(2), node.manifest.sig_policy), ((1, 2), C.STRICT, C.STRICT))

    def test_the_cfg_must_match_the_certified_chain(self):
        for name, change in (("genesis", lambda c: c.update(genesis_epoch=2)),
                             ("extra epoch", lambda c: c["pinned_rosters"].update({"3": R_E2.to_dict()})),
                             ("member", lambda c: c["pinned_rosters"]["2"].update(warp=["w1", "w2", "w3", "w4"]))):
            cfg = json.loads(json.dumps(self.cfg))
            change(cfg)
            with self.subTest(name):
                self.assertEqual(self.code(lambda: self.start(cfg)), "CONFIG_MISMATCH")
        cfg = dict(self.cfg, all_validators=list(EIGHT))
        self.assertEqual(self.code(lambda: self.start(cfg)), "KEYRING_MISMATCH")

    def test_the_manifest_must_be_the_pinned_one_for_these_endpoints(self):
        moved = [dict(e, port=e["port"] + 100) if e["witness_id"] == "wit2" else e for e in self.eps]
        self.assertEqual(self.code(lambda: self.start(dict(self.cfg, witness_endpoints=moved))), "MANIFEST_MISMATCH")
        self.assertEqual(self.code(lambda: self.start(dict(self.cfg, validator_id="w2"))), "MANIFEST_MISMATCH")
        sc = validator_sidecar(cutover_chain(), self.man)
        sc["trust"]["manifest_digest"] = "0" * 64
        self.assertEqual(self.code(lambda: self.start(sidecar=sc)), "CONFIG_PIN")
        sc = validator_sidecar(cutover_chain(), self.man)
        sc["trust"]["config_authority_key"] = wpub("wit1")
        self.assertEqual(self.code(lambda: self.start(sidecar=sc)), "CONFIG_AUTHORITY")

    def test_mixed_clusters_and_mixed_order_witness_keys_are_refused(self):
        mixed = C.WitnessClusterManifest("w1", 0, C.STRICT, tuple(
            C.EndpointRecord(**dict(r.__dict__, sig_policy=C.LEGACY if r.witness_id == "wit2" else C.STRICT))
            for r in self.man.endpoints))
        self.assertEqual(self.code(lambda: C.sign_config(mixed, C.RESEARCH_CONFIG_AUTHORITY_SEED)), "MIXED_POLICY")
        env = {"body": mixed.to_body(), "authority_key": AUTH.hex(),
               "sig": spec_sign(C.RESEARCH_CONFIG_AUTHORITY_SEED, mixed.signed_bytes())}
        sc = dict(validator_sidecar(cutover_chain(), self.man), manifest=env)
        sc["trust"] = dict(sc["trust"], manifest_digest=mixed.digest())
        self.assertEqual(self.code(lambda: self.start(sidecar=sc)), "MIXED_POLICY")
        t8 = spec.decode_permissive(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
        mixed_key = spec.encode_point(spec.point_add(spec.decode_permissive(bytes.fromhex(wpub("wit3"))), t8)).hex()
        eps = [dict(e, ed25519_pub_hex=mixed_key) if e["witness_id"] == "wit3" else e for e in self.eps]
        bad = manifest_for("w1", eps, C.STRICT)
        env = {"body": bad.to_body(), "authority_key": AUTH.hex(), "sig": spec_sign(C.RESEARCH_CONFIG_AUTHORITY_SEED, bad.signed_bytes())}
        sc = dict(validator_sidecar(cutover_chain(), self.man), manifest=env)
        sc["trust"] = dict(sc["trust"], manifest_digest=bad.digest())
        self.assertEqual(self.code(lambda: self.start(dict(self.cfg, witness_endpoints=eps), sc)), "KEY_NOT_ADMITTED")

    def test_witness_startup_checks_its_seed_config(self):
        with tempfile.TemporaryDirectory() as td:
            peers = {w: {"pub": wpub(w), "g": 0} for w in WITS}
            pp = Path(td) / "peers.json"
            pp.write_text(json.dumps(peers), encoding="utf-8")
            cfg = {"witness_id": "wit3", "seed_hex": wseed("wit3").hex(), "anchor_path": str(Path(td) / "a"),
                   "anchor_generation": 0, "peers_path": str(pp)}
            sc = seed_config_for("wit3", 0, peers, C.STRICT)

            def start(c=cfg, s=None):
                return PN.startup_witness(M, c, s or witness_sidecar(sc), binary=binary(), log=Rows().append,
                                          registry_state=state_path())
            self.assertEqual(start().seed_config, sc)
            self.assertEqual(self.code(lambda: start(dict(cfg, anchor_generation=1))), "SEED_CONFIG_MISMATCH")
            self.assertEqual(self.code(lambda: start(dict(cfg, seed_hex=wseed("wit2").hex()))), "SEED_CONFIG_MISMATCH")
            pp.write_text(json.dumps(dict(peers, wit1={"pub": wpub("wit1"), "g": 2})), encoding="utf-8")
            self.assertEqual(self.code(lambda: start()), "SEED_CONFIG_MISMATCH")
            self.assertEqual(self.code(lambda: start(dict(cfg, anchor_path=None, peers_path=None))), "SIDECAR_MALFORMED")
            self.assertEqual(self.code(lambda: start({"witness_id": "wit3"}, witness_sidecar(None))), "STARTED")

    def test_the_cli_refuses_to_start_with_exit_status_3(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = dict(self.cfg, genesis_epoch=2)
            cp, sp, lp = Path(td) / "cfg.json", Path(td) / "side.json", Path(td) / "log.jsonl"
            cp.write_text(json.dumps(cfg), encoding="utf-8")
            sp.write_text(json.dumps(validator_sidecar(cutover_chain(), self.man)), encoding="utf-8")
            r = subprocess.run([sys.executable, "-I", str(NODE), "--role", "validator", "--cfg", str(cp), "--sidecar", str(sp),
                                "--bin", binary(), "--log", str(lp)], capture_output=True, text=True, timeout=120, check=False)
            self.assertEqual(r.returncode, PN.EXIT_REFUSED, r.stderr[-2000:])
            self.assertIn("CONFIG_MISMATCH", r.stderr)
            self.assertEqual(json.loads(lp.read_text(encoding="utf-8").splitlines()[-1])["code"], "CONFIG_MISMATCH")


def spec_sign(seed: bytes, msg: bytes) -> str:
    from ed25519_strict import corpus
    return corpus.sign(seed, msg).hex()


class BypassMutations(unittest.TestCase):
    def test_every_mutation_has_a_scenario(self):
        for name in PN.MUTATIONS:
            with self.subTest(mutation=name):
                self.assertFalse(breach(None, name), "the design holds")
                self.assertTrue(breach(name, name), "the planted bypass is detected")


# ----------------------------------------------------------------------------- clusters

class _Shim:
    """The runner's `subprocess` while the rig starts nodes: `<runner> --validator|--witness cfg` is
    started as policy_node.py with a sidecar. Everything else is the real module."""

    def __init__(self, real: Any, command_for: Callable[[str, str], List[str]]) -> None:
        self._real, self._command_for = real, command_for

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def Popen(self, args, **kw):  # noqa: N802
        if len(args) == 4 and args[2] in ("--validator", "--witness"):
            args = self._command_for(args[2][2:], args[3])
        return self._real.Popen(args, **kw)


SCENARIOS: Dict[str, Dict[str, Any]] = {
    "strict_genesis": {"vids": EIGHT, "byz": ("w4", "e4"), "wit_byz": None, "chain": "strict", "manifest": C.STRICT,
                       "restart": "w1"},
    "strict_witness_startup": {"vids": EIGHT, "byz": (), "wit_byz": "wit4", "chain": "strict", "manifest": C.STRICT,
                               "stall": True},
    "silent_witness_control": {"vids": EIGHT, "byz": (), "wit_byz": None, "chain": "strict", "manifest": None,
                               "plain": True, "silent": "wit4", "stall": True},
    "legacy_cutover": {"vids": TEN, "byz": ("w2",), "wit_byz": "wit4", "chain": "cutover", "manifest": C.LEGACY},
    "mutant_consensus_legacy": {"vids": EIGHT, "byz": ("w4", "e4"), "wit_byz": None, "chain": "strict",
                                "manifest": C.STRICT, "mutation": "consensus_legacy"},
}


class Run:
    def __init__(self, name: str, sc: Dict[str, Any], honest: Tuple[str, ...], finished: bool, seconds: float,
                 statuses: Dict[str, Any], logs: Dict[str, Rows], chain: C.CertifiedChain,
                 manifest_policy: Optional[str], seed: Optional[Dict[str, Any]] = None,
                 exits: Optional[Dict[str, Optional[int]]] = None) -> None:
        self.name, self.sc, self.honest, self.finished, self.seconds = name, sc, honest, finished, seconds
        self.statuses, self.logs, self.chain, self.manifest_policy, self.seed = statuses, logs, chain, manifest_policy, seed
        self.exits = exits or {}

    def rows(self, nodes: Optional[Sequence[str]] = None) -> List[Tuple[str, dict]]:
        return [(v, r) for v in (nodes or self.honest) for r in self.logs.get(v, [])]

    def heights(self) -> Dict[str, Optional[int]]:
        return {v: (self.statuses.get(v) or {}).get("height") for v in self.honest}

    def conflicting_heights(self) -> List[int]:
        bad = []
        for h in range(HEIGHTS):
            vals = {(st["commits"][str(h)]["epoch"], st["commits"][str(h)]["value"])
                    for st in self.statuses.values() if st and str(h) in st.get("commits", {})}
            if len(vals) > 1:
                bad.append(h)
        return bad

    def commits_with(self, signer: str) -> Dict[str, List[int]]:
        out = {}
        for v in self.honest:
            commits = (self.statuses.get(v) or {}).get("commits", {})
            out[v] = sorted(int(h) for h, c in commits.items() if signer in c.get("signers", []))
        return out


def category(stack: Sequence[str]) -> str:
    """The runner verification path of a consensus call, from its runner frames (innermost first).
    The runner's own Keyring.verify_hex frame says nothing about the path, so it is skipped."""
    stack = list(stack)
    while stack and stack[0].split(":")[0] == "verify_hex":
        stack.pop(0)
    names = [s.split(":")[0] for s in stack]
    if "_startup_reconstruct" in names:
        return "recovery"
    if "verify_lock_cert" in names:
        return "lock_certificate"
    if "verify_proposal" in names:
        return "proposal_proof_qc" if "verify_qc_for_roster" in names else "proposal"
    if names and names[0] == "verify_qc_for_roster":
        return "commit_certificate" if len(stack) > 1 and stack[1] == "run_validator_node:3871" else "quorum_certificate"
    if names and names[0] == "run_validator_node":
        return "vote_intake"
    return "other:" + "/".join(names[:3])


def invariant_violations(run: Run, nodes: Optional[Sequence[str]] = None) -> List[str]:
    """Accept(x) => AuthorizedContext(x), and Accept(x) and P(C_x) = STRICT => StrictVerify(x), on every
    accepted input of the honest nodes, with C_x re-derived here from the input and the certified
    material, and StrictVerify the Python reference."""
    inputs: Dict[str, Tuple[bytes, bytes, bytes]] = {}
    for _v, r in run.rows(nodes):
        if "pub" in r:
            inputs[r["k"]] = (bytes.fromhex(r["pub"]), bytes.fromhex(r["msg"]), bytes.fromhex(r["sig"]))
    witness_keys = {bytes.fromhex(wpub(w)) for w in WITS}
    strict_ok: Dict[str, bool] = {}
    out = []
    for v, r in run.rows(nodes):
        if "event" in r or not r["ok"]:
            continue
        pub, msg, sig = inputs[r["k"]]
        if r["boundary"] == "consensus":
            ep = consensus_epoch(msg)
            try:
                roster = run.chain.roster(ep)
            except C.CertError:
                out.append(f"{v}: accepted a consensus input of uncertified epoch {ep}")
                continue
            body = json.loads(msg.decode("utf-8"))
            signer = body.get("signer") if body.get("type") == "VOTE" else body.get("proposer")
            if roster.key(signer) != pub:
                out.append(f"{v}: accepted a consensus input not signed with the certified key of {signer}")
                continue
            expected = roster.sig_policy
        elif r["boundary"] == "witness":
            if pub not in witness_keys or run.manifest_policy is None:
                out.append(f"{v}: accepted a receipt under a key outside the manifest")
                continue
            expected = run.manifest_policy
        elif r["boundary"] == "seed":
            assert run.seed is not None
            if pub not in run.seed["keys"]:
                out.append(f"{v}: accepted a seed answer under a key outside the seed config")
                continue
            expected = run.seed["policy"]
        else:
            out.append(f"{v}: accepted outside an authorized context ({r['boundary']})")
            continue
        if r["policy"] != expected:
            out.append(f"{v}: {r['boundary']} input under {r['policy']}, certified context is {expected}")
        if expected == C.STRICT:
            if r["k"] not in strict_ok:
                strict_ok[r["k"]] = spec.verify_spec(pub, msg, sig)[0]
            if not strict_ok[r["k"]]:
                out.append(f"{v}: accepted under a STRICT-1 context but StrictVerify rejects ({r['boundary']}, {r['vid']})")
    return out


def _read_logs(logs_dir: Path, names: Sequence[str]) -> Dict[str, Rows]:
    out = {}
    for v in names:
        p = logs_dir / f"{v}.jsonl"
        out[v] = Rows(json.loads(line) for line in p.read_text(encoding="utf-8").splitlines()) if p.exists() else Rows()
    return out


def run_cluster(name: str, root: Path) -> Run:
    """A scenario of SCENARIOS on the runner's TestnetRig. With "plain", the runner runs unwrapped (no
    policy node); with "silent", that witness is stopped before any validator starts."""
    sc = SCENARIOS[name]
    wait_s = sc.get("wait_s", WAIT_S)
    plain = sc.get("plain", False)
    vids: Tuple[str, ...] = sc["vids"]
    byz: Tuple[str, ...] = sc["byz"]
    honest = tuple(v for v in vids if v not in byz)
    chain = cutover_chain() if sc["chain"] == "cutover" else strict_chain()
    rosters = {1: R_E1, 2: R_E2} if sc["chain"] == "cutover" else {1: R_E1}
    h_vals = ({0: "blk_h0_e1", 1: "blk_h1_rot|next_epoch=2", 2: "blk_h2_e2", 3: "blk_h3_e2"} if sc["chain"] == "cutover"
              else {h: f"blk_h{h}_{name}" for h in range(HEIGHTS)})
    logs_dir = root / "verdicts"
    side_dir = root / "sidecars"
    logs_dir.mkdir(parents=True)
    side_dir.mkdir()

    registry = registry_with()
    admitted: set = set()

    def command_for(role: str, cfg_path: str) -> List[str]:
        cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
        me = cfg["validator_id"] if role == "validator" else cfg["witness_id"]
        if role == "validator":
            man = manifest_for(me, cfg["witness_endpoints"], sc["manifest"])
            if man.digest() not in admitted:          # a restart keeps its admission (and its high-water file)
                registry.admit(man, P5_DOMAIN)
                admitted.add(man.digest())
            side = validator_sidecar(chain, man, registry)
        else:
            side = witness_sidecar(None)
        sp = side_dir / f"{me}.json"
        sp.write_text(json.dumps(side), encoding="utf-8")
        cmd = [sys.executable, "-I", str(NODE), "--role", role, "--cfg", cfg_path, "--sidecar", str(sp),
               "--bin", binary(), "--log", str(logs_dir / f"{me}.jsonl"),
               "--registry-state", str(side_dir / f"{me}.high-water.json")]
        if me in byz or me == sc.get("wit_byz"):
            cmd.append("--identity-r")
        elif sc.get("mutation") and role == "validator":
            cmd += ["--mutation", sc["mutation"]]
        return cmd

    tr = M.TestnetRig(root / "rig", vids)
    real = M.subprocess
    t0 = time.monotonic()
    try:
        M.subprocess = real if plain else _Shim(real, command_for)
        try:
            eps = tr.start_witnesses()
            if sc.get("silent"):
                p = tr.wit_procs[sc["silent"]]
                p.terminate()
                p.wait(timeout=10)
            for v in vids:
                tr.start_validator(v, eps, rosters, h_vals, target_heights=HEIGHTS)
        finally:
            M.subprocess = real
        exits: Dict[str, Optional[int]] = {}
        if sc.get("stall"):
            # Positive evidence of the stall: every validator gives up and writes the runner's own
            # quarantined status, with witnesses_silent (continuity_undecided), then exits.
            M._wait_for_condition(
                lambda: all((st := tr.read_status(v)) is not None and "quarantined" in st for v in honest),
                timeout_s=STALL_WAIT_S)
            for v in honest:
                try:
                    exits[v] = tr.val_procs[v].wait(timeout=10)
                except subprocess.TimeoutExpired:
                    exits[v] = None
            finished = all((tr.read_status(v) or {}).get("height") == HEIGHTS for v in honest)
        else:
            finished = M._wait_for_condition(
                lambda: all((st := tr.read_status(v)) is not None and st.get("height") == HEIGHTS for v in honest),
                timeout_s=wait_s)
        seconds = time.monotonic() - t0
        statuses = {v: tr.read_status(v) for v in honest}
        restart = sc.get("restart")
        if restart and finished:
            p = tr.val_procs[restart]
            p.terminate()
            p.wait(timeout=10)
            for f in (p.stdout, p.stderr):
                if f is not None:
                    f.close()
            M.subprocess = _Shim(real, command_for)
            try:
                tr.start_validator(restart, eps, rosters, h_vals, target_heights=HEIGHTS)
            finally:
                M.subprocess = real
            M._wait_for_condition(lambda: any("_startup_reconstruct" in "".join(r.get("stack", []))
                                              for r in _read_logs(logs_dir, [restart])[restart]), timeout_s=15.0)
            time.sleep(1.0)
    finally:
        M.subprocess = real
        procs = list(tr.val_procs.values())
        tr.stop_all()
        for proc in procs:
            for f in (proc.stdout, proc.stderr):
                if f is not None:
                    f.close()
    logs = _read_logs(logs_dir, tuple(vids) + WITS)
    return Run(name, sc, honest, finished, seconds, statuses, logs, C.CertifiedChain.from_sidecar(chain, ref_verify),
               sc["manifest"], exits=exits)


def run_seed(policy: str, root: Path) -> Run:
    """Anchored witnesses; wit3 re-enrolled; wit1 signs R = identity; the seed driven by a plain client."""
    logs_dir = root / "verdicts"
    side_dir = root / "sidecars"
    logs_dir.mkdir(parents=True)
    side_dir.mkdir()

    registry = registry_with()
    admitted: set = set()

    def command_for(role: str, cfg_path: str) -> List[str]:
        assert role == "witness", role
        cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
        me = cfg["witness_id"]
        peers = json.loads(Path(cfg["peers_path"]).read_text(encoding="utf-8"))
        sconf = seed_config_for(me, int(cfg["anchor_generation"]), peers, policy)
        if sconf.digest() not in admitted:
            registry.admit(sconf, P5_DOMAIN)
            admitted.add(sconf.digest())
        side = witness_sidecar(sconf, registry)
        sp = side_dir / f"{me}-g{cfg['anchor_generation']}.json"
        sp.write_text(json.dumps(side), encoding="utf-8")
        cmd = [sys.executable, "-I", str(NODE), "--role", "witness", "--cfg", cfg_path, "--sidecar", str(sp),
               "--bin", binary(), "--log", str(logs_dir / f"{me}.jsonl"),
               "--registry-state", str(side_dir / f"{me}.high-water.json")]
        return cmd + (["--identity-r"] if me == "wit1" else [])

    tr = M.TestnetRig(root / "rig", EIGHT, anchored=True)
    real = M.subprocess
    t0 = time.monotonic()
    try:
        M.subprocess = _Shim(real, command_for)
        try:
            eps = tr.start_witnesses()
            key, crt, _ = tr.pki.validator_certs["w1"]
            client = M.PinnedMTLSWitnessClient(tuple(M.WitnessEndpoint(**e) for e in eps), tr.pki.ca_crt, crt, key)
            adv = {"op": "ADVANCE", "v": M.WITNESS_PROTOCOL, "key_id": "w1", "height": 0, "seq": 2, "max_round": 0,
                   "lock_round": -1, "lock_val": "Nil", "op_digest": "a" * 64}
            stored = [client.rpc_one(e, adv) is not None for e in client.endpoints]
            eps = tr.reenroll_witness("wit3")
        finally:
            M.subprocess = real
        client = M.PinnedMTLSWitnessClient(tuple(M.WitnessEndpoint(**e) for e in eps), tr.pki.ca_crt, crt, key)
        seeded = client.seed_unseeded("w1")
        ep3 = next(e for e in client.endpoints if e.witness_id == "wit3")
        refusal = client.last_refusal(ep3, "w1", op="SEED")
        seconds = time.monotonic() - t0
        peer_keys = frozenset(bytes.fromhex(tr.wit_pubs[w]) for w in WITS if w != "wit3")
    finally:
        M.subprocess = real
        tr.stop_all()
    logs = _read_logs(logs_dir, WITS)
    run = Run(f"seed_{'strict' if policy == C.STRICT else 'legacy'}", {}, WITS, True, seconds, {}, logs,
              C.CertifiedChain.from_sidecar(strict_chain(), ref_verify), None,
              seed={"policy": policy, "keys": peer_keys, "seeded": seeded, "refusal": refusal, "stored": stored,
                    "wit1_key": bytes.fromhex(tr.wit_pubs["wit1"])})
    return run


_RUNS: Dict[str, Run] = {}


def measured(name: str) -> Run:
    if name not in _RUNS:
        with tempfile.TemporaryDirectory() as td:
            if name == "seed_strict":
                _RUNS[name] = run_seed(C.STRICT, Path(td))
            elif name == "seed_legacy":
                _RUNS[name] = run_seed(C.LEGACY, Path(td))
            else:
                _RUNS[name] = run_cluster(name, Path(td))
    return _RUNS[name]


def consensus_rows(run: Run) -> List[Tuple[str, dict]]:
    return [(v, r) for v, r in run.rows() if "event" not in r and r["boundary"] == "consensus"]


class Clusters(unittest.TestCase):
    def test_no_node_ran_without_starting_its_policy_node(self):
        for name in (n for n, sc in SCENARIOS.items() if not sc.get("plain")):
            r = measured(name)
            with self.subTest(scenario=name):
                for v in r.sc["vids"] + tuple(w for w in WITS if w != r.sc.get("silent")):
                    started = [x for x in r.logs[v] if x.get("event") == "started"]
                    self.assertTrue(started, f"{v} never started")
                    self.assertFalse([x for x in r.logs[v] if x.get("event") == "startup_refused"])

    def test_live_and_safe(self):
        for name in ("strict_genesis", "legacy_cutover"):
            r = measured(name)
            with self.subTest(scenario=name):
                self.assertTrue(r.finished, f"{name}: {r.heights()}")
                self.assertEqual(r.conflicting_heights(), [])

    def test_the_invariant_holds_on_every_accepted_input(self):
        for name in ("strict_genesis", "legacy_cutover"):
            with self.subTest(scenario=name):
                self.assertEqual(invariant_violations(measured(name)), [])

    def test_the_invariant_audit_detects_the_consensus_bypass(self):
        r = measured("mutant_consensus_legacy")
        v = invariant_violations(r)
        self.assertGreater(len(v), 0)
        self.assertTrue(all("certified context is WOVEN-ED25519-STRICT-1" in x or "StrictVerify rejects" in x for x in v), v[:5])

    def test_no_call_reaches_the_verifier_without_a_context(self):
        """Every node process of every wrapped run: honest and Byzantine validators and the witnesses."""
        for name in [n for n, sc in SCENARIOS.items() if not sc.get("plain")] + ["seed_strict", "seed_legacy"]:
            with self.subTest(scenario=name):
                r = measured(name)
                self.assertTrue(any(r.logs.values()), "the run logged nothing")
                self.assertEqual([x for logs in r.logs.values() for x in logs if x.get("code") == "NO_CONTEXT"], [])

    def test_every_runner_verification_path_is_routed(self):
        """Measured: each consensus path of the runner reached the gate with a certified context."""
        r = measured("strict_genesis")
        cats = defaultdict(set)
        for _v, x in consensus_rows(r):
            cats[category(x["stack"])].add(x["policy"])
        for c in ("vote_intake", "proposal", "quorum_certificate", "commit_certificate", "lock_certificate", "recovery"):
            with self.subTest(path=c):
                self.assertEqual(cats.get(c), {C.STRICT})
        self.assertEqual([c for c in cats if c.startswith("other")], [], dict(cats))

    def test_strict_rejects_the_byzantine_members_on_both_axes(self):
        r = measured("strict_genesis")
        rejected = [x for _v, x in consensus_rows(r) if not x["ok"]]
        self.assertEqual({x["reason"] for x in rejected}, {"R_IDENTITY"})
        self.assertEqual({x["vid"] for x in rejected}, {"w4", "e4"})
        paths = {(x["vid"], category(x["stack"])) for x in rejected}
        # Each axis's Byzantine member is rejected at vote intake (Warp w4, Weft e4), so no certificate
        # carrying its vote is ever formed here; certificate rejection is tested in QuorumCertificates.
        self.assertLessEqual({("w4", "vote_intake"), ("e4", "vote_intake")}, paths, paths)
        for b in ("w4", "e4"):
            self.assertEqual({v: hs for v, hs in r.commits_with(b).items() if hs}, {})

    def test_strict_manifests_reject_r_identity_receipts(self):
        r = measured("strict_witness_startup")
        w = [x for _v, x in r.rows() if "event" not in x and x["boundary"] == "witness"]
        self.assertEqual({(x["vid"], x["ok"], x["reason"]) for x in w if not x["ok"]}, {("wit4", False, "R_IDENTITY")})
        self.assertEqual({x["vid"] for x in w if x["ok"]}, {"wit1", "wit2", "wit3"})
        self.assertEqual(invariant_violations(r), [])

    def test_a_rejected_witness_stalls_a_fresh_start_like_a_silent_one(self):
        """Measured, and a liveness cost of STRICT-1, not a gate defect: the runner's fresh start needs
        every witness (change 23, continuity_undecided; change 30, bootstrap registration). Under a
        STRICT-1 manifest an R = identity witness is rejected, so it counts as silent, and the cluster
        stalls exactly as the unwrapped runner does with that witness stopped."""
        for name in ("strict_witness_startup", "silent_witness_control"):
            r = measured(name)
            with self.subTest(scenario=name):
                self.assertFalse(r.finished)
                # Every validator ran, waited on its witnesses, gave up and said why (runner 3588-3593):
                # the runner's own continuity_undecided, not a crash and not a policy-node refusal.
                self.assertEqual({v: (st or {}).get("quarantined") for v, st in r.statuses.items()},
                                 {v: True for v in r.honest}, r.statuses)
                self.assertEqual({v: (st or {}).get("witnesses_silent") for v, st in r.statuses.items()},
                                 {v: True for v in r.honest}, r.statuses)
                self.assertEqual(r.exits, {v: 3 for v in r.honest})
                self.assertEqual([x for logs in r.logs.values() for x in logs if x.get("event") == "startup_refused"], [])

    def test_the_cutover_applies_legacy_to_epoch_1_and_strict_to_epoch_2(self):
        r = measured("legacy_cutover")
        rows = consensus_rows(r)
        self.assertEqual({(x["epoch"], x["policy"]) for _v, x in rows}, {(1, C.LEGACY), (2, C.STRICT)})
        e2_w2 = [x for _v, x in rows if x["epoch"] == 2 and x["vid"] == "w2"]
        self.assertTrue(e2_w2)
        self.assertEqual({(x["ok"], x["reason"]) for x in e2_w2}, {(False, "R_IDENTITY")})
        self.assertTrue(any(x["ok"] for _v, x in rows if x["epoch"] == 1 and x["vid"] == "w2"))
        self.assertTrue(all(h < 2 for hs in r.commits_with("w2").values() for h in hs), r.commits_with("w2"))

    def test_legacy_manifests_accept_r_identity_receipts(self):
        r = measured("legacy_cutover")
        w = [x for _v, x in r.rows() if "event" not in x and x["boundary"] == "witness" and x["vid"] == "wit4"]
        self.assertTrue(w)
        self.assertEqual({(x["ok"], x["policy"]) for x in w}, {(True, C.LEGACY)})
        first = next(x for _v, x in r.rows() if x.get("k") == w[0]["k"] and "pub" in x)
        self.assertEqual(spec.verify_spec(bytes.fromhex(first["pub"]), bytes.fromhex(first["msg"]),
                                          bytes.fromhex(first["sig"])), (False, "R_IDENTITY"))

    def test_strict_seed_config_refuses_an_r_identity_seed_answer(self):
        r = measured("seed_strict")
        self.assertEqual(r.seed["stored"], [True] * 4)
        self.assertEqual(r.seed["seeded"], [])
        self.assertEqual(r.seed["refusal"], "seed_bad_signature")
        seed_rows = [x for x in r.logs["wit3"] if "event" not in x and x["boundary"] == "seed"]
        self.assertTrue(seed_rows)
        self.assertEqual({(x["ok"], x["reason"], x["policy"]) for x in seed_rows
                          if bytes.fromhex(next(y for y in r.logs["wit3"] if y.get("k") == x["k"] and "pub" in y)["pub"])
                          == r.seed["wit1_key"]}, {(False, "R_IDENTITY", C.STRICT)})
        self.assertEqual(invariant_violations(r), [])

    def test_legacy_seed_config_accepts_it(self):
        r = measured("seed_legacy")
        self.assertEqual(r.seed["seeded"], ["wit3"])
        seed_rows = [x for x in r.logs["wit3"] if "event" not in x and x["boundary"] == "seed"]
        self.assertEqual({(x["ok"], x["policy"]) for x in seed_rows}, {(True, C.LEGACY)})
        self.assertEqual(invariant_violations(r), [])


def report() -> str:
    out = ["scenario\tfinished\tseconds\theights\tconflicts\tinvariant_violations\tconsensus(policy,ok)\twitness(policy,ok)\tpaths"]
    for name in list(SCENARIOS) + ["seed_strict", "seed_legacy"]:
        r = measured(name)
        cons = defaultdict(int)
        wit = defaultdict(int)
        paths = defaultdict(int)
        for _v, x in r.rows():
            if "event" in x:
                continue
            if x["boundary"] == "consensus":
                cons[f"{x['epoch']}:{x['policy'][-8:]}:{x['ok']}"] += 1
                paths[category(x["stack"])] += 1
            else:
                wit[f"{x['boundary']}:{x['policy'][-8:]}:{x['ok']}"] += 1
        out.append("\t".join((name, str(r.finished), f"{r.seconds:.1f}", json.dumps(r.heights(), sort_keys=True),
                              str(r.conflicting_heights()), str(len(invariant_violations(r))),
                              json.dumps(dict(cons), sort_keys=True), json.dumps(dict(wit), sort_keys=True),
                              json.dumps(dict(paths), sort_keys=True) + (f" seed={r.seed['seeded']}/{r.seed['refusal']}"
                                                                          if r.seed else ""))))
    return "\n".join(out)


if __name__ == "__main__":
    if "--report" in sys.argv:
        sys.argv.remove("--report")
        print(report())
    unittest.main(verbosity=2)

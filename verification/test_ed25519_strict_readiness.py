#!/usr/bin/env python3
"""M3 STRICT-1 readiness: the all-witness acceptance gate before a STRICT-1 manifest is pinned
(owner's final M3 ruling of 2026-12-06, decision 4).

    python3 -I verification/test_ed25519_strict_readiness.py      (stdlib only; never with -O)

What is tested (verification/ed25519_strict/readiness.py):

- Static checks: the candidate manifest is STRICT-1 (NOT_STRICT otherwise), every witness key
  passes strict admission, and the key-policy registry would admit it (REPIN, RETIRED_KEY,
  STALE_GENERATION, DOWNGRADE).
- Live challenges, on the unedited runner's witness daemons (TestnetRig): each of the four
  witnesses answers several fresh, context-bound challenges over real protocol messages:
  - unanchored (protocol 2): an ADVANCE for the readiness probe's own key, whose operation digest
    is the challenge;
  - anchored (protocol 3): a read-only QUERY whose nonce is the challenge.
  Each reply is bound to its challenge, and its signature is verified at the strict boundary
  (`woven-strict-diff --production`, the Rust kernel's strict::admit_public_key and
  conformance::verify_admitted_bytes). The probe also passes every raw reply through the policy
  node's own witness path and records that verdict, which must agree.
- Ready means 4 of 4 witnesses, each with every challenge accepted. The operational quorum stays 3
  of 4; readiness is a migration acceptance condition, not a quorum rule.
- Controls: a witness that signs R = identity fails readiness (the runner's legacy verifier would
  accept the same replies); replies from an earlier run do not answer new challenges; a strict
  boundary that fails gives no fallback; after a restart of the witnesses and of the probe node,
  fresh challenges pass again; and once admitted, the manifest's STRICT-1 binding is recovered
  from the signed registry and high-water file alone after a restart, with rollback refused.
- Every check has a planted mutation (readiness.MUTATIONS) that breaches it, detected here.

Fixture level: the probe identity, keys and configuration authority are research fixtures. This
is a migration acceptance test, not an activation: no manifest is pinned to a running validator,
and M3-CUT-08 stays on HOLD.
"""
from __future__ import annotations

import atexit
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ed25519_strict import certified as C  # noqa: E402
from ed25519_strict import key_registry as R  # noqa: E402
from ed25519_strict import policy_node as PN  # noqa: E402
from ed25519_strict import readiness as RD  # noqa: E402
from ed25519_strict.strict_node import boundary_verdict  # noqa: E402
import test_ed25519_strict_policy_node as pnt  # noqa: E402  (fixtures only)

M = pnt.M
WITS = pnt.WITS
VIDS = pnt.EIGHT + (RD.PROBE_KID,)
N = RD.DEFAULT_CHALLENGES


def manifest_of(eps: List[Dict[str, Any]], policy: str, generation: int = 1, vid: str = "w1") -> C.WitnessClusterManifest:
    recs = tuple(C.EndpointRecord(e["witness_id"], e["host"], e["port"], e["ed25519_pub_hex"], e["tls_cert_sha256"],
                                  e.get("anchor_generation"), policy) for e in eps)
    return C.WitnessClusterManifest(vid, generation, policy, recs)


def empty_registry() -> R.KeyPolicyRegistry:
    return pnt.registry_with().registry()


class Cluster:
    """Four witness daemons of the unedited runner, with the readiness probe's mTLS identity pinned.
    `byz` signs R = identity (through policy_node.py --identity-r)."""

    def __init__(self, root: Path, anchored: bool = False, byz: Optional[str] = None) -> None:
        self.root, self.byz = root, byz
        self.tr = M.TestnetRig(root / "rig", VIDS, anchored=anchored)
        self.eps: List[Dict[str, Any]] = []

    def _command_for(self, role: str, cfg_path: str) -> List[str]:
        assert role == "witness", role
        me = json.loads(Path(cfg_path).read_text(encoding="utf-8"))["witness_id"]
        if me != self.byz:
            return [sys.executable, M.__file__, "--witness", cfg_path]
        side = self.root / f"{me}.sidecar.json"
        side.write_text(json.dumps(pnt.witness_sidecar(None)), encoding="utf-8")
        return [sys.executable, "-I", str(pnt.NODE), "--role", "witness", "--cfg", cfg_path, "--sidecar", str(side),
                "--bin", pnt.binary(), "--log", str(self.root / f"{me}.jsonl"), "--identity-r"]

    def start(self) -> List[Dict[str, Any]]:
        real = M.subprocess
        M.subprocess = pnt._Shim(real, self._command_for)
        try:
            self.eps = self.tr.start_witnesses()
        finally:
            M.subprocess = real
        return self.eps

    def restart(self) -> List[Dict[str, Any]]:
        for p in self.tr.wit_procs.values():
            p.terminate()
            p.wait(timeout=10)
        self.tr.wit_procs.clear()
        return self.start()

    def client(self) -> Any:
        key, crt, _ = self.tr.pki.validator_certs[RD.PROBE_KID]
        return M.PinnedMTLSWitnessClient(tuple(M.WitnessEndpoint(**e) for e in self.eps), self.tr.pki.ca_crt, crt, key)

    def stop(self) -> None:
        self.tr.stop_all()


def run_probe(cluster: Cluster, man: C.WitnessClusterManifest, mutation: Optional[str] = None,
              binary: Optional[str] = None) -> Tuple[List[RD.Challenge], List[RD.Evidence], pnt.Rows]:
    rows = pnt.Rows()
    node = PN.PolicyNode(M, binary=binary or pnt.binary(), log=rows.append, manifest=man)
    challenges = RD.issue_challenges(man, N, mutation=mutation)
    evidence = RD.probe(M, cluster.client(), man, challenges, node)
    return challenges, evidence, rows


def assess(man: C.WitnessClusterManifest, challenges: List[RD.Challenge], evidence: List[RD.Evidence],
           registry: Optional[R.KeyPolicyRegistry] = None, mutation: Optional[str] = None,
           binary: Optional[str] = None) -> RD.Report:
    b = binary or pnt.binary()
    return RD.assess(M, man, registry if registry is not None else empty_registry(), challenges, evidence,
                     lambda pub, msg, sig: boundary_verdict(b, pub, msg, sig), domain=pnt.P5_DOMAIN, mutation=mutation)


def code(fn) -> str:
    try:
        fn()
    except (RD.ReadinessError, R.RegistryError, C.CertError) as e:
        return e.code
    return "OK"


# ----------------------------------------------------------------------------- measured runs (cached)

_RUNS: Dict[str, Dict[str, Any]] = {}
_TMP = tempfile.TemporaryDirectory(prefix="woven-readiness-")
atexit.register(_TMP.cleanup)


def measured(name: str) -> Dict[str, Any]:
    """Each live scenario runs once per process and is shared by the tests that read it."""
    if name in _RUNS:
        return _RUNS[name]
    root = Path(tempfile.mkdtemp(dir=_TMP.name))
    t0 = time.monotonic()
    if name in ("honest", "byzantine"):
        cl = Cluster(root, byz="wit4" if name == "byzantine" else None)
        try:
            man = manifest_of(cl.start(), C.STRICT)
            ch, ev, rows = run_probe(cl, man)
            out: Dict[str, Any] = {"man": man, "ch": ch, "ev": ev, "rows": rows}
            if name == "honest":
                legacy_man = manifest_of(cl.eps, C.LEGACY, vid="w2")
                lch, lev, _ = run_probe(cl, legacy_man)
                out.update(legacy_man=legacy_man, lch=lch, lev=lev)
                fch, fev, _ = run_probe(cl, man, mutation="fixed_nonce")
                gch, gev, _ = run_probe(cl, man, mutation="fixed_nonce")
                out.update(fixed=(fch, fev, gch, gev))
                cl.restart()
                ch2, ev2, rows2 = run_probe(cl, man)
                out.update(ch2=ch2, ev2=ev2, rows2=rows2)
        finally:
            cl.stop()
    elif name == "anchored":
        cl = Cluster(root, anchored=True)
        try:
            man = manifest_of(cl.start(), C.STRICT)
            ch, ev, rows = run_probe(cl, man)
            out = {"man": man, "ch": ch, "ev": ev, "rows": rows}
        finally:
            cl.stop()
    else:
        raise AssertionError(name)
    out["seconds"] = round(time.monotonic() - t0, 1)
    _RUNS[name] = out
    return out


def failing_binary() -> str:
    """A strict boundary that always fails (exit status 1, no output): there must be no fallback."""
    p = Path(tempfile.mkdtemp(dir=_TMP.name)) / "woven-strict-diff"
    p.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return str(p)


# ----------------------------------------------------------------------------- tests

class Challenges(unittest.TestCase):
    def test_challenges_are_fresh_unique_and_bound_to_the_manifest_and_witness(self):
        eps = pnt.endpoints()
        man = manifest_of(eps, C.STRICT)
        a, b = RD.issue_challenges(man, N), RD.issue_challenges(man, N)
        self.assertEqual(len(a), 4 * N)
        self.assertEqual(len({c.digest for c in a + b}), 8 * N)
        for c in a:
            self.assertEqual(c.digest, RD.challenge_digest(man.digest(), c.witness_id, c.index, c.nonce))
        other = manifest_of(eps, C.STRICT, generation=2)
        self.assertNotEqual(RD.challenge_digest(man.digest(), "wit1", 0, a[0].nonce),
                            RD.challenge_digest(other.digest(), "wit1", 0, a[0].nonce))

    def test_the_probe_key_is_not_a_validator(self):
        self.assertNotIn(RD.PROBE_KID, pnt.TEN)


class StaticChecks(unittest.TestCase):
    def test_only_a_strict_registrable_manifest_with_admitted_keys_is_assessed(self):
        eps = pnt.endpoints()
        legacy = manifest_of(eps, C.LEGACY)
        self.assertEqual(code(lambda: assess(legacy, [], [])), "NOT_STRICT")
        reg = pnt.registry_with(manifest_of(eps, C.LEGACY, generation=0)).registry()
        self.assertEqual(code(lambda: assess(manifest_of(eps, C.STRICT), [], [], reg)), "REPIN")
        reg = pnt.registry_with(manifest_of([dict(e, ed25519_pub_hex=R_KEYS[e["witness_id"]]) for e in eps], C.STRICT,
                                            generation=3)).registry()
        self.assertEqual(code(lambda: assess(manifest_of(eps, C.STRICT, generation=2), [], [], reg)), "STALE_GENERATION")
        # Keys already bound in another deployment's domain (M3-AUTH-DOMAIN): not assessed.
        reg = pnt.registry_with(manifest_of(eps, C.STRICT, vid="w9"), domain="woven.other").registry()
        self.assertEqual(code(lambda: assess(manifest_of(eps, C.STRICT), [], [], reg)), "DOMAIN_REBIND")
        t8 = pnt.spec.decode_permissive(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
        mixed = pnt.spec.encode_point(pnt.spec.point_add(pnt.spec.decode_permissive(bytes.fromhex(eps[0]["ed25519_pub_hex"])),
                                                         t8)).hex()
        bad = [dict(e, ed25519_pub_hex=mixed) if i == 0 else e for i, e in enumerate(eps)]
        self.assertEqual(code(lambda: assess(manifest_of(bad, C.STRICT), [], [])), "KEY_NOT_ADMITTED")

    def test_challenges_must_be_complete(self):
        man = manifest_of(pnt.endpoints(), C.STRICT)
        ch = RD.issue_challenges(man, N)
        self.assertEqual(code(lambda: assess(man, ch[:-1], [])), "CHALLENGES_MALFORMED")
        self.assertEqual(code(lambda: assess(man, ch + ch[:1], [])), "CHALLENGES_MALFORMED")


R_KEYS = {w: pnt.spec_pub(pnt.wseed(w + "-other")).hex() for w in WITS}


class Live(unittest.TestCase):
    def test_four_honest_witnesses_are_ready_through_the_strict_boundary(self):
        r = measured("honest")
        rep = assess(r["man"], r["ch"], r["ev"])
        self.assertTrue(rep.ready, rep.summary())
        self.assertEqual({w: (s["ok"], s["of"]) for w, s in rep.witnesses.items()}, {w: (N, N) for w in WITS})
        self.assertTrue(all(e.node_accepted for e in r["ev"]), "the policy node's own path agrees")
        strict_rows = [x for x in r["rows"] if "event" not in x and x["boundary"] == "witness"]
        self.assertEqual(len(strict_rows), 4 * N)
        self.assertEqual({(x["policy"], x["verifier"], x["ok"]) for x in strict_rows}, {(C.STRICT, "strict-boundary", True)})

    def test_one_r_identity_witness_makes_the_manifest_not_ready(self):
        r = measured("byzantine")
        rep = assess(r["man"], r["ch"], r["ev"])
        self.assertFalse(rep.ready)
        self.assertEqual({w: s["ok"] for w, s in rep.witnesses.items()}, {"wit1": N, "wit2": N, "wit3": N, "wit4": 0})
        self.assertEqual(set(rep.witnesses["wit4"]["reasons"]), {"R_IDENTITY"})
        self.assertFalse(any(e.node_accepted for e in r["ev"] if e.challenge.witness_id == "wit4"))
        # The control: the runner's own legacy verifier accepts the same replies, so the strict
        # boundary is what refuses them.
        wit4 = [e for e in r["ev"] if e.challenge.witness_id == "wit4"]
        ep = r["man"].endpoint("wit4")
        self.assertEqual(len(wit4), N)
        for e in wit4:
            body = M.receipt_signed_body(e.reply, ep.anchor_generation)
            self.assertTrue(M.ed25519_verify_any(bytes.fromhex(ep.ed25519_pub_hex), body, bytes.fromhex(e.reply["sig_hex"])))

    def test_anchored_witnesses_answer_a_read_only_nonce_challenge(self):
        r = measured("anchored")
        rep = assess(r["man"], r["ch"], r["ev"])
        self.assertTrue(rep.ready, rep.summary())
        self.assertEqual({e.reply["v"] for e in r["ev"]}, {M.WITNESS_PROTOCOL_ANCHORED})
        self.assertEqual({e.request["op"] for e in r["ev"]}, {"QUERY"})

    def test_replies_from_an_earlier_run_do_not_answer_new_challenges(self):
        r = measured("honest")
        rep = assess(r["man"], r["ch2"], r["ev"])
        self.assertFalse(rep.ready)
        self.assertEqual({w: s["ok"] for w, s in rep.witnesses.items()}, {w: 0 for w in WITS})

    def test_a_restart_keeps_the_policy_and_passes_again(self):
        r = measured("honest")
        rep = assess(r["man"], r["ch2"], r["ev2"])
        self.assertTrue(rep.ready, rep.summary())
        rows = [x for x in r["rows2"] if "event" not in x]
        self.assertEqual({(x["policy"], x["ok"]) for x in rows}, {(C.STRICT, True)})

    def test_the_admitted_policy_survives_a_restart_from_disk(self):
        """After acceptance, the manifest is admitted. A restarted node that keeps only the signed
        registry and its high-water file recovers STRICT-1 for every witness key; a registry rolled
        back to before the admission is refused. (The restart run above shows that the witnesses still
        conform after a restart; this test shows that the configured policy persists.)"""
        r = measured("honest")
        man = r["man"]
        # An earlier entry: the same keys, same policy, for another validator (allowed), so that a
        # rollback to before the admission is a well-formed registry.
        w = pnt.registry_with(manifest_of(man.runner_endpoints(), C.STRICT, man.generation, vid="w9"), man)
        pin = R.head_pin(w.envelopes)
        state = str(Path(tempfile.mkdtemp(dir=_TMP.name)) / "high-water.json")
        auth = C.research_authority_key()
        R.startup_admission(man, pnt.P5_DOMAIN, list(w.envelopes), pin, auth, pnt.ref_verify, state)
        # The restart: fresh objects, the envelopes as stored, the same state file.
        stored = json.loads(json.dumps(w.envelopes))
        again = R.startup_admission(man, pnt.P5_DOMAIN, stored, pin, auth, pnt.ref_verify, state)
        for rec in man.endpoints:
            self.assertEqual(again.policy_of(bytes.fromhex(rec.ed25519_pub_hex)), C.STRICT)
        # Rollback after a start: the prefix without the admission, with a pin that names that prefix.
        with self.assertRaises(R.RegistryError) as cm:
            R.startup_admission(man, pnt.P5_DOMAIN, stored[:1], R.head_pin(stored[:1]), auth, pnt.ref_verify, state)
        self.assertEqual(cm.exception.code, "REGISTRY_ROLLBACK")

    def test_a_failing_strict_boundary_gives_no_fallback(self):
        r = measured("honest")
        rep = assess(r["man"], r["ch"], r["ev"], binary=failing_binary())
        self.assertFalse(rep.ready)
        self.assertEqual({w: s["ok"] for w, s in rep.witnesses.items()}, {w: 0 for w in WITS})


# ----------------------------------------------------------------------------- mutations

def breach(mutation: Optional[str], name: str) -> bool:
    """True if the property the check `name` protects is breached with `mutation` planted."""
    if name == "three_of_four":
        r = measured("byzantine")
        return assess(r["man"], r["ch"], r["ev"], mutation=mutation).ready
    if name == "first_challenge_only":
        r = measured("honest")
        ev = [RD.Evidence(e.challenge, e.request, None, False) if e.challenge.witness_id == "wit2" and e.challenge.index > 0
              else e for e in r["ev"]]
        return assess(r["man"], r["ch"], ev, mutation=mutation).ready
    if name == "skip_challenge_binding":
        r = measured("honest")
        return assess(r["man"], r["ch2"], r["ev"], mutation=mutation).ready
    if name == "fixed_nonce":
        r = measured("honest")
        fch, fev, gch, _gev = r["fixed"]
        if mutation != "fixed_nonce":
            gch = r["ch2"]                                # the design: a new run's challenges are fresh
        return assess(r["man"], gch, fev).ready           # replies to the first run answer the second
    if name == "legacy_fallback":
        r = measured("byzantine")
        return assess(r["man"], r["ch"], r["ev"], mutation=mutation).ready
    if name == "skip_registry_check":
        r = measured("honest")
        reg = pnt.registry_with(manifest_of(r["man"].runner_endpoints(), C.LEGACY, generation=0)).registry()
        return code(lambda: assess(r["man"], r["ch"], r["ev"], registry=reg, mutation=mutation).ready) == "OK" \
            and assess(r["man"], r["ch"], r["ev"], registry=reg, mutation=mutation).ready
    if name == "skip_policy_check":
        r = measured("honest")
        return code(lambda: assess(r["legacy_man"], r["lch"], r["lev"], mutation=mutation)) == "OK" \
            and assess(r["legacy_man"], r["lch"], r["lev"], mutation=mutation).ready
    raise AssertionError(name)


class Mutations(unittest.TestCase):
    def test_every_mutation_has_a_scenario(self):
        for name in RD.MUTATIONS:
            with self.subTest(mutation=name):
                self.assertFalse(breach(None, name), "the check holds")
                self.assertTrue(breach(name, name), "the planted bypass is detected")

    def test_the_scenarios_cover_exactly_the_mutations(self):
        import inspect
        src = inspect.getsource(breach)
        named = {line.split('"')[1] for line in src.splitlines() if line.strip().startswith("if name ==")}
        self.assertEqual(named, set(RD.MUTATIONS))


def report() -> str:
    """The measured runs, for docs/research/probes/m3-readiness/."""
    lines = []
    for name in ("honest", "byzantine", "anchored"):
        r = measured(name)
        rep = assess(r["man"], r["ch"], r["ev"])
        lines.append(f"{name}: ready={rep.ready} {rep.summary()} node_path_accepts="
                     f"{sum(e.node_accepted for e in r['ev'])}/{len(r['ev'])} seconds={r['seconds']}")
    r = measured("honest")
    lines.append(f"honest after restart: ready={assess(r['man'], r['ch2'], r['ev2']).ready}")
    lines.append(f"earlier replies, new challenges: ready={assess(r['man'], r['ch2'], r['ev']).ready}")
    lines.append(f"failing strict boundary: ready={assess(r['man'], r['ch'], r['ev'], binary=failing_binary()).ready}")
    return "\n".join(lines)


if __name__ == "__main__":
    if "--report" in sys.argv:
        sys.argv.remove("--report")
        print(report())
        print("-" * 70)
    unittest.main(verbosity=2)

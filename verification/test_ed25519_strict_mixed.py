#!/usr/bin/env python3
"""M3 strict-node harness: P5 clusters whose validators verify under different Ed25519 policies,
with one member signing R = identity (research only; the owner's choice of 2026-12-05).

    python3 -I verification/test_ed25519_strict_mixed.py            (stdlib only; never with -O)
    python3 -I verification/test_ed25519_strict_mixed.py --report   also print the measured table

Why. test_ed25519_strict_protocol.py measured, call by call, that every verification path of the
pinned runner accepts a Byzantine member's R = identity signature and the strict boundary rejects
it. This file measures what that does to running clusters: whether nodes under different policies
disagree on the same signature, whether that costs safety (conflicting commits) or liveness
(heights not reached), and whether a candidate cut-over rule (the policy pinned per epoch) avoids
the disagreement.

How. Real P5 clusters (the pinned runner's TestnetRig: per-node pinned mTLS, four witnesses, one
OS process per node) on loopback. Every validator runs verification/ed25519_strict/strict_node.py,
which loads the pinned runner unedited and sets the policy of its one verification function
(`legacy`, `strict` through `woven-strict-diff --production`, or `epoch:E`). Each node logs its
verdict on every distinct (key, bytes, signature) it checks. A DISAGREEMENT is an input that two
honest nodes judged differently; it is counted over honest nodes only (the Byzantine member's own
verdicts are not evidence).

Scenarios (8 validators w1-w4 Warp, e1-e4 Weft, f = 1 per axis; w4 signs R = identity unless noted):
  legacy_all     every node legacy
  strict_all     every honest node strict
  mixed          w1 w2 e1 e2 strict, w3 e3 e4 legacy
  mixed_honest   the same policies, w4 signs normally (control: mixing alone causes no disagreement)
  epoch_cutover  10 validators, roster rotation at height 2 (epoch 1 -> 2, as the runner's C1);
                 w2 signs R = identity; every honest node `epoch:2`
With w3 crashed (never started), so that a Warp quorum {w1, w2, w4} needs the Byzantine vote:
  follow_legacy  every node legacy
  follow_strict  every honest node strict
  follow_mixed   e1 strict, every other node legacy
Labels: Measured (named runs on this machine), Argued, Open; see
docs/research/probes/m3-mixed/README.md.
"""
from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from witness_m2 import rig  # noqa: E402
import test_ed25519_strict_rust as rust_suite  # noqa: E402  (the boundary binary's build)

NODE = HERE / "ed25519_strict" / "strict_node.py"
EIGHT = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
TEN = ("w1", "w2", "w3", "w4", "w5", "e1", "e2", "e3", "e4", "e5")
HEIGHTS = 4

SCENARIOS: Dict[str, Dict[str, object]] = {
    "legacy_all": {"vids": EIGHT, "byz": "w4", "policy": {v: "legacy" for v in EIGHT}},
    "strict_all": {"vids": EIGHT, "byz": "w4", "policy": {v: "strict" for v in EIGHT}},
    "mixed": {"vids": EIGHT, "byz": "w4",
              "policy": {"w1": "strict", "w2": "strict", "e1": "strict", "e2": "strict",
                         "w3": "legacy", "e3": "legacy", "e4": "legacy", "w4": "legacy"}},
    "mixed_honest": {"vids": EIGHT, "byz": None,
                     "policy": {"w1": "strict", "w2": "strict", "e1": "strict", "e2": "strict",
                                "w3": "legacy", "e3": "legacy", "e4": "legacy", "w4": "legacy"}},
    "epoch_cutover": {"vids": TEN, "byz": "w2", "policy": {v: "epoch:2" for v in TEN}, "rotation": True},
    "follow_legacy": {"vids": EIGHT, "byz": "w4", "down": "w3", "policy": {v: "legacy" for v in EIGHT}},
    "follow_strict": {"vids": EIGHT, "byz": "w4", "down": "w3", "policy": {v: "strict" for v in EIGHT}},
    "follow_mixed": {"vids": EIGHT, "byz": "w4", "down": "w3",
                     "policy": dict({v: "legacy" for v in EIGHT}, e1="strict")},
}
# Seconds to wait for every honest node to reach HEIGHTS (the runner's _wait_for_condition scales
# them by its TIME_SCALE). A scenario that does not finish is read after this wait: "not reached
# within the wait" is what is Measured, not that it never would be.
WAIT_S = 20.0


class Run:
    """One cluster run: per-node status and verdict log, and whether every honest node finished."""

    def __init__(self, name: str, honest: Tuple[str, ...], byz: Optional[str], finished: bool,
                 seconds: float, statuses: Dict[str, dict], logs: Dict[str, List[dict]]) -> None:
        self.name, self.honest, self.byz, self.finished = name, honest, byz, finished
        self.seconds, self.statuses, self.logs = seconds, statuses, logs

    def disagreements(self) -> Dict[str, Dict[str, object]]:
        """{input key: {node: (verdict, policy, site)}} for inputs honest nodes judged differently."""
        seen: Dict[str, Dict[str, tuple]] = defaultdict(dict)
        for v in self.honest:
            for row in self.logs.get(v, []):
                seen[row["k"]][v] = (row["ok"], row["policy"], row["site"])
        return {k: d for k, d in seen.items() if len({ok for ok, _, _ in d.values()}) > 1}

    def conflicting_heights(self) -> List[int]:
        bad = []
        for h in range(HEIGHTS):
            vals = {(st["commits"][str(h)]["epoch"], st["commits"][str(h)]["value"])
                    for st in self.statuses.values() if st and str(h) in st.get("commits", {})}
            if len(vals) > 1:
                bad.append(h)
        return bad

    def heights(self) -> Dict[str, Optional[int]]:
        return {v: (self.statuses.get(v) or {}).get("height") for v in self.honest}

    def commits_with(self, signer: str) -> Dict[str, List[int]]:
        """Per honest node, the heights whose commit certificate it used holds `signer`'s vote."""
        out = {}
        for v in self.honest:
            commits = (self.statuses.get(v) or {}).get("commits", {})
            out[v] = sorted(int(h) for h, c in commits.items() if signer in c.get("signers", []))
        return out

    def rejected_by_policy(self) -> Dict[str, int]:
        """Per policy, the distinct inputs honest nodes rejected (counted once per node)."""
        n: Dict[str, int] = defaultdict(int)
        for v in self.honest:
            for row in self.logs.get(v, []):
                if not row["ok"] and not row["memo"]:
                    n[row["policy"]] += 1
        return dict(n)

    def strict_reasons(self) -> Set[str]:
        """The boundary's reasons for every input honest nodes rejected under the strict policy."""
        return {row["reason"] for v in self.honest for row in self.logs.get(v, [])
                if not row["ok"] and row["policy"] == "strict"}

    def rejections_by_site(self) -> Dict[str, int]:
        """Per runner call site, every rejecting call at honest nodes (memoized answers included)."""
        n: Dict[str, int] = defaultdict(int)
        for v in self.honest:
            for row in self.logs.get(v, []):
                if not row["ok"]:
                    n[row["site"].split(":")[0]] += 1
        return dict(n)


class _Shim:
    """The runner's `subprocess` for the duration of start_validator: a validator is started as
    strict_node.py with its policy instead of `<runner> --validator cfg`. Everything else is the
    real module."""

    def __init__(self, real, command_for) -> None:
        self._real, self._command_for = real, command_for

    def __getattr__(self, name):
        return getattr(self._real, name)

    def Popen(self, args, **kw):  # noqa: N802  (mirrors subprocess.Popen)
        if len(args) == 4 and args[2] == "--validator":
            args = self._command_for(args[3])
        return self._real.Popen(args, **kw)


def run_scenario(name: str, root: Path, binary: Path, wait_s: float = WAIT_S) -> Run:
    sc = SCENARIOS[name]
    m = rig.load_runner()
    vids: Tuple[str, ...] = sc["vids"]  # type: ignore[assignment]
    byz: Optional[str] = sc["byz"]  # type: ignore[assignment]
    policy: Dict[str, str] = sc["policy"]  # type: ignore[assignment]
    down: Optional[str] = sc.get("down")  # type: ignore[assignment]
    honest = tuple(v for v in vids if v not in (byz, down))
    r_e1 = m.Roster("woven.p5", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
    if sc.get("rotation"):
        r_e2 = m.Roster("woven.p5", 2, ("w1", "w2", "w3", "w5"), ("e1", "e2", "e3", "e5"))
        rosters = {1: r_e1, 2: r_e2}
        h_vals = {0: "blk_h0_e1", 1: "blk_h1_rot|next_epoch=2", 2: "blk_h2_e2", 3: "blk_h3_e2"}
    else:
        rosters = {1: r_e1}
        h_vals = {h: f"blk_h{h}_{name}" for h in range(HEIGHTS)}
    logs_dir = root / "verdicts"
    logs_dir.mkdir(parents=True)

    def command_for(cfg_path: str) -> List[str]:
        vid = json.loads(Path(cfg_path).read_text(encoding="utf-8"))["validator_id"]
        cmd = [sys.executable, "-I", str(NODE), "--policy", policy[vid], "--log", str(logs_dir / f"{vid}.jsonl"),
               "--bin", str(binary), "--validator", cfg_path]
        if vid == byz:
            cmd.append("--identity-r")
        return cmd

    tr = m.TestnetRig(root / "rig", vids)
    real = m.subprocess
    t0 = time.monotonic()
    try:
        eps = tr.start_witnesses()
        m.subprocess = _Shim(real, command_for)
        try:
            for v in vids:
                if v != down:
                    tr.start_validator(v, eps, rosters, h_vals, target_heights=HEIGHTS)
        finally:
            m.subprocess = real
        finished = m._wait_for_condition(
            lambda: all((st := tr.read_status(v)) is not None and st.get("height") == HEIGHTS for v in honest),
            timeout_s=wait_s)
        seconds = time.monotonic() - t0
        statuses = {v: tr.read_status(v) for v in vids}
    finally:
        m.subprocess = real
        procs = list(tr.val_procs.values())
        tr.stop_all()
        for proc in procs:            # the runner's stop_all reaps but leaves the stdout/stderr pipes open
            for f in (proc.stdout, proc.stderr):
                if f is not None:
                    f.close()
    logs = {}
    for v in vids:
        p = logs_dir / f"{v}.jsonl"
        logs[v] = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []
    return Run(name, honest, byz, finished, seconds, {v: statuses[v] for v in honest}, logs)


_RUNS: Dict[str, Run] = {}


def measured(name: str) -> Run:
    if name not in _RUNS:
        binary = rust_suite.binary_path()
        with tempfile.TemporaryDirectory() as td:
            _RUNS[name] = run_scenario(name, Path(td), binary)
    return _RUNS[name]


# ----------------------------------------------------------------------------- tests

class NodePolicy(unittest.TestCase):
    """The node wrapper's policy, without a cluster."""

    def test_identity_r_signature_is_rejected_only_by_the_boundary(self):
        sys.path.insert(0, str(NODE.parent))
        import strict_node as sn
        from ed25519_strict import corpus
        seed = bytes(range(32))
        msg = b'{"epoch":2,"type":"VOTE"}'
        sig = sn.identity_r_signature(seed, msg)
        m = rig.load_runner()
        self.assertTrue(m.ed25519_verify(corpus.public_key(seed), msg, sig))           # legacy accepts
        self.assertEqual(sn.boundary_verdict(str(rust_suite.binary_path()), corpus.public_key(seed), msg, sig),
                         (False, "R_IDENTITY"))
        good = corpus.sign(seed, msg)
        self.assertEqual(sn.boundary_verdict(str(rust_suite.binary_path()), corpus.public_key(seed), msg, good),
                         (True, "OK"))

    def test_epoch_policy_applies_strict_to_consensus_bodies_from_its_epoch(self):
        sys.path.insert(0, str(NODE.parent))
        import strict_node as sn
        pol = sn.parse_policy("epoch:2")
        m = rig.load_runner()
        vote = m.SignedVote("d", 1, 0, 0, "PREVOTE", "x", "w1", "")
        self.assertEqual(sn.choose(pol, vote.body_bytes()), "legacy")
        vote2 = m.SignedVote("d", 2, 0, 0, "PREVOTE", "x", "w1", "")
        self.assertEqual(sn.choose(pol, vote2.body_bytes()), "strict")
        prop = m.SignedProposal("d", 3, 0, 0, "x", -1, None, "w1", "")
        self.assertEqual(sn.choose(pol, prop.body_bytes()), "strict")
        self.assertEqual(sn.choose(pol, b'{"type":"RECEIPT","epoch":9}'), "legacy")
        self.assertEqual(sn.choose(pol, b"\xff not json"), "legacy")
        self.assertEqual(sn.choose(sn.parse_policy("strict"), b"anything"), "strict")
        self.assertEqual(sn.choose(sn.parse_policy("legacy"), vote2.body_bytes()), "legacy")
        with self.assertRaises(ValueError):
            sn.parse_policy("epoch:x")


class Clusters(unittest.TestCase):
    """Measured on real loopback clusters; one run per scenario, shared by the tests."""

    def test_no_scenario_commits_conflicting_values(self):
        for name in SCENARIOS:
            with self.subTest(scenario=name):
                self.assertEqual(measured(name).conflicting_heights(), [])

    def test_every_rejection_is_the_byzantine_r_identity(self):
        """No honest node rejects anything but the R = identity signatures: the legacy policy rejects
        nothing, and the boundary's only reason is R_IDENTITY (the harness adds no other failure)."""
        for name in SCENARIOS:
            r = measured(name)
            with self.subTest(scenario=name):
                self.assertNotIn("legacy", r.rejected_by_policy())
                self.assertLessEqual(r.strict_reasons(), {"R_IDENTITY"})
                if r.byz is None:
                    self.assertEqual(r.rejected_by_policy(), {})

    def test_uniform_policies_never_disagree(self):
        for name in ("legacy_all", "strict_all", "mixed_honest", "epoch_cutover", "follow_legacy", "follow_strict"):
            with self.subTest(scenario=name):
                self.assertEqual(len(measured(name).disagreements()), 0)

    def test_mixed_policies_disagree_on_the_byzantine_signatures(self):
        """Control for the metric: mixing strict and legacy nodes with an R = identity signer gives
        inputs that honest nodes judge differently, and every such input is one the strict nodes
        rejected at R_IDENTITY."""
        for name in ("mixed", "follow_mixed"):
            r = measured(name)
            with self.subTest(scenario=name):
                d = r.disagreements()
                self.assertGreater(len(d), 0)
                for verdicts in d.values():
                    self.assertEqual({(ok, pol) for ok, pol, _ in verdicts.values()},
                                     {(False, "strict"), (True, "legacy")})

    def test_live_scenarios_finish(self):
        for name in ("legacy_all", "strict_all", "mixed", "mixed_honest", "epoch_cutover", "follow_legacy"):
            with self.subTest(scenario=name):
                r = measured(name)
                self.assertTrue(r.finished, f"{name}: {r.heights()}")

    def test_the_strict_policy_never_commits_a_byzantine_vote(self):
        self.assertEqual({v: hs for v, hs in measured("strict_all").commits_with("w4").items() if hs}, {})
        cut = measured("epoch_cutover").commits_with("w2")
        self.assertTrue(all(h < 2 for hs in cut.values() for h in hs), cut)

    def test_legacy_quorum_needs_the_byzantine_vote_with_w3_down(self):
        """With w3 crashed, a Warp quorum is {w1, w2, w4}: every legacy commit certificate holds w4."""
        r = measured("follow_legacy")
        self.assertEqual(r.commits_with("w4"), {v: list(range(HEIGHTS)) for v in r.honest})

    def test_strict_nodes_cannot_use_it_and_stop_uniformly(self):
        """All strict: w4's votes are invalid to every node, so with w3 down no Warp quorum exists
        (two Warp faults, over f = 1): no honest node reaches height 1 within the wait."""
        r = measured("follow_strict")
        self.assertFalse(r.finished)
        self.assertEqual(set(r.heights().values()), {0})

    def test_a_strict_node_among_legacy_nodes_cannot_follow_the_chain(self):
        """The migration hazard, measured: the legacy nodes commit every height with certificates that
        need w4's R = identity vote; the one strict node (e1) rejects those certificates and stays at
        height 0. Nothing conflicts; the honest strict node is left behind."""
        r = measured("follow_mixed")
        h = r.heights()
        self.assertEqual(h.pop("e1"), 0)
        self.assertEqual(set(h.values()), {HEIGHTS})
        e1_qc_rejections = [row for row in r.logs["e1"] if not row["ok"] and row["site"].startswith("verify_qc_for_roster")]
        self.assertGreater(len(e1_qc_rejections), 0)


def report() -> str:
    rows = ["scenario\tfinished\tseconds\theights\tconflicts\tdisagreements\trejected_by_policy\t"
            "rejections_by_site\tcommits_with_byz"]
    for name in SCENARIOS:
        r = measured(name)
        byz_commits = r.commits_with(r.byz) if r.byz else {}
        rows.append("\t".join((
            name, str(r.finished), f"{r.seconds:.1f}", json.dumps(r.heights(), sort_keys=True),
            str(r.conflicting_heights()), str(len(r.disagreements())),
            json.dumps(r.rejected_by_policy(), sort_keys=True), json.dumps(r.rejections_by_site(), sort_keys=True),
            json.dumps({v: hs for v, hs in byz_commits.items() if hs}, sort_keys=True))))
    return "\n".join(rows)


if __name__ == "__main__":
    if "--report" in sys.argv:
        sys.argv.remove("--report")
        print(report())
        for name in SCENARIOS:
            for k, d in sorted(measured(name).disagreements().items())[:3]:
                print(name, k[:16], json.dumps(d, sort_keys=True))
    unittest.main(verbosity=2)

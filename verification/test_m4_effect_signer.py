#!/usr/bin/env python3
"""M4 research model of the effect-mediated validator signer (owner option of 2026-12-07,
"Python model now"; branch m4-effect-signer; research only, Production NO-GO).

    python3 -I verification/test_m4_effect_signer.py      (stdlib only; -O gives the same results)

What is tested (verification/m4_signer/):

- Refinement, edge by edge. An exhaustive breadth-first search over one validator's signer at one
  height: every request (phase, value, unlock round), every witness receipt set, every outcome of
  the two durable writes (OK, UNCERTAIN with the write landed, UNCERTAIN with it lost), crashes
  from every running state, operator restarts, duplicate completion events, exact retransmits and
  the growth of the prevote-QC environment. Each vote is linearized when its intent becomes
  durable and must then be an enabled honest action of formal/formal_p2_corrected/WovenP2_Core.tla
  (HonestPrevoteValue, HonestPrevoteNil, HonestPrecommitAndLock, HonestPrecommitNil), from the
  ghost copy of the core's local state; round changes are HonestAdvanceRound, crashes
  CrashToQuarantine and restarts ResumeIncompleteHeight. Other edges stutter.
- Signer checks beside the refinement: journal first, one operation per sequence number, a durable
  journal for every linearized but unrecorded vote, slot uniqueness, a seal only on a backed
  receipt set, release only of a durably recorded vote and never while quarantined, and agreement
  of the concrete state with the core's local state at quiescent points.
- Every refusal site of the signer is classified in m4_signer.effect_signer.GUARDS, and the suite
  checks the inventory against the source: a planted mutation (MUTATIONS) that the search detects
  with its expected code, a case of docs/research/m4-effect-signer/redundant_guards.py (the guard
  removed, the complete search finds no violation: a surviving mutant, not proof of redundancy;
  README section 2.2.1 classifies each), or unreached (the
  complete unmutated search never raises it, checked against the search's refusal counts). The
  monitor keeps its own quarantine bit and step lookup. python3 -O gives the same counts and
  verdicts (the model raises exceptions; it has no assert).
- Receipts (real Ed25519 through the strict Python reference): a receipt over the domain-bound
  preimage verifies in its own deployment, is refused in another deployment that reuses the same
  witness keys, and is refused after the substitution of any one field. A receipt legitimately
  issued in the other deployment verifies there: replay exclusion is not key uniqueness, and
  M3-RES-REG-DOMAIN stays OPEN.
- Provisioning: one signing key per (deployment, witness, validator, generation, policy) context.
  Reuse across any differing context (including the P5 shared-seed topology), a policy downgrade,
  an unknown policy, a duplicate context and a preflight that does not verify are refused, and
  each refusal has a mutation that disables it.

The suite does not test the reference runner, the Rust kernel or any production format. The
receipt preimage is a research construction, not an adopted wire format.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

from ed25519_strict import corpus  # noqa: E402
from m4_signer import provisioning, receipts, search  # noqa: E402
from m4_signer.effect_signer import GUARDS, MUTATIONS  # noqa: E402

RECORDED_SUMMARY = ROOT / "docs" / "research" / "m4-effect-signer" / "summary.json"

# The mutation table, fixed here so that a mutation cannot be dropped from the model silently.
EXPECTED_MUTATIONS = {
    "release_before_seal": "RELEASE_UNSEALED",
    "uncertain_intent_as_ok": "JOURNAL_FIRST",
    "uncertain_seal_as_ok": "RELEASE_UNSEALED",
    "duplicate_completion_clears_journal": "RESUME_LOST",
    "quarantine_release_bypass": "RELEASE_QUARANTINED",
    "receipt_threshold_two": "UNBACKED",
    "receipt_op_digest_unchecked": "UNBACKED",
    "receipt_domain_unchecked": "UNBACKED",
    "receipt_witnesses_not_distinct": "UNBACKED",
    "receipt_roster_unchecked": "UNBACKED",
    "receipt_generation_unchecked": "UNBACKED",
    "receipt_policy_unchecked": "UNBACKED",
    "slot_check_skipped": "SLOT_UNIQUE",
    "restart_floor_not_above_max": "REFINEMENT",
    "lock_rule_ignored": "REFINEMENT",
    "unlock_round_below_lock": "REFINEMENT",
    "precommit_without_qc": "REFINEMENT",
    "precommit_prevote_mismatch": "REFINEMENT",
    "one_pending_skipped": "ONE_OP_PER_SEQ",
    "restart_ignores_journal": "ONE_OP_PER_SEQ",
    "certificate_unverified": "REFINEMENT",
    "attest_before_journal": "JOURNAL_FIRST",
    "proof_without_lock_accepted": "REFINEMENT",
    "proof_for_locked_value_accepted": "REFINEMENT",
    "unlock_round_not_below_current": "REFINEMENT",
    "precommit_without_own_prevote": "REFINEMENT",
    "precommit_unlock_unchecked": "REFINEMENT",
    "receipt_seq_unchecked": "UNBACKED",
    "advance_while_pending": "REFINEMENT",
    "seal_without_receipts": "UNBACKED",
    "quarantine_ignored": "QUARANTINE_EFFECT",
    "admit_outside_rounds": "REFINEMENT",
    "advance_not_later": "REFINEMENT",
    "prevote_certificate_unverified": "REFINEMENT",
    "intent_stage_unchecked": "REFINEMENT",
}

CORE_ACTIONS = {
    "HonestPrevoteValue", "HonestPrevoteNil", "HonestPrecommitAndLock", "HonestPrecommitNil",
    "HonestAdvanceRound", "CrashToQuarantine", "ResumeIncompleteHeight",
}


class Baseline(unittest.TestCase):
    """The unmutated signer, searched exhaustively."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.r2 = search.explore(search.Config(rounds=(0, 1)))
        cls.r3 = search.explore(search.Config(rounds=(0, 1, 2)))

    def test_no_violation_with_two_rounds(self) -> None:
        self.assertEqual(self.r2.violations, {})
        self.assertTrue(self.r2.complete)
        self.assertGreater(self.r2.states, 0)
        self.assertGreater(self.r2.edges, self.r2.states)

    def test_no_violation_with_three_rounds(self) -> None:
        self.assertEqual(self.r3.violations, {})
        self.assertTrue(self.r3.complete)
        self.assertGreater(self.r3.states, self.r2.states)

    def test_every_core_action_is_exercised(self) -> None:
        # A search that never reaches an action cannot show that the action is refined.
        for result in (self.r2, self.r3):
            self.assertEqual(set(result.actions), CORE_ACTIONS)
            for name in CORE_ACTIONS:
                self.assertGreater(result.actions[name], 0, name)

    def test_unlock_paths_are_exercised(self) -> None:
        # The unlock proof (vr >= 0) is reached for a prevote and for the precommit that follows it.
        for result in (self.r2, self.r3):
            self.assertGreater(result.coverage["prevote_with_unlock_proof"], 0)
            self.assertGreater(result.coverage["precommit_by_unlock_proof"], 0)
            self.assertGreater(result.coverage["resume_with_pending_vote"], 0)
            self.assertGreater(result.coverage["restart_past_last_round"], 0)
            self.assertGreater(result.coverage["retransmit_exact"], 0)
            self.assertGreater(result.coverage["duplicate_completion"], 0)
            self.assertGreater(result.coverage["alpha_checked"], 0)

    def test_every_bad_receipt_set_is_offered_and_refused(self) -> None:
        for result in (self.r2, self.r3):
            for kind in receipts.BAD_SETS:
                self.assertGreater(result.refused_receipt_sets[kind], 0, kind)
            for kind in receipts.GOOD_SETS:
                self.assertEqual(result.refused_receipt_sets.get(kind, 0), 0, kind)

    def test_every_write_outcome_is_exercised(self) -> None:
        for result in (self.r2, self.r3):
            for effect in ("PersistIntent", "PersistAuthorizedSlot"):
                for outcome in ("OK", "UNCERTAIN_LANDED", "UNCERTAIN_LOST"):
                    self.assertGreater(result.outcomes[(effect, outcome)], 0, (effect, outcome))

    def test_summary_matches_the_recorded_run(self) -> None:
        recorded = json.loads(RECORDED_SUMMARY.read_text(encoding="utf-8"))
        self.assertEqual(search.summary(), recorded)


class Mutations(unittest.TestCase):
    """Each guard, disabled in turn, is caught by the search."""

    def test_the_mutation_table_is_complete(self) -> None:
        self.assertEqual(dict(MUTATIONS), EXPECTED_MUTATIONS)

    def test_each_mutation_is_detected_with_its_code(self) -> None:
        # Three rounds: an unlock round below the lock needs a lock at round 1 and a vote at round 2.
        for name, code in EXPECTED_MUTATIONS.items():
            with self.subTest(mutation=name):
                result = search.explore(search.Config(rounds=(0, 1, 2)), mutation=name, stop_on=code)
                self.assertIn(code, result.violations, (name, sorted(result.violations)))
                trace = result.violations[code]
                self.assertTrue(trace, name)

    def test_every_refusal_site_is_classified(self) -> None:
        source = (HERE / "m4_signer" / "effect_signer.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        sites = [node.args[0].value for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "Refused"
                 and node.args and isinstance(node.args[0], ast.Constant)]
        self.assertEqual(len(sites), len(set(sites)), "a refusal code names more than one site")
        self.assertEqual(set(sites), set(GUARDS))
        probe = ast.parse((ROOT / "docs" / "research" / "m4-effect-signer" / "redundant_guards.py")
                          .read_text(encoding="utf-8"))
        cases = next(set(ast.literal_eval(node.value).keys()) for node in ast.walk(probe)
                     if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == "CASES")
        used_mutations, used_cases = set(), set()
        for code, entries in GUARDS.items():
            self.assertTrue(entries, code)
            for entry in entries:
                kind, _, name = entry.partition(":")
                if kind == "mutation":
                    self.assertIn(name, MUTATIONS, code)
                    used_mutations.add(name)
                elif kind == "probe":
                    self.assertIn(name, cases, code)
                    self.assertIn(f'Refused("{code}")', source)
                    used_cases.add(name)
                else:
                    self.assertEqual(kind, "unreached", code)
                    self.assertTrue(name.strip(), code)
        self.assertEqual(used_cases, cases)
        # "unreached" is measured: exactly the codes the complete unmutated search never raises.
        refusals = search.explore(search.Config(rounds=(0, 1, 2))).refusals
        self.assertLessEqual(set(refusals), set(GUARDS), "a refusal the inventory does not name")
        for code, entries in GUARDS.items():
            with self.subTest(code=code):
                unreached = any(entry.startswith("unreached:") for entry in entries)
                self.assertEqual(unreached, refusals[code] == 0, (code, refusals[code], entries))
                if unreached:
                    self.assertEqual(len(entries), 1, code)

    def test_the_checks_list_names_every_monitor_check(self) -> None:
        source = (HERE / "m4_signer" / "search.py").read_text(encoding="utf-8")
        flagged = {node.args[0].value for node in ast.walk(ast.parse(source))
                   if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "flag"
                   and node.args and isinstance(node.args[0], ast.Constant)}
        self.assertEqual(len(search.CHECKS), len(set(search.CHECKS)))
        self.assertEqual(flagged, set(search.CHECKS))
        self.assertLessEqual(set(EXPECTED_MUTATIONS.values()), set(search.CHECKS))

    def test_an_unknown_mutation_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            search.explore(search.Config(rounds=(0, 1)), mutation="no_such_mutation")


class OptimizedParity(unittest.TestCase):
    """python3 -O strips assert statements; the model has none, so the results are identical."""

    def run_summaries(self, *flag_sets: tuple) -> list:
        code = (
            "import json, sys; sys.path.insert(0, sys.argv[1]); "
            "from m4_signer import search; print(json.dumps(search.summary(), sort_keys=True))"
        )
        with tempfile.TemporaryDirectory() as tmp:
            procs = [subprocess.Popen([sys.executable, *flags, "-I", "-c", code, str(HERE)], cwd=tmp,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                     for flags in flag_sets]
            outs = [p.communicate(timeout=1800) for p in procs]
        for p, (_out, err) in zip(procs, outs):
            self.assertEqual(p.returncode, 0, err)
        return [json.loads(out) for out, _err in outs]

    def test_optimized_run_gives_the_same_summary(self) -> None:
        plain, optimized = self.run_summaries((), ("-O",))
        self.assertEqual(plain, optimized)
        self.assertEqual(plain["baseline"]["rounds_2"]["violations"], [])
        self.assertEqual(plain["baseline"]["rounds_3"]["violations"], [])
        for name, code in EXPECTED_MUTATIONS.items():
            self.assertIn(code, plain["mutations"][name]["violations"], name)

    def test_the_model_has_no_assert_statement(self) -> None:
        for path in sorted((HERE / "m4_signer").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(asserts, [], path.name)


def fields(**changes: object) -> receipts.ReceiptFields:
    base = receipts.ReceiptFields(
        deployment_domain="woven-research/deployment-A",
        genesis_roster_digest=bytes.fromhex("11" * 32),
        validator_id="v1",
        witness_id="w2",
        generation=1,
        sig_policy="WOVEN-ED25519-STRICT-1",
        height=7,
        seq=3,
        op_digest=bytes.fromhex("22" * 32),
    )
    return base._replace(**changes)


WITNESS_SEED = corpus.derive("m4-effect-signer/witness", 2)


class DomainBoundReceipts(unittest.TestCase):
    """Real Ed25519 over the research preimage, checked with the strict reference."""

    def setUp(self) -> None:
        self.key = corpus.public_key(WITNESS_SEED)

    def test_a_receipt_verifies_in_its_own_deployment(self) -> None:
        f = fields()
        sig = receipts.issue(WITNESS_SEED, f)
        self.assertEqual(receipts.check(self.key, f, sig), (True, "OK"))

    def test_a_receipt_is_refused_in_another_deployment_with_the_same_keys(self) -> None:
        a = fields()
        sig = receipts.issue(WITNESS_SEED, a)
        b = a._replace(deployment_domain="woven-research/deployment-B")
        ok, reason = receipts.check(self.key, b, sig)
        self.assertFalse(ok)
        self.assertEqual(reason, "EQUATION")

    def test_substituting_any_one_field_is_refused(self) -> None:
        f = fields()
        sig = receipts.issue(WITNESS_SEED, f)
        substitutes = {
            "deployment_domain": "woven-research/deployment-B",
            "genesis_roster_digest": bytes.fromhex("12" * 32),
            "validator_id": "v2",
            "witness_id": "w3",
            "generation": 2,
            "sig_policy": "WOVEN-ED25519-LEGACY-0",
            "height": 8,
            "seq": 4,
            "op_digest": bytes.fromhex("23" * 32),
        }
        self.assertEqual(set(substitutes), set(receipts.ReceiptFields._fields))
        for name, value in substitutes.items():
            with self.subTest(field=name):
                ok, _ = receipts.check(self.key, f._replace(**{name: value}), sig)
                self.assertFalse(ok)

    def test_a_receipt_issued_in_the_other_deployment_verifies_there(self) -> None:
        # Positive control: the same key legitimately serves deployment B too (the fixture
        # reuses keys on purpose). The preimage separates the two; it does not prevent reuse.
        b = fields(deployment_domain="woven-research/deployment-B")
        sig = receipts.issue(WITNESS_SEED, b)
        self.assertEqual(receipts.check(self.key, b, sig), (True, "OK"))
        self.assertFalse(receipts.check(self.key, fields(), sig)[0])

    def test_the_preimage_is_injective_and_decodes(self) -> None:
        f = fields()
        self.assertEqual(receipts.decode(receipts.preimage(f)), f)
        self.assertTrue(receipts.preimage(f).startswith(receipts.TAG))
        # Boundary shifts between adjacent text fields give different bytes.
        a = receipts.preimage(fields(deployment_domain="ab", validator_id="c"))
        b = receipts.preimage(fields(deployment_domain="a", validator_id="bc"))
        self.assertNotEqual(a, b)
        seen = {}
        for name in receipts.ReceiptFields._fields:
            for value in receipts.SAMPLE_VALUES[name]:
                g = fields(**{name: value})
                seen.setdefault(receipts.preimage(g), set()).add(g)
        self.assertTrue(all(len(group) == 1 for group in seen.values()))

    def test_malformed_preimages_and_fields_are_refused(self) -> None:
        good = receipts.preimage(fields())
        for bad in (good[:-1], good + b"\x00", b"other-tag" + good[len(receipts.TAG):], b""):
            with self.subTest(length=len(bad)):
                with self.assertRaises(ValueError):
                    receipts.decode(bad)
        for name, value in (
            ("generation", -1), ("height", -1), ("seq", 2 ** 64),
            ("op_digest", b"\x00" * 31), ("genesis_roster_digest", b"\x00" * 33),
            ("validator_id", ""), ("deployment_domain", "x" * 70000), ("generation", True),
        ):
            with self.subTest(field=name, value=repr(value)[:20]):
                with self.assertRaises(ValueError):
                    receipts.preimage(fields(**{name: value}))

    def test_a_wrong_length_signature_or_key_is_refused(self) -> None:
        f = fields()
        sig = receipts.issue(WITNESS_SEED, f)
        self.assertFalse(receipts.check(self.key, f, sig[:-1])[0])
        self.assertFalse(receipts.check(self.key[:-1], f, sig)[0])


DEPLOYMENT = "woven-research/deployment-A"
STRICT = provisioning.STRICT
LEGACY = provisioning.LEGACY


def assignment(seed: bytes, d: str, w: str, v: str, g: int, p: str) -> provisioning.Assignment:
    context = provisioning.Context(d, w, v, g, p)
    key = corpus.public_key(seed)
    return provisioning.Assignment(context, key, corpus.sign(seed, provisioning.preflight_message(context, key)))


def per_context_inventory(validators: int = 8, witnesses: int = 4) -> list:
    out = []
    for vi in range(validators):
        for wi in range(witnesses):
            seed = corpus.derive("m4-effect-signer/prov", vi * witnesses + wi)
            out.append(assignment(seed, DEPLOYMENT, f"w{wi}", f"v{vi}", 1, STRICT))
    return out


def codes(refusals: list) -> list:
    return sorted({code for code, _ in refusals})


class Provisioning(unittest.TestCase):
    """C_K = (D, W, V, G, P): one signing key per context (gate-a-acceptance-2026-12-07.md section 2)."""

    def test_the_example_inventory_is_accepted(self) -> None:
        inventory = per_context_inventory()
        self.assertEqual(len(inventory), 32)
        self.assertEqual(provisioning.check_inventory(inventory), [])

    def test_the_p5_shared_seed_topology_is_refused(self) -> None:
        # P5 shape: one seed per witness, used for every validator. Synthetic seeds here; the
        # pinned runner is not read or changed, and its fixture stays a research exception.
        inventory = []
        for wi in range(4):
            seed = corpus.derive("m4-effect-signer/p5-shape", wi)
            for vi in range(4):
                inventory.append(assignment(seed, DEPLOYMENT, f"w{wi}", f"v{vi}", 1, STRICT))
        refusals = provisioning.check_inventory(inventory)
        self.assertEqual(codes(refusals), ["KEY_REUSE"])
        self.assertEqual(len(refusals), 4)

    def test_reuse_across_each_context_component_is_refused(self) -> None:
        seed = corpus.derive("m4-effect-signer/reuse", 0)
        base = (DEPLOYMENT, "w0", "v0", 1, STRICT)
        others = {
            "deployment": ("woven-research/deployment-B", "w0", "v0", 1, STRICT),
            "witness": (DEPLOYMENT, "w1", "v0", 1, STRICT),
            "validator": (DEPLOYMENT, "w0", "v1", 1, STRICT),
            "generation": (DEPLOYMENT, "w0", "v0", 2, STRICT),
            "policy": (DEPLOYMENT, "w0", "v0", 1, LEGACY),
            "generation and policy": (DEPLOYMENT, "w0", "v0", 2, LEGACY),
        }
        for name, other in others.items():
            with self.subTest(component=name):
                refusals = provisioning.check_inventory([assignment(seed, *base), assignment(seed, *other)])
                self.assertIn("KEY_REUSE", codes(refusals))

    def test_a_policy_downgrade_is_refused(self) -> None:
        inventory = [
            assignment(corpus.derive("m4-effect-signer/down", 0), DEPLOYMENT, "w0", "v0", 1, STRICT),
            assignment(corpus.derive("m4-effect-signer/down", 1), DEPLOYMENT, "w0", "v0", 2, LEGACY),
        ]
        self.assertEqual(codes(provisioning.check_inventory(inventory)), ["POLICY_DOWNGRADE"])
        upgrade = [
            assignment(corpus.derive("m4-effect-signer/up", 0), DEPLOYMENT, "w0", "v0", 1, LEGACY),
            assignment(corpus.derive("m4-effect-signer/up", 1), DEPLOYMENT, "w0", "v0", 2, STRICT),
        ]
        self.assertEqual(provisioning.check_inventory(upgrade), [])

    def test_unknown_policy_duplicate_context_and_bad_preflight_are_refused(self) -> None:
        s0 = corpus.derive("m4-effect-signer/misc", 0)
        s1 = corpus.derive("m4-effect-signer/misc", 1)
        unknown = [assignment(s0, DEPLOYMENT, "w0", "v0", 1, "WOVEN-ED25519-OTHER")]
        self.assertEqual(codes(provisioning.check_inventory(unknown)), ["UNKNOWN_POLICY"])
        duplicate = [assignment(s0, DEPLOYMENT, "w0", "v0", 1, STRICT),
                     assignment(s1, DEPLOYMENT, "w0", "v0", 1, STRICT)]
        self.assertEqual(codes(provisioning.check_inventory(duplicate)), ["DUPLICATE_CONTEXT"])
        good = assignment(s0, DEPLOYMENT, "w0", "v0", 1, STRICT)
        other_context = provisioning.Context(DEPLOYMENT, "w1", "v0", 1, STRICT)
        wrong_message = good._replace(
            preflight=corpus.sign(s0, provisioning.preflight_message(other_context, good.public_key)))
        wrong_key = good._replace(
            preflight=corpus.sign(s1, provisioning.preflight_message(good.context, good.public_key)))
        for bad in (wrong_message, wrong_key, good._replace(preflight=b"\x00" * 64)):
            self.assertEqual(codes(provisioning.check_inventory([bad])), ["PREFLIGHT_INVALID"])

    def test_each_refusal_has_a_mutation_that_disables_it(self) -> None:
        s0 = corpus.derive("m4-effect-signer/mut", 0)
        s1 = corpus.derive("m4-effect-signer/mut", 1)
        good = assignment(s0, DEPLOYMENT, "w0", "v0", 1, STRICT)
        cases = {
            "KEY_REUSE": [good, assignment(s0, DEPLOYMENT, "w0", "v1", 1, STRICT)],
            "POLICY_DOWNGRADE": [good, assignment(s1, DEPLOYMENT, "w0", "v0", 2, LEGACY)],
            "UNKNOWN_POLICY": [assignment(s0, DEPLOYMENT, "w0", "v0", 1, "WOVEN-ED25519-OTHER")],
            "DUPLICATE_CONTEXT": [good, assignment(s1, DEPLOYMENT, "w0", "v0", 1, STRICT)],
            "PREFLIGHT_INVALID": [good._replace(preflight=b"\x00" * 64)],
        }
        self.assertEqual(set(cases), set(provisioning.MUTATIONS.values()))
        for mutation, code in provisioning.MUTATIONS.items():
            with self.subTest(mutation=mutation):
                self.assertIn(code, codes(provisioning.check_inventory(cases[code])))
                self.assertNotIn(code, codes(provisioning.check_inventory(cases[code], mutation=mutation)))
        with self.assertRaises(ValueError):
            provisioning.check_inventory([good], mutation="no_such_mutation")


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""M3-PROTO: protocol-level adversarial tests of every signature-verifying path of the pinned P5 runner.

    python3 -I verification/test_ed25519_strict_protocol.py          (stdlib only; never with -O)
    python3 -I verification/test_ed25519_strict_protocol.py --table  also print the measured table

The owner's integration checklist (2026-12-05, item 3) asks for invalid-policy signatures over each
protocol path's ACTUAL signed bytes, with valid surrounding context, telling a rejection at the
strict boundary from an incidental earlier rejection, with positive controls and a bypass control.

Where verification happens. First-party Rust signs and never verifies (M3-01 inventory), so every
protocol path that checks an Ed25519 signature is in the pinned runner
(verification/run_p5_multiheight_testnet.py, sha256 7fa457b6...eb9d). It keeps its legacy
verification by the owner's ruling of 2026-11-30, and it is loaded read-only through the pinned
loader (verification/witness_m2/rig.py), never edited. The canonical strict boundary
(woven_kernel::strict) is driven through its production path (`woven-strict-diff --production`:
admit_public_key, then the signature clauses of `verify`) on the same key, bytes and signature.

Adversary. Runner keys are derived from validator ids (Ed25519Keyring, runner 800-804) and witness
keys are pinned in configuration, so an attacker cannot choose a key: the feasible adversary is a
Byzantine member that holds its own honest (prime-order, canonical) key and signs whatever it likes.
For such a key the cofactorless equation forces R = [S]B - [k]A into the prime-order subgroup, so
the strict-only signatures it can make are R = identity with S = k*a mod L (an encoding of the
identity, the one prime-subgroup point the policy rejects as R); its non-canonical encodings
(negative zero, y + p) and S + L are included to show where each verifier rejects them. Signatures
under keys the policy rejects at admission (identity, small or mixed order, non-canonical) need a
key the attacker cannot place in a roster here; they are covered by the corpus suites
(test_ed25519_strict_rust.py, divergences.json), not by this file.

Cases, per path, all over the path's own signed bytes:
  positive        the member's ordinary RFC 8032 signature: every arm and the boundary accept
  R_identity      R = encode(O), S = k*a mod L: the boundary rejects at R_IDENTITY; the legacy
                  arms are MEASURED (they accept: the recorded divergence class torsion_R)
  R_negzero       R = identity with the sign bit set: R_NEGATIVE_ZERO
  R_y_plus_p      R = identity encoded with y = 1 + p: R_Y_OUT_OF_RANGE
  S_plus_L        the positive signature with S + L: S_OUT_OF_RANGE
  other_member    another member's valid signature over the same bytes (not a policy case): EQUATION
Telling a rejection at the signature from an incidental one. Every runner path verifies through one
module function, ed25519_verify_any (runner 795-797; called at 819, 1829 and 2063); each call is
recorded for the duration of a path's run. An outcome counts as decided at the signature only if the
target (key, bytes, signature) was verified, every other signature the path verified was valid, and
the path accepted exactly when the target verified; a rejection must also carry the path's own
signature rejection (message or return value), and the positive control is accepted in the same
context. The text alone is not enough: the receipt paths return None and the seed path
seed_bad_signature for a context failure too. ContextMutants is the control: one context break per
path, and the attribution must name a cause other than the target.

Paths (runner line numbers at the pin):
  proposal          MultiHeightDurableSigner.verify_proposal 2854-2873, proposer signature 2868
  proof_certificate verify_proposal with valid_round >= 0: the proof certificate's votes, via
                    verify_qc_for_roster 2835-2852 (2873)
  lock_certificate  verify_lock_cert 3181-3187 (relayed prevote certificate)
  commit_certificate verify_qc_for_roster with kind PRECOMMIT: the call advance_height (3408) and the
                    COMMIT_CERT intake (3871) make; called directly here
  vote_intake       the two calls of the VOTE intake (run_validator_node 3860-3871):
                    vote_fits_certificate, then Ed25519Keyring.verify_hex; the loop itself needs a
                    network, so the calls are made directly with the intake's arguments
  receipt_p2        parse_witness_reply 2046-2067 on a protocol-2 receipt (unanchored witness)
  receipt_p3        parse_witness_reply on a protocol-3 receipt (anchored witness, generation 1)
  seed_answers      verify_seed_answers 1804-1837 (re-enrolment evidence)

Arms: the runner's backend is chosen at import (WOVEN_ED25519_BACKEND); each path is run under both
its pure-Python verifier and its libcrypto verifier by setting the loaded module's `_LIBCRYPTO`
for the duration of a call and restoring it (the file is never touched). The libcrypto arm is
skipped, loudly, only when libcrypto cannot be loaded (as in ed25519_strict/legacy.py).

Bypass control: the assertion "every strict-policy case is rejected" holds for the boundary and
fails when the legacy verdicts are substituted for it, so the test detects a path that verifies
outside the boundary. Boundary faults (docs/research/probes/m3-protocol/controls/): with the
planted faults of kernel/mutants/run_strict_faults.py built into woven-strict-diff and named by
WOVEN_STRICT_DIFF_BIN, this suite fails (r_identity at the reason only: verify_strict also rejects a
small-order R, so the verdict stays reject at EQUATION; equation, and r_identity with equation, at
the verdict).
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ed25519_strict import corpus, legacy, spec  # noqa: E402
import test_ed25519_strict_rust as rust_suite  # noqa: E402  (the conformance binary's build and run)

DOMAIN_SEED = "woven-p5-ed25519"          # Ed25519Keyring's default domain seed (runner 801)
CASES = ("positive", "R_identity", "R_negzero", "R_y_plus_p", "S_plus_L", "other_member")
STRICT_REASON = {
    "positive": spec.OK, "R_identity": spec.R_IDENTITY, "R_negzero": spec.R_NEGATIVE_ZERO,
    "R_y_plus_p": spec.R_Y_OUT_OF_RANGE, "S_plus_L": spec.S_OUT_OF_RANGE, "other_member": spec.EQUATION,
}
# Measured legacy verdicts (identical for both arms): only the recorded torsion_R class diverges.
LEGACY_ACCEPTS = {"positive": True, "R_identity": True, "R_negzero": False, "R_y_plus_p": False,
                  "S_plus_L": False, "other_member": False}
PATHS = ("proposal", "proof_certificate", "lock_certificate", "commit_certificate", "vote_intake",
         "receipt_p2", "receipt_p3", "seed_answers")


# ----------------------------------------------------------------------------- signatures

def member_seed(vid: str) -> bytes:
    return hashlib.sha256(f"{DOMAIN_SEED}:{vid}".encode()).digest()


def witness_seed(wid: str) -> bytes:
    return hashlib.sha256(f"m3-proto-witness:{wid}".encode()).digest()


def forge_identity_r(seed: bytes, msg: bytes, r_enc: bytes) -> bytes:
    """R = r_enc (an encoding of the identity), S = k*a mod L with k = H(r_enc || A || msg): the
    cofactorless equation [S]B = R + [k]A holds exactly when r_enc decodes to the identity."""
    a, _ = corpus.expand_seed(seed)
    a_enc = corpus.public_key(seed)
    k = spec.challenge(r_enc, a_enc, msg)
    return r_enc + ((k * a) % spec.L).to_bytes(32, "little")


def case_signature(case: str, seed: bytes, other_seed: bytes, msg: bytes) -> bytes:
    if case == "positive":
        return corpus.sign(seed, msg)
    if case == "R_identity":
        return forge_identity_r(seed, msg, spec.encode_point(spec.IDENTITY))
    if case == "R_negzero":
        return forge_identity_r(seed, msg, spec.raw_encoding(1, 1))
    if case == "R_y_plus_p":
        return forge_identity_r(seed, msg, spec.raw_encoding(1 + spec.P, 0))
    if case == "S_plus_L":
        good = corpus.sign(seed, msg)
        return good[:32] + (int.from_bytes(good[32:], "little") + spec.L).to_bytes(32, "little")
    if case == "other_member":
        return corpus.sign(other_seed, msg)
    raise AssertionError(case)


# ----------------------------------------------------------------------------- the runner and its arms

_STATE: Dict[str, object] = {}


def backends() -> legacy.Backends:
    if "backends" not in _STATE:
        b = legacy.load_backends()
        for line in legacy.skip_banner(b):
            print(line, file=sys.stderr)
        _STATE["backends"] = b
    return _STATE["backends"]  # type: ignore[return-value]


def arm_instances() -> Dict[str, object]:
    """arm name -> the value of the runner's `_LIBCRYPTO` that selects it (None: pure Python)."""
    b = backends()
    arms: Dict[str, object] = {"runner_python": None}
    if "runner_libcrypto" in b.arms:
        arms["runner_libcrypto"] = b.arms["runner_libcrypto"].__self__
    return arms


@contextlib.contextmanager
def selected_arm(instance: object):
    """The loaded runner verifying through one arm, for the duration of the block."""
    m = backends().runner
    saved = m._LIBCRYPTO
    m._LIBCRYPTO = instance
    try:
        with legacy.isolated_verify_cache(m):
            yield m
    finally:
        m._LIBCRYPTO = saved


@contextlib.contextmanager
def recorded_verifies(m, log: List[Tuple[bytes, bytes, bytes, bool]]):
    """Every call of the runner's ed25519_verify_any (the one function all its paths verify through:
    runner 819, 1829, 2063) appended to `log` as (key, bytes, signature, result), for the block.
    The selected arm still answers; only the module global is wrapped, and it is restored."""
    original = m.ed25519_verify_any

    def recorder(pub: bytes, msg: bytes, sig: bytes) -> bool:
        ok = original(pub, msg, sig)
        log.append((bytes(pub), bytes(msg), bytes(sig), bool(ok)))
        return ok
    m.ed25519_verify_any = recorder
    try:
        yield
    finally:
        m.ed25519_verify_any = original


def attribution(outcome: str, target: Tuple[bytes, bytes, bytes],
                calls: List[Tuple[bytes, bytes, bytes, bool]]) -> str:
    """'target' when the path's outcome was decided by the arm's verdict on the target signature:
    the target was verified (always with one result), every other signature the path verified was
    valid, and the path accepted exactly when the target verified. Otherwise why not. This is what
    tells a rejection at the signature from an incidental one: the receipt and seed paths return the
    same value (None, seed_bad_signature) for a context failure as for a bad signature."""
    mine = {ok for (k, msg, sig, ok) in calls if (k, msg, sig) == target}
    if not mine:
        return "target not verified"
    if len(mine) != 1:
        return "target verified with different results"
    if not all(ok for (k, msg, sig, ok) in calls if (k, msg, sig) != target):
        return "another signature was rejected"
    if (outcome == "accept") != mine.pop():
        return "outcome differs from the target's verdict"
    return "target"


# ----------------------------------------------------------------------------- one path

class Built:
    """One path instance: the signer key and bytes under test, and a callable that runs the path
    and returns ("accept", detail) or ("reject", the path's own rejection text or code)."""

    def __init__(self, key: bytes, msg: bytes, sig: bytes, run: Callable[[], Tuple[str, str]],
                 signature_rejection: str) -> None:
        self.key, self.msg, self.sig, self.run, self.signature_rejection = key, msg, sig, run, signature_rejection


class Harness:
    """Valid context for every path: an 8-member roster (4 Warp, 4 Weft), a signer at height 0 with
    a stub fence (it attests everything; only signature rules are exercised), four witnesses."""

    def __init__(self, m, tmp: Path) -> None:
        self.m = m
        self.roster = m.Roster("woven.m3proto", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
        self.keys = m.Ed25519Keyring(self.roster.all_validators)
        for vid in self.roster.all_validators:     # the keyring's keys are this file's derivation
            assert self.keys._pubs[vid] == corpus.public_key(member_seed(vid)), vid

        class StubFence:
            def verify_continuity(self, *_a: object) -> bool:
                return True

            def attest_advance(self, *_a: object) -> None:
                return None

        self.signer = m.MultiHeightDurableSigner("e4", 1, {1: self.roster}, self.keys, tmp / "e4.db", StubFence())
        assert not self.signer.quarantined and self.signer.height == 0

    def close(self) -> None:
        self.signer.close()

    # -- consensus objects
    def vote(self, vid: str, rnd: int, kind: str, value: str, sig: Optional[bytes] = None):
        m = self.m
        unsigned = m.SignedVote(self.roster.domain, 1, 0, rnd, kind, value, vid, "")
        if sig is None:
            sig = corpus.sign(member_seed(vid), unsigned.body_bytes())
        return m.SignedVote(self.roster.domain, 1, 0, rnd, kind, value, vid, sig.hex())

    def certificate(self, rnd: int, kind: str, value: str, byz: str, case: str):
        """A quorum certificate of exactly 3 Warp + 3 Weft votes (the product quorum, so every vote
        is needed), one of them by the Byzantine member `byz` with the case's signature."""
        voters = ("w1", "w2", "w3", "e1", "e2", "e3")
        assert byz in voters
        votes, target = [], None
        for vid in voters:
            if vid == byz:
                body = self.vote(vid, rnd, kind, value, b"\0" * 64).body_bytes()
                sig = case_signature(case, member_seed(vid), member_seed("w4"), body)
                target = (corpus.public_key(member_seed(vid)), body, sig)
                votes.append(self.vote(vid, rnd, kind, value, sig))
            else:
                votes.append(self.vote(vid, rnd, kind, value))
        qc = self.m.QuorumCert(self.roster.domain, 1, 0, rnd, kind, value, tuple(votes))
        return qc, target

    def _signer_call(self, fn: Callable[[], None]) -> Tuple[str, str]:
        try:
            fn()
        except self.m.SignerRejection as e:
            return "reject", str(e)
        return "accept", ""

    # -- the paths
    def build(self, path: str, case: str) -> Built:
        m = self.m
        if path == "proposal":
            rnd = 1
            proposer = self.roster.scheduled_proposer(0, rnd)               # w2, the Byzantine member here
            unsigned = m.SignedProposal(self.roster.domain, 1, 0, rnd, "blk", -1, None, proposer, "")
            body = unsigned.body_bytes()
            sig = case_signature(case, member_seed(proposer), member_seed("w4"), body)
            prop = m.SignedProposal(self.roster.domain, 1, 0, rnd, "blk", -1, None, proposer, sig.hex())
            return Built(corpus.public_key(member_seed(proposer)), body, sig,
                         lambda: self._signer_call(lambda: self.signer.verify_proposal(prop, 0, rnd)),
                         "Invalid proposer Ed25519 signature")
        if path == "proof_certificate":
            rnd = 2
            qc, (key, body, sig) = self.certificate(0, "PREVOTE", "blk", "w3", case)
            proposer = self.roster.scheduled_proposer(0, rnd)               # w3 proposes round 2; its vote in
            unsigned = m.SignedProposal(self.roster.domain, 1, 0, rnd, "blk", 0, qc, proposer, "")
            prop = m.SignedProposal(self.roster.domain, 1, 0, rnd, "blk", 0, qc, proposer,
                                    self.keys.sign_hex(proposer, unsigned.body_bytes()))   # the proof is the case
            return Built(key, body, sig,
                         lambda: self._signer_call(lambda: self.signer.verify_proposal(prop, 0, rnd)),
                         "Invalid vote in QC")
        if path == "lock_certificate":
            qc, (key, body, sig) = self.certificate(0, "PREVOTE", "blk", "e2", case)
            return Built(key, body, sig, lambda: self._signer_call(lambda: self.signer.verify_lock_cert(qc)),
                         "Invalid vote in QC")
        if path == "commit_certificate":
            qc, (key, body, sig) = self.certificate(0, "PRECOMMIT", "blk", "w1", case)
            return Built(key, body, sig, lambda: self._signer_call(
                lambda: self.signer.verify_qc_for_roster(self.roster, qc, 0, 0, "PRECOMMIT", "blk")),
                "Invalid vote in QC")
        if path == "vote_intake":
            body = self.vote("e1", 0, "PREVOTE", "blk", b"\0" * 64).body_bytes()
            sig = case_signature(case, member_seed("e1"), member_seed("w4"), body)
            v = self.vote("e1", 0, "PREVOTE", "blk", sig)

            def intake() -> Tuple[str, str]:
                if not m.vote_fits_certificate(v, {1: self.roster}):
                    return "reject", "vote does not fit a pinned roster"
                return ("accept", "") if self.keys.verify_hex(v.signer, v.body_bytes(), v.sig_hex) else \
                    ("reject", "verify_hex False")
            return Built(corpus.public_key(member_seed("e1")), body, sig, intake, "verify_hex False")
        if path in ("receipt_p2", "receipt_p3"):
            gen = None if path == "receipt_p2" else 1
            seed = witness_seed("wit2")
            state = (0, 3, 1, 0, "blk", "d" * 64)
            good = m.sign_witness_receipt(seed, "wit2", "e4", state, generation=gen)
            body = m.receipt_signed_body(good, gen)
            assert body is not None
            sig = case_signature(case, seed, witness_seed("wit3"), body)
            resp = dict(good, sig_hex=sig.hex())
            assert m.receipt_signed_body(resp, gen) == body      # the context is valid; only the signature varies
            ep = m.WitnessEndpoint("wit2", "127.0.0.1", 1, corpus.public_key(seed).hex(), "a" * 64,
                                   anchor_generation=gen)
            raw = m.canonical_json(resp)

            def reply() -> Tuple[str, str]:
                got = m.parse_witness_reply(raw, ep, True)
                return ("accept", "") if got is not None else ("reject", "parse_witness_reply None")
            return Built(corpus.public_key(seed), body, sig, reply, "parse_witness_reply None")
        if path == "seed_answers":
            wids = ("wit0", "wit1", "wit2", "wit3")
            peers = {w: {"pub": corpus.public_key(witness_seed(w)).hex(), "g": 1} for w in wids}
            nonce, kid, state = "c" * 64, "e4", (0, 3, 1, 0, "blk", "d" * 64)
            answers, target = [], None
            for w in ("wit1", "wit2", "wit3"):
                good = m.sign_witness_receipt(witness_seed(w), w, kid, state, generation=1, nonce=nonce)
                if w == "wit2":
                    body = m.receipt_signed_body(good, 1)
                    sig = case_signature(case, witness_seed(w), witness_seed("wit3"), body)
                    good = dict(good, sig_hex=sig.hex())
                    target = (corpus.public_key(witness_seed(w)), body, sig)
                answers.append(good)

            def seed_check() -> Tuple[str, str]:
                why = m.verify_seed_answers("wit0", peers, kid, nonce, state, answers)
                return ("accept", "") if why is None else ("reject", why)
            return Built(target[0], target[1], target[2], seed_check, "seed_bad_signature")
        raise AssertionError(path)


# ----------------------------------------------------------------------------- measurement

def measure() -> Dict[str, object]:
    """{(path, case, arm): (verdict, detail)}, the strict verdicts {(path, case): (accept, reason)},
    and the build records, computed once."""
    if "results" in _STATE:
        return _STATE  # type: ignore[return-value]
    legacy_out: Dict[Tuple[str, str, str], Tuple[str, str]] = {}
    decided: Dict[Tuple[str, str, str], str] = {}
    targets: Dict[Tuple[str, str], Tuple[bytes, bytes, bytes, str]] = {}
    for arm, inst in arm_instances().items():
        with selected_arm(inst) as m, tempfile.TemporaryDirectory() as td:
            h = Harness(m, Path(td))
            try:
                for path in PATHS:
                    for case in CASES:
                        built = h.build(path, case)
                        calls: List[Tuple[bytes, bytes, bytes, bool]] = []
                        with recorded_verifies(m, calls):
                            legacy_out[(path, case, arm)] = built.run()
                        decided[(path, case, arm)] = attribution(
                            legacy_out[(path, case, arm)][0], (built.key, built.msg, built.sig), calls)
                        t = (built.key, built.msg, built.sig, built.signature_rejection)
                        assert targets.setdefault((path, case), t) == t, (path, case)   # same bytes on every arm
            finally:
                h.close()
    lines = ["\t".join(("B", f"{p}/{c}", k.hex(), msg.hex(), sig.hex())) for (p, c), (k, msg, sig, _) in targets.items()]
    r = rust_suite.run_binary(["--production"], "\n".join(lines) + "\n")
    assert r.returncode == 0, f"woven-strict-diff --production exited {r.returncode}: {r.stderr[-2000:]}"
    strict: Dict[Tuple[str, str], Tuple[bool, str]] = {}
    for line in r.stdout.splitlines():
        vid, acc, reason = line.split("\t")
        p, c = vid.split("/")
        assert (p, c) not in strict and acc in ("0", "1"), line
        strict[(p, c)] = (acc == "1", reason)
    assert set(strict) == set(targets), "the boundary answered a different set of inputs"
    _STATE.update(results=legacy_out, decided=decided, strict=strict, targets=targets)
    return _STATE


def strict_policy_holds(verdicts: Dict[Tuple[str, str], bool]) -> List[str]:
    """Violations of 'the positive control is accepted and every other case is rejected' over
    {(path, case): accepted}. Empty when the policy holds."""
    bad = []
    for (path, case), accepted in sorted(verdicts.items()):
        if accepted != (case == "positive"):
            bad.append(f"{path}/{case}: accepted={accepted}")
    return bad


def table() -> str:
    s = measure()
    arms = sorted(arm_instances())
    rows = ["path\tcase\t" + "\t".join(arms) + "\tstrict"]
    for path in PATHS:
        for case in CASES:
            cells = []
            for arm in arms:
                v, d = s["results"][(path, case, arm)]  # type: ignore[index]
                cells.append(v if v == "accept" else f"reject ({d})")
            acc, reason = s["strict"][(path, case)]  # type: ignore[index]
            rows.append("\t".join((path, case, *cells, f"{'accept' if acc else 'reject'} {reason}")))
    return "\n".join(rows)


# ----------------------------------------------------------------------------- tests

class Context(unittest.TestCase):
    def test_runner_is_the_pinned_runner(self):
        from witness_m2 import rig
        self.assertEqual(backends().runner._woven_verified_sha256, rig.PIN_SHA256)

    def test_both_arms_were_measured(self):
        self.assertEqual(sorted(arm_instances()), ["runner_libcrypto", "runner_python"],
                         f"skipped: {backends().skipped}")

    def test_every_path_and_case_was_built_with_the_same_bytes_on_every_arm(self):
        s = measure()
        self.assertEqual(len(s["targets"]), len(PATHS) * len(CASES))  # type: ignore[arg-type]
        self.assertEqual(len(s["results"]), len(PATHS) * len(CASES) * len(arm_instances()))  # type: ignore[arg-type]

    def test_every_path_verifies_through_the_selected_arm(self):
        """The arm selection is live on every path, and the target is the check that decides: with a
        selected verifier that answers a constant for the target (key, bytes, signature) only and
        verifies every other signature with the runner's own pure-Python verifier, a case every real
        arm rejects (S_plus_L) is accepted, and the positive control is rejected at the path's own
        signature rejection (so no earlier signature check on the path is the one that rejects)."""
        m = backends().runner

        class Targeted:
            def __init__(self, verdict: bool) -> None:
                self.verdict = verdict
                self.target: tuple = ()
                self.hits = 0

            def verify(self, pub: bytes, msg: bytes, sig: bytes) -> bool:
                if (bytes(pub), bytes(msg), bytes(sig)) == self.target:
                    self.hits += 1
                    return self.verdict
                return m.ed25519_verify(pub, msg, sig)

            def sign(self, seed: bytes, msg: bytes) -> bytes:
                return corpus.sign(seed, msg)

            def public_key(self, seed: bytes) -> bytes:
                return corpus.public_key(seed)

        for verdict, case in ((True, "S_plus_L"), (False, "positive")):
            stub = Targeted(verdict)
            with selected_arm(stub) as mod, tempfile.TemporaryDirectory() as td:
                h = Harness(mod, Path(td))
                try:
                    for path in PATHS:
                        with self.subTest(path=path, verdict=verdict):
                            built = h.build(path, case)
                            stub.target, stub.hits = (built.key, built.msg, built.sig), 0
                            got = built.run()
                            self.assertEqual(got, ("accept", "") if verdict else ("reject", built.signature_rejection))
                            self.assertGreaterEqual(stub.hits, 1)
                finally:
                    h.close()

    def test_forged_identity_r_satisfies_the_cofactorless_equation(self):
        """The R_identity case is a real signature for the legacy check, not an artefact: [S]B = R + [k]A
        with R = O, by the specification model's arithmetic."""
        seed = member_seed("w1")
        msg = b"m3-proto equation check"
        sig = forge_identity_r(seed, msg, spec.encode_point(spec.IDENTITY))
        a_enc = corpus.public_key(seed)
        A = spec.decode_permissive(a_enc)
        k = spec.challenge(sig[:32], a_enc, msg)
        lhs = spec.scalar_mult(int.from_bytes(sig[32:], "little"), spec.BASE)
        self.assertTrue(spec.point_equal(lhs, spec.point_add(spec.IDENTITY, spec.scalar_mult(k, A))))
        # And it discloses the signer's secret scalar: a = S * k^-1 mod L (k != 0 mod L here).
        a, _ = corpus.expand_seed(seed)
        self.assertNotEqual(k % spec.L, 0)
        self.assertEqual(int.from_bytes(sig[32:], "little") * pow(k, -1, spec.L) % spec.L, a % spec.L)


class PositiveControls(unittest.TestCase):
    def test_every_path_accepts_the_positive_control_on_every_arm(self):
        s = measure()
        for path in PATHS:
            for arm in arm_instances():
                with self.subTest(path=path, arm=arm):
                    self.assertEqual(s["results"][(path, "positive", arm)], ("accept", ""))  # type: ignore[index]

    def test_the_boundary_accepts_every_positive_control(self):
        s = measure()
        for path in PATHS:
            with self.subTest(path=path):
                self.assertEqual(s["strict"][(path, "positive")], (True, spec.OK))  # type: ignore[index]


class StrictBoundary(unittest.TestCase):
    def test_every_case_has_its_reason_on_every_path(self):
        s = measure()
        for path in PATHS:
            for case in CASES:
                with self.subTest(path=path, case=case):
                    want = (case == "positive", STRICT_REASON[case])
                    self.assertEqual(s["strict"][(path, case)], want)  # type: ignore[index]

    def test_strict_policy_holds_on_every_path(self):
        s = measure()
        verdicts = {k: v[0] for k, v in s["strict"].items()}  # type: ignore[union-attr]
        self.assertEqual(strict_policy_holds(verdicts), [])


class LegacyPaths(unittest.TestCase):
    def test_measured_legacy_verdicts(self):
        """Per path and arm, the legacy verdict is the measured one: only R_identity diverges from the
        strict policy, and every rejection is the path's own signature rejection."""
        s = measure()
        for (path, case, arm), (verdict, detail) in sorted(s["results"].items()):  # type: ignore[union-attr]
            with self.subTest(path=path, case=case, arm=arm):
                self.assertEqual(verdict == "accept", LEGACY_ACCEPTS[case])
                if verdict == "reject":
                    self.assertEqual(detail, s["targets"][(path, case)][3],  # type: ignore[index]
                                     "a rejection other than the path's signature rejection")

    def test_every_outcome_is_decided_at_the_target_signature(self):
        """Per path, case and arm, the arm's verdict on the target signature decided the outcome: the
        target was verified, every other signature on the path was valid, and the path accepted
        exactly when the target verified. A rejection is therefore the signature's, not an
        incidental one (the ContextMutants control shows the check catches incidental ones)."""
        s = measure()
        for key, why in sorted(s["decided"].items()):  # type: ignore[union-attr]
            with self.subTest(path=key[0], case=key[1], arm=key[2]):
                self.assertEqual(why, "target")

    def test_divergence_is_exactly_the_recorded_class(self):
        """The paths' divergences from the boundary are R = identity only, which divergences.json
        records as family torsion_R, reason R_IDENTITY, for both arms."""
        s = measure()
        diverging = {(p, c, a) for (p, c, a), (v, _) in s["results"].items()  # type: ignore[union-attr]
                     if (v == "accept") != s["strict"][(p, c)][0]}  # type: ignore[index]
        self.assertEqual({c for _, c, _ in diverging}, {"R_identity"})
        self.assertEqual(len(diverging), len(PATHS) * len(arm_instances()))
        record = json.loads(rust_suite.RECORD_FILE.read_text(encoding="utf-8"))
        torsion_r = [c for c in record["classes"] if c["family"] == "torsion_R"]
        self.assertEqual(len(torsion_r), 1)
        self.assertEqual(torsion_r[0]["strict_reason"], spec.R_IDENTITY)
        self.assertEqual(sorted(torsion_r[0]["accepted_by"]), sorted(arm_instances()))

    def test_a_quorum_needing_the_byzantine_vote_is_accepted_by_legacy_paths(self):
        """Consequence on the certificate paths: the certificates hold exactly a product quorum, so the
        R_identity vote is needed, and each legacy arm accepts the certificate that the boundary's
        verdict on that vote would invalidate."""
        s = measure()
        for path in ("proof_certificate", "lock_certificate", "commit_certificate"):
            for arm in arm_instances():
                with self.subTest(path=path, arm=arm):
                    self.assertEqual(s["results"][(path, "R_identity", arm)][0], "accept")  # type: ignore[index]
                    self.assertFalse(s["strict"][(path, "R_identity")][0])  # type: ignore[index]


@contextlib.contextmanager
def context_mutant(path: str, h: "Harness", m):
    """One break of the surrounding context per path, made for the duration of the call only; the
    signature under test is untouched. Each makes the path reject for a reason other than the target
    signature (an incidental rejection)."""
    other = m.Roster("woven.m3proto.other", 1, h.roster.warp, h.roster.weft)
    saved: List[Tuple[object, str, object]] = []

    def put(obj: object, name: str, value: object) -> None:
        saved.append((obj, name, getattr(obj, name)))
        setattr(obj, name, value)
    if path == "proposal":
        put(h.signer, "roster", other)                         # domain mismatch, before any signature
    elif path == "proof_certificate":
        put(h.keys, "_pubs", dict(h.keys._pubs, w3=h.keys._pubs["w4"]))   # the proposer's key is wrong
    elif path == "lock_certificate":
        put(h.signer, "height", h.signer.height + 1)          # QC header mismatch
    elif path in ("commit_certificate", "vote_intake"):
        put(h, "roster", other)                                # header mismatch / vote does not fit
    elif path in ("receipt_p2", "receipt_p3", "seed_answers"):
        put(m, "receipt_signed_body", lambda *_a, **_k: None)  # the body cannot be read: same return value
    else:
        raise AssertionError(path)
    try:
        yield
    finally:
        for obj, name, value in reversed(saved):
            setattr(obj, name, value)


class ContextMutants(unittest.TestCase):
    def test_attribution_names_every_other_cause(self):
        """Each branch of attribution() on a synthetic call log (the runs below reach only the
        'target not verified' branch)."""
        t, o = (b"k", b"m", b"s"), (b"k2", b"m2", b"s2")
        self.assertEqual(attribution("reject", t, [(*t, False)]), "target")
        self.assertEqual(attribution("accept", t, [(*o, True), (*t, True)]), "target")
        self.assertEqual(attribution("reject", t, [(*o, True)]), "target not verified")
        self.assertEqual(attribution("reject", t, [(*t, True), (*t, False)]), "target verified with different results")
        self.assertEqual(attribution("reject", t, [(*o, False), (*t, False)]), "another signature was rejected")
        self.assertEqual(attribution("reject", t, [(*t, True)]), "outcome differs from the target's verdict")
        self.assertEqual(attribution("accept", t, [(*t, False)]), "outcome differs from the target's verdict")

    def test_an_incidental_rejection_is_not_attributed_to_the_signature(self):
        """Control for test_every_outcome_is_decided_at_the_target_signature: with one context break per
        path, the positive control is rejected on every path and arm, and the attribution names a
        cause other than the target. On the receipt and seed paths the rejection is the very value a
        bad signature gives, so the exact-text check alone would not see it; the attribution does."""
        same_text = set()
        for arm, inst in arm_instances().items():
            with selected_arm(inst) as m, tempfile.TemporaryDirectory() as td:
                h = Harness(m, Path(td))
                try:
                    for path in PATHS:
                        with self.subTest(path=path, arm=arm):
                            built = h.build(path, "positive")
                            calls: List[Tuple[bytes, bytes, bytes, bool]] = []
                            with context_mutant(path, h, m), recorded_verifies(m, calls):
                                got = built.run()
                            self.assertEqual(got[0], "reject")
                            self.assertNotEqual(attribution(got[0], (built.key, built.msg, built.sig), calls), "target")
                            if got[1] == built.signature_rejection:
                                same_text.add(path)
                            self.assertEqual(built.run(), ("accept", ""), "the mutant was not undone")
                finally:
                    h.close()
        self.assertEqual(same_text, {"receipt_p2", "receipt_p3", "seed_answers"})


class BypassControl(unittest.TestCase):
    def test_substituting_the_legacy_verdict_fails_the_strict_assertion(self):
        """A path that verifies outside the boundary (here: each legacy arm's own verdict) is caught by
        the same assertion the boundary passes."""
        s = measure()
        for arm in arm_instances():
            with self.subTest(arm=arm):
                verdicts = {(p, c): s["results"][(p, c, arm)][0] == "accept"  # type: ignore[index]
                            for p in PATHS for c in CASES}
                bad = strict_policy_holds(verdicts)
                self.assertEqual(sorted(bad), sorted(f"{p}/R_identity: accepted=True" for p in PATHS))


if __name__ == "__main__":
    if "--table" in sys.argv:
        sys.argv.remove("--table")
        print(table())
    unittest.main(verbosity=2)

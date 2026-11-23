#!/usr/bin/env python3
"""P5 liveness when a Byzantine pair (1 Warp + 1 Weft) plants a lock on one honest validator.

Run:   python3 -I verification/test_p5_hidden_lock.py                  (needs openssl; about 1 minute)
       python3 -I verification/test_p5_hidden_lock.py --expect-stall   (exit 0 while the defect is present)

Status 2026-11-23: test_hidden_lock_height_commits FAILS on the current testnet and both
controls pass. The failure is the finding (see .claude/state.json, open_risks). This file is
not in CI until the defect is fixed; --expect-stall is the command that confirms the finding.

What runs. The real testnet, unedited: run_p5_multiheight_testnet.py's four witness daemons
and six honest validator processes over pinned mTLS, started through TestnetRig. Validators
w2 and e1 are Byzantine and are played by this test with w2's and e1's own TLS certificates
and Ed25519 keys. (The testnet derives every key from the validator id, so the test process
could sign as anyone; it signs only as w2 and e1.)

Fault bound. One faulty validator per axis is the bound the repo works to (fW = fE = 1).
The TLA+ models state that bound for safety only; nothing under formal/ checks liveness.
The liveness expectation here comes from the published Tendermint algorithm and from the
testnet's own campaign C3, which expects commits under one Byzantine validator per axis.

The attack (height 1, round 0, where w2 is the scheduled proposer; no double-signing):
  1. w2 sends a validly signed proposal for value X to w1, w3, e2 and e4 only.
  2. w2 and e1 send their prevotes for X to e4 only.
  3. e4 alone sees a product quorum of prevotes for X (w1 w2 w3 | e1 e2 e4), so it
     precommits X and locks on it. The other honest validators see 2 Warp + 2 Weft.
  4. The pair stays silent for the rest of the run.

Claim under test: the height still commits. In the Tendermint algorithm it does, in round 1
when prevotes are relayed and at the latest when the locked validator proposes its locked
value (round 6 here).

Two controls, both expected to pass:
  silent pair      the pair sends nothing. Height 1 commits after round 0 times out.
  proposal only    step 1 without step 2. Nobody locks, and height 1 commits. Together with
                   the attack run this isolates the two prevotes sent to e4 alone.

Outcomes of the attack test are kept apart:
  HARNESS START-UP FAILURE   a validator or witness process is not running (reported with
                             its exit code and stderr; the run is repeated up to three times);
  SCENARIO NOT ESTABLISHED   e4 did not lock on X (the injection missed its window);
  RUN TOO SLOW               the deadline came before e4's own proposer round had passed;
  SAFETY                     honest validators committed different values;
  STALL                      e4 locked on X, its own proposer round passed, and the height
                             did not commit before the deadline.
The test passes whenever the height commits with the lock planted, whether or not the lock
stayed hidden, so a fix that spreads the lock evidence passes too.
"""

from __future__ import annotations

import json
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p5_multiheight_testnet as m  # noqa: E402

WARP = ("w1", "w2", "w3", "w4")
WEFT = ("e1", "e2", "e3", "e4")
VIDS = WARP + WEFT
BYZANTINE = ("w2", "e1")
HONEST = tuple(v for v in VIDS if v not in BYZANTINE)
ROSTER = m.Roster("woven.p5", 1, WARP, WEFT)
KEYS = m.Ed25519Keyring(VIDS)

HEIGHT_VALUES = {0: "blk_h0", 1: "blk_h1"}
ATTACK_HEIGHT = 1
HIDDEN_VALUE = "blk_h1_hidden"
PROPOSAL_TARGETS = ("w1", "w3", "e2", "e4")   # 2 honest Warp + 2 honest Weft
LOCK_TARGET = "e4"
BASE_TIMEOUT_S = 0.25                          # as campaigns C3 and C4
# Seconds (times the harness scale) from process launch, so start-up and height 0 are included.
# Validator processes exit 25 s (scaled) after launch. Rounds 0-10 of one height take at most
# 0.25 * 11 * 14 / 2 = 19.25 s, so the deadline is well past the locked validator's turn (round 6).
COMMIT_DEADLINE_S = 22.0
STARTUP_DEADLINE_S = 10.0
MAX_ATTEMPTS = 3
LOCK = (0, "PRECOMMIT", HIDDEN_VALUE)
# First later round in which the locked validator is the scheduled proposer (round 6 here).
LOCKED_TURN = next(r for r in range(1, 2 * len(VIDS)) if ROSTER.scheduled_proposer(ATTACK_HEIGHT, r) == LOCK_TARGET)


def signed_proposal(height: int, round_num: int, value: str, proposer: str) -> m.SignedProposal:
    assert proposer in BYZANTINE, "this test signs only as the Byzantine pair"
    unsigned = m.SignedProposal(ROSTER.domain, ROSTER.epoch, height, round_num, value, -1, None, proposer, "")
    return m.SignedProposal(ROSTER.domain, ROSTER.epoch, height, round_num, value, -1, None, proposer,
                            KEYS.sign_hex(proposer, unsigned.body_bytes()))


def signed_vote(height: int, round_num: int, kind: str, value: str, signer: str) -> m.SignedVote:
    assert signer in BYZANTINE, "this test signs only as the Byzantine pair"
    unsigned = m.SignedVote(ROSTER.domain, ROSTER.epoch, height, round_num, kind, value, signer, "")
    return m.SignedVote(ROSTER.domain, ROSTER.epoch, height, round_num, kind, value, signer,
                        KEYS.sign_hex(signer, unsigned.body_bytes()))


class ByzantineLink:
    """Sends peer messages as one Byzantine validator, with that validator's own pinned TLS certificate."""

    def __init__(self, rig: m.TestnetRig, vid: str) -> None:
        assert vid in BYZANTINE
        key, crt, _pin = rig.pki.validator_certs[vid]
        self.rig = rig
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.load_verify_locations(cafile=str(rig.pki.ca_crt))
        self.ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_REQUIRED

    def send(self, to_vid: str, msg: Dict[str, Any]) -> bool:
        raw = (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            with socket.create_connection(("127.0.0.1", self.rig.val_ports[to_vid]), timeout=1.0) as sock:
                sock.settimeout(1.0)
                with self.ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
                    tls.sendall(raw)
            return True
        except (ssl.SSLError, OSError):
            return False


def inject(rig: m.TestnetRig, sent: Dict[str, bool], with_prevotes: bool) -> List[threading.Thread]:
    """Each target gets the proposal the moment it reports the attack height (a node drops
    proposals for other heights). Votes are stored whatever the receiver's height."""
    w2, e1 = ByzantineLink(rig, "w2"), ByzantineLink(rig, "e1")
    proposal = {"type": "PROPOSAL", "payload": signed_proposal(ATTACK_HEIGHT, 0, HIDDEN_VALUE, "w2").to_dict()}
    votes = [(link, {"type": "VOTE", "payload": signed_vote(ATTACK_HEIGHT, 0, "PREVOTE", HIDDEN_VALUE, vid).to_dict()})
             for link, vid in ((w2, "w2"), (e1, "e1"))] if with_prevotes else []
    give_up = time.monotonic() + 15.0 * m.TIME_SCALE

    def to_target(vid: str) -> None:
        while time.monotonic() < give_up:
            status = rig.read_status(vid)
            if status is not None and status.get("height") == ATTACK_HEIGHT:
                if vid == LOCK_TARGET:
                    for i, (link, vote) in enumerate(votes):
                        sent[f"prevote{i}->{vid}"] = link.send(vid, vote)
                sent[f"proposal->{vid}"] = w2.send(vid, proposal)
                return
            time.sleep(0.004)
        sent[f"proposal->{vid}"] = False

    threads = [threading.Thread(target=to_target, args=(v,), daemon=True) for v in PROPOSAL_TARGETS]
    for t in threads:
        t.start()
    return threads


def durable_votes(db_path: Path, height: int) -> List[Tuple[int, str, str]]:
    """(round, kind, value) rows a stopped validator signed at one height."""
    if not db_path.exists():
        return []
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    try:
        return [(int(r), str(k), str(v)) for r, k, v in con.execute(
            "SELECT round_num, kind, value FROM signed_slots WHERE height=? ORDER BY seq", (height,))]
    finally:
        con.close()


def has_height(rig: m.TestnetRig, vid: str) -> bool:
    return (rig.read_status(vid) or {}).get("height") is not None


def run_scenario(root: Path, mode: str) -> Dict[str, Any]:
    """mode: 'silent' (the pair sends nothing), 'proposal' (step 1 only) or 'attack' (steps 1 and 2)."""
    rig = m.TestnetRig(root, VIDS)
    sent: Dict[str, bool] = {}
    threads: List[threading.Thread] = []
    procs: Dict[str, subprocess.Popen] = {}
    committed = False
    down: Dict[str, str] = {}
    statuses: Dict[str, Dict[str, Any]] = {}
    not_up: List[str] = []
    exited_early: List[str] = []
    try:
        wit_eps = rig.start_witnesses()
        launched = time.monotonic()
        for v in HONEST:
            procs[v] = rig.start_validator(v, wit_eps, {1: ROSTER}, HEIGHT_VALUES, target_heights=2,
                                           timeout_s=BASE_TIMEOUT_S)
        if mode != "silent":
            threads = inject(rig, sent, with_prevotes=(mode == "attack"))
        startup_by = launched + STARTUP_DEADLINE_S * m.TIME_SCALE
        while time.monotonic() < startup_by and not all(has_height(rig, v) for v in HONEST):
            if any(procs[v].poll() is not None for v in HONEST if not has_height(rig, v)):
                break
            time.sleep(0.02)
        not_up = [v for v in HONEST if not has_height(rig, v)]
        if not not_up:
            commit_by = launched + COMMIT_DEADLINE_S * m.TIME_SCALE
            while time.monotonic() < commit_by:
                if all((rig.read_status(v) or {}).get("height") == 2 for v in HONEST):
                    committed = True
                    break
                time.sleep(0.05)
            for t in threads:
                t.join(timeout=1.0)
        statuses = {v: rig.read_status(v) or {} for v in HONEST}
        exited_early = [v for v in HONEST if procs[v].poll() is not None]
        for w, wproc in rig.wit_procs.items():
            if wproc.poll() is not None:
                down[w] = f"witness exited before the deadline; exit code {wproc.returncode}"
    finally:
        rig.stop_all()
        for v, proc in procs.items():
            failed = v in not_up or v in exited_early
            err = proc.stderr.read() if failed and proc.stderr is not None else ""
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()
            if failed:
                state = "never reported a height" if v in not_up else "exited before the deadline (start-up or mid-run)"
                down[v] = f"{state}; exit code {proc.returncode}; stderr: {err.strip()[-500:]!r}"
    votes = {v: durable_votes(root / f"val_{v}.db", ATTACK_HEIGHT) for v in HONEST}
    return {"committed": committed, "statuses": statuses, "votes": votes, "sent": sent, "down": down}


def honest_value_support(votes: Dict[str, List[Tuple[int, str, str]]]) -> Dict[Tuple[int, int], List[int]]:
    """(Warp prevotes, Weft prevotes) for the scheduled value -> rounds in which honest validators cast them."""
    by_round: Dict[int, List[str]] = {}
    for vid, rows in votes.items():
        for round_num, kind, value in rows:
            if kind == "PREVOTE" and value == HEIGHT_VALUES[ATTACK_HEIGHT]:
                by_round.setdefault(round_num, []).append(vid)
    out: Dict[Tuple[int, int], List[int]] = {}
    for round_num in sorted(by_round):
        key = (sum(v in WARP for v in by_round[round_num]), sum(v in WEFT for v in by_round[round_num]))
        out.setdefault(key, []).append(round_num)
    return out


def describe(res: Dict[str, Any]) -> str:
    parts = []
    for v in HONEST:
        st = res["statuses"].get(v, {})
        mt = st.get("metrics", {})
        parts.append(f"{v}: height {st.get('height')} round {st.get('round')} timeouts {mt.get('timeouts')} "
                     f"skips {mt.get('round_skips')} last_reject {mt.get('last_reject')!r}")
    votes = res["votes"]
    target_votes = votes[LOCK_TARGET]
    again = sorted({r for r, _k, val in target_votes if val == HIDDEN_VALUE and r > 0})
    also_locked = [v for v in HONEST if v != LOCK_TARGET and LOCK in votes[v]]
    support = honest_value_support(votes)
    most_weft = max((weft for _warp, weft in support), default=0)
    return (f"[cpus={m._usable_cpus()} scale={m.TIME_SCALE}] " + "; ".join(parts)
            + f" | {LOCK_TARGET} signed first at height {ATTACK_HEIGHT}: {target_votes[:3]}; it voted for its locked value "
            + f"again in rounds {again} | other honest validators that precommitted {HIDDEN_VALUE!r} in round 0: {also_locked or 'none'} "
            + f"| honest prevotes for {HEIGHT_VALUES[ATTACK_HEIGHT]!r} as (Warp, Weft) -> rounds: {support}; most Weft prevotes in "
            + f"any round: {most_weft}, quorum needs ({ROSTER.qw}, {ROSTER.qe}) | injected: {res['sent']}"
            + (f" | validators down: {res['down']}" if res["down"] else ""))


def committed_values(res: Dict[str, Any], height: int) -> set:
    return {st["commits"][str(height)]["value"] for st in res["statuses"].values()
            if str(height) in st.get("commits", {})}


class HiddenLockLiveness(unittest.TestCase):
    def setUp(self) -> None:
        self.assertEqual(ROSTER.scheduled_proposer(ATTACK_HEIGHT, 0), "w2", "the Byzantine Warp validator must lead round 0")
        self.assertEqual((ROSTER.fw, ROSTER.fe), (1, 1), "one Byzantine validator per axis must be within the fault bound")
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_until_usable(self, mode: str, needs_lock: bool = False) -> Dict[str, Any]:
        """Repeat a run whose validators did not all come up, or (attack) where e4 did not lock."""
        notes: List[str] = []
        for attempt in range(1, MAX_ATTEMPTS + 1):
            res = run_scenario(self.root / f"{mode}{attempt}", mode)
            furthest = max((st.get("round") or 0 for st in res["statuses"].values()), default=0)
            if res["down"]:
                notes.append(f"attempt {attempt}: HARNESS START-UP FAILURE {res['down']}")
            elif needs_lock and LOCK not in res["votes"][LOCK_TARGET]:
                notes.append(f"attempt {attempt}: SCENARIO NOT ESTABLISHED ({LOCK_TARGET} did not lock) " + describe(res))
            elif needs_lock and not res["committed"] and furthest <= LOCKED_TURN:
                notes.append(f"attempt {attempt}: RUN TOO SLOW (deadline reached in round {furthest}, before round "
                             f"{LOCKED_TURN + 1}, so {LOCK_TARGET}'s own turn was not tested) " + describe(res))
            else:
                for note in notes:
                    print(f"[{mode}] repeated after {note}", file=sys.stderr)
                return res
        self.fail(f"{mode}: no usable run in {MAX_ATTEMPTS} attempts (not a stall): " + " || ".join(notes))

    def test_control_silent_pair_height_commits(self) -> None:
        res = self.run_until_usable("silent")
        self.assertTrue(res["committed"], "control: heights 0 and 1 must commit with a silent pair " + describe(res))
        self.assertEqual(committed_values(res, ATTACK_HEIGHT), {HEIGHT_VALUES[ATTACK_HEIGHT]})

    def test_control_proposal_without_the_pair_prevotes_commits(self) -> None:
        res = self.run_until_usable("proposal")
        self.assertTrue(all(res["sent"].get(f"proposal->{v}") for v in PROPOSAL_TARGETS), "proposal not delivered " + describe(res))
        self.assertNotIn(LOCK, res["votes"][LOCK_TARGET], "nobody can lock without the pair's prevotes " + describe(res))
        self.assertTrue(res["committed"], "control: the proposal alone must not stop height 1 " + describe(res))
        self.assertEqual(len(committed_values(res, ATTACK_HEIGHT)), 1)

    def test_hidden_lock_height_commits(self) -> None:
        res = self.run_until_usable("attack", needs_lock=True)
        self.assertLessEqual(len(committed_values(res, ATTACK_HEIGHT)), 1,
                             "SAFETY: honest validators committed different values " + describe(res))
        self.assertTrue(
            res["committed"],
            f"STALL: height {ATTACK_HEIGHT} did not commit within {COMMIT_DEADLINE_S * m.TIME_SCALE:.0f} s of process launch "
            f"(start-up and height 0 included) with one Byzantine validator per axis. {LOCK_TARGET} locked on "
            f"{HIDDEN_VALUE!r} in round 0 on a prevote quorum that the pair showed to it alone. " + describe(res),
        )


def expect_stall() -> int:
    """Exit 0 only for the known state: both controls pass and the hidden-lock test fails with STALL."""
    result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=2).result
    stalls = [text for test, text in result.failures
              if test.id().endswith("test_hidden_lock_height_commits") and "STALL:" in text]
    as_expected = len(stalls) == 1 and len(result.failures) == 1 and not result.errors and result.testsRun == 3
    print("\n--expect-stall: both controls pass and the hidden-lock test fails with STALL:",
          "CONFIRMED" if as_expected else "NOT CONFIRMED (the defect may be fixed, or the run was not usable)")
    return 0 if as_expected else 1


if __name__ == "__main__":
    if "--expect-stall" in sys.argv[1:]:
        sys.exit(expect_stall())
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""P5 liveness when a Byzantine pair (1 Warp + 1 Weft) plants locks on honest validators.

Run:   python3 -I verification/test_p5_hidden_lock.py          (needs openssl; about 1 minute)

History. On 2026-11-23 the single-lock test below failed on the testnet as it then was: the
height did not commit in 22 s and 13 rounds (commits f2ff377 to 55e927a hold the failing
check and its review). Changes 9 and 10 in run_p5_multiheight_testnet.py fix it:
  9   a validator that may not prevote a proposal prevotes Nil at once, so it stays in step
      with the others and proposes on time when its own turn comes (single lock);
  10  a locked proposer attaches the prevote certificate behind its lock, so validators
      locked earlier on another value may vote for it (double lock).
The single-lock test failed before change 9. The double-lock test still failed with change 9
alone and passes with change 10.

What runs. The real testnet: run_p5_multiheight_testnet.py's four witness daemons and six
honest validator processes over pinned mTLS, started through TestnetRig. Validators w2 and
e1 are Byzantine and are played by this test with w2's and e1's own TLS certificates and
Ed25519 keys. (The testnet derives every key from the validator id, so the test process
could sign as anyone; it signs only as w2 and e1.)

Fault bound. One faulty validator per axis is the bound the repo works to (fW = fE = 1).
The TLA+ models state that bound for safety only; nothing under formal/ checks liveness.
The liveness expectation here comes from the published Tendermint algorithm and from the
testnet's own campaign C3, which expects commits under one Byzantine validator per axis.

Planting a lock (no double-signing; withholding is enough). In a round it leads, a Byzantine
validator sends a validly signed proposal for its own value to two honest Warp and two
honest Weft validators only, and the pair sends its two prevotes for that value to one of
them only. That validator alone sees a product quorum of prevotes, precommits and locks.

  single lock   height 1, round 0 (proposer w2): value X, lock on e4.
  double lock   the same, then round 3 (proposer e1): value Z, lock on e3. Now two honest
                Weft validators are locked on different values, so neither value, nor the
                scheduled one, can reach 3 Weft prevotes unless a lock is released by proof.

Claim under test: the height still commits, on the value of the highest lock.

Two controls, both expected to pass:
  silent pair      the pair sends nothing. Height 1 commits after round 0 times out.
  proposal only    the round-0 proposal without the pair's prevotes. Nobody locks.

Outcomes of an attack test are kept apart:
  HARNESS START-UP FAILURE   a validator or witness process is not running (reported with
                             its exit code and stderr; the run is repeated up to three times);
  SCENARIO NOT ESTABLISHED   a planted lock is missing (an injection missed its window);
  RUN TOO SLOW               the deadline came before the last lock holder's proposer round;
  VALIDATOR DIED             a validator process that had come up exited before the deadline
                             (a failure, never repeated);
  SAFETY                     honest validators committed different values;
  LATE                       the height committed, but after the proposer round of the
                             validator holding the highest lock;
  STALL                      the locks were planted, the last lock holder's proposer round
                             passed, and the height did not commit before the deadline.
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
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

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
BASE_TIMEOUT_S = 0.25                          # as campaigns C3 and C4
# Seconds (times the harness scale) from process launch, so start-up and height 0 are included.
# Validator processes exit 25 s (scaled) after launch. Rounds 0-10 of one height take at most
# 0.25 * 11 * 14 / 2 = 19.25 s, so the deadline is well past every lock holder's turn.
COMMIT_DEADLINE_S = 22.0
STARTUP_DEADLINE_S = 10.0
MAX_ATTEMPTS = 3


@dataclass(frozen=True)
class Plant:
    """One lock planted by the pair in a round that one of them leads."""
    round_num: int
    proposer: str                      # the Byzantine validator scheduled for that round
    value: str
    proposal_to: Tuple[str, ...]       # 2 honest Warp + 2 honest Weft that may still vote for it
    lock_target: str                   # the one of them that also gets the pair's two prevotes

    @property
    def lock(self) -> Tuple[int, str, str]:
        return (self.round_num, "PRECOMMIT", self.value)

    @property
    def holder_turn(self) -> int:
        """First later round in which the lock holder is the scheduled proposer."""
        return next(r for r in range(self.round_num + 1, self.round_num + 1 + len(VIDS))
                    if ROSTER.scheduled_proposer(ATTACK_HEIGHT, r) == self.lock_target)


PLANT_X = Plant(0, "w2", "blk_h1_hidden", ("w1", "w3", "e2", "e4"), "e4")
PLANT_Z = Plant(3, "e1", "blk_h1_second", ("w1", "w3", "e2", "e3"), "e3")   # e4 is locked on X by then
SCENARIOS: Dict[str, Tuple[Tuple[Plant, ...], bool]] = {      # mode -> (plants, send the pair's prevotes)
    "silent": ((), False),
    "proposal": ((PLANT_X,), False),
    "single": ((PLANT_X,), True),
    "double": ((PLANT_X, PLANT_Z), True),
}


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


def inject(rig: m.TestnetRig, sent: Dict[str, bool], plants: Tuple[Plant, ...], with_prevotes: bool) -> List[threading.Thread]:
    """Each target gets its messages the moment it reports the attack height: a node drops
    proposals for other heights, keeps proposals for later rounds of its height, and stores
    votes whatever its height. The round-0 messages go first because only they are urgent."""
    links = {vid: ByzantineLink(rig, vid) for vid in BYZANTINE}
    give_up = time.monotonic() + 15.0 * m.TIME_SCALE
    targets = sorted({v for plant in plants for v in plant.proposal_to})

    def to_target(vid: str) -> None:
        while time.monotonic() < give_up:
            status = rig.read_status(vid)
            if status is not None and status.get("height") == ATTACK_HEIGHT:
                for plant in plants:
                    if vid not in plant.proposal_to:
                        continue
                    tag = f"r{plant.round_num}"
                    if with_prevotes and vid == plant.lock_target:
                        for signer in BYZANTINE:
                            vote = signed_vote(ATTACK_HEIGHT, plant.round_num, "PREVOTE", plant.value, signer)
                            sent[f"{tag} prevote {signer}->{vid}"] = links[signer].send(vid, {"type": "VOTE", "payload": vote.to_dict()})
                    proposal = signed_proposal(ATTACK_HEIGHT, plant.round_num, plant.value, plant.proposer)
                    sent[f"{tag} proposal->{vid}"] = links[plant.proposer].send(vid, {"type": "PROPOSAL", "payload": proposal.to_dict()})
                return
            time.sleep(0.004)
        sent[f"nothing sent->{vid}"] = False

    threads = [threading.Thread(target=to_target, args=(v,), daemon=True) for v in targets]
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
    plants, with_prevotes = SCENARIOS[mode]
    rig = m.TestnetRig(root, VIDS)
    sent: Dict[str, bool] = {}
    threads: List[threading.Thread] = []
    procs: Dict[str, subprocess.Popen] = {}
    committed = False
    down: Dict[str, str] = {}      # never came up (validators), or a witness that exited: harness trouble, run repeated
    died: Dict[str, str] = {}      # a validator that came up and then exited: a failure of the code under test
    statuses: Dict[str, Dict[str, Any]] = {}
    not_up: List[str] = []
    exited_early: List[str] = []
    try:
        wit_eps = rig.start_witnesses()
        launched = time.monotonic()
        for v in HONEST:
            procs[v] = rig.start_validator(v, wit_eps, {1: ROSTER}, HEIGHT_VALUES, target_heights=2,
                                           timeout_s=BASE_TIMEOUT_S)
        if plants:
            threads = inject(rig, sent, plants, with_prevotes)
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
        exited_early = [v for v in exited_early if v not in not_up]
    finally:
        rig.stop_all()
        for v, proc in procs.items():
            failed = v in not_up or v in exited_early
            err = proc.stderr.read() if failed and proc.stderr is not None else ""
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()
            if v in not_up:
                down[v] = f"never reported a height; exit code {proc.returncode}; stderr: {err.strip()[-500:]!r}"
            elif v in exited_early:
                died[v] = f"exited mid-run; exit code {proc.returncode}; stderr: {err.strip()[-800:]!r}"
    votes = {v: durable_votes(root / f"val_{v}.db", ATTACK_HEIGHT) for v in HONEST}
    return {"committed": committed, "statuses": statuses, "votes": votes, "sent": sent, "down": down, "died": died,
            "plants": plants, "sends_expected": sum(len(p.proposal_to) + (len(BYZANTINE) if with_prevotes else 0) for p in plants)}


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
    locks = []
    for plant in res["plants"]:
        holder = votes[plant.lock_target]
        also = [v for v in HONEST if v != plant.lock_target and plant.lock in votes[v]]
        again = sorted({r for r, _k, val in holder if val == plant.value and r > plant.round_num})
        locks.append(f"{plant.lock_target} {'locked' if plant.lock in holder else 'did NOT lock'} on {plant.value!r} in round "
                     f"{plant.round_num} (others that precommitted it then: {also or 'none'}; it voted for it again in rounds {again})")
    support = honest_value_support(votes)
    most_weft = max((weft for _warp, weft in support), default=0)
    return (f"[cpus={m._usable_cpus()} scale={m.TIME_SCALE}] " + "; ".join(parts) + " | " + "; ".join(locks)
            + f" | honest prevotes for {HEIGHT_VALUES[ATTACK_HEIGHT]!r} as (Warp, Weft) -> rounds: {support}; most Weft prevotes in "
            + f"any round: {most_weft}, quorum needs ({ROSTER.qw}, {ROSTER.qe}) | injected: {res['sent']}"
            + (f" | processes down: {res['down']}" if res["down"] else "")
            + (f" | VALIDATORS DIED: {res['died']}" if res["died"] else ""))


def committed_values(res: Dict[str, Any], height: int) -> set:
    return {st["commits"][str(height)]["value"] for st in res["statuses"].values()
            if str(height) in st.get("commits", {})}


class HiddenLockLiveness(unittest.TestCase):
    def setUp(self) -> None:
        for plant in (PLANT_X, PLANT_Z):
            self.assertEqual(ROSTER.scheduled_proposer(ATTACK_HEIGHT, plant.round_num), plant.proposer)
            self.assertIn(plant.proposer, BYZANTINE)
        self.assertEqual((ROSTER.fw, ROSTER.fe), (1, 1), "one Byzantine validator per axis must be within the fault bound")
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_until_usable(self, mode: str) -> Dict[str, Any]:
        """Repeat a run whose processes did not all stay up, whose locks were not planted, or
        that ended before the last lock holder's proposer round."""
        plants, with_prevotes = SCENARIOS[mode]
        notes: List[str] = []
        for attempt in range(1, MAX_ATTEMPTS + 1):
            res = run_scenario(self.root / f"{mode}{attempt}", mode)
            furthest = max((st.get("round") or 0 for st in res["statuses"].values()), default=0)
            missing = [p.lock_target for p in plants if with_prevotes and p.lock not in res["votes"][p.lock_target]]
            last_turn = max((p.holder_turn for p in plants), default=0)
            self.assertFalse(res["died"], "VALIDATOR DIED mid-run (not retried): " + describe(res))
            self.assertTrue(len(res["sent"]) == res["sends_expected"] and all(res["sent"].values()),
                            "an injected message was not delivered " + describe(res))
            if res["down"]:
                notes.append(f"attempt {attempt}: HARNESS START-UP FAILURE {res['down']}")
            elif missing:
                notes.append(f"attempt {attempt}: SCENARIO NOT ESTABLISHED (no lock on {missing}) " + describe(res))
            elif with_prevotes and not res["committed"] and furthest <= last_turn:
                notes.append(f"attempt {attempt}: RUN TOO SLOW (deadline reached in round {furthest}, before round "
                             f"{last_turn + 1}) " + describe(res))
            else:
                for note in notes:
                    print(f"[{mode}] repeated after {note}", file=sys.stderr)
                return res
        self.fail(f"{mode}: no usable run in {MAX_ATTEMPTS} attempts (not a stall): " + " || ".join(notes))

    def assert_commits(self, res: Dict[str, Any], expected_value: str) -> None:
        values = committed_values(res, ATTACK_HEIGHT)
        self.assertLessEqual(len(values), 1, "SAFETY: honest validators committed different values " + describe(res))
        self.assertTrue(
            res["committed"],
            f"STALL: height {ATTACK_HEIGHT} did not commit within {COMMIT_DEADLINE_S * m.TIME_SCALE:.0f} s of process launch "
            "(start-up and height 0 included) with one Byzantine validator per axis. " + describe(res))
        self.assertEqual(values, {expected_value}, "the height must commit the value of the highest lock " + describe(res))
        by_round = max(p.holder_turn for p in res["plants"])
        rounds = {st["commits"][str(ATTACK_HEIGHT)]["round"] for st in res["statuses"].values()}
        self.assertLessEqual(max(rounds), by_round,
                             f"LATE: committed in round {max(rounds)}, after the highest lock holder's proposer round {by_round} "
                             + describe(res))

    def test_control_silent_pair_height_commits(self) -> None:
        res = self.run_until_usable("silent")
        self.assertTrue(res["committed"], "control: heights 0 and 1 must commit with a silent pair " + describe(res))
        self.assertEqual(committed_values(res, ATTACK_HEIGHT), {HEIGHT_VALUES[ATTACK_HEIGHT]})

    def test_control_proposal_without_the_pair_prevotes_commits(self) -> None:
        res = self.run_until_usable("proposal")
        self.assertNotIn(PLANT_X.lock, res["votes"][PLANT_X.lock_target], "nobody can lock without the pair's prevotes " + describe(res))
        self.assertTrue(res["committed"], "control: the proposal alone must not stop height 1 " + describe(res))
        self.assertEqual(len(committed_values(res, ATTACK_HEIGHT)), 1)

    def test_hidden_lock_height_commits(self) -> None:
        self.assert_commits(self.run_until_usable("single"), PLANT_X.value)

    def test_double_hidden_lock_height_commits(self) -> None:
        self.assert_commits(self.run_until_usable("double"), PLANT_Z.value)


if __name__ == "__main__":
    unittest.main(verbosity=2)

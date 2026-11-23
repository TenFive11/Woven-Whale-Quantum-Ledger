#!/usr/bin/env python3
"""P5 liveness under a hidden lock planted by an in-bound Byzantine pair (1 Warp + 1 Weft).

Run: python3 -I verification/test_p5_hidden_lock.py        (needs openssl; about 1 minute)

Status 2026-11-23: test_hidden_lock_height_commits FAILS on the current testnet and the
control passes. The failure is the finding (see .claude/state.json, open_risks). This file
is not in CI until the defect is fixed.

What runs. The real testnet, unmodified: run_p5_multiheight_testnet.py's four witness
daemons and six honest validator processes over pinned mTLS, started through TestnetRig.
Validators w2 and e1 are Byzantine and are played by this test, which holds their TLS
certificates and Ed25519 keys, as a compromised validator would. One faulty validator per
axis is inside the protocol's stated tolerance (fW = fE = 1).

The attack (height 1, round 0, where w2 is the scheduled proposer):
  1. w2 sends a validly signed proposal for value X to w1, w3, e2 and e4 only.
  2. w2 and e1 send their prevotes for X to e4 only.
  3. e4 alone sees a product quorum of prevotes for X (w1 w2 w3 | e1 e2 e4), so it
     precommits X and locks on it. Every other honest validator sees 2 Warp + 2 Weft.
  4. The pair stays silent for the rest of the run.

Claim under test: the height still commits. In the published Tendermint algorithm it does,
at the latest when the locked validator proposes its locked value (round 6 here).

Control: the same pair, silent from the start. Height 1 must commit (round 0 times out,
round 1 has an honest proposer and a 3 + 3 honest quorum). If the control passes and the
attack run does not commit, the hidden lock is the cause.

The attack run is only counted when the lock is confirmed afterwards from e4's own durable
vote store (a round-0 PRECOMMIT for X that no other honest validator signed). If the
injection missed its window the run is repeated, and after three misses the test reports
SCENARIO NOT ESTABLISHED rather than a stall.
"""

from __future__ import annotations

import json
import socket
import sqlite3
import ssl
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
# Validator processes exit 25 s (scaled) after they start; rounds 0-10 of one height take
# 0.25 * 11 * 14 / 2 = 19.25 s, so this deadline passes the locked validator's turn (round 6).
COMMIT_DEADLINE_S = 22.0
MAX_ATTEMPTS = 3


def signed_proposal(height: int, round_num: int, value: str, proposer: str) -> m.SignedProposal:
    unsigned = m.SignedProposal(ROSTER.domain, ROSTER.epoch, height, round_num, value, -1, None, proposer, "")
    return m.SignedProposal(ROSTER.domain, ROSTER.epoch, height, round_num, value, -1, None, proposer,
                            KEYS.sign_hex(proposer, unsigned.body_bytes()))


def signed_vote(height: int, round_num: int, kind: str, value: str, signer: str) -> m.SignedVote:
    unsigned = m.SignedVote(ROSTER.domain, ROSTER.epoch, height, round_num, kind, value, signer, "")
    return m.SignedVote(ROSTER.domain, ROSTER.epoch, height, round_num, kind, value, signer,
                        KEYS.sign_hex(signer, unsigned.body_bytes()))


class ByzantineLink:
    """Sends peer messages as one validator, with that validator's own pinned TLS certificate."""

    def __init__(self, rig: m.TestnetRig, vid: str) -> None:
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


def plant_hidden_lock(rig: m.TestnetRig, sent: Dict[str, bool]) -> List[threading.Thread]:
    """Each target gets the proposal the moment it reports the attack height (a node drops
    proposals for other heights). Votes are stored whatever the receiver's height."""
    w2, e1 = ByzantineLink(rig, "w2"), ByzantineLink(rig, "e1")
    proposal = {"type": "PROPOSAL", "payload": signed_proposal(ATTACK_HEIGHT, 0, HIDDEN_VALUE, "w2").to_dict()}
    votes = [(link, {"type": "VOTE", "payload": signed_vote(ATTACK_HEIGHT, 0, "PREVOTE", HIDDEN_VALUE, vid).to_dict()})
             for link, vid in ((w2, "w2"), (e1, "e1"))]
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
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    try:
        return [(int(r), str(k), str(v)) for r, k, v in con.execute(
            "SELECT round_num, kind, value FROM signed_slots WHERE height=? ORDER BY seq", (height,))]
    finally:
        con.close()


def run_scenario(root: Path, attack: bool) -> Dict[str, Any]:
    rig = m.TestnetRig(root, VIDS)
    sent: Dict[str, bool] = {}
    threads: List[threading.Thread] = []
    procs = []
    try:
        wit_eps = rig.start_witnesses()
        for v in HONEST:
            procs.append(rig.start_validator(v, wit_eps, {1: ROSTER}, HEIGHT_VALUES, target_heights=2,
                                             timeout_s=BASE_TIMEOUT_S))
        if attack:
            threads = plant_hidden_lock(rig, sent)
        committed = m._wait_for_condition(
            lambda: all((st := rig.read_status(v)) is not None and st.get("height") == 2 for v in HONEST),
            timeout_s=COMMIT_DEADLINE_S,
        )
        for t in threads:
            t.join(timeout=1.0)
        statuses: Dict[str, Dict[str, Any]] = {v: rig.read_status(v) or {} for v in HONEST}
    finally:
        rig.stop_all()
        for proc in procs:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()
    votes = {v: durable_votes(root / f"val_{v}.db", ATTACK_HEIGHT) for v in HONEST}
    return {"committed": committed, "statuses": statuses, "votes": votes, "sent": sent}


def lock_is_hidden(votes: Dict[str, List[Tuple[int, str, str]]]) -> bool:
    lock = (0, "PRECOMMIT", HIDDEN_VALUE)
    return lock in votes[LOCK_TARGET] and all(lock not in votes[v] for v in HONEST if v != LOCK_TARGET)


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
        st = res["statuses"][v]
        mt = st.get("metrics", {})
        parts.append(f"{v}: height {st.get('height')} round {st.get('round')} timeouts {mt.get('timeouts')} "
                     f"skips {mt.get('round_skips')} last_reject {mt.get('last_reject')!r}")
    target_votes = res["votes"][LOCK_TARGET]
    again = sorted({r for r, _k, val in target_votes if val == HIDDEN_VALUE and r > 0})
    return (f"[cpus={m._usable_cpus()} scale={m.TIME_SCALE}] " + "; ".join(parts)
            + f" | {LOCK_TARGET} signed at height {ATTACK_HEIGHT}: {target_votes[:4]} ... "
            + f"voted for its locked value again in rounds {again} | honest prevotes for {HEIGHT_VALUES[ATTACK_HEIGHT]!r} as "
            + f"(Warp, Weft) -> rounds, quorum needs ({ROSTER.qw}, {ROSTER.qe}): {honest_value_support(res['votes'])} "
            + f"| injected: {res['sent']}")


def committed_values(res: Dict[str, Any], height: int) -> set:
    return {st["commits"][str(height)]["value"] for st in res["statuses"].values()
            if str(height) in st.get("commits", {})}


class HiddenLockLiveness(unittest.TestCase):
    def setUp(self) -> None:
        self.assertEqual(ROSTER.scheduled_proposer(ATTACK_HEIGHT, 0), "w2", "the Byzantine Warp validator must lead round 0")
        self.assertEqual((ROSTER.fw, ROSTER.fe), (1, 1), "one Byzantine validator per axis must be within tolerance")
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_control_silent_pair_height_commits(self) -> None:
        res = run_scenario(self.root / "control", attack=False)
        self.assertTrue(res["committed"], "control: heights 0 and 1 must commit with a silent pair " + describe(res))
        self.assertEqual(committed_values(res, 1), {HEIGHT_VALUES[1]})

    def test_hidden_lock_height_commits(self) -> None:
        res: Optional[Dict[str, Any]] = None
        for attempt in range(1, MAX_ATTEMPTS + 1):
            res = run_scenario(self.root / f"attack{attempt}", attack=True)
            if lock_is_hidden(res["votes"]):
                break
        else:
            assert res is not None
            self.fail(f"SCENARIO NOT ESTABLISHED in {MAX_ATTEMPTS} attempts (not a stall): " + describe(res))
        self.assertLessEqual(len(committed_values(res, ATTACK_HEIGHT)), 1,
                             "SAFETY: honest validators committed different values " + describe(res))
        self.assertTrue(
            res["committed"],
            f"STALL: height {ATTACK_HEIGHT} did not commit within {COMMIT_DEADLINE_S * m.TIME_SCALE:.0f} s although only "
            f"one validator per axis is Byzantine. {LOCK_TARGET} holds a round-0 lock on {HIDDEN_VALUE!r} that no "
            "other honest validator saw. " + describe(res),
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

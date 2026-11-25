#!/usr/bin/env python3
"""P5 liveness under one Byzantine validator per axis (1 Warp + 1 Weft): locks planted on
honest validators, and messages no node should act on.

Run:   python3 -I verification/test_p5_hidden_lock.py          (needs openssl; 1 to 2 minutes)

History.
  First check, 2026-11-23. The single-lock test failed on the testnet as it then was: the
  height did not commit in 22 s and 13 rounds (commits f2ff377 to 55e927a hold the failing
  check and its review). Changes 9 and 10 in run_p5_multiheight_testnet.py fixed that:
    9   a validator that may not prevote a proposal prevotes Nil at once, so it stays in step
        with the others and proposes on time when its own turn comes (single lock);
    10  a locked proposer attaches the prevote certificate behind its lock, so validators
        locked earlier on another value may vote for it (double lock).
  With 9 and 10 the single lock committed in round 6 and the double lock in round 5: each at
  the proposer round of the validator holding the highest lock, because nobody else knew of
  the lock.

  Second check, 2026-11-23. Review of that fix derived a schedule 9 and 10 do not stop (the
  alternating scenario below) and reading the code for a fix turned up four more ways for
  one Byzantine validator to stop the testnet. Each was run against the testnet as it was at
  commit 08ef2e2 (the witness requests against that code with changes 11 to 13) and failed:
    alternating        "STALL: height 1 did not commit within 44 s"; all six honest validators
                       in round 14; e4 locked X in rounds 0 and 6, w1 locked V in rounds 1
                       and 7, as derived.
    malformed          VALIDATOR DIED, all six: "AttributeError: 'list' object has no
                       attribute 'get'" in the node loop.
    odd proposal       VALIDATOR DIED, all six: "sqlite3.ProgrammingError: Error binding
                       parameter 4: type 'list' is not supported" while storing a prevote.
    unfit prevotes     STALL; every honest validator stuck in round 1 with
                       "PREVOTE: Invalid vote in QC".
    unfit precommits   STALL; every honest validator halted fail-closed.
    witness requests   VALIDATOR DIED, all six: "SignerRejection: mTLS witness quorum failed:
                       0 < 3" at their next Nil vote, after one request per witness.
  The single and double lock tests failed there too once they asked for evidence that the
  lock was known beyond its holder: "NOT RELAYED: before round 6, the proposer round of e4
  ... no honest validator voted for a proposal with a certificate from another honest
  proposer" (committed in round 6), and the same before round 5 for e3 (committed in round 5). Changes 11 to 14 fix all of them:
    11  the prevote certificate behind a lock travels with the precommit, and an honest
        proposer proposes the value of the newest certificate it knows, with it as proof;
    12  a message that cannot be parsed or checked is dropped, and a proposal value must be
        a string;
    13  a vote is stored only if it could stand in a certificate;
    14  a witness stores a request only if its database can hold it, and rolls back if a
        statement fails.
  With them the three lock scenarios usually commit in round 1 or 2. On 4 CPUs the step
  timeout is half as long as on 2, and the round-1 proposer has sometimes not received the
  certificate when it proposes, or an honest-led round runs out of time; the run figures are
  kept in docs/research/rule-of-five-and-unasking.md (section 5), not here. In the double
  scenario the height is closed before the second plant's round, so that lock is normally
  never planted.
    15  (harness) ports come from outside the kernel's ephemeral range: one final run lost
        two scenarios to "Address already in use" at start-up before this change.

  Third check, 2026-11-24. A contract review of changes 11 to 15 found three more, each run
  here against that code first:
    malformed          with JSON's Infinity where a whole number belongs: VALIDATOR DIED, all
                       six, "OverflowError: cannot convert float infinity to integer".
    long proposal      a signed proposal with a 5,000-character value: STALL, five validators
                       stuck in round 0 with "PREVOTE: mTLS witness quorum failed: 0 < 3" (the
                       witnesses refuse a lock value that long).
    witness outage     two of four witnesses stopped for 1.5 s, no attack: VALIDATOR DIED, all
                       six, "mTLS witness quorum failed: 2 < 3" at a Nil vote; with that caught,
                       two validators that were advancing height halted fail-closed for good.
  Change 12 now drops whatever a peer's message raises and bounds the length of a proposal
  value; change 16 retries after a witness shortfall instead of exiting or halting.
  The re-review then pointed at the value limit counting characters, and one more signed
  proposal ended every validator: a value with an unpaired surrogate ("UnicodeEncodeError"
  while storing the prevote). The limit is now on UTF-8 bytes, which refuses such text too.

  Since changes 17 to 19 (F1, F2 and TLS 1.3; their controls are in
  test_p0_f1_f2_controls.py) the Byzantine pair played here connects over TLS 1.3 as every
  peer must, and the witness outage also exercises change 17: a refused request stays pending
  and is repeated unchanged, so what the witnesses see after the outage is a replay, never a
  second request under one sequence number. The scenario asserts that every validator that
  was refused got its pending request backed on a repeat.

  Fourth check, 2026-11-24 (change 23). Two of four witnesses down while the validators
  start, no attack. Against the testnet at commit 9b532e7: "VALIDATOR ENDED AS QUARANTINED
  while two witnesses were down at start-up", all six with exit code 3 inside 1.5 s, and
  nothing restarted them. A validator now waits for the witnesses and then starts.

  Fifth check, 2026-11-24 (change 25). Two of four witnesses down, no attack, and two
  validators killed (SIGKILL) and started again while each has a request the two live
  witnesses recorded and nobody backed. Against the testnet at commit b30f8f2: "VALIDATOR
  QUARANTINED after a restart during the outage: ['e2', 'w1']", exit code 3: two witnesses
  held the request the restart had dropped, the start-up check called that a mismatch, and
  with one Byzantine validator per axis the height could never commit. A validator now
  journals its request before it asks, and a restarted one repeats it.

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
  double lock   the same, then round 3 (proposer e1): value Z, lock on e3. If the height is
                still open in round 3, two honest Weft validators are locked on different
                values, and neither value, nor the scheduled one, can reach 3 Weft prevotes
                unless a lock is released by proof.
  alternating   the single lock, then one prevote at a time from the pair, each shown to one
                validator only. V is the value honest proposers are given for the height.
                  round 1 (honest proposer, V): e4 refuses V, so the honest Weft prevotes
                    for V are one short. e1's prevote for V goes to w1 alone; w1 locks V.
                  round 6 (e4's turn, X with the round-0 certificate): w1 refuses, because
                    its round-1 lock is newer than the proof. w2's prevote for X goes to e4
                    alone; e4 locks X again, now in round 6.
                  round 7 (w1's turn, V with the round-1 certificate): e4 refuses, because
                    its round-6 lock is newer. e1's prevote goes to w1 alone; w1 locks V
                    again in round 7.
                Each holder's proof is always older than the other's lock, so the same three
                prevotes every 8 rounds keep the height open for as long as the pair likes.

Claims under test: the height commits; on the value of the highest lock any honest validator
held when the commit round began; and before the proposer round of the validator holding the
highest planted lock, some honest validator voted for a proposal that another honest proposer
sent with a certificate (so the lock was known beyond its holder). The commit round itself is
reported, not bounded: a first version of these checks required the commit before the
holder's turn, or within two honest-led rounds for the message scenarios, and the first CI
run failed that for a message scenario whose rounds 1 and 2 ran out of time on the 2-CPU
runner. That bound measured the runner, not the fix.

Two controls, both expected to pass:
  silent pair      the pair sends nothing. Height 1 commits after round 0 times out.
  proposal only    the round-0 proposal without the pair's prevotes. Nobody locks.

Messages no node should act on, each sent by w2 to every honest validator (the last one to
every witness). The height must commit the scheduled value as if w2 had been silent, and no
validator may exit:
  malformed          JSON that is not the expected object, JSON's Infinity where a whole
                     number belongs, and votes with w2's valid signature over fields of the
                     wrong type.
  odd proposal       a proposal with w2's valid signature, for the round w2 leads, whose value
                     is a list.
  unfit prevotes     prevotes with w2's valid signature for the scheduled value in rounds 0-11,
                     signed for another domain. A certificate containing one fails as a whole.
  unfit precommits   the same as precommits, plus votes of a kind that does not exist.
  witness requests   sent to every witness instead: ADVANCE requests about w2's own key with a
                     height of 10^30, a lock value that is not UTF-8 text, a list for a
                     number, missing fields, an operation digest that is not one (text, and a
                     list), and an earlier protocol version.
  long proposal      as the odd proposal, with a 5,000-character value.
  surrogate proposal as the odd proposal, with a value that is not UTF-8 text.

Three more scenarios are not attacks. Witness outage stops two of the four witnesses when
height 1 opens and restarts them 1.5 s later (times the harness scale). Nobody can sign in
between. No validator may exit or halt, and the height must commit afterwards. Start-up
outage has the two witnesses down while the validators start. Restart in outage is the
witness outage with validators w1 and e2 killed and started again during it, once each has
been refused a request; the witnesses come back one second (scaled) after the second restart.

What is not covered. A lock taken so late in a round that its certificate reaches the next
proposer after it has proposed stays unknown for that round. These scenarios do not time a
prevote into that gap; an adversary that did so in every round is an open risk (see change
11 in run_p5_multiheight_testnet.py). Since change 11 no scenario leaves two honest
validators locked on different values for certain: the double scenario's second lock is
normally never planted, and the state arises only when a round fails for lack of time. The
release of a lock by a newer proof is unit-tested in test_p5_liveness.py. The witness's
rollback after a failed statement is unit-tested there too; the witness scenario's requests
are all refused before the database is touched.

Outcomes of an attack test are kept apart:
  HARNESS START-UP FAILURE   a validator process never reported a height (reported with its
                             exit code and stderr; the run is repeated up to three times);
  SCENARIO NOT ESTABLISHED   the first planted lock is missing (an injection missed its
                             window), or a later one is missing in a height that did not commit;
  RUN TOO SLOW               the deadline came before the last scheduled injection's round
                             and the last lock holder's proposer round;
  VALIDATOR DIED             a validator process that had come up, or a witness, exited before
                             the deadline (a failure, never repeated);
  SAFETY                     honest validators committed different values;
  NOT RELAYED                the height committed, but before the proposer round of the
                             validator holding the highest planted lock nobody voted for a
                             proposal with a certificate from another honest proposer;
  STALL                      the locks were planted, the rounds above passed, and the height
                             did not commit before the deadline.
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
from typing import Any, Dict, List, Optional, Set, Tuple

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
# 0.25 * 11 * 14 / 2 = 19.25 s, so the deadline is well past every round a scenario names.
COMMIT_DEADLINE_S = 22.0
STARTUP_DEADLINE_S = 10.0
MAX_ATTEMPTS = 3
WITNESS_COUNT = 4                              # TestnetRig starts wit1..wit4
OUTAGE_S = 1.5                                 # seconds (times the harness scale) two witnesses stay down
RESTART_HOLD_S = 1.0                           # ... and stay down after the last validator restart of a scenario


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


@dataclass(frozen=True)
class Swing:
    """One prevote from one of the pair, shown to a single validator. In a round where the
    honest prevotes for the proposal are one short on the signer's axis, it completes the
    quorum for that validator and for nobody else."""
    round_num: int
    signer: str
    value: str
    to: str

    @property
    def lock(self) -> Tuple[int, str, str]:
        return (self.round_num, "PRECOMMIT", self.value)


@dataclass(frozen=True)
class Scenario:
    plants: Tuple[Plant, ...] = ()
    with_prevotes: bool = False        # send the pair's two prevotes that complete each plant
    swings: Tuple[Swing, ...] = ()
    to_all: Tuple[Tuple[str, Any], ...] = ()   # (Byzantine sender, message) pairs sent to every honest validator
    to_witnesses: Tuple[Tuple[str, Any], ...] = ()   # (Byzantine sender, request) pairs sent to every witness
    outage: Tuple[str, ...] = ()               # witnesses the harness stops at the attack height and restarts later
    outage_at_start: Tuple[str, ...] = ()      # witnesses that are down while the validators start, and start later
    restart_in_outage: Tuple[str, ...] = ()    # validators killed and started again during the outage, each once it was refused

    @property
    def last_named_round(self) -> int:
        return max([p.holder_turn for p in self.plants] + [s.round_num for s in self.swings], default=0)

    @property
    def sends_expected(self) -> int:
        return (sum(len(p.proposal_to) + (len(BYZANTINE) if self.with_prevotes else 0) for p in self.plants)
                + len(self.swings) + len(self.to_all) * len(HONEST) + len(self.to_witnesses) * WITNESS_COUNT)


def signed_proposal(height: int, round_num: int, value: Any, proposer: str) -> m.SignedProposal:
    assert proposer in BYZANTINE, "this test signs only as the Byzantine pair"
    unsigned = m.SignedProposal(ROSTER.domain, ROSTER.epoch, height, round_num, value, -1, None, proposer, "")
    return m.SignedProposal(ROSTER.domain, ROSTER.epoch, height, round_num, value, -1, None, proposer,
                            KEYS.sign_hex(proposer, unsigned.body_bytes()))


def signed_vote(height: int, round_num: int, kind: str, value: Any, signer: str,
                domain: str = ROSTER.domain) -> m.SignedVote:
    """A vote with a valid signature by one of the pair over exactly the fields given."""
    assert signer in BYZANTINE, "this test signs only as the Byzantine pair"
    unsigned = m.SignedVote(domain, ROSTER.epoch, height, round_num, kind, value, signer, "")
    return m.SignedVote(domain, ROSTER.epoch, height, round_num, kind, value, signer,
                        KEYS.sign_hex(signer, unsigned.body_bytes()))


def vote_msg(round_num: int, kind: str, value: Any, signer: str, domain: str = ROSTER.domain) -> Dict[str, Any]:
    return {"type": "VOTE", "payload": signed_vote(ATTACK_HEIGHT, round_num, kind, value, signer, domain).to_dict()}


PLANT_X = Plant(0, "w2", "blk_h1_hidden", ("w1", "w3", "e2", "e4"), "e4")
PLANT_Z = Plant(3, "e1", "blk_h1_second", ("w1", "w3", "e2", "e3"), "e3")   # e4 is locked on X by then
SCHEDULED = HEIGHT_VALUES[ATTACK_HEIGHT]
ALTERNATION = (
    Swing(1, "e1", SCHEDULED, "w1"),
    Swing(6, "w2", PLANT_X.value, "e4"),
    Swing(7, "e1", SCHEDULED, "w1"),
)
OTHER_DOMAIN = "woven.other"
POISON_ROUNDS = range(0, 12)
# Messages that are not what a node expects. Each is sent by w2 over its own pinned TLS
# certificate; the last two carry w2's valid signature over fields of the wrong type.
MALFORMED: Tuple[Tuple[str, Any], ...] = tuple(("w2", msg) for msg in (
    [],
    "VOTE",
    {"type": "VOTE"},
    {"type": "VOTE", "payload": {}},
    {"type": "PROPOSAL", "payload": {"domain": 1}},
    {"type": "PROPOSAL", "payload": None},
    {"type": "COMMIT_CERT", "payload": {"votes": 7}},
    {**vote_msg(11, "PREVOTE", SCHEDULED, "w2"),            # a good vote carrying a certificate that is not one
     "lock_cert": {"domain": ROSTER.domain, "epoch": 1, "height": 1, "round": 0, "kind": "PREVOTE", "value": "x", "votes": [{}]}},
    {"type": "VOTE", "payload": {**signed_vote(ATTACK_HEIGHT, 1, "PREVOTE", SCHEDULED, "w2").to_dict(), "epoch": [1]}},
    {"type": "VOTE", "payload": {**signed_vote(ATTACK_HEIGHT, 1, "PREVOTE", SCHEDULED, "w2").to_dict(), "sig_hex": "zz"}},
    vote_msg(1, "PREVOTE", ["a list is not a value"], "w2"),
    vote_msg(1, "PRECOMMIT", {"nor": "is a map"}, "w2"),
    # JSON's Infinity where a whole number belongs: int() of it raises OverflowError.
    {"type": "COMMIT_CERT", "payload": {"domain": ROSTER.domain, "epoch": float("inf"), "height": 1, "round": 0,
                                        "kind": "PRECOMMIT", "value": "x", "votes": []}},
    {"type": "PROPOSAL", "payload": {**signed_proposal(ATTACK_HEIGHT, 0, "x", "w2").to_dict(), "round_num": float("inf")}},
    {**vote_msg(10, "PREVOTE", SCHEDULED, "w2"),
     "lock_cert": {"domain": ROSTER.domain, "epoch": 1, "height": float("inf"), "round": 0, "kind": "PREVOTE", "value": "x", "votes": []}},
))
# Eleven of them cannot be parsed and are counted by each node (status metric malformed_msgs):
# the first eight and the last three. The other four parse, and are refused as votes uncounted.
MALFORMED_COUNTED = 11
# Votes with w2's valid signature that can never stand in a certificate for this chain:
# another domain, or a kind that is neither PREVOTE nor PRECOMMIT.
# A proposal with w2's valid signature, for the round w2 leads, whose value is not a string.
ODD_PROPOSAL = (("w2", {"type": "PROPOSAL", "payload": signed_proposal(
    ATTACK_HEIGHT, PLANT_X.round_num, ["not", "a", "string"], PLANT_X.proposer).to_dict()}),)
# The same with a value longer than a witness will store as a lock value (4,096 characters).
LONG_PROPOSAL = (("w2", {"type": "PROPOSAL", "payload": signed_proposal(
    ATTACK_HEIGHT, PLANT_X.round_num, "v" * 5_000, PLANT_X.proposer).to_dict()}),)
# The same with a value that is not UTF-8 text (an unpaired surrogate): no database stores it.
SURROGATE_PROPOSAL = (("w2", {"type": "PROPOSAL", "payload": signed_proposal(
    ATTACK_HEIGHT, PLANT_X.round_num, "blk_\ud800", PLANT_X.proposer).to_dict()}),)
POISON_PREVOTES = tuple(("w2", vote_msg(r, "PREVOTE", SCHEDULED, "w2", OTHER_DOMAIN)) for r in POISON_ROUNDS)
POISON_PRECOMMITS = (tuple(("w2", vote_msg(r, "PRECOMMIT", SCHEDULED, "w2", OTHER_DOMAIN)) for r in POISON_ROUNDS)
                     + tuple(("w2", vote_msg(r, "PRECOMIT", SCHEDULED, "w2")) for r in POISON_ROUNDS))
# Requests w2 is entitled to make about its own key, with numbers or text the witness's
# database cannot store. Before change 14 the first left a transaction open on the witness's
# one database connection, and the witness then answered nobody.
# Since change 24 a request states the witness protocol (2) and an operation digest; these
# state both, so the first three are refused for what they were always refused for, and three
# more follow with a digest or a version the witness cannot take.
WITNESS_REQUESTS = tuple(("w2", {"op": "ADVANCE", "v": 2, "key_id": "w2", "op_digest": "d" * 64, **fields}) for fields in (
    {"height": 10 ** 30, "seq": 1, "max_round": 0, "lock_round": -1, "lock_val": "Nil"},
    {"height": 1, "seq": 2, "max_round": 0, "lock_round": -1, "lock_val": "\ud800"},
    {"height": 1, "seq": [3], "max_round": 0, "lock_round": -1, "lock_val": "Nil"},
    {"height": 1},
    {"height": 1, "seq": 4, "max_round": 0, "lock_round": -1, "lock_val": "Nil", "op_digest": "not a digest"},
    {"height": 1, "seq": 5, "max_round": 0, "lock_round": -1, "lock_val": "Nil", "op_digest": ["d" * 64]},
    {"height": 1, "seq": 6, "max_round": 0, "lock_round": -1, "lock_val": "Nil", "v": 1},
))
SCENARIOS: Dict[str, Scenario] = {
    "silent": Scenario(),
    "proposal": Scenario((PLANT_X,)),
    "single": Scenario((PLANT_X,), True),
    "double": Scenario((PLANT_X, PLANT_Z), True),
    "alternating": Scenario((PLANT_X,), True, ALTERNATION),
    "malformed": Scenario(to_all=MALFORMED),
    "odd_proposal": Scenario(to_all=ODD_PROPOSAL),
    "long_proposal": Scenario(to_all=LONG_PROPOSAL),
    "surrogate_proposal": Scenario(to_all=SURROGATE_PROPOSAL),
    "witness_outage": Scenario(outage=("wit1", "wit2")),
    "startup_outage": Scenario(outage_at_start=("wit1", "wit2")),
    "restart_in_outage": Scenario(outage=("wit1", "wit2"), restart_in_outage=("w1", "e2")),
    "poison_prevote": Scenario(to_all=POISON_PREVOTES),
    "poison_precommit": Scenario(to_all=POISON_PRECOMMITS),
    "witness_requests": Scenario(to_witnesses=WITNESS_REQUESTS),
}


class ByzantineLink:
    """Sends peer messages as one Byzantine validator, with that validator's own pinned TLS certificate."""

    def __init__(self, rig: m.TestnetRig, vid: str) -> None:
        assert vid in BYZANTINE
        key, crt, _pin = rig.pki.validator_certs[vid]
        self.rig = rig
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_verify_locations(cafile=str(rig.pki.ca_crt))
        self.ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_REQUIRED

    def send(self, to_vid: str, msg: Dict[str, Any]) -> bool:
        return self._send(self.rig.val_ports[to_vid], msg)

    def send_to_witness(self, witness_id: str, request: Dict[str, Any]) -> bool:
        return self._send(self.rig.wit_ports[witness_id], request)

    def _send(self, port: int, msg: Any) -> bool:
        raw = (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
                sock.settimeout(1.0)
                with self.ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
                    tls.sendall(raw)
            return True
        except (ssl.SSLError, OSError):
            return False


def inject(rig: m.TestnetRig, sent: Dict[str, bool], sc: Scenario) -> List[threading.Thread]:
    """Each target gets its messages the moment it reports the attack height: a node drops
    proposals for other heights, keeps proposals for later rounds of its height, and stores
    votes whatever its height or round. The round-0 messages go first because only they are
    urgent; the later prevotes wait in the target's store until their round."""
    links = {vid: ByzantineLink(rig, vid) for vid in BYZANTINE}
    give_up = time.monotonic() + 15.0 * m.TIME_SCALE
    targets = sorted({v for plant in sc.plants for v in plant.proposal_to} | {s.to for s in sc.swings}
                     | (set(HONEST) if sc.to_all else set()) | ({HONEST[0]} if sc.to_witnesses else set()))

    def to_target(vid: str) -> None:
        while time.monotonic() < give_up:
            status = rig.read_status(vid)
            if status is not None and status.get("height") == ATTACK_HEIGHT:
                for plant in sc.plants:
                    if vid not in plant.proposal_to:
                        continue
                    tag = f"r{plant.round_num}"
                    if sc.with_prevotes and vid == plant.lock_target:
                        for signer in BYZANTINE:
                            vote = signed_vote(ATTACK_HEIGHT, plant.round_num, "PREVOTE", plant.value, signer)
                            sent[f"{tag} prevote {signer}->{vid}"] = links[signer].send(vid, {"type": "VOTE", "payload": vote.to_dict()})
                    proposal = signed_proposal(ATTACK_HEIGHT, plant.round_num, plant.value, plant.proposer)
                    sent[f"{tag} proposal->{vid}"] = links[plant.proposer].send(vid, {"type": "PROPOSAL", "payload": proposal.to_dict()})
                for swing in sc.swings:
                    if swing.to == vid:
                        vote = signed_vote(ATTACK_HEIGHT, swing.round_num, "PREVOTE", swing.value, swing.signer)
                        sent[f"r{swing.round_num} prevote {swing.signer}->{vid}"] = links[swing.signer].send(
                            vid, {"type": "VOTE", "payload": vote.to_dict()})
                for i, (sender, msg) in enumerate(sc.to_all):
                    sent[f"to_all[{i}] {sender}->{vid}"] = links[sender].send(vid, msg)
                if vid == HONEST[0]:
                    for i, (sender, request) in enumerate(sc.to_witnesses):
                        for wit in rig.wit_ids:
                            sent[f"to_witnesses[{i}] {sender}->{wit}"] = links[sender].send_to_witness(wit, request)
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


def proposals_voted_for(db_path: Path, height: int) -> List[Tuple[int, str, int, str]]:
    """(round, proposer, valid_round, value) of each proposal a stopped validator prevoted at one
    height. valid_round is -1 unless the proposal carried a prevote certificate as proof."""
    if not db_path.exists():
        return []
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    try:
        rows = con.execute("SELECT round_num, proposal_json FROM signed_slots WHERE height=? AND kind='PREVOTE' "
                           "AND proposal_json IS NOT NULL ORDER BY seq", (height,)).fetchall()
    finally:
        con.close()
    out = []
    for round_num, proposal_json in rows:
        prop = json.loads(proposal_json)
        out.append((int(round_num), str(prop["proposer"]), int(prop["valid_round"]), str(prop["value"])))
    return out


def has_height(rig: m.TestnetRig, vid: str) -> bool:
    return (rig.read_status(vid) or {}).get("height") is not None


def refusals(rig: m.TestnetRig, vid: str) -> int:
    """How often the validator has reported a witness shortfall (its status file)."""
    return int((rig.read_status(vid) or {}).get("metrics", {}).get("sign_retries", 0))


def has_unresolved_intent(db_path: Path) -> bool:
    """Whether the validator's database holds a request that is neither backed and recorded nor given up."""
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
        try:
            return conn.execute("SELECT COUNT(*) FROM precommit_intents WHERE resolved=0").fetchone()[0] > 0
        finally:
            conn.close()
    except sqlite3.Error:
        return False


def outage_is_over(sc: Scenario, since_s: float, restarted: Dict[str, float]) -> bool:
    """Whether the witnesses of an outage scenario are to come back, `since_s` seconds into it.
    With validators to restart, the outage lasts until RESTART_HOLD_S (scaled) after the last
    restart, so a restarted validator meets it; it ends anyway after four times OUTAGE_S."""
    if not sc.restart_in_outage:
        return since_s >= OUTAGE_S * m.TIME_SCALE
    if len(restarted) == len(sc.restart_in_outage):
        return since_s >= max(restarted.values()) + RESTART_HOLD_S * m.TIME_SCALE
    return since_s >= 4 * OUTAGE_S * m.TIME_SCALE


def run_scenario(root: Path, mode: str) -> Dict[str, Any]:
    sc = SCENARIOS[mode]
    rig = m.TestnetRig(root, VIDS)
    assert len(rig.wit_ids) == WITNESS_COUNT
    sent: Dict[str, bool] = {}
    threads: List[threading.Thread] = []
    procs: Dict[str, subprocess.Popen] = {}
    committed = False
    down: Dict[str, str] = {}      # validators that never came up: harness trouble, run repeated
    died: Dict[str, str] = {}      # a validator that came up and then exited, or a witness that exited: a failure of the code under test
    statuses: Dict[str, Dict[str, Any]] = {}
    not_up: List[str] = []
    exited_early: List[str] = []
    exit_during_start_outage: Dict[str, Optional[int]] = {}
    restarted: Dict[str, float] = {}   # validator -> seconds into the outage at which it was killed and started again
    try:
        wit_eps = rig.start_witnesses()
        for w in sc.outage_at_start:                   # down before any validator starts: below the 3-of-4 threshold
            rig.wit_procs[w].terminate()
            rig.wit_procs[w].wait(timeout=5.0)
        launched = time.monotonic()
        for v in HONEST:
            procs[v] = rig.start_validator(v, wit_eps, {1: ROSTER}, HEIGHT_VALUES, target_heights=2,
                                           timeout_s=BASE_TIMEOUT_S)
        if sc.outage_at_start:
            time.sleep(OUTAGE_S * m.TIME_SCALE)
            exit_during_start_outage = {v: procs[v].poll() for v in HONEST}    # None: still waiting for the witnesses
            for w in sc.outage_at_start:               # same config, database and port
                rig.wit_procs[w] = subprocess.Popen([sys.executable, m.__file__, "--witness", str(root / f"cfg_{w}.json")])
            launched = time.monotonic()                # the deadlines below count from when the witnesses could answer
        if sc.plants or sc.swings or sc.to_all or sc.to_witnesses:
            threads = inject(rig, sent, sc)
        startup_by = launched + STARTUP_DEADLINE_S * m.TIME_SCALE
        while time.monotonic() < startup_by and not all(has_height(rig, v) for v in HONEST):
            if any(procs[v].poll() is not None for v in HONEST if not has_height(rig, v)):
                break
            time.sleep(0.02)
        not_up = [v for v in HONEST if not has_height(rig, v)]
        if not not_up:
            commit_by = launched + COMMIT_DEADLINE_S * m.TIME_SCALE
            outage_from = outage_until = None
            refused_before: Dict[str, int] = {}
            while time.monotonic() < commit_by:
                heights = [(rig.read_status(v) or {}).get("height") for v in HONEST]
                if all(h == 2 for h in heights):
                    committed = True
                    break
                if sc.outage and outage_from is None and ATTACK_HEIGHT in heights:
                    for w in sc.outage:                    # two of four witnesses down: below the 3-of-4 threshold
                        rig.wit_procs[w].terminate()
                        rig.wit_procs[w].wait(timeout=5.0)
                    outage_from = time.monotonic()
                    refused_before = {v: refusals(rig, v) for v in sc.restart_in_outage}
                if outage_from is not None and outage_until is None:
                    for v in sc.restart_in_outage:
                        # A validator refused since the outage began has an unresolved request in
                        # its database, and nobody can back it while the outage lasts. Kill it
                        # there and start it again on the same configuration, database and port.
                        if (v not in restarted and refusals(rig, v) > refused_before[v]
                                and has_unresolved_intent(root / f"val_{v}.db")):
                            procs[v].kill()
                            procs[v].wait(timeout=5.0)
                            for stream in (procs[v].stdout, procs[v].stderr):
                                if stream is not None:
                                    stream.close()
                            procs[v] = rig.start_validator(v, wit_eps, {1: ROSTER}, HEIGHT_VALUES, target_heights=2,
                                                           timeout_s=BASE_TIMEOUT_S)
                            restarted[v] = time.monotonic() - outage_from
                if outage_from is not None and outage_until is None and outage_is_over(sc, time.monotonic() - outage_from, restarted):
                    for w in sc.outage:                    # same config, database and port
                        rig.wit_procs[w] = subprocess.Popen([sys.executable, m.__file__, "--witness", str(root / f"cfg_{w}.json")])
                    outage_until = time.monotonic()
                time.sleep(0.05)
            for t in threads:
                t.join(timeout=1.0)
        statuses = {v: rig.read_status(v) or {} for v in HONEST}
        exited_early = [v for v in HONEST if procs[v].poll() is not None]
        for w, wproc in rig.wit_procs.items():
            if wproc.poll() is not None:               # start_witnesses saw it answer, so this is no start-up trouble
                died[w] = f"witness exited before the deadline; exit code {wproc.returncode}"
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
    voted_for = {v: proposals_voted_for(root / f"val_{v}.db", ATTACK_HEIGHT) for v in HONEST}
    return {"committed": committed, "statuses": statuses, "votes": votes, "voted_for": voted_for, "sent": sent,
            "down": down, "died": died, "scenario": sc, "exit_during_start_outage": exit_during_start_outage,
            "restarted": restarted}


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


def committed_values(res: Dict[str, Any], height: int) -> Set[str]:
    return {st["commits"][str(height)]["value"] for st in res["statuses"].values()
            if str(height) in st.get("commits", {})}


def committed_round(res: Dict[str, Any], height: int) -> Optional[int]:
    """Round of the commit certificate for a height (the highest any honest validator reports)."""
    rounds = [st["commits"][str(height)]["round"] for st in res["statuses"].values()
              if str(height) in st.get("commits", {})]
    return max(rounds) if rounds else None


def planted(res: Dict[str, Any]) -> List[Plant]:
    """The scenario's plants whose lock target did precommit the planted value in that round."""
    return [p for p in res["scenario"].plants if p.lock in res["votes"][p.lock_target]]


def highest_lock_before(res: Dict[str, Any], round_limit: int) -> Optional[Tuple[int, str, str]]:
    """(round, validator, value) of the latest value precommit an honest validator signed
    before round_limit: the highest lock any of them held when that round began."""
    best: Optional[Tuple[int, str, str]] = None
    for vid, rows in res["votes"].items():
        for round_num, kind, value in rows:
            if kind == "PRECOMMIT" and value != "Nil" and round_num < round_limit and (best is None or round_num > best[0]):
                best = (round_num, vid, value)
    return best


def describe(res: Dict[str, Any]) -> str:
    sc: Scenario = res["scenario"]
    parts = []
    for v in HONEST:
        st = res["statuses"].get(v, {})
        mt = st.get("metrics", {})
        parts.append(f"{v}: height {st.get('height')} round {st.get('round')} timeouts {mt.get('timeouts')} "
                     f"skips {mt.get('round_skips')} halted {mt.get('fail_closed_halted')} last_reject {mt.get('last_reject')!r}")
    votes = res["votes"]
    locks = []
    for plant in sc.plants:
        holder = votes[plant.lock_target]
        also = [v for v in HONEST if v != plant.lock_target and plant.lock in votes[v]]
        again = sorted({r for r, _k, val in holder if val == plant.value and r > plant.round_num})
        locks.append(f"{plant.lock_target} {'locked' if plant.lock in holder else 'did NOT lock'} on {plant.value!r} in round "
                     f"{plant.round_num} (others that precommitted it then: {also or 'none'}; it voted for it again in rounds {again})")
    for swing in sc.swings:
        also = [v for v in HONEST if v != swing.to and swing.lock in votes[v]]
        locks.append(f"{swing.to} {'locked' if swing.lock in votes[swing.to] else 'did not lock'} on {swing.value!r} in round "
                     f"{swing.round_num} on {swing.signer}'s prevote (others that precommitted it then: {also or 'none'})")
    support = honest_value_support(votes)
    most_weft = max((weft for _warp, weft in support), default=0)
    return (f"[cpus={m._usable_cpus()} scale={m.TIME_SCALE}] committed in round {committed_round(res, ATTACK_HEIGHT)}; "
            + "; ".join(parts) + " | " + "; ".join(locks)
            + f" | honest prevotes for {HEIGHT_VALUES[ATTACK_HEIGHT]!r} as (Warp, Weft) -> rounds: {support}; most Weft prevotes in "
            + f"any round: {most_weft}, quorum needs ({ROSTER.qw}, {ROSTER.qe}) | injected: "
            + (f"{res['sent']}" if len(res["sent"]) <= 12 else
               f"{sum(res['sent'].values())} of {len(res['sent'])} messages delivered")
            + (f" | processes down: {res['down']}" if res["down"] else "")
            + (f" | VALIDATORS DIED: {res['died']}" if res["died"] else ""))


class HiddenLockLiveness(unittest.TestCase):
    def setUp(self) -> None:
        for plant in (PLANT_X, PLANT_Z):
            self.assertEqual(ROSTER.scheduled_proposer(ATTACK_HEIGHT, plant.round_num), plant.proposer)
            self.assertIn(plant.proposer, BYZANTINE)
        for swing, holder in zip(ALTERNATION[1:], ("e4", "w1")):
            self.assertEqual(ROSTER.scheduled_proposer(ATTACK_HEIGHT, swing.round_num), holder)
            self.assertEqual(swing.to, holder, "each later prevote goes to the lock holder leading that round")
        self.assertNotIn(ROSTER.scheduled_proposer(ATTACK_HEIGHT, ALTERNATION[0].round_num), BYZANTINE)
        self.assertEqual((ROSTER.fw, ROSTER.fe), (1, 1), "one Byzantine validator per axis must be within the fault bound")
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_until_usable(self, mode: str) -> Dict[str, Any]:
        """Repeat a run whose processes did not all stay up, whose locks were not planted, or
        that ended before the last round the scenario names."""
        sc = SCENARIOS[mode]
        notes: List[str] = []
        for attempt in range(1, MAX_ATTEMPTS + 1):
            res = run_scenario(self.root / f"{mode}{attempt}", mode)
            furthest = max((st.get("round") or 0 for st in res["statuses"].values()), default=0)
            # The first plant must take: without it nothing was attacked. A later plant may fail
            # in a height that commits all the same (the height closed before its round, or the
            # validators it needed were locked by then); that run still shows the height commits.
            missing = [p.lock_target for p in sc.plants
                       if sc.with_prevotes and p not in planted(res) and (p is sc.plants[0] or not res["committed"])]
            if res["down"]:
                # A process that never came up is harness trouble: nothing was injected, so
                # nothing about the testnet can be read from this run. Report it and repeat.
                notes.append(f"attempt {attempt}: HARNESS START-UP FAILURE {res['down']}")
                continue
            self.assertFalse(res["died"], "VALIDATOR DIED mid-run (not retried): " + describe(res))
            # A node drops what it cannot parse. Nothing but the malformed scenario sends such
            # messages, so a count anywhere else means a well-formed message was mishandled.
            dropped = {v: res["statuses"][v].get("metrics", {}).get("malformed_msgs", 0) for v in HONEST}
            expected_drops = MALFORMED_COUNTED if mode == "malformed" else 0
            self.assertTrue(all(n == expected_drops for n in dropped.values()),
                            f"each node should have dropped {expected_drops} unparseable messages, got {dropped} " + describe(res))
            self.assertTrue(len(res["sent"]) == sc.sends_expected and all(res["sent"].values()),
                            "an injected message was not delivered " + describe(res))
            if missing:
                notes.append(f"attempt {attempt}: SCENARIO NOT ESTABLISHED (no lock on {missing}) " + describe(res))
            elif sc.with_prevotes and not res["committed"] and furthest <= sc.last_named_round:
                notes.append(f"attempt {attempt}: RUN TOO SLOW (deadline reached in round {furthest}, before round "
                             f"{sc.last_named_round + 1}) " + describe(res))
            else:
                for note in notes:
                    print(f"[{mode}] repeated after {note}", file=sys.stderr)
                return res
        self.fail(f"{mode}: no usable run in {MAX_ATTEMPTS} attempts (not a stall): " + " || ".join(notes))

    def assert_commits(self, res: Dict[str, Any]) -> None:
        values = committed_values(res, ATTACK_HEIGHT)
        self.assertLessEqual(len(values), 1, "SAFETY: honest validators committed different values " + describe(res))
        self.assertTrue(
            res["committed"],
            f"STALL: height {ATTACK_HEIGHT} did not commit within {COMMIT_DEADLINE_S * m.TIME_SCALE:.0f} s of process launch "
            "(start-up and height 0 included) with one Byzantine validator per axis. " + describe(res))
        commit_round = committed_round(res, ATTACK_HEIGHT)
        lock = highest_lock_before(res, commit_round)
        self.assertIsNotNone(lock, "the round-0 lock must exist before the commit round " + describe(res))
        # The pair casts no vote the scenario does not name, so the commit needed all six honest
        # validators, and the holder of the highest lock votes only for its value.
        self.assertEqual(values, {lock[2]}, f"the height must commit the value of the highest lock an honest validator "
                         f"held before the commit round ({lock[1]} on {lock[2]!r} from round {lock[0]}) " + describe(res))
        # Change 11 seen directly: before the holder of the highest planted lock had its own
        # turn, some honest validator voted for a proposal that another honest proposer sent with
        # a certificate. Without the relay only a lock holder ever proposes with one. This does
        # not depend on which round committed: honest-led rounds also fail for lack of time.
        highest = max(planted(res), key=lambda p: p.round_num)
        relayed = sorted({(round_num, proposer, value)
                          for rows in res["voted_for"].values() for round_num, proposer, valid_round, value in rows
                          if valid_round >= 0 and proposer in HONEST and proposer != highest.lock_target
                          and round_num < highest.holder_turn})
        self.assertTrue(relayed, f"NOT RELAYED: before round {highest.holder_turn}, the proposer round of {highest.lock_target}, "
                        "which holds the highest planted lock, no honest validator voted for a proposal with a certificate "
                        "from another honest proposer: nobody else knew of a lock " + describe(res))
        # The bound these tests have had since changes 9 and 10, unchanged.
        self.assertLessEqual(commit_round, highest.holder_turn,
                             f"LATE: committed in round {commit_round}, after round {highest.holder_turn}, the proposer round of "
                             f"{highest.lock_target}, which holds the highest planted lock " + describe(res))
        print(f"[{self.id().rsplit('.', 1)[-1]}] committed {sorted(values)[0]!r} in round {commit_round}; highest lock before "
              f"that round: {lock[1]} on {lock[2]!r} from round {lock[0]}; first proposal with a certificate from another "
              f"honest proposer: round {relayed[0][0]} by {relayed[0][1]}; "
              f"planted: {[(p.lock_target, p.value, p.round_num) for p in planted(res)]}", file=sys.stderr)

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
        self.assert_commits(self.run_until_usable("single"))

    def test_double_hidden_lock_height_commits(self) -> None:
        self.assert_commits(self.run_until_usable("double"))

    def test_alternating_locks_height_commits(self) -> None:
        self.assert_commits(self.run_until_usable("alternating"))

    def assert_unaffected(self, mode: str) -> None:
        """Messages from one Byzantine validator that no node should act on: no validator exits
        (run_until_usable), none halts, and the height commits the scheduled value. The round is
        reported, not bounded: w2 is silent as the proposer of round 0, so round 1 is the earliest,
        and an honest-led round can also fail for lack of time on a slow machine."""
        res = self.run_until_usable(mode)
        self.assertTrue(res["committed"], f"STALL: height {ATTACK_HEIGHT} did not commit although w2 sent only messages that "
                        "no node should act on. " + describe(res))
        self.assertEqual(committed_values(res, ATTACK_HEIGHT), {SCHEDULED}, describe(res))
        halted = [v for v in HONEST if res["statuses"][v].get("metrics", {}).get("fail_closed_halted")]
        self.assertFalse(halted, f"validators halted fail-closed: {halted} " + describe(res))
        print(f"[{mode}] committed {SCHEDULED!r} in round {committed_round(res, ATTACK_HEIGHT)}", file=sys.stderr)

    def test_malformed_messages_do_not_stop_a_validator(self) -> None:
        self.assert_unaffected("malformed")

    def test_signed_proposal_with_a_value_that_is_not_a_string_is_ignored(self) -> None:
        self.assert_unaffected("odd_proposal")

    def test_signed_proposal_with_a_value_too_long_for_a_witness_is_ignored(self) -> None:
        self.assert_unaffected("long_proposal")

    def test_signed_proposal_with_a_value_that_is_not_utf8_text_is_ignored(self) -> None:
        self.assert_unaffected("surrogate_proposal")

    def test_witness_outage_does_not_end_the_validators(self) -> None:
        # Not an attack: two of the four witnesses are down for a while, so nobody can sign.
        # Validators must wait and carry on when the witnesses are back.
        res = self.run_until_usable("witness_outage")
        self.assertTrue(res["committed"], f"STALL: height {ATTACK_HEIGHT} did not commit after two witnesses came back "
                        + describe(res))
        self.assertEqual(committed_values(res, ATTACK_HEIGHT), {SCHEDULED}, describe(res))
        waited = {v: res["statuses"][v].get("metrics", {}).get("sign_retries", 0) for v in HONEST}
        self.assertTrue(any(waited.values()), f"no validator met the outage (sign_retries {waited}): the scenario tested "
                        "nothing " + describe(res))
        # Change 17: the request that was not backed is the one repeated, and nothing is signed
        # before it. A validator that met the outage and still committed got it backed on a repeat.
        backed = {v: res["statuses"][v].get("metrics", {}).get("repeats_backed", 0) for v in HONEST}
        for v in HONEST:
            if waited[v]:
                self.assertGreaterEqual(backed[v], 1, f"{v} was refused {waited[v]} times and committed without its "
                                        f"pending request ever being backed (repeats_backed {backed}) " + describe(res))
        print(f"[witness_outage] committed {SCHEDULED!r} in round {committed_round(res, ATTACK_HEIGHT)}; "
              f"signing attempts refused during the outage: {waited}; pending requests backed on a repeat: {backed}",
              file=sys.stderr)

    def test_validators_started_while_witnesses_are_down_wait_for_them(self) -> None:
        # Change 23, not an attack: two of the four witnesses are down when the validators start,
        # so no start-up check can be decided. A validator must wait, not end (it used to exit
        # with code 3, "quarantined", and nothing restarted it), and commit once they are back.
        notes: List[str] = []
        for attempt in range(1, MAX_ATTEMPTS + 1):
            res = run_scenario(self.root / f"startup_outage{attempt}", "startup_outage")
            codes = res["exit_during_start_outage"]
            gave_up = sorted(v for v, code in codes.items() if code == 3)
            self.assertFalse(gave_up, f"VALIDATOR ENDED AS QUARANTINED while two witnesses were down at start-up: {gave_up} "
                             f"(exit codes during the outage: {codes}) " + describe(res))
            if res["down"] or any(code is not None for code in codes.values()):
                # Any other early exit (a port taken, say) is harness trouble: repeat the run.
                notes.append(f"attempt {attempt}: HARNESS START-UP FAILURE {res['down']} (exit codes {codes})")
                continue
            self.assertFalse(res["died"], "VALIDATOR DIED mid-run (not retried): " + describe(res))
            # The scenario is established only if every validator's start-up check ran while the
            # witnesses were down and was repeated: the node counts those repeats.
            waits = {v: res["statuses"][v].get("metrics", {}).get("startup_waits", 0) for v in HONEST}
            if not all(waits.values()):
                notes.append(f"attempt {attempt}: SCENARIO NOT ESTABLISHED (start-up checks repeated: {waits}; a validator "
                             "reached its check only after the witnesses were back)")
                continue
            self.assertTrue(res["committed"], f"STALL: height {ATTACK_HEIGHT} did not commit after the witnesses came up "
                            + describe(res))
            self.assertEqual(committed_values(res, ATTACK_HEIGHT), {SCHEDULED}, describe(res))
            print(f"[startup_outage] all {len(HONEST)} validators waited for the witnesses (start-up checks repeated: {waits}) and "
                  f"committed {SCHEDULED!r} in round {committed_round(res, ATTACK_HEIGHT)}", file=sys.stderr)
            return
        self.fail("no usable run in {} attempts: {}".format(MAX_ATTEMPTS, "; ".join(notes)))

    def test_validators_killed_during_a_witness_outage_resume_their_request(self) -> None:
        # Change 25, not an attack. Two of four witnesses are down, so every validator has a
        # request the two live witnesses recorded and nobody backed. Two validators are killed
        # (SIGKILL) there and started again. Each must find the request it journalled and repeat
        # it; with one Byzantine validator per axis the height needs all six honest validators.
        sc = SCENARIOS["restart_in_outage"]
        notes: List[str] = []
        for attempt in range(1, MAX_ATTEMPTS + 1):
            res = run_scenario(self.root / f"restart_in_outage{attempt}", "restart_in_outage")
            if res["down"]:
                notes.append(f"attempt {attempt}: HARNESS START-UP FAILURE {res['down']}")
                continue
            quarantined = sorted(v for v in sc.restart_in_outage if "exit code 3" in res["died"].get(v, ""))
            self.assertFalse(quarantined, f"VALIDATOR QUARANTINED after a restart during the outage: {quarantined} " + describe(res))
            self.assertFalse(res["died"], "VALIDATOR DIED mid-run (not retried): " + describe(res))
            if sorted(res["restarted"]) != sorted(sc.restart_in_outage):
                notes.append(f"attempt {attempt}: SCENARIO NOT ESTABLISHED (restarted: {sorted(res['restarted'])}; the others "
                             "were not refused a request during the outage)")
                continue
            metrics = {v: res["statuses"][v].get("metrics", {}) for v in sc.restart_in_outage}
            resumed = {v: metrics[v].get("resumed_requests", 0) for v in sc.restart_in_outage}
            self.assertEqual(resumed, {v: 1 for v in sc.restart_in_outage},
                             "a validator killed with a refused request did not resume it " + describe(res))
            self.assertTrue(res["committed"], f"STALL: height {ATTACK_HEIGHT} did not commit after two validators were "
                            "restarted during the outage " + describe(res))
            self.assertEqual(committed_values(res, ATTACK_HEIGHT), {SCHEDULED}, describe(res))
            waits = {v: metrics[v].get("startup_waits", 0) for v in sc.restart_in_outage}
            backed = {v: metrics[v].get("repeats_backed", 0) for v in sc.restart_in_outage}
            print(f"[restart_in_outage] killed and restarted (seconds into the outage): "
                  f"{ {v: round(t, 2) for v, t in sorted(res['restarted'].items())} }; journalled requests resumed: {resumed}; "
                  f"start-up checks repeated while the witnesses were down: {waits}; pending requests backed on a repeat: "
                  f"{backed}; committed {SCHEDULED!r} in round {committed_round(res, ATTACK_HEIGHT)}", file=sys.stderr)
            return
        self.fail("no usable run in {} attempts: {}".format(MAX_ATTEMPTS, "; ".join(notes)))

    def test_witness_requests_that_cannot_be_stored_do_not_stop_the_witnesses(self) -> None:
        self.assert_unaffected("witness_requests")

    def test_prevotes_unfit_for_a_certificate_do_not_block_precommits(self) -> None:
        self.assert_unaffected("poison_prevote")

    def test_precommits_unfit_for_a_certificate_do_not_halt_validators(self) -> None:
        self.assert_unaffected("poison_precommit")


if __name__ == "__main__":
    unittest.main(verbosity=2)

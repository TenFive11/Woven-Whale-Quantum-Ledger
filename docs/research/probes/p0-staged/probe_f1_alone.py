"""What the F1 witness rule does to a signer that was NOT changed with it. Trusted parts only:
  signer   this repository's run_p5_multiheight_testnet.py at commit 80ca7c0 (from git);
  witness  this repository's current witness_store_advance (the F1 rule: an equal (height, seq)
           with another max round, lock round or lock value is refused), four in-memory
           databases behind a 3-of-4 threshold.
A request is refused while two witnesses are down (the two that are up record it). The witnesses
come back and the validator has meanwhile been pulled to a later round. Can it sign again?
usage: python3 -I probe_f1_alone.py <80ca7c0 testnet file> <current testnet file>"""
import importlib.util, inspect, sqlite3, sys, tempfile, threading
from pathlib import Path
sys.dont_write_bytecode = True

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod; spec.loader.exec_module(mod)
    return mod

old = load("p5_at_80ca7c0", sys.argv[1])
now = load("p5_current", sys.argv[2])
# Since P5 change 24 the witness rule also compares an operation digest. The signer of 80ca7c0
# sends none: one constant digest for every request leaves max round, lock round and lock value
# to decide, which is the F1 rule this probe is about.
DIGEST = ("0" * 64,) if "digest" in inspect.signature(now.witness_store_advance).parameters else ()
ROSTER = old.Roster("woven.probe", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
KEYS = old.Ed25519Keyring(ROSTER.all_validators)


class Witnesses:
    def __init__(self):
        self.conns = []
        for _ in range(4):
            c = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
            c.executescript(now.WITNESS_SCHEMA)
            self.conns.append(c)
        self.lock, self.down, self.answers = threading.Lock(), set(), []

    def attest_advance(self, kid, h, seq, mr, lr, lv):
        got = ["down" if i in self.down else (now.witness_store_advance(c, self.lock, kid, h, seq, mr, lr, lv, *DIGEST) or "ok")
               for i, c in enumerate(self.conns)]
        self.answers.append(((h, seq, mr, lr, lv), got))
        if got.count("ok") < 3:
            raise old.WitnessShortfall(f"witness quorum failed: {got.count('ok')} < 3")

    def marks(self, kid):
        rows = [c.execute("SELECT height, max_seq, max_round, lock_round, lock_val FROM watermarks WHERE key_id=?", (kid,)).fetchone()
                for c in self.conns]
        return [tuple(r) if r else (0, 0, -1, -1, "Nil") for r in rows]

    def verify_continuity(self, kid, h, seq, mr, lr, lv):
        return sum(1 for mk in self.marks(kid) if mk == (h, seq, mr, lr, lv)) >= 3


tmp = Path(tempfile.mkdtemp())
wit = Witnesses()
s = old.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, KEYS, tmp / "w1.db", wit, timeout_duration_s=0.3)
s.start_step_clock(0, 0, "PROPOSE", 100.0)
wit.down = {2, 3}
try:
    s.sign_prevote_nil(0, old.TimeoutEvidence(0, "PROPOSE", 100.0 + old.round_timeout(0.3, 0) + 0.01))
    print("unexpected: signed with two witnesses down"); sys.exit(2)
except old.WitnessShortfall as exc:
    print(f"round 0, two of four witnesses down: refused ({exc}); request and answers: {wit.answers[-1]}")
wit.down = set()
s.start_step_clock(0, 3, "PROPOSE", 200.0)       # a round skip pulled the validator to round 3
signed, tries = None, 0
for tries in range(1, 61):
    try:
        signed = s.sign_prevote_nil(3, old.TimeoutEvidence(3, "PROPOSE", 200.0 + old.round_timeout(0.3, 3) + 0.01))
        break
    except old.WitnessShortfall:
        continue
print(f"all four witnesses up, validator now in round 3: " + (f"signed on attempt {tries}" if signed else f"REFUSED in all {tries} attempts"))
print(f"   last request and answers: {wit.answers[-1]}")
print(f"   witnesses hold {wit.marks('w1')}")
unres = s._conn.execute("SELECT COUNT(*) FROM precommit_intents WHERE resolved=0").fetchone()[0]
s.close()
again = old.MultiHeightDurableSigner("w1", 1, {1: ROSTER}, KEYS, tmp / "w1.db", wit, timeout_duration_s=0.3)
print(f"   unresolved intents left: {unres}; restarted with four witnesses up: quarantined={again.quarantined}")
again.close()
print("RESULT: " + ("the validator carries on" if signed else "with the F1 rule alone the validator can never sign again at this height"))
sys.exit(0 if signed is None else 1)

"""Probe one version of the P5 testnet for the three witness-fence limits recorded at b30f8f2.
Uses only what every version has: the signer's public methods, and the model witnesses of that
version's own test file (four in-memory databases written by the daemon's storage function).
usage: python3 -I limits_probe.py <dir holding run_p5_multiheight_testnet.py and test_p5_liveness.py>
exit 0 if none of the three limits shows, 1 otherwise."""
import inspect, shutil, sys, tempfile, time
from pathlib import Path
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import run_p5_multiheight_testnet as m
import test_p5_liveness as t

KEYS = m.Ed25519Keyring(t.ROSTER.all_validators)
shown = []


def world():
    clock, wit, tmp = t.ManualClock(), t.ModelWitnesses(), Path(tempfile.mkdtemp())
    def signer(name):
        return m.MultiHeightDurableSigner("w1", 1, {1: t.ROSTER}, KEYS, tmp / name, wit, timeout_duration_s=0.3, clock=clock)
    def nil_prevote(s, r):
        s.start_step_clock(s.height, r, "PROPOSE"); clock.t += m.round_timeout(0.3, r)
        return s.sign_prevote_nil(r, m.TimeoutEvidence(r, "PROPOSE", clock.t))
    return clock, wit, tmp, signer, nil_prevote


def keep_trying(s, ask, tries=60):
    """What a node does after a shortfall: repeat the pending request if the signer keeps one, else ask again."""
    for n in range(1, tries + 1):
        try:
            if getattr(s, "pending_attempt", None) is not None and s.pending_attempt() is not None:
                return s.settle_pending()[1], n
            return ask(), n
        except m.WitnessShortfall:
            continue
    return None, tries


# ---- 1. two live copies at the same state, different prevotes in one round
clock, wit, tmp, signer, nil_prevote = world()
a = signer("a.db"); nil_prevote(a, 0)
shutil.copyfile(tmp / "a.db", tmp / "b.db"); b = signer("b.db")
who = t.ROSTER.scheduled_proposer(0, 1)
u = m.SignedProposal(t.ROSTER.domain, 1, 0, 1, "V", -1, None, who, "")
prop = m.SignedProposal(t.ROSTER.domain, 1, 0, 1, "V", -1, None, who, KEYS.sign_hex(who, u.body_bytes()))
a.start_step_clock(0, 1, "PROPOSE"); va = a.sign_prevote_value(1, prop)
vb, n = keep_trying(b, lambda: nil_prevote(b, 1))
if vb is not None and vb.value != va.value:
    shown.append(1)
    print(f"1. TWO COPIES: key w1 released PREVOTE {va.value!r} (original) and PREVOTE {vb.value!r} (copy, attempt {n}) for height 0 round 1; both signatures verify: "
          f"{KEYS.verify_hex('w1', va.body_bytes(), va.sig_hex) and KEYS.verify_hex('w1', vb.body_bytes(), vb.sig_hex)}")
else:
    print(f"1. two copies: the copy's different prevote was refused in all {n} attempts; the original's PREVOTE {va.value!r} stands alone")
a.close(); b.close()

# ---- 2a. restart while two witnesses hold the unbacked request
clock, wit, tmp, signer, nil_prevote = world()
s = signer("w1.db"); nil_prevote(s, 0)
wit.down = {0, 1}
try:
    nil_prevote(s, 1); print("2a. unexpected: signed with two witnesses down")
except m.WitnessShortfall:
    pass
wit.down = set(); s.close()
s = signer("w1.db")
if s.quarantined:
    shown.append(2)
    print(f"2a. RESTART, two witnesses hold the unbacked request: quarantined={s.quarantined}; witnesses {[wit.watermark(i, 'w1') for i in range(4)]}")
else:
    v, n = keep_trying(s, lambda: nil_prevote(s, 1))
    print(f"2a. restart, two witnesses hold the unbacked request: not quarantined; resumed and signed {v.kind} {v.value!r} round {v.round_num} on attempt {n}")
s.close()

# ---- 2b. restart while one witness holds the unbacked request, then one other witness down
clock, wit, tmp, signer, nil_prevote = world()
s = signer("w1.db"); nil_prevote(s, 0)
wit.down = {0, 1, 2}
try:
    nil_prevote(s, 1)
except m.WitnessShortfall:
    pass
wit.down = set(); s.close()
s = signer("w1.db")
wit.down = {0}                                   # three answer; one of them holds the request the restart dropped
v, n = (None, 0) if s.quarantined else keep_trying(s, lambda: nil_prevote(s, 2))
if v is None:
    shown.append(2)
    print(f"2b. RESTART, one witness holds the unbacked request, another is down: quarantined={s.quarantined}; no vote in {n} attempts with three witnesses answering; "
          f"witnesses {[wit.watermark(i, 'w1') for i in range(4)]}")
else:
    print(f"2b. restart, one witness holds the unbacked request, another is down: signed {v.kind} {v.value!r} round {v.round_num} on attempt {n}")
s.close()

# ---- 3. one slow witness
client = m.PinnedMTLSWitnessClient.__new__(m.PinnedMTLSWitnessClient)
client.endpoints = tuple(m.WitnessEndpoint(f"wit{i}", "127.0.0.1", 1, "00" * 32, "a" * 64) for i in range(4))
client.threshold = 3
client._busy = {}                                # read by the client since change 26; unused before
def fake_rpc(ep, payload, verify_sig=True):
    if ep.witness_id == "wit3":
        time.sleep(1.0)                           # a witness that takes a second over every request
    r = {"ok": True, "witness_id": ep.witness_id, "key_id": payload["key_id"], "height": payload["height"], "max_seq": payload["seq"],
         "max_round": payload["max_round"], "lock_round": payload["lock_round"], "lock_val": payload["lock_val"]}
    for k in ("op_digest", "v"):
        if k in payload:
            r[k] = payload[k]
    return r
client.rpc_one = fake_rpc
args = ["w1", 0, 1, 0, -1, "Nil"] + (["ab" * 32] if "digest" in inspect.signature(client.attest_advance).parameters else [])
t0 = time.monotonic(); client.attest_advance(*args); took = time.monotonic() - t0
if took > 0.5:
    shown.append(3)
    print(f"3. ONE SLOW WITNESS: three witnesses answered at once, the request still took {took:.2f} s")
else:
    print(f"3. one slow witness: the request returned after {took:.2f} s, on the three that answered")
print("RESULT: limits shown:", shown or "none")
sys.exit(1 if shown else 0)

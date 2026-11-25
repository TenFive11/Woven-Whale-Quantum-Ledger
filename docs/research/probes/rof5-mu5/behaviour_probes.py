"""Behaviour probes against the ROF-5 / MU-5 package's reference code (run on an isolated copy).
Each line states what the code does; EXPECTED says whether that matches what the package's text claims.
usage: python3 -I -B behaviour_probes.py <package root>"""
import random
import sys
from collections import deque
from copy import deepcopy

sys.path.insert(0, sys.argv[1])
from adapters.attestation_adapter import SENSORS, CPCAdapter, sign_attestation   # noqa: E402
from adapters.dual_axis_mu import AbstractMuAdapter, Proof                      # noqa: E402
from src.policy import AnswerLedger, Interaction                               # noqa: E402

rows = []

def note(kind, text):
    rows.append((kind, text))
    print(f"{kind:9} {text}")

def refused(fn):
    try:
        fn()
        return False
    except ValueError:
        return True

# ---- the five-contact policy ---------------------------------------------------------------
x = Interaction("a")
for _ in range(4):
    x.apply("CONTACT", actor="initiator"); x.apply("POSITIVE_REPLY", actor="recipient")
note("HOLDS" if refused(lambda: x.apply("CONTACT", actor="initiator")) else "FAILS",
     "a fifth outbound contact is refused inside one interaction (cap of four contacts, the fifth stage is Mu)")

# the cap is per object: a second interaction for the same pair starts at zero
total = 0
for name in ("pair-1", "pair-1-again"):
    y = Interaction(name)
    for _ in range(4):
        y.apply("CONTACT", actor="initiator"); y.apply("POSITIVE_REPLY", actor="recipient"); total += 1
    y.apply("MU", actor="initiator")
note("GAP", f"the budget belongs to an interaction id, not to the pair: {total} contacts to one recipient through two ids, "
            "nothing links them (the text asks for a per-pair limit and a cooldown; neither is in the code)")

# agreement recorded without the recipient acting
z = Interaction("b"); z.apply("CONTACT", actor="initiator")
ok = not refused(lambda: z.apply("AGREEMENT", actor="joint"))
note("DEFECT" if ok and z.state == "MUTUAL" else "HOLDS",
     f"after one unanswered contact, AGREEMENT with actor='joint' is accepted and the state becomes {z.state!r}: "
     "the actor is a caller-supplied string, so the initiator alone can record mutual agreement")

# refusal, then reopening
r = Interaction("c"); r.apply("CONTACT", actor="initiator"); r.apply("REFUSE", actor="recipient")
note("HOLDS" if refused(lambda: r.apply("CONTACT", actor="initiator")) else "FAILS", "after a refusal no further contact is accepted")
note("HOLDS" if refused(lambda: r.apply("REOPEN", actor="initiator", material_change=True)) else "FAILS",
     "the initiator cannot reopen a refused interaction")
r.apply("REOPEN", actor="recipient", material_change=True)
note("NOTE", f"a recipient's REOPEN turns REFUSED into {r.state!r} (not back into an open thread); "
             f"further contact refused: {refused(lambda: r.apply('CONTACT', actor='initiator'))}")

# reachability over all eight events and three actors: is EXHAUSTED ever reached? does anything close a thread by itself?
EVENTS = ("CONTACT", "POSITIVE_REPLY", "REFUSE", "SILENCE", "MU", "REFRAME", "AGREEMENT", "REOPEN")
ACTORS = ("initiator", "recipient", "joint")
def key(i): return (i.stage, i.contacts, i.state, i.awaiting_reply, i.consent_to_next)
seen, queue, states_by, edges = {key(Interaction("s"))}, deque([Interaction("s")]), set(), 0
while queue:
    cur = queue.popleft(); states_by.add(cur.state)
    for ev in EVENTS:
        for actor in ACTORS:
            for mc in (False, True):
                nxt = deepcopy(cur)
                try:
                    nxt.apply(ev, actor=actor, material_change=mc)
                except ValueError:
                    continue
                edges += 1
                if key(nxt) not in seen:
                    seen.add(key(nxt)); queue.append(nxt)
note("NOTE", f"all 8 events x 3 actors: {len(seen)} reachable states (the package's checker explores 7 events with one actor "
             f"each and reports 48); states reached: {sorted(states_by)}")
note("GAP" if "EXHAUSTED" not in states_by else "HOLDS",
     "'EXHAUSTED' is declared as an ending but no event ever produces it: after the fourth contact the thread stays OPEN "
     "until a party chooses MU, REFRAME or REFUSE; nothing closes it")
stuck = [k for k in seen if k[2] == "OPEN" and k[1] == 4]
note("NOTE", f"open states with all four contacts used: {len(stuck)}; silence there leaves the thread open for good")

# ---- the answer ledger ---------------------------------------------------------------------
L = AnswerLedger()
L.append("q", "CERTIFIED", "r", value="YES")
note("GAP", "a first event CERTIFIED with a value is accepted with no authorization and no certificate "
            "(a withdrawal needs an authorization string; a certification does not)")
note("HOLDS" if refused(lambda: L.append("q", "WITHDRAWN", "r", authorizations=("recipient",))) else "FAILS",
     "a certified answer cannot be withdrawn")
L.append("q", "SUPERSEDED", "r", authorizations=("anyone-at-all",), value="NO")
note("GAP", "supersession needs a non-empty authorizations tuple and accepts any string in it; the original event stays in the list "
            f"(events kept: {[e['status'] for e in L.events]}), which is a plain list with no hash chain")

# ---- the dual-axis Mu certificate adapter --------------------------------------------------
warp, weft = ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4")
q6 = ("w1", "w2", "w3", "e1", "e2", "e3")
yes, no = (lambda s, p: True), (lambda s, p: False)
A = AbstractMuAdapter(warp, weft, mode="both", min_round=1)
mu = Proof("q", 7, 1, "MU_WITHDRAWN", q6)
note("HOLDS" if A.mu_decision(mu, {0: q6}, yes) and not A.mu_decision(mu, {0: q6}, no) else "FAILS",
     "a Mu certificate is accepted with a verifier that accepts and refused with one that rejects every signature "
     "(the package's own tests only ever use a verifier that accepts)")
only_w1_bad = lambda s, p: s != "w1"
note("HOLDS" if not A.mu_decision(mu, {0: q6}, only_w1_bad) else "FAILS", "one bad signature in the quorum of six refuses the certificate")
note("HOLDS" if not A.mu_decision(mu, {}, yes) else "FAILS", "Mu at round 1 without evidence that round 0 failed is refused")
A0 = AbstractMuAdapter(warp, weft, mode="both", min_round=0)
note("GAP" if A0.mu_decision(Proof("q", 7, 0, "MU_WITHDRAWN", q6), {}, yes) else "HOLDS",
     "with min_round=0 a Mu certificate at round 0 is accepted with no failed-round evidence at all "
     "(our model's `mu0` configs are the counterpart: Mu in round 0)")
both = A.product_qc(Proof("q", 7, 1, "YES", q6), yes) and A.product_qc(Proof("q", 7, 1, "MU_WITHDRAWN", q6), yes)
note("GAP" if both else "HOLDS",
     "the adapter keeps no state: the same six signers pass as a certificate for YES and for MU_WITHDRAWN at one height and round; "
     "noticing the conflict is left to the caller")
E = AbstractMuAdapter(warp, weft, mode="either", min_round=1)
w3 = ("w1", "w2", "w3")
note("NOTE", f"mode='either' accepts a failed round on three Warp signers alone: {E.failed_round(w3, yes, 'q', 0)}; "
             f"mode='both' does not: {A.failed_round(w3, yes, 'q', 0)}. The Mu certificate itself always needs both axes.")

# ---- the attestation adapter and re-asking -------------------------------------------------
keys = {s: (s + "secret").encode() for s in SENSORS}
ad = CPCAdapter("q", 0, keys)
ad.ingest(sign_attestation(keys["geo"], "q", 0, "geo", "n1", "NEG"))
note("HOLDS" if refused(lambda: ad.ingest(sign_attestation(keys["geo"], "q", 0, "geo", "n2", "POS"))) else "FAILS",
     "a sensor that reported NEG cannot be changed to POS in the same epoch")
ad.ingest(sign_attestation(keys["bio"], "q", 0, "bio", "n1", "MISSING"))
ok = not refused(lambda: ad.ingest(sign_attestation(keys["bio"], "q", 0, "bio", "n2", "POS")))
note("NOTE", f"a sensor that reported MISSING can be replaced by POS under a new nonce: {ok}; there is no limit on how often")

def forged_run(rng, reasks, p=0.3, deliver_failures=False):
    """A forger passes each sensor check with probability p per try. Whoever relays the attestations
    drops a failed try (it then looks missing) and asks that sensor again, up to `reasks` times."""
    a = CPCAdapter("q", 0, keys)
    for s in SENSORS:
        for attempt in range(reasks + 1):
            passed = rng.random() < p
            if passed or deliver_failures:
                try:
                    a.ingest(sign_attestation(keys[s], "q", 0, s, f"n{attempt}", "POS" if passed else "NEG"))
                except ValueError:
                    pass
                if passed or deliver_failures:
                    break
    return a.outcome()

rng = random.Random(20261124)
N = 40000
for reasks, exact in ((0, 0.05724), (1, 0.263949), (3, 0.70428), (5, 0.910388)):
    acc = sum(forged_run(rng, reasks) == "ACCEPT" for _ in range(N)) / N
    note("DEFECT" if reasks == 5 else "NOTE",
         f"forged evidence, failed tries withheld and the sensor asked again {reasks} times: the shipped adapter ACCEPTS "
         f"{acc:.4f} of {N} seeded runs (exact value of the model {exact:.4f})")
acc = sum(forged_run(rng, 5, deliver_failures=True) == "ACCEPT" for _ in range(N)) / N
note("NOTE", f"the same forger when every failed try is delivered as NEG: accepted {acc:.4f} (exact 0.0572): the adapter stops "
             "re-rolling only if failures reach it")
print(f"\n{len(rows)} findings: " + ", ".join(f"{k} {sum(1 for r in rows if r[0] == k)}" for k in ("HOLDS", "FAILS", "GAP", "DEFECT", "NOTE")))

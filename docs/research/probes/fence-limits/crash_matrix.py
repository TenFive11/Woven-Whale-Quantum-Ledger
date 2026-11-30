#!/usr/bin/env python3
"""Deterministic crash-point matrix for change 25, on real witness daemons with real SIGKILL.

usage: python3 -I crash_matrix.py <verification dir> <workdir> [filter-substring] [--jobs N] [--registration]
                                    [--anchored [--recovery]] [--controlled] [--stops-from <log>]

With --registration every signer is opened with bootstrap_registration (change 30): its key is
registered on all four witnesses before life 1 signs anything.

With --anchored the four witnesses are anchored (change 36, protocol 3) and the signers pin their
generations. With --recovery (O5.1, needs --anchored) every signer's client is built with
recovery=True: an exact-target wait of the recovery pattern (two witnesses at the recorded state,
one at the journalled request, one silent) is then an anomaly, because the recovery must resume
that request in the same life; a start through the recovery is counted (RECOVERY_RESUMED) and must
still resume the journal row unchanged. Code without O5.1 is refused before any case runs.

With --controlled every ADVANCE a signer sends outside its crash point is delivered to every
witness, one after the other, each reply awaited (crash_driver.py), so no witness falls behind
through a busy skip or a late reply. With --stops-from <log> only the cases named in that log's
EXACT-TARGET WAIT lines run (the acceptance replay of O5.1: the 42 baseline stops). The summary
always tallies each case's life-2 start-up shape (SHAPE lines).

Every case is a fresh validator key. Life 1 runs a prelude and a target operation and is killed
(SIGKILL, by itself, at an exact point). Life 2 reopens the same database (optionally with a
witness down, optionally killed again while it resumes). The last life reopens with every
witness up. After every life the parent checks:
  * the signer is not quarantined when at least three witnesses answer (two cases are counted
    apart and must start in the next life, when every witness is up: three answer and one of
    them holds nothing for the key, which the start-up replay of change 27 does not write to;
    and, since change 35, an exact-target wait, RECOVERY_WAIT_EXACT_TARGET, with one witness
    down);
  * a journalled request is resumed, and every ADVANCE sent for it equals the journal row;
    at start-up only the recorded operation (change 27) or, since change 35, the journalled
    request exactly may be sent (the check before change 35 allowed the recorded one only);
  * the vote finally recorded has exactly the journalled bytes;
  * a signature is made only when >= 3 witness databases hold the request's digest;
  * the signer signs again afterwards (new round, height advance, first vote of the new height).
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
MODULE_DIR = str(Path(sys.argv[1]).resolve())
sys.path.insert(0, MODULE_DIR)
import run_p5_multiheight_testnet as m  # noqa: E402

ANCHORED = "--anchored" in sys.argv
RECOVERY = "--recovery" in sys.argv
CONTROLLED = "--controlled" in sys.argv
STOPS_FROM = sys.argv[sys.argv.index("--stops-from") + 1] if "--stops-from" in sys.argv else None

CASES: List[Tuple[str, List[str], str]] = [
    ("first_nil_prevote", [], "nilpv"),
    ("nil_precommit_same_round", ["nilpv", "nilpc", "nilpv"], "nilpc"),
    ("nil_prevote_later_round", ["nilpv", "nilpc"], "nilpv"),
    ("value_prevote", ["nilpv", "nilpc"], "valpv:V"),
    ("locking_precommit", ["nilpv", "nilpc", "valpv:V"], "lockpc"),
    ("vote_after_round_skip", ["nilpv", "nilpc", "skip:3"], "nilpv"),
    ("prevote_with_unlock_proof", ["valpv:V", "lockpc"], "valpv_unlock:W"),
    ("relock_precommit_after_unlock", ["valpv:V", "lockpc", "valpv_unlock:W"], "lockpc"),
    ("height_advance", ["valpv:blk", "lockpc"], "height:blk"),
    ("height_advance_epoch_change", ["nilpv"], "height:blk|next_epoch=2"),
    ("height_advance_no_votes", [], "height:blk"),
    ("first_vote_of_new_height", ["nilpv", "height:blk"], "nilpv"),
    ("first_vote_of_new_epoch", ["nilpv", "height:blk|next_epoch=2"], "valpv:X"),
    ("third_height_no_votes", ["height:a", "height:b"], "height:c"),
]

POINTS: List[Tuple[str, Dict[str, Any]]] = [
    ("pre_journal", {"point": "pre_journal"}),
    ("mid_journal_a", {"point": "mid_journal_a"}),
    ("mid_journal_b", {"point": "mid_journal_b"}),
    ("post_journal", {"point": "post_journal"}),
    ("wit0", {"point": "wit", "deliver": [0]}),
    ("wit3", {"point": "wit", "deliver": [3]}),
    ("wit01", {"point": "wit", "deliver": [0, 1]}),
    ("wit012", {"point": "wit", "deliver": [0, 1, 2]}),
    ("wit0123", {"point": "wit", "deliver": [0, 1, 2, 3]}),
    ("mid_record_a", {"point": "mid_record_a"}),
    ("mid_record_b", {"point": "mid_record_b"}),
    ("post_record", {"point": "post_record"}),
    ("mid_record_a_3wit", {"point": "mid_record_a", "deliver": [0, 1, 2]}),
    ("post_record_3wit", {"point": "post_record", "deliver": [0, 1, 2]}),
]
JOURNALLED = {"post_journal", "wit0", "wit3", "wit01", "wit012", "wit0123", "mid_record_a", "mid_record_b", "mid_record_a_3wit"}
SECOND_POINTS: List[Tuple[str, Dict[str, Any]]] = [
    ("2wit1", {"point": "wit", "deliver": [1]}),
    ("2wit0123", {"point": "wit", "deliver": [0, 1, 2, 3]}),
    ("2mid_record_a", {"point": "mid_record_a"}),
    ("2mid_record_b", {"point": "mid_record_b"}),
    ("2post_record", {"point": "post_record"}),
]
FOLLOW = ["settle", "nilpv", "nilpc", "valpv_unlock:Z", "lockpc", "height:Z", "nilpv"]


def plan() -> List[Dict[str, Any]]:
    out = []
    for cname, prelude, target in CASES:
        for pname, crash in POINTS:
            for dead in ([], [0], [3]):
                out.append({"name": f"{cname}/{pname}/dead{''.join(map(str, dead)) or '-'}", "journalled": pname in JOURNALLED,
                            "lives": [{"ops": prelude + [target], "crash": dict(crash, at=len(prelude))},
                                      {"ops": FOLLOW, "dead": dead},
                                      {"ops": ["settle", "nilpv"]}]})
            if pname in ("post_journal", "wit01", "wit012"):
                for sname, crash2 in SECOND_POINTS:           # killed again while it resumes
                    out.append({"name": f"{cname}/{pname}/{sname}", "journalled": True,
                                "lives": [{"ops": prelude + [target], "crash": dict(crash, at=len(prelude))},
                                          {"ops": FOLLOW, "crash": dict(crash2, at=0)},
                                          {"ops": FOLLOW, "dead": [1]},
                                          {"ops": ["settle", "nilpv"]}]})
            if pname in ("wit01", "mid_record_a"):
                out.append({"name": f"{cname}/{pname}/two_down_then_back", "journalled": True,
                            "lives": [{"ops": prelude + [target], "crash": dict(crash, at=len(prelude))},
                                      {"ops": FOLLOW, "dead": [0, 1], "expect_undecided": True, "open_wait_s": 0.5},
                                      {"ops": FOLLOW},
                                      {"ops": ["settle", "nilpv"]}]})
    return out


def holds_nothing(wit_db: str, sid: str) -> bool:
    """Whether a witness database has no record at all for this validator key."""
    c = sqlite3.connect(f"file:{wit_db}?mode=ro", uri=True, timeout=5.0)
    try:
        return c.execute("SELECT 1 FROM watermarks WHERE key_id=?", (sid,)).fetchone() is None
    except sqlite3.Error:
        return False
    finally:
        c.close()


def read_journal(db: Path) -> List[Tuple[Any, ...]]:
    if not db.exists():
        return []
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5.0)
    try:
        return c.execute("SELECT intent_id, op, height, seq, max_round, lock_round, lock_val, op_digest, payload_json "
                         "FROM pending_requests").fetchall()
    except sqlite3.Error:
        return []
    finally:
        c.close()


def run_case(ctx: Dict[str, Any], case: Dict[str, Any], sid: str) -> Dict[str, Any]:
    root: Path = ctx["root"]
    db = root / f"val_{sid}.db"
    anomalies: List[str] = []
    waits: List[str] = []
    exact_waits: List[str] = []
    recovered: List[str] = []
    shape: Optional[str] = None
    lives_out = []
    journal_before: List[Tuple[Any, ...]] = []
    for li, life in enumerate(case["lives"]):
        out = root / f"out_{sid}_{li}.jsonl"
        key, crt, _pin = ctx["certs"][sid]
        cfgp = root / f"drv_{sid}_{li}.json"
        cfgp.write_text(json.dumps({
            "module_dir": MODULE_DIR, "sid": sid, "db": str(db), "out": str(out), "wit_dbs": ctx["wit_dbs"], "eps": ctx["eps"],
            "dead": life.get("dead", []), "dead_port": ctx["dead_port"], "ca": ctx["ca"], "crt": str(crt), "key": str(key),
            "ops": life["ops"], "crash": life.get("crash"), "open_wait_s": life.get("open_wait_s", 6.0),
            "registration": ctx["registration"], "recovery": RECOVERY, "controlled": CONTROLLED,
        }))
        try:
            proc = subprocess.run([sys.executable, "-I", str(HERE / "crash_driver.py"), str(cfgp)], capture_output=True, text=True, timeout=120)
            rc, err = proc.returncode, proc.stderr.strip()[-600:]
        except subprocess.TimeoutExpired:
            rc, err = "timeout", ""
        evs = [json.loads(line) for line in out.read_text().splitlines()] if out.exists() else []
        lives_out.append({"rc": rc, "events": evs, "stderr": err})
        tag = f"life{li + 1}"
        opened = next((e for e in evs if e["event"] == "open"), None)
        if li == 1:
            shape = life2_shape(opened, evs)
        if opened is None:
            anomalies.append(f"{tag}: no open event rc={rc} stderr={err!r}")
            break
        live = 4 - len(life.get("dead", []))
        if life.get("expect_undecided"):
            if not (opened["quarantined"] and opened["undecided"]):
                anomalies.append(f"{tag}: with {live} witnesses up expected an undecided start, got {opened}")
            journal_before = read_journal(db)
            continue
        if opened["quarantined"] and opened["undecided"] and live == 3 and any(
                holds_nothing(ctx["wit_dbs"][i], sid) for i in range(4) if i not in life.get("dead", [])):
            # The one case change 27 leaves waiting: a witness that holds nothing for the key is
            # not written to at start-up, so with another witness down nothing is decided until
            # that one answers. The next life, with more witnesses up, must start.
            waits.append(tag)
            journal_before = read_journal(db)
            continue
        if opened["quarantined"] and opened["undecided"] and live == 3 and \
                (opened.get("wait_diag") or {}).get("event") == "RECOVERY_WAIT_EXACT_TARGET":
            # Change 35 (O1-32B): an exact-target wait with one witness down (for example two
            # witnesses at the recorded state and one at the journalled request), the one-fault
            # cost the owner accepted. Counted, not an anomaly; the next life, with every witness
            # up, must start. Before change 35 this was an anomaly (it did not occur).
            # O5.1 (--recovery): the recovery pattern must not wait.
            if RECOVERY and recovery_pattern(opened["wait_diag"]):
                anomalies.append(f"{tag}: RECOVERY PATTERN WAITED: {opened['wait_diag']}")
            exact_waits.append(f"{tag} {opened['wait_diag']['held_targets']}")
            journal_before = read_journal(db)
            continue
        if opened.get("recovery_resumed") is not None:
            if not RECOVERY:
                anomalies.append(f"{tag}: RECOVERY_RESUMED without --recovery: {opened['recovery_resumed']}")
            recovered.append(f"{tag} {opened['recovery_resumed'].get('receipts')}")
        if opened["quarantined"]:
            anomalies.append(f"{tag}: QUARANTINED (undecided={opened['undecided']}) with {live} witnesses up; state={opened['state']}")
            break
        # journal row -> resumed, unchanged
        if li > 0:
            if journal_before:
                row = journal_before[0]
                want = [row[2], row[3], row[4], row[5], row[6]]
                if not opened["resumed"] or opened["pending"] != want:
                    anomalies.append(f"{tag}: journal row {row[:8]} not resumed unchanged: resumed={opened['resumed']} pending={opened['pending']}")
                first_settle = True
                is_open = False
                for e in evs:
                    is_open = is_open or e["event"] == "open"
                    if e["event"] == "advance_request" and first_settle:
                        p = e["payload"]
                        got = (p["height"], p["seq"], p["max_round"], p["lock_round"], p["lock_val"], p["op_digest"])
                        if not is_open:
                            # Change 27: during the start-up check the signer's last recorded operation may be
                            # sent again to a witness that is behind. It is the operation just before the
                            # journalled one: a vote is numbered one above it, a height advance one height above.
                            # Change 35 (O1-32B): or the journalled request itself, exactly, once two
                            # witnesses hold it exactly. Nothing else may be sent at start-up.
                            before = (row[2], row[3] - 1) if row[1] == "VOTE" else (row[2] - 1, row[3])
                            if got[:2] != before and got != tuple(row[2:8]):
                                anomalies.append(f"{tag}: START-UP REPLAY IS NOT THE RECORDED STATE: sent {got}, journalled {row[2:8]}")
                        elif got != tuple(row[2:8]):
                            anomalies.append(f"{tag}: RESUMED REQUEST DIFFERS: sent {got}, journalled {row[2:8]}")
                    if e["event"] == "op" and e["op"] == "settle":
                        first_settle = False
                        if "result" in e and e["result"][0] == "VOTE":
                            pl = json.loads(row[8])
                            v = m.SignedVote.from_dict(e["result"][1])
                            if v.body_bytes().hex() != pl["body_hex"]:
                                anomalies.append(f"{tag}: SETTLED VOTE BYTES DIFFER from the journal")
                            if not ctx["keys"](sid).verify_hex(sid, v.body_bytes(), v.sig_hex):
                                anomalies.append(f"{tag}: settled vote signature invalid")
            elif opened["resumed"]:
                anomalies.append(f"{tag}: resumed without a journal row")
        if li == 1 and case["journalled"] and not journal_before:
            anomalies.append(f"{tag}: expected a journal row after life 1, found none")
        if li == 1 and not case["journalled"] and journal_before and "post_record" not in case["name"]:
            anomalies.append(f"{tag}: unexpected journal row after life 1: {journal_before[0][:8]}")
        for e in evs:
            if e["event"] == "sign" and e["held"] < 3:
                anomalies.append(f"{tag}: SIGNATURE BEFORE BACKING: only {e['held']} witness databases held the digest of {e['body']}")
        if "crash" in life and life["crash"]:
            if rc != -9:
                anomalies.append(f"{tag}: expected SIGKILL, rc={rc} stderr={err!r} last={evs[-1] if evs else None}")
        else:
            if rc != 0:
                anomalies.append(f"{tag}: rc={rc} stderr={err!r}")
            for e in evs:
                if e["event"] == "op" and "result" not in e:
                    if e["op"] == "settle" and "No request awaits" in e.get("rejected", ""):
                        continue
                    anomalies.append(f"{tag}: op {e['op']} did not sign: {({k: v for k, v in e.items() if k in ('shortfall', 'rejected', 'quarantine')})}")
            end = next((e for e in evs if e["event"] == "end"), None)
            if end is not None and (end["state"]["journal"] or end["state"]["unresolved"]):
                anomalies.append(f"{tag}: journal/intent left at a clean end: {end['state']['journal']} {end['state']['unresolved']}")
        journal_before = read_journal(db)
    return {"name": case["name"], "sid": sid, "anomalies": anomalies, "waits": waits, "exact_waits": exact_waits,
            "recovered": recovered, "shape2": shape, "lives": lives_out}


def life2_shape(opened: Optional[Dict[str, Any]], evs: List[Dict[str, Any]]) -> str:
    """How life 2 came up: resumed by recovery (its precondition is R, R, J, silent), started after
    a start-up repair (change 27 or 35), started directly, or waited, with the exact-target shape
    (R = witnesses at the recorded state, J = at the journalled request, other = neither, silent)."""
    if opened is None:
        return "no open event"
    if opened.get("recovery_resumed") is not None:
        return "R,R,J,silent: resumed by recovery"
    diag = opened.get("wait_diag") or {}
    if opened["quarantined"] and diag.get("event") == "RECOVERY_WAIT_EXACT_TARGET":
        held = diag.get("held_targets") or {}
        jk = None if diag.get("journalled_state") is None else json.dumps(diag["journalled_state"], separators=(",", ":"))
        j = held.get(jk, 0) if jk is not None else 0
        r = sum(v for k, v in held.items() if k != jk)
        sil = diag.get("silent_witnesses", 0)
        other = 4 - j - r - sil
        return ",".join(["R"] * r + ["J"] * j + ["other"] * other + ["silent"] * sil) + ": waited (exact target)"
    if opened["quarantined"]:
        return "quarantined" + (" (undecided)" if opened.get("undecided") else "")
    first_open = next(i for i, e in enumerate(evs) if e["event"] == "open")
    repaired = any(e["event"] == "advance_request" and e.get("only") is not None for e in evs[:first_open])
    return "started after a start-up repair" if repaired else "started"


def recovery_pattern(diag: Dict[str, Any]) -> bool:
    """Whether an exact-target wait is the O5.1 pattern: the journalled request held by one
    witness, the recorded state by two, one witness silent."""
    j = diag.get("journalled_state")
    held = diag.get("held_targets") or {}
    if j is None or diag.get("silent_witnesses") != 1 or len(held) != 2:
        return False
    jk = json.dumps(j, separators=(",", ":"))
    return held.get(jk) == 1 and sum(held.values()) == 3


def main() -> int:
    args = [a for i, a in enumerate(sys.argv) if i >= 2 and not a.startswith("--") and sys.argv[i - 1] != "--stops-from"]
    jobs = 3
    for i, a in enumerate(sys.argv):
        if a == "--jobs":
            jobs = int(sys.argv[i + 1])
    args = [a for a in args if not a.isdigit()]
    root = Path(args[0]).resolve()
    if RECOVERY and not ANCHORED:
        print("REFUSED: --recovery needs --anchored (O5.1 recovers on anchored witness sets only)", flush=True)
        return 2
    if RECOVERY and not hasattr(m, "RECOVERY_RECEIPTS_NEEDED"):
        print(f"REFUSED: --recovery, but {m.__file__} has no O5.1 recovery (no RECOVERY_RECEIPTS_NEEDED)", flush=True)
        return 2
    flt = args[1] if len(args) > 1 else ""
    cases = [c for c in plan() if flt in c["name"]]
    if STOPS_FROM is not None:
        named = {ln.split()[2] for ln in Path(STOPS_FROM).read_text().splitlines() if ln.startswith("EXACT-TARGET WAIT ")}
        cases = [c for c in cases if c["name"] in named]
        if len(cases) != len(named):
            print(f"REFUSED: {len(named)} stops named in {STOPS_FROM}, {len(cases)} found in the plan", flush=True)
            return 2
    sids = [f"s{i:04d}" for i in range(len(cases))]
    print(f"{len(cases)} cases; issuing certificates ...", flush=True)
    t0 = time.monotonic()
    rig = m.TestnetRig(root, tuple(sids), anchored=ANCHORED)
    eps = rig.start_witnesses()
    print(f"rig up in {time.monotonic() - t0:.1f}s", flush=True)
    kr_cache: Dict[str, Any] = {}

    def keys(sid: str) -> Any:
        if sid not in kr_cache:
            kr_cache[sid] = m.Ed25519Keyring((sid,))
        return kr_cache[sid]

    ctx = {"root": root, "eps": eps, "wit_dbs": [str(root / f"{w}.db") for w in rig.wit_ids], "dead_port": m._free_port(),
           "ca": str(rig.pki.ca_crt), "certs": rig.pki.validator_certs, "keys": keys,
           "registration": "--registration" in sys.argv}
    results = []
    try:
        with cf.ThreadPoolExecutor(jobs) as ex:
            futs = [ex.submit(run_case, ctx, c, s) for c, s in zip(cases, sids)]
            for n, f in enumerate(cf.as_completed(futs), 1):
                r = f.result()
                results.append(r)
                if r["anomalies"]:
                    print(f"ANOMALY {r['name']} ({r['sid']}):", flush=True)
                    for a in r["anomalies"]:
                        print("    " + a, flush=True)
                if n % 50 == 0:
                    print(f"  ... {n}/{len(cases)} done, {sum(1 for x in results if x['anomalies'])} with anomalies, {time.monotonic() - t0:.0f}s", flush=True)
    finally:
        rig.stop_all()
    bad = [r for r in results if r["anomalies"]]
    (root / "results.json").write_text(json.dumps(results, default=str))
    waited = [r for r in results if r["waits"]]
    for r in waited:
        print(f"WAITED {r['name']} ({r['sid']}): {', '.join(r['waits'])} waited for the witness that was down (another held nothing for the key)")
    exact = [r for r in results if r["exact_waits"]]
    for r in exact:
        print(f"EXACT-TARGET WAIT {r['name']} ({r['sid']}): {'; '.join(r['exact_waits'])}")
    rec = [r for r in results if r["recovered"]]
    for r in rec:
        print(f"RECOVERY_RESUMED {r['name']} ({r['sid']}): {'; '.join(r['recovered'])}")
    shapes: Dict[str, int] = {}
    for r in results:
        if r.get("shape2") is not None:
            shapes[r["shape2"]] = shapes.get(r["shape2"], 0) + 1
    print()
    for k, v in sorted(shapes.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"SHAPE (life 2) {v:4d}  {k}")
    mode = (("anchored" if ANCHORED else "unanchored") + (", recovery on" if RECOVERY else ", recovery off")
            + (", controlled delivery" if CONTROLLED else "") + (f", stops from {Path(STOPS_FROM).name}" if STOPS_FROM else ""))
    print(f"\nSUMMARY: {len(results)} cases, {len(bad)} with anomalies, {len(waited)} waited for a fourth witness, "
          f"{len(exact)} exact-target waits (change 35), {len(rec)} resumed by recovery (O5.1), {mode}, "
          f"{time.monotonic() - t0:.0f}s")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

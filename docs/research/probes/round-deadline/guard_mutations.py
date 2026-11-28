#!/usr/bin/env python3
"""Change 37: remove each guard of the round and of the start-up window, one at a time, in a
temporary copy of the runner, and show the test aimed at it fails (and passes on the unmutated
copy). The runner in verification/ is never changed.

usage: python3 -I guard_mutations.py <repo root> <empty work dir>
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT, WORK = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
RUNNER = ROOT / "verification" / "run_p5_multiheight_testnet.py"

# name -> (exact text in the runner, its replacement, test file, tests)
GUARDS = {
    "in_thread_discard": (
        "                if round_clock() > deadline:\n                    reply = None                     # change 37: too late for this round\n",
        "",
        "test_p5_round_deadline.py",
        ["RoundGuardTest.test_a_reply_returned_after_the_deadline_while_the_round_waits_is_discarded"]),
    "post_read_check": (
        "            if round_end is not None and round_clock() > round_end:\n                return None                                           # change 37: read too late for its round\n",
        "",
        "test_p5_round_deadline.py",
        ["RoundGuardTest.test_a_reply_read_before_but_returned_after_the_deadline_is_no_reply"]),
    "wait_bounded_by_deadline": (
        "i, reply = done.get(timeout=max(0.0, deadline - round_clock()))",
        "i, reply = done.get(timeout=10.0)",
        "test_p5_liveness.py",
        ["ConcurrentAttestationTest.test_a_witness_that_never_returns_cannot_hold_a_request_past_the_bound"]),
    "no_dispatch_or_send_after_deadline": (
        "            if round_end is not None:\n                remaining = min(remaining, round_end - round_clock())\n",
        "",
        "test_p5_round_deadline.py",
        ["RoundDeadlineTest.test_a_round_paused_in_dispatch_past_its_deadline_backs_nothing",
         "RoundDeadlineTest.test_a_reply_delayed_past_the_deadline_from_an_exchange_launched_on_time_is_not_counted"]),
    "round_bound_checked_per_round": (
        "        check_timing_bounds(limit, ANCHOR_REENROLL_QUIET_S, CLOCK_RATE_ERROR)    # a misconfigured round is refused\n",
        "",
        "test_p5_round_deadline.py",
        ["RoundGuardTest.test_a_misconfigured_round_or_decision_is_refused"]),
    "startup_decision_window": (
        "        tls.decision = tls.deadline = decision                     # direct exchanges too (seeding)\n",
        "        tls.decision = tls.deadline = None\n",
        "test_p5_round_deadline.py",
        ["StartupWindowTest.test_a_start_never_counts_answers_from_both_sides_of_a_reenrolment"]),
    "anchored_needs_suspend_aware_clock": (
        "        if any(ep.anchor_generation is not None for ep in endpoints) and not ROUND_CLOCK_SUSPEND_AWARE:\n",
        "        if False:\n",
        "test_p5_round_deadline.py",
        ["SuspendAwareClockTest.test_an_anchored_or_mixed_set_is_refused_with_a_fallback_clock"]),
    "startup_window_checked_before_returning": (
        "        if round_clock() > decision:\n            raise WitnessShortfall(",
        "        if False:\n            raise WitnessShortfall(",
        "test_p5_round_deadline.py",
        ["StartupFinalDeadlineTest.test_a_start_decided_after_the_window_is_undecided",
         "StartupFinalDeadlineTest.test_a_final_mismatch_decided_after_the_window_is_undecided"]),
    "quiet_restarts_with_the_process": (
        "        if self._clock() - self._start < ANCHOR_REENROLL_QUIET_S:\n",
        "        if time.time() < float(a._doc[\"enrolled_at\"]) + ANCHOR_REENROLL_QUIET_S:\n",
        "test_p5_round_deadline.py",
        ["QuietClockTest.test_a_witness_restarted_in_its_quiet_period_starts_it_again",
         "QuietClockTest.test_the_quiet_period_does_not_read_wall_time"]),
}


def run(module_dir: Path, test_file: str, tests: list) -> str:
    d = WORK / f"t_{module_dir.name}"
    d.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "verification" / test_file, d / test_file)
    shutil.copyfile(module_dir / "run_p5_multiheight_testnet.py", d / "run_p5_multiheight_testnet.py")
    p = subprocess.run([sys.executable, "-I", str(d / test_file), *tests], capture_output=True, text=True, timeout=900,
                       cwd=str(WORK), env=dict(os.environ))
    tail = [ln for ln in p.stderr.splitlines() if ln.startswith(("Ran ", "OK", "FAILED", "AssertionError"))]
    return f"exit {p.returncode}: " + " | ".join(tail)[:400]


def main() -> int:
    WORK.mkdir(parents=True, exist_ok=True)
    src = RUNNER.read_text(encoding="utf-8")
    base = WORK / "unmutated"
    base.mkdir(exist_ok=True)
    shutil.copyfile(RUNNER, base / "run_p5_multiheight_testnet.py")
    bad = 0
    for name, (old, new, test_file, tests) in GUARDS.items():
        if src.count(old) != 1:
            print(f"== {name}: guard text not found exactly once in the runner")
            bad += 1
            continue
        d = WORK / name
        d.mkdir(exist_ok=True)
        (d / "run_p5_multiheight_testnet.py").write_text(src.replace(old, new), encoding="utf-8")
        before = run(base, test_file, tests)
        after = run(d, test_file, tests)
        ok = before.startswith("exit 0") and not after.startswith("exit 0")
        bad += 0 if ok else 1
        print(f"== {name}: {'caught' if ok else 'NOT CAUGHT'}\n   unmutated: {before}\n   removed:   {after}")
    print(f"\n{len(GUARDS) - bad} of {len(GUARDS)} guards caught by their tests")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

import assert from "node:assert/strict";
import test from "node:test";
import { applyAction, fmtLock, initialDesk, runActions, type DeskAction, type DeskState } from "./lock-desk.ts";

function play(actions: DeskAction[], over: Partial<DeskState> = {}): DeskState {
  return runActions(initialDesk(over), actions);
}

function last(state: DeskState) {
  const line = state.trace[state.trace.length - 1];
  assert.ok(line);
  return line;
}

test("unlocked prevote and precommit install the lock and keep it through the prevote", () => {
  const afterPrevote = play([{ type: "prevote-value", value: "A", validRound: -1, priorQc: false }]);
  assert.equal(fmtLock(afterPrevote), "Nil/−1");
  const state = play([
    { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
    { type: "precommit-value", value: "A", qc: true },
  ]);
  assert.equal(fmtLock(state), "A@0");
  assert.equal(last(state).ok, true);
});

test("different-value prevote is refused while the flag is off", () => {
  const state = play([
    { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
    { type: "precommit-value", value: "A", qc: true },
    { type: "advance-round" },
    { type: "prevote-value", value: "B", validRound: 0, priorQc: true },
  ]);
  assert.equal(fmtLock(state), "A@0");
  assert.equal(last(state).ok, false);
  assert.match(last(state).detail, /Different-value prevote refused/);
});

test("nil prevote plus a current-round QC does not drop a different lock", () => {
  const state = play([
    { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
    { type: "precommit-value", value: "A", qc: true },
    { type: "advance-round" },
    { type: "prevote-nil" },
    { type: "precommit-value", value: "B", qc: true },
  ]);
  assert.equal(fmtLock(state), "A@0");
  assert.equal(last(state).ok, false);
  assert.match(last(state).detail, /does not overwrite a different lock/);
});

test("the nil path stays refused even when the unlock flag is on", () => {
  const state = play([
    { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
    { type: "precommit-value", value: "A", qc: true },
    { type: "set-unlock", enabled: true },
    { type: "advance-round" },
    { type: "prevote-nil" },
    { type: "precommit-value", value: "B", qc: true },
  ]);
  assert.equal(fmtLock(state), "A@0");
  assert.match(last(state).detail, /Nil prevote plus a current-round QC/);
});

test("a proved different-value prevote keeps the old lock until precommit", () => {
  const state = play([
    { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
    { type: "precommit-value", value: "A", qc: true },
    { type: "set-unlock", enabled: true },
    { type: "advance-round" },
    { type: "prevote-value", value: "B", validRound: 0, priorQc: true },
  ]);
  assert.equal(fmtLock(state), "A@0");
  assert.equal(last(state).ok, true);
  const locked = play([
    { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
    { type: "precommit-value", value: "A", qc: true },
    { type: "set-unlock", enabled: true },
    { type: "advance-round" },
    { type: "prevote-value", value: "B", validRound: 0, priorQc: true },
    { type: "precommit-value", value: "B", qc: true },
  ]);
  assert.equal(fmtLock(locked), "B@1");
});

test("flag on without a prior-round proof still refuses the prevote", () => {
  const state = play([
    { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
    { type: "precommit-value", value: "A", qc: true },
    { type: "set-unlock", enabled: true },
    { type: "advance-round" },
    { type: "prevote-value", value: "B", validRound: -1, priorQc: false },
  ]);
  assert.equal(last(state).ok, false);
  assert.match(last(state).detail, /prior-round prevote QC/);
  assert.equal(fmtLock(state), "A@0");
});

test("LockedUnknown refuses every signature", () => {
  const state = applyAction(initialDesk({ lockedVal: "LockedUnknown", quarantine: true }), {
    type: "prevote-value",
    value: "A",
    validRound: -1,
    priorQc: false,
  });
  assert.equal(state.ok, false);
  assert.match(state.detail, /LockedUnknown/);
  assert.equal(state.state.votes.length, 0);
});

test("resume rebuilds the highest non-Nil precommit and fences the next round", () => {
  const state = play([
    { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
    { type: "precommit-value", value: "A", qc: true },
    { type: "advance-round" },
    { type: "prevote-nil" },
    { type: "precommit-nil" },
    { type: "crash" },
    { type: "resume" },
  ]);
  assert.equal(fmtLock(state), "A@0");
  assert.equal(state.round, 2);
  assert.equal(state.fence, 2);
  const replay = applyAction(state, { type: "prevote-value", value: "A", validRound: -1, priorQc: false });
  assert.equal(replay.ok, true);
  const occupied = applyAction({ ...state, round: 0 }, { type: "prevote-value", value: "C", validRound: -1, priorQc: false });
  assert.equal(occupied.ok, false);
  assert.match(occupied.detail, /already holds A/);
});

test("a fresh vote under the resume fence is refused when the slot is empty", () => {
  const fenced = initialDesk({
    lockedVal: "A",
    lockedRnd: 0,
    round: 1,
    rMax: 1,
    fence: 2,
    votes: [],
  });
  const behind = applyAction(fenced, { type: "prevote-value", value: "C", validRound: -1, priorQc: false });
  assert.equal(behind.ok, false);
  assert.match(behind.detail, /resume fence/);
  assert.equal(behind.state.votes.length, 0);
});

test("resume with only a Nil precommit reconstructs Nil", () => {
  const state = play([
    { type: "prevote-nil" },
    { type: "precommit-nil" },
    { type: "crash" },
    { type: "resume" },
  ]);
  assert.equal(fmtLock(state), "Nil/−1");
  assert.equal(last(state).ok, true);
});

test("an open precommit intent quarantines on resume", () => {
  const state = play([
    { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
    { type: "precommit-value", value: "A", qc: true },
    { type: "open-intent" },
    { type: "crash" },
    { type: "resume" },
  ]);
  assert.equal(state.lockedVal, "LockedUnknown");
  assert.equal(state.quarantine, true);
  assert.match(last(state).detail, /no verified outcome/);
});

test("witnesses in the signer's failure domain cannot clear a crash", () => {
  const state = play(
    [
      { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
      { type: "precommit-value", value: "A", qc: true },
      { type: "crash" },
      { type: "resume" },
    ],
    { witnessesIndependent: false },
  );
  assert.equal(state.lockedVal, "LockedUnknown");
  assert.match(last(state).detail, /one host/);
});

test("a repeated prevote retransmits and does not append a second vote", () => {
  const once = play([{ type: "prevote-value", value: "A", validRound: -1, priorQc: false }]);
  const twice = applyAction(once, { type: "prevote-value", value: "A", validRound: -1, priorQc: false });
  assert.equal(twice.ok, true);
  assert.equal(twice.state.votes.length, 1);
  assert.match(twice.detail, /Retransmit only/);
  const clash = applyAction(once, { type: "prevote-value", value: "B", validRound: -1, priorQc: false });
  assert.equal(clash.ok, false);
  assert.equal(clash.state.votes.length, 1);
});

/** Spec checker for the two-stage lock rule. Not a node, not a closed gate. */

export type VoteKind = "PREVOTE" | "PRECOMMIT";

export interface PersistedVote {
  height: number;
  round: number;
  kind: VoteKind;
  value: string;
  priorProofRound: number | null;
}

export interface DeskState {
  height: number;
  round: number;
  lockedVal: string;
  lockedRnd: number;
  quarantine: boolean;
  crashed: boolean;
  unlockEnabled: boolean;
  votes: PersistedVote[];
  openIntent: boolean;
  witnessQuorum: number;
  witnessAgrees: boolean;
  witnessesIndependent: boolean;
  checkpointThroughParent: boolean;
  rMax: number;
  fence: number | null;
  trace: TraceLine[];
}

export interface TraceLine {
  ok: boolean;
  action: string;
  detail: string;
}

export type DeskAction =
  | { type: "prevote-nil" }
  | { type: "prevote-value"; value: string; validRound: number; priorQc: boolean }
  | { type: "precommit-nil" }
  | { type: "precommit-value"; value: string; qc: boolean }
  | { type: "advance-round" }
  | { type: "crash" }
  | { type: "open-intent" }
  | { type: "resume" }
  | { type: "set-unlock"; enabled: boolean }
  | {
      type: "set-witness";
      quorum: number;
      agrees: boolean;
      independent: boolean;
    };

export interface StepResult {
  state: DeskState;
  ok: boolean;
  detail: string;
}

const NIL = "Nil";
const UNKNOWN = "LockedUnknown";

export function initialDesk(over: Partial<DeskState> = {}): DeskState {
  return {
    height: 1,
    round: 0,
    lockedVal: NIL,
    lockedRnd: -1,
    quarantine: false,
    crashed: false,
    unlockEnabled: false,
    votes: [],
    openIntent: false,
    witnessQuorum: 4,
    witnessAgrees: true,
    witnessesIndependent: true,
    checkpointThroughParent: true,
    rMax: -1,
    fence: null,
    trace: [],
    ...over,
  };
}

export function applyAction(state: DeskState, action: DeskAction): StepResult {
  const result = reduce(state, action);
  const line: TraceLine = {
    ok: result.ok,
    action: actionLabel(action),
    detail: result.detail,
  };
  return {
    ...result,
    state: { ...result.state, trace: [...state.trace, line].slice(-40) },
  };
}

export function runActions(state: DeskState, actions: DeskAction[]): DeskState {
  return actions.reduce((s, a) => applyAction(s, a).state, state);
}

function reduce(state: DeskState, action: DeskAction): StepResult {
  switch (action.type) {
    case "set-unlock":
      return ok(state, { ...state, unlockEnabled: action.enabled }, action.enabled
        ? "Different-value prevote enabled. A Nil prevote still cannot drop a different lock."
        : "Different-value unlock disabled.");
    case "set-witness":
      return ok(state, {
        ...state,
        witnessQuorum: action.quorum,
        witnessAgrees: action.agrees,
        witnessesIndependent: action.independent,
      }, "Witness inputs updated. They are assumptions, not verified signatures.");
    case "advance-round":
      if (blocked(state)) return refuse(state, blocked(state)!);
      return ok(state, { ...state, round: state.round + 1 }, `Round is now ${state.round + 1}. Lock unchanged.`);
    case "crash":
      return ok(state, { ...state, crashed: true }, "Process stopped. Durable votes kept. Signing refused until resume.");
    case "open-intent":
      return ok(state, { ...state, openIntent: true }, "Precommit intent logged with no verified outcome.");
    case "prevote-nil":
      return prevote(state, NIL, -1, false);
    case "prevote-value":
      return prevote(state, action.value, action.validRound, action.priorQc);
    case "precommit-nil":
      return precommitNil(state);
    case "precommit-value":
      return precommitValue(state, action.value, action.qc);
    case "resume":
      return resume(state);
    default:
      return refuse(state, "Unknown action.");
  }
}

function prevote(state: DeskState, value: string, validRound: number, priorQc: boolean): StepResult {
  const gate = admit(state, "PREVOTE", value);
  if (gate.kind !== "fresh") return gate.kind === "retransmit" ? ok(state, state, gate.detail) : refuse(state, gate.detail);
  if (value !== NIL && !isConcrete(value)) return refuse(state, "Prevote value must be a concrete block id or Nil.");

  let priorProofRound: number | null = null;
  if (value !== NIL && state.lockedVal !== NIL && state.lockedVal !== value) {
    if (!state.unlockEnabled) {
      return refuse(state, `Different-value prevote refused. Locked on ${state.lockedVal}@${state.lockedRnd}. Flag is off, so the old lock stays.`);
    }
    if (!(validRound >= 0 && state.lockedRnd <= validRound && validRound < state.round && priorQc)) {
      return refuse(state, "Different-value prevote needs a prior-round prevote QC with r_l ≤ r_v < r.");
    }
    priorProofRound = validRound;
  } else if (value !== NIL && state.lockedVal === NIL && state.lockedRnd !== -1) {
    return refuse(state, "Lock pair is inconsistent (Nil value with a non-negative round).");
  }

  const vote: PersistedVote = {
    height: state.height,
    round: state.round,
    kind: "PREVOTE",
    value,
    priorProofRound,
  };
  return ok(state, persist(state, vote), value === NIL
    ? `Prevoted Nil in round ${state.round}. Lock stays ${fmtLock(state)}.`
    : priorProofRound === null
      ? `Prevoted ${value} in round ${state.round}. Lock stays ${fmtLock(state)}.`
      : `Prevoted ${value} on a prior QC at round ${priorProofRound}. Lock stays ${fmtLock(state)} until a current-round precommit QC.`);
}

function precommitNil(state: DeskState): StepResult {
  const gate = admit(state, "PRECOMMIT", NIL);
  if (gate.kind !== "fresh") return gate.kind === "retransmit" ? ok(state, state, gate.detail) : refuse(state, gate.detail);
  const vote: PersistedVote = {
    height: state.height,
    round: state.round,
    kind: "PRECOMMIT",
    value: NIL,
    priorProofRound: null,
  };
  return ok(state, persist(state, vote), `Precommitted Nil in round ${state.round}. Lock stays ${fmtLock(state)}.`);
}

function precommitValue(state: DeskState, value: string, qc: boolean): StepResult {
  const gate = admit(state, "PRECOMMIT", value);
  if (gate.kind !== "fresh") return gate.kind === "retransmit" ? ok(state, state, gate.detail) : refuse(state, gate.detail);
  if (!isConcrete(value)) return refuse(state, "A non-Nil precommit needs a concrete value.");
  if (!qc) return refuse(state, "No current-round prevote QC for this value.");
  if (!(state.round > state.lockedRnd)) {
    return refuse(state, `Precommit round ${state.round} does not strictly advance lock round ${state.lockedRnd}.`);
  }
  const own = slot(state, state.round, "PREVOTE");
  if (!own || (own.value !== NIL && own.value !== value)) {
    return refuse(state, "Own prevote for this round must be Nil or this value, and must already be persisted.");
  }

  const sameOrOpen =
    (state.lockedVal === NIL && state.lockedRnd === -1) ||
    (state.lockedVal === value && state.lockedRnd >= 0);

  if (!sameOrOpen) {
    if (state.lockedVal === UNKNOWN) return refuse(state, "LockedUnknown cannot install a lock.");
    if (!state.unlockEnabled) {
      return refuse(state, `Refused. Locked on ${state.lockedVal}, own prevote is ${own.value}. A current-round QC does not overwrite a different lock while unlock is disabled.`);
    }
    if (own.value === NIL) {
      return refuse(state, "Refused. A Nil prevote plus a current-round QC does not authorize abandoning a different lock.");
    }
    const proof = own.priorProofRound;
    if (proof === null || !(state.lockedRnd <= proof && proof < state.round)) {
      return refuse(state, "Refused. The stored prevote has no prior-round proof satisfying r_l ≤ r_v < r.");
    }
  }

  const vote: PersistedVote = {
    height: state.height,
    round: state.round,
    kind: "PRECOMMIT",
    value,
    priorProofRound: null,
  };
  const next = persist(state, vote);
  next.lockedVal = value;
  next.lockedRnd = state.round;
  next.openIntent = false;
  return ok(state, next, `Locked ${value}@${state.round} in one step with the precommit. Broadcast only after that commit.`);
}

function resume(state: DeskState): StepResult {
  if (!state.checkpointThroughParent) {
    return quarantine(state, "Parent checkpoint chain does not verify. Quarantine.");
  }
  if (state.witnessQuorum < 3 || !state.witnessAgrees) {
    return quarantine(state, "Fewer than 3 agreeing witness watermarks. Quarantine.");
  }
  if (!state.witnessesIndependent) {
    return quarantine(state, "Witnesses share the signer's failure domain. Three receipts on one host do not prove the log was not rolled back. Quarantine.");
  }
  if (state.openIntent) {
    return quarantine(state, "A precommit intent has no verified outcome. Quarantine.");
  }
  if (state.lockedVal === UNKNOWN) {
    return quarantine(state, "Entered LockedUnknown. Resume will not clear it.");
  }

  const nonNil = state.votes
    .filter((v) => v.kind === "PRECOMMIT" && v.height === state.height && v.value !== NIL)
    .sort((a, b) => a.round - b.round);
  const top = nonNil[nonNil.length - 1];
  const lockedVal = top ? top.value : NIL;
  const lockedRnd = top ? top.round : -1;
  const fence = state.rMax + 1;
  const next: DeskState = {
    ...state,
    crashed: false,
    quarantine: false,
    lockedVal,
    lockedRnd,
    round: fence,
    fence,
  };
  return ok(
    state,
    next,
    top
      ? `Reconstructed ${lockedVal}@${lockedRnd} from the highest verified non-Nil precommit. Fresh votes only at round ≥ ${fence}.`
      : `No verified non-Nil precommit. Reconstructed Nil/−1. Fresh votes only at round ≥ ${fence}.`,
  );
}

function admit(
  state: DeskState,
  kind: VoteKind,
  value: string,
): { kind: "fresh" } | { kind: "retransmit"; detail: string } | { kind: "refuse"; detail: string } {
  if (state.quarantine || state.lockedVal === UNKNOWN) {
    return { kind: "refuse", detail: "Signing refused. LockedUnknown quarantine holds." };
  }
  if (state.crashed) {
    return { kind: "refuse", detail: "Signing refused while crashed. Resume first, or stay stopped." };
  }
  if (state.witnessQuorum < 3) {
    return { kind: "refuse", detail: "Fewer than 3 witness receipts. Nothing is persisted and nothing is broadcast." };
  }
  const existing = slot(state, state.round, kind);
  if (existing) {
    return existing.value === value
      ? { kind: "retransmit", detail: `Retransmit only. Round ${state.round} ${kind} stays ${existing.value}. No second vote.` }
      : { kind: "refuse", detail: `Round ${state.round} ${kind} already holds ${existing.value}. A different vote in that slot is refused.` };
  }
  if (state.fence !== null && state.round < state.fence) {
    return { kind: "refuse", detail: `Fresh vote refused below the resume fence (round ≥ ${state.fence}).` };
  }
  if (state.round < state.rMax) {
    return { kind: "refuse", detail: `Fresh vote refused in round ${state.round}. Highest touched round is ${state.rMax}.` };
  }
  return { kind: "fresh" };
}

function persist(state: DeskState, vote: PersistedVote): DeskState {
  return {
    ...state,
    votes: [...state.votes, vote],
    rMax: Math.max(state.rMax, vote.round),
  };
}

function slot(state: DeskState, round: number, kind: VoteKind): PersistedVote | undefined {
  return state.votes.find((v) => v.height === state.height && v.round === round && v.kind === kind);
}

function blocked(state: DeskState): string | null {
  if (state.quarantine || state.lockedVal === UNKNOWN) return "Quarantine holds. No round advance.";
  if (state.crashed) return "Crashed. No round advance until a successful resume.";
  return null;
}

function quarantine(state: DeskState, detail: string): StepResult {
  return refuse(state, detail, {
    ...state,
    crashed: false,
    quarantine: true,
    lockedVal: UNKNOWN,
    lockedRnd: -1,
  });
}

function ok(prior: DeskState, next: DeskState, detail: string): StepResult {
  return { state: next, ok: true, detail };
}

function refuse(prior: DeskState, detail: string, next: DeskState = prior): StepResult {
  return { state: next, ok: false, detail };
}

function isConcrete(value: string): boolean {
  return value !== NIL && value !== UNKNOWN && value.trim().length > 0;
}

export function fmtLock(state: DeskState): string {
  if (state.lockedVal === NIL) return "Nil/−1";
  if (state.lockedVal === UNKNOWN) return "LockedUnknown";
  return `${state.lockedVal}@${state.lockedRnd}`;
}

function actionLabel(action: DeskAction): string {
  switch (action.type) {
    case "prevote-nil":
      return "Prevote Nil";
    case "prevote-value":
      return `Prevote ${action.value}`;
    case "precommit-nil":
      return "Precommit Nil";
    case "precommit-value":
      return `Precommit ${action.value}`;
    case "advance-round":
      return "Advance round";
    case "crash":
      return "Crash";
    case "open-intent":
      return "Open intent";
    case "resume":
      return "Resume";
    case "set-unlock":
      return action.enabled ? "Enable unlock flag" : "Disable unlock flag";
    case "set-witness":
      return "Set witness inputs";
  }
}

import { createFileRoute } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import {
  applyAction,
  fmtLock,
  initialDesk,
  runActions,
  type DeskAction,
  type DeskState,
} from "@/lib/lock-desk";
import { scanCrossRound, scanHonestBreak, scanProductQuorum } from "@/lib/quorum-scan";

export const Route = createFileRoute("/")({ component: Home });

const CASES: { id: string; title: string; note: string; actions: DeskAction[]; over?: Partial<DeskState> }[] = [
  {
    id: "install",
    title: "Install a lock",
    note: "Unlocked. Prevote A, then a current-round prevote QC, then precommit A.",
    actions: [
      { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
      { type: "precommit-value", value: "A", qc: true },
    ],
  },
  {
    id: "diff",
    title: "Different value",
    note: "Locked on A. A prevote for B is refused. The lock does not move.",
    actions: [
      { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
      { type: "precommit-value", value: "A", qc: true },
      { type: "advance-round" },
      { type: "prevote-value", value: "B", validRound: 0, priorQc: true },
    ],
  },
  {
    id: "nil",
    title: "Nil backdoor",
    note: "Locked on A, prevote Nil, then a QC for B. Still locked on A.",
    actions: [
      { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
      { type: "precommit-value", value: "A", qc: true },
      { type: "advance-round" },
      { type: "prevote-nil" },
      { type: "precommit-value", value: "B", qc: true },
    ],
  },
  {
    id: "nil-on",
    title: "Nil, flag on",
    note: "The unlock flag does not make a Nil prevote into a proof.",
    actions: [
      { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
      { type: "precommit-value", value: "A", qc: true },
      { type: "set-unlock", enabled: true },
      { type: "advance-round" },
      { type: "prevote-nil" },
      { type: "precommit-value", value: "B", qc: true },
    ],
  },
  {
    id: "proof",
    title: "Prior-round proof",
    note: "Flag on. Prevote B on a QC from round 0. The old lock stays until precommit.",
    actions: [
      { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
      { type: "precommit-value", value: "A", qc: true },
      { type: "set-unlock", enabled: true },
      { type: "advance-round" },
      { type: "prevote-value", value: "B", validRound: 0, priorQc: true },
      { type: "precommit-value", value: "B", qc: true },
    ],
  },
  {
    id: "resume",
    title: "Resume the precommit",
    note: "Highest non-Nil precommit is A@0. Fresh votes start at the next round.",
    actions: [
      { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
      { type: "precommit-value", value: "A", qc: true },
      { type: "advance-round" },
      { type: "prevote-nil" },
      { type: "precommit-nil" },
      { type: "crash" },
      { type: "resume" },
    ],
  },
  {
    id: "nil-resume",
    title: "Resume to Nil",
    note: "Only a Nil precommit. Reconstruction is Nil/−1, not a wiped value.",
    actions: [
      { type: "prevote-nil" },
      { type: "precommit-nil" },
      { type: "crash" },
      { type: "resume" },
    ],
  },
  {
    id: "intent",
    title: "Open intent",
    note: "An intent with no outcome quarantines. Resume does not invent a lock.",
    actions: [
      { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
      { type: "precommit-value", value: "A", qc: true },
      { type: "open-intent" },
      { type: "crash" },
      { type: "resume" },
    ],
  },
  {
    id: "host",
    title: "Same-host witnesses",
    note: "Three receipts on the signer's host are not an anti-rollback root.",
    over: { witnessesIndependent: false },
    actions: [
      { type: "prevote-value", value: "A", validRound: -1, priorQc: false },
      { type: "precommit-value", value: "A", qc: true },
      { type: "crash" },
      { type: "resume" },
    ],
  },
];

function Home() {
  const [desk, setDesk] = useState<DeskState>(() => runActions(initialDesk(CASES[0].over), CASES[0].actions));
  const [value, setValue] = useState("A");
  const [caseId, setCaseId] = useState(CASES[0].id);
  const active = useMemo(() => CASES.find((c) => c.id === caseId) ?? CASES[0], [caseId]);
  const quorum = useMemo(() => scanProductQuorum(4, 4), []);
  const later = useMemo(() => scanCrossRound(4, 4), []);
  const breaks = useMemo(() => scanHonestBreak(4, 4), []);

  function step(action: DeskAction) {
    setDesk((s) => applyAction(s, action).state);
  }

  function loadCase(id: string) {
    const chosen = CASES.find((c) => c.id === id) ?? CASES[0];
    setCaseId(id);
    setDesk(runActions(initialDesk(chosen.over), chosen.actions));
  }

  const plate = [
    ["Height", String(desk.height)],
    ["Round", String(desk.round)],
    ["Lock", fmtLock(desk)],
    ["Fence", desk.fence === null ? "none" : `≥ ${desk.fence}`],
    ["Unlock", desk.unlockEnabled ? "on" : "off"],
    ["Status", desk.quarantine ? "quarantine" : desk.crashed ? "crashed" : "live"],
  ];

  return (
    <main className="mx-auto min-h-screen w-full max-w-5xl px-4 py-6 sm:px-6">
      <header className="mb-6 flex flex-col gap-2">
        <p className="font-mono text-xs tracking-widest text-accent uppercase">P2 · P4 spec checker</p>
        <h1 className="text-3xl leading-tight font-medium text-fg">Lock desk</h1>
        <p className="max-w-2xl text-base leading-relaxed text-muted">
          The ledger is not shown broken while every honest key signs one value and keeps its lock.
          One honest key signing both values splits {breaks.oneKeyPairs.toLocaleString()} of the {breaks.pairs.toLocaleString()} in-bound quorums.
          That is the margin. P2 stays open.
        </p>
      </header>

      <section className="mb-5 grid gap-2 sm:grid-cols-2" aria-label="Quorum scan">
        <div className="rounded-card border border-line bg-surface px-4 py-3">
          <div className="font-mono text-xs text-muted">Inside bound</div>
          <div className="mt-1 text-lg text-fg">{quorum.boundConflicts} splits</div>
          <p className="mt-1 text-sm leading-relaxed text-muted">
            {quorum.boundPairs.toLocaleString()} quorum pairs across {quorum.boundSets} Byzantine sets.
            f = {quorum.fw} per axis, quorum = {quorum.qw}.
          </p>
        </div>
        <div className="rounded-card border border-line bg-surface px-4 py-3">
          <div className="font-mono text-xs text-muted">Outside bound</div>
          <div className="mt-1 text-lg text-fg">{quorum.brokenConflicts.toLocaleString()} splits</div>
          <p className="mt-1 text-sm leading-relaxed text-muted">
            {quorum.brokenSets} Byzantine sets, including two keys on both axes. That fork is expected.
          </p>
        </div>
        <div className="rounded-card border border-line bg-surface px-4 py-3">
          <div className="font-mono text-xs text-muted">Later rounds, lock held</div>
          <div className="mt-1 text-lg text-fg">{later.boundLaterConflicts} splits</div>
          <p className="mt-1 text-sm leading-relaxed text-muted">
            {later.boundLaterPairs.toLocaleString()} precommit quorums. The other value never gets a quorum afterward.
            If the lock is dropped, all {later.unsafeLaterConflicts.toLocaleString()} split.
          </p>
        </div>
        <div className="rounded-card border border-line bg-surface px-4 py-3">
          <div className="font-mono text-xs text-muted">One honest key signs both</div>
          <div className="mt-1 text-lg text-fg">{breaks.oneKeyPairs.toLocaleString()} splits</div>
          <p className="mt-1 text-sm leading-relaxed text-muted">
            Two keys split {breaks.twoKeyPairs.toLocaleString()} more. {breaks.heldPairs.toLocaleString()} stay unsplit.
            A wrong resume of one lock is the same count.
          </p>
        </div>
      </section>

      <section className="mb-5" aria-label="Cases">
        <div className="flex gap-2 overflow-x-auto pb-2">
          {CASES.map((c) => (
            <button
              key={c.id}
              type="button"
              onClick={() => loadCase(c.id)}
              className={
                "min-h-11 shrink-0 rounded-full border px-4 font-mono text-xs " +
                (c.id === caseId
                  ? "border-accent bg-accent text-bg"
                  : "border-line bg-surface text-fg")
              }
            >
              {c.title}
            </button>
          ))}
        </div>
        <p className="mt-2 text-sm leading-relaxed text-muted">{active.note}</p>
      </section>

      <section className="mb-5 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6" aria-label="Signer state">
        {plate.map(([label, val]) => (
          <div key={label} className="rounded-card border border-line bg-surface px-3 py-3">
            <div className="font-mono text-xs text-muted">{label}</div>
            <div className="mt-1 text-lg leading-tight text-fg">{val}</div>
          </div>
        ))}
      </section>

      <section className="mb-5 rounded-card border border-line bg-surface p-4" aria-label="Manual steps">
        <div className="mb-3 flex flex-wrap items-end gap-3">
          <label className="flex flex-col gap-1 font-mono text-xs text-muted">
            Value
            <input
              value={value}
              onChange={(e) => setValue(e.target.value.trim() || "A")}
              className="min-h-11 w-24 rounded-md border border-line bg-bg px-3 font-mono text-base text-fg"
            />
          </label>
          <button type="button" className="min-h-11 rounded-md bg-accent px-4 text-sm text-bg" onClick={() => step({ type: "prevote-value", value, validRound: -1, priorQc: false })}>
            Prevote {value}
          </button>
          <button type="button" className="min-h-11 rounded-md border border-line bg-raised px-4 text-sm text-fg" onClick={() => step({ type: "precommit-value", value, qc: true })}>
            Precommit {value}
          </button>
          <button type="button" className="min-h-11 rounded-md border border-line bg-raised px-4 text-sm text-fg" onClick={() => step({ type: "prevote-nil" })}>
            Prevote Nil
          </button>
          <button type="button" className="min-h-11 rounded-md border border-line bg-raised px-4 text-sm text-fg" onClick={() => step({ type: "advance-round" })}>
            Next round
          </button>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="min-h-11 rounded-md border border-line px-4 text-sm text-fg" onClick={() => step({ type: "set-unlock", enabled: !desk.unlockEnabled })}>
            {desk.unlockEnabled ? "Disable unlock flag" : "Enable unlock flag"}
          </button>
          <button type="button" className="min-h-11 rounded-md border border-line px-4 text-sm text-fg" onClick={() => step({ type: "crash" })}>
            Crash
          </button>
          <button type="button" className="min-h-11 rounded-md border border-line px-4 text-sm text-fg" onClick={() => step({ type: "open-intent" })}>
            Log open intent
          </button>
          <button type="button" className="min-h-11 rounded-md border border-line px-4 text-sm text-fg" onClick={() => step({ type: "resume" })}>
            Resume
          </button>
          <button type="button" className="min-h-11 rounded-md border border-line px-4 text-sm text-muted" onClick={() => setDesk(initialDesk())}>
            Reset
          </button>
        </div>
        <p className="mt-3 font-mono text-xs leading-relaxed text-muted">
          Proposal signatures and product-quorum certificates are inputs you assert by pressing the
          button. This desk does not check them. Witnesses start independent and 4-of-4; the same-host
          case turns that off.
        </p>
      </section>

      <section aria-label="Decision tape" className="rounded-card border border-line bg-bg">
        <div className="border-b border-line px-4 py-3 font-mono text-xs tracking-widest text-muted uppercase">
          Decision tape
        </div>
        {desk.trace.length === 0 ? (
          <p className="px-4 py-6 text-sm text-muted">No step yet. Load a case, or sign from a blank desk.</p>
        ) : (
          <ol className="divide-y divide-line">
            {desk.trace.map((line, i) => (
              <li key={`${i}-${line.action}`} className="grid gap-1 px-4 py-3 sm:grid-cols-[9rem_1fr]">
                <div className="font-mono text-xs text-accent">{line.ok ? "ACCEPT" : "REFUSE"} · {line.action}</div>
                <p className="text-sm leading-relaxed text-fg">{line.detail}</p>
              </li>
            ))}
          </ol>
        )}
      </section>
    </main>
  );
}

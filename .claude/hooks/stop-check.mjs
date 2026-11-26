#!/usr/bin/env node
// Stop hook: the finish gate. Before Claude ends a turn it checks the real
// diff (committed and uncommitted, since the merge base with origin's default
// branch), so edits made through Bash cannot slip past:
//   1. Protected checks (tests, verification suites) that existed at the base
//      must be unchanged, or match content written by an approved Edit/Write.
//   2. With an active .claude/contract.json: it must be valid, and every
//      changed file must match its files_to_change.
//   3. The contract's `checks` (default `npm run check`) must pass when app
//      files changed. A passing tree is fingerprinted so it is not re-checked.
//   4. Without a contract, at most one file may have changed since the session
//      started (session-start records the starting commit).
// Exit 2 keeps Claude working and sends the problems back. After MAX_BLOCKS
// consecutive blocks (retry cap), as soon as the same failure repeats (stall
// exit), or once the contract's budget_output_tokens is spent (budget exit), it
// lets Claude stop and warns the user instead, so an unfixable problem cannot
// loop forever. Every stop appends a trace line with the turn's token usage.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  CONTRACT_FILE,
  DEFAULT_CHECKS,
  STATE_FILE,
  TRACE_FILE,
  baseCommit,
  changedFiles,
  git,
  globToRegExp,
  hashFile,
  isProtectedCheck,
  loadApprovals,
  loadContract,
  projectDir,
  readMemo,
  readPayload,
  sessionMemoFile,
  tail,
  trace,
  usageDelta,
  usageFromTranscript,
} from "./lib.mjs";

export const MAX_BLOCKS = 3;

/** Failure identity for the stall exit: line numbers, timings and counts do not make a new failure. */
export function failureFingerprint(report) {
  return createHash("sha256").update(report.replace(/\d+/g, "#")).digest("hex").slice(0, 16);
}
const EXEMPT = new Set([CONTRACT_FILE, STATE_FILE]);

/** True if a project-relative path affects `npm run check`. */
export function affectsCheck(rel) {
  return (
    /^(src|public|scripts|\.claude\/hooks)\//.test(rel) ||
    /^(package(-lock)?\.json|vite\.config\.ts|tsconfig\.json|eslint\.config\.mjs)$/.test(rel)
  );
}

/** Protected checks changed outside an approved Edit/Write. */
export function tamperProblems(root, changes, approvals, base = "<base>") {
  const problems = [];
  for (const { status, path: rel } of changes) {
    if (status === "A" || !isProtectedCheck(rel)) continue;
    const hash = hashFile(path.join(root, rel));
    if (hash === null || approvals[rel] !== hash) {
      problems.push(
        `${rel} was ${hash === null ? "deleted" : "modified"} outside an approved Edit/Write ` +
          `(for example with sed or a script). Restore it (git checkout ${base} -- ${rel}) ` +
          `or ask the user to approve the change through the Edit tool.`,
      );
    }
  }
  return problems;
}

/**
 * Without a contract, more than one file changed since the session started (committed or
 * not) is a multi-file task done without a finish line (CLAUDE.md, Task contract).
 */
export function missingContractProblem(root, startHead) {
  const changed = changedFiles(root, startHead)
    .filter((c) => c.path !== TRACE_FILE && !EXEMPT.has(c.path))
    .map((c) => c.path)
    .sort();
  if (changed.length <= 1) return null;
  const shown = changed.slice(0, 5).join(", ") + (changed.length > 5 ? `, and ${changed.length - 5} more` : "");
  return (
    `${changed.length} files changed in this session (${shown}) and there is no ${CONTRACT_FILE}: ` +
    `a task that changes more than one file needs one first. Copy .claude/contract.template.json ` +
    `to ${CONTRACT_FILE} and fill it in (CLAUDE.md, Task contract).`
  );
}

/** Output tokens of the whole session, summed over models. */
export function sessionOutputTokens(usage) {
  return Object.values(usage).reduce((s, t) => s + (t.output ?? 0), 0);
}

/** Changed files that the contract's files_to_change does not cover. */
export function scopeProblems(changes, contract) {
  const allowed = contract.files_to_change.map(globToRegExp);
  return changes
    .filter(({ path: rel }) => !EXEMPT.has(rel) && !allowed.some((re) => re.test(rel)))
    .map(({ path: rel }) => `${rel} changed but is not in ${CONTRACT_FILE} files_to_change`);
}

function fingerprint(root, changes, commands) {
  const h = createHash("sha256");
  h.update(JSON.stringify(commands));
  for (const { path: rel } of [...changes].sort((a, b) => a.path.localeCompare(b.path))) {
    const abs = path.join(root, rel);
    h.update(`\0${rel}\0`);
    h.update(existsSync(abs) ? readFileSync(abs) : "<deleted>");
  }
  return h.digest("hex");
}

/** Run commands in order until one fails. Returns {ran, failed: {command, output} | null}. */
function runCommands(root, commands) {
  const ran = [];
  for (const command of commands) {
    ran.push(command);
    const r = spawnSync(command, { cwd: root, encoding: "utf8", shell: true });
    if (r.status !== 0) {
      const out = `${r.stdout ?? ""}${r.stderr ?? ""}${r.error ? String(r.error) : ""}`;
      return { ran, failed: { command, output: tail(out) } };
    }
  }
  return { ran, failed: null };
}

function main() {
  const started = Date.now();
  const payload = readPayload();
  const root = projectDir(payload);
  const memoFile = sessionMemoFile(payload);
  // Shared with session-start (startHead); never committed.
  const memo = { green: null, blocks: 0, usage: {}, ...readMemo(memoFile) };

  const usage = payload.transcript_path ? usageFromTranscript(payload.transcript_path) : {};
  const record = { tokens_turn: usageDelta(usage, memo.usage), tokens_session: usage };
  const save = (fields) => writeFileSync(memoFile, JSON.stringify({ ...memo, usage, ...fields }));

  // The trace log is written by the hooks themselves; it is never part of the work.
  const base = baseCommit(root);
  const changes = changedFiles(root, base).filter((c) => c.path !== TRACE_FILE);
  const problems = tamperProblems(root, changes, loadApprovals(root), base?.slice(0, 12));
  const contract = loadContract(root);
  if (contract?.problems) problems.push(...contract.problems.map((p) => `${CONTRACT_FILE}: ${p}`));
  if (contract?.doc) {
    // Scope is measured from where the task started (contract.base), not from the
    // branch's merge base, so earlier work on a long-lived branch is not flagged.
    const taskBase = contract.doc.base;
    if (taskBase && git(root, ["cat-file", "-e", `${taskBase}^{commit}`]) === null) {
      problems.push(`${CONTRACT_FILE}: base ${taskBase} is not a commit in this repository`);
    } else {
      const scoped = taskBase
        ? changedFiles(root, taskBase).filter((c) => c.path !== TRACE_FILE)
        : changes;
      problems.push(...scopeProblems(scoped, contract.doc));
    }
  } else if (contract === null && memo.startHead) {
    const missing = missingContractProblem(root, memo.startHead);
    if (missing) {
      problems.push(missing);
      record.missing_contract = true;
    }
  }

  const commands = contract?.doc?.checks ?? DEFAULT_CHECKS;
  const needsChecks = contract?.doc
    ? changes.some((c) => !EXEMPT.has(c.path))
    : changes.some((c) => affectsCheck(c.path));
  const print = fingerprint(root, changes, commands);
  let failed = null;
  record.checks_run = [];
  record.checks_cached = needsChecks && memo.green === print;
  if (needsChecks && !record.checks_cached) {
    const result = runCommands(root, commands);
    record.checks_run = result.ran;
    failed = result.failed;
    if (!failed) memo.green = print;
  }
  record.problems = problems.length + (failed ? 1 : 0);
  const budget = contract?.doc?.budget_output_tokens;
  const spent = sessionOutputTokens(usage);
  const overBudget = budget !== undefined && spent > budget;
  if (overBudget) record.over_budget = true;

  if (!problems.length && !failed) {
    save({ blocks: 0, lastFailure: null });
    trace(root, payload, { ...record, ok: true, ms: Date.now() - started });
    if (overBudget) {
      process.stdout.write(
        JSON.stringify({
          systemMessage: `Green, but this task is over its token budget (${spent} > ${budget} output tokens in this session).`,
        }) + "\n",
      );
    }
    return;
  }

  const blocks = memo.blocks + 1;
  const report = [
    ...problems.map((p) => `- ${p}`),
    ...(failed ? [`- \`${failed.command}\` fails:\n${failed.output}`] : []),
  ].join("\n");
  const failure = failureFingerprint(report);
  if (overBudget && memo.blocks > 0) {
    // Budget exit: the contract's token budget is spent, so more attempts cost more than they
    // are worth. Hand over to a human rather than block again. Only after at least one block:
    // the agent writes the contract, so a budget must never let a red stop through unseen.
    save({ blocks: 0, lastFailure: null });
    trace(root, payload, { ...record, ok: false, blocks, ms: Date.now() - started });
    process.stdout.write(
      JSON.stringify({
        systemMessage: `Finish gate: the token budget is spent (${spent} > ${budget} output tokens in this session), so it stops blocking and hands over. Not green:\n${report}`,
      }) + "\n",
    );
    return;
  }
  if (memo.blocks > 0 && memo.lastFailure === failure) {
    // Stall exit: another attempt at the same failure will not change it.
    save({ blocks: 0, lastFailure: null });
    trace(root, payload, { ...record, ok: false, stalled: true, blocks, ms: Date.now() - started });
    process.stdout.write(
      JSON.stringify({
        systemMessage: `Finish gate stalled: the same failure twice, so another attempt will not help. Needs a human. Not green:\n${report}`,
      }) + "\n",
    );
    return;
  }
  trace(root, payload, { ...record, ok: false, blocks, ms: Date.now() - started });
  if (blocks > MAX_BLOCKS) {
    save({ blocks: 0, lastFailure: null });
    process.stdout.write(
      JSON.stringify({
        systemMessage: `Finish gate still failing after ${MAX_BLOCKS} attempts; stopping anyway. Not green:\n${report}`,
      }) + "\n",
    );
    return;
  }
  save({ blocks, lastFailure: failure });
  process.stderr.write(
    `Finish gate failed (attempt ${blocks}/${MAX_BLOCKS}). Fix the cause, or tell the user why it cannot be fixed.\n${report}\n`,
  );
  process.exit(2);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();

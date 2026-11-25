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
// Exit 2 keeps Claude working and sends the problems back. After MAX_BLOCKS
// consecutive blocks (budget exit), or as soon as the same failure repeats
// (stall exit), it lets Claude stop and warns the user instead, so an unfixable
// problem cannot loop forever. Every stop appends a trace line with
// the turn's token usage.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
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
  readPayload,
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

function loadMemo(file) {
  try {
    return { green: null, blocks: 0, usage: {}, ...JSON.parse(readFileSync(file, "utf8")) };
  } catch {
    return { green: null, blocks: 0, usage: {} };
  }
}

function main() {
  const started = Date.now();
  const payload = readPayload();
  const root = projectDir(payload);
  const dir = path.join(os.tmpdir(), "claude-stop-check");
  mkdirSync(dir, { recursive: true });
  const session = String(payload.session_id ?? "default").replace(/[^\w-]/g, "_");
  const memoFile = path.join(dir, `${session}.json`);
  const memo = loadMemo(memoFile);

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

  if (!problems.length && !failed) {
    save({ blocks: 0, lastFailure: null });
    trace(root, payload, { ...record, ok: true, ms: Date.now() - started });
    return;
  }

  const blocks = memo.blocks + 1;
  const report = [
    ...problems.map((p) => `- ${p}`),
    ...(failed ? [`- \`${failed.command}\` fails:\n${failed.output}`] : []),
  ].join("\n");
  const failure = failureFingerprint(report);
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

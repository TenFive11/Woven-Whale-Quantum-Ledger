#!/usr/bin/env node
// SessionStart hook: print .claude/state.json (decisions, rejected approaches,
// open risks, next steps) so it is in context after startup, resume, /clear
// and compaction, plus the active task contract if there is one. Plain stdout
// from SessionStart is added to Claude's context. It also records the commit the
// session started from (first start only), for the finish gate.
import { readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  CONTRACT_FILE,
  STATE_FILE,
  git,
  loadContract,
  projectDir,
  readPayload,
  recordSessionStart,
  trace,
  validateState,
} from "./lib.mjs";

const SECTIONS = [
  ["decisions", "Decisions"],
  ["rejected", "Rejected (do not retry without new evidence)"],
  ["open_risks", "Open risks"],
  ["next", "Next"],
];

/** Render a validated state document as compact text. */
export function renderState(doc) {
  const lines = [`Project state (.claude/state.json, updated ${doc.updated}):`];
  for (const [key, title] of SECTIONS) {
    if (doc[key].length === 0) continue;
    lines.push(`${title}:`, ...doc[key].map((item) => `- ${item}`));
  }
  return lines.join("\n");
}

function main() {
  const payload = readPayload();
  const root = projectDir(payload);
  const file = path.join(root, STATE_FILE);
  let text;
  try {
    const doc = JSON.parse(readFileSync(file, "utf8"));
    const problems = validateState(doc);
    text = problems.length
      ? `WARNING: .claude/state.json is invalid (${problems.join("; ")}). Fix it before relying on it.`
      : renderState(doc);
  } catch (err) {
    text = `WARNING: cannot read .claude/state.json: ${err.message}`;
  }
  const contract = loadContract(root);
  if (contract?.doc) {
    text += `\nActive contract (${CONTRACT_FILE}): ${contract.doc.goal}`;
    text += `\nDone when:\n${contract.doc.done_when.map((d) => `- ${d}`).join("\n")}`;
  } else if (contract?.problems) {
    text += `\nWARNING: ${CONTRACT_FILE} is invalid (${contract.problems.join("; ")}).`;
  }
  const branch = git(root, ["branch", "--show-current"]);
  if (branch) text += `\nCurrent branch: ${branch}`;
  // The finish gate requires a contract once this session has changed more than one file.
  const startHead = recordSessionStart(root, payload);
  trace(root, payload, {
    source: payload.source ?? null,
    contract: Boolean(contract?.doc),
    start: startHead?.slice(0, 12) ?? null,
  });
  process.stdout.write(`${text}\n`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();

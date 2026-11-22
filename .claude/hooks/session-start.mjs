#!/usr/bin/env node
// SessionStart hook: print .claude/state.json (decisions, rejected approaches,
// open risks, next steps) so it is in context after startup, resume, /clear
// and compaction. Plain stdout from SessionStart is added to Claude's context.
import { readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { git, projectDir, readPayload, validateState } from "./lib.mjs";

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
  const file = path.join(root, ".claude", "state.json");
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
  const branch = git(root, ["branch", "--show-current"]);
  if (branch) text += `\nCurrent branch: ${branch}`;
  process.stdout.write(`${text}\n`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();

// The harness map (.claude/harness-map.json) and the root guide (CLAUDE.md) stay connected to
// what actually enforces them. A rule written only as prose can be ignored; a link to a test that
// no longer exists is worse, because it looks enforced. These tests fail when either happens.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const read = (rel) => readFileSync(path.join(ROOT, rel), "utf8");

/** The checklist items, in order. The map must cover each one exactly once. */
export const CHECKLIST = [
  ["harness", "Success is defined before the run starts"],
  ["harness", "The root guide is a map, not a manual"],
  ["harness", "Every tool has a clear contract and failure state"],
  ["harness", "Decisions live in files, not in the chat"],
  ["harness", "The agent runs in a sandbox or worktree"],
  ["harness", "Every tool call is traced"],
  ["loop", "Green is written before the code"],
  ["loop", "The check fails at least once on purpose"],
  ["loop", "Feedback says expected vs saw"],
  ["loop", "There's a retry cap and a token budget"],
  ["loop", "Same result twice means escalate"],
  ["graph", "You tried to keep it a single loop first"],
  ["graph", "Every arrow passed the early-start test"],
  ["graph", "Each worker has its own context"],
  ["graph", "Passed nodes are frozen"],
  ["graph", "Gates are priced by undo, not confidence"],
  ["all", "Every important rule is written twice: guidance and a check"],
  ["all", "Every failure upgrades the system"],
];

const ROOTS = /^(\.claude|\.github|src|scripts|formal|verification|docs)\//;

/**
 * Repository paths named in backticks in a Markdown text. Placeholders and patterns
 * (`<suite>`, `*`, `...`) and command lines (a space) are not paths and are skipped.
 */
export function namedPaths(markdown) {
  const out = new Set();
  for (const [, span] of markdown.matchAll(/`([^`\n]+)`/g)) {
    const p = span.replace(/\/$/, "");
    if (/[\s<>*]|\.\.\./.test(p)) continue;
    if (ROOTS.test(p) || /^[\w.-]+\.(md|json|mjs|ts)$/.test(p)) out.add(p);
  }
  return [...out];
}

/** True if `source` defines a node:test `it("name", ...)` at the start of a line (not in a comment or string). */
export function definesTest(source, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`^\\s*it\\("${escaped}"`, "m").test(source);
}

/** Problems with a parsed harness map; empty means every link is real. */
export function mapProblems(map, exists, contents) {
  const problems = [];
  const items = Array.isArray(map?.items) ? map.items : [];
  const seen = items.map((i) => `${i.layer}: ${i.item}`);
  for (const [layer, item] of CHECKLIST) {
    const n = seen.filter((s) => s === `${layer}: ${item}`).length;
    if (n !== 1) problems.push(`${layer}: "${item}" is mapped ${n} times, not once`);
  }
  for (const i of items) {
    const at = `"${i.item}"`;
    if (!CHECKLIST.some(([l, t]) => l === i.layer && t === i.item)) problems.push(`${at} is not a checklist item`);
    const checked = i.status === "enforced" || i.status === "partial";
    if (!["enforced", "partial", "guide-only", "not-applicable"].includes(i.status)) problems.push(`${at}: unknown status ${i.status}`);
    if (checked && !(i.checks?.length > 0)) problems.push(`${at} is ${i.status} but names no check`);
    if (i.status !== "enforced" && !(typeof i.reason === "string" && i.reason.trim())) problems.push(`${at} needs a reason`);
    if (checked && !(typeof i.mechanism === "string" && i.mechanism.trim())) problems.push(`${at} needs a mechanism`);
    for (const f of [i.guide, ...(i.files ?? [])]) if (!exists(f)) problems.push(`${at}: ${f} does not exist`);
    for (const c of i.checks ?? []) {
      if (!exists(c.file)) problems.push(`${at}: ${c.file} does not exist`);
      else if (!definesTest(contents(c.file), c.test)) problems.push(`${at}: no test "${c.test}" in ${c.file}`);
    }
  }
  return problems;
}

describe("harness map", () => {
  it("every repository path CLAUDE.md names exists", () => {
    const paths = namedPaths(read("CLAUDE.md"));
    assert.ok(paths.length >= 10, `only ${paths.length} paths found: the extractor is not reading the map`);
    // Per-task files that git ignores (.claude/contract.json, .claude/traces.jsonl) exist only
    // while a task runs; they are named so the agent knows where to write them.
    const ignored = (p) => spawnSync("git", ["check-ignore", "-q", p], { cwd: ROOT }).status === 0;
    assert.deepEqual(paths.filter((p) => !existsSync(path.join(ROOT, p)) && !ignored(p)), []);
  });

  it("finds a stale path in a map (negative control)", () => {
    const text = "See `docs/no-such-file.md`, `.claude/state.json`, `npm run check` and `verification/<suite>.py`.";
    assert.deepEqual(namedPaths(text), ["docs/no-such-file.md", ".claude/state.json"]);
  });

  it("CLAUDE.md stays a map", () => {
    const lines = read("CLAUDE.md").split("\n").length;
    assert.ok(lines <= 100, `CLAUDE.md has ${lines} lines; move detail into the files it points to`);
    assert.match(read("CLAUDE.md"), /\.claude\/harness-map\.json/, "the guide points at the map");
  });

  it("every checklist item is mapped, and every link points at something real", () => {
    const map = JSON.parse(read(".claude/harness-map.json"));
    const exists = (rel) => typeof rel === "string" && existsSync(path.join(ROOT, rel));
    assert.deepEqual(mapProblems(map, exists, read), []);
  });

  it("the traced tools CLAUDE.md names are exactly the guard's matcher", () => {
    const settings = JSON.parse(read(".claude/settings.json"));
    const guard = settings.hooks.PreToolUse.find((h) => h.hooks.some((x) => x.command.includes("guard.mjs")));
    const matched = guard.matcher.split("|").sort();
    const line = read("CLAUDE.md").split("\n").find((l) => l.startsWith("- **Traces:**"));
    assert.ok(line, "CLAUDE.md has a Traces line");
    const named = line.match(/watches \(([^:]+):/)[1].split(",").map((s) => s.trim()).sort();
    assert.deepEqual(named, matched, "CLAUDE.md must list exactly the tools the guard is registered for");
  });

  it("a test named only in a comment does not count (negative control)", () => {
    assert.ok(definesTest('  it("real test", () => {});', "real test"));
    assert.ok(!definesTest('// see it("gone test", ...) for history', "gone test"));
    assert.ok(!definesTest('const s = `it("x"`;', "x"));
  });

  it("reports a missing item, a vanished test and an unexplained gap (negative control)", () => {
    const map = JSON.parse(read(".claude/harness-map.json"));
    const exists = (rel) => typeof rel === "string" && existsSync(path.join(ROOT, rel));
    const broken = structuredClone(map);
    broken.items.shift();
    broken.items[0].checks = [{ file: "scripts/test/agents.test.mjs", test: "no such test" }];
    const gap = broken.items.find((i) => i.status !== "enforced");
    delete gap.reason;
    const problems = mapProblems(broken, exists, read).join("\n");
    assert.match(problems, /Success is defined before the run starts" is mapped 0 times/);
    assert.match(problems, /no test "no such test"/);
    assert.match(problems, /needs a reason/);
  });
});

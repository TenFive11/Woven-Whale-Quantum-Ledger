import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const read = (rel) => readFileSync(path.join(ROOT, rel), "utf8");

/** Parse `---` YAML-like frontmatter with `key: value` lines (all our agent files use this form). */
function frontmatter(text) {
  const m = text.match(/^---\n([\s\S]*?)\n---\n/);
  assert.ok(m, "missing frontmatter");
  const out = {};
  for (const line of m[1].split("\n")) {
    const i = line.indexOf(":");
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

const tools = (fm) =>
  (fm.tools ?? "")
    .split(",")
    .map((t) => t.trim())
    .filter(Boolean);
const WRITE_TOOLS = ["Edit", "Write", "NotebookEdit", "MultiEdit"];

describe("agent definitions", () => {
  it("untrusted-reader can only read: no shell, network, writes, agents or MCP", () => {
    const fm = frontmatter(read(".claude/agents/untrusted-reader.md"));
    assert.equal(fm.name, "untrusted-reader");
    assert.ok(fm.description?.length > 20);
    const t = tools(fm);
    assert.ok(t.length > 0, "tools must be listed explicitly (an absent list inherits everything)");
    for (const name of t)
      assert.ok(["Read", "Grep", "Glob"].includes(name), `forbidden tool: ${name}`);
  });

  it("contract-reviewer never edits and answers against done_when", () => {
    const text = read(".claude/agents/contract-reviewer.md");
    const fm = frontmatter(text);
    assert.equal(fm.name, "contract-reviewer");
    const t = tools(fm);
    assert.ok(t.length > 0, "tools must be listed explicitly");
    for (const w of WRITE_TOOLS) assert.ok(!t.includes(w), `reviewer must not have ${w}`);
    assert.match(text, /done_when/);
    assert.match(text, /BLOCKING|APPROVE/);
  });

  it("ingest-drop routes external material through untrusted-reader", () => {
    assert.match(read(".claude/skills/ingest-drop/SKILL.md"), /untrusted-reader/);
  });
});

describe("permission allowlist", () => {
  // Exact commands only. A wildcard is allowed solely where the script parses its own
  // arguments read-only. `git diff|log *` accepts --output=<file> (writes), and
  // `node --test *` / `npm test *` run arbitrary code, so none of those may be wildcarded.
  const EXACT = new Set([
    "Bash(git status)",
    "Bash(git status --short)",
    "Bash(git diff)",
    "Bash(git diff --stat)",
    "Bash(git log --oneline -20)",
    "Bash(git branch --show-current)",
    // The repo's own checks: they write only build output (dist/) and test temp dirs.
    "Bash(npm run check)",
    "Bash(npm test)",
    "Bash(npm run typecheck)",
    "Bash(npm run lint)",
  ]);
  const WILDCARD_OK = new Set(["Bash(npm run claims *)", "Bash(npm run trace *)"]);
  const READ_ONLY = [{ test: (rule) => EXACT.has(rule) || WILDCARD_OK.has(rule) }];

  it("rejects rules that can run arbitrary code or write files", () => {
    for (const bad of [
      "Bash(node --test *)",
      "Bash(npm test *)",
      "Bash(git diff *)",
      "Bash(git log *)",
      "Bash(git show *)",
    ]) {
      assert.ok(!READ_ONLY.some((re) => re.test(bad)), `must reject ${bad}`);
    }
  });

  it("every allow rule is a known read-only command, and deny rules remain", () => {
    const settings = JSON.parse(read(".claude/settings.json"));
    const allow = settings.permissions?.allow ?? [];
    assert.ok(allow.length > 0, "an allowlist is configured");
    for (const rule of allow) {
      assert.ok(
        READ_ONLY.some((re) => re.test(rule)),
        `not a read-only rule: ${rule}`,
      );
    }
    const deny = settings.permissions?.deny ?? [];
    assert.ok(deny.includes("Bash(git push --force *)"), "force-push deny rule still present");
    assert.ok(
      deny.some((r) => r.startsWith("Read(") && r.includes(".env")),
      "secrets deny rule still present",
    );
  });
});

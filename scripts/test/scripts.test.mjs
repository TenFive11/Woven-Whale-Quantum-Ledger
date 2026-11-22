import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { APPROVAL_LABEL, changedChecks, parseLabels } from "../protected-checks.mjs";
import { failureMessage } from "../test-reporter.mjs";

const SCRIPTS = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const temps = [];
after(() => temps.forEach((d) => rmSync(d, { recursive: true, force: true })));

function tempDir() {
  const d = mkdtempSync(path.join(os.tmpdir(), "scripts-test-"));
  temps.push(d);
  return d;
}

/** Environment for a nested `node --test` run: without NODE_TEST_CONTEXT it reports on its own. */
function childEnv() {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

describe("compact test reporter", () => {
  function runReporter(files) {
    const dir = tempDir();
    for (const [name, body] of Object.entries(files)) writeFileSync(path.join(dir, name), body);
    const r = spawnSync(
      process.execPath,
      [
        "--test",
        `--test-reporter=${path.join(SCRIPTS, "test-reporter.mjs")}`,
        ...Object.keys(files).map((f) => path.join(dir, f)),
      ],
      { cwd: dir, encoding: "utf8", env: childEnv() },
    );
    return { status: r.status, lines: r.stdout.trimEnd().split("\n") };
  }

  it("prints only a summary line when everything passes", () => {
    const r = runReporter({
      "ok.test.mjs": `import { it, describe } from "node:test";
describe("s", () => { it("a", () => {}); it("b", () => {}); });
it.skip("c", () => {}); it.todo("d");`,
    });
    assert.equal(r.status, 0);
    assert.equal(r.lines.length, 1);
    assert.match(r.lines[0], /^PASS 2 {2}FAIL 0 {2}SKIP 1 {2}TODO 1 {2}\(\d+\.\d\ds\)$/);
  });

  it("prints one ERROR line per failure with file, line, test path and cause", () => {
    const r = runReporter({
      "f.test.mjs": `import assert from "node:assert/strict";
import { describe, it } from "node:test";
describe("outer", () => { describe("inner", () => { it("fails", () => assert.equal(1, 2)); it("passes", () => {}); }); });
it("top", () => { throw new Error("boom\\nsecond"); });`,
      "bad.test.mjs": "syntax error (",
    });
    assert.equal(r.status, 1);
    assert.equal(r.lines.length, 4);
    const text = r.lines.join("\n");
    assert.match(
      text,
      /^ERROR f\.test\.mjs:3 > outer > inner > fails > Expected values to be strictly equal: \| 1 !== 2$/m,
    );
    assert.match(text, /^ERROR f\.test\.mjs:4 > top > boom \| second$/m);
    assert.match(
      text,
      /^ERROR bad\.test\.mjs:1 > \(file\) > .*SyntaxError: Unexpected identifier 'error'$/m,
    );
    assert.match(r.lines.at(-1), /^PASS 1 {2}FAIL 3 {2}SKIP 0 {2}TODO 0/);
  });

  it("flattens and truncates failure messages", () => {
    assert.equal(failureMessage({ cause: new Error("a\n\n  b  \nc\nd") }), "a | b | c");
    assert.equal(failureMessage(new Error("plain")), "plain");
    assert.equal(failureMessage(undefined), "unknown failure");
    assert.equal(failureMessage(new Error("x".repeat(400))).length, 300);
  });
});

describe("protected-checks CI gate", () => {
  it("flags modified and deleted checks, not additions or other files", () => {
    const entries = [
      { status: "M", path: "src/lib/a.test.ts" },
      { status: "D", path: "verification/suite.py" },
      { status: "A", path: "src/lib/new.test.ts" },
      { status: "M", path: "src/lib/a.ts" },
    ];
    assert.deepEqual(
      changedChecks(entries).map((e) => e.path),
      ["src/lib/a.test.ts", "verification/suite.py"],
    );
  });

  it("parses labels defensively", () => {
    assert.deepEqual(parseLabels('["a","tests-approved"]'), ["a", "tests-approved"]);
    assert.deepEqual(parseLabels("null"), []);
    assert.deepEqual(parseLabels("{"), []);
    assert.deepEqual(parseLabels(undefined), []);
    assert.deepEqual(parseLabels('[1,"x"]'), ["x"]);
  });

  it("fails a PR that edits an existing test unless it is labeled", () => {
    const root = tempDir();
    const git = (...args) => execFileSync("git", args, { cwd: root, stdio: "ignore" });
    git("init", "-q", "-b", "main");
    git("config", "user.email", "t@example.invalid");
    git("config", "user.name", "t");
    mkdirSync(path.join(root, "src"));
    writeFileSync(path.join(root, "src", "a.test.ts"), "1\n");
    git("add", "-A");
    git("commit", "-qm", "base");
    git("checkout", "-q", "-b", "pr");
    const gate = (labels) =>
      spawnSync(process.execPath, [path.join(SCRIPTS, "protected-checks.mjs"), "main"], {
        cwd: root,
        encoding: "utf8",
        env: { ...process.env, PR_LABELS: labels },
      });

    writeFileSync(path.join(root, "src", "b.test.ts"), "new\n");
    git("add", "-A");
    git("commit", "-qm", "add test");
    assert.equal(gate("[]").status, 0, "adding a test is fine");

    writeFileSync(path.join(root, "src", "a.test.ts"), "2\n");
    git("add", "-A");
    git("commit", "-qm", "edit test");
    const blocked = gate("[]");
    assert.equal(blocked.status, 1);
    assert.match(
      blocked.stderr,
      /ERROR this PR modifies or deletes existing checks:\n {2}M src\/a\.test\.ts/,
    );
    const approved = gate(JSON.stringify([APPROVAL_LABEL]));
    assert.equal(approved.status, 0);
    assert.match(approved.stdout, /approved by the 'tests-approved' label/);
    assert.equal(
      spawnSync(process.execPath, [path.join(SCRIPTS, "protected-checks.mjs")]).status,
      2,
    );
  });
});

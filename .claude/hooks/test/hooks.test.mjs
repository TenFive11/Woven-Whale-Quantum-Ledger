import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { bashDenyReason, isProtectedCheck, splitCommands } from "../guard.mjs";
import { validateState } from "../lib.mjs";
import { checksFor, runChecks } from "../post-edit.mjs";
import { renderState } from "../session-start.mjs";
import { MAX_BLOCKS, affectsCheck, parsePorcelainZ } from "../stop-check.mjs";

const HOOKS = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const temps = [];
after(() => temps.forEach((d) => rmSync(d, { recursive: true, force: true })));

function tempDir() {
  const d = mkdtempSync(path.join(os.tmpdir(), "hooks-test-"));
  temps.push(d);
  return d;
}

function tempRepo(branch = "feature") {
  const d = tempDir();
  const g = (...args) => execFileSync("git", args, { cwd: d, stdio: "ignore" });
  g("init", "-q", "-b", branch);
  g("config", "user.email", "t@example.invalid");
  g("config", "user.name", "t");
  g("commit", "-q", "--allow-empty", "-m", "init");
  return d;
}

/** Run a hook script with a JSON payload; returns {status, stdout, stderr}. */
function runHook(script, payload, root, env = {}) {
  const r = spawnSync("node", [path.join(HOOKS, script)], {
    input: JSON.stringify({ cwd: root, ...payload }),
    encoding: "utf8",
    env: { ...process.env, CLAUDE_PROJECT_DIR: root, ...env },
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

const VALID_STATE = {
  updated: "2026-11-22",
  decisions: ["d"],
  rejected: ["r"],
  open_risks: [],
  next: ["n"],
};

describe("guard: git push to protected branches", () => {
  const on = (branch) => () => branch;
  const deny = (cmd, branch = "feature") => assert.ok(bashDenyReason(cmd, on(branch)), cmd);
  const allow = (cmd, branch = "feature") =>
    assert.equal(bashDenyReason(cmd, on(branch)), null, cmd);

  it("denies explicit main/master targets in every refspec form", () => {
    deny("git push origin main");
    deny("git push origin master");
    deny("git push -f origin main");
    deny("git push origin +main");
    deny("git push origin HEAD:main");
    deny("git push origin feature:refs/heads/main");
    deny("git push origin :main");
    deny("git push --force-with-lease origin main");
    deny("git push -o ci.skip origin main");
    deny("git push origin feature main");
  });

  it("denies pushes that implicitly update main", () => {
    deny("git push", "main");
    deny("git push origin", "master");
    deny("git push origin HEAD", "main");
    deny("git push --all origin");
    deny("git push --mirror origin");
  });

  it("finds pushes inside compound, prefixed and nested commands", () => {
    deny("cd repo && git push origin main");
    deny("npm test; git push origin main");
    deny("(git push origin main)");
    deny("GIT_TRACE=1 git push origin main");
    deny("/usr/bin/git push origin main");
    deny("git -C ../other push origin main");
    deny("git -c push.default=current push origin main");
    deny(`bash -c "git push origin main"`);
    deny(`sh -c 'cd x && git push origin master'`);
    deny(`eval "git push origin main"`);
    deny(`bash -lc "git push origin main"`);
    deny("git push \\\n  origin main");
  });

  it("allows feature-branch pushes and non-push commands", () => {
    allow("git push -u origin claude/superpowers-workflow-install-jfz2iv");
    allow("git push origin feature-main");
    allow("git push origin main-fix");
    allow("git push origin HEAD", "feature");
    allow("git push", "feature");
    allow("git pull origin main");
    allow("git fetch origin main && git merge FETCH_HEAD");
    allow("git log main..HEAD");
    allow("echo 'git push origin main'");
    allow("npm run check");
  });

  it("splits on operators but keeps quoted text whole", () => {
    assert.deepEqual(splitCommands(`a "b c" && d 'e;f' | g\nh`), [
      ["a", "b c"],
      ["d", "e;f"],
      ["g"],
      ["h"],
    ]);
  });
});

describe("guard: protected checks", () => {
  it("classifies test files and verification suites", () => {
    for (const p of [
      "src/lib/lock-desk.test.ts",
      "src/a.spec.tsx",
      ".claude/hooks/test/hooks.test.mjs",
      "src/__tests__/x.ts",
      "verification/run_p3_p4_gate_suite.py",
    ]) {
      assert.ok(isProtectedCheck(p), p);
    }
    for (const p of [
      "src/lib/lock-desk.ts",
      "src/testing.ts",
      "verification/sub/x.py",
      "CLAUDE.md",
    ]) {
      assert.ok(!isProtectedCheck(p), p);
    }
  });

  it("asks before editing a tracked test file, not a new one", () => {
    const root = tempRepo();
    writeFileSync(path.join(root, "old.test.ts"), "");
    execFileSync("git", ["add", "old.test.ts"], { cwd: root });
    const edit = (file) =>
      runHook(
        "guard.mjs",
        { tool_name: "Edit", tool_input: { file_path: path.join(root, file) } },
        root,
      );

    const tracked = edit("old.test.ts");
    assert.equal(tracked.status, 0);
    assert.equal(JSON.parse(tracked.stdout).hookSpecificOutput.permissionDecision, "ask");
    assert.equal(edit("new.test.ts").stdout, "");
    assert.equal(edit("src.ts").stdout, "");
  });

  it("emits a deny decision for a protected push", () => {
    const root = tempRepo("main");
    const r = runHook(
      "guard.mjs",
      { tool_name: "Bash", tool_input: { command: "git push" } },
      root,
    );
    assert.equal(r.status, 0);
    const out = JSON.parse(r.stdout).hookSpecificOutput;
    assert.equal(out.hookEventName, "PreToolUse");
    assert.equal(out.permissionDecision, "deny");
    const ok = runHook("guard.mjs", { tool_name: "Bash", tool_input: { command: "ls" } }, root);
    assert.equal(ok.stdout, "");
  });
});

describe("state file", () => {
  it("accepts a valid document", () => {
    assert.deepEqual(validateState(VALID_STATE), []);
  });

  it("rejects bad dates, bad lists and unknown keys", () => {
    assert.ok(validateState({ ...VALID_STATE, updated: "22/11/2026" }).length);
    assert.ok(validateState({ ...VALID_STATE, rejected: "x" }).length);
    assert.ok(validateState({ ...VALID_STATE, next: [""] }).length);
    assert.ok(validateState({ ...VALID_STATE, extra: [] }).length);
    assert.ok(validateState([]).length);
    const { decisions: _omit, ...missing } = VALID_STATE;
    assert.ok(validateState(missing).length);
  });

  it("the committed .claude/state.json is valid", () => {
    const doc = JSON.parse(readFileSync(path.join(HOOKS, "..", "state.json"), "utf8"));
    assert.deepEqual(validateState(doc), []);
  });

  it("session-start prints the state, skipping empty sections", () => {
    const text = renderState(VALID_STATE);
    assert.match(text, /updated 2026-11-22/);
    assert.match(text, /Rejected \(do not retry without new evidence\):\n- r/);
    assert.doesNotMatch(text, /Open risks/);

    const root = tempRepo("feature");
    const run = () => runHook("session-start.mjs", { hook_event_name: "SessionStart" }, root);
    assert.match(run().stdout, /WARNING: cannot read/);
    mkdirSync(path.join(root, ".claude"));
    writeFileSync(path.join(root, ".claude", "state.json"), "{bad");
    assert.match(run().stdout, /WARNING: cannot read/);
    writeFileSync(
      path.join(root, ".claude", "state.json"),
      JSON.stringify({ ...VALID_STATE, next: 1 }),
    );
    assert.match(run().stdout, /WARNING: .claude\/state.json is invalid/);
    writeFileSync(path.join(root, ".claude", "state.json"), JSON.stringify(VALID_STATE));
    const ok = run();
    assert.equal(ok.status, 0);
    assert.match(ok.stdout, /^Project state/);
    assert.match(ok.stdout, /Current branch: feature\n$/);
  });
});

describe("post-edit checks", () => {
  it("routes files to the right checks", () => {
    assert.deepEqual(checksFor("src/lib/a.ts"), ["eslint", "tsc"]);
    assert.deepEqual(checksFor("src/routes/index.tsx"), ["eslint", "tsc"]);
    assert.deepEqual(checksFor(".claude/hooks/guard.mjs"), ["eslint"]);
    assert.deepEqual(checksFor("verification/x.py"), ["python"]);
    assert.deepEqual(checksFor(".claude/state.json"), ["state"]);
    assert.deepEqual(checksFor(".mcp.json"), ["json"]);
    assert.deepEqual(checksFor("src/routeTree.gen.ts"), []);
    assert.deepEqual(checksFor("formal/tlc/MC_Lean.tla"), []);
    assert.deepEqual(checksFor("README.md"), []);
  });

  it("reports JSON, state and Python errors and passes valid files", () => {
    const root = tempDir();
    mkdirSync(path.join(root, ".claude"));
    const put = (rel, body) => writeFileSync(path.join(root, rel), body);

    put(".mcp.json", "{");
    assert.match(runChecks(root, ".mcp.json"), /invalid JSON/);
    put(".mcp.json", "{}");
    assert.equal(runChecks(root, ".mcp.json"), null);

    put(".claude/state.json", JSON.stringify({ ...VALID_STATE, updated: "x" }));
    assert.match(runChecks(root, ".claude/state.json"), /updated/);
    put(".claude/state.json", JSON.stringify(VALID_STATE));
    assert.equal(runChecks(root, ".claude/state.json"), null);

    put("bad.py", "def f(:\n");
    assert.match(runChecks(root, "bad.py"), /Python syntax error/);
    put("good.py", "def f():\n    return 1\n");
    assert.equal(runChecks(root, "good.py"), null);
  });

  it("exits 2 with the reason when a check fails", () => {
    const root = tempDir();
    writeFileSync(path.join(root, ".mcp.json"), "{");
    const r = runHook(
      "post-edit.mjs",
      { tool_name: "Write", tool_input: { file_path: path.join(root, ".mcp.json") } },
      root,
    );
    assert.equal(r.status, 2);
    assert.match(r.stderr, /invalid JSON/);
  });

  it("runs eslint and tsc against this project", () => {
    const root = path.resolve(HOOKS, "..", "..");
    assert.equal(runChecks(root, "src/lib/quorum-scan.ts"), null);
    assert.equal(runChecks(root, ".claude/hooks/guard.mjs"), null);
  });
});

describe("stop check", () => {
  it("parses porcelain -z output, including renames", () => {
    const out = " M src/a.ts\0?? new file.ts\0R  src/new.ts\0src/old.ts\0";
    assert.deepEqual(parsePorcelainZ(out), ["src/a.ts", "new file.ts", "src/new.ts", "src/old.ts"]);
  });

  it("only app files trigger the check", () => {
    for (const p of [
      "src/a.ts",
      "public/x.svg",
      "package.json",
      "package-lock.json",
      "vite.config.ts",
      ".claude/hooks/guard.mjs",
    ]) {
      assert.ok(affectsCheck(p), p);
    }
    for (const p of [
      "README.md",
      "formal/tlc/README.md",
      ".claude/state.json",
      "verification/x.py",
    ]) {
      assert.ok(!affectsCheck(p), p);
    }
  });

  it("blocks on failure, caches green, and gives up after MAX_BLOCKS", () => {
    const root = tempRepo();
    const tmp = tempDir();
    const put = (rel, body) => writeFileSync(path.join(root, rel), body);
    put("package.json", JSON.stringify({ scripts: { check: "node check.mjs" } }));
    put(
      "check.mjs",
      `import { existsSync } from "node:fs"; process.exit(existsSync("fail") ? 1 : 0);`,
    );
    execFileSync("git", ["add", "-A"], { cwd: root });
    execFileSync("git", ["commit", "-qm", "setup"], { cwd: root });
    const stop = () =>
      runHook("stop-check.mjs", { session_id: "s1", hook_event_name: "Stop" }, root, {
        TMPDIR: tmp,
      });

    assert.deepEqual(stop(), { status: 0, stdout: "", stderr: "" }, "clean tree: no check");

    put("fail", "");
    put("package.json", JSON.stringify({ scripts: { check: "node check.mjs" } }, null, 1));
    for (let i = 1; i <= MAX_BLOCKS; i++) {
      const r = stop();
      assert.equal(r.status, 2, `attempt ${i}`);
      assert.match(r.stderr, new RegExp(`attempt ${i}/${MAX_BLOCKS}`));
    }
    const gaveUp = stop();
    assert.equal(gaveUp.status, 0);
    assert.match(JSON.parse(gaveUp.stdout).systemMessage, /still fails/);

    rmSync(path.join(root, "fail"));
    assert.equal(stop().status, 0, "green");
    put("check.mjs", "process.exit(1);");
    put("fail", "");
    // check.mjs is not an app path, so the fingerprint is unchanged: cached green.
    assert.equal(stop().status, 0, "cached");
    put("package.json", "{}");
    assert.equal(stop().status, 2, "changed app file re-runs the check");
  });
});

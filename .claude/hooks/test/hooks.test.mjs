import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { bashDecision, decideTool, isProtectedCheck, splitCommands } from "../guard.mjs";
import {
  baseCommit,
  changedFiles,
  globToRegExp,
  isSecretPath,
  usageDelta,
  usageFromTranscript,
  validateContract,
  validateState,
} from "../lib.mjs";
import { checksFor, runChecks } from "../post-edit.mjs";
import { renderState } from "../session-start.mjs";
import { MAX_BLOCKS, affectsCheck } from "../stop-check.mjs";
import { parseTraces, render, summarize } from "../trace-summary.mjs";

const HOOKS = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PROJECT = path.resolve(HOOKS, "..", "..");
const temps = [];
after(() => temps.forEach((d) => rmSync(d, { recursive: true, force: true })));

function tempDir() {
  const d = mkdtempSync(path.join(os.tmpdir(), "hooks-test-"));
  temps.push(d);
  return d;
}

const gitIn = (cwd, ...args) =>
  execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });

function tempRepo(branch = "feature") {
  const d = tempDir();
  gitIn(d, "init", "-q", "-b", branch);
  gitIn(d, "config", "user.email", "t@example.invalid");
  gitIn(d, "config", "user.name", "t");
  mkdirSync(path.join(d, ".claude"));
  gitIn(d, "commit", "-q", "--allow-empty", "-m", "init");
  return d;
}

function put(root, rel, body) {
  mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  writeFileSync(path.join(root, rel), body);
}

function commitAll(root, msg = "c") {
  gitIn(root, "add", "-A");
  gitIn(root, "commit", "-qm", msg);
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

const traces = (root) =>
  parseTraces(readFileSync(path.join(root, ".claude", "traces.jsonl"), "utf8"));

const VALID_STATE = {
  updated: "2026-11-22",
  decisions: ["d"],
  rejected: ["r"],
  open_risks: [],
  next: ["n"],
};
const VALID_CONTRACT = {
  goal: "g",
  constraints: [],
  files_to_change: ["src/**"],
  test_first: null,
  done_when: ["checks pass"],
};

describe("guard: git push", () => {
  const on = (branch) => () => branch;
  const decision = (cmd, branch = "feature") => bashDecision(cmd, on(branch))?.decision ?? "allow";
  const expect = (want, cmds, branch) => {
    for (const cmd of cmds) assert.equal(decision(cmd, branch), want, cmd);
  };

  it("denies explicit main/master targets in every refspec form", () => {
    expect("deny", [
      "git push origin main",
      "git push origin master",
      "git push origin HEAD:main",
      "git push origin feature:refs/heads/main",
      "git push origin :main",
      "git push -o ci.skip origin main",
      "git push origin feature main",
    ]);
  });

  it("denies pushes that implicitly update main", () => {
    expect("deny", ["git push", "git push origin", "git push origin HEAD"], "main");
    expect("deny", ["git push --all origin", "git push --mirror origin"]);
  });

  it("denies force pushes on any branch, and asks for --force-with-lease", () => {
    expect("deny", [
      "git push -f origin feature",
      "git push --force origin feature",
      "git push -uf origin feature",
      "git push origin +feature",
      "git push --force-with-lease origin main",
    ]);
    expect("ask", [
      "git push --force-with-lease origin feature",
      "git push --force-with-lease=feature:abc origin feature",
    ]);
  });

  it("finds pushes inside compound, prefixed and nested commands", () => {
    expect("deny", [
      "cd repo && git push origin main",
      "npm test; git push origin main",
      "(git push origin main)",
      "GIT_TRACE=1 git push origin main",
      "/usr/bin/git push origin main",
      "git -C ../other push origin main",
      "git -c push.default=current push origin main",
      `bash -c "git push origin main"`,
      `sh -c 'cd x && git push origin master'`,
      `eval "git push origin main"`,
      `bash -lc "git push origin main"`,
      "git push \\\n  origin main",
      "git push --force-with-lease origin feature && git push origin main",
    ]);
  });

  it("allows feature-branch pushes and non-push commands", () => {
    expect("allow", [
      "git push -u origin claude/superpowers-workflow-install-jfz2iv",
      "git push origin feature-main",
      "git push origin main-fix",
      "git push origin HEAD",
      "git push",
      "git pull origin main",
      "git fetch origin main && git merge FETCH_HEAD",
      "git log main..HEAD",
      "echo 'git push origin main'",
      "npm run check",
    ]);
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

describe("guard: secrets", () => {
  it("classifies secrets files", () => {
    for (const p of [
      ".env",
      ".env.local",
      "config/.env.production",
      "server.pem",
      "tls.key",
      "id_ed25519",
    ]) {
      assert.ok(isSecretPath(p), p);
    }
    for (const p of [
      ".env.example",
      ".env.template",
      "env.ts",
      "src/.envrc.md",
      "keys.ts",
      "Read(./.env.*),",
    ]) {
      assert.ok(!isSecretPath(p), p);
    }
  });

  it("denies Bash commands that name a secrets file", () => {
    for (const cmd of [
      "cat .env",
      "source .env.local",
      "cp x .env",
      "wc -l < .env",
      "docker run --env-file=.env x",
      "cat config/.env.production",
    ]) {
      assert.equal(bashDecision(cmd, () => "feature")?.decision, "deny", cmd);
    }
    for (const cmd of ["cat .env.example", "cat README.md", 'echo "Read(./.env.*),"']) {
      assert.equal(
        bashDecision(cmd, () => "feature"),
        null,
        cmd,
      );
    }
  });

  it("denies Read, Grep and Edit on secrets files", () => {
    const root = tempRepo();
    for (const [tool, input] of [
      ["Read", { file_path: path.join(root, ".env") }],
      ["Grep", { pattern: "KEY", path: ".env.local" }],
      ["Edit", { file_path: path.join(root, "certs", "server.pem") }],
    ]) {
      const r = decideTool({ tool_name: tool, tool_input: input, cwd: root }, root);
      assert.equal(r?.decision, "deny", tool);
    }
    const example = {
      tool_name: "Read",
      tool_input: { file_path: path.join(root, ".env.example") },
    };
    assert.equal(decideTool(example, root), null);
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
      "verification/expected/woven_p3_p4_repaired_results.json",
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

  it("asks before editing a tracked test file, not a new one, and never for Read", () => {
    const root = tempRepo();
    put(root, "old.test.ts", "");
    commitAll(root);
    const call = (tool, file) =>
      runHook(
        "guard.mjs",
        { tool_name: tool, tool_input: { file_path: path.join(root, file) } },
        root,
      );

    const tracked = call("Edit", "old.test.ts");
    assert.equal(tracked.status, 0);
    assert.equal(JSON.parse(tracked.stdout).hookSpecificOutput.permissionDecision, "ask");
    assert.equal(call("Edit", "new.test.ts").stdout, "");
    assert.equal(call("Read", "old.test.ts").stdout, "");
    assert.equal(call("Edit", "src.ts").stdout, "");
  });

  it("emits a deny decision and a trace line for a protected push", () => {
    const root = tempRepo("main");
    const payload = { tool_name: "Bash", tool_input: { command: "git push" }, session_id: "s" };
    const r = runHook("guard.mjs", payload, root);
    assert.equal(r.status, 0);
    const out = JSON.parse(r.stdout).hookSpecificOutput;
    assert.equal(out.hookEventName, "PreToolUse");
    assert.equal(out.permissionDecision, "deny");
    assert.match(
      out.permissionDecisionReason,
      /^Blocked by \.claude\/hooks\/guard\.mjs: .*Push a feature branch/,
    );
    const ls = runHook("guard.mjs", { tool_name: "Bash", tool_input: { command: "ls" } }, root);
    assert.equal(ls.stdout, "");
    const [t] = traces(root);
    assert.equal(t.decision, "deny");
    assert.equal(t.tool, "Bash");
    assert.equal(t.session, "s");
  });

  it("traces every allowed call too, with the tool and file but never the command", () => {
    const root = tempRepo();
    put(root, "src/a.ts", "x");
    const secretish = "echo token=abc123";
    const pre = { hook_event_name: "PreToolUse", session_id: "s" };
    runHook("guard.mjs", { ...pre, tool_name: "Bash", tool_input: { command: secretish } }, root);
    runHook("guard.mjs", { ...pre, tool_name: "Read", tool_input: { file_path: path.join(root, "src/a.ts") } }, root);
    const [bash, read] = traces(root);
    assert.deepEqual(
      { event: bash.event, tool: bash.tool, decision: bash.decision },
      { event: "PreToolUse", tool: "Bash", decision: "allow" },
    );
    assert.equal(read.target, "src/a.ts");
    assert.doesNotMatch(readFileSync(path.join(root, ".claude", "traces.jsonl"), "utf8"), /abc123|echo/);
  });
});

describe("state and contract", () => {
  it("validates state documents", () => {
    assert.deepEqual(validateState(VALID_STATE), []);
    assert.ok(validateState({ ...VALID_STATE, updated: "22/11/2026" }).length);
    assert.ok(validateState({ ...VALID_STATE, rejected: "x" }).length);
    assert.ok(validateState({ ...VALID_STATE, next: [""] }).length);
    assert.ok(validateState({ ...VALID_STATE, extra: [] }).length);
    assert.ok(validateState([]).length);
    const { decisions: _omit, ...missing } = VALID_STATE;
    assert.ok(validateState(missing).length);
  });

  it("validates contracts", () => {
    assert.deepEqual(validateContract(VALID_CONTRACT), []);
    const full = { ...VALID_CONTRACT, test_first: "a.test.ts", checks: ["npm test"] };
    assert.deepEqual(validateContract(full), []);
    assert.deepEqual(validateContract({ ...VALID_CONTRACT, base: "a".repeat(40) }), []);
    for (const bad of [
      { ...VALID_CONTRACT, base: "HEAD" },
      { ...VALID_CONTRACT, base: "abc" },
      { ...VALID_CONTRACT, goal: "" },
      { ...VALID_CONTRACT, files_to_change: [] },
      { ...VALID_CONTRACT, files_to_change: ["../etc/passwd"] },
      { ...VALID_CONTRACT, files_to_change: ["/abs"] },
      { ...VALID_CONTRACT, files_to_change: ["./src/a.ts"] },
      { ...VALID_CONTRACT, done_when: [] },
      { ...VALID_CONTRACT, test_first: "" },
      { ...VALID_CONTRACT, checks: [] },
      { ...VALID_CONTRACT, extra: 1 },
      null,
    ]) {
      assert.ok(validateContract(bad).length, JSON.stringify(bad));
    }
  });

  it("accepts an optional output-token budget, a positive integer", () => {
    assert.deepEqual(validateContract({ ...VALID_CONTRACT, budget_output_tokens: 200000 }), []);
    for (const b of [0, -1, 1.5, "100", null]) {
      assert.ok(validateContract({ ...VALID_CONTRACT, budget_output_tokens: b }).length, String(b));
    }
  });

  it("the committed state file and contract template are valid", () => {
    const read = (rel) => JSON.parse(readFileSync(path.join(PROJECT, rel), "utf8"));
    assert.deepEqual(validateState(read(".claude/state.json")), []);
    assert.deepEqual(validateContract(read(".claude/contract.template.json")), []);
  });

  it("matches contract globs", () => {
    const m = (glob, p) => globToRegExp(glob).test(p);
    assert.ok(m("src/**", "src/a/b.ts"));
    assert.ok(m("src/**/*.ts", "src/a.ts"));
    assert.ok(m("src/**/*.ts", "src/x/y/a.ts"));
    assert.ok(m("src/lib/", "src/lib/a.ts"));
    assert.ok(m("src/lib/a?.ts", "src/lib/ab.ts"));
    assert.ok(m("a.b", "a.b"));
    assert.ok(!m("a.b", "axb"));
    assert.ok(!m("src/*.ts", "src/x/a.ts"));
    assert.ok(!m("src/lib/a.ts", "src/lib/a.tsx"));
  });

  it("session-start prints state and the active contract", () => {
    const text = renderState(VALID_STATE);
    assert.match(text, /updated 2026-11-22/);
    assert.match(text, /Rejected \(do not retry without new evidence\):\n- r/);
    assert.doesNotMatch(text, /Open risks/);

    const root = tempRepo("feature");
    const run = () =>
      runHook("session-start.mjs", { hook_event_name: "SessionStart", source: "startup" }, root);
    assert.match(run().stdout, /WARNING: cannot read/);
    put(root, ".claude/state.json", "{bad");
    assert.match(run().stdout, /WARNING: cannot read/);
    put(root, ".claude/state.json", JSON.stringify({ ...VALID_STATE, next: 1 }));
    assert.match(run().stdout, /WARNING: .claude\/state.json is invalid/);
    put(root, ".claude/state.json", JSON.stringify(VALID_STATE));
    const ok = run();
    assert.equal(ok.status, 0);
    assert.match(ok.stdout, /^Project state/);
    assert.match(ok.stdout, /Current branch: feature\n$/);
    put(root, ".claude/contract.json", JSON.stringify(VALID_CONTRACT));
    assert.match(
      run().stdout,
      /Active contract \(.claude\/contract.json\): g\nDone when:\n- checks pass/,
    );
    put(root, ".claude/contract.json", "{}");
    assert.match(run().stdout, /WARNING: .claude\/contract.json is invalid/);
    assert.ok(traces(root).every((t) => t.event === "SessionStart" && t.source === "startup"));
  });
});

describe("post-edit checks", () => {
  it("routes files to the right checks", () => {
    assert.deepEqual(checksFor("src/lib/a.ts"), ["eslint", "tsc"]);
    assert.deepEqual(checksFor("src/routes/index.tsx"), ["eslint", "tsc"]);
    assert.deepEqual(checksFor(".claude/hooks/guard.mjs"), ["eslint"]);
    assert.deepEqual(checksFor("scripts/test-reporter.mjs"), ["eslint"]);
    assert.deepEqual(checksFor("verification/x.py"), ["python"]);
    assert.deepEqual(checksFor(".claude/state.json"), ["state"]);
    assert.deepEqual(checksFor(".claude/contract.json"), ["contract"]);
    assert.deepEqual(checksFor(".mcp.json"), ["json"]);
    assert.deepEqual(checksFor("src/routeTree.gen.ts"), []);
    assert.deepEqual(checksFor("formal/tlc/MC_Lean.tla"), []);
    assert.deepEqual(checksFor("README.md"), []);
  });

  it("reports JSON, state, contract and Python errors and passes valid files", () => {
    const root = tempDir();
    put(root, ".mcp.json", "{");
    assert.match(runChecks(root, ".mcp.json"), /invalid JSON/);
    put(root, ".mcp.json", "{}");
    assert.equal(runChecks(root, ".mcp.json"), null);
    put(root, ".claude/state.json", JSON.stringify({ ...VALID_STATE, updated: "x" }));
    assert.match(runChecks(root, ".claude/state.json"), /updated/);
    put(root, ".claude/state.json", JSON.stringify(VALID_STATE));
    assert.equal(runChecks(root, ".claude/state.json"), null);
    put(root, ".claude/contract.json", JSON.stringify({ ...VALID_CONTRACT, done_when: [] }));
    assert.match(runChecks(root, ".claude/contract.json"), /done_when/);
    put(root, ".claude/contract.json", JSON.stringify(VALID_CONTRACT));
    assert.equal(runChecks(root, ".claude/contract.json"), null);
    put(root, "bad.py", "def f(:\n");
    assert.match(runChecks(root, "bad.py"), /Python syntax error/);
    put(root, "good.py", "def f():\n    return 1\n");
    assert.equal(runChecks(root, "good.py"), null);
  });

  it("exits 2 with the reason when a check fails, and traces the result", () => {
    const root = tempRepo();
    put(root, ".mcp.json", "{");
    const payload = { tool_name: "Write", tool_input: { file_path: path.join(root, ".mcp.json") } };
    const r = runHook("post-edit.mjs", payload, root);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /invalid JSON/);
    const [t] = traces(root);
    assert.equal(t.ok, false);
    assert.equal(t.file, ".mcp.json");
  });

  it("runs eslint and tsc against this project", () => {
    assert.equal(runChecks(PROJECT, "src/lib/quorum-scan.ts"), null);
    assert.equal(runChecks(PROJECT, ".claude/hooks/guard.mjs"), null);
  });
});

describe("changed files", () => {
  it("measures committed, uncommitted and untracked changes from the merge base", () => {
    const remote = tempDir();
    gitIn(remote, "init", "-q", "--bare", "-b", "main");
    const root = tempRepo("main");
    put(root, "keep.txt", "1");
    put(root, "gone.txt", "1");
    commitAll(root);
    gitIn(root, "remote", "add", "origin", remote);
    gitIn(root, "push", "-q", "origin", "main");
    gitIn(root, "fetch", "-q", "origin");
    gitIn(root, "checkout", "-q", "-b", "feature");
    put(root, "committed.txt", "x");
    commitAll(root);
    put(root, "keep.txt", "2");
    rmSync(path.join(root, "gone.txt"));
    put(root, "untracked.txt", "u");

    const base = baseCommit(root);
    assert.equal(base, gitIn(root, "rev-parse", "origin/main").trim());
    const got = Object.fromEntries(changedFiles(root, base).map((e) => [e.path, e.status]));
    assert.deepEqual(got, {
      "committed.txt": "A",
      "keep.txt": "M",
      "gone.txt": "D",
      "untracked.txt": "A",
    });
  });

  it("falls back to HEAD without a remote", () => {
    const root = tempRepo();
    assert.equal(baseCommit(root), gitIn(root, "rev-parse", "HEAD").trim());
  });
});

describe("finish gate (stop-check)", () => {
  it("only app files trigger the default check", () => {
    for (const p of [
      "src/a.ts",
      "public/x.svg",
      "package.json",
      "package-lock.json",
      "vite.config.ts",
      ".claude/hooks/guard.mjs",
      "scripts/x.mjs",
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

  /** Temp repo whose `npm run check` fails while a file named `fail` exists. */
  function checkRepo() {
    const root = tempRepo();
    const tmp = tempDir();
    put(root, "package.json", JSON.stringify({ scripts: { check: "node check.mjs" } }));
    put(
      root,
      "check.mjs",
      // Prints the content of `fail`, so a test can make each failure distinct or identical.
      `import { existsSync, readFileSync } from "node:fs";
if (existsSync("fail")) { console.log(readFileSync("fail", "utf8")); process.exit(1); }`,
    );
    commitAll(root, "setup");
    const stop = (extra = {}) =>
      runHook("stop-check.mjs", { session_id: "s1", hook_event_name: "Stop", ...extra }, root, {
        TMPDIR: tmp,
      });
    const start = (extra = {}) =>
      runHook(
        "session-start.mjs",
        { session_id: "s1", hook_event_name: "SessionStart", source: "startup", ...extra },
        root,
        { TMPDIR: tmp },
      );
    return { root, stop, start };
  }

  it("requires a contract once a session has changed more than one file", () => {
    const { root, stop, start } = checkRepo();
    start();
    put(root, "README.md", "one file");
    put(root, ".claude/state.json", JSON.stringify(VALID_STATE));
    assert.equal(stop().status, 0, "one file needs no contract; the state file does not count");
    assert.notEqual(traces(root).at(-1).missing_contract, true);

    put(root, "docs/b.md", "a second file");
    let r = stop();
    assert.equal(r.status, 2);
    assert.match(r.stderr, /2 files changed in this session .*no \.claude\/contract\.json/);
    assert.equal(traces(root).at(-1).missing_contract, true, "the cause is traced for /harness-review");
    // Each step below changes the failure, so the stall exit (same failure twice) does not apply.
    commitAll(root, "committing does not hide the work");
    put(root, "docs/c.md", "a third file");
    r = stop();
    assert.equal(r.status, 2, "committed changes still count");
    assert.match(r.stderr, /3 files changed in this session \(README\.md, docs\/b\.md, docs\/c\.md\)/);

    const contract = { ...VALID_CONTRACT, files_to_change: ["**"], checks: ["node -e 0"] };
    put(root, ".claude/contract.json", JSON.stringify(contract));
    assert.equal(stop().status, 0, "with a contract the scope rules take over");

    rmSync(path.join(root, ".claude/contract.json"));
    start({ source: "compact" });
    r = stop();
    assert.equal(r.status, 2, "a later SessionStart (compact, resume) keeps the first start point");
    assert.match(r.stderr, /3 files changed in this session/);

    r = stop({ session_id: "other" });
    assert.equal(r.status, 0, "a session with no recorded start is not judged");
  });

  it("hands over instead of blocking once the token budget is spent (budget exit)", () => {
    const { root, stop } = checkRepo();
    const transcript = path.join(tempDir(), "t.jsonl");
    const usage = (out) =>
      JSON.stringify({ type: "assistant", message: { id: `m${out}`, model: "m1", usage: { input_tokens: 1, output_tokens: out } } });
    const red = { ...VALID_CONTRACT, checks: [`node -e "process.exit(1)"`], budget_output_tokens: 100 };
    put(root, ".claude/contract.json", JSON.stringify(red));
    put(root, "src/a.ts", "x");

    writeFileSync(transcript, usage(60) + "\n");
    assert.equal(stop({ transcript_path: transcript }).status, 2, "within budget: a red check blocks");

    // Exactly at the budget is not over it: the same failure again ends by the stall exit.
    writeFileSync(transcript, [usage(60), usage(40)].join("\n") + "\n");
    const atBudget = stop({ transcript_path: transcript });
    assert.equal(atBudget.status, 0);
    assert.match(JSON.parse(atBudget.stdout).systemMessage, /stalled/);
    assert.doesNotMatch(JSON.parse(atBudget.stdout).systemMessage, /token budget/);

    writeFileSync(transcript, [usage(60), usage(70)].join("\n") + "\n");
    assert.equal(stop({ transcript_path: transcript }).status, 2, "over budget, first block since the hand-over: still blocks");
    const r = stop({ transcript_path: transcript });
    assert.equal(r.status, 0, "over budget after a block: stop and hand over");
    const msg = JSON.parse(r.stdout).systemMessage;
    assert.match(msg, /token budget/);
    assert.match(msg, /130 > 100/);
    assert.match(msg, /Not green/);
    assert.equal(traces(root).at(-1).over_budget, true);

    put(root, ".claude/contract.json", JSON.stringify({ ...red, checks: ["node -e 0"] }));
    const green = stop({ transcript_path: transcript });
    assert.equal(green.status, 0);
    assert.match(JSON.parse(green.stdout).systemMessage, /over its token budget \(130 > 100 output tokens/, "green over budget is still reported");
  });

  it("never lets a budget skip the first block (contract review of 335452e)", () => {
    // The agent writes the contract, so a tiny budget must not let a tampered check through.
    const { root, stop } = checkRepo();
    put(root, "a.test.mjs", "original\n");
    commitAll(root);
    const transcript = path.join(tempDir(), "t.jsonl");
    writeFileSync(
      transcript,
      JSON.stringify({ type: "assistant", message: { id: "x", model: "m1", usage: { output_tokens: 50 } } }) + "\n",
    );
    put(root, ".claude/contract.json", JSON.stringify({ ...VALID_CONTRACT, files_to_change: ["**"], checks: ["node -e 0"], budget_output_tokens: 1 }));
    put(root, "a.test.mjs", "weakened by a shell edit\n");
    const r = stop({ transcript_path: transcript });
    assert.equal(r.status, 2, "first red stop over budget still blocks");
    assert.match(r.stderr, /a\.test\.mjs was modified outside an approved Edit\/Write/);
  });

  it("blocks on failing checks, caches green, and gives up after MAX_BLOCKS", () => {
    const { root, stop } = checkRepo();
    assert.equal(stop().status, 0, "clean tree");

    put(root, "package.json", JSON.stringify({ scripts: { check: "node check.mjs" } }, null, 1));
    // A different failure each attempt: progress is being made, so only the budget ends it.
    const failures = ["alpha broke", "beta broke", "gamma broke", "delta broke"];
    for (let i = 1; i <= MAX_BLOCKS; i++) {
      put(root, "fail", failures[i - 1]);
      const r = stop();
      assert.equal(r.status, 2, `attempt ${i}`);
      assert.match(r.stderr, new RegExp(`attempt ${i}/${MAX_BLOCKS}`));
      assert.match(r.stderr, /`npm run check` fails/);
    }
    put(root, "fail", failures[MAX_BLOCKS]);
    const gaveUp = stop();
    assert.equal(gaveUp.status, 0);
    assert.match(JSON.parse(gaveUp.stdout).systemMessage, /still failing after 3 attempts/);

    rmSync(path.join(root, "fail"));
    assert.equal(stop().status, 0, "green");
    const before = traces(root).length;
    assert.equal(stop().status, 0, "unchanged tree");
    assert.equal(traces(root).at(-1).checks_cached, true);
    assert.equal(traces(root).length, before + 1);
    put(root, "package.json", "{}");
    assert.equal(stop().status, 2, "changed app file re-runs the check");
  });

  it("stops early and hands over when the same failure repeats (stall exit)", () => {
    const { root, stop } = checkRepo();
    put(root, "package.json", JSON.stringify({ scripts: { check: "node check.mjs" } }, null, 1));

    // Line numbers and timings differ between runs; that alone is not a new failure.
    put(root, "fail", "expected 302 -> /login, saw /dashboard at refresh.py:61 in 12ms");
    const first = stop();
    assert.equal(first.status, 2, "first failure blocks");
    put(root, "fail", "expected 302 -> /login, saw /dashboard at refresh.py:64 in 15ms");
    const second = stop();
    assert.equal(second.status, 0, "same failure again: stop blocking");
    const msg = JSON.parse(second.stdout).systemMessage;
    assert.match(msg, /stalled/);
    assert.match(msg, /same failure twice/);
    assert.equal(traces(root).at(-1).stalled, true);

    // A different failure afterwards is new information and blocks again.
    put(root, "fail", "TypeError: cannot read properties of undefined");
    assert.equal(stop().status, 2);
  });

  it("rejects protected checks changed outside an approved Edit/Write", () => {
    const { root, stop } = checkRepo();
    put(root, "a.test.ts", "original\n");
    put(root, "verification/suite.py", "assert True\n");
    commitAll(root);
    const editHook = (rel) =>
      runHook(
        "post-edit.mjs",
        { tool_name: "Edit", tool_input: { file_path: path.join(root, rel) } },
        root,
      );

    put(root, "a.test.ts", "sed-modified\n");
    let r = stop();
    assert.equal(r.status, 2);
    assert.match(r.stderr, /a\.test\.ts was modified outside an approved Edit\/Write/);

    editHook("a.test.ts"); // the Edit tool ran, so the user approved this content
    assert.equal(stop().status, 0);

    put(root, "a.test.ts", "changed again by Bash\n");
    assert.equal(stop().status, 2);

    gitIn(root, "checkout", "--", "a.test.ts");
    rmSync(path.join(root, "verification/suite.py"));
    r = stop();
    assert.equal(r.status, 2);
    assert.match(r.stderr, /verification\/suite\.py was deleted/);

    gitIn(root, "checkout", "--", "verification/suite.py");
    put(root, "b.test.ts", "new tests are fine\n");
    assert.equal(stop().status, 0);
  });

  it("enforces the contract's scope and runs its checks", () => {
    const { root, stop } = checkRepo();
    const check = `node -e "process.exit(require('fs').existsSync('red') ? 1 : 0)"`;
    put(root, ".claude/contract.json", JSON.stringify({ ...VALID_CONTRACT, checks: [check] }));
    put(root, "src/a.ts", "x");
    assert.equal(stop().status, 0, "in scope, checks green");

    put(root, "README.md", "out of scope");
    let r = stop();
    assert.equal(r.status, 2);
    assert.match(
      r.stderr,
      /README\.md changed but is not in .claude\/contract\.json files_to_change/,
    );
    rmSync(path.join(root, "README.md"));

    put(root, "red", "");
    r = stop();
    assert.equal(r.status, 2);
    assert.match(r.stderr, /red changed but is not in/);
    assert.match(r.stderr, /`node -e .*` fails/);
    rmSync(path.join(root, "red"));
    assert.ok(!existsSync(path.join(root, "README.md")));

    put(root, ".claude/contract.json", JSON.stringify({ goal: "" }));
    r = stop();
    assert.equal(r.status, 2);
    assert.match(r.stderr, /contract\.json: "goal" must be/);
  });

  it("measures contract scope from the contract's base commit", () => {
    const { root, stop } = checkRepo();
    const remote = tempDir();
    gitIn(remote, "init", "-q", "--bare", "-b", "main");
    gitIn(root, "remote", "add", "origin", remote);
    gitIn(root, "push", "-q", "origin", "HEAD:main");
    gitIn(root, "fetch", "-q", "origin");
    put(root, "docs/earlier-work.md", "committed before this task started");
    commitAll(root, "earlier branch work");
    const base = gitIn(root, "rev-parse", "HEAD").trim();
    put(root, "src/a.ts", "x");
    const contract = { ...VALID_CONTRACT, checks: ["node -e 0"] };

    // Without a base, scope is measured from the branch's merge base: earlier work is flagged.
    put(root, ".claude/contract.json", JSON.stringify(contract));
    let r = stop();
    assert.equal(r.status, 2);
    assert.match(r.stderr, /docs\/earlier-work\.md changed but is not in/);

    // With a base, only work since the task started counts.
    put(root, ".claude/contract.json", JSON.stringify({ ...contract, base }));
    r = stop();
    assert.equal(r.status, 0, r.stderr);

    put(root, "README.md", "new out-of-scope work");
    r = stop();
    assert.equal(r.status, 2);
    assert.match(r.stderr, /README\.md changed but is not in/);
    assert.doesNotMatch(r.stderr, /earlier-work/);

    put(root, ".claude/contract.json", JSON.stringify({ ...contract, base: "f".repeat(40) }));
    r = stop();
    assert.equal(r.status, 2);
    assert.match(r.stderr, /base .* is not a commit in this repository/);
  });

  it("traces per-turn token usage from the transcript", () => {
    const { root, stop } = checkRepo();
    const transcript = path.join(tempDir(), "t.jsonl");
    const msg = (id, out) =>
      JSON.stringify({
        type: "assistant",
        message: {
          id,
          model: "m1",
          usage: {
            input_tokens: 1,
            output_tokens: out,
            cache_read_input_tokens: 10,
            cache_creation_input_tokens: 5,
          },
        },
      });
    writeFileSync(transcript, [msg("a", 100), msg("a", 100), msg("b", 50)].join("\n") + "\n");
    stop({ transcript_path: transcript });
    writeFileSync(transcript, [msg("a", 100), msg("b", 50), msg("c", 7), "not json"].join("\n"));
    stop({ transcript_path: transcript });
    const [first, second] = traces(root).filter((t) => t.event === "Stop");
    assert.deepEqual(first.tokens_turn, {
      m1: { input: 2, output: 150, cache_read: 20, cache_write: 10 },
    });
    assert.deepEqual(second.tokens_turn, {
      m1: { input: 1, output: 7, cache_read: 10, cache_write: 5 },
    });
    assert.deepEqual(second.tokens_session, {
      m1: { input: 3, output: 157, cache_read: 30, cache_write: 15 },
    });
  });
});

describe("usage and trace summary", () => {
  it("dedupes streamed messages and diffs totals", () => {
    const f = path.join(tempDir(), "t.jsonl");
    const line = (type, message) => JSON.stringify({ type, message });
    const usage = { input_tokens: 3, output_tokens: 4 };
    writeFileSync(
      f,
      [
        line("assistant", { id: "x", model: "m", usage }),
        line("assistant", { id: "x", model: "m", usage }),
        line("user", { usage: { input_tokens: 99 } }),
      ].join("\n"),
    );
    assert.deepEqual(usageFromTranscript(f), {
      m: { input: 3, output: 4, cache_read: 0, cache_write: 0 },
    });
    assert.deepEqual(usageFromTranscript(path.join(tempDir(), "missing")), {});
    assert.deepEqual(usageDelta({ m: { a: 5 }, n: { a: 1 } }, { m: { a: 5 } }), { n: { a: 1 } });
  });

  it("summarizes and renders traces", () => {
    const tok = { m: { input: 1, output: 2, cache_read: 3, cache_write: 4 } };
    const rec = (o) => JSON.stringify({ session: "s", ...o });
    const records = parseTraces(
      [
        rec({
          ts: "2026-11-22T10:00:00Z",
          event: "PreToolUse",
          tool: "Bash",
          decision: "deny",
          reason: "r",
        }),
        rec({
          ts: "2026-11-22T10:00:01Z",
          event: "PostToolUse",
          file: "a.ts",
          checks: ["eslint"],
          ok: false,
          ms: 5,
        }),
        "{partial",
        rec({
          ts: "2026-11-22T10:00:02Z",
          event: "Stop",
          ok: false,
          blocks: 1,
          problems: 1,
          checks_run: ["npm run check"],
          ms: 9,
          tokens_turn: tok,
        }),
        rec({
          ts: "2026-11-22T10:00:03Z",
          session: "t",
          event: "Stop",
          ok: true,
          problems: 0,
          checks_cached: true,
          ms: 1,
          tokens_turn: tok,
        }),
      ].join("\n"),
    );
    const s = summarize(records);
    assert.equal(s.events, 4);
    assert.equal(s.sessions, 2);
    assert.equal(s.denies, 1);
    assert.equal(s.editFailures, 1);
    assert.equal(s.stops, 2);
    assert.equal(s.blocks, 1);
    assert.deepEqual(s.tokens, { m: { input: 2, output: 4, cache_read: 6, cache_write: 8 } });
    const text = render(records, 2);
    assert.match(
      text,
      /^4 events, 2 sessions: 2 stops \(1 blocked\), 1 denied, 0 asked, 1 failed edit checks/,
    );
    assert.match(text, /BLOCKED\(1\) problems=1 checks=npm run check/);
    assert.match(text, /green problems=0 checks=cached/);
    assert.doesNotMatch(text, /DENY/, "only the last 2 events are listed");
  });

  it("shows and counts stall exits", () => {
    const records = parseTraces(
      JSON.stringify({
        ts: "2026-11-22T11:00:00Z",
        session: "s",
        event: "Stop",
        ok: false,
        stalled: true,
        blocks: 2,
        problems: 1,
        checks_run: ["npm run check"],
        ms: 4,
      }),
    );
    assert.equal(summarize(records).stalls, 1);
    const text = render(records, 5);
    assert.match(text, /1 stops \(1 blocked, 1 stalled\)/);
    assert.match(text, /STALLED problems=1/);
  });

  it("counts every tool call per tool and keeps allowed calls out of the recent list", () => {
    const at = (s) => `2026-11-26T10:00:0${s}Z`;
    const records = [
      { ts: at(1), event: "PreToolUse", tool: "Bash", decision: "allow" },
      { ts: at(2), event: "PreToolUse", tool: "Read", decision: "allow", target: "src/a.ts" },
      { ts: at(3), event: "PreToolUse", tool: "Bash", decision: "deny", reason: "push to main" },
      { ts: at(4), event: "PreToolUse", tool: "Bash", decision: "allow" },
      { ts: at(5), event: "Stop", ok: false, blocks: 2, over_budget: true, problems: 1, checks_run: [], ms: 1 },
    ];
    const s = summarize(records);
    assert.equal(s.calls, 4);
    assert.deepEqual(s.callsByTool, { Bash: 3, Read: 1 });
    const text = render(records, 10);
    assert.match(text, /4 tool calls \(Bash 3, Read 1\)/);
    assert.match(text, /DENY Bash: push to main/);
    assert.match(text, /Stop OVER-BUDGET problems=1/, "a budget exit is shown as such");
    assert.doesNotMatch(text, /ALLOW/);
  });
});

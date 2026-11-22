#!/usr/bin/env node
// PreToolUse guard.
//   Bash:                    deny any `git push` that targets main or master.
//   Edit/Write/NotebookEdit: ask before changing an existing tracked check
//                            (test files, verification suites).
import { existsSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { PROTECTED_BRANCHES, git, projectDir, readPayload, relativeTo } from "./lib.mjs";

/**
 * Split a shell command into simple commands, each a list of words.
 * Handles quotes, backslash escapes, and the operators ; & | && || ( ) and
 * newlines. Not a full shell parser: it only has to find `git push` words.
 */
export function splitCommands(command) {
  const commands = [];
  let words = [];
  let word = "";
  let inWord = false;
  const endWord = () => {
    if (inWord) words.push(word);
    word = "";
    inWord = false;
  };
  const endCommand = () => {
    endWord();
    if (words.length) commands.push(words);
    words = [];
  };
  for (let i = 0; i < command.length; i++) {
    const c = command[i];
    if (c === "'") {
      const end = command.indexOf("'", i + 1);
      const stop = end === -1 ? command.length : end;
      word += command.slice(i + 1, stop);
      inWord = true;
      i = stop;
    } else if (c === '"') {
      inWord = true;
      for (i++; i < command.length && command[i] !== '"'; i++) {
        if (command[i] === "\\" && i + 1 < command.length) i++;
        word += command[i];
      }
    } else if (c === "\\" && i + 1 < command.length) {
      if (command[i + 1] !== "\n") word += command[i + 1];
      inWord = true;
      i++;
    } else if (";&|()\n".includes(c)) {
      endCommand();
    } else if (/\s/.test(c)) {
      endWord();
    } else {
      word += c;
      inWord = true;
    }
  }
  endCommand();
  return commands;
}

// git global options that take a separate value word.
const GIT_OPTS_WITH_VALUE = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace"]);
// `git push` options that take a separate value word.
const PUSH_OPTS_WITH_VALUE = new Set(["--repo", "-o", "--push-option", "--receive-pack", "--exec"]);

function refspecDestination(refspec) {
  const spec = refspec.replace(/^\+/, "");
  const colon = spec.lastIndexOf(":");
  return (colon === -1 ? spec : spec.slice(colon + 1)).replace(/^refs\/heads\//, "");
}

/**
 * Return a reason string if `words` is a `git push` that would update a
 * protected branch, else null. `branchIn(dir)` returns the current branch of
 * the repository at `dir` (relative to the hook's cwd), or null.
 */
export function protectedPushReason(words, branchIn) {
  const gitAt = words.findIndex((w) => w === "git" || w.endsWith("/git"));
  if (gitAt === -1) return null;
  let i = gitAt + 1;
  let repoDir = ".";
  while (i < words.length && words[i].startsWith("-")) {
    if (words[i] === "-C") repoDir = words[i + 1] ?? ".";
    i += GIT_OPTS_WITH_VALUE.has(words[i]) ? 2 : 1;
  }
  if (words[i] !== "push") return null;

  const positional = [];
  for (i++; i < words.length; i++) {
    const w = words[i];
    if (w === "--all" || w === "--mirror" || w === "--branches") {
      return `\`git push ${w}\` would update ${[...PROTECTED_BRANCHES].join("/")}`;
    }
    if (PUSH_OPTS_WITH_VALUE.has(w)) i++;
    else if (!w.startsWith("-")) positional.push(w);
  }
  const refspecs = positional.slice(1);
  const current = branchIn(repoDir);
  if (refspecs.length === 0) {
    return current && PROTECTED_BRANCHES.has(current)
      ? `\`git push\` from the ${current} branch pushes ${current}`
      : null;
  }
  for (const spec of refspecs) {
    let dest = refspecDestination(spec);
    if (dest === "HEAD" || dest === "@") dest = current ?? dest;
    if (PROTECTED_BRANCHES.has(dest)) return `refspec \`${spec}\` targets ${dest}`;
  }
  return null;
}

/** True if `words[i]` is a script run by a shell: `sh -c '…'`, `bash -lc "…"`, `eval '…'`. */
function isScriptArg(words, i) {
  const prev = words[i - 1];
  return (
    prev === "eval" ||
    (/^-[a-z]*c$/.test(prev ?? "") &&
      words.slice(0, i - 1).some((w) => /(^|\/)(ba|z|da|k)?sh$/.test(w)))
  );
}

/** Check a full Bash command, recursing into `sh -c` / `eval` script bodies. */
export function bashDenyReason(command, branchIn, depth = 0) {
  for (const words of splitCommands(command)) {
    const reason = protectedPushReason(words, branchIn);
    if (reason) return reason;
    if (depth < 3) {
      for (let i = 1; i < words.length; i++) {
        if (!isScriptArg(words, i)) continue;
        const inner = bashDenyReason(words[i], branchIn, depth + 1);
        if (inner) return inner;
      }
    }
  }
  return null;
}

/** True if `rel` (project-relative path) is a check the actor must not edit freely. */
export function isProtectedCheck(rel) {
  return (
    /(^|\/)[^/]+\.(test|spec)\.[cm]?[jt]sx?$/.test(rel) ||
    /(^|\/)__tests__\//.test(rel) ||
    /^verification\/[^/]+\.py$/.test(rel)
  );
}

function decide(decision, reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: decision,
        permissionDecisionReason: reason,
      },
    }) + "\n",
  );
}

function main() {
  const payload = readPayload();
  const root = projectDir(payload);
  const cwd = payload.cwd || root;
  const input = payload.tool_input ?? {};

  if (payload.tool_name === "Bash" && typeof input.command === "string") {
    const branchIn = (dir) => git(path.resolve(cwd, dir), ["branch", "--show-current"]) || null;
    const reason = bashDenyReason(input.command, branchIn);
    if (reason) {
      decide(
        "deny",
        `Blocked by .claude/hooks/guard.mjs: ${reason}. Push a feature branch and open a PR.`,
      );
    }
    return;
  }

  const file = input.file_path ?? input.notebook_path;
  if (typeof file !== "string") return;
  const rel = relativeTo(root, file);
  if (!rel || !isProtectedCheck(rel)) return;
  const tracked = git(root, ["ls-files", "--error-unmatch", "--", rel]) !== null;
  if (tracked && existsSync(path.join(root, rel))) {
    decide(
      "ask",
      `${rel} is an existing check. Changing it can make a failing change look green; confirm the edit fixes the check itself, not the code under test.`,
    );
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();

#!/usr/bin/env node
// PreToolUse guard.
//   Bash: deny `git push` that targets main/master or force-pushes (+refspec,
//         -f, --force); ask for --force-with-lease; deny commands that name a
//         secrets file (.env*, keys).
//   Read/Grep/Edit/Write/NotebookEdit: deny secrets files; ask before changing
//         an existing tracked check (test files, verification suites).
import { existsSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  PROTECTED_BRANCHES,
  git,
  isProtectedCheck,
  isSecretPath,
  projectDir,
  readPayload,
  relativeTo,
  trace,
} from "./lib.mjs";

export { isProtectedCheck };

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

const deny = (reason) => ({ decision: "deny", reason });
const ask = (reason) => ({ decision: "ask", reason });

/**
 * Decide on one simple command. Returns {decision: "deny"|"ask", reason} or
 * null to allow. `branchIn(dir)` returns the current branch of the repository
 * at `dir` (relative to the hook's cwd), or null.
 */
export function pushDecision(words, branchIn) {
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
  let lease = false;
  for (i++; i < words.length; i++) {
    const w = words[i];
    if (w === "--all" || w === "--mirror" || w === "--branches") {
      return deny(`\`git push ${w}\` would update ${[...PROTECTED_BRANCHES].join("/")}`);
    }
    if (w === "--force" || /^-[a-zA-Z]*f[a-zA-Z]*$/.test(w)) {
      return deny(`force push (\`${w}\`) rewrites remote history`);
    }
    if (w === "--force-with-lease" || w.startsWith("--force-with-lease=")) lease = true;
    else if (PUSH_OPTS_WITH_VALUE.has(w)) i++;
    else if (!w.startsWith("-")) positional.push(w);
  }
  const refspecs = positional.slice(1);
  const current = branchIn(repoDir);
  if (refspecs.length === 0 && current && PROTECTED_BRANCHES.has(current)) {
    return deny(`\`git push\` from the ${current} branch pushes ${current}`);
  }
  for (const spec of refspecs) {
    let dest = refspecDestination(spec);
    if (dest === "HEAD" || dest === "@") dest = current ?? dest;
    if (PROTECTED_BRANCHES.has(dest)) return deny(`refspec \`${spec}\` targets ${dest}`);
    if (spec.startsWith("+")) return deny(`refspec \`${spec}\` force-pushes`);
  }
  if (lease) {
    return ask(
      "`--force-with-lease` rewrites remote history; confirm this branch's history may be replaced",
    );
  }
  return null;
}

/** Deny a command that names a secrets file as an argument or redirect target. */
export function secretDecision(words) {
  for (const raw of words) {
    const word = raw.replace(/^[<>]+/, "");
    for (const part of word.split("=")) {
      if (part && isSecretPath(part)) return deny(`\`${part}\` is a secrets file`);
    }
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

/**
 * Decide on a full Bash command, recursing into `sh -c` / `eval` bodies.
 * Deny wins over ask. Returns {decision, reason} or null.
 */
export function bashDecision(command, branchIn, depth = 0) {
  let pending = null;
  for (const words of splitCommands(command)) {
    const results = [secretDecision(words), pushDecision(words, branchIn)];
    if (depth < 3) {
      for (let i = 1; i < words.length; i++) {
        if (isScriptArg(words, i)) results.push(bashDecision(words[i], branchIn, depth + 1));
      }
    }
    for (const r of results) {
      if (r?.decision === "deny") return r;
      pending ??= r;
    }
  }
  return pending;
}

/** Back-compatible helper: the deny/ask reason for a command, or null. */
export function bashDenyReason(command, branchIn) {
  return bashDecision(command, branchIn)?.reason ?? null;
}

function emit(decision, reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: decision,
        permissionDecisionReason: `Blocked by .claude/hooks/guard.mjs: ${reason}`,
      },
    }) + "\n",
  );
}

/** Decide on a tool call. Returns {decision, reason, target} or null. */
export function decideTool(payload, root) {
  const cwd = payload.cwd || root;
  const input = payload.tool_input ?? {};
  if (payload.tool_name === "Bash" && typeof input.command === "string") {
    const branchIn = (dir) => git(path.resolve(cwd, dir), ["branch", "--show-current"]) || null;
    const r = bashDecision(input.command, branchIn);
    if (!r) return null;
    const suffix =
      r.decision === "deny" && /\b(main|master)\b/.test(r.reason)
        ? ". Push a feature branch and open a PR."
        : "";
    return { ...r, reason: r.reason + suffix, target: input.command.slice(0, 200) };
  }
  const file = input.file_path ?? input.notebook_path ?? input.path;
  if (typeof file !== "string") return null;
  const rel = relativeTo(root, path.resolve(cwd, file));
  const name = rel ?? file;
  if (isSecretPath(name)) {
    return {
      decision: "deny",
      reason: `${name} is a secrets file; never read or write it`,
      target: name,
    };
  }
  if (
    !rel ||
    !isProtectedCheck(rel) ||
    !["Edit", "Write", "NotebookEdit"].includes(payload.tool_name)
  ) {
    return null;
  }
  const tracked = git(root, ["ls-files", "--error-unmatch", "--", rel]) !== null;
  if (!tracked || !existsSync(path.join(root, rel))) return null;
  return {
    decision: "ask",
    reason: `${rel} is an existing check. Changing it can make a failing change look green; confirm the edit fixes the check itself, not the code under test.`,
    target: rel,
  };
}

function main() {
  const payload = readPayload();
  const root = projectDir(payload);
  const result = decideTool(payload, root);
  if (!result) {
    // Every call leaves a trace line: the tool, and the file for file tools. Never the
    // command text, which can carry tokens or other secrets.
    const file = payload.tool_input?.file_path ?? payload.tool_input?.notebook_path ?? payload.tool_input?.path;
    const target = typeof file === "string" ? relativeTo(root, file) : null;
    trace(root, payload, { tool: payload.tool_name ?? null, decision: "allow", ...(target ? { target } : {}) });
    return;
  }
  trace(root, payload, {
    tool: payload.tool_name,
    decision: result.decision,
    reason: result.reason,
    target: result.target,
  });
  emit(result.decision, result.reason);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();

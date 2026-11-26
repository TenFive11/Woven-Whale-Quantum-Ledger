// Shared helpers for the project's Claude Code hooks. Node stdlib only.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

export const PROTECTED_BRANCHES = new Set(["main", "master"]);
export const CONTRACT_FILE = ".claude/contract.json";
export const STATE_FILE = ".claude/state.json";
export const TRACE_FILE = ".claude/traces.jsonl";
export const DEFAULT_CHECKS = ["npm run check"];

/** Read and parse the hook's JSON payload from stdin. */
export function readPayload() {
  const raw = readFileSync(0, "utf8");
  return raw.trim() ? JSON.parse(raw) : {};
}

/** Project root: $CLAUDE_PROJECT_DIR, else the payload cwd, else process cwd. */
export function projectDir(payload = {}) {
  return process.env.CLAUDE_PROJECT_DIR || payload.cwd || process.cwd();
}

/**
 * Run git in `cwd`; returns stdout (trimmed unless `raw`), or null if git fails.
 * Use `raw` for formats where leading whitespace matters (`status --porcelain`).
 */
export function git(cwd, args, { raw = false } = {}) {
  try {
    const out = execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    return raw ? out : out.trim();
  } catch {
    return null;
  }
}

/** Path of `file` relative to `root`, with forward slashes; null if outside. */
export function relativeTo(root, file) {
  const rel = path.relative(root, path.resolve(root, file));
  if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return rel.split(path.sep).join("/");
}

/** True if `rel` (project-relative path) is a check the actor must not edit freely. */
export function isProtectedCheck(rel) {
  return (
    /(^|\/)[^/]+\.(test|spec)\.[cm]?[jt]sx?$/.test(rel) ||
    /(^|\/)__tests__\//.test(rel) ||
    /^verification\/[^/]+\.py$/.test(rel) ||
    /^verification\/expected\//.test(rel)
  );
}

/** True if `rel` names a secrets file (.env*, keys), except committed templates. */
export function isSecretPath(rel) {
  const base = rel.split("/").pop() ?? "";
  if (/^\.env\.(example|sample|template)$/.test(base)) return false;
  return (
    /^\.env(\.[\w-]+)*$/.test(base) ||
    /^[\w.-]+\.(pem|key|p12|pfx)$/.test(base) ||
    /^id_(rsa|dsa|ecdsa|ed25519)$/.test(base)
  );
}

/** sha256 of a file's bytes, or null if it does not exist. */
export function hashFile(abs) {
  return existsSync(abs) ? createHash("sha256").update(readFileSync(abs)).digest("hex") : null;
}

/**
 * Base commit that "changed files" are measured against: the merge base with
 * the remote default branch, so committed and uncommitted work both count.
 * Falls back to HEAD (uncommitted changes only) when there is no remote.
 */
export function baseCommit(root) {
  const candidates = [
    git(root, ["rev-parse", "--abbrev-ref", "origin/HEAD"]),
    "origin/main",
    "origin/master",
  ];
  for (const ref of candidates) {
    if (!ref || git(root, ["rev-parse", "--verify", "--quiet", `${ref}^{commit}`]) === null)
      continue;
    const mb = git(root, ["merge-base", "HEAD", ref]);
    if (mb) return mb;
  }
  return git(root, ["rev-parse", "--verify", "--quiet", "HEAD"]);
}

/** Parse `git diff --name-status -z --no-renames` output into [{status, path}]. */
export function parseNameStatusZ(out) {
  const parts = out.split("\0").filter(Boolean);
  const entries = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    entries.push({ status: parts[i][0], path: parts[i + 1] });
  }
  return entries;
}

/**
 * Files changed since `base` in the working tree, committed or not, plus
 * untracked (not ignored) files. Returns [{status: "A"|"M"|"D"|..., path}].
 */
export function changedFiles(root, base) {
  const entries = [];
  if (base) {
    const diff = git(root, ["diff", "--name-status", "-z", "--no-renames", base], { raw: true });
    if (diff) entries.push(...parseNameStatusZ(diff));
  }
  const untracked = git(root, ["ls-files", "--others", "--exclude-standard", "-z"], { raw: true });
  for (const p of (untracked ?? "").split("\0").filter(Boolean)) {
    if (!entries.some((e) => e.path === p)) entries.push({ status: "A", path: p });
  }
  return entries;
}

/** Where approved edits to protected checks are recorded (inside .git, never committed). */
export function approvalsFile(root) {
  const p = git(root, ["rev-parse", "--git-path", "claude-approved-checks.json"]);
  return p ? path.resolve(root, p) : null;
}

export function loadApprovals(root) {
  const file = approvalsFile(root);
  try {
    return file ? JSON.parse(readFileSync(file, "utf8")) : {};
  } catch {
    return {};
  }
}

/** Record that `rel`'s current content came from an Edit/Write the user approved. */
export function recordApproval(root, rel) {
  const file = approvalsFile(root);
  if (!file) return;
  const approvals = loadApprovals(root);
  approvals[rel] = hashFile(path.join(root, rel));
  writeFileSync(file, JSON.stringify(approvals, null, 2) + "\n");
}

/** Convert a contract path glob (`*`, `**`, `?`, trailing `/`) to an anchored RegExp. */
export function globToRegExp(glob) {
  let src = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*" && glob[i + 1] === "*") {
      if (glob[i + 2] === "/") {
        src += "(?:.*/)?";
        i += 2;
      } else {
        src += ".*";
        i += 1;
      }
    } else if (c === "*") src += "[^/]*";
    else if (c === "?") src += "[^/]";
    else src += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  if (glob.endsWith("/")) src += ".*";
  return new RegExp(`^${src}$`);
}

const isNonEmptyString = (s) => typeof s === "string" && s.trim() !== "";
const isStringList = (v, { nonEmpty = false } = {}) =>
  Array.isArray(v) && v.every(isNonEmptyString) && (!nonEmpty || v.length > 0);

/**
 * Validate a parsed task contract (.claude/contract.json).
 * Returns a list of problems; empty means valid.
 */
export function validateContract(doc) {
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) {
    return ["contract must be a JSON object"];
  }
  const problems = [];
  if (!isNonEmptyString(doc.goal)) problems.push('"goal" must be a non-empty string');
  if (!isStringList(doc.constraints))
    problems.push('"constraints" must be an array of non-empty strings');
  if (!isStringList(doc.files_to_change, { nonEmpty: true })) {
    problems.push('"files_to_change" must be a non-empty array of path globs');
  } else {
    for (const p of doc.files_to_change) {
      if (
        p.startsWith("/") ||
        p.includes("\\") ||
        p.split("/").includes("..") ||
        p.startsWith("./")
      ) {
        problems.push(
          `files_to_change entry "${p}" must be a repo-relative path without "..", "./" or "\\"`,
        );
      }
    }
  }
  if (!(doc.test_first === null || isNonEmptyString(doc.test_first))) {
    problems.push('"test_first" must be a test name/path or null');
  }
  if (!isStringList(doc.done_when, { nonEmpty: true })) {
    problems.push('"done_when" must be a non-empty array of criteria');
  }
  if (doc.checks !== undefined && !isStringList(doc.checks, { nonEmpty: true })) {
    problems.push('"checks" must be a non-empty array of shell commands');
  }
  if (
    doc.budget_output_tokens !== undefined &&
    !(Number.isInteger(doc.budget_output_tokens) && doc.budget_output_tokens > 0)
  ) {
    problems.push('"budget_output_tokens" must be a positive integer');
  }
  if (
    doc.base !== undefined &&
    !(typeof doc.base === "string" && /^[0-9a-f]{40}$/.test(doc.base))
  ) {
    problems.push(
      '"base" must be a full 40-hex commit id (git rev-parse HEAD when the task starts)',
    );
  }
  const allowed = new Set([
    "base",
    "goal",
    "constraints",
    "files_to_change",
    "test_first",
    "done_when",
    "checks",
    "budget_output_tokens",
  ]);
  for (const key of Object.keys(doc)) {
    if (!allowed.has(key)) problems.push(`unknown key "${key}"`);
  }
  return problems;
}

/** Read the active contract: {doc} if valid, {problems} if not, null if absent. */
export function loadContract(root) {
  const abs = path.join(root, CONTRACT_FILE);
  if (!existsSync(abs)) return null;
  let doc;
  try {
    doc = JSON.parse(readFileSync(abs, "utf8"));
  } catch (err) {
    return { problems: [`invalid JSON: ${err.message}`] };
  }
  const problems = validateContract(doc);
  return problems.length ? { problems } : { doc };
}

const STATE_LIST_KEYS = ["decisions", "rejected", "open_risks", "next"];

/**
 * Validate the parsed `.claude/state.json` document.
 * Returns a list of problems; empty means valid.
 */
export function validateState(doc) {
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) {
    return ["state must be a JSON object"];
  }
  const problems = [];
  if (typeof doc.updated !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(doc.updated)) {
    problems.push('"updated" must be a YYYY-MM-DD string');
  }
  for (const key of STATE_LIST_KEYS) {
    if (!isStringList(doc[key])) problems.push(`"${key}" must be an array of non-empty strings`);
  }
  const allowed = new Set(["updated", ...STATE_LIST_KEYS]);
  for (const key of Object.keys(doc)) {
    if (!allowed.has(key)) problems.push(`unknown key "${key}"`);
  }
  return problems;
}

/** Per-session memo shared by the hooks (outside the repo, so never committed). */
export function sessionMemoFile(payload) {
  const dir = path.join(os.tmpdir(), "claude-stop-check");
  mkdirSync(dir, { recursive: true });
  const session = String(payload.session_id ?? "default").replace(/[^\w-]/g, "_");
  return path.join(dir, `${session}.json`);
}

export function readMemo(file) {
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return {};
  }
}

/**
 * Record the commit a session started from, once: a resume or compaction keeps the first
 * value, so work done earlier in the session still counts. The finish gate measures "files
 * changed in this session" from it.
 */
export function recordSessionStart(root, payload) {
  // Never throws: a temp directory that cannot be written must not cost the session its state.
  try {
    const file = sessionMemoFile(payload);
    const memo = readMemo(file);
    if (memo.startHead) return memo.startHead;
    const head = git(root, ["rev-parse", "--verify", "--quiet", "HEAD"]);
    if (head) writeFileSync(file, JSON.stringify({ ...memo, startHead: head }));
    return head;
  } catch {
    return null;
  }
}

/** Keep the last `max` lines of `text`, so hook feedback stays small. */
export function tail(text, max = 60) {
  const lines = text.trimEnd().split("\n");
  if (lines.length <= max) return lines.join("\n");
  return [`… ${lines.length - max} earlier lines omitted`, ...lines.slice(-max)].join("\n");
}

/** Append one JSON line to .claude/traces.jsonl. Never throws: tracing must not break a hook. */
export function trace(root, payload, record) {
  try {
    const line = {
      ts: new Date().toISOString(),
      session: payload.session_id ?? null,
      event: payload.hook_event_name ?? null,
      ...record,
    };
    appendFileSync(path.join(root, TRACE_FILE), JSON.stringify(line) + "\n");
  } catch {
    // Ignore: a missing .claude directory or read-only tree must not fail the hook.
  }
}

/**
 * Sum token usage per model from a Claude Code transcript (JSONL).
 * Streamed messages repeat one usage block per content chunk, so each
 * message id is counted once. Returns {model: {input, output, cache_read, cache_write}}.
 */
export function usageFromTranscript(file) {
  const totals = {};
  let text;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    return totals;
  }
  const seen = new Set();
  for (const line of text.split("\n")) {
    if (!line.includes('"usage"')) continue;
    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      continue;
    }
    const msg = entry.message;
    const usage = msg?.usage;
    if (!usage || entry.type !== "assistant") continue;
    const id = msg.id ?? entry.uuid;
    if (seen.has(id)) continue;
    seen.add(id);
    const t = (totals[msg.model ?? "unknown"] ??= {
      input: 0,
      output: 0,
      cache_read: 0,
      cache_write: 0,
    });
    t.input += usage.input_tokens ?? 0;
    t.output += usage.output_tokens ?? 0;
    t.cache_read += usage.cache_read_input_tokens ?? 0;
    t.cache_write += usage.cache_creation_input_tokens ?? 0;
  }
  return totals;
}

/** Per-model difference `now - before` of two usage totals, dropping all-zero models. */
export function usageDelta(now, before = {}) {
  const delta = {};
  for (const [model, t] of Object.entries(now)) {
    const b = before[model] ?? {};
    const d = {};
    for (const k of Object.keys(t)) d[k] = t[k] - (b[k] ?? 0);
    if (Object.values(d).some((v) => v !== 0)) delta[model] = d;
  }
  return delta;
}

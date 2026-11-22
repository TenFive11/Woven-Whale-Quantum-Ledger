// Shared helpers for the project's Claude Code hooks. Node stdlib only.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";

export const PROTECTED_BRANCHES = new Set(["main", "master"]);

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
    const value = doc[key];
    if (!Array.isArray(value) || !value.every((s) => typeof s === "string" && s.trim())) {
      problems.push(`"${key}" must be an array of non-empty strings`);
    }
  }
  const allowed = new Set(["updated", ...STATE_LIST_KEYS]);
  for (const key of Object.keys(doc)) {
    if (!allowed.has(key)) problems.push(`unknown key "${key}"`);
  }
  return problems;
}

/** Keep the last `max` lines of `text`, so hook feedback stays small. */
export function tail(text, max = 60) {
  const lines = text.trimEnd().split("\n");
  if (lines.length <= max) return lines.join("\n");
  return [`… ${lines.length - max} earlier lines omitted`, ...lines.slice(-max)].join("\n");
}

#!/usr/bin/env node
// Credential scan over a git repository: every tracked file in the working tree, and every blob
// reachable from every ref (git rev-list --all --objects). Binary blobs (a NUL byte in the first
// 8000 bytes, git's own test) are skipped. Node standard library only.
//
//   node scripts/secret-scan.mjs [--repo DIR] [--allowlist FILE] [--no-tree] [--no-history]
//
// Each finding is one line on stdout, never with the secret in full:
//   tree     <path>:<line>  <rule>  <masked preview>  fp=<fingerprint>
//   history  <commit>:<path>:<line> (blob <id>)  <rule>  <masked preview>  fp=<fingerprint>
// <commit> is the earliest commit that adds the blob. The fingerprint is the first 12 hex digits
// of the SHA-256 of the matched value, so an allowlist entry names exactly one value without
// holding it. A summary goes to stderr. Exit 0: no finding; 1: findings; 2: usage or git error.
//
// Allowlist (only for documented false positives): a JSON array of
//   {"rule": "<rule>", "fingerprint": "<fp>", "reason": "<why this is not a secret>", "path": "<optional>"}
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const MAX_BYTES = 20 * 1024 * 1024;

/** Shannon entropy of a string, in bits per character. */
export function entropy(s) {
  if (!s) return 0;
  const counts = new Map();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** A short prefix of a value and its length: never more than a quarter of it, at most 8 characters. */
export function mask(value) {
  const visible = Math.min(8, Math.floor(value.length / 4));
  return `${value.slice(0, visible)}…(${value.length} chars)`;
}

export const fingerprint = (value) => createHash("sha256").update(value).digest("hex").slice(0, 12);

const B = "(?<![A-Za-z0-9_])"; // a token boundary that, unlike \b, treats "_" and "-" as part of a word
const E = "(?![A-Za-z0-9_])";

const GENERIC_NAME =
  "[A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?key)[A-Za-z0-9_.-]*";
const PLACEHOLDER = /x{4,}|\*{4,}|\$\{|\{\{|<[^>]*>|example|changeme|placeholder|dummy|redacted|your[_-]/i;

/** A value assigned to a secret-like name is a finding only if it looks generated, not written. */
function genericLooksSecret(value, quoted) {
  if (value.length < (quoted ? 16 : 20)) return false;
  if (!/[A-Za-z]/.test(value) || !/[0-9]/.test(value)) return false;
  if (PLACEHOLDER.test(value)) return false;
  const words = value.split(/[_.\-/]/).filter((p) => /^[a-z]{4,}$/.test(p));
  if (words.length >= 2) return false; // an identifier such as argon2id_with_default_parameters
  return entropy(value) >= (quoted ? 3.5 : 3.8);
}

/**
 * The rules, most specific first. A later rule's match that overlaps an earlier one is dropped.
 * `group` names the capture that holds the secret (default: the whole match).
 */
export const RULES = [
  {
    id: "private-key",
    re: /-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY( BLOCK)?-----[ \t]*\r?\n(?:[A-Za-z-]+:[^\n]*\n|[ \t]*\r?\n)*[ \t]*[A-Za-z0-9+/=]{20,}/g,
    preview: (v) => `${v.split("\n")[0].trim()} …(${v.length} chars)`,
  },
  { id: "aws-access-key-id", re: new RegExp(`${B}(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16}${E}`, "g") },
  {
    id: "aws-secret-access-key",
    re: /aws_?secret_?(?:access_?)?key["']?\s*(?:=|:|=>)\s*["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    group: 1,
  },
  { id: "github-token", re: new RegExp(`${B}gh[pousr]_[A-Za-z0-9]{36,255}${E}`, "g") },
  { id: "github-token", re: new RegExp(`${B}github_pat_[A-Za-z0-9_]{22,255}${E}`, "g") },
  {
    id: "gitlab-token",
    re: new RegExp(`${B}gl(?:pat|dt|rt|ptt|ft|imt|cbt|soat|oas|agent)-[A-Za-z0-9_-]{20,}${E}`, "g"),
  },
  { id: "slack-token", re: new RegExp(`${B}xox[abprs]-(?:[0-9]+-)*[A-Za-z0-9]{10,}(?:-[A-Za-z0-9]+)*`, "g") },
  { id: "slack-token", re: new RegExp(`${B}xapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]+`, "g") },
  {
    id: "slack-webhook",
    re: /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9+/_-]{20,}/g,
  },
  { id: "google-api-key", re: new RegExp(`${B}AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])`, "g") },
  { id: "google-oauth-client-secret", re: new RegExp(`${B}GOCSPX-[A-Za-z0-9_-]{28}(?![A-Za-z0-9_-])`, "g") },
  { id: "stripe-key", re: new RegExp(`${B}(?:sk|rk)_live_[A-Za-z0-9]{20,}${E}`, "g") },
  { id: "anthropic-key", re: new RegExp(`${B}sk-ant-[a-z0-9]+-[A-Za-z0-9_-]{20,}`, "g") },
  {
    id: "openai-key",
    re: new RegExp(`${B}sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}`, "g"),
    keep: (v) => /[0-9]/.test(v) && /[A-Z]/.test(v) && entropy(v) >= 3.5,
  },
  {
    id: "jwt",
    re: new RegExp(`${B}eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{16,}`, "g"),
  },
  {
    id: "generic-secret",
    re: new RegExp(
      `(?<![A-Za-z0-9])${GENERIC_NAME}["']?\\s*(?:=|:=|:|=>)\\s*(?:"([^"\\s]+)"|'([^'\\s]+)'|\`([^\`\\s]+)\`|([A-Za-z0-9+/=_.~-]+))`,
      "gi",
    ),
    value: (m) => m[1] ?? m[2] ?? m[3] ?? m[4],
    keep: (v, m) => genericLooksSecret(v, m[4] === undefined),
  },
];

/** Line number (1-based) of a character offset. */
function lineAt(text, offset) {
  let n = 1;
  for (let i = text.indexOf("\n"); i !== -1 && i < offset; i = text.indexOf("\n", i + 1)) n++;
  return n;
}

/** Every finding in a text: [{rule, line, value, preview, fp}], in order of position. */
export function scanText(text) {
  const taken = [];
  const out = [];
  for (const rule of RULES) {
    rule.re.lastIndex = 0;
    for (const m of text.matchAll(rule.re)) {
      const value = rule.value ? rule.value(m) : rule.group ? m[rule.group] : m[0];
      if (!value) continue;
      const start = m.index + (rule.group || rule.value ? m[0].lastIndexOf(value) : 0);
      const end = start + value.length;
      if (taken.some(([s, e]) => start < e && s < end)) continue;
      if (rule.keep && !rule.keep(value, m)) continue;
      taken.push([start, end]);
      const preview = rule.preview ? rule.preview(value) : mask(value);
      out.push({ rule: rule.id, line: lineAt(text, start), value, preview, fp: fingerprint(value), start });
    }
  }
  return out.sort((a, b) => a.start - b.start).map(({ start: _start, ...f }) => f);
}

/** An env-style file (.env, .env.production, ...), but not a template such as .env.example. */
export function isEnvFile(rel) {
  const base = rel.split("/").pop() ?? "";
  return /^\.env(\.[\w-]+)*$/.test(base) && !/^\.env\.(example|sample|template|dist)$/.test(base);
}

/** A private-key or keystore file by its name (.pem, .key, .p12, .pfx, id_rsa, ...). */
export function isKeyFile(rel) {
  const base = rel.split("/").pop() ?? "";
  return /^[\w.-]+\.(pem|key|p12|pfx|jks|keystore)$/.test(base) || /^id_(rsa|dsa|ecdsa|ed25519)$/.test(base);
}

function nameFindings(rel) {
  const out = [];
  if (isEnvFile(rel)) out.push({ rule: "env-file", line: 1, value: rel, preview: "(an env-style file)", fp: fingerprint(rel) });
  else if (isKeyFile(rel)) out.push({ rule: "key-file", line: 1, value: rel, preview: "(a key file)", fp: fingerprint(rel) });
  return out;
}

const isBinary = (buf) => buf.subarray(0, 8000).includes(0);

function scanBuffer(rel, buf) {
  const named = nameFindings(rel);
  if (isBinary(buf)) return { findings: named, binary: true };
  return { findings: [...named, ...scanText(buf.toString("utf8"))], binary: false };
}

class GitError extends Error {}

function git(repo, args, input, encoding = "utf8") {
  const r = spawnSync("git", ["-C", repo, ...args], {
    input,
    encoding: encoding === "buffer" ? undefined : encoding,
    maxBuffer: 1024 * 1024 * 1024,
  });
  if (r.status !== 0) throw new GitError(`git ${args.join(" ")}: ${String(r.stderr).trim()}`);
  return r.stdout;
}

/** Parse one `git cat-file --batch` reply: yields [oid, Buffer] per blob. A `missing` object or a
 * truncated body is an error, so the scan fails closed instead of dropping the rest of the reply. */
export function* parseBatch(buf) {
  let pos = 0;
  while (pos < buf.length) {
    const nl = buf.indexOf(10, pos);
    if (nl < 0) throw new GitError("cat-file --batch: truncated header");
    const header = buf.subarray(pos, nl).toString("utf8");
    const [oid, type, size] = header.split(" ");
    if (type === "missing" || size === undefined) throw new GitError(`cat-file --batch: ${header}`);
    const n = Number(size);
    if (!Number.isSafeInteger(n) || n < 0) throw new GitError(`cat-file --batch: bad header ${header}`);
    if (nl + 1 + n + 1 > buf.length) throw new GitError(`cat-file --batch: truncated body of ${oid}`);
    const body = buf.subarray(nl + 1, nl + 1 + n);
    pos = nl + 1 + n + 1;
    if (type === "blob") yield [oid, body];
  }
}

/** Contents of many blobs, from one `git cat-file --batch` call per chunk. */
function* blobs(repo, oids) {
  const CHUNK = 500;
  for (let i = 0; i < oids.length; i += CHUNK) {
    const part = oids.slice(i, i + CHUNK);
    yield* parseBatch(git(repo, ["cat-file", "--batch"], part.join("\n") + "\n", "buffer"));
  }
}

/** Scan a repository. Returns {findings, stats}; each finding carries `where` (tree or history). */
export function scanRepo(repo, { tree = true, history = true } = {}) {
  const top = git(repo, ["rev-parse", "--show-toplevel"]).trim();
  const findings = [];
  const stats = { files: 0, blobs: 0, binary: 0, skipped: [] };
  const treeOids = new Set();
  const treePaths = new Set();

  if (tree) {
    const files = git(top, ["ls-files", "-z"]).split("\0").filter(Boolean);
    const present = files.filter((rel) => {
      const abs = path.join(top, rel);
      return existsSync(abs) && statSync(abs).isFile();
    });
    if (present.length) {
      git(top, ["hash-object", "--no-filters", "--stdin-paths"], present.join("\n") + "\n")
        .split("\n")
        .filter(Boolean)
        .forEach((oid) => treeOids.add(oid));
    }
    for (const rel of present) {
      treePaths.add(rel);
      const abs = path.join(top, rel);
      if (statSync(abs).size > MAX_BYTES) {
        stats.skipped.push(rel);
        continue;
      }
      stats.files++;
      const r = scanBuffer(rel, readFileSync(abs));
      if (r.binary) stats.binary++;
      for (const f of r.findings) findings.push({ where: "tree", path: rel, ...f });
    }
  }

  if (history) {
    // Every path each object was seen under, on every ref: a name rule (env-style or key file)
    // applies to each of them, even when the content is also held under another name.
    const paths = new Map();
    for (const line of git(top, ["rev-list", "--all", "--objects"]).split("\n")) {
      const sp = line.indexOf(" ");
      if (sp <= 0) continue;
      const oid = line.slice(0, sp);
      if (!paths.has(oid)) paths.set(oid, new Set());
      paths.get(oid).add(line.slice(sp + 1));
    }
    // rev-list names an object once, under the first path it meets; every other path a blob was
    // committed under comes from the raw diff of every commit (merges against each parent).
    const raw = git(top, ["log", "--all", "-m", "--raw", "--no-abbrev", "--no-renames", "-z", "--format="]);
    const parts = raw.split("\0");
    for (let i = 0; i + 1 < parts.length; i++) {
      const m = /^\s*:(\d+) (\d+) ([0-9a-f]+) ([0-9a-f]+) ([A-Z])\d*$/.exec(parts[i]);
      if (!m) continue;
      const rel = parts[++i];
      if (/^0+$/.test(m[4]) || m[2] === "160000") continue;   // a deletion, or a submodule link
      if (!paths.has(m[4])) paths.set(m[4], new Set());
      paths.get(m[4]).add(rel);
    }
    const candidates = [...paths.keys()];
    const checks = candidates.length
      ? git(top, ["cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"], candidates.join("\n") + "\n")
      : "";
    const commitOf = (oid) => {
      const commits = git(top, ["log", "--all", "--format=%H", `--find-object=${oid}`]).trim().split("\n");
      return (commits.at(-1) || "unknown").slice(0, 7);
    };
    const wanted = [];
    for (const line of checks.split("\n").filter(Boolean)) {
      const [oid, type, size] = line.split(" ");
      if (type === "missing") throw new GitError(`cat-file --batch-check: ${line}`);
      if (type !== "blob") continue;
      for (const rel of paths.get(oid)) {
        if (treePaths.has(rel)) continue;              // already reported by the tree scan
        for (const f of nameFindings(rel)) findings.push({ where: "history", path: rel, blob: oid, commit: commitOf(oid), ...f });
      }
      if (treeOids.has(oid)) continue;                 // its content was scanned in the tree
      const first = [...paths.get(oid)][0];
      if (Number(size) > MAX_BYTES) stats.skipped.push(`${first} (blob ${oid.slice(0, 7)})`);
      else wanted.push(oid);
    }
    for (const [oid, body] of blobs(top, wanted)) {
      stats.blobs++;
      if (isBinary(body)) {
        stats.binary++;
        continue;
      }
      const hits = scanText(body.toString("utf8"));
      if (!hits.length) continue;
      const commit = commitOf(oid);
      const rel = [...paths.get(oid)][0];
      for (const f of hits) findings.push({ where: "history", path: rel, blob: oid, commit, ...f });
    }
  }
  return { findings, stats };
}

/** Read and check an allowlist file: every entry needs a rule, a fingerprint and a reason. */
export function loadAllowlist(file) {
  const entries = JSON.parse(readFileSync(file, "utf8"));
  if (!Array.isArray(entries)) throw new Error(`${file}: the allowlist must be a JSON array`);
  entries.forEach((e, i) => {
    for (const k of ["rule", "fingerprint", "reason"]) {
      if (typeof e?.[k] !== "string" || !e[k].trim()) {
        throw new Error(`${file}: entry ${i} needs a non-empty "${k}" (every entry documents its reason)`);
      }
    }
  });
  return entries;
}

const allowed = (f, list) =>
  list.some((e) => e.rule === f.rule && e.fingerprint === f.fp && (!e.path || e.path === f.path));

export function format(f) {
  const where =
    f.where === "tree" ? `${f.path}:${f.line}` : `${f.commit}:${f.path}:${f.line} (blob ${f.blob.slice(0, 7)})`;
  return `${f.where.padEnd(8)} ${where}  ${f.rule}  ${f.preview}  fp=${f.fp}`;
}

function main(argv) {
  const opts = { repo: process.cwd(), allowlist: null, tree: true, history: true };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--repo") opts.repo = argv[++i];
    else if (a === "--allowlist") opts.allowlist = argv[++i];
    else if (a === "--no-tree") opts.tree = false;
    else if (a === "--no-history") opts.history = false;
    else {
      process.stderr.write(`secret-scan: unknown argument ${a}\n`);
      return 2;
    }
  }
  let allow = [];
  try {
    if (opts.allowlist) allow = loadAllowlist(opts.allowlist);
    const { findings, stats } = scanRepo(opts.repo, opts);
    const shown = findings.filter((f) => !allowed(f, allow));
    for (const f of shown) process.stdout.write(format(f) + "\n");
    for (const s of stats.skipped) process.stderr.write(`secret-scan: skipped (over ${MAX_BYTES} bytes): ${s}\n`);
    process.stderr.write(
      `secret-scan: ${stats.files} tracked files, ${stats.blobs} history blobs (${stats.binary} binary, skipped), ` +
        `${findings.length - shown.length} allowlisted, ${shown.length} findings\n`,
    );
    return shown.length ? 1 : 0;
  } catch (e) {
    process.stderr.write(`secret-scan: ${e.message}\n`);
    return 2;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}

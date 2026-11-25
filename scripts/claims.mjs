#!/usr/bin/env node
// Claims ledger: verified research claims with a canonical source and an evidence line.
//   node scripts/claims.mjs                 validate, then list every claim
//   node scripts/claims.mjs --thread nber   filter by thread
//   node scripts/claims.mjs --verdict corrected
// Exits 1 if docs/research/claims.jsonl or sources.json is invalid.
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const VERDICTS = ["confirmed", "corrected", "unsupported", "vendor-only"];
const SOURCE_KINDS = ["paper", "repo", "vendor", "post", "news"];
const KEYS = ["id", "thread", "claim", "verdict", "source", "evidence", "correction", "checked"];
const nonEmpty = (v) => typeof v === "string" && v.trim() !== "";

/** Parse JSONL text. Blank lines are skipped; bad lines are reported with their number. */
export function parseLedger(text) {
  const claims = [];
  const problems = [];
  text.split("\n").forEach((line, i) => {
    if (!line.trim()) return;
    try {
      claims.push(JSON.parse(line));
    } catch (err) {
      problems.push(`line ${i + 1}: invalid JSON (${err.message})`);
    }
  });
  return { claims, problems };
}

/** Validate the source registry itself. */
export function validateSources(sources) {
  const problems = [];
  for (const [id, s] of Object.entries(sources ?? {})) {
    if (!/^[a-z0-9-]+:[\w.\-/]+$/.test(id))
      problems.push(`source "${id}": id must be kind-prefix:identifier`);
    if (!nonEmpty(s?.title)) problems.push(`source "${id}": missing title`);
    if (!SOURCE_KINDS.includes(s?.kind))
      problems.push(`source "${id}": kind must be one of ${SOURCE_KINDS.join(", ")}`);
    if (typeof s?.url !== "string") problems.push(`source "${id}": url must be a string`);
  }
  return problems;
}

/**
 * Validate claims against the registry. Evidence rules per verdict:
 *   confirmed   needs a source that is not a social post;
 *   corrected   needs a `correction` saying what the source actually says;
 *   vendor-only needs a vendor source;
 *   unsupported may cite the post that made the claim.
 */
export function validateLedger(claims, sources) {
  const problems = [...validateSources(sources)];
  const seen = new Set();
  for (const [i, c] of claims.entries()) {
    const at = `claim ${c?.id || `#${i + 1}`}`;
    if (c === null || typeof c !== "object" || Array.isArray(c)) {
      problems.push(`#${i + 1}: claim must be an object`);
      continue;
    }
    for (const k of ["id", "thread", "claim", "evidence", "source"]) {
      if (!nonEmpty(c[k])) problems.push(`${at}: "${k}" must be a non-empty string`);
    }
    if (nonEmpty(c.id)) {
      if (seen.has(c.id)) problems.push(`${at}: duplicate id`);
      seen.add(c.id);
    }
    if (!VERDICTS.includes(c.verdict))
      problems.push(`${at}: verdict must be one of ${VERDICTS.join(", ")}`);
    if (typeof c.checked !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(c.checked)) {
      problems.push(`${at}: "checked" must be YYYY-MM-DD`);
    }
    for (const k of Object.keys(c))
      if (!KEYS.includes(k)) problems.push(`${at}: unknown key "${k}"`);
    const src = sources?.[c.source];
    if (nonEmpty(c.source) && !src)
      problems.push(`${at}: unknown source "${c.source}" (add it to sources.json)`);
    if (c.verdict === "corrected" && !nonEmpty(c.correction)) {
      problems.push(`${at}: a corrected claim needs "correction"`);
    }
    if (c.verdict === "confirmed" && src?.kind === "post") {
      problems.push(`${at}: a post cannot confirm a claim; cite the primary source`);
    }
    if (c.verdict === "vendor-only" && src && src.kind !== "vendor") {
      problems.push(`${at}: vendor-only needs a vendor source`);
    }
  }
  return problems;
}

/** Filter claims by thread and/or verdict. */
export function queryClaims(claims, { thread, verdict } = {}) {
  return claims.filter(
    (c) => (!thread || c.thread === thread) && (!verdict || c.verdict === verdict),
  );
}

function main() {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const args = process.argv.slice(2);
  const opt = (name) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const sources = JSON.parse(readFileSync(path.join(root, "docs/research/sources.json"), "utf8"));
  const { claims, problems: parse } = parseLedger(
    readFileSync(path.join(root, "docs/research/claims.jsonl"), "utf8"),
  );
  const problems = [...parse, ...validateLedger(claims, sources)];
  if (problems.length) {
    process.stderr.write(
      `ERROR claims ledger invalid:\n${problems.map((p) => `  ${p}`).join("\n")}\n`,
    );
    process.exit(1);
  }
  const rows = queryClaims(claims, { thread: opt("--thread"), verdict: opt("--verdict") });
  for (const c of rows) {
    const fix = c.correction ? ` -> ${c.correction}` : "";
    process.stdout.write(
      `${c.id} [${c.thread}] ${c.verdict.toUpperCase()}: ${c.claim}${fix} (${c.source})\n`,
    );
  }
  process.stdout.write(`${rows.length} of ${claims.length} claims\n`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();

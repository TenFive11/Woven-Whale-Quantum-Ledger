#!/usr/bin/env node
// Summarize .claude/traces.jsonl: totals, then the last N events, one line each.
//   usage: node .claude/hooks/trace-summary.mjs [N=20]   (npm run trace -- 50)
import { readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { TRACE_FILE } from "./lib.mjs";

/** Parse JSONL text into records, skipping blank or corrupt lines. */
export function parseTraces(text) {
  const out = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      out.push(JSON.parse(line));
    } catch {
      // A partial line from an interrupted write; skip it.
    }
  }
  return out;
}

const fmt = (n) => n.toLocaleString("en-US");

/** One readable line for a trace record. */
export function describe(r) {
  const head = `${r.ts?.slice(0, 19).replace("T", " ") ?? "?"} ${r.event ?? "?"}`;
  switch (r.event) {
    case "PreToolUse":
      return `${head} ${r.decision?.toUpperCase()} ${r.tool}: ${r.reason}`;
    case "PostToolUse":
      return `${head} ${r.ok ? "ok" : "FAIL"} ${r.file} [${r.checks?.join(",")}] ${r.ms}ms${r.failure ? ` ${r.failure}` : ""}`;
    case "Stop": {
      const out = Object.values(r.tokens_turn ?? {}).reduce((s, t) => s + t.output, 0);
      const checks = r.checks_cached ? "cached" : r.checks_run?.join(", ") || "none";
      return `${head} ${r.ok ? (r.over_budget ? "green OVER-BUDGET" : "green") : r.stalled ? "STALLED" : r.over_budget ? "OVER-BUDGET" : `BLOCKED(${r.blocks})`} problems=${r.problems} checks=${checks} ${r.ms}ms out_tokens=${fmt(out)}`;
    }
    case "SessionStart":
      return `${head} source=${r.source}${r.contract ? " contract" : ""}`;
    default:
      return `${head} ${JSON.stringify(r)}`;
  }
}

/** Aggregate counts and per-model token totals (summed per-turn deltas). */
export function summarize(records) {
  const s = {
    events: records.length,
    sessions: new Set(),
    denies: 0,
    asks: 0,
    editFailures: 0,
    stops: 0,
    blocks: 0,
    stalls: 0,
    calls: 0,
    callsByTool: {},
    tokens: {},
  };
  for (const r of records) {
    if (r.session) s.sessions.add(r.session);
    if (r.event === "PreToolUse") {
      s.calls++;
      const tool = r.tool ?? "?";
      s.callsByTool[tool] = (s.callsByTool[tool] ?? 0) + 1;
    }
    if (r.event === "PreToolUse" && r.decision === "deny") s.denies++;
    if (r.event === "PreToolUse" && r.decision === "ask") s.asks++;
    if (r.event === "PostToolUse" && !r.ok) s.editFailures++;
    if (r.event === "Stop") {
      s.stops++;
      if (!r.ok) s.blocks++;
      if (r.stalled) s.stalls++;
      for (const [model, t] of Object.entries(r.tokens_turn ?? {})) {
        const acc = (s.tokens[model] ??= { input: 0, output: 0, cache_read: 0, cache_write: 0 });
        for (const k of Object.keys(acc)) acc[k] += t[k] ?? 0;
      }
    }
  }
  return { ...s, sessions: s.sessions.size };
}

export function render(records, n) {
  const s = summarize(records);
  const lines = [
    `${s.events} events, ${s.sessions} sessions: ${s.stops} stops (${s.blocks} blocked${s.stalls ? `, ${s.stalls} stalled` : ""}), ${s.denies} denied, ${s.asks} asked, ${s.editFailures} failed edit checks`,
  ];
  if (s.calls) {
    const byTool = Object.entries(s.callsByTool)
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([tool, k]) => `${tool} ${fmt(k)}`)
      .join(", ");
    lines.push(`${fmt(s.calls)} tool calls (${byTool})`);
  }
  for (const [model, t] of Object.entries(s.tokens)) {
    lines.push(
      `tokens ${model}: input ${fmt(t.input)}, output ${fmt(t.output)}, cache read ${fmt(t.cache_read)}, cache write ${fmt(t.cache_write)}`,
    );
  }
  // Allowed calls are counted above; the recent list shows what needs reading.
  const notable = records.filter((r) => !(r.event === "PreToolUse" && r.decision === "allow"));
  if (notable.length)
    lines.push(`last ${Math.min(n, notable.length)}:`, ...notable.slice(-n).map(describe));
  return lines.join("\n");
}

function main() {
  const n = Number.parseInt(process.argv[2] ?? "20", 10);
  if (!Number.isInteger(n) || n < 1) {
    process.stderr.write("usage: trace-summary.mjs [N>=1]\n");
    process.exit(2);
  }
  const root = process.env.CLAUDE_PROJECT_DIR || path.resolve(import.meta.dirname, "..", "..");
  let text = "";
  try {
    text = readFileSync(path.join(root, TRACE_FILE), "utf8");
  } catch {
    process.stdout.write(`no traces yet (${TRACE_FILE})\n`);
    return;
  }
  process.stdout.write(render(parseTraces(text), n) + "\n");
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();

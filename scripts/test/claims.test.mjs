import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { parseLedger, queryClaims, validateLedger } from "../claims.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

const SOURCES = {
  "arxiv:2611.18114": { title: "iWSP", url: "https://arxiv.org/abs/2611.18114", kind: "paper" },
  "kimi:agent-swarm": {
    title: "Agent Swarm help",
    url: "https://www.kimi.com/en/help/agent/agent-swarm",
    kind: "vendor",
  },
  "post:300-agents": { title: "300 agents post", url: "", kind: "post" },
};

const ok = (over = {}) => ({
  id: "c001",
  thread: "iwsp",
  claim: "13 algorithmic tasks reach 100%",
  verdict: "confirmed",
  source: "arxiv:2611.18114",
  evidence: "All rebuilt models of the 13 algorithmic tasks reach 100% hidden accuracy",
  checked: "2026-11-22",
  ...over,
});

describe("claims ledger", () => {
  it("accepts a well-formed ledger", () => {
    assert.deepEqual(validateLedger([ok()], SOURCES), []);
    const corrected = ok({ id: "c002", verdict: "corrected", correction: "only for Opus 5.5" });
    const vendor = ok({ id: "c003", verdict: "vendor-only", source: "kimi:agent-swarm" });
    const unsupported = ok({ id: "c004", verdict: "unsupported", source: "post:300-agents" });
    assert.deepEqual(validateLedger([ok(), corrected, vendor, unsupported], SOURCES), []);
  });

  it("rejects missing fields, bad verdicts and bad dates", () => {
    const { evidence: _e, ...noEvidence } = ok();
    for (const bad of [
      noEvidence,
      ok({ verdict: "probably" }),
      ok({ checked: "22/11/2026" }),
      ok({ id: "" }),
      ok({ extra: 1 }),
    ]) {
      assert.ok(validateLedger([bad], SOURCES).length, JSON.stringify(bad));
    }
  });

  it("enforces evidence rules per verdict", () => {
    // A correction must say what the source actually says.
    assert.ok(validateLedger([ok({ verdict: "corrected" })], SOURCES).length);
    // A post cannot confirm itself; confirmation needs a paper, repo or vendor source.
    assert.ok(validateLedger([ok({ source: "post:300-agents" })], SOURCES).length);
    // vendor-only must cite a vendor source.
    assert.ok(validateLedger([ok({ verdict: "vendor-only" })], SOURCES).length);
  });

  it("rejects unknown sources and duplicate ids (canonical registry)", () => {
    assert.ok(validateLedger([ok({ source: "arxiv:9999.99999" })], SOURCES).length);
    assert.ok(validateLedger([ok(), ok()], SOURCES).length);
  });

  it("reports malformed JSON lines with their line number", () => {
    const { claims, problems } = parseLedger(`${JSON.stringify(ok())}\n{broken\n\n`);
    assert.equal(claims.length, 1);
    assert.match(problems[0], /line 2/);
  });

  it("queries by thread and verdict", () => {
    const all = [ok(), ok({ id: "c002", thread: "nber", verdict: "corrected", correction: "x" })];
    assert.deepEqual(
      queryClaims(all, { thread: "nber" }).map((c) => c.id),
      ["c002"],
    );
    assert.deepEqual(
      queryClaims(all, { verdict: "confirmed" }).map((c) => c.id),
      ["c001"],
    );
    assert.equal(queryClaims(all, {}).length, 2);
  });

  it("the committed ledger is valid and covers every ingested thread", () => {
    const sources = JSON.parse(readFileSync(path.join(ROOT, "docs/research/sources.json"), "utf8"));
    const { claims, problems } = parseLedger(
      readFileSync(path.join(ROOT, "docs/research/claims.jsonl"), "utf8"),
    );
    assert.deepEqual(problems, []);
    assert.deepEqual(validateLedger(claims, sources), []);
    assert.deepEqual([...new Set(claims.map((c) => c.thread))].sort(), [
      "cpc-2026-11-25",
      "eos",
      "iwsp",
      "loops",
      "merge-review",
      "missing-sources",
      "nber",
      "p0-staged",
      "rof5-mu5",
      "swarm-graph",
      "vlm-steering",
    ]);
  });

  it("CLI validates the committed ledger and prints a filtered query", () => {
    const cli = path.join(ROOT, "scripts/claims.mjs");
    const good = spawnSync(process.execPath, [cli, "--thread", "nber"], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(good.status, 0, good.stderr);
    assert.match(good.stdout, /nber/);
  });
});

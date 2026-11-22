#!/usr/bin/env node
// PostToolUse check after Edit/Write. Exit 2 sends the failure back to Claude.
//   TS/TSX/MJS in the app: eslint on the file, then tsc --noEmit for TS.
//   Python:                syntax check.
//   .claude/state.json, .claude/contract.json: schema checks.
//   .claude/settings.json, .mcp.json: JSON syntax check.
// An Edit/Write of an existing protected check only runs after the user
// approved it (guard.mjs asks), so its resulting content is recorded as
// approved; stop-check.mjs rejects protected checks changed any other way.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  CONTRACT_FILE,
  STATE_FILE,
  isProtectedCheck,
  projectDir,
  readPayload,
  recordApproval,
  relativeTo,
  tail,
  trace,
  validateContract,
  validateState,
} from "./lib.mjs";

/** Which checks apply to a project-relative path. */
export function checksFor(rel) {
  if (rel === STATE_FILE) return ["state"];
  if (rel === CONTRACT_FILE) return ["contract"];
  if (rel === ".claude/settings.json" || rel === ".mcp.json") return ["json"];
  if (/\.py$/.test(rel)) return ["python"];
  if (/^(formal|verification|node_modules|dist)\//.test(rel)) return [];
  if (/\.(ts|tsx)$/.test(rel) && rel !== "src/routeTree.gen.ts") return ["eslint", "tsc"];
  if (/\.(mjs|js)$/.test(rel)) return ["eslint"];
  return [];
}

function run(cmd, args, cwd) {
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8" });
  if (r.error) return { ok: false, out: String(r.error) };
  return { ok: r.status === 0, out: `${r.stdout}${r.stderr}` };
}

/** Run the checks for `rel`; returns a failure message, or null if all pass. */
export function runChecks(root, rel) {
  const abs = path.join(root, rel);
  if (!existsSync(abs)) return null;
  const bin = (name) => path.join(root, "node_modules", ".bin", name);
  for (const check of checksFor(rel)) {
    if (check === "state" || check === "contract" || check === "json") {
      let doc;
      try {
        doc = JSON.parse(readFileSync(abs, "utf8"));
      } catch (err) {
        return `${rel}: invalid JSON: ${err.message}`;
      }
      const validate = { state: validateState, contract: validateContract }[check];
      const problems = validate ? validate(doc) : [];
      if (problems.length) return `${rel}: ${problems.join("; ")}`;
    } else if (check === "python") {
      const r = run(
        "python3",
        [
          "-I",
          "-c",
          "import ast, sys; ast.parse(open(sys.argv[1], 'rb').read(), sys.argv[1])",
          abs,
        ],
        root,
      );
      if (!r.ok) return `${rel}: Python syntax error\n${tail(r.out, 20)}`;
    } else if (!existsSync(bin(check))) {
      process.stderr.write(`post-edit: ${check} not installed (run npm ci); skipped\n`);
    } else if (check === "eslint") {
      const r = run(bin("eslint"), ["--max-warnings=0", "--no-warn-ignored", rel], root);
      if (!r.ok) return `eslint failed for ${rel}:\n${tail(r.out)}`;
    } else if (check === "tsc") {
      const r = run(bin("tsc"), ["--noEmit", "-p", "tsconfig.json"], root);
      if (!r.ok) return `tsc --noEmit failed after editing ${rel}:\n${tail(r.out)}`;
    }
  }
  return null;
}

function main() {
  const payload = readPayload();
  const root = projectDir(payload);
  const file = payload.tool_input?.file_path;
  if (typeof file !== "string") return;
  const rel = relativeTo(root, file);
  if (!rel) return;
  if (isProtectedCheck(rel)) recordApproval(root, rel);
  const started = Date.now();
  const failure = runChecks(root, rel);
  const checks = checksFor(rel);
  if (checks.length) {
    trace(root, payload, {
      tool: payload.tool_name,
      file: rel,
      checks,
      ok: !failure,
      ms: Date.now() - started,
      ...(failure ? { failure: failure.split("\n").slice(0, 3).join(" | ") } : {}),
    });
  }
  if (failure) {
    process.stderr.write(`${failure}\n`);
    process.exit(2);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();

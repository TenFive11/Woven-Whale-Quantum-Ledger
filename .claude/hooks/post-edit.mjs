#!/usr/bin/env node
// PostToolUse check after Edit/Write. Exit 2 sends the failure back to Claude.
//   TS/TSX/MJS in the app: eslint on the file, then tsc --noEmit for TS.
//   Python:                syntax check.
//   .claude/state.json:    schema check.
//   .claude/settings.json, .mcp.json: JSON syntax check.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { projectDir, readPayload, relativeTo, tail, validateState } from "./lib.mjs";

/** Which checks apply to a project-relative path. */
export function checksFor(rel) {
  if (rel === ".claude/state.json") return ["state"];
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
    if (check === "state" || check === "json") {
      let doc;
      try {
        doc = JSON.parse(readFileSync(abs, "utf8"));
      } catch (err) {
        return `${rel}: invalid JSON: ${err.message}`;
      }
      if (check === "state") {
        const problems = validateState(doc);
        if (problems.length) return `${rel}: ${problems.join("; ")}`;
      }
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
  const failure = runChecks(root, rel);
  if (failure) {
    process.stderr.write(`${failure}\n`);
    process.exit(2);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();

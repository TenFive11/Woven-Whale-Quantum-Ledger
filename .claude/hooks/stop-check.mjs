#!/usr/bin/env node
// Stop hook: before Claude finishes, run `npm run check` if app files changed.
// Exit 2 keeps Claude working and sends the failure back to it.
// A passing tree is fingerprinted so an unchanged tree is not re-checked.
// After MAX_BLOCKS consecutive failures it lets Claude stop and warns the user
// instead, so a check that cannot be fixed does not loop forever.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { git, projectDir, readPayload, tail } from "./lib.mjs";

export const MAX_BLOCKS = 3;

/** True if a project-relative path affects `npm run check`. */
export function affectsCheck(rel) {
  return (
    /^(src|public|\.claude\/hooks)\//.test(rel) ||
    /^(package(-lock)?\.json|vite\.config\.ts|tsconfig\.json|eslint\.config\.mjs)$/.test(rel)
  );
}

/** Paths in `git status --porcelain -z` output (rename sources included). */
export function parsePorcelainZ(out) {
  const entries = out.split("\0").filter(Boolean);
  const paths = [];
  for (let i = 0; i < entries.length; i++) {
    const status = entries[i].slice(0, 2);
    paths.push(entries[i].slice(3));
    if (status[0] === "R" || status[0] === "C") paths.push(entries[++i]);
  }
  return paths;
}

/** Fingerprint of the relevant changed files' current contents. */
function fingerprint(root, files) {
  const h = createHash("sha256");
  for (const rel of [...files].sort()) {
    const abs = path.join(root, rel);
    h.update(`${rel}\0`);
    h.update(existsSync(abs) ? readFileSync(abs) : "<deleted>");
    h.update("\0");
  }
  return h.digest("hex");
}

function loadMemo(file) {
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return { green: null, blocks: 0 };
  }
}

function main() {
  const payload = readPayload();
  const root = projectDir(payload);
  const status = git(root, ["status", "--porcelain", "-z", "--untracked-files=all"], {
    raw: true,
  });
  if (status === null) return;
  const files = parsePorcelainZ(status).filter(affectsCheck);
  if (files.length === 0) return;

  const dir = path.join(os.tmpdir(), "claude-stop-check");
  mkdirSync(dir, { recursive: true });
  const session = String(payload.session_id ?? "default").replace(/[^\w-]/g, "_");
  const memoFile = path.join(dir, `${session}.json`);
  const memo = loadMemo(memoFile);
  const print = fingerprint(root, files);
  if (memo.green === print) return;

  const r = spawnSync("npm", ["run", "--silent", "check"], { cwd: root, encoding: "utf8" });
  if (r.status === 0) {
    writeFileSync(memoFile, JSON.stringify({ green: print, blocks: 0 }));
    return;
  }
  const blocks = (memo.blocks ?? 0) + 1;
  writeFileSync(memoFile, JSON.stringify({ green: memo.green ?? null, blocks }));
  const output = tail(`${r.stdout ?? ""}${r.stderr ?? ""}${r.error ? String(r.error) : ""}`);
  if (blocks > MAX_BLOCKS) {
    writeFileSync(memoFile, JSON.stringify({ green: memo.green ?? null, blocks: 0 }));
    process.stdout.write(
      JSON.stringify({
        systemMessage: `npm run check still fails after ${MAX_BLOCKS} attempts; stopping anyway. Uncommitted changes are not green.`,
      }) + "\n",
    );
    return;
  }
  process.stderr.write(
    `npm run check fails on the uncommitted changes (attempt ${blocks}/${MAX_BLOCKS}). ` +
      `Fix the cause, or tell the user why it cannot be fixed.\n${output}\n`,
  );
  process.exit(2);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();

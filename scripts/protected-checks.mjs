#!/usr/bin/env node
// CI gate: fail if a pull request modifies or deletes a protected check (test
// files, verification suites) that exists on the base branch, unless the PR
// carries the `tests-approved` label.
//   usage: node scripts/protected-checks.mjs <base-ref>   (env PR_LABELS: JSON array of names)
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import { isProtectedCheck, parseNameStatusZ } from "../.claude/hooks/lib.mjs";

export const APPROVAL_LABEL = "tests-approved";

/** Protected checks that the diff modifies or deletes (additions are fine). */
export function changedChecks(entries) {
  return entries.filter((e) => e.status !== "A" && isProtectedCheck(e.path));
}

/** Parse the PR_LABELS env value (JSON array of strings); invalid input means no labels. */
export function parseLabels(raw) {
  try {
    const labels = JSON.parse(raw ?? "[]");
    return Array.isArray(labels) ? labels.filter((l) => typeof l === "string") : [];
  } catch {
    return [];
  }
}

function main() {
  const base = process.argv[2];
  if (!base) {
    process.stderr.write("usage: protected-checks.mjs <base-ref>\n");
    process.exit(2);
  }
  const out = execFileSync(
    "git",
    ["diff", "--name-status", "-z", "--no-renames", `${base}...HEAD`],
    {
      encoding: "utf8",
    },
  );
  const touched = changedChecks(parseNameStatusZ(out));
  if (touched.length === 0) {
    process.stdout.write("No existing checks were modified.\n");
    return;
  }
  const list = touched.map((e) => `  ${e.status} ${e.path}`).join("\n");
  if (parseLabels(process.env.PR_LABELS).includes(APPROVAL_LABEL)) {
    process.stdout.write(
      `Existing checks modified, approved by the '${APPROVAL_LABEL}' label:\n${list}\n`,
    );
    return;
  }
  process.stderr.write(
    `ERROR this PR modifies or deletes existing checks:\n${list}\n` +
      `A reviewer must confirm the change fixes the check, not the code under test, ` +
      `then add the '${APPROVAL_LABEL}' label.\n`,
  );
  process.exit(1);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();

#!/usr/bin/env node
// Failing-first classifier for verify.sh. A failing-first check runs a test file on the commit
// before its change; it passes only if that run fails with exactly the expected assertion
// failures (failing-first.json), never because of an import, dependency or infrastructure error.
//
//   node failing-first.mjs <failing-first.json> <check> <commit> <test file> <log> <exit status>
//
// Exit 0: accepted (prints the summary). Exit 1: rejected (prints every reason). Exit 2: usage.
// Node standard library only. Unittest output (python3 -I <file>) and TAP (node --test
// --test-reporter=tap) are understood.
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** Python exceptions that mean the run never reached the behaviour under test. */
export const INFRA_PY = new Set([
  "ImportError",
  "ModuleNotFoundError",
  "SyntaxError",
  "IndentationError",
  "TabError",
  "OSError",
  "FileNotFoundError",
  "PermissionError",
  "IsADirectoryError",
  "NotADirectoryError",
  "ConnectionError",
  "ConnectionRefusedError",
  "ConnectionResetError",
  "BrokenPipeError",
  "TimeoutError",
  "MemoryError",
  "RecursionError",
  "KeyboardInterrupt",
  "SystemExit",
  "subprocess.CalledProcessError",
  "subprocess.TimeoutExpired",
  "ssl.SSLError",
  "unittest.SkipTest",
]);

/** Node error codes that mean a test file or one of its dependencies could not even load. */
export const INFRA_NODE = new Set([
  "ERR_MODULE_NOT_FOUND",
  "ERR_REQUIRE_ESM",
  "ERR_UNKNOWN_FILE_EXTENSION",
  "ERR_UNSUPPORTED_DIR_IMPORT",
  "ERR_INVALID_PACKAGE_CONFIG",
  "ERR_IMPORT_ATTRIBUTE_MISSING",
  "ERR_TEST_FAILURE",
  "ENOMEM",
  "EACCES",
]);

const SEPARATOR = /^(=+|-+)$/;

/** The exception type at the end of a unittest traceback block. */
function exceptionOf(lines) {
  let start = -1;
  lines.forEach((l, i) => {
    if (l.startsWith("Traceback (most recent call last):")) start = i;
  });
  if (start === -1) return null;
  for (let i = start + 1; i < lines.length; i++) {
    const l = lines[i];
    if (!l || /^\s/.test(l)) continue;
    const m = l.match(/^([A-Za-z_][\w.]*)(?::|$)/);
    return m ? m[1].replace(/^builtins\./, "") : l;
  }
  return null;
}

/**
 * Parse `python -m unittest`-style output: the FAIL and ERROR blocks (test id, exception), the
 * "Ran N tests" line and the final OK or FAILED (...) counts.
 */
export function parseUnittest(text) {
  const lines = text.split("\n");
  const blocks = [];
  let ran = null;
  let status = null;
  const counts = { failures: 0, errors: 0, skipped: 0, expected_failures: 0, unexpected_successes: 0 };
  for (let i = 0; i < lines.length; i++) {
    const head = lines[i].match(/^(FAIL|ERROR): (\S+) \(([^)]*)\)(.*)$/);
    if (head && i > 0 && /^=+$/.test(lines[i - 1])) {
      const [, kind, method, where, rest] = head;
      let id = where.replace(/^__main__\./, "");
      if (!id.endsWith(`.${method}`) && id !== method) id = `${id}.${method}`;
      id = (id + rest).trim();
      // The header may be followed by the test's docstring; the traceback starts after the dashes.
      let j = i + 1;
      while (j < lines.length && !/^-+$/.test(lines[j])) j++;
      j++;
      const body = [];
      for (; j < lines.length && !SEPARATOR.test(lines[j]); j++) body.push(lines[j]);
      blocks.push({ kind, test: id, exception: exceptionOf(body) });
      i = j - 1;
      continue;
    }
    const r = lines[i].match(/^Ran (\d+) tests? in /);
    if (r) ran = Number(r[1]);
    const s = lines[i].match(/^(OK|FAILED)(?: \((.*)\))?$/);
    if (s && ran !== null) {
      status = s[1];
      for (const kv of (s[2] ?? "").split(",").map((x) => x.trim()).filter(Boolean)) {
        const [k, v] = kv.split("=");
        counts[k.replace(/ /g, "_")] = Number(v);
      }
    }
  }
  return { ran, status, counts, blocks };
}

/**
 * Parse TAP from `node --test --test-reporter=tap`: the final counts and every failing leaf test
 * (its full name, joined with " > ", and the error code from its YAML block).
 */
export function parseTap(text) {
  const lines = text.split("\n");
  const out = { tests: null, pass: null, fail: null, cancelled: null, skipped: null, todo: null, failed: [] };
  const stack = [];
  for (let i = 0; i < lines.length; i++) {
    const sub = lines[i].match(/^(\s*)# Subtest: (.*)$/);
    if (sub) {
      const depth = sub[1].length / 4;
      stack.length = depth;
      stack[depth] = sub[2];
      continue;
    }
    const t = lines[i].match(/^(\s*)not ok \d+ - (.*?)(?: # (?:SKIP|TODO).*)?$/);
    if (t) {
      const depth = t[1].length / 4;
      let failureType = null;
      let code = null;
      for (let j = i + 1; j < lines.length && !/^\s*(?:not )?ok \d+ /.test(lines[j]) && !/^\s*# Subtest:/.test(lines[j]); j++) {
        const f = lines[j].match(/^\s+failureType: '([^']+)'$/);
        if (f && !failureType) failureType = f[1];
        const c = lines[j].match(/^\s+code: '?([A-Za-z_0-9]+)'?$/);
        if (c && !code) code = c[1];
      }
      const name = [...stack.slice(0, depth), t[2]].join(" > ");
      if (failureType !== "subtestsFailed") out.failed.push({ name, code, failureType });
      continue;
    }
    const c = lines[i].match(/^# (tests|pass|fail|cancelled|skipped|todo) (\d+)$/);
    if (c) out[c[1]] = Number(c[2]);
  }
  return out;
}

const sameSet = (a, b) => a.length === b.length && [...a].sort().every((x, i) => x === [...b].sort()[i]);

function classifyUnittest(text, rc, sig) {
  const reasons = [];
  const p = parseUnittest(text);
  if (p.ran === null || p.status === null) {
    const tb = text.match(/^([A-Za-z_][\w.]*(?:Error|Exception))\b/m);
    reasons.push(`no unittest summary (the file did not run${tb ? `: ${tb[1]}` : ""})`);
    return { ok: false, reasons, summary: "" };
  }
  const summary = `Ran ${p.ran}, ${p.status} (failures=${p.counts.failures}, errors=${p.counts.errors}, skipped=${p.counts.skipped})`;
  if (p.status !== "FAILED") reasons.push(`the run passed (${p.status}): the test does not fail on this commit`);
  if (rc !== 1) reasons.push(`exit status ${rc}, not unittest's 1 for failed tests`);
  for (const b of p.blocks) {
    if (INFRA_PY.has(b.exception)) reasons.push(`${b.kind} ${b.test}: ${b.exception} is an import, dependency or infrastructure error`);
    if (b.kind === "FAIL" && b.exception !== "AssertionError") reasons.push(`FAIL ${b.test}: ${b.exception}, not an AssertionError`);
  }
  if (p.ran !== sig.ran) reasons.push(`ran ${p.ran} tests, expected ${sig.ran}`);
  for (const k of ["failures", "errors", "skipped"]) {
    if ((p.counts[k] ?? 0) !== (sig[k] ?? 0)) reasons.push(`${k}=${p.counts[k] ?? 0}, expected ${sig[k] ?? 0}`);
  }
  const failed = p.blocks.filter((b) => b.kind === "FAIL").map((b) => b.test);
  const errored = p.blocks.filter((b) => b.kind === "ERROR").map((b) => `${b.test}: ${b.exception}`);
  const wantErrored = (sig.errored ?? []).map((e) => `${e.test}: ${e.exception}`);
  if (!sameSet(failed, sig.failed ?? [])) {
    const extra = failed.filter((x) => !sig.failed.includes(x));
    const missing = sig.failed.filter((x) => !failed.includes(x));
    reasons.push(`failing tests differ: unexpected [${extra.join(", ")}], missing [${missing.join(", ")}]`);
  }
  if (!sameSet(errored, wantErrored)) {
    const extra = errored.filter((x) => !wantErrored.includes(x));
    const missing = wantErrored.filter((x) => !errored.includes(x));
    reasons.push(`errors differ: unexpected [${extra.join(", ")}], missing [${missing.join(", ")}]`);
  }
  return { ok: reasons.length === 0, reasons, summary };
}

function classifyTap(text, rc, sig) {
  const reasons = [];
  const t = parseTap(text);
  if (t.tests === null || t.fail === null) {
    return { ok: false, reasons: ["no TAP summary (the file did not run)"], summary: "" };
  }
  const summary = `tests ${t.tests}, pass ${t.pass}, fail ${t.fail}`;
  if (t.fail === 0) reasons.push("the run passed: the test does not fail on this commit");
  if (rc !== 1) reasons.push(`exit status ${rc}, not node --test's 1 for failed tests`);
  if (t.cancelled) reasons.push(`${t.cancelled} tests cancelled`);
  for (const k of ["tests", "pass", "fail"]) {
    if (t[k] !== sig[k]) reasons.push(`${k} ${t[k]}, expected ${sig[k]}`);
  }
  const allowedCodes = new Map((sig.failed ?? []).map((f) => [f.name, f.code]));
  for (const f of t.failed) {
    if (f.failureType !== "testCodeFailure") reasons.push(`${f.name}: ${f.failureType}, not a test assertion failure`);
    if (INFRA_NODE.has(f.code)) reasons.push(`${f.name}: ${f.code} is an import, dependency or infrastructure error`);
    if (!allowedCodes.has(f.name)) reasons.push(`unexpected failing test: ${f.name} (${f.code})`);
    else if (allowedCodes.get(f.name) !== f.code) reasons.push(`${f.name}: ${f.code}, expected ${allowedCodes.get(f.name)}`);
  }
  for (const name of allowedCodes.keys()) {
    if (!t.failed.some((f) => f.name === name)) reasons.push(`expected failing test did not fail: ${name}`);
  }
  return { ok: reasons.length === 0, reasons, summary };
}

/** Classify one run (its combined output and exit status) under a check's signature. */
export function classify(text, rc, sig) {
  if (sig.runner === "unittest") return classifyUnittest(text, rc, sig);
  if (sig.runner === "node-tap") return classifyTap(text, rc, sig);
  return { ok: false, reasons: [`unknown runner ${sig.runner}`], summary: "" };
}

/** Load failing-first.json and refuse a signature that could accept an infrastructure error. */
export function loadSignatures(file) {
  const data = JSON.parse(readFileSync(file, "utf8"));
  for (const [name, c] of Object.entries(data.checks ?? {})) {
    for (const k of ["commit", "file", "runner", "log"]) {
      if (typeof c[k] !== "string" || !c[k]) throw new Error(`${name}: "${k}" is required`);
    }
    if (c.runner === "unittest") {
      for (const k of ["ran", "failures", "errors", "skipped"]) {
        if (!Number.isInteger(c[k])) throw new Error(`${name}: "${k}" must be an integer`);
      }
      if (!Array.isArray(c.failed) || c.failed.length !== c.failures) {
        throw new Error(`${name}: "failed" must list exactly ${c.failures} tests`);
      }
      if (!Array.isArray(c.errored) || c.errored.length !== c.errors) {
        throw new Error(`${name}: "errored" must list exactly ${c.errors} tests`);
      }
      for (const e of c.errored) {
        if (INFRA_PY.has(e.exception)) throw new Error(`${name}: ${e.exception} is an infrastructure error, never an expected failure`);
      }
    } else if (c.runner === "node-tap") {
      if (!Array.isArray(c.failed) || c.failed.length !== c.fail) throw new Error(`${name}: "failed" must list exactly ${c.fail} tests`);
      for (const f of c.failed) {
        if (INFRA_NODE.has(f.code)) throw new Error(`${name}: ${f.code} is an infrastructure error, never an expected failure`);
      }
    } else {
      throw new Error(`${name}: unknown runner ${c.runner}`);
    }
  }
  return data;
}

function main(argv) {
  if (argv.length !== 6) {
    process.stderr.write("usage: failing-first.mjs <failing-first.json> <check> <commit> <test file> <log> <exit status>\n");
    return 2;
  }
  const [sigFile, name, commit, file, log, status] = argv;
  const { checks } = loadSignatures(sigFile);
  const sig = checks[name];
  const say = (verdict, lines) => process.stdout.write(`failing-first: ${name}: ${verdict}\n${lines.map((l) => `  ${l}\n`).join("")}`);
  if (!sig) {
    say("rejected", [`no expected failure is recorded for this check in ${sigFile}`]);
    return 1;
  }
  if (sig.commit !== commit || sig.file !== file) {
    say("rejected", [`the check is ${sig.file} on ${sig.commit}, not ${file} on ${commit}`]);
    return 1;
  }
  const v = classify(readFileSync(log, "utf8"), Number(status), sig);
  say(v.ok ? `accepted: ${v.summary}, the expected assertion failures` : "rejected", v.ok ? [] : [v.summary, ...v.reasons].filter(Boolean));
  return v.ok ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}

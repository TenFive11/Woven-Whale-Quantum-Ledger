// The independent verification kit (scripts/verify-kit/): expected.json is valid and every line
// it expects is quoted from committed evidence; run-kit.sh parses, refuses a dirty tree, has
// --quick, and names every step that expected.json names. A full kit run takes over an hour, so
// run-kit.sh is checked statically and through its --list mode only. Temp dirs only.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const KIT = path.join(ROOT, "scripts", "verify-kit");
const RUN = path.join(KIT, "run-kit.sh");
const EXPECTED = path.join(KIT, "expected.json");
const sha256 = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");
const HEX64 = /^[0-9a-f]{64}$/;
const KINDS = ["line", "re", "absent_re", "exit", "ordered_lines"];

const roots = [];
after(() => roots.forEach((d) => rmSync(d, { recursive: true, force: true })));
function temp(prefix) {
  const d = mkdtempSync(path.join(tmpdir(), prefix));
  roots.push(d);
  return d;
}
const git = (cwd, ...args) =>
  spawnSync(
    "git",
    [
      "-c",
      "user.name=kit-test",
      "-c",
      "user.email=kit-test@invalid",
      "-c",
      "commit.gpgsign=false",
      ...args,
    ],
    {
      cwd,
      encoding: "utf8",
    },
  );
const shallow = () => git(ROOT, "rev-parse", "--is-shallow-repository").stdout.trim() === "true";
const loadExpected = () => JSON.parse(readFileSync(EXPECTED, "utf8"));
const kindOf = (item) => KINDS.filter((k) => k in item);

/** Does `text` (one cited line, or a commit message quote) satisfy the expectation `item`? */
function satisfies(item, text) {
  if ("line" in item) return text.includes(item.line);
  if ("re" in item) return new RegExp(item.re).test(text);
  if ("exit" in item) return new RegExp(`exit(=| status )${item.exit}\\b`).test(text);
  return false;
}

/** Run run-kit.sh in `cwd` with `args`; never inherits a dirty-tree override from the env. */
function runKit(args, cwd = ROOT) {
  return spawnSync("bash", [RUN, ...args], { cwd, encoding: "utf8", timeout: 60_000 });
}

describe("verify-kit expected.json", () => {
  it("is valid: schema, label, pinned runner, frozen files and a non-empty step list", () => {
    const e = loadExpected();
    assert.equal(e.schema, "woven-verify-kit/1");
    assert.match(e.label, /Measured/);
    assert.match(e.label, /proves nothing/);
    assert.equal(e.pinned_runner.path, "verification/run_p5_multiheight_testnet.py");
    assert.equal(
      e.pinned_runner.sha256,
      "7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d",
    );
    assert.ok(Object.keys(e.frozen_files.sha256).length >= 19, "the 19 M1 files frozen at a616149");
    assert.ok(Array.isArray(e.steps) && e.steps.length > 0);
    const ids = e.steps.map((s) => s.id);
    assert.equal(new Set(ids).size, ids.length, "step ids are unique");
    for (const s of e.steps) {
      assert.match(s.id, /^[a-z0-9_]+$/, `step id ${s.id}`);
      assert.ok(["all", "full"].includes(s.mode), `${s.id}: mode is all or full`);
      assert.ok(Array.isArray(s.needs), `${s.id}: needs is a list`);
      for (const n of s.needs)
        assert.ok(["root", "net", "java", "ptrace"].includes(n), `${s.id}: need ${n}`);
      assert.equal(typeof s.title, "string");
      assert.ok(
        Array.isArray(s.expect) && s.expect.length > 0,
        `${s.id}: at least one expected line`,
      );
      for (const item of s.expect) {
        assert.equal(
          kindOf(item).length,
          1,
          `${s.id}: exactly one of ${KINDS.join(", ")}: ${JSON.stringify(item)}`,
        );
        if ("re" in item || "absent_re" in item) new RegExp(item.re ?? item.absent_re);
      }
    }
  });

  it("the pinned runner and every frozen file have the sha256 expected.json records", () => {
    const e = loadExpected();
    assert.equal(sha256(path.join(ROOT, e.pinned_runner.path)), e.pinned_runner.sha256);
    for (const [rel, want] of Object.entries(e.frozen_files.sha256)) {
      assert.match(want, HEX64, rel);
      assert.equal(sha256(path.join(ROOT, rel)), want, `${rel} differs from a616149`);
    }
    // The checksums are the frozen test's own constants, not a second recording.
    const frozen = readFileSync(path.join(ROOT, e.frozen_files.source.path), "utf8");
    for (const [rel, want] of Object.entries(e.frozen_files.sha256)) {
      assert.ok(
        frozen.includes(`"${rel}": "${want}"`),
        `${rel} is not quoted from ${e.frozen_files.source.path}`,
      );
    }
    assert.ok(frozen.includes(e.pinned_runner.sha256));
  });

  it("every source path it cites exists, and every cited line holds the expected text", () => {
    const e = loadExpected();
    const sources = [e.pinned_runner.source, e.frozen_files.source];
    for (const s of e.steps) for (const item of s.expect) sources.push(item.source);
    for (const src of sources) {
      assert.ok(src && (src.path || src.commit), `a source is required: ${JSON.stringify(src)}`);
      if (src.path)
        assert.ok(existsSync(path.join(ROOT, src.path)), `cited path is missing: ${src.path}`);
    }
    for (const s of e.steps) {
      for (const item of s.expect) {
        const src = item.source;
        if ("ordered_lines" in item) {
          const lines = readFileSync(path.join(ROOT, item.ordered_lines.path), "utf8").split("\n");
          assert.ok(existsSync(path.join(ROOT, item.ordered_lines.path)));
          assert.ok(
            item.ordered_lines.from >= 1 && item.ordered_lines.to <= lines.length,
            `${s.id}: range`,
          );
          continue;
        }
        if ("absent_re" in item) {
          assert.ok(src.path, `${s.id}: an absent pattern cites a log`);
          const text = readFileSync(path.join(ROOT, src.path), "utf8");
          assert.ok(
            !new RegExp(item.absent_re, "m").test(text),
            `${s.id}: ${item.absent_re} occurs in ${src.path}`,
          );
          continue;
        }
        if (src.path) {
          const lines = readFileSync(path.join(ROOT, src.path), "utf8").split("\n");
          assert.ok(
            Number.isInteger(src.line) && src.line >= 1 && src.line <= lines.length,
            `${s.id}: ${src.path}:${src.line}`,
          );
          assert.ok(
            satisfies(item, lines[src.line - 1]),
            `${s.id}: ${src.path}:${src.line} does not hold ${JSON.stringify(item)}`,
          );
        } else {
          assert.equal(typeof src.quote, "string", `${s.id}: a commit source quotes its message`);
          assert.ok(
            satisfies(item, src.quote),
            `${s.id}: the quote does not hold ${JSON.stringify(item)}`,
          );
        }
      }
    }
  });

  it("every commit it cites exists and its message holds the quote", (t) => {
    if (shallow()) return t.skip("shallow clone: commit messages are not available");
    const e = loadExpected();
    for (const s of e.steps) {
      for (const item of s.expect) {
        if (!item.source.commit) continue;
        const r = git(ROOT, "show", "-s", "--format=%B", item.source.commit);
        assert.equal(r.status, 0, `${s.id}: commit ${item.source.commit} is missing`);
        assert.ok(
          r.stdout.includes(item.source.quote),
          `${s.id}: ${item.source.commit} does not say ${item.source.quote}`,
        );
      }
    }
  });
});

describe("verify-kit run-kit.sh", () => {
  it("passes bash -n", () => {
    const r = spawnSync("bash", ["-n", RUN], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
  });

  it("runs Python as python3 -I under nice -n 19, never with -O", () => {
    const text = readFileSync(RUN, "utf8");
    const code = text
      .split("\n")
      .filter((l) => !/^\s*#/.test(l))
      .join("\n");
    assert.ok(!/\s-O{1,2}\b/.test(code), "no -O anywhere");
    assert.match(code, /nice -n 19 "\$py" -I /);
    assert.ok(
      !/python3(\.[0-9]+)?\s+(?!-I)[^\s|;&]*\.py\b/.test(code),
      "every python3 call of a script takes -I",
    );
    assert.ok(!/"\$py"\s+(?!-I)/.test(code), 'every "$py" call takes -I');
  });

  it("has --quick, and --list --quick names each long runner it skips", () => {
    const text = readFileSync(RUN, "utf8");
    assert.match(text, /--quick\)/);
    const r = runKit(["--list", "--quick"]);
    assert.equal(r.status, 0, r.stderr);
    const e = loadExpected();
    for (const s of e.steps.filter((x) => x.mode === "full")) {
      assert.match(
        r.stdout,
        new RegExp(`^${s.id}\\s.*SKIPPED \\(--quick\\)`, "m"),
        `${s.id} is listed as skipped`,
      );
    }
    for (const id of ["witness_faults", "anchor_sim_full"]) {
      assert.ok(
        e.steps.find((x) => x.id === id && x.mode === "full"),
        `${id} is a long runner`,
      );
    }
  });

  it("every step named in expected.json appears in run-kit.sh, and the reverse", () => {
    const text = readFileSync(RUN, "utf8");
    const listed = runKit(["--list"]);
    assert.equal(listed.status, 0, listed.stderr);
    const ids = listed.stdout
      .split("\n")
      .filter(Boolean)
      .map((l) => l.split(/\s+/)[0]);
    const e = loadExpected();
    for (const s of e.steps) {
      assert.ok(text.includes(s.id), `${s.id} is not in run-kit.sh`);
      assert.ok(ids.includes(s.id), `${s.id} is not in run-kit.sh --list`);
    }
    for (const id of ids)
      assert.ok(
        e.steps.some((s) => s.id === id),
        `run-kit.sh step ${id} has no expected.json entry`,
      );
  });

  it("refuses a dirty tree before running anything, and names --allow-dirty", () => {
    const repo = temp("vkit-repo-");
    const out = path.join(temp("vkit-out-"), "out");
    mkdirSync(path.join(repo, "scripts", "verify-kit"), { recursive: true });
    copyFileSync(RUN, path.join(repo, "scripts", "verify-kit", "run-kit.sh"));
    copyFileSync(EXPECTED, path.join(repo, "scripts", "verify-kit", "expected.json"));
    assert.equal(git(repo, "init", "-q").status, 0);
    assert.equal(git(repo, "add", "-A").status, 0);
    assert.equal(git(repo, "commit", "-q", "-m", "kit").status, 0);
    writeFileSync(path.join(repo, "untracked.txt"), "dirty\n");
    const r = runKit(["--repo", repo, "--out", out], repo);
    assert.equal(r.status, 3, `exit ${r.status}: ${r.stdout}${r.stderr}`);
    assert.match(r.stderr, /dirty/i);
    assert.match(r.stderr, /--allow-dirty/);
    const logs = existsSync(out)
      ? readdirSync(out).filter((f) => f.endsWith(".out") && f !== "preflight.out")
      : [];
    assert.deepEqual(logs, [], "no step ran");
  });
});

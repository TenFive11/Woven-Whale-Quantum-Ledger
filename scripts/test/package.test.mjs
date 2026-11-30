// The offline package scripts (scripts/package/): the failing-first classifier that verify.sh
// applies, verify.sh itself (statically: a full run takes 85 minutes), the toolchain companion
// archive, and the package layout. Everything runs in temporary directories.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { classify, loadSignatures, parseTap, parseUnittest } from "../package/failing-first.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const PKG = path.join(ROOT, "scripts", "package");
const SIGS = path.join(PKG, "failing-first.json");
const read = (rel) => readFileSync(path.join(ROOT, rel), "utf8");
const sha256 = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");

const roots = [];
after(() => roots.forEach((d) => rmSync(d, { recursive: true, force: true })));
function temp(prefix) {
  const d = mkdtempSync(path.join(tmpdir(), prefix));
  roots.push(d);
  return d;
}

/** Run a command; a nested `node --test` must not inherit this runner's child-process context. */
function run(cmd, args, opts = {}) {
  const env = { ...process.env, GIT_CONFIG_NOSYSTEM: "1", ...opts.env };
  delete env.NODE_TEST_CONTEXT;
  const r = spawnSync(cmd, args, { encoding: "utf8", ...opts, env });
  return { status: r.status, out: (r.stdout ?? "") + (r.stderr ?? "") };
}

function git(dir, ...args) {
  const r = run("git", args, { cwd: dir });
  assert.equal(r.status, 0, `git ${args.join(" ")}: ${r.out}`);
  return r.out.trim();
}

/** Run a Python unittest file from a temporary directory and classify it under `sig`. */
function runPython(source, sig) {
  const d = temp("ff-py-");
  writeFileSync(path.join(d, "test_case.py"), source);
  const r = run("python3", ["-I", path.join(d, "test_case.py")], { cwd: d });
  return { ...r, verdict: classify(r.out, r.status, sig) };
}

function runNode(source, sig) {
  const d = temp("ff-node-");
  writeFileSync(path.join(d, "case.test.mjs"), source);
  const r = run(process.execPath, ["--test", "--test-reporter=tap", path.join(d, "case.test.mjs")], { cwd: d });
  return { ...r, verdict: classify(r.out, r.status, sig) };
}

const PY_SIG = {
  runner: "unittest",
  ran: 2,
  failures: 1,
  errors: 0,
  skipped: 0,
  failed: ["FeatureTest.test_the_feature_exists"],
  errored: [],
};
const PY_ASSERTION = `import unittest
class FeatureTest(unittest.TestCase):
    def test_the_feature_exists(self):
        self.assertTrue(False, "no feature in this code")
    def test_something_else(self):
        self.assertEqual(1, 1)
if __name__ == "__main__":
    unittest.main()
`;

describe("failing first: the classifier", () => {
  const { checks } = loadSignatures(SIGS);

  it("names the six failing-first checks, each with a recorded log and a source", () => {
    assert.deepEqual(Object.keys(checks).sort(), [
      "exact_target_test_fails_on_ebc0016",
      "harness_map_test_fails_on_913f8ec",
      "registration_test_fails_on_e7e881d",
      "round_deadline_test_fails_on_75d3d40",
      "round_deadline_test_fails_on_9a4fed9",
      "witness_anchor_test_fails_on_5c3fb93",
    ]);
    for (const [name, c] of Object.entries(checks)) {
      assert.ok(existsSync(path.join(ROOT, c.log)), `${name}: ${c.log}`);
      if (c.before_log) assert.ok(existsSync(path.join(ROOT, c.before_log)), `${name}: ${c.before_log}`);
      assert.ok(existsSync(path.join(ROOT, c.file)), `${name}: ${c.file}`);
      assert.ok(name.endsWith(c.commit), name);
    }
  });

  it("accepts each recorded failing-first log under its own signature, and no other", () => {
    for (const [name, c] of Object.entries(checks)) {
      const log = read(c.log);
      const v = classify(log, 1, c);
      assert.ok(v.ok, `${name}: ${v.reasons.join("; ")}`);
      for (const [other, o] of Object.entries(checks)) {
        if (other !== name) assert.ok(!classify(log, 1, o).ok, `${name}'s log passes as ${other}`);
      }
    }
  });

  it("parses unittest output: counts, failing tests with subtests, errors with their exception", () => {
    const p = parseUnittest(read(checks.exact_target_test_fails_on_ebc0016.log));
    assert.equal(p.ran, 22);
    assert.deepEqual([p.counts.failures, p.counts.errors], [11, 2]);
    assert.ok(p.blocks.some((b) => b.kind === "ERROR" && b.exception === "AttributeError"));
    const q = parseUnittest(read(checks.round_deadline_test_fails_on_9a4fed9.log));
    assert.ok(q.blocks.some((b) => b.test.endsWith("[all anchored]")));
    assert.ok(q.blocks.every((b) => b.exception === "AssertionError"));
    const t = parseTap(read(checks.harness_map_test_fails_on_913f8ec.log));
    assert.deepEqual([t.tests, t.pass, t.fail], [7, 2, 5]);
  });

  it("accepts a real run whose only failures are the expected assertion failures", () => {
    const r = runPython(PY_ASSERTION, PY_SIG);
    assert.notEqual(r.status, 0);
    assert.ok(r.verdict.ok, r.verdict.reasons.join("; "));
  });

  it("rejects a passing run, even one that exits non-zero", () => {
    const pass = PY_ASSERTION.replace("self.assertTrue(False", "self.assertTrue(True");
    const r = runPython(pass, PY_SIG);
    assert.equal(r.status, 0);
    assert.ok(!r.verdict.ok);
    assert.ok(!classify(r.out, 1, PY_SIG).ok, "an OK summary is never a failing-first pass");
  });

  it("rejects a run that fails on an import error (module not found)", () => {
    const r = runPython("import not_a_real_module_for_this_test\n" + PY_ASSERTION, PY_SIG);
    assert.notEqual(r.status, 0);
    assert.match(r.out, /ModuleNotFoundError/);
    assert.ok(!r.verdict.ok);
    assert.match(r.verdict.reasons.join(" "), /ModuleNotFoundError|no unittest summary/);
  });

  it("rejects an ImportError inside a test, even one that a signature lists", () => {
    const src = PY_ASSERTION.replace(
      "self.assertEqual(1, 1)",
      "from json import not_a_name_in_json  # noqa",
    );
    const sig = { ...PY_SIG, errors: 1, errored: [{ test: "FeatureTest.test_something_else", exception: "ImportError" }] };
    const r = runPython(src, sig);
    assert.match(r.out, /ImportError/);
    assert.ok(!r.verdict.ok);
    assert.match(r.verdict.reasons.join(" "), /ImportError/);
    assert.ok(!runPython(src, PY_SIG).verdict.ok);
  });

  it("rejects a run that fails on a missing dependency (an absent openssl binary)", () => {
    const src = PY_ASSERTION.replace(
      "self.assertEqual(1, 1)",
      'import subprocess; subprocess.run(["openssl-not-installed-here", "version"], check=True)',
    );
    const r = runPython(src, PY_SIG);
    assert.match(r.out, /FileNotFoundError/);
    assert.ok(!r.verdict.ok);
    assert.match(r.verdict.reasons.join(" "), /FileNotFoundError/);
  });

  it("rejects a run with an unexpected extra failure or a different failing test", () => {
    const two = PY_ASSERTION.replace("self.assertEqual(1, 1)", "self.assertEqual(1, 2)");
    assert.ok(!runPython(two, PY_SIG).verdict.ok);
    const renamed = PY_ASSERTION.replace("test_the_feature_exists", "test_another_feature");
    assert.ok(!runPython(renamed, PY_SIG).verdict.ok);
  });

  it("node --test: accepts the expected assertion failure, rejects a missing module and a pass", () => {
    const src = `import assert from "node:assert/strict";
import { describe, it } from "node:test";
describe("suite", () => {
  it("has the feature", () => assert.equal(1, 2));
  it("passes", () => assert.equal(1, 1));
});
`;
    const sig = { runner: "node-tap", tests: 2, pass: 1, fail: 1, failed: [{ name: "suite > has the feature", code: "ERR_ASSERTION" }] };
    const ok = runNode(src, sig);
    assert.ok(ok.verdict.ok, ok.verdict.reasons.join("; ") + "\n" + ok.out);
    const missing = runNode(`import "./not-there.mjs";\n` + src, sig);
    assert.match(missing.out, /ERR_MODULE_NOT_FOUND/);
    assert.ok(!missing.verdict.ok);
    const pass = runNode(src.replace("assert.equal(1, 2)", "assert.equal(2, 2)"), sig);
    assert.ok(!pass.verdict.ok);
  });

  it("refuses a signature that would accept an infrastructure error", () => {
    const d = temp("ff-sig-");
    const bad = {
      checks: {
        x_fails_on_abc1234: {
          ...PY_SIG,
          commit: "abc1234",
          file: "verification/x.py",
          log: "x",
          errors: 1,
          errored: [{ test: "A.test_b", exception: "ModuleNotFoundError" }],
        },
      },
    };
    writeFileSync(path.join(d, "sig.json"), JSON.stringify(bad));
    assert.throws(() => loadSignatures(path.join(d, "sig.json")), /ModuleNotFoundError/);
  });

  it("the command line: exit 0 on the expected failure, 1 otherwise, and the commit and file must match", () => {
    const c = checks.witness_anchor_test_fails_on_5c3fb93;
    const cli = (...args) => run(process.execPath, [path.join(PKG, "failing-first.mjs"), SIGS, ...args]);
    const log = path.join(ROOT, c.log);
    const good = cli("witness_anchor_test_fails_on_5c3fb93", c.commit, c.file, log, "1");
    assert.equal(good.status, 0, good.out);
    assert.match(good.out, /accepted/);
    assert.equal(cli("witness_anchor_test_fails_on_5c3fb93", c.commit, c.file, log, "0").status, 1);
    assert.equal(cli("witness_anchor_test_fails_on_5c3fb93", "ebc0016", c.file, log, "1").status, 1);
    assert.equal(cli("no_such_check", c.commit, c.file, log, "1").status, 1);
  });
});

describe("verify.sh", () => {
  const text = read("scripts/package/verify.sh");
  const { checks } = loadSignatures(SIGS);

  it("is valid bash, parameterised by REV, with the file-capture and reap fixes", () => {
    assert.equal(run("bash", ["-n", path.join(PKG, "verify.sh")]).status, 0);
    assert.match(text, /^REV=[0-9a-f]{7}$/m);
    assert.match(text, /^BRANCH=\S+$/m);
    assert.match(text, /^reap\(\) \{ pkill -f/m);
    assert.match(text, /reap\n\}/, "every step ends with a reap");
    assert.match(text, /expect\(\) \{ local pat="\$1" f rc; shift; f="\$\(mktemp -p "\$WORK"\)"; "\$@" > "\$f" 2>&1/);
    assert.match(text, /\^cargo 1\\\.97\\\.0 /);
  });

  it("accepts a failing-first run only through the classifier, for each of the six checks", () => {
    assert.doesNotMatch(text, /! \( cd "\$d" && "\$@" "\$d\/\$f" \)/, "the old any-non-zero test is gone");
    assert.match(text, /node "\$HERE\/failing-first\.mjs" "\$HERE\/failing-first\.json"/);
    const steps = [...text.matchAll(/^step (\S+) fails_on (\S+) (\S+) (\S+) (.+)$/gm)];
    assert.equal(steps.length, 6);
    for (const [, step, name, commit, file, runner] of steps) {
      assert.equal(step, name);
      assert.ok(checks[name], name);
      assert.equal(checks[name].commit, commit, name);
      assert.equal(checks[name].file, file, name);
      assert.equal(checks[name].runner === "node-tap", runner.startsWith("node --test --test-reporter=tap"), name);
    }
  });

  it("scans the bundle's whole history with the credential scanner", () => {
    assert.match(text, /node "\$HERE\/secret-scan\.mjs" --repo "\$REPO"/);
  });
});

/** A fake rustup toolchain directory, small enough for a test. */
function fakeToolchain(version = "1.97.0") {
  const base = temp("ff-tc-");
  const dir = path.join(base, `${version}-x86_64-unknown-linux-gnu`);
  mkdirSync(path.join(dir, "bin"), { recursive: true });
  mkdirSync(path.join(dir, "lib", "rustlib", "x86_64-unknown-linux-gnu", "lib"), { recursive: true });
  const tool = (name, line) => {
    writeFileSync(path.join(dir, "bin", name), `#!/bin/sh\necho "${line}"\n`);
    chmodSync(path.join(dir, "bin", name), 0o755);
  };
  tool("cargo", `cargo ${version} (fake 2026-07-09)`);
  tool("rustc", `rustc ${version} (fake 2026-07-09)`);
  tool("cargo-clippy", `clippy 0.1.97 (fake 2026-07-09)`);
  const rl = path.join(dir, "lib", "rustlib");
  writeFileSync(path.join(rl, "multirust-channel-manifest.toml"), `manifest-version = "2"\ndate = "2026-07-09"\n\n[pkg.cargo]\nversion = "${version} (fake)"\n`);
  writeFileSync(path.join(rl, "components"), "cargo-x86_64-unknown-linux-gnu\nclippy-preview-x86_64-unknown-linux-gnu\n");
  writeFileSync(path.join(rl, "multirust-config.toml"), 'config_version = "1"\n');
  writeFileSync(path.join(rl, "x86_64-unknown-linux-gnu", "lib", "libstd-fake.rlib"), "not really a library\n");
  symlinkSync("libstd-fake.rlib", path.join(rl, "x86_64-unknown-linux-gnu", "lib", "libstd.rlib"));
  return dir;
}

describe("the Rust toolchain companion archive", () => {
  const NAME = "rust-toolchain-1.97.0-x86_64-unknown-linux-gnu";
  const build = (dir, out) => run("bash", [path.join(PKG, "build-toolchain.sh"), dir, out]);

  it("builds a deterministic tar.xz with its SHA-256 and the toolchain's channel manifest", () => {
    const tc = fakeToolchain();
    const out1 = temp("ff-tco1-");
    const r = build(tc, out1);
    assert.equal(r.status, 0, r.out);
    const files = readdirSync(out1).sort();
    assert.deepEqual(files, [
      `${NAME}.components`,
      `${NAME}.multirust-channel-manifest.toml`,
      `${NAME}.tar.xz`,
      `${NAME}.tar.xz.sha256`,
    ]);
    assert.equal(
      readFileSync(path.join(out1, `${NAME}.multirust-channel-manifest.toml`), "utf8"),
      readFileSync(path.join(tc, "lib", "rustlib", "multirust-channel-manifest.toml"), "utf8"),
    );
    const check = run("sha256sum", ["-c", `${NAME}.tar.xz.sha256`], { cwd: out1 });
    assert.equal(check.status, 0, check.out);
    assert.match(readFileSync(path.join(out1, `${NAME}.tar.xz.sha256`), "utf8"), new RegExp(`^[0-9a-f]{64}  ${NAME}\\.tar\\.xz$`, "m"));

    // The same toolchain with other mtimes gives the same bytes.
    utimesSync(path.join(tc, "bin", "cargo"), new Date(2020, 1, 1), new Date(2020, 1, 1));
    const out2 = temp("ff-tco2-");
    assert.equal(build(tc, out2).status, 0);
    assert.equal(sha256(path.join(out1, `${NAME}.tar.xz`)), sha256(path.join(out2, `${NAME}.tar.xz`)));

    const list = run("tar", ["-tvJf", path.join(out1, `${NAME}.tar.xz`)], { env: { TZ: "UTC" } });
    assert.equal(list.status, 0, list.out);
    assert.match(list.out, /^-rwxr-xr-x 0\/0 .* 2026-07-09 00:00 1\.97\.0-x86_64-unknown-linux-gnu\/bin\/cargo$/m);
    assert.match(list.out, /libstd\.rlib -> libstd-fake\.rlib$/m);
  });

  it("installs offline: extracted, its bin/cargo reports 1.97.0 (the PATH method)", () => {
    const out = temp("ff-tci-");
    assert.equal(build(fakeToolchain(), out).status, 0);
    const dest = temp("ff-tcx-");
    assert.equal(run("tar", ["-xJf", path.join(out, `${NAME}.tar.xz`), "-C", dest]).status, 0);
    const bin = path.join(dest, "1.97.0-x86_64-unknown-linux-gnu", "bin");
    const v = run("cargo", ["--version"], { env: { PATH: `${bin}:${process.env.PATH}` } });
    assert.match(v.out, /^cargo 1\.97\.0 /);
    assert.ok(statSync(path.join(bin, "cargo")).mode & 0o100);
  });

  it("refuses a directory with no channel manifest, or with another cargo version", () => {
    const noManifest = fakeToolchain();
    rmSync(path.join(noManifest, "lib", "rustlib", "multirust-channel-manifest.toml"));
    const a = build(noManifest, temp("ff-tcr-"));
    assert.notEqual(a.status, 0);
    assert.match(a.out, /multirust-channel-manifest\.toml/);
    const b = build(fakeToolchain("1.96.0"), temp("ff-tcr-"));
    assert.notEqual(b.status, 0);
    assert.match(b.out, /1\.97\.0/);
  });
});

describe("the REPRODUCE template", () => {
  it("explains the offline install of the separate, checksummed toolchain archive", () => {
    const text = read("scripts/package/REPRODUCE.md");
    assert.match(text, /a616149/);
    assert.match(text, /sha256sum -c rust-toolchain-1\.97\.0-x86_64-unknown-linux-gnu\.tar\.xz\.sha256/);
    assert.match(text, /tar -xJf rust-toolchain-1\.97\.0-x86_64-unknown-linux-gnu\.tar\.xz -C "\$\{RUSTUP_HOME:-\$HOME\/\.rustup\}\/toolchains"/);
    assert.match(text, /rustup toolchain link woven-1\.97\.0 /);
    assert.match(text, /export PATH=\S+\/1\.97\.0-x86_64-unknown-linux-gnu\/bin:\$PATH/);
    assert.match(text, /multirust-channel-manifest\.toml/);
    assert.match(text, /is \*\*not\*\* in this package/);
  });
});

describe("the package layout", () => {
  /** A small repository with the package's refs: two baseline tags, main and a branch. */
  function sourceRepo() {
    const dir = temp("ff-src-");
    git(dir, "init", "-q", "-b", "main");
    git(dir, "config", "user.name", "test");
    git(dir, "config", "user.email", "test@localhost");
    git(dir, "config", "commit.gpgsign", "false");
    git(dir, "config", "tag.gpgsign", "false");
    writeFileSync(path.join(dir, "README.md"), "# source\n");
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "first");
    git(dir, "tag", "-a", "v0.0-pre-p0-baseline", "-m", "baseline 0");
    mkdirSync(path.join(dir, "kernel"));
    writeFileSync(path.join(dir, "kernel", "Cargo.toml"), "[workspace]\n");
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "second");
    git(dir, "tag", "-a", "v0.1-research-baseline", "-m", "baseline 1");
    const main = git(dir, "rev-parse", "HEAD");
    git(dir, "checkout", "-q", "-b", "feature");
    writeFileSync(path.join(dir, "notes.md"), "on the branch\n");
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "third");
    const rev = git(dir, "rev-parse", "HEAD");
    // A later commit that must not be in the package.
    writeFileSync(path.join(dir, "later.md"), "after the package\n");
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "fourth");
    return { dir, main, rev, short: rev.slice(0, 7) };
  }

  /** Inputs that stand in for the npm cache, the vendored crates and the jar. */
  function inputs(short) {
    const d = temp("ff-in-");
    const tarxz = (top, name) => {
      mkdirSync(path.join(d, top), { recursive: true });
      writeFileSync(path.join(d, top, "x.txt"), `${top}\n`);
      assert.equal(run("tar", ["-cJf", path.join(d, name), "-C", d, top]).status, 0);
      return path.join(d, name);
    };
    const jar = path.join(d, "tla2tools.jar");
    writeFileSync(jar, "not a jar\n");
    const reproduce = path.join(d, "REPRODUCE.md");
    writeFileSync(reproduce, `# The package at ${short}\n`);
    const documentation = path.join(d, "DOCUMENTATION.md");
    writeFileSync(documentation, "# Where everything is\n");
    return {
      npm: tarxz("cache", "npm-cache.tar.xz"),
      vendor: tarxz("cargo-vendor", "cargo-vendor.tar.xz"),
      jar,
      jarSha: sha256(jar),
      reproduce,
      documentation,
    };
  }

  function buildPackage(src, inp, out, extra = []) {
    return run("bash", [
      path.join(PKG, "build-package.sh"),
      "--repo", src.dir,
      "--commit", src.rev,
      "--branch", "feature",
      "--main", src.main,
      "--npm-cache", inp.npm,
      "--cargo-vendor", inp.vendor,
      "--jar", inp.jar,
      "--jar-sha256", inp.jarSha,
      "--reproduce", inp.reproduce,
      "--documentation", inp.documentation,
      "--out", out,
      ...extra,
    ]);
  }

  it("reproduces the layout: source tree, bundle, offline inputs, scripts and SHA256SUMS", () => {
    const src = sourceRepo();
    const inp = inputs(src.short);
    const out = temp("ff-out-");
    const r = buildPackage(src, inp, out);
    assert.equal(r.status, 0, r.out);
    const name = `woven-ledger-${src.short}-package`;
    const pkg = path.join(out, name);
    for (const f of [
      `woven-ledger-${src.short}/README.md`,
      `woven-ledger-${src.short}/notes.md`,
      `woven-ledger-${src.short}.bundle`,
      "offline/npm-cache.tar.xz",
      "offline/cargo-vendor.tar.xz",
      "offline/tla2tools-1.7.4.jar",
      "verify.sh",
      "failing-first.mjs",
      "failing-first.json",
      "secret-scan.mjs",
      "REPRODUCE.md",
      "DOCUMENTATION.md",
      "SHA256SUMS",
    ]) {
      assert.ok(existsSync(path.join(pkg, f)), f);
    }
    assert.ok(!existsSync(path.join(pkg, `woven-ledger-${src.short}`, "later.md")), "a later commit leaked in");
    assert.ok(existsSync(path.join(out, `${name}.tar.xz`)));
    assert.equal(run("sha256sum", ["-c", "PACKAGE-SHA256SUMS"], { cwd: out }).status, 0);

    const sums = run("sha256sum", ["-c", "SHA256SUMS"], { cwd: pkg });
    assert.equal(sums.status, 0, sums.out);
    const listed = readFileSync(path.join(pkg, "SHA256SUMS"), "utf8").trim().split("\n").length;
    const all = run("find", [".", "-type", "f", "!", "-name", "SHA256SUMS"], { cwd: pkg }).out.trim().split("\n");
    assert.equal(listed, all.length, "every file but SHA256SUMS is listed");

    const verify = readFileSync(path.join(pkg, "verify.sh"), "utf8");
    assert.match(verify, new RegExp(`^REV=${src.short}$`, "m"));
    assert.match(verify, /^BRANCH=feature$/m);
    assert.equal(statSync(path.join(pkg, "verify.sh")).mode & 0o111, 0o111);
    assert.equal(readFileSync(path.join(pkg, "failing-first.json"), "utf8"), readFileSync(SIGS, "utf8"));
    assert.equal(readFileSync(path.join(pkg, "offline/tla2tools-1.7.4.jar"), "utf8"), "not a jar\n");

    // The bundle: the branch at the commit, main and both annotated baseline tags.
    const clone = path.join(temp("ff-clone-"), "repo");
    git(out, "clone", "-q", path.join(pkg, `woven-ledger-${src.short}.bundle`), clone, "-b", "feature");
    assert.equal(git(clone, "rev-parse", "HEAD"), src.rev);
    assert.equal(git(clone, "rev-parse", "origin/main"), src.main);
    assert.equal(git(clone, "cat-file", "-t", "v0.1-research-baseline"), "tag");
    assert.equal(git(clone, "rev-parse", "v0.1-research-baseline^{commit}"), src.main);
    assert.equal(git(clone, "rev-parse", "v0.0-pre-p0-baseline^{commit}"), git(src.dir, "rev-parse", "v0.0-pre-p0-baseline^{commit}"));
    assert.equal(run("diff", ["-r", "-x", ".git", clone, path.join(pkg, `woven-ledger-${src.short}`)]).status, 0);
    assert.equal(run("git", ["-C", clone, "fsck", "--no-progress"]).status, 0);
  });

  it("refuses a jar with another hash and a REPRODUCE text that does not name the commit", () => {
    const src = sourceRepo();
    const inp = inputs(src.short);
    const badJar = buildPackage(src, { ...inp, jarSha: "0".repeat(64) }, temp("ff-out-"));
    assert.notEqual(badJar.status, 0);
    assert.match(badJar.out, /tla2tools/);
    writeFileSync(inp.reproduce, "# The package at some other commit\n");
    const stale = buildPackage(src, inp, temp("ff-out-"));
    assert.notEqual(stale.status, 0);
    assert.match(stale.out, /REPRODUCE/);
  });
});

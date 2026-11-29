// Credential scan over the working tree and every blob reachable from every ref. Every secret
// here is generated at run time from random bytes, and every recognisable prefix is built by
// concatenation, so this file holds nothing secret-shaped for a scanner (this one included) to find.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { entropy, mask, parseBatch, scanText } from "../secret-scan.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const SCAN = path.join(ROOT, "scripts", "secret-scan.mjs");

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/** n random characters from `alphabet`, with at least one digit and one letter when it has both. */
function rand(n, alphabet = ALNUM) {
  for (;;) {
    const s = [...randomBytes(n)].map((b) => alphabet[b % alphabet.length]).join("");
    if (!/[0-9]/.test(alphabet) || !/[A-Za-z]/.test(alphabet)) return s;
    if (/[0-9]/.test(s) && /[A-Za-z]/.test(s)) return s;
  }
}
const UPPER_DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64 = ALNUM + "+/";
const URLSAFE = ALNUM + "_-";
const b64url = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");

/** One synthetic secret per rule: [rule, the secret, a line of text that carries it]. */
function synthetic() {
  const pemBody = Array.from({ length: 4 }, () => rand(64, B64)).join("\n");
  const pemKind = (kind) =>
    "-----" + "BEGIN " + kind + "PRIVATE " + "KEY-----\n" + pemBody + "\n-----END " + kind + "PRIVATE KEY-----";
  const aws = "AK" + "IA" + rand(16, UPPER_DIGITS);
  const awsSecret = rand(40, B64);
  const jwt =
    b64url({ alg: "HS256", typ: "JWT" }) + "." + b64url({ sub: rand(12), iat: 1 }) + "." + rand(43, URLSAFE);
  const s = [
    ["private-key", pemKind(""), null],
    ["private-key", pemKind("RSA "), null],
    ["private-key", pemKind("EC "), null],
    ["private-key", pemKind("OPENSSH "), null],
    ["private-key", pemKind("ENCRYPTED "), null],
    ["aws-access-key-id", aws, `aws_access_key_id = ${aws}`],
    ["aws-secret-access-key", awsSecret, `aws_secret_access_key = "${awsSecret}"`],
    ["github-token", "gh" + "p_" + rand(36), null],
    ["github-token", "gh" + "o_" + rand(36), null],
    ["github-token", "gh" + "u_" + rand(36), null],
    ["github-token", "gh" + "s_" + rand(36), null],
    ["github-token", "gh" + "r_" + rand(36), null],
    ["github-token", "github" + "_pat_" + rand(22) + "_" + rand(59), null],
    ["gitlab-token", "gl" + "pat-" + rand(20, URLSAFE), null],
    ["slack-token", "xo" + "xb-" + rand(11, "0123456789") + "-" + rand(13, "0123456789") + "-" + rand(24), null],
    ["slack-token", "xo" + "xp-" + rand(11, "0123456789") + "-" + rand(24), null],
    [
      "slack-webhook",
      "https://hooks." + "slack.com/services/T" + rand(10, UPPER_DIGITS) + "/B" + rand(10, UPPER_DIGITS) + "/" + rand(24),
      null,
    ],
    ["google-api-key", "AI" + "za" + rand(35, URLSAFE), null],
    ["google-oauth-client-secret", "GOC" + "SPX-" + rand(28, URLSAFE), null],
    ["stripe-key", "sk" + "_live_" + rand(24), null],
    ["stripe-key", "rk" + "_live_" + rand(24), null],
    ["openai-key", "s" + "k-" + rand(48), null],
    ["openai-key", "s" + "k-proj-" + rand(40, URLSAFE) + "T3Blbk" + rand(20), null],
    ["anthropic-key", "s" + "k-ant-api03-" + rand(93, URLSAFE) + "AA", null],
    ["jwt", jwt, null],
  ];
  const generic = rand(32, ALNUM + "!@#%^&*");
  s.push(["generic-secret", generic, `DB_PASSWORD="${generic}"`]);
  const apiKey = rand(40);
  s.push(["generic-secret", apiKey, `  "api_key": "${apiKey}",`]);
  const token = rand(24, URLSAFE);
  s.push(["generic-secret", token, `const authToken = '${token}';`]);
  return s.map(([rule, secret, line]) => ({ rule, secret, line: line ?? `value: ${secret}` }));
}

const roots = [];
after(() => roots.forEach((d) => rmSync(d, { recursive: true, force: true })));

function git(dir, ...args) {
  const r = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
  assert.equal(r.status, 0, `git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.trim();
}

/** A temporary repository with its own git configuration. */
function repo() {
  const dir = mkdtempSync(path.join(tmpdir(), "secret-scan-"));
  roots.push(dir);
  git(dir, "init", "-q", "-b", "main");
  git(dir, "config", "user.name", "test");
  git(dir, "config", "user.email", "test@localhost");
  git(dir, "config", "commit.gpgsign", "false");
  writeFileSync(path.join(dir, "README.md"), "# a clean repository\n");
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "-m", "init");
  return dir;
}

function put(dir, rel, text) {
  mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  writeFileSync(path.join(dir, rel), text);
}

function commitAll(dir, msg) {
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "-m", msg);
  return git(dir, "rev-parse", "HEAD");
}

function scan(dir, ...args) {
  const env = { ...process.env, GIT_CONFIG_NOSYSTEM: "1" };
  const r = spawnSync(process.execPath, [SCAN, "--repo", dir, ...args], { encoding: "utf8", env });
  return { status: r.status, out: r.stdout, err: r.stderr, all: r.stdout + r.stderr };
}

/** No secret, nor its last 8 characters, may appear anywhere in the output. */
function assertMasked(all, secrets) {
  for (const s of secrets) {
    assert.ok(!all.includes(s), "a full secret was printed");
    assert.ok(!all.includes(s.slice(-8)), "the end of a secret was printed");
  }
}

describe("secret scan: rules", () => {
  it("finds every rule's synthetic secret in text, with its line number", () => {
    for (const { rule, secret, line } of synthetic()) {
      const text = "first line\n" + line + "\nlast line\n";
      const found = scanText(text);
      const hit = found.find((f) => f.rule === rule);
      assert.ok(hit, `${rule} not found in: ${line.slice(0, 12)}…`);
      assert.equal(hit.line, 2, rule);
      assert.ok(!hit.preview.includes(secret), `${rule}: the preview holds the secret`);
      assert.ok(secret.includes(hit.value) || hit.value.includes(secret.split("\n")[0]), rule);
    }
  });

  it("masks a value to a short prefix and its length", () => {
    const s = rand(40);
    const m = mask(s);
    assert.ok(!m.includes(s.slice(8)), "the masked value shows more than its prefix");
    assert.match(m, /\(40 chars\)/);
    assert.ok(mask("abc").length > 0);
    assert.ok(!mask("abcdefghijkl").includes("efghijkl"));
  });

  it("does not flag low-entropy, placeholder or code values assigned to secret names", () => {
    const text = [
      'password = "changeme"',
      'token = "xxxxxxxxxxxxxxxxxxxxxxxx"',
      "const token = req.headers.authorization;",
      "api_key = os.environ['SERVICE_API_KEY']",
      'secret: "${{ secrets.DEPLOY_SECRET_VALUE }}"',
      "password_hash_function_name = argon2id_with_default_parameters",
      'token_kind = "the_witness_session_token"',
    ].join("\n");
    assert.deepEqual(scanText(text), []);
    assert.ok(entropy("aaaaaaaa") < 1);
    assert.ok(entropy(rand(32)) > 4);
  });

  it("does not flag the RFC 8032 test vectors or the repository's test seeds 00..1f", () => {
    const seed = [...Array(32).keys()].map((i) => i.toString(16).padStart(2, "0")).join("");
    // As verification/test_ed25519_vectors.py, the runner, the kernel tests and the vectors hold them.
    const text = [
      "# RFC 8032, section 7.1: (secret key, public key, message, signature), hex.",
      "RFC8032 = [",
      '    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",',
      '     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",',
      '     "",',
      '     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"',
      '     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),',
      '    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",',
      '     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",',
      '    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",',
      '     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",',
      "]",
      '    RFC8032_T1 = ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",',
      '    let seed = unhex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");',
      "  - seed `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`;",
      `{"bound_key_id":"w1","id":"hw-adv-fresh","seed_hex":"${seed}","source":"handwritten"}`,
      `secret_seed = "${seed}"`,
      `private_key_hex = bytes.fromhex("${seed}")`,
    ].join("\n");
    assert.deepEqual(scanText(text), []);
  });
});

describe("secret scan: repository", () => {
  it("exits 0 with no findings on a clean repository", () => {
    const dir = repo();
    put(dir, "src/app.ts", "export const greeting = 'hello';\n");
    commitAll(dir, "app");
    const r = scan(dir);
    assert.equal(r.status, 0, r.all);
    assert.equal(r.out, "");
    assert.match(r.err, /0 findings/);
  });

  it("finds secrets in the working tree, and prints each one masked", () => {
    const dir = repo();
    const all = synthetic();
    put(dir, "config/settings.txt", all.map((s) => s.line).join("\n") + "\n");
    commitAll(dir, "settings");
    const r = scan(dir);
    assert.equal(r.status, 1, r.all);
    for (const rule of new Set(all.map((s) => s.rule))) {
      assert.match(r.out, new RegExp(`^tree\\s+config/settings\\.txt:\\d+\\s+${rule}\\s`, "m"), rule);
    }
    assertMasked(r.all, all.map((s) => s.secret.split("\n").at(-2) ?? s.secret));
    assertMasked(r.all, all.filter((s) => !s.secret.includes("\n")).map((s) => s.secret));
  });

  it("finds a tracked file that is not yet committed, and an env-style file by its name", () => {
    const dir = repo();
    const token = "gh" + "p_" + rand(36);
    put(dir, "notes.md", `token for later: ${token}\n`);
    const envName = "." + "env";
    put(dir, `deploy/${envName}`, "MODE=production\n");
    put(dir, `deploy/${envName}.example`, "MODE=\n");
    git(dir, "add", "-A");
    const r = scan(dir);
    assert.equal(r.status, 1, r.all);
    assert.match(r.out, /^tree\s+notes\.md:1\s+github-token\s/m);
    assert.match(r.out, new RegExp(`^tree\\s+deploy/\\${envName}:1\\s+env-file\\s`, "m"));
    assert.doesNotMatch(r.out, /example/);
    assertMasked(r.all, [token]);
  });

  it("finds a secret that exists only in history, on any ref, with its commit", () => {
    const dir = repo();
    const aws = "AK" + "IA" + rand(16, UPPER_DIGITS);
    const pemBody = rand(64, B64);
    const pem = "-----" + "BEGIN RSA " + "PRIVATE " + "KEY-----\n" + pemBody + "\n-----END RSA PRIVATE KEY-----\n";
    put(dir, "old/creds.ini", `[default]\naws_access_key_id = ${aws}\n`);
    put(dir, "old/deploy_key.txt", pem);
    const introduced = commitAll(dir, "add credentials by mistake");
    rmSync(path.join(dir, "old"), { recursive: true });
    commitAll(dir, "remove them");
    // A second secret only on a side branch, never merged.
    git(dir, "checkout", "-q", "-b", "side");
    const slack = "xo" + "xb-" + rand(11, "0123456789") + "-" + rand(24);
    put(dir, "side.txt", `${slack}\n`);
    const sideCommit = commitAll(dir, "side");
    rmSync(path.join(dir, "side.txt"));
    commitAll(dir, "side cleanup");
    git(dir, "checkout", "-q", "main");

    const r = scan(dir);
    assert.equal(r.status, 1, r.all);
    assert.doesNotMatch(r.out, /^tree/m, "the working tree is clean");
    const short = introduced.slice(0, 7);
    assert.match(r.out, new RegExp(`^history\\s+${short}:old/creds\\.ini:2 \\(blob [0-9a-f]{7}\\)\\s+aws-access-key-id\\s`, "m"));
    assert.match(r.out, new RegExp(`^history\\s+${short}:old/deploy_key\\.txt:1 \\(blob [0-9a-f]{7}\\)\\s+private-key\\s`, "m"));
    assert.match(r.out, new RegExp(`^history\\s+${sideCommit.slice(0, 7)}:side\\.txt:1 .*slack-token\\s`, "m"));
    assertMasked(r.all, [aws, pemBody, slack]);

    const treeOnly = scan(dir, "--no-history");
    assert.equal(treeOnly.status, 0, treeOnly.all);
  });

  it("finds an env-style or key-file name in history even when its content equals a tree file's", () => {
    const dir = repo();
    put(dir, "notes.txt", "harmless\n");
    commitAll(dir, "notes");
    const envName = "." + "env";
    const keyName = "server." + "key";
    put(dir, envName, "harmless\n");
    put(dir, `certs/${keyName}`, "# a clean repository\n");
    commitAll(dir, "same contents under secret-style names");
    rmSync(path.join(dir, envName));
    rmSync(path.join(dir, "certs"), { recursive: true });
    commitAll(dir, "removed");
    const r = scan(dir);
    assert.equal(r.status, 1, r.all);
    assert.match(r.out, new RegExp(`^history\\s+[0-9a-f]{7}:\\${envName}:1 \\(blob [0-9a-f]{7}\\)\\s+env-file\\s`, "m"));
    assert.match(r.out, /^history\s+[0-9a-f]{7}:certs\/server\.key:1 \(blob [0-9a-f]{7}\)\s+key-file\s/m);
  });

  it("fails closed on a missing object in a batch reply", () => {
    const good = Buffer.from("aaaa blob 3\nabc\n");
    assert.deepEqual([...parseBatch(good)].map(([o, b]) => [o, b.toString()]), [["aaaa", "abc"]]);
    assert.throws(() => [...parseBatch(Buffer.from("bbbb missing\naaaa blob 3\nabc\n"))], /missing/);
    assert.throws(() => [...parseBatch(Buffer.from("aaaa blob 9\nabc\n"))], /truncated/);
  });

  it("reports a blob once, in the tree, when the tree still holds it", () => {
    const dir = repo();
    put(dir, "k.txt", "s" + "k_live_" + rand(24) + "\n");
    commitAll(dir, "k");
    const r = scan(dir);
    assert.equal(r.status, 1);
    assert.equal(r.out.trim().split("\n").length, 1, r.out);
  });

  it("suppresses only an allowlisted fingerprint, and each entry needs a reason", () => {
    const dir = repo();
    const a = "AI" + "za" + rand(35, URLSAFE);
    const b = "AI" + "za" + rand(35, URLSAFE);
    put(dir, "a.txt", `${a}\n`);
    put(dir, "b.txt", `${b}\n`);
    commitAll(dir, "keys");
    const first = scan(dir);
    assert.equal(first.status, 1);
    const fp = first.out.match(/^tree\s+a\.txt:1\s+\S+\s+.*fp=(\S+)/m)[1];
    const allow = path.join(path.dirname(dir), path.basename(dir) + "-allow.json");
    roots.push(allow);
    writeFileSync(allow, JSON.stringify([{ fingerprint: fp, rule: "google-api-key", reason: "a documented false positive" }]));
    const second = scan(dir, "--allowlist", allow);
    assert.equal(second.status, 1, second.all);
    assert.doesNotMatch(second.out, /a\.txt/);
    assert.match(second.out, /b\.txt/);
    writeFileSync(allow, JSON.stringify([{ fingerprint: fp, rule: "google-api-key" }]));
    const bad = scan(dir, "--allowlist", allow);
    assert.equal(bad.status, 2, bad.all);
    assert.match(bad.err, /reason/);
  });

  it("exits 2 outside a git repository", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "secret-scan-nogit-"));
    roots.push(dir);
    const r = scan(dir);
    assert.equal(r.status, 2, r.all);
  });
});

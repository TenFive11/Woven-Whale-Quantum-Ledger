// Compact node:test reporter: one ERROR line per failing test, then one summary
// line. Passing tests print nothing.
//   node --test --test-reporter=./scripts/test-reporter.mjs <files>
//
// ERROR src/lib/a.test.ts:12 > suite > case > expected 1 to equal 2
// PASS 35  FAIL 1  SKIP 0  TODO 0  (1.42s)
import path from "node:path";

/** First meaningful lines of a failure, flattened onto one line. */
export function failureMessage(error) {
  const err = error?.cause ?? error;
  const raw = err?.message ?? String(err ?? "unknown failure");
  const lines = raw
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !/^[+-]?\s*$/.test(l));
  const msg = lines.slice(0, 3).join(" | ");
  return msg.length > 300 ? `${msg.slice(0, 297)}...` : msg;
}

function location(data) {
  if (!data.file) return "?";
  const rel = path.relative(process.cwd(), data.file);
  const shown = !rel || rel.startsWith("..") ? data.file : rel;
  return data.line ? `${shown}:${data.line}` : shown;
}

/** Last non-empty stderr lines of a test file, for failures that are not assertions. */
function stderrHint(lines) {
  const useful = lines.filter((l) => l.trim() && !/^\s*at /.test(l) && !/^Node\.js v/.test(l));
  return useful
    .slice(-3)
    .map((l) => l.trim())
    .join(" | ");
}

export default async function* compactReporter(source) {
  const stacks = new Map(); // file -> names by nesting level
  const stderr = new Map(); // file -> captured stderr lines
  const counts = { pass: 0, fail: 0, skip: 0, todo: 0 };
  const started = process.hrtime.bigint();
  for await (const { type, data } of source) {
    if (type === "test:stderr") {
      const key = path.resolve(data.file ?? "");
      const lines = stderr.get(key) ?? [];
      lines.push(...String(data.message).split("\n"));
      stderr.set(key, lines.slice(-50));
      continue;
    }
    if (type === "test:start") {
      const stack = stacks.get(data.file) ?? [];
      stack.length = data.nesting;
      stack.push(data.name);
      stacks.set(data.file, stack);
      continue;
    }
    if (type !== "test:pass" && type !== "test:fail") continue;
    if (data.details?.type === "suite") continue; // suites fail only via their tests
    if (data.skip) counts.skip++;
    else if (data.todo) counts.todo++;
    else if (type === "test:pass") counts.pass++;
    else {
      counts.fail++;
      const names = (stacks.get(data.file) ?? []).slice(0, data.nesting).concat(data.name);
      let message = failureMessage(data.details?.error);
      const fileLevel =
        data.nesting === 0 && data.file && path.resolve(data.name) === path.resolve(data.file);
      if (fileLevel) {
        names.splice(0, names.length, "(file)");
        message = stderrHint(stderr.get(path.resolve(data.file)) ?? []) || message;
      }
      yield `ERROR ${location(data)} > ${names.join(" > ")} > ${message}\n`;
    }
  }
  const secs = Number(process.hrtime.bigint() - started) / 1e9;
  yield `PASS ${counts.pass}  FAIL ${counts.fail}  SKIP ${counts.skip}  TODO ${counts.todo}  (${secs.toFixed(2)}s)\n`;
}

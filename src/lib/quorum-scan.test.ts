import assert from "node:assert/strict";
import test from "node:test";
import { scanCrossRound, scanHonestBreak, scanProductQuorum } from "./quorum-scan.ts";

test("4+4 inside the disjunctive bound has no same-round split", () => {
  const scan = scanProductQuorum(4, 4);
  assert.equal(scan.fw, 1);
  assert.equal(scan.fe, 1);
  assert.equal(scan.qw, 3);
  assert.equal(scan.qe, 3);
  assert.equal(scan.boundConflicts, 0);
  assert.ok(scan.boundPairs > 0);
  assert.ok(scan.brokenConflicts > 0);
});

test("the 2-and-2 ballot is a real split and is outside the bound", () => {
  const scan = scanProductQuorum(4, 4);
  const bw = 0b1100;
  const be = 0b1100;
  assert.ok(pop(bw) > scan.fw && pop(be) > scan.fe);
  const pw = 0b1101;
  const pe = 0b1110;
  const ow = (~pw & 0b1111) | bw;
  const oe = (~pe & 0b1111) | be;
  assert.ok(pop(pw) >= 3 && pop(pe) >= 3);
  assert.ok(pop(ow) >= 3 && pop(oe) >= 3);
});

test("the lock rule blocks a later split; dropping it does not", () => {
  const later = scanCrossRound(4, 4);
  const same = scanProductQuorum(4, 4);
  assert.equal(later.boundLaterPairs, same.boundPairs);
  assert.equal(later.boundLaterConflicts, 0);
  assert.equal(later.unsafeLaterConflicts, same.boundPairs);
});

test("one honest double-sign splits some in-bound quorums and not others", () => {
  const scan = scanHonestBreak(4, 4);
  const same = scanProductQuorum(4, 4);
  assert.equal(scan.pairs, same.boundPairs);
  assert.equal(scan.oneKeyPairs, 888);
  assert.equal(scan.twoKeyPairs, 1464);
  assert.equal(scan.heldPairs, 1023);
  assert.equal(scan.oneKeyPairs + scan.twoKeyPairs + scan.heldPairs, scan.pairs);
});

function pop(n: number): number {
  let c = 0;
  while (n) {
    c += n & 1;
    n >>>= 1;
  }
  return c;
}

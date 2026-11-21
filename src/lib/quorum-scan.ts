/** Quorum split checks. Not a closed gate. */

export interface QuorumScan {
  nWarp: number;
  nWeft: number;
  fw: number;
  fe: number;
  qw: number;
  qe: number;
  boundSets: number;
  brokenSets: number;
  boundPairs: number;
  brokenPairs: number;
  boundConflicts: number;
  brokenConflicts: number;
}

export interface CrossRoundScan {
  boundLaterPairs: number;
  boundLaterConflicts: number;
  unsafeLaterConflicts: number;
}

export interface BreakScan {
  pairs: number;
  oneKeyPairs: number;
  twoKeyPairs: number;
  heldPairs: number;
}

function popcount(n: number): number {
  let c = 0;
  let x = n;
  while (x) {
    c += x & 1;
    x >>>= 1;
  }
  return c;
}

function axes(nWarp: number, nWeft: number) {
  const fw = Math.floor((nWarp - 1) / 3);
  const fe = Math.floor((nWeft - 1) / 3);
  return {
    fw,
    fe,
    qw: nWarp - fw,
    qe: nWeft - fe,
    wAll: (1 << nWarp) - 1,
    eAll: (1 << nWeft) - 1,
  };
}

/**
 * Every Byzantine set and every quorum signer set.
 * An honest key signs one value. A Byzantine key may sign both.
 * A conflict is a second quorum in the complement plus the Byzantine keys.
 */
export function scanProductQuorum(nWarp: number, nWeft: number): QuorumScan {
  const { fw, fe, qw, qe, wAll, eAll } = axes(nWarp, nWeft);
  let boundSets = 0;
  let brokenSets = 0;
  let boundPairs = 0;
  let brokenPairs = 0;
  let boundConflicts = 0;
  let brokenConflicts = 0;

  for (let bw = 0; bw <= wAll; bw++) {
    for (let be = 0; be <= eAll; be++) {
      const holds = popcount(bw) <= fw || popcount(be) <= fe;
      if (holds) boundSets += 1;
      else brokenSets += 1;
      for (let pw = 0; pw <= wAll; pw++) {
        if (popcount(pw) < qw) continue;
        for (let pe = 0; pe <= eAll; pe++) {
          if (popcount(pe) < qe) continue;
          const ow = (~pw & wAll) | bw;
          const oe = (~pe & eAll) | be;
          const conflict = popcount(ow) >= qw && popcount(oe) >= qe;
          if (holds) {
            boundPairs += 1;
            if (conflict) boundConflicts += 1;
          } else {
            brokenPairs += 1;
            if (conflict) brokenConflicts += 1;
          }
        }
      }
    }
  }

  return {
    nWarp,
    nWeft,
    fw,
    fe,
    qw,
    qe,
    boundSets,
    brokenSets,
    boundPairs,
    brokenPairs,
    boundConflicts,
    brokenConflicts,
  };
}

/**
 * After a precommit quorum for v, the lock rule keeps every honest signer of
 * that quorum off w until a prevote quorum for w already exists.
 * The first opposing quorum would have to come from everyone else plus the
 * Byzantine keys. That set does not grow on later rounds.
 * Dropping the lock lets the whole roster vote w.
 */
export function scanCrossRound(nWarp: number, nWeft: number): CrossRoundScan {
  const { fw, fe, qw, qe, wAll, eAll } = axes(nWarp, nWeft);
  let boundLaterPairs = 0;
  let boundLaterConflicts = 0;
  let unsafeLaterConflicts = 0;

  for (let bw = 0; bw <= wAll; bw++) {
    for (let be = 0; be <= eAll; be++) {
      if (!(popcount(bw) <= fw || popcount(be) <= fe)) continue;
      for (let pw = 0; pw <= wAll; pw++) {
        if (popcount(pw) < qw) continue;
        for (let pe = 0; pe <= eAll; pe++) {
          if (popcount(pe) < qe) continue;
          boundLaterPairs += 1;
          const ow = (~pw & wAll) | bw;
          const oe = (~pe & eAll) | be;
          if (popcount(ow) >= qw && popcount(oe) >= qe) boundLaterConflicts += 1;
          if (popcount(wAll) >= qw && popcount(eAll) >= qe) unsafeLaterConflicts += 1;
        }
      }
    }
  }

  return { boundLaterPairs, boundLaterConflicts, unsafeLaterConflicts };
}

/**
 * One or two honest signers of the precommit quorum also vote the other value.
 * That is an honest double-sign, or a crash that rebuilds their lock as unlocked.
 * Byzantine keys are already allowed to vote both.
 */
export function scanHonestBreak(nWarp: number, nWeft: number): BreakScan {
  const { fw, fe, qw, qe, wAll, eAll } = axes(nWarp, nWeft);
  let pairs = 0;
  let oneKeyPairs = 0;
  let twoKeyPairs = 0;
  let heldPairs = 0;

  for (let bw = 0; bw <= wAll; bw++) {
    for (let be = 0; be <= eAll; be++) {
      if (!(popcount(bw) <= fw || popcount(be) <= fe)) continue;
      for (let pw = 0; pw <= wAll; pw++) {
        if (popcount(pw) < qw) continue;
        for (let pe = 0; pe <= eAll; pe++) {
          if (popcount(pe) < qe) continue;
          pairs += 1;
          const ow = (~pw & wAll) | bw;
          const oe = (~pe & eAll) | be;
          const warpKeys = pw & ~bw & wAll;
          const weftKeys = pe & ~be & eAll;
          if (oneKeyBreaks(ow, oe, warpKeys, weftKeys, qw, qe)) oneKeyPairs += 1;
          else if (twoKeyBreaks(ow, oe, warpKeys, weftKeys, qw, qe)) twoKeyPairs += 1;
          else heldPairs += 1;
        }
      }
    }
  }

  return { pairs, oneKeyPairs, twoKeyPairs, heldPairs };
}

function oneKeyBreaks(ow: number, oe: number, warpKeys: number, weftKeys: number, qw: number, qe: number): boolean {
  for (let bit = warpKeys; bit; bit &= bit - 1) {
    const key = bit & -bit;
    if (popcount(ow | key) >= qw && popcount(oe) >= qe) return true;
  }
  for (let bit = weftKeys; bit; bit &= bit - 1) {
    const key = bit & -bit;
    if (popcount(ow) >= qw && popcount(oe | key) >= qe) return true;
  }
  return false;
}

function twoKeyBreaks(ow: number, oe: number, warpKeys: number, weftKeys: number, qw: number, qe: number): boolean {
  const warp: number[] = [];
  const weft: number[] = [];
  for (let bit = warpKeys; bit; bit &= bit - 1) warp.push(bit & -bit);
  for (let bit = weftKeys; bit; bit &= bit - 1) weft.push(bit & -bit);
  for (let i = 0; i < warp.length; i++) {
    for (let j = i + 1; j < warp.length; j++) {
      if (popcount(ow | warp[i] | warp[j]) >= qw && popcount(oe) >= qe) return true;
    }
    for (let j = 0; j < weft.length; j++) {
      if (popcount(ow | warp[i]) >= qw && popcount(oe | weft[j]) >= qe) return true;
    }
  }
  for (let i = 0; i < weft.length; i++) {
    for (let j = i + 1; j < weft.length; j++) {
      if (popcount(ow) >= qw && popcount(oe | weft[i] | weft[j]) >= qe) return true;
    }
  }
  return false;
}

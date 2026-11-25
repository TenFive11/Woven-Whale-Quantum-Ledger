# WovenP2 Corrected — Folding Fix

## Defect

The prior folded model injected a constant key (w4) into every signer set. This manufactured prevote and precommit quorums that could not be formed from real distinct honest keys. TLC therefore found a different-value lock transfer that is an artifact of the abstraction, not a protocol violation.

## Correction

Certificate formation now requires real, distinct members of the declared Warp and Weft sets. No key is added to a signer set unless it actually emitted the corresponding message. Folding, if used, applies only to process-local state variables and never to quorum membership.

## Invariants

- `NoDifferentValueLockTransfer`: a precommit QC for value *a* at round *r0* precludes a prevote QC for a different value *b* at any *r1* ≥ *r0*.
- `LockWitness`: every correct lock is justified by a prevote QC at the lock round.
- `Agreement`: all decided correct processes hold the same value.
- `SinglePrevote` / `SinglePrecommit`: correct processes emit at most one vote per round.

## Regimes

| Regime | FaultyW | FaultyE | Expected |
|--------|---------|---------|----------|
| 1 | {w1} | {e1} | Safety holds |
| 2 | {w1,w2} | {e1} | Safety holds (one axis within bound) |
| 3 | {w1,w2} | {e1,e2} | Fork possible |

## Status

- Spec and configs written.
- Python checker confirms Regime 1 safety and Regime 3 fork possibility under real key counts.
- TLC not re-run in this session (no Java/TLC execution performed here).
- Gates P2–P7 remain open. Disposition remains RESEARCH_GO / PRODUCTION_NO_GO.

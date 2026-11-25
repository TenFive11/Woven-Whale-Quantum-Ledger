# Are the missing sources in the uploads of 2026-11-24 (second batch)? No.

Sixteen files were supplied with the question "Missing sources here?". They were hashed, the two archives were listed and unpacked into an isolated directory, every text was searched for the names of the missing artifacts, and their contents were read through the `untrusted-reader` agent. Nothing in them was executed and nothing was copied into the repository.

## What this repository is missing (README, "Scope")

| # | Missing artifact | In this batch? |
|---|------------------|----------------|
| 1 | The P3/P4 SIGKILL/pinned-mTLS suite (`run_p3_p4_sigkill_mtls_suite.py`) | **No source.** Only its result file, `woven_p3_p4_sigkill_mtls_results.json` (13 entries, all `pass: true`) |
| 2 | The P3/P4 multi-height/HSM suite (`run_p3_p4_multiheight_hsm_suite.py`) | No. Not named anywhere in the batch |
| 3 | The TLAPS proof stack and its `tlapm --nofp` logs | No. No `.tla`, `.cfg` or `.smt2` file is in the batch; "tlapm" and "WovenP2" appear nowhere. Two of the reports say no TLAPS proof was obtained |
| 4 | The P5 matrix runner | No. One report names `testnet/runner.py` and `testnet/check_evidence.py`; neither is supplied |
| 5 | The P6 evidence-manifest builder and a manifest for this tree | No. "P6" appears nowhere in the batch |

So `test_p0_f1_f2_controls.py --require-all-four` still exits 3, correctly, and nothing changes in what the repository claims.

## What the sixteen files are

| File(s) | SHA-256 (first 16) | What it is | Use here |
|---------|--------------------|------------|----------|
| `run_p3_p4_repaired_suite.py` | `5bd7cc0cc3f6aa26` | The repaired P3/P4 suite | Byte-identical to `verification/run_p3_p4_repaired_suite.py` (`cmp`). Already here |
| `woven_p3_p4_repaired_results.json` | `c8bf6bae8bc835b2` | Its results | Byte-identical to `verification/expected/woven_p3_p4_repaired_results.json`. Already here, and CI reproduces it |
| `woven_p3_p4_sigkill_mtls_results.json` | `889226047b54d3af` | Results of the SIGKILL/mTLS suite: five mTLS checks, four SIGKILL checks, an Ed25519 vector, a pin guard, a P3 coverage count and a threat-model note | A result without the program that produced it cannot be reproduced or tied to code, so nothing is claimed from it. Worth knowing before the suite arrives: its controls `SIGKILL_A_AFTER_INTENT_QUARANTINED` and `SIGKILL_B_AFTER_WITNESS_QUARANTINED` expect a signer killed after its intent, or after the witnesses answered, to be quarantined. That is the behaviour P5 change 25 replaces with a journalled request that is resumed; porting the P5 pattern to that suite would change those two expectations |
| `WOVEN_P3P4_VERIFIED_ALL_FILES_2026-11-14.zip` (supplied twice, identical) | `c93267b07c6af3fb` | A research audit of 14 November 2026: an earlier Python package `woven_tm` (baseline and "P3/P4 corrected" trees), pytest files, logs, a patch, a notebook. 52 files | A different and older code line from the suites in `verification/`. No sockets, TLS, signals or process kills in any of its Python files. Not one of the five |
| `WOVEN_P3P4_SIGNER_GUARD_COMPLETE_2026-11-14.zip` | `1b5dba1c650f5a7b` | A follow-on audit of the same date ("WAL v2"): an experimental signer guard for `woven_tm`, one test file, three small reproduction scripts, and an unchanged copy of the archive above. 87 files | As above |
| `WOVEN_P3P4_SIGNER_GUARD_EXECUTED_2026-11-14.ipynb` | `07193fff3970001b` | The executed notebook of that audit | Identical to `notebook/WOVEN_CRASH_SIGNING_EXECUTED.ipynb` inside the archive above |
| `Woven_Ledger_P2_P5_Engineering_Continuation.txt` | `369ce89e90398ffa` | A report of 15 November 2026 on "Woven Ledger v0.5.2" | Prose only. It names sources that are not supplied (list below) |
| `Woven_P2P5_v6_Report.pdf` | `ee2a37bf2bae61e5` | A six-page report of 15 November 2026, "P2–P5 v6 Engineering Verification" | Prose only; refers to a companion ZIP that is not supplied |
| `P2_P3_P4_V54_ACCEPTANCE.csv` | `87d62086f0edcff6` | An acceptance table (C54-01 to C54-11) for a "v5.4" custody provider | A table; names models and tests that are not supplied |
| `P3_FULL.pdf` (834 pages), `P3_FULL.md`, `P3_APPLICATION_STATUS_2026-11-19.md`, `P3_GLOBAL_CHECK.md`, `E06_P3_COMPARISON_RECONSTRUCTED_2026-11-22.md`, `LEDGER_ADDITIONS_P3.csv` | not relevant | A book manuscript, *The Ghost of US* ("Reader's copy, Pass 3"), and its editing records. "P3" is "Pass 3" and the "ledger" is a fact-checking list | Not part of this project. Probably attached because of the names |

## Sources the reports name and the batch does not contain

If these exist, they are what would have to be supplied (through the `ingest-drop` procedure) before anything could be claimed from the reports:

- From the v0.5.2 report: the "canonical Part 1g archive" (ZIP SHA-256 `a86add9a...fa9417b9`); `formal/WovenProductDisjunctive.tla` with `Product_disj_safe.cfg`; `tests/test_product_disjunctive.py`; `experimental/woven_tm/trace_refinement_v2.py`; `testnet/runner.py` and `testnet/check_evidence.py`; the logs `canonical_606_final.log`, `continuation_all_security_final2.log`, `tlc_product_disj_safe.log`, `tlc_product_disj_overbound.log`; the campaign result directories.
- From the v6 report: `WovenNilRelockCounterexample.tla`; a companion ZIP said to hold `src/woven_tm/`, `tests/`, `formal/`, `testnet/`, execution logs and a SHA-256 manifest (no file name or hash is printed).
- From the v5.4 table: `WovenCustodyComposition` (TLA+), `parametric_handoff.smt2`, the provider daemon and its tests.
- From the two audits: `WOVEN_FIVE_GATES_COMPLETE_2026-11-14.zip` (SHA-256 `9855fc35...ffd85d9b`).

None of these is one of the five artifacts in the first table either: by their own text they belong to earlier versions (v0.4 to v6 of a `woven_tm` package), not to the P3/P4 suites, the P5 testnet or the canonical spec in this repository.

## The reports' own figures

Not checked, because the programs behind them are not here. They are recorded as the reports state them and nothing in this repository relies on them: "606/606 passed" and "97/97 passed" (v6 report); "606 passed", "49 passed" and "84,375 states exhausted, zero violations" (v0.5.2 report); "22 passed / 22" and "148 passed / 148 selected" (first audit); "43/43 passed" (second audit). Two figures differ between the reports for what reads as the same earlier TLC run (318,962 states in one, 262,160 in the other). Every one of these documents gives its own disposition as research only, with gates P2 to P5 open.

## What would close the gap

The five artifacts themselves, for the tree they belong to: the two suite files, the TLAPS modules with their `tlapm` logs, the matrix runner, and the manifest builder. A result file, a report or a manifest that names them is not a substitute.

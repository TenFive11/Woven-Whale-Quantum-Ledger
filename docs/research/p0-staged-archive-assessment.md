# The reviewer's staged P0 archive and P6 manifest (2026-11-24): what holds

A review of PR #1 at commit `80ca7c0` reported P0 fixes (F1, F2, TLS 1.3) made on staged copies of two suites, and a P6 evidence manifest. On 2026-11-24 the staged archive, its README and the manifest were supplied. This note records what was checked, following the `ingest-drop` procedure. The verdicts are also rows of `docs/research/claims.jsonl` (thread `p0-staged`).

**Result in one paragraph.** The archive is what its README says it is: a patch of this repository at `80ca7c0`, with every listed hash confirmed. Its P5 candidate adds the same witness rule (F1) and the same TLS 1.3 minimum as this repository, and a narrower clock fix (F2). It changes nothing else, so it has the defect this repository's first attempt had (an honest validator refused for good after a partly recorded shortfall) and all eight defects fixed here as changes 20 to 23. Its results were not reproduced here: the uploaded code was not run. The P6 manifest describes a tree that is not this repository and cannot be checked from here. Nothing from the archive is copied into the repository.

## 1. What was supplied

| Upload | SHA-256 | What it is |
|--------|---------|------------|
| `WOVEN_P0_F1_F2_TLS13_PARTIAL_2026-11-24.zip` | `0a0631329632f03ef9d621786727f6058443a387e248afa9cbf630e00aad2bf0` | 17 files: a README, a checksum list, three patched files under `candidate/verification/`, the patch script, a cross-suite test, six logs, four result files |
| `README_18.md` | `f8729534926072447155d00ba34fcbdbef3a66877ea3a66fc8d01c6262814689` | Byte-identical to the README inside the archive |
| `p6_audit_manifest_3.json` | `8886ab1b0573d4e4121aeca5f0dade4577dff8c5d9954d7e1e15593872848a55` | A manifest of ten TLAPS modules and five result files |
| `woven-ledger-80ca7c0_2.zip`, `woven-ledger-80ca7c0_2.tar.xz`, `SHA256SUMS_3` | `4e456ad2…`, `c031b5f8…` | Byte-identical to the package built from `80ca7c0` in this repository's session. Not new material |
| `ROF5_MU_WEAVE_REPRO_COMPLETE_2026-11-24.zip` | `69f1e470…` | Byte-identical to the upload assessed in `rof5-mu5-assessment.md`. Not new material |

The archive was read raw only by the `untrusted-reader` agent, which compared the P5 candidate line by line with this repository's file at `80ca7c0`. Hashes and line counts were then checked mechanically. The uploaded code was not executed: the session's permission layer declined it, and section 3 shows what could be established without it.

## 2. The archive's claims

| Claim | Verdict | How it was checked |
|-------|---------|--------------------|
| The staged files are patches of this repository at `80ca7c0` | Confirmed | The README's three "original archive" hashes equal `git show 80ca7c0:verification/…` for the repaired suite, the P5 testnet and `test_p5_liveness.py`. |
| The archive's checksum list verifies | Confirmed | `sha256sum -c SHA256SUMS.txt`: 16 of 16 OK. The five hashes the review quoted for staged files are among them. |
| The P5 candidate differs from `80ca7c0` only by the P0 patch | Confirmed | 29 lines differ (9 removed, 20 added). By the reader's full comparison they are four changes: the witness's equal-sequence rule, four TLS minimum versions, `start_step_clock`, and `_verify_timeout`. Header, signer numbering, retry, restart, node loop: unchanged. |
| F1: a conflicting request at an equal sequence number is refused, a replay accepted | Confirmed by reading | The rule compares max round, lock round and lock value and returns `conflicting_equal_sequence_advance`, as change 17 here does. Not run here. |
| TLS 1.3 minimum on all four contexts | Confirmed by reading | Four `ssl.TLSVersion.TLSv1_3`, as change 19 here. Not run here. |
| F2: timeouts are decided on the signer's clock | Corrected | The caller's time is ignored (the argument is still accepted and discarded). But a clock may be started for any later round at any time and keeps its first start, so timeouts can be banked; the archive's README says as much ("speculative starting of future clocks"). Change 18 here lets only the newest round time out and starts the prevote clock only after the prevote is signed. |
| The staged P5 is a working P0 fix | Corrected | See section 3: with the witness rule alone, an honest validator can be refused for good. |
| 54 of 54 unit checks, 4 of 4 campaigns, 22 of 22 repaired-suite checks | Not reproduced | Logs in the archive say so; nothing was run here. The archive's `woven_p3_p4_repaired_results.json` has the hash of this repository's reference file (`c8bf6bae…`). One existing check, `test_refuses_base_timeout_in_a_later_round`, now passes whatever the timeout is: the signer ignores both numbers it is given and no time passes (by reading). |
| The cross-suite runner fails closed: exit 3, `all_four_closed: false` | Confirmed by reading | It returns 3 unless all four suites pass. A failed suite and a missing one give the same code, and for P5 it checks only that a conflicting request gets no receipt, not the error. |
| `test_p5_hidden_lock.py` did not complete in the staged audit | Accurate, and not a property of the file | The archive's log stops inside the fifth test, with no error. Here the file runs to completion: fourteen tests when this was written (at `b30f8f2`), 3 of 3 runs on 4 CPUs and 3 of 3 pinned to 2; fifteen since P5 change 25, with the same result (logs in the evidence batch; `docs/research/rule-of-five-and-unasking.md`, the "Runs on the final code" paragraph at the end of section 5.4). |
| The repaired suite should not be overwritten with the candidate | Agreed | `run_p3_p4_repaired_suite.py` stays verbatim here. The candidate also inserts sleeps into five of its existing checks; one control (a Nil precommit without a prevote must fail) may now be refused by the timer before the rule it tests is reached (by reading). |

## 3. What the candidate does not have

**The retry.** The candidate's signer is the `80ca7c0` signer: after a shortfall it asks again under the same sequence number, with whatever round and lock it then has. Before F1 a witness overwrote its record; with F1 a witness that recorded the first request refuses the second. `docs/research/probes/p0-staged/probe_f1_alone.py` puts together exactly those two parts from this repository (the signer at `80ca7c0`, the current witness rule):

```
round 0, two of four witnesses down: refused (witness quorum failed: 2 < 3); request and answers: ((0, 1, 0, -1, 'Nil'), ['ok', 'ok', 'down', 'down'])
all four witnesses up, validator now in round 3: REFUSED in all 60 attempts
   last request and answers: ((0, 1, 3, -1, 'Nil'), ['conflicting_equal_sequence_advance', 'conflicting_equal_sequence_advance', 'ok', 'ok'])
   unresolved intents left: 61; restarted with four witnesses up: quarantined=True
```

This is a run of this repository's code, not of the uploaded file; it applies to the candidate as far as the reader's comparison is right. Change 17 here keeps the refused request pending and repeats it unchanged, so the witnesses see a replay.

**Eight defects of the supplied file.** They are in `80ca7c0`, the candidate does not touch the code concerned, and each was shown here with a failing check or script before its fix:

| Defect | Fixed here by |
|--------|---------------|
| A witness accepts a height advance from a signer any number of signatures behind; two copies then release conflicting precommits | Change 20 |
| A signer asked in the order round 0, round 1, round 0 locks below a round it has prevoted in | Change 21 |
| The process lock is on a file named after the path; a second name for the database gets past it | Change 22 |
| A witness reply of `[]` or `null` ends the validator process | Change 23 |
| A validator started while two witnesses are down exits and is not restarted | Change 23 |
| A start-up check with two witnesses holding the validator's state, one behind and one silent is called a mismatch | Change 23 |
| One witness sending its reply a byte a second holds every request open | Change 23 |
| A validly signed receipt for another request counts as backing | Change 23 |

## 4. The P6 manifest

It lists ten modules as `VERIFIED_NOFP` with 6,420 obligations in all, two spec hashes, and five result files as `PRESENT`.

- None of the ten modules, none of their `tlapm` logs and none of the five result files is in the archive or in this repository. The figures cannot be rebuilt or checked from here. The archive's own README calls them "operator-reported".
- It is not a manifest of this tree. Its hash for `formal_p2_folded/WovenP2_Core.tla` is `133207e1…`; the file of that name here is `e4c35b7c…`. Its `WovenP2_Proofs.tla` (`392a591a…`) is not the outline in `formal/formal_p2/` (`0d3c1988…` at `80ca7c0`).
- It lists results for the SIGKILL/mTLS and multi-height/HSM suites as present. Those are the two suites the archive's README reports as missing.
- Its hash for `woven_p5_multiheight_testnet_results.json` (`b86ab25f…`) is not the archive's file of that name (`541d5856…`). That file changes from run to run, so the difference shows only that the manifest was built from another run.
- Its own strength label for the proof outline is `STATE_LEVEL_PRODUCT_SAFETY_NO_NEXT_STEP`, which is what `formal/README.md` says of the outline here.

## 5. What this means for PR #1

- "Staged P0 fixes are not committed to `80ca7c0`" is true and is no longer the state of the branch: its head has F1, F2 and TLS 1.3 for P5 (changes 17 to 19), written here and not taken from the archive, plus changes 20 to 23.
- A four-suite P0 closure and a P6 manifest still cannot be produced from this tree. The two missing suites, the TLAPS modules with their logs, the P5 matrix runner and the manifest builder have to be supplied and go through `ingest-drop` first. `test_p0_f1_f2_controls.py --require-all-four` exits 3 until then.
- Disposition is unchanged: `RESEARCH_GO_PRODUCTION_NO_GO`.

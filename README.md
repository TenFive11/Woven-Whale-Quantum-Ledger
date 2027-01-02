# Woven-Whale-Quantum-Ledger

> **UNDER CONSTRUCTION — ACTIVE DEVELOPMENT**
> This repository is unfinished and actively under construction. Functioning modules are included and are still being wired together, verified, and integrated into the full architecture. APIs, module boundaries, and build targets remain subject to change.

**Author:** Joshua Endsley Klein (ORCID 0009-0005-3361-6930)

Using consensus mechanisms and formulas to ‘weave’ a ‘tapestry/cloth’ of chains, informed by echolocation And the ‘time-bend’ of the whale cortex

## Thunk Cloud hosted service and licenses

Hosted service from **Triple Dog Dare LLC DBA Thunk**:

- **Thunk Woven Whale Verification Cloud** — Conformance and regression checks for ledger witnesses. [Open the hosted service](https://thunk-woven.pages.dev/) · [Buy a license](https://thunk-woven.pages.dev/license)

Hosted subscriptions are coming soon. Commercial licenses can be purchased now.

## Layout

| Path | Contents |
|------|----------|
| `src/` | Lock desk app (TanStack Start + React + Tailwind): P2/P4 signer-state checker and quorum scans |
| `formal/` | TLA+ models of the P2 dual-axis (Warp × Weft) lock-transfer protocol. `formal/README.md` says which spec is canonical (`formal_p2_corrected/WovenP2_Core.tla`), which directories are superseded and which hold research models only (`research_rof5_mu5/`) |
| `docs/research/` | Research notes, the claims ledger, probes with their saved output (`probes/`), `rule-of-five-and-unasking.md` (formulas, proofs, model-checking results and models for capping attempts and for withdrawing, or "unasking", a question) and `rof5-mu5-assessment.md` (what holds in the ROF-5 / MU-5 package and proposals supplied on 2026-11-24) |
| `verification/` | Stdlib-only Python suites and their tests: P3/P4 (rev 3 is current), the P5 multi-process testnet, P0 controls, Ed25519 vectors (pure Python and libcrypto), v5.6 telemetry benchmark, and the exact availability model (`availability_correlated.py`) |
| `scripts/` | Test reporter and CI gates, the credential scan of the tree and the whole history (`secret-scan.mjs`), and `package/`: the build and verify scripts of the offline package and of its separate Rust toolchain companion archive |

## Scope: what this repository is, and what it does not contain

This is a research checkpoint. Disposition for everything in it: `RESEARCH_GO_PRODUCTION_NO_GO`.

Baselines: `v0.0-pre-p0-baseline` is commit `80ca7c0` (before the P0 controls); `v0.1-research-baseline` is the merge of PR #1 (`819f492`), whose tree is byte for byte that of `69b81ea`, the commit the independent merge ruling examined. The P0 controls and the witness-fence changes are in the second, not the first.

Not in this repository, so not tested here and not claimed:

| Missing | Consequence |
|---------|-------------|
| The TLAPS proof stack and its `tlapm --nofp` logs | No theorem about the protocol is machine-proved here. `formal/formal_p2/WovenP2_Proofs.tla` is an outline that was never run (see `formal/README.md`). Gate P2 stays open. |
| The P3/P4 SIGKILL/pinned-mTLS suite and the P3/P4 multi-height/HSM suite (sources never supplied) | The P0 controls are enforced and tested for the two current signer and witness implementations here: F1 and F2 for rev 3 and P5, and the TLS 1.3 minimum for P5 (rev 3 has no TLS transport). They are not closed "across four suites": `test_p0_f1_f2_controls.py --require-all-four` exits 3 and reports `all_four_closed: false`. |
| The P5 matrix runner and the P6 evidence-manifest builder and manifest | There is no P6 manifest for this tree. The evidence is the checks CI runs and the logs quoted in the test headers. |

If those artifacts exist elsewhere, they have to be brought into this repository (the `ingest-drop` procedure verifies supplied material before it is trusted) before any claim about them can be made from here.

Three things were supplied on 2026-11-24 and assessed without being taken in: a second batch of sixteen files sent with the question whether the missing sources are among them (`docs/research/uploads-2026-11-24-missing-sources.md`: none of the five is; it holds one result file of the SIGKILL/mTLS suite without the suite, two files already here byte for byte, audits and reports of earlier versions, and an unrelated manuscript), a reviewer's staged P0 patch of two suites with a P6 manifest (`docs/research/p0-staged-archive-assessment.md`: its hashes are confirmed, it is a patch of this repository at `80ca7c0`, its code was read and not run, and its manifest describes a tree that is not this one), and the ROF-5 / MU-5 package and proposals (`docs/research/rof5-mu5-assessment.md`). The P0 fixes on this branch were written here.

Open gates: G2 and P2 to P7. Loopback witnesses cannot detect a joint rollback of signer and witness hosts, the four witnesses of the testnet are four processes on one machine and not four independent parties, and P5 liveness is tested, not proved. P5 signs with OpenSSL's Ed25519 through ctypes (change 31; byte for byte the pure-Python output, which stays as the reference and as a fallback), and the other suites still use pure-Python Ed25519, which is not constant-time. Two live copies of one signer can no longer be given different votes (P5 change 24); that is a property of the witness fence shown by tests, with at most one faulty witness out of four, and it is not a proof. Changes 24 to 27 have had less review than the rest: the first review round was cut off before it reported, and the second found a defect in the check for distinct witness keys, several untested journal checks, and two cases in which change 27, as first committed and as first repaired, let a stale signer copy start (fixed; section 5.4 of the write-up says how each change was reviewed). Change 27 left two things open:
- A witness that holds nothing for a validator's key is not written to at start-up, so with such a witness and another one down a restarted validator waited for the one that was down. Change 30 closes this for keys registered at bootstrap; older keys still wait.
- Witnesses put back to an older state they once held look like witnesses that are behind.

Changes 29 to 31 had two contract reviews.
- **First review:** it found a real safety defect in change 30 as first committed (`cf68550`). A failed registration wrote to wiped witnesses, and a stale copy could then start. That route is fixed: registration now queries every witness first. A test failed first.
- **Second review:** it found that the check holds only when the query is made. Between the query and the write (one 1.5 s exchange), two wiped witnesses and a second live copy of the key can still let a stale copy start (`docs/research/probes/fence-limits/registration_race_probe.py`, shown on `e7810f1`). This is the restored-backup limit reached by another way. Change 32 closes it, on the owner's decision of 2026-11-25 (below).

The full mathematics, with the status of each result and the open items with acceptance criteria, is in `docs/research/woven-maths-current.md`.

A correction: an earlier summary said a review's about 26,500 random runs on `bfb28c2` found no safety break. They did observe two live copies releasing different prevotes, the limit change 24 closes, and nothing else; they were not repeated on later commits.

Measurements of 2026-11-25 (`docs/research/p5-timeouts-availability-registration.md`):
- **Adaptive base timeout (change 29, off by default):** an A/B on the loopback testnet, 60 runs with injected delays.
  - Latency: no significant difference in any scenario (exact Mann–Whitney, smallest p = 0.3095).
  - Safety: 0 conflicting commits.
  - It removed most premature Nil votes under delay, but made heights with dead proposers 20 % slower at the 90th percentile.
- **Exact availability under correlated failures** (product quorum, 3 + 3 on 4 + 4, against a flat 6-of-8 quorum):
  - The product quorum stalls more often in every model: about 22× more with independent failures at p = 0.01.
  - It is about 2× safer with independent faults, and about 180× safer when compromise is correlated per axis (axis-shock probability 0.01). When the correlated unit mixes the axes, it has no safety advantage.
- **Persistent peer connections (change 33, open item O11):** one pinned TLS connection per peer replaces a handshake per message.
  - C1 commit latency, three alternated runs per side: p50 607–673 ms before and 325–392 ms after; p99 854–1963 ms before and 536–659 ms after (`docs/research/probes/peer-transport/`).
  - The A/B re-run on the new transport, with a k = 4 arm (90 runs, `docs/research/probes/timeout-ab/o11-three-arms/`): 0 conflicting commits, and no adaptive arm differs significantly from fixed (smallest p = 0.3095). Adaptive timeouts stay off.
  - Per-height latency fell from about 1024 to 317 ms on LAN and from 1333 to 865 ms with 180 ms delays.
- **Two live copies that split the witnesses now halt (change 34, open item O6).** Before, both copies retried silently for ever. Now a request that two distinct witnesses refuse as `conflicting_equal_sequence_advance` quarantines the signer, and the node exits with code 4 and `DUPLICATE_SIGNER_HALT`. One refusal is not enough. `verification/test_p5_duplicate_signer.py` covers it on real witnesses and a real node process.
- **The start-up check counts one exact state at a time (change 35, the owner's decision O1-32B, Revision 3 ruling).** The recorded state and the journalled request are separate targets, compared by their whole tuple and never added together. A start needs three witnesses holding one target exactly. A repair goes to at most one target, the journalled request first, once two witnesses hold it exactly. An undecided check logs `RECOVERY_WAIT_EXACT_TARGET`, with exact counts per target, on every retry; no timeout starts a signer.
  - `verification/test_p5_exact_target.py`: 22 tests, the ruling's seven cases and three real-process cases. 12 of the first 21 fail on the code before (`docs/research/probes/exact-target/`); the 22nd, added after the contract review, pins that a witness refusing the repair counts as silent.
  - Three liveness test methods change expectation, each marked `KNOWN_DIFFERENCE_O1_32B` with the old expectation. They need the owner's review through the protected-checks gate.
  - **Cost, with one witness down and no fault:** two witnesses at the recorded state, one at the journalled request and one silent now wait until the fourth answers, where the signer used to start. The crash matrix with registration counts them: 42 of 826 SIGKILL stops wait, all start once the fourth witness answers, 0 anomalies (`docs/research/probes/fence-limits/regression-change35/`).
- **Withdrawal with crash and resume** (`formal/tlc/README.md`): safe and complete at 4 Warp + 1 Weft over two rounds, for both certificates (8.8 and 13.2 million distinct states). Three rounds at 4 + 1 are still incomplete (no violation in 37.5 million states).

## Open limits in the witness fence

Each is shown by a test, a probe or a crash-matrix run, and none is a proof; the full list, with the evidence, is under `open_risks` in `.claude/state.json`.

- **Closed by P5 change 30 for registered keys: a restarted validator may wait indefinitely if one witness is empty and another is down** (`RESTART_WAIT_EMPTY_WITNESS`). This was accepted on 2026-11-25 as an open limit, with this acceptance criterion: it changes only with an authenticated per-validator monotonic anchor, or with registration of every key on all four witnesses at bootstrap, and a failing test comes first. Change 30 is the second route.
  - **How:** a new key is registered on every witness before it signs anything, so an honest witness of a registered key never holds nothing. One that never received a request holds the registration, an older state, and the start-up replay brings it up. A witness that holds nothing has lost its database, and it is still never written to.
  - **Evidence:**
    - `verification/test_p5_registration.py` runs real witness daemons. It fails on the code before change 30, and its unregistered cases still show the old wait and quarantine.
    - The crash matrix of 826 SIGKILL stops gives 0 anomalies and 0 waits with registration, against 3 waits before (`docs/research/probes/fence-limits/crash_matrix.registration.out` and `crash_matrix.after.out`).
  - **The sibling case is closed the same way:** two witnesses hold the state, one lost its database, one never received a request, and none is down. It used to be a final mismatch (quarantine).
  - **What it costs:** a new key cannot start while any witness is down, so one faulty witness can keep new validators from starting (not make them sign). Keys from databases older than change 30 are not registered and behave as before: the wait and the quarantine above still apply to them.
- **Narrowed by P5 change 32 (owner's decision of 2026-11-25): witnesses put back to an older state they once held.** Such witnesses look like witnesses that are behind.
  - **Before change 32:** two of them, plus one witness that agrees with everything, brought a signer whose database is behind to three. Two wiped witnesses that a second copy's late registration wrote to did the same (`registration_race_probe.py` on `26a2cc2`).
  - **Now:** the start-up replay brings witnesses up only when at least two already hold the signer's exact state (since change 35, the same exact target). Both cases are refused: `registration_race_probe.after.out`, and a unit check in `test_p5_liveness.py`.
  - **Changed by the same decision:** three existing test methods change expectation, each with its reason in the test. An honest, up-to-date validator now starts later, or not at all, only when two witnesses are faulty, as in two restored backups:
    - one witness holding its state, two behind and one silent: it now waits for a second holder instead of starting;
    - one holding, two behind and the fourth holding nothing or another state: it is now **quarantined (final)** instead of starting. This is the price of refusing stale copies in the same situation, because the validator cannot tell which of the two it is.
    - With at most one faulty witness, change 32 changed nothing for an honest validator. Change 35 does: see its cost above (the earlier statement is withdrawn for it).
  - **Still open:** two witnesses restored to exactly the stale copy's state hold it. With one more, either a witness that agrees with everything or an honest witness behind that state, the copy reaches three (a unit check records the first case). Only a monotonic anchor that a restore cannot roll back closes this.
- Two live copies of one signer that ask for different votes at the same moment can split the witnesses two and two; neither is ever backed. Since change 34 both copies detect it (two distinct witnesses refuse their request as conflicting) and halt with a diagnosis instead of retrying silently; the validator stays down until one copy is removed. A copy that advances the height first leaves the other with a pending vote that can never be backed.
- With one witness down for good, every request needs the other three, so a slow one among them costs each request what it takes.
- That one faulty witness cannot give two copies different votes rests on the other three being honest and independent; the four witnesses here are processes on one machine. Witness and signer databases from before witness protocol 2 are not migrated. **Model-checked since 2026-11-25** (`formal/witness_fence/`, open item O1).
  - Safe and complete with one faulty witness of any kind (lying, or wiped and restored at will), two copies in any arrangement and one operation each, under change 35's exact-target rule and under the earlier rules. Since change 35 the model also keeps every receipt, so it checks that no two operations are ever backed at one sequence number, not only that no two are signed.
  - At two operations: only a lying witness is run, and those runs are bounded (`formal/witness_fence/README.md`). Wipe or restore at two operations has not been run.
  - Changes 32 and 35 close the registration race where change 27 as first written fails, in the configuration of the probe: the second copy replaces the first (single live), the clone is taken after the first operation, and there is no crash or resend.
  - It reproduces as violations, under every rule including change 35, the residuals that need two faulty witnesses: exact restored witnesses; a copy at the registration state whose exact state a stray registration puts back on two wiped witnesses; two live copies with two witnesses that forget. With two such witnesses two operations can also both be backed at one sequence number.
  - The model's correspondence to the code rests on reading.
- Randomized searches are not proofs. The about 26,500 runs of an earlier review (on `bfb28c2`) did see two live copies release different prevotes, the limit since closed; the search kept here finds that conflict on `b30f8f2` in 6 of 300 schedules and no conflict in 5,300 on the current code.

## App

Requires Node ≥ 22.18.

```sh
npm ci
npm run dev      # http://localhost:8080
npm run check    # typecheck, lint, tests, build
```

## Verification suites

```sh
cd "$(mktemp -d)" && python3 /path/to/repo/verification/run_p3_p4_rev3_suite.py
```

Each suite writes a JSON result file to the current directory. Do not run with `python -O`: the checks are `assert` statements.

| Suite | Covers | Status |
|-------|--------|--------|
| `run_p3_p4_rev3_suite.py` | The repaired suite with P4 defects D1–D5 fixed: signer-owned timeout clock, witness refuses same-seq conflicting writes, attested height advance, retransmit re-broadcast, signed witness ADVANCE. Adds controls D1–D5 (27 in all). | Current. Output must match `verification/expected/woven_p3_p4_rev3_results.json` byte for byte (CI checks this). Regression tests: `test_p4_defects.py` (fail on the verbatim copy). Changes listed in its header. |
| `run_p5_multiheight_testnet.py` | P5 loopback testnet: 8–10 validator processes + 4 mTLS witnesses; C1 epoch rotation, C2 fail-closed unpinned epoch, C3 1W+1E equivocation, C4 SIGKILL catch-up | Current. Adds round skip, timeout backoff, the locked-validator fixes, the certificate behind a lock sent on with the precommit, checks on peer messages and witness requests, a retry when too few witnesses answer, the P0 controls (F1: a witness refuses a conflicting request at an equal sequence number; F2: timeouts on the signer's own clock; TLS 1.3 minimum), the fixes found by three adversarial reviews of those (a witness never lets a sequence number go down; no new vote in a round below one already voted in; the process lock is on the database file itself; a witness that answers wrongly, slowly or not at all does not end a validator, one exchange with a witness has a single 1.5 s deadline, and a receipt counts only for the request it states), and four changes to the witness fence (a request names its vote or height advance by digest, so two live copies of a signer cannot be given different votes; the request is journalled before any witness is asked and a restarted validator resumes it; a request returns on three receipts without waiting for a slow fourth witness; at start-up a witness that holds an older state is sent the signer's last recorded operation again), to the supplied Drop B (twenty-seven changes, listed in its header; rules tested by `test_p5_liveness.py`, `test_p5_hidden_lock.py` and `test_p0_f1_f2_controls.py`; before-and-after probes for the last four, a crash matrix with real SIGKILL and a randomized search in `docs/research/probes/fence-limits/`). Witness protocol 2: witness and signer databases written before change 24 are not migrated. Needs `openssl`. Harness deadlines scale by 4 ÷ usable CPUs (`WOVEN_P5_TIME_SCALE` overrides). |
| `test_p0_f1_f2_controls.py` | The P0 controls as negative controls on live processes, for every current signer and witness implementation in the repository: F1 and F2 for rev 3 and P5 (Nil prevote and Nil precommit; all four witnesses; each field), TLS 1.3 for P5 (rev 3 has no TLS transport), and for P5 that a witness refuses a lower sequence number whatever the height, refuses the same fields for another operation digest or another protocol version, and that two live copies of one signer are not given different prevotes. Fails if a suite is added without being listed | Current, in CI. Each P5 control failed on the testnet before its change (17 to 20 and 24). Writes one status per suite a P0 closure names; with `--require-all-four` it exits 3 unless all four are here with controls, which today they are not (two are `NOT_ON_DISK`). Needs `openssl`. |
| `test_p4_defects.py` | Regression tests for P4 defects D1–D5 in rev 3 | Current, in CI. |
| `test_p5_liveness.py` | Unit checks of the P5 signer, witness, witness client and node rules (138), among them a stop of the process at each point of a witness request, for a vote and for a height advance | Current, in CI. |
| `test_p5_hidden_lock.py` | P5 liveness under one Byzantine validator per axis, on the real witness and validator processes with the test playing the Byzantine pair: planted locks (one; two on different values; alternating re-locks) and messages no node should act on (malformed JSON; a signed proposal whose value is not a string, is not UTF-8 text or is too long for a witness; signed votes unfit for a certificate; witness requests the witness cannot store); three witness outages with no attack (mid-run; while the validators start; and mid-run with two validators killed and started again during it); two controls | Current, in CI. Regression test for testnet changes 9 to 16, 23 and 25: every scenario failed on the testnet before its fix (the file's header quotes each failure). The mid-run outage also asserts change 17: every refused validator had its pending request backed on a repeat. Since change 11 the second lock of the two-lock and alternating scenarios no longer takes (the first lock's certificate is relayed before it), so in recorded runs those two exercise the single-lock path; two honest validators locked on different values is covered by unit checks only. Not covered: a lock taken too late in a round for the next proposer to learn of it. Needs `openssl`. |
| `test_ed25519_vectors.py` | Each pure-Python Ed25519 copy (repaired, rev 3, P5) against RFC 8032 section 7.1 tests 1 to 3, bit-flip and malformed-input rejection, rejection of an unreduced scalar, and equality with the `cryptography` package on 40 derived keys when it is installed | Current, in CI. Does not show constant-time behaviour: the code is not constant-time. |
| `run_woven_v56_verification.py` | v5.6 telemetry benchmark | Current. |
| `run_p3_p4_repaired_suite.py` | P3 full-action refinement monitor; P4 RFC 8032 Ed25519 signer, SQLite DELETE/FULL, two-phase intents, 4 witness daemons (3-of-4, loopback) | **Superseded by rev 3.** Kept verbatim as supplied: it reproduces the uploaded results byte for byte (`verification/expected/woven_p3_p4_repaired_results.json`, CI checks this). It carries defects D1–D5 by design (D1 is F2, D2 is F1); nothing is claimed for it. |
| `run_p3_p4_gate_suite.py` | Rev 2 P3/P4 gate (HMAC signer, in-process witnesses) | **Superseded** by the repaired suite and then rev 3; kept verbatim as a regression baseline. HMAC signer, no Ed25519. Nothing is claimed for it. |

Disposition for all suites: `RESEARCH_GO_PRODUCTION_NO_GO`. Gates G2, P2–P7 stay open (see Scope above).

## License & Commercial Pricing (Tier B)

- **Non-Commercial Research & Personal Use:** Free ($0) with attribution under `PolyForm-Noncommercial-1.0.0` (code) and `CC-BY-NC-SA-4.0` (text/media). See `LICENSE.md`.
- **Commercial License (Tier B):**
  - **Commercial:** $15,000 USD
  - **Enterprise:** $45,000 USD
  - **OEM Floor:** $80,000 USD
  - **Flat Annual Maintenance:** $8,000 USD / year (Commercial) / $20,000 USD / year (Enterprise)
  - **Gross-% Royalties:** In addition to the license fee and any annual maintenance or OEM maintenance fee, every commercial licensee (Commercial, Enterprise, and OEM / Redistribution) shall pay Triple Dog Dare LLC DBA Thunk a royalty of 3% of gross revenue derived from the licensed work if the licensee's total annual revenue is under $1,000,000 USD, or 5% if the licensee's total annual revenue is $1,000,000 USD or more. Royalties are invoiced yearly by the Licensor. The Licensee must keep accurate records and report its derived revenue to the Licensor annually, and the Licensor may audit these records once a year on reasonable notice. Research and non-commercial use remain free ($0).
  - **Discounting:** None — **Hard No-Discounting Clause** applies.

**[Buy Commercial: $15,000 USD](https://www.paypal.com/ncp/payment/PLB-3XC3DWYX6YRH)** · **[Buy Enterprise: $45,000 USD](https://www.paypal.com/ncp/payment/PLB-NJBS4MNHBFC5)** · **[Buy OEM: $80,000 USD](https://www.paypal.com/ncp/payment/PLB-M5LV5FXPPJVU)**.

The PayPal pay links above are the way to buy. Buyers must enter their legal company name at checkout. Checkout accepts PayPal, Venmo, Apple Pay, and debit or credit cards. Prices may rise with demand; the price at checkout applies.

At checkout, enter your legal company name and name the repository (Woven-Whale-Quantum-Ledger) in the memo.

Annual maintenance can be purchased through the [maintenance options](https://thunk-woven.pages.dev/license), or requested through the [license and invoice request form](https://thunk-woven.pages.dev/license?invoice=contact#invoice-request) (backup: [AWS form](https://jnq5pwrp6gklfzuksr5xdusnty0eayfa.lambda-url.us-east-1.on.aws/)) for a manual invoice. Yearly revenue royalties are invoiced manually by **Triple Dog Dare LLC DBA Thunk**.

**Enterprise Annual Maintenance ($20,000 USD / year):** [Pay Enterprise maintenance](https://www.paypal.com/ncp/payment/PLB-2V3ZFP88897E). **Commercial Annual Maintenance ($8,000 USD / year):** purchase through [this payment link](https://www.paypal.com/ncp/payment/PLB-2UY4HA8P5WE9), or request a manual invoice through the [license and invoice request form](https://thunk-woven.pages.dev/license?invoice=contact#invoice-request) (backup: [AWS form](https://jnq5pwrp6gklfzuksr5xdusnty0eayfa.lambda-url.us-east-1.on.aws/)). Yearly revenue royalties are invoiced by PayPal.

Questions: **Triple Dog Dare LLC DBA Thunk** — [license and invoice request form](https://thunk-woven.pages.dev/license?invoice=contact#invoice-request) (backup: [AWS form](https://jnq5pwrp6gklfzuksr5xdusnty0eayfa.lambda-url.us-east-1.on.aws/)).

All commercial license fees, maintenance payments, and revenue royalties are payable to **Triple Dog Dare LLC DBA Thunk**. See `COMMERCIAL-LICENSE.md` for full terms.

- **Author & Publications:** Joshua Endsley Klein — [joshuaendsleyklein.substack.com](https://joshuaendsleyklein.substack.com) | ORCID [0009-0005-3361-6930](https://orcid.org/0009-0005-3361-6930)

## Proof

The repository snapshot tar at commit a62796e and its per-file SHA-256 list are stamped. The per-file list covers the snapshot as it stood then; the license files were updated on December 29, 2026 after that snapshot.

| Stamped file | SHA-256 | Bitcoin blocks |
| --- | --- | --- |
| `WOVEN_WHALE_PER_FILE_SHA256SUMS.txt` | `e3514925f3a97107ad331337b460650e7edd827f1658c29d1859c1bb4e04f516` | 982111, 982113, 982146 |
| `Woven-Whale-Quantum-Ledger_TenFive11_HEAD_a62796e4c5cc726f0d7bf0c7c06213e8fa2f97e1.tar` | `6d017b5b17bbe000910bf87c218451b07bcfbb815f7d82d71f53110901c87a88` | 982111, 982113, 982146 |
| `Woven-Whale-Quantum-Ledger__COMMERCIAL-LICENSE.md` | `77d5e57b94a1809a4ae838d620d189af40b45f00ec4d54cc38a0c7444a85eee3` | 982187, 982191, 982210, 982224 |
| `Woven-Whale-Quantum-Ledger__LICENSE.md` | `59ea288cdabc41a68e471838a36de4baf891c72c697beb1f3e45f49c0cc4372d` | 982187, 982191, 982210, 982224 |

Per-file check against the stamped snapshot list (1038 files): 1037 files are unchanged since the snapshot. Changed since the snapshot: `LICENSE.md`. `COMMERCIAL-LICENSE.md` was added on December 29, 2026.

The Bitcoin OpenTimestamps proof files (`.ots`) are in `proofs/` as Base64 text copies. `proofs/PROOFS.md` lists them and explains how to restore and verify them.

## Zenodo

Zenodo DOI: [10.5281/zenodo.25759683](https://doi.org/10.5281/zenodo.25759683)

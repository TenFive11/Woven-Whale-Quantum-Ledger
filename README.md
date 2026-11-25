# Woven-Whale-Quantum-Ledger
Using consensus mechanisms and formulas to ‘weave’ a ‘tapestry/cloth’ of chains, informed by echolocation And the ‘time-bend’ of the whale cortex

## Layout

| Path | Contents |
|------|----------|
| `src/` | Lock desk app (TanStack Start + React + Tailwind): P2/P4 signer-state checker and quorum scans |
| `formal/` | TLA+ models of the P2 dual-axis (Warp × Weft) lock-transfer protocol. `formal/README.md` says which spec is canonical (`formal_p2_corrected/WovenP2_Core.tla`), which directories are superseded and which hold research models only (`research_rof5_mu5/`) |
| `docs/research/` | Research notes, the claims ledger, probes with their saved output (`probes/`), `rule-of-five-and-unasking.md` (formulas, proofs, model-checking results and models for capping attempts and for withdrawing, or "unasking", a question) and `rof5-mu5-assessment.md` (what holds in the ROF-5 / MU-5 package and proposals supplied on 2026-11-24) |
| `verification/` | Stdlib-only Python suites and their tests: P3/P4 (rev 3 is current), the P5 multi-process testnet, P0 controls, Ed25519 vectors, v5.6 telemetry benchmark |

## Scope: what this repository is, and what it does not contain

This is a research checkpoint. Disposition for everything in it: `RESEARCH_GO_PRODUCTION_NO_GO`.

Not in this repository, so not tested here and not claimed:

| Missing | Consequence |
|---------|-------------|
| The TLAPS proof stack and its `tlapm --nofp` logs | No theorem about the protocol is machine-proved here. `formal/formal_p2/WovenP2_Proofs.tla` is an outline that was never run (see `formal/README.md`). Gate P2 stays open. |
| The P3/P4 SIGKILL/pinned-mTLS suite and the P3/P4 multi-height/HSM suite (sources never supplied) | The P0 controls are enforced and tested for the two current signer and witness implementations here: F1 and F2 for rev 3 and P5, and the TLS 1.3 minimum for P5 (rev 3 has no TLS transport). They are not closed "across four suites": `test_p0_f1_f2_controls.py --require-all-four` exits 3 and reports `all_four_closed: false`. |
| The P5 matrix runner and the P6 evidence-manifest builder and manifest | There is no P6 manifest for this tree. The evidence is the checks CI runs and the logs quoted in the test headers. |

If those artifacts exist elsewhere, they have to be brought into this repository (the `ingest-drop` procedure verifies supplied material before it is trusted) before any claim about them can be made from here.

Three things were supplied on 2026-11-24 and assessed without being taken in: a second batch of sixteen files sent with the question whether the missing sources are among them (`docs/research/uploads-2026-11-24-missing-sources.md`: none of the five is; it holds one result file of the SIGKILL/mTLS suite without the suite, two files already here byte for byte, audits and reports of earlier versions, and an unrelated manuscript), a reviewer's staged P0 patch of two suites with a P6 manifest (`docs/research/p0-staged-archive-assessment.md`: its hashes are confirmed, it is a patch of this repository at `80ca7c0`, its code was read and not run, and its manifest describes a tree that is not this one), and the ROF-5 / MU-5 package and proposals (`docs/research/rof5-mu5-assessment.md`). The P0 fixes on this branch were written here.

Open gates: G2 and P2 to P7. Loopback witnesses cannot detect a joint rollback of signer and witness hosts, the four witnesses of the testnet are four processes on one machine and not four independent parties, the Ed25519 here is pure Python and not constant-time, and P5 liveness is tested, not proved. Two live copies of one signer can no longer be given different votes (P5 change 24); that is a property of the witness fence shown by tests, with at most one faulty witness out of four, and it is not a proof. Changes 24 to 27 have had less review than the rest: the first review round was cut off before it reported, and the second found a defect in the check for distinct witness keys, several untested journal checks, and two cases in which change 27, as first committed and as first repaired, let a stale signer copy start (fixed; section 5.4 of the write-up says how each change was reviewed). Change 28 closes the restart left waiting by change 27 (a witness that holds nothing for the key and another down), checked exhaustively over small histories with every single fault. What stays open: under two faults, a liar together with a lost database can let a stale signer copy start; and witnesses put back to an older state they once held look like witnesses that are behind. A correction: an earlier summary said a review's about 26,500 random runs on `bfb28c2` found no safety break. They did observe two live copies releasing different prevotes, the limit change 24 closes, and nothing else; they were not repeated on later commits.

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
| `run_p5_multiheight_testnet.py` | P5 loopback testnet: 8–10 validator processes + 4 mTLS witnesses; C1 epoch rotation, C2 fail-closed unpinned epoch, C3 1W+1E equivocation, C4 SIGKILL catch-up | Current. Adds round skip, timeout backoff, the locked-validator fixes, the certificate behind a lock sent on with the precommit, checks on peer messages and witness requests, a retry when too few witnesses answer, the P0 controls (F1: a witness refuses a conflicting request at an equal sequence number; F2: timeouts on the signer's own clock; TLS 1.3 minimum), the fixes found by three adversarial reviews of those (a witness never lets a sequence number go down; no new vote in a round below one already voted in; the process lock is on the database file itself; a witness that answers wrongly, slowly or not at all does not end a validator, one exchange with a witness has a single 1.5 s deadline, and a receipt counts only for the request it states), and four changes to the witness fence (a request names its vote or height advance by digest, so two live copies of a signer cannot be given different votes; the request is journalled before any witness is asked and a restarted validator resumes it; a request returns on three receipts without waiting for a slow fourth witness; at start-up a witness that holds an older state is sent the signer's last recorded operation again), to the supplied Drop B (twenty-eight changes, listed in its header; rules tested by `test_p5_liveness.py`, `test_p5_hidden_lock.py` and `test_p0_f1_f2_controls.py`; before-and-after probes for the fence changes, a crash matrix with real SIGKILL and a randomized search in `docs/research/probes/fence-limits/`). Witness protocol 2: witness and signer databases written before change 24 are not migrated. Needs `openssl`. Harness deadlines scale by 4 ÷ usable CPUs (`WOVEN_P5_TIME_SCALE` overrides). |
| `test_p0_f1_f2_controls.py` | The P0 controls as negative controls on live processes, for every current signer and witness implementation in the repository: F1 and F2 for rev 3 and P5 (Nil prevote and Nil precommit; all four witnesses; each field), TLS 1.3 for P5 (rev 3 has no TLS transport), and for P5 that a witness refuses a lower sequence number whatever the height, refuses the same fields for another operation digest or another protocol version, and that two live copies of one signer are not given different prevotes. Fails if a suite is added without being listed | Current, in CI. Each P5 control failed on the testnet before its change (17 to 20 and 24). Writes one status per suite a P0 closure names; with `--require-all-four` it exits 3 unless all four are here with controls, which today they are not (two are `NOT_ON_DISK`). Needs `openssl`. |
| `test_p4_defects.py` | Regression tests for P4 defects D1–D5 in rev 3 | Current, in CI. |
| `test_p5_liveness.py` | Unit checks of the P5 signer, witness, witness client and node rules (142), among them a stop of the process at each point of a witness request, for a vote and for a height advance | Current, in CI. |
| `test_p5_hidden_lock.py` | P5 liveness under one Byzantine validator per axis, on the real witness and validator processes with the test playing the Byzantine pair: planted locks (one; two on different values; alternating re-locks) and messages no node should act on (malformed JSON; a signed proposal whose value is not a string, is not UTF-8 text or is too long for a witness; signed votes unfit for a certificate; witness requests the witness cannot store); three witness outages with no attack (mid-run; while the validators start; and mid-run with two validators killed and started again during it); two controls | Current, in CI. Regression test for testnet changes 9 to 16, 23 and 25: every scenario failed on the testnet before its fix (the file's header quotes each failure). The mid-run outage also asserts change 17: every refused validator had its pending request backed on a repeat. Since change 11 the second lock of the two-lock and alternating scenarios no longer takes (the first lock's certificate is relayed before it), so in recorded runs those two exercise the single-lock path; two honest validators locked on different values is covered by unit checks only. Not covered: a lock taken too late in a round for the next proposer to learn of it. Needs `openssl`. |
| `test_ed25519_vectors.py` | Each pure-Python Ed25519 copy (repaired, rev 3, P5) against RFC 8032 section 7.1 tests 1 to 3, bit-flip and malformed-input rejection, rejection of an unreduced scalar, and equality with the `cryptography` package on 40 derived keys when it is installed | Current, in CI. Does not show constant-time behaviour: the code is not constant-time. |
| `run_woven_v56_verification.py` | v5.6 telemetry benchmark | Current. |
| `run_p3_p4_repaired_suite.py` | P3 full-action refinement monitor; P4 RFC 8032 Ed25519 signer, SQLite DELETE/FULL, two-phase intents, 4 witness daemons (3-of-4, loopback) | **Superseded by rev 3.** Kept verbatim as supplied: it reproduces the uploaded results byte for byte (`verification/expected/woven_p3_p4_repaired_results.json`, CI checks this). It carries defects D1–D5 by design (D1 is F2, D2 is F1); nothing is claimed for it. |
| `run_p3_p4_gate_suite.py` | Rev 2 P3/P4 gate (HMAC signer, in-process witnesses) | **Superseded** by the repaired suite and then rev 3; kept verbatim as a regression baseline. HMAC signer, no Ed25519. Nothing is claimed for it. |

Disposition for all suites: `RESEARCH_GO_PRODUCTION_NO_GO`. Gates G2, P2–P7 stay open (see Scope above).

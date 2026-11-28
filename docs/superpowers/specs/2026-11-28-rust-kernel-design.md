# Rust kernel and differential test harness: design

Date: 2026-11-28. Status: draft for the owner's approval. Task #26.

## 1. Intent

The weave is a research testnet today. The consensus, signer and witness logic is one Python file,
`verification/run_p5_multiheight_testnet.py` (4,531 lines), run on one host over loopback. The
owner wants a production-ready kernel in compiled code with a suite that proves it. The first real
deployment is a **closed pilot with synthetic balances**, run by named maintainers on supported
Linux hosts, with witnesses in independent failure and administrative domains and the target
TPM/HSM.

This document covers two things:

- the Rust kernel and a differential harness that checks it against the Python reference, with
  milestone 1 in full;
- the 26 open risks in `.claude/state.json`, grouped by dependency, each with an acceptance check.

## 2. Goals, non-goals, anti-goals

**Goals**

- A Rust kernel that reproduces the reviewed Python reference transition by transition: the same
  next state, the same signed bytes, the same refusal reason, and silence wherever the reference
  is silent.
- A harness that replays identical inputs through both and reports any difference byte for byte.
- A dependency-ordered path from the 26 risks to a pilot, and then to real value.

**Non-goals (for now)**

- O5.1 (anchored recovery): on hold by the owner.
- Any transition that depends on the withdrawal certificate, until the owner decides it (§7, F3).
- Choosing a signature-verification acceptance policy. Milestone 1 only signs.
- Changing the Python reference. It is pinned and unmodified.

**Anti-goals: these would be failures even if every test passed**

- Treating parity as safety. Agreement covers the cases exercised; the safety argument and fault
  testing are separate work (§7, groups F and H).
- Rust behaviour that silently differs from Python. Any intentional divergence needs a recorded
  protocol decision first.
- Calling a risk closed because the rewrite removes its source. Closing a risk needs evidence on
  the release candidate.
- Real or production keys anywhere in the repository. Vector seeds are fixed test values.

## 3. Constraints

- **Reference pin.** The runner at `cdabdd1` (sha256 `7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d`),
  reviewed by the owner for `tests-approved`. The adapter refuses to run on any other runner
  hash. A changed runner means re-pinning, which is an owner decision.
- **Python version.** The reference's behaviour depends on its Python version: CPython 3.11 and
  later refuse integers of more than 4,300 digits, for example. The container has CPython 3.13.18
  (OpenSSL 3.5.9). CI (`ubuntu-24.04`) has the system Python 3.12. Each observation records
  its Python version and libcrypto. Python 3.12 and 3.13 must agree with each other as well as with
  Rust; if they disagree, that is a finding about the reference.
- **Python code:** stdlib only, like every suite in `verification/`. Run with `-I`, never `-O`.
- **Rust:**
  - toolchain pinned to 1.97.0 (2026-07-07) by `kernel/rust-toolchain.toml`;
  - `Cargo.lock` committed; builds use `--locked`;
  - dependencies exact and at least two weeks old: `ed25519-dalek = "=3.0.0"` (2026-07-06) and
    `sha2 = "=0.11.1"` (2026-10-12). `sha2` 0.11.2 (2026-11-25) is too new;
  - no `serde`: the kernel has its own Python-compatible JSON reader (§5.3);
  - no `unsafe` in the kernel crate (`#![forbid(unsafe_code)]`).
- **Protected checks.** The suite gets its own new workflow file, so `check.yml` is not edited and
  `tests-approved` is not reopened. Actions are pinned by commit SHA, as in `check.yml`.
- **Process.** A task contract for every multi-file step, tests first, then the contract-reviewer.

## 4. Approaches considered

| | Approach | Trade-off | Decision |
|---|---|---|---|
| Transition | **Unanchored witness ADVANCE (protocol 2)** | It is the fence's core safety rule, and its outputs are a state, signed bytes and a refusal. It depends on neither withdrawal nor O5.1. It exposes the parsing and serialisation quirks. | **Chosen by the owner** |
| | Vote acceptance into a quorum certificate | The consensus step proper, but tied to rosters and epochs and harder to isolate | Later |
| Harness | **Shared vector files: a stdlib Python adapter and a Rust binary, compared byte for byte** | Language-neutral. The reference runs unmodified. Vectors are reviewable files. | **Chosen by the owner** |
| | In-process PyO3 binding with property testing | Faster, but ties the build to the Python ABI and needs Hypothesis (not stdlib) | Rejected |
| | The Rust witness behind the real mTLS socket | Most realistic, but tests transport as well | Milestone 2 |

## 5. Milestone 1: unanchored ADVANCE parity

### 5.1 The reference transition

The witness daemon's request handler (`run_witness_daemon`, lines 1925 to 1997 at the pin) does
the following with one request. The **request bytes** are what it passes to `json.loads`.

1. **Read.** It reads until the buffer ends with `\n` or reaches 65,536 bytes. An empty buffer
   gets **silence**: it returns without sending anything.
2. **Parse.** `req = json.loads(buf.decode("utf-8"))`.
3. **Ops.** Let `op = req.get("op")`. `PING` is answered and is out of scope here (§5.6).
4. **Key check.** Let `kid = str(req.get("key_id", ""))`. If `kid` is not the key ID bound to
   the client's certificate pin, the answer is `cross_validator_spoof_refused`.
5. **Protocol.** If `op == "ADVANCE"` and `req.get("v") != 2`, the answer is `unsupported_protocol`.
6. **Fields.** If `op == "ADVANCE"` and `witness_request_storable(...)` fails, the answer is
   `bad_request`.
7. **Store.** If `op == "ADVANCE"`, it calls `witness_store_advance`. That returns one of:
   - `monotonic_regression`, if the height or the sequence number would go down;
   - `conflicting_equal_sequence_advance`, if the (height, seq) pair is the same but anything
     else differs;
   - nothing, for an exact replay, which is answered with a receipt and changes no state;
   - `storage_error`;
   - otherwise it stores the new watermark, and the answer is a receipt from `sign_witness_receipt`.
8. **Other ops.** `QUERY`, `SEED_CHALLENGE` and `SEED` are out of scope. Any other op gets
   `unknown_op`.
9. **Send.** It sends `json.dumps(resp) + "\n"`, using the default separators and `ensure_ascii`.
10. **Silence.** `SSLError`, `OSError`, `JSONDecodeError`, `KeyError`, `ValueError`
    (`UnicodeDecodeError` included), `TypeError` and `AttributeError` all lead to silence.
    A top-level value that is not an object fails at `req.get` with `AttributeError`, so it is
    silence too.

**The receipt.** It covers `canonical_json({"v","w","k","h","seq","mr","lr","lv","d"})`:
`json.dumps(..., sort_keys=True, separators=(",",":"))`, ASCII-escaped, UTF-8. It is signed with
`ed25519_sign_any(seed, body)`.

### 5.2 Python quirks the Rust side must reproduce

This list is a starting point. The harness's job is to find the rest. Each item is reference
behaviour, and Rust reproduces it. Changing any of them needs a protocol decision.

| # | Input | Reference result |
|---|---|---|
| Q1 | A duplicate key | The last value wins |
| Q2 | An integer of any size | Parsed. Out of range gives `bad_request`, not silence. More than 4,300 digits gives `ValueError`, so **silence** |
| Q3 | `1.0`, `1e0`, `NaN`, `Infinity`, `-Infinity` | Parsed as floats, then `bad_request` in a numeric field. `-0` is the integer 0 |
| Q4 | Leading zeros (`01`), a bare `+1`, a trailing comma, trailing data, a BOM | `JSONDecodeError`, so silence. JSON whitespace (space, tab, CR, LF) around the value is accepted |
| Q5 | `true` or `false` in an integer field | `bad_request` (`_is_int` excludes bool) |
| Q6 | Invalid UTF-8 in the bytes | Silence |
| Q7 | A raw control character (U+0000 to U+001F) inside a string | Silence (strict mode) |
| Q8 | A `\uD800` lone surrogate escape | Parsed. In `lock_val`, `utf8_len` gives None, so `bad_request`. In `key_id`, a spoof refusal. In `op_digest`, `bad_request` |
| Q9 | A `key_id` that is not a string | Coerced by Python's `str()`: `5` → `"5"`, `null` → `"None"`, `true` → `"True"`, `1e16` → `"1e+16"`, and lists and objects to their Python `repr` (decision D1) |
| Q10 | `op` that is not a string (for example `["ADVANCE"]`) | `unknown_op` |
| Q11 | Non-ASCII in `lock_val` | Stored as is, signed and sent as `\uXXXX`, astral characters as surrogate pairs, lower-case hex |

### 5.3 The Rust kernel

```
kernel/
  rust-toolchain.toml            1.97.0
  Cargo.toml, Cargo.lock         workspace; exact pins
  woven-kernel/                  lib, #![forbid(unsafe_code)]
    src/pyjson.rs                a reader with json.loads semantics, giving a Value model:
                                 big integers, floats, strings that may hold lone surrogates
                                 (UTF-16 code units, not Rust str), objects (last key wins)
    src/pystr.rs                 Python str() of a Value (Q9)
    src/canonical.rs             canonical_json and json.dumps(resp) writers
    src/witness/advance.rs       the pure transition (§5.1)
    src/crypto.rs                Ed25519 signing, ed25519-dalek only
  woven-diff/                    bin: reads vector JSONL, writes observation JSONL
```

The transition is a pure function:

```
advance(prior: Option<Watermark>, bound_key_id, witness_id, seed: [u8; 32], request: &[u8])
    -> Step { outcome: Receipt | Refusal(error) | Silence,
              watermark_after: Option<Watermark>,
              signed_body: Option<Vec<u8>>, signature: Option<[u8; 64]>,
              response_line: Option<Vec<u8>> }
```

No I/O, no clock and no global state. Storage is the caller's job, so `storage_error` cannot
happen in the kernel. It is noted as unreachable in parity (§5.7).

### 5.4 The Python adapter (`verification/kernel_parity/`)

`reference_adapter.py` (stdlib):

- It loads `verification/run_p5_multiheight_testnet.py` by path, and refuses unless its sha256 is
  the pin.
- For each vector, it opens `open_witness_db(":memory:")` and inserts the initial watermark, if
  there is one.
- For each step, it runs the same glue as the handler (§5.1, steps 2 to 10), calling the
  runner's own `witness_request_storable`, `witness_store_advance` and `sign_witness_receipt`. It
  catches the same exception tuple to report silence, then reads the watermark back from the
  database.
- **Signed bytes.** It wraps the module's `ed25519_sign_any` to record `(seed, body)` and calls
  the original. That is an observation, not a change to the file. It also signs each body with
  both backends (the pure-Python and OpenSSL signing functions), records both, and flags any
  difference.
- **The glue guard.** The glue the adapter mirrors is held as an excerpt of the handler (the
  dispatch and send lines). A test checks that the excerpt's hash matches those lines in the
  pinned runner. Milestone 2 then replays every vector through the real daemon, to show the
  adapter and the daemon agree.

### 5.5 Vectors and observations

**Vector**: one JSON object per line.

```json
{"id": "hw-012-seq-regression",
 "source": "handwritten | captured | mutated",
 "provenance": {"note": "...", "parent": "hw-003", "mutator_seed": 7, "ops": ["dup_key"]},
 "witness_id": "wit1", "bound_key_id": "v1",
 "seed_hex": "<32 bytes, TEST ONLY, never a deployed key>",
 "initial": null,
 "steps": [{"request_b64": "eyJvcCI6IkFEVkFOQ0UiLC4uLn0K"}]}
```

- `initial` is `null` or `{height, max_seq, max_round, lock_round, lock_val, op_digest}`.
- A vector has several steps when its state matters, for example a replay after an advance.

**Observation**: one object per vector step and implementation.

```json
{"id": "...", "step": 0, "impl": "python-3.13.18 | python-3.12.x | rust",
 "outcome": "receipt | refusal | silence", "error": null,
 "watermark_after": {...} | null,
 "signed_body_b64": "...", "sig_hex": "...", "response_line_b64": "...",
 "env": {"runner_sha256": "...", "libcrypto": "OpenSSL 3.5.9", "sign_backend": "libcrypto",
         "pure_sig": "...", "libcrypto_sig": "..."}}
```

`compare.py` checks six fields byte for byte:

- outcome;
- error;
- `watermark_after`;
- signed body;
- signature;
- response line.

A refusal is never equal to silence. The response line is beyond the owner's list of four; it
is included because milestone 2 needs it.

**Sources.**

1. **Hand-written** (`vectors/handwritten.jsonl`):
   - a valid advance, from nothing and from a prior watermark;
   - an exact replay;
   - a same-sequence conflict, once for each of `max_round`, `lock_round`, `lock_val` and `op_digest`;
   - a height regression and a sequence regression, and a higher height with a lower seq;
   - a spoofed key, the wrong protocol, an unknown op;
   - each of Q1 to Q11;
   - the field boundaries: 2^63 − 1 and 2^63, −1 and −2 for the rounds, a lock value of 4,096
     and 4,097 bytes, a 63- or 65-digit or upper-case digest;
   - silence cases: empty, invalid UTF-8, a non-object, truncated.
2. **Captured** (`vectors/captured.jsonl`). A TLS-terminating recording proxy sits in front of
   each witness during a run of the P5 campaigns, against fresh databases, so the initial state
   is known. It records the request bytes in order, for each (witness, key). The pattern follows
   `ReplyDelayProxy` in `test_p5_round_deadline.py`.
3. **Mutated.** `gen_mutations.py` has a seeded PRNG, and every vector records its seed and
   operators.
   - Operators work on bytes (flip, insert, delete, truncate), on JSON (duplicate keys,
     respelled numbers, escapes, wrong types, missing or extra fields, nesting) and on
     sequences (replay, conflict, regression).
   - CI runs a fixed seed with 20,000 steps. An extended run takes a random seed, which it
     records.
   - Any disagreement is minimised and added as a hand-written regression vector.

### 5.6 Scope of milestone 1

**In scope:**

- the spoof check;
- unanchored ADVANCE;
- `unknown_op`;
- every silence path.

**Out of scope**, with the reason for each:

- **`PING`, `QUERY`, `SEED_CHALLENGE`, `SEED`:** later milestones. The generator excludes these
  ops; the adapter reports `out_of_scope`, and the comparator counts them and does not pass them.
- **Anchored ADVANCE:** protocol 3, after the hardware decisions.
- **Framing, TLS and pins:** milestone 2.
- **Signature verification:** after the policy decision (§7, group B).

### 5.7 Done when (milestone 1)

1. **Pin.** The adapter refuses a runner whose hash is not the pin. Each observation records the
   Python version and libcrypto.
2. **Glue guard.** The excerpt check passes on the pin and fails on a runner with a changed
   handler line. A temporary copy is used for the failing case.
3. **Coverage.** The hand-written set reaches every outcome and every error string. The only
   exception is `storage_error`, documented as unreachable in memory. A coverage report lists
   them.
4. **Agreement.**
   - All three sources agree on all six fields, with no disagreement: the hand-written vectors,
     the captured vectors (at least the whole C1 to C4 run), and 20,000 mutated steps.
   - This holds for Python 3.13 here, Python 3.12 in CI, and Rust.
5. **Signing.** On every receipt, the pure-Python and OpenSSL signatures and Rust's are identical.
6. **The harness catches faults.** Each of these mutants of the Rust kernel makes the
   comparator fail:
   - the monotonic check removed;
   - the equal-sequence check removed;
   - first-key-wins instead of last;
   - `ensure_ascii` off;
   - unsorted keys;
   - the bool check removed;
   - silence turned into a refusal.
7. **Build.**
   - `cargo build --locked`, `cargo clippy -- -D warnings` and `cargo test` pass.
   - Every dependency is exact and at least two weeks old.
   - `npm run check` passes.
8. **CI.** The new workflow runs the build, `cargo test` and the parity suite
   (`verification/test_kernel_parity.py`) on every push.
9. **Claims.** One claim records milestone 1's result: agreement on the stated vector counts.
   It does not claim correctness.

## 6. Later milestones (outline; each gets its own design pass)

- **M2. Transport.**
  - A Rust witness daemon with the same framing, TLS 1.3 and the pinned mTLS.
  - Every vector from milestone 1 replayed over sockets against the real Python daemon and the
    Rust daemon. That also checks the adapter's glue.
  - `PING` and `QUERY` parity.
- **M3. Verification policy** (after decision B1). Disagreement vectors are run through pure
  Python, OpenSSL and Rust. Then Rust implements the chosen policy.
- **M4. Signer.** Vote and height signing, the journal, `_rpc_all` and the round and decision
  deadlines (change 37).
- **M5. The anchored witness** (protocol 3), on the target TPM or HSM interface.
- **M6. Consensus.** Proposal and vote acceptance, certificates and epochs. Any transition that
  depends on withdrawal waits for decision F3.
- **M7. The full node.** The Rust candidate runs the P5 campaigns and crash matrices, then WAN
  profiles. This is the release-candidate evidence for groups G and H.

## 7. The 26 risks, grouped by dependency

R-numbers follow the order in `.claude/state.json` `open_risks` on 2026-11-28.

### A. Independent housekeeping (can start now)

| Risk | Acceptance check |
|---|---|
| R3 minimatch advisory via typescript-eslint | Pin `typescript-eslint` ≥ 8.73.0 once it is two weeks old. 8.73.0 was released 2026-11-16, so it is eligible from 2026-11-30. Done when `npm audit` shows no minimatch advisory and `npm run check` passes. |
| R4 no branch protection on `main` | The repository is **private** (checked 2026-11-28). The owner confirms the plan: an eligible paid plan or a public repository. Done when the branch protection API shows `check`, `p5-testnet` and `protected-checks` required on `main`, and a test PR without the label cannot merge. |
| R5 the secrets guard reads names, not content | A secret scan of the tree and history in CI with zero findings, and a rule that deployed keys never enter a checkout (pilot keys stay in the TPM or HSM). |
| R11 shipping gap | PR #2 is reviewed and merged with required checks. Re-measure lines on the branch against `main`. |
| R12 images can steer choices | A standing rule, not closable: decide by spec and tests, and re-measure on a model upgrade. |
| R24 change 36 round window | Already closed by change 37 (owner APPROVE at `cdabdd1`). Kept for the record. |

### B. Kernel and cryptography (milestones 1 to 4)

| Risk | Acceptance check |
|---|---|
| R6 Ed25519 not constant-time | The release candidate signs only through the pinned Rust crate, with no Python signing on the release path. Evidence: milestone 1 signature parity, and a test that the RC binary links no other Ed25519 code. |
| R22 verifiers disagree | **Decision B1** (the owner's): one verification policy, chosen from the disagreement vectors (c063 and others). Pure Python and OpenSSL are kept as separate observations until then. Done when milestone 3 implements the policy, and the vectors are run on the RC with the expected accept or reject for each. |
| R13 a local registry file is trusted | The Rust signer derives keys from the pinned roster for each epoch. A test shows a registry key that is not in the roster is refused, on the RC, with the pinned mTLS between signer and witness. |
| R23 stderr pipe can fill | In the Rust rig, node output goes to a file or is drained. A test shows a node writing 1 MB to stderr does not block. The Python rig is the pinned reference: fixing it there means re-pinning. |

### C. Reference defects to settle before porting (a protocol decision each)

| Risk | Acceptance check |
|---|---|
| R15 a value's meaning is not checked; `next_epoch` parsing raises | **Decision C1**: a value grammar (the allowed `next_epoch` forms and the epoch range). The reference behaviour (sign, then halt; `ValueError`) must not be ported as is. Done when the grammar is written down, and a test on the reference and the RC shows an unpinned-epoch proposal refused before signing and a malformed `next_epoch` giving a `SignerRejection`, not a crash. |
| R8 Drop B limits (Byzantine C3 sends votes only, among others) | Each remaining limit gets a failing test, then a fix or an accepted limit recorded by the owner, on the reference first and then in parity. |
| R14 late-lock liveness gap | A model of the fix (TLA+) with config and TLC result, then a timing test that fails first on the reference, then parity, then the crash matrix on the RC. |

### D. Adversarial evidence

| Risk | Acceptance check |
|---|---|
| R16 Byzantine shapes are only partly tested, and the protocol is not audited | Message fuzzing through the differential harness for every ported message type, with no disagreement and no crash. That is necessary but not enough: closing this risk needs an **independent audit** of the witness and consensus protocol for the stated fault model. |

### E. Accepted availability limits (carried over)

| Risk | Acceptance check |
|---|---|
| R20 a new key cannot start while a witness is down | The Rust kernel behaves the same (parity on these cases). The crash matrix on the RC gives the same counts. The limit stays documented as accepted. |
| R21 change 35's exact-target waits | The same: 42 of 826 waits on the RC crash matrix with registration, 0 anomalies. |

### F. Formal work (independent of the kernel; feeds the independent review)

| Risk | Acceptance check |
|---|---|
| R1 Regimes 1 and 2 proven only for MaxRound ≤ 1 | A completed TLC run at MaxRound = 2 (no states left in the queue), with config and log, or a TLAPS proof. |
| R2 no refinement mapping between Core and Corrected | A TLC refinement check (config plus result), or a written reason the mapping does not hold. |
| R17 withdrawal model incomplete | **Decision F3** (the owner's): the single-axis or both-axes withdrawal certificate. Then a complete model run at the chosen size, or a proof, and a crash-and-resume model. Nothing that depends on withdrawal is ported before this. |
| R10, R19 TLAPS stack and suites missing | The owner uploads them. They are ingested through `ingest-drop` with hashes matching the ledger, and run with tlapm 1.5.0 and logs. |
| R18 three figures have no script | Scripts that reproduce them, or the figures withdrawn from the write-up. |
| R25 O5.1 cross-generation | On hold by the owner. Out of scope until the hold is lifted. |

### G. Fault evidence that can run in this container

| Risk | Acceptance check |
|---|---|
| R7 SIGKILL/mTLS suite cannot be reproduced | Tracked in two parts: **(a)** a new SIGKILL suite with pinned mTLS on Linux, written and run here on the reference and then on the RC (our own evidence); **(b)** reproducing the original results JSON, which stays open until its script is supplied. |
| R9 loopback only | WAN profiles (`tc netem`: delay, jitter, loss, partition) run on the reference first, then repeated on the RC. A CometBFT comparison is an optional benchmark. Separate hosts belong to group H. |

### H. Target hardware and topology (the pilot)

| Risk | Acceptance check |
|---|---|
| R26 the anchor is a simulated file | On the pilot's TPM 2.0 NV counter or HSM: a rollback attempt (restoring an old NV state) is detected, key loss and re-enrolment are practised, and NV write latency and wear are measured. Seeding's liveness limits stay documented. |
| R9 (independent hosts) | Witnesses run in independent failure and administrative domains. Partition and host-loss drills pass on the pilot. |

### Gates

**The pilot (synthetic balances)** starts when:

- groups A, B, C and E are done for the transitions in use;
- M1 to M7 pass parity and the RC crash matrix;
- G(a) and the WAN runs are done on the RC;
- the operators are named and the hosts are provisioned.

**Real value** additionally needs:

- an independent review of the safety argument for the stated fault model (group D, F1, F2);
- real-hardware evidence for the anchor and the key lifecycle (group H);
- crash and WAN results on the release build;
- halt and recovery procedures practised, with named owners.

## 8. Decisions

**The owner's** (recorded here):

- Start with the Rust kernel design and the differential harness.
- Milestone 1 is unanchored ADVANCE with shared vector files.
- The runner is pinned and unmodified.
- Mutation testing uses a stdlib adapter with in-memory SQLite.
- mTLS is milestone 2.
- Vectors carry the raw bytes.
- Both verifier backends are kept as separate observations until decision B1.
- O5.1 stays on hold.
- Withdrawal is decided before any dependent port.
- The pilot uses synthetic balances, on target hardware.
- Operator names and performance targets are settled alongside the design.

**Still open:**

- **D1 (`key_id` coercion, Q9).** For scalars (null, bool, int, float, string), Rust reproduces
  Python's `str()` exactly. For lists and objects, the reference produces Python's `repr`, which
  depends on Python's Unicode tables. The two options:
  - **(a)** reproduce `repr` in full;
  - **(b)** decide by protocol that a key ID is a string matching a fixed grammar (for example
    `[A-Za-z0-9_.-]{1,64}`), checked at configuration time. Under (b), no `repr` of a list or
    object can equal a bound key ID, so Rust and Python give the same answer on every valid
    configuration, without Rust computing `repr`.
  - Recommendation: **(b)**. It needs the owner's protocol decision, and until then the
    vectors avoid bound key IDs containing `[` or `{`.
- **B1, C1, F3:** in §7.

**The designer's calls** (correct any):

- the response line is compared too;
- the suite gets a new workflow file, not a `check.yml` edit;
- the crate and toolchain pins in §3;
- an own JSON reader instead of `serde`;
- 20,000 mutated steps in CI;
- the capture proxy;
- R23 is fixed in the Rust rig, not in the pinned reference.

## 9. Left to the builder

- Module names inside the crates, the error types, and the CLI flags of `woven-diff`.
- The mutator's operator weights, and how disagreements are minimised.
- The coverage report's format.
- How CI installs Rust 1.97.0: a pinned action SHA or rustup with a checksum.

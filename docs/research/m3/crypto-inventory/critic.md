# M3-01 Cryptographic inventory: critic report

Track: `m3-crypto-inventory`. Date: 2026-11-30. Tree: `5a5e89c` (working branch `e558871`, the same
tree for every file cited). Critic is read-only: no tracked file edited, staged or committed; no
`gh`; no subagents. Research only, production NO-GO; nothing here decides anything for the owner.

Scout report reviewed: `.superpowers/sdd/2026-11-30-phase3/scout/m3-crypto-inventory.md` (661 lines,
read in full).

**Verdict: corrected.** The eight decision-relevant claims I re-checked hold at their cited lines,
and the two cheap measurements they rest on reproduce. Two statements are wrong (the OpenSSL
environment, and the failure mode of the Python witness's seed load), one "Measured" count is
input-dependent, and the inventory misses a handful of sites. None of the misses changes a
headline finding; two of them (the OpenSSL split and the seed-length divergence) bear on owner
decisions 3 and 5.

Labels as in the repository: **Measured** (I ran it here), **Argued** (read, not run), **Open**,
"not checked".

## 1. Method (different from the scout's)

The scout used `git grep` patterns and full reads. I used:

1. **An AST walk** of every tracked `*.py` outside `docs/` and `.claude/` (script
   `critic/ast_walk.py`, output `critic/ast_walk.out`, both in the scratch directory below): every
   import of `hashlib`, `hmac`, `ssl`, `secrets`, `ctypes`, `cryptography`, `random`, `base64`,
   `binascii`, and every call whose dotted name contains `sign`, `verif`, `sha`, `hash`, `digest`,
   `hmac`, `ed25519`, `seed`, `pub`, `cert`, `nonce`, `urandom`, `compare_digest`, `pin`, `key`.
   I then filtered to primitive calls (`hashlib.*`, `hmac.*`, `os.urandom`, `ed25519_*`,
   `sign_hex`, `verify_hex`, `sign_witness_receipt`, `verify_seed_answers`, `parse_witness_reply`,
   `Ed25519Keyring`, `.sign`, `.verify`).
2. **Entry from the call graph's leaves in the runner**: every call of `ed25519_sign_any`,
   `ed25519_verify_any`, `sign_hex`, `verify_hex`, `_LIBCRYPTO.*`, `public_key(` and every read of
   `sig_hex` (`grep -n` on the runner), then up to each caller and its exception handling.
3. **Rust**: `git grep -ni 'verif'`, and `ed25519_dalek|Verifier|VerifyingKey|verify_strict|\.verify\(|Signature::|ring::|digest::|hash\(`
   over `kernel/**/*.rs`; every caller of `receipt(` / `sign(` / `seed` in `woven-kernel` and
   `woven-diff`; workspace and crate `Cargo.toml`, `Cargo.lock` versions.
4. **Directories the scout did not list as opened**: `kernel/woven-kernel/src/witness/advance.rs`
   callers, `kernel/woven-witness/src/store.rs` (permit path), `verification/kernel_parity/{capture,gen_mutations,make_handwritten,vectors}.py`,
   the committed vector files, `formal/formal_p2_folded/`, `formal/formal_p2/`,
   `formal/woven_p2_corrected/`, all `formal/**/*.tla` by `forg|unforg|signature|authentic|signs? `.
5. **Runtime probes** (loading the runner only through `kernel_parity/reference_adapter.load_reference`,
   the repository's pinned loader; observation only), written with my own inputs, not the scout's
   scripts.
6. Whole-tree search for disabled TLS checks:
   `CERT_NONE|_create_unverified_context|CERT_OPTIONAL|dangerous\(\)|NoClientAuth|with_no_client_auth|ServerCertVerifier`.
   (This whole-tree `git grep` printed one line from a file under `.claude/`; I did not open the
   file and cite nothing from it.)

Scratch directory (not in the repository):
`/tmp/claude-0/-home-user-Woven-Whale-Quantum-Ledger/e80a8380-de05-50fa-997b-210e5e11ede7/scratchpad/phase3/m3-crypto-inventory/critic/`
with `ast_walk.py`, `ast_walk.out`, `probe_critic.py`/`.out`, `probe_seed.py`/`.out`,
`probe_openssl.py`/`.out`, `probe_sa.py`/`.out`, `tests.out`. `git status --short` is empty
after the runs; the only `__pycache__` files in `verification/kernel_parity/` are dated
2026-11-28 and gitignored (`.gitignore:24`).

## 2. The eight decision-relevant claims, re-checked

| # | Scout claim | Evidence I checked | Result |
|---|---|---|---|
| 1 | Rust signs only; no Rust code verifies Ed25519; `ring` runs only TLS and the pin hash (finding 1) | `kernel/woven-kernel/src/crypto.rs:1-11` is the whole module (`SigningKey::from_bytes(..).sign`, `.verifying_key()`); `git grep -ni verif -- '*.rs'` gives only `crypto.rs:6`, `tls.rs:44,109,127,145,161` and two path strings; `server.rs:144-151` hashes the leaf with the rustls `ring` provider; `kernel/Cargo.toml:6-8`, `Cargo.lock:108-109, 212-213, 248-249` | **Confirmed** |
| 2 | `_VERIFY_CACHE` is filled only by pure-Python `ed25519_verify`; not reached under the `openssl` backend; key `(pub,msg,sig)` (finding 2, a1) | runner `653-665`, `795-797`. **Measured** (`probe_critic.out`): backend `openssl`; cache 0 before, 0 after `Ed25519Keyring.verify_hex`, 1 after `ed25519_verify` | **Confirmed** |
| 3 | Witness requests carry no application signature; ADVANCE/QUERY/SEED_CHALLENGE/SEED authorised by TLS-leaf pin → key ID only (finding 3, list (e), O14) | runner `1930-1953` (pin at 1933-1937, `key_id` check 1951-1953, ADVANCE branches 1954-1970 read no signature field); Rust `server.rs:156-158`, `handler.rs:124`; O14 row `docs/research/woven-maths-current.md:1581`; rev 3 signed it: `run_p3_p4_rev3_suite.py:31-35, 394-401, 465-475` | **Confirmed** |
| 4 | libcrypto accepts two non-canonical identity encodings as `A` that pure Python refuses; both accept a small-order `A` (finding 4, section 7) | **Measured** with my own probe: `A` = identity with `y = p+1` and with negative zero, `R` = identity, `S = 0`: pure `False`, libcrypto `True`; canonical identity: both `True`; non-canonical `R`: both `False` | **Confirmed**, with a precision note (3.1) |
| 5 | Unset `WOVEN_ED25519_BACKEND` falls back silently to pure Python when libcrypto is missing or fails its self-check; other values raise (b7) | runner `768-787`: `except (OSError, AttributeError, RuntimeError)` returns `("python", None)` unless `want == "openssl"` (781-784); bad value raises at 772-773 | **Confirmed** |
| 6 | Exactly three verify entry points on the P5 path, all through `ed25519_verify_any` (section 8 item 1) | Every verify call in the runner: `verify_hex` at 2848, 2868, 2933, 3860 (→ 819 → `ed25519_verify_any`); `verify_seed_answers` 1829; `parse_witness_reply` 2063. No other caller of `ed25519_verify`/`_LIBCRYPTO.verify` outside 657-797 | **Confirmed** |
| 7 | Proposals are signed outside the durable signer (3830-3831); votes signed once inside it (3303) plus the Byzantine harness path (3819-3821) (finding 7, b9) | All `sign_hex` calls in the runner: 3303, 3820, 3831 only; 3831 is in `run_validator_node` with the node's own `kr` (3558) | **Confirmed** |
| 8 | Key provenance is a test harness: every validator process derives every validator's seed from public strings; witness seed is plaintext config; key IDs are names bound to TLS pins (finding 6) | runner `801-804`, `3558`; `4151, 4159-4160, 4172-4176, 4245`; Rust `config.rs:280-286` | **Confirmed**; but the row for the Python seed load is wrong (3.2) |

Also re-run: `test_ed25519_libcrypto.py` → `Ran 7 tests … OK`; `test_ed25519_vectors.py -v` →
`Ran 6 tests … OK`, both `AgainstCryptography` tests ran (`tests.out`). `cryptography` 50.0.1,
Python 3.13.18 (**Measured**). Runner sha256 `7fa457b6…eb9d` (**Measured**). The pin literal sits at
`reference_adapter.py:20`, `witness_m2/rig.py:32`, `scripts/package/verify.sh:66`,
`test_kernel_parity.py:69`, `test_witness_m2_frozen.py:27` (the scout cites 60-61 of the last file,
which is the check, not the literal; minor).

## 3. Corrections

### 3.1 "Both accept an order-2 `A` for 8 of 16 messages" is input-dependent

Scout section 7 item 2 / finding 4. With `A` of order 2 (`y = p − 1`), `R` = identity, `S = 0`, the
cofactorless check passes iff `k·A` is the identity, i.e. iff `k = H(R‖A‖M) mod L` is even. My 16
messages `bytes([i])`, `i = 0..15`, give **6 of 16** for both pure Python and libcrypto (**Measured**,
`probe_critic.out`). The two backends agree with each other in both runs; the count is a property of
the chosen messages (about half expected, **Argued**), not a constant. The report should say
"about half of messages (8 of the scout's 16)" or name the messages.

### 3.2 The Python witness's seed load does not fail "at start" on a wrong-length seed

Scout 4.1, row `1854 run_witness_daemon … On failure: exception at start`.
`bytes.fromhex(cfg["seed_hex"])` (runner 1854) raises at start only for non-hex text. No length is
checked at start; the seed is used only when signing (1879, 1888-1891, 1920, 1963).
**Measured** (`probe_seed.out`): with 31-, 33- and 0-byte seeds, `sign_witness_receipt` under the
selected `openssl` backend raises `ValueError: an Ed25519 seed is 32 bytes` (from `_private`,
runner 718-721); pure-Python `ed25519_sign` signs with any length (it hashes the seed, 637-638).
What follows (**Argued**): under B2 the `ValueError` is caught by the handler's `except` (runner
1999), so every request gets no reply and the witness looks silent; under B1 it signs with a
non-RFC key and nobody notices. The Rust witness refuses the config (`config.rs:280-286`, exactly
32 bytes). This is a Python/Rust divergence in key admission the inventory should record (owner
decision 5).

### 3.3 "One environment, one OpenSSL build (3.0.13)" is wrong

Scout section 7, last paragraph; table row T1 names no version. This environment has **two**
OpenSSL builds in one Python process (**Measured**, `probe_openssl.out`):

| Use | Build |
|---|---|
| CPython `ssl` (T1: every Python TLS 1.3 handshake and chain check, runner 1872-1876, 2208-2213, 3610-3621) | `OpenSSL 3.5.9 29 Sep 2026` (`ssl.OPENSSL_VERSION`) |
| Runner Ed25519 through `ctypes` (B2) | `OpenSSL 3.0.13 30 Jan 2024`, `/lib/x86_64-linux-gnu/libcrypto.so.3` (`reference_adapter.signing_library`) |
| `openssl` CLI (T3 PKI, runner 830-875; S_A oracle `test_s_a.py:395-416`) | `OpenSSL 3.0.13` (`openssl version`) |

The repository already knows the two can differ (`reference_adapter.py:82-84`, "can differ from
`ssl.OPENSSL_VERSION`"), and CI records only `ssl.OPENSSL_VERSION` for the M2 suites
(`.github/workflows/witness.yml:145`). For M3 this matters: the Ed25519 edge behaviour measured in
section 7 is that of 3.0.13, while `woven-maths-current.md:1498` cites 3.5.5 for the independent
ruling; a strict policy that relies on "the OpenSSL backend" names a library the TLS stack does not
use.

### 3.4 "The choice is recorded only in the campaign results JSON (4519)"

Scout 4.1 row 768-787. Within the runner, yes. Outside it, the parity adapter records
`sign_backend` and `ssl_openssl` (`reference_adapter.py:290`), `run_extended.py:232` records the
backend and libcrypto, and `test_kernel_parity.py:137` checks it. Minor overstatement of "only".

## 4. Omissions (sites the inventory does not list)

| # | Site | What | Weight |
|---|---|---|---|
| m1 | `kernel/woven-kernel/src/witness/advance.rs:91-92` | The pure M1 transition `advance` signs (`Store::Replay` / `Store::Write` → `receipt(cfg, …)`). This is the signing path of `woven-diff` and the parity vectors (`woven-diff/src/vector.rs:97-98`). Section 4.2 lists `handler.rs` and `server.rs` signers and cites `advance.rs` only for `key_id` and `unknown_op` | minor (same `receipt` function) |
| m2 | `kernel/woven-witness/src/server.rs:165, 182, 212-220` | Rust refusals (`Request::Refusal`, `send_unsigned`) are unsigned, as in Python. List (b) b2 is headed "runner and Rust witness" but cites the runner only | minor |
| m3 | `verification/test_p5_liveness.py:1834`; `test_p5_witness_anchor.py:240, 291` | Test key-derivation labels `sha256(b"test-witness")`, `sha256("seed-test:{w}")`, `sha256(b"proto:wit1")`, missing from table 3.4 | minor (tests) |
| m4 | `verification/kernel_parity/capture.py:299, 461`; committed `verification/kernel_parity/vectors/handwritten.jsonl`, `captured.jsonl.gz` | Witness private seeds (`seed_hex`) are written into committed vector files and loaded by `woven-diff` (`vector.rs:48-56, 97`) and the adapter. Test keys from public strings, but a key-storage site an inventory should name | minor |
| m5 | `verification/test_p5_liveness.py:1835-1868`; `test_p5_witness_anchor.py:242-318` | Implicit cross-backend checks: receipts signed with pure-Python `m.ed25519_sign` / keys from `m.ed25519_public_key` (B1), verified by `parse_witness_reply` / `verify_seed_answers` / `ed25519_verify_any` (B2 by default). Not in list (c) | minor |
| m6 | `src/lib/lock-desk.ts:26, 229-230`; `src/lib/quorum-scan.ts:55-56` | A third asserted boolean, `checkpointThroughParent` ("Parent checkpoint chain does not verify"), and the quorum scan's signature abstraction ("An honest key signs one value. A Byzantine key may sign both.") are missing from 4.5. `src/` still has no cryptography (my search `crypto|hash|random|uuid|sign|verif|key|cert` over `src/` and `package.json` dependencies) | minor |
| m7 | `formal/formal_p2_folded/WovenP2_Core.tla:83-85`; `formal/woven_p2_corrected/WovenP2_Corrected.tla:62-63` | Two further models that abstract signatures: the folded model puts every Byzantine key into every signer set; the corrected model's unlock needs "an authenticated prevote QC … formed from real distinct keys". Both superseded or outside the canonical spec (`formal/README.md:10-11`); 4.7 covers only the canonical and witness models | minor |
| m8 | `verification/witness_m2/client.py:182` | `pin()`: SHA-256 of the peer DER; the scout cites 81-89 and 255-258 of this file | trivial |

Searched and found nothing further: no other Python file imports a crypto module beyond the list
in `ast_walk.out` (`formal/**/*.py`, `kernel/*.py`, `kernel/mutants/*.py` import none); no Rust
Ed25519 verification anywhere, tests included; no `CERT_NONE` or unverified context in tracked
code; no caller of `verify_sig=False` other than runner 2357 and 4208 and PING loops in tests
(`test_p5_recovery_o5_1.py:330`, `test_p5_registration.py:77`, `test_p5_round_deadline.py:300`,
`test_p5_witness_anchor.py:428, 660`), which matches b5; no other memo of a verification result
(`test_kernel_parity.py:314` `_CACHE` holds vector observations, not verdicts).

## 5. An addition that narrows the scout's "gap"

The scout says no comparison feeds B4 (S_A's verifier) the edge inputs. I ran them once
(**Measured**, `probe_sa.out`, S_A loaded read-only from `verification/refinement/s_a.py` with
`-B`): canonical identity `A`, `R` = identity, `S = 0` → `True`; `A` with `y = p+1` → `False`;
`A` negative zero → `False`; `R` with `y = p+1` → `False`; order-2 `A` → 6 of my 16 messages. So B4
behaves like B1 on these inputs and, like both runner backends, accepts small-order `A`. This is
one run on six inputs, not a corpus; it is not in the repository.

## 6. Claims beyond evidence

- Every "Measured" in the scout report that I re-ran reproduced (cache counts, backend divergence,
  `TypeError` for non-`str` `sig_hex`, the two Ed25519 suites, `cryptography` 50.0.1). The 8/16
  count is measured but not general (3.1).
- "Seven executors … three of them on the P5/M2 path": counts B6 (HMAC) and B7 (two oracles in one
  row); a matter of definition, not wrong.
- "every … call site" scope: the scout's own limits (section 10) disclose that ten `test_p5_*.py`
  files and the M2 harness were pattern-searched only; m3 and m5 sit in those files.
- No **Proved** or **Model-checked** label is claimed by the scout; none should be.

## 7. Items needing an owner decision (added to the scout's list, not decided here)

1. Which OpenSSL a strict Ed25519 policy is specified and tested against, given that TLS (3.5.9)
   and Ed25519 (3.0.13) use different builds here (3.3), and whether CI should record the ctypes
   libcrypto version next to `ssl.OPENSSL_VERSION`.
2. Whether seed-length admission (Python witness: none; Rust: exactly 32 bytes) is part of the M3
   key-admission rule (3.2; extends the scout's decision 5).
3. Whether committed vector files that carry test seeds (m4) stay as they are under the strict
   policy work.

## 8. Not checked

- No Rust build, `cargo test` or `cargo tree`; no P5 campaign, witness, parity, refinement or TLC run.
- I did not read the `d7` harness-client citations line by line, `record_reference.py`, or
  `cuts.py` beyond the cited lines.
- I did not test the Python witness daemon end to end with a wrong-length seed; the "looks silent"
  consequence in 3.2 is **Argued** from runner 1999.
- Third-party code (OpenSSL, `ed25519-dalek`, `rustls`, `ring`) not read.

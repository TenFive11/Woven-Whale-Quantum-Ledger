# M3-01 Cryptographic inventory of main (scout report)

Track: `m3-crypto-inventory`. Date: 2026-11-30. Tree: `5a5e89c` (the working branch is at `e558871`,
the same tree for every file cited here). Scout is read-only: no tracked file was edited, staged or
committed; `gh` was not run; `.claude/` was not opened.

Status of everything below: **research only. Production is NO-GO.** This report proposes and
reports; it decides nothing. Owner decisions are listed in section 9.

## 0. How to read this report

- A `file:line` citation says what the source text says at this tree. It is a citation, not a
  claim about behaviour.
- Behavioural claims carry a repository label:
  - **Measured**: I ran it here in this session; the command and the output file are named.
  - **Argued**: inferred from reading the code; not executed by me.
  - **Open**: not determined.
  - Nothing in this report is **Proved** or **Model-checked** by this scout. Where a repository
    document carries one of those labels I say whose label it is; I did not re-run any TLC config.
- "not checked" means I did not look or did not run it.
- Paths are relative to `/home/user/Woven-Whale-Quantum-Ledger/`.
- "runner" means the pinned reference `verification/run_p5_multiheight_testnet.py`
  (sha256 `7fa457b6...eb9d`, **Measured** with `sha256sum`; the same value is pinned at
  `verification/kernel_parity/reference_adapter.py:20`, `verification/witness_m2/rig.py:32`,
  `scripts/package/verify.sh:66`, and named in `verification/test_kernel_parity.py` and
  `verification/test_witness_m2_frozen.py:60-61`).

## 1. Headline findings

1. **Seven executors of signature-like operations exist on main**, three of them on the P5/M2 path:
   pure-Python Ed25519 in the runner, OpenSSL libcrypto through `ctypes` in the runner, and
   `ed25519-dalek` 3.0.0 in the Rust kernel. The Rust code **signs only**; no Rust code verifies an
   Ed25519 signature (`kernel/woven-kernel/src/crypto.rs:5-11` is the whole module; a
   case-insensitive search for `verify` in `kernel/**/*.rs` finds only `verifying_key()` and the
   rustls client-certificate verifier). The `ring` crate executes **no** application-level
   Ed25519: it is the rustls provider (TLS) and hashes the client certificate for the pin
   (`kernel/woven-witness/src/tls.rs:134`, `server.rs:144-151`).
2. **The verification memo is not reached under the default backend.** `_VERIFY_CACHE` is filled
   only by the pure-Python `ed25519_verify` (runner 653-665); `ed25519_verify_any` calls
   `_LIBCRYPTO.verify` directly when libcrypto is loaded (runner 795-797). **Measured** here
   (backend `openssl`, OpenSSL 3.0.13): after `ed25519_verify_any` and `Ed25519Keyring.verify_hex`
   the memo holds 0 entries; after the pure-Python `ed25519_verify` it holds 1. Its key is
   `(pub, msg, sig)` only: no policy, backend or context.
3. **Witness requests carry no application signature (O14 is open as written).** ADVANCE, QUERY,
   SEED_CHALLENGE and SEED are authorised by the SHA-256 pin of the client's TLS leaf certificate,
   mapped to a key ID by the witness's config, in both the Python reference (runner 1930-1953) and
   the Rust witness (`server.rs:156-158`, `handler.rs:124`). The superseded rev-3 suite did sign
   ADVANCE with the validator key (`verification/run_p3_p4_rev3_suite.py:31-35, 394-401, 469-475`).
4. **The two runner backends accept different inputs, and both accept small-order keys**
   (**Measured**, section 7): libcrypto accepts two non-canonical encodings of the identity as a
   public key that the pure-Python code refuses; both accept `A = identity, R = identity, S = 0`
   for any message, and an order-2 `A` for 8 of 16 messages. This reproduces §7.1 of
   `docs/research/woven-maths-current.md:1496-1502` (the document's label: Measured, ledger c063)
   and is what O12 (`woven-maths-current.md:1579`) is about.
5. **Unsigned inputs drive decisions in four places** on the P5 path: witness refusals
   (duplicate-signer halt, seeding trigger), the SEED_CHALLENGE nonce, the witness peers file, and
   the anchor file. Each is authenticated by the TLS pin or by file-system trust only (list (b)).
6. **Key provenance is a test harness.** Every validator process derives the seeds of *all*
   validators from public strings (runner 801-804, 3558); a witness's seed is in its plaintext JSON
   config (runner 1854, 4174; Rust `config.rs:280-286`). No key ID is derived from a key: key IDs
   are operator-chosen names bound to TLS pins by config.
7. **Proposals are signed outside the durable signer** (runner 3830-3831: the node loop calls
   `kr.sign_hex` directly), so proposal signing is not journalled, fenced or witnessed. Votes are
   signed in exactly one place inside the signer (runner 3303), plus the harness's Byzantine path
   (3819-3821).
8. `src/` (the TypeScript app) contains **no cryptography**: certificates and proposal signatures
   are booleans the user asserts (`src/lib/lock-desk.ts:40-43, 148`; `src/routes/index.tsx:270-272`).

## 2. Backends (who executes what)

| # | Backend, named exactly | Where | Operations | Used by |
|---|---|---|---|---|
| B1 | Pure-Python RFC 8032 Ed25519 in `verification/run_p5_multiheight_testnet.py` (`ed25519_public_key` 628-634, `ed25519_sign` 637-650, `_ed25519_verify_uncached` 668-680, memo wrapper `ed25519_verify` 657-665); SHA-512 by `hashlib` (629, 638, 646, 648, 679) | runner | keygen, sign, verify, cache | selected when `WOVEN_ED25519_BACKEND=python`, or when libcrypto does not load or fails its self-check (768-784); always used by the parity adapter as a second signer (`reference_adapter.py:279`) |
| B2 | OpenSSL libcrypto through `ctypes` (`LibcryptoEd25519`, runner 683-765): `EVP_PKEY_new_raw_private_key`/`_public_key`, `EVP_PKEY_get_raw_public_key`, `EVP_DigestSign`, `EVP_DigestVerify`, NID 1087 (690, 700-709) | runner | keygen (public from seed 726-734), sign (736-749), verify (751-765) | default when `ctypes.util.find_library("crypto")` loads and reproduces RFC 8032 test 1 (714-716, 776-780). Here: `OpenSSL 3.0.13`, `/lib/x86_64-linux-gnu/libcrypto.so.3` (**Measured**) |
| B3 | `ed25519-dalek` =3.0.0 (`kernel/Cargo.toml:6`; `curve25519-dalek` 5.0.0, `sha2` 0.11.1 in `kernel/Cargo.lock:61-62, 108-109, 288-289`) | `kernel/woven-kernel/src/crypto.rs:5-11` | keygen (public from seed), sign. **No verify.** | Rust witness receipts and QUERY answers (`handler.rs:179`) |
| B4 | Pure-Python RFC 8032 Ed25519 in `verification/refinement/s_a.py` (`public_key` 744, `ed25519_sign` 753, `ed25519_verify` 764; SHA-512 by `hashlib` 730, 734), written independently of the runner (`s_a.py:1-10`) | refinement spec S_A | keygen, sign, verify, two memos | `verification/refinement/s_q.py:107-108`, `test_s_a.py` |
| B5 | Pure-Python RFC 8032 Ed25519 copies in the superseded suites: `run_p3_p4_repaired_suite.py:125-166`, `run_p3_p4_rev3_suite.py:153-194` | legacy | keygen, sign, verify (no memo) | their own signers and witnesses; `test_ed25519_vectors.py:51` |
| B6 | HMAC-SHA256 stand-ins (not signatures): `TestKeyring` in `run_p3_p4_gate_suite.py:118-138`; `WhupBeacon` 16-byte tag in `run_woven_v56_verification.py:71, 79-80` | legacy | MAC "sign"/"verify" | those suites only. README marks the gate suite superseded, "Nothing is claimed for it" (`README.md:121`) |
| B7 | External verifiers used only as test oracles: the `cryptography` package, optional (`test_ed25519_vectors.py:43-49, 130-153`; version 50.0.1 importable here, **Measured**); the `openssl pkeyutl -verify` CLI (`test_s_a.py:395-416`) | tests | sign, verify | cross-checks, list (c) |
| T1 | CPython `ssl` (OpenSSL) for TLS 1.3 mTLS | runner 1872-1876, 2208-2213, 3610-3621 and the harness clients | TLS handshake, chain verification | list (d) |
| T2 | `rustls` =0.23.46 with the `ring` 0.17.14 provider and `rustls-webpki` 0.103.17 (`kernel/Cargo.toml:8`, `Cargo.lock:212-213, 248-249, 271-272`) | `kernel/woven-witness/src/tls.rs:129-165` | TLS handshake, client chain verification; SHA-256 of the leaf for the pin (`server.rs:144-151`) | Rust witness |
| T3 | The `openssl` CLI for the ephemeral PKI: ECDSA P-256 CA and leaves (`MeshPKI`, runner 836-875; Rust tests `kernel/woven-witness/tests/common/mod.rs:35-178`) | harness | TLS key generation, certificate issue | list (d) |
| H1 | `hashlib.sha256` / `hashlib.sha512` | everywhere in Python | protocol digests, key derivation labels, pins, file pins | section 3 |
| H2 | `node:crypto` `createHash("sha256")` (`scripts/secret-scan.mjs:17, 44`); `sha256sum` CLI (`scripts/package/*.sh`, `formal/tlc/run.sh:24`, `run_core.sh:27`) | scripts | integrity only | section 4.6 |

Notes.
- `sha2` is a direct dependency of `woven-kernel` (`kernel/woven-kernel/Cargo.toml`, `[dependencies]`)
  but no `.rs` file under `kernel/` names `sha2`, `Sha256` or `Sha512` (search in section 11). It is
  reached only through `ed25519-dalek`. **Argued** (not checked with `cargo tree`/`cargo udeps`).
- The brief asked whether "the ring crate" executes Ed25519. It does not on this tree (finding 1).

## 3. Canonical encoders, domain tags and digests

### 3.1 Encoders that produce signed or hashed bytes

| Encoder | Where | Definition |
|---|---|---|
| `canonical_json` | runner 940-945 | `json.dumps(obj, sort_keys=True, separators=(",", ":"), default=Sentinel→name).encode("utf-8")`; `ensure_ascii` is the default (true), so the bytes are ASCII |
| `dumps_sorted_compact` | `kernel/woven-kernel/src/canonical.rs:81-84` (string escaping 33-53, `guard:ensure_ascii` 49, `guard:sort_keys` 82) | Rust reproduction of the above for a flat object of null, bool, i64, string, raw |
| `signed_body` (writer E) | `verification/refinement/s_a.py:605` | S_A's own writer of the receipt body |
| `canonical_json` copies | `run_p3_p4_rev3_suite.py:258`, `run_p3_p4_repaired_suite.py:230`, `run_p3_p4_gate_suite.py:141` | same recipe, separate code |
| `struct.pack(WHUP_BODY_FMT, …)` | `run_woven_v56_verification.py:33, 59-70` | 48-byte beacon body under an HMAC tag (legacy) |

### 3.2 Exact signed bodies

| Body | Where built | Bytes |
|---|---|---|
| Vote | `SignedVote.body_bytes`, runner 1006-1011 | `canonical_json({"type":"VOTE","domain","epoch","height","round","kind","value","signer"})` |
| Proposal | `SignedProposal.body_bytes`, runner 1058-1066 | `canonical_json({"type":"PROPOSAL","domain","epoch","height","round","value","valid_round","proof_qc_hash","proposer"})`; `proof_qc_hash` = hex SHA-256 of `canonical_json(proof_qc.to_dict())` with **no prefix** (1063), or `null` |
| Witness receipt, protocol 2 | `sign_witness_receipt`, runner 1753-1760; verifier side `receipt_signed_body` 1780-1785; Rust `handler.rs:168-178` | `canonical_json({"v":2,"w":witness_id,"k":key_id,"h","seq","mr","lr","lv","d":op_digest})`. No `type` or domain field |
| Witness receipt, protocol 3 (anchored) | runner 1761-1772; verifier side 1786-1801 | `canonical_json({"v":3,"w","g":generation,"c":anchor counter,"k","h","seq","mr","lr","lv","d","sd":state digest,"ao":anchored_only,"n":nonce})`. Python reference only; the Rust witness refuses an anchored config (`config.rs:269-271`) |
| Witness ADVANCE authorisation (rev 3 only, superseded) | `advance_request_body`, `run_p3_p4_rev3_suite.py:394-401` | `canonical_json({"type":"WITNESS_ADVANCE","d":domain,"e":epoch,"k","h","seq","mr","lr","lv"})` |

Observations (**Argued**, from the bodies above):
- Votes and proposals are separated by the `type` field and bound to `domain` and `epoch`.
- A receipt does not say which request produced it. A QUERY answer and an ADVANCE receipt for the
  same state have the same protocol-2 body (runner 1969 and 1993-1995 both call `sign_receipt`), and
  the same protocol-3 body when the QUERY has no nonce. The code treats this as intended ("a receipt
  counts only for what it states", runner 214-217, 2409-2414).
- Protocol-2 receipts carry no nonce or time. Freshness rests on the TLS session they arrive in.
- Validator keys and witness keys come from different derivation labels (3.4), so a vote and a
  receipt are never signed by the same key in the harness.

### 3.3 Digests with a domain prefix

| Digest | Where | Bytes hashed (SHA-256, `hashlib`) |
|---|---|---|
| `vote_digest` | runner 1303-1306 | `b"woven.p5.witness.v2|VOTE|" + vote body` |
| `advance_digest` | runner 1309-1315 | `b"woven.p5.witness.v2|HEIGHT|" + canonical_json({"domain","epoch","height","value","next_epoch","validator"})` |
| `registration_digest` | runner 1318-1322 | `b"woven.p5.witness.v2|REGISTER|" + canonical_json({"validator"})` |
| `witness_state_digest` | runner 1426-1430 | `b"woven.p5.witness.state.v1|" + canonical_json([kid,h,seq,mr,lr,lv,digest])` |
| TLS pin | runner 826-827, 1933, 2238, 3488, 3638; Rust `server.rs:144-151` | SHA-256 of the DER certificate, no prefix |
| Lease token (legacy) | `run_p3_p4_rev3_suite.py:1220`, `run_p3_p4_repaired_suite.py:1105` | `sha256("lease:" + sig_hex)`, an in-process token, not a protocol digest |

The Rust kernel computes none of the protocol digests: `op_digest` is an opaque 64-hex string to
the witness (`kernel/woven-kernel/src/witness/handler.rs:76-82`; runner 1351).

### 3.4 Key derivation labels (all are test derivations: `seed = SHA-256(label)`)

| Keys | Where | Label |
|---|---|---|
| Validators, P5 | runner 801-802 | `"woven-p5-ed25519:{vid}"` |
| Witnesses, P5 | runner 4151 | `"woven-p5-wit-ed25519:{w}"` |
| Re-enrolled witness | runner 4245 | `"woven-p5-wit-ed25519-reenrolled:{w}:{g}"` |
| Validators, P3/P4 | rev 3 `:199-201`, repaired `:171-173` | `"woven-p4-ed25519:{vid}"` |
| Witnesses, P3/P4 | rev 3 `:1290`, repaired `:1128` | `"woven-witness-ed25519:{w}"` |
| HMAC keys (gate) | gate `:124-127`, `:272` | `"woven-p4-test:{v}"`, `"woven-witness-fence:{w}"` |
| HMAC key (v5.6) | `run_woven_v56_verification.py:404` | `sha256(b"woven-v56-mtls-exporter-key")` |
| Fixed test seeds | `kernel_parity/make_handwritten.py:12` (`bytes(range(32))`), `kernel/woven-witness/tests/server.rs:30`, `kernel/woven-kernel/tests/crypto.rs:16, 26-29` | constants |

Key IDs. No key ID is computed from a key. A validator's key ID at a witness is its name
(`self.validator_id` at runner 2972, 3003, 3383). The Rust kernel restricts the form of a bound key
ID (`kernel/woven-kernel/src/keyid.rs:3-12`, rule D1; enforced at `advance.rs:54` and
`config.rs:254-256`); the Python reference compares `str(req.get("key_id", ""))` with the bound name
(runner 1951-1953).

## 4. Call-site inventory

Columns: **Op** is one of sign, verify, keygen, key-id, hash, domain-tag, cache. "Any" backend
means B2 when loaded, else B1 (runner 790-797).

### 4.1 Pinned runner `verification/run_p5_multiheight_testnet.py`

#### Primitives and selection

| Lines | Function | Op | Backend | Notes; on failure |
|---|---|---|---|---|
| 628-634 | `ed25519_public_key` | keygen | B1 | public key from a 32-byte seed |
| 637-650 | `ed25519_sign` | sign | B1 | deterministic RFC 8032; variable-time by the file's own account (docstring 684-688; `test_ed25519_vectors.py:24-26`) |
| 653-665 | `ed25519_verify` | cache | B1 | list (a) |
| 668-680 | `_ed25519_verify_uncached` | verify | B1 | lengths (669), `S < L` (673), decode `A` and `R` with `y < p` and "x = 0 only with sign 0" (`_recover_x` 548-565), cofactorless equation (680). Returns `False` |
| 696-716 | `LibcryptoEd25519.__init__` | verify, sign | B2 | self-check on RFC 8032 test 1; `RuntimeError` if it differs |
| 718-734 | `_private`, `public_key` | keygen | B2 | `ValueError` on a seed that is not 32 bytes; `RuntimeError` if libcrypto refuses |
| 736-749 | `sign` | sign | B2 | `RuntimeError` on failure |
| 751-765 | `verify` | verify | B2 | `False` for wrong lengths, a key libcrypto refuses, or a failed `EVP_DigestVerify` |
| 768-787 | `_load_ed25519_backend` | (selection) | — | env `WOVEN_ED25519_BACKEND`: `python`, `openssl`, or unset. Unset and libcrypto missing or failing: **silent fallback to B1** (781-784). Any other value: `RuntimeError` (772-773). The choice is recorded only in the campaign results JSON (4519) |
| 790-797 | `ed25519_sign_any`, `ed25519_verify_any` | sign, verify | Any | B2 path bypasses the memo |
| 800-819 | `Ed25519Keyring` | keygen, sign, verify | Any | seeds for **every** id passed in (802); `verify_hex` returns `False` for an unknown id (813-814) or non-hex text (815-818). A `sig_hex` that is not a `str` raises `TypeError` out of `bytes.fromhex` (816), which `verify_hex` does not catch (**Measured**, section 7 item 3: `5`, `None` and a list raise `TypeError`; `"zz"`, `"ab"`, `""` and an unknown id give `False`). What the callers then do is in the rows below |
| 826-827 | `cert_pem_sha256` | hash | H1 | TLS pin of a certificate file |
| 836-875 | `MeshPKI` | keygen (TLS) | T3 | list (d) |

#### Consensus messages

| Lines | Function | Op | Backend | Message | Exact bytes | Key source and binding | On failure |
|---|---|---|---|---|---|---|---|
| 3303 | `MultiHeightDurableSigner._finish_vote` | sign | Any | vote | vote body stored in the journal as `body_hex` (3250, 3302), built at 3240-3241 | own seed from the keyring passed to the signer (2728), indexed by `validator_id` | exception propagates; the request stays pending (3395-3401) (**Argued**) |
| 3819-3821 | `run_validator_node`, `byzantine_equivocate` branch | sign | Any | vote (conflicting, harness) | vote body | `kr.sign_hex(vid, …)`, **outside the signer** | harness only, cfg flag (3563) |
| 3830-3831 | `run_validator_node`, propose | sign | Any | proposal | proposal body | `kr.sign_hex(vid, …)`, **outside the signer** | — |
| 3860 | `run_validator_node`, VOTE intake | verify | Any | vote | `v.body_bytes()` recomputed from the received fields | `kr` = `Ed25519Keyring(all_vids)` (3558): public key looked up by the claimed `signer`; fit to a pinned roster checked first (`vote_fits_certificate` 1223-1236) | not stored; any exception counts `malformed_msgs` (3875-3879) |
| 2868 | `verify_proposal` | verify | Any | proposal | `prop.body_bytes()` | keyring by `prop.proposer`, which must be the scheduled proposer of the signer's roster (2866) | `SignerRejection`; intake drops it (3855-3856) |
| 2848 | `verify_qc_for_roster` | verify | Any | each vote in a certificate | `v.body_bytes()` per vote; header equality 2838-2841, 2846-2847; duplicates 2844-2845; product quorum 2851 | keyring by `v.signer`; the roster is the caller's argument | `SignerRejection("Invalid vote in QC")` |
| 2873 | via `verify_proposal` | verify | Any | proof certificate of a proposal | as above | signer's current roster | proposal refused |
| 3136, 3223 | `_lock_refusal`, `sign_precommit_and_lock` | verify | Any | unlock proof | as above | current roster | refusal text; `SignerRejection` |
| 3187 | `verify_lock_cert` (from `learn_lock_cert` 3738) | verify | Any | relayed prevote certificate | as above | current roster | certificate not kept (3739-3740) |
| 3200 | `sign_precommit_and_lock` | verify | Any | prevote certificate behind a new lock | as above | current roster | `SignerRejection` |
| 3408 | `advance_height` | verify | Any | commit certificate | as above | current roster | `SignerRejection`; the node sets `fail_closed_halted` (3971-3976) |
| 3871 | COMMIT_CERT intake | verify | Any | commit certificate from a peer | as above | `pinned_rosters[qc.epoch]` for any pinned epoch (3869) | dropped (3873-3874) |
| 2908 | `_startup_reconstruct` | verify | Any | stored commit certificates, whole chain | as above | `pinned_rosters[ep]` | quarantine (2909-2911). `TypeError` is not in the caught set (**Argued**: the process would end; the rows are the signer's own writes) |
| 2933 | `_startup_reconstruct` | verify | Any | the signer's own stored votes | the stored `body_bytes` blob and `sig_hex` (2920-2921) | own public key | quarantine (2933-2935) |
| 2945-2948 | `_startup_reconstruct` | verify | Any | certificate behind each stored non-Nil precommit | as above | active roster | quarantine |
| 3058, 3068 | `_restore_pending` | verify | Any | certificates carried by the journalled request | as above | active roster | `None` → quarantine (3072-3073, 2998-3000) |
| 3049, 3065 | `_restore_pending` | hash | H1 | journalled digest | `vote_digest(body)`, `advance_digest(…)` recomputed and compared | — | quarantine |
| 1063 | `SignedProposal.body_bytes` | hash | H1 | certificate inside a proposal | 3.2 | — | — |
| 3955-3959 | step 3, local commit certificate | (assembly) | — | commit certificate | built from stored precommits, each verified at 3860; re-verified whole at 3408 | — | — |

The peer envelope `{"type","payload","lock_cert"}` (3833, 3914-3918, 4049) is not signed; the
receiving handler does not bind a message to the TLS identity it arrived on (`sender` is used only
for the injected delay, 3640, 3654). Authentication of content is by the Ed25519 checks above.

#### Witness: daemon side (Python reference)

| Lines | Function | Op | Backend | Message | Exact bytes | Key source and binding | On failure |
|---|---|---|---|---|---|---|---|
| 1854 | `run_witness_daemon` | keygen (load) | — | witness signing seed | `bytes.fromhex(cfg["seed_hex"])` | plaintext JSON config written by the rig (4174) | exception at start |
| 1855 | same | key-id | — | pin → key ID map | `cfg["pin_to_key"]` | written by the rig from the validators' TLS certificates (4176) | — |
| 1930-1937 | `Handler.handle` | hash, key-id | H1 | TLS-level identity | `sha256(peer DER)` looked up in `pin_to_key` | client certificate, CA-verified by the TLS layer (1875-1876) | `unauthorized_client_pin` line, close |
| 1951-1953 | same | key-id | — | every operation but PING | request `key_id` must equal the pinned key ID | — | `cross_validator_spoof_refused` |
| 1759 | `sign_witness_receipt` (protocol 2) | sign | Any | ADVANCE receipt (1969), QUERY answer (1993-1995), "nothing recorded" answer (1993) | 3.2 | the witness's seed | — |
| 1771 | `sign_witness_receipt` (protocol 3) | sign | Any | anchored ADVANCE receipt (1963), anchored QUERY answer (1888-1892), SEED receipt (1920) | 3.2 | the witness's seed | — |
| 1829 | `verify_seed_answers` (from `seed_key` 1911) | verify | Any | seed evidence: every other witness's nonce-bound QUERY answer | `receipt_signed_body(a, peers[w]["g"])` | `peers[w]["pub"]` from the unsigned peers file read at each SEED (1907-1910) | `seed_bad_signature`; also `seed_nonce_mismatch`, `seed_answers_disagree`, `seed_needs_every_other_witness` (1814-1837) |
| 1901 | `seed_key` | (compare) | `hmac.compare_digest` | seeding nonce | issued nonce vs request nonce; one use, 30 s (1403, 1899-1902) | — | `seed_unknown_nonce` |
| 1978 | `Handler.handle` | (nonce) | `os.urandom(32)` | SEED_CHALLENGE answer | 64 hex digits, **unsigned** (1981) | — | — |
| 1720, 1817, 1917 | `anchored_store_advance`, `verify_seed_answers`, `seed_key` | hash | H1 | state digest | 3.3 | — | — |
| 1622-1628, 1645-1646 | `_anchored_row_ok`, `reconcile_witness_db` | hash | H1 | anchor record ↔ database row | state digest of the row compared with the anchor's `sd` | the anchor file, unsigned (list (b)) | row deleted, key answered anchored-only (1659-1661) |

#### Witness: client side (validator)

| Lines | Function | Op | Backend | Message | Exact bytes | Key source and binding | On failure |
|---|---|---|---|---|---|---|---|
| 2063 | `parse_witness_reply` | verify | Any | receipt or QUERY answer | `receipt_signed_body(resp, ep.anchor_generation)` (1775-1801): protocol number, pinned generation and state-digest consistency checked first | `ep.ed25519_pub_hex` from the validator's config (`witness_endpoints`, 3575; written 4189-4194); the receipt must name `ep.witness_id` (2055) | `None`: the witness counts as silent (2046-2050, 2066-2067) |
| 2190-2196 | `PinnedMTLSWitnessClient.__init__` | key-id | — | witness set | identities, signing keys and TLS pins must be pairwise distinct, compared as bytes | config | `SignerRejection` |
| 2237-2239 | `_exchange` | hash | H1, `hmac.compare_digest` | TLS-level identity | `sha256(server DER)` vs `ep.tls_cert_sha256` | config | `None` (silent) |
| 2414, 2463 | `attest_advance`, `register_key` | (match) | — | receipt | `receipt_states(r) == want` on the verified reply | — | `WitnessShortfall` |
| 2985, 2988, 2970 | `_startup_reconstruct` | hash | H1 | last operation digest | `vote_digest`, `advance_digest`, `registration_digest` | — | — |
| 3257, 3421 | `_two_phase_vote`, `advance_height` | hash | H1 | operation digest of the request | as above | — | — |
| 2357 | `seed_challenge` | (none) | — | SEED_CHALLENGE answer | accepted with `verify_sig=False` | TLS pin only | list (b) |
| 2031-2043 | `parse_witness_refusal` | (none) | — | refusal | unsigned `{"ok": false, "error": code}` | TLS pin only | list (b) |

#### Harness in the same file

| Lines | Function | Op | Notes |
|---|---|---|---|
| 3558 | `run_validator_node` | keygen | `Ed25519Keyring(all_vids)`: every validator's seed in every validator process |
| 4151, 4159-4160 | `TestnetRig.__init__` | keygen | witness seeds and public keys |
| 4245-4247 | `reenroll_witness` | keygen | new witness key per generation |
| 4208 | `_wait_for_witnesses` | (none) | PING with `verify_sig=False` |
| 4523 | `main` | hash | SHA-256 of the results artifact, printed |

### 4.2 Rust kernel

| File:lines | Function | Op | Backend | Message | Exact bytes | Key source and binding | On failure |
|---|---|---|---|---|---|---|---|
| `kernel/woven-kernel/src/crypto.rs:5-7` | `public_key` | keygen | B3 | — | — | 32-byte seed | infallible |
| `kernel/woven-kernel/src/crypto.rs:9-11` | `sign` | sign | B3 | — | caller's bytes | 32-byte seed | infallible |
| `kernel/woven-kernel/src/witness/handler.rs:165-202` (sign at 179) | `receipt` | sign | B3 | ADVANCE receipt, protocol 2 | `dumps_sorted_compact` of `v, w, k, h, seq, mr, lr, lv, d` (168-178) | `cfg.seed` (`advance.rs:49`) | — |
| `handler.rs:211-214` | `query_receipt` | sign | B3 | QUERY answer; `(0,0,-1,-1,"Nil","")` when there is no row (205-207) | same body | same | — |
| `handler.rs:105-141` (binding at 124) | `classify` | key-id | — | every operation but PING | request `key_id` must be a string equal to the bound key ID (`guard:key_binding`) | bound key ID from the pin map | `cross_validator_spoof_refused` |
| `kernel/woven-kernel/src/keyid.rs:3-12` | `key_id_conforms` | key-id | — | key ID form | `[A-Za-z][A-Za-z0-9_.-]{0,63}`, not `True/False/None/nan/inf` | — | `ConfigError::KeyId` (`advance.rs:54-56`) |
| `kernel/woven-witness/src/config.rs:280-286` | `load` | keygen (load) | — | witness seed | `seed_hex`, Python `bytes.fromhex` rules, exactly 32 bytes | plaintext JSON config | `ConfigError::Invalid("seed_hex")`; exit 1 (`main.rs:73-76`) |
| `config.rs:42-44, 227-260, 287-290` | `is_pin`, `build_pins`, `load` | key-id | — | pin → key ID map | 64 lower-case hex; duplicates and malformed entries refused; key ID must conform | config | `ConfigError::PinEntry` |
| `config.rs:269-271` | `load` | — | — | anchored config | refused: "this witness is unanchored only" (`main.rs` `config_reason`) | — | exit 1 |
| `kernel/woven-witness/src/server.rs:144-151` | `pin_of` | hash | T2 (`ring` SHA-256 through the rustls provider) | TLS-level identity | SHA-256 of the client leaf DER, lower-case hex | — | `None` drops the connection |
| `server.rs:154-158` | `handle` | key-id | — | TLS-level identity → key ID | `pin_to_key.get(pin)` (`guard:pin`) | config | `UNAUTHORIZED_PIN_LINE`, close |
| `server.rs:192-210` | `sign_receipt`, `sign_query`, `signed` | sign | B3 | receipt, QUERY answer | via `handler::receipt` / `query_receipt`, inside `SigningPermit::sign` (`store.rs:282-301`) | — | no permit (quarantined store) → silence (`store.rs:625-629, 740-742`) |
| `kernel/woven-diff/src/obs.rs:42-43`, `vector.rs:97-98` | `observation`, vector loader | (report) | B3 | parity observation | body and signature from the kernel `Step` | `seed_hex` of the vector | — |

Not in the Rust code on this tree: any Ed25519 verification; any consensus message (vote, proposal,
certificate); the anchored protocol 3; SEED and SEED_CHALLENGE (answered `unknown_op`,
`server.rs:166`, `advance.rs:88`); any protocol digest.

Not checked: I did not build the workspace or run `cargo test`.

### 4.3 Harnesses that load the runner or the kernel

| File:lines | What | Op | Backend |
|---|---|---|---|
| `verification/kernel_parity/reference_adapter.py:34-53` | `load_reference`: SHA-256 of the runner against `PIN_SHA256` (20), then compiles the exact hashed bytes | hash (file pin) | H1 |
| `reference_adapter.py:182-188` | wraps `module.ed25519_sign_any` to record `(seed, msg)` of every signature (observation only) | sign (observed) | Any |
| `reference_adapter.py:224` | fake pin: `sha256(b"kernel-parity-peer")` mapped to the vector's key ID; the socket is a stand-in (`_FakeSock` 145-164) | key-id | H1 |
| `reference_adapter.py:279-280` | re-signs each receipt body with B1 and with B2 | sign | B1, B2 |
| `verification/kernel_parity/compare.py:11, 114-117` | compares `signed_body_b64`, `sig_hex`, `response_line_b64` between Python and Rust | cross-check | — |
| `verification/kernel_parity/run_extended.py:79-95` | `_check_signatures`: pure = libcrypto (when present) = reference `sig_hex` = Rust `sig_hex` | cross-check | B1, B2, B3 |
| `verification/kernel_parity/capture.py:117-126, 173, 193` | recording proxy: mTLS both ways, client pin → validator, upstream witness pin checked | TLS, hash | T1, H1 |
| `verification/witness_m2/rig.py:41-67` | `load_runner`: same file pin; a module already loaded is re-checked (53-55) | hash (file pin) | H1 |
| `verification/witness_m2/rig.py:141-148` | `endpoint_for`: witness public key from `cfg["seed_hex"]` with the runner's backend | keygen | Any |
| `verification/witness_m2/client.py:81-89, 255-258` | harness TLS client; pin check with `hmac.compare_digest` | TLS, hash | T1, H1 |
| `verification/witness_m2/cuts.py:129, 765`; `record_reference.py:1441-1462` | expected receipts by the runner's `sign_witness_receipt`; replies checked with the runner's `parse_witness_reply(…, True)` | sign, verify | Any |
| `verification/test_witness_m2.py:254`, `test_witness_m2_interop.py:178-189` | Rust receipts verified by the runner's client | verify | Any on B3 output |
| `verification/refinement/s_a.py:741-788` | S_A: `_PK_CACHE`, `public_key`, `ed25519_sign`, `ed25519_verify`, `_SIG_CACHE`, `sigma` | keygen, sign, verify, cache | B4 |
| `verification/refinement/test_s_a.py:196-204, 252-260` | `verify` memo; every Python and Rust receipt signature verified by S_A's verifier on S_A's body | verify, cache | B4 |
| `kernel/mutants/run_mutants.py:120` | loads the reference through the same pin | hash (file pin) | H1 |

### 4.4 Other suites in `verification/`

| File | Crypto in it | Notes |
|---|---|---|
| `test_ed25519_libcrypto.py` | B2 against RFC 8032 tests 1-3 (56-61); B2 against B1 on 200 derived keys, both verifiers (63-72); rejections incl. `S + L` (74-90); keyring uses the selected backend (92-98); backend choice by env in a subprocess (101-118) | in CI (`.github/workflows/check.yml:45-46`). **Measured** here: 7 tests OK |
| `test_ed25519_vectors.py` | B1 and both B5 copies against RFC 8032 (87-127); against `cryptography` when importable (130-153) | in CI (`check.yml:43-44`). **Measured** here: 6 tests OK, `cryptography` 50.0.1 present so none skipped |
| `run_p3_p4_rev3_suite.py` (superseded for P5; still run in CI, `check.yml:40-42`) | B5; witness receipts signed (448) and verified by the client (592); **ADVANCE authenticated by a validator signature** (witness side 465-475; client side 611, 1227-1228); plain TCP, no TLS (`_rpc` 570-596); witness seed passed on the command line (1737-1738) | list (e) |
| `run_p3_p4_repaired_suite.py` (superseded, kept verbatim) | B5; receipts signed (395) and verified (523); ADVANCE unauthenticated (412); plain TCP | `README.md:120` |
| `run_p3_p4_gate_suite.py` (superseded) | B6 HMAC for votes, proposals (467, 482) and in-process "witness" receipts (298-303) | `README.md:121` |
| `run_woven_v56_verification.py` (README: current, a telemetry benchmark, `README.md:119`) | HMAC-tagged beacon (55-80); `sign_vote` returns a bare SHA-256, not a signature (327-331); `rehydrate_and_deliver` accepts a certificate by counting bitmask bits, `delta_signatures` passed through unchecked (371-392); `receive_canonical` checks only a schema string (333-338) | a mock (`MockProtectedNode`, 307); list (b) |
| `test_p4_defects.py`, `test_p0_f1_f2_controls.py` | rev-3 `auth_sig` controls (`test_p4_defects.py:66, 225-236`; `test_p0_f1_f2_controls.py:314`); TLS 1.2 refusal controls (`test_p0_f1_f2_controls.py:283-295`) | — |
| `test_p5_*.py` (10 files), `test_kernel_parity.py`, `test_witness_m2*.py` | call the runner's functions; no primitive of their own found by the searches in section 11 | not read line by line; hit counts in section 11 |
| `test_p5_recovery_o5_1.py` | expects `recovery_nonce`, `RECOVERY_RECEIPTS_NEEDED` and others (67-71) that the runner does not define (0 matches for `recovery_nonce` in the runner) | written before the implementation; "The suite is not in CI until O5.1 is promoted" (file header, line 29). O5.1 is research only |
| `availability_*.py` and their tests | none | — |

### 4.5 `src/` (TypeScript app)

No hashing, signing, verification, key handling or TLS code (search in section 11: no import of
`crypto`, no `subtle`, no `createHash`). The lock desk models the signer's rule with asserted
inputs: `priorQc: boolean`, `qc: boolean` (`src/lib/lock-desk.ts:40-43`, used at 126, 130, 148);
witness agreement and independence are booleans (`lock-desk.ts:23-26, 229-237`). The page says so:
"Proposal signatures and product-quorum certificates are inputs you assert by pressing the button.
This desk does not check them." (`src/routes/index.tsx:270-272`).

### 4.6 `scripts/`, CI and the TLC harness (integrity hashing only)

| File:lines | What |
|---|---|
| `scripts/secret-scan.mjs:17, 44` | `createHash("sha256")` → 12-hex fingerprint of a matched value for the allowlist |
| `scripts/package/lib.sh:16`; `build-package.sh:68, 123, 133`; `build-toolchain.sh:43`; `verify.sh:50, 66, 89, 120` | `sha256sum` of package files, the runner pin, the lock file, the TLC jar |
| `scripts/package/verify.sh:96-99` | `WOVEN_ED25519_BACKEND=openssl` forced for the kernel steps |
| `formal/tlc/run.sh:24`, `formal/tlc/run_core.sh:27` | SHA-256 check of the downloaded `tla2tools.jar` |
| `kernel/check_offline_build.sh:46` | prints the SHA-256 of the built witness binary |
| `.github/workflows/kernel.yml:54` | `WOVEN_ED25519_BACKEND: openssl` for the parity suite; `witness.yml:51` passes the variable through to the M2 suites |
| `scripts/package/REPRODUCE.md:253-254` | the package's `SHA256SUMS` is **not signed**; the text suggests `gpg --detach-sign` |

No script signs or verifies anything.

### 4.7 `formal/` (where a model abstracts a signature)

| Model | Abstraction | Where |
|---|---|---|
| `formal/formal_p2_corrected/WovenP2_Core.tla` (canonical) | A vote is a record `[s, r, v]` in `prevotes`/`precommits` (honest) or `byzPrevotes`/`byzPrecommits` (72-78). Only `b \in Byzantine` can add a record with signer `b` (226-240, dump 247-251): unforgeability of honest keys is assumed, never checked. Proposals are folded into `HonestPrevoteValue`, so proposal signatures are not modelled (6-8). Witnesses, rosters and heights are excluded (21-22) | cited lines |
| `formal/witness_fence/WitnessFence.tla` | A receipt is membership of a witness in `rcpt[c]` and of `<<w, v>>` in `acc` (143-150); a lying witness gives a receipt for anything and stores nothing (19-20, 146-148). Requests enter `msgs` only through the key's own copies (`Request` 126, `Resend` 136, `RegSend` 191, the start-up replay, `StraySend` 258): **no action lets a party without the key send a request for it**, so request authentication is assumed | cited lines |
| `formal/witness_fence/WitnessAnchor.tla` | Re-enrolment gives a new generation "with a new signing key" (27-28); old-generation receipts stop counting (28, 34-35). The nonce-bound seed read is one atomic step (39-41; `formal/witness_fence/README.md:196-197`, listed there under "Not shown") | cited lines |
| `formal/witness_fence/WitnessRecovery.tla` (O5.1, research) | The authorisation's answers are "fresh, signed and bound to the recipients' nonces" by assumption (14-16) | cited lines |

No model on this tree has an action for a forged signature, a malleable encoding or a
backend-dependent verification result. I did not re-run any config; I cite no TLC result.

## 5. The separate lists

### (a) Verification caches and memos

| # | Cache | Where | Keyed by | Policy or context in the key? | Bound, eviction | Reached when |
|---|---|---|---|---|---|---|
| a1 | `_VERIFY_CACHE` | runner 653-665 | `(bytes(pub), bytes(msg), bytes(sig))` | **No.** Not the backend, not a policy version, not the roster or epoch | 200,000 entries, then cleared whole (662-663); stores `True` and `False` | only through `ed25519_verify` (B1). **Measured**: not filled under the `openssl` backend (section 7). The change-3 note that verification is memoised (runner 33-36) therefore describes the `python` backend only |
| a2 | `_SIG_CACHE` (signing memo) | `verification/refinement/s_a.py:779-788` | `(seed, body)` | n/a (signing; deterministic) | unbounded | S_A's `sigma` |
| a3 | `_PK_CACHE` | `s_a.py:741-750` | `seed` | n/a | unbounded | S_A's `public_key` |
| a4 | `_VERIFIED` | `verification/refinement/test_s_a.py:196-204` | `(pk, body, sig)` | No | unbounded | test only |
| a5 | Stored signatures returned without re-verification | runner `_retransmit_or_fence` 3112-3124 (reads `value, sig_hex` from `signed_slots`) | the slot `(domain, epoch, height, round, kind)` | — | durable | every retransmission. The rows are verified once per process start (2933) |
| a6 | Verified votes and certificates held in memory | runner `prevotes`/`precommits` 3718-3719, `commit_certs` 3720-3722, `lock_certs` 3726 | message coordinates | — | per process | certificates built from them are verified again in full each time (3408, 3200); there is no certificate-level memo |
| a7 | Remembered **unsigned** refusals | runner `_refusals` 2259-2270, `_op_refusals` 2252-2258 | witness → (request key, code); (witness, key, op) → code | — | per client object | list (b) items b2, b3 |
| a8 | Seeding nonces | runner 1869, 1978-1980, 1899-1901 | key ID → (nonce, expiry) | — | one per key, 30 s, used up by any attempt | a nonce store, not a result cache |
| a9 | Pinned-module reuse | `verification/witness_m2/rig.py:49-56` | module name; the file is re-hashed on every call (55) | — | one per process | harness |
| a10 | TLS client objects | `verification/witness_m2/client.py:26, 47-55` (`_CLIENTS`) | `(id(runner), id(pki), vid, ep)` | — | per process | harness; a context cache, no verification result |

The Rust code has no cache of any signature or verification result (none found; a replay is signed
again from the stored row, `server.rs:181`).

### (b) Evidence accepted without a signature check, or checks that configuration can skip

P5 path (runner and Rust witness):

| # | What is accepted | Where | What authenticates it instead | Consequence if that fails (**Argued**) |
|---|---|---|---|---|
| b1 | Every witness request: ADVANCE, QUERY, SEED_CHALLENGE, SEED | runner 1930-1953; Rust `server.rs:156-158`, `handler.rs:124` | TLS client-certificate pin → key ID | list (e) |
| b2 | Witness refusals `{"ok": false, "error": …}` | runner 2031-2043, recorded 2259-2270 | the pinned TLS connection (comment 2260-2261) | two `conflicting_equal_sequence_advance` refusals halt the signer for good (2421-2429, 3385-3393); `anchor_unseeded` starts seeding (2577-2580) |
| b3 | SEED_CHALLENGE nonce | runner 1976-1981, client 2357 (`verify_sig=False`) | pinned TLS | the nonce is then bound into signed answers, which the re-enrolled witness verifies itself (1804-1837) |
| b4 | PING reply | runner 1948-1949, 4208; Rust `server.rs:164` | pinned TLS; answered before the key check | liveness probe only |
| b5 | `verify_sig` flag of `parse_witness_reply` / `rpc_one` | runner 2046, 2055-2064, 2249 | — | default `True`; `False` is passed at 2357 and 4208 only (and in tests for PING). With `False` the witness-id check is skipped too (2055) |
| b6 | The fence is duck-typed | runner 2710, 3002-3006, 3383 | — | any object with `verify_continuity`/`attest_advance`/`register_key` replaces all receipt verification; the tests use `StubFence` (`verification/test_p5_liveness.py:73-80`, `test_p5_adaptive_timeout.py:27-34`). The node always builds the real client (3575-3578) |
| b7 | Backend choice by environment | runner 768-787 | — | selects which inputs verify (finding 4); unset falls back silently to B1 |
| b8 | `byzantine_equivocate` config flag | runner 3563, 3813-3822 | — | the node signs conflicting votes with the key directly, outside the signer (harness) |
| b9 | Proposal signing outside the signer | runner 3830-3831 | — | no journal, no witness request, no equivocation fence for proposals |
| b10 | Rosters and the validator key set | runner 3558-3559 | unsigned JSON config; keys derived from names | a roster or key change is whatever the config says |
| b11 | Epoch transition | runner 1255-1259, 2903, 3409-3411 | the block value text `…|next_epoch=N`, committed by a verified PRECOMMIT certificate; `N` must be a pinned roster or the signer halts fail-closed | no separate signed transition object |
| b12 | Witness peers file (public keys and generations used to verify seed evidence) | runner 1907-1910, written 4185-4187 | file-system trust, read at each SEED | a changed file changes whose answers seed a witness |
| b13 | Witness endpoints (public key, TLS pin, generation) | runner 3575, 2016-2023 | unsigned config; re-enrolment hands signers new endpoints "as a roster act" (4230-4231) | — |
| b14 | The anchor record | runner 1479-1497 (write), 1511-1525 (open), `_check` 1450-1477 | no signature and no MAC; "that a restore of the witness cannot roll it back is the trust assumption" (1438-1443) | format and owner checks only |
| b15 | Unanchored witness database rows | runner 1986-1995; Rust `store.rs:740-748` | none: whatever the row holds is signed in a QUERY answer | by design for an unanchored witness |
| b16 | Timeout evidence | runner 1086-1090, 2824-2833 | the signer's own clock; the caller's `observed_mono_s` is ignored (2830-2831) | local evidence, never sent |
| b17 | `production_mode` | runner 2175-2184; `False` at 3577 and 4201 | — | when `True` it refuses loopback hosts, duplicate hosts and a pin that is not 64 characters; it changes no signature check |
| b18 | `threshold` parameter | runner 2175 (default 3); `witness_m2/client.py:52` passes 1 | — | harness clients count one receipt as enough |
| b19 | Rust `crash-barriers` cargo feature | `kernel/woven-witness/Cargo.toml` `[features]`; `server.rs:224-236` | — | test builds: splits the receipt send; no effect on what is signed |

Elsewhere:

| # | What | Where |
|---|---|---|
| b20 | v5.6 mock: a certificate accepted by counting bitmask bits; `delta_signatures` never checked; `sign_vote` is a bare hash | `run_woven_v56_verification.py:327-331, 371-392` |
| b21 | Gate suite: HMAC with keys every party can derive | `run_p3_p4_gate_suite.py:118-138` |
| b22 | Rev 3 and repaired witnesses: QUERY is unauthenticated, plain TCP; the repaired witness's ADVANCE too | `run_p3_p4_rev3_suite.py:498-505`, `run_p3_p4_repaired_suite.py:412, 429` |
| b23 | TypeScript desk: certificates and signatures are asserted booleans | section 4.5 |
| b24 | Parity adapter: the TLS socket and the pin are stand-ins | `reference_adapter.py:145-164, 224` |

### (c) Places where two backends are compared

| # | Compared | Where | What is compared | Label |
|---|---|---|---|---|
| c1 | B2 against RFC 8032 test 1 at load | runner 714-716 | public key, signature, verification | runs at every import |
| c2 | B2 against B1 | `test_ed25519_libcrypto.py:63-72` | 200 derived keys: public keys and signatures equal; each signature verified by both | **Measured** here (7 tests OK) |
| c3 | B2 and B1 rejections | `test_ed25519_libcrypto.py:74-90` | flipped bits, lengths, `S + L` | **Measured** here |
| c4 | B1 and both B5 copies against RFC 8032 | `test_ed25519_vectors.py:87-127` | tests 1-3, flipped bits, lengths, `S + L` | **Measured** here (6 tests OK) |
| c5 | B1, B5 against the `cryptography` package | `test_ed25519_vectors.py:130-153` | 40 derived keys both ways; 10 keys × 4 tampered bits | **Measured** here (ran, not skipped) |
| c6 | B1 = B2 = reference `sig_hex` = B3 (Rust) on every compared receipt | `kernel_parity/run_extended.py:79-95`; `test_kernel_parity.py:771-778, 1196-1213`; bites-check 780-790 | signature bytes | not run by me |
| c7 | Python and Rust signed body, signature and response line | `kernel_parity/compare.py:11, 114-117` | bytes | not run by me |
| c8 | B3 output verified by the runner's client (Any) | `test_witness_m2.py:254`; `test_witness_m2_interop.py:178-189`; `witness_m2/cuts.py:765`; `record_reference.py:1449-1462` | Rust receipts pass `parse_witness_reply(…, True)` and equal the reference's line | not run by me |
| c9 | B4 verifies Python and Rust receipt signatures on S_A's own body | `refinement/test_s_a.py:252-260` | verification | not run by me |
| c10 | B4 against the `openssl` CLI | `refinement/test_s_a.py:395-416` | 3 receipts, signed and tampered | not run by me |
| c11 | B3 against RFC 8032 test 1 and one golden receipt signature | `kernel/woven-kernel/tests/crypto.rs:14-36` | bytes | not run by me |
| c12 | Rust `pin_of` against the `openssl x509 -fingerprint` CLI | `kernel/woven-witness/tests/server.rs:48-66` | pin text | not run by me |
| c13 | Edge inputs on B1 and B2 | `docs/research/probes/r3-2026-11-25/r3_checks.py` (document's label Measured, c063); re-measured here, section 7 | accept/refuse | **Measured** here |

Gaps (**Argued**): every comparison that involves B3 compares **signing**; none compares
verification, because B3 never verifies. No comparison on this tree feeds B3 or B4 the edge inputs
of c13. c2 to c5 use honestly generated keys and signatures plus simple tampering only.

### (d) TLS certificate verification sites (kept apart from application-level Ed25519)

| # | Site | Where | Checks | Not checked |
|---|---|---|---|---|
| d1 | Python witness, server | runner 1872-1876, 1926-1937 | TLS 1.3 minimum; client certificate required, chained to `ca_crt`; leaf SHA-256 must be a key of `pin_to_key` | no revocation; no name check (not applicable to a client certificate) |
| d2 | Validator's witness client | runner 2208-2213, 2236-2239 | TLS 1.3 minimum; server chained to `ca_crt`; leaf SHA-256 equals `ep.tls_cert_sha256` (`hmac.compare_digest`) | `check_hostname = False` (2212) |
| d3 | Validator peer mesh, server | runner 3610-3614, 3632-3640 | TLS 1.3; client certificate required and chained; leaf SHA-256 in `valid_peer_pins` | the pin identifies a peer but is not compared with the `signer`/`proposer` of the messages on that connection |
| d4 | Validator peer mesh, client | runner 3616-3621, 3478-3492 | TLS 1.3; chained; leaf SHA-256 equals the peer's configured pin (string compare with `hmac.compare_digest`, 3488) | `check_hostname = False` (3620) |
| d5 | Rust witness, server | `kernel/woven-witness/src/tls.rs:129-165`; `server.rs:155-157` | TLS 1.3 only (159); mandatory client certificate through `WebPkiClientVerifier` over every certificate in `ca_crt` (136-147, 161); `ring` provider passed explicitly (134); then the pin lookup | no revocation list is configured (**Argued** from 145-147: the builder is given roots only) |
| d6 | Ephemeral PKI | runner 836-875 | ECDSA P-256 CA (`CA:TRUE`, `keyCertSign,cRLSign`), leaves with `serverAuth,clientAuth` and `subjectAltName=IP:127.0.0.1`, 1 day, SHA-256 | one certificate per node serves as witness client and as mesh server and client (3577, 3612, 3619) |
| d7 | Harness clients | `kernel_parity/capture.py:117-126, 173, 193`; `witness_m2/client.py:81-89, 255-258`; `witness_m2/record_reference.py:432-433, 1325`; `test_p0_f1_f2_controls.py:89-92`; `test_p5_hidden_lock.py:402-403`; `test_p5_peer_transport.py:57, 121-122`; `test_p5_recovery_o5_1.py:138-139`; `test_p5_round_deadline.py:120, 173`; `test_p5_witness_anchor.py:349`; `test_witness_m2_interop.py:1140`; `test_witness_m2_wire.py:614`; `test_kernel_parity.py:878-883` | `CERT_REQUIRED` wherever `verify_mode` is set; `check_hostname = False` on clients | — |
| d8 | Rust test client | `kernel/woven-witness/tests/common/mod.rs:182-200` | rustls client, `ring`, TLS 1.3, roots from the test CA | — |

No site on this tree sets `CERT_NONE` or uses an unverified context (search in section 11). TLS
controls exist as tests: TLS 1.2 refused (`test_p0_f1_f2_controls.py:283-295`); a peer with another
certificate gets nothing (`test_p5_peer_transport.py:155`); unknown pin and untrusted certificate on
the Rust witness (`kernel/woven-witness/tests/server.rs:414, 426`). Not run by me.

The legacy rev-3 and repaired suites use no TLS at all (plain `socket`, 4.4).

### (e) Are witness ADVANCE requests authenticated by a validator signature today? (O14)

**No. Only by the mTLS pin.**

- Python reference: the handler hashes the client leaf (1933), maps it to one key ID (1934) and
  refuses any request whose `key_id` differs (1951-1953). The ADVANCE payload has no signature
  field: it is built at runner 2416-2417, 2465-2466 and 2603-2604 as
  `{"op","v","key_id","height","seq","max_round","lock_round","lock_val","op_digest"}`, and
  `witness_request_storable` (1344-1357) reads no other field.
- Rust witness: the same rule (`server.rs:156-158`, `handler.rs:124`); the kernel has no verifier.
- The open-items table says so: "O14 | Witness ADVANCE requests are authenticated by TLS pin only
  (D5) | Requests signed with the validator key as in rev 3; a negative control | engineering"
  (`docs/research/woven-maths-current.md:1581`).
- Rev 3 did sign them: `auth_sig` over `advance_request_body` (3.2), verified against a registry of
  validator public keys for one `(domain, epoch)`, refusing unsigned, wrongly signed and
  other-epoch requests (`run_p3_p4_rev3_suite.py:31-35, 437-439, 465-475`; the client attaches the
  signature at 611; control `test_p4_defects.py:225-236`).

What follows from the code (**Argued**):
- The pinned TLS key is an ECDSA P-256 transport key (d6), not the validator's Ed25519 key. Whoever
  holds a validator's TLS key and certificate can advance that validator's watermark at every
  witness, or register or seed its key, without the consensus key.
- The rev-3 body binds domain, epoch and the watermark fields but not `op_digest` or the protocol
  version, which did not exist then. A P5 request signature would need a body of its own.
- QUERY, SEED_CHALLENGE and SEED are in the same position as ADVANCE. O14's wording names ADVANCE
  only.

## 6. Coverage by message type

| Message type | Signed today? | Signer, site | Verified at | Notes |
|---|---|---|---|---|
| Vote | Yes, Ed25519 | validator, runner 3303 (harness: 3820) | 3860; inside certificates 2848; own slots 2933 | body 3.2 |
| Proposal | Yes, Ed25519 | validator, runner 3831, outside the signer | 2868 | binds the proof certificate by an unprefixed SHA-256 |
| Quorum certificate | No signature of its own | — | 2835-2852 (each vote, header, duplicates, product quorum) | no aggregate; O15 is optional research (`woven-maths-current.md`, O15 row) |
| Witness request | **No** | — | TLS pin, list (e) | O14 |
| Witness receipt | Yes, Ed25519 | witness, runner 1759, 1771; Rust `handler.rs:179` | 2063 | protocol 2 (both), protocol 3 (Python only) |
| QUERY answer | Yes, same body as a receipt | same | 2063; as seed evidence 1829 | |
| Seed evidence | Signed, nonce-bound answers | other witnesses | the re-enrolled witness, 1804-1837 | the challenge nonce itself is unsigned (b3) |
| Recovery evidence (O5.1) | not on main | — | — | test only; research only |
| Anchor record | **No** | — | format checks 1450-1477 | b14 |
| Epoch or roster transition | No dedicated object | — | commit certificate and the pinned-roster check, 3408-3411 | b10, b11 |
| Light-client data | none found | — | — | no such code on this tree |
| TLS-level identity | X.509 ECDSA P-256 under an ephemeral CA | T3 | list (d) | pins map to key IDs by config |
| Witness refusal | **No** | — | — | b2 |
| Timeout evidence | No (local) | — | 2824-2833 | b16 |

## 7. What I measured in this session

All from the scratch directory, `python3 -I`, `nice -n 19`; nothing written to the repository
(a `find -newermt` over the tree after the runs shows only `.claude/` state files and the Phase 3
ledger, none written by me).

1. `sha256sum verification/run_p5_multiheight_testnet.py` → `7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d`.
2. `probe_backends.py` (loads the runner through `kernel_parity/reference_adapter.load_reference`,
   the repository's pinned loader; observation only). Output:

   ```
   ED25519_BACKEND openssl libcrypto ('OpenSSL 3.0.13 30 Jan 2024', '/lib/x86_64-linux-gnu/libcrypto.so.3')
   cache_len_before 0
   verify_any True cache_len_after_verify_any 0
   verify_pure_memo True cache_len_after_pure 1
   cache_key_types [('bytes', 'bytes', 'bytes', 3)]
   keyring.verify_hex True cache_delta 0
   honest signature                             pure=True  libcrypto=True
   S + L                                        pure=False libcrypto=False
   A=identity R=identity S=0                    pure=True  libcrypto=True
   A=identity(y=2^255-18) R=identity S=0        pure=False libcrypto=True
   A=identity(neg zero) R=identity S=0          pure=False libcrypto=True
   A=identity R=identity(y=2^255-18) S=0        pure=False libcrypto=False
   A=order-2 point R=identity S=0, 16 messages: accepted pure=8 libcrypto=8
   ```

   Read with care: these are artificial low-order public keys. They are not a forged vote under a
   key of the pinned roster. They show that acceptance depends on the provider, and that neither
   backend refuses a small-order `A`.
3. `probe_types.py` (same loader): `Ed25519Keyring.verify_hex("w1", b"x", sig)` raises `TypeError`
   for `5`, `None` and `["ab"]`; returns `False` for `"zz"`, `"ab"`, `""`, and for an unknown id.
4. `python3 -I verification/test_ed25519_libcrypto.py` → `Ran 7 tests … OK`.
5. `python3 -I verification/test_ed25519_vectors.py` → `Ran 6 tests … OK` (both `AgainstCryptography`
   tests ran).

Files (scratch, not in the repository):
- `/tmp/claude-0/-home-user-Woven-Whale-Quantum-Ledger/e80a8380-de05-50fa-997b-210e5e11ede7/scratchpad/phase3/m3-crypto-inventory/probe_backends.py`
- `/tmp/claude-0/-home-user-Woven-Whale-Quantum-Ledger/e80a8380-de05-50fa-997b-210e5e11ede7/scratchpad/phase3/m3-crypto-inventory/probe_types.py`
- `/tmp/claude-0/-home-user-Woven-Whale-Quantum-Ledger/e80a8380-de05-50fa-997b-210e5e11ede7/scratchpad/phase3/m3-crypto-inventory/ed25519_libcrypto.out`
- `/tmp/claude-0/-home-user-Woven-Whale-Quantum-Ledger/e80a8380-de05-50fa-997b-210e5e11ede7/scratchpad/phase3/m3-crypto-inventory/ed25519_vectors.out`

One environment, one OpenSSL build (3.0.13), Python 3.13.18. Nothing here says how another build
behaves.

## 8. What this means for M3 (proposals only)

These follow from the inventory. None is decided.

1. **A policy boundary has exactly three verify entry points to cover on the P5 path**, all in the
   runner: `Ed25519Keyring.verify_hex` (812-819: votes, proposals, certificates, own slots),
   `parse_witness_reply` (2063: receipts and answers) and `verify_seed_answers` (1829: seed
   evidence). All three go through `ed25519_verify_any` (795-797). The runner is frozen by a
   SHA-256 pin in five places, so a strict policy either lives outside it (a wrapper, a new
   module, the Rust side) or changes the pin and everything recorded against it.
2. **The Rust kernel would need its first verifier.** That is a new security surface, with a
   choice of API and of crate behaviour to pin and test (not examined here: I did not read
   `ed25519-dalek` 3.0.0's verification functions).
3. **Key admission is a separate question from signature checking.** Today a public key reaches a
   verifier from three kinds of place: derived inside the process (validators), unsigned config
   (witness endpoints, peers file), and nowhere in Rust. O12's text asks for subgroup, identity and
   duplicate checks on roster keys (`woven-maths-current.md:1579`); the only duplicate check on
   this tree is for the witness set (runner 2190-2196).
4. **If a memo is kept, its key needs the policy.** Today's memo is unreachable by default and
   policy-blind (a1). O12's text says "full admission for any uncached key".
5. **The silent fallback (runner 781-784) and O12's "fails closed when absent" pull in opposite
   directions.** CI and the package already force `openssl` for the kernel steps only
   (`kernel.yml:54`, `verify.sh:96-99`); the P5 suites keep the fallback.
6. **A corpus needs inputs the present comparisons never use** (list (c), gaps): the eight torsion
   points, mixed-order points, non-canonical `A` and `R`, negative zero, `S ≥ L`, against every
   backend that verifies, B4 included if S_A stays the specification of record.
7. **Receipts have no type tag** (3.2). Whether that matters depends on whether any key ever signs
   two kinds of body; in the harness none does.

## 9. Owner decisions this inventory raises

1. **O14 scope.** Is signing witness requests part of M3 or a separate package? If in: ADVANCE
   only, or QUERY, SEED_CHALLENGE and SEED too; which key signs (the consensus key or a separate
   request key); which body and domain tag.
2. **Where the strict policy lives**, given the pinned runner: outside it, or a new pin with
   re-recorded references.
3. **Fallback.** Keep the silent fallback to the pure-Python backend for P5 suites, or fail closed.
4. **Rust verification.** Whether M3 adds a verifier to `woven-kernel`, and under what dependency
   and audit rules (the workspace pins exact versions and forbids `unsafe` in its own crates).
5. **Key admission point.** At roster and config load, at every verification, or both; and whether
   witness-set keys and the peers file fall under the same rule as validator keys.
6. **The memo.** Remove it, keep it for the pure-Python backend only, or key it by policy.
7. **Unsigned inputs that drive decisions** (b2, b3, b12, b14): accept them as inside the stated
   fault and trust model, or bring some of them under a signature. Two lying witnesses can halt a
   signer today through unsigned refusals; the code comment says two cannot both be wrong within
   the fault model (runner 2421-2424).
8. **Proposal signing outside the signer** (b9): in scope for a policy boundary, or left to a later
   milestone.
9. **Receipt domain separation** (3.2): add a type or domain field in a future protocol version,
   or record that distinct key sets make it unnecessary.
10. **Legacy suites.** Whether the rev-3, repaired, gate and v5.6 suites (B5, B6, b20-b22) are in
    the strict policy's scope, exempt and labelled, or retired from CI.
11. **Key custody** (finding 6): confirm it stays out of M3. O12's text already says it is "not a
    claim of constant time or key custody".
12. **`sha2` as a direct dependency** with no direct use (section 2 note): keep or drop. Minor.
13. **TLS identity policy** (list (d)): whether hostname checks, revocation and the shared node
    certificate belong to M3 or to the G2/deployment work.

## 10. Limits: what I did not check

- No Rust build, no `cargo test`, no `cargo tree`. Rust statements are from reading source and
  `Cargo.lock`.
- No P5 campaign, witness, parity, refinement or TLC run. Timing-sensitive suites were not started.
- The ten `test_p5_*.py` files, `test_kernel_parity.py`, the `test_witness_m2*.py` files,
  `witness_m2/cuts.py` and `record_reference.py` were searched by pattern, not read line by line.
- `.claude/` was not opened (four file names there matched a file-list search; contents unread).
- `docs/research/probes/**` is outside the brief's directories. Four scripts there use
  cryptographic modules and were not inventoried: `ed25519-speed/speed.py`,
  `fence-limits/slow_witness_real.py`, `r3-2026-11-25/r3_checks.py`, `timeout-ab/timeout_ab.py`.
  `docs/research/probes/recovery-o5-1/oracle.py` is named by `test_p5_recovery_o5_1.py:31-33` and
  was not read.
- `node_modules/` and `dist/` were not searched.
- Third-party code was not read: OpenSSL, `ed25519-dalek`, `curve25519-dalek`, `rustls`,
  `rustls-webpki`, `ring`, CPython `ssl`. Every statement about what they check is from this
  repository's call sites, or is marked Argued, or is a measurement of OpenSSL 3.0.13 in section 7.
- CI status on `5a5e89c` was not observed (no `gh`).
- I counted call sites by reading; I did not build a call graph. A site reached only through
  dynamic dispatch could be missing. The duck-typed fence (b6) is the one such seam I found.

## 11. Search method

Tools: `git grep` (tracked files only), `grep`, full reads. A critic can use an AST walk, a call
graph, or runtime tracing instead.

Read in full: `verification/run_p5_multiheight_testnet.py` lines 506-4531 (lines 1-505 are the
change log, searched by pattern); all of `kernel/woven-kernel/src/{crypto,keyid,canonical}.rs` and
`witness/{advance,handler}.rs`; `kernel/woven-witness/src/{tls,server,main,lib,buildinfo}.rs`,
`config.rs` 1-330 and `build.rs`; `kernel/woven-diff/src/obs.rs`; `kernel/woven-kernel/tests/crypto.rs`;
`verification/test_ed25519_libcrypto.py`; `verification/test_ed25519_vectors.py`;
`verification/kernel_parity/reference_adapter.py` and `compare.py`.

Patterns (case-insensitive where marked `-i`):

1. File list, whole tree except `docs`, `node_modules`, `dist`, `package-lock.json` (`-i`):
   `ed25519|libcrypto|EVP_|\bring::|hashlib|sha256|sha512|sha3|blake|hmac|rustls|x509|certificate|ssl\.|crypto\.(subtle|create)|createHash|webcrypto`
2. Runner (`-i`):
   `ed25519|libcrypto|EVP_|ctypes|hashlib|sha256|sha512|hmac|\bsign|verify|verif|keypair|keygen|key_id|keyid|pubkey|public_key|secret_key|private_key|\bseed|domain|\bDST\b|_cache|memo|lru|ssl\.|cert`
3. `verification/` without the runner:
   `ed25519_(sign|verify|public_key)|_ed25519_verify_uncached|LibcryptoEd25519|_LIBCRYPTO|ED25519_BACKEND|WOVEN_ED25519_BACKEND|_VERIFY_CACHE|Ed25519Keyring|sign_hex|verify_hex|pub_hex|sign_witness_receipt|receipt_signed_body|verify_seed_answers|parse_witness_reply|verify_sig|verify_qc_for_roster|verify_proposal|verify_lock_cert|verify_continuity`

   Hits per file: `test_p5_liveness.py` 66, `run_p3_p4_rev3_suite.py` 42,
   `run_p3_p4_repaired_suite.py` 36, `test_p5_witness_anchor.py` 28, `test_ed25519_vectors.py` 16,
   `test_p5_recovery_o5_1.py` 15, `test_ed25519_libcrypto.py` 15, `test_witness_m2_interop.py` 10,
   `test_p5_round_deadline.py` 10, `test_kernel_parity.py` 9, `witness_m2/record_reference.py` 8,
   `refinement/test_s_a.py` 8, `kernel_parity/reference_adapter.py` 7, `run_p3_p4_gate_suite.py` 6,
   `test_p0_f1_f2_controls.py` 5, `test_p5_exact_target.py` 4, `witness_m2/rig.py` 3,
   `witness_m2/cuts.py` 3, `test_p5_hidden_lock.py` 3, `test_p4_defects.py` 3,
   `refinement/s_a.py` 3, `test_witness_m2_wire.py` 2, `test_p5_registration.py` 2,
   `test_p5_duplicate_signer.py` 2, `test_p5_adaptive_timeout.py` 2, `test_witness_m2.py` 1,
   `kernel_parity/run_extended.py` 1.
4. Skips, flags, doubles and TLS settings, in `verification kernel scripts src .github`:
   `verify_sig\s*=\s*False|verify_sig=False|, False\)\s*$|class \w*(Fence|Fake|Stub|Mock|Null|Dummy|Yes|Always)\w*|def verify_continuity|def attest_advance|def register_key|WOVEN_ED25519_BACKEND|verify_mode\s*=|check_hostname|CERT_NONE|_create_unverified|insecure|skip_verify|no_verify|dangerous|production_mode`
5. Rust, `kernel/**/*.rs`: `-i` `verify|Verifier|verifying`; `sha2|Sha256|Sha512|Digest`;
   `verif|ed25519|VerifyingKey|Signature|crypto::|sign\(|public_key\(|seed` in tests and `woven-diff`;
   `pub fn |^fn |guard:` for exact line numbers.
6. `kernel/Cargo.lock`: `^name = "(ed25519-dalek|ed25519|curve25519-dalek|sha2|ring|rustls|rustls-webpki|rustls-pki-types|subtle|zeroize|signature|aws-lc-rs|rand_core|digest)"`.
7. `src/` (`-i`):
   `crypto|createHash|sha256|sha-256|sha512|subtle|hmac|sign(ature|ed|er)?\b|verify|digest|ed25519|keypair|publicKey|privateKey|randomUUID|getRandomValues|randomBytes|cert`
8. `scripts .github kernel/*.py kernel/*.sh kernel/mutants` (`-i`):
   `createHash|sha256|sha-256|sha512|crypto|hmac|shasum|sha256sum|openssl|gpg|cosign|minisign|signature|verify`
9. Other primitives, in `verification`, the three kernel crates, `src`, `scripts` (`-i`):
   `light.?client|merkle|threshold sig|bls|aggregate sig|schnorr|secp|x25519|chacha|aes|argon|pbkdf|hkdf|scrypt|bcrypt|sha3|keccak|blake|sha1\b|md5`
   (only hits: the rustls suite name at `server.rs:145`, and unrelated text).
10. `formal/**/*.tla` and `formal/**/*.md` (`-i`):
    `signature|signed|forg|unforge|authenticat|crypt|ed25519|receipt.*(sign|key)|key.*(sign)|\bsig\b|digest|hash|nonce`;
    then `Byz|byz` in `WovenP2_Core.tla` and `receipt|liar|forge|sign|authent|nonce|pin\b|mTLS|TLS` in `WitnessFence.tla`.
11. O14 and its history: `\bO14\b` (whole tree except `.claude`);
    `auth_sig|D5\b.*(pin|sign)|TLS pin only|authenticated by` in `docs README.md kernel/README.md verification/*.py`.
12. Test names:
    `def test_\w*(sign|sig|forg|receipt|spoof|pin|tls|cert|key|nonce|seed|domain|digest|unauth|replay)\w*` in `verification kernel/mutants`.
13. The runner pin: the literal `7fa457b6…eb9d` in `*.py, *.sh, *.rs, *.yml, *.mjs`.

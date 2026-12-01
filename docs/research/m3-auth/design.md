# M3-AUTH: validator-authenticated witness ADVANCE (design, closes O14 when implemented)

Status: **design only.** No code, no runtime file, no test and no model is changed by this document.
The owner's ruling allows M3-AUTH design in parallel with M3 and allows runtime work only after a
separate, reviewed specification (`.claude/state.json:71`, decision "Phase 3 binding decisions",
item 2: "O14 is NOT in M3: it is work package M3-AUTH ... design authorized in parallel, runtime only
after a separate reviewed specification"; `.claude/state.json:72` item 7: "M3 does not close O14").
Production is NO-GO. Nothing here closes O14: O14 closes only when an implementation meets its
acceptance criterion ("Requests signed with the validator key as in rev 3; a negative control",
`docs/research/woven-maths-current.md:1581`).

Labels. **Specified**: a requirement this design proposes for the later runtime specification; it
is a proposal until that specification is reviewed and the owner rules. **Argued**: a written
argument, not machine-checked. **Open**: not established. **Assumed** marks the cryptographic and
platform assumptions of section 2 and nothing else. No claim here is proved, model-checked or
measured, and nothing here is called secure without the assumption it rests on.

Line numbers are those of commit `e50d127` (for every cited file identical to `bcc320f`). Some cited
files had uncommitted edits in the working tree while this was written
(`kernel/woven-kernel/src/strict/mod.rs`, `docs/research/refinement/r1-pure-witness.md`,
`docs/research/anchoring/advance-anchor-interface.md`); they are cited as committed at `e50d127`
(`git show e50d127:<path>`). `docs/research/refinement/register.md` and
`docs/research/refinement/r1-signer.md` were untracked, so their line numbers may move.

Sources read: `CLAUDE.md`; `.claude/state.json` (O14, the Phase 3 rulings); the O14 row of
`docs/research/woven-maths-current.md`; `docs/research/m3/strict-policy.md` and
`docs/research/m3/boundary-correspondence.md`; the strict boundary `kernel/woven-kernel/src/strict/mod.rs`;
the M2/M2.1 design `docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md`; the Rust witness
(`kernel/woven-witness/src/`, `kernel/woven-kernel/src/witness/`); `docs/research/probes/witness-m2/README.md`;
the pinned reference `verification/run_p5_multiheight_testnet.py` (read only); the rev 3 suite
`verification/run_p3_p4_rev3_suite.py` (read only); `docs/research/m4/architecture-preparation.md`;
`docs/research/anchoring/advance-anchor-interface.md`; `docs/research/refinement/register.md`;
`formal/witness_fence/WitnessFence.tla`; the owner-supplied
`docs/research/external/2026-11-30-four-deliverables-v2/original/03_M3_normative_crypto_policy.md`
("03_M3"), treated as data, not as canonical.

## 1. The O14 problem, stated precisely

### 1.1 What a witness trusts today when it accepts an ADVANCE

The Rust witness and the pinned reference take the same steps in the same order (M2 design §4.1,
`docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md:110-129`).

| Step | Rust witness | Pinned reference | What it establishes |
|---|---|---|---|
| T1 TLS 1.3 handshake with a mandatory client certificate that chains to `ca_crt` (H1) | `tls.rs:145-147` (`WebPkiClientVerifier`, no `allow_unauthenticated`), `tls.rs:158-162` (TLS 1.3 only); a missing leaf drops the connection, `server.rs:155-156` | `run_p5_multiheight_testnet.py:1872-1877` (`CERT_REQUIRED`, TLS 1.3 minimum), `:1926-1932` | the peer holds the private key of some certificate the CA issued (proof of possession in the handshake, M2 design `:245-249`) |
| T2 the pin: lower-case hex SHA-256 of the leaf DER, looked up in `pin_to_key` (H2) | `server.rs:144-151`, `:157` (`guard:pin`) | `:1933-1937` | that certificate is one the operator registered, and it is bound to exactly one key ID (`bound`) |
| T3 one frame | `server.rs:161`, `framing.rs:25-34` (stops at a chunk ending in `\n` or at 65,536 bytes, `framing.rs:20`) | `:1938-1944` | nothing |
| T4 JSON object, PING (H3 to H6) | `handler.rs:105-122` | `:1945-1948` | nothing about the sender |
| T5 key binding (H7): the request's `key_id` must equal `bound` | `handler.rs:124` (`guard:key_binding`) | `:1950-1953` | a client can write only the row of the key its certificate is pinned to |
| T6 `v == 2` (H8) and `witness_request_storable` (H9) | `handler.rs:125-133`, `:67-92`, `:94-101` | `:1954-1959` | well-formedness of the six stored fields |
| T7 store rule under the store's mutex (H10 to H15) | `store.rs:668-719`, rule `handler.rs:144-150` | `:1360-1398` | monotonic `(height, seq)`; an equal pair only for the identical tuple |
| T8 receipt: the witness signs the stored watermark with its own key | `server.rs:171-181`, `handler.rs:165-202`; under the M2.1 `SigningPermit`, `store.rs:282-302`, `:323-342`, `:625-630` | `:1965-1969`, `:1744-1771` | evidence from the witness to the validator, not the other way round |

So the whole authorization of an ADVANCE is: **TLS client certificate, then pin, then pin-to-key
binding.** After T5 the witness trusts every field of the request. In particular (each checked by
reading):

- The request carries no signature, nonce, witness id or generation. Its fields are `op`, `v`,
  `key_id`, `height`, `seq`, `max_round`, `lock_round`, `lock_val`, `op_digest`
  (`run_p5_multiheight_testnet.py:2416-2417`; Rust reads exactly these, `handler.rs:67-92`).
- The witness holds no validator public key. Its configuration is `witness_id`, `port`, `db_path`,
  its own `seed`, `pin_to_key`, and the three TLS files (`config.rs:10-19`). A key ID is an opaque
  string that only has to match `[A-Za-z][A-Za-z0-9_.-]{0,63}` (`keyid.rs:3-12`); nothing ties it to
  an Ed25519 key.
- The P5 reference carries no `auth_sig` field anywhere (grep over
  `verification/run_p5_multiheight_testnet.py`: 0 matches). Rev 3 had one: its D5 signed
  `advance_request_body` (type, domain, epoch, key, height, seq, max round, lock round, lock value)
  with the validator key and refused anything else as `unauthenticated`
  (`run_p3_p4_rev3_suite.py:31-35`, `:394-401`, `:465-474`, `:611`). Why P5 dropped it is not
  recorded (**Open**). Rev 3's body bound neither the operation digest, the witness, the generation
  nor any freshness value, and its witness used plain TCP without TLS (`:451-453`, `:510-513`).
- The client certificate is not checked for revocation: the verifier is built without CRLs
  (`tls.rs:145-147`). In the testnet rig, certificates are valid for one day (`:871-874`).
- The validator's TLS client identity is its peer-mesh node certificate: the same `node_crt` and
  `node_key` serve the witness client (`:3577`) and the validator-to-validator mesh (`:3612-3619`).
  One CA issues witness and validator certificates (`:836-865`), and the witnesses' `pin_to_key`
  lists every validator's pin (`:4176`).

The other direction is authenticated: receipts are Ed25519-signed by the witness and verified by the
client against the pinned witness key (`:2046-2068`, `:1775-1801`). O14 is only about requests.

### 1.2 What each attacker can do today

"Accepted" means: the witness writes the request's tuple as the key's watermark and returns a signed
receipt (H15).

| # | Attacker capability | Can it get an ADVANCE accepted today? | What it can do with that |
|---|---|---|---|
| A1 | **Network attacker**: reads, drops, delays, reorders, injects and replays packets between validators and witnesses; holds no registered TLS private key | **No** (**Argued**, §1.3) | Delay and drop: availability only. It can cut a connection after the request so that the witness commits and the reply is lost (ragged EOF, `server.rs:21-22`, M2 design `:129`); the client then sees silence, which is a documented behaviour, not a forgery |
| A2 | **Compromised TLS client key, without the validator's Ed25519 signing key** (for example the node key, which also serves the peer mesh) | **Yes, every request for that pin's key ID, with any fields** | (a) *Watermark poisoning*: write `height` and `seq` near `2^63` on two or more witnesses. The store rule then refuses every later request of the honest validator as `monotonic_regression` (`handler.rs:147`), and it cannot reach three receipts again: permanent loss of that validator until an operator edits witness databases. (b) *False duplicate-signer halt*: write another `op_digest` at the validator's next `(height, seq)`, which is predictable, on two witnesses. The honest request is then refused as `conflicting_equal_sequence_advance` by two witnesses, and the validator halts with `DuplicateSignerDetected` (`:2421-2429`; O6), so the operator is told that a second copy exists when none does. (c) *Registration denial*: write a seq-0 row before `register_key` (`:2432-2470`). It cannot make the validator sign anything: the validator signs only after three receipts that state its own exact tuple (`:2411-2414`). **Argued.** It also cannot write another key's row (T5). |
| A3 | **Stale validator key** (an Ed25519 key that was rotated out or revoked) | Not applicable today: the witness never checks a validator key (§1.1). A stale **TLS** certificate whose pin is still configured is accepted until its expiry, with no revocation check (`tls.rs:145-147`) | As A2 for as long as the pin stays in `pin_to_key` |
| A4 | **Replayed request** | By A1: no. TLS 1.3 protects each record within its session, so a recorded request cannot be injected into another session (**Assumed**, T-A3). Neither server enables 0-RTT early data: `tls.rs` never sets it (grep `early_data`: 0 matches), and the rustls server default is no early data (**Assumed**, library default, not checked here). By A2: replay is moot, since A2 can write anything | An exact replay through a legitimate client is harmless by the store rule: a replay receipt with the state unchanged (H12; R1.6a, `docs/research/refinement/r1-pure-witness.md:68`) |
| A5 | CA private key, no registered key | **No**: a new certificate has a new pin, which gives H2 (`server.rs:157`) | none for ADVANCE |
| A6 | Witness misconfiguration: the pin of validator X bound to key ID Y | **Yes**: X writes Y's row | as A2, against Y |
| A7 | One Byzantine witness | It controls its own row only | already inside the fence's budget `|B_eff| <= 1` (`.claude/state.json:72` item 4) |

### 1.3 Security-finding check: no forgery by an unauthenticated network attacker

The task instruction was to stop if the current witness accepts an ADVANCE that an unauthenticated
network attacker could forge. **It does not, on this reading (Argued, no new finding):**

1. Without a registered TLS private key, A1 cannot complete T1 and T2 under a registered pin: the
   verifier is mandatory (`tls.rs:145-147`, `:161`; reference `:1876`), the leaf must exist
   (`server.rs:156`; `:1931-1932`), and an unregistered pin gets H2 before any read (`server.rs:157`;
   `:1934-1937`).
2. Inside a session, TLS 1.3 record protection stops injection and modification (T-A3).
3. Truncation: A1 can end the TCP stream after a whole record without `close_notify`, and the frame
   is then processed (`framing.rs:25-34`; `server.rs:159-161`). A truncated prefix of a JSON object
   that still parses as an object is the whole object, because the outermost `}` is its last byte.
   So truncation gives either the complete request, which the client really sent, or `Silence`
   (`handler.rs:109-117`). **Argued.**

The finding that remains is the documented one: **authorization rests on the TLS client key alone**
(O14). Capability A2 is the gap.

### 1.4 Why it matters beyond O14's own row

- **The fence model assumes request origin.** In `formal/witness_fence/WitnessFence.tla` every
  request in `msgs` comes from a signer copy (`Request` `:126-133`, `Resend` `:136-139`, `RegSend`
  `:191-196`, `StraySend` `:258-261`). There is no action that injects a request. The model's one
  restriction on delay, "a witness that loses its database or is restored loses the requests still in
  flight to it" (`:15-18`, enforced in `Wipe` `:268` and `Restore` `:275`), also assumes that nobody
  keeps and resends old requests. R3-FENCE (`docs/research/refinement/register.md:195`) inherits both
  premises. Today only the TLS pin backs them. **Argued.**
- **M3-AUTH presupposes key custody.** In the pinned reference, every validator seed is
  `sha256("woven-p5-ed25519:<vid>")` (`run_p5_multiheight_testnet.py:798-802`), a public string, and
  every node process holds every seed (M4 preparation, `docs/research/m4/architecture-preparation.md:120`).
  A request signed with such a key authenticates nothing. M3-AUTH gives its guarantee only together
  with CAP-1, key confinement (`architecture-preparation.md:365-369`). **Argued.**
- **Signed requests are transferable evidence.** A TLS pin proves who connected to one witness, to
  that witness only. Two validator-signed requests for one `(key, height, seq)` with different
  digests prove to anyone that the key signed both, which O6's halt today infers from two refusals.
  **Argued.**

## 2. Threat model and security goals

### 2.1 Assumptions

| # | Assumption | Label |
|---|---|---|
| T-A1 | Ed25519 under WOVEN-ED25519-STRICT-1 is existentially unforgeable under chosen-message attack; SHA-512 is collision resistant (`boundary-correspondence.md:44-45`, C1, C2) | **Assumed** |
| T-A2 | The strict boundary's library calls are correct on the serial backend, and the build selects that backend (C3 to C5, `boundary-correspondence.md:46-48`; SEC-EX-2026-001, `.claude/state.json:71` item 1) | **Assumed** (C5 Measured for the recorded builds only) |
| T-A3 | TLS 1.3 as configured (mutual authentication, no 0-RTT) gives each session confidentiality, integrity and peer authentication to the certificate's key holder, with forward secrecy | **Assumed** |
| T-A4 | A validator's signing key is held only by that validator's signer and is never derivable from public data (CAP-1, `architecture-preparation.md:365-369`) | **Assumed** for M3-AUTH; **false in the pinned reference** (`:798-802`) |
| T-A5 | The witness's registry of validator keys (key ID, public key, generation) is installed by an authorized operator and is not writable by the attacker | **Assumed** |
| T-A6 | At most one witness of four is Byzantine or forgetful (`|B_eff| <= 1`) | **Assumed** (owner ruling, `.claude/state.json:72` item 4) |
| T-A7 | The witness process itself (code, memory, configuration) is not compromised, except within T-A6 | **Assumed** |

### 2.2 Goals

| # | Goal | Rests on | Label |
|---|---|---|---|
| G1 | **Origin.** A witness in authenticated mode stores a tuple for key ID `k` only if the holder of `k`'s registered signing key, at its current generation, signed a request for exactly that tuple, addressed to this witness and, if anchored, to its current generation | T-A1, T-A2, T-A5, T-A7 | **Specified**; that the design achieves it is **Argued** (§4) |
| G2 | **The TLS key alone is not enough.** A2 can no longer write a tuple; it can only deliver requests the key holder signed, to the witness each was addressed to | G1, §3.8 | **Argued** |
| G3 | **No false duplicate-signer halt.** Two `conflicting_equal_sequence_advance` refusals for one request at two honest witnesses imply that the key signed two different tuples at one `(height, seq)` | G1, T-A6 | **Argued** (§3.8); to be model-checked (§7.1) |
| G4 | **Rejection preserves state.** Every authentication rejection leaves the store unchanged and emits no signed evidence (R1.5) | §4 | **Argued** |
| G5 | **Existing bytes unchanged.** Protocol-2 requests and protocol-2 and -3 receipts keep their exact bytes; new behaviour only under a new, versioned message type | strict-policy.md §7 items 1 and 3 (`docs/research/m3/strict-policy.md:214-225`) | **Specified** |
| G6 | **Fail closed, no fallback.** A witness in authenticated mode never accepts an unauthenticated request; a client never falls back to protocol 2 for an endpoint pinned to authenticated mode; any registry or provider fault refuses to start | strict-policy.md §7 item 5 (`:227-233`) | **Specified** |
| G7 | **Separation.** TLS stays outside the strict boundary; signature validity stays separate from membership, authorization and freshness | `.claude/state.json:71` item 2; `boundary-correspondence.md:117-119` | **Specified** |
| G8 | **Stale and revoked keys refused.** A request under a key generation other than the registered one, or for a revoked key, is refused | T-A5 | **Specified** |

### 2.3 What M3-AUTH does not protect against (Argued)

- **A thief of the validator signing key.** Votes carry no receipt (`architecture-preparation.md:122`,
  row 3; `:405-408`), so anyone holding the vote key can equivocate without asking any witness. The
  fence is "an honest-signer discipline, not a cryptographic gate" (`:407-408`). M3-AUTH protects the
  witness rows from parties without the key; it does not make the key safer.
- **A thief of both keys** (TLS and signing): this is a live copy, which the fence and O6 handle.
- **Denial of service** by A1 (drop, delay), and by A2 through connection exhaustion: the server
  spawns one thread per connection without a bound (`server.rs:126-139`).
- **The unanchored wipe residual** (§3.8): a replay onto a wiped, unanchored witness.

## 3. Message design

### 3.1 Type and framing (Specified)

A new typed message through the strict boundary, never raw bytes:

- `MessageType` with `TYPE_TAG = "WITNESS_ADVANCE_REQ"` and `VERSION = 1`. The tag fits the rule
  `[A-Z0-9_]{1,32}` (`strict/mod.rs:428-432`).
- `DomainTag`: the deployment domain from the witness's authenticated configuration, 1 to 255 bytes
  (`strict/mod.rs:410-420`). It is never read from the request (planted fault PF-12, §7.3).
- Signed bytes are `TypedMessage::signed_bytes` (`strict/mod.rs:493-505`):
  `"WOVEN-SIG/WITNESS_ADVANCE_REQ/v1" || 0x00 || len(domain) || domain || body`. The policy
  identifier is not in the signed bytes. It is named at every `verify` call and in any cache key
  (`strict/mod.rs:422-426`, `:544-558`, `:570-579`). The framing is research framing that M4 to M6
  own (`boundary-correspondence.md:170-173`). M3-AUTH consumes it and does not freeze it.

### 3.2 Body fields (Specified)

| Key | Type and range | Meaning | Source today |
|---|---|---|---|
| `k` | string, the D1 key-ID rule | validator key ID; must equal the pin-bound key ID | `key_id`, `handler.rs:124` |
| `kg` | integer `>= 1` | validator key generation, as registered at the witness (§5) | none |
| `w` | string | the witness this request is addressed to; must equal the witness's own `witness_id` | none (the receipt has it, `handler.rs:170`) |
| `wg` | integer `>= 0` | the addressed witness's generation: `0` for an unanchored witness, the pinned anchor generation `g >= 1` for an anchored one (`advance-anchor-interface.md` at `e50d127`, `:79`) | none |
| `h` | integer `>= 0` | height | `height` |
| `seq` | integer `>= 0` | signing slot sequence number | `seq` |
| `mr` | integer `>= -1` | max round of the target | `max_round` |
| `lr` | integer `>= -1` | lock round of the target | `lock_round` |
| `lv` | string, 1 to 4,096 UTF-8 bytes | lock value of the target | `lock_val`, `LOCK_VAL_MAX` `advance.rs:10` |
| `d` | 64 lower-case hex characters | operation digest (the exact vote or height advance) | `op_digest`, `handler.rs:76-82` |

The **target** is the tuple `(h, seq, mr, lr, lv, d)`: exactly the watermark the witness will store
(`fields_watermark`, `handler.rs:153-162`), and exactly what the receipt states (`handler.rs:165-178`)
and what the client counts (`:2411-2414`). The signature therefore authorizes the exact target
(change 35; R3-F.4, `register.md:195`).

No freshness field is in version 1 under the recommended option (§3.8, decision 3). If the owner
chooses a nonce, it is a field `n` (64 lower-case hex) of a new version, not an optional field of
version 1.

Ranges are those of `witness_request_storable` (`handler.rs:80-89`), checked after decoding (step A7,
§4). Integers are those `PyInt::Small` holds (`handler.rs:57-64`). Booleans are not integers
(`guard:bool_not_int`, `handler.rs:59`).

### 3.3 Canonical encoding of the body (Specified)

The body is the sorted, compact canonical JSON the kernel already writes for receipts
(`dumps_sorted_compact`, used at `handler.rs:168-178`; `ensure_ascii`, `canonical.rs:1`, `:49`), with
the keys of §3.2 and no others.

Decoding is strict, by re-encoding: decode the body bytes, check the exact key set and every type,
re-encode with `dumps_sorted_compact`, and require **byte equality** with the signed body. This
refuses, with one rule, whitespace, another key order, duplicate keys (a re-encoding has each key
once), floats, booleans for integers, non-ASCII bytes and alternative escapes. It is the encoding
analogue of the point re-encoding clause (`strict-policy.md:47-50`). **Argued**: if the decoder and
the encoder are inverse on the admitted domain, each admitted body has exactly one byte form.

### 3.4 Wire request and its relation to existing request bytes (Specified)

```
{"op": "ADVANCE", "v": 4, "key_id": "<k>", "body_hex": "<hex of body>", "sig_hex": "<128 hex>"}\n
```

- `op` and `key_id` stay where `classify` reads them, so T4 and T5 (PING first, then the key binding)
  are unchanged (`handler.rs:118-124`).
- The signed bytes are not the request line. The line is not canonical (Python `json.dumps` default
  spacing). The witness verifies the exact `body_hex` bytes and then decodes them (§4), so nothing is
  normalized after verification (03_M3 §3, line 25).
- No target field is repeated outside the body, so the two cannot disagree.
- `body_hex` and `sig_hex` follow the strict text layer for new versioned hex fields
  (`strict-policy.md:93-116`; `strict/mod.rs:377-398`). The pending hex-case ruling
  (`strict-policy.md:103-115`) applies here too; it does not change any verdict on bytes.
- Size (**Argued**, to be measured): the largest body has `lv` at 4,096 control characters, each
  escaped as `\u00XX` (6 bytes), so under 25,000 bytes; as hex, under 50,000; the line stays below the
  65,536-byte frame limit (`framing.rs:20`).

### 3.5 Version signalling and wire compatibility (Specified)

- **Existing bytes stay unchanged.** A protocol-2 request (`"v": 2`) and its receipt keep their
  exact bytes and behaviour in every witness that is not in authenticated mode, so the M1, M2 and M2.1
  suites need no change (strict-policy.md §7 items 1 and 2, `:214-219`).
- **New type, new version.** The signed type is `WITNESS_ADVANCE_REQ/v1`; the request line says
  `"v": 4`. Request version 3 is not used, because `3` already names anchored receipts
  (`run_p5_multiheight_testnet.py:1281`).
- **Legacy witnesses fail closed.** The pinned reference and the current Rust witness answer any
  `v != 2` with `unsupported_protocol` (`:1954-1955`; `handler.rs:126-128`). A version-4 request
  sent to a legacy witness is refused, never stored unauthenticated.
- **No negotiation.** Each witness endpoint is pinned in the client's configuration to one mode. A
  client never downgrades to `"v": 2` after `unsupported_protocol` (planted fault PF-14).
- **An authenticated-mode witness refuses `"v": 2`** with `unsupported_protocol`. It has no
  per-request downgrade.
- **Receipts are unchanged.** The witness still signs the protocol-2 (or anchored protocol-3)
  receipt of the stored watermark. A receipt that binds the request is a new receipt version, left to
  the owner (decision 8).

### 3.6 Domain separation (Argued)

The validator key would sign two families: untagged canonical JSON (votes and proposals, which start
with `{`) and typed frames, which start with `WOVEN-SIG/`. No byte string is in both
(`boundary-correspondence.md:152-155`). Within typed frames, the type tag holds no `/`, the version
ends at `0x00` and the domain is length-prefixed (`strict/mod.rs:434-437`), so a request cannot equal
another typed message. R1-S.7 asks for exactly this separation (`docs/research/refinement/r1-signer.md:48`).
Witness receipts are signed by witness keys, not by validator keys.

### 3.7 The signer side (an interface for M4, Specified only as a requirement)

- `sig-key` gains a second kind, the witness request, as the M4 preparation's decision 20 recommends
  (`architecture-preparation.md:522-526`).
- Requests come only from the sources CAP-7 allows: a journalled intent, the recorded history or the
  registration tuple (`architecture-preparation.md:388-390`). This covers the seq-0 registration
  (`:2432-2470`) and the start-up repair, which today writes old states without any signature
  (`:2603-2604`; `architecture-preparation.md:128`, row 9).
- One signature per addressed witness (decision 2). The body is deterministic and Ed25519 signing is
  deterministic, so a resumed request is re-signed to identical bytes; no signature needs storing
  (**Argued**).

### 3.8 Freshness: the store rule as the freshness check, and where it is not (Argued)

Let `ρ` be a request the key holder signed for target `u = (h, seq, ...)`, addressed to witness `w`
at witness generation `wg`. Suppose anyone delivers `ρ` to `w` at any time. With row `p`, the store
rule (`handler.rs:144-150`) gives:

1. `(h, seq) = (p.h, p.seq)` and the same tuple: a replay receipt, state unchanged (H12, R1.6a).
2. `h < p.h` or `seq < p.seq`: `monotonic_regression`, state unchanged (H11).
3. Equal pair, other tuple: `conflicting_equal_sequence_advance`, state unchanged (H13). This happens
   only if the key signed two tuples at one `(h, seq)`, which is G3.
4. Componentwise ahead: `w` moves to `u`, a target the key holder authorized for `w`. That is a
   delayed delivery, which the fence model already allows ("delivered in any order, any number of
   times later", `WitnessFence.tla:15-18`).
5. **No row (`p = ⊥`): `w` stores `u`.** If `w` lost its database (wiped, or replaced without a
   generation change), this is the **stray refill**: an old state put back on a witness that cannot
   say that nothing newer was backed. That is the residual of O5 §5.7, which change 27 avoids by
   never resending to a witness that holds nothing (`:2511-2516`). The model's restriction "a wiped
   witness loses its in-flight requests" (`WitnessFence.tla:15-18`) does not hold against a party that
   keeps signed requests.

So, with the witness id `w` bound, a replay reaches only the witness the request was addressed to.
With `wg` bound, an anchored witness that re-enrolled under a new generation refuses every request of
an earlier generation. **What remains is case 5 at an unanchored witness that lost its row without a
generation change.** To use it, an attacker needs a registered TLS identity (A2) *and* a signed request
addressed to that witness. Those requests travel only inside TLS sessions (forward secrecy, T-A3), so
they would come from the signer's own storage or logs, or from that witness's own storage. Without
M3-AUTH, A2 alone can write any tuple there, so the residual is strictly smaller than today's. Whether
it is acceptable, or whether a nonce or a witness incarnation value should close it, is decision 3.

## 4. Witness-side verification order

### 4.1 The order (Specified)

New steps A1 to A7 come after T5 and before the store, only for `"op": "ADVANCE", "v": 4` at a
witness in authenticated mode. Steps T1 to T5 and T7 to T8 are unchanged.

| Step | Check | On failure | Store touched? | Signed evidence? |
|---|---|---|---|---|
| T1 to T5 | as today (§1.1) | as today (H1 to H7) | no | no |
| T6' | `v`: `2` refused in authenticated mode, `4` accepted, others `unsupported_protocol` | `unsupported_protocol` | no | no |
| A1 | outer shape: exactly the keys `op`, `v`, `key_id`, `body_hex`, `sig_hex`; both hex fields admitted by the text layer, lengths bounded | `auth_malformed` | no | no |
| A2 | registry entry for the pin-bound key ID (not the request's word for it): present and not revoked | `auth_unknown_key` | no | no |
| A3 | `strict::verify(Policy::Strict1, &admitted_key, TypedMessage::<WitnessAdvanceReq>::new(configured_domain, body), sig)`; the key was admitted at configuration load (§5.2) | `auth_bad_signature` | no | no |
| A4 | strict canonical decode of the verified body (§3.3) | `auth_malformed` | no | no |
| A5 | context: `k == bound`; `w == witness_id`; `wg ==` own generation; `kg ==` registered generation | `auth_key_mismatch`, `auth_wrong_witness`, `auth_wrong_generation`, `auth_stale_key` | no | no |
| A6 | build the `AuthorizedAdvance` token from the `Verified<WitnessAdvanceReq>` and the A5 results | – | no | no |
| A7 | `witness_request_storable` on the decoded target (H9's predicate) | `bad_request` | no | no |
| T7 | `begin_advance` with the token: quarantine check first (`store.rs:670`), then H10 to H14 | as today | as today | as today |
| T8 | commit, barrier, AuthorizeReceipt, Sign, Emit (`store.rs:323-342`, `:625-630`; M2 design §12.5, `:1009-1046`) | as today | as today | receipt only under a `SigningPermit` |

Why this order (each **Argued**):

- **Verify before parsing the body** (A3 before A4): only bytes the key holder signed reach the body
  decoder, and nothing is normalized after verification (03_M3 §3, line 25).
- **The registry is looked up by the pin-bound key ID** (A2), so a request cannot choose the key that
  verifies it. A5 then requires the body's `k` to equal it.
- **All of A1 to A7 run before the store and outside its mutex.** `begin_advance` takes the mutex at
  `store.rs:669`. Verification is CPU work on public data and must not delay other keys' requests.
- **A token, not a flag.** In authenticated mode `begin_advance` accepts only `AuthorizedAdvance`,
  whose constructor is private to the verification module, as `Verified<T>` and `AdmittedKey` are
  (`strict/mod.rs:335-338`, `:509-513`; `#![forbid(unsafe_code)]`, C7 at `boundary-correspondence.md:50`).
  In legacy mode the current `Fields` path stays (`store.rs:668`). Which path the server may call is
  fixed by the configuration at start, not per request.
- **No verification cache in version 1.** One `verify` per request and witness. If a cache is added,
  it is `verify_cached` with the policy identifier in the key (`strict/mod.rs:570-579`, `:614-631`;
  strict-policy.md §8, `:239-252`), and a hit still runs A4 to A7.

### 4.2 Rejections preserve state (R1.5), and quarantine

- Every A-step rejection happens before any store call, so `X' = X` and no signature is computed.
  This is R1.5's argument for `classify` refusals, which never reach the store
  (`r1-pure-witness.md:716-742`; R1.5 is Proved at `S_A` under E1 and S-SQL, `:67`). The extension
  to A1 to A7 is **Argued**; it holds as long as A1 to A7 stay pure (no I/O), which a lexical test
  should pin (§7.3, PF-7).
- An authentication rejection is certain to have had no effect, so it never quarantines. The owner's
  rule: "a rejected transaction does not quarantine when its lack of effect and the integrity of the
  durable state are established" (`.claude/state.json:72` item 2).
- While quarantined, authentication refusals are still sent, as `classify` refusals are today
  (`store.rs:40-42`), because they need no store and carry no signed evidence. A request that passes
  A1 to A7 gets silence at `store.rs:670`. That is decision 15.
- `SigningPermit` is unchanged. M3-AUTH adds no signing path: the witness signs only receipts, from
  the watermark the permit carries (`server.rs:190-201`).

### 4.3 Failure modes (Specified unless stated)

| Failure | Outcome |
|---|---|
| Registry file missing, unreadable, malformed, a duplicate key ID, a duplicate public key across key IDs, or a key that `admit_public_key` rejects | refuse to start, exit before bind with one stderr line, as the D1 pin rules do (`config.rs:227-260`; M2 design §12.2) |
| A pin in `pin_to_key` whose key ID has no registry entry, in authenticated mode | refuse to start |
| Verification provider missing or the build not the approved one | refuse to start (strict-policy.md §7 item 5, `:227-233`); the boundary has no fallback by construction (`strict/mod.rs:45-59`) |
| Any A-step error that is not a clean rejection | a rejection, never an accept (strict-policy.md `:250`) |
| A valid request at a quarantined store | silence (`store.rs:670`), as today |
| Revoked key | `auth_unknown_key` (A2); the row stays (decision 12) |

## 5. Key lifecycle

### 5.1 Two generations

- **Validator key generation `kg`**: one registered Ed25519 public key for one validator key ID.
  `kg` increases on every rotation and is never reused.
- **Witness generation `wg`**: the witness's own enrolment. It is `0` for the unanchored Rust witness,
  which refuses an `anchor_path` (`config.rs:269-271`). It is the anchor generation `g >= 1` for an
  anchored witness, one generation per enrolment and witness key (`advance-anchor-interface.md` at
  `e50d127`, `:79`; "a generation change is a new cell, never an advance", `:108`).

### 5.2 Decided in this design (Specified)

1. The witness holds a registry `key ID -> (public key bytes, kg, status)`, loaded at start, read-only
   for the life of the process.
2. Each public key is admitted once at load with `strict::admit_public_key` (`strict/mod.rs:348-357`).
   A rejection refuses the start. Duplicate key IDs and duplicate public keys across key IDs refuse the
   start (03_M3 §4, line 33).
3. Every request names `kg`, and the witness accepts only the registered one. A request under any
   other generation is refused (`auth_stale_key`), whatever its signature.
4. The verification policy is named at every call (`Policy::Strict1`). The witness has no legacy
   verifier and no fallback.
5. The pin layer stays. `pin_to_key` still binds a connection to a key ID (H7). The registry adds the
   key that must have signed (decision 13).
6. A registry change takes effect only by restarting the witness with the new registry. Rows are never
   rewritten or deleted by a key change.

### 5.3 Left to the owner (see section 8)

- Where the registry comes from: static configuration, a quorum-certified roster, or an in-band
  registration (decision 10). Roster transitions are M4 to M6 work (03_M3 §3, line 29).
- Rotation semantics: the same key ID with `kg + 1`, keeping the row's history, or a new key ID with a
  fresh row (decision 11).
- Revocation semantics (decision 12).
- Registration of a new key: today the seq-0 ADVANCE on all four witnesses (`:2432-2470`). Under
  M3-AUTH it is a signed request like any other, but the key must be in the registry first, so the
  registry update is the registration's authorization.

### 5.4 Rotation and revocation, Argued consequences

- With **the same key ID**, the watermark's history continues across a rotation. A stale copy under
  the old key can no longer write, and the fence still sees one history per key ID.
- With **a new key ID**, the new key starts from an empty row, which is the registration case that the
  fence model's `Fresh` and `STRAY_REG` cover (`WitnessFence.tla:178-183`, `:253-261`), and the old row
  becomes inert.
- The four witnesses' registries are updated by separate restarts, so for a while they disagree. A
  request under `kg + 1` is refused by a witness still at `kg` (and the reverse). Rotating therefore
  costs availability until three witnesses agree, never safety. **Argued.**

## 6. Interaction with TLS

TLS stays a separate layer. It is not routed through the strict boundary (named exclusion,
`boundary-correspondence.md:117-119`; `strict/mod.rs:4-6`; `.claude/state.json:72` item 7).

| Property | TLS 1.3 + pin (today and after M3-AUTH) | Ed25519 request signature (M3-AUTH) |
|---|---|---|
| Who is connected | the holder of a CA-issued certificate whose pin is registered (T1, T2) | – |
| Which row it may name | the pin's key ID (T5) | the registry's key for that key ID (A2) |
| Integrity of the request in transit | per session (T-A3) | end to end, over the exact body bytes |
| What exactly was authorized | nothing beyond "this connection sent these bytes" | the exact target, for one witness and one generation, under one key generation |
| Transferable to a third party | no | yes: anyone with the public key can check it |
| Survives compromise of the TLS key | no | yes, if the signing key is separate (T-A4) |
| Survives compromise of the CA key alone | yes, through the pin (A5) | yes |
| Freshness | per session only | none in itself; the store rule gives it (§3.8) |
| Confidentiality of watermarks | yes | no |
| Revocation | none today (no CRL, `tls.rs:145-147`); removing the pin needs a restart | registry status and `kg` (§5) |
| Availability | none | none |

Neither layer replaces the other. Without TLS, anyone could send signed requests captured elsewhere,
and QUERY answers would be public. Without the signature, the TLS key alone writes rows (§1.2, A2).

## 7. Formal and test plan (for later; nothing here is run)

### 7.1 Model changes (witness fence)

- A sibling module that extends `WitnessFence.tla` without editing it (for example
  `WitnessFenceAuth.tla`, extended to `WitnessAnchor.tla` for generations). New constants:
  - `CHANNEL_ADV`: an injector with a registered TLS identity and no signing key;
  - `AUTH`: FALSE is today's behaviour (the injector delivers any value to any witness); TRUE limits it
    to values a copy sent, kept in a new variable `sentTo[w]`, deliverable at any time, also after
    `Wipe` and `Restore`. This removes the model's delay restriction for injected requests;
  - `ADDR`: whether a request is bound to its witness;
  - `WGEN`: whether it is bound to the witness generation (anchored model only).
- New invariants:
  - `StoredAuthorized`: every honest witness's row is `Nothing` or a value some copy sent to it;
  - `HaltSound`: two honest `conflicting` refusals of one request imply two signed values at one
    sequence number;
  - plus the existing `NoConflict`, `NoConflictBacked` and `SignedBacked` (`WitnessFence.tla:294-299`).
- Controls, failing first:
  1. `AUTH = FALSE` with `CHANNEL_ADV`: `StoredAuthorized` and `HaltSound` must be violated (the model
     can see O14);
  2. `AUTH = TRUE`, `ADDR = FALSE`: replay across witnesses, expected to break the per-witness bound;
  3. `AUTH = TRUE` with `Wipers` and a clone: expected to reproduce the stray-refill residual (§3.8
     case 5), the input to decision 3;
  4. `AUTH = TRUE`, `ADDR = TRUE`, `WGEN = TRUE` in the anchored model: expected to hold.

  All four expectations are **Open** until run. Each run is recorded with its config and TLC result
  through `formal/tlc/run.sh` (CLAUDE.md). A time-limited run is reported as bounded, never as safe.
- Refinement: R1.12 (the code's witness step to the fence's `Deliver`) gains the A-steps as guards.
  The `register.md` rows R3-F.4 and R1-S.7 (`register.md:121`, `:195`) would cite this work.

### 7.2 Oracle and differential tests

- A Python **test oracle** for the request (encoder, strict decoder, frame, the A-step order and its
  reason codes), stdlib only, separate from the pinned runner, which is never edited
  (`.claude/state.json:71` item 2: "the oracle is never modified to pass a differential test").
- A deterministic corpus derived from the oracle, with these families: valid; wrong key; key of
  another key ID; body `k` different from the bound key ID; wrong `w`; wrong `wg`; stale `kg`; revoked
  key; wrong domain; wrong type tag or version; each non-canonical body form (whitespace, key order,
  duplicate keys, float, boolean, out-of-range integer, extra key, missing key, non-ASCII byte);
  malformed hex; the strict corpus's signature families carried in a typed frame (torsion and
  mixed-order `R`, `S >= L`, identity key at registry load); an exact replay (replay receipt); a replay
  to another witness (`auth_wrong_witness`); `"v": 2` to an authenticated witness; `"v": 4` to the
  pinned reference and to the current Rust witness (`unsupported_protocol`).
- End to end through the M2 rig (`verification/witness_m2/`): for every rejection, the outcome code
  and the store's logical state, unchanged (the logical hash the crash suite already compares).
- Three-way where it applies: oracle, Rust witness and, for the `"v": 2` and legacy-witness rows,
  the pinned reference.

### 7.3 Planted faults (each caught by its intended test, at its intended check)

| # | Fault | Caught by |
|---|---|---|
| PF-1 | signature check skipped | `auth_bad_signature` corpus rows |
| PF-2 | witness-id check skipped | the cross-witness replay row |
| PF-3 | witness-generation check skipped | the wrong-`wg` row (anchored oracle) |
| PF-4 | key-generation check skipped | the stale-`kg` row |
| PF-5 | body `k` not compared with the bound key ID | the other-key-ID row |
| PF-6 | decode without re-encode equality | the non-canonical body rows |
| PF-7 | store before verify (or any store call in A1 to A7) | the state-unchanged check on a bad signature; a lexical purity test |
| PF-8 | authenticated mode accepts `"v": 2` | the downgrade row |
| PF-9 | registry admission skipped | the identity-key and torsion-key registry tests |
| PF-10 | duplicate public key accepted in the registry | the registry duplicate test |
| PF-11 | revoked key accepted | the revoked row |
| PF-12 | domain taken from the request | the wrong-domain row |
| PF-13 | a cache key without the policy identifier (if a cache exists) | the cache-binding test, as M3's `strict_cache_policy` fault |
| PF-14 | client falls back to `"v": 2` | a client test (M4) |
| PF-15 | `begin_advance` reachable with unverified fields in authenticated mode | the type boundary plus a lexical no-bypass test |

Each check line carries a unique `guard:auth_*` marker, pinned by a test, as the M2.1 markers are
(M2 design §12.5, `:1009-1036`).

### 7.4 Regression

With authenticated mode off, the M1, M2 and M2.1 suites (`verification/test_witness_m2*.py`, the
kernel tests) pass unchanged on the same tree, with nothing re-pinned or re-recorded
(strict-policy.md §7 item 2, `:217-219`).

### 7.5 Failing-first order

1. The owner rules on at least decisions 1 to 7.
2. The model extension: control 1 must fail before any `AUTH = TRUE` run is recorded.
3. The oracle and corpus, with the oracle's own planted controls.
4. **The runtime specification, separately reviewed.** This is the owner's gate: no runtime work before
   it (`.claude/state.json:71` item 2). Whether steps 2 and 3 count as design (allowed in parallel) or
   as runtime work is the owner's call. This document assumes design.
5. RED tests against the current witness, recorded in the commit message: registry-admission tests;
   end-to-end tests expecting receipts for valid `"v": 4` requests and the A-step refusals (today every
   `"v": 4` request gets `unsupported_protocol`, `handler.rs:126-128`); the state-unchanged tests.
6. The implementation in the witness.
7. The planted faults (§7.3).
8. The differential run (§7.2) and the regression (§7.4).
9. The client side, in M4 (`sig-key` kinds, per-endpoint mode).

## 8. Open decisions for the owner

None is decided here. Each recommendation is a proposal.

1. **Which key signs requests.**
   - Options: (a) the validator's vote key, in a typed kind of `sig-key`; (b) a separate
     witness-access key.
   - Recommendation: **(a)**. O14's criterion says "the validator key as in rev 3"
     (`woven-maths-current.md:1581`), and M4 decision 20 recommends a typed `sig-key`
     (`architecture-preparation.md:522-526`). Anyone holding the vote key can already equivocate
     (§2.3), so tying row authority to it adds no new key whose loss matters. Option (b) adds a key
     whose theft alone moves rows.
2. **Addressing.**
   - Options: (a) one signature per witness, with `w` in the body; (b) one signature over a digest of
     the witness set; (c) none.
   - Recommendation: **(a)**. A replay then reaches only the witness it was meant for (§3.8). The cost
     is four signatures per request instead of one.
3. **Freshness.**
   - Options: (a) none beyond the store rule plus `w`, `wg` and `kg` (§3.8); (b) a witness-issued nonce
     per request (one more round trip per ADVANCE, like `SEED_CHALLENGE`, `:1976-1983`); (c) a witness
     incarnation value that changes whenever the database is created, learnt through QUERY (closes the
     wipe case, not the exact-restore case); (d) a client nonce with a replay cache at the witness (a
     cache lost with the database protects nothing in case 5); (e) a time window (needs shared clocks,
     which the project avoids: change 37 runs each process on its own `CLOCK_BOOTTIME` or
     `time.monotonic()` clock, `:479-499`).
   - Recommendation: **(a)**, and accept the unanchored wipe residual as part of O5's existing residual,
     which anchoring addresses. Choose (b) if the residual is judged unacceptable before anchoring
     lands.
4. **How the body travels.**
   - Options: (a) the exact body bytes in `body_hex`; (b) plain JSON fields that the witness re-encodes
     before verifying.
   - Recommendation: **(a)**. Nothing is reconstructed or normalized before verification. Option (b) is
     how receipts are checked (`:1775-1801`) and needs an injectivity argument for every field type.
5. **Body encoding.**
   - Options: (a) sorted compact canonical JSON with re-encode equality (§3.3); (b) a binary
     length-prefixed layout.
   - Recommendation: **(a)**. The encoder exists in Rust and Python with byte parity for receipts.
6. **Version signalling.**
   - Options: (a) `"op": "ADVANCE", "v": 4`; (b) a new op name.
   - Recommendation: **(a)**. Legacy witnesses refuse it with `unsupported_protocol`, and `3` is taken by
     anchored receipts.
7. **Migration.**
   - Options: (a) a per-witness authenticated-mode flag and a per-endpoint client mode, never
     negotiated, with mixed sets allowed in research; (b) a flag day.
   - Recommendation: **(a)**, with all four witnesses in authenticated mode as a requirement before
     any production consideration.
8. **Receipts.**
   - Options: (a) unchanged protocol-2 and -3 receipts; (b) a new receipt version that binds the
     request digest.
   - Recommendation: **(a)** for M3-AUTH. Option (b) is a receipt format change for M4 to M6.
9. **Evidence retention.**
   - Options: (a) the witness stores each accepted signed request; (b) it does not.
   - Recommendation: **(b)** for the first runtime: (a) changes the durable state, the crash cuts and
     R1. Revisit with O6, because stored pairs of signed requests are transferable proof of a duplicate
     signer.
10. **Registry source.**
    - Options: (a) static witness configuration, installed by the operator; (b) a quorum-certified
      roster document; (c) in-band registration.
    - Recommendation: **(a)** now, with fail-closed admission at start (§5.2), and (b) when M4 to M6
      define roster transitions. The deployment domain for the frame comes from the same configuration.
11. **Rotation.**
    - Options: (a) the same key ID with `kg + 1`, the row kept; (b) a new key ID with a fresh row.
    - Recommendation: **(a)**: one history per key ID, and a stale copy under the old key cannot write
      (§5.4).
12. **Revocation.**
    - Options: (a) refuse ADVANCE, keep the row, answer QUERY; (b) refuse every operation for the key;
      (c) delete the row.
    - Recommendation: **(a)**. Option (c) creates the empty-row case of §3.8.
13. **The pin layer.**
    - Options: (a) keep `pin_to_key` and H7 alongside the signature; (b) drop the pins and keep only
      the CA and the signature.
    - Recommendation: **(a)**: defence in depth; the CA alone then never suffices (A5).
14. **Refusal codes.**
    - Options: (a) one code (rev 3's `unauthenticated`); (b) the fixed set of §4.1.
    - Recommendation: **(b)**. Verification is public, so the codes reveal nothing secret, and they
      fit the client's refusal grammar `[a-z_]{1,64}` (`:2031-2033`).
15. **Authentication refusals while quarantined.**
    - Options: (a) sent, as `classify` refusals are (`store.rs:40-42`); (b) silence.
    - Recommendation: **(a)**: no store access and no signed evidence.
16. **Scope of authenticated operations.**
    - Options: (a) ADVANCE only, which includes the seq-0 registration and the start-up repair; (b)
      also QUERY; (c) also `SEED` (anchored reference only, `:1984-1985`).
    - Recommendation: **(a)**. QUERY changes nothing. `SEED` belongs with the anchored work (O5), and
      the Rust witness answers it `unknown_op` (`server.rs:166`).
17. **Separate TLS identities.**
    - Options: (a) one node certificate for the peer mesh and the witness client, as today
      (`:3577`, `:3612-3619`); (b) separate certificates and pins.
    - Recommendation: **(b)**. A compromise of the mesh key should not reach witness access. This is
      independent of M3-AUTH, and M3-AUTH makes it less urgent.

**Count: 17 open decisions.**

## 9. Non-goals

- **O5.1** (pending-operation recovery): research only, runtime HOLD (`.claude/state.json:71`, last
  sentence; `:72` item 10). Nothing here assumes it.
- **L1 runtime**: HOLD (`.claude/state.json:72` item 6).
- **Production**: NO-GO.
- Anchoring and OD-14 (AdvanceAnchor's hardware), key custody hardware, roster transitions (M4 to M6),
  receipt format changes, QUERY or `SEED` authentication, TLS changes, M4's signer runtime, other call
  sites of O12, and constant-time behaviour.

## 10. Label summary

| Claim | Label |
|---|---|
| Today the witness authorizes an ADVANCE by TLS client certificate, pin and pin-to-key binding, and trusts every field after that | read from the code, with file:line (§1.1) |
| An unauthenticated network attacker cannot get an ADVANCE accepted | **Argued** (§1.3), under T-A3 |
| A holder of a validator's TLS key can poison that validator's rows and trigger a false duplicate-signer halt | **Argued** (§1.2), from the store rule and the client's halt rule |
| The fence model and R3-FENCE assume request origin authentication | **Argued** (§1.4) |
| The message design, verification order, lifecycle rules and failure modes | **Specified** (proposals until the runtime specification is reviewed) |
| G1 to G4 follow from the design | **Argued** |
| Domain separation from votes, proposals and other typed messages | **Argued** |
| The store rule gives freshness except for an empty row | **Argued** (§3.8) |
| The model controls of §7.1 behave as expected | **Open** |
| O14 | **Open**: this is a design, not an implementation |

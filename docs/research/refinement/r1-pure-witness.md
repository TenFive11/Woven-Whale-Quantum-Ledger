# R1: the pure witness transition, an abstract specification and two refinements

Research work package R1 (owner-authorised 2026-11-29). Written 2026-11-29. No code, test or
kernel file is changed by this work. R1b (2026-11-29, §8) adds an executable `S_A` and a test in
`verification/refinement/`; it changes no implementation file. **R1c** (2026-11-29,
`r1c-quarantined-store.md`) adds a layer `S_Q` over `S_A` for the merged store at `0e7d408`
(health, quarantine, the marker, process events), restates R1.5 and R1.6a there, and adds the
executable `s_q.py` with its tests. This document's own statements and pins are unchanged.

**Register (2026-11-30).** Every R1, R2 and R3 obligation, with its current label, is tracked in
[`register.md`](register.md). Where that register's label differs from this document's (it
labels written proofs Argued, pending the owner's promotion rule), the register says so.

**Pins.**
- Python reference: `verification/run_p5_multiheight_testnet.py`, sha256
  `7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d` (checked when this was
  written). Line numbers below are for that file.
- Rust: the tree at `2f4f9db` (M2 T7). `kernel/woven-kernel/src/` (milestone 1, the pure kernel)
  and `kernel/woven-witness/src/` (milestone 2, the server and store that call it).
  **This pin predates the T9 durability change** (the durability-uncertain flag `u` and the
  directory-sync barrier `B` in `store.rs`), and the store line numbers below are those of
  `2f4f9db`, not of the merged tree. §3.6 states what that means for R1.6a (final review m6).
- Sources: `docs/research/woven-maths-current.md` §2, §5.1 to §5.4 and §5.12;
  `docs/superpowers/specs/2026-11-28-rust-kernel-design.md` §5 and §8 (D1, D2);
  `docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md` §4 and §5 (invariant R).

**The theorem R1 aims at.** Under the assumptions of §5 (input domain, cryptography,
configuration, environment), the unanchored witness transition of the Rust kernel and that of
the pinned Python reference each **refine** one abstract transition `S_A`. Both preserve
monotonicity of the watermark, exact replay, rejection stability, identity isolation and the
observable outcomes.

**Who is the authority.** `S_A` is defined here on abstract values: JSON values, code-point
strings, integers and the RFC 8032 signing function. It is not defined as "what Python does".
Python and Rust are both implementations of it. If either one disagrees with `S_A` on some input
class, that is a finding, even when the two agree with each other. Where `S_A` keeps a
behaviour that came from Python (§1.8), it says so and names the choice.

**Principle (owner ruling, 2026-11-29; binding).** Reproduce the protocol's semantics and
security guarantees, not incidental defects of the reference, unless compatibility depends on
them. The mathematical specification is the final authority. Observations are layered (§1.9):
- the refinement obligations are over `O_semantic`;
- an `O_transport` difference is permitted only as a documented row of the M2 design's §4.4.

**Revision 1 (2026-11-29).** This revision answers the adversarial review
`.superpowers/sdd/2026-11-29-rust-witness-m2/r1-review.md`: 0 Critical, 3 Important, 11 Minor,
and one downgrade. The changes:
- **I1.** The parity counts are relabelled as Python⇄Rust agreement on R-M1. They are not
  evidence against `S_A` (§3.2, §3.7).
- **I2.** The receipt-uniqueness invariant now covers every receipt, QUERY included: I2″ in §4.
- **I3.** R1.6 is split into R1.6a (Proved) and R1.6b (Argued).
- **Minor items.** Each is answered where it applies, marked "(review m*n*)".
- **The owner's layering of observations** is added in §1.9. That section also states the H2
  property formally.
- **The empty-digest client invariant** (CI-0) is in §7.

Status labels are those of `woven-maths-current.md`: **Proved** (a complete written argument,
here under the stated assumptions), **Model-checked**, **Measured**, **Argued** (a written
argument, tested, but neither proved in full nor model-checked) and **Open**.

---

## 0. Status table

| # | Obligation | Status | Evidence |
|---|---|---|---|
| R1.1 | Initial state | **Proved** for an empty database. **Argued** for an existing one: it rests on assumption D3, that only the witness has written the rows | §3.1. Python `open_witness_db` 1325–1337 and schema 1266–1278. Rust `Store::open` store.rs 274–292. M1: `prior = None` |
| R1.2 | Input decoding and domain (framing, UTF-8, `json.loads` quirks, the D2 depth band) | **Argued and Measured against `S_A` (8,209 vectors, R-M1 only; §8).** 32,354 steps; S_A decodes every frame with its own reader; 32,352 in the domain and 0 disagreements, 2 out of the domain (D1), where Rust's exclusion equals `S_A`'s `deep` on every step. Rust is read against `Dec`; Python, against CPython's documented behaviour. The measurement covers R-M1 with fixed 4096-byte chunks, not R-M2's TLS framing (R1.2a under TLS stays Argued), and only the inputs these vectors reach. Separately, **Measured (P⇄R agreement, R-M1 only):** 228,734 compared steps, 0 disagreements. That supports the corollary (`β_P = β_R`), not refinement. Each implementation's read loop meets §1.3 by reading. That the two see the same chunk sequence under TLS is an assumption (D2, E6), needed only for the corollary, with evidence from the M2 F-series | §3.2. `probes/kernel-m1/`. M2 design §4.2 and §8.2 |
| R1.3 | Authorisation (the pin guard, the key binding, D1) | **Argued.** The key-binding guard is **Proved** given C1 (the D1 lemma); that `str(key_id)` raises nothing is **Measured**. The pin guard is Argued and rests on C3, C6 and A-SHA | §3.3 |
| R1.4 | Transition correspondence (protocol check, `storable`, the store rule) | **Argued.** The store-rule lemma is **Proved** on abstract values. The step through SQLite rests on assumption S-SQL | §3.4 |
| R1.5 | A rejection preserves state | **Proved**, under E1 and S-SQL | §3.5 |
| R1.6a | An exact replay leaves state unchanged and, within one implementation, repeats the identical bytes | **Proved**, under E1, S-SQL, S-TX, A-Ed's determinism and the exact-type premise of G5.2, for the pure transition (Rust pinned at `2f4f9db`). For the merged store at `0e7d408`, see R1c's R1.6a-Q: **Proved** at `S_Q` (a replay never changes state and emits exactly `receipt(k, v)` or no signed evidence; the receipt iff the store is healthy, its transaction is closed, no fault is met and `BEGIN`, the `SELECT` and the first `ROLLBACK` succeed, R1c §4.9 (iii); with the restart premise for R-abs) and **Argued** at the code | §3.6; R1c §4.9 |
| R1.6b | The repeated receipt equals `S_A`'s `receipt(k, v)` | **Argued.** It rests on R1.7's encoder lemma | §3.6 |
| R1.7 | Observation correspondence over `O_semantic` (signed evidence: canonical JSON, `ensure_ascii`, Ed25519; and the decision lines) | **Argued and Measured against `S_A` (8,209 vectors; §8).** Python and R-M1 equal `S_A`'s decision, post-state, `B`, `σ` and `L` on 23,560 steps; Python alone equals it on 8,792 PING and QUERY steps, which R-M1 does not project (§2.2). `S_A`'s `E`, `B`, `L` and RFC 8032 signer are its own, and every receipt signature (36,848 checks) verifies on `S_A`'s `B` under the witness key. A-Ed stays an assumption beyond these inputs. Separately, **Measured (P⇄R agreement, R-M1 only):** byte-equal on every compared receipt, and three Ed25519 backends identical. `O_transport` differences are permitted only as M2 §4.4 rows (§1.9) | §3.7 |
| R1.8 | Integer domain and overflow (the storable bound `< 2^63` against `i64`) | **Proved** | §3.8 |
| R1.9 | Durable transaction (invariant R at the storage level) | **Open**, deferred to R2 | M2 store tests and barriers (§3.9) |
| R1.10 | Crash and restart, including cross-language restart | **Open**, deferred to R2 | M2 §7, §8.4, §8.5 (gates 7, 8) |
| R1.11 | Concurrency (serialisability of overlapping connections) | **Open**, deferred to R3 | M2 §8.6 (gate 9) |
| R1.12 | Fence composition (`S_A` under the 3-of-4 argument and `WitnessFence.tla`) | **Open**, deferred to R3 | §5.3, §5.9; open item O1 |
| I1–I5, I2″ | Invariants at the level of `S_A`. I2″ is one signed tuple per `(k, h, s)` over **all** receipts with a body in `V`, QUERY receipts included | **Proved** from `T_A` (§4). They carry to the implementations through R1.1–R1.8, so **Argued** there | §4 |
| H2 | An unauthorised connection changes nothing and gets no receipt | **Proved** at `S_A`. **Argued** for both implementations | §1.9 |
| Theorem R1 | Conjunction of R1.1–R1.8, over `O_semantic` | **Argued.** The weakest links are R1.2 (the decoder) and R1.7 (encoders and signature): argued by reading, and since R1b Measured against `S_A` on R-M1 and the reference (§8), not proved | §2.4 |

**Findings** (an implementation that disagrees with `S_A` inside the domain): **none.** Before
R1b this rested on reading alone. R1b's measurement against an executable `S_A` (§8) found none on
32,352 in-domain steps, and `S_A` was not adjusted to fit either implementation. §7
states the client invariant CI-0 and two notes; §1.7 lists the corrections to the existing text.

---

## 1. The three systems

`S_i = (X_i, I_i, T_i, O_i)`, for `i ∈ {A, P, R}`: state space, inputs, transition and
observations. `P` is the Python reference. `R` is the Rust implementation, in two layers: R-M1,
the pure kernel function `advance`; and R-M2, the witness server that runs the kernel's
`classify`, `store_rule` and `receipt` around a SQLite store.

### 1.1 Abstract values

- **Code points.** `𝒰 = {0, …, 0x10FFFF}`, surrogates `0xD800–0xDFFF` included. A string is a
  finite sequence over `𝒰`. Strings are equal iff they are equal as sequences: no normalisation.
- **JSON values `𝒥`.**
  - `null`;
  - `bool b`;
  - `int n` with `n ∈ ℤ`;
  - `float x`, with `x` a binary64 value (NaN and ±∞ included);
  - `str u` with `u ∈ 𝒰*`;
  - `arr [j₁ … jₙ]`;
  - `obj m`, with `m` a finite map from `𝒰*` to `𝒥`.

  `bool` and `int` are disjoint, so in `S_A` "an integer" never includes a boolean. For an
  object `J` and a name `n`, `J.n` is `m(n)`, or `absent`.
- **Key IDs.** `KeyId` is the set of conforming key IDs: strings fully matching
  `[A-Za-z][A-Za-z0-9_.-]{0,63}`, other than `True`, `False`, `None`, `nan` and `inf`
  (`key_id_conforms`, keyid.rs 3–12).
- **Watermarks.**
  `V = H × S × Rd × Rd × LV × Dg`, with:
  - `H = S = {0, …, 2^63 − 1}`;
  - `Rd = {−1, …, 2^63 − 1}`;
  - `LV`: the strings with no surrogate code point and `1 ≤ |utf8(u)| ≤ 4096`;
  - `Dg`: the strings of exactly 64 code points from `0-9a-f`.

  For `v ∈ V` the fields are written `v.h, v.s, v.mr, v.lr, v.lv, v.d`.
- **The "nothing" tuple.** `N₀ = (0, 0, −1, −1, "Nil", "")`. It is **not** in `V`, because
  `"" ∉ Dg`. Only QUERY's answer for an absent key uses it.

### 1.2 Configuration, state, input, observation of `S_A`

- **Configuration** `κ = (W, s, Π)`:
  - `W ∈ 𝒰*`, the witness ID;
  - `s ∈ {0,1}^256`, the Ed25519 seed;
  - `Π : Pins ⇀ KeyId`, the pin map. The values of `Π` conform (assumption C1).

  The configuration is fixed for a run.
- **State** `X_A = (KeyId → V ∪ {⊥})`. The initial state is `X₀ = λk.⊥`.
- **Input** `ι = (k, f)`:
  - `k ∈ KeyId ∪ {⊥}` is the bound key: `Π(pin)` of the client's leaf certificate, and `⊥`
    when the pin is unknown;
  - `f ∈ Bytes` is the **frame**, the request bytes that the read rule of §1.3 delivers.
- **Observations** `O_A`:
  - `⊘`, silence: the connection closes and the application sends nothing;
  - `unauth`, the line `U = {"ok":false,"error":"unauthorized_client_pin"}\n` (compact,
    sent before any read);
  - `ping`, the line `P = {"ok": true, "witness_id": E(W), "tls": "TLSv1.3"}\n`;
  - `refusal(e)`, the line `{"ok": false, "error": "e"}\n`, with `e` one of
    `cross_validator_spoof_refused`, `unsupported_protocol`, `bad_request`,
    `monotonic_regression`, `conflicting_equal_sequence_advance` or `unknown_op`;
  - `receipt(k, u)` for `u ∈ V ∪ {N₀}`, the triple `(B(k,u), σ(k,u), L(k,u))` of §1.5. On the
    wire only `L` is sent; it contains the hex of `σ`, and `B` is a function of `L`'s fields
    (`receipt_signed_body`, Python 1775–1785).

### 1.3 The frame and the decoder `Dec`

**The frame** (it corrects §5.12's read rule `R(x)`, which is the special case of fixed
4096-byte reads). The transport delivers chunks `c₁, c₂, …`, each non-empty and at most 4096
bytes, then EOF.

- Start with `b₀ = ε` and set `bᵢ = bᵢ₋₁ · cᵢ`.
- The frame is the first `bᵢ` that ends in `\n`, or has `|bᵢ| ≥ 65,536`, or is followed by EOF.
- Under M1's vectors the chunks are consecutive 4096-byte slices of the stream. Under TLS a chunk
  is `min(4096, what is left of the current record)` (M2 design §4.2, measured).
- So a newline is a boundary only at the end of a chunk, and a frame can be up to
  `65,535 + 4,096` bytes long.
- A read timeout (2 s for each logical `recv`) gives `⊘` and produces no frame.

The frame depends on segmentation. `S_A` therefore takes the frame as its input, and the framing
correspondence is its own sub-obligation (R1.2a).

**`Dec : Bytes → 𝒥 ∪ {err, deep}`**, the abstract decoder. These rules are written to match the
current protocol. §1.8 lists the ones that are inherited choices.

1. If `f` is not well-formed UTF-8, the result is `err`. Otherwise let `t = utf8⁻¹(f)`, a
   sequence of code points with no surrogates.
2. `t` is scanned from left to right by the grammar below. Three things end the scan:
   - **deep**: the scan opens a container while 1,000 containers are already open (scan depth
     `σ(f) > 1000`, root container = 1), before any other error;
   - **err**: the scan meets text outside the grammar, an integer token with more than 4,300
     digits (the sign not counted), or anything but whitespace after the top-level value;
   - otherwise, the value.
3. **The grammar.** It is RFC 8259 JSON text with these refinements:
   - **whitespace** is exactly U+0020, U+0009, U+000A and U+000D. A leading U+FEFF is not
     whitespace, so a BOM is `err`;
   - **literals**: `null`, `true` and `false`, and also `NaN`, `Infinity` and `-Infinity`, which
     are floats;
   - **number**: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`. It is an `int` iff it has no
     fraction and no exponent, and the int is the exact integer (`-0` is `int 0`). Otherwise it is
     a `float`, the round-to-nearest-even binary64 of the decimal, where overflow gives ±∞;
   - **string**:
     - a raw code point is allowed iff it is at least U+0020; U+007F and non-ASCII are allowed;
     - a raw U+0000 to U+001F is `err`;
     - the escapes are `\" \\ \/ \b \f \n \r \t` and `\uXXXX`, with hex digits in either case;
     - `\uHHHH` with `HHHH` in D800–DBFF, immediately followed by `\uLLLL` with `LLLL` in
       DC00–DFFF, denotes the combined code point;
     - every other `\uXXXX` denotes the code point `XXXX`, so lone surrogates are kept;
     - any other escape is `err`;
   - **object**: names are strings. A duplicate name keeps its **last** value.

### 1.4 `T_A`: the guarded equations

The guards are tried in order and the first that holds applies. `X' = X` unless a line says
otherwise. `J = Dec(f)`.

**Notation.** `J.op = "PING"` means `J.op` is the string `PING`. `ρ(J)` is
`(J.height, J.seq, J.max_round, J.lock_round, J.lock_val, J.op_digest)`.

**The domain.** `dom(T_A) = {(X, (k, f)) : k = ⊥ or Dec(f) ≠ deep}`. This is decision D2: above
depth 1,000, `S_A` is not defined (§1.8, item 1).

| Guard | Condition | Result |
|---|---|---|
| G0 | `k = ⊥` | `unauth` (the frame is never read) |
| G1 | `f = ε` | `⊘` |
| G2 | `J = err`, or `J` is not an `obj` | `⊘` |
| G3 | `J.op = "PING"` | `ping` (before the key binding) |
| G4 | `J.key_id` is not the string `k` (absent, another type, or another string) | `refusal(cross_validator_spoof_refused)` |
| G5 | `J.op = "ADVANCE"` | the three sub-guards below |
| G5.1 | `¬Proto2(J)`: `J.v` is neither `int 2` nor a `float` equal to `2.0` | `refusal(unsupported_protocol)` |
| G5.2 | `¬Storable(J)`: some field of `ρ(J)` lies outside its set in `V` (§1.1), or is missing, or has another type | `refusal(bad_request)` |
| G5.3 | `r = ρ(J) ∈ V` and `v = X(k)` | the store rule below |
| W1 | `v = ⊥` | `X' = X[k ↦ r]`; `receipt(k, r)` |
| N1 | `r.h < v.h ∨ r.s < v.s` | `refusal(monotonic_regression)` |
| P1 | `(r.h, r.s) = (v.h, v.s) ∧ r = v` | `receipt(k, v)`; `X' = X` |
| N2 | `(r.h, r.s) = (v.h, v.s) ∧ r ≠ v` | `refusal(conflicting_equal_sequence_advance)` |
| W2 | otherwise, that is, `r.h ≥ v.h ∧ r.s ≥ v.s ∧ (r.h, r.s) ≠ (v.h, v.s)` | `X' = X[k ↦ r]`; `receipt(k, r)`. The rounds and the lock may go down |
| G6 | `J.op = "QUERY"` (any `nonce`) | `receipt(k, X(k))`, or `receipt(k, N₀)` if `X(k) = ⊥`; `X' = X` |
| G7 | otherwise (`SEED`, `SEED_CHALLENGE`, any other string, a non-string or missing `op`) | `refusal(unknown_op)` |

**Proto2(J)** holds iff `J.v = int 2` or `J.v = float x` with `x = 2.0`. So `true`, `"2"`,
`2.5`, NaN and `absent` all fail it.

### 1.5 The encoders and the receipt

**`E`, the JSON writer** with `ensure_ascii`. Integers are written in shortest decimal, with `-`
for a negative number. `true` and `false` are literal. A string `u` is written as `"` + `esc(c)`
for each `c ∈ u` + `"`, where `esc` is:
- `\"` for U+0022 and `\\` for U+005C;
- `\n`, `\r`, `\t`, `\b` and `\f` for U+000A, U+000D, U+0009, U+0008 and U+000C;
- `c` itself for any other `c` in U+0020 to U+007E;
- `\uxxxx`, four lower-case hex digits, for any other `c ≤ 0xFFFF`, surrogates included;
- for `c > 0xFFFF`, the pair `\uhhhh\ullll` with `hhhh = D800 + ((c − 0x10000) >> 10)` and
  `llll = DC00 + ((c − 0x10000) & 0x3FF)`.

**The signed body.** For `u ∈ V ∪ {N₀}`, `B(k, u)` is the compact object with sorted keys and
no spaces:

```
{"d":E(u.d),"h":E(u.h),"k":E(k),"lr":E(u.lr),"lv":E(u.lv),"mr":E(u.mr),"seq":E(u.s),"v":2,"w":E(W)}
```

**The signature.** `σ(k, u) = Ed25519.Sign_s(B(k, u))`, PureEd25519 of RFC 8032 §5.1.6. It is
a deterministic function of `(s, B)` (assumption A-Ed).

**The response line.** `L(k, u)` is

```
{"ok": true, "v": 2, "witness_id": E(W), "key_id": E(k), "height": E(u.h), "max_seq": E(u.s),
 "max_round": E(u.mr), "lock_round": E(u.lr), "lock_val": E(u.lv), "op_digest": E(u.d),
 "sig_hex": "<σ as 128 lower-case hex digits>"}\n
```

It is one line, in insertion order, with separators `", "` and `": "`.

### 1.6 The implementations

**`S_P`, the Python reference.**
- **State `X_P`:**
  - the rows of table `watermarks` in the witness database (schema 1266–1278);
  - transient state: the connection, `db_lock`, and whether a transaction is open.

  Between steps the state is **quiescent**: no transaction is open and `db_lock` is free.
  `Inv_P`: every row has INTEGER ×4 and TEXT ×2 storage classes, and its values form a tuple
  in `V`.
- **Inputs:**
  - the pin from the TLS handshake (1930–1937), looked up in `pin_to_key`; `None` stands for `⊥`;
  - the frame from the read loop (1938–1943).
- **Transition `T_P`:** `Handler.handle` (1923–2005), with `anchor is None` (1860).
  - The ADVANCE branch: `witness_request_storable` (1344–1357), `witness_store_advance`
    (1360–1396), and `sign_receipt` (1878–1879), which calls `sign_witness_receipt`'s
    protocol-2 branch (1753–1760).
  - `canonical_json` (940–945) and `ed25519_sign_any` (790–792).
- **Observations `O_P`:** the bytes passed to `ssock.sendall` (1936, 1998), or none.

**`S_R`, the Rust implementation.**
- **R-M1** (`kernel/woven-kernel`):
  - state: `prior : Option<Watermark>` for the bound key (advance.rs 13–20). The harness keeps
    one prior per vector;
  - configuration: `WitnessConfig::new` (advance.rs 53–58), which refuses a non-conforming key;
  - transition: `advance` (advance.rs 82–94), the composition of `read_request` (advance.rs
    67–73), `classify` (handler.rs 105–141), `store_rule` (handler.rs 144–150) and `receipt`
    (handler.rs 165–202);
  - PING and QUERY are `OutOfScope` in M1;
  - observations: the `Step` record (`outcome`, `signed_body`, `signature`, `response_line`).
- **R-M2** (`kernel/woven-witness`):
  - state: the rows of the same table in the Rust store's database (store.rs 31–39), with the
    same quiescence condition;
  - transition: `handle` (server.rs 143–183), using `read_frame` (framing.rs 25–34), the kernel's
    `classify`, `ping_line` (handler.rs 226–235), `query_receipt` (handler.rs 211–214) and
    `Store::begin_advance` and `PendingCommit::commit` (store.rs 312–354, 171–179);
  - observations: the bytes passed to `send_all`.

For ADVANCE, R-M2 computes the same function as R-M1 with the database in place of `prior`
(store.rs 321 calls `store_rule` on the row it has just read).

### 1.7 Corrections to the existing text

- **K1 (§5.12, D2).** §5.12 defines the depth `δ(J)` on the parsed value. The kernel's cap acts
  on the **scan**: `loads` returns `DepthCap` when it opens the 1,001st nested container before
  any syntax error (pyjson.rs 271–273, 284–286), whether or not the rest would parse.
  - `S_A` therefore uses the scan depth `σ(f)`.
  - `δ(J) = σ(f)` whenever `f` parses, so the two differ only on inputs that do not parse. The
    check comes before the empty-container test, so `[]` at depth 1,001 is also `deep`.
  - The parity comparator checks exclusions with a bracket count over the whole buffer
    (`vectors.py` 110–129). That count is not `σ`. It can over-count, through brackets after a
    syntax error, and it can under-count, because stray closers drive it down (review m9).
  - It is still sound in the direction it is used: a real exclusion has an error-free prefix
    with more than 1,000 opens and no closers among them, so its count exceeds 1,000.
    `compare.py` 98–101 records the over-count case.
- **K2 (§5.12, read rule).** `R(x)` is the fixed-chunk special case. §1.3 gives the frame for any
  chunk sequence.
- **K3 (§5.12, dispatch).** §5.12 treats PING and QUERY as `out_of_scope` and leaves out the pin
  guard. `S_A` defines all three (G0, G3, G6), because R-M2 implements them (server.rs 146, 153,
  156–159).
- **K4 (§5.12, receipt).** "For the watermark `u` that a write or replay leaves": on a replay, the
  reference signs the **request's** fields (1969), and the kernel signs the **stored** row
  (advance.rs 91; store.rs 324). They are equal by the replay guard. This is obligation R1.6a/b, not
  a definition.
- **K5 (§5.1).** "Highest round" (`mr`, stored as `max_round`) is not a witness invariant. The
  witness stores whatever round the accepted request carries, and W2 lets it go down (Python
  1387–1391; handler.rs 153–162). The name states the signer's intent. Only `(h, s)` is
  monotone (I1).
- **K6 (§5.2).** "A request is stored iff …, and if `(h, seq)` is equal, the whole tuple is
  equal." It should read **accepted** (answered with a receipt). An equal tuple is not stored:
  the transaction is rolled back (1384) and nothing is written.
- **K7 (the owner's draft).** The draft wrote the watermark order as `⪰_lex`. That is wrong: the
  order is **componentwise**, `h' ≥ h ∧ s' ≥ s` (I1). Change 20 replaced the height-first
  lexicographic comparison as a defect (comment at 1375–1376): under `⪰_lex`, `(h + 1, s − 5)`
  would be accepted after `(h, s)`, and it is refused.

### 1.8 Choices `S_A` inherits (candidates for a protocol decision, not findings)

`S_A` keeps these because both implementations and the deployed clients rely on them today.
Each could be tightened by a protocol decision, with failing-first evidence:

1. **Depth.** `S_A` is undefined above depth 1,000 (D2). Once a release limit is chosen, `S_A`
   becomes total there, and the reference, which parses to about 10,000 levels, will **not
   refine** it in the band between the two limits. That would then be a recorded divergence
   (M2 design §4.4).
2. **`v`.** A float equal to 2.0 passes `Proto2`.
3. **Floats.** `NaN`, `Infinity` and `-Infinity` decode as floats.
4. **Lone surrogates** in strings decode. They are refused later, in `lv`, `op_digest` and
   `key_id`.
5. **Duplicate names**: the last value wins.
6. **Integers** with more than 4,300 digits are `err` (silence), not `bad_request`.
7. **Frame boundaries** follow chunk ends (§1.3).
8. **Silence, not `bad_request`,** for invalid UTF-8, a parse error or a non-object (G1, G2)
   (review m5).
9. **QUERY on an absent key** signs `N₀`, whose digest is empty (G6). The signed body does not
   bind the operation, so the separation from ADVANCE receipts rests on `""` being unstorable
   (I2″, CI-0).
10. **QUERY ignores `nonce`** when unanchored (G6).
11. **PING is answered before the key binding** (G3), so a pinned client with any key can get the
    witness ID.
12. **Timeouts.** The 2 s deadline is per logical `recv`, not per connection (§1.3; M2 §4.2,
    quirk 4).
13. **`unknown_op` for a non-string or missing `op`** (G7), after the key binding.

**Which of these are semantics.** Under the owner's principle, the items that compatibility
depends on are:
- items 1 to 6, 8, 10 and 13, because they decide what is refused and what is accepted;
- items 9 and 11, because clients read them.

Item 7, frame boundaries, and item 12, timeouts, are transport (`O_transport`, §1.9). An
implementation could correct them without a refinement obligation, but only as a documented
M2 §4.4 row.

### 1.9 Observation layers (owner ruling, 2026-11-29)

Each step's observation is split into two layers.

**`O_semantic` = (authorisation, decision, durable state, signed evidence).**
- **Authorisation:** the bound key `k ∈ KeyId ∪ {⊥}` (G0) and the outcome of the key binding (G4).
- **Decision:** the guard of §1.4 that applied, and its observation class: `⊘`, `unauth`, `ping`,
  `refusal(e)` with its code `e`, or `receipt`.
- **Durable state:** `α(X')`.
- **Signed evidence:** for a receipt, `(B(k, u), σ(k, u))`. These are the bytes any verifier
  checks.

**`O_transport` = (delivered bytes, alerts, termination).**
- Whether and when the emitted line reaches the client, and in which TCP segments or TLS records.
- TLS alerts and their descriptions.
- How the connection ends: FIN, RST, or `close_notify`.

**The obligations.**
- Theorem R1, R1.7 and the composition target (R1.12) are stated over `O_semantic`. The `β` of
  §2.2 is the projection onto it.
- R1.7 also argues that the **emitted** line `L` (the bytes handed to `sendall` or `send_all`)
  is byte-equal. That is stronger than required, and it is kept because the pinned client parses
  `L`.
- An `O_transport` difference between the implementations is permitted **only** as a documented
  row of M2 design §4.4. The rows today:
  - the ragged-EOF `decode_error` alert;
  - alert descriptions on certificate rejection (`bad_certificate` against `certificate_expired`
    or `decrypt_error`);
  - **TLS segmentation and unread-data termination** (the H2 race).

  The last row requires that the divergence "changes no authorization decision, protocol state
  transition or durable watermark, and issues no signed evidence". That requirement is the
  `O_semantic` equality of Theorem R1.

**The H2 property.** For a connection `c`, `Authorized(c)` holds iff both TLS stacks accept the
client's leaf (C6) and `Π(pin(c)) ≠ ⊥`. Then

```
¬Authorized(c)  ⟹  X' = X  ∧  no receipt is emitted  ∧  no request on c is executed
```

where "executed" means "reaches any guard from G1 on". Delivering a refusal (`unauth`) is
permitted, and so is delivering nothing (the reference's RST). Delivering an authenticated
receipt is not.

- *In `S_A`* (Proved). G0 is tried first and does not read the frame, and its result is
  `(X, unauth)`. A handshake failure produces no input at all.
- *Python* (Argued, by reading). A failed `wrap_socket` returns (1926–1928). So does a missing
  peer certificate (1931–1932). An unknown pin sends `U` and returns (1934–1937). All three come
  before the read loop (1938), and none touches the database or the signing key.
- *Rust R-M2* (Argued, by reading). A failed accept returns, and so does a failed `pin_of`
  (server.rs 144–145). An unknown pin sends `U` and returns (146). All of this comes before
  `read_frame` (150), `classify` and the store.
- *Delivery.* Through the pinned client, Rust delivers `unauthorized_client_pin` 20 of 20 times
  and the reference 0 of 20 (A10, M2 §4.4). That is a permitted `O_transport` difference. The
  `O_semantic` observation, `unauth` with `X' = X`, is the same.

---

## 2. Abstraction, observation projection and the cross-implementation relation

### 2.1 Abstraction functions

For a quiescent database `db`, `α_P(db) = λk.` the tuple
`(height, max_seq, max_round, lock_round, cp(lock_val), op_digest)` of the row whose
`key_id = k`, or `⊥` if there is none. `cp` decodes SQLite's UTF-8 TEXT into code points.

- `α_P` is defined on states that satisfy `Inv_P`.
- `α_R` for R-M2 is the same function on the Rust store's database. `read_row` (store.rs
  234–248) computes it. It fails closed on a storage class other than INTEGER or TEXT, and on
  TEXT that is not UTF-8 (store.rs 218–230).
  - It does **not** check that the values lie in `V` (review m1): a negative height, a
    `max_round` below −1, an empty or oversized `lock_val`, or a non-hex digest is served and
    compared.
  - Assumption D3 keeps such rows outside the domain.
- `α_R` for R-M1 maps the vector's `prior` field by field. The lock value is a `PyStr` of code
  points. It gives the bound key only; identity isolation (I4) supplies the other keys.

The Python and Rust stores use one schema and one file format, so on database contents `α_P` and
`α_R` are **the same function**. That is what makes the cross-language restart checks of R1.10
meaningful.

### 2.2 Observation projection β

| Implementation output | `β` |
|---|---|
| Python: nothing sent; Rust M1: `Silence`; Rust M2: return without a send | `⊘` |
| `sendall(U)` (1936); `send_all(UNAUTHORIZED_PIN_LINE)` (server.rs 146) | `unauth` |
| PING line (1949, 1998); `ping_line` (server.rs 153) | `ping` |
| `{"ok": False, "error": e}` sent (1998); `Refusal(e)` with `refusal_line(e)` | `refusal(e)` |
| A receipt sent, with the body and signature the signing closure saw; `Receipt` with `signed_body`, `signature`, `response_line` | `receipt(k, u)`, where `u` is read from the fields |
| Rust M1 `OutOfScope` (PING, QUERY) | not projected; covered by R-M2 |
| Rust `Excluded(depth_cap)` | outside `dom(T_A)` |

Observational equality is byte equality of `L`, together with `B` and `σ` for receipts. The
parity harness compares exactly these: `signed_body_b64`, `sig_hex` and `response_line_b64`
(§5.12).

### 2.3 The relation `R`

`R(p, r) ⟺ α_P(p) = α_R(r) ∧ κ_P = κ_R ∧ ctx_P = ctx_R`, where:
- `κ = (W, s, Π)`, the witness ID, the seed and the pin map, so the same input has the same
  bound key `k`;
- `ctx` is the protocol context:
  - unanchored (no `anchor_path`), protocol 2;
  - TLS 1.3;
  - the same chunk sequence for the request;
  - one request at a time.

`R` relates one Python witness to one Rust witness with the same configuration. It does not
relate the members of a fence to each other.

### 2.4 The theorem

**Theorem R1 (Argued).** Fix `i ∈ {P, R}` and assume §5. Let `x` be a quiescent state of `S_i`
with `Inv_i(x)`, and let `ι` be an input with `(α_i(x), ι) ∈ dom(T_A)`. If `T_i(x, ι) = (x', o)`,
then:
- `x'` is quiescent;
- `Inv_i(x')` holds;
- `(α_i(x'), β_i(o)) = T_A(α_i(x), ι)`.

**Corollary.** Suppose `R(p, r)`, `T_P(p, ι) = (p', o_p)` and `T_R(r, ι) = (r', o_r)`. Then
`R(p', r')` holds and `β_P(o_p) = β_R(o_r)`. By induction, this holds over any input sequence
that stays in the domain.

`β_i` is the projection onto `O_semantic` (§1.9).

**What each part needs** (review m6).
- **The theorem, per implementation.** The frame is the implementation's own, so it holds for
  every chunk sequence. Each read loop meets §1.3 by reading: Py 1939–1943; framing.rs 25–34;
  advance.rs 67–73.
- **Only the corollary** needs both implementations to see the same chunk sequence and the same
  timing. That is D2 and E6.

The proof is the conjunction of R1.1 (base case) with R1.2 to R1.8 (the step). It is Argued
because R1.2 and R1.7 rest on reading, and for Python on reading CPython's documented
behaviour. The parity measurements bear only on the corollary (§3.2).

---

## 3. Obligations

For each obligation the case analysis is over the real guards, in the order of `T_A`. "Py" cites
the pinned runner. Rust citations are per file under `kernel/`.

### 3.1 R1.1 Initial state. Proved (empty database); Argued (existing database)

- **Py.** `open_witness_db` (1325–1337) runs `CREATE TABLE IF NOT EXISTS` (1269). On a new file
  the table is empty, so `α_P = λk.⊥ = X₀`.
- **Rust.** `Store::open` (woven-witness/src/store.rs 274–292) runs the same schema, verbatim
  (store.rs 29–49, tested by `schema_text_equals_reference`). On a new file, `α_R = X₀`. In M1
  the harness starts each vector from its stated `initial` (`reference_adapter.py` 199–200), so
  `None` gives `X₀`.
- **An existing database.** Both refuse a table without `op_digest` (Py 1334; store.rs
  282–284). That `Inv` holds for the rows is assumption D3: rows are written only by the
  witness's own write statement (Py 1387–1391, store.rs 336–339), and only with storable
  values. Rust fails closed only on a foreign storage class or on TEXT that is not UTF-8 (store.rs
  218–230; `foreign_row_fails_closed`). It does not fail closed on in-class values outside `V`
  (review m1). Python signs what it reads (M2 §4.4). Such a row is outside the domain, and neither side is
  said to refine `S_A` there.

### 3.2 R1.2 Input decoding and domain correspondence. Argued; Measured

**R1.2a, the frame.**
- **Py.** The loop at 1939–1943 stops when the buffer ends in `\n`, or holds 65,536 bytes or
  more, or `recv` returns `b""`. An empty buffer gives `⊘` (1944–1945).
- **R-M1.** `read_request` (advance.rs 67–73) is the same loop over consecutive 4096-byte
  slices. The two loop conditions are the same predicate, so under fixed chunks the frames are
  equal. Argued; Measured on all M1 vectors.
- **R-M2.** `read_frame` (framing.rs 25–34) runs the same loop over a record-bounded `recv`.
  - Per implementation, this is §1.3's frame for whatever chunks arrive (Argued, by reading).
  - That Rust's chunks equal OpenSSL's for the same client bytes is assumption D2. It depends on
    the reader reproducing OpenSSL's one-record-per-`SSL_read` behaviour (M2 §4.2).
  - D2 is needed only for the corollary. Its evidence is the F-series (F1–F17, M2 §8.2), with
    `ragged_eof_commits_without_reply` and `clean_eof_without_newline_is_answered`
    (woven-witness/tests/server.rs).
  - Where the segmentation differs and the difference is documented (M2 §4.4, the H2 row), it is
    `O_transport` (§1.9).
- **EOF** (review m7). Python's "followed by EOF" rests on `wrap_socket`'s default
  `suppress_ragged_eofs=True` (1926). Under it, a TCP FIN without `close_notify` makes `recv`
  return `b""`. This is assumption E7.

**R1.2b, UTF-8.**
- Py: `buf.decode("utf-8")` (1946). A `UnicodeDecodeError` is a `ValueError`, caught at 1999,
  so `⊘`.
- Rust: `std::str::from_utf8` (handler.rs 109), and failure gives `Silence`.
- Both are strict well-formed UTF-8: no surrogates, no overlongs, nothing above U+10FFFF, no
  truncated sequences. That is step 1 of `Dec`.

**R1.2c, the grammar.**

| `Dec` rule | Rust (`pyjson.rs`) | Python (CPython 3.12.3 and 3.13.18, C scanner `_json`) |
|---|---|---|
| Whitespace, exactly 4 characters | `skip_ws` 83–87 | the `[ \t\n\r]` whitespace set |
| BOM is `err` | `0xEF` is not a value start, so `Syntax` (303, 246) | `json.loads` raises "Unexpected UTF-8 BOM" |
| Literals, including `NaN`, `Infinity`, `-Infinity` | `scalar` 230–248 | `parse_constant` defaults |
| Number shape; `int` iff no fraction and no exponent; `-0` is 0 | `number` 178–227 | the number match in `_json` |
| More than 4,300 digits is `err` | 220–222 (sign excluded, 183) | `ValueError` (default `int_max_str_digits = 4300`, assumption E2), caught at 1999 |
| Float rounding | Rust `f64::from_str`, correctly rounded, overflow to ∞ (217) | `float()` / `PyOS_string_to_double`, correctly rounded |
| Escapes; a raw control character is `err` | `string` 121–175; 163 | strict mode |
| Surrogate pairing | 150–161. Where CPython's extra bound (`end + 6 < len`) differs, the string is unterminated and both give `err` | `scanstring_unicode` |
| Last name wins | `insert` 251–256 | `dict` assignment |
| Trailing data is `err` | 309–315 | "Extra data" |
| Depth > 1,000 is `deep` | 271–273, 284–286 (explicit stack, so no recursion) | not cut off: the band is outside `dom` (D2) |
| Not an object is `⊘` | handler.rs 115–117 | `AttributeError` at `req.get` (1947), caught at 1999 |

**The argument (by reading only).**
- **Rust.** The Rust column follows `Dec` rule by rule, by reading the cited lines.
- **Python.** `Dec`'s rules were chosen to agree with CPython's documented `json.loads`
  behaviour, as the M1 design's Q1–Q11 table lists it. Each rule that is a choice rather than a
  JSON requirement is named in §1.8. The Python column is argued from that documented behaviour.
  It is not re-derived from CPython's source; that is the residual.
- **The order of reasoning.** `Dec` is the specification and Python's behaviour is checked
  against it. Agreement with Python does not justify a rule of `Dec`. Where `Dec` keeps a Python
  behaviour, the reason is compatibility, and it is named.

**Measured: P⇄R agreement on R-M1 only (review I1).** This is not evidence of refinement to
`S_A`.
- Parity over four sources: 73 hand-written vectors, 136 captured, 8,000 seeded mutations and
  the 74,000-vector extended run. That is 228,734 compared steps between the pinned Python
  handler and R-M1, with 0 disagreements (§5.12).
- It cannot detect a divergence from `S_A` that both implementations share. R1b's executable
  `S_A` (§8) supplies that measurement for R-M1 and the reference.
- It covers R-M1 with fixed 4096-byte chunks, not R-M2's store or TLS framing. The M2 parity
  suite (`verification/test_witness_m2.py` `TestParity`) is not yet recorded as evidence.
- Seventeen mutation operators include byte flips, inserts and deletes, duplicate keys, number
  respellings and string escapes (`gen_mutations.py` 19–23).

**Environment checks.** On CPython
3.12.3 and 3.13.18 the C accelerators are present (`c_make_scanner`, `c_scanstring`,
`c_encode_basestring_ascii`) and `int_max_str_digits` is 4300. This was checked when this was
written, with
`python3.1x -I -c 'import json.scanner as s, json.decoder as d, json.encoder as e, sys; print(s.c_make_scanner is not None, d.c_scanstring is not None, e.c_encode_basestring_ascii is not None, sys.get_int_max_str_digits())'`.

**The domain.**
- Inside `dom` (`σ(f) ≤ 1000`), Rust's scan never stops for depth, so it computes `Dec(f)`.
- Python's C scanner reaches its recursion limit only near 10,000 levels.
- With the pure-Python fallback scanner the limit would be the interpreter's recursion limit,
  around 1,000 frames, and could fall inside the domain. Assumption E2 excludes it.

### 3.3 R1.3 Authorisation correspondence. Argued (the key binding is Proved)

**G0, the pin.**
- Py: `pin_to_key.get(sha256(der).hexdigest())`, and `None` gives `U` before any read
  (1933–1937).
- Rust: `pin_to_key.get(pin_of(der))`, with `pin_of` the lower-case hex SHA-256 (server.rs
  133–140, 146), and `U` byte for byte (handler.rs 55).
- The two maps are equal by C3, and both digests are SHA-256 (A-SHA, functional correctness
  only), so the same leaf gives the same `k`.
- Two residuals:
  - which leaves each TLS stack accepts at all (C6; M2 §4.3: `CA:TRUE` and `keyUsage` differ;
    A1–A13);
  - the H2 race, which makes `unauth` indistinguishable from `⊘` through `_exchange` (M2 §4.1).
    `S_A` names the line that is sent; whether the client reads it is delivery (E5).

**G4, the key binding.**
- Py tests `str(req.get("key_id", "")) != bound_kid` (1951–1952). Rust tests "`key_id` is the
  string `k`" (handler.rs 124). `S_A` is the Rust form.
- **The D1 lemma** (§5.12, Proved) shows the two tests agree for a conforming `k`: no `str()` of
  a non-string JSON value, and not `""`, is a conforming key.
- **What D1 does not cover: `str()` must return.** If `str()` raised, the exception would escape
  as `RecursionError`, which is not in the `except` list at 1999. Python would give `⊘` where
  `S_A` gives `refusal`.
  - `str()` of `null`, `bool`, `int` (at most 4,300 digits, the parse bound) and `float` cannot
    raise.
  - For containers it recurses once per level. **Measured:** for a `key_id` nested to depth 999,
    1,000, 1,500, 3,000, 5,000 and 9,000, `str()` returns on CPython 3.12.3 and 3.13.18, main
    thread.
    Command: `python3.1x -I -c 'import json; [str(json.loads("{\"key_id\":"+"["*(d-1)+"]"*(d-1)+"}")["key_id"]) for d in (999,1000,1500,3000,5000,9000)]'`.
  - The review re-ran it in a **non-main thread**, with **dicts** nested to depth 999 and 1,000,
    and with a negative integer of 4,300 digits. `str()` returned every time, on both versions.
  - The residual is a thread stack smaller than the default pthread stack. E2 assumes the
    default.
- **Configuration.** C1 is enforced on the Rust side (config.rs 177; advance.rs 53–58). Python
  does not check it, so C1 is an assumption about Python's configuration.

**Identity.** After G4, both use the bound key in every storage statement: Py `kid` (1968,
1990), which equals `bound_kid`; Rust `bound` (server.rs 157, 161). This feeds I4.

### 3.4 R1.4 Transition correspondence. Argued (the store-rule lemma is Proved)

**G3 and the order.** Both test PING before the key (Py 1948; handler.rs 120). G5 comes before
G6 and G7 in both (Py 1954–1997; handler.rs 125–140). On an unanchored witness, Python's QUERY,
SEED and SEED_CHALLENGE branches guarded by `anchor is not None` (1970–1984) are all false. So
QUERY reaches 1986, and SEED and SEED_CHALLENGE reach `unknown_op` (1996–1997). Rust `SeedOp`
is `unknown_op` (advance.rs 88; server.rs 155).

**G5.1, Proto2.**
- Py: `req.get("v") != 2` (1954). Python `==` is true exactly for `int 2` and for a `float`
  equal to 2.0. `True != 2` holds, since `True == 1`.
- Rust: `protocol_is_2` (handler.rs 95–101) accepts `Small(2)` and `Float(x)` with
  `x == 2.0`.
- `Big` integers, NaN, strings and containers fail in both.

**G5.2, Storable.**
- Py 1349–1357. `_is_int` (1219–1220) excludes `bool`. `utf8_len` (1211–1216) is `None` on a
  lone surrogate. The bounds are `SQLITE_INT_LIMIT = 2^63` (1340) and 4096 (1208, 1341).
- Rust: `storable` (handler.rs 67–92), with `as_int` (57–64) excluding `Bool` and `Big`, and
  `utf8_len` (pyjson.rs 21–27) being `None` on a surrogate.
- Both are conjunctions of side-effect-free tests, so their order does not matter. Field by
  field:
  - the four integers are equal by R1.8;
  - `lv`: a string, no surrogate, UTF-8 length in `[1, 4096]`, in both;
  - `d`: a string of 64 code points in `0-9a-f`, in both (Py 1351; handler.rs 80);
  - a missing field is `None` in Py and `None` from `get` in Rust, and fails in both.

  So `Storable_P = Storable_R = Storable_A` on `Dec`'s values.

**G5.3, the store rule. Lemma (Proved, on abstract values).** For every `v ∈ V ∪ {⊥}` and
`r ∈ V`, Py's `witness_store_advance` decision (1377–1393), Rust's `store_rule` (handler.rs
144–150) and `T_A`'s W1/N1/P1/N2/W2 choose the same branch.

*Proof.* The guards are the same expressions, tried in the same order:

| Branch | Python | Rust | `T_A` |
|---|---|---|---|
| No row | `row is None` skips both tests (1377, 1380), so it writes | `prior = None`, so `Write` (145) | W1 |
| Regression | `h < row[0] or seq < row[1]` (1377) | `h < p.height ∥ seq < p.max_seq` (147) | N1 |
| Equal pair | `(h, seq) == (row[0], row[1])`, then the four other fields equal (1380, 1385) | `(h, seq) == (p.height, p.max_seq)`, then the four fields equal (148) | P1, N2 |
| Otherwise | writes (1387–1392) | `Write` (149) | W2 |

The comparisons are exact integer comparisons: Python's `int` against SQLite INTEGER read back
as `int`; Rust's `i64` against `i64`. Values are equal by R1.8. String equality is code-point
equality: Python `str ==` against Rust `PyStr` (`Vec<u32>`) `==`. ∎

**The exact-type premise** (review m3). Python's `==` is wider than equality in `V`: `True == 1`
and `5.0 == 5` both hold, and each pair encodes differently. The lemma and R1.6a are sound only
because of three facts:
- G5.2 lets only exact `int` (`_is_int`, 1219–1220, excludes `bool`) and exact `str`
  (1349–1351) into the store rule;
- `json.loads` with default hooks returns built-in types, never subclasses (E2);
- `sqlite3` returns `int` for INTEGER and `str` for TEXT.

So every Python value the rule compares is an exact `int` or `str`, and on those types `==` is
equality in `V`.

**The step through storage** (Argued; assumption S-SQL). SQLite returns, for the key, exactly
the INTEGER and TEXT values last committed. Python binds `int` and `str`; rusqlite binds `i64`
and `String` (store.rs 336–339). Both read the same classes back (store.rs 218–230). Python's
round trip of TEXT containing U+0000, astral characters, U+FFFE and U+007F was checked while
this was written: all equal, storage class `text`. So `α(db')(k) = r` after a write, and
`α(db') = α(db)` after a rollback. R-M1 has no storage step: `fields_watermark` (handler.rs
153–162) is `r`.

### 3.5 R1.5 A rejection preserves state. Proved (under E1 and S-SQL)

Every result other than W1 and W2 leaves `X` unchanged in both implementations.
- **G0 to G5.2, G6, G7.**
  - Py touches the database only in `witness_store_advance` (1968) and the QUERY `SELECT`
    (1986–1991). No other branch reaches either.
  - R-M1: `plain`, `refuse` and `silent` copy `prior` (advance.rs 75–79; handler.rs 238–240).
  - R-M2: no store call outside the ADVANCE and QUERY arms (server.rs 152–159). `query` holds the
    mutex and runs one `SELECT` (store.rs 367–370).
- **N1 and N2.** In both, the transaction runs one `SELECT`, then `ROLLBACK` (Py 1378, 1384;
  store.rs 349). The only write statement is the `INSERT`, and it runs only on the write branch
  (Py 1387; store.rs 330–339). By S-SQL, a transaction holding one `SELECT` and rolled back
  leaves the database unchanged.
- **The transaction premise** (S-TX, review). The connection is opened with
  `isolation_level=None` (1330). In that legacy autocommit mode, Python's `sqlite3` issues no
  implicit `BEGIN` or `COMMIT`. So the explicit statements are the only transaction boundaries.
  Rust uses explicit statements on a `rusqlite` connection, which never begins a transaction
  implicitly.
- **Storage errors** are excluded by E1 in R1. They are recorded here for R2 (review m4):
  - `BEGIN IMMEDIATE` (1370) is **outside** Python's `try`. A busy or failing `BEGIN` raises an
    uncaught `sqlite3.OperationalError`, which is silence. Rust matches this (store.rs 315–317).
  - Inside the `try`, an error gives `ROLLBACK` if a transaction is open, then `storage_error`
    (Py 1394–1396; store.rs 200–205). If that `ROLLBACK` fails, Python raises out of the handler,
    which is silence, and the transaction is left open. Rust gives `Silence` (store.rs 201–202).
  - The handler's `except` tuple (1999) contains neither `sqlite3.Error` nor `RecursionError`.
    Both escape `handle()`, giving silence and a traceback.

### 3.6 R1.6 Exact replay (review I3: split into R1.6a and R1.6b)

**R1.6a: the state is unchanged, and the bytes are identical within one implementation.**
**Proved**, under E1, S-SQL, S-TX, A-Ed's determinism and the exact-type premise (§3.4).

- *State.* In P1, `X' = X` by R1.5's argument: `ROLLBACK` at Py 1384 and store.rs 349; R-M1
  returns `prior` (advance.rs 91).
- *Bytes.* Each implementation's receipt is a function of `(κ, k, u)` and of the exact types of
  `u`'s fields:
  - Python: `canonical_json`, `json.dumps` and `ed25519_sign_any` (790–792, 940–945, 1753–1760);
  - Rust: `dumps_sorted_compact`, `dumps_default` and `sign` (canonical.rs 81–90; crypto.rs 9–11).

  Ed25519 signing is deterministic (the determinism half of A-Ed).
- *The replay itself.*
  - Py signs the **request's** fields (1969).
  - R-M1 signs `prior` (advance.rs 91), and R-M2 signs the row it read (store.rs 324; server.rs
    173).
  - P1 holds only if `r = v` in `V`. By the exact-type premise, Python's `r` and the row are the
    same exact `int` and `str` values.
- *Conclusion.* So a replay emits the same `B`, `σ` and `L`:
  - as the receipt that implementation emits for `u` on any other path;
  - in particular, as its receipt when `v` was written, if that receipt was emitted (I2, review
    m10). ∎

This part needs no encoder lemma: it compares one implementation with itself.

**Scope of "Proved" (final review m6).** R1.6a is Proved for the pure transition, and for the
Rust store as pinned at `2f4f9db`. The merged store (after T9) adds the durability-uncertain
flag `u` and the barrier `B`. There, an exact replay while `u = uncertain` with a failing `B`
answers `storage_error`, not the identical receipt bytes (maths §5.13, the replay rows). So on
the merged tree the bytes half of R1.6a holds only when the store is certain or the barrier
succeeds. The state half, `X' = X`, holds on every branch. The Rust line citations above
are refreshed at R1's next revision, not here.

**Superseded on the merged store by R1c §4.9.** At `0e7d408` the flag `u` is replaced by the
store's health (spec §12.3). A replay runs no barrier. It is signed iff the conditions of R1c
§4.9 (iii) hold: the store is `Healthy`, no fault is met, and `BEGIN`, the `SELECT` and the first
`ROLLBACK` succeed. Otherwise it gives no signed evidence (silence or `storage_error`). In `S_Q`,
R1c's lemma L-H (`Healthy ⟹` every committed row is established) is why that is sound. At the code
L-H needs R_power and, after an observed fault, the restart premise. R1.6a-Q is **Proved** at
`S_Q` and **Argued** at the code.

**R1.6b: the repeated receipt equals `S_A`'s `receipt(k, v)`.** **Argued.** It is R1.6a composed
with R1.7's encoder lemma, which says each implementation's writers compute `E`, `B` and `L`.
That lemma is argued by reading (§3.7). So R1.6b is no stronger than R1.7.

### 3.7 R1.7 Observation correspondence. Argued; Measured; Ed25519 by assumption

**Lemma (encoders, Argued).** For the values that occur, `int` in `[−1, 2^63)`, `bool` and code-point
strings, both writers compute `E`.
- Python: `canonical_json` (940–945), which is `json.dumps(sort_keys=True,
  separators=(",",":"))` with the default `ensure_ascii`, then `.encode("utf-8")` of an ASCII
  result. The response is `json.dumps(resp)` (1998), with insertion order (1756–1759), the
  default separators and `ensure_ascii`.
- Rust: `write_str` (canonical.rs 33–53) covers four code-point classes in order:
  - the seven short escapes (36–48);
  - printable ASCII, U+0020 to U+007E, written as itself (50);
  - everything else as `\uXXXX` in lower-case hex (49, 15–20);
  - code points above U+FFFF as a surrogate pair (22–30).
- These are exactly the classes of CPython's `ensure_ascii` encoder (`c_encode_basestring_ascii`,
  with `Py_hexdigits` lower case).
- The rest of the layout:
  - integers: `i64::to_string` (60) against `int.__repr__`, both shortest decimal;
  - key order: sorted keys `d, h, k, lr, lv, mr, seq, v, w` (82, by byte order, which equals
    code-point order for ASCII keys), against `sort_keys` on code points;
  - the receipt line's insertion order matches 1756–1759 at handler.rs 181–193;
  - the refusal line (217–222) and the ping line (226–235, `"TLSv1.3"` under C5) match 1998 and
    1949.
- **Measured: P⇄R agreement on R-M1 only (review I1).** Every field byte-equal on all compared
  steps. Two planted faults, one in `ensure_ascii` and one in the key sort, are each caught at
  their intended field (§5.12).
  - This shows that Python's and Rust's writers agree with each other.
  - It does not show that either computes `E`: a shared deviation from `E` would pass.
  - The golden values in the M1 plan were produced by the reference, so they are not independent
    either.
  - R1b (§8) measures both writers against `S_A`'s own `E`, `B` and `L`, and its own RFC 8032
    signer.
- **The layer.** R1.7 is an obligation over `O_semantic`: the decision class and code, and for
  receipts the signed evidence `(B, σ)`. The byte equality of the emitted line `L` is argued too
  (§1.9). Delivery, alerts and termination are `O_transport`, and may differ only as M2 §4.4
  rows.

**Signatures.**
- Py: `ed25519_sign_any` (790–792), with OpenSSL 3.0.13 through `_LIBCRYPTO`, or the pure-Python
  fallback.
- Rust: `ed25519-dalek` 3.0.0, `SigningKey::from_bytes(seed).sign(msg)` (crypto.rs 9–11).
- Under A-Ed both compute RFC 8032 PureEd25519, which is a deterministic function of
  `(seed, msg)`, so equal bodies give equal signatures.
- **Measured (P⇄R agreement):** the three backends gave identical signatures on every compared
  receipt. Agreement of three backends does not prove that any one of them is correct. RFC 8032
  conformance remains assumption A-Ed.
  - Independent evidence for A-Ed, on finitely many inputs: the RFC 8032 test vector
    (secret key `9d61b19d…`) appears in `verification/test_ed25519_vectors.py`,
    `verification/test_ed25519_libcrypto.py` and `kernel/woven-kernel/tests/crypto.rs`.
  - This is Measured against the RFC's published values, not against either implementation.

### 3.8 R1.8 Integer domain and overflow. Proved

**The sets are equal.** For `x ∈ ℤ`, `0 ≤ x < 2^63` iff `x ∈ [−2^63, 2^63 − 1]` and `x ≥ 0`.
Similarly `−1 ≤ x < 2^63` iff `x ∈ i64` and `x ≥ −1`.
- Python tests the left side directly on unbounded `int` (1353–1354).
- Rust: `PyInt::Small(n)` iff the decimal literal parses as `i64` (pyjson.rs 223–226), and
  `i64::from_str` accepts exactly the in-range decimal literals. JSON allows no `+` and no
  leading zeros, and `-0` gives 0. Otherwise the literal is `Big`, which `as_int` refuses
  (handler.rs 61–62). Then `storable` tests `≥ 0` or `≥ −1` (83).

So the accepted sets coincide, and an out-of-range integer of at most 4,300 digits is
`bad_request` in both. Above 4,300 digits it is `⊘` in both (R1.2).

**No overflow is possible.** The fields go through no arithmetic in either implementation, only
comparison, equality, copying, binding and decimal formatting:
- Rust: handler.rs 83, 147–148, 153–162, 172–189; store.rs 338;
- Python: 1353–1354, 1377–1390, and the `json.dumps` calls.

The other Rust arithmetic is bounded:
- `read_request`'s `end + 4096` is at most 69,632;
- `utf8_len`'s sum is at most `4 · |frame|`;
- the surrogate combination is at most 0x10FFFF.

SQLite INTEGER is signed 64-bit, so it holds every value of `V`. ∎

### 3.9 Deferred obligations (Open)

| # | Statement | Deferred to | Evidence that will supply it |
|---|---|---|---|
| R1.9 | **Durable transaction.** A step of `T_A` that writes (W1, W2) corresponds to one SQLite transaction, `BEGIN IMMEDIATE … INSERT OR REPLACE … COMMIT`. A receipt is signed only from the watermark `COMMIT` made durable (invariant R, I5). `storage_error` and silence on storage faults leave `α` unchanged or the transaction rolled back | R2 | woven-witness/tests/store.rs: `advance_rules`, `begin_advance_holds_the_write_until_commit`, `begin_busy_is_silence`, `commit_busy_is_storage_error`, `write_failure_is_storage_error`, `panic_inside_the_transaction_rolls_back`. tests/server.rs `barriers_order_commit_before_receipt`. M2 §7, S1–S6 and the sync audit |
| R1.10 | **Crash and restart.** For a SIGKILL at any statement or syscall boundary, the restarted witness's `α(db)` is either `α` before the step or `α` after it. A restart in the other language preserves `α` and the protocol behaviour (exact replay byte-equal, conflict and regression refused, keys isolated) | R2 | M2 §7 C1–C11 (C3.n and C5.n per syscall, strace injection), §8.4 (gate 7), §8.5 sequences P→R, R→P and P→R→P→R→P (gate 8) |
| R1.11 | **Concurrency.** For overlapping connections there is a serial order of the requests whose run through `T_A` reproduces every observed outcome and the final `α`. Locally, no two different tuples are both accepted at one `(k, h, s)` | R3 | M2 §8.6 (gate 9): bursts of 2 to 8, the exact order checker; store.rs `barrier_b2_blocks_until_go`; tests/server_threads.rs |
| R1.12 | **Fence composition.** `S_A` is the witness action that the 3-of-4 argument (§5.3) and `WitnessFence.tla`'s storage rule (§5.9) assume. A refinement mapping from `T_A` to that action, with I2″ over every receipt, gives the per-witness premise of `NoConflictBacked` (§4). The mapping must also say that the model folds `(h, seq)` into one totally ordered `s` (`WitnessFence.tla` 12–14, 114–118). Under the code's componentwise order, the model accepts strictly more: for example `(h − 1, s + 1)` after `(h, s)`. That extra freedom is on the adversary's side for `NoConflictBacked`, so it is a sound over-approximation for safety; it must be stated, not assumed (review m8) | R3 | `formal/witness_fence/`. Open item O1 ("a refinement argument from the code to the model") |

---

## 4. Invariants (at the level of `S_A`)

Each is **Proved** from the equations of §1.4 by case analysis over G0 to G7. It holds for
`S_P` and `S_R` to the extent Theorem R1 does (Argued).

**I1. Monotonic watermark (componentwise).** For every step and every key `k`:
`X(k) ≠ ⊥ ⟹ X'(k) ≠ ⊥ ∧ X'(k).h ≥ X(k).h ∧ X'(k).s ≥ X(k).s`. A key that is `⊥` stays `⊥` or
takes a value in `V`. No step deletes.
- *Proof.* Only W1 and W2 change `X`. W1 needs `X(k) = ⊥`. W2 is reached only past N1, so
  `r.h ≥ v.h ∧ r.s ≥ v.s`. ∎
- On a W2 write, `(h', s') ≠ (h, s)`, so at least one component strictly increases.
- I1 says nothing about `mr`, `lr` and `lv`: W2 may lower them (K5).
- The order is **not** `⪰_lex` (K7).

**I2. Exact replay.** Suppose `X(k) = v ≠ ⊥` and an ADVANCE in the domain carries a storable
`r` with `(r.h, r.s) = (v.h, v.s)`. If `r ≠ v`, the result is
`refusal(conflicting_equal_sequence_advance)` and `X' = X`. If `r = v`, the result is
`receipt(k, v)` and `X' = X`.
- *Proof.* N1 cannot hold, since neither component is smaller. Then P1 or N2. ∎
- In `S_A`, from `X₀`, every `v` was written by a step that emitted `receipt(k, v)`, so the
  replay repeats that receipt.
- At the implementation level, a D3 row may never have been receipted (review m10). The
  statement is therefore "equal to `receipt(k, v)`": R1.6a within an implementation, R1.6b
  against `S_A`.

**I2″. One signed tuple per `(k, h, s)`, over every receipt (review I2).**

*Why ADVANCE-only is not enough.* The signed body `B(k, u)` (§1.5; Py 1754–1755; handler.rs
168–178) has the fields `v, w, k, h, seq, mr, lr, lv, d`. It has no `op` and no "nothing" flag.
So a QUERY receipt and an ADVANCE receipt for the same `u` are **the same bytes and the same
signature**, and a verifier cannot tell which operation produced one. A uniqueness statement
that a signer can rely on must therefore quantify over every protocol-2 receipt the witness
signs. The earlier I2′ covered ADVANCE receipts only.

**Statement.** Fix one witness (one `κ`) and a run of `T_A` from `X₀`. Let `receipt(k, u₁)` and
`receipt(k, u₂)` be any two receipts it emits, from ADVANCE (W1, W2, P1) or QUERY (G6), in either
order. If `u₁, u₂ ∈ V` and `(u₁.h, u₁.s) = (u₂.h, u₂.s)`, then `u₁ = u₂`.

**Lemma (every receipt in `V` is a state the witness held).** If a step emits `receipt(k, u)`
with `u ∈ V`, then `u = X'(k)` after the step. Also, `u` was written by a W1 or W2 step, at or
before this one.
- *Proof.* W1 and W2 set `X'(k) = r = u`. P1 has `u = v = X(k) = X'(k)`. G6 with `X(k) ≠ ⊥` has
  `u = X(k) = X'(k)`. G6 with `X(k) = ⊥` emits `N₀ ∉ V`, which is excluded. A value of `X(k)`
  other than `⊥` exists only after a W1 or W2 step, since `X₀ = λk.⊥` and only W1 and W2 write.
  ∎

**Proof of I2″.** Let the steps emitting `u₁` and `u₂` occur at times `t₁ ≤ t₂`. By the lemma,
`X_{t₁}(k) = u₁` and `X_{t₂}(k) = u₂`.
- By I1, the pair of `X(k)` is componentwise non-decreasing from `t₁` to `t₂`. It equals
  `(u₁.h, u₁.s)` at both ends, because the two pairs are equal.
- Suppose some W2 step for `k` occurred in `(t₁, t₂]`. W2 strictly increases at least one
  component, and I1 forbids any decrease afterwards. Then the pair at `t₂` would be strictly
  greater than at `t₁`, a contradiction.
- Only W1 and W2 write. W1 needs `X(k) = ⊥`, which is impossible after `t₁`. So `X(k)` is
  unchanged on `(t₁, t₂]`, and `u₂ = X_{t₂}(k) = X_{t₁}(k) = u₁`. ∎

**The only exception** is `N₀`, the QUERY answer for an absent key. Its pair is `(0, 0)` and its
digest is `""`. A witness can sign `N₀` and later the registration state `G_key = (0, 0, −1, −1,
"Nil", registration_digest)` for one key: two different signed tuples at `(k, 0, 0)`.
- No receipt in `V` has an empty digest, by G5.2 (`Dg`).
- So the separation rests **only** on `""` being unstorable, and on clients never counting an
  empty-digest receipt (CI-0, §7).

**What the fence premise needs** (§5.3, R1.12). The 3-of-4 argument needs this: an honest witness
never signs two different tuples, each of which a signer could count as backing, at one
`(k, h, s)`. "Could count as backing" means a receipt whose digest names an operation or a
registration, so `d ∈ Dg`. I2″ gives exactly that, for receipts of every operation. CI-0 supplies
the client half: receipts outside `Dg` (only `N₀`) are never counted as backing.

The anchored witness (protocol 3) is outside R1. Its receipts carry the counter, the state digest
and the nonce, and need their own statement.

**I3. Rejection stability.**
- (a) Every `⊘`, `unauth`, `ping` and `refusal(·)` step has `X' = X` (R1.5), and so does every
  QUERY.
- (b) Once refused, always refused, for the same key and frame.
  - If `ι` is refused at `X` and `X ⇝ X''` by any steps in the domain, then `ι` is refused at
    `X''`.
  - The code is the same, except that `conflicting_equal_sequence_advance` may become
    `monotonic_regression`.
- *Proof of (b).*
  - G0, G1, G2, G4, G5.1, G5.2 and G7 depend only on `(κ, k, f)`, not on `X`.
  - N1: by I1, `X''(k)` is componentwise at least `X(k)`, so the strict inequality persists.
  - N2: `X''(k)` either still has the same pair, and then I1 and W2's strictness mean it is still
    `v`, so N2 again; or it has a greater pair, so N1. ∎

**I4. Identity isolation.** A step with bound key `k` changes at most `X(k)`:
`∀k' ≠ k. X'(k') = X(k')`. Its observation depends only on `(κ, k, f, X(k))`.
- *In `T_A`:* by inspection; every guard reads `X(k)` only.
- *In the implementations* (Argued):
  - every SQL statement is keyed by the bound key (Py 1373, 1390, 1990; store.rs 236, 338);
  - `INSERT OR REPLACE` replaces only the row with that `key_id`, because the schema's only
    uniqueness constraint is the primary key and there are no triggers (Py 1269–1278; store.rs
    31–39);
  - a request naming another key is refused at G4 (R1.3);
  - tested in M2 §8.5 ("two keys, where a write for one never changes the other").

**I5. Durable receipt correspondence (invariant R; the converse is not required).**
- *In `T_A`:* `o = receipt(k, u)` with `u ∈ V` implies `X'(k) = u` (W1, W2, P1, G6).
- *In the implementations:* `ReceiptEmitted(k, u) ⟹ ∃ t < t_emit. DurableCommit(k, u, t)`. For a
  replay or a QUERY, the commit is the earlier one that stored `u`.
  - Python signs only after `witness_store_advance` returns `None`, which follows `COMMIT` (1392,
    1969) or the replay `ROLLBACK`.
  - Rust M2 signs only the watermark that `PendingCommit::commit` returns after `COMMIT` (store.rs
    171–179; server.rs 162–168; `barriers_order_commit_before_receipt`).
- **The converse is not required.** A committed write whose receipt is lost is legitimate: a
  crash after `COMMIT`, a failed `sendall`, or a ragged EOF (M2 §4.2, quirk 1).
- **Status.** The order is Argued from the code. Durability itself (`synchronous=FULL`, the
  rollback journal, `fsync`) is R1.9 and R1.10, **Open**.

---

## 5. Assumptions

**Cryptographic.**
- **A-Ed.** Ed25519 signing is PureEd25519 of RFC 8032 §5.1.6: deterministic, with no context
  and no prehash. OpenSSL 3.0.13 (through `_LIBCRYPTO`), the runner's pure-Python
  `ed25519_sign` and `ed25519-dalek` 3.0.0 each compute it correctly. This is Measured to agree,
  and not proved. R1 does **not** assume unforgeability; that enters only at the fence (R1.12).
- **A-SHA.** `hashlib.sha256` and `ring`'s SHA-256 compute FIPS 180-4 SHA-256. This is
  functional correctness, used for the pin.
- **Where collision resistance matters.** The unanchored witness computes no digest of its own.
  `op_digest` is an opaque string compared for equality. SHA-256 collision (second-preimage)
  resistance is used only by:
  - the pin, so that no other certificate has a registered pin;
  - the protocol meaning of `d`, one digest per operation (§5.3, §5.1), which is outside R1.

**Configuration.**
- **C1.** Every key ID in `Π` conforms to `key_id_conforms`. Rust enforces it (config.rs 177);
  Python's configuration is assumed to meet it.
- **C2.** The seed is exactly 32 bytes. This is Rust's type. In Python, a seed of another length
  would make signing fail after `COMMIT`, which is outside the domain.
- **C3.** `W`, `s` and `Π` are equal on both sides, after each loader's coercions (M2 T3).
- **C4.** Unanchored, protocol 2: no `anchor_path` (1860), and `WITNESS_PROTOCOL = 2` (1280;
  advance.rs 7).
- **C5.** TLS 1.3 only (minimum version 1.3, and 1.3 is the maximum), so `ssock.version()` is
  `"TLSv1.3"`.
- **C6.** Every registered pin belongs to a leaf that both TLS stacks accept: the rig's
  `CA:FALSE`, `digitalSignature`, `serverAuth,clientAuth` leaves (M2 §4.3).

**Input domain.**
- **D1.** Scan depth `σ(f) ≤ 1000` (D2; §1.3, K1).
- **D2.** Both implementations see the same chunk sequence for a request (fixed 4096-byte chunks
  in M1; TLS records in M2, R1.2a).
- **D3.** Database rows satisfy `Inv`: they were written only by a witness's own write statement,
  from storable values. Foreign rows are outside the domain (M2 §4.4).

**Environment.**
- **E1.** Storage does not fail during R1's steps: no `BEGIN IMMEDIATE` busy past 5 s, no I/O
  error, no `ENOSPC`. R2 removes this.
- **E2.** CPython 3.12.3 or 3.13.18, the measured versions, with:
  - the `_json` C accelerators present (checked, §3.2);
  - the default `int_max_str_digits = 4300` (no `PYTHONINTMAXSTRDIGITS`, no
    `-X int_max_str_digits`);
  - the default recursion limit;
  - the default thread stack size.
- **E3.** One request at a time per witness. R3 removes this.
- **E4.** No crash inside a step. R2 removes this.
- **E5.** Delivery is outside `β`. `β` observes the bytes the witness hands to `sendall` or
  `send_all`. Whether they arrive (the H2 race, a ragged EOF, a reset) is the transport's
  business.
- **E6.** Timing: a request whose chunks arrive within each `recv`'s 2 s deadline in one
  implementation arrives in time in the other too. M2 F-series.
- **E7.** `wrap_socket` runs with its default `suppress_ragged_eofs=True` (1926), so a FIN
  without `close_notify` reads as `b""` (review m7).
- **S-TX.** Python's `sqlite3` connection is in legacy `isolation_level=None` mode (1330), with
  no implicit `BEGIN` or `COMMIT`. The transaction boundaries are exactly the explicit statements
  (1370, 1378, 1384, 1392, 1396).
- **S-SQL.** Each SQLite build implements its documented transaction semantics (list below).
  Three builds are involved (review m2):
  - under CPython **3.12.3** (`/usr/bin/python3.12`): SQLite **3.45.1**, compiled with
    `USE_URI`;
  - under CPython **3.13.18** (`/usr/local/bin/python3.13`): SQLite **3.53.1**, without
    `USE_URI`;
  - under `rusqlite` 0.41.1: the bundled SQLite, version recorded by `--build-info`.

  Both Python versions were checked while this was written, with `sqlite3.sqlite_version` and
  `PRAGMA compile_options`.

  **The consequence.** Under 3.12.3, a `db_path` beginning `file:` is read as a URI. Rust
  rewrites it to `./file:…` (store.rs 207–216), and 3.13.18 opens it as a path. That is a
  configuration-level difference, outside R1, because C3 takes the database to be the same file.

  The semantics assumed:
  - a rolled-back transaction leaves the database unchanged;
  - a committed one makes its write visible;
  - INTEGER and TEXT values round-trip exactly.

---

## 6. What would mechanise this

**Route 1: TLA+/Apalache refinement of the guard structure.** About 2 to 4 days.
- **The encoding.**
  - `T_A` (§1.4) is encoded as one TLA+ action over `X ∈ [Keys → V ∪ {⊥}]`.
  - The decoder is abstracted to a request *class*: deep, `err`, non-object, the PING, key,
    protocol and storable outcomes, and a storable `r`.
  - Each implementation's guard sequence is transcribed as its own action, with its order and its
    tests (Python's `str(key_id) == k` with D1 as an axiom; Rust's `is_op` and `matches!`).
  - `α` is the refinement mapping.
- **The checks.**
  - TLC, with bounded `h`, `s` and small `LV` and `Dg`, checks `Impl_P ⇒ Spec_A` and
    `Impl_R ⇒ Spec_A` (refinement under stuttering) and I1 to I4 as invariants.
  - Apalache, with SMT integers, can check the store rule for unbounded `h` and `s`.
  - The same `Spec_A` could then be mapped onto `WitnessFence.tla`'s witness action. That would be
    the first concrete step of R1.12 and O1.
- **What it would prove.** The guard structures and their orders are equivalent, and the
  invariants hold, over the abstract domain.
- **What it would not prove.**
  - that the transcriptions match the code (that is still reading);
  - `Dec`, the byte encoders, Ed25519, SQLite or framing.

**Route 2: bounded verification of the Rust side against an executable `S_A`.** About 3 to 5
days.
- **The encoding.**
  - Write `S_A` as a small reference function: Rust, outside the kernel, or Python.
  - Use Kani (CBMC) to prove `classify`, `storable`, `store_rule` and `write_str` equal to it for
    all inputs up to a bound: frames of tens of bytes and strings of a few code points, with
    symbolic integers.
  - Use symbolic execution (CrossHair) on the Python decision functions
    `witness_request_storable` and the store-rule predicate, at the level of Python values.
- **What it would prove.** For bounded inputs, each implementation equals the executable `S_A`
  on everything above the decoder, with `pyjson`'s small-input behaviour included.
- **What it would not prove.**
  - CPython's scanner;
  - inputs beyond the bound;
  - Ed25519;
  - SQLite.

**What neither route can reach cheaply.** Two things. First, a proof that CPython's `json` equals
`Dec`: that would need a formal model of `Modules/_json.c` and the interpreter. Second, A-Ed.
For these, the realistic evidence is measurement against `Dec` itself. That means a
grammar-directed generator that covers each `Dec` rule at its boundary, with golden outputs
computed from `Dec` (an executable `S_A`), not from either implementation. Python⇄Rust parity
alone cannot supply this (review I1).
- With such measurement, R1.2 and R1.7 would become **Argued + Measured against `S_A`**.
- Without it, they stay **Argued by reading**, with P⇄R agreement measured.
- The R1 theorem would become "Model-checked (bounded) above the decoder; Argued and Measured
  against `S_A` below it".

---

## 7. Findings and notes

**Findings: none.** No input class inside `dom(T_A)` was found on which `S_P` or `S_R` disagrees
with `S_A`, by reading, nor by R1b's measurement (§8: 0 disagreements on 32,352 in-domain steps).
The candidates examined:
- `str()` raising on a nested `key_id` (R1.3);
- the order of `ROLLBACK` and comparison on a replay (Py 1384–1385, which does not matter in the
  pure step);
- signing the request against signing the row (K4, R1.6a/b);
- `-0`, `Big` and boolean integers (R1.8);
- surrogate pairing at the document end (R1.2);
- the QUERY, SEED and SEED_CHALLENGE fall-through (R1.4);
- `INSERT OR REPLACE` touching other keys (I4).

Outside the domain, the known differences stay as the M2 design records them (§4.4): the depth
band, foreign rows, invalid configurations and leaf policy. The `O_transport` rows (the
ragged-EOF alert, alert descriptions, and TLS segmentation and unread-data termination) are
permitted differences under §1.9, not findings. Before R1b, "none" rested on reading only
(review I1); §8 adds the measurement against `S_A`, within its stated scope.

**CI-0, the client invariant for empty digests (from the (0, 0) note).** A receipt whose digest
is `""` is never counted as backing an operation or a registration, and it is never a repair
target.
- *Why it is needed.* One witness can sign two tuples at `(k, 0, 0)`: the QUERY answer `N₀`
  (digest `""`) and the registration `G_key` (a 64-hex digest). The signed body does not bind the
  operation, so the separation rests on the digest alone (I2″).
- *Where the runner's client enforces it today* (pinned runner; the client is
  `PinnedMTLSWitnessClient`, from 2172):
  - **Operations.** `attest_advance` (2408–2414) counts a receipt only if
    `receipt_states(r) == want`, the exact tuple with the request's digest (2411). That digest is
    a SHA-256 hexdigest from `vote_digest` or `advance_digest` (1303–1314), passed in at 3383–3384.
  - **Registration.**
    - In `register_key`, `N₀` is only "clean" in the query-first check (2447, 2453). Backing is
      counted only for `want` (2446, 2462–2463), whose digest is `registration_digest`.
    - So `N₀` is counted as "this key has no history", never as backing.
  - **Start-up.**
    - In `verify_continuity`, `behind()` excludes `N₀` (2564–2568).
    - The change-35 repair takes only a target with a non-empty digest (`x[-1]`, 2597).
    - `N₀` counts as an exact holder (2560–2562, 2595) only when the recorded target is itself
      the nothing-state (2554). That is the legacy path with no registration row, where nothing
      has been signed. It occurs when `bootstrap_registration` is off: the signer class defaults
      to `False` (2715), the node to `True` (3584). The behaviour is documented pre-change-30
      (§5.8). There, `N₀` is counted as "nothing was signed", not as backing an operation or a
      registration.
- *Status.* **Argued, by reading.** No test pins it.
- **A regression test is wanted.** The controller will place it in milestone 2's suites, and it
  is not written here. Its shape: a witness, or a faulty one, answers with an empty-digest receipt
  at `(0, 0)` and also with `G_key` or an operation tuple. The test checks that neither
  `attest_advance`, `register_key` nor the change-35 repair counts the empty-digest receipt toward
  a threshold.

**Note 2 (for the comparator).** The depth check in `compare.py` uses a bracket count over the
whole buffer, not `σ(f)` (K1). As K1 explains, the count is sound in the direction it is used. It
would also count an input with an early syntax error and deep brackets afterwards as over the
cap, so a bad exclusion could pass as a good one. The generator stays at depth 1,000 or less, so
that is not reachable today. The comparator should compute `σ(f)`.

**Note 3 (for the decoder's evidence).** The Python side of R1.2 rests on CPython's documented
behaviour, not on a re-reading of `Modules/_json.c` in this work. The parity measurement does
not test it against `S_A` (I1). An executable `S_A` (§6, Route 2) and a grammar-directed vector
set would give the first measurement against `S_A`. The vector set would cover every `Dec` rule
at its boundary, with golden outputs derived from `Dec`, not from either implementation.

---

## 8. R1b: an executable `S_A`, and both implementations measured against it

**What was built.** `verification/refinement/s_a.py` (stdlib) is `S_A` written from §1.1 to §1.5
and §1.9 of this document, not from either implementation:
- the frame of §1.3 (M1's consecutive 4096-byte chunks);
- `Dec`: a strict UTF-8 decoder written from RFC 3629, and an iterative JSON reader written from
  RFC 8259 with §1.3's refinements (four whitespace characters, BOM is `err`, `NaN`/`Infinity`/
  `-Infinity`, the number shape, more than 4,300 digits is `err`, the escapes and surrogate
  pairing, lone surrogates kept, last name wins, trailing data `err`, scan depth > 1,000 `deep`
  before any later error). Floats keep their exact decimal; Proto2 decides
  `binary64(x) = 2.0` exactly from 2.0's rounding interval `[2 − 2^-53, 2 + 2^-52]`;
- the domain check of §1.4 and §5 (D1, C1, C2, D3) over the decoded request;
- `T_A` (G0 to G7, the store rule W1/N1/P1/N2/W2);
- the writers `E`, `B` (keys sorted by code point, compact) and `L`, and the ping, refusal and
  unauthorised lines;
- Ed25519 sign and verify written from RFC 8032 §5.1 (cofactorless check, `S < L`), with
  `hashlib.sha512` for SHA-512 (A-SHA);
- the projection `β` onto `O_semantic`: authorisation, decision class and code, the post-state
  `α(X')(k)`, and for a receipt `(B, σ)`, plus the emitted line `L`.

It imports only `hashlib` and `fractions`; a test checks this and that it uses no JSON library,
no codec decoding and no built-in number or string conversion. Ed25519 choice: `S_A` signs with
its own RFC 8032 code, so its `σ` is computed, not copied, and each implementation's signature is
also verified on `S_A`'s `B` under the witness public key with `S_A`'s own verifier. That code
reproduces RFC 8032 §7.1 tests 1 to 3 (key, signature, verification, rejection of `S + L`). The
`openssl pkeyutl -verify` CLI agrees with `S_A`'s verifier on three receipt bodies and their
tampered copies.

**How it is compared.** `verification/refinement/test_s_a.py`. Each implementation runs through
its own decoder: Python through M1's reference adapter (the pinned runner's `Handler`), Rust
through M1's `woven-diff` (`kernel/target/release/woven-diff`, built with
`cargo build --locked --release`). `S_A` decodes the same frame itself. For every step,
`β(obs_P) = β(obs_R) = O_semantic(T_A)` and the abstract post-states must be equal, with values
compared with their types (`True`, `1` and `1.0` differ). `S_A` follows its own trajectory from
the vector's `initial`. Out-of-domain steps are classified by reason, not compared, but Rust's
`Excluded(depth_cap)` must coincide with `S_A`'s `deep` (K1). For PING and QUERY, R-M1 is
`OutOfScope` (§2.2): Python is compared with `S_A`, and R-M1's reported state must still equal
`S_A`'s.

**Vectors.** M1's 73 hand-written vectors; the 136 captured C1 to C4 vectors; and M1's seeded
mutations, generated by `gen_mutations.generate` with mutator seeds 20261128 + b, b = 0 to 3,
2,000 vectors each. These are the batches `run_extended.run_steps` makes at
`ParityMutatedTest`'s default seed 20261128.

**Result (Measured, 2026-11-29, CPython 3.13.18 and 3.12.3, identical counts).**

| Source | Vectors | Steps | Agree, P = R = `S_A` | Agree, P = `S_A` (R-M1 not projected: PING, QUERY) | Out of domain | Disagree |
|---|---|---|---|---|---|---|
| Hand-written | 73 | 76 | 72 | 2 | 2 (D1: scan depth > 1,000) | 0 |
| Captured C1–C4 | 136 | 1,660 | 1,368 | 292 | 0 | 0 |
| Mutated (seed 20261128) | 8,000 | 30,618 | 22,120 | 8,498 | 0 | 0 |
| **All** | **8,209** | **32,354** | **23,560** | **8,792** | **2** | **0** |

- Guards reached (in-domain steps): G1 35, G2 2,854, G3 654, G4 2,074, G5.1 340, G5.2 1,993,
  W1 4,961, N1 315, P1 225, N2 215, W2 9,169, G6 8,138, G7 1,379. G0 needs an unknown pin and is
  reachable only through R-M2, which this measurement does not drive.
- Signature checks: 36,848, each an implementation's `σ` verified on `S_A`'s `B` under the
  witness key, besides the byte equality of `σ` with `S_A`'s own signature.
- The two out-of-domain steps are `hw-depth-1001` and `hw-recursion-12000`. On the second the
  reference raises `RecursionError` (silence); both are outside `dom(T_A)` by D2.
- **Findings: none.** `S_A` was not adjusted to fit either implementation: the first full run was
  clean.

**Planted faults** (monkeypatched into `S_A` inside the test; the file is not edited). Each makes
the measurement fail over the hand-written and captured sources:
- dropping the regression check (N1 → W2): 3 disagreements, first `hw-reg-height`;
- accepting an equal-sequence conflict (N2 → W2): 5, first `hw-conflict-max_round`;
- swapping `lr` and `mr` in `B`: 492, first `hw-adv-fresh`, all in the evidence and the line.

**What this measures, and what it does not.**
- It is the first measurement of either implementation against `S_A`, not against each other, so
  a shared divergence from `S_A` on these inputs would now be seen (review I1).
- R-M1 only, with fixed 4096-byte chunks. R-M2's TLS framing, store and the G0 pin guard are not
  driven. For PING and QUERY only the reference is compared.
- Finitely many inputs. The vectors are M1's, not the grammar-directed boundary set of §6 and
  Note 3, although the hand-written set targets many `Dec` rules at their boundaries. `S_A`'s
  `Dec` could share a misreading of §1.3 with both implementations; a reading of §1.3 is the only
  check on that.
- Ed25519: `S_A`'s RFC 8032 code is checked against three RFC vectors and the openssl CLI. A-Ed
  remains an assumption beyond the inputs measured. `S_A` relies on A-SHA for SHA-512.

**Status change.** R1.2 and R1.7 become **Argued and Measured against `S_A`** (table, §0). Neither
is **Proved**, and the Theorem stays **Argued**.

**Reproduce** (about 90 s on one core):

```
cd kernel && cargo build --locked --release && cd ..
cd "$(mktemp -d)" && python3 -I <repo>/verification/refinement/test_s_a.py
```

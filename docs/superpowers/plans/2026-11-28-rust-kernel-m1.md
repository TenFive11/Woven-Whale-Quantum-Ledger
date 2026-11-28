# Rust kernel milestone 1 (unanchored ADVANCE parity): implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** a Rust implementation of the unanchored witness ADVANCE transition. It agrees byte for byte with the pinned Python reference handler on hand-written, captured and 20,000 seeded-mutation request steps.

**Architecture:**
- A dependency-light Rust workspace in `kernel/`:
  - `woven-kernel`, a pure library: a Python-compatible JSON reader, the canonical writers, key-ID rules, Ed25519 signing, and the transition;
  - `woven-diff`, a binary that turns vector files into observations.
- A stdlib Python harness in `verification/kernel_parity/`:
  - it executes the pinned runner's own `Handler` source with socket stand-ins to produce the reference observations;
  - a comparator diffs six fields.
- A new CI workflow runs both.

**Tech stack:**
- Rust 1.97.0, with `ed25519-dalek =3.0.0` and `sha2 =0.11.1`;
- CPython 3.13.18 and 3.12.3 (container) and 3.12 (CI), stdlib only;
- GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-11-28-rust-kernel-design.md` (approved 2026-11-28). Sections §5.1 to §5.7 and the decisions in §8 are binding.

## Global constraints

- **Reference pin.** The runner sha256 is `7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d` (commit `cdabdd1`).
  - `verification/run_p5_multiheight_testnet.py` is never edited.
  - The pinned handler is the oracle.
  - Where Rust and the reference disagree, Rust changes. An intentional divergence needs a recorded owner decision first.
- **Toolchain and crates.**
  - Toolchain `1.97.0`, set in `kernel/rust-toolchain.toml`.
  - `ed25519-dalek = "=3.0.0"`, `sha2 = "=0.11.1"`, and no other direct dependencies (no serde, no base64 crate).
  - `Cargo.lock` is committed. Every build and test uses `--locked`.
  - Every crate in the lock is at least 14 days old. `kernel/check_lock_age.py` checks that **whenever `Cargo.lock` is created or changed**. Each such run's output is appended to `docs/research/probes/kernel-m1/lock_age.out`, with the date and the lock's sha256.
  - Routine CI uses the locked build only and does not query publication dates (owner, 2026-11-28).
- **Review gate (owner, 2026-11-28).**
  - Each task's reviewer checks the task against the pinned Python handler (spec §5.1, the runner at the pin) and against D1 and D2, before the next task builds on it.
  - mTLS interoperability is milestone 2. O5.1 stays on hold.
- **Kernel code.** `#![forbid(unsafe_code)]` in both crates. `cargo clippy --locked --all-targets -- -D warnings` must be clean.
- **Python.** Stdlib only. Run with `python3 -I`, never `-O`, from a temp dir as the working directory.
- **D1.**
  - A configured or vector `bound_key_id` must fully match `[A-Za-z][A-Za-z0-9_.-]{0,63}`, and must not be any of `True`, `False`, `None`, `nan`, `inf`.
  - A non-string `key_id` in a request is a mismatch (`cross_validator_spoof_refused`).
- **D2.**
  - The depth cap is 1,000, with the root container at depth 1.
  - Above it, Rust returns outcome `excluded` with error `depth_cap`. The harness records the case beside the reference's observation and leaves it out of parity.
  - The mutation generator never exceeds depth 1,000.
- **Comparison.** Six fields are compared: `outcome`, `error`, `watermark_after`, `signed_body_b64`, `sig_hex`, `response_line_b64`.
  - A refusal never equals silence.
  - A step is `out_of_scope` by the branch the reference takes (PING, or QUERY with the bound key). Out-of-scope steps are counted, not compared, and do not count toward the 20,000.
- **Failure output.** On any parity failure, CI prints the mutation seed and the raw vector line.
- **Test seeds.** Seeds in vectors are fixed test values (`seed_hex`). No deployed key ever enters the repository.
- **CI.** A new workflow file `.github/workflows/kernel.yml`; `check.yml` is not edited. Actions are pinned by SHA (`actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`).
- **Process.**
  - `.claude/contract.json` for this milestone, with `base` set to the HEAD at start.
  - Tests first in every task.
  - `contract-reviewer` before the milestone is reported.
  - `state.json`, `claims.jsonl` and `sources.json` are edited with the Edit tool only.

## Golden values (from the pinned reference, CPython 3.13.18, both backends identical)

- **Inputs:**
  - seed: `bytes(range(32))`, i.e. `000102…1f`;
  - witness `wit1`, key `w1`;
  - state `(1, 3, 0, -1, "Nil", "ab"*32)`.
- **Public key:** `03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8`.
- **Signed body:**
  `{"d":"abababababababababababababababababababababababababababababababab","h":1,"k":"w1","lr":-1,"lv":"Nil","mr":0,"seq":3,"v":2,"w":"wit1"}`
- **Signature:**
  `3ec0bc8f71348748f8539e5768010c622d09f095f05856ff3d02d495218d41d9a728d22a48943a5ee5591f1a08f674972d623c397ad35c84cea21d611e5a4d0f`
- **Response line:**
  `{"ok": true, "v": 2, "witness_id": "wit1", "key_id": "w1", "height": 1, "max_seq": 3, "max_round": 0, "lock_round": -1, "lock_val": "Nil", "op_digest": "abababababababababababababababababababababababababababababababab", "sig_hex": "3ec0bc8f…4d0f"}\n`
  (the full signature above, then a newline).
- **Refusal line:** `{"ok": false, "error": "bad_request"}\n`
- **Escaping:** `canonical_json({"lv": "\u00e9\U0001F600\x7f/\"\\\n\x01"})` (Python source escapes) gives `{"lv":"\u00e9\ud83d\ude00\u007f/\"\\\n\u0001"}`.
- **RFC 8032 test 1:**
  - seed `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`;
  - public key `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`;
  - signature over the empty message: `e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b`.

## Review focus

Inputs the spec implies but does not spell out, most likely to bite first. Each gets a test in the task named.

1. **A newline inside a request, or on a 4,096-byte read boundary.** The reference reads `recv(4096)` chunks and stops only when the buffer *ends* with `\n`. A multi-line request under 4,096 bytes parses whole. A valid request whose 4,096th byte is `\n`, followed by junk, gets a receipt: the junk is never read. (Task 3, Task 6.)
2. **Requests at and over the read cap.** With fixed 4,096-byte reads, the buffer stops at exactly 65,536 bytes when no newline arrives, and then fails to parse, giving silence. (Task 3, Task 6.)
3. **Lock values outside printable ASCII.** Astral characters, DEL (U+007F), and an input `\/` escape. The value is stored and compared as code points, and signed as `\ud83d\ude00`, `\u007f`, `/`. (Task 2, Task 6.)
4. **Integer length at the 4,300-digit limit.** 4,300 digits (with or without `-`) is `bad_request`. 4,301 digits is silence. (Task 1, Task 6.)
5. **Unicode normalisation.** `é` (U+00E9) and `e` + U+0301 are different lock values. At an equal (height, seq) that is a conflict, with no normalisation. (Task 3, Task 6.)

---

### Task 1: Workspace, contract and the Python-compatible JSON reader

**Files:**
- Already in place before Task 1 (owner, 2026-11-28), and not to be rewritten by the task: `.claude/contract.json`, the milestone 1 contract. `base` is the commit that holds this amended plan. It sets:
  - `files_to_change`: `kernel/**`, `verification/kernel_parity/**`, `verification/test_kernel_parity.py`, `.github/workflows/kernel.yml`, `.gitignore`, `docs/superpowers/**`, `docs/research/**`, `.claude/state.json`;
  - `checks`: `npm run check`, `cargo test --locked --manifest-path kernel/Cargo.toml`;
  - `done_when`: copied from spec §5.7 items 1 to 9.
- Modify: `.gitignore`. Add `kernel/target/`.
- Create:
  - `kernel/rust-toolchain.toml`: channel `1.97.0`, components `clippy` and `rustfmt`, profile `minimal`;
  - `kernel/Cargo.toml`: a workspace with members `woven-kernel` and `woven-diff`, `resolver = "3"`, and `[workspace.dependencies]` with the two exact pins;
  - `kernel/woven-kernel/Cargo.toml`, `kernel/woven-kernel/src/lib.rs` (`#![forbid(unsafe_code)]`, `pub mod pyjson;`), and `kernel/woven-kernel/src/pyjson.rs`;
  - `kernel/check_lock_age.py`.
- Test: `kernel/woven-kernel/tests/pyjson.rs`.

**Interfaces:**
- Produces (`woven_kernel::pyjson`):
  - `pub struct PyStr(pub Vec<u32>)`: Python `str` as code points, which may hold U+D800 to U+DFFF.
    - `PyStr::from_str(&str) -> PyStr`;
    - `PyStr::eq_str(&self, &str) -> bool`;
    - `PyStr::utf8_len(&self) -> Option<usize>`, which is `None` if the string holds a surrogate.
    - It derives `Clone`, `PartialEq`, `Eq` and `Debug`.
  - `pub enum PyInt { Small(i64), Big }`. `Big` means outside `i64`.
  - `pub enum Value { Null, Bool(bool), Int(PyInt), Float(f64), Str(PyStr), Array(Vec<Value>), Object(Vec<(PyStr, Value)>) }`.
  - `Value::get(&self, key: &str) -> Option<&Value>`. It returns `None` for a missing key, and for any value that is not an object.
  - `pub enum ParseError { Syntax, IntTooLong, DepthCap }`.
  - `pub const MAX_INT_DIGITS: usize = 4300;` and `pub const DEPTH_CAP: usize = 1000;`.
  - `pub fn loads(text: &str) -> Result<Value, ParseError>`. It follows `json.loads` semantics and parses without recursion.
- Produces: `kernel/check_lock_age.py <Cargo.lock>`. It exits 0 only if every registry package's `created_at` (from `https://crates.io/api/v1/crates/{name}/{version}`, User-Agent `woven-kernel-lock-age-check`) is at least 14 days before today (UTC). Otherwise it prints each offender.

- [ ] **Step 1: Write the contract and the failing reader tests** in `tests/pyjson.rs`. Use a helper `nest(n)` that builds `{"x":` + `[`×(n−1) + `]`×(n−1) + `}`, so the depth is n. Each line is test: input → expected result.
  - `dup_keys_last_wins`: `{"a":1,"a":2}` → `get("a") == Int(Small(2))`, and the object has one entry. The line holding this rule ends with `// guard:last_key_wins`.
  - `ints`:
    - `9223372036854775807` → `Small(i64::MAX)`;
    - `9223372036854775808` → `Big`;
    - `-9223372036854775808` → `Small(i64::MIN)`;
    - twenty `9`s → `Big`;
    - `-0` → `Small(0)`.
  - `int_digit_limit`:
    - 4,300 `9`s → `Ok(Int(Big))`;
    - 4,301 → `Err(IntTooLong)`;
    - `-` and 4,300 → `Ok`;
    - `-` and 4,301 → `Err(IntTooLong)`.
  - `floats`:
    - `1.0` → `Float(1.0)`;
    - `20e-1` → `Float(2.0)`;
    - `1E5` → `Float(100000.0)`;
    - `1e400` → `Float(inf)`;
    - `-0.0` → `Float` with the sign bit set;
    - `NaN` → `Float(nan)`;
    - `Infinity` → `Float(inf)`;
    - `-Infinity` → `Float(-inf)`.
  - `syntax_errors`: each of these → `Err(Syntax)`:
    - `01`, `+1`, `.5`, `1.`, `-`, `-NaN`, `nul`, `nulll`, `tru`;
    - `[1,]`, `{"a":1,}`, `{'a':1}`, `{1:2}`, `{"a":1} x`;
    - an empty string, `"\n"`, a leading `\u{feff}`;
    - `"\u{a0}{}"` and `"\x0c{}"`.
  - `whitespace`: `" \t\r\n{\"a\":1}\n "` → `Ok`.
  - `strings`:
    - `"x\u{1}y"` (raw U+0001) → `Err(Syntax)`;
    - `"x\u{7f}y"` → `Ok`;
    - `"\/"` → `/`;
    - `"\x"` → `Err(Syntax)`;
    - `"\u12"` → `Err(Syntax)`.
  - `surrogates`:
    - `"\ud800"` → `[0xD800]`;
    - `"\ud83d\ude00"` and `"\uD83D\uDE00"` (six-character JSON escapes in the input text) → `[0x1F600]`;
    - `"\ud800\u0041"` → `[0xD800, 0x41]`;
    - `"\udc00"` → `[0xDC00]`;
    - `"\ud800\ud800"` → `[0xD800, 0xD800]`.
  - `depth`:
    - `nest(999)` and `nest(1000)` → `Ok`;
    - `nest(1001)` → `Err(DepthCap)`;
    - `[`×1001 + `]`×1001 → `Err(DepthCap)`;
    - `[[[x` → `Err(Syntax)`, because the syntax error comes before the cap.
  - `scalars_at_top`: `5` → `Int(Small(5))`; `[1]` → `Array`.
  - `get_on_non_object`: `Value::Array(vec![]).get("a") == None`.

- [ ] **Step 2: Run the tests and see them fail.**
  `cargo test --locked --manifest-path kernel/Cargo.toml --test pyjson`. The first build creates `Cargo.lock`.
  Expected: they fail to compile (`pyjson` items missing).

- [ ] **Step 3: Pin the lock.**
  - Run `cargo update --manifest-path kernel/Cargo.toml -p sha2 --precise 0.11.1`.
  - Then run `python3 -I kernel/check_lock_age.py kernel/Cargo.lock`.
  - For each offender, `cargo update -p <name> --precise <newest version ≥ 14 days old>`, until it exits 0.
  - Append the passing run's output to `docs/research/probes/kernel-m1/lock_age.out`, under a header line with the date and `sha256sum kernel/Cargo.lock`. Commit it with the lock.

- [ ] **Step 4: Implement `loads`.** Use an explicit stack, not recursion.
  - Whitespace is exactly space, `\t`, `\n` and `\r`.
  - Numbers follow the grammar `-?(0|[1-9]\d*)(\.\d+)?([eE][-+]?\d+)?`. With no fraction or exponent the number is an integer, and a digit count (sign excluded) over 4,300 gives `IntTooLong`. Otherwise it is `str::parse::<f64>` of the literal.
  - The literals are `NaN`, `Infinity` and `-Infinity`.
  - A high surrogate escape followed immediately by a low surrogate escape combines into one code point. Any other surrogate escape stays a lone code point.
  - The input is already `&str`, so UTF-8 validity is the caller's job.

- [ ] **Step 5: Run the tests and see them pass.** Same command. Expected: every `pyjson` test passes.

- [ ] **Step 6: Commit.**
  ```bash
  git add .gitignore kernel/rust-toolchain.toml kernel/Cargo.toml kernel/Cargo.lock kernel/check_lock_age.py kernel/woven-kernel
  git commit -m "Kernel M1: workspace, exact pins and the Python-compatible JSON reader (tests first)"
  ```

### Task 2: Canonical writers, key-ID rule and Ed25519

**Files:**
- Create: `kernel/woven-kernel/src/canonical.rs`, `src/keyid.rs` and `src/crypto.rs`, each added to `lib.rs`.
- Test: `kernel/woven-kernel/tests/canonical.rs`, `tests/keyid.rs` and `tests/crypto.rs`.

**Interfaces:**
- Consumes: `PyStr` (Task 1).
- Produces:
  - `canonical::write_str(out: &mut Vec<u8>, s: &PyStr)`: Python `json.dumps` string encoding with `ensure_ascii`, quotes included.
  - `pub enum Field<'a> { Null, Bool(bool), Int(i64), Str(&'a PyStr), Raw(&'a [u8]) }`. `Raw` is already-serialised JSON.
  - `canonical::dumps_sorted_compact(fields: &[(&str, Field)]) -> Vec<u8>`: `sort_keys=True` with separators `,` and `:`.
  - `canonical::dumps_default(fields: &[(&str, Field)]) -> Vec<u8>`: insertion order, with separators `, ` and `: `.
  - `keyid::key_id_conforms(s: &str) -> bool`.
  - `crypto::public_key(seed: &[u8; 32]) -> [u8; 32]` and `crypto::sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64]`.

- [ ] **Step 1: Write the failing tests.**
  - `canonical`:
    - the escaping golden value (Global constraints), via `dumps_sorted_compact(&[("lv", Str(..))])`;
    - `[0xD800]` → `"\ud800"`;
    - `\x08` → `\b`, `\x0c` → `\f`, `\r` → `\r`, `\t` → `\t`;
    - the golden signed body, from fields given in the order `v, w, k, h, seq, mr, lr, lv, d`, so sorting is tested;
    - `dumps_default(&[("ok", Bool(false)), ("error", Str("bad_request"))])` plus `\n` → the golden refusal line.
    - The escape rule's non-ASCII line ends with `// guard:ensure_ascii`, and the sort line with `// guard:sort_keys`.
  - `keyid`:
    - true: `w1`, `e1`, `a`, `true`, `Nan`, `inf1`, `A_b.c-d`, a 64-character ID;
    - false: a 65-character ID, `""`, `1a`, `-a`, `a b`, `é`, `True`, `False`, `None`, `nan`, `inf`.
  - `crypto`: RFC 8032 test 1 (public key and signature), and the golden public key and signature over the golden body.

- [ ] **Step 2: Run them and see them fail.**
  `cargo test --locked --manifest-path kernel/Cargo.toml --test canonical --test keyid --test crypto`.
  Expected: they fail to compile.

- [ ] **Step 3: Implement.**
  - **Escaping:**
    - `"` → `\"`, `\` → `\\`, `\n` → `\n`, `\r` → `\r`, `\t` → `\t`, U+0008 → `\b`, U+000C → `\f`;
    - any other code point below U+0020, or above U+007E, → `\uXXXX` with lower-case hex;
    - above U+FFFF, a surrogate pair.
  - **Integers** are decimal.
  - **Ed25519:** `ed25519_dalek::SigningKey::from_bytes(seed)`.

- [ ] **Step 4: Run them and see them pass.** Same command. Expected: all pass.

- [ ] **Step 5: Commit.**
  `git commit -m "Kernel M1: canonical writers, key-ID rule (D1), Ed25519 by ed25519-dalek; golden values from the pinned reference"`

### Task 3: The unanchored ADVANCE transition

**Files:**
- Create: `kernel/woven-kernel/src/witness/mod.rs` and `src/witness/advance.rs`.
- Test: `kernel/woven-kernel/tests/advance.rs`.

**Interfaces:**
- Consumes: Tasks 1 and 2.
- Produces (`woven_kernel::witness::advance`):
  - `pub const WITNESS_PROTOCOL: i64 = 2; READ_CHUNK: usize = 4096; READ_CAP: usize = 65536; LOCK_VAL_MAX: usize = 4096;`
  - `pub struct Watermark { pub height: i64, pub max_seq: i64, pub max_round: i64, pub lock_round: i64, pub lock_val: PyStr, pub op_digest: String }`. It derives `Clone`, `PartialEq` and `Debug`.
  - `pub enum Outcome { Receipt, Refusal(&'static str), Silence, OutOfScope, Excluded(&'static str) }`.
  - `pub struct Step { pub outcome: Outcome, pub watermark_after: Option<Watermark>, pub signed_body: Option<Vec<u8>>, pub signature: Option<[u8; 64]>, pub response_line: Option<Vec<u8>> }`.
    `watermark_after` is the stored watermark after the step: the prior one when nothing is stored.
  - `pub struct WitnessConfig`, and `WitnessConfig::new(witness_id: PyStr, bound_key_id: &str, seed: [u8; 32]) -> Result<WitnessConfig, ConfigError>`. `ConfigError::KeyId` is returned when `!key_id_conforms`.
  - `pub fn read_request(data: &[u8]) -> &[u8]`.
  - `pub fn advance(cfg: &WitnessConfig, prior: Option<&Watermark>, data: &[u8]) -> Step`.

- [ ] **Step 1: Write the failing tests.**
  - The setup is `cfg = WitnessConfig::new(PyStr::from_str("wit1"), "w1", seed 00..1f).unwrap()`.
  - `req(..)` builds a valid request line: `op ADVANCE`, `v 2`, `key_id w1`, height 1, seq 3, `max_round` 0, `lock_round` −1, `lock_val "Nil"`, digest `"ab"`×32, then `\n`. Its arguments override fields, or splice raw JSON text for a field.
  - Unless a test says otherwise, `watermark_after` equals the prior watermark.

  **Receipts and state:**
  - `valid_from_nothing`: `Receipt`. The watermark is the golden state. The signed body, signature and response line equal the golden values.
  - `exact_replay`: the same `Step` again, with prior = golden state.
  - `equal_seq_conflict`: for each of `max_round`=1, `lock_round`=0, `lock_val "X"` and digest `"cd"`×32, the result is `Refusal("conflicting_equal_sequence_advance")`. The guard line ends `// guard:equal_seq`.
  - `regressions`: height 0 (prior height 1); seq 2; height 2 with seq 2 → `Refusal("monotonic_regression")`. The guard line ends `// guard:monotonic`.
  - `seq_up_round_down`: prior (1,3,5,…) and a request at seq 4 with `max_round` 0 → `Receipt`, stored.

  **Dispatch:**
  - `spoof`: `key_id` `"w2"`, `5`, `null`, or missing → `Refusal("cross_validator_spoof_refused")`.
  - `ops`:
    - `PING` → `OutOfScope`. This applies even with another `key_id`, because PING comes before the key check.
    - `QUERY` with `w1` → `OutOfScope`; `QUERY` with `w2` → spoof refusal.
    - `SEED`, `SEED_CHALLENGE`, `["ADVANCE"]`, and a missing op → `Refusal("unknown_op")`.
  - `protocol`: `v` missing, `3` or `true` → `Refusal("unsupported_protocol")`; `v` `2.0` or `20e-1` → `Receipt`.

  **Field checks:**
  - `bad_request`: each of these → `Refusal("bad_request")`. The bool line ends `// guard:bool_not_int`.
    - height `true`, `1.0`, `-1`, `NaN`, or 30 digits;
    - seq `9223372036854775808`;
    - `max_round` −2;
    - `lock_val` `""`, 4,097 ASCII bytes, `"\ud800"`, `5`, or 2,049 × `é`;
    - digest upper-case, 63 hex digits, or 65.
  - `bounds_ok`: each of these → `Receipt`:
    - `max_round` 9223372036854775807;
    - `lock_val` of 4,096 ASCII bytes, or 2,048 × `é`;
    - height `-0` (stored as 0, with prior none).
  - `int_digits`: height with 4,300 digits → `bad_request`; 4,301 → `Silence`.
  - `dup_keys`: seq given as 3, then as 4 → stored seq 4. Op given as `"PING"`, then as `"ADVANCE"` → `Receipt`.
  - `no_normalisation`: prior `lock_val` `é` (U+00E9), then a request at the same height and seq with `"é"` → conflict.
  - `astral_del_solidus`: `lock_val "a\/b\ud83d\ude00\u007f"` (JSON escapes in the request) → `Receipt`, stored as code points `a`, `/`, `b`, U+1F600, U+007F. The body contains `"lv":"a/b\ud83d\ude00\u007f"`.

  **Silence:** each of these → `Silence`, with nothing sent. The silence return ends `// guard:silence`.
  - an empty buffer;
  - `"\n"`;
  - invalid UTF-8 `ff`;
  - an encoded surrogate `ed a0 80`;
  - `[1]\n`;
  - a leading BOM;
  - trailing data;
  - a raw U+0001 inside a string;
  - `01`;
  - a truncated request.

  **Depth and reading:**
  - `depth`: a valid request with an extra field `"x"` nested so the whole document has depth 999 or 1,000 → `Receipt`; 1,001 → `Excluded("depth_cap")`.
  - `read_loop` (Review focus 1 and 2):
    - a valid request with `\n` inside, under 4,096 bytes → `Receipt`;
    - `read_request` on a valid request padded with spaces to 4,095 bytes, then `\n`, then `"junk"` → its first 4,096 bytes; and `advance` on it → `Receipt`;
    - `read_request` on 70,000 bytes with no newline → length 65,536; and `advance` → `Silence`.

- [ ] **Step 2: Run them and see them fail.**
  `cargo test --locked --manifest-path kernel/Cargo.toml --test advance`. Expected: they fail to compile.

- [ ] **Step 3: Implement `advance`.** Follow spec §5.1 in this order:
  1. read loop;
  2. empty → silence;
  3. UTF-8 (`std::str::from_utf8`) → silence on error;
  4. `loads`: `Syntax` or `IntTooLong` → silence; `DepthCap` → `Excluded("depth_cap")`;
  5. not an object → silence;
  6. op `"PING"` (string equality) → `OutOfScope`;
  7. `key_id` a string equal to the bound ID, otherwise spoof;
  8. ADVANCE, then the protocol check (Python `== 2`: `Int(Small(2))`, or `Float` equal to 2.0);
  9. storable (Python's `witness_request_storable`, with bool not an int);
  10. store rules (`witness_store_advance`);
  11. `QUERY` → `OutOfScope`;
  12. anything else → `unknown_op`.

  A receipt's body uses keys `v w k h seq mr lr lv d`. Its response line uses keys `ok v witness_id key_id height max_seq max_round lock_round lock_val op_digest sig_hex`, then `\n`.

- [ ] **Step 4: Run them and see them pass.**
  `cargo test --locked --manifest-path kernel/Cargo.toml`, then `cargo clippy --locked --all-targets --manifest-path kernel/Cargo.toml -- -D warnings`. Expected: all pass, with no warnings.

- [ ] **Step 5: Commit.**
  `git commit -m "Kernel M1: unanchored ADVANCE transition (spec 5.1), guard markers for the mutant check"`

### Task 4: `woven-diff`, from vectors to observations

**Files:**
- Create:
  - `kernel/woven-diff/Cargo.toml`;
  - `src/main.rs` (`#![forbid(unsafe_code)]`);
  - `src/b64.rs`, `src/vector.rs`, `src/obs.rs`.
- Test: `kernel/woven-diff/tests/cli.rs`, plus unit tests in `b64.rs`.

**Interfaces:**
- Consumes: Task 3's `advance`, `WitnessConfig`, `Watermark` and `Step`; `canonical::Field::Raw` for nesting.
- Produces:
  - The CLI `woven-diff <vectors.jsonl>`. It writes one observation per step to stdout, as JSON lines.
  - It exits 2 with `vector <id>: <reason>` on stderr for an invalid vector, including a non-conforming `bound_key_id`.
  - **Vector fields** (spec §5.5): `id`, `source`, `provenance`, `witness_id`, `bound_key_id`, `seed_hex`, `initial`, `steps[].request_b64`. It ignores `steps[].expected_response_b64`.
  - **Observation fields:**
    - `id`, `step` (0-based), `impl` `"rust"`;
    - `outcome`: one of `receipt`, `refusal`, `silence`, `out_of_scope`, `excluded`;
    - `error`: the refusal string or `depth_cap`, otherwise `null`;
    - `watermark_after`: an object `{height, max_seq, max_round, lock_round, lock_val, op_digest}` or `null`;
    - `signed_body_b64`, `sig_hex`, `response_line_b64`: strings or `null`.
  - The state carries from step to step: each step's `watermark_after` is the next step's prior.

- [ ] **Step 1: Write the failing tests.**
  - `b64`:
    - `""` ↔ `""`, `f` ↔ `Zg==`, `foobar` ↔ `Zm9vYmFy`;
    - decoding `Zm9v!` is an error, and so is `Zg=` (bad padding).
  - `cli` (run `env!("CARGO_BIN_EXE_woven-diff")` on a temp file):
    - A two-step vector (the golden request twice) gives two lines, each with `"outcome":"receipt"`, the golden `sig_hex`, and the golden response line in base64.
    - A vector with `bound_key_id` `"True"` exits 2, with stderr containing its id.

- [ ] **Step 2: Run them and see them fail.** `cargo test --locked --manifest-path kernel/Cargo.toml -p woven-diff`. Expected: they fail to compile.

- [ ] **Step 3: Implement.** Read vectors with `pyjson::loads`. Base64 is the standard alphabet, with padding required.

- [ ] **Step 4: Run them and see them pass.** Same command, plus clippy. Expected: all pass.

- [ ] **Step 5: Commit.** `git commit -m "Kernel M1: woven-diff vector runner"`

### Task 5: The reference adapter and the vector loader

**Files:**
- Create: `verification/kernel_parity/vectors.py` and `verification/kernel_parity/reference_adapter.py`.
- Test: `verification/test_kernel_parity.py`. It puts `verification/kernel_parity` on `sys.path` explicitly, because of `-I`.

**Interfaces:**
- Produces (`vectors.py`):
  - `KEY_ID_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")` (used with `fullmatch`) and `RESERVED = frozenset({"True","False","None","nan","inf"})`;
  - `key_id_conforms(s) -> bool`;
  - `class VectorError(ValueError)`;
  - `load_vectors(path) -> list[dict]`. It reads `.jsonl` or `.jsonl.gz`, and validates unique ids, the source, a conforming `bound_key_id`, a 64-hex `seed_hex`, the shape of `initial`, and base64 `request_b64` for each step;
  - `dump_vector(v) -> str` (one JSON line);
  - `request_bytes(step) -> bytes`;
  - `json_depth(data: bytes) -> int`: the maximum container nesting outside strings, honouring escapes.
- Produces (`reference_adapter.py`):
  - `PIN_SHA256` (the pin);
  - `class PinError(RuntimeError)`;
  - `load_reference(runner: Path, pin: str = PIN_SHA256) -> ModuleType`. It registers the module in `sys.modules` under a unique name before running it;
  - `handler_source(module_text: str) -> str`;
  - `class Reference(module, handler_src)` with `.run_vector(vector) -> list[dict]` and `.stub_calls: list[str]`.
  - **Observations** carry the Task 4 fields, plus:
    - `impl` `"python-<platform.python_version()>"`;
    - `escaped`: the exception type name, or `None`;
    - `branch`: one of `ping`, `query`, `advance_store`, `other`;
    - `env`: `{runner_sha256, python, libcrypto: ssl.OPENSSL_VERSION, sign_backend: module.ED25519_BACKEND, pure_sig, libcrypto_sig}`.
  - **Branch** is set by instrumenting the exec namespace:
    - `FakeSock.version` called → `ping`;
    - otherwise a wrapped `witness_store_advance` called → `advance_store`;
    - otherwise the wrapped `sign_receipt` called → `query`;
    - otherwise → `other`.
  - **Outcome:**
    - `ping` or `query` → `out_of_scope`;
    - otherwise nothing sent → `silence`;
    - otherwise the response's `ok` true → `receipt`, false → `refusal` with its `error`.
  - **Signatures:**
    - `signed_body_b64` comes from wrapping `module.ed25519_sign_any`;
    - `pure_sig` is `module.ed25519_sign(seed, body).hex()`;
    - `libcrypto_sig` is `module._LIBCRYPTO.sign(seed, body).hex()`, or `None` when there is no libcrypto.

- [ ] **Step 1: Write the failing tests** in `verification/test_kernel_parity.py`.
  - `PinTest`:
    - `test_the_pinned_runner_loads`;
    - `test_a_runner_with_another_hash_is_refused`: a temp copy with `#\n` appended raises `PinError`, and the message names both hashes.
  - `HandlerSourceTest.test_the_handler_is_extracted_whole`:
    - the source starts with `class Handler(socketserver.BaseRequestHandler):`;
    - it contains `def handle(self) -> None:`, the `except (ssl.SSLError, OSError, json.JSONDecodeError, KeyError, ValueError, TypeError, AttributeError):` line and `ssock.close()`.
  - `HandlerExecTest`:
    - `test_a_changed_handler_line_changes_the_observation`: a temp copy with `"unknown_op"` → `"unknown_opX"`, loaded with `pin=` its own hash. A `SEED` vector then gives `error == "unknown_opX"`; the pinned runner gives `"unknown_op"`.
    - `test_stubs_are_never_called`: after the Task 6 vectors, `stub_calls == []`. Until Task 6 it runs over a three-vector inline set.
  - `ReferenceGoldenTest.test_the_golden_receipt`: the golden request on wit1, w1 and seed `00..1f` gives the golden body, signature and response line. `pure_sig == libcrypto_sig == sig_hex`.
  - `VectorLoaderTest`:
    - `key_id_conforms` returns the same true/false table as Task 2's `keyid` test;
    - `load_vectors` refuses a non-conforming `bound_key_id`, a duplicate id and a 63-hex seed, each with the vector's id in the message.
  - `JsonDepthTest`:
    - `{"x":[[]]}` → 3;
    - `"[[["` inside a string → 0;
    - `{"a":"\"["}` → 1.

- [ ] **Step 2: Run them and see them fail.** `cd "$(mktemp -d)" && python3 -I /home/user/Woven-Whale-Quantum-Ledger/verification/test_kernel_parity.py`. Expected: import errors.

- [ ] **Step 3: Implement.** Follow spec §5.4: the stand-ins and the closure names, as the spike in the spec did.

- [ ] **Step 4: Run them and see them pass,** on `python3.13` and `python3.12`. Expected: OK on both.

- [ ] **Step 5: End-to-end smoke gate (owner, 2026-11-28).** This must pass before Task 6 expands the corpus.
  - Add `SmokeParityTest.test_one_receipt_and_one_refusal_end_to_end` to the test file. It does not use the comparator, which does not exist yet.
  - It uses two inline vectors:
    - the golden request: an accepted ADVANCE;
    - the golden request with seq 2 after a prior at seq 3: `monotonic_regression`.
  - It runs them through `Reference.run_vector` and through the built `woven-diff`, called directly with `subprocess`.
  - It asserts the six fields are equal, field by field, with the golden values, on both Pythons.

- [ ] **Step 6: Commit.** `git commit -m "Kernel M1: reference adapter runs the pinned Handler source; vector loader (D1); end-to-end smoke gate"`

### Task 6: Comparator, hand-written vectors and parity

**Files:**
- Create:
  - `verification/kernel_parity/compare.py`;
  - `verification/kernel_parity/make_handwritten.py`;
  - `verification/kernel_parity/vectors/handwritten.jsonl` (its output, committed).
- Modify: `verification/test_kernel_parity.py`. Add test classes.

**Interfaces:**
- Consumes: Tasks 4 and 5.
- Produces (`compare.py`):
  - `FIELDS = ("outcome","error","watermark_after","signed_body_b64","sig_hex","response_line_b64")`;
  - `@dataclass Report: compared: int; out_of_scope: int; excluded: list[dict]; bad_exclusions: list[dict]; disagreements: list[dict]`;
  - `compare(py_obs, rs_obs, vectors_by_id) -> Report`. The rules:
    - observations are matched on `(id, step)`, and a missing side is a disagreement on field `missing`;
    - Rust `excluded` needs `json_depth(request) > 1000`, otherwise it is a bad exclusion. It is recorded with the Python observation and not compared;
    - if exactly one side is `out_of_scope`, that is a disagreement on `outcome`. Both sides out of scope is counted;
    - everything else is compared on `FIELDS`.
  - `run_rust(binary: Path, vectors_path: Path) -> list[dict]`;
  - `rust_binary() -> Path`. It uses `$KERNEL_DIFF_BIN`, else `kernel/target/release/woven-diff`. If missing, the test **fails** with `build with: cargo build --locked --release --manifest-path kernel/Cargo.toml`; it never skips;
  - `format_failure(disagreement, vector) -> str`. It includes the vector's provenance (and the mutator seed) and `dump_vector(vector)`.
- Produces: `make_handwritten.py` writes the vectors below, deterministically, all with `witness_id` `wit1`, `bound_key_id` `w1` and seed `00..1f`.
  - Receipts and state: `hw-adv-fresh`, `hw-adv-over-prior`, `hw-replay`, `hw-conflict-{max_round,lock_round,lock_val,op_digest}`, `hw-reg-height`, `hw-reg-seq`, `hw-reg-height-up-seq-down`, `hw-seq-up-round-down`.
  - Dispatch: `hw-spoof-{other,int,null,missing}`, `hw-proto-{missing,3,true,float-2.0,20e-1}`.
  - Field checks: `hw-bad-height-{bool,float,neg,nan,30digits}`, `hw-bad-seq-2p63`, `hw-ok-mr-2p63m1`, `hw-bad-mr-m2`, `hw-bad-lv-{empty,4097,surrogate,int,2049-eacute}`, `hw-ok-lv-{4096,2048-eacute}`, `hw-bad-digest-{upper,63,65}`, `hw-ok-height-neg0`.
  - Parsing quirks: `hw-int-4300`, `hw-int-4301`, `hw-dup-seq`, `hw-dup-op`, `hw-inf-v`, `hw-nfc-nfd-conflict`, `hw-lv-astral-del-solidus`.
  - Silence: `hw-sil-{empty,newline,invalid-utf8,encoded-surrogate,non-object,bom,trailing,ctrl-in-string,leading-zero,truncated}`.
  - Reading: `hw-read-newline-mid`, `hw-read-chunk-boundary`, `hw-read-cap`.
  - Ops: `hw-ping`, `hw-query-bound`, `hw-query-other`, `hw-seed`, `hw-seed-challenge`, `hw-op-list`, `hw-op-missing`.
  - Depth: `hw-depth-{999,1000,1001}` and `hw-recursion-12000`.

- [ ] **Step 1: Write the failing tests.**
  - `HandwrittenFileTest.test_the_committed_file_is_the_generators_output`.
  - `CoverageTest.test_every_outcome_and_error_is_reached`:
    - the Python observations reach `receipt`, `refusal`, `silence` and `out_of_scope`, and the Rust ones reach `excluded`;
    - the errors reached are exactly `cross_validator_spoof_refused`, `unsupported_protocol`, `bad_request`, `monotonic_regression`, `conflicting_equal_sequence_advance` and `unknown_op`;
    - `storage_error` is asserted absent and listed as unreachable in memory.
  - `ParityHandwrittenTest.test_python_and_rust_agree`: no disagreements and no bad exclusions. On failure it prints `format_failure` for each.
  - `DepthTest.test_999_1000_1001`: 999 and 1,000 are a receipt on both sides; 1,001 and 12,000 are Rust `excluded` and are in `report.excluded`. The 12,000 case's Python observation has `escaped == "RecursionError"`.
  - `SigningTest.test_backends_and_rust_sign_identically`: on every receipt, `pure_sig == sig_hex == rust sig_hex`, and so does `libcrypto_sig` when present.
  - `ComparatorSelfTest`: changing each of the six fields on one side is reported; a missing step is reported; a Rust `excluded` with depth 3 is a bad exclusion; a one-sided `out_of_scope` is reported.
  - `HandlerExecTest.test_stubs_are_never_called`: now runs over the whole hand-written set.

- [ ] **Step 2: Run them and see them fail.** Same command as Task 5. Expected: failures on the missing file and modules.

- [ ] **Step 3: Implement `compare.py` and `make_handwritten.py`, then generate the file.**
  `python3 -I verification/kernel_parity/make_handwritten.py verification/kernel_parity/vectors/handwritten.jsonl`

- [ ] **Step 4: Run and fix.**
  - Run `cargo build --locked --release --manifest-path kernel/Cargo.toml`, then the suite, on `python3.13` and `python3.12`.
  - On a disagreement, fix Rust, never the reference. Add the case to `make_handwritten.py` if it is new.
  - If the reference's behaviour looks wrong, Rust still reproduces it. Record it in `kernel/FINDINGS.md` for a later protocol decision.
  - Expected: OK on both Pythons.

- [ ] **Step 5: Commit.** `git commit -m "Kernel M1: comparator and hand-written vectors; Python 3.13/3.12 and Rust agree"`

### Task 7: Seeded mutations

**Files:**
- Create: `verification/kernel_parity/gen_mutations.py` and `verification/kernel_parity/run_extended.py`.
- Modify: `verification/test_kernel_parity.py`.

**Interfaces:**
- Consumes: `load_vectors`, `dump_vector`, `json_depth` and `compare`.
- Produces:
  - `OPERATORS: tuple[str, ...]` covers:
    - bytes: `flip_bit`, `insert_byte`, `delete_byte`, `truncate`, `duplicate_span`;
    - JSON: `dup_key`, `respell_number`, `escape_string`, `retype_field`, `drop_field`, `add_field`, `whitespace`, `op_change`, `key_change`;
    - sequences: `seq_replay`, `seq_conflict`, `seq_regression`.
  - What some of them produce:
    - `respell_number`: `N.0`, `Ne0`, a leading `0`, `-0`, 30 digits, 4,300 or 4,301 digits, `true`, `false`, `NaN`, `Infinity`;
    - `escape_string`: `\u` for ASCII, `\/`, a lone surrogate, an astral pair, a raw control character, DEL;
    - `add_field`: nesting up to depth 1,000, never more;
    - `whitespace`: JSON and non-JSON whitespace, a BOM, trailing data;
    - `op_change`: `ADVANCE`, `PING`, `QUERY`, `SEED`, an unknown op, a non-string op.
  - `generate(parents: list[dict], seed: int, n_vectors: int) -> list[dict]`:
    - deterministic: `random.Random(seed)`;
    - ids `mut-<seed>-<n>`;
    - `provenance = {"parent", "mutator_seed", "ops"}`;
    - asserts `json_depth ≤ 1000` on every request.
  - `minimise(vector, still_fails) -> dict`: removes byte chunks from each request, then drops steps, while `still_fails` holds.
  - `run_extended.py --steps N [--seed S]`: prints the seed first, then the report, and writes minimised disagreements to stdout as vector lines.

- [ ] **Step 1: Write the failing tests.**
  - `MutationGeneratorTest`:
    - `test_deterministic`: the same seed gives identical lines;
    - `test_every_operator_is_used` within 2,000 vectors;
    - `test_depth_bound`.
  - `ParityMutatedTest.test_20000_seeded_steps_agree`:
    - the seed is `$KERNEL_PARITY_SEED`, default `20261128`; the step count is `$KERNEL_PARITY_STEPS`, default 20,000;
    - the parents are the hand-written vectors, plus the captured ones once Task 8 lands;
    - it generates batches until `report.compared ≥ steps`;
    - it asserts no disagreements and no bad exclusions;
    - the failure message starts with `seed=<seed>`, then `format_failure` and the minimised vector for at most 5 disagreements.

- [ ] **Step 2: Run them and see them fail.** Expected: import error.

- [ ] **Step 3: Implement,** then run the suite. For each disagreement:
  1. minimise it;
  2. add the minimised case to `make_handwritten.py`;
  3. regenerate the file;
  4. fix Rust;
  5. rerun until OK on both Pythons.

- [ ] **Step 4: Run the extended run.**
  `python3 -I verification/kernel_parity/run_extended.py --steps 200000` (a random seed, printed). Save its output to `docs/research/probes/kernel-m1/extended.out`. Expected: 0 disagreements.

- [ ] **Step 5: Commit.** `git commit -m "Kernel M1: seeded mutations (20,000 in CI, seed printed on failure); extended run"`

### Task 8: Captured requests from the P5 campaigns

**Files:**
- Create:
  - `verification/kernel_parity/capture.py`;
  - `verification/kernel_parity/vectors/captured.jsonl.gz` (gzip with `mtime=0`);
  - `verification/kernel_parity/vectors/README.md` (sha256, vector and step counts per campaign, and how to regenerate).
- Modify: `verification/test_kernel_parity.py`.

**Interfaces:**
- Consumes: the pinned module (`load_reference`), `TestnetRig`, `MeshPKI`, `run_all_campaigns`.
- Produces:
  - **`RecordingProxy(witness_id, listen_port, upstream_port, pki, pin_to_vid)`:**
    - a threaded TLS 1.3 server on 127.0.0.1 presenting the witness's own certificate, requiring a client certificate from the rig's CA;
    - for each connection, it maps the client certificate's sha256 to its validator and connects upstream with **that validator's** certificate and key, checking the witness's pin;
    - it forwards raw bytes both ways until upstream closes;
    - it records `(rig_index, witness_id, vid, t_start, t_end, request_bytes, response_bytes)`.
  - **`capture_campaigns(out: Path) -> dict`:**
    - it replaces the module's `TestnetRig` with a subclass for the run. The subclass starts a proxy per witness and points `_endpoint(w)["port"]` at it, then calls `run_all_campaigns()`;
    - it writes one vector per (rig, witness, validator), with `initial` null, `seed_hex` `rig.witness_seed(w).hex()` (a test seed) and `source` `captured`;
    - provenance is `{campaign, rig_index, ordered}`, where `ordered` is false if two exchanges for that pair overlapped in time;
    - each step carries `expected_response_b64` (the real daemon's reply, or `""` for none).
  - The CLI is `python3 -I verification/kernel_parity/capture.py --out <path>`.

- [ ] **Step 1: Write the failing tests.**
  - `CapturedReplayTest.test_the_adapter_reproduces_the_real_daemons_replies`: for every vector with `ordered` true, each step's Python `response_line_b64` equals `expected_response_b64`. Silence matches `""`.
  - `ParityCapturedTest.test_python_and_rust_agree_on_captured_requests`: no disagreements; at least one vector from each of `C1` to `C4`; and the step count is printed.

- [ ] **Step 2: Run them and see them fail.** Expected: the captured file is missing.

- [ ] **Step 3: Implement,** then run the capture.
  `python3 -I verification/kernel_parity/capture.py --out verification/kernel_parity/vectors/captured.jsonl.gz`

- [ ] **Step 4: Run them and see them pass** on both Pythons. Add the captured vectors as mutation parents in `ParityMutatedTest`. Expected: OK.

- [ ] **Step 5: Commit.** `git commit -m "Kernel M1: captured C1-C4 requests (each client's own identity), real replies reproduced by the adapter, parity"`

### Task 9: The harness catches faults (Rust mutants)

**Files:**
- Create:
  - `kernel/mutants/run_mutants.py`;
  - `docs/research/probes/kernel-m1/rust_mutants.out`.

**Interfaces:**
- Consumes: the `// guard:<name>` markers from Tasks 1 to 3, `compare`, `load_vectors`, `Reference`.
- Produces: `run_mutants.py <repo> <workdir>`. It has seven mutants, keyed by marker.

  | Marker | What the mutant does | Intended comparison: (vector, field) that must disagree |
  |---|---|---|
  | `monotonic` | drops the regression check | (`hw-reg-seq`, `outcome`) |
  | `equal_seq` | treats an equal (height, seq) as an advance | (`hw-conflict-lock_val`, `outcome`) |
  | `last_key_wins` | keeps the first value | (`hw-dup-seq`, `watermark_after`) |
  | `ensure_ascii` | writes non-ASCII as raw UTF-8 | (`hw-lv-astral-del-solidus`, `signed_body_b64`) |
  | `sort_keys` | keeps insertion order | (`hw-adv-fresh`, `signed_body_b64`) |
  | `bool_not_int` | accepts a bool as an integer | (`hw-bad-height-bool`, `outcome`) |
  | `silence` | returns `Refusal("bad_request")` | (`hw-sil-invalid-utf8`, `outcome`) |

  - Each mutant replaces exactly the one line carrying the marker with a replacement line kept in `MUTANTS`. The script fails if a marker is not found exactly once.
  - It copies `kernel/` without `target/`, builds with `cargo build --locked --offline --release`, runs `woven-diff` on the hand-written vectors, and compares against Python observations computed once.
  - The unmutated copy must give 0 disagreements.
  - **A mutant counts as caught only if** the report holds a disagreement on its intended (vector, field) (owner, 2026-11-28). Disagreements elsewhere are printed but do not count.
  - It prints, for each mutant, the intended comparison and whether it disagreed. Then it prints `N of 7 mutants caught at their intended comparison`, and exits non-zero unless N is 7.

- [ ] **Step 1: Write `run_mutants.py` with its self-check.** The unmutated copy must pass, and each marker must be found exactly once.

- [ ] **Step 2: Run it and save the output.**
  `python3 -I kernel/mutants/run_mutants.py . "$(mktemp -d)" | tee docs/research/probes/kernel-m1/rust_mutants.out`
  Expected: `7 of 7 mutants caught at their intended comparison`.

- [ ] **Step 3: Commit.** `git commit -m "Kernel M1: 7 of 7 Rust mutants caught at their intended comparison"`

### Task 10: CI, documents, state, claims and review

**Files:**
- Create:
  - `.github/workflows/kernel.yml`;
  - `kernel/README.md`;
  - `docs/research/probes/kernel-m1/README.md`, plus the parity logs (`parity.py313.out`, `parity.py312.out`, `lock_age.out`).
- Modify (Edit tool): `.claude/state.json`, `docs/research/claims.jsonl`, `docs/research/sources.json`.

**Interfaces:**
- Consumes: everything above.
- Produces: the CI job `kernel-parity`:
  - it runs on `ubuntu-24.04`, `timeout-minutes: 25`, on push and pull request;
  - checkout is pinned by SHA;
  - working directory `kernel`: `rustup show` (installs 1.97.0 from `rust-toolchain.toml`), then `cargo build --locked --release`, `cargo clippy --locked --all-targets -- -D warnings` and `cargo test --locked`. CI does not query publication dates; the lock-age record is `docs/research/probes/kernel-m1/lock_age.out`;
  - then, from the repository root, `KERNEL_DIFF_BIN=kernel/target/release/woven-diff python3 -I verification/test_kernel_parity.py`.

- [ ] **Step 1: Write the workflow and the READMEs.**
  - The probe README states what each log shows: the Python versions, libcrypto, counts per source, out-of-scope and excluded counts, the mutants and the extended-run seed.
  - It also states what is not claimed: transport, verification policy and correctness.

- [ ] **Step 2: Record the decisions and the claim.**
  - In `state.json`:
    - decisions: the design approval, D1 tightened, D2 (a), and the M1 result;
    - `next`: M2;
    - `updated`.
  - A new claim, `c096`: agreement on the stated vector counts, with source `repo:kernel-m1-2026-11-28` added to `sources.json`.
  - Run `npm run claims`.

- [ ] **Step 3: Run every check.**
  - `npm run check`;
  - the three `cargo` commands;
  - the parity suite on `python3.13` and `python3.12`;
  - `git push`, then confirm the `kernel-parity` job passes.
  - Expected: all green.

- [ ] **Step 4: Run the contract-reviewer** against `.claude/contract.json`, and fix every BLOCKING item.

- [ ] **Step 5: Commit and push.**
  `git commit -m "Kernel M1: CI workflow, evidence, state and claim c096"`, then push to `claude/superpowers-workflow-install-jfz2iv`.

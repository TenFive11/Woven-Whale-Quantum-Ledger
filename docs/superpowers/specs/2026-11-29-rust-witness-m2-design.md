# Milestone 2: a Rust witness that can replace the Python witness (design)

Date: 2026-11-29. Status: design from the owner's M2 ruling, revised after a builder check (9 corrections and 8 gaps, from measurements on the reference, OpenSSL 3.5.9, rustls 0.23.46 and strace 6.8). Builds on
`2026-11-28-rust-kernel-design.md` (M1, done at `a616149`: 228,734 compared steps, 0
disagreements, 7 of 7 planted faults).

## 1. Intent

The owner's objective for M2, verbatim: "The architectural objective is no longer simply to
demonstrate that Rust calculates the same transition as Python. It is to demonstrate that Rust can
replace a real Python witness without changing its externally observable protocol behavior,
authorization boundaries or durable state."

The first acceptance test puts the pinned, unmodified Python client
(`PinnedMTLSWitnessClient` in `verification/run_p5_multiheight_testnet.py`, sha256
`7fa457b6…eb9d`) against a real Rust unanchored witness over pinned mTLS. It compares receipt
bytes, refusals and silence with a Python witness given the same requests, then checks that the
watermark survives a restart.

## 2. Rulings this design implements (owner, 2026-11-29)

| Item | Ruling |
| --- | --- |
| Storage | SQLite through `rusqlite`; the reference schema and transaction semantics preserved |
| Concurrency model | blocking connection handlers, no async runtime |
| Transport | TLS 1.3, mutual certificate authentication, reference-compatible certificate pinning |
| Oracle | the unmodified, pinned Python client is the external acceptance oracle |
| `rustls` 0.23.46, `ring` 0.17.14 | accepted |
| `rusqlite` 0.41.1 | accepted on condition: compatibility, vulnerability review, transitive age check |
| SQLite | bundled; version and build options recorded |
| Rust | 1.97.0 retained |
| Consensus protocol, exact-target recovery | unchanged |
| O5.1 | research hold |
| Signature-verification policy | M3 |
| Hardware anchoring | M5 |
| Production | NO-GO |

Dependency rules: unneeded default features off; the `ring` provider named explicitly;
`#![forbid(unsafe_code)]` in every first-party crate; native code (`ring`'s C and assembly, the
bundled SQLite) documented as part of the trusted computing base; the lockfile committed and
verified; builds `--locked --offline`. The system is not to be described as entirely memory-safe:
it is memory-safe Rust on top of audited native code.

## 3. Architecture

```
kernel/
  woven-kernel/    pure: pyjson, canonical, keyid, crypto, witness::{advance, handler}  (no I/O)
  woven-diff/      M1 vector runner (unchanged)
  woven-witness/   new: the executable. config, tls, framing, store (rusqlite), server
```

- **`woven-kernel` stays free of filesystem, network and database dependencies.** M2 adds a pure
  `witness::handler` module and leaves `advance()` as it is, so the whole M1 suite still applies
  (gate 11). The handler splits the reference handler at its database boundary:
  - `classify(cfg_for(bound), buf) -> Request`: one of `Silence`, `Refusal(code)`, `Ping`,
    `Query`, `Advance(Fields)`. This covers everything the reference does before
    `witness_store_advance`: UTF-8 decoding, `json.loads`, the object check, the PING branch, the
    key binding, `v == 2` and `witness_request_storable`.
  - `store_rule(prior, &fields) -> Result<Store, code>` (M1's rule, made public).
  - `receipt(cfg, &Watermark) -> Step`, plus `ping_line(witness_id)` and
    `query_receipt(cfg, Option<&Watermark>)`. With no row, `query_receipt` uses
    `(0, 0, -1, -1, "Nil", "")`.
  - A test proves that `advance()` equals `classify` → `store_rule` → `receipt` on every M1
    vector and on 10^5 seeded mutations. The M1 parity suite is rerun unchanged.
- **`woven-witness`** owns all I/O. Its dependencies are `rustls` (with its `rustls-webpki` and
  `rustls-pki-types`), `ring` through the `rustls` feature, `rusqlite` with `bundled`, and
  `woven-kernel`. Nothing else is first-party.
- **Unanchored only.**
  - A config whose `anchor_path` is present and not `null` makes the Rust witness refuse to start
    and exit non-zero, so it fails closed. The reference tests `cfg.get("anchor_path") is not
    None`, so `null` means unanchored in both.
  - Every `QUERY`, with or without a `nonce` and even with an invalid one, gets the plain receipt
    (H16).
  - `SEED_CHALLENGE` and `SEED` get `unknown_op`, after the H7 key check, as in the unanchored
    reference.

### 3.1 Process and threads

The command line is `woven-witness --witness <cfg.json>`, the same config file as the reference.
It reads `witness_id`, `port`, `db_path`, `seed_hex`, `pin_to_key`, `srv_crt`, `srv_key` and
`ca_crt`. Unknown keys are ignored, as in the reference.

The reference converts some fields, and Rust converts them the same way:
- `port`: Python `int()` of the JSON value. A string such as `"5000"` is accepted, and so is a
  whole float. Anything else makes the witness refuse to start.
- `seed_hex`: Python `bytes.fromhex`. Either case is accepted, with whitespace between byte
  pairs.
- `db_path`: opened as a plain path. Rust opens it without `SQLITE_OPEN_URI`, because Python
  uses `uri=False`, so a path starting with `file:` is a file name in both.

Two configs that the reference would start, in a degraded state, make Rust refuse to start
instead. These are documented differences for invalid configs only (§4.4):
- a seed that is not 32 bytes (the reference starts but every receipt fails, which is silence);
- a `pin_to_key` value that fails `key_id_conforms`. M1's lemma D1 needs the bound key to
  conform: a bound key `"None"` would match `key_id: null` in the reference.

The witness binds `127.0.0.1:<port>`; Rust's std sets `SO_REUSEADDR` on Unix, like
`allow_reuse_address`. It runs one thread per accepted connection, unbounded like
`ThreadingMixIn`. There is one SQLite connection behind one `Mutex`, which is the reference's
`db_lock` around its one `check_same_thread=False` connection.

The release profile uses `panic = "abort"`. A panic is a bug, and abort never leaves a
half-handled request. SQLite's journal makes a process abort equivalent to a crash at that point.

## 4. Externally observable behaviour (the contract the tests hold)

### 4.1 Handler decision table (unanchored reference, `Handler.handle`)

| # | Condition, in the reference's order | Reference result | Rust |
| --- | --- | --- | --- |
| H1 | handshake fails (no or untrusted client cert, TLS < 1.3, timeout) | close, nothing sent | same |
| H2 | leaf SHA-256 (lower-case hex of DER) not in `pin_to_key` | `{"ok":false,"error":"unauthorized_client_pin"}\n` (compact), sent before any read | same bytes, same point |
| H3 | read loop yields `b""` | silence | same |
| H4 | not UTF-8, not JSON (Python `json.loads`, incl. `NaN`, duplicate keys last-wins, BOM refused), or a JSON non-object (`AttributeError`) | silence | kernel `classify` (M1 `pyjson`) |
| H5 | nesting past the interpreter's limit (`RecursionError`, not caught: traceback on stderr, connection closed) | silence | silence at the M1 depth cap; the band between the two limits stays excluded (§4.4) |
| H6 | `op == "PING"` (before the key check) | `{"ok": true, "witness_id": …, "tls": "TLSv1.3"}\n` (`json.dumps` default) | same bytes |
| H7 | `str(key_id) != bound` | `cross_validator_spoof_refused` | same (M1 lemma D1) |
| H8 | ADVANCE, `v != 2` | `unsupported_protocol` | same |
| H9 | ADVANCE, not storable | `bad_request` | same |
| H10 | ADVANCE, `BEGIN IMMEDIATE` raises (busy past 5 s, I/O error): it is outside the `try` | silence | same |
| H11 | ADVANCE, regression | `monotonic_regression` after `ROLLBACK` | same |
| H12 | ADVANCE, equal (h, seq), same tuple | receipt built from the request's fields (equal to the row's, given INTEGER/TEXT storage) after `ROLLBACK` | same |
| H13 | ADVANCE, equal (h, seq), different tuple | `conflicting_equal_sequence_advance` | same |
| H14 | ADVANCE, any statement inside the `try` raises (the `SELECT`, the `ROLLBACK` of H11 to H13, the write, `COMMIT`) | `ROLLBACK` if `in_transaction`, then `storage_error`; if that `ROLLBACK` raises, silence | same |
| H15 | ADVANCE, committed | receipt (signed after `COMMIT`) | same |
| H16 | QUERY (any `nonce`, ignored) | receipt of the row, or of `(0,0,-1,-1,"Nil","")`; a database error is uncaught, so silence | same |
| H17 | any other `op`, `SEED_CHALLENGE` and `SEED` included | `unknown_op` | same |
| H18 | `sendall` fails, a ragged EOF included (§4.2) | close | same |

Refusal lines other than H2 are `json.dumps` default, `{"ok": false, "error": "<code>"}\n`. The
kernel already produces them byte for byte.

**Rows outside the parity domain.** The reference writes the four numbers as INTEGER and the two
strings as TEXT. A row with any other storage class can only come from a foreign writer. On such
a row the reference compares, or signs, whatever Python reads; a TEXT `height`, for example,
would be signed as a string. Rust fails closed instead: `storage_error` on ADVANCE, silence on
QUERY. The reference's behaviour on such rows is recorded, and the difference is listed in §4.4.

**Close.** Neither server sends `close_notify` when it closes; this was measured on the
reference. If request bytes are still unread at close, the kernel sends an RST.

**The H2 race.** The client sends its request as soon as the handshake ends, and the server
never reads it before sending H2 and closing. That close becomes an RST, and 500 of 500
`_exchange`-style attempts ended in `ECONNRESET` before the line was read. Through `_exchange`,
H2 is therefore indistinguishable from silence.

The H2 bytes are tested with a raw client that reads before it sends (A10). Rust must reproduce
the race as well. During the handshake it feeds `rustls` one record at a time, so it never reads
past the client's `Finished` record, and it never sends `close_notify`. Otherwise it would close
with a FIN and deliver a line that the reference does not deliver.

**Why the line is lost (measured in Task 8).** The RST alone does not explain it.
- OpenSSL writes each of its two session tickets (703 bytes each) with its own `write`, then the
  line with another.
- Nagle's algorithm holds the line behind the unacknowledged second ticket segment.
- The close, with the client's request unread, turns into an RST and discards the held line.

With no tickets, with one ticket or with `TCP_NODELAY`, the line arrives 10 of 10 times. A Rust
stream that writes both tickets in one `writev` delivered the line 20 of 20 times against the
reference's 0 of 20. After the handshake, Rust writes every outgoing TLS record with its own
write call, in order, and never sets `TCP_NODELAY`. During the handshake it writes the whole
server flight in one write, as OpenSSL does (strace: one 2,346-byte write). Splitting the flight
would create a new difference from the reference. It still cannot reproduce the race, because `rustls` puts both
tickets into one 184-byte record, and its API cannot split them.

The same mechanism hides the reference's reply in F4 and its post-handshake alerts in F15 and F17.

**Owner ruling, 2026-11-29: this supersedes the requirement above to reproduce the race.** The
race is an accepted transport divergence (§4.4, "TLS segmentation and unread-data termination").
- Rust shall not reproduce it by artificial segmentation, induced delay or manipulation of TCP
  acknowledgment timing.
- Principle for the rest of the migration: reproduce protocol semantics and security guarantees.
  Do not reproduce incidental defects of the reference unless compatibility demonstrably depends
  on them. The Python implementation is the pinned behavioural reference, and the mathematical
  specification is the final authority.
- The framing quirks of §4.2 stay characterized and reproduced, as ruled earlier. They are part
  of what a client can observe on its normal path.

**Record limits (measured in Task 8).**
- OpenSSL limits an unencrypted record (outer types 20, 21, 22 before the handshake keys) to
  16,384 bytes, and an encrypted record (outer type 23) to 16,384 + 256.
- On an oversize first record it writes the plaintext alert `15 03 03 00 02 02 16` (fatal
  `record_overflow`) and closes with the body unread. Rust writes those exact bytes and closes in
  the same way.
- On a bad version byte in the first record, the reference sends nothing, and neither does Rust.
- The reference depends on the OpenSSL version here. OpenSSL 3.0.13 reads an oversize first
  record's body before the alert, so the close is a FIN. OpenSSL 3.5.9 alerts after the header, so
  the close is a reset. Rust matches 3.5.9, and the reference outcomes are recorded per version
  (F26, F27, F35, F60, F61, F63).

### 4.2 Framing: characterized, not corrected

The reference read loop: `while not buf.endswith(b"\n") and len(buf) < 65536: chunk =
ssock.recv(4096); if not chunk: break; buf += chunk`.

**Chunk sizes.** OpenSSL's `SSL_read` returns data from one TLS record at most. This was
measured: three buffered records came back from three `recv(4096)` calls, and a 10,001-byte
record came back as 4096/4096/1809. So a chunk is min(4096, what is left of the current record).

**Timeouts.** CPython's `settimeout(2.0)` gives each `recv` call, and the handshake as a whole,
one 2 s deadline covering every raw read inside it. This was measured:
- one record sent in four pieces 0.9 s apart timed out at 2.0 s;
- a ClientHello sent the same way timed out at 2.0 s.

Each `send` call has its own 2 s deadline.

**The Rust reader** reproduces all of this.
- It parses each 5-byte record header and gives `read_tls` a slice bounded to that one record.
- It calls `read_tls` in a loop until the slice is empty. `read_tls` reads at most 4096 bytes per
  call. Calling it on the empty slice would return `Ok(0)` and mark EOF, so it is not called
  there.
- It drains the plaintext in pieces of at most 4096 bytes.
- Records that carry no application data are consumed and reading continues, as `SSL_read`
  does.
- Before every raw read it sets the socket read timeout to what is left of the current deadline.
  There is one deadline for the handshake and one for each logical `recv`; a per-syscall timeout
  would accept both slow cases above.

The quirks the owner named, each pinned by a test (F-series, §8.2):

1. **EOF without a newline.**
   - After `close_notify`, a complete request is accepted and answered.
   - After a bare FIN, with no `close_notify` and the ragged EOF suppressed, `recv` returns
     `b""`. The request is processed, so an ADVANCE commits. But `sendall` then raises
     `SSLEOFError`, and the client gets no reply; OpenSSL sends it a `decode_error` alert. This
     was measured.
   - Rust must process the request and then withhold the reply. A naive `rustls` server replies
     in this case.
   - The alert itself is a wire difference that `_exchange` cannot see (§4.4).
2. **The final read can pass 65,536 bytes,** taking the buffer to at most 65,535 + 4,096.
3. **A newline ends the frame only at the end of a chunk:** the end of a record, or a 4096-byte
   boundary inside one (offsets 4095, 8191, …).
   - Bytes after such a newline are never read.
   - A newline anywhere else is not a boundary. The JSON then fails with "Extra data", which
     gives silence.
4. **2 s is per logical `recv`, not per connection.** A client that sends one whole record every
   1.5 s keeps the connection open and is answered (measured: answered after 5.4 s).

Hardening any of these is a separate specification decision with failing-first evidence. It is not
part of M2.

### 4.3 Authentication: two layers

1. **TLS 1.3 with a mandatory client certificate,** checked by `rustls`'s standard
   `WebPkiClientVerifier`. The verifier is built with `builder_with_provider(roots, ring
   provider)` over the CA in `ca_crt`. It checks the chain, validity, EKU `clientAuth`, and proof
   of possession through the handshake signature. There is no custom verifier and no
   `allow_unauthenticated`.

   The server config is `ServerConfig::builder_with_provider(ring)
   .with_protocol_versions(&[&TLS13])`, with the chain from `srv_crt` and the key from `srv_key`.
   The rig's key is a SEC1 `EC PRIVATE KEY` (`openssl ecparam -genkey -noout`), loaded through
   `rustls-pki-types` PEM parsing.

2. **The pin.** The SHA-256 of the leaf DER is looked up in `pin_to_key`:
   - unknown pin: exactly H2, before any request byte is read;
   - known pin: its key ID becomes the bound key for H7.

The authentication matrix (A-series, §8.3) runs every certificate variant against the reference
first and records what it does. Where OpenSSL's policy and webpki's differ, the difference is
recorded and reported to the owner, not patched.

Measured or expected divergences:

| Leaf | OpenSSL | webpki |
| --- | --- | --- |
| `CA:TRUE` | accepts (measured) | rejects (`CaUsedAsEndEntity`) |
| `keyUsage` with `keyEncipherment` only | rejects (measured, "unsuitable certificate") | ignores `keyUsage`, so accepts |
| SHA-1 signature | measured in A-series | measured in A-series |

A divergence matters only for a certificate that chains to the CA.
- For an unregistered certificate, its effect is H1 versus H2.
- If such a certificate's pin were registered, one side would bind the key and the other would
  give H1.

The rig issues only `CA:FALSE`, `digitalSignature`, `serverAuth,clientAuth` leaves. For those,
both libraries accept and the binding is identical; A1 to A12 check this.

### 4.4 Known differences that this design does not remove (measured, reported)

| Difference | Why it stays | How it is bounded |
| --- | --- | --- |
| Listen backlog 128 (Rust std) against 5 (`TCPServer.request_queue_size`) | std has no backlog setting; `socket2` would add a dependency | concurrency tests run below 5 pending connections and also record a burst of 32 on both |
| SIGTERM: default disposition (killed by signal) against `os._exit(0)` | a handler needs `unsafe` or a new dependency | the rig only `terminate()`s and `wait()`s; SQLite's journal makes either one a process crash; the crash matrix covers it |
| Recursion-limit band (H5) | Python's limit depends on the interpreter | M1's exclusion is carried over; both extremes (depth 10 and depth 20,000) are tested |
| stderr traceback on uncaught handler errors | not protocol | none |
| Ragged EOF: the reference sends a `decode_error` alert, even when no request was sent (F12); `rustls` cannot send an arbitrary alert after the handshake | API | the client gets no reply from either; a request is committed in both (F2, F14); F12 commits nothing in either |
| Key-exchange group: OpenSSL 3.5 prefers X25519MLKEM768; the `ring` provider has no ML-KEM | provider ruling | measured and recorded on both; not visible to `_exchange` |
| Session tickets: both send 2 TLS 1.3 tickets, `rustls`'s stateful (`ServerSessionMemoryCache(256)`) | not used by the client | recorded |
| **Durability (owner, 2026-11-29): Rust `synchronous=EXTRA` plus an independent directory-sync barrier, against the reference's `FULL`.** Accepted durability-strengthening divergence (§5 Durability). | the reference's FULL+DELETE can lose an acknowledged commit on power loss (no directory sync after the journal unlink) | wire and logical state unchanged in every crash-matrix case; the sync audit requires the directory sync before the receipt; a downgrade to FULL is detected |
| **Scheduling nondeterminism (controller ruling R16, 2026-11-29).** In a concurrent burst, an outcome class that is not in the reference's sample of runs. | the order in which concurrent requests serialize is not deterministic, and the reference's runs are a finite sample | accepted only if the exact serializability checker (§8.6) accepts the history, ¬(Accepted(x) ∧ Accepted(y)) holds at one (h, seq), and every receipt names a committed state. Otherwise unexpected. Each class is listed with one example history in the evidence. |
| Invalid configs (§3.1; extended by owner ruling D1, §12.2): Rust refuses to start where the reference starts degraded. Since D1 this includes a `pin_to_key` entry whose key is not exactly 64 characters of `0123456789abcdef`, a pin key that appears twice in the JSON object (whether the values agree or not), and a value that is not a conforming key ID: exit 1 before bind, with one stderr line `woven-witness: config <path>: invalid pin_to_key entry <n>: <reason>` (`<n>` the entry's 0-based position) | fail closed. A pin outside the reference's matchable domain can never authorize anyone, and a repeated pin is ambiguous (the reference keeps the last value) | tested per field; D1 per rule with a failing-first test (M2.1-01), including the exit before bind and the exact line. The valid domain is unchanged: several pins to one key ID and an empty `pin_to_key` still start |
| **Durability quarantine (owner rulings D2 and D3, §12.3).** After any §12.3 trigger, Rust is silent for the rest of the process. A trigger is exactly one of the owner's two D2 classes (controller ruling, pending owner confirmation). Class (a) is a failed durability synchronization: the startup barrier or the durability barrier. Class (b) is an uncertain storage outcome: any `COMMIT` error, busy included; a failed `ROLLBACK`, also when an armed transaction is dropped; QUERY finding the connection not in autocommit; a synchronous readback at open that errs or is not `3`; and, in test builds only, a poisoned store mutex. Silence covers every request whose answer would need the store: a fresh ADVANCE on any key, an exact replay, a storage-rule refusal (H11, H13) and QUERY. With a marker `<db_path>.quarantined` present it refuses to start (exit 3). The reference continues in each case. A hot journal left by the faulting `COMMIT` (S5.once: `journal_left` false on the reference, true on Rust) is not recovered by the quarantined process, which touches no storage. It stays on disk until the operator-authorized restart, whose open recovers it. Not triggers, because each outcome is certain (nothing was committed), and Rust equals the reference there: any `BEGIN IMMEDIATE` error, busy (S3) or otherwise (H10); and an error before `COMMIT` after which no transaction is left open, whether SQLite rolled back itself or a `ROLLBACK` succeeded (H14 `storage_error`; S1.journal and S1.full, `ENOSPC`; S2.file and S2.dir, permission errors). A directory-sync error that SQLite ignores (S4.sync(dir)#1) is not observable to the witness. It is a recorded residual of R_power (§5) | fail closed: no signed evidence over a store whose durable state is uncertain, and no storage access that could change it before recovery | Q1 to Q8 (§12.4) and the 16 planted faults (§12.7). In the crash suite the 7 affected S cases (S1.db, S4.sync(journal)#1 and #2, S4.sync(db)#1, S5.once, S5.persist, S6) are accepted: each is compared with the reference on every key, except that `query_live`, `journal_left`, `stderr`, `marker` and `restart_refused` are compared with the recorded Rust value (`storage.rust_d2`), and R is checked. The logical state after the authorized restart equals the reference's, and it is checked: rows, `logical_sha256`, `integrity_check` and the retry |
| Foreign rows (§4.1): Rust fails closed where the reference signs what it reads | fail closed | tested and recorded on both |
| QUERY inside a transaction or after a failed `ROLLBACK` (§5, final review m1). **Since M2.1 this row is an instance of "Durability quarantine" (owner D3, §12.3): the owner retained it and ruled that it may not be narrowed.** Rust is silent where the reference reads and signs (a) whenever a transaction is open on the connection (H14's failed `ROLLBACK` leaves one), which now quarantines (`query_in_transaction`), and (b) for the rest of the process after any failed `ROLLBACK`, which quarantines (`rollback`), even once the connection is back in autocommit | fail closed: no signed reply over a possibly uncommitted or untrusted connection state | silence only, the existing H16 behaviour (no new reply); no measured case reaches it. Not cleared by a plain restart any more: the marker refuses the start until an operator removes it (§12.3). Unit tests `query_refuses_inside_an_open_transaction` and `failed_rollback_quarantines_advance_and_query` (`a_failed_rollback_poisons_query` was deleted in `337ac95`, superseded by D2) |
| Leaf policy (§4.3): `CA:TRUE`, `keyUsage` | standard verifier ruled | A7, A8 record both outcomes |
| Alert descriptions on certificate rejection (owner, 2026-11-29): a not-yet-valid or expired client certificate is `bad_certificate` from OpenSSL (verify error 9) and `certificate_expired` from `rustls`; a SHA-1-signed one is `bad_certificate` (verify error 68) and `decrypt_error` | changing it needs a custom verifier, which is ruled out | both reject during the handshake, and the pinned client sees silence from each; counted in the parity totals with both reasons recorded (A5, A14); equivalence is over the rejection, not the alert name |
| **TLS segmentation and unread-data termination (H2 race; owner, 2026-11-29; accepted intentional transport divergence; supersedes the reproduction requirement in §4.1).** When a client sends data the witness does not consume, the reference's TCP reset prevents delivery of an application refusal or TLS alert that the Rust witness delivers. The reference's behaviour comes from OpenSSL's session-ticket record segmentation, TCP buffering and closing with unread receive data. Measured: an unregistered certificate through the pinned client gets no reply 0/20 from the reference and `unauthorized_client_pin` 20/20 from Rust (A10); the trailing-record case (F4); a post-handshake alert (F17). | `rustls` coalesces both tickets into one record; imitating the segmentation is ruled out | H2, F4 and F17 stay in the parity totals as accepted transport divergences, not exact matches. Acceptance requires that the divergence changes no authorization decision, protocol state transition or durable watermark, and issues no signed evidence. Exact transport parity is claimed only over the supported, tested client behaviour domain. Semantic refinement is still required across these cases. The observations describe the tested TLS implementations, operating systems and configurations, not every network environment. |
| **Malformed-record alerts (controller ruling R11 under the owner's principle, 2026-11-29).** On malformed TLS input the alert, or its absence, may differ from OpenSSL's. Cases: a plaintext handshake record after the server has sent encrypted data; an SSLv2-shaped or unknown-type first record beyond the header rule; an encrypted record over 16,640 bytes after the handshake (OpenSSL sends an encrypted `record_overflow` from the header, which `rustls` sends only after decrypting). Rust keeps the record-by-record reads, the header bounds, one write per record after the handshake (the handshake flight is one write, as OpenSSL's is), and the constant plaintext first-record alerts it can derive from the 5-byte header it parses anyway. | no synthetic records into `rustls` and no re-implemented legacy TLS/SSL parsing at the authentication boundary | accepted transport divergences, counted in the totals. Semantic checks: the connection is refused or closed, no request is executed, the state is unchanged and no receipt is sent. The final case list comes from the Task 8a measurements. |

## 5. Storage contract

- **Schema,** executed verbatim at start-up as one batch, as `open_witness_db` does:
  `PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;` and the `watermarks` table
  (`key_id TEXT PRIMARY KEY`, `height`, `max_seq`, `max_round`, `lock_round` as `INTEGER NOT NULL`,
  `lock_val TEXT NOT NULL`, `op_digest TEXT NOT NULL`).
  - A table without `op_digest` makes the witness refuse to start: no migration.
  - Then the witness reads back `PRAGMA journal_mode` (`delete`) and `PRAGMA synchronous`. It
    refuses to start otherwise. Since the owner's ruling of 2026-11-29 the required value is `3`
    (`EXTRA`); see "Durability" below.
  - The busy timeout is 5,000 ms, Python's `sqlite3.connect` default, and it is set
    explicitly.
  - The database is opened with `SQLITE_OPEN_READ_WRITE | SQLITE_OPEN_CREATE` and without
    `SQLITE_OPEN_URI`.
- **Transaction,** identical to `witness_store_advance` under the mutex:
  1. `BEGIN IMMEDIATE`, outside error handling: an error gives H10.
  2. `SELECT … WHERE key_id=?`.
  3. Then one of three branches:
     - a refusal or replay: `ROLLBACK`;
     - otherwise: `INSERT OR REPLACE …`, then `COMMIT`;
     - on any error: `ROLLBACK` if a transaction is open, and `storage_error`.

  Values are bound as SQLite INTEGER and TEXT, the reference's storage classes, and checked with
  `typeof()` in the interop tests.
- **Commit before receipt.** The receipt is signed and sent only after `COMMIT` returns. Since
  M2.1 the normative sequence is CommitSuccess → BarrierSuccess → AuthorizeReceipt → Sign → Emit
  (§12.5), and R is stated over it, not over the `COMMIT` call alone. Storage health and
  quarantine are in §12.3.
  - Invariant **R**: ReceiptEmitted(k,x) ⟹ ∃ t < t_emit: DurableCommit(k,x,t). For a replay,
    the commit is the earlier one that stored x.
  - The converse is deliberately not required. A commit whose receipt is lost, through a crash
    after commit or a dropped connection, is legitimate and exercised (C6 to C8).
- **Recorded build facts.** `woven-witness --build-info` prints:
  - the SQLite version and source ID (`rusqlite::version()`, `SELECT sqlite_source_id()`);
  - `PRAGMA compile_options`;
  - the `rustls` and `ring` versions;
  - the rustc version.

  The evidence package keeps this output.

- **Durability: accepted durability-strengthening divergence (owner ruling, 2026-11-29;
  supersedes the requirement to reproduce the reference's `FULL` setting).** The approved text:

  > The pinned Python witness uses SQLite rollback journaling with journal_mode=DELETE and
  > synchronous=FULL. This configuration does not guarantee preservation of every acknowledged
  > transaction across abrupt power loss. The Rust witness shall retain the reference database
  > schema and transaction semantics but shall use synchronous=EXTRA. This change is an intentional
  > security-strengthening divergence from the pinned reference. The reference remains unchanged
  > and shall be identified as having a conditional power-loss durability limitation. The Rust
  > witness shall emit signed evidence only after successful completion of the required durable
  > storage operations. Every database connection shall verify its effective durability
  > configuration. Synchronization failures and uncertain commit outcomes shall fail closed until
  > durability is established. Invariant R shall distinguish application-process crashes from power
  > loss and shall explicitly enumerate the storage, filesystem and VFS assumptions under which
  > acknowledged state is preserved. The synchronization audit shall verify database
  > synchronization, journal deletion and subsequent directory synchronization before receipt
  > emission. A planted downgrade from EXTRA to FULL shall be detected. Bidirectional database
  > interoperability remains mandatory. Interoperability does not imply equality of durability
  > guarantees. Physical power-loss qualification remains an outstanding deployment acceptance
  > obligation. Hardware anchoring and protection against malicious storage rollback remain within
  > milestone 5. This amendment supersedes the milestone 2 requirement to reproduce the
  > reference's FULL synchronization setting.

  Implementation rules (controller, from the ruling's requirements):
  - **Per connection.** Run `PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA;`, then read
    back `delete` and `3`. Fail closed otherwise.
  - **Independent barrier.** The pinned SQLite build can ignore a failed directory `fsync`
    (measured in Task 9). Rust therefore adds an independently checked durability barrier: after
    `COMMIT` returns, it opens the directory of the database file SQLite actually opened
    (canonical path, symlinks resolved), syncs it, and checks the result. Only then is the receipt
    authorized and signed, in the order of §12.5. **Superseded by §12.3 (owner ruling D2):** the
    M2 text said that a failed `COMMIT`, a failed barrier and every process start leave the store
    durability-uncertain. Now a process start runs a startup barrier, before it binds, and the
    store is `Healthy` on success (a failure quarantines it and the witness exits 3). A failed
    `COMMIT` or a failed barrier quarantines the store for the life of the process.
  - **Barrier failure.**
    - A failed barrier gives no receipt. The request that observed it keeps its reply
      (`storage_error`, H14), and the store is quarantined (§12.3).
    - Visibility is not durability.
    - **Superseded by §12.3:** the M2 durability-uncertain flag, the re-run of the barrier on
      every receipt path while uncertain (a fresh commit, an exact replay and QUERY), and the
      flag's clearing once `COMMIT` and a barrier both succeed (final review m2) are replaced by
      `Health`. While quarantined, no receipt path runs a barrier or touches the database: an
      ADVANCE (fresh, replay or one the store rule would refuse) is silence before
      `BEGIN IMMEDIATE`, and QUERY is silence before any read. A healthy replay or QUERY runs no
      barrier.
    - QUERY never reads inside a transaction (final review m1). Whenever the connection is not
      in autocommit (H14's failed `ROLLBACK` leaves a transaction open), QUERY quarantines the
      store (`query_in_transaction`). A failed `ROLLBACK` quarantines it (`rollback`). From then
      on every request that would need the store is silence, until an operator-authorized
      restart (D3, §12.3; the owner ruled that this may not be narrowed).
  - **Invariant R, two forms.**
    - R_crash (process crash) is measured by the SIGKILL matrix.
    - R_power, ReceiptEmitted(k,x) ⟹ DurableCommit(k,x), holds only under these storage
      assumptions: an honest `fsync` on file and directory, a POSIX-conforming filesystem (ext4
      or xfs with default journaling), SQLite's unix VFS, and no ignored directory-sync error on SQLite's own descriptor (Linux reports a writeback error
      once per file description, errseq, so the barrier's fresh descriptor cannot see an error that
      SQLite received and ignored; this is a residual hazard, not a property we rely on), and a
      sticky directory-sync failure (the next item). It is not demonstrated by SIGKILL.
      Physical power-loss qualification is a deployment gate.
    - **Assumption: a directory-sync failure is sticky (final review I2), now scoped to a start
      after an observed fault.** On Linux a descriptor opened after a writeback error does not
      see that error (errseq: a new open samples the current error state). So a later sync that
      succeeds on a fresh descriptor proves an earlier unlink durable only if the filesystem
      keeps failing after a writeback error until it is repaired, as ext4 (journal abort) and
      xfs (shutdown) do in practice. In the M2 code the retry relied on this within a process.
      **Since D2 (§12.3) it is no longer used within a process:** quarantine never clears, and
      no later sync makes a receipt path sign. It stays in R_power's list for one case: the
      restart after an observed fault. There the restart premise (start's D := X; R1c, maths
      §5.13) needs R_power and either operator recovery under DG-Q or this assumption. The
      strace-injected S7 failures (`inject=…:error=EIO`) fail the system call without any
      writeback failure in the kernel, so they do not exercise it.
    - **Decided (owner ruling D2, 2026-11-29; was "OWNER DECISION, not implemented"):** the
      latch, "after any observed sync failure, refuse every receipt until an operator restarts",
      is §12.3's quarantine, with the marker and deployment gate DG-Q. S7's `.once`
      expectations for the replay and QUERY after the fault changed from a receipt to silence,
      and `.persist`'s replay from `storage_error` to silence. Each changed Rust key is listed in
      `docs/research/probes/witness-m2/m2_1_rust_recording_changes.out`; no reference key
      changed.
  - **Fault model.** B_eff = B_Byzantine ∪ B_forgetful. The fence's intersection argument needs
    |B_eff| ≤ 1 for four witnesses at threshold three. Correlated power loss is a source of
    forgetful witnesses, and the O13 model treats loss of acknowledged state as a separate event
    from downtime.
  - **Interop.** The durability policy does not travel with the database file. A database reopened
    by the Python witness reverts to FULL for its later transactions.
- **Latency.** Commit latency (p50, p95, p99, max) is measured for FULL, EXTRA and EXTRA with the
  barrier, and recorded in the evidence.

## 6. Dependencies and the trusted computing base

- **`rustls` =0.23.46** with `default-features = false`, `features = ["ring", "std"]`.
  - That drops `aws_lc_rs`, `tls12`, `logging` and `prefer-post-quantum`.
  - The crypto provider is passed explicitly everywhere, never installed as a process default.
- **`rusqlite` =0.41.1** with `default-features = false`, `features = ["bundled"]`, which drops
  `cache`/`hashlink`.
- **`ring` 0.17.14** comes in through `rustls`.
  - The lockfile pins it to that version.
  - A test checks that `cargo tree` shows exactly one `ring` and no `aws-lc` crate.
- **Checks** (gate 3):
  - `cargo build --locked --offline` from the vendored sources;
  - `kernel/check_lock_age.py` on the new lock: every registry crate is at least 14 days old;
  - a vulnerability review against a RustSec `advisory-db` snapshot at a recorded commit, read by
    a stdlib Python checker (`kernel/check_advisories.py`, with tests) that matches crate names
    against the affected and patched ranges. The snapshot's commit and date go into the evidence.
- **Trusted computing base, written into `kernel/README.md`:**
  - first-party Rust under `forbid(unsafe_code)`;
  - `unsafe` Rust in `ring`, `rustls-pki-types`, `rusqlite` and `libsqlite3-sys` (`rustls` itself forbids `unsafe`, and `rustls-webpki` has none; measured in M2 Task 1);
  - C and assembly in `ring`;
  - the bundled SQLite C amalgamation (3.54.1 in `libsqlite3-sys` 0.39.1), built by `cc`. It is
    compiled with `SQLITE_ENABLE_LOAD_EXTENSION=1`; loading is off at run time and the witness
    never enables it;
  - the system C compiler and libc.
- **Policy test** (gate 3, `kernel/woven-witness/tests/policy.rs` plus a script check). It
  checks:
  - every first-party crate root has `#![forbid(unsafe_code)]`;
  - `cargo tree -e features` equals a recorded expected feature set: no default features beyond
    those listed, one `ring`, no `aws-lc`;
  - no source calls `install_default`, and every config is built `with_provider`;
  - `kernel/README.md` holds the TCB section;
  - `rustc -V` is 1.97.0.

## 7. Crash cuts and storage faults

**Mechanism.** No fault code ships in the witness.
- Crash cuts at statement boundaries use a test-only cargo feature `crash-barriers`. At barrier
  `Bn` named in `WOVEN_BARRIER_ARM`, the handler creates `<WOVEN_BARRIER_DIR>/<conn>.<Bn>.hit` and
  waits for `<conn>.<Bn>.go`. The harness either SIGKILLs the process (a crash cut) or creates the
  `.go` file (an interleaving, §8.6).
  - The release build has the feature off.
  - A test greps the release binary for the barrier names and requires none.
- Cuts inside a statement and storage errors use `strace` 6.8 syscall injection on the
  unmodified release binary: `-e inject=<syscall>:signal=KILL:when=N` and
  `:error=ENOSPC|EIO|EACCES`. ptrace and injection work in this container (measured).
  - The harness first traces one ADVANCE with barrier markers. That lists the syscalls of the
    INSERT (the journal `openat`, the page-image `pwrite64`s) and of `COMMIT` (`pwrite64`,
    `fsync`, the directory `openat` and its `fsync`, `fcntl` lock escalation, the journal
    `unlink`). It then cuts at each of them.
  - SQLite issues `pwrite64`, never `write`, and both builds use `fsync`: the bundled build has
    no `HAVE_FDATASYNC`.
  - strace counts `when=N` per thread, and the witness starts a thread per connection. So every
    injection case runs in a fresh process with one connection.

A SIGKILL is evidence for a process crash only. It is not evidence for power loss, a torn sector
or a lying flush, and the evidence says so.

**Crash-cut matrix** (each case on a key with a prior committed watermark):

| Case | Cut | Expected recovered state |
| --- | --- | --- |
| C1 | before `BEGIN IMMEDIATE` | previous |
| C2 | after `BEGIN IMMEDIATE` | previous |
| C3 | after the row read | previous |
| C3.n | at each syscall inside the INSERT | previous |
| C4 | after the write, before `COMMIT` | previous |
| C5.n | at each syscall inside `COMMIT` | previous or new, complete, never mixed |
| C6 | after `COMMIT`, before signing | new |
| C7 | after signing, before sending | new |
| C8 | during sending (the client reads a partial line) | new |
| C9 | after the full receipt | new |
| C10 | during an exact replay | unchanged |
| C11 | during a rejected regression | unchanged |

After each case:
1. `PRAGMA integrity_check` returns `ok`. Then a second, independent open finds the same
   logical state, so recovery is complete. A leftover journal file is allowed: after a KILL at the
   first or second `fsync`, a journal that is not hot stays, as measured. Only SQLite's own
   definition of hot matters.
2. The recovered row equals the expected state.
3. Later behaviour matches it:
   - the same request again gives a byte-identical receipt (if new) or is stored fresh (if
     previous);
   - a conflicting request at that (h, seq) is refused (if new);
   - QUERY reports the recovered state.
4. Invariant R holds: every receipt the client received names a committed state.

Each case runs on the Rust witness and also on the Python witness. The reference uses `strace`
cuts at the same SQL statements, located by their syscalls. Both must recover to the same
logical state.

**Storage faults** (S-series): none may yield a receipt for an uncommitted operation.

| Case | Injection | Reference outcome (measured first) |
| --- | --- | --- |
| S1 | disk full: `ENOSPC` on journal and database writes | expected `storage_error` |
| S2 | read-only database file, and a read-only directory (no journal) | measured |
| S3 | lock contention: another process holds `BEGIN EXCLUSIVE` past 5 s | expected silence (H10), and no receipt after the holder commits a different row |
| S4 | failed flush: `EIO` on `fsync`/`fdatasync` during `COMMIT` | measured; must not be a receipt unless the state is committed |
| S5 | failed journal unlink (`EACCES`) | measured: "disk I/O error", hot journal left, the next open recovers the previous state |
| S6 | commit contention: another process holds SHARED while `COMMIT` escalates | expected `storage_error` after 5 s (`in_transaction` still true, then `ROLLBACK`); measured first |

Rust must equal the measured reference outcome on the wire and in the recovered state.

**Durable-sync audit.** An `strace -f -e trace=pwrite64,write,sendto,fsync,fdatasync,unlink,openat`
run of one ADVANCE checks the order:
1. the journal is synced before the database is written;
2. the database is synced before the journal is unlinked;
3. the receipt is written to the socket after the unlink. This test is what catches the planted fault "disabled durable sync".

## 8. Test plan

All harness code is stdlib Python under `verification/witness_m2/`, plus a suite
`verification/test_witness_m2.py`.

The harness imports the pinned runner from its path after checking the runner's sha256. It uses
the runner's own `MeshPKI`, `PinnedMTLSWitnessClient._exchange` / `rpc_one`, `canonical_json`
and config format, and it modifies none of them.

It launches either `python3 runner --witness cfg` (the reference) or `woven-witness --witness
cfg` (Rust).

### 8.1 Acceptance and parity (gates 4, 5)

- **T-ACC (the first test).** The same seeded request script goes to a fresh Python witness and
  a fresh Rust witness: same seed, same certificates, same `witness_id`. Each is reached through
  `_exchange`.
  - The raw reply bytes must be equal for every request (receipt bytes, refusal bytes, `None`
    for silence).
  - Then each witness is stopped, restarted on its database, and asked QUERY for every key. The
    replies must be byte-equal to each other and must name the last committed watermark.
- **T-PAR.** PING, QUERY (no row, a row) and ADVANCE cover every H-row reachable over the
  network:
  - the M1 hand-written vectors, sent through mTLS;
  - 2,000 seeded mutations per run;
  - the captured C1 to C4 request streams.
- **T-RIG.** One P5 multi-height testnet run (campaign C1) with all four witnesses Rust.
  - The harness interposes only on the rig's witness launch: `subprocess.Popen` argument
    rewriting for `--witness`. The runner file is untouched.
  - Recorded as an interposed run.

### 8.2 Framing (gate 6)

F1 to F13, each measured on the reference first. A raw TLS client, built on the runner's
`MeshPKI` certificates, controls record boundaries.

| Test | Case |
| --- | --- |
| F1 | request, then `close_notify`, no newline: answered |
| F2 | request, then a bare FIN, no newline: committed, no reply |
| F3 | 65,535 bytes, then a 4,096-byte record |
| F4 | an embedded newline at a record boundary, then a second record |
| F5 | an embedded newline at offset 4095 inside one record |
| F6 | an embedded newline elsewhere inside a record |
| F7 | a 10,001-byte record (chunks 4096/4096/1809) |
| F8 | one whole record every 1.5 s for 6 s |
| F9 | one record split into four pieces 0.9 s apart (times out at 2 s) |
| F10 | a ClientHello split the same way (handshake times out at 2 s) |
| F11 | silence for 2.5 s |
| F12 | an empty stream |
| F13 | invalid UTF-8 |

For F2 and F4, the commit, or its absence, is checked in the database as well as on the wire.

### 8.3 Authentication (gate 6)

A1 to A12:
- no client certificate;
- a self-signed certificate;
- another CA;
- expired;
- not yet valid;
- EKU `serverAuth` only;
- leaf with `CA:TRUE`;
- leaf `keyUsage` `keyEncipherment` only;
- an RSA leaf from the CA;
- a trusted but unregistered certificate (H2):
  - with a raw client that reads before it sends, the exact bytes;
  - with `_exchange`, the RST race, so `None` from both;
- a registered certificate naming another key (H7);
- a TLS 1.2-only client.

Two more checks run alongside:
- A13: start-up refusal for a `pin_to_key` value that fails `key_id_conforms`, and for the other
  invalid configs in §3.1;
- the negotiated group and the ticket count, recorded from both servers.

A matching negative control in the harness client also rejects a server whose pin is wrong.

### 8.4 Crash and storage (gate 7)

These are the matrices in §7, run on both witnesses.

### 8.5 Bidirectional restart interoperability (gate 8)

Ownership of one database file is sequential, never concurrent. Every sequence is checked after
every hand-over:
- by comparing logical contents (`sqlite_master` SQL, `PRAGMA table_info`, every row with
  `typeof` of each column, `PRAGMA journal_mode`, `integrity_check`), not file bytes;
- by protocol behaviour (exact replay byte-equal, conflict and regression refused, key
  isolation).

The sequences:
- P→P (baseline), R→R, P→R, R→P;
- P→R→P→R→P over five restarts;
- restart after an interrupted transaction (C4 on one, recovery by the other);
- exact replay after a cross-language restart;
- two keys, where a write for one never changes the other.

Bundled SQLite and the system SQLite (3.53.1, used by Python) are different builds. Their
versions are recorded and the file format is checked compatible in both directions.

### 8.6 Concurrency (gate 9)

Bursts of 2 to 8 simultaneous connections:
- identical ADVANCEs;
- conflicting ADVANCEs at one (h, seq);
- competing ADVANCEs at increasing seq;
- QUERYs during writes;
- separate identities, each on its own key.

Check: some serial order of the requests run through `store_rule` reproduces every observed
outcome and the final row.
- The checker enumerates all orders (8! = 40,320 at most).
- It is exact, and it has its own tests, including a non-admissible history that it must reject.

It also checks the local invariant ¬(Accepted(x) ∧ Accepted(y)) for x ≠ y at one (h, seq).
This is local to one witness, not end-to-end safety. The checker requires an admissible
serialized history, not a particular order.

### 8.7 Planted faults (gate 10)

Source patches, applied by the M1 mutant runner (`kernel/mutants/run_mutants.py`) to a temporary
copy. Each must be caught by its intended test and no other cause.

| Fault | Patch | Caught by |
| --- | --- | --- |
| receipt before commit | send the receipt, then `COMMIT` | C4 with R (controller ruling for Task 11: the kill at B3/B4 and the strace C4 cut, where the receipt is already out): a receipt for a state absent after recovery, `VIOLATION:receipt_without_commit`; C7/C8 then have no send after COMMIT and fail with the same tag |
| missing pin enforcement | an unknown pin is bound to the first key | A10 |
| cross-validator bypass | skip the H7 check | A11 / T-PAR H7 vectors |
| conflicting equal-seq acceptance | the conflict branch writes | T-PAR H13 and concurrency ¬(x ∧ y) |
| disabled durable sync | `synchronous=OFF` after the read-back | the sync audit (§7) |
| incorrect QUERY reconstruction | swap `max_round` and `lock_round` in the QUERY receipt | T-PAR QUERY and T-ACC restart |
| lost serialization | the store runs outside the mutex, on a second connection | concurrency checker (non-admissible history or ¬(x ∧ y)) |
| EXTRA downgraded to FULL (owner durability ruling, 2026-11-29) | `synchronous=FULL`, and the read-back accepts 2 | the sync audit: `VIOLATION:directory_sync_missing` |
| durability barrier removed (owner durability ruling) | the barrier returns `Ok(())` without opening or syncing the directory | the sync audit and S7: `VIOLATION:receipt_without_durability_barrier` |

So there are 9 planted faults: the 7 above the ruling's rows and the 2 it adds. They are applied
by `kernel/mutants/run_witness_faults.py`, which reuses the M1 runner's functions and leaves M1's
runner (7 of 7) unchanged. The runner's self-tests prove that each patch applies and compiles,
and that the unpatched tree passes the same tests. The record is run on a committed, clean tree
and names its commit.

**M2.1 (§12.7): 17 planted faults, 17 of 17.** The 9 above stay, re-anchored to the M2.1
markers: `receipt_before_commit` is planted on the server's call of `commit()`
(`guard:commit_call`), because the `guard:sqlite_commit` line holds neither the signing key nor
the socket, and `barrier_removed` on `guard:durability_barrier`. Eight are added: one
`quarantine_bypass`, six forms of the signing race and, since the final review,
`authorize_check_removed`. The list and the tests that catch them
are in §12.7. The record is `docs/research/probes/witness-m2/m2_1_witness_faults.out` (commit
`aca351e`), and for 17 of 17 `m21f_witness_faults.out` (commit `703d771`). M1 stays at 7 of 7.

### 8.8 Regression (gate 11)

The whole M1 suite is rerun unchanged:
- `cargo test`;
- `verification/test_kernel_parity.py` under python3 and python3.12;
- the 7 planted faults;
- the seeded extended run.

## 9. Gates

| Gate | Evidence |
| --- | --- |
| 1 | the remediation change (separate commits, its own contract), done before M2 code |
| 2 | M1 at `a616149` and the runner sha256 unchanged, checked by test |
| 3 | `--locked --offline` build; lock age; advisory review; the policy test (§6) |
| 4 | T-ACC and T-RIG |
| 5 | T-PAR |
| 6 | F1 to F13 and A1 to A13 |
| 7 | C1 to C11 (C3.n and C5.n per syscall), S1 to S6 and the sync audit |
| 8 | §8.5 sequences |
| 9 | §8.6 |
| 10 | §8.7, 9 of 9 caught at their intended violation (the original 7 plus the 2 of the owner's durability ruling), recorded on a committed tree. Since M2.1 (§12.7): 16 of 16 (M1 7 of 7) |
| 11 | §8.8 |
| 12 | evidence package (`docs/research/probes/witness-m2/`: build info, the measured reference tables, all results); maths §5.13: invariant R, the transaction as equations, the framing function, the serializability check; claims entries |
| 13 | the parallel research packages R1, A1/O13, S1/O3 and L1/O2, each with its status in the repository's labels (contract `done_when`) |

**Parity accounting (owner, 2026-11-29).** Every compared case is one of: exact (the observations
are equal), accepted (a §4.4 row, with its semantic invariants checked) or unexpected. So
N_total = N_exact + N_accepted + N_unexpected, and gates 5 and 6 require N_unexpected = 0.
Accepted divergences are never reported as exact passes.

Observations come in two layers:
- O_semantic: authorization, decision, durable state and signed evidence;
- O_transport: delivered bytes, alerts and termination.

An accepted case requires O_semantic to be equal, and permits only the documented difference in
O_transport. For H2: ¬Authorized(c) ⟹ X′ = X, no receipt and no request executed. Delivering a
refusal is permitted; delivering an authenticated receipt is not.

## 10. Out of scope

- Anchored mode;
- signature-verification policy (M3);
- hardware anchoring (M5);
- O5.1;
- any hardening of framing or timeouts;
- production use.

## 11. Risks

- **The record-granular reader depends on `rustls` accepting input one record at a time.**
  `read_tls` accepts partial input, so this is supported use. A prototype against 0.23.46 with
  `ring` matched Python's chunks exactly (4/5 and 4096/4096/1809). A unit test pins the
  behaviour, including the rule against calling `read_tls` on an empty slice.
- **Some reference outcomes are environment-dependent.** S2, S4, F2 and A8 may vary with the
  OpenSSL or SQLite build. Each measured outcome is recorded with its environment, and a rerun
  that differs fails the test rather than being absorbed.
- **The `strace` cuts need ptrace in the container.** If CI lacks it, those cases run locally
  and in the offline package only, and the evidence says so. `.github/workflows/witness.yml`
  lowers yama's `ptrace_scope` on the hosted VM and probes `strace -p`; where the attach is still
  refused, the strace cases and the planted faults are skipped with the reason printed.

## 12. M2.1 amendment: acceptance and durability closure (owner ruling, 2026-11-29)

The owner conditionally accepted milestone 2 and authorized M2.1, a bounded pre-merge tranche.
PR #2 and the branch history are preserved, and merge stays on HOLD until M2.1 passes its final
acceptance review. This section is binding. Where it conflicts with §1 to §11, it wins.

### 12.1 Recorded statement: H2 transport-segmentation divergence (owner text, verbatim)

> **Transport-segmentation divergence (H2 reset race).**
> OpenSSL (Python witness) sends its two session tickets as two 703-byte TLS records. Nagle holds
> the application reply behind the second record; an RST at close while client bytes remain
> unread discards the reply. rustls coalesces both tickets into one 184-byte record; its API
> provides no split. Consequently the Rust witness delivers the reply (or alert) that the
> reference loses to the RST.
>
> Observed only when the client sends data the witness never reads:
> - unregistered certificate via the pinned client (Python: no reply 0/20; Rust:
>   unauthorized_client_pin 20/20);
> - request followed by extra data in a later record (F4);
> - post-handshake alert (F17).
>
> The pinned client with a registered certificate never triggers the condition.
>
> **Equivalence claim.** Over clients that do not send unread data, the observable outcome is
> identical. The divergence is counted in the parity totals with the measured cause recorded. No
> code change is made to force segmentation.
>
> **Why not imitate segmentation.** Splitting the single rustls record across two write() calls
> is legal TCP and can re-create the Nagle hold, but it is a deliberate timing imitation. It
> re-introduces the reference's delayed-ACK latency, is sensitive to kernel Nagle/ACK behaviour,
> and is not a stable property of either library. It would also violate the design rule that
> intentional divergences are recorded rather than papered over with fragile timing.
>
> **Why not further settings first.** Ticket count and stateless ticketer do not alter the fact
> that rustls coalesces the tickets into one record. The API limitation is structural; additional
> measurements will not restore the two-record behaviour without the artificial split.
>
> This is the same recorded-divergence treatment already applied to the alert-name differences.
> The protocol-visible outcome for conforming clients remains equivalent; the residual is confined
> to clients that leave data unread.

The §4.4 row "TLS segmentation and unread-data termination" is this statement. R8, the rule of one
write per TLS record, is accepted on condition that it is never used to manufacture the reference
reset race.

### 12.2 D1: configuration hardening of `pin_to_key`

The valid domain is the reference's matchable domain. The reference matches
`hashlib.sha256(peer_der).hexdigest()` by exact dictionary lookup, so a pin that cannot be such
a digest can never authorize anyone. Rust refuses to start, exiting 1 before it binds, with one
stderr line `woven-witness: config <path>: invalid pin_to_key entry <n>: <reason>`. `<n>` is the
entry's 0-based position in the JSON object. The rules:

- **Malformed pin.** The key is not exactly 64 characters, each in `0123456789abcdef`.
- **Ambiguous mapping.** The same pin key appears more than once in the JSON object. The
  reference keeps the last value; Rust rejects the object, whether the values agree or not.
- **Malformed value.** The value is not a key ID that conforms. This rule is unchanged.

Several pins mapping to one key ID (certificate rotation) stays valid, because the reference
gives it a consistent meaning. An empty `pin_to_key` stays valid as well: the reference starts,
and a witness that authorizes nobody is a deployment choice, not an ambiguity. This is
intentional configuration hardening, not a wire-protocol incompatibility. It extends the §4.4 row
"Invalid configs".

### 12.3 D2 and D3: storage health, and quarantine for the life of the process

**States.** The store's mutex-guarded value holds `health: Health`, which is either
`Healthy` or `Quarantined(Reason)`. A store opens with a startup barrier: a sync of the
database's canonical directory, as in §5. Success gives `Healthy`. Failure gives
`Quarantined(StartupBarrier)`, and the witness then writes a marker (below) and exits 3 before
it binds. Startup does not clear a known fault: a marker present at start also refuses with exit 3.

The order at open (`Store::open`, as implemented):
1. The marker check, before the database is opened. Anything at the marker's path (an empty or
   unreadable file, a dangling symlink), or a failure to tell (any error but "not found"),
   refuses: exit 3 with the marker-present line.
2. The schema batch, the `op_digest` check and the `journal_mode` readback (a mismatch exits 1).
3. The synchronous readback. An error, or a value other than `3`, is
   `Quarantined(Readback)`: the marker is attempted, the line printed, and the witness exits 3
   (controller ruling, M2.1 Task 2 review I2; it reverses an earlier ruling that exited 1
   without a marker, because this section is binding).
4. The startup barrier.

**Entering quarantine.** Each of the following observed outcomes sets
`Quarantined(reason)` under the mutex:
- a failed durability barrier;
- a `COMMIT` that returns an error;
- a `ROLLBACK` that fails;
- QUERY finding the connection not in autocommit;
- an error from the synchronous readback.

That list is the ruling's text. The complete set, as implemented, is the reasons list below,
which adds the startup barrier, `Tx::drop`, a readback that is not `3`, and `poisoned`.

**The trigger rule (controller ruling, M2.1 Task 5 review I1; pending owner confirmation).**
Quarantine is triggered by exactly the owner's two D2 classes, and by nothing else:
- (a) **a failed durability synchronization**;
- (b) **an uncertain storage outcome**, one after which the witness cannot tell what is
  durable, or whether the connection is outside a transaction.

The reasons, in the stderr line and the marker, are exactly these (`Reason::as_str`), each with
its class:
- `startup_barrier`, class (a): the startup barrier failed;
- `barrier`, class (a): the durability barrier after a `COMMIT` failed;
- `commit`, class (b): `COMMIT` returned an error. Every `COMMIT` error counts as an uncertain
  outcome, as a class, and the code does not classify it by error code. SQLite can fail
  `COMMIT` after its commit point, for example by reporting a failed directory sync after the
  journal unlink. A busy `COMMIT` is included. It is returned before the commit point in DELETE
  mode, and the transaction is then rolled back, but it is not singled out. The cost is
  availability, if another process holds the database during a commit;
- `rollback`, class (b): a `ROLLBACK` failed, including an armed transaction dropped with a
  failing `ROLLBACK` (`Tx::drop`). The connection may stay inside a transaction;
- `query_in_transaction`, class (b): QUERY found the connection not in autocommit;
- `readback`, class (b), at open only (step 3 above): the synchronous readback erred or did not
  read back `3`, so the durability configuration is not established;
- `poisoned`, class (b): a store mutex poisoned by a thread that unwound while holding it, so
  the guarded state may be mid-step. This exists in test builds only. The release profile
  aborts on panic, so production never reaches it.

There is no `marker` reason. Once quarantined, the first reason stays.

**Not triggers.** In each of these the outcome is certain, because nothing was committed, and
Rust then equals the reference:
- any `BEGIN IMMEDIATE` error, busy (S3) or otherwise (H10: silence). No transaction began and
  no lock was taken;
- an error before `COMMIT` after which no transaction is left open (H14: `storage_error`). The
  transaction is closed either by SQLite's own rollback, which leaves the connection in
  autocommit so the witness issues no `ROLLBACK`, or by a `ROLLBACK` that succeeds. This covers
  a failed row read or write, for example S1.journal and S1.full (`ENOSPC`) and S2.file and
  S2.dir (permission errors). Nothing was committed. SQLite writes the rollback journal before
  any database page, so an incomplete rollback leaves a hot journal that the next open recovers
  to the previous state.

A directory-sync error that SQLite receives and ignores (S4.sync(dir)#1, at the journal's
creation) is not observable to the witness, so it cannot be a trigger. The witness's own later
barrier succeeds. This is a recorded residual: §5, R_power's assumptions ("no ignored
directory-sync error on SQLite's own descriptor"), and the power-loss risk in
`.claude/state.json`, where it endangers atomicity, not R.

**Pending owner confirmation.** The controller reads D2 as naming these two classes, as does the
durability ruling of §5: "Synchronization failures and uncertain commit outcomes shall fail
closed". If the owner meant every
observed storage error, the certain-outcome errors above (`ENOSPC` with a clean rollback, S2's
permission errors) would have to be added as triggers. That change would cost availability and
would add no evidence path.

There is no transition out of `Quarantined` within the process:

  Quarantined(w, t) ⟹ ∀ t′ ≥ t: Quarantined(w, t′).

**Effects.** While quarantined, every request that would yield signed evidence ends in silence,
the existing H16 behaviour. That covers a fresh ADVANCE on any key, an exact replay, and QUERY.
No new wire reply is introduced. As implemented (controller rulings, M2.1 Tasks 2 and 3):
- A quarantined ADVANCE is silence before `BEGIN IMMEDIATE` (`guard:quarantine_before_begin`).
  Nothing is read or written.
- A quarantined QUERY is silence before any database access (`guard:quarantine_before_read`;
  R1c review I4). Before this fix the quarantined QUERY read the row before going silent. With a
  hot journal on disk, that read made SQLite roll the journal back onto the faulted storage.
  This was reproduced at the wire in S5.once on `0e7d408`.
- So a refusal that needs a database read (`monotonic_regression`,
  `conflicting_equal_sequence_advance`, H11 and H13) is silence too. "The process keeps serving
  TLS and refusals" applies only to what is decided before the store: the TLS handshake, the
  unregistered-pin line (H2), PING and the refusals of `classify`.
- The request that observes the fault keeps its existing unsigned reply. A failed barrier, or a
  `COMMIT` error after which no transaction is left open (SQLite ended it, or the `ROLLBACK`
  succeeded), gives `storage_error`. A failed `ROLLBACK` in H14's
  error path gives silence. A failed `ROLLBACK` of a refusal or replay is handled as a statement
  error inside the reference's `try`: the error path rolls back again, giving `storage_error`,
  or silence if that also fails.

At the transition the witness writes one stderr line `woven-witness: quarantined: <reason>`.
The order is the state, then the marker attempt, then the line (Task 2 review I1), so a stderr
that cannot be written never prevents the marker. Every stderr write ignores its error, so it
cannot panic, which in the release profile would abort the process. There is no network health
endpoint: the owner permitted one but did not require it, so none is added.

**Authorization is serialized.** The sequence is
CommitSuccess → BarrierSuccess → AuthorizeReceipt → Sign → Emit (§12.5).
- AuthorizeReceipt checks `health == Healthy` under the store mutex and returns a `SigningPermit`
  that holds the mutex guard.
- The Ed25519 signature is computed while the permit is held. The permit is then dropped, and
  only after that is the receipt written to the socket.
- So no signature is computed at or after the moment a store becomes quarantined:

  Quarantined(w, t) ⟹ ¬∃ signature by w computed at t′ ≥ t.

A receipt signed before that moment attests a state whose durability was already established, so
it may still be transmitted afterwards. The governing invariant, "Quarantined(w) ⟹
¬EmitAuthoritativeEvidence(w)", is read at the authorization and signing point. That point is
the one serialized against the transition.

**Restart authorization.** On entering quarantine, the witness attempts to create
`<db_path>.quarantined`, containing the reason and the UTC time. It creates the file, writes it,
and fsyncs the file and the directory. A failure to write the marker goes to stderr and does not
change the in-process state. As implemented, the file is created with `create_new` and holds
`reason=<reason>\ntime=<RFC 3339 UTC>\n`. A failure prints a second line,
`woven-witness: quarantine marker not persisted: <io error>`. A marker that already exists at
runtime (made by hand, say) counts as persisted (`AlreadyExists`), because presence is what a
restart checks. At start, if the marker exists, the witness exits 3 with
`woven-witness: quarantine marker <path> present: operator recovery required`. Only an operator
removes the marker, after recovery validation:
- storage diagnosis;
- `PRAGMA integrity_check`;
- reconciling the watermark rows against trusted evidence, under the existing recovery contract.

The witness never removes the marker itself.

**Deployment gate DG-Q, not solved here.** The marker lives on the same storage as the database.
After a fault, that storage may be unable to persist the marker. If the process then dies, a
supervisor can restart it without seeing a marker. The marker is therefore not a proof of
recovery, and no claim is made that a local flag enforces restart authorization. The deployment
must ensure that a witness which logged `quarantined:` or exited 3 is not restarted
automatically, for example with systemd `RestartPreventExitStatus=3` plus an alert on the stderr
line. Ideally it also gets an independently stored authorization. A runtime quarantine never
exits the process on its own, so an automatic restart happens only after a crash or a kill.
DG-Q is a deployment gate, alongside physical power-loss qualification (§5).

**A hung storage write suppresses the line (final review m4; the order stays, controller
ruling).** The marker's create, write and fsyncs run before the stderr line, with the store's
mutex held. Faulted storage often hangs rather than returning EIO (a failing device, a hung
network filesystem). If it hangs on one of those calls, the `quarantined:` line is never printed,
and every later request that needs the store blocks on the mutex. Safety is unaffected: health
is set first, so nothing is signed, and the witness is silent. The order is kept, because
writing stderr first risks blocking on a stderr pipe before the marker is attempted. DG-Q
alerting must therefore also watch for an unresponsive witness, not only for the stderr line:
a liveness check that needs the store, for example a QUERY that must be answered within a
deadline. PING is answered before the store (above), so a PING check does not detect this.

**§4.4.** This is a new row, "Durability quarantine": Rust is silent for the rest of the process
after a quarantine trigger, and refuses to start with a marker present, where the reference
continues. A trigger is a failed durability synchronization or an uncertain storage outcome
(the trigger rule above). It fails closed, and it is bounded by Q1 to Q9. D3 is retained: after a
failed `ROLLBACK`, QUERY stays silent until authorized recovery. That row is now an instance of
quarantine, and the owner has ruled that it may not be narrowed.

### 12.4 Required regression coverage

| Row | Scenario | Expected |
| --- | --- | --- |
| Q1 | first directory-sync failure | no receipt; quarantined |
| Q2 | a later sync succeeds | still quarantined; no receipt |
| Q3 | exact replay after the fault | no receipt |
| Q4 | ADVANCE for another key after the fault | no receipt |
| Q5 | QUERY after the fault | no signed answer |
| Q6 | concurrent request arriving after the fault | no signature computed |
| Q7 | repeated storage failures | stays quarantined |
| Q8 | restart after a known fault | exit 3 with the marker; after operator removal, healthy |
| Q9 | planted quarantine bypass | detected (§12.7) |

Q1 to Q8 are Rust cases in the crash suite, using the §7 strace injections, with the Rust-side
recordings updated as this ruling requires. Every changed Rust key is listed. Reference recordings
do not change. As implemented, Q6 is four cases, Q6a to Q6d, at the two pause points BQ and BS
and on the fresh, replay and QUERY arms (§12.7). The changed Rust keys are in
`docs/research/probes/witness-m2/m2_1_rust_recording_changes.out`.

### 12.5 R1: the normative durability sequence and its markers

`guard:commit_then_sign` is retired. Invariant R requires this sequence:

  CommitSuccess → BarrierSuccess → AuthorizeReceipt → Sign → Emit

The markers are:
- `guard:sqlite_commit` on `COMMIT`;
- `guard:durability_barrier` on the directory sync;
- `guard:authorize_receipt` on the health check that creates the `SigningPermit`;
- `guard:sign_under_permit` on the signature computed while the permit is held.

The other one-line markers the M2.1 code carries for this sequence and for quarantine, each found
exactly once in `kernel/` (code at `951fd60`):
- in `store.rs`:
  - `guard:quarantine_before_begin`, the health check before `BEGIN IMMEDIATE`;
  - `guard:quarantine_before_read`, the health check before QUERY's first database access.

  These two and the four above are pinned by `durability_markers_are_unique_and_pinned`
  (`tests/store.rs`), which also requires `guard:commit_then_sign` to be absent.
- in `server.rs`:
  - `guard:commit_call`, the server's call of `commit()`. `receipt_before_commit` is planted
    here, because the `guard:sqlite_commit` line holds neither the key nor the socket;
  - `guard:sign_committed`, `guard:sign_replay`, `guard:sign_receipt` and `guard:sign_query`,
    the signing arms: the committed receipt, the exact replay, the shared receipt signer and
    the QUERY answer.

  These are located exactly once by the planted-fault runner's self-test
  (`test_each_marker_is_located_exactly_once`, `kernel/mutants/test_run_witness_faults.py`).

The crash-barriers build adds two pause points to the sequence (§12.7), which exist in test
builds only:
- BQ, inside AuthorizeReceipt, after the health check and before the permit is returned;
- BS, immediately before the Ed25519 signature, in the one server function that computes every
  signed line.

Maths §5.13 states R over this sequence, not over the `COMMIT` call alone.

### 12.6 R16: an independent admissibility criterion

A concurrency outcome class not seen in the reference's sample is acceptable only if the history
is linearizable. That means a serial order π exists that satisfies three conditions:
- replaying `store_rule` over π gives every observed outcome and the final rows;
- the real-time order of completed operations is respected: if a's reply was received before b's
  first byte was sent, a precedes b in π;
- ¬(Accepted(x) ∧ Accepted(y)) holds at one (key, h, seq).

The client records `t_send`, taken before the first request byte, and `t_done`, taken when the
reply is complete, both from `time.monotonic_ns()`. An operation without a reply imposes no
order; silence is never explained. A history that some order explains but that violates
real-time order fails with `VIOLATION:not_linearizable`. A negative control pins this.

**As implemented and measured (M2.1 Task 4, commits `8bf39b8` and `d6d19d0`; Measured).**
- The real-time criterion is enforced. `history.check(..., times=...)` prunes every order that
  places b before a when `t_done(a) < t_send(b)`. `t_send` is taken in the TLS socket's
  `sendall`, immediately before the request's first byte, through the pinned `_exchange`
  unmodified. RED is in `8bf39b8`'s message.
- The negative controls are `TestRealTime` in `test_history.py` and
  `TestBurstControls.test_real_time_violation_is_unexpected`.
- Every burst class observed on either implementation was linearizable
  (`m2_1_t4_suite_test_witness_m2_interop.out`; `m2_1_t4_bursts60.out` at 60 repetitions:
  `N_unexpected=0`).
- Coverage of the classes R16 accepted earlier is partial. Of the 57 classes in the python3
  record (49 under python3.12), 39 (33) recurred in the two timed runs, and all of them are
  linearizable. The other 18 (16) were not observed again. They are **untested** under the
  real-time criterion, not shown to be linearizable: the stored earlier examples carry no times
  and cannot be judged again.
- The criterion binds in a minority of bursts. On Rust, 31 to 83 of 140 bursts per kind have any
  real-time pair (175 to 369 pairs, `m2_1_t4_t10-interop-concurrency.json`). In the other bursts
  R16 adds nothing beyond serializability.

### 12.7 Planted faults (gate 10, now 17 of 17; the ruling's text said 11 of 11)

The ruling's text, as written on 2026-11-29: the 9 faults stay, re-anchored to the §12.5
markers. Two are added:
- `quarantine_bypass`: a successful later sync clears the quarantine. Caught by Q2 →
  `VIOLATION:quarantine_bypass`.
- `signed_after_quarantine`: the signature is computed after the permit is dropped. Caught by Q6
  using the barrier build's new point BQ, which comes after AuthorizeReceipt and before Sign. One
  connection is paused at BQ while another drives a barrier failure →
  `VIOLATION:signed_after_quarantine`.

M1 stays at 7 of 7.

**As implemented (controller rulings, M2.1 Task 4 and its review I1 to I3).** A signing race can
escape in more than one form, and Q6 as first written caught only a fault that released the
mutex at or before BQ. Each escape form is therefore planted, and Q6 runs at two pause points
and on every signing arm. The planted faults are 16, all in
`kernel/mutants/run_witness_faults.py`.

The 9 of §8.7 and §5:
- `receipt_before_commit` on `guard:commit_call` (C4, `VIOLATION:receipt_without_commit`);
- `pin_unenforced` (A10);
- `cross_validator` (A11);
- `equal_seq_accept` (concurrency);
- `sync_off` (sync audit);
- `query_swap` (T-ACC);
- `lost_serialization` (B2 interleaving);
- `extra_downgrade` (sync audit, `VIOLATION:directory_sync_missing`);
- `barrier_removed` on `guard:durability_barrier` (sync audit and S7,
  `VIOLATION:receipt_without_durability_barrier`).

`quarantine_bypass`, on `guard:authorize_receipt`. It re-runs the barrier on a quarantined store
and treats success as `Healthy`. It also neutralizes the two early silences, which would
otherwise hide it. Caught by Q2, `VIOLATION:quarantine_bypass`.

Six forms of the signing race, all tagged `VIOLATION:signed_after_quarantine` (since the final
review's m3, with Q6's specific reason, below):
- `released_at_authorize` (on `guard:authorize_receipt`): AuthorizeReceipt checks health,
  releases the store's mutex and returns a permit on a leaked decoy mutex. Caught by Q6b;
- `relocked_without_recheck` (on `guard:authorize_receipt`): AuthorizeReceipt checks health,
  releases, passes BQ, then re-locks the store's mutex and signs with no second check. Caught by
  Q6a;
- `checked_at_emit` (on `guard:sign_committed`): the committed receipt is signed after its
  permit is dropped, and health is checked again only before Emit. Caught by Q6b;
- `signed_outside_permit` (on `guard:sign_receipt`): the receipt path, shared by the write and
  replay arms, signs after the permit is dropped. Caught by Q6b;
- `replay_signed_outside_permit` (on `guard:sign_replay`): the same, on the exact-replay arm only.
  Caught by Q6c;
- `query_signed_outside_permit` (on `guard:sign_query`): the same, on the QUERY arm. Caught by
  Q6d.

Q6 (§12.4) is four cases in the crash suite's `TestQuarantine`. Connection A pauses at a barrier
point, and connection B drives a directory-sync failure. The case fails if B's quarantine line
appears, or B reaches any barrier point, while A is paused. It also fails if any connection
other than A reaches BQ or BS after the fault, that is, authorizes or signs after it:
- Q6a: A sends a fresh ADVANCE and pauses at BQ, with BS released;
- Q6b: A sends a fresh ADVANCE and pauses at BS, with BQ released;
- Q6c: A sends an exact replay and pauses at BS;
- Q6d: A sends a QUERY and pauses at BS.

BQ is inside AuthorizeReceipt, after the health check and before the permit is returned. BS is
immediately before the Ed25519 signature, in the server function `signed` that computes every
signed line, so it moves with the signature wherever a fault puts it.

**Q6's findings carry one tag each (final review m3, commits `0237b2d` and `703d771`).** A planted signing fault
counts as caught only for the race it plants:
- `VIOLATION:signed_after_quarantine:quarantined_while_paused`, "signature computed after
  quarantine": B's quarantine line appeared, or B reached a barrier point, while A was past its
  health check and before its signature. This is the intended reason of all six signing faults;
- `VIOLATION:signed_after_quarantine:other_connection_signed`: a connection other than A
  reached BQ or BS after the fault;
- `VIOLATION:q6_outcome`: any other wrong outcome (A's or B's reply, QUERY, stderr, the marker,
  R);
- `Q6 SETUP FAILURE (not a violation)`, with no tag: the fault was not injected where intended,
  or B hit no barrier point at all. The runner never counts a run that reports a setup failure as a
  catch. A B that ran during A's pause is the race, not a setup failure, even if its client has
  ended before the wait for its B0 hit. `0237b2d` got this wrong, and its run caught 11 of 17;
  `703d771` fixes it.

**AuthorizeReceipt's own check (final review m1, commit `0237b2d`).** Every shipped caller checks
health earlier under the same guard (`begin_advance`, `query_permit`), so the check at
`guard:authorize_receipt` is defence in depth while the guard spans health check → Sign, and no
wire test can reach it. It is the only gate if a refactor ever releases the guard between those
early checks and AuthorizeReceipt. A seventeenth fault plants that case:
- `authorize_check_removed` (on `guard:authorize_receipt`): the check never refuses
  (`... != Health::Healthy && false ...`). The line keeps the text that the lexical marker pin
  checks. Caught by the lib unit test `store::tests::authorize_refuses_a_quarantined_guard`,
  `VIOLATION:permit_while_quarantined`. The test quarantines the held guard after the early
  checks and calls AuthorizeReceipt directly and through `PendingCommit::commit`. The runner
  runs a lib selector as `cargo test --locked --offline -p woven-witness --lib -- --exact
  <name>` in the copy, in a target directory of its own. Libtest's summary is read as strictly
  as unittest's.

**The permit is dropped before Emit (final review m2).** This is a rule of the server's
structure, not of the type: `SigningPermit::sign` borrows the permit. `sign_receipt` and
`sign_query` take it by value. The runner's self-test `test_no_send_while_a_permit_is_live`
checks server.rs lexically: no `send_all`, `send_receipt` or `send_unsigned` is called while a
permit is live, and five negative controls show that the check fires.

**Residual limit (stated, not closed).** A fault that releases the mutex and re-locks it with no
barrier point inside the window has no deterministic test. That is a release and re-lock both
on the same side of BQ, or both between BQ and BS. It rests on `SigningPermit` holding the one
guard from the health check to the end of Sign. Q6a catches the form with BQ inside the window.

Record: `16 of 16 caught` on commit `aca351e`
(`docs/research/probes/witness-m2/m2_1_witness_faults.out`, 2270 s, every unpatched selector
passed). Since the final review's fixes: `17 of 17 caught` on commit `703d771`
(`docs/research/probes/witness-m2/m21f_witness_faults.out`; evidence README section 13.1). M1's runner, unchanged, reports `7 of 7` (`m2_1_t4_m1_mutants.out`). The full rerun on
one committed tree is M2.1-08.

### 12.8 Historical exceptions (one time, owner-granted)

For commits 5d8632d, 7f660bd, 0bdcd88 and 2e32508, the evidence records two facts per commit:
- failing-first documentation at the time: **missing**;
- regression verification afterwards: **complete**.

Where practical, the commit's test is run against its parent revision in a temporary worktree,
and the log is committed. Where that is not practical, the reason is stated, for example a test
created together with the code it tests. An after-the-fact control is never presented as
contemporaneous test-first evidence. The exception does not change the rule for future work.

The disclosed read-only `gh api` call is a one-time exception, and the restriction stands.

The record is in `docs/research/probes/witness-m2/README.md` §11, with the reproductions in
`m2_1_parent_reproductions.out` (made 2026-11-30, after the fact). For 7f660bd, the new test fails
on the parent and passes on the commit. For 0bdcd88 and 2e32508, no test can fail on the parent:
the first adds a measurement and no non-test code, and the second changes only a path in a
docstring and in an error message. For 5d8632d there is no parent run, because the oracle and
its tests were created together. Its after-the-fact control is cited and is not test-first
evidence.

### 12.9 Acceptance of the implementation rulings (owner)

| Ruling | Decision |
| --- | --- |
| R1 | amended by §12.5 |
| R2 | accepted |
| R3 | accepted as evidence that the harness was created, not as semantic regression evidence |
| R4 | accepted. Both paths must inspect the same locked dependency graph. Only the `cargo tree --locked` path exists in `tests/policy.rs`; no fallback was built. Checked at `951fd60`: the policy test runs `cargo tree --locked` three times, once in `features_match_record` and twice in `one_ring_no_aws_lc` (the inverse `ring` tree, and the full tree searched for `aws-lc`). The helper `run` asserts the command's success, so a failing `cargo tree` fails the test. There is no other path, such as parsing `Cargo.lock` |
| R5, R6, R7 | accepted |
| R8 | accepted on the §12.1 condition |
| R9, R10, R11, R12, R13 | accepted |
| R14 | accepted, with the §12.3 amendment |
| R15 | accepted; the exact protocol checks stay mandatory |
| R16 | conditional, by §12.6 |
| 8a F17, the L1 subject correction, S1 local controls | accepted |
| D1 | §12.2 |
| D2 | §12.3 |
| D3 | retained, as §12.3 |
| D4 | the L1 candidate is research only and is not adopted |

### 12.10 M2.1 gates

| Gate | Evidence |
| --- | --- |
| M2.1-01 | §12.2, with a failing-first test per rule |
| M2.1-02 | §12.3 states, with the marker and exit 3 |
| M2.1-03 | Q1 to Q8 |
| M2.1-04 | §12.3 restart authorization and DG-Q |
| M2.1-05 | §12.6 negative control; §12.7 at 17 of 17 since the final review (16 of 16 before; the ruling's text said 11 of 11; M1 7 of 7) |
| M2.1-06 | §12.5 markers, spec and maths §5.13 |
| M2.1-07 | §12.8 record: evidence README §11, with `m2_1_parent_reproductions.out` |
| M2.1-08 | complete M1 and M2 suites on one committed tree |
| M2.1-09 | a hosted CI run, or an owner-approved substitute; until then, recorded as blocked |
| M2.1-10 | final independent review; the merge is the owner's decision |

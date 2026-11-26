# O5: a rollback-resistant witness anchor (design, 2026-11-26)

Owner's choice: option 1, a per-witness monotonic anchor outside the witness's restorable
storage. The owner asked for it in full; this document records the design that was built.

## Why

Change 35 leaves three residuals, all with two faulty witnesses, violated under every counting
rule (maths §5.7, `formal/witness_fence/` results):

1. two witnesses restored to exactly a stale copy's state, plus a lying witness or an honest
   witness behind it;
2. a copy taken at the registration state, with a stray registration refilling two wiped
   witnesses;
3. two live copies at once with two witnesses that forget.

In every case a witness forgets: it answers with a state older than one it gave a receipt for,
and its signature makes the stale answer indistinguishable from a true one. The Revision 3
ruling makes an anchor that a restore or a wipe cannot roll back the precondition for any
pending-operation recovery (O5.1).

## Goals, non-goals, anti-goals

- **Goal.** A witness never answers, or decides a request on, a state older than the newest it
  ever acknowledged, whatever happens to its database. A witness that loses its anchor comes
  back only under a new generation and a new signing key, and holds nothing it can be tricked
  into until it is seeded safely.
- **Non-goals.** Real TPM or HSM integration (no hardware here); O5.1 pending-operation recovery;
  liveness proofs; independent witness hosts (G2).
- **Anti-goals.** Anything that adds a timeout, a mixed count or a two-of-three seeding rule
  (O1-32C stays rejected); any change in behaviour for unanchored witnesses.

## Approaches (chosen: 1)

1. **Monotonic anchor per witness (chosen).** Each acknowledged write is first bound into an
   anchor the database cannot roll back. Deployment: a TPM 2.0 NV counter with an NV index, or an
   HSM. Costs one anchor update per acknowledged write.
2. **Witnesses anchor each other.** No hardware, but the anchor sits in other parties'
   rollbackable storage: O5's own entry rules it out with two faults.
3. **External append-only log.** Strong and auditable, but a new party in every write's path and
   a new availability dependency.

## The design

**Anchor record.** Per witness: `(witness_id, generation, origin, counter, seed_required,
records)`, with one record per key: `(c, h, seq, sd)`, where `c` is the counter value of the
key's newest write and `sd` is the state digest, SHA-256 over a versioned prefix and the
canonical JSON of the whole tuple `(key, h, seq, mr, lr, lv, digest)`. The anchor holds about 80
bytes per key; the lock value (up to 4,096 bytes) stays in the database. In the testnet the
anchor is a file in a directory the tests never restore, written atomically (temporary file,
fsync, rename, directory fsync). That it cannot be rolled back is the **trust assumption**, the
part a TPM or HSM supplies; a negative control shows that the result depends on it.

**The anchor is the authority; the database is a plaintext cache.**
- *Write path* (an ADVANCE the witness accepts): write an intent row; advance the anchor; write
  the row and its counter binding; drop the intent; then sign the receipt. A receipt never
  precedes its anchor update.
- *Decisions* (storage rule of changes 20 and 24) use the anchored `(h, seq, sd)`: an equal
  `(h, seq)` is a replay iff the request's state digest equals the anchored one.
- *Open* (reconcile): an intent whose counter and digest equal the anchor's is completed; any
  other intent is dropped (never anchored, never acknowledged). A row is kept only if its
  counter and state digest equal the anchor's; every other row (restored, tampered, foreign) is
  deleted. No path can serve a row the anchor does not confirm.
- *Lost plaintext.* A key whose row is gone is still answered, from the anchor, as an
  **anchored-only** receipt: `(h, seq, sd)` without the plaintext fields. A signer counts it as an
  exact holder of a target `x` iff `(h, seq)` and `sd(x)` match. An exact replay or the next
  operation rewrites the row (the cache heals).
- *Missing anchor.* The witness refuses to start. Loss of the anchor is a re-enrollment, never a
  silent reset.

**Generations and receipts (witness protocol 3).** An anchored witness signs
`{v: 3, w, g, c, k, h, seq, mr, lr, lv, d, sd, ao, n}`: generation, counter, state digest, the
anchored-only flag and an optional nonce. A signer pins each anchored witness's generation and
key; a receipt of another generation, a different protocol or a state digest that does not match
its plaintext counts as silence. Unanchored witnesses keep protocol 2 byte for byte.

**Controlled re-enrollment.** A replaced witness (anchor lost) is enrolled by the operator under
generation `g + 1` with a new signing key, a new anchor of origin `reenrolled`, and
`seed_required` listing the keys that existed. The signers' witness sets are updated (a roster
act). For a key in `seed_required` the witness refuses QUERY (`anchor_unseeded`, which counts as
silent), ADVANCE and registration until the key is seeded.

**Seeding** (driven by any signer at start-up; nothing is trusted from the signer):
1. the signer asks the unseeded witness for a challenge (a fresh 32-byte nonce, single use,
   valid 30 s);
2. it queries every other witness of the set with that nonce;
3. it sends the nonce, the state and all the answers. The witness accepts iff the answers come
   from **every** other configured witness, each signed with its pinned generation and key over
   that nonce, all for this key, all stating one exact state (`h`, `seq`, `sd`), and the state's
   plaintext hashes to that `sd`. It then anchors that state.

Why all and not two: with at most one liar among the other three, and an operation `N` backed
before seeding began, at least one honest other holds `N` or later; all three agreeing on `S`
makes `S` at least `N`. Two of three can be a liar and an honest witness that is behind, so a
stale state would be seeded and a stale copy could start. The model shows this (control below).
The nonce stops a stale copy from replaying old answers it kept.

**Quiet period (added during the build; found by the model).** A signer counts receipts only within
one exchange round (at most 2.5 s). A re-enrolled witness takes no seed until 5 s after its anchor
was made (`ANCHOR_REENROLL_QUIET_S`), so no round can count a receipt from its old generation
together with one given after it is seeded. Without it, one liar, an old receipt still in a copy's
hand and the seeded witness backed two operations at one sequence number
(`formal/witness_fence/results/an1_liar_replace.no-quiet.out`).

**Seeding after the repair (added during the build; found by the tests).** A signer may legitimately
leave one honest witness a request behind (change 26 skips a witness still in an earlier exchange),
and seeding then fails because the others disagree. The start-up check tries the seed once more
after its repair has brought that witness up.

## What it closes, and what stays

- Residual 1: a restored database is ignored; the witness answers its anchored newest state.
- Residual 2: a wiped witness answers anchored-only for every key it anchored, never "nothing";
  a stray registration (seq 0) is a regression against the anchor and is refused.
- Residual 3: witnesses no longer forget, so the 3-of-4 overlap holds again. Argued (maths 5.10,
  Lemma 4); model-checked safe and complete in the reduced model only (two live copies, no fresh
  database, crash or resend), and bounded in the full model.
- Residuals 1 and 2 are model-checked safe and complete in reduced models only (no crash or
  resend, each copy its own operation), the same reductions in which they were first shown violated
  (results in `formal/witness_fence/README.md`).
- **Stays:** an anchor that can be rolled back (the assumption); two anchors of one witness set
  lost at once (no seeding is possible: a key then waits for an out-of-band decision); a liar
  plus a lost anchor blocks seeding (liveness); the testnet anchor is simulated; TLS certificates
  are not rotated on re-enrollment here.

## Built and checked

- `formal/witness_fence/WitnessAnchor.tla`: the change-35 model with the anchor, replacement and
  seeding; residual configs with and without the anchor; anchor-rollback and two-of-three seeding
  controls.
- `verification/run_p5_multiheight_testnet.py` change 36: `WitnessAnchor`, the anchored witness
  path, protocol 3, client counting of anchored-only answers, seeding, rig support.
- `verification/test_p5_witness_anchor.py`: unit, crash-boundary and real-process tests,
  including unanchored controls that reproduce the residuals on the same code.

## Left to the builder

Exact error codes, the challenge lifetime, file layout and test names (recorded where they live).

# Kernel parity vectors

Vector format: docs/superpowers/specs/2026-11-28-rust-kernel-design.md section 5.5. Every `seed_hex`
is a test seed; no deployed key is in this directory.

- `handwritten.jsonl`: written by `make_handwritten.py` (deterministic).
- `captured.jsonl.gz`: recorded by `capture.py` during one run of the pinned runner's P5 campaigns
  C1 to C4 (gzip, header mtime 0, no file name). Not mutation output: `run_extended.parent_vectors()`
  reads both files as mutation parents.

## captured.jsonl.gz

- sha256: `718b74c9a3f3dd9b2ebdbdd602335f31a76c3430fc43223dfc15b0ec735769c0`
- size: 250658 bytes
- One vector per (campaign rig, witness, validator), `initial` null (fresh witness databases),
  `seed_hex` the rig's own test seed for that witness (`TestnetRig.witness_seed`), `bound_key_id`
  the validator whose certificate made the connection. Steps are in order of connection start.
- Each step's `expected_response_b64` is the real daemon's reply bytes (`""` for none).
- `provenance.ordered` is false when two exchanges of the same pair overlapped in time; such
  vectors are left out of `CapturedReplayTest` (their order at the daemon is not known) but are
  still compared Python against Rust.
- Replay rule (`CapturedReplayTest`): in scope, the adapter's `response_line_b64` equals the reply
  (silence is `""`); out of scope (PING, QUERY with the bound key), the adapter's
  `reference_reply_b64` equals it. A PING reply carries `ssock.version()`; the adapter stands it in
  as `"TLSv1.3"`, and the test first requires the real reply's `tls` field to be exactly
  `"TLSv1.3"` (both proxy legs are TLS 1.3 minimum), so a different version fails, never skips.

| campaign | vectors | unordered vectors | steps | out of scope: PING | out of scope: QUERY |
|---|---|---|---|---|---|
| C1 | 40 | 0 | 521 | 4 | 80 |
| C2 | 32 | 0 | 164 | 4 | 64 |
| C3 | 32 | 0 | 468 | 4 | 64 |
| C4 | 32 | 1 | 507 | 4 | 68 |
| all | 136 | 1 | 1660 | 16 | 276 |

Regenerate (from the repository root; under a minute on 4 CPUs, needs the `openssl` CLI):

```
python3 -I verification/kernel_parity/capture.py --out verification/kernel_parity/vectors/captured.jsonl.gz
```

A new capture is a new run: timings differ, so the file, its sha256 and the counts above change.
To rewrite only this README from the existing file, add `--readme-only`.

# Probe for the reviewer's staged P0 archive (2026-11-24)

Backs section 3 of `docs/research/p0-staged-archive-assessment.md` and the `p0-staged` rows of `docs/research/claims.jsonl`.

| File | What it does | Needs | Saved output |
|------|--------------|-------|--------------|
| `probe_f1_alone.py` | Puts the F1 witness rule (this repository's current `witness_store_advance`, four in-memory databases behind a 3-of-4 threshold) in front of the signer as it was at commit `80ca7c0`, which asks again under the same sequence number after a shortfall. A request is refused while two witnesses are down; the witnesses come back; the validator has moved to round 3. It is then refused in all 60 attempts and quarantined at restart. | Python 3, stdlib, and the testnet file at `80ca7c0` | `probe_f1_alone_output.txt` |

```sh
git show 80ca7c0:verification/run_p5_multiheight_testnet.py > "$TMPDIR/p5_80ca7c0.py"
python3 -I docs/research/probes/p0-staged/probe_f1_alone.py "$TMPDIR/p5_80ca7c0.py" verification/run_p5_multiheight_testnet.py
```

It exits 0 when the validator is refused for good (the finding) and 1 if it signs.

This runs this repository's own code only. The uploaded archive was read through the `untrusted-reader` agent and was not executed; the probe applies to the archive's P5 candidate as far as that reading is right (the candidate's signer is the `80ca7c0` signer, and its witness rule is the F1 rule).

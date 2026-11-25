# Probes for the ROF-5 / MU-5 material (2026-11-24)

These back the verdicts in `docs/research/rof5-mu5-assessment.md` and the `rof5-mu5` rows of `docs/research/claims.jsonl`.

| File | What it does | Needs | Saved output |
|------|--------------|-------|--------------|
| `independent_probes.py` | Recomputes the material's headline numbers from scratch: the 243-pattern gate, the completions count, the stopping rule and its table, the 4,096-path likelihood-ratio experiment, forged acceptance under re-asking, and the two `cpc_gate` functions pasted with the material. 17 checks; imports nothing from the package. | Python 3, stdlib | `independent_probes_output.txt` (a re-run reproduces it byte for byte; about a minute; not part of CI) |
| `behaviour_probes.py` | Drives the package's own reference code (five-contact policy, answer ledger, Mu certificate adapter, attestation adapter) and reports what it does: 8 claims hold, 6 gaps, 2 defects, 9 notes. | The unpacked package (not in this repository; archive SHA-256 `69f1e4704137d8e1db8be181c006b422b7748de5071ac6a5ce4fc415ef3e2534`) | `behaviour_probes_output.txt` |

```sh
python3 -I docs/research/probes/rof5-mu5/independent_probes.py
python3 -I -B docs/research/probes/rof5-mu5/behaviour_probes.py /path/to/ROF5_MU_WEAVE_REPRO_2026-11-24
```

The package is untrusted material. Before `behaviour_probes.py` was run, the package was read through the `untrusted-reader` agent (new code: stdlib only, no network, no subprocess outside its own runner, writes only inside its own folder), and the probe ran on a copy. The simulation in `behaviour_probes.py` is seeded (20261124, 40,000 runs per row); its acceptance rates are for the stated model, not measurements of any real sensor.

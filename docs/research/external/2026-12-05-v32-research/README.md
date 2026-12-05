# Owner upload of 2026-12-05, second batch: v3.2 research archive and the M3 execution request

Untrusted material, ingested under `.claude/skills/ingest-drop/SKILL.md`. Nothing from the uploads
is committed except the hashes and quotations below.

## 1. Provenance

| File (as uploaded) | Bytes | sha256 | Note |
|---|---|---|---|
| `woven_dec05_v32_research.zip` | 7,412,705 | `ec1007a5643391ff1aee074546a53fcc5d0d675a2f545d4e57e0cc1f85acd3a6` | New. Matches the owner's stated hash. 1,953 entries; 17 internal manifests, 0 failures |
| `m3-input-bundle.tla` | 4,569 | `b11116b90a34e5f032a750dee63a1228146218bf05f09968d5f16540344bba12` | New. Despite its name, it is `MODULE L1C1_V2_Review`, an L1-C1 model, not M3 input |
| `README_26.md` | 4,798 | `9a003443…de97b7` | Byte-identical to the copy in `../2026-12-05-dec05-drop/` |
| `woven_m3_dec05_full_engineering.zip` | 7,248,591 | `ac6cc33c…8cfd2` | Byte-identical to the earlier upload |
| `woven_v31_authority_qualification.zip` | 5,932,143 | `f9d4b9e1…bf29e7` | Byte-identical to the earlier upload |

## 2. What the owner asked

- Freeze further L1-C1 and authority (O14) expansion until the compiled M3 qualification is done.
- Run `hunt/m3_dec05_next/runner.py` on a host with a Rust toolchain, against the acceptance table:
  - smoke tests 5/5;
  - 921/921 decisions;
  - 4 decision kills;
  - 1 panic regression on exactly 40 inputs;
  - 8 equivalent mutants;
  - 12/12 structured kills;
  - 0 unexplained survivors;
  - 0 forbidden features;
  - 0 baseline panics.
- Return the whole results directory.

## 3. Result

This container has rustc and cargo 1.97.0. The run, its fix and every check are in
`docs/research/probes/m3-dec05-runner/README.md`.

- **As supplied:** exit 2. The baseline passed (921, 0 mismatches, 0 panics), but the runner's
  `compiler_flags` parser cannot read a multi-line cargo `Running` line (hybrid-array's package
  description), so it blocked. The pasted assessment's statement that the runner "is ready as-is"
  does not hold on this toolchain and lock.
- **With a one-line fix** (it selects the two dalek invocations before `shlex`, and has a positive
  control and two negative controls): exit 0, `STANDALONE_CAMPAIGN_PASS_REVIEW_REQUIRED`.
  - Every gate in the owner's table is met.
  - All 12,894 compiled per-vector rows equal the archive's model.
- **This repository's canonical boundary** (`woven_kernel::strict`) gives the same verdict on all
  921 vectors on both of its paths. A probe with a negative control shows this.

## 4. Statements in the upload that are corrected or not checked

- **"Cargo and rustc remain unavailable", and "Compiled implementation qualification: Blocked".**
  This was true of the owner's container only. The compiled campaign has now been run here.
- **"Actual canonical 5a5e89c and uncommitted diff remain missing".** They are on this repository's
  branch: `main` at `5a5e89c` and the M3-07 boundary since `2bed344`. They were missing only from
  the external environment.
- **README_26 TLC results** (`fault2x1` clean, `d4_2x1` NoD4Attack reachable, `skew3`
  Inv_BoundedLiveSkew violated, `safe2x1` timed out) and **`L1C1_V2_Review.tla`**: not reproduced.
  The owner froze L1-C1, and the configurations named are not in this upload. The `.tla` file is
  recorded here by hash only.
- **The authority-harness review items** in README_26: not checked, because authority expansion is
  frozen and O14 runtime needs the 24 M3-AUTH decisions.

## 5. Standing disposition (unchanged)

- Research GO; engineering GO; production NO-GO.
- M3 OPEN. Compiled standalone qualification is measured. Integration items remain:
  - protocol-level adversarial tests over each path's signed bytes;
  - the dependency decision (5.1.0);
  - reviewed commit and independent run.
- Receipt-2 FROZEN; O1-32C NOT AUTHORIZED; O5.1 and L1 runtime HOLD.
- L1-C1 and authority expansion are frozen by the owner.

## 6. Addendum: the external environment's blocked-execution evidence (third batch)

| File (as uploaded) | Bytes | sha256 | Note |
|---|---|---|---|
| `m3-dec05-blocked-execution-evidence.tar.gz` | 1,263,445 | `d1eb15610bb8431319bf1da395d33ebf138e4a022d8eb1375240edfead727beb` | Matches the stated hash. 57 entries, all regular files or directories, no unsafe paths; its `SHA256SUMS` verifies 52 of 52 |
| `woven_dec05_v32_research_2.zip` | 7,412,705 | `ec1007a5…cd3a6` | Byte-identical to `woven_dec05_v32_research.zip` above |

Checks made here (Measured):

- Its 30 model files (`model_normal/` and `model_opt/`) are byte-identical to this container's
  `semantic.py` output.
- Its blocked runner report (`BLOCKED`, `cargo: null`, `rustc: null`, no campaigns) carries the
  same Rust source fingerprints (`8e5b6439…`, `ea012cdb…`) and lock fingerprint (`8b7ad37d…`) as the
  compiled run in `docs/research/probes/m3-dec05-runner/`.

The external report's "Compatible Rust environment: BLOCKED" and "Compiled differential and
mutation campaigns: BLOCKED" describe that environment only. The compiled campaign has been run
here (c133), after the runner fix (c134). "Canonical 5a5e89c workspace: NOT SUPPLIED" also applies
only there: this repository's branch holds it, and the canonical boundary agrees on the same 921
vectors. The report's further point stands and is recorded: qualifying curve25519-dalek 5.1.0 needs
a separately reviewed runner configuration and a renewed equivalence analysis, not a silent
substitution of the dependency.

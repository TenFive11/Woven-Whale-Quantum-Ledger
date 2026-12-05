# Owner upload of 2026-12-05 ("12.5.26 - weave m3 continued"): assessment

The owner uploaded eight files and pasted an external session's report. Per the ingest procedure,
the uploads were copied into isolated scratch directories, hashed and listed; the archives' own
READMEs were read only through the `untrusted-reader` agent. **Nothing from the uploads is
committed** except the composed L1 model text that was pasted inline (see §4). The archives are
external work trees, not this repository; none of their results is a result of this repository.

## 1. Provenance

| File | Bytes | sha256 | Note |
|---|---|---|---|
| `woven_v31_authority_qualification.zip` | 5,932,143 | `f9d4b9e1…bf29e7` | 1,774 entries, matching the pasted report's stated size and count |
| `woven_o14_handoff_research.zip` | 5,105,594 | `1d0368dd…78587a6` | 1,266 entries |
| `woven_m3_runner_inputs_3.zip` | 1,939,417 | `a646c97a…affffcc` | 124 entries |
| `woven_m3_dec05_full_engineering.zip` | 7,248,591 | `ac6cc33c…8cfd2` | 1,824 entries; 16 internal `*SHA256SUMS` manifests, every entry verified (0 failures) |
| `master-maths-sheet.xlsx` | 42,300 | `c3de9f77…16c7d9` | not opened |
| `README_26.md` | 4,798 | `9a003443…de97b7` | December 4 v2 review notes |
| `FORMULAS.md` | 2,934 | `0037933f…72fcf40` | consolidated phase 3 formulas |
| `multi_model_orchestrator_3.py` | 12,017 | `cddc2892…60e296e3e` | unrelated to this project (§5) |

No archive contains absolute paths or `..` components.

## 2. What the archives say about themselves (untrusted-reader extraction)

- No Rust toolchain in the producing container: "No cargo/rustc on PATH ... direct rust
  distribution host DNS failure. No Rust execution claimed" (`hunt/m3_dec05_next/README.md` line 7);
  the runner log reads "BLOCKED: cargo/rustc unavailable", rc 2.
- The M3 mutation counts are a **Python model's predictions**, labelled by the archive itself as
  "never actual Rust transcripts" (line 9): reject_all 237, accept_all_sized 644, A_subgroup 3,
  equation 262, length_guard 40 predicted panics, the remaining 8 variants zero (line 8).
- The composed L1 v32 work exists only "as text reports, not available as executable archive files"
  (line 3).

**The pasted report's artifacts are in none of the four archives**: no `hunt/m3_dec05_pack/`,
`m3_rust_equivalence_oracle.py`, `run_m3_promotion_pack.py`, `logs/equiv_normal.json` /
`equiv_opt.json` or `L1_V32_Composed.tla` (searched by file name in every archive). Its 13-mutant and
12-mutant tables therefore **cannot be reproduced from the upload**; they are recorded as
unsupported here, not as passing.

## 3. Claims checked against this repository

| Claim (pasted report or `FORMULAS.md`) | Check | Verdict |
|---|---|---|
| M3-F05: the 40 noncanonical encodings partition into off_curve 14, non_prime_subgroup 22, neg_zero 3, identity 1, admissible 0 | Recomputed with this repository's own model (`verification/ed25519_strict/spec.py`, `decode_permissive`, order by scalar multiplication): off-curve 14, negative zero 3 (taken first), identity 1, small order 2, mixed order 20, prime order 0. Small plus mixed is the report's 22 | **Confirmed** (independent recomputation) |
| M3-F07: the manifests declare `rust-version = "1.97"`, so the host needs rustc ≥ 1.97 | This repository's three crates also declare 1.97 (`kernel/*/Cargo.toml:5`); `kernel/rust-toolchain.toml` pins 1.97.0, and this container has rustc and cargo 1.97.0 | **Confirmed**, and not a blocker here |
| M3-F08: with `legacy_compatibility` enabled, a malleable `S + L` would be accepted | The feature is not enabled here (`kernel/expected_features.txt`: ed25519-dalek default, fast, zeroize), and the boundary checks `Scalar::from_canonical_bytes` explicitly before `verify_strict` (`kernel/woven-kernel/src/strict/mod.rs:293`), so it does not depend on the feature | Not applicable to this repository |
| "M3 OPEN / BLOCKED on cargo & rustc" | This repository's Rust boundary is built and tested here: 3028 of 3028 corpus vectors on both paths, 15 of 15 planted faults, three independent security review rounds (`docs/research/probes/m3-boundary/`, `docs/research/m3/boundary-correspondence.md`) | **Corrected**: the block applies to the external container only |
| R_subgroup removal is undetectable when A is prime-order and the equation is cofactorless | Matches this repository's own review finding I1 (`docs/research/m3/strict-policy.md`; the corpus catches it only under a cofactored equation) | Consistent |
| O13: π_H = 1/(1+λ/μ+κ/ν) = 50/51 and A_F = 4π³ − 3π⁴ ≈ 0.997753 at λ=0.01, μ=1, κ=0.001, ν=0.1 | Exact rational recomputation: π_H = 50/51, A_F = 0.99775306 | **Confirmed** (arithmetic) |
| O13: "correlated shock (H→Q, rate 0.05): A_F ≈ 0.601897" | The model behind it is not specified in the file | Not checked |
| O13 state counts 2^8·3^4 = 20,736 and 2^8·4^4 = 65,536 | Recomputed; they match `docs/research/availability/o13-full.md` | **Confirmed** |
| S1: \|Q₁ ∩ Q₂ ∩ A*\| ≥ 2q − n = n − 2f ≥ f + 1 | With n = 3f + 1, q = 2f + 1: 2q − n = n − 2f = f + 1 (checked for f = 1..4) | **Confirmed** (arithmetic); S1 itself stays Argued, not machine-checked |
| `FORMULAS.md` M3 line: "Implemented in `code/strict.rs` ... 5/5 unit tests PASS. 173-vector differential and 12-mutation campaign outstanding" | Describes the external tree; no `code/strict.rs` exists in the uploads' search results or this repository | Not about this repository |
| `README_26.md`: affine parity on 575 inputs, the Dec 4 TLC runs (fault2x1 145,060 distinct; d4_2x1 and skew3 violations; safe2x1 timeout) and the live-authority static review | Not reproduced in this pass | Not checked |

## 4. The composed L1 model (V3-T01 to V3-T03)

The pasted section 3 says the model was "staged ... zero TLC state counts are claimed". It is
committed verbatim as `formal/formal_p2_corrected/L1_V32_Composed.tla` (a provenance comment is the
only addition) and run with this repository's pinned TLC; configs and logs are in
`docs/research/probes/l1-liveness/l1-v32/`.

First result (`v3_t01`, 1 × 1 honest, 3 rounds, crash on): **`ComposedSafety` is violated in 3
steps** (38 distinct states, exit 12). After w1 prevotes Nil in round 0 and crashes, `CCrash` sets
`step = "PROPOSE"` in the same round while the lock stays known, which breaks Core's
`Inv_RoundDiscipline` clause for `step = "PROPOSE"` (`WovenP2_Core.tla:291-293`). Core's own crash
(`CrashToQuarantine`, :199) keeps `step` and marks the lock `LockedUnknown` instead. This is a
modelling defect of the pasted model, not a protocol failure: the crashed validator cannot vote in
phase D and resumes at `Lower(n) > rMaxSigned[n]`. A controller-written wrapper,
`formal/formal_p2_corrected/L1_V32_Diag.tla`, checks every other conjunct unchanged plus round
discipline for active validators only. Summary (full table in
`docs/research/probes/l1-liveness/l1-v32/README.md`): V3-T02 and V3-T03 as pasted fail the same way;
under the wrapper, 1 × 1 honest and 2 × 1 with one Byzantine Warp validator complete with no error
at two rounds (199,700 states each; the Byzantine run adds no behaviour, because the dumped ballots
make w2 non-decisive and the model has no Byzantine step), while the three-round 1 × 1 run and the
two-round 2 × 1 honest run give no result at the 30-minute cap.

## 5. `multi_model_orchestrator_3.py`

Unrelated to Woven Ledger (a crypto trading orchestrator); it contains a brokerage account number and
a wallet address, so it is not committed and was not run. A static parse (no execution) shows it
cannot import: line 30's `@dataclass` is never imported (nor `asdict`, `json`, `os`, `datetime`,
`timezone`, the `typing` names), and `call_connected_tool` is undefined. `DataProvider` has no
`safety_check` method (the intended body is unreachable after the `return` in
`get_brigade_signals`), so `Orchestrator.consensus` would raise `AttributeError`.

## 6. Decisions the pasted report asks for

It offers two next steps: run the composed L1 model, or build `o14_authority_live_v32` (role
separation, multi-copy freeze, Gen-2 REPAIR). The first is research under the L1 ruling and is done
here (§4). The second is O14 runtime work, which the owner's ruling allows only after a reviewed
specification; the reviewed M3-AUTH design (`docs/research/m3-auth/design.md`) leaves 24 decisions
open for the owner, so no O14 runtime code is written.

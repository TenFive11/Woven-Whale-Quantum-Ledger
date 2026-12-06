# M3-INT-01/07: provenance and source audit of curve25519-dalek 5.1.0 (2026-12-06)

The owner's rulings of 2026-12-06 make the `=5.1.0` pin conditional. Before it lands, these must be
committed:

- the crate checksum and the `.cargo_vcs_info.json` git sha1;
- a complete `diff -ruN` from 5.0.0 to 5.1.0;
- an audit showing that every hunk is the RUSTSEC-2026-0620 fix or version metadata, with no
  unintended change to `CompressedEdwardsY::decompress`, `Scalar::from_canonical_bytes`,
  `is_torsion_free`, `build.rs` or the dependencies.

This directory holds that evidence.

Labels:
- **Measured**: a command's output is in this directory.
- **Argued**: read from the source by the controller.

## 1. Provenance (Measured, `provenance.out`, from `provenance.sh`)

| Check | Result |
|---|---|
| Crate sha256 (registry cache) | 5.1.0 `94c1aa5a…516f`, 366,637 bytes; 5.0.0 `b5eed333…bc23` (the canonical `kernel/Cargo.lock` entry) |
| crates.io API | 5.1.0 created `2026-11-29T06:38:12Z`, the same checksum, not yanked |
| `.cargo_vcs_info.json` | 5.1.0 `git.sha1 d0d2dd7863decd4db8e05d7c575c16cdca94b83b`, `path_in_vcs curve25519-dalek` (5.0.0: `07bef73f…d1c9`) |
| Upstream commit | `d0d2dd78…` fetched from `github.com/dalek-cryptography/curve25519-dalek`: "curve: Prep v5.1.0 (#935)", 2026-11-29T07:32:49+01:00 |
| Upstream tree against the published crate | Every file is identical except cargo's packaging artifacts: `.cargo_vcs_info.json`, `Cargo.lock`, and the normalized `Cargo.toml`. `Cargo.toml.orig` is byte-identical to upstream `Cargo.toml`. Upstream `lean/` is absent from the crate because the manifest's `exclude` lists `"lean/"` |
| On upstream `main` | Yes: `d0d2dd78` is an ancestor of `main` (`015e476f`, fetched 2026-12-06) |
| Release tag | None naming 5.1 (`git ls-remote --tags`: only `0.15.1` matches the pattern) |
| Diff | `dalek-5.0.0-to-5.1.0.diff`, 2,854 lines, sha256 `561a7cf5…14dd` |

**Conclusion (Measured).** The published 5.1.0 package is the upstream source at `d0d2dd78`, which is
on the upstream main branch. The missing tag is replaced by this binding of the commit to the
package, as the owner allowed.

## 2. Hunk audit (Argued; every file of the diff)

How the hunks are classified:
- **M**: metadata, docs or comments.
- **T**: tests or benches.
- **N**: new API that neither this repository nor ed25519-dalek 3.0.0 calls.
- **R**: behaviour-preserving refactor.
- **F**: the security fix.

| File | +/− | Class | What changed |
|---|---|---|---|
| `.cargo_vcs_info.json`, `Cargo.toml`, `Cargo.toml.orig`, `Cargo.lock`, `CHANGELOG.md`, `README.md`, `LICENSE`, `AGENTS.md`, `docs/parallel-formulas.md` | small | M | Version 5.0.0 → 5.1.0. `lean/` is excluded from the package. `hex-literal = "1"` is added as a **dev-dependency** only. The changelog lists six items |
| `benches/dalek_benchmarks.rs` | +67/−6 | T | Benchmarks for the new triple-base multiplication |
| `src/backend/vector/ifma/field.rs` | +56/−3 | **F** + T | `negate_lazy` bias from 16p to **32p**, via `p_times(32)`. The old constants underflowed for some `Mul`/`square` outputs, giving invalid points (issue #934, PR #933). A regression test is added. AVX-512 IFMA only |
| `src/backend/vector/ifma/edwards.rs` | +1/−1 | M | A comment: `16p` → `32p` |
| `src/backend/serial/u64/field.rs` | +261/−113 | R + T + M | `Sub` and `negate` now use `SIXTEEN_P = p_times(16)`, whose limbs equal the old literals 36028797018963664 = 16(2^51−19) and 36028797018963952 = 16(2^51−1). The `pow2k` loop body moves verbatim into `square_limbs`. `square()` calls it once, where it used to call `pow2k(1)`, and `square2()` doubles its limbs as before. The rest is doc-comment pre- and postconditions and tests (`square_agrees_with_mul`) |
| `src/backend/serial/scalar_mul/{vartime_double_base,straus,precomputed_straus}.rs` and `src/backend/vector/scalar_mul/{vartime_double_base,straus,precomputed_straus}.rs` | small | R | The repeated `match digit.cmp(&0) { Greater => acc += table[digit], Less => acc -= table[−digit], Equal => {} }` becomes the macro `add_naf_digit!`. The macro (`src/backend/util.rs`) expands to the same match |
| `src/backend/util.rs` | +59/−0 | R | The macro above |
| `src/backend/{serial,vector}/scalar_mul.rs`, `src/backend/{serial,vector}/scalar_mul/vartime_triple_base.rs`, `src/backend.rs` | +3 each, +268 (serial) and +180 (vector), +35 | N + M | New `vartime_triple_base` module and dispatch. `#[allow(deprecated)]` on `get_selected_backend`, a lint only |
| `src/backend/serial/{u32,u64}/constants.rs` | +196/−2, +282/−2 | N | New constants `ED25519_BASEPOINT_128_POINT` and `AFFINE_ODD_MULTIPLES_OF_BASEPOINT_128`. The 2 deleted lines are an import list reordered. No existing constant changes |
| `src/scalar.rs` | +292/−0 | N + T | `HalfWidthScalar` and `Scalar::split_at_128`, plus tests. Additions only |
| `src/edwards.rs` | +191/−1 | N + M + T | New `decompress_rfc8032`, `decompress_nist_full` and `vartime_triple_scalar_mul_basepoint`. Doc text is added to `decompress`. The 1 deleted line is the `use` list, which gains `HalfWidthScalar`. Tests are added |
| `src/lib.rs` | +4/−1 | N | Re-exports `HalfWidthScalar` |

## 3. Functions the ruling names, and those on our path (Measured, `named_functions.out`)

`named_functions.py` cuts each function's exact source text, from `fn` to its closing brace, from
both versions and compares them. **All 20 targets are identical**: 19 functions and `build.rs`.

- **Named in the ruling:** `decompress` (with `step_1` and `step_2`), `is_torsion_free` (both
  definitions), `from_canonical_bytes` and `build.rs`.
- **Reached by ed25519-dalek 3.0.0's `verify_strict` and by this repository's boundary:**
  - `is_small_order`, `mul_by_cofactor`, `mul_by_pow_2`, `compress`;
  - `vartime_double_scalar_mul_basepoint`, `from_bytes_mod_order_wide`, `is_canonical`;
  - `sqrt_ratio_i`, `invert`;
  - the serial variable-base `mul`;
  - u64 field `mul`, `reduce`, `from_bytes` and `to_bytes`.

**Controls:** `pow2k`, `square`, `negate` and the serial `vartime_double_base::mul` are reported
as changed. A no-change result would therefore have been detected as such.

What does change on the serial path is reached only through the refactors (class R in §2):
- field squaring (`square_limbs`);
- the `SIXTEEN_P` constants;
- the NAF-digit macro in the double-base multiplication that `verify_strict` uses.

## 4. Finding: the owner's strict condition is not met as written

Ruling 1 (2026-12-06) requires that every hunk correspond "strictly to the RUSTSEC-2026-0620 fix and
version metadata". **It does not.** 5.1.0 is a minor release:

- **Fix:** one functional fix (F), in AVX-512 IFMA code that the serial-only profile does not compile.
- **New API (N):** `decompress_rfc8032`, `decompress_nist_full`, `HalfWidthScalar` and
  `vartime_triple_scalar_mul_basepoint`, with their constants.
- **Refactors (R) of the serial backend this repository uses:** field squaring, the subtraction and
  negation constants, and the NAF-digit accumulation.
- **A dev-dependency:** `hex-literal`. It is not in this workspace's build graph; the workspace lock
  diff is one package (`docs/research/probes/m3-int-07/lock_diff.out`).

Each deviation is named above. Reading the source (Argued), every N hunk is unreachable from our
code, and every R hunk is semantics-preserving. Measured evidence is consistent with that:
- the 3,028-vector boundary differential is byte-identical (m3-int-07);
- the 921-decision campaign on a separate 5.1.0 profile (`../m3-int-02/`).

But "consistent with" is not the strict condition. **Accepting these deviations is the owner's
decision**, so the pin is not landed in this tranche.

A second, independent gate also blocks landing it today: `kernel/check_lock_age.py`, the repository's
14-day minimum age, run by the kit's `check_lock_age` step. 5.1.0 was published 2026-11-29T06:38Z,
so it is 7 days old on 2026-12-06. The gate passes without any change from 2026-12-13T06:38Z.
Changing or exempting it would weaken an existing check, which is not authorized.

## 5. Reproduce

```
docs/research/probes/m3-int-01/provenance.sh <empty work dir> <out dir>
python3 -I docs/research/probes/m3-int-01/named_functions.py <work>/5.0.0/curve25519-dalek-5.0.0 <work>/5.1.0/curve25519-dalek-5.1.0
```

`provenance.sh` reads both crates from the cargo registry cache. It needs network access to
crates.io and github.com.

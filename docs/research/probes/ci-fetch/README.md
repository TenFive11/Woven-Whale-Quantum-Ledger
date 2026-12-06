# CI-FETCH: the hosted-CI cargo cache gap (Measured, 2026-12-06)

The fix is commit 6f5a3c7. This directory holds the reproduction behind it. A fresh `CARGO_HOME`
stands in for a fresh hosted runner. The only difference between RED and GREEN is the
`cargo fetch --locked` step the commit adds.

The first version of this evidence was prose only: the 6f5a3c7 message, c138 and the ruling's §4.
The contract review of 2026-12-06 flagged that. This rerun was made on 5522eef. The kernel
manifest and lock are unchanged since 6f5a3c7.

## Result

| Phase | Cargo home | `strict_no_bypass` | `test_check_backend.py` |
|---|---|---|---|
| RED: `cargo build --locked --release` only | 36 crates (`red_rc.txt`) | 8 passed, **5 failed** (`red_strict_no_bypass.out` line 171), rc 101 | 39 run, **errors=2** (`red_test_check_backend.out` lines 78 and 80), rc 1 |
| GREEN: after `cargo fetch --locked` | 53 crates (`green_rc.txt`) | 13 passed (`green_strict_no_bypass.out` line 19), rc 0 | 39 OK (`green_test_check_backend.out` lines 44 and 46), rc 0 |

**The 5 RED failures:**
- `only_the_boundary_crate_depends_on_the_verification_libraries`;
- `negative_controls_new_workspace_members_and_target_roots`;
- `ring_and_webpki_are_reached_only_through_rustls`;
- `workspace_is_pinned_and_every_target_root_is_scanned_safe_rust`;
- `negative_controls_non_registry_sources_patch_and_replace`.

Each one fails at a download. Downloads either go offline, or through proxies pointed at
127.0.0.1:9 (`strict_no_bypass.rs:603`). Cargo stops at the first download that fails, so these
logs name only `curve25519-dalek-derive` 0.1.1 and `windows_i686_msvc` 0.52.6. The hosted logs
also named syn 2.0.119 (c138).

**The 2 RED errors:** `test_real_build_evidence` and `test_repo_root_release_build_evidence`.
These are the offline real-build controls.

The same tests failed in the hosted job logs of runs 47584119433 and 47584119439 (c138).

## Hosted runs after the fix

| Commit | Workflow run | Jobs |
|---|---|---|
| 6f5a3c7 | kernel 47663113628 | kernel-parity success |
| 6f5a3c7 | crypto 47663113636 | strict-ed25519 success; anchor-and-availability cancelled (superseded by the f85b387 push) |
| 6f5a3c7 | check 47663113645, secret-scan 47663113626 | success |
| 6f5a3c7 | witness 47663113662 | all three jobs cancelled (superseded) |
| f85b387 | kernel 47664027910 | kernel-parity success |
| f85b387 | crypto 47664027879 | strict-ed25519 success, anchor-and-availability success |
| f85b387 | check 47664027903, secret-scan 47664027949 | success |
| f85b387 | witness 47664027876 | witness-m2 success, s1-controls success, witness-faults cancelled (superseded) |
| 167e5cd | kernel 47667662306, crypto 47667662359, check 47667662398, secret-scan 47667662458, witness 47667662466 | every job success, the first complete hosted witness run |

## Limits

- The cargo home and target directory are fresh, but this machine is not a hosted runner. It
  has a different rustup home, a different OS image and a warm network.
- The crate counts are taken after the build and after the fetch. The RED tests themselves may
  download dev-dependencies over the network. That is why the GREEN count is the one that matters.
- No check was changed. Both workflows only gained the fetch step. witness.yml already had it.

## Reproduce

```
docs/research/probes/ci-fetch/reproduce.sh <empty scratch dir> <log dir>
```

`environment.txt` records the commit, cargo, rustc and Python versions.

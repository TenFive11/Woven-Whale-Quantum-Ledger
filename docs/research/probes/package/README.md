# Offline package scripts (assessment findings 1 and 3 of the a616149 package)

`scripts/package/` holds what built and verified the a616149 package, now in the repository:

- `verify.sh`: the a616149 version (output to files, leftover testnet processes reaped after
  every step), with two changes. Each failing-first check passes only through
  `failing-first.mjs`, which accepts the recorded assertion failures of `failing-first.json` and
  nothing else (finding 1). The history secret check is `secret-scan.mjs` (finding 4).
- `failing-first.mjs`, `failing-first.json`: the classifier and the six expected failures. The
  logs behind them are in `../failing-first/`.
- `build-package.sh`: the package layout from a commit (source tree, bundle, offline inputs,
  scripts, texts, `SHA256SUMS`, the `.tar.xz`, `.zip` and `PACKAGE-SHA256SUMS`).
- `build-toolchain.sh`: the separate Rust toolchain companion archive (finding 3), with its
  SHA-256 file and rustup's channel manifest as provenance. Not built here: it is about 600 MB
  and is made at the next release.
- `REPRODUCE.md` (the template, with the offline toolchain install) and `DOCUMENTATION.md`.

| File | What it shows |
|---|---|
| `red.out` | `scripts/test/package.test.mjs` before the scripts existed: the module is missing |
| `red-old-rule.out` | The same tests with the a616149 `verify.sh` and a classifier that keeps its rule (any non-zero exit passes): 17 of 20 fail, among them an import error, a missing module, a missing `openssl` and a passing run all accepted |
| `green.out` | The same tests on the scripts: all pass |
| `verify-sections-1-and-failing-first.a616149.out` | `build-package.sh --commit a616149` (with the a616149 package's npm cache, vendored crates and jar), then `verify.sh`'s integrity section and its six failing-first steps on it: 12 of 12 pass, each failing-first step "accepted" with its recorded counts |

The rebuilt a616149 package has the same source tree, offline inputs, `DOCUMENTATION.md` and
evidence as the assessed one, and a bundle with the same four refs (its bytes differ: git packs
are not byte-stable); `verify.sh`, `REPRODUCE.md` and the three helper files are the remediated
ones.

#!/usr/bin/env bash
# Build the offline package of one commit: the layout of the a616149 package.
#   usage: build-package.sh --commit <rev> --jar <tla2tools-1.7.4.jar> --out <dir> [options]
# Options:
#   --repo <dir>             repository to package (default: the one holding this script)
#   --branch <name>          the branch name the bundle gives the commit
#                            (default claude/superpowers-workflow-install-jfz2iv)
#   --main <sha>             what the bundle's main points at (default 819f492, the merge of PR #1)
#   --tag <name>             an annotated tag to carry; repeatable
#                            (default v0.0-pre-p0-baseline and v0.1-research-baseline)
#   --npm-cache <path>       an npm-cache.tar.xz (with cache/ at its top) or an npm cache
#                            directory; without it, `npm ci` fills one in a copy of the tree (network)
#   --cargo-vendor <path>    a cargo-vendor.tar.xz (with cargo-vendor/ at its top) or a vendor
#                            directory; without it, `cargo vendor --locked --versioned-dirs` runs on
#                            the tree's kernel/ (network, or a filled cargo registry)
#   --jar-sha256 <hex>       the jar's expected SHA-256 (default the one the model scripts pin)
#   --reproduce <file>       REPRODUCE.md (default scripts/package/REPRODUCE.md); must name <rev>
#   --documentation <file>   DOCUMENTATION.md (default scripts/package/DOCUMENTATION.md)
#   --evidence <dir>         a verify.sh run at the source site, copied to evidence/
#   --no-zip                 do not write the .zip
# Writes <out>/woven-ledger-<rev>-package/ with:
#   woven-ledger-<rev>/        the source tree (git archive)
#   woven-ledger-<rev>.bundle  the branch at <rev>, main and the tags
#   offline/                   npm-cache.tar.xz, cargo-vendor.tar.xz, tla2tools-1.7.4.jar
#   verify.sh                  scripts/package/verify.sh with REV and BRANCH set
#   failing-first.mjs, failing-first.json, secret-scan.mjs   what verify.sh calls
#   REPRODUCE.md, DOCUMENTATION.md, evidence/ (if given), SHA256SUMS (every other file)
# and beside it the .tar.xz (deterministic), the .zip and PACKAGE-SHA256SUMS. The Rust toolchain
# is not in it: build-toolchain.sh makes the separate companion archive.
set -euo pipefail
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SELF/lib.sh"

REPO="$(git -C "$SELF" rev-parse --show-toplevel)"
COMMIT=""; OUT=""; JAR=""; NPM=""; VENDOR=""; EVIDENCE=""; ZIP=1
BRANCH=claude/superpowers-workflow-install-jfz2iv
MAIN=819f49222501803238a41fe212e3098aa8c2c0ab
TAGS=(); JAR_SHA256=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
REPRODUCE="$SELF/REPRODUCE.md"; DOCUMENTATION="$SELF/DOCUMENTATION.md"
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="$2"; shift 2 ;;
    --commit) COMMIT="$2"; shift 2 ;;
    --branch) BRANCH="$2"; shift 2 ;;
    --main) MAIN="$2"; shift 2 ;;
    --tag) TAGS+=("$2"); shift 2 ;;
    --npm-cache) NPM="$2"; shift 2 ;;
    --cargo-vendor) VENDOR="$2"; shift 2 ;;
    --jar) JAR="$2"; shift 2 ;;
    --jar-sha256) JAR_SHA256="$2"; shift 2 ;;
    --reproduce) REPRODUCE="$2"; shift 2 ;;
    --documentation) DOCUMENTATION="$2"; shift 2 ;;
    --evidence) EVIDENCE="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --no-zip) ZIP=0; shift ;;
    *) die "unknown argument $1" ;;
  esac
done
[ ${#TAGS[@]} -gt 0 ] || TAGS=(v0.0-pre-p0-baseline v0.1-research-baseline)
[ -n "$COMMIT" ] && [ -n "$OUT" ] && [ -n "$JAR" ] || die "--commit, --jar and --out are required"

FULL="$(git -C "$REPO" rev-parse --verify "$COMMIT^{commit}")" || die "no commit $COMMIT"
REV="${FULL:0:7}"
MAIN="$(git -C "$REPO" rev-parse --verify "$MAIN^{commit}")" || die "no commit $MAIN for main"
for t in "${TAGS[@]}"; do
  [ "$(git -C "$REPO" cat-file -t "refs/tags/$t")" = tag ] || die "$t is not an annotated tag"
done
[ "$(sha256 "$JAR")" = "$JAR_SHA256" ] || die "$JAR: SHA-256 is not $JAR_SHA256 (the tla2tools 1.7.4 pin)"
grep -q "$REV" "$REPRODUCE" || die "$REPRODUCE does not name $REV: update REPRODUCE for this release"
[ -f "$DOCUMENTATION" ] || die "no $DOCUMENTATION"

NAME="woven-ledger-$REV"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
PKG="$OUT/$NAME-package"
[ ! -e "$PKG" ] || die "$PKG exists"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
EPOCH="$(date -u -d "$(git -C "$REPO" log -1 --format=%cd --date=format:%Y-%m-%d "$FULL")" +%s)"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$T/gitconfig"
mkdir -p "$PKG/offline"

# The source tree, and the history as a bundle with exactly the refs the package names.
git -C "$REPO" archive --format=tar --prefix="$NAME/" "$FULL" | tar -x -C "$PKG"
git init -q --bare "$T/bundle.git"
refs=("refs/heads/$BRANCH" refs/heads/main)
specs=("$FULL:refs/heads/$BRANCH" "$MAIN:refs/heads/main")
for t in "${TAGS[@]}"; do refs+=("refs/tags/$t"); specs+=("refs/tags/$t:refs/tags/$t"); done
git -C "$T/bundle.git" fetch -q --no-tags "$(cd "$REPO" && pwd)" "${specs[@]}"
git -C "$T/bundle.git" bundle create -q "$PKG/$NAME.bundle" "${refs[@]}"
git bundle verify -q "$PKG/$NAME.bundle" >/dev/null 2>&1 || die "the bundle does not verify"

# offline/: the npm cache, the vendored crates and the jar.
if [ -z "$NPM" ]; then
  mkdir -p "$T/npm"; git -C "$REPO" archive "$FULL" | tar -x -C "$T/npm"
  ( cd "$T/npm" && npm ci --cache "$T/npm-cache/cache" --no-audit --no-fund --ignore-scripts >&2 )
  dtar "$T/npm-cache" cache "$PKG/offline/npm-cache.tar.xz" "$EPOCH"
elif [ -d "$NPM" ]; then
  mkdir -p "$T/npm-cache"; cp -a "$NPM" "$T/npm-cache/cache"
  dtar "$T/npm-cache" cache "$PKG/offline/npm-cache.tar.xz" "$EPOCH"
else
  [ "$(top_dirs "$NPM")" = cache ] || die "$NPM: not an archive of one cache/ directory"
  cp "$NPM" "$PKG/offline/npm-cache.tar.xz"
fi
if [ -z "$VENDOR" ]; then
  mkdir -p "$T/kernel"; git -C "$REPO" archive "$FULL" kernel | tar -x -C "$T/kernel"
  ( cd "$T/kernel/kernel" && cargo vendor --locked --versioned-dirs "$T/vendor/cargo-vendor" >&2 )
  dtar "$T/vendor" cargo-vendor "$PKG/offline/cargo-vendor.tar.xz" "$EPOCH"
elif [ -d "$VENDOR" ]; then
  mkdir -p "$T/vendor"; cp -a "$VENDOR" "$T/vendor/cargo-vendor"
  dtar "$T/vendor" cargo-vendor "$PKG/offline/cargo-vendor.tar.xz" "$EPOCH"
else
  [ "$(top_dirs "$VENDOR")" = cargo-vendor ] || die "$VENDOR: not an archive of one cargo-vendor/ directory"
  cp "$VENDOR" "$PKG/offline/cargo-vendor.tar.xz"
fi
cp "$JAR" "$PKG/offline/tla2tools-1.7.4.jar"

# What verify.sh runs, and the texts.
sed -e "s/^REV=.*/REV=$REV/" -e "s|^BRANCH=.*|BRANCH=$BRANCH|" "$SELF/verify.sh" > "$PKG/verify.sh"
chmod 755 "$PKG/verify.sh"
cp "$SELF/failing-first.mjs" "$SELF/failing-first.json" "$SELF/../secret-scan.mjs" "$PKG/"
cp "$REPRODUCE" "$PKG/REPRODUCE.md"; cp "$DOCUMENTATION" "$PKG/DOCUMENTATION.md"
[ -z "$EVIDENCE" ] || cp -a "$EVIDENCE" "$PKG/evidence"

( cd "$PKG" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS )

# The archives: every mtime set to the commit's day, as in the a616149 package.
find "$PKG" -exec touch -h -d "@$EPOCH" {} +
dtar "$OUT" "$NAME-package" "$OUT/$NAME-package.tar.xz" "$EPOCH"
sums=("$NAME-package.tar.xz")
if [ $ZIP -eq 1 ] && command -v zip >/dev/null; then
  ( cd "$OUT" && rm -f "$NAME-package.zip" && zip -q -X -r "$NAME-package.zip" "$NAME-package" )
  sums+=("$NAME-package.zip")
fi
( cd "$OUT" && sha256sum "${sums[@]}" > PACKAGE-SHA256SUMS )
echo "built $PKG"
cat "$OUT/PACKAGE-SHA256SUMS"

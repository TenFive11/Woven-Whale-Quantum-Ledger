# Shared by build-package.sh and build-toolchain.sh (sourced, not run).

die() { echo "${0##*/}: $*" >&2; exit 1; }

# dtar PARENT NAME OUT EPOCH: a deterministic tar.xz of PARENT/NAME, holding NAME/ at its top.
# Names sorted, every mtime EPOCH, owner and group 0, permissions normalised (no group or other
# write), GNU format (no pax time records), and single-threaded xz, so the same tree gives the
# same bytes with the same tar and xz.
dtar() {
  local parent="$1" name="$2" out="$3" epoch="$4"
  LC_ALL=C tar --sort=name --format=gnu --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    --mode='u+rw,go+r,go-w' -C "$parent" -cf - "$name" | xz -T1 -6 -c > "$out"
}

# sha256 FILE: the hex digest only.
sha256() { sha256sum "$1" | cut -d' ' -f1; }

# top_dirs ARCHIVE: the distinct top-level names in a tar.xz, one per line.
top_dirs() { tar -tJf "$1" | sed 's|^\./||; s|/.*||' | LC_ALL=C sort -u; }

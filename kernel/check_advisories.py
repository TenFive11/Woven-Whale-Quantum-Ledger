"""Match the registry packages of a Cargo.lock against a RustSec advisory-db checkout.

Usage: python3 -I kernel/check_advisories.py <Cargo.lock> <advisory-db-dir>

A package version is affected by an advisory when it is in none of the advisory's `patched` and
`unaffected` ranges. Withdrawn advisories never flag. Informational advisories (unmaintained,
unsound, notice) are printed as `notice` lines and do not fail the check.

Exit 0: no package is affected; the last line is `clean <n> packages, db <commit>`.
Exit 1: one `RUSTSEC-... <crate> <version>` line per affected package, then a summary.
Exit 2: usage error, or the db (or a requirement in it) cannot be read. It fails closed: an
advisory the checker cannot parse is never skipped.

Requirements follow Cargo's semver rules: `>=`, `>`, `<`, `<=`, `=`, `^` (also a bare
version), `~`, wildcards (`*`, `1.*`, `1.2.*`) and comma conjunctions. A pre-release version
matches only if a comparator names the same major.minor.patch with a pre-release, so a
pre-release is treated as affected unless a range explicitly covers it.
Stdlib only.
"""
import re
import subprocess
import sys
import tomllib
from pathlib import Path

VERSION_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
COMPARATOR_RE = re.compile(
    r"^(>=|<=|>|<|=|\^|~)?\s*"
    r"(\*|[xX]|\d+)(?:\.(\*|[xX]|\d+))?(?:\.(\*|[xX]|\d+))?"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
RELEASE = (1,)  # sorts after every pre-release key (0, ...)


class DbError(Exception):
    """The advisory db cannot be read as RustSec advisories."""


def pre_key(pre):
    if pre is None:
        return RELEASE
    parts = []
    for ident in pre.split("."):
        parts.append((0, int(ident), "") if ident.isdigit() else (1, 0, ident))
    return (0, tuple(parts))


def parse_version(text):
    match = VERSION_RE.match(text)
    if not match:
        raise ValueError(f"not a semver version: {text!r}")
    major, minor, patch, pre = match.groups()
    return (int(major), int(minor), int(patch), pre_key(pre))


def parse_comparator(text):
    """Return (bounds, pre_triple): bounds is a list of (op, version_key); pre_triple is the
    (major, minor, patch) a pre-release version must share to match, or None."""
    match = COMPARATOR_RE.match(text.strip())
    if not match:
        raise ValueError(f"not a version requirement: {text!r}")
    op, *nums, pre = match.groups()
    op = op or "^"
    given = []
    for num in nums:
        if num is None or num in ("*", "x", "X"):
            break
        given.append(int(num))
    rest = nums[len(given):]
    if any(n is not None and n not in ("*", "x", "X") for n in rest):
        raise ValueError(f"number after a wildcard: {text!r}")
    wildcard = any(n in ("*", "x", "X") for n in rest if n is not None)
    if pre is not None and len(given) < 3:
        raise ValueError(f"pre-release on a partial version: {text!r}")
    if wildcard:
        op = "="  # `1.*`, `^1.*`, `>=1.*`: the range of the partial version

    def key(major, minor=0, patch=0, pre_text=None):
        return (major, minor, patch, pre_key(pre_text))

    lowest = (0, ())  # the smallest pre-release key: bounds `< X.Y.Z` exclusive of its pre-releases

    def upper(major, minor=0, patch=0):
        return ("<", (major, minor, patch, lowest))

    n = len(given)
    if n == 0:
        return [], None
    major = given[0]
    minor = given[1] if n > 1 else 0
    patch = given[2] if n > 2 else 0
    floor = (">=", key(major, minor, patch, pre))
    pre_triple = (major, minor, patch) if pre is not None else None

    if op == "=":
        if n == 3:
            return [("=", key(major, minor, patch, pre))], pre_triple
        if n == 2:
            return [floor, upper(major, minor + 1)], None
        return [floor, upper(major + 1)], None
    if op == ">=":
        return [floor], pre_triple
    if op == ">":
        if n == 3:
            return [(">", key(major, minor, patch, pre))], pre_triple
        if n == 2:
            return [(">=", key(major, minor + 1))], None
        return [(">=", key(major + 1))], None
    if op == "<":
        return [("<", key(major, minor, patch, pre))], pre_triple
    if op == "<=":
        if n == 3:
            return [("<=", key(major, minor, patch, pre))], pre_triple
        if n == 2:
            return [upper(major, minor + 1)], None
        return [upper(major + 1)], None
    if op == "~":
        if n == 1:
            return [floor, upper(major + 1)], pre_triple
        return [floor, upper(major, minor + 1)], pre_triple
    # caret
    if major > 0 or n == 1:
        return [floor, upper(major + 1)], pre_triple
    if minor > 0 or n == 2:
        return [floor, upper(0, minor + 1)], pre_triple
    return [floor, upper(0, 0, patch + 1)], pre_triple


def holds(op, version, bound):
    return {
        "=": version == bound,
        ">=": version >= bound,
        ">": version > bound,
        "<": version < bound,
        "<=": version <= bound,
    }[op]


def matches(requirement, version_text):
    """Whether the version satisfies the comma-joined requirement (Cargo semantics)."""
    if not requirement.strip():
        raise ValueError("empty version requirement")
    version = parse_version(version_text)
    bounds, pre_triples = [], []
    for part in requirement.split(","):
        part_bounds, pre_triple = parse_comparator(part)
        bounds.extend(part_bounds)
        pre_triples.append(pre_triple)
    if not all(holds(op, version, bound) for op, bound in bounds):
        return False
    if version[3] != RELEASE:
        return version[:3] in pre_triples
    return True


def front_matter(text, path):
    match = re.match(r"\A```toml\n(.*?)\n```\s*\n", text, re.S)
    if not match:
        raise DbError(f"{path}: no ```toml front matter")
    try:
        return tomllib.loads(match.group(1))
    except tomllib.TOMLDecodeError as exc:
        raise DbError(f"{path}: {exc}") from exc


def load_advisories(db_dir):
    crates = Path(db_dir) / "crates"
    advisories = []
    for path in sorted(crates.glob("*/*.md")):
        data = front_matter(path.read_text(encoding="utf-8"), path)
        info = data.get("advisory", {})
        versions = data.get("versions", {})
        ident, package = info.get("id"), info.get("package")
        if not ident or not package:
            raise DbError(f"{path}: advisory without id or package")
        ranges = [*versions.get("patched", []), *versions.get("unaffected", [])]
        for req in ranges:
            try:
                matches(req, "0.0.0")
            except ValueError as exc:
                raise DbError(f"{path} ({ident}): {exc}") from exc
        advisories.append(
            {
                "id": ident,
                "package": package,
                "ranges": ranges,
                "withdrawn": info.get("withdrawn"),
                "informational": info.get("informational"),
            }
        )
    if not advisories:
        raise DbError(f"{crates}: no advisories found")
    return advisories


def registry_packages(lock_text):
    packages = []
    for block in lock_text.split("[[package]]")[1:]:
        fields = dict(re.findall(r'^(\w+) = "([^"]*)"$', block, re.M))
        if fields.get("source", "").startswith("registry+"):
            packages.append((fields["name"], fields["version"]))
    return packages


def db_commit(db_dir):
    try:
        out = subprocess.run(
            ["git", "-C", str(db_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=30,
        )
    except OSError:
        return "unknown"
    commit = out.stdout.strip()
    return commit if out.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", commit) else "unknown"


def main(argv):
    if len(argv) != 3:
        print("usage: check_advisories.py <Cargo.lock> <advisory-db-dir>", file=sys.stderr)
        return 2
    try:
        advisories = load_advisories(argv[2])
        packages = registry_packages(Path(argv[1]).read_text(encoding="utf-8"))
        findings, notices = [], []
        for name, version in packages:
            for adv in advisories:
                if adv["package"] != name or adv["withdrawn"]:
                    continue
                if any(matches(req, version) for req in adv["ranges"]):
                    continue
                if adv["informational"]:
                    notices.append(f"notice {adv['id']} {name} {version} "
                                   f"(informational: {adv['informational']})")
                else:
                    findings.append(f"{adv['id']} {name} {version}")
    except (DbError, ValueError, OSError) as exc:
        print(f"check_advisories: {exc}", file=sys.stderr)
        return 2
    commit = db_commit(argv[2])
    print(f"read {len(advisories)} advisories")
    for line in sorted(notices) + sorted(findings):
        print(line)
    if findings:
        print(f"affected {len(findings)} findings in {len(packages)} packages, db {commit}")
        return 1
    print(f"clean {len(packages)} packages, db {commit}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

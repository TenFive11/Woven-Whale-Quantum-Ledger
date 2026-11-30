"""Tests of check_advisories.py against a synthetic advisory-db built in a temp dir. Stdlib only.

Run from a temp dir:  python3 -I kernel/test_check_advisories.py
"""
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check_advisories.py"
sys.path.insert(0, str(HERE))
import check_advisories as ca  # noqa: E402


def advisory(ident, package, patched=(), unaffected=(), extra=""):
    def toml_list(items):
        return "[" + ", ".join(f'"{item}"' for item in items) + "]"

    return textwrap.dedent(
        f"""\
        ```toml
        [advisory]
        id = "{ident}"
        package = "{package}"
        date = "2099-01-01"
        {extra}

        [versions]
        patched = {toml_list(patched)}
        unaffected = {toml_list(unaffected)}
        ```

        # Synthetic advisory {ident}

        Test text, not a real advisory.
        """
    )


def lock(*packages):
    text = "version = 4\n"
    for name, version in packages:
        text += (
            f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'checksum = "00"\n'
        )
    text += '\n[[package]]\nname = "first-party"\nversion = "0.1.0"\n'
    return text


class Db:
    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "db" / "crates").mkdir(parents=True)

    def add(self, package, ident, text):
        folder = self.root / "db" / "crates" / package
        folder.mkdir(exist_ok=True)
        (folder / f"{ident}.md").write_text(text, encoding="utf-8")

    def run(self, *packages):
        lock_path = self.root / "Cargo.lock"
        lock_path.write_text(lock(*packages), encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(lock_path), str(self.root / "db")],
            capture_output=True,
            text=True,
            cwd=self.root,
            timeout=60,
        )

    def close(self):
        self._tmp.cleanup()


class Cli(unittest.TestCase):
    def setUp(self):
        self.db = Db()
        self.db.add("foo", "RUSTSEC-2099-0001",
                    advisory("RUSTSEC-2099-0001", "foo", patched=[">= 1.2.3"]))

    def tearDown(self):
        self.db.close()

    def test_vulnerable_version_is_flagged(self):
        result = self.db.run(("foo", "1.2.2"))
        self.assertEqual(result.returncode, 1, result)
        self.assertIn("RUSTSEC-2099-0001 foo 1.2.2", result.stdout.splitlines())

    def test_patched_version_is_clean(self):
        result = self.db.run(("foo", "1.2.3"), ("bar", "0.1.0"))
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(result.stdout.splitlines()[-1], "clean 2 packages, db unknown")

    def test_unaffected_range_clears(self):
        self.db.add("foo", "RUSTSEC-2099-0002",
                    advisory("RUSTSEC-2099-0002", "foo", patched=[">= 1.2.3"],
                             unaffected=["< 1.0.0"]))
        clean = self.db.run(("foo", "0.9.0"))
        self.assertEqual(clean.returncode, 1, clean)  # RUSTSEC-2099-0001 has no unaffected range
        self.assertNotIn("RUSTSEC-2099-0002 foo 0.9.0", clean.stdout)
        self.assertIn("RUSTSEC-2099-0001 foo 0.9.0", clean.stdout)

    def test_unaffected_alone_clears(self):
        self.db.add("baz", "RUSTSEC-2099-0003",
                    advisory("RUSTSEC-2099-0003", "baz", patched=[">= 2.0.0"],
                             unaffected=["< 1.0.0"]))
        self.assertEqual(self.db.run(("baz", "0.9.0")).returncode, 0)
        self.assertEqual(self.db.run(("baz", "1.5.0")).returncode, 1)

    def test_withdrawn_never_flags(self):
        self.db.add("qux", "RUSTSEC-2099-0004",
                    advisory("RUSTSEC-2099-0004", "qux", patched=[],
                             extra='withdrawn = "2099-02-01"'))
        result = self.db.run(("qux", "0.1.0"))
        self.assertEqual(result.returncode, 0, result)

    def test_no_patched_version_flags_every_version(self):
        self.db.add("qux", "RUSTSEC-2099-0005", advisory("RUSTSEC-2099-0005", "qux"))
        result = self.db.run(("qux", "9.9.9"))
        self.assertEqual(result.returncode, 1, result)
        self.assertIn("RUSTSEC-2099-0005 qux 9.9.9", result.stdout.splitlines())

    def test_informational_is_noted_not_failed(self):
        self.db.add("old", "RUSTSEC-2099-0006",
                    advisory("RUSTSEC-2099-0006", "old",
                             extra='informational = "unmaintained"'))
        result = self.db.run(("old", "1.0.0"))
        self.assertEqual(result.returncode, 0, result)
        self.assertIn("notice RUSTSEC-2099-0006 old 1.0.0 (informational: unmaintained)",
                      result.stdout.splitlines())

    def test_first_party_packages_are_not_checked(self):
        self.db.add("first-party", "RUSTSEC-2099-0007",
                    advisory("RUSTSEC-2099-0007", "first-party"))
        self.assertEqual(self.db.run().returncode, 0)

    def test_several_versions_of_one_crate(self):
        result = self.db.run(("foo", "1.2.2"), ("foo", "2.0.0"))
        self.assertEqual(result.returncode, 1, result)
        self.assertIn("RUSTSEC-2099-0001 foo 1.2.2", result.stdout)
        self.assertNotIn("foo 2.0.0", result.stdout)

    def test_build_metadata_is_ignored(self):
        self.assertEqual(self.db.run(("foo", "1.2.3+build.7")).returncode, 0)
        self.assertEqual(self.db.run(("foo", "1.2.2+build.7")).returncode, 1)

    def test_unparseable_requirement_fails_closed(self):
        self.db.add("odd", "RUSTSEC-2099-0008",
                    advisory("RUSTSEC-2099-0008", "odd", patched=["!! 1.0"]))
        result = self.db.run(("odd", "1.0.0"))
        self.assertEqual(result.returncode, 2, result)
        self.assertIn("RUSTSEC-2099-0008", result.stderr)

    def test_missing_front_matter_fails_closed(self):
        self.db.add("odd", "RUSTSEC-2099-0009", "# no toml here\n")
        self.assertEqual(self.db.run(("foo", "1.2.3")).returncode, 2)

    def test_empty_db_fails_closed(self):
        empty = Db()
        try:
            result = empty.run(("foo", "1.0.0"))
        finally:
            empty.close()
        self.assertEqual(result.returncode, 2, result)


class Requirements(unittest.TestCase):
    def check(self, req, yes, no):
        for version in yes:
            self.assertTrue(ca.matches(req, version), f"{req} should match {version}")
        for version in no:
            self.assertFalse(ca.matches(req, version), f"{req} should not match {version}")

    def test_greater_equal(self):
        self.check(">= 1.2.3", ["1.2.3", "1.2.4", "2.0.0"], ["1.2.2", "0.9.9"])

    def test_greater(self):
        self.check("> 1.2.3", ["1.2.4"], ["1.2.3"])
        self.check(">1.2", ["1.3.0"], ["1.2.9"])

    def test_less(self):
        self.check("< 1.0.0", ["0.9.0", "0.0.1"], ["1.0.0", "1.0.1"])
        self.check("<= 1.2", ["1.2.9"], ["1.3.0"])

    def test_caret(self):
        self.check("^1.2.3", ["1.2.3", "1.9.0"], ["1.2.2", "2.0.0"])
        self.check("^0.17.12", ["0.17.12", "0.17.14"], ["0.17.11", "0.18.0"])
        self.check("^0.0.3", ["0.0.3"], ["0.0.4", "0.0.2"])
        self.check("^0.2", ["0.2.0", "0.2.9"], ["0.3.0"])
        self.check("^1", ["1.0.0", "1.9.9"], ["2.0.0", "0.9.9"])

    def test_bare_version_is_caret(self):
        self.check("1.2.3", ["1.5.0"], ["2.0.0", "1.2.2"])

    def test_tilde(self):
        self.check("~1.2.3", ["1.2.3", "1.2.9"], ["1.3.0"])
        self.check("~1", ["1.9.0"], ["2.0.0"])

    def test_exact(self):
        self.check("=1.2.3", ["1.2.3"], ["1.2.4", "1.2.2"])
        self.check("=1.2", ["1.2.0", "1.2.7"], ["1.3.0"])

    def test_comma_conjunction(self):
        self.check(">= 0.9.0, < 0.9.5", ["0.9.0", "0.9.4"], ["0.8.9", "0.9.5"])
        self.check("^0.17.12, < 0.17.14", ["0.17.13"], ["0.17.14", "0.17.11"])

    def test_wildcard(self):
        self.check("*", ["0.0.1", "9.9.9"], [])
        self.check("1.*", ["1.0.0", "1.9.9"], ["2.0.0"])

    def test_prerelease_ordering(self):
        self.check(">= 1.0.0-alpha.2, < 1.0.0", ["1.0.0-alpha.2", "1.0.0-beta"],
                   ["1.0.0-alpha.1", "1.0.0"])
        self.check("< 1.0.0", ["0.9.0"], ["1.0.0-rc.1", "1.1.0-rc.1"])
        self.check(">= 1.2.3", ["1.2.4"], ["1.3.0-rc.1"])

    def test_bad_requirement_raises(self):
        for req in ["!! 1.0", ">= ", ">= 1.x.y", "1.2.3.4", ""]:
            with self.assertRaises(ValueError, msg=req):
                ca.matches(req, "1.0.0")


if __name__ == "__main__":
    unittest.main()

"""Tests of check_backend.py (SEC-EX-2026-001), with its negative controls. Stdlib only.

Run from a temp dir:  python3 -I kernel/test_check_backend.py
The two real-build controls compile curve25519-dalek alone (offline, from the locked registry
sources) into a temporary target directory, once with the committed configuration and once with
RUSTFLAGS selecting the avx512 backend. Nothing compiled is executed. Never run with -O.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check_backend.py"
sys.path.insert(0, str(HERE))
import check_backend as cb  # noqa: E402

AVX512_CFG = '--cfg curve25519_dalek_backend="avx512"'
SERIAL_CFG = '--cfg curve25519_dalek_backend="serial"'
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def no_cfg(tokens, cwd):
    """A stand-in for `rustc --print cfg` that enables nothing."""
    return ['target_arch="x86_64"', 'target_feature="sse2"']


def lock(*versions, extra=()):
    text = "version = 4\n"
    for name, version in [*(("curve25519-dalek", v) for v in versions), *extra]:
        text += f'\n[[package]]\nname = "{name}"\nversion = "{version}"\nsource = "{REGISTRY}"\n'
    return text


def executed(version, *backends, name="curve25519-dalek", source=REGISTRY):
    cfgs = ['curve25519_dalek_bits="64"', *(f'curve25519_dalek_backend="{b}"' for b in backends)]
    return json.dumps({"reason": "build-script-executed", "package_id": f"{source}#{name}@{version}",
                       "linked_libs": [], "linked_paths": [], "cfgs": cfgs, "env": [], "out_dir": "/x"})


class Tree:
    """A temp directory with a kernel/ subdirectory and an empty CARGO_HOME."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.kernel = self.root / "kernel"
        self.kernel.mkdir()
        self.home = self.root / "cargo-home"
        self.home.mkdir()

    def env(self, **extra):
        return {"CARGO_HOME": str(self.home), "HOME": str(self.root), **extra}

    def config(self, text, where=None, name="config.toml"):
        directory = (where or self.kernel) / ".cargo"
        directory.mkdir(exist_ok=True)
        (directory / name).write_text(text, encoding="utf-8")

    def close(self):
        self._tmp.cleanup()


class StaticCheck(unittest.TestCase):
    def setUp(self):
        self.tree = Tree()
        self.addCleanup(self.tree.close)

    def findings(self, env=None, required="serial", cfg=no_cfg, cargo_args=()):
        return cb.static_findings(env or self.tree.env(), self.tree.kernel, required, cfg,
                                  cargo_args=cargo_args)[1]

    def assertRejects(self, findings, fragment):
        self.assertTrue(any(fragment in f for f in findings), f"{fragment!r} not in {findings}")

    # Security review I1: every wrapper and compiler override cargo reads.
    def test_every_wrapper_and_compiler_variable_rejected(self):
        for name in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER",
                     "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "RUSTC", "CARGO_BUILD_RUSTC"):
            with self.subTest(name=name):
                self.assertRejects(self.findings(self.tree.env(**{name: "/x/w"})), f"{name} is set")

    def test_every_wrapper_and_compiler_config_key_rejected(self):
        for key in ("rustc", "rustc-wrapper", "rustc-workspace-wrapper"):
            with self.subTest(key=key):
                tree = Tree()
                self.addCleanup(tree.close)
                tree.config(f'[build]\n{key} = "/x/w"\n')
                findings = cb.static_findings(tree.env(), tree.kernel, "serial", no_cfg)[1]
                self.assertRejects(findings, f"build.{key} is set")
                args = ["--config", f'build.{key}="/x/w"']
                findings = cb.static_findings(self.tree.env(), self.tree.kernel, "serial", no_cfg,
                                              cargo_args=args)[1]
                self.assertRejects(findings, f"build.{key} is set")

    # Security review M1: every spelling, every source, including cargo's --config.
    def test_target_cpu_native_spellings_rejected(self):
        for flags in ("-C target-cpu=native", "-Ctarget-cpu=native", "-C target_cpu=native",
                      "-Ctarget_cpu=native", "--codegen target-cpu=native", "--codegen=target_cpu=native"):
            with self.subTest(flags=flags):
                self.assertRejects(self.findings(self.tree.env(RUSTFLAGS=flags)), "sets target-cpu=native")

    def test_avx512_feature_spellings_rejected(self):
        for flags in ("-C target-feature=+avx512ifma", "-Ctarget_feature=+avx512vl",
                      "-C target-feature=+sse4.2,+avx512f", "--codegen=target_feature=+avx512ifma"):
            with self.subTest(flags=flags):
                self.assertRejects(self.findings(self.tree.env(RUSTFLAGS=flags)),
                                   "enables an avx512 target feature")
        self.assertEqual(self.findings(self.tree.env(RUSTFLAGS="-C target-feature=-avx512f")), [])

    def test_cfg_target_table_native_and_feature_rejected(self):
        self.tree.config('[target.\'cfg(target_arch = "x86_64")\']\n'
                         'rustflags = ["-C", "target_cpu=native", "-C", "target-feature=+avx512ifma"]\n')
        findings = self.findings()
        self.assertRejects(findings, "target.cfg(target_arch = \"x86_64\").rustflags sets target-cpu=native")
        self.assertRejects(findings, "enables an avx512 target feature")

    def test_cargo_config_argument_rejected(self):
        cases = [
            (["--config", 'build.rustflags=["-Ctarget-cpu=native"]'], "sets target-cpu=native"),
            (["--config=build.rustflags=[\"-C\", \"target_cpu=native\"]"], "sets target-cpu=native"),
            (["--config", "target.'cfg(target_arch = \"x86_64\")'.rustflags="
                          "[\"-C\", \"target-feature=+avx512ifma\"]"], "enables an avx512 target feature"),
            (["--config", f"build.rustflags=['--cfg', '{AVX512_CFG.split()[1]}']"], "selects"),
            (["--config", 'env.RUSTFLAGS="-Ctarget-cpu=native"'], "[env] sets RUSTFLAGS"),
            (["--config", "build.rustflags=[unterminated"], "cannot parse"),
        ]
        for args, fragment in cases:
            with self.subTest(args=args):
                self.assertRejects(self.findings(cargo_args=args), fragment)
        path = self.tree.root / "extra.toml"
        path.write_text('[build]\nrustflags = ["-C", "target-cpu=native"]\n', encoding="utf-8")
        self.assertRejects(self.findings(cargo_args=["--config", str(path)]), "sets target-cpu=native")
        self.assertEqual(self.findings(cargo_args=["--config", "net.offline=true", "--release"]), [])

    def test_clean_tree_and_serial_config_pass(self):
        self.assertEqual(self.findings(), [])
        self.tree.config(f'[build]\nrustflags = ["--cfg", \'curve25519_dalek_backend="serial"\']\n')
        sources, findings = cb.static_findings(self.tree.env(), self.tree.kernel, "serial", no_cfg)
        self.assertEqual(findings, [])
        self.assertEqual(len(sources), 1)

    # Negative controls: every prohibited configuration is rejected, from every source.
    def test_rustflags_avx512_rejected(self):
        self.assertRejects(self.findings(self.tree.env(RUSTFLAGS=AVX512_CFG)), "RUSTFLAGS selects")

    def test_encoded_rustflags_native_rejected(self):
        env = self.tree.env(CARGO_ENCODED_RUSTFLAGS="-C\x1ftarget-cpu=native")
        self.assertRejects(self.findings(env), "CARGO_ENCODED_RUSTFLAGS sets target-cpu=native")

    def test_encoded_rustflags_avx512_backend_rejected(self):
        env = self.tree.env(CARGO_ENCODED_RUSTFLAGS='--cfg\x1fcurve25519_dalek_backend="avx512"')
        self.assertRejects(self.findings(env), "CARGO_ENCODED_RUSTFLAGS selects")

    def test_build_rustflags_env_avx512ifma_rejected(self):
        env = self.tree.env(CARGO_BUILD_RUSTFLAGS="-C target-feature=+avx512ifma,+avx512vl")
        self.assertRejects(self.findings(env), "CARGO_BUILD_RUSTFLAGS enables an avx512 target feature")

    def test_target_rustflags_env_rejected(self):
        env = self.tree.env(CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Ctarget-cpu=native")
        self.assertRejects(self.findings(env), "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS sets")

    def test_config_toml_avx512ifma_rejected(self):
        self.tree.config('[build]\nrustflags = ["-C", "target-feature=+avx512ifma"]\n')
        self.assertRejects(self.findings(), "build.rustflags enables an avx512 target feature")

    def test_legacy_config_name_and_parent_directory_rejected(self):
        self.tree.config("[target.x86_64-unknown-linux-gnu]\nrustflags = \"-C target-cpu=native\"\n",
                         where=self.tree.root, name="config")
        self.assertRejects(self.findings(), "target.x86_64-unknown-linux-gnu.rustflags sets target-cpu=native")

    def test_cargo_home_config_rejected(self):
        (self.tree.home / "config.toml").write_text(
            f"[target.'cfg(target_arch = \"x86_64\")']\nrustflags = [\"--cfg\", '{AVX512_CFG.split()[1]}']\n",
            encoding="utf-8")
        self.assertRejects(self.findings(), "selects curve25519_dalek_backend='avx512'")

    def test_other_backend_rejected_while_serial_required(self):
        env = self.tree.env(RUSTFLAGS='--cfg curve25519_dalek_backend="simd"')
        self.assertRejects(self.findings(env), "not 'serial'")
        self.assertEqual(self.findings(env, required=None), [])

    def test_inherited_build_script_cfg_rejected(self):
        env = self.tree.env(CARGO_CFG_CURVE25519_DALEK_BACKEND="avx512")
        self.assertRejects(self.findings(env), "CARGO_CFG_CURVE25519_DALEK_BACKEND is set")
        env = self.tree.env(CARGO_CFG_TARGET_FEATURE="sse2,avx512ifma,avx512vl")
        self.assertRejects(self.findings(env), "CARGO_CFG_TARGET_FEATURE")

    def test_wrappers_and_env_table_rejected(self):
        self.assertRejects(self.findings(self.tree.env(RUSTC_WRAPPER="sccache")), "RUSTC_WRAPPER is set")
        self.tree.config('[build]\nrustc-wrapper = "w"\n[env]\nRUSTFLAGS = "-Ctarget-cpu=native"\n')
        findings = self.findings()
        self.assertRejects(findings, "build.rustc-wrapper is set")
        self.assertRejects(findings, "[env] sets RUSTFLAGS")

    def test_malformed_config_rejected(self):
        self.tree.config("[build\n")
        self.assertRejects(self.findings(), "cannot parse")

    def test_named_cpu_with_avx512_rejected_by_rustc(self):
        # Real rustc: a named CPU enables avx512ifma without the string "avx512" in the flags.
        env = self.tree.env(RUSTFLAGS="-C target-cpu=icelake-server")
        findings = cb.static_findings(env, self.tree.kernel, "serial")[1]
        self.assertRejects(findings, 'RUSTFLAGS: rustc enables target_feature="avx512ifma"')
        self.assertEqual(cb.static_findings(self.tree.env(), self.tree.kernel, "serial")[1], [])


class Evidence(unittest.TestCase):
    def test_lock_versions(self):
        text = lock("5.0.0", "4.1.3", extra=[("curve25519-dalek-derive", "0.1.1")])
        self.assertEqual(cb.lock_versions(text), ["4.1.3", "5.0.0"])

    def test_same_version_from_two_sources_stays_distinct(self):
        # Security review M6: one version from two sources is two resolved copies.
        git_lock = "git+https://example.invalid/dalek?rev=abc"
        text = lock("5.0.0") + (f'\n[[package]]\nname = "curve25519-dalek"\nversion = "5.0.0"\n'
                                f'source = "{git_lock}#0123456789abcdef"\n')
        versions = cb.lock_versions(text)
        self.assertEqual(len(versions), 2, versions)
        self.assertIn("5.0.0", versions)
        only_registry = cb.build_evidence(executed("5.0.0", "serial"))
        findings = cb.evidence_findings(versions, only_registry, "serial")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn(git_lock, findings[0])
        both = cb.build_evidence(executed("5.0.0", "serial") + "\n" +
                                 executed("5.0.0", "serial", source=git_lock))
        self.assertEqual(cb.evidence_findings(versions, both, "serial"), [])
        bad_git = cb.build_evidence(executed("5.0.0", "serial") + "\n" +
                                    executed("5.0.0", "avx512", source=git_lock))
        self.assertEqual(len(cb.evidence_findings(versions, bad_git, "serial")), 1)

    def test_path_copy_has_its_own_key(self):
        text = lock() + '\n[[package]]\nname = "curve25519-dalek"\nversion = "5.0.0"\n'
        self.assertEqual(cb.lock_versions(text), ["5.0.0 (path)"])
        evidence = cb.build_evidence(executed("5.0.0", "serial", source="path+file:///src/dalek"))
        self.assertEqual(cb.evidence_findings(["5.0.0 (path)"], evidence, "serial"), [])

    def test_serial_copy_passes(self):
        evidence = cb.build_evidence(executed("5.0.0", "serial"))
        self.assertEqual(evidence, {"5.0.0": [["serial"]]})
        self.assertEqual(cb.evidence_findings(["5.0.0"], evidence, "serial"), [])

    def test_two_serial_copies_pass(self):
        messages = "\n".join([executed("4.1.3", "serial"), "not json", executed("5.0.0", "serial")])
        self.assertEqual(cb.evidence_findings(["4.1.3", "5.0.0"], cb.build_evidence(messages), "serial"), [])

    # Negative controls on the build evidence.
    def test_avx512_build_rejected(self):
        # build.rs emits simd and then avx512 when it selects the avx512 backend.
        evidence = cb.build_evidence(executed("5.0.0", "simd", "avx512"))
        findings = cb.evidence_findings(["5.0.0"], evidence, None)
        self.assertEqual(findings, ["curve25519-dalek 5.0.0: build selected backend 'avx512'"])

    def test_simd_rejected_while_serial_required(self):
        evidence = cb.build_evidence(executed("5.0.0", "simd"))
        self.assertEqual(len(cb.evidence_findings(["5.0.0"], evidence, "serial")), 1)
        self.assertEqual(cb.evidence_findings(["5.0.0"], evidence, None), [])

    def test_every_resolved_copy_needs_evidence(self):
        evidence = cb.build_evidence(executed("5.0.0", "serial"))
        findings = cb.evidence_findings(["4.1.3", "5.0.0"], evidence, "serial")
        self.assertEqual(findings, ["curve25519-dalek 4.1.3: no build-script-executed message (not built?)"])

    def test_one_bad_copy_of_two_rejected(self):
        messages = "\n".join([executed("4.1.3", "avx512"), executed("5.0.0", "serial")])
        findings = cb.evidence_findings(["4.1.3", "5.0.0"], cb.build_evidence(messages), "serial")
        self.assertEqual(findings, ["curve25519-dalek 4.1.3: build selected backend 'avx512'"])

    def test_missing_backend_cfg_and_unlocked_copy_rejected(self):
        evidence = cb.build_evidence(executed("5.0.0") + "\n" + executed("5.1.0", "serial"))
        findings = cb.evidence_findings(["5.0.0"], evidence, "serial")
        self.assertIn("curve25519-dalek 5.0.0: build script emitted no backend cfg", findings)
        self.assertIn("curve25519-dalek 5.1.0: built but not in Cargo.lock", findings)

    def test_empty_lock_rejected(self):
        self.assertTrue(cb.evidence_findings([], {}, "serial"))

    def test_derive_crate_is_not_the_backend_crate(self):
        evidence = cb.build_evidence(executed("0.1.1", "avx512", name="curve25519-dalek-derive"))
        self.assertEqual(evidence, {})

    def test_build_output_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in [("curve25519-dalek-aa", 'cargo:rustc-cfg=curve25519_dalek_backend="serial"\n'),
                               ("curve25519-dalek-derive-bb", "")]:
                (Path(tmp) / "debug" / "build" / name).mkdir(parents=True)
                (Path(tmp) / "debug" / "build" / name / "output").write_text(text, encoding="utf-8")
            self.assertEqual(cb.output_findings(cb.scan_outputs(tmp)), [])
            # Negative control: a fixture output file that records the avx512 backend.
            bad = Path(tmp) / "release" / "build" / "curve25519-dalek-cc"
            bad.mkdir(parents=True)
            (bad / "output").write_text('cargo:rustc-cfg=curve25519_dalek_backend="simd"\n'
                                        'cargo::rustc-cfg=curve25519_dalek_backend="avx512"\n', encoding="utf-8")
            findings = cb.output_findings(cb.scan_outputs(tmp))
            self.assertEqual(len(findings), 1)
            self.assertIn("selected backend 'avx512'", findings[0])
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(cb.output_findings(cb.scan_outputs(tmp)))


class EndToEnd(unittest.TestCase):
    """The script itself, on the real kernel directory."""

    def run_script(self, *args, env_extra=None):
        import os
        env = {k: v for k, v in os.environ.items()
               if not k.endswith("RUSTFLAGS") and k not in cb.WRAPPER_VARS}
        env.update(env_extra or {})
        return subprocess.run([sys.executable, "-I", str(SCRIPT), *args], env=env,
                              capture_output=True, text=True, timeout=1800)

    def test_prohibited_environment_rejected_before_building(self):
        for extra in ({"RUSTFLAGS": AVX512_CFG}, {"CARGO_ENCODED_RUSTFLAGS": "-C\x1ftarget-cpu=native"},
                      {"CARGO_BUILD_RUSTFLAGS": "-C target-feature=+avx512ifma"}):
            result = self.run_script(env_extra=extra)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("VIOLATION", result.stdout)
            self.assertIn("nothing was built", result.stdout)

    def test_cargo_config_argument_rejected_before_building(self):
        for extra in (['--config', 'build.rustflags=["-Ctarget-cpu=native"]'],
                      ['--config', 'build.rustc-wrapper="/x/w"']):
            result = self.run_script("--", "--offline", *extra)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("nothing was built", result.stdout)
        result = self.run_script(env_extra={"CARGO_BUILD_RUSTC_WRAPPER": "/x/w"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("CARGO_BUILD_RUSTC_WRAPPER is set", result.stdout)

    def test_usage_error(self):
        self.assertEqual(self.run_script("--bogus").returncode, 2)
        self.assertEqual(self.run_script("--require-backend", "avx512").returncode, 2)

    def test_real_build_evidence(self):
        """Positive and negative control on real cargo output, curve25519-dalek alone."""
        import os
        versions = cb.lock_versions((HERE / "Cargo.lock").read_text(encoding="utf-8"))
        env = {k: v for k, v in os.environ.items() if not k.endswith("RUSTFLAGS")}
        with tempfile.TemporaryDirectory() as target:
            args = ["--offline", "--target-dir", target]
            for version in versions:
                args += ["-p", f"curve25519-dalek@{version}"]
            evidence = cb.build_evidence(cb.run_build(HERE, args, env))
            self.assertEqual(cb.evidence_findings(versions, evidence, "serial"), [],
                             "the committed configuration must select the serial backend")
            # Negative control: RUSTFLAGS overrides the committed configuration and selects avx512.
            bad = cb.build_evidence(cb.run_build(HERE, args, {**env, "RUSTFLAGS": AVX512_CFG}))
            # build.rs emits simd and then avx512 for the avx512 backend, so a copy has two findings.
            findings = cb.evidence_findings(versions, bad, "serial")
            for version in versions:
                self.assertIn(f"curve25519-dalek {version}: build selected backend 'avx512'", findings)
            self.assertEqual(cb.evidence_findings(versions, bad, None),
                             [f"curve25519-dalek {v}: build selected backend 'avx512'" for v in versions])

    def test_repo_root_release_build_evidence(self):
        """As `cargo build --locked --release --manifest-path kernel/Cargo.toml` from the repo root.

        Cargo reads config files from the working directory, so kernel/.cargo/config.toml alone
        does not reach this build."""
        import os
        repo = HERE.parent
        versions = cb.lock_versions((HERE / "Cargo.lock").read_text(encoding="utf-8"))
        env = {k: v for k, v in os.environ.items() if not k.endswith("RUSTFLAGS")}
        self.assertEqual(cb.static_findings(env, repo, "serial")[1], [])
        with tempfile.TemporaryDirectory() as target:
            args = ["--release", "--offline", "--target-dir", target]
            for version in versions:
                args += ["-p", f"curve25519-dalek@{version}"]
            evidence = cb.build_evidence(cb.run_build(HERE, args, env, from_dir=repo))
            self.assertEqual(cb.evidence_findings(versions, evidence, "serial"), [],
                             "a release build started at the repository root must select serial")
            # The RUSTFLAGS negative control holds from the root as well.
            bad = cb.build_evidence(cb.run_build(HERE, args, {**env, "RUSTFLAGS": AVX512_CFG}, from_dir=repo))
            for version in versions:
                self.assertIn(f"curve25519-dalek {version}: build selected backend 'avx512'",
                              cb.evidence_findings(versions, bad, "serial"))

    def test_script_from_repo_root_rejects_prohibited_environment(self):
        result = self.run_script("--from-dir", str(HERE.parent), env_extra={"RUSTFLAGS": AVX512_CFG})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("nothing was built", result.stdout)
        self.assertEqual(self.run_script("--from-dir", "/nonexistent-dir").returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)

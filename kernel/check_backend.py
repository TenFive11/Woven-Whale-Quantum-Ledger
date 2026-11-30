"""Check the effective curve25519-dalek backend of the kernel build (SEC-EX-2026-001).

RUSTSEC-2026-0620: curve25519-dalek's AVX-512 backend miscomputes scalar multiplication on
attacker-chosen points (x86_64; patched >= 5.1.0). Until the owner admits a patched release, the
owner's ruling requires research builds to use the serial backend and forbids AVX-512 and
native-CPU builds. This script checks the configuration a build actually gets, in two steps.

1. Static: every source of compiler flags cargo reads, each on its own: CARGO_ENCODED_RUSTFLAGS,
   RUSTFLAGS, CARGO_BUILD_RUSTFLAGS, CARGO_TARGET_<triple>_RUSTFLAGS, and `build.rustflags` and
   `target.<triple or cfg>.rustflags` in every `.cargo/config` and `.cargo/config.toml` from the
   kernel directory up to `/` and in CARGO_HOME. A source fails when it sets
   `curve25519_dalek_backend` to `avx512` (or, with a required backend, to anything else), names
   `target-cpu=native` or an `avx512` target feature, or when `rustc --print cfg` with its flags
   enables an `avx512` target feature (a named CPU such as `icelake-server` does). An inherited
   CARGO_CFG_CURVE25519_DALEK_BACKEND or an AVX-512 CARGO_CFG_TARGET_FEATURE (read by the build
   script), a `[env]` entry naming curve25519 or rustflags, and a rustc wrapper (which can add
   flags this script cannot see) also fail. On any static failure nothing is built.
2. Evidence: `cargo build --locked --message-format=json [ARGS]` in the kernel directory. Every
   curve25519-dalek version in Cargo.lock must have a `build-script-executed` message, and every
   `curve25519_dalek_backend` cfg in each message must be the required backend (never `avx512`).

Usage: python3 -I kernel/check_backend.py [--require-backend serial|any] [--from-dir DIR]
                                          [--scan-outputs TARGET_DIR]... [-- CARGO_BUILD_ARGS...]
`--from-dir DIR` runs both steps as a build started in DIR would see them: cargo reads its config
files from the working directory, so it builds with `--manifest-path <kernel>/Cargo.toml` from DIR
(for example the repository root).
`--scan-outputs` also reads every `build/curve25519-dalek-*/output` under a target directory
(stale ones included) and fails on any that selected `avx512`. `--require-backend any` keeps
only the `avx512` and native-CPU prohibitions.

Exit 0: the last line is `clean: backend <b> for <n> of <n> resolved curve25519-dalek copies`.
Exit 1: one `VIOLATION ...` line per finding. Exit 2: usage error, or a tool could not run.
Stdlib only. Never run it with -O.
"""
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

KERNEL = Path(__file__).resolve().parent
CRATE = "curve25519-dalek"
DEFAULT_REQUIRED = "serial"  # SEC-EX-2026-001, until a patched release is admitted
PROHIBITED_BACKENDS = {"avx512"}
BACKEND_RE = re.compile(r'curve25519_dalek_backend\s*=\s*\\?"([A-Za-z0-9_]*)\\?"')
OUTPUT_RE = re.compile(r'^cargo::?rustc-cfg=curve25519_dalek_backend="([^"]*)"\s*$', re.M)
WRAPPER_VARS = ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER")


class ToolError(Exception):
    """A tool the check depends on could not run; the check fails closed (exit 2)."""


def as_tokens(value, encoded=False):
    if isinstance(value, list):
        return [str(item) for item in value]
    if encoded:
        return [t for t in str(value).split("\x1f") if t]
    return str(value).split()


def config_files(start, cargo_home):
    """Cargo config files that a build started in `start` reads, nearest first."""
    found = []
    here = Path(start).resolve()
    for directory in [here, *here.parents]:
        for name in ("config", "config.toml"):
            path = directory / ".cargo" / name
            if path.is_file():
                found.append(path)
    for name in ("config", "config.toml"):
        path = Path(cargo_home) / name
        if path.is_file() and path not in found:
            found.append(path)
    return found


def flag_sources(env, start):
    """[(source name, tokens)] for every flag source cargo reads, plus static findings."""
    sources, findings = [], []
    if env.get("CARGO_ENCODED_RUSTFLAGS"):
        sources.append(("CARGO_ENCODED_RUSTFLAGS", as_tokens(env["CARGO_ENCODED_RUSTFLAGS"], True)))
    for name in sorted(env):
        if name in ("RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS") or re.fullmatch(r"CARGO_TARGET_\w+_RUSTFLAGS", name):
            if env[name].strip():
                sources.append((name, as_tokens(env[name])))
    for name in WRAPPER_VARS:
        if env.get(name):
            findings.append(f"{name} is set: a rustc wrapper can add flags this check cannot see")
    if "CARGO_CFG_CURVE25519_DALEK_BACKEND" in env:
        findings.append("CARGO_CFG_CURVE25519_DALEK_BACKEND is set in the environment "
                        f"({env['CARGO_CFG_CURVE25519_DALEK_BACKEND']!r}); the build script reads it")
    if "avx512" in env.get("CARGO_CFG_TARGET_FEATURE", ""):
        findings.append("CARGO_CFG_TARGET_FEATURE in the environment names an avx512 feature")
    cargo_home = env.get("CARGO_HOME") or str(Path(env.get("HOME", "/root")) / ".cargo")
    for path in config_files(start, cargo_home):
        try:
            config = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            findings.append(f"{path}: cannot parse ({exc})")
            continue
        build = config.get("build", {})
        if "rustflags" in build:
            sources.append((f"{path} build.rustflags", as_tokens(build["rustflags"])))
        for key in ("rustc-wrapper", "rustc-workspace-wrapper"):
            if build.get(key):
                findings.append(f"{path} build.{key} is set: a wrapper can add flags this check cannot see")
        for triple, table in config.get("target", {}).items():
            if isinstance(table, dict) and "rustflags" in table:
                sources.append((f"{path} target.{triple}.rustflags", as_tokens(table["rustflags"])))
        for key in config.get("env", {}):
            if "CURVE25519" in key.upper() or "RUSTFLAGS" in key.upper() or key.upper().startswith("CARGO_CFG_"):
                findings.append(f"{path} [env] sets {key}")
    return sources, findings


def rustc_cfg(tokens, cwd):
    """The cfg lines rustc prints for the host target with these flags."""
    try:
        result = subprocess.run(["rustc", "--print", "cfg", *tokens], cwd=cwd,
                                capture_output=True, text=True, timeout=120)
    except OSError as exc:
        raise ToolError(f"rustc --print cfg: {exc}") from exc
    if result.returncode != 0:
        raise ToolError(f"rustc --print cfg {' '.join(tokens)} failed: {result.stderr.strip()}")
    return result.stdout.splitlines()


def check_tokens(source, tokens, required, cwd, cfg=rustc_cfg):
    """Findings for one flag source."""
    findings = []
    joined = " ".join(tokens)
    for backend in BACKEND_RE.findall(joined):
        if backend in PROHIBITED_BACKENDS:
            findings.append(f"{source} selects curve25519_dalek_backend={backend!r}")
        elif required and backend != required:
            findings.append(f"{source} selects curve25519_dalek_backend={backend!r}, not {required!r}")
    if re.search(r"target-cpu\s*=\s*native", joined):
        findings.append(f"{source} sets target-cpu=native")
    if re.search(r"target-feature\s*=\S*avx512", joined):
        findings.append(f"{source} enables an avx512 target feature")
    for line in cfg(tokens, cwd):
        if line.startswith('target_feature="avx512'):
            findings.append(f"{source}: rustc enables {line}")
    return findings


def static_findings(env, start, required, cfg=rustc_cfg):
    sources, findings = flag_sources(env, start)
    findings += check_tokens("rustc defaults", [], required, start, cfg)
    for source, tokens in sources:
        findings += check_tokens(source, tokens, required, start, cfg)
    return sources, findings


def lock_versions(lock_text, crate=CRATE):
    versions = []
    for block in lock_text.split("[[package]]")[1:]:
        fields = dict(re.findall(r'^(\w+) = "([^"]*)"$', block, re.M))
        if fields.get("name") == crate:
            versions.append(fields["version"])
    return sorted(set(versions))


def package_name_version(package_id):
    fragment = package_id.rsplit("#", 1)[-1]
    if "@" in fragment:
        return tuple(fragment.rsplit("@", 1))
    return package_id.split("#", 1)[0].rstrip("/").rsplit("/", 1)[-1], fragment


def build_evidence(messages, crate=CRATE):
    """{version: [backend lists]} from cargo's `build-script-executed` JSON messages."""
    evidence = {}
    for line in messages.splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict) or message.get("reason") != "build-script-executed":
            continue
        name, version = package_name_version(message.get("package_id", ""))
        if name != crate:
            continue
        backends = [BACKEND_RE.search(c).group(1) for c in message.get("cfgs", []) if BACKEND_RE.search(c)]
        evidence.setdefault(version, []).append(backends)
    return evidence


def evidence_findings(versions, evidence, required):
    findings = []
    if not versions:
        findings.append(f"Cargo.lock has no {CRATE} package; nothing was checked")
    for version in versions:
        runs = evidence.get(version)
        if not runs:
            findings.append(f"{CRATE} {version}: no build-script-executed message (not built?)")
            continue
        for backends in runs:
            if not backends:
                findings.append(f"{CRATE} {version}: build script emitted no backend cfg")
            for backend in backends:
                if backend in PROHIBITED_BACKENDS:
                    findings.append(f"{CRATE} {version}: build selected backend {backend!r}")
                elif required and backend != required:
                    findings.append(f"{CRATE} {version}: build selected backend {backend!r}, not {required!r}")
    for version in sorted(set(evidence) - set(versions)):
        findings.append(f"{CRATE} {version}: built but not in Cargo.lock")
    return findings


def run_build(kernel, cargo_args, env, from_dir=None):
    """`cargo build` in `kernel`, or from `from_dir` with `--manifest-path <kernel>/Cargo.toml`.

    Cargo reads its config files from the working directory, not from the manifest's directory,
    so a build run from another directory can get other flags."""
    argv = ["cargo", "build", "--locked", "--message-format=json", *cargo_args]
    if from_dir is not None:
        argv[2:2] = ["--manifest-path", str(Path(kernel) / "Cargo.toml")]
    try:
        result = subprocess.run(argv, cwd=from_dir or kernel, env=env, capture_output=True, text=True)
    except OSError as exc:
        raise ToolError(f"{' '.join(argv)}: {exc}") from exc
    if result.returncode != 0:
        raise ToolError(f"{' '.join(argv)} failed ({result.returncode}):\n{result.stderr[-4000:]}")
    return result.stdout


def scan_outputs(target_dir):
    """[(path, [backends])] for every curve25519-dalek build-script output under a target dir."""
    found = []
    for path in sorted(Path(target_dir).glob(f"**/build/{CRATE}-*/output")):
        if not path.parent.name.startswith(f"{CRATE}-derive-"):
            found.append((path, OUTPUT_RE.findall(path.read_text(encoding="utf-8", errors="replace"))))
    return found


def output_findings(scanned):
    findings = []
    if not scanned:
        findings.append("no curve25519-dalek build output found under the scanned directory")
    for path, backends in scanned:
        for backend in backends:
            if backend in PROHIBITED_BACKENDS:
                findings.append(f"{path} selected backend {backend!r}")
    return findings


def parse_args(argv):
    required, scans, cargo_args, from_dir = DEFAULT_REQUIRED, [], [], None
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--":
            cargo_args = args
            break
        if arg == "--require-backend" and args:
            value = args.pop(0)
            required = None if value == "any" else value
        elif arg == "--scan-outputs" and args:
            scans.append(args.pop(0))
        elif arg == "--from-dir" and args:
            from_dir = Path(args.pop(0)).resolve()
            if not from_dir.is_dir():
                raise ValueError(f"--from-dir {from_dir} is not a directory")
        else:
            raise ValueError(f"unknown argument {arg!r}")
    if required in PROHIBITED_BACKENDS:
        raise ValueError(f"backend {required!r} is prohibited")
    return required, scans, cargo_args, from_dir


def main(argv, env=None, kernel=KERNEL):
    env = dict(os.environ if env is None else env)
    try:
        required, scans, cargo_args, from_dir = parse_args(argv[1:])
    except ValueError as exc:
        print(f"usage error: {exc}\nusage: check_backend.py [--require-backend serial|any] "
              "[--from-dir DIR] [--scan-outputs TARGET_DIR]... [-- CARGO_BUILD_ARGS...]",
              file=sys.stderr)
        return 2
    try:
        sources, findings = static_findings(env, from_dir or kernel, required)
        for source, tokens in sources:
            print(f"flags {source}: {' '.join(tokens)}")
        for target_dir in scans:
            scanned = scan_outputs(target_dir)
            for path, backends in scanned:
                print(f"output {path}: {','.join(backends) or '-'}")
            findings += output_findings(scanned)
        if findings:
            for finding in findings:
                print(f"VIOLATION {finding}")
            print("static check failed; nothing was built")
            return 1
        versions = lock_versions((kernel / "Cargo.lock").read_text(encoding="utf-8"))
        evidence = build_evidence(run_build(kernel, cargo_args, env, from_dir))
    except ToolError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    for version in versions:
        for backends in evidence.get(version, []):
            print(f"build {CRATE} {version}: backend {','.join(backends) or '-'}")
    findings = evidence_findings(versions, evidence, required)
    for finding in findings:
        print(f"VIOLATION {finding}")
    if findings:
        return 1
    label = required or "not avx512"
    print(f"clean: backend {label} for {len(versions)} of {len(versions)} resolved {CRATE} copies "
          f"({', '.join(versions)})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

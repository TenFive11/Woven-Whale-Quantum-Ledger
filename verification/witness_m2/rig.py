"""The M2 rig (spec 8): the pinned runner, its PKI and config format, and witnesses as processes.

- `load_runner()`: the runner at the pin, imported from its path as module `woven_runner` after
  its sha256 is checked (the exact hashed bytes are compiled; no loader re-reads the file).
- `Pki`: the runner's own `MeshPKI` (OpenSSL CLI, ECDSA P-256, in a temp dir).
- `write_cfg`: the runner's `TestnetRig._write_witness_cfg` format.
- `start(impl, cfg)`: `python3 -I <runner> --witness cfg` ("python", the reference) or
  `$WOVEN_WITNESS_BIN --witness cfg` ("rust"), then waits until it answers.
- `WitnessProc.stop()`: SIGTERM, 2 s, then SIGKILL; always reaped.
- `Pair`: one reference and one Rust witness with the same PKI, witness id, seed and initial rows,
  each on its own port and database.

Stdlib only. The runner is never modified.
"""
import contextlib
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
import types
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

from . import client

REPO = Path(__file__).resolve().parents[2]
RUNNER = REPO / "verification" / "run_p5_multiheight_testnet.py"
PIN_SHA256 = "7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d"
MODULE_NAME = "woven_runner"
IMPLS = ("python", "rust")


class PinError(RuntimeError):
    pass


def _checked_bytes(path: Path = RUNNER, pin: str = PIN_SHA256) -> bytes:
    raw = Path(path).read_bytes()
    got = hashlib.sha256(raw).hexdigest()
    if got != pin:
        raise PinError(f"{path}: sha256 {got} is not the pinned {pin}")
    return raw


def load_runner(path: Path = RUNNER, pin: str = PIN_SHA256):
    """The pinned runner as module `woven_runner` (one per process)."""
    mod = sys.modules.get(MODULE_NAME)
    if mod is not None:
        if getattr(mod, "_woven_verified_sha256", None) != pin or mod.__file__ != str(path):
            raise PinError(f"{MODULE_NAME} is loaded but not from the pinned {path}")
        _checked_bytes(path, pin)
        return mod
    raw = _checked_bytes(path, pin)
    mod = types.ModuleType(MODULE_NAME)
    mod.__file__ = str(path)
    code = compile(raw, str(path), "exec", dont_inherit=True)
    sys.modules[MODULE_NAME] = mod   # before exec: dataclasses look the module up
    try:
        exec(code, mod.__dict__)
    except BaseException:
        sys.modules.pop(MODULE_NAME, None)
        raise
    mod._woven_verified_sha256 = pin
    return mod


def rust_binary() -> Path:
    """$WOVEN_WITNESS_BIN: the default-feature release build (never the crash-barriers build)."""
    b = os.environ.get("WOVEN_WITNESS_BIN")
    if not b:
        raise RuntimeError("WOVEN_WITNESS_BIN is not set (kernel/target/release/woven-witness)")
    p = Path(b)
    if not (p.is_file() and os.access(p, os.X_OK)):
        raise RuntimeError(f"WOVEN_WITNESS_BIN={b} is not an executable file")
    return p.resolve()


def free_port() -> int:
    """The runner's `_free_port`: outside the ephemeral range, never handed out twice."""
    return load_runner()._free_port()


class Pki:
    """The runner's `MeshPKI` for `witnesses` and `validators`, generated in `dir`."""

    def __init__(self, dir, witnesses: Iterable[str], validators: Iterable[str]):
        self.runner = load_runner()
        self.dir = Path(dir)
        self.witnesses = tuple(witnesses)
        self.validators = tuple(validators)
        self.mesh = self.runner.MeshPKI(self.dir, self.witnesses, self.validators)
        self.ca_crt = self.mesh.ca_crt

    def witness(self, w: str):
        """(key path, cert path, pin) of witness `w`'s TLS identity."""
        return self.mesh.witness_certs[w]

    def validator(self, v: str):
        """(key path, cert path, pin) of validator `v`'s TLS identity."""
        return self.mesh.validator_certs[v]

    def pin_to_key(self, validators: Optional[Iterable[str]] = None) -> Dict[str, str]:
        vids = self.validators if validators is None else tuple(validators)
        return {self.mesh.validator_certs[v][2]: v for v in vids}


def write_cfg(path, pki: Pki, witness_id: str, *, port: int, db_path, seed: bytes,
              validators: Optional[Iterable[str]] = None, extra: Optional[Dict[str, Any]] = None) -> Path:
    """A witness config in `TestnetRig._write_witness_cfg`'s format (same keys, same order,
    `json.dumps` default); `extra` adds or replaces keys after it."""
    key, crt, _ = pki.witness(witness_id)
    cfg: Dict[str, Any] = {
        "witness_id": witness_id, "port": port, "db_path": str(db_path),
        "seed_hex": seed.hex(), "ca_crt": str(pki.ca_crt),
        "srv_crt": str(crt), "srv_key": str(key),
        "pin_to_key": pki.pin_to_key(validators),
    }
    if extra:
        cfg.update(extra)
    path = Path(path)
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return path


def seed_db(db_path, rows: Dict[str, Dict[str, Any]]) -> None:
    """Writes rows {key_id: {height, max_seq, max_round, lock_round, lock_val, op_digest}} into a
    database created by the reference's own `open_witness_db`."""
    runner = load_runner()
    with contextlib.closing(runner.open_witness_db(str(db_path))) as conn:
        for kid, st in rows.items():
            conn.execute(
                "INSERT OR REPLACE INTO watermarks (key_id, height, max_seq, max_round, lock_round, lock_val, op_digest) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (kid, st["height"], st["max_seq"], st["max_round"], st["lock_round"], st["lock_val"], st["op_digest"]))


def endpoint_for(cfg: Dict[str, Any]):
    """The runner `WitnessEndpoint` a client pins for the witness that `cfg` configures."""
    runner = load_runner()
    seed = bytes.fromhex(cfg["seed_hex"])
    lc = runner._LIBCRYPTO
    pub = (lc.public_key(seed) if lc is not None else runner.ed25519_public_key(seed)).hex()
    return runner.WitnessEndpoint(witness_id=cfg["witness_id"], host="127.0.0.1", port=int(cfg["port"]),
                                  ed25519_pub_hex=pub, tls_cert_sha256=runner.cert_pem_sha256(Path(cfg["srv_crt"])))


class WitnessProc:
    """One witness process. Its stdout and stderr go to files next to its config."""

    def __init__(self, impl: str, cfg_path: Path, argv, proc: subprocess.Popen, out: Path, err: Path):
        self.impl = impl
        self.cfg_path = Path(cfg_path)
        self.cfg = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        self.argv = list(argv)
        self.proc = proc
        self.out_path = out
        self.err_path = err

    @property
    def pid(self) -> int:
        return self.proc.pid

    @property
    def returncode(self) -> Optional[int]:
        return self.proc.poll()

    def alive(self) -> bool:
        return self.proc.poll() is None

    def endpoint(self):
        return endpoint_for(self.cfg)

    def stderr(self) -> str:
        try:
            return self.err_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def wait_ready(self, pki: Optional[Pki] = None, vid: Optional[str] = None, timeout: float = 10.0) -> "WitnessProc":
        """Until a PING through the pinned client is answered (with `pki`: as `vid`, or the
        first validator the config registers), or else until the port accepts a TCP connection.
        Raises, after stopping the process, if it exits or `timeout` passes first."""
        runner = load_runner()
        ep = self.endpoint()
        if pki is not None and vid is None:
            registered = set(self.cfg["pin_to_key"].values())
            vid = next(v for v in pki.validators if v in registered)
        end = time.monotonic() + timeout
        while True:
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.impl} witness exited {self.proc.returncode} before it answered: "
                                   f"{self.stderr().strip()[-2000:]}")
            if pki is not None:
                if client.exchange(runner, pki, vid, ep, {"op": "PING"}) is not None:
                    return self
            else:
                with contextlib.suppress(OSError), socket.create_connection((ep.host, ep.port), timeout=0.5):
                    return self
            if time.monotonic() > end:
                self.stop()
                raise RuntimeError(f"{self.impl} witness did not answer within {timeout} s: {self.stderr().strip()[-2000:]}")
            time.sleep(0.02)

    def _signal(self, sig) -> None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(self.proc.pid, sig)   # its own session: an strace wrapper goes with it

    def stop(self) -> Optional[int]:
        """SIGTERM, up to 2 s, then SIGKILL; reaped either way. The exit status."""
        if self.proc.poll() is None:
            self._signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self._signal(signal.SIGKILL)
                self.proc.wait()
        self._reap_group()
        return self.proc.returncode

    def kill(self) -> Optional[int]:
        """SIGKILL now; reaped."""
        if self.proc.poll() is None:
            self._signal(signal.SIGKILL)
            self.proc.wait()
        self._reap_group()
        return self.proc.returncode

    def _reap_group(self) -> None:
        """Under strace the witness is the wrapper's child, in the same process group: kill what
        is left of the group (a group that still has a member keeps its id, so this reaches no
        other process)."""
        if self.argv and self.argv[0] == "strace":
            self._signal(signal.SIGKILL)


def argv_for(impl: str, cfg, rust_bin=None) -> list:
    """The witness command line; `rust_bin` replaces $WOVEN_WITNESS_BIN (the crash-barriers test
    build of Task 9 is started this way)."""
    if impl == "python":
        if rust_bin is not None:
            raise ValueError("rust_bin is for the Rust witness")
        _checked_bytes()   # the child reads the file itself: check what it will run
        return [sys.executable, "-I", str(RUNNER), "--witness", str(cfg)]
    if impl == "rust":
        return [str(rust_bin if rust_bin is not None else rust_binary()), "--witness", str(cfg)]
    raise ValueError(f"impl is one of {IMPLS}")


def start(impl: str, cfg, *, env: Optional[Dict[str, str]] = None, strace=None, pki: Optional[Pki] = None,
          vid: Optional[str] = None, timeout: float = 10.0, wait: bool = True, rust_bin=None,
          wrap=None) -> WitnessProc:
    """Launches a witness on config file `cfg` and, with `wait`, waits until it answers (see
    `WitnessProc.wait_ready`). `env` adds to this process's environment. `strace`, a list of
    strace options, runs it as `strace <options> -- <argv>`. `wrap`, a command that execs its
    arguments in the same process (e.g. `setpriv ... --`), is put in front of the witness's argv.
    `rust_bin` replaces $WOVEN_WITNESS_BIN."""
    cfg = Path(cfg)
    argv = argv_for(impl, cfg, rust_bin)
    if wrap is not None:
        argv = [*wrap, *argv]
    if strace is not None:
        argv = ["strace", *strace, "--", *argv]
    stem = cfg.with_suffix("")
    n = 0
    while (out := Path(f"{stem}.{impl}.{n}.out")).exists():
        n += 1
    err = Path(f"{stem}.{impl}.{n}.err")
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    with open(out, "wb") as fo, open(err, "wb") as fe:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=fo, stderr=fe, env=full_env,
                                start_new_session=True)
    w = WitnessProc(impl, cfg, argv, proc, out, err)
    if wait:
        try:
            w.wait_ready(pki, vid, timeout)
        except BaseException:
            w.kill()
            raise
    return w


class Pair:
    """A reference and a Rust witness given the same PKI, witness id, seed and initial rows."""

    def __init__(self, root, pki: Pki, witness_id: str, seed: bytes, *, validators=None,
                 initial: Optional[Dict[str, Dict[str, Any]]] = None):
        self.root = Path(root)
        self.pki = pki
        self.runner = load_runner()
        self.cfgs: Dict[str, Path] = {}
        self.procs: Dict[str, WitnessProc] = {}
        self._eps: Dict[str, Any] = {}
        for impl in IMPLS:
            d = self.root / impl
            d.mkdir(parents=True, exist_ok=True)
            db = d / "witness.db"
            if initial:
                seed_db(db, initial)
            self.cfgs[impl] = write_cfg(d / "cfg.json", pki, witness_id, port=free_port(), db_path=db, seed=seed,
                                        validators=validators)
            self._eps[impl] = endpoint_for(json.loads(self.cfgs[impl].read_text(encoding="utf-8")))

    def db(self, impl: str) -> Path:
        return self.root / impl / "witness.db"

    def endpoint(self, impl: str):
        return self._eps[impl]

    def start(self, *, env: Optional[Dict[str, str]] = None, vid: Optional[str] = None,
              timeout: float = 10.0) -> "Pair":
        """Launches both on their configs (and databases), then waits until each answers."""
        try:
            for impl in IMPLS:
                self.procs[impl] = start(impl, self.cfgs[impl], env=env, wait=False)
            for impl in IMPLS:
                self.procs[impl].wait_ready(self.pki, vid, timeout)
        except BaseException:
            self.stop()
            raise
        return self

    def stop(self) -> Dict[str, Optional[int]]:
        """Stops whatever is running; the exit status of each witness that was."""
        rcs = {}
        for impl, w in list(self.procs.items()):
            rcs[impl] = w.stop()
            del self.procs[impl]
        return rcs

    def _reachable(self, impl: str, vid: str) -> None:
        """After `_exchange` gave None (which it also gives when it cannot connect): the witness
        must be alive and answer a PING from `vid` over a raw connection, or the None was the
        harness's, not the witness's. Raises client.HarnessError."""
        w = self.procs.get(impl)
        if w is None or not w.alive():
            raise client.HarnessError(f"the {impl} witness is not running"
                                      + ("" if w is None else f" (exit {w.returncode}): {w.stderr().strip()[-500:]}"))
        if client.exchange_bytes(self.pki, vid, self._eps[impl], b'{"op": "PING"}\n') is None:
            raise client.HarnessError(f"the {impl} witness is reachable but does not answer PING")

    def exchange(self, vid: str, payload):
        """(reference reply, Rust reply) to `payload` from `vid` through the pinned client. A None
        is checked with `_reachable`: silence counts only from a witness that is there."""
        out = []
        for impl in IMPLS:
            r = client.exchange(self.runner, self.pki, vid, self._eps[impl], payload)
            if r is None:
                self._reachable(impl, vid)
            out.append(r)
        return tuple(out)

    def exchange_bytes(self, vid: str, data: bytes, timeout: float = 5.0):
        """(reference reply, Rust reply) to the exact bytes `data` from `vid`; raises
        client.HarnessError for a witness the harness cannot reach."""
        return tuple(client.exchange_bytes(self.pki, vid, self._eps[impl], data, timeout) for impl in IMPLS)

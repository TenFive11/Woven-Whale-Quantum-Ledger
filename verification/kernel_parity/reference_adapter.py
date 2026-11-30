"""Reference adapter (spec 5.4): executes the pinned runner's own Handler source.

Nothing of the handler is mirrored by hand: the Handler class and the daemon's `sign_receipt`
closure are both executed from the pinned source. The socket, TLS and the other daemon-closure
names are stand-ins; the pin covers the whole runner file. Stdlib only.
"""
import base64
import ctypes
import hashlib
import itertools
import json
import platform
import ssl
import sys
import textwrap
import threading
import types
from pathlib import Path

PIN_SHA256 = "7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d"
HANDLER_LINE = "class Handler(socketserver.BaseRequestHandler):"
SIGN_RECEIPT_LINE = ("def sign_receipt(kid: str, h: int, seq: int, mr: int, lr: int, lv: str, digest: str) "
                     "-> Dict[str, Any]:")
PEER_DER = b"kernel-parity-peer"
_COUNTER = itertools.count()
_COLS = "height, max_seq, max_round, lock_round, lock_val, op_digest"
_FIELDS = ("height", "max_seq", "max_round", "lock_round", "lock_val", "op_digest")


class PinError(RuntimeError):
    pass


def load_reference(runner: Path, pin: str = PIN_SHA256):
    runner = Path(runner)
    raw = runner.read_bytes()
    got = hashlib.sha256(raw).hexdigest()
    if got != pin:
        raise PinError(f"{runner}: sha256 {got} is not the pinned {pin}")
    name = f"woven_reference_runner_{next(_COUNTER)}"
    module = types.ModuleType(name)
    module.__file__ = str(runner)
    code = compile(raw, str(runner), "exec", dont_inherit=True)   # the exact hashed bytes: no loader, no re-read, no pyc
    sys.modules[name] = module   # before exec: dataclasses look the module up
    try:
        exec(code, module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    module._woven_verified_sha256 = got
    module._woven_verified_handler_src = handler_source(raw.decode("utf-8"))
    module._woven_verified_sign_receipt_src = sign_receipt_source(raw.decode("utf-8"))
    return module


def _block(module_text: str, first_line: str) -> str:
    """The block that starts at the one line equal to `first_line` (stripped), dedented."""
    lines = module_text.splitlines(keepends=True)
    starts = [i for i, l in enumerate(lines) if l.strip() == first_line]
    if len(starts) != 1:
        raise PinError(f"expected exactly one {first_line!r}, found {len(starts)}")
    start = starts[0]
    ind = len(lines[start]) - len(lines[start].lstrip())
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > ind):
        end += 1
    while end > start + 1 and not lines[end - 1].strip():   # trailing blank lines are not the block's
        end -= 1
    return textwrap.dedent("".join(lines[start:end]))


def handler_source(module_text: str) -> str:
    return _block(module_text, HANDLER_LINE)


def sign_receipt_source(module_text: str) -> str:
    """The daemon's `sign_receipt` closure (in the runner's daemon function), executed as written."""
    return _block(module_text, SIGN_RECEIPT_LINE)


def signing_library(module):
    """(version, path) of the libcrypto the runner signs with (its `_LIBCRYPTO`, loaded from
    `ctypes.util.find_library("crypto")`), or (None, None) on the pure-Python backend. The version is
    that library's own `OpenSSL_version(0)`, which can differ from `ssl.OPENSSL_VERSION`."""
    lc = getattr(module, "_LIBCRYPTO", None)
    if lc is None:
        return None, None
    lib = lc._lib
    fn = lib["OpenSSL_version"]   # a fresh function object: the runner's attributes are untouched
    fn.restype, fn.argtypes = ctypes.c_char_p, [ctypes.c_int]
    version = fn(0).decode("ascii")
    path = lib._name
    try:   # the file the loader actually mapped (dladdr), when the platform offers it
        class _DlInfo(ctypes.Structure):
            _fields_ = [("dli_fname", ctypes.c_char_p), ("dli_fbase", ctypes.c_void_p),
                        ("dli_sname", ctypes.c_char_p), ("dli_saddr", ctypes.c_void_p)]
        dladdr = ctypes.CDLL(None).dladdr
        dladdr.restype, dladdr.argtypes = ctypes.c_int, [ctypes.c_void_p, ctypes.POINTER(_DlInfo)]
        info = _DlInfo()
        if dladdr(ctypes.cast(fn, ctypes.c_void_p), ctypes.byref(info)) and info.dli_fname:
            path = info.dli_fname.decode("utf-8", "surrogateescape")
    except (AttributeError, OSError):
        pass
    return version, path


class _Stub:
    """Stands in for a daemon closure name the unanchored path never reaches."""

    def __init__(self, name, calls):
        object.__setattr__(self, "_name", name)
        object.__setattr__(self, "_calls", calls)

    def __getattr__(self, k):
        self._calls.append(f"{self._name}.{k}")
        raise AssertionError(f"stub used: {self._name}.{k}")

    def __call__(self, *a, **k):
        self._calls.append(self._name)
        raise AssertionError(f"stub called: {self._name}")

    def _used(self, how):
        self._calls.append(f"{self._name}.{how}")
        raise AssertionError(f"stub used: {self._name}.{how}")

    def __enter__(self):
        self._used("__enter__")

    def __exit__(self, *a):
        self._used("__exit__")

    def __getitem__(self, k):
        self._used("__getitem__")

    def __setitem__(self, k, v):
        self._used("__setitem__")

    def __contains__(self, k):
        self._used("__contains__")

    def __bool__(self):
        self._used("__bool__")


class _FakeSock:
    def __init__(self, data: bytes, flags: dict):
        self.data, self.sent, self.flags = data, [], flags

    def getpeercert(self, binary_form=False):
        return PEER_DER

    def recv(self, n):
        chunk, self.data = self.data[:n], self.data[n:]
        return chunk

    def sendall(self, b):
        self.sent.append(bytes(b))

    def version(self):
        self.flags["ping"] = True
        return "TLSv1.3"

    def close(self):
        pass


def _b64(b):
    return None if b is None else base64.b64encode(b).decode("ascii")


class Reference:
    def __init__(self, module, handler_src: str):
        verified = getattr(module, "_woven_verified_handler_src", None)
        if verified is None or handler_src != verified:
            raise PinError("handler source is not the source of the pinned runner that load_reference verified")
        self.module = module
        self.handler_src = handler_src
        self.sign_receipt_src = module._woven_verified_sign_receipt_src
        self.libcrypto, self.libcrypto_path = signing_library(module)
        self.stub_calls: list = []
        self._signed: list = []
        orig = module.ed25519_sign_any

        def recording_sign(seed, msg):
            self._signed.append((bytes(seed), bytes(msg)))
            return orig(seed, msg)

        module.ed25519_sign_any = recording_sign   # observation only; the file is untouched
        self._runner_sha = module._woven_verified_sha256

    def _watermark(self, conn, kid):
        row = conn.execute(f"SELECT {_COLS} FROM watermarks WHERE key_id=?", (kid,)).fetchone()
        return None if row is None else dict(zip(_FIELDS, row))

    def run_vector(self, vector) -> list:
        m = self.module
        seed = bytes.fromhex(vector["seed_hex"])
        wid, kid = vector["witness_id"], vector["bound_key_id"]
        conn = m.open_witness_db(":memory:")
        init = vector.get("initial")
        if init is not None:
            conn.execute(f"INSERT INTO watermarks (key_id, {_COLS}) VALUES (?,?,?,?,?,?,?)",
                         (kid, *(init[f] for f in _FIELDS)))
            conn.commit()
        flags: dict = {}
        holder: dict = {}
        calls = self.stub_calls

        def store_advance(*a, **k):
            flags["advance_store"] = True
            return m.witness_store_advance(*a, **k)

        ns = dict(vars(m))
        ns.update(witness_id=wid, seed=seed)
        exec(compile(self.sign_receipt_src, "<pinned sign_receipt>", "exec", dont_inherit=True), ns)
        pinned_sign_receipt = ns["sign_receipt"]   # the daemon closure's own source, over this namespace

        def sign_receipt(*a, **k):
            flags["query"] = True   # observation only: which branch the handler took
            return pinned_sign_receipt(*a, **k)

        ns.update(
            conn=conn, db_lock=threading.Lock(), anchor=None, generation=None,
            pin_to_key={hashlib.sha256(PEER_DER).hexdigest(): kid},
            witness_store_advance=store_advance, sign_receipt=sign_receipt,
            srv_ctx=types.SimpleNamespace(wrap_socket=lambda raw, server_side: holder["sock"]),
            quiet=_Stub("quiet", calls), anchored_answer=_Stub("anchored_answer", calls),
            seed_key=_Stub("seed_key", calls), nonces=_Stub("nonces", calls),
            nonce_lock=_Stub("nonce_lock", calls),
        )
        exec(compile(self.handler_src, "<pinned Handler>", "exec", dont_inherit=True), ns)
        handler_cls = ns["Handler"]
        try:
            return self._run_steps(vector, handler_cls, holder, flags, seed, kid, conn)
        finally:
            conn.close()

    def _run_steps(self, vector, handler_cls, holder, flags, seed, kid, conn):
        out = []
        for i, step in enumerate(vector["steps"]):
            data = base64.b64decode(step["request_b64"], validate=True)
            flags.clear()
            self._signed.clear()
            sock = _FakeSock(data, flags)
            holder["sock"] = sock
            h = handler_cls.__new__(handler_cls)
            h.request = types.SimpleNamespace(settimeout=lambda t: None)
            try:
                h.handle()
                escaped = None
            except Exception as e:   # recorded; silence as the daemon's client sees it
                escaped = type(e).__name__
            out.append(self._observe(vector, i, sock, flags, escaped, seed, kid, conn))
        return out

    def _observe(self, vector, i, sock, flags, escaped, seed, kid, conn):
        m = self.module
        branch = ("ping" if flags.get("ping") else "advance_store" if flags.get("advance_store")
                  else "query" if flags.get("query") else "other")
        sent = b"".join(sock.sent)
        outcome, error, body, sig, line = None, None, None, None, None
        if branch in ("ping", "query"):
            outcome = "out_of_scope"
        elif not sent:
            outcome = "silence"
        else:
            line = sent
            resp = json.loads(sent.decode("utf-8"))
            if resp.get("ok") is True:
                outcome = "receipt"
            else:
                outcome, error = "refusal", resp.get("error")
        pure = lib = None
        if outcome == "receipt":
            if not self._signed:
                raise RuntimeError("a receipt was sent without a recorded signature")
            _, body = self._signed[-1]
            sig = resp["sig_hex"]
            pure = m.ed25519_sign(seed, body).hex()
            lib = m._LIBCRYPTO.sign(seed, body).hex() if m._LIBCRYPTO is not None else None
        return {
            "id": vector["id"], "step": i, "impl": "python-" + platform.python_version(),
            "outcome": outcome, "error": error,
            "watermark_after": self._watermark(conn, kid),
            "signed_body_b64": _b64(body), "sig_hex": sig, "response_line_b64": _b64(line),
            "escaped": escaped, "branch": branch,
            "reference_reply_b64": _b64(sent) if sent else None,
            "env": {"runner_sha256": self._runner_sha, "python": platform.python_version(),
                    "libcrypto": self.libcrypto, "libcrypto_path": self.libcrypto_path,
                    "ssl_openssl": ssl.OPENSSL_VERSION, "sign_backend": m.ED25519_BACKEND,
                    "pure_sig": pure, "libcrypto_sig": lib},
        }

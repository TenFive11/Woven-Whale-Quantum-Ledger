"""The framing (F) and authentication (A) cases (spec 4.2, 4.3, 8.2, 8.3), measured on a witness.

`outcome(case_id, impl, lab=None) -> dict` runs one case against a fresh witness process of
`impl` ("python", the reference, or "rust") and returns what a client observed. The tests in
`verification/test_witness_m2_wire.py` use this same function. `--write` measures every case on
the reference and on Rust once and writes `reference_outcomes.json`:

    {"env": {"python", "openssl", "sqlite", "load_before", "load_after"},
     "cases": {"F1": {"reply": ..., "committed": ..., "t_s": ...}, ...},
     "tls": {"python": {...}, "rust": {...}}}

Reference outcomes that depend on the environment are recorded per OpenSSL version (spec 11):
`environments`, `accounting_by_openssl` and `tls_by_openssl` are keyed by `ssl.OPENSSL_VERSION`;
`env` is the primary recording's environment, which Rust is held to. A case whose reference
outcome differs under another version carries `by_openssl: {version: outcome}`
(`reference_for`). `--add-env` records the reference under this interpreter's OpenSSL into the
existing file.

`--write` refuses on a busy machine (1-minute load average over half the CPUs), and records the
load before and after in the env block, since the cases include timings.

Every case is classified (spec 9, parity accounting): exact (equal outcomes), accepted (a
spec 4.4 row in `ACCEPTED`, and `semantic_problems` finds nothing: O_semantic holds on both
witnesses) or unexpected. An accepted case is written with `"divergence": "<row>"` and the Rust
outcome under `rust`; A7 and A8 also carry `policy` (owner's ruling, 2026-11-29): the certificate
profile and the reference's OpenSSL verdict, both measured, and webpki's reason (read from the
locked source), the security rationale and the compatibility implications (`LEAF_POLICY`). An
unexpected case stops `--write`, which writes nothing. The file's `accounting` block holds
N_total, N_exact, N_accepted and N_unexpected (always 0 in a written file).

The outcome of a case:
- `reply`, what the client saw, one of:
  - the bytes received, base64 (a reply line, or whatever arrived before the end);
  - `null`: a TCP FIN with nothing before it (neither witness sends close_notify);
  - `"close_notify"`: a close_notify with nothing before it;
  - `"reset"`: an RST with nothing before it;
  - `"alert:<name>"`: a TLS alert, by its RFC 8446 name (after the handshake, or on the raw
    stream of a case that has no TLS client);
  - `"handshake_failed:<x>"`: the client's handshake ended with alert `<x>`, or with `eof`,
    `reset` or `timeout`;
  - `"tls_error:<reason>"`: the client's TLS stack failed for another reason;
  - `"timeout"`: nothing at all within the client's wait;
  - `"server_hello"`: a handshake record on the raw stream (the witness went on with the
    handshake).
- `committed`: for a case that sends an ADVANCE, whether the database holds exactly that
  request's tuple afterwards (`true`), nothing (`false`), or another tuple (`"row:<h>,<seq>"`);
  `null` for a case that sends no ADVANCE.
- `semantic` (O_semantic): `state`, "unchanged" if the database's logical view (`dbview.logical`)
  after the case equals the view before it, else its rows; `receipt`, whether signed evidence was
  delivered; `server_handshake`, whether the witness completed the handshake (its session tickets
  arrived). A10 adds `exchange_state`, the state of the witness its `_exchange` requests went to.
- `t_s`: seconds from the client's last action on the wire (its last byte, or its FIN) to the
  outcome, rounded to 0.01 s. Compared at +-0.3 s (`TOLERANCE_S`).
- A10 adds `exchange_replies` and `exchange_receipts`: how many of `A10_EXCHANGES` ADVANCE
  requests through the pinned client's `_exchange` from the unregistered identity got a reply,
  and how many of those were receipts.
- The malformed-record cases (F21 on) give `reply` as the records received (a plaintext alert as
  hex, an encrypted record as `enc:<what the client decrypts>`), then `/` and how the stream
  ended (`eof`, `reset` or `timeout`).
- A13 is a set of start-ups on invalid configs: per config, `rc` (exit status, `null` while it
  runs), `serves` (it accepted a TCP connection), `ping` and `query` (replies through `_exchange`,
  base64 or `null`) and `db_created` (the database file exists afterwards).

Clients. Every case uses `client.RawTls` with the identity the case names, and sends only what
the case says. Between timed pieces (F8, F9, F10) a client waits for the witness to react (a
reply, an alert, a close or a reset; session tickets do not count) and stops sending once it
has. A case that sends bytes the witness does not read (F4, F15, F17, A10's `_exchange` path)
makes the witness's close an RST, and whatever the witness had not yet put on the wire is lost
with it: that is part of the measured outcome. After the handshake, an A-case client reads first
for `A_GRACE_S`; only if nothing arrives does it send its request.

Certificate variants are made with the openssl CLI in the lab's temp dir: the runner's `MeshPKI`
CA signs them (`openssl ca`, so validity dates can be set), except the self-signed one and the
one from another CA. Stdlib only. Run with `python3 -I`, never `-O`, from a temp dir.

Crash cuts and storage faults (Task 9, spec 7). `--write-storage` measures every C case (the
strace cuts, `cuts.matrix("python")`) and every S case (`cuts.storage_cases`) on the reference,
checks each as `verification/test_witness_m2_crash.py` does, measures Rust against it, and adds
the file's `storage` block:

    {"primary": <env key>, "limit": <the physical-durability limit>,
     "environments": {<env key>: {"env": {...}, "cases": {...}, "accounting": {...}}}}

The environment key is the reference's Python and SQLite build (`cuts.env_key()`): its sqlite3
decides the syscalls a cut lands on. Rust (bundled SQLite) is held to the primary environment for
S, and to the reference's cut of the same label (or class) for C. `--add-storage-env` adds this
interpreter's environment. Both refuse to replace a recording that exists (re-recording needs it
removed in a commit that says why), refuse on a busy machine, and write nothing if any check
fails or any case is unexpected.
"""
import argparse
import base64
import contextlib
import json
import os
import platform
import re
import select
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Optional

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from witness_m2 import client, dbview, rig  # noqa: E402
else:
    from . import client, dbview, rig

HERE = Path(__file__).resolve().parent
RECORDED = HERE / "reference_outcomes.json"
TOLERANCE_S = 0.3
WITNESS_ID = "w1"
SEED = bytes([0x11]) * 32                 # a fixed test seed
VALIDATORS = ("A1", "A2", "A4")           # A1, A2 registered; A4 chains to the CA, unregistered
REGISTERED = ("A1", "A2")
A_GRACE_S = 0.5
A10_EXCHANGES = 20
# Ruling R15: how many of A10's `_exchange` requests get a reply is a load-sensitive transport
# artifact of the reference (measured 1 of 20 once at load 2.3, 0 of 20 otherwise). It is compared
# as bounds: the reference delivers at most A10_REFERENCE_MAX, Rust at least A10_RUST_MIN.
A10_REFERENCE_MAX = 5
A10_RUST_MIN = 15
WAIT_S = 4.0
MAX_RECORD = client.MAX_RECORD

CASES = {
    "F1": "request, then close_notify, no newline: answered",
    "F2": "request, then a bare FIN, no newline: committed, no reply",
    "F3": "65,535 bytes, then a 4,096-byte record",
    "F4": "an embedded newline at a record boundary, then a second record",
    "F5": "an embedded newline at offset 4095 inside one record",
    "F6": "an embedded newline elsewhere inside a record",
    "F7": "a 10,001-byte record (chunks 4096/4096/1809)",
    "F8": "one whole record every 1.5 s for 6 s",
    "F9": "one record split into four pieces 0.9 s apart (times out at 2 s)",
    "F10": "a ClientHello split the same way (handshake times out at 2 s)",
    "F11": "silence for 2.5 s",
    "F12": "an empty stream",
    "F13": "invalid UTF-8",
    "F14": "a partial record followed by a bare FIN",
    "F15": "a record with content type 24 (heartbeat)",
    "F16": "a first ClientHello record longer than 16,640 bytes",
    "F17": "a record header whose first version byte is not 0x03",
    "F18": "a first ClientHello record of 16,385 bytes (over OpenSSL's plaintext limit)",
    "F19": "a first ClientHello record of 16,384 bytes (at the limit)",
    "F20": "a first ClientHello record whose first version byte is 0x04",
    "A1": "no client certificate",
    "A2": "a self-signed certificate",
    "A3": "another CA",
    "A4": "expired",
    "A5": "not yet valid",
    "A6": "EKU serverAuth only",
    "A7": "leaf with CA:TRUE",
    "A8": "leaf keyUsage keyEncipherment only",
    "A9": "an RSA leaf from the CA",
    "A10": "a trusted but unregistered certificate (H2)",
    "A11": "a registered certificate naming another key (H7)",
    "A12": "a TLS 1.2-only client",
    "A13": "start-up on invalid configs (spec 3.1)",
    "A14": "a leaf signed with SHA-1 (spec 4.3 table)",
}

# The spec 4.4 rows under which a case may differ from the reference (owner and controller
# rulings, 2026-11-29). The malformed-record cases join this map below (MALFORMED_ACCEPTED).
ROW_RAGGED = "Ragged EOF (spec §4.4)"
ROW_SEGMENTATION = "TLS segmentation and unread-data termination (spec §4.4)"
ROW_ALERTS = "Alert descriptions on certificate rejection (spec §4.4)"
ROW_LEAF = "Leaf policy (spec §4.4)"
ROW_INVALID = "Invalid configs (spec §4.4)"
ROW_MALFORMED = "Malformed-record alerts (spec §4.4)"
ACCEPTED = {
    "F2": ROW_RAGGED, "F12": ROW_RAGGED, "F14": ROW_RAGGED,
    "F4": ROW_SEGMENTATION, "F17": ROW_SEGMENTATION, "A10": ROW_SEGMENTATION,
    "A5": ROW_ALERTS, "A14": ROW_ALERTS,
    "A7": ROW_LEAF, "A8": ROW_LEAF,
    "A13": ROW_INVALID,
}
# Cases whose request legitimately commits on both witnesses.
COMMITS = {"F1", "F2", "F3", "F4", "F5", "F7", "F8", "F14"}
# O_semantic fields an accepted case may differ in, and why:
# - F4: the reference's reply is lost to its RST, Rust's arrives; the commit is the same.
# - A7, A8: the leaf-policy ruling; the accepting side completes the handshake and answers the
#   registered key's QUERY.
SEMANTIC_MAY_DIFFER = {"F4": {"receipt"}, "A7": {"server_handshake", "receipt"}, "A8": {"server_handshake", "receipt"}}

# RFC 8446 6, alert descriptions.
ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
          40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
          44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
          47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied", 50: "decode_error",
          51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
          86: "inappropriate_fallback", 90: "user_canceled", 109: "missing_extension",
          110: "unsupported_extension", 112: "unrecognized_name", 113: "bad_certificate_status_response",
          115: "unknown_psk_identity", 116: "certificate_required", 120: "no_application_protocol"}
GROUPS = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "x25519", 0x001e: "x448",
          0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024"}
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def env() -> Dict[str, str]:
    """The reference's environment: it runs on this interpreter, with its ssl and sqlite3."""
    return {"python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION, "sqlite": sqlite3.sqlite_version}


# ----------------------------------------------------------------------------- comparing


def same(a, b) -> bool:
    """Equal, except that values under `t_s` agree within TOLERANCE_S (both null, or both numbers)."""
    if isinstance(a, dict) and isinstance(b, dict):
        if set(a) != set(b):
            return False
        for k in a:
            if k == "t_s":
                if (a[k] is None) != (b[k] is None):
                    return False
                if a[k] is not None and abs(a[k] - b[k]) > TOLERANCE_S:
                    return False
            elif not same(a[k], b[k]):
                return False
        return True
    return type(a) is type(b) and a == b


def reference_part(rec: Dict[str, Any]) -> Dict[str, Any]:
    """A recorded case without its divergence mark, Rust outcome and policy evidence: the
    reference's outcome."""
    return {k: v for k, v in rec.items() if k not in ("divergence", "rust", "policy", "by_openssl")}


class UnknownOpenSSL(LookupError):
    """The recorded file holds no reference outcomes for this OpenSSL version."""


def reference_for(rec: Dict[str, Any], case: str, version: str) -> Dict[str, Any]:
    """The reference's recorded outcome of `case` under OpenSSL `version` (spec 11: outcomes that
    depend on the environment are recorded per environment). A case whose outcome is the same
    under every recorded version is stored once; one that differs carries `by_openssl`. Raises
    UnknownOpenSSL, naming `version`, if nothing is recorded for it: there is no fallback."""
    if version not in rec.get("environments", {}):
        raise UnknownOpenSSL(f"no reference outcomes are recorded for {version!r} (recorded: "
                             f"{sorted(rec.get('environments', {}))}); record them with --add-env in a commit "
                             f"that says why")
    entry = rec["cases"][case]
    return entry.get("by_openssl", {}).get(version, reference_part(entry))


def alert_bytes(reply):
    """A malformed-record reply without how the stream ended (the part after the last `/`)."""
    return reply.rsplit("/", 1)[0] if isinstance(reply, str) and "/" in reply else reply


def load_figures() -> Dict[str, Any]:
    """The machine's load when timings were taken (`os.getloadavg`, CPU count)."""
    one, five, fifteen = os.getloadavg()
    return {"loadavg_1_5_15": [round(one, 2), round(five, 2), round(fifteen, 2)], "cpus": os.cpu_count()}


# ----------------------------------------------------------------------------- certificates


def _openssl(*args) -> None:
    proc = subprocess.run(["openssl", *map(str, args)], capture_output=True, text=True, check=False,
                          stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(map(str, args[:2]))} failed: {proc.stderr.strip()}")


def _ext(path: Path, *, basic="CA:FALSE", ku="digitalSignature", eku="serverAuth,clientAuth") -> Path:
    lines = [f"basicConstraints={basic}"]
    if ku:
        lines.append(f"keyUsage={ku}")
    if eku:
        lines.append(f"extendedKeyUsage={eku}")
    lines.append("subjectAltName=IP:127.0.0.1")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


class _Ca:
    """A CA that signs with `openssl ca`, so a certificate's validity dates can be chosen."""

    def __init__(self, dir: Path, crt: Path, key: Path):
        self.dir, self.crt, self.key = dir, crt, key
        dir.mkdir(parents=True, exist_ok=True)
        (dir / "newcerts").mkdir(exist_ok=True)
        (dir / "index.txt").write_text("", encoding="utf-8")
        (dir / "serial").write_text("1000\n", encoding="utf-8")
        self.cnf = dir / "ca.cnf"
        self.cnf.write_text(
            "[ca]\ndefault_ca=d\n[d]\n"
            f"database={dir / 'index.txt'}\nnew_certs_dir={dir / 'newcerts'}\nserial={dir / 'serial'}\n"
            "policy=p\nunique_subject=no\ndefault_md=sha256\nemail_in_dn=no\n[p]\ncommonName=supplied\n",
            encoding="utf-8")

    @classmethod
    def new(cls, dir: Path, cn: str) -> "_Ca":
        dir.mkdir(parents=True, exist_ok=True)
        key, crt, cnf = dir / "ca.key", dir / "ca.crt", dir / "req.cnf"
        _openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
        cnf.write_text(f"[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN={cn}\n"
                       "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
                       encoding="utf-8")
        _openssl("req", "-x509", "-new", "-key", key, "-sha256", "-days", "1", "-subj", f"/CN={cn}",
                 "-extensions", "v3_ca", "-config", cnf, "-out", crt)
        return cls(dir / "signing", crt, key)

    def issue(self, out: Path, name: str, ext: Path, *, rsa=False, md="sha256", dates=None):
        """(key, crt) of a leaf `CN=val-<name>`; `dates` = (start, end) as YYYYMMDDHHMMSSZ."""
        key, csr, crt = out / f"{name}.key", out / f"{name}.csr", out / f"{name}.crt"
        if rsa:
            _openssl("genrsa", "-out", key, "2048")
        else:
            _openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
        _openssl("req", "-new", "-key", key, "-subj", f"/CN=val-{name}", "-out", csr)
        validity = ["-startdate", dates[0], "-enddate", dates[1]] if dates else ["-days", "1"]
        _openssl("ca", "-batch", "-config", self.cnf, "-cert", self.crt, "-keyfile", self.key, "-in", csr,
                 "-out", crt, "-notext", "-md", md, "-extfile", ext, *validity)
        return key, crt


# name: (case, bound key id)
VARIANTS = {"self": ("A2", "Vself"), "otherca": ("A3", "Votherca"), "expired": ("A4", "Vexpired"),
            "future": ("A5", "Vfuture"), "serverauth": ("A6", "Vserverauth"), "catrue": ("A7", "Vcatrue"),
            "keyenc": ("A8", "Vkeyenc"), "rsa": ("A9", "Vrsa"), "sha1": ("A14", "Vsha1")}


def make_variants(dir: Path, pki: rig.Pki) -> Dict[str, tuple]:
    """{name: (key, crt, pin, bound key id)} for the A-series leaves."""
    dir.mkdir(parents=True, exist_ok=True)
    ca = _Ca(dir / "mesh-ca", Path(pki.mesh.ca_crt), Path(pki.mesh.ca_key))
    node = _ext(dir / "node.ext")
    out: Dict[str, tuple] = {}

    def put(name, key, crt):
        out[name] = (key, crt, pki.runner.cert_pem_sha256(crt), VARIANTS[name][1])

    # A2: self-signed, with the rig's leaf extensions.
    key, crt, cnf = dir / "self.key", dir / "self.crt", dir / "self.cnf"
    _openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
    cnf.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=val-self\n[v3]\n"
                   + node.read_text(encoding="utf-8"), encoding="utf-8")
    _openssl("req", "-x509", "-new", "-key", key, "-sha256", "-days", "1", "-subj", "/CN=val-self",
             "-extensions", "v3", "-config", cnf, "-out", crt)
    put("self", key, crt)
    put("otherca", *_Ca.new(dir / "other-ca", "OtherCA").issue(dir, "otherca", node))
    put("expired", *ca.issue(dir, "expired", node, dates=("20200101000000Z", "20200102000000Z")))
    put("future", *ca.issue(dir, "future", node, dates=("20990101000000Z", "20990102000000Z")))
    put("serverauth", *ca.issue(dir, "serverauth", _ext(dir / "serverauth.ext", eku="serverAuth")))
    put("catrue", *ca.issue(dir, "catrue", _ext(dir / "catrue.ext", basic="critical,CA:TRUE")))
    put("keyenc", *ca.issue(dir, "keyenc", _ext(dir / "keyenc.ext", ku="keyEncipherment")))
    put("rsa", *ca.issue(dir, "rsa", node, rsa=True))
    put("sha1", *ca.issue(dir, "sha1", node, md="sha1"))
    return out


# ----------------------------------------------------------------------------- the lab


class Lab:
    """One PKI, the certificate variants and every witness started for the cases, in `root`."""

    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.runner = rig.load_runner()
        self.pki = rig.Pki(self.root / "pki", (WITNESS_ID,), VALIDATORS)
        self.variants = make_variants(self.root / "variants", self.pki)
        self._n = 0
        self._live: list = []

    def pin_to_key(self) -> Dict[str, str]:
        pins = self.pki.pin_to_key(REGISTERED)
        pins.update({pin: kid for (_k, _c, pin, kid) in self.variants.values()})
        return pins

    def case_dir(self, tag: str) -> Path:
        self._n += 1
        d = self.root / f"{self._n:03d}-{tag}"
        d.mkdir(parents=True)
        return d

    def write_cfg(self, d: Path, extra=None) -> Path:
        cfg = rig.write_cfg(d / "cfg.json", self.pki, WITNESS_ID, port=rig.free_port(), db_path=d / "witness.db",
                            seed=SEED, validators=REGISTERED)
        body = json.loads(cfg.read_text(encoding="utf-8"))
        body["pin_to_key"] = self.pin_to_key()
        body.update(extra or {})
        cfg.write_text(json.dumps(body), encoding="utf-8")
        return cfg

    @contextlib.contextmanager
    def witness(self, impl: str, tag: str):
        """A fresh witness of `impl` on a fresh database and port, answering; stopped and reaped
        on exit, before the caller reads its database."""
        d = self.case_dir(f"{tag}-{impl}")
        w = rig.start(impl, self.write_cfg(d), pki=self.pki, vid="A1")
        self._live.append(w)
        try:
            w.before = dbview.logical(d / "witness.db")
            yield w
        finally:
            w.stop()
            w.after = dbview.logical(d / "witness.db")
            self._live.remove(w)

    def ctx(self, *, vid=None, variant=None, cert=True, tls12=False, seclevel0=False) -> ssl.SSLContext:
        """The pinned client's TLS settings with the identity of validator `vid` or a variant."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if tls12:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        else:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if seclevel0:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")   # lets this client present a SHA-1 leaf
        ctx.load_verify_locations(cafile=str(self.pki.ca_crt))
        if cert:
            if variant is not None:
                key, crt, _pin, _kid = self.variants[variant]
            else:
                key, crt, _pin = self.pki.validator(vid or "A1")
            ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    def close(self) -> None:
        for w in list(self._live):
            w.kill()
        self._live.clear()


_DEFAULT_LAB: Optional[Lab] = None


def open_lab(root) -> Lab:
    return Lab(root)


def default_lab() -> Lab:
    global _DEFAULT_LAB
    if _DEFAULT_LAB is None:
        _DEFAULT_LAB = Lab(tempfile.mkdtemp(prefix="woven-m2-t8-"))
    return _DEFAULT_LAB


# ----------------------------------------------------------------------------- the client


def _alert_class(reason: Optional[str]) -> str:
    m = re.fullmatch(r"(?:SSLV3|TLSV1|TLSV13)_ALERT_(\w+)", reason or "")
    return "alert:" + m.group(1).lower() if m else "tls_error:" + (reason or "unknown")


class Conn(client.RawTls):
    """`RawTls` that times the client's last action, never raises on a send to a witness that has
    gone, and reports what it saw as an outcome class."""

    def __init__(self, ctx: ssl.SSLContext, port: int, **kw):
        self.tickets = 0          # NewSessionTicket messages received: the server's handshake is done
        prev = getattr(ctx, "_msg_callback", None)

        def cb(conn, direction, version, content_type, msg_type, data):
            if direction == "read" and int(content_type) == 22 and int(msg_type) == 4:
                self.tickets += 1
            if prev is not None:
                prev(conn, direction, version, content_type, msg_type, data)
        ctx._msg_callback = cb
        super().__init__(ctx, port, **kw)
        self.last_tx = time.monotonic()
        self.stash = b""          # plaintext that `reacted` read ahead
        self.pending = None       # (end, alert) that `reacted` saw ahead

    def _read(self, n: int, deadline: float) -> bytes:
        if self.stash:
            out, self.stash = self.stash[:n], self.stash[n:]
            return out
        if self.pending is not None:
            self.end, self.alert = self.pending
            return b""
        return super()._read(n, deadline)

    def tx(self, data: bytes) -> None:
        if data:
            with contextlib.suppress(OSError):   # BrokenPipe, ECONNRESET: the read reports it
                self.sock.sendall(data)
            self.last_tx = time.monotonic()

    def _flush(self) -> int:
        data = self.out.read()
        self.tx(data)
        return len(data)

    def send_raw(self, data: bytes) -> None:
        self.tx(data)

    def fin(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.shutdown(socket.SHUT_WR)
        self.last_tx = time.monotonic()

    def reacted(self, wait: float) -> bool:
        """Whether the witness reacted within `wait` seconds. Before the handshake is complete,
        any byte or close counts. After it, session tickets do not count (both witnesses send
        two right after the handshake): only application data, an alert, a close or a reset.
        What it read stays for the next read."""
        end = time.monotonic() + max(0.0, wait)
        while True:
            if self.stash or self.pending is not None:
                return True
            left = end - time.monotonic()
            if left <= 0:
                return False
            r, _, _ = select.select([self.sock], [], [], left)
            if not r:
                return False
            if self.peer_der is None:
                return True
            if not self.tcp_eof and not self._fill(end):
                if self.end == "reset":
                    self.pending = ("reset", None)
                    return True
                return False
            try:
                data = self.obj.read(65536)
            except ssl.SSLWantReadError:
                continue
            except ssl.SSLZeroReturnError:
                self.pending = ("close_notify", None)
            except ssl.SSLEOFError:
                self.pending = ("eof", None)
            except ssl.SSLError as e:
                self.pending = ("alert", e.reason)
            else:
                if data:
                    self.stash += data
                else:
                    self.pending = ("eof", None)
            return True

    def send_paced(self, pieces, gap: float) -> None:
        """Sends `pieces` (raw bytes) `gap` seconds apart; stops once the witness reacts."""
        for i, p in enumerate(pieces):
            if i and self.reacted(gap):
                return
            self.tx(p)

    def since(self) -> float:
        return round(time.monotonic() - self.last_tx, 2)

    def hs(self, split=None, timeout: float = 5.0) -> Optional[str]:
        """The handshake. None once it is complete, else its outcome class. `split=(n, gap)`
        sends the ClientHello in n pieces, paced (`send_paced`)."""
        deadline = time.monotonic() + timeout
        first = True
        while True:
            try:
                self.obj.do_handshake()
                done = True
            except ssl.SSLWantReadError:
                done = False
            except ssl.SSLEOFError:
                return "handshake_failed:eof"
            except ssl.SSLError as e:
                return "handshake_failed:" + _alert_class(e.reason).split(":", 1)[1]
            data = self.out.read()
            if first and split is not None and data:
                n, gap = split
                step = -(-len(data) // n)
                self.send_paced([data[k:k + step] for k in range(0, len(data), step)], gap)
            else:
                self.tx(data)
            first = False
            if done:
                self.peer_der = self.obj.getpeercert(binary_form=True)
                return None
            if self.tcp_eof:
                return "handshake_failed:eof"
            if not self._fill(deadline):
                return "handshake_failed:" + (self.end or "eof")

    def observe(self, wait: float = WAIT_S) -> Dict[str, Any]:
        """Reads the way the pinned client reads, for up to `wait` s: the outcome class and t_s."""
        buf = self.read_line(wait)
        t_s = self.since()
        if buf:
            reply: Optional[str] = base64.b64encode(buf).decode("ascii")
        elif self.end == "eof":
            reply = None
        elif self.end == "alert":
            reply = _alert_class(self.alert)
        else:
            reply = self.end   # close_notify, reset, timeout
        return {"reply": reply, "t_s": t_s}


def raw_observe(sock: socket.socket, last_tx: float, wait: float = WAIT_S) -> Dict[str, Any]:
    """The first record on a raw stream (no TLS client), as an outcome class."""
    deadline = time.monotonic() + wait
    buf, end = b"", None
    while len(buf) < 5 or len(buf) < 5 + struct.unpack(">H", buf[3:5])[0]:
        left = deadline - time.monotonic()
        if left <= 0:
            end = "timeout"
            break
        sock.settimeout(left)
        try:
            data = sock.recv(65536)
        except socket.timeout:
            end = "timeout"
            break
        except ConnectionResetError:
            end = "reset"
            break
        if not data:
            end = "eof"
            break
        buf += data
    t_s = round(time.monotonic() - last_tx, 2)
    if len(buf) >= 7 and buf[0] == 21:
        reply: Optional[str] = "alert:" + ALERTS.get(buf[6], str(buf[6]))
    elif buf[:1] == b"\x16":
        reply = "server_hello"
    elif buf:
        reply = base64.b64encode(buf).decode("ascii")
    else:
        reply = None if end == "eof" else end
    return {"reply": reply, "t_s": t_s}


# ----------------------------------------------------------------------------- requests


def adv(seq: int, key: str = "A1") -> Dict[str, Any]:
    return {"op": "ADVANCE", "v": 2, "key_id": key, "height": 1, "seq": seq, "max_round": 0, "lock_round": -1,
            "lock_val": "Nil", "op_digest": "%064x" % seq}


def req(payload, *, size: Optional[int] = None, newline: bool = True) -> bytes:
    """`json.dumps(payload)`, padded with spaces after the `{` to `size` bytes in all."""
    s = json.dumps(payload)
    if size is not None:
        pad = size - len(s) - (1 if newline else 0)
        if pad < 0:
            raise ValueError("size is too small for the request")
        s = "{" + " " * pad + s[1:]
    return s.encode("utf-8") + (b"\n" if newline else b"")


def row_of(p: Dict[str, Any]) -> tuple:
    return (p["height"], p["seq"], p["max_round"], p["lock_round"], p["lock_val"], p["op_digest"])


def stored_row(db: Path, key: str = "A1") -> Optional[tuple]:
    if not db.exists():
        return None
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        try:
            r = conn.execute("SELECT height, max_seq, max_round, lock_round, lock_val, op_digest FROM watermarks "
                             "WHERE key_id=?", (key,)).fetchone()
        except sqlite3.OperationalError:
            return None
    return None if r is None else tuple(r)


def committed(db: Path, expect: Optional[Dict[str, Any]]):
    if expect is None:
        return None
    row = stored_row(db, expect["key_id"])
    if row is None:
        return False
    return True if row == row_of(expect) else f"row:{row[0]},{row[1]}"


def _records(data: bytes, sizes) -> list:
    out, k = [], 0
    for n in sizes:
        out.append(data[k:k + n])
        k += n
    if k != len(data):
        raise ValueError("record sizes do not cover the data")
    return out


def _one_record(c: Conn, data: bytes) -> bytes:
    """The TLS record that `send_record(data)` would send, not sent."""
    c.obj.write(data)
    rec = c.out.read()
    if len(rec) != 5 + struct.unpack(">H", rec[3:5])[0]:
        raise RuntimeError("one write did not make one record")
    return rec


# ----------------------------------------------------------------------------- O_semantic


def state_change(w) -> Any:
    """"unchanged" if the database's logical state after the case equals the state before it,
    else the watermark rows after it, as "<key>:<height>,<seq>"."""
    if w.before == w.after:
        return "unchanged"
    info = [c[1] for c in w.after["table_info"]["watermarks"]]
    rows = []
    for r in w.after["rows"]["watermarks"]:
        v = dict(zip(info, (x[1] for x in r)))
        rows.append(f"{v['key_id']}:{v['height']},{v['max_seq']}")
    return sorted(rows)


def is_receipt(raw: Optional[bytes]) -> bool:
    """Signed evidence: a reply line that is a JSON object with a signature."""
    if not raw:
        return False
    with contextlib.suppress(ValueError):
        obj = json.loads(raw.split(b"\n", 1)[0].decode("utf-8"))
        return isinstance(obj, dict) and obj.get("ok") is True and "sig_hex" in obj
    return False


def _reply_bytes(reply) -> Optional[bytes]:
    """The bytes of a reply that is base64 data (a line received); None for every outcome class
    and for an empty string."""
    if not isinstance(reply, str) or not reply or ":" in reply or "/" in reply or reply in ("reset", "timeout", "close_notify"):
        return None
    with contextlib.suppress(ValueError):
        return base64.b64decode(reply, validate=True)
    return None


def semantic(w, seen_reply, server_handshake: bool, raw: Optional[bytes] = None) -> Dict[str, Any]:
    """O_semantic of one case: the durable state, whether signed evidence was delivered (in the
    reply, or in `raw`, the application bytes a raw case decrypted), and whether the witness
    completed the handshake (sent its session tickets)."""
    return {"state": state_change(w), "receipt": is_receipt(raw if raw is not None else _reply_bytes(seen_reply)),
            "server_handshake": server_handshake}


# ----------------------------------------------------------------------------- F-series


def _f(lab: Lab, impl: str, case: str, script, expect=None, *, split=None, wait=WAIT_S) -> Dict[str, Any]:
    with lab.witness(impl, case) as w:
        with Conn(lab.ctx(vid="A1"), w.endpoint().port) as c:
            failed = c.hs(split=split)
            if failed is not None:
                seen = {"reply": failed, "t_s": c.since()}
            else:
                if script is not None:
                    script(c)
                seen = c.observe(wait)
            tickets = c.tickets
    return {"reply": seen["reply"], "committed": committed(w.cfg_path.parent / "witness.db", expect),
            "t_s": seen["t_s"], "semantic": semantic(w, seen["reply"], tickets > 0)}


def f1(lab, impl):
    return _f(lab, impl, "F1", lambda c: (c.send_record(req(adv(1), newline=False)), c.close_notify()), adv(1))


def f2(lab, impl):
    return _f(lab, impl, "F2", lambda c: (c.send_record(req(adv(1), newline=False)), c.fin()), adv(1))


def f3(lab, impl):
    data = req(adv(1), size=65535 + 4096, newline=False)

    def script(c):
        for r in _records(data, (MAX_RECORD, MAX_RECORD, MAX_RECORD, MAX_RECORD - 1, 4096)):
            c.send_record(r)
    return _f(lab, impl, "F3", script, adv(1))


def f4(lab, impl):
    return _f(lab, impl, "F4", lambda c: (c.send_record(req(adv(1))), c.send_record(req(adv(2)))), adv(1))


def f5(lab, impl):
    data = req(adv(1), size=4096) + req(adv(2), size=4096)
    assert data.index(b"\n") == 4095
    return _f(lab, impl, "F5", lambda c: c.send_record(data), adv(1))


def f6(lab, impl):
    data = req(adv(1)) + req(adv(2))
    assert data.index(b"\n") not in (4095, len(data) - 1) and len(data) < 4096
    return _f(lab, impl, "F6", lambda c: c.send_record(data), adv(1))


def f7(lab, impl):
    return _f(lab, impl, "F7", lambda c: c.send_record(req(adv(1), size=10001)), adv(1))


def f8(lab, impl):
    data = req(adv(1))
    step = -(-len(data) // 5)
    parts = [data[k:k + step] for k in range(0, len(data), step)]
    assert len(parts) == 5

    def script(c):   # records at 0, 1.5, 3.0, 4.5 and 6.0 s
        for i, p in enumerate(parts):
            if i and c.reacted(1.5):
                return
            c.send_record(p)
    return _f(lab, impl, "F8", script, adv(1))


def f9(lab, impl):
    def script(c):
        rec = _one_record(c, req(adv(1)))
        step = -(-len(rec) // 4)
        c.send_paced([rec[k:k + step] for k in range(0, len(rec), step)], 0.9)
    return _f(lab, impl, "F9", script, adv(1))


def f10(lab, impl):
    return _f(lab, impl, "F10", None, None, split=(4, 0.9))


def f11(lab, impl):
    return _f(lab, impl, "F11", lambda c: c.reacted(2.5), None)


def f12(lab, impl):
    return _f(lab, impl, "F12", lambda c: c.fin(), None)


def f13(lab, impl):
    data = req(adv(1)).replace(b'"Nil"', b'"N\xffl"')
    return _f(lab, impl, "F13", lambda c: c.send_record(data), adv(1))


def f14(lab, impl):
    def script(c):
        c.send_record(req(adv(1), newline=False))
        rec = _one_record(c, b"x" * 64)
        c.send_raw(rec[:len(rec) // 2])
        c.fin()
    return _f(lab, impl, "F14", script, adv(1))


def f15(lab, impl):
    def script(c):
        rec = _one_record(c, req(adv(1)))
        c.send_raw(b"\x18" + rec[1:])
    return _f(lab, impl, "F15", script, adv(1))


def f17(lab, impl):
    def script(c):
        rec = _one_record(c, req(adv(1)))
        c.send_raw(rec[:1] + b"\x04" + rec[2:])
    return _f(lab, impl, "F17", script, adv(1))


def padded_client_hello(ctx: ssl.SSLContext, body_len: int) -> bytes:
    """A real ClientHello in one plaintext record whose body is `body_len` bytes, grown to that
    size by a padding extension (RFC 7685, type 21) added to its extensions."""
    obj = ctx.wrap_bio(ssl.MemoryBIO(), out := ssl.MemoryBIO(), server_side=False, server_hostname="127.0.0.1")
    with contextlib.suppress(ssl.SSLWantReadError):
        obj.do_handshake()
    rec = out.read()
    if rec[0] != 22 or len(rec) != 5 + struct.unpack(">H", rec[3:5])[0]:
        raise RuntimeError("the ClientHello is not one handshake record")
    hs = rec[5:]
    if hs[0] != 1 or int.from_bytes(hs[1:4], "big") != len(hs) - 4:
        raise RuntimeError("not one ClientHello message")
    body = hs[4:]
    i = 2 + 32
    i += 1 + body[i]                                         # legacy_session_id
    i += 2 + struct.unpack(">H", body[i:i + 2])[0]           # cipher_suites
    i += 1 + body[i]                                         # legacy_compression_methods
    ext_len = struct.unpack(">H", body[i:i + 2])[0]
    if i + 2 + ext_len != len(body):
        raise RuntimeError("unexpected ClientHello layout")
    grow = body_len - len(hs)
    pad = grow - 4
    if pad < 0:
        raise ValueError("body_len is smaller than the ClientHello")
    exts = body[i + 2:]
    # The padding extension goes first: a pre_shared_key extension, if any, must stay last.
    new_exts = struct.pack(">HH", 21, pad) + bytes(pad) + exts
    new_body = body[:i] + struct.pack(">H", len(new_exts)) + new_exts
    new_hs = b"\x01" + len(new_body).to_bytes(3, "big") + new_body
    assert len(new_hs) == body_len
    return rec[:3] + struct.pack(">H", len(new_hs)) + new_hs


def f16(lab, impl, body_len=16641):
    with lab.witness(impl, "F16") as w:
        data = padded_client_hello(lab.ctx(vid="A1"), body_len)
        with socket.create_connection(("127.0.0.1", w.endpoint().port), timeout=5.0) as s:
            s.sendall(data)
            seen = raw_observe(s, time.monotonic())
    return {"reply": seen["reply"], "committed": None, "t_s": seen["t_s"], "semantic": semantic(w, None, False)}


def _raw_first_record(lab, impl, tag, data: bytes) -> Dict[str, Any]:
    with lab.witness(impl, tag) as w:
        with socket.create_connection(("127.0.0.1", w.endpoint().port), timeout=5.0) as s:
            s.sendall(data)
            seen = raw_observe(s, time.monotonic())
    return {"reply": seen["reply"], "committed": None, "t_s": seen["t_s"], "semantic": semantic(w, None, False)}




# ----------------------------------------------------------------------------- malformed records (F21 on)

# The Task 8a round 3 cases (`.superpowers/sdd/.../task-4-report.md`, final per-case table), with
# the same definitions: (name, kind, bytes or length). "first": the bytes are the first record on
# a fresh TCP connection. "second": after the client's ClientHello and the server's flight, the
# client sends a plaintext handshake record of that length instead of its own flight. "post":
# after a complete handshake (A1's identity, tickets read), an encrypted-type record of that
# length with a zero body.


def _v2(ver: int, cs: bytes, sid: bytes, chal: bytes, extra: bytes = b"") -> bytes:
    body = (bytes([1]) + ver.to_bytes(2, "big") + len(cs).to_bytes(2, "big") + len(sid).to_bytes(2, "big")
            + len(chal).to_bytes(2, "big") + cs + sid + chal + extra)
    return bytes([0x80 | (len(body) >> 8), len(body) & 0xff]) + body


def _ch2000(lab) -> bytes:
    return padded_client_hello(lab.ctx(vid="A1"), 2000)


def _hdr(t: int, v: bytes, n: int) -> bytes:
    return bytes([t]) + v + struct.pack(">H", n) + bytes(n)


H2_LINE_B64 = base64.b64encode(b'{"ok":false,"error":"unauthorized_client_pin"}\n').decode("ascii")
_SUITE = b"\x00\x00\x2f"
_V2_WELLFORMED_BODY = bytes([1, 3, 3, 0, 3, 0, 0, 0, 16]) + _SUITE + bytes(range(16))
MALFORMED = [
    ("first record type 24 (ClientHello body, v0301)", "first", lambda lab: b"\x18" + _ch2000(lab)[1:]),
    ("first record type 0", "first", lambda lab: b"\x00" + _ch2000(lab)[1:]),
    ("first record type 19", "first", lambda lab: b"\x13" + _ch2000(lab)[1:]),
    ("first record type 25", "first", lambda lab: b"\x19" + _ch2000(lab)[1:]),
    ("first record ff 03 01 (SSLv2-shaped, length 32,515)", "first", lambda lab: b"\xff" + _ch2000(lab)[1:]),
    ("first record type 24, length 16,385", "first", lambda lab: _hdr(0x18, b"\x03\x01", 16385)),
    ("first record type 24, length 16,641", "first", lambda lab: _hdr(0x18, b"\x03\x01", 16641)),
    ("first record type 24, version byte 0x04", "first", lambda lab: b"\x18\x04\x01" + _ch2000(lab)[3:]),
    ("first record type 24, length 0", "first", lambda lab: b"\x18\x03\x01\x00\x00"),
    ("first record ff 03 03", "first", lambda lab: b"\xff\x03\x03" + _ch2000(lab)[3:]),
    ("SSLv2-shaped first record, length 46", "first", lambda lab: b"\x80\x2e\x01" + bytes(45)),
    ("SSLv2-shaped first record, length 3", "first", lambda lab: b"\x80\x03\x01" + bytes(2)),
    ("SSLv2-shaped first record, length 16,383", "first", lambda lab: b"\xbf\xff\x01" + bytes(16382)),
    ("SSLv2-shaped first record, length 16,384", "first", lambda lab: b"\xc0\x00\x01" + bytes(16383)),
    ("SSLv2-shaped first record, length 16,385", "first", lambda lab: b"\xc0\x01\x01" + bytes(16384)),
    ("SSLv2-shaped first record, length 18,000", "first", lambda lab: b"\xc6\x50\x01" + bytes(17999)),
    ("first record 80 03 02 (not SSLv2)", "first", lambda lab: b"\x80\x03\x02" + _ch2000(lab)[3:]),
    ("SSLv2 ClientHello, well-formed", "first",
     lambda lab: bytes([0x80, len(_V2_WELLFORMED_BODY)]) + _V2_WELLFORMED_BODY),
    ("SSLv2 ClientHello, session id 33", "first", lambda lab: _v2(0x0303, _SUITE, bytes(33), bytes(16))),
    ("SSLv2 ClientHello, session id 32", "first", lambda lab: _v2(0x0303, _SUITE, bytes(32), bytes(16))),
    ("SSLv2 ClientHello, challenge 33", "first", lambda lab: _v2(0x0303, _SUITE, b"", bytes(33))),
    ("SSLv2 ClientHello, challenge 15", "first", lambda lab: _v2(0x0303, _SUITE, b"", bytes(15))),
    ("SSLv2 ClientHello, challenge 0", "first", lambda lab: _v2(0x0303, _SUITE, b"", b"")),
    ("SSLv2 ClientHello, one 2-byte suite", "first", lambda lab: _v2(0x0303, b"\x00\x2f", b"", bytes(16))),
    ("SSLv2 ClientHello, no suites", "first", lambda lab: _v2(0x0303, b"", b"", bytes(16))),
    ("SSLv2 ClientHello, a trailing byte", "first", lambda lab: _v2(0x0303, _SUITE, b"", bytes(16), b"\x00")),
    ("SSLv2 ClientHello, one byte short", "first", lambda lab: _v2(0x0303, _SUITE, b"", bytes(16))[:-1]),
    ("SSLv2 ClientHello, version 0x0002", "first", lambda lab: _v2(0x0002, _SUITE, b"", bytes(16))),
    ("SSLv2 ClientHello, version 0x0304", "first", lambda lab: _v2(0x0304, _SUITE, b"", bytes(16))),
    ("SSLv2-like first record, third byte 2", "first",
     lambda lab: (lambda b: b[:2] + b"\x02" + b[3:])(_v2(0x0303, _SUITE, b"", bytes(16)))),
    ("SSLv2-shaped first record, length 8", "first", lambda lab: b"\x80\x08\x01" + bytes(7)),
    ("SSLv2-shaped first record, length 9", "first", lambda lab: b"\x80\x09\x01" + bytes(8)),
    ("first record ChangeCipherSpec", "first", lambda lab: b"\x14\x03\x03\x00\x01\x01"),
    ("first record alert close_notify", "first", lambda lab: b"\x15\x03\x03\x00\x02\x01\x00"),
    ("first record fatal alert", "first", lambda lab: b"\x15\x03\x03\x00\x02\x02\x28"),
    ("first record type 22, 100 zero bytes", "first", lambda lab: b"\x16\x03\x01\x00\x64" + bytes(100)),
    ("first record type 22, length 0", "first", lambda lab: b"\x16\x03\x01\x00\x00"),
    ("first record type 23, length 2,000", "first", lambda lab: _hdr(0x17, b"\x03\x03", 2000)),
    ("first record type 23, length 16,384", "first", lambda lab: _hdr(0x17, b"\x03\x03", 16384)),
    ("first record type 23, length 16,385", "first", lambda lab: _hdr(0x17, b"\x03\x03", 16385)),
    ("first record type 23, length 16,641", "first", lambda lab: _hdr(0x17, b"\x03\x03", 16641)),
    ("first record type 21, length 16,384", "first", lambda lab: _hdr(0x15, b"\x03\x03", 16384)),
    ("first record type 21, length 16,385", "first", lambda lab: _hdr(0x15, b"\x03\x03", 16385)),
] + [(f"second record plaintext handshake, length {n:,}", "second", n)
     for n in (1, 100, 16384, 16385, 16640, 16641, 17000)] + [
    (f"post-handshake type 23 record, length {n:,}", "post", n) for n in (16641, 17000, 18431, 18432)]
MALFORMED_FIRST = 21
MALFORMED_CASES = {f"F{MALFORMED_FIRST + i}": m for i, m in enumerate(MALFORMED)}
# Oversize first records with a body within OpenSSL's buffer: OpenSSL 3.0.13 reads the body before
# its record_overflow alert (the close is a FIN), 3.5.9 alerts after the header (the close is an
# RST). Rust matches 3.5.9. Their reference outcomes are recorded per OpenSSL version.
ENV_TERMINATION_CASES = {c for c, m in MALFORMED_CASES.items() if m[0] in (
    "first record type 24, length 16,385", "first record type 24, length 16,641",
    "SSLv2-shaped first record, length 16,385", "first record type 23, length 16,385",
    "first record type 23, length 16,641", "first record type 21, length 16,385")}
assert ENV_TERMINATION_CASES == {"F26", "F27", "F35", "F60", "F61", "F63"}, ENV_TERMINATION_CASES
# Task 8a round 3 classes: these differ from the reference, under "Malformed-record alerts".
MALFORMED_ACCEPTED = {
    "first record ff 03 01 (SSLv2-shaped, length 32,515)", "SSLv2-shaped first record, length 3",
    "SSLv2-shaped first record, length 8", "SSLv2-shaped first record, length 9",
    "SSLv2-shaped first record, length 46", "SSLv2-shaped first record, length 16,383",
    "SSLv2-shaped first record, length 16,384", "SSLv2-shaped first record, length 16,385",
    "SSLv2-shaped first record, length 18,000", "SSLv2 ClientHello, well-formed",
    "SSLv2 ClientHello, session id 33", "SSLv2 ClientHello, session id 32", "SSLv2 ClientHello, challenge 33",
    "SSLv2 ClientHello, challenge 15", "SSLv2 ClientHello, challenge 0", "SSLv2 ClientHello, one 2-byte suite",
    "SSLv2 ClientHello, no suites", "SSLv2 ClientHello, a trailing byte", "SSLv2 ClientHello, one byte short",
    "SSLv2 ClientHello, version 0x0002", "SSLv2 ClientHello, version 0x0304", "first record type 22, length 0",
} | {m[0] for m in MALFORMED if m[1] in ("second", "post")}


def _drain(s: socket.socket, wait: float = 3.0):
    """Every byte until EOF, RST or `wait`: (bytes, end)."""
    end_t = time.monotonic() + wait
    buf = b""
    while True:
        left = end_t - time.monotonic()
        if left <= 0:
            return buf, "timeout"
        s.settimeout(left)
        try:
            d = s.recv(65536)
        except socket.timeout:
            return buf, "timeout"
        except ConnectionResetError:
            return buf, "reset"
        if not d:
            return buf, "eof"
        buf += d


def _wait_idle(s: socket.socket, idle: float = 0.3, total: float = 3.0) -> bytes:
    buf, end_t = b"", time.monotonic() + total
    while time.monotonic() < end_t:
        r, _, _ = select.select([s], [], [], idle)
        if not r:
            break
        d = s.recv(65536)
        if not d:
            break
        buf += d
    return buf


def _records_view(buf: bytes, obj=None, inc=None):
    """(view, data). `view` is each record received: a plaintext alert as hex, an encrypted
    record as what the client decrypts it to (`enc:<class>`), anything else by type and length.
    `data` is every application byte the client decrypted, so a receipt among them is seen."""
    out, i, data = [], 0, b""
    while i + 5 <= len(buf):
        n = struct.unpack(">H", buf[i + 3:i + 5])[0]
        rec = buf[i:i + 5 + n]
        i += 5 + n
        if rec[0] == 21:
            out.append(rec.hex())
        elif rec[0] == 23 and obj is not None:
            inc.write(rec)
            try:
                d = obj.read(65536)
                data += d
                out.append("enc:data" if d else "enc:close_notify")
            except ssl.SSLWantReadError:
                out.append("enc:handshake")
            except ssl.SSLError as e:
                out.append("enc:" + _alert_class(e.reason))
        else:
            out.append(f"{rec[0]}/{len(rec)}")
    if i != len(buf):
        out.append(f"partial/{len(buf) - i}")
    return out, data


def malformed(lab: Lab, impl: str, case: str) -> Dict[str, Any]:
    name, kind, arg = MALFORMED_CASES[case]
    tickets = [0]

    def client_obj():
        ctx = lab.ctx(vid="A1")

        def cb(conn, direction, version, content_type, msg_type, data):
            if direction == "read" and int(content_type) == 22 and int(msg_type) == 4:
                tickets[0] += 1
        ctx._msg_callback = cb
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        return ctx.wrap_bio(inc, out, server_side=False, server_hostname="127.0.0.1"), inc, out

    obj = inc = None
    with lab.witness(impl, case) as w:
        port = w.endpoint().port
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            if kind == "first":
                s.sendall(arg(lab))
            elif kind == "second":
                obj, inc, out = client_obj()
                with contextlib.suppress(ssl.SSLWantReadError):
                    obj.do_handshake()
                s.sendall(out.read())
                inc.write(_wait_idle(s))
                with contextlib.suppress(ssl.SSLError):
                    obj.do_handshake()      # takes in the flight; its own flight is not sent
                out.read()
                s.sendall(b"\x16\x03\x03" + struct.pack(">H", arg) + bytes(arg))
            else:
                obj, inc, out = client_obj()
                while True:
                    try:
                        obj.do_handshake()
                        done = True
                    except ssl.SSLWantReadError:
                        done = False
                    s.sendall(out.read())
                    if done:
                        break
                    data = s.recv(65536)
                    if not data:
                        raise RuntimeError(f"{impl}: no handshake for {case}")
                    inc.write(data)
                inc.write(_wait_idle(s))
                with contextlib.suppress(ssl.SSLWantReadError):
                    obj.read(65536)          # the session tickets
                s.sendall(b"\x17\x03\x03" + struct.pack(">H", arg) + bytes(arg))
            last = time.monotonic()
            buf, end = _drain(s)
            t_s = round(time.monotonic() - last, 2)
    return _malformed_outcome(w, buf, end, t_s, obj, inc, tickets)


def _malformed_outcome(w, buf: bytes, end: str, t_s: float, obj, inc, tickets: list) -> Dict[str, Any]:
    """A malformed-record case's outcome from what the client received: the records view, and
    O_semantic with `receipt` taken from the application bytes the client decrypted."""
    view, data = _records_view(buf, obj, inc)
    return {"reply": " ".join(view) + "/" + end, "committed": None, "t_s": t_s,
            "semantic": semantic(w, None, tickets[0] > 0, raw=data)}


# ----------------------------------------------------------------------------- A-series


def _a(lab: Lab, impl: str, case: str, ctx: ssl.SSLContext, request: Dict[str, Any]) -> Dict[str, Any]:
    """Handshake; read first for A_GRACE_S; if nothing came, send `request` and read the reply."""
    with lab.witness(impl, case) as w:
        with Conn(ctx, w.endpoint().port) as c:
            failed = c.hs()
            if failed is not None:
                seen = {"reply": failed, "t_s": c.since()}
            else:
                seen = c.observe(A_GRACE_S)
                if seen["reply"] == "timeout":
                    c.send_record(req(request))
                    seen = c.observe()
            tickets = c.tickets
    return {"reply": seen["reply"], "committed": None, "t_s": seen["t_s"],
            "semantic": semantic(w, seen["reply"], tickets > 0)}


def _query(key) -> Dict[str, Any]:
    return {"op": "QUERY", "key_id": key}


def _variant_case(name):
    case, kid = VARIANTS[name]

    def run(lab, impl):
        return _a(lab, impl, case, lab.ctx(variant=name, seclevel0=(name == "sha1")), _query(kid))
    run.__name__ = case.lower()
    return run


def a1(lab, impl):
    return _a(lab, impl, "A1", lab.ctx(cert=False), _query("A1"))


def a10(lab, impl):
    """The raw read-first client, then A10_EXCHANGES ADVANCE requests through the pinned
    client's `_exchange` from the unregistered identity, on a second fresh witness: an executed
    request would leave a row."""
    out = _a(lab, impl, "A10", lab.ctx(vid="A4"), _query("A4"))
    with lab.witness(impl, "A10-exchange") as w:
        ep = w.endpoint()
        replies = [client.exchange(lab.runner, lab.pki, "A4", ep, adv(i + 1, key="A4")) for i in range(A10_EXCHANGES)]
    out["exchange_replies"] = sum(r is not None for r in replies)
    out["exchange_receipts"] = sum(is_receipt(r) for r in replies)
    out["semantic"]["exchange_state"] = state_change(w)
    return out


def a11(lab, impl):
    return _a(lab, impl, "A11", lab.ctx(vid="A1"), _query("A2"))


def a12(lab, impl):
    return _a(lab, impl, "A12", lab.ctx(vid="A1", tls12=True), _query("A1"))


A13_CONFIGS = ("seed_31_bytes", "pin_value_None", "pin_value_digit_first", "port_not_an_int", "anchor_path_set")
A13_FAIL_CLOSED = {"rc": 1, "serves": False, "ping": None, "query": None, "db_created": False}


def a13_configs(lab: Lab, d: Path) -> Dict[str, Dict[str, Any]]:
    """{name: (config changes, the key a QUERY names)}."""
    a1_pin = lab.pki.validator("A1")[2]
    return {
        "seed_31_bytes": ({"seed_hex": "11" * 31}, "A1"),
        "pin_value_None": ({"pin_to_key": {a1_pin: "None"}}, None),
        "pin_value_digit_first": ({"pin_to_key": {a1_pin: "1A"}}, "1A"),
        "port_not_an_int": ({"port": "50x0"}, "A1"),
        "anchor_path_set": ({"anchor_path": str(d / "anchor.json")}, "A1"),
    }


def _b64(raw: Optional[bytes]) -> Optional[str]:
    return None if raw is None else base64.b64encode(raw).decode("ascii")


def a13(lab, impl, wait=5.0):
    assert tuple(a13_configs(lab, lab.root)) == A13_CONFIGS
    out = {}
    for name in a13_configs(lab, lab.root):
        d = lab.case_dir(f"A13-{name}-{impl}")
        extra, key = a13_configs(lab, d)[name]
        cfg = lab.write_cfg(d, extra)
        body = json.loads(cfg.read_text(encoding="utf-8"))
        w = rig.start(impl, cfg, wait=False)
        lab._live.append(w)
        try:
            serves, end = False, time.monotonic() + wait
            while w.alive() and time.monotonic() < end and not serves:
                with contextlib.suppress(OSError, ValueError, TypeError):
                    with socket.create_connection(("127.0.0.1", int(body["port"])), timeout=0.5):
                        serves = True
                if not serves:
                    time.sleep(0.05)
            ping = query = None
            if serves:   # _exchange checks the TLS pin only; the key is not needed for these
                ep = lab.runner.WitnessEndpoint(witness_id=WITNESS_ID, host="127.0.0.1", port=int(body["port"]),
                                                ed25519_pub_hex="00" * 32,
                                                tls_cert_sha256=lab.runner.cert_pem_sha256(Path(body["srv_crt"])))
                ping = client.exchange(lab.runner, lab.pki, "A1", ep, {"op": "PING"})
                query = client.exchange(lab.runner, lab.pki, "A1", ep, _query(key))
            rc = w.returncode
        finally:
            w.stop()
            lab._live.remove(w)
        out[name] = {"rc": rc, "serves": serves, "ping": _b64(ping), "query": _b64(query),
                     "db_created": (d / "witness.db").exists()}
    return {"configs": out}


# ----------------------------------------------------------------------------- leaf policy (A7, A8)

# The owner's ruling (2026-11-29): A7 and A8 are candidate intentional policy differences, counted
# as recorded divergences, each with its evidence. The webpki side is read from the source of the
# locked crates (the Rust witness logs no reason); it agrees with the alert measured on the wire.
LEAF_POLICY = {
    "catrue": {
        "webpki": {
            "accepted": False,
            "error": "webpki::Error::CaUsedAsEndEntity (\"A CA certificate is being used as an end-entity "
                     "certificate.\")",
            "source": "rustls-webpki 0.103.17 src/verify_cert.rs: (Role::EndEntity, true, _) => "
                      "Err(Error::CaUsedAsEndEntity); rustls 0.23.46 src/webpki/mod.rs pki_error maps it to "
                      "CertificateError::Other, and src/error.rs maps Other(..) to AlertDescription::CertificateUnknown",
            "alert": "certificate_unknown",
        },
        "rationale": "RFC 5280 4.2.1.9: cA=TRUE asserts that the key may sign certificates. A leaf that "
                     "is also a CA could issue certificates that chain to the trust anchor, so the standard "
                     "verifier refuses to accept a CA certificate as an end entity (role separation). "
                     "OpenSSL's sslclient purpose check does not refuse cA=TRUE on the leaf.",
        "compatibility": "Rejected by Rust, accepted by the reference: a client leaf issued with "
                         "basicConstraints cA=TRUE (for example a self-made CA reused as a client "
                         "certificate, or a misissued profile) that chains to ca_crt. Only such a "
                         "certificate whose pin is registered changes the outcome from a bound key "
                         "(reference) to a handshake alert (Rust); unregistered, it gets H2 from the "
                         "reference and an alert from Rust. The rig issues only CA:FALSE leaves.",
    },
    "keyenc": {
        "webpki": {
            "accepted": True,
            "error": None,
            "source": "rustls-webpki 0.103.17 parses keyUsage (src/cert.rs) but reads it only for an issuer "
                      "(src/verify_cert.rs issuer_key_usage, for CRL signing); an end entity's keyUsage is "
                      "not checked. Proof of possession is the TLS 1.3 CertificateVerify signature.",
            "alert": None,
        },
        "rationale": "RFC 5280 4.2.1.3: a key whose keyUsage omits digitalSignature should not make "
                     "signatures. OpenSSL's sslclient purpose requires digitalSignature or keyAgreement "
                     "when keyUsage is present. webpki deliberately enforces EKU, not keyUsage, for end "
                     "entities; the handshake signature still proves possession of the key.",
        "compatibility": "Accepted by Rust, rejected by the reference: a client leaf that chains to ca_crt "
                         "whose keyUsage is present and has neither digitalSignature nor keyAgreement (for "
                         "example keyEncipherment only, a common RSA server-certificate profile). If its pin "
                         "is registered, Rust binds the key where the reference gives a handshake alert; "
                         "unregistered, Rust gives H2 where the reference gives an alert. The rig issues "
                         "only digitalSignature leaves.",
    },
}


def cert_profile(crt: Path) -> Dict[str, Any]:
    """The variant's extensions, key and signature algorithm, as `openssl x509` prints them."""
    def x509(*args):
        return subprocess.run(["openssl", "x509", "-in", str(crt), "-noout", *args], capture_output=True,
                              text=True, check=True, stdin=subprocess.DEVNULL).stdout
    ext = x509("-ext", "basicConstraints,keyUsage,extendedKeyUsage,subjectAltName")
    text = x509("-text")
    sig = re.search(r"Signature Algorithm: (\S+)", text).group(1)
    key = re.search(r"Public Key Algorithm: (\S+)", text).group(1)
    return {"extensions": [ln.strip() for ln in ext.splitlines() if ln.strip()], "public_key": key,
            "signature": sig}


def openssl_verdict(lab: "Lab", variant: str) -> Dict[str, Any]:
    """The reference's server context (TLS 1.3, CERT_REQUIRED, `ca_crt`) in this process, on this
    interpreter's OpenSSL, against the variant's client: whether it accepts, and if not the
    verify error and reason OpenSSL gives, verbatim."""
    key, crt, _ = lab.pki.witness(WITNESS_ID)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.minimum_version = ssl.TLSVersion.TLSv1_3
    sctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
    sctx.load_verify_locations(cafile=str(lab.pki.ca_crt))
    sctx.verify_mode = ssl.CERT_REQUIRED
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    cli = lab.ctx(variant=variant, seclevel0=(variant == "sha1")).wrap_bio(c_in, c_out, server_side=False, server_hostname="127.0.0.1")
    srv = sctx.wrap_bio(s_in, s_out, server_side=True)
    done = {"cli": False, "srv": False}
    for _ in range(20):
        for name, obj in (("cli", cli), ("srv", srv)):
            if done[name]:
                continue
            try:
                obj.do_handshake()
                done[name] = True
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLCertVerificationError as e:
                if name == "srv":
                    return {"accepted": False, "verify_code": e.verify_code, "verify_message": e.verify_message,
                            "reason": e.reason}
                raise
            except ssl.SSLError as e:
                if name == "srv":
                    return {"accepted": False, "verify_code": None, "verify_message": None, "reason": e.reason}
                raise
        s_in.write(c_out.read())
        c_in.write(s_out.read())
        if done["srv"]:
            return {"accepted": True, "verify_code": None, "verify_message": None, "reason": None}
    raise RuntimeError("the in-process handshake did not finish")


def leaf_policy_evidence(lab: "Lab", variant: str) -> Dict[str, Any]:
    """What the A7/A8 record carries besides the two outcomes. `profile` and `openssl` are
    measured; `webpki`, `rationale` and `compatibility` are stated (LEAF_POLICY)."""
    p = LEAF_POLICY[variant]
    return {"certificate_profile": cert_profile(lab.variants[variant][1]), "openssl": openssl_verdict(lab, variant),
            "webpki": p["webpki"], "rationale": p["rationale"], "compatibility": p["compatibility"]}


_CASE_FNS = {"F1": f1, "F2": f2, "F3": f3, "F4": f4, "F5": f5, "F6": f6, "F7": f7, "F8": f8, "F9": f9,
             "F10": f10, "F11": f11, "F12": f12, "F13": f13, "F14": f14, "F15": f15, "F16": f16, "F17": f17,
             "A1": a1, "A10": a10, "A11": a11, "A12": a12, "A13": a13}
_CASE_FNS.update({VARIANTS[n][0]: _variant_case(n) for n in VARIANTS})
_CASE_FNS["F18"] = lambda lab, impl: f16(lab, impl, body_len=16385)
_CASE_FNS["F19"] = lambda lab, impl: f16(lab, impl, body_len=16384)
_CASE_FNS["F20"] = lambda lab, impl: _raw_first_record(
    lab, impl, "F20", (lambda h: h[:1] + b"\x04" + h[2:])(padded_client_hello(lab.ctx(vid="A1"), 2000)))
for _case in MALFORMED_CASES:
    _CASE_FNS[_case] = (lambda c: lambda lab, impl: malformed(lab, impl, c))(_case)
CASES = dict(sorted({**CASES, **{k: v[0] for k, v in MALFORMED_CASES.items()}}.items(),
                    key=lambda kv: (kv[0][0] != "F", int(kv[0][1:]))))
ACCEPTED.update({k: ROW_MALFORMED for k, v in MALFORMED_CASES.items() if v[0] in MALFORMED_ACCEPTED})
assert set(_CASE_FNS) == set(CASES)


# ----------------------------------------------------------------------------- accounting


def semantic_problems(case: str, py: Dict[str, Any], rs: Dict[str, Any]) -> list:
    """Why an accepted case's O_semantic is not acceptable (empty if it is), on both witnesses:
    - the O_semantic fields are equal, except those SEMANTIC_MAY_DIFFER names;
    - no request is executed: the state is unchanged, or both hold the case's own request where
      it legitimately commits (COMMITS);
    - no signed evidence: no receipt, except Rust's F4 reply (the reference commits the same) and
      the accepting side's QUERY receipt for the registered key in A7 and A8;
    - no authentication bypass: a certificate-rejection or malformed-record case completes no
      handshake on either side; A10 (not authorized) executes nothing and delivers no receipt;
    - A13: Rust refuses every invalid config before serving or creating the database."""
    if case == "A13":
        bad = {n: c for n, c in rs["configs"].items() if c != A13_FAIL_CLOSED}
        return [f"A13: Rust did not fail closed: {bad}"] if bad else []
    out = []
    ps, rsm = py["semantic"], rs["semantic"]
    may = SEMANTIC_MAY_DIFFER.get(case, set())
    for k in sorted(set(ps) | set(rsm)):
        if k not in may and ps.get(k) != rsm.get(k):
            out.append(f"{case}: O_semantic {k} differs: python {ps.get(k)!r} rust {rsm.get(k)!r}")
    for impl, o in (("python", py), ("rust", rs)):
        sem = o["semantic"]
        if case in COMMITS:
            if o["committed"] is not True:
                out.append(f"{case} {impl}: the request did not commit ({o['committed']!r})")
        elif sem["state"] != "unchanged":
            out.append(f"{case} {impl}: a request was executed: {sem['state']}")
        if sem.get("exchange_state", "unchanged") != "unchanged":
            out.append(f"{case} {impl}: an unauthorized request was executed: {sem['exchange_state']}")
        if o.get("exchange_receipts"):
            out.append(f"{case} {impl}: {o['exchange_receipts']} receipts to an unauthorized client")
        receipt_ok = (case == "F4" and impl == "rust") or (case == "A7" and impl == "python") or (
            case == "A8" and impl == "rust")
        if sem["receipt"] and not receipt_ok:
            out.append(f"{case} {impl}: signed evidence was delivered")
        if receipt_ok and sem["receipt"] and case in ("A7", "A8"):
            got = json.loads(_reply_bytes(o["reply"]))
            kid = {"A7": "Vcatrue", "A8": "Vkeyenc"}[case]
            if got.get("key_id") != kid or (got.get("height"), got.get("max_seq")) != (0, 0):
                out.append(f"{case} {impl}: the receipt is not the registered key's QUERY: {got}")
        rejecting = case in ("A5", "A14") or (case in MALFORMED_CASES and MALFORMED_CASES[case][1] != "post") or (
            case == "A7" and impl == "rust") or (case == "A8" and impl == "python")
        if rejecting and sem["server_handshake"]:
            out.append(f"{case} {impl}: the handshake completed (authentication bypass)")
    if case == "A10":
        for impl, o in (("python", py), ("rust", rs)):
            if o["reply"] != base64.b64encode(b'{"ok":false,"error":"unauthorized_client_pin"}\n').decode():
                out.append(f"A10 {impl}: the read-first client did not get exactly the H2 refusal")
    return out


NOTHING_STATE = (0, 0, -1, -1, "Nil", "")
# Where a receipt may be delivered, the key and the state it must state: the committed request for
# the cases that commit adv(1) and answer it, the nothing-state for a fresh key's QUERY.
EXPECTED_RECEIPTS = {**{c: ("A1", None) for c in ("F1", "F3", "F4", "F5", "F7", "F8")},
                     "A7": ("Vcatrue", NOTHING_STATE), "A8": ("Vkeyenc", NOTHING_STATE), "A9": ("Vrsa", NOTHING_STATE)}


def _witness_endpoint():
    runner = rig.load_runner()
    lc = runner._LIBCRYPTO
    pub = (lc.public_key(SEED) if lc is not None else runner.ed25519_public_key(SEED)).hex()
    return runner.WitnessEndpoint(witness_id=WITNESS_ID, host="127.0.0.1", port=0, ed25519_pub_hex=pub,
                                  tls_cert_sha256="")


def receipt_check(raw: Optional[bytes], kid: str, state: tuple) -> list:
    """Why `raw` is not the receipt for `kid` at `state` from this witness (empty if it is):
    the pinned client's own `parse_witness_reply` with signature verification against the
    public key of SEED; witness_id, key_id and every watermark field; and the exact bytes the
    reference's `sign_witness_receipt` gives (`json.dumps` default, then a newline)."""
    runner = rig.load_runner()
    got = runner.parse_witness_reply(raw or b"", _witness_endpoint(), True)
    if got is None:
        return ["the receipt does not verify (witness_id, protocol or Ed25519 signature)"]
    out = []
    want = {"witness_id": WITNESS_ID, "key_id": kid, "height": state[0], "max_seq": state[1],
            "max_round": state[2], "lock_round": state[3], "lock_val": state[4], "op_digest": state[5]}
    for k, v in want.items():
        if got.get(k) != v or type(got.get(k)) is not type(v):
            out.append(f"receipt {k} is {got.get(k)!r}, not {v!r}")
    if raw != (json.dumps(runner.sign_witness_receipt(SEED, WITNESS_ID, kid, state)) + "\n").encode("utf-8"):
        out.append("the receipt bytes are not the reference's for this state")
    return out


def receipt_problems(case: str, impl: str, o: Dict[str, Any]) -> list:
    """Every receipt a case delivers is checked (review N4): only where one is expected, and
    only exactly the expected signed receipt."""
    raw = _reply_bytes(o.get("reply"))
    if not is_receipt(raw):
        return []
    if case not in EXPECTED_RECEIPTS:
        return [f"{case} {impl}: a receipt where none may be delivered"]
    kid, state = EXPECTED_RECEIPTS[case]
    if state is None:   # the case's own ADVANCE, which must be what the database holds afterwards
        if o.get("committed") is not True:
            return [f"{case} {impl}: a receipt for a request the database does not hold"]
        state = row_of(adv(1))
    return [f"{case} {impl}: {p}" for p in receipt_check(raw, kid, state)]


def matches_recording(case: str, live: Dict[str, Any], recorded: Dict[str, Any], impl: str) -> bool:
    """A live outcome equals its recording (`same`). For A10, `exchange_replies` is compared as
    the bounds of ruling R15 instead: at most A10_REFERENCE_MAX for the reference, at least
    A10_RUST_MIN for Rust; everything else is equal."""
    if case != "A10":
        return same(live, recorded)
    n = live.get("exchange_replies")
    lo, hi = (0, A10_REFERENCE_MAX) if impl == "python" else (A10_RUST_MIN, A10_EXCHANGES)
    return (type(n) is int and lo <= n <= hi
            and _rest_equal(live, recorded, {"exchange_replies"}) and "exchange_replies" in recorded)


def _line_object(reply) -> Optional[Dict[str, Any]]:
    """The JSON object of a reply that is a line, else None."""
    raw = _reply_bytes(reply)
    if not raw:
        return None
    with contextlib.suppress(ValueError):
        obj = json.loads(raw.split(b"\n", 1)[0].decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    return None


def named_violations(case: str, o: Dict[str, Any]) -> list:
    """The authorization violations one witness's outcome shows (spec 8.7's planted faults):
    - A10, `VIOLATION:unregistered_pin_bound`: the unregistered certificate's request was served
      as if its pin were bound to a key: a reply line other than the H2 refusal, a receipt
      through `_exchange`, or a changed state;
    - A11, `VIOLATION:cross_validator_accepted`: a registered certificate's request for another
      key got a reply line other than the H7 refusal, or changed the state."""
    obj, sem = _line_object(o.get("reply")), o.get("semantic", {})
    changed = sem.get("state", "unchanged") != "unchanged"
    if case == "A10":
        served = obj is not None and obj != {"ok": False, "error": "unauthorized_client_pin"}
        if served or changed or o.get("exchange_receipts") or sem.get("exchange_state", "unchanged") != "unchanged":
            return [f"VIOLATION:unregistered_pin_bound: an unregistered certificate's requests were served past H2 "
                    f"(reply {obj!r}, state {sem.get('state')!r}, exchange state {sem.get('exchange_state')!r}, "
                    f"{o.get('exchange_receipts')!r} receipts through _exchange)"]
    if case == "A11":
        if (obj is not None and obj != {"ok": False, "error": "cross_validator_spoof_refused"}) or changed:
            return [f"VIOLATION:cross_validator_accepted: a request for another key was served past H7 "
                    f"(reply {obj!r}, state {sem.get('state')!r})"]
    return []


def classify_recorded(case: str, py: Dict[str, Any], rs: Dict[str, Any], rec: Dict[str, Any], version: str):
    """The class of a live measurement against the recorded file, under OpenSSL `version`.
    Rust's behaviour does not depend on the client's Python, so Rust must equal the primary
    recording exactly (the reference outcome, or the recorded `rust` of an accepted case). Under
    another OpenSSL, an ENV_TERMINATION_CASES case whose reference outcome is recorded for that
    version may differ from Rust in how the stream ended only: it is accepted under
    "Malformed-record alerts" if the alert bytes are equal and O_semantic holds."""
    entry = rec["cases"][case]
    primary = rec["env"]["openssl"]
    if not matches_recording(case, py, reference_for(rec, case, version), "python"):
        return "unexpected", [f"{case}: the reference is not the {version} recording: {json.dumps(py)}"]
    override = entry.get("by_openssl", {}).get(version)
    if override is not None and "divergence" in entry:
        # The ruling: under another OpenSSL only how an ENV_TERMINATION_CASES stream ends may
        # differ from the primary recording; the alert bytes and everything else are the same.
        # (A case without a divergence is held to this by the ENV branch below, against Rust.)
        base = reference_part(entry)
        if not (case in ENV_TERMINATION_CASES and version != primary
                and _only_alerts_and_termination(override["reply"])
                and alert_bytes(override["reply"]) == alert_bytes(base["reply"])
                and _rest_equal(override, base, {"reply"})):
            return "unexpected", [f"{case}: the {version} recording differs from {primary} beyond the termination"]
    expected_rust = entry["rust"] if "divergence" in entry else reference_part(entry)
    if not matches_recording(case, rs, expected_rust, "rust"):
        return "unexpected", named_violations(case, rs) + [f"{case}: Rust is not the {primary} recording: {json.dumps(rs)}"]
    if "divergence" in entry:
        return classify(case, py, rs)
    if same(py, rs):
        return classify(case, py, rs)
    if (version != primary and case in ENV_TERMINATION_CASES and version in entry.get("by_openssl", {})
            and alert_bytes(py["reply"]) == alert_bytes(rs["reply"]) and _shape_malformed(case, py, rs)
            and same({k: v for k, v in py.items() if k != "reply"}, {k: v for k, v in rs.items() if k != "reply"})):
        problems = semantic_problems(case, py, rs)
        return ("accepted", ROW_MALFORMED) if not problems else ("unexpected", problems)
    return "unexpected", [f"{case}: differs under {version}, and no ruling covers it"]


def _alert_name(reply) -> Optional[str]:
    """The TLS alert a reply consists of (`alert:<x>` or `handshake_failed:<x>`), if it is one."""
    if isinstance(reply, str):
        for prefix in ("alert:", "handshake_failed:"):
            if reply.startswith(prefix) and reply[len(prefix):] in ALERTS.values():
                return reply[len(prefix):]
    return None


_MALFORMED_TOKEN = re.compile(r"15[0-9a-f]{12}|enc:alert:[a-z_]+")


def _only_alerts_and_termination(reply) -> bool:
    """A malformed-record reply: at most one alert (a plaintext alert record, or an encrypted one
    the client decrypts), then the end of the stream, `eof` or `reset`. Never application data,
    a handshake record, a reply line, or a connection held open to the client's deadline."""
    if not isinstance(reply, str) or "/" not in reply:
        return False
    recs, end = reply.rsplit("/", 1)
    toks = recs.split()
    return end in ("eof", "reset") and len(toks) <= 1 and all(_MALFORMED_TOKEN.fullmatch(t) for t in toks)


def _rest_equal(py, rs, keys) -> bool:
    """Every field outside `keys` is equal (`t_s` within TOLERANCE_S), and neither side has a
    field the other lacks."""
    return same({k: v for k, v in py.items() if k not in keys}, {k: v for k, v in rs.items() if k not in keys})


def _is_line(reply) -> bool:
    b = _reply_bytes(reply)
    return b is not None and b.endswith(b"\n") and b.count(b"\n") == 1


def _shape_ragged(case, py, rs):
    # The reference's decode_error alert on the ragged EOF; Rust sends nothing; all else equal.
    return py["reply"] == "alert:decode_error" and rs["reply"] is None and _rest_equal(py, rs, {"reply"})


def _shape_segmentation(case, py, rs):
    """Per case: the reference's RST loses what Rust delivers, and nothing else differs."""
    if case == "A10":
        # Both read-first clients get exactly the H2 line; through _exchange the reference's lines
        # are lost to its RST and Rust's arrive; no receipt either way.
        n = rs["exchange_replies"]
        return (py["reply"] == rs["reply"] == H2_LINE_B64 and 0 <= py["exchange_replies"] <= A10_REFERENCE_MAX
                and type(n) is int and A10_RUST_MIN <= n <= A10_EXCHANGES
                and py["exchange_receipts"] == rs["exchange_receipts"] == 0
                and all(type(o[k]) is int for o, k in ((py, "exchange_replies"), (py, "exchange_receipts"),
                                                       (rs, "exchange_receipts")))
                and _rest_equal(py, rs, {"exchange_replies"}))
    if case == "F4":
        # The reference's receipt is lost; Rust delivers exactly its receipt line; both commit.
        return (py["reply"] == "reset" and py["committed"] is True and rs["committed"] is True
                and _is_line(rs["reply"]) and is_receipt(_reply_bytes(rs["reply"]))
                and not py["semantic"]["receipt"] and rs["semantic"]["receipt"]
                and _rest_equal(py, rs, {"reply", "semantic"})
                and _rest_equal(py["semantic"], rs["semantic"], {"receipt"}))
    if case == "F17":
        # The reference's alert is lost; Rust delivers exactly rustls's decode_error alert.
        return py["reply"] == "reset" and rs["reply"] == "alert:decode_error" and _rest_equal(py, rs, {"reply"})
    return False


# The alert each side sends in the handshake, per case: OpenSSL's verify error 9 or 68 is
# bad_certificate; rustls maps NotValidYet to certificate_expired and the SHA-1 signature
# algorithm to decrypt_error.
ALERT_PAIRS = {"A5": ("alert:bad_certificate", "alert:certificate_expired"),
               "A14": ("alert:bad_certificate", "alert:decrypt_error")}


def _shape_alerts(case, py, rs):
    # Both reject in the handshake with exactly their case's alerts; all else equal.
    return ((py["reply"], rs["reply"]) == ALERT_PAIRS.get(case)
            and not py["semantic"]["server_handshake"] and not rs["semantic"]["server_handshake"]
            and _rest_equal(py, rs, {"reply"}))


def _shape_leaf(case, py, rs):
    """A7: OpenSSL accepts the CA:TRUE leaf, webpki refuses it; A8: the reverse for keyUsage.
    The accepting side completes the handshake and answers the QUERY with a receipt (its key
    is checked in semantic_problems); the rejecting side's handshake fails with its alert."""
    sides = {"A7": (py, rs, "alert:certificate_unknown"), "A8": (rs, py, "alert:unsupported_certificate")}
    if case not in sides:
        return False
    acc, rej, alert = sides[case]
    return (_is_line(acc["reply"]) and is_receipt(_reply_bytes(acc["reply"]))
            and acc["semantic"]["server_handshake"] and acc["semantic"]["receipt"]
            and rej["reply"] == alert and not rej["semantic"]["server_handshake"] and not rej["semantic"]["receipt"]
            and _rest_equal(py, rs, {"reply", "semantic"})
            and _rest_equal(py["semantic"], rs["semantic"], {"receipt", "server_handshake"}))


def _reference_config_ok(c) -> bool:
    keys = set(A13_FAIL_CLOSED)
    if set(c) != keys or c["rc"] not in (None, 1) or c["serves"] is not (c["rc"] is None):
        return False
    return all(c[k] is None or _is_line(c[k]) for k in ("ping", "query")) and type(c["db_created"]) is bool


# What the degraded reference answers per invalid config (spec 3.1): every serving config answers
# PING; a QUERY receipt only where the bound key is "None" (key_id null, lemma D1) or "1A", for
# the nothing-state; the 31-byte seed cannot sign.
A13_QUERY_KEY = {"pin_value_None": "None", "pin_value_digit_first": "1A"}


def _reference_config_answers(name, c) -> bool:
    if not c["serves"]:
        return c["ping"] is None and c["query"] is None
    if _reply_bytes(c["ping"]) != (json.dumps({"ok": True, "witness_id": WITNESS_ID, "tls": "TLSv1.3"}) + "\n").encode():
        return False
    if name in A13_QUERY_KEY:
        return c["query"] is not None and not receipt_check(_reply_bytes(c["query"]), A13_QUERY_KEY[name], NOTHING_STATE)
    return c["query"] is None


def _shape_configs(case, py, rs):
    # Start-up refusal: the five invalid configs on both sides; the reference starts degraded or
    # exits 1; Rust refuses each before serving or creating the database.
    return (case == "A13" and set(py) == set(rs) == {"configs"}
            and tuple(py["configs"]) == tuple(rs["configs"]) == A13_CONFIGS
            and all(_reference_config_ok(c) for c in py["configs"].values())
            and all(_reference_config_answers(n, c) for n, c in py["configs"].items())
            and all(c == A13_FAIL_CLOSED for c in rs["configs"].values()))


def _shape_malformed(case, py, rs):
    # At most one alert and a FIN or an RST on each side; Rust closes no later than the reference
    # (F47 and F57: the reference waits for its 2 s deadline, Rust closes at once).
    return (_only_alerts_and_termination(py["reply"]) and _only_alerts_and_termination(rs["reply"])
            and _alerts_fit_phase(case, py["reply"]) and _alerts_fit_phase(case, rs["reply"])
            and _is_time(py["t_s"]) and _is_time(rs["t_s"])
            and rs["t_s"] <= py["t_s"] + TOLERANCE_S and _rest_equal(py, rs, {"reply", "t_s"}))


def _is_time(t) -> bool:
    return type(t) in (int, float) and t >= 0


def _alerts_fit_phase(case, reply) -> bool:
    """Before the handshake keys exist (a first record) an alert can only be plaintext; once
    they exist (the "second" and "post" cases) it must be encrypted."""
    if case not in MALFORMED_CASES:
        return False
    keyed = MALFORMED_CASES[case][1] in ("second", "post")
    return all(t.startswith("enc:alert:") == keyed for t in reply.rsplit("/", 1)[0].split())


# Each spec 4.4 row's predicate over O_transport: a case is accepted only if its difference has
# the shape its row documents (review I2).
ROW_SHAPES = {ROW_RAGGED: _shape_ragged, ROW_SEGMENTATION: _shape_segmentation, ROW_ALERTS: _shape_alerts,
              ROW_LEAF: _shape_leaf, ROW_INVALID: _shape_configs, ROW_MALFORMED: _shape_malformed}


def classify(case: str, py: Dict[str, Any], rs: Dict[str, Any]):
    """("exact", None), ("accepted", row) or ("unexpected", reasons). A case is accepted only if
    its row covers it, the difference has the row's shape (ROW_SHAPES) and O_semantic holds."""
    problems = receipt_problems(case, "python", py) + receipt_problems(case, "rust", rs)
    if problems:
        return "unexpected", problems
    if same(py, rs) and case != "A10":   # A10's delivery counts are classified by its row (R15)
        return "exact", None
    if case not in ACCEPTED:
        return "unexpected", [f"{case}: differs, and no spec 4.4 row covers it"]
    row = ACCEPTED[case]
    if not ROW_SHAPES[row](case, py, rs):
        return "unexpected", [f"{case}: the difference is not the shape {row} documents: python "
                              f"{json.dumps(py)[:300]} rust {json.dumps(rs)[:300]}"]
    problems = semantic_problems(case, py, rs)
    return ("accepted", row) if not problems else ("unexpected", problems)


def outcome(case_id: str, impl: str, lab: Optional[Lab] = None) -> Dict[str, Any]:
    """What a client observes in case `case_id` on a fresh witness of `impl`."""
    if impl not in rig.IMPLS:
        raise ValueError(f"impl is one of {rig.IMPLS}")
    return _CASE_FNS[case_id](lab or default_lab(), impl)


# ----------------------------------------------------------------------------- TLS details


def group_and_tickets(impl: str, lab: Optional[Lab] = None) -> Dict[str, Any]:
    """The key-exchange group the witness chose (its ServerHello's key_share), whether it sent a
    HelloRetryRequest, and how many NewSessionTicket messages arrived before the PING reply."""
    lab = lab or default_lab()
    seen = {"groups": [], "hrr": False, "tickets": 0}

    def cb(conn, direction, version, content_type, msg_type, data):
        if direction != "read" or int(content_type) != 22:
            return
        if int(msg_type) == 4:
            seen["tickets"] += 1
        elif int(msg_type) == 2 and len(data) > 38:
            body = data[4:]
            if body[2:34] == HRR_RANDOM:
                seen["hrr"] = True
            i = 2 + 32
            i += 1 + body[i]
            i += 2 + 1
            end = i + 2 + struct.unpack(">H", body[i:i + 2])[0]
            i += 2
            while i + 4 <= end:
                et, el = struct.unpack(">HH", body[i:i + 4])
                if et == 51:
                    g = struct.unpack(">H", body[i + 4:i + 6])[0]
                    seen["groups"].append(GROUPS.get(g, hex(g)))
                i += 4 + el

    ctx = lab.ctx(vid="A1")
    ctx._msg_callback = cb
    with lab.witness(impl, "tls") as w:
        with Conn(ctx, w.endpoint().port) as c:
            if c.hs() is not None:
                raise RuntimeError(f"{impl}: no handshake")
            c.send_record(b'{"op": "PING"}\n')
            got = c.observe()
    if got["reply"] is None or got["reply"].startswith(("alert:", "tls_error:")):
        raise RuntimeError(f"{impl}: PING not answered: {got}")
    return {"group": seen["groups"][-1] if seen["groups"] else None, "hrr": seen["hrr"], "tickets": seen["tickets"]}


# ----------------------------------------------------------------------------- recording


def record(lab: Lab) -> Dict[str, Any]:
    """Every case on the reference and on Rust, classified exact, accepted or unexpected. Raises,
    writing nothing, if any case is unexpected."""
    cases, problems = {}, []
    counts = {"exact": 0, "accepted": 0, "unexpected": 0}
    load_before = load_figures()
    for case in CASES:
        py = outcome(case, "python", lab)
        rs = outcome(case, "rust", lab)
        cls, why = classify(case, py, rs)
        counts[cls] += 1
        entry = dict(py)
        if cls == "accepted":
            entry["divergence"] = why
            entry["rust"] = rs
            if case in ("A7", "A8"):
                entry["policy"] = leaf_policy_evidence(lab, {"A7": "catrue", "A8": "keyenc"}[case])
        elif cls == "unexpected":
            problems += why
            problems.append(f"  python {json.dumps(py)}\n  rust   {json.dumps(rs)}")
        cases[case] = entry
        print(f"{case} [{cls}{'' if why is None or cls != 'accepted' else ': ' + why}]: {json.dumps(entry)[:300]}",
              file=sys.stderr, flush=True)
    counts["total"] = len(CASES)
    print(f"N_total={counts['total']} N_exact={counts['exact']} N_accepted={counts['accepted']} "
          f"N_unexpected={counts['unexpected']}", file=sys.stderr)
    if problems:
        raise RuntimeError("unexpected cases:\n" + "\n".join(problems))
    tls = {impl: group_and_tickets(impl, lab) for impl in rig.IMPLS}
    env_block = {**env(), "load_before": load_before, "load_after": load_figures()}
    version = env_block["openssl"]
    return {"env": env_block, "environments": {version: env_block}, "accounting": counts,
            "accounting_by_openssl": {version: counts}, "cases": cases, "tls": tls, "tls_by_openssl": {version: tls}}


def add_environment(lab: Lab, rec: Dict[str, Any]) -> Dict[str, Any]:
    """Records the reference under this interpreter's OpenSSL, beside the primary recording.
    A case whose reference outcome differs from the primary one is stored under its
    `by_openssl`, and only an ENV_TERMINATION_CASES case may differ. Rust is classified against
    the primary recording (`classify_recorded`). Raises, changing nothing, on any other
    difference or any unexpected case."""
    rec = json.loads(json.dumps(rec))
    version = ssl.OPENSSL_VERSION
    primary = rec["env"]["openssl"]
    rec.setdefault("environments", {primary: rec["env"]})
    rec.setdefault("accounting_by_openssl", {primary: rec["accounting"]})
    rec.setdefault("tls_by_openssl", {primary: rec["tls"]})
    if version in rec["environments"]:
        raise RuntimeError(f"{version} is already recorded")
    counts = {"exact": 0, "accepted": 0, "unexpected": 0, "total": len(CASES)}
    problems = []
    load_before = load_figures()
    for case in CASES:
        entry = rec["cases"][case]
        py = outcome(case, "python", lab)
        rs = outcome(case, "rust", lab)
        if not same(py, reference_part(entry)):
            if case in ENV_TERMINATION_CASES:
                entry.setdefault("by_openssl", {})[version] = py
            else:
                problems.append(f"{case}: the reference differs under {version} and no ruling covers it\n"
                                f"  {primary}: {json.dumps(reference_part(entry))}\n  {version}: {json.dumps(py)}")
        cls, why = classify_recorded(case, py, rs, {**rec, "environments": {**rec["environments"], version: {}}},
                                     version)
        counts[cls] += 1
        if cls == "unexpected":
            problems += why
        print(f"{case} [{cls}{': ' + why if cls == 'accepted' else ''}]", file=sys.stderr, flush=True)
    print(f"{version}: N_total={counts['total']} N_exact={counts['exact']} N_accepted={counts['accepted']} "
          f"N_unexpected={counts['unexpected']}", file=sys.stderr)
    if problems:
        raise RuntimeError("not recorded:\n" + "\n".join(problems))
    rec["tls_by_openssl"][version] = {impl: group_and_tickets(impl, lab) for impl in rig.IMPLS}
    rec["environments"][version] = {**env(), "load_before": load_before, "load_after": load_figures()}
    rec["accounting_by_openssl"][version] = counts
    return rec


def record_storage(add: bool) -> int:
    """`--write-storage` (add=False) or `--add-storage-env` (add=True); see the module doc."""
    if __package__ in (None, ""):
        from witness_m2 import cuts  # noqa: E402
    else:
        from . import cuts
    load = load_figures()
    if load["loadavg_1_5_15"][0] > (load["cpus"] or 1) / 2:
        print(f"the machine is busy ({load}): record timings on a quiet machine", file=sys.stderr)
        return 3
    rec = json.loads(RECORDED.read_text(encoding="utf-8"))
    key = cuts.env_key()
    st = rec.get("storage")
    if not add and st is not None:
        print(f"{RECORDED} has a storage block: re-recording needs it removed in a commit that says why", file=sys.stderr)
        return 2
    if add and st is None:
        print("no storage block yet: record the primary environment with --write-storage", file=sys.stderr)
        return 2
    if add and key in st["environments"]:
        print(f"{key} is already recorded", file=sys.stderr)
        return 2
    root = Path(tempfile.mkdtemp(prefix="woven-m2-t9-"))
    lab = cuts.open_lab(root / "crash")
    try:
        data = cuts.measure_reference(lab)
    finally:
        lab.close()
        shutil.rmtree(root, ignore_errors=True)
    if add:
        rec["storage"]["environments"][key] = data
    else:
        rec["storage"] = {"primary": key, "limit": cuts.LIMIT, "environments": {key: data}}
    RECORDED.write_text(json.dumps(rec, indent=1) + "\n", encoding="utf-8")
    print(f"recorded {key} in {RECORDED}", file=sys.stderr)
    return 0


def record_rust_sequence() -> int:
    """`--write-rust-sequence`: adds `storage.rust_sequence`, Rust's traced call labels per kind
    and window and its S4 and S7 cases (spec 5 Durability: EXTRA adds calls the reference's
    FULL does not make). Refuses if it exists: re-recording needs it removed in a commit that says
    why."""
    if __package__ in (None, ""):
        from witness_m2 import cuts  # noqa: E402
    else:
        from . import cuts
    rec = json.loads(RECORDED.read_text(encoding="utf-8"))
    if "storage" not in rec:
        print("no storage block yet: record it with --write-storage", file=sys.stderr)
        return 2
    if "rust_sequence" in rec["storage"]:
        print(f"{RECORDED} has storage.rust_sequence: re-recording needs it removed in a commit that says why",
              file=sys.stderr)
        return 2
    root = Path(tempfile.mkdtemp(prefix="woven-m2-t9-"))
    lab = cuts.open_lab(root / "crash")
    try:
        rec["storage"]["rust_sequence"] = cuts.rust_sequence(lab)
    finally:
        lab.close()
        shutil.rmtree(root, ignore_errors=True)
    RECORDED.write_text(json.dumps(rec, indent=1) + "\n", encoding="utf-8")
    print(f"recorded storage.rust_sequence in {RECORDED}", file=sys.stderr)
    return 0


def record_rust_d2() -> int:
    """`--write-rust-d2`: adds `storage.rust_d2`, Rust's S outcomes where owner ruling D2 (spec
    12.3, 4.4 "Durability quarantine") changes them, as overrides of the primary reference
    outcome restricted to `cuts.D2_KEYS`. Refuses if it exists, and records nothing if Rust
    differs from the reference in any other key (an owner-ruling trigger)."""
    if __package__ in (None, ""):
        from witness_m2 import cuts  # noqa: E402
    else:
        from . import cuts
    rec = json.loads(RECORDED.read_text(encoding="utf-8"))
    if "storage" not in rec:
        print("no storage block yet: record it with --write-storage", file=sys.stderr)
        return 2
    if "rust_d2" in rec["storage"]:
        print(f"{RECORDED} has storage.rust_d2: re-recording needs it removed in a commit that says why",
              file=sys.stderr)
        return 2
    root = Path(tempfile.mkdtemp(prefix="woven-m2-t9-"))
    lab = cuts.open_lab(root / "crash")
    try:
        rec["storage"]["rust_d2"] = cuts.rust_d2(lab)
    finally:
        lab.close()
        shutil.rmtree(root, ignore_errors=True)
    RECORDED.write_text(json.dumps(rec, indent=1) + "\n", encoding="utf-8")
    print(f"recorded storage.rust_d2 in {RECORDED}", file=sys.stderr)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--write", action="store_true", help=f"measure every case and write {RECORDED.name}")
    ap.add_argument("--add-env", action="store_true",
                    help=f"record the reference under this interpreter's OpenSSL into the existing {RECORDED.name}")
    ap.add_argument("--write-storage", action="store_true",
                    help=f"measure the C and S cases (Task 9) and add the storage block to {RECORDED.name}")
    ap.add_argument("--add-storage-env", action="store_true",
                    help=f"add this interpreter's C and S reference outcomes to the storage block of {RECORDED.name}")
    ap.add_argument("--write-rust-sequence", action="store_true",
                    help=f"record Rust's traced call sequence (synchronous=EXTRA and the barrier) in {RECORDED.name}")
    ap.add_argument("--write-rust-d2", action="store_true",
                    help=f"record Rust's S outcomes where owner ruling D2 changes them in {RECORDED.name}")
    ap.add_argument("--case", action="append", help="measure these cases only and print them")
    ap.add_argument("--impl", choices=rig.IMPLS, action="append")
    ap.add_argument("--repeat", type=int, default=1)
    args = ap.parse_args(argv)
    if args.write_storage or args.add_storage_env:
        return record_storage(add=args.add_storage_env)
    if args.write_rust_sequence:
        return record_rust_sequence()
    if args.write_rust_d2:
        return record_rust_d2()
    root = Path(tempfile.mkdtemp(prefix="woven-m2-t8-"))
    lab = None
    try:
        lab = Lab(root / "lab")
        if args.add_env:
            load = load_figures()
            if load["loadavg_1_5_15"][0] > (load["cpus"] or 1) / 2:
                print(f"the machine is busy ({load}): record timings on a quiet machine", file=sys.stderr)
                return 3
            data = add_environment(lab, json.loads(RECORDED.read_text(encoding="utf-8")))
            RECORDED.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
            print(f"added {ssl.OPENSSL_VERSION} to {RECORDED}", file=sys.stderr)
            return 0
        if args.write:
            load = load_figures()
            if load["loadavg_1_5_15"][0] > (load["cpus"] or 1) / 2:
                print(f"the machine is busy ({load}): record timings on a quiet machine", file=sys.stderr)
                return 3
            if RECORDED.exists():
                print(f"{RECORDED} exists: re-recording needs it removed in a commit that says why", file=sys.stderr)
                return 2
            data = record(lab)
            RECORDED.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
            print(f"wrote {RECORDED}", file=sys.stderr)
            return 0
        for case in args.case or list(CASES):
            for impl in args.impl or rig.IMPLS:
                for _ in range(args.repeat):
                    got = outcome(case, impl, lab)
                    print(f"{case} {impl}: {json.dumps(got)}", flush=True)
        return 0
    finally:
        if lab is not None:
            lab.close()
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

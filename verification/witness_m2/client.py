"""Clients for a witness under test (spec 8).

- `exchange`: one request through the pinned runner's own `PinnedMTLSWitnessClient._exchange`,
  unmodified. Its result is the raw reply line, or None for silence.
- `exchange_timed`: `exchange`, with the times ruling R16 (spec 12.6) needs, from
  `time.monotonic_ns()`: `t_send`, taken immediately before the request's first byte is written
  (in the TLS socket's `sendall`, after the handshake), and `t_done`, taken once the reply is
  complete (`_exchange` has returned it), or None for silence.
- `RawTls`: a TLS 1.3 client on `ssl.SSLObject` and two `MemoryBIO`s, so a test decides what goes
  on the wire and when: the ClientHello in pieces, one application-data record per call, raw
  bytes, `close_notify`, a bare FIN, and a read that reports how it ended.
- `exchange_bytes`: exact request bytes over pinned mTLS, one record per 16,384 bytes (what
  `sendall` on an `ssl.SSLSocket` sends), read the way the pinned client reads.

Stdlib only.
"""
import hashlib
import hmac
import socket
import ssl
import threading
import time
from typing import Any, Dict, Optional, Tuple

MAX_RECORD = 16384
_CLIENTS: Dict[Any, Any] = {}


class HarnessError(RuntimeError):
    """The harness could not reach a witness: no TCP connection, no completed handshake, or a
    server pin other than the endpoint's. Never a witness's silence, which is None."""


_SENT = threading.local()   # this thread's t_send of its last exchange


class _TimedSSLSocket(ssl.SSLSocket):
    """The pinned client's TLS socket, unchanged except that `sendall` notes the time before it
    writes: the pinned `_exchange` writes its request with one `sendall` once the handshake is
    done, so this is the time before the request's first byte."""

    def sendall(self, data, flags=0):
        _SENT.t_send = time.monotonic_ns()
        return super().sendall(data, flags)


def _client(runner, pki, vid, ep):
    key = (id(runner), id(pki), vid, ep)
    cli = _CLIENTS.get(key)
    if cli is None:
        vkey, vcrt, _ = pki.validator(vid)
        cli = runner.PinnedMTLSWitnessClient((ep,), pki.ca_crt, vcrt, vkey, threshold=1, production_mode=False)
        cli._ctx.sslsocket_class = _TimedSSLSocket
        _CLIENTS[key] = cli
    return cli


def exchange(runner, pki, vid: str, ep, payload) -> Optional[bytes]:
    """One request from validator `vid`'s identity to the witness at `ep` (a runner
    `WitnessEndpoint`) through the pinned client's `_exchange`: the raw reply, or None."""
    return _client(runner, pki, vid, ep)._exchange(ep, payload)


def exchange_timed(runner, pki, vid: str, ep, payload) -> Tuple[Optional[bytes], int, Optional[int]]:
    """`exchange`, and (t_send, t_done) in `time.monotonic_ns()` (spec 12.6): (reply, t_send,
    t_done), t_done None for silence. If the request was never written (no connection or no
    handshake), t_send is the time `exchange` began; that reply is None and orders nothing."""
    cli = _client(runner, pki, vid, ep)
    _SENT.t_send = None
    t_begin = time.monotonic_ns()
    reply = cli._exchange(ep, payload)
    t_done = time.monotonic_ns() if reply is not None else None
    t_send = _SENT.t_send
    if t_send is None:
        if reply is not None:
            raise HarnessError("a reply to a request whose send was not timed")
        t_send = t_begin
    return reply, t_send, t_done


def client_context(pki, vid: str) -> ssl.SSLContext:
    """The pinned client's TLS settings (`PinnedMTLSWitnessClient.__init__`) for `vid`."""
    vkey, vcrt, _ = pki.validator(vid)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(pki.ca_crt))
    ctx.load_cert_chain(certfile=str(vcrt), keyfile=str(vkey))
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class RawTls:
    """A TLS client whose every byte on the wire is the test's choice.

    `end` says how the last read stopped: "newline", "cap" (65,536 bytes), "close_notify",
    "eof" (TCP FIN without close_notify), "alert" (the reason is in `alert`), "reset" (RST) or
    "timeout"."""

    def __init__(self, ctx: ssl.SSLContext, port: int, host: str = "127.0.0.1", timeout: float = 5.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.inc = ssl.MemoryBIO()
        self.out = ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.inc, self.out, server_side=False, server_hostname=host)
        self.timeout = timeout
        self.peer_der: Optional[bytes] = None
        self.end: Optional[str] = None
        self.alert: Optional[str] = None
        self.tcp_eof = False

    @classmethod
    def connect(cls, pki, vid: str, port: int, **kw) -> "RawTls":
        return cls(client_context(pki, vid), port, **kw)

    def __enter__(self) -> "RawTls":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self.sock.close()

    def _flush(self) -> int:
        data = self.out.read()
        if data:
            self.sock.sendall(data)
        return len(data)

    def _fill(self, deadline: float) -> bool:
        """Reads what the socket has into the TLS layer; False at EOF, RST or the deadline."""
        left = deadline - time.monotonic()
        if left <= 0:
            self.end = "timeout"
            return False
        self.sock.settimeout(left)
        try:
            data = self.sock.recv(65536)
        except socket.timeout:
            self.end = "timeout"
            return False
        except ConnectionResetError:
            self.end = "reset"
            return False
        if not data:
            self.tcp_eof = True
            self.inc.write_eof()
            return True   # the TLS layer now reports close_notify or a ragged EOF
        self.inc.write(data)
        return True

    def handshake(self, split=None, timeout: Optional[float] = None) -> "RawTls":
        """Runs the handshake. `split=(pieces, gap_s)` sends the ClientHello in `pieces` nearly
        equal parts `gap_s` seconds apart; every later flight goes in one write."""
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        first = True
        while True:
            try:
                self.obj.do_handshake()
                self._flush()
                break
            except ssl.SSLWantReadError:
                data = self.out.read()
                if first and split is not None and data:
                    pieces, gap = split
                    step = -(-len(data) // pieces)
                    for k in range(0, len(data), step):
                        if k:
                            time.sleep(gap)
                        self.sock.sendall(data[k:k + step])
                elif data:
                    self.sock.sendall(data)
                first = False
                if self.tcp_eof or not self._fill(deadline):
                    raise ConnectionError(f"handshake did not finish ({self.end or 'eof'})")
            except ssl.SSLError as e:   # an alert, or EOF from a server that gave up
                raise ConnectionError(f"handshake failed: {e.reason or e}") from e
        self.peer_der = self.obj.getpeercert(binary_form=True)
        return self

    def pin(self) -> str:
        return hashlib.sha256(self.peer_der or b"").hexdigest()

    def send_record(self, data: bytes) -> None:
        """`data` as one TLS application-data record (at most 16,384 bytes)."""
        if not 0 < len(data) <= MAX_RECORD:
            raise ValueError("one record holds 1 to 16,384 bytes")
        self.obj.write(data)
        self._flush()

    def send_raw(self, data: bytes) -> None:
        """Bytes on the TCP stream, outside TLS."""
        self.sock.sendall(data)

    def close_notify(self) -> None:
        try:
            self.obj.unwrap()
        except ssl.SSLWantReadError:
            pass
        self._flush()

    def fin(self) -> None:
        self.sock.shutdown(socket.SHUT_WR)

    def _read(self, n: int, deadline: float) -> bytes:
        while True:
            try:
                return self.obj.read(n)
            except ssl.SSLWantReadError:
                if self.tcp_eof or not self._fill(deadline):
                    self.end = self.end or "eof"
                    return b""
            except ssl.SSLZeroReturnError:
                self.end = "close_notify"
                return b""
            except ssl.SSLEOFError:
                self.end = "eof"
                return b""
            except ssl.SSLError as e:   # an alert from the server, e.g. decode_error
                self.end = "alert"
                self.alert = e.reason
                return b""
            except ConnectionResetError:
                self.end = "reset"
                return b""

    def read_line(self, timeout: float) -> bytes:
        """The pinned client's read loop (`read_reply_line`): 4096-byte reads until the buffer
        ends with a newline or holds 65,536 bytes, within `timeout` in all."""
        deadline = time.monotonic() + timeout
        self.end = None
        buf = b""
        while not buf.endswith(b"\n") and len(buf) < 65536:
            chunk = self._read(4096, deadline)
            if not chunk:
                return buf
            buf += chunk
        self.end = "newline" if buf.endswith(b"\n") else "cap"
        return buf


def exchange_bytes(pki, vid: str, ep, data: bytes, timeout: float = 5.0) -> Optional[bytes]:
    """`data` as the request, from `vid`'s identity, with the pinned client's checks and read.
    Returns the reply line, or None if the witness, once reached, sent nothing (it closed, reset
    or timed out, before or after the request). Raises HarnessError if it cannot be reached:
    connect or handshake failure, a server pin other than `ep`'s, or a TLS alert instead of a
    reply (the server refused the session)."""
    try:
        t = RawTls.connect(pki, vid, ep.port, host=ep.host, timeout=timeout)
    except OSError as e:
        raise HarnessError(f"cannot connect to {ep.witness_id} at {ep.host}:{ep.port}: {e!r}") from e
    with t:
        try:
            t.handshake()
        except (ssl.SSLError, OSError) as e:
            raise HarnessError(f"no TLS handshake with {ep.witness_id} at port {ep.port}: {e!r}") from e
        if not t.peer_der or not hmac.compare_digest(hashlib.sha256(t.peer_der).digest(),
                                                     bytes.fromhex(ep.tls_cert_sha256)):
            raise HarnessError(f"{ep.witness_id} at port {ep.port} presented another pin: {t.pin()}")
        try:
            for k in range(0, len(data), MAX_RECORD):
                t.send_record(data[k:k + MAX_RECORD])
            buf = t.read_line(timeout)
        except (ssl.SSLError, OSError):   # the witness closed while the request was being sent
            return None
        if not buf and t.end == "alert":
            # TLS 1.3 ends the client's handshake before the server has checked its certificate:
            # a rejected client learns it from an alert here. Neither witness sends an alert for
            # a request it reads whole (a ragged EOF, F2, needs a FIN, which this never sends).
            raise HarnessError(f"{ep.witness_id} at port {ep.port} ended the TLS session with {t.alert}")
        return buf or None


__all__ = ["exchange", "exchange_timed", "exchange_bytes", "client_context", "RawTls", "HarnessError", "MAX_RECORD"]

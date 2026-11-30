#!/usr/bin/env python3
"""Change 33 of run_p5_multiheight_testnet.py (open item O11): persistent peer connections.

Before change 33 every message to every peer opened its own TCP connection and TLS 1.3
handshake. On the code before it (b43386a) this file fails: PeerTransport and read_peer_lines
do not exist. What is checked, over real TLS 1.3 with the testnet's own PKI and pins:
  - one connection carries many messages, in order, and is opened once;
  - a peer that restarts on the same port is reconnected, and later messages arrive;
  - a peer whose certificate does not match the pin gets nothing, and no connection counts;
  - an unreachable peer costs one failed connect and returns False;
  - read_peer_lines splits lines across chunk boundaries, skips empty lines, drops a last
    fragment without a newline, and stops on a line longer than the limit.
    python3 -I verification/test_p5_peer_transport.py
"""
from __future__ import annotations

import socket
import socketserver
import ssl
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import List

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p5_multiheight_testnet as m  # noqa: E402


class LinesTest(unittest.TestCase):
    def lines(self, chunks: List[bytes], max_len: int = m.PEER_MSG_MAX) -> List[bytes]:
        it = iter(chunks + [b""])
        return list(m.read_peer_lines(lambda _n: next(it), max_len))

    def test_split_across_chunks(self) -> None:
        self.assertEqual(self.lines([b'{"a":1}\n{"b"', b':2}\n', b'\n{"c":3}\n']), [b'{"a":1}', b'{"b":2}', b'{"c":3}'])

    def test_last_fragment_without_newline_is_dropped(self) -> None:
        self.assertEqual(self.lines([b'{"a":1}\n{"b":2']), [b'{"a":1}'])

    def test_a_line_over_the_limit_stops_the_connection(self) -> None:
        self.assertEqual(self.lines([b"x" * 20, b"y\n{}\n"], max_len=16), [])
        self.assertEqual(self.lines([b'{"a":1}\n', b"z" * 40], max_len=16), [b'{"a":1}'])


class Server:
    """A pinned TLS 1.3 server that records every line it receives and every connection."""

    def __init__(self, pki: "m.MeshPKI", vid: str, port: int = 0) -> None:
        key, crt, _ = pki.validator_certs[vid]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        ctx.load_verify_locations(cafile=str(pki.ca_crt))
        ctx.verify_mode = ssl.CERT_REQUIRED
        self.lines: List[bytes] = []
        self.connections = 0
        self.conns: list = []
        outer = self

        class H(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                try:
                    s = ctx.wrap_socket(self.request, server_side=True)
                except (ssl.SSLError, OSError):
                    return
                outer.connections += 1
                outer.conns.append(s)
                try:
                    for line in m.read_peer_lines(s.recv):
                        outer.lines.append(line)
                except (ssl.SSLError, OSError):
                    pass

        class S(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.srv = S(("127.0.0.1", port), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        for s in self.conns:
            try:
                s.shutdown(socket.SHUT_RDWR)
                s.close()
            except OSError:
                pass


def wait_for(cond, timeout: float = 5.0) -> bool:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if cond():
            return True
        time.sleep(0.01)
    return False


class TransportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.pki = m.MeshPKI(Path(cls._tmp.name) / "pki", (), ("a", "b", "c"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def client_ctx(self) -> ssl.SSLContext:
        key, crt, _ = self.pki.validator_certs["a"]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cafile=str(self.pki.ca_crt))
        ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    def transport(self, port: int, pin_of: str = "b") -> "m.PeerTransport":
        t = m.PeerTransport({"b": ("127.0.0.1", port, self.pki.validator_certs[pin_of][2])}, self.client_ctx())
        self.addCleanup(t.close)
        return t

    def test_one_connection_carries_every_message_in_order(self) -> None:
        srv = Server(self.pki, "b")
        self.addCleanup(srv.stop)
        t = self.transport(srv.port)
        msgs = [f'{{"n":{i}}}\n'.encode() for i in range(200)]
        self.assertTrue(all(t.send("b", x) for x in msgs))
        self.assertTrue(wait_for(lambda: len(srv.lines) == 200), len(srv.lines))
        self.assertEqual(srv.lines, [x[:-1] for x in msgs])
        self.assertEqual((t.connects, srv.connections), (1, 1), "one handshake for 200 messages")

    def test_a_restarted_peer_is_reconnected(self) -> None:
        srv = Server(self.pki, "b")
        port = srv.port
        t = self.transport(port)
        self.assertTrue(t.send("b", b'{"n":0}\n'))
        self.assertTrue(wait_for(lambda: len(srv.lines) == 1))
        srv.stop()
        srv2 = Server(self.pki, "b", port)
        self.addCleanup(srv2.stop)
        delivered = wait_for(lambda: t.send("b", b'{"n":1}\n') and wait_for(lambda: len(srv2.lines) >= 1, 0.3), 5.0)
        self.assertTrue(delivered, "a message reached the restarted peer")
        self.assertEqual(t.connects, 2, "reconnected once")
        self.assertTrue(t.send("b", b'{"n":2}\n'))
        self.assertTrue(wait_for(lambda: srv2.lines[-1:] == [b'{"n":2}']))

    def test_a_peer_with_another_certificate_gets_nothing(self) -> None:
        srv = Server(self.pki, "c")                       # the server presents c's certificate
        self.addCleanup(srv.stop)
        t = self.transport(srv.port, pin_of="b")         # the client expects b's pin
        self.assertFalse(t.send("b", b'{"n":0}\n'))
        time.sleep(0.2)
        self.assertEqual((t.connects, srv.lines), (0, []))

    def test_an_unreachable_peer_returns_false(self) -> None:
        port = m._free_port()
        t = self.transport(port)
        t0 = time.monotonic()
        self.assertFalse(t.send("b", b'{"n":0}\n'))
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(t.connects, 0)


if __name__ == "__main__":
    unittest.main()

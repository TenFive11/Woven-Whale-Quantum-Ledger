"""What one slow witness costs a real validator process, on one version of the P5 testnet.

Validator w1 runs alone against the four witness daemons (TestnetRig), so it times out and
signs Nil votes round after round. The time each witness request took is read from the
validator's status file (attest_ms), in four phases:
  1  four healthy witnesses
  2  wit4 stopped: the control; one witness down must not matter
  3  wit4's port answered over its own TLS certificate by a thread that reads the request,
     then sends one byte a second and never the end of a reply
  4  that thread stopped (wit4 down again)

usage: python3 -I slow_witness_real.py <dir holding run_p5_multiheight_testnet.py>
Needs openssl. Prints one line per phase; exits 0 if no request in phase 3 took 500 ms or more.
"""
from __future__ import annotations

import shutil
import socket
import ssl
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import List

sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import run_p5_multiheight_testnet as m  # noqa: E402

ROSTER = m.Roster("woven.p5", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
root = Path(tempfile.mkdtemp(prefix="slow_witness_"))
rig = m.TestnetRig(root, ("w1",))
stop = threading.Event()
held_open: List[float] = []


def slow_witness(port: int, crt: Path, key: Path, ca: Path) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
    ctx.load_verify_locations(cafile=str(ca))
    ctx.verify_mode = ssl.CERT_REQUIRED
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    srv.settimeout(0.2)

    def serve(raw: socket.socket) -> None:
        try:
            raw.settimeout(5.0)
            with ctx.wrap_socket(raw, server_side=True) as tls:
                buf = b""
                while not buf.endswith(b"\n"):
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                held_open.append(time.monotonic())
                while not stop.is_set():
                    time.sleep(1.0)
                    tls.sendall(b" ")
        except (ssl.SSLError, OSError):
            pass

    while not stop.is_set():
        try:
            raw, _addr = srv.accept()
        except OSError:
            continue
        threading.Thread(target=serve, args=(raw,), daemon=True).start()
    srv.close()


def request_times() -> List[float]:
    return list((rig.read_status("w1") or {}).get("attest_ms", []))


def phase(label: str, seconds: float) -> List[float]:
    before = len(request_times())
    time.sleep(seconds)
    time.sleep(0.25)                                   # the status file is written every 0.2 s
    times = request_times()[before:]
    summary = (f"median {statistics.median(times):7.1f} ms, longest {max(times):7.1f} ms" if times
               else "none completed")
    print(f"{label}: {len(times):3d} witness requests completed in {seconds:.0f} s; {summary}", flush=True)
    return times


worst = 0.0
try:
    endpoints = rig.start_witnesses()
    rig.start_validator("w1", endpoints, {1: ROSTER}, {0: "V0"}, target_heights=1, timeout_s=0.05)
    time.sleep(1.0)
    phase("phase 1, four healthy witnesses           ", 3.0)
    rig.wit_procs["wit4"].terminate()
    rig.wit_procs["wit4"].wait(timeout=5.0)
    phase("phase 2, wit4 down (connection refused)   ", 3.0)
    wkey, wcrt, _wpin = rig.pki.witness_certs["wit4"]
    thread = threading.Thread(target=slow_witness, args=(rig.wit_ports["wit4"], wcrt, wkey, rig.pki.ca_crt), daemon=True)
    thread.start()
    time.sleep(0.5)
    slow = phase("phase 3, wit4 answers one byte per second ", 8.0)
    worst = max(slow, default=float("inf"))
    print(f"         requests the slow witness held open: {len(held_open)}; "
          f"validator still running: {rig.val_procs['w1'].poll() is None}", flush=True)
    stop.set()
    thread.join(timeout=3.0)
    time.sleep(1.5)
    phase("phase 4, the slow witness is gone         ", 3.0)
finally:
    stop.set()
    rig.stop_all()
    shutil.rmtree(root, ignore_errors=True)
print(f"RESULT: longest witness request while one witness was slow: {worst:.1f} ms")
sys.exit(0 if worst < 500.0 else 1)

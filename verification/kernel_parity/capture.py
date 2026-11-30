"""Captured vectors (spec 5.5, Sources -> Captured): a recording proxy in front of each witness
during a run of the pinned runner's P5 campaigns C1 to C4. Stdlib only.

    python3 -I verification/kernel_parity/capture.py --out verification/kernel_parity/vectors/captured.jsonl.gz

The pinned runner is loaded in-process by `reference_adapter.load_reference` (the exact hashed
bytes) and never edited. Only the LOADED module's `TestnetRig` is replaced, by a subclass that
starts one RecordingProxy per witness and points the endpoint it hands to validators at the proxy;
`run_all_campaigns()` looks `TestnetRig` up as a module global. Witness and validator subprocesses
run the real file.

Each proxy terminates TLS 1.3 with the witness's own certificate, requires a client certificate
from the rig's CA, maps that certificate's sha256 to its validator and connects upstream with
that validator's own certificate and key (checking the witness's pin), so every request reaches
the witness under the identity that sent it. Raw bytes are forwarded unchanged both ways. The
recorded request is exactly the bytes the client sent before it half-closed or the upstream
reply began; the recorded response is everything upstream sent before it closed. A client's end
of stream is passed upstream the way the client ended it (`_pass_end`): close_notify as
close_notify (the daemon parses what it has and may answer), a TCP FIN without close_notify as a
FIN (the daemon's TLS read fails, so the reply is silence), and a reset as a reset. The daemon
sees what the client sent and nothing else; each end is recorded as `client_end`.
"""
import argparse
import base64
import collections
import gzip
import hashlib
import hmac
import json
import select
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference_adapter as ra  # noqa: E402
import vectors as vec  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
RUNNER = REPO / "verification" / "run_p5_multiheight_testnet.py"
CAMPAIGNS = ("C1", "C2", "C3", "C4")   # run_all_campaigns builds one rig per campaign, in this order
HANDSHAKE_S = 5.0
EXCHANGE_LIMIT_S = 15.0   # the daemon gives up after 2 s without data; this only bounds a broken peer
REGENERATE = "python3 -I verification/kernel_parity/capture.py --out verification/kernel_parity/vectors/captured.jsonl.gz"

# client_end: how the client's stream ended before the upstream reply began ("" if it did not end
# first): "close_notify", "eof" or "reset". The same end is passed upstream.
Exchange = collections.namedtuple(
    "Exchange", "rig_index witness_id vid t_start t_end request_bytes response_bytes client_end",
    defaults=("",))


def _tls13(ctx):
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def _recv(s):
    """(bytes, None) if application bytes are ready; (None, None) if nothing is ready yet; at end of
    stream (b"", how): "close_notify", "eof" (a TCP FIN without close_notify) or "reset"."""
    try:
        data = s.recv(65536)
    except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
        return None, None
    except ssl.SSLEOFError:
        return b"", "eof"
    except ssl.SSLZeroReturnError:
        return b"", "close_notify"
    except OSError:
        return b"", "reset"
    return (data, None) if data else (b"", "close_notify")


def _send(s, data, deadline):
    view = memoryview(data)
    while view:
        try:
            view = view[s.send(view):]
        except ssl.SSLWantReadError:
            _wait(s, select.POLLIN, deadline)
        except (ssl.SSLWantWriteError, BlockingIOError):
            _wait(s, select.POLLOUT, deadline)


def _wait(s, events, deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("proxy send deadline")
    p = select.poll()
    p.register(s.fileno(), events)
    p.poll(min(left, 0.5) * 1000)


class RecordingProxy:
    """One witness's TLS-terminating recording proxy on 127.0.0.1:listen_port (spec 5.5 item 2)."""

    def __init__(self, witness_id, listen_port, upstream_port, pki, pin_to_vid, rig_index=0):
        self.witness_id = witness_id
        self.listen_port = int(listen_port)
        self.upstream_port = int(upstream_port)
        self.rig_index = rig_index
        self.pin_to_vid = {k.lower(): v for k, v in pin_to_vid.items()}
        self.witness_pin = bytes.fromhex(pki.witness_certs[witness_id][2])
        self.records: list = []
        self.errors: list = []
        self.handshake_failures = 0
        self.upstream_refused = 0
        self._lock = threading.Lock()
        key, crt, _ = pki.witness_certs[witness_id]
        self._srv_ctx = _tls13(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
        self._srv_ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        self._srv_ctx.load_verify_locations(cafile=str(pki.ca_crt))
        self._srv_ctx.verify_mode = ssl.CERT_REQUIRED
        self._cli_ctx = {}
        for vid in set(self.pin_to_vid.values()):
            vkey, vcrt, _ = pki.validator_certs[vid]
            c = _tls13(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
            c.load_verify_locations(cafile=str(pki.ca_crt))
            c.load_cert_chain(certfile=str(vcrt), keyfile=str(vkey))
            c.check_hostname = False   # the witness's pin is checked instead, as the validators do
            c.verify_mode = ssl.CERT_REQUIRED
            self._cli_ctx[vid] = c
        proxy = self

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    proxy._handle(self.request)
                except Exception as e:   # recorded, so the capture fails instead of losing an exchange
                    proxy._error(f"{proxy.witness_id}: {e!r}")

        class _Srv(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = False
            block_on_close = True   # server_close() joins every connection thread

        self._srv = _Srv(("127.0.0.1", self.listen_port), _Handler)
        self._thread = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05},
                                        name=f"recording-proxy-{witness_id}", daemon=True)
        self._thread.start()
        self._closed = False

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join()

    def _error(self, msg):
        with self._lock:
            self.errors.append(msg)

    def _handle(self, raw):
        t_start = time.monotonic()
        raw.settimeout(HANDSHAKE_S)
        try:
            # suppress_ragged_eofs=False: a FIN without close_notify is told apart from close_notify
            client = self._srv_ctx.wrap_socket(raw, server_side=True, suppress_ragged_eofs=False)
        except (ssl.SSLError, OSError):
            with self._lock:
                self.handshake_failures += 1   # the daemon would have refused the same handshake
            return
        upstream = None
        try:
            der = client.getpeercert(binary_form=True)
            vid = self.pin_to_vid.get(hashlib.sha256(der).hexdigest()) if der else None
            if vid is None:
                self._error(f"{self.witness_id}: client certificate maps to no validator")
                return
            try:
                up_raw = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=HANDSHAKE_S)
            except ConnectionRefusedError:
                with self._lock:   # the witness is not listening (yet): the daemon saw nothing
                    self.upstream_refused += 1
                return
            except OSError as e:
                self._error(f"{self.witness_id}/{vid}: upstream connect failed: {e!r}")
                return
            try:
                upstream = self._cli_ctx[vid].wrap_socket(up_raw)
            except (ssl.SSLError, OSError) as e:
                up_raw.close()
                self._error(f"{self.witness_id}/{vid}: upstream handshake failed: {e!r}")
                return
            up_der = upstream.getpeercert(binary_form=True)
            if not up_der or not hmac.compare_digest(hashlib.sha256(up_der).digest(), self.witness_pin):
                self._error(f"{self.witness_id}/{vid}: upstream certificate is not the witness's pin")
                return
            request, response, t_end, timed_out, client_end = self._pump(client, upstream, t_start)
            if timed_out:
                self._error(f"{self.witness_id}/{vid}: exchange still open after {EXCHANGE_LIMIT_S} s")
            with self._lock:
                self.records.append(Exchange(self.rig_index, self.witness_id, vid, t_start, t_end,
                                             bytes(request), bytes(response), client_end))
        finally:
            for s in (upstream, client):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def _pump(self, client, upstream, t_start):
        deadline = t_start + EXCHANGE_LIMIT_S
        client.setblocking(False)
        upstream.setblocking(False)
        request, response = bytearray(), bytearray()
        recording = client_open = client_alive = True
        client_end = ""
        while True:
            busy = False
            if client_open:
                data, how = _recv(client)
                if how is not None:
                    client_open = False
                    if recording:   # the daemon may still be reading: it sees the same end
                        client_end = how
                        recording = False
                        if _pass_end(upstream, how):
                            return request, response, time.monotonic(), False, client_end
                    else:   # the reply has begun, so the daemon reads no more: keep recording it
                        client_alive = False
                elif data:
                    busy = True
                    if recording:
                        request += data
                    try:
                        _send(upstream, data, deadline)
                    except OSError:
                        pass   # the daemon stopped reading; its reply (or none) still decides
            data, how = _recv(upstream)
            if how is not None:
                return request, response, time.monotonic(), False, client_end
            if data:
                busy = True
                recording = False
                response += data
                if client_alive:
                    try:
                        _send(client, data, deadline)
                    except OSError:
                        client_alive = False   # recorded all the same: it is what the daemon sent
            if busy or (client_open and client.pending()) or upstream.pending():
                continue
            left = deadline - time.monotonic()
            if left <= 0:
                return request, response, time.monotonic(), True, client_end
            p = select.poll()
            p.register(upstream.fileno(), select.POLLIN)
            if client_open:
                p.register(client.fileno(), select.POLLIN)
            p.poll(min(left, 0.5) * 1000)


def _pass_end(upstream, how) -> bool:
    """Ends the upstream stream the way the client ended its own; True if nothing more can be read."""
    try:
        if how == "close_notify":
            upstream.unwrap()   # sends close_notify; non-blocking, so it returns at once (want-read)
            return True         # unwrapped: the daemon's close_notify had already arrived
        if how == "eof":
            socket.socket.shutdown(upstream, socket.SHUT_WR)   # a TCP FIN, no close_notify
            return False
        upstream.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        return True   # closing it now sends a reset
    except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
        return False
    except OSError:
        return True


def build_vectors(records, seeds) -> list:
    """One vector per (rig, witness, validator), steps in order of connection start. `ordered` is
    false when two of the pair's exchanges overlapped in time. seeds: {(rig_index, witness): hex}."""
    groups = collections.defaultdict(list)
    for r in records:
        groups[(r.rig_index, r.witness_id, r.vid)].append(r)
    out = []
    for (ri, w, vid), rs in sorted(groups.items()):
        if not vec.key_id_conforms(vid):
            raise ValueError(f"validator id {vid!r} does not conform to D1")
        rs.sort(key=lambda r: (r.t_start, r.t_end))
        ordered, end = True, None
        for r in rs:
            if end is not None and r.t_start < end:
                ordered = False
            end = r.t_end if end is None else max(end, r.t_end)
        campaign = CAMPAIGNS[ri]
        out.append({
            "id": f"cap-{campaign}-{w}-{vid}", "source": "captured",
            "provenance": {"campaign": campaign, "rig_index": ri, "ordered": ordered},
            "witness_id": w, "bound_key_id": vid, "seed_hex": seeds[(ri, w)], "initial": None,
            "steps": [{"request_b64": base64.b64encode(r.request_bytes).decode("ascii"),
                       "expected_response_b64": base64.b64encode(r.response_bytes).decode("ascii")} for r in rs],
        })
    return out


def gz_bytes(text: str) -> bytes:
    return gzip.compress(text.encode("utf-8"), compresslevel=9, mtime=0)


def stats(vectors, py_obs) -> dict:
    """Per campaign: vectors, unordered vectors, steps, and out-of-scope steps by the branch the
    reference took (PING, QUERY with the bound key)."""
    branch = {(o["id"], o["step"]): o["branch"] for o in py_obs if o["outcome"] == "out_of_scope"}
    out = {c: collections.Counter() for c in CAMPAIGNS}
    for v in vectors:
        c = out[v["provenance"]["campaign"]]
        c["vectors"] += 1
        c["unordered"] += 0 if v["provenance"]["ordered"] else 1
        c["steps"] += len(v["steps"])
        for i in range(len(v["steps"])):
            b = branch.get((v["id"], i))
            if b is not None:
                c["oos_" + b] += 1
    return {k: {f: c[f] for f in ("vectors", "unordered", "steps", "oos_ping", "oos_query")} for k, c in out.items()}


def render_readme(raw_gz: bytes, st: dict) -> str:
    rows = []
    tot = collections.Counter()
    for c in CAMPAIGNS:
        s = st[c]
        tot.update(s)
        rows.append(f"| {c} | {s['vectors']} | {s['unordered']} | {s['steps']} | {s['oos_ping']} | {s['oos_query']} |")
    rows.append(f"| all | {tot['vectors']} | {tot['unordered']} | {tot['steps']} | {tot['oos_ping']} | {tot['oos_query']} |")
    return "\n".join([
        "# Kernel parity vectors",
        "",
        "Vector format: docs/superpowers/specs/2026-11-28-rust-kernel-design.md section 5.5. Every `seed_hex`",
        "is a test seed; no deployed key is in this directory.",
        "",
        "- `handwritten.jsonl`: written by `make_handwritten.py` (deterministic).",
        "- `captured.jsonl.gz`: recorded by `capture.py` during one run of the pinned runner's P5 campaigns",
        "  C1 to C4 (gzip, header mtime 0, no file name). Not mutation output: `run_extended.parent_vectors()`",
        "  reads both files as mutation parents.",
        "",
        "## captured.jsonl.gz",
        "",
        f"- sha256: `{hashlib.sha256(raw_gz).hexdigest()}`",
        f"- size: {len(raw_gz)} bytes",
        "- One vector per (campaign rig, witness, validator), `initial` null (fresh witness databases),",
        "  `seed_hex` the rig's own test seed for that witness (`TestnetRig.witness_seed`), `bound_key_id`",
        "  the validator whose certificate made the connection. Steps are in order of connection start.",
        "- Each step's `expected_response_b64` is the real daemon's reply bytes (`\"\"` for none).",
        "- `provenance.ordered` is false when two exchanges of the same pair overlapped in time; such",
        "  vectors are left out of `CapturedReplayTest` (their order at the daemon is not known) but are",
        "  still compared Python against Rust.",
        "- Replay rule (`CapturedReplayTest`): in scope, the adapter's `response_line_b64` equals the reply",
        "  (silence is `\"\"`); out of scope (PING, QUERY with the bound key), the adapter's",
        "  `reference_reply_b64` equals it. A PING reply carries `ssock.version()`; the adapter stands it in",
        "  as `\"TLSv1.3\"`, and the test first requires the real reply's `tls` field to be exactly",
        "  `\"TLSv1.3\"` (both proxy legs are TLS 1.3 minimum), so a different version fails, never skips.",
        "",
        "| campaign | vectors | unordered vectors | steps | out of scope: PING | out of scope: QUERY |",
        "|---|---|---|---|---|---|",
        *rows,
        "",
        "Regenerate (from the repository root; under a minute on 4 CPUs, needs the `openssl` CLI):",
        "",
        "```",
        REGENERATE,
        "```",
        "",
        "A new capture is a new run: timings differ, so the file, its sha256 and the counts above change.",
        "To rewrite only this README from the existing file, add `--readme-only`.",
        "",
    ])


def write_readme(out: Path, module=None, runner: Path = RUNNER) -> dict:
    """README.md beside `out`, from the file as written (its sha256, and the reference's branches)."""
    out = Path(out)
    m = module if module is not None else ra.load_reference(runner)
    loaded = vec.load_vectors(out)   # the loader's checks, D1 included
    ref = ra.Reference(m, m._woven_verified_handler_src)
    py = [o for v in loaded for o in ref.run_vector(v)]
    st = stats(loaded, py)
    (out.parent / "README.md").write_text(render_readme(out.read_bytes(), st), encoding="utf-8")
    return st


def capture_campaigns(out: Path, runner: Path = RUNNER) -> dict:
    out = Path(out)
    m = ra.load_reference(runner)
    base = m.TestnetRig
    rigs: list = []

    class CapturingRig(base):
        def __init__(self, root, all_vids, anchored=False):
            if anchored:
                raise RuntimeError("the captured campaigns run unanchored witnesses")
            for v in all_vids:
                if not vec.key_id_conforms(v):
                    raise ValueError(f"validator id {v!r} does not conform to D1")
            super().__init__(root, all_vids, anchored)
            self.rig_index = len(rigs)
            if self.rig_index >= len(CAMPAIGNS):
                raise RuntimeError("more rigs than campaigns C1 to C4")
            rigs.append(self)
            self.popen_all = []   # every validator process, for closing its pipes (C4 pops w3 itself)
            self.proxies = {}
            pin_to_vid = {self.pki.validator_certs[v][2]: v for v in all_vids}
            for w in self.wit_ids:
                self.proxies[w] = RecordingProxy(w, m._free_port(), self.wit_ports[w], self.pki, pin_to_vid,
                                                 rig_index=self.rig_index)

        def _endpoint(self, w):
            ep = super()._endpoint(w)
            ep["port"] = self.proxies[w].listen_port   # validators (and the start-up PINGs) go through it
            return ep

        def start_validator(self, *a, **k):
            proc = super().start_validator(*a, **k)
            self.popen_all.append(proc)
            return proc

        def close_proxies(self):
            for p in self.proxies.values():
                p.close()

        def stop_all(self):
            super().stop_all()
            for proc in self.popen_all:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                for f in (proc.stdout, proc.stderr):
                    if f is not None:
                        f.close()
            self.close_proxies()

    m.TestnetRig = CapturingRig
    try:
        results = m.run_all_campaigns()
    finally:
        m.TestnetRig = base
        for r in rigs:
            r.close_proxies()
    failed = [k for k, v in results.items() if not v.get("pass")]
    if failed:
        raise RuntimeError(f"campaigns failed under capture: {failed}")
    if len(rigs) != len(CAMPAIGNS):
        raise RuntimeError(f"expected {len(CAMPAIGNS)} rigs, saw {len(rigs)}")
    records, errors, handshakes, refused = [], [], 0, 0
    seeds = {}
    for r in rigs:
        for w, p in r.proxies.items():
            records += p.records
            errors += p.errors
            handshakes += p.handshake_failures
            refused += p.upstream_refused
            seeds[(r.rig_index, w)] = r.witness_seed(w).hex()
    if errors:
        raise RuntimeError("proxy errors:\n" + "\n".join(errors[:20]))
    vectors = build_vectors(records, seeds)
    text = "".join(vec.dump_vector(v) for v in vectors)
    raw = gz_bytes(text)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(raw)
    st = write_readme(out, m)
    ended = collections.Counter(r.client_end for r in records if r.client_end)
    ended_mid_line = sum(1 for r in records if r.client_end and not r.request_bytes.endswith(b"\n"))
    return {"vectors": len(vectors), "exchanges": len(records), "handshake_failures": handshakes,
            "upstream_refused": refused,
            "client_ended_before_reply": dict(ended), "client_ended_before_newline": ended_mid_line,
            "unordered_vectors": sum(1 for v in vectors if not v["provenance"]["ordered"]),
            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "stats": st,
            "campaigns": {k: v.get("pass") for k, v in results.items()}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--readme-only", action="store_true", help="rewrite README.md from the existing --out file")
    a = ap.parse_args(argv)
    if a.readme_only:
        print(json.dumps(write_readme(a.out), indent=2, sort_keys=True))
        return 0
    print(json.dumps(capture_campaigns(a.out), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

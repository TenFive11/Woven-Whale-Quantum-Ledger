//! Task 6: the witness server (spec §3.1, §4.1, §4.2 quirk 1, §5 commit before receipt, §7).
//! The clients are in-process `rustls` clients (ring provider) with certificates made by the
//! `openssl` CLI as the runner's `MeshPKI` makes them. Expected bytes come from `woven_kernel`'s
//! handler for the same seed. The thread-count test is in `tests/server_threads.rs`, alone in
//! its test binary, so no other test's threads are counted.

mod common;

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection};
use woven_kernel::pyjson::{self, PyStr, Value};
use woven_kernel::witness::advance::WitnessConfig;
use woven_kernel::witness::handler::{
    Fields, UNAUTHORIZED_PIN_LINE, fields_watermark, ping_line, query_receipt, receipt,
    refusal_line,
};
use woven_witness::config;
use woven_witness::server;

use common::{Leaf, Pki, server_name};

/// A fixed test seed (not key material of any deployment).
const SEED_HEX: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
const WITNESS_ID: &str = "w1";
const KID: &str = "k-v1";
const D1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const D2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = u8::from_str_radix(&SEED_HEX[2 * i..2 * i + 2], 16).expect("hex");
    }
    s
}

fn kernel_cfg() -> WitnessConfig {
    WitnessConfig::new(PyStr::from_str(WITNESS_ID), KID, seed()).expect("conforming key")
}

/// The pin of a certificate file, computed by the `openssl` CLI (independent of the server):
/// the lower-case hex SHA-256 of the DER.
fn pin_of(crt: &Path) -> String {
    let out = Command::new("openssl")
        .args(["x509", "-noout", "-fingerprint", "-sha256", "-in"])
        .arg(crt)
        .output()
        .expect("openssl on PATH");
    assert!(out.status.success(), "openssl fingerprint failed");
    let text = String::from_utf8(out.stdout).expect("utf-8");
    let hex = text
        .trim()
        .rsplit('=')
        .next()
        .expect("fingerprint line")
        .replace(':', "")
        .to_ascii_lowercase();
    assert_eq!(hex.len(), 64, "fingerprint {text:?}");
    hex
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind 0");
    l.local_addr().expect("addr").port()
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Writes the runner's `_write_witness_cfg` JSON for this PKI (client leaf pinned to `KID`).
fn write_cfg(pki: &Pki, port: u16, db: &Path) -> PathBuf {
    let stem = db.file_stem().and_then(|s| s.to_str()).expect("db name");
    let path = pki.dir.join(format!("witness-{stem}-{port}.json"));
    let body = format!(
        "{{\"witness_id\": {}, \"port\": {port}, \"db_path\": {}, \"seed_hex\": {}, \
         \"pin_to_key\": {{{}: {}}}, \"srv_crt\": {}, \"srv_key\": {}, \"ca_crt\": {}, \
         \"anchor_path\": null}}",
        json_str(WITNESS_ID),
        json_str(db.to_str().expect("utf-8")),
        json_str(SEED_HEX),
        json_str(&pin_of(&pki.client.crt)),
        json_str(KID),
        json_str(pki.server.crt.to_str().expect("utf-8")),
        json_str(pki.server.key.to_str().expect("utf-8")),
        json_str(pki.ca_crt.to_str().expect("utf-8")),
    );
    std::fs::write(&path, body).expect("write cfg");
    path
}

/// An in-process server on an ephemeral port; its accept thread runs until the test process
/// ends.
fn in_process(pki: &Pki, tag: &str) -> SocketAddr {
    let db = pki.dir.join(format!("{tag}.db"));
    let cfg = config::load(&write_cfg(pki, 0, &db)).expect("config");
    let srv = server::bind(cfg).expect("bind");
    let addr = srv.local_addr().expect("local addr");
    thread::spawn(move || match srv.serve() {});
    addr
}

/// A witness child process, killed and reaped on drop.
struct Witness {
    child: Child,
}

impl Witness {
    fn spawn(cfg: &Path) -> Witness {
        Witness::spawn_with(cfg, None)
    }

    /// With `barriers = Some((dir, armed))`, the barrier variables are set (they do anything
    /// only in a `crash-barriers` build); otherwise they are removed.
    fn spawn_with(cfg: &Path, barriers: Option<(&Path, &str)>) -> Witness {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_woven-witness"));
        cmd.arg("--witness").arg(cfg);
        match barriers {
            Some((dir, armed)) => cmd.env("WOVEN_BARRIER_DIR", dir).env("WOVEN_BARRIER_ARM", armed),
            None => cmd.env_remove("WOVEN_BARRIER_DIR").env_remove("WOVEN_BARRIER_ARM"),
        };
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn woven-witness");
        Witness { child }
    }

    /// Waits until the port accepts TCP connections, failing if the process exits first.
    fn ready(mut self, port: u16) -> Witness {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                let mut err = String::new();
                if let Some(mut e) = self.child.stderr.take() {
                    let _ = e.read_to_string(&mut err);
                }
                panic!("witness exited before serving: {status}: {err}");
            }
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return self;
            }
            assert!(Instant::now() < until, "witness did not listen on {port}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits for the process to exit by itself; returns the exit code, stdout and stderr.
    fn exit(mut self, within: Duration) -> (Option<i32>, String, String) {
        let until = Instant::now() + within;
        let status = loop {
            if let Some(s) = self.child.try_wait().expect("try_wait") {
                break s;
            }
            assert!(Instant::now() < until, "witness did not exit: {:?}", self.child);
            thread::sleep(Duration::from_millis(20));
        };
        let mut out = String::new();
        let mut err = String::new();
        if let Some(mut o) = self.child.stdout.take() {
            let _ = o.read_to_string(&mut out);
        }
        if let Some(mut e) = self.child.stderr.take() {
            let _ = e.read_to_string(&mut err);
        }
        (status.code(), out, err)
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Debug, PartialEq, Eq)]
enum End {
    CloseNotify,
    EofWithoutCloseNotify,
    Io(io::ErrorKind),
    Tls(String),
}

struct Client {
    conn: ClientConnection,
    sock: TcpStream,
}

/// How long an interrupted socket call of `Client` is repeated: the client's read timeout.
const IO_DEADLINE: Duration = Duration::from_secs(10);

impl Client {
    fn connect(addr: SocketAddr, cfg: Arc<ClientConfig>) -> Client {
        let sock = TcpStream::connect(addr).expect("connect");
        sock.set_nodelay(true).expect("nodelay");
        sock.set_read_timeout(Some(IO_DEADLINE)).expect("read timeout");
        let conn = ClientConnection::new(cfg, server_name()).expect("client connection");
        Client { conn, sock }
    }

    /// `write_tls` until nothing is left to write. An interrupted write (EINTR) wrote nothing and
    /// is repeated, until `IO_DEADLINE`.
    fn flush(&mut self) -> io::Result<()> {
        let until = Instant::now() + IO_DEADLINE;
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.sock) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted && Instant::now() < until => {}
                r => {
                    r?;
                }
            }
        }
        Ok(())
    }

    /// `read_tls`, repeated while the socket read is interrupted (EINTR), until `until`; after
    /// that the interruption is returned. Nothing was read, so the call is repeated, as std's
    /// `read_exact` and the witness's own `tls::fill` do. A blocking read on a socket with a read
    /// timeout fails with EINTR when this process is stopped and continued, with no signal
    /// handler involved (signal(7)); it did so here under load (M2.1 final review m5:
    /// `read: Interrupted system call (os error 4)` in `read_for`).
    fn read_tls_until(&mut self, until: Instant) -> io::Result<usize> {
        loop {
            match self.conn.read_tls(&mut self.sock) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted && Instant::now() < until => {}
                r => return r,
            }
        }
    }

    /// The client's side of the handshake (it ends once the client has sent `Finished`).
    fn handshake(&mut self) -> io::Result<()> {
        while self.conn.is_handshaking() {
            self.flush()?;
            if self.read_tls_until(Instant::now() + IO_DEADLINE)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.conn.process_new_packets().map_err(io::Error::other)?;
        }
        self.flush()
    }

    fn send(&mut self, data: &[u8]) {
        self.conn.writer().write_all(data).expect("plaintext write");
        self.flush().expect("flush");
    }

    /// Reads plaintext until the connection ends, and says how it ended.
    fn read_to_end(&mut self) -> (Vec<u8>, End) {
        let mut out = Vec::new();
        let mut b = [0u8; 4096];
        loop {
            loop {
                match self.conn.reader().read(&mut b) {
                    Ok(0) => return (out, End::CloseNotify),
                    Ok(n) => out.extend_from_slice(&b[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        return (out, End::EofWithoutCloseNotify);
                    }
                    Err(e) => return (out, End::Io(e.kind())),
                }
            }
            if let Err(e) = self.read_tls_until(Instant::now() + IO_DEADLINE) {
                return (out, End::Io(e.kind()));
            }
            if let Err(e) = self.conn.process_new_packets() {
                return (out, End::Tls(e.to_string()));
            }
        }
    }
}

/// One `_exchange`-style request: handshake, the request, then everything until the close.
fn exchange(addr: SocketAddr, cli: &Arc<ClientConfig>, req: &[u8]) -> Vec<u8> {
    let mut c = Client::connect(addr, cli.clone());
    c.handshake().expect("handshake");
    c.send(req);
    let (got, end) = c.read_to_end();
    assert_eq!(end, End::EofWithoutCloseNotify, "the witness closes without close_notify");
    got
}

fn advance_req(f: &Fields, kid: &str) -> Vec<u8> {
    let lv: String = f.lv.0.iter().map(|&c| char::from_u32(c).expect("scalar")).collect();
    format!(
        "{{\"op\": \"ADVANCE\", \"v\": 2, \"key_id\": {}, \"height\": {}, \"seq\": {}, \
         \"max_round\": {}, \"lock_round\": {}, \"lock_val\": {}, \"op_digest\": {}}}\n",
        json_str(kid),
        f.h,
        f.seq,
        f.mr,
        f.lr,
        json_str(&lv),
        json_str(&f.digest)
    )
    .into_bytes()
}

fn query_req(kid: &str) -> Vec<u8> {
    format!("{{\"op\": \"QUERY\", \"key_id\": {}}}\n", json_str(kid)).into_bytes()
}

fn fields(h: i64, seq: i64, mr: i64, lr: i64, lv: &str, digest: &str) -> Fields {
    Fields { h, seq, mr, lr, lv: PyStr::from_str(lv), digest: digest.to_string() }
}

fn line(step_line: Option<Vec<u8>>) -> Vec<u8> {
    step_line.expect("a response line")
}

#[test]
fn ping_query_advance_bytes() {
    let pki = Pki::new("srv-bytes");
    let cli = pki.client_config(&pki.client);
    let db = pki.dir.join("bytes.db");
    let port = free_port();
    let cfg_path = write_cfg(&pki, port, &db);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let k = kernel_cfg();

    let f = fields(3, 4, 1, 0, "lock\u{e9}\u{1F600}", D1);
    let committed = line(receipt(&k, fields_watermark(&f)).response_line);
    let next = fields(3, 5, 2, 1, "v2", D2);
    let committed_next = line(receipt(&k, fields_watermark(&next)).response_line);

    {
        let _w = Witness::spawn(&cfg_path).ready(port);
        assert_eq!(
            exchange(addr, &cli, b"{\"op\": \"PING\"}\n"),
            ping_line(&PyStr::from_str(WITNESS_ID))
        );
        assert_eq!(
            exchange(addr, &cli, &query_req(KID)),
            line(query_receipt(&k, None).response_line),
            "no row: the receipt of (0, 0, -1, -1, \"Nil\", \"\")"
        );
        assert_eq!(exchange(addr, &cli, &advance_req(&f, KID)), committed);
        assert_eq!(exchange(addr, &cli, &advance_req(&f, KID)), committed, "replay");
        assert_eq!(
            exchange(addr, &cli, &advance_req(&fields(3, 4, 1, 0, "other", D1), KID)),
            refusal_line("conflicting_equal_sequence_advance")
        );
        assert_eq!(
            exchange(addr, &cli, &advance_req(&fields(3, 3, 1, 0, "x", D1), KID)),
            refusal_line("monotonic_regression")
        );
        assert_eq!(
            exchange(addr, &cli, &query_req(KID)),
            line(query_receipt(&k, Some(&fields_watermark(&f))).response_line)
        );
        // H7 before the op: another key, whatever the op.
        assert_eq!(
            exchange(addr, &cli, &query_req("k-other")),
            refusal_line("cross_validator_spoof_refused")
        );
        assert_eq!(
            exchange(addr, &cli, &advance_req(&f, "k-other")),
            refusal_line("cross_validator_spoof_refused")
        );
        // H8, H9, H17 (SEED ops are unknown to an unanchored witness).
        assert_eq!(
            exchange(addr, &cli, b"{\"op\": \"ADVANCE\", \"v\": 1, \"key_id\": \"k-v1\"}\n"),
            refusal_line("unsupported_protocol")
        );
        assert_eq!(
            exchange(addr, &cli, b"{\"op\": \"ADVANCE\", \"v\": 2, \"key_id\": \"k-v1\"}\n"),
            refusal_line("bad_request")
        );
        for op in ["SEED_CHALLENGE", "SEED", "NOPE"] {
            let req = format!("{{\"op\": \"{op}\", \"key_id\": \"k-v1\"}}\n");
            assert_eq!(exchange(addr, &cli, req.as_bytes()), refusal_line("unknown_op"), "{op}");
        }
        // H3, H4, H5: silence.
        for req in [&b"not json\n"[..], b"[1]\n", b"\xff\n"] {
            assert_eq!(exchange(addr, &cli, req), Vec::<u8>::new());
        }
    }

    // A restart on the same database: the row, and the receipts, survive.
    let _w = Witness::spawn(&cfg_path).ready(port);
    assert_eq!(
        exchange(addr, &cli, &query_req(KID)),
        line(query_receipt(&k, Some(&fields_watermark(&f))).response_line)
    );
    assert_eq!(exchange(addr, &cli, &advance_req(&f, KID)), committed, "replay after restart");
    assert_eq!(exchange(addr, &cli, &advance_req(&next, KID)), committed_next);
    assert_eq!(
        exchange(addr, &cli, &query_req(KID)),
        line(query_receipt(&k, Some(&fields_watermark(&next))).response_line)
    );
}

#[test]
fn unknown_pin_line_when_client_reads_first() {
    let pki = Pki::new("srv-pin");
    let addr = in_process(&pki, "pin");
    let stranger: Leaf = pki.issue("val-v2");
    let mut c = Client::connect(addr, pki.client_config(&stranger));
    c.handshake().expect("handshake: the certificate chains to the CA");
    let (got, end) = c.read_to_end();
    assert_eq!(got, UNAUTHORIZED_PIN_LINE);
    assert_eq!(end, End::EofWithoutCloseNotify);
}

#[test]
fn untrusted_cert_silent() {
    let pki = Pki::new("srv-untrusted");
    let other = Pki::new("srv-other-ca");
    let addr = in_process(&pki, "untrusted");
    // Trusts the witness's CA, but presents a leaf issued by another CA.
    let mut c = Client::connect(addr, pki.client_config(&other.client));
    let hs = c.handshake();
    let (got, end) = if hs.is_ok() {
        c.send(b"{\"op\": \"PING\"}\n");
        c.read_to_end()
    } else {
        (Vec::new(), End::Io(io::ErrorKind::Other))
    };
    assert!(got.is_empty(), "nothing is received: {got:?}");
    assert_ne!(end, End::CloseNotify);
    assert!(
        matches!(end, End::Tls(_) | End::Io(_)),
        "the handshake fails: {end:?}"
    );
}

#[test]
fn ragged_eof_commits_without_reply() {
    let pki = Pki::new("srv-ragged");
    let addr = in_process(&pki, "ragged");
    let cli = pki.client_config(&pki.client);
    let k = kernel_cfg();
    let f = fields(7, 9, 3, 2, "ragged", D2);

    let mut c = Client::connect(addr, cli.clone());
    c.handshake().expect("handshake");
    let mut req = advance_req(&f, KID);
    assert_eq!(req.pop(), Some(b'\n'));
    c.send(&req);
    c.sock.shutdown(Shutdown::Write).expect("tcp FIN without close_notify");
    let (got, end) = c.read_to_end();
    assert!(got.is_empty(), "no line after a ragged EOF: {:?}", String::from_utf8_lossy(&got));
    assert_ne!(end, End::CloseNotify);

    // The ADVANCE was processed and committed.
    assert_eq!(
        exchange(addr, &cli, &query_req(KID)),
        line(query_receipt(&k, Some(&fields_watermark(&f))).response_line)
    );
    // The same request, framed, now replays the committed row.
    assert_eq!(
        exchange(addr, &cli, &advance_req(&f, KID)),
        line(receipt(&k, fields_watermark(&f)).response_line)
    );
}

#[test]
fn clean_eof_without_newline_is_answered() {
    let pki = Pki::new("srv-clean");
    let addr = in_process(&pki, "clean");
    let cli = pki.client_config(&pki.client);
    let mut c = Client::connect(addr, cli);
    c.handshake().expect("handshake");
    c.send(b"{\"op\": \"PING\"}");
    c.conn.send_close_notify();
    c.flush().expect("flush close_notify");
    let (got, end) = c.read_to_end();
    assert_eq!(got, ping_line(&PyStr::from_str(WITNESS_ID)));
    assert_eq!(end, End::EofWithoutCloseNotify);
}

#[test]
fn bind_conflict_exits_nonzero() {
    let pki = Pki::new("srv-bind");
    let port = free_port();
    let cfg_path = write_cfg(&pki, port, &pki.dir.join("bind.db"));
    let first = Witness::spawn(&cfg_path).ready(port);
    let (code, out, err) = Witness::spawn(&cfg_path).exit(Duration::from_secs(10));
    assert_eq!(code, Some(1), "stderr: {err}");
    assert!(out.is_empty(), "nothing on stdout: {out:?}");
    assert_eq!(err.lines().count(), 1, "one line on stderr: {err:?}");
    // The first still serves.
    let cli = pki.client_config(&pki.client);
    assert_eq!(
        exchange(([127, 0, 0, 1], port).into(), &cli, b"{\"op\": \"PING\"}\n"),
        ping_line(&PyStr::from_str(WITNESS_ID))
    );
    drop(first);
}

#[test]
fn startup_failures_exit_1_with_one_line() {
    let pki = Pki::new("srv-start");
    let port = free_port();
    // A config that does not load.
    let bad = pki.dir.join("bad.json");
    std::fs::write(&bad, "{}").expect("write");
    // A database that does not open (its directory is missing), before any bind.
    let no_dir = write_cfg(&pki, port, &pki.dir.join("missing").join("nodir.db"));
    // TLS material that does not load.
    let no_tls = pki.dir.join("no-tls.json");
    let text = std::fs::read_to_string(write_cfg(&pki, port, &pki.dir.join("t.db"))).expect("read");
    let ca = pki.ca_crt.to_str().expect("utf-8");
    std::fs::write(&no_tls, text.replace(ca, "/nonexistent/ca")).expect("write");
    // The port is held for every case, so a start-up that binds before it opens the store or
    // loads the TLS material fails on the bind instead, and its line names the bind.
    let held = TcpListener::bind(("127.0.0.1", port)).expect("hold the port");
    let absent = pki.dir.join("absent.json");
    let cases: [(&Path, &str); 4] = [
        (&bad, "missing witness_id"),
        (&no_dir, "db_path"),
        (&no_tls, "ca_crt"),
        (&absent, "cannot read"),
    ];
    for (cfg, reason) in cases {
        let (code, out, err) = Witness::spawn(cfg).exit(Duration::from_secs(10));
        assert_eq!(code, Some(1), "{}: {err}", cfg.display());
        assert!(out.is_empty());
        assert_eq!(err.lines().count(), 1, "{}: {err:?}", cfg.display());
        assert!(err.contains(reason), "{}: expected {reason:?} in {err:?}", cfg.display());
        assert!(!err.contains("bind"), "{}: failed on the bind: {err:?}", cfg.display());
    }
    drop(held);
}

#[test]
fn witness_refuses_malformed_pin_before_bind() {
    let pki = Pki::new("srv-pin");
    let port = free_port();
    let good = std::fs::read_to_string(write_cfg(&pki, port, &pki.dir.join("p.db"))).expect("read");
    let bad = pki.dir.join("bad-pin.json");
    std::fs::write(&bad, good.replace(&pin_of(&pki.client.crt), "A")).expect("write");
    // The port is held: a witness that bound before it checked the pins would fail on the bind.
    let held = TcpListener::bind(("127.0.0.1", port)).expect("hold the port");
    let (code, out, err) = Witness::spawn(&bad).exit(Duration::from_secs(10));
    assert_eq!(code, Some(1), "stderr: {err}");
    assert!(out.is_empty());
    assert_eq!(
        err,
        format!(
            "woven-witness: config {}: invalid pin_to_key entry 0: malformed pin (need 64 lowercase hex)\n",
            bad.display()
        )
    );
    assert!(!err.contains("bind"));
    drop(held);
}

/// Spec §12.3 "Restart authorization": a marker `<db_path>.quarantined` left by an earlier run,
/// whatever it holds (here: empty), makes the witness exit 3 with one line before it binds.
#[test]
fn quarantine_marker_exits_3_before_bind() {
    let pki = Pki::new("srv-marker");
    let port = free_port();
    let db = pki.dir.join("m.db");
    let cfg_path = write_cfg(&pki, port, &db);
    let marker = pki.dir.join("m.db.quarantined");
    std::fs::write(&marker, b"").expect("plant an empty marker");
    // The port is held: a witness that bound before it checked the marker would fail on the bind.
    let held = TcpListener::bind(("127.0.0.1", port)).expect("hold the port");
    let (code, out, err) = Witness::spawn(&cfg_path).exit(Duration::from_secs(10));
    assert_eq!(code, Some(3), "stderr: {err}");
    assert!(out.is_empty());
    assert_eq!(
        err,
        format!(
            "woven-witness: quarantine marker {} present: operator recovery required\n",
            marker.display()
        )
    );
    assert!(!db.exists(), "the database is not opened");
    drop(held);
    // After operator removal the witness starts and serves.
    std::fs::remove_file(&marker).expect("operator removal");
    let _w = Witness::spawn(&cfg_path).ready(port);
    let cli = pki.client_config(&pki.client);
    assert_eq!(
        exchange(([127, 0, 0, 1], port).into(), &cli, b"{\"op\": \"PING\"}\n"),
        ping_line(&PyStr::from_str(WITNESS_ID))
    );
}

/// Review n3 (spec §12.3, main.rs `fail_with`): with a marker present and a stderr that cannot
/// be written, the witness still exits 3 before it binds. Two stderrs: a pipe whose read end is
/// closed (every write fails with EPIPE: a panicking write exits 101 here, measured with
/// `eprintln!` in `fail_with`; abort, 134, in release), and fd 2 closed by the shell (Rust's
/// runtime reopens a closed standard fd on /dev/null, so this one shows only that the start
/// does not depend on it).
#[test]
fn quarantine_marker_exits_3_with_stderr_unwritable() {
    let pki = Pki::new("srv-marker-epipe");
    let port = free_port();
    let db = pki.dir.join("m.db");
    let cfg_path = write_cfg(&pki, port, &db);
    std::fs::write(pki.dir.join("m.db.quarantined"), b"reason=barrier\n").expect("plant a marker");
    let bin = env!("CARGO_BIN_EXE_woven-witness");
    let (reader, writer) = io::pipe().expect("a pipe");
    drop(reader);
    let broken = Command::new(bin)
        .arg("--witness")
        .arg(&cfg_path)
        .env_remove("WOVEN_BARRIER_DIR")
        .env_remove("WOVEN_BARRIER_ARM")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(writer)
        .status()
        .expect("run woven-witness");
    assert_eq!(broken.code(), Some(3), "stderr a broken pipe: {broken}");
    let closed = Command::new("/bin/sh")
        .arg("-c")
        .arg("exec \"$0\" --witness \"$1\" 2>&-")
        .arg(bin)
        .arg(&cfg_path)
        .env_remove("WOVEN_BARRIER_DIR")
        .env_remove("WOVEN_BARRIER_ARM")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .expect("run woven-witness under sh");
    assert_eq!(closed.code(), Some(3), "stderr closed: {closed}");
    assert!(!db.exists(), "the database is not opened");
    assert!(TcpListener::bind(("127.0.0.1", port)).is_ok(), "nothing was left bound");
}

/// Waits for a `<conn>.<name>.hit` file in `dir`; returns its connection prefix.
#[cfg(feature = "crash-barriers")]
fn wait_hit(dir: &Path, name: &str) -> String {
    let suffix = format!(".{name}.hit");
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        for e in std::fs::read_dir(dir).expect("barrier dir") {
            let file = e.expect("entry").file_name().to_string_lossy().into_owned();
            if let Some(conn) = file.strip_suffix(&suffix) {
                return conn.to_string();
            }
        }
        assert!(Instant::now() < until, "barrier {name} was not hit");
        thread::sleep(Duration::from_millis(5));
    }
}

/// The committed row as another connection reads it, or `None`.
#[cfg(feature = "crash-barriers")]
fn row_height_seq(db: &Path) -> Option<(i64, i64)> {
    let c = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("open read-only");
    c.query_row("SELECT height, max_seq FROM watermarks WHERE key_id=?", [KID], |r| {
        Ok((r.get(0)?, r.get(1)?))
    })
    .ok()
}

impl Client {
    /// The plaintext that arrives within `wait`, without waiting for the connection to end.
    #[cfg(feature = "crash-barriers")]
    fn read_for(&mut self, wait: Duration) -> Vec<u8> {
        let until = Instant::now() + wait;
        let mut out = Vec::new();
        let mut b = [0u8; 4096];
        self.sock.set_read_timeout(Some(Duration::from_millis(50))).expect("timeout");
        while Instant::now() < until {
            while let Ok(n) = self.conn.reader().read(&mut b) {
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&b[..n]);
            }
            match self.read_tls_until(until) {
                Ok(0) => break,
                Ok(_) => {
                    self.conn.process_new_packets().expect("tls");
                }
                // An interruption at the deadline ends the wait as a timeout would.
                Err(e) if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                ) => {}
                Err(e) => panic!("read: {e} ({:?})", e.kind()),
            }
        }
        self.sock.set_read_timeout(Some(IO_DEADLINE)).expect("timeout");
        out
    }
}

/// Spec §5 and §7: B4 before `COMMIT` (the row is not yet visible to another connection), B5
/// after it (visible, nothing sent), B6 after signing (nothing sent), B7 between the two halves
/// of the line. Barrier files are named by the accept counter of the connection.
#[cfg(feature = "crash-barriers")]
#[test]
fn barriers_order_commit_before_receipt() {
    let pki = Pki::new("srv-barriers");
    let port = free_port();
    let db = pki.dir.join("barriers.db");
    let cfg_path = write_cfg(&pki, port, &db);
    let dir = pki.dir.join("barriers");
    std::fs::create_dir(&dir).expect("barrier dir");
    // `ready` makes connection 1; the ADVANCE is connection 2.
    let _w = Witness::spawn_with(&cfg_path, Some((&dir, "B4,B5,B6,B7"))).ready(port);
    let f = fields(4, 4, 0, -1, "b", D1);
    let full = line(receipt(&kernel_cfg(), fields_watermark(&f)).response_line);
    let mut c = Client::connect(([127, 0, 0, 1], port).into(), pki.client_config(&pki.client));
    c.handshake().expect("handshake");
    c.send(&advance_req(&f, KID));
    let go = |name: &str| std::fs::write(dir.join(format!("2.{name}.go")), b"").expect("go");

    assert_eq!(wait_hit(&dir, "B4"), "2");
    assert_eq!(row_height_seq(&db), None, "B4 is before COMMIT");
    go("B4");
    assert_eq!(wait_hit(&dir, "B5"), "2");
    assert_eq!(row_height_seq(&db), Some((4, 4)), "B5 is after COMMIT");
    assert!(c.read_for(Duration::from_millis(300)).is_empty(), "nothing before signing");
    go("B5");
    wait_hit(&dir, "B6");
    assert!(c.read_for(Duration::from_millis(300)).is_empty(), "nothing before sending");
    go("B6");
    wait_hit(&dir, "B7");
    let first = c.read_for(Duration::from_millis(500));
    assert_eq!(first, full[..full.len() / 2].to_vec(), "the first half, then B7");
    go("B7");
    let (rest, end) = c.read_to_end();
    assert_eq!([first, rest].concat(), full);
    assert_eq!(end, End::EofWithoutCloseNotify);
}

/// Controller ruling (M2.1 Task 4, spec §12.5 Sign): barrier BS is hit immediately before the
/// Ed25519 signature is computed, for a receipt and for a QUERY answer, and the signing permit
/// (the store's mutex) is held there: a QUERY on another connection waits, and nothing has been
/// sent. Q6 pauses connection A at BS.
#[cfg(feature = "crash-barriers")]
#[test]
fn barrier_bs_is_inside_the_permit() {
    let pki = Pki::new("srv-bs");
    let port = free_port();
    let db = pki.dir.join("bs.db");
    let cfg_path = write_cfg(&pki, port, &db);
    let dir = pki.dir.join("barriers");
    std::fs::create_dir(&dir).expect("barrier dir");
    // `ready` makes connection 1; the ADVANCE is connection 2, the QUERY connection 3.
    let _w = Witness::spawn_with(&cfg_path, Some((&dir, "BS"))).ready(port);
    let f = fields(4, 4, 0, -1, "b", D1);
    let full = line(receipt(&kernel_cfg(), fields_watermark(&f)).response_line);
    let cli = pki.client_config(&pki.client);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut a = Client::connect(addr, cli.clone());
    a.handshake().expect("handshake");
    a.send(&advance_req(&f, KID));
    assert_eq!(wait_hit(&dir, "BS"), "2");
    assert_eq!(row_height_seq(&db), Some((4, 4)), "BS is after COMMIT");

    let (tx, rx) = std::sync::mpsc::channel();
    let q = thread::spawn(move || tx.send(exchange(addr, &cli, &query_req(KID))).expect("send"));
    assert!(rx.recv_timeout(Duration::from_millis(500)).is_err(), "a QUERY ran while A was at BS");
    assert!(dir.join("2.BS.hit").exists() && !dir.join("3.BS.hit").exists(), "only A is at BS");
    assert!(a.read_for(Duration::from_millis(300)).is_empty(), "nothing sent before signing");
    std::fs::write(dir.join("2.BS.go"), b"").expect("go");
    let (got, _) = a.read_to_end();
    assert_eq!(got, full, "A's receipt, signed at BS");

    // The QUERY's answer is signed at BS too, under its own permit.
    let until = Instant::now() + Duration::from_secs(10);
    while !dir.join("3.BS.hit").exists() {
        assert!(Instant::now() < until, "the QUERY did not reach BS");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "the QUERY answered before BS");
    std::fs::write(dir.join("3.BS.go"), b"").expect("go");
    let want = line(query_receipt(&kernel_cfg(), Some(&fields_watermark(&f))).response_line);
    assert_eq!(rx.recv_timeout(Duration::from_secs(10)).expect("the QUERY's answer"), want);
    q.join().expect("query thread");
}

/// The JSON object messages `cargo build --message-format=json` prints for `woven-witness`'s
/// binary: the `executable` path.
fn release_executable(messages: &str) -> PathBuf {
    let mut found = None;
    for msg in messages.lines() {
        let Ok(v) = pyjson::loads(msg) else { continue };
        let is_artifact = matches!(v.get("reason"), Some(Value::Str(s)) if s.eq_str("compiler-artifact"));
        let is_ours = matches!(
            v.get("target").and_then(|t| t.get("name")),
            Some(Value::Str(s)) if s.eq_str("woven-witness")
        );
        if let (true, true, Some(Value::Str(exe))) = (is_artifact, is_ours, v.get("executable")) {
            let text: String = exe.0.iter().map(|&c| char::from_u32(c).expect("scalar")).collect();
            found = Some(PathBuf::from(text));
        }
    }
    found.expect("cargo reported the woven-witness executable")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn release_has_no_barriers() {
    // The release binary is built here with the release profile and default features, into a
    // target directory of its own under CARGO_TARGET_TMPDIR. A separate target directory never
    // waits on the lock of the build that runs this test (also under `cargo test --release`),
    // and it persists, so later runs are incremental.
    let kernel = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("kernel/");
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("release-barrier-check");
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string()));
    // The variables cargo sets for this test process describe this crate. Build scripts that
    // track them (ring's tracks CARGO_MANIFEST_DIR and CARGO_PKG_*) would rebuild every time.
    for (key, _) in std::env::vars_os() {
        let k = key.to_string_lossy();
        if k == "OUT_DIR"
            || ["CARGO_MANIFEST_", "CARGO_PKG_", "CARGO_CRATE_", "CARGO_BIN_", "CARGO_CFG_"]
                .iter()
                .any(|p| k.starts_with(p))
            || ["CARGO_FEATURE_", "CARGO_TARGET_TMPDIR", "CARGO_PRIMARY_PACKAGE"]
                .iter()
                .any(|p| k.starts_with(p))
        {
            cmd.env_remove(&key);
        }
    }
    let out = cmd
        .current_dir(kernel)
        .args(["build", "--locked", "--offline", "--release", "-p", "woven-witness"])
        .args(["--message-format=json-render-diagnostics", "--target-dir"])
        .arg(&target)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .stderr(Stdio::inherit())
        .output()
        .expect("run cargo build --release");
    assert!(out.status.success(), "release build failed: {}", out.status);
    let exe = release_executable(&String::from_utf8(out.stdout).expect("utf-8"));
    let bytes = std::fs::read(&exe).expect("read the release binary");
    for needle in [&b"WOVEN_BARRIER_DIR"[..], b"WOVEN_BARRIER_ARM", b".hit"] {
        assert!(
            !contains(&bytes, needle),
            "release binary {} contains {:?}",
            exe.display(),
            String::from_utf8_lossy(needle)
        );
    }
    // A positive control: the same search finds the barriers in a build that has them.
    if cfg!(feature = "crash-barriers") {
        let test_bin = std::fs::read(env!("CARGO_BIN_EXE_woven-witness")).expect("read");
        assert!(contains(&test_bin, b"WOVEN_BARRIER_DIR"));
        assert!(contains(&test_bin, b".hit"));
    }
}

//! Task 4: the record-granular TLS stream (spec §4.1 Close and the H2 race, §4.2, §4.3 layer 1).
//! Each test runs the witness's `RecordStream` against an in-process `rustls` client (ring
//! provider) with certificates made by the `openssl` CLI as the runner's `MeshPKI` makes them.

mod common;

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, ServerConfig};
use woven_witness::framing::read_frame;
use woven_witness::tls::{RecordStream, Recv, server_config, split_records};

use common::{Pki, server_name};

const TWO_S: Duration = Duration::from_secs(2);

fn setup(tag: &str) -> (Pki, Arc<ServerConfig>, Arc<ClientConfig>) {
    let pki = Pki::new(tag);
    let cfg = server_config(&pki.ca_crt, &pki.server.crt, &pki.server.key)
        .expect("server config from the factory's certificates");
    let cli = pki.client_config(&pki.client);
    (pki, cfg, cli)
}

/// Binds a listener and runs `f` on it in a server thread.
fn server<T: Send + 'static>(
    f: impl FnOnce(TcpListener) -> T + Send + 'static,
) -> (SocketAddr, JoinHandle<T>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    (addr, thread::spawn(move || f(l)))
}

/// Accepts one TCP connection and completes the TLS handshake under the 2 s deadline.
fn accept_one(l: &TcpListener, cfg: Arc<ServerConfig>) -> RecordStream {
    let (sock, _) = l.accept().expect("tcp accept");
    match RecordStream::accept(cfg, sock, TWO_S) {
        Ok(s) => s,
        Err(e) => panic!("handshake failed: {e}"),
    }
}

fn data(r: io::Result<Recv>) -> Vec<u8> {
    match r {
        Ok(Recv::Data(d)) => d,
        Ok(Recv::Eof { ragged }) => panic!("unexpected EOF (ragged {ragged})"),
        Err(e) => panic!("recv failed: {e}"),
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

impl Client {
    fn connect(addr: SocketAddr, cfg: Arc<ClientConfig>) -> Client {
        let sock = TcpStream::connect(addr).expect("connect");
        sock.set_nodelay(true).expect("nodelay");
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        let conn = ClientConnection::new(cfg, server_name()).expect("client connection");
        Client { conn, sock }
    }

    fn flush(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.sock)?;
        }
        Ok(())
    }

    /// Runs the client handshake. With `early`, those plaintext bytes are queued as soon as the
    /// client's side completes, so they leave in the same write as the client's `Finished`.
    fn handshake(&mut self, early: Option<&[u8]>) -> io::Result<()> {
        loop {
            if !self.conn.is_handshaking() {
                if let Some(d) = early {
                    self.conn.writer().write_all(d)?;
                }
                return self.flush();
            }
            self.flush()?;
            if self.conn.read_tls(&mut self.sock)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.conn.process_new_packets().map_err(io::Error::other)?;
        }
    }

    /// One `send`: rustls makes records of at most 2^14 plaintext bytes from it.
    fn send(&mut self, data: &[u8]) {
        let mut off = 0;
        while off < data.len() {
            off += self
                .conn
                .writer()
                .write(&data[off..])
                .expect("plaintext write");
            self.flush().expect("flush");
        }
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
            if let Err(e) = self.conn.read_tls(&mut self.sock) {
                return (out, End::Io(e.kind()));
            }
            if let Err(e) = self.conn.process_new_packets() {
                return (out, End::Tls(e.to_string()));
            }
        }
    }
}

/// A raw TCP relay between the client and the server. It forwards the client's bytes record by
/// record; while `arm` is set, the next client record is written to the server in four pieces
/// 0.9 s apart (then `arm` clears). Server-to-client bytes are copied as they come.
struct Relay {
    addr: SocketAddr,
    arm: Arc<AtomicBool>,
    done: JoinHandle<()>,
}

fn relay(upstream: SocketAddr, armed: bool) -> Relay {
    let l = TcpListener::bind("127.0.0.1:0").expect("relay bind");
    let addr = l.local_addr().expect("relay addr");
    let arm = Arc::new(AtomicBool::new(armed));
    let flag = arm.clone();
    let done = thread::spawn(move || {
        let (mut down, _) = l.accept().expect("relay accept");
        let mut up = TcpStream::connect(upstream).expect("relay connect");
        down.set_nodelay(true).expect("nodelay");
        up.set_nodelay(true).expect("nodelay");
        let mut down_w = down.try_clone().expect("clone");
        let mut up_r = up.try_clone().expect("clone");
        let back = thread::spawn(move || {
            let _ = io::copy(&mut up_r, &mut down_w);
            let _ = down_w.shutdown(Shutdown::Write);
        });
        loop {
            let mut rec = vec![0u8; 5];
            if down.read_exact(&mut rec).is_err() {
                break;
            }
            let len = usize::from(u16::from_be_bytes([rec[3], rec[4]]));
            rec.resize(5 + len, 0);
            if down.read_exact(&mut rec[5..]).is_err() {
                break;
            }
            let pieces: Vec<&[u8]> = if flag.swap(false, Ordering::SeqCst) {
                rec.chunks(rec.len().div_ceil(4)).collect()
            } else {
                vec![&rec[..]]
            };
            let mut failed = false;
            for (i, p) in pieces.iter().enumerate() {
                if i > 0 {
                    thread::sleep(Duration::from_millis(900));
                }
                if up.write_all(p).is_err() {
                    failed = true;
                    break;
                }
            }
            if failed {
                break;
            }
        }
        let _ = up.shutdown(Shutdown::Write);
        let _ = back.join();
    });
    Relay { addr, arm, done }
}

fn assert_two_seconds(elapsed: Duration) {
    let s = elapsed.as_secs_f64();
    assert!(
        (1.8..=2.2).contains(&s),
        "expected 2.0 ± 0.2 s, got {s:.3} s"
    );
}

#[test]
fn chunks_are_record_granular() {
    let (_pki, cfg, cli) = setup("granular");
    let (sent_tx, sent_rx) = mpsc::channel::<()>();
    let (addr, srv) = server(move |l| {
        let mut s = accept_one(&l, cfg);
        sent_rx.recv().expect("client sent");
        thread::sleep(Duration::from_millis(100));
        let a = data(s.recv(4096, TWO_S));
        let b = data(s.recv(4096, TWO_S));
        (a, b)
    });
    let mut c = Client::connect(addr, cli);
    c.handshake(None).expect("handshake");
    c.send(b"abcd");
    c.send(b"efghi");
    sent_tx.send(()).expect("signal");
    let (a, b) = srv.join().expect("server thread");
    assert_eq!(a, b"abcd");
    assert_eq!(b, b"efghi");
}

#[test]
fn big_record_chunks() {
    let (_pki, cfg, cli) = setup("big");
    let (addr, srv) = server(move |l| {
        let mut s = accept_one(&l, cfg);
        (0..3)
            .map(|_| data(s.recv(4096, TWO_S)).len())
            .collect::<Vec<_>>()
    });
    let mut c = Client::connect(addr, cli);
    c.handshake(None).expect("handshake");
    c.send(&vec![b'x'; 10_001]);
    assert_eq!(srv.join().expect("server thread"), vec![4096, 4096, 1809]);
}

#[test]
fn recv_deadline_spans_raw_reads() {
    let (_pki, cfg, cli) = setup("recvdl");
    let (ready_tx, ready_rx) = mpsc::channel::<()>();
    let (addr, srv) = server(move |l| {
        let mut s = accept_one(&l, cfg);
        ready_tx.send(()).expect("signal");
        let t = Instant::now();
        let r = s.recv(4096, TWO_S);
        let elapsed = t.elapsed();
        (r.map(|_| ()).map_err(|e| e.kind()), elapsed)
    });
    let rl = relay(addr, false);
    let mut c = Client::connect(rl.addr, cli);
    c.handshake(None).expect("handshake");
    ready_rx.recv().expect("server accepted");
    rl.arm.store(true, Ordering::SeqCst);
    c.send(&[b'y'; 100]);
    let (r, elapsed) = srv.join().expect("server thread");
    assert_eq!(r, Err(io::ErrorKind::TimedOut));
    assert_two_seconds(elapsed);
    drop(c);
    rl.done.join().expect("relay thread");
}

#[test]
fn handshake_deadline_total() {
    let (_pki, cfg, cli) = setup("hsdl");
    let (addr, srv) = server(move |l| {
        let (sock, _) = l.accept().expect("tcp accept");
        let t = Instant::now();
        let r = RecordStream::accept(cfg, sock, TWO_S);
        let elapsed = t.elapsed();
        (r.map(|_| ()).map_err(|e| e.kind()), elapsed)
    });
    let rl = relay(addr, true);
    let client = thread::spawn(move || {
        let mut c = Client::connect(rl.addr, cli);
        let _ = c.handshake(None);
        rl
    });
    let (r, elapsed) = srv.join().expect("server thread");
    assert_eq!(r, Err(io::ErrorKind::TimedOut));
    assert_two_seconds(elapsed);
    let rl = client.join().expect("client thread");
    rl.done.join().expect("relay thread");
}

#[test]
fn whole_records_every_1_5_s() {
    let (_pki, cfg, cli) = setup("every15");
    let (addr, srv) = server(move |l| {
        let mut s = accept_one(&l, cfg);
        let t = Instant::now();
        let r = read_frame(&mut s).map_err(|e| e.kind());
        (r, t.elapsed())
    });
    let mut c = Client::connect(addr, cli);
    c.handshake(None).expect("handshake");
    c.send(b"{\"op\":");
    thread::sleep(Duration::from_millis(1500));
    c.send(b"\"PING\"");
    thread::sleep(Duration::from_millis(1500));
    c.send(b"}\n");
    let (r, elapsed) = srv.join().expect("server thread");
    assert_eq!(r, Ok((b"{\"op\":\"PING\"}\n".to_vec(), false)));
    assert!(
        elapsed >= Duration::from_millis(2900),
        "frame ended early: {elapsed:?}"
    );
}

#[test]
fn ragged_eof() {
    let (_pki, cfg, cli) = setup("ragged");
    let (addr, srv) = server(move |l| {
        let mut s = accept_one(&l, cfg);
        let frame = read_frame(&mut s).map_err(|e| e.kind());
        let sent = s.send_all(b"{\"ok\": true}\n", TWO_S).map_err(|e| e.kind());
        (frame, sent)
    });
    let mut c = Client::connect(addr, cli);
    c.handshake(None).expect("handshake");
    c.send(b"{\"op\":\"PING\"}");
    c.sock.shutdown(Shutdown::Write).expect("tcp FIN");
    let (frame, sent) = srv.join().expect("server thread");
    assert_eq!(frame, Ok((b"{\"op\":\"PING\"}".to_vec(), true)));
    assert!(sent.is_err(), "send_all after a ragged EOF must fail");
    assert_eq!(c.read_to_end(), (Vec::new(), End::EofWithoutCloseNotify));
}

#[test]
fn clean_eof() {
    let (_pki, cfg, cli) = setup("clean");
    let (addr, srv) = server(move |l| {
        let mut s = accept_one(&l, cfg);
        let frame = read_frame(&mut s).map_err(|e| e.kind());
        let sent = s.send_all(b"{\"ok\": true}\n", TWO_S).map_err(|e| e.kind());
        (frame, sent)
    });
    let mut c = Client::connect(addr, cli);
    c.handshake(None).expect("handshake");
    c.send(b"{\"op\":\"PING\"}");
    c.conn.send_close_notify();
    c.flush().expect("flush close_notify");
    let (frame, sent) = srv.join().expect("server thread");
    assert_eq!(frame, Ok((b"{\"op\":\"PING\"}".to_vec(), false)));
    assert_eq!(sent, Ok(()));
    // The line arrives, and the server closes without a close_notify of its own.
    assert_eq!(
        c.read_to_end(),
        (b"{\"ok\": true}\n".to_vec(), End::EofWithoutCloseNotify)
    );
}

#[test]
fn no_read_past_finished() {
    let (_pki, cfg, cli) = setup("rst");
    let (addr, srv) = server(move |l| {
        let s = accept_one(&l, cfg);
        let had_leaf = s.leaf_der().is_some();
        drop(s);
        had_leaf
    });
    let mut c = Client::connect(addr, cli);
    c.handshake(Some(&[b'z'; 100])).expect("handshake");
    assert!(
        srv.join().expect("server thread"),
        "accept must expose the client leaf"
    );
    thread::sleep(Duration::from_millis(200));
    let (got, end) = c.read_to_end();
    assert!(got.is_empty(), "no plaintext was sent");
    assert_eq!(end, End::Io(io::ErrorKind::ConnectionReset));
}

#[test]
fn frame_cap() {
    let (_pki, cfg, cli) = setup("cap");
    let (addr, srv) = server(move |l| {
        let mut s = accept_one(&l, cfg);
        read_frame(&mut s)
            .map(|(f, ragged)| (f.len(), ragged))
            .map_err(|e| e.kind())
    });
    let mut c = Client::connect(addr, cli);
    c.handshake(None).expect("handshake");
    // One send of 65,535 bytes: TLS caps a record at 2^14 plaintext bytes, so this is
    // 16384/16384/16384/16383 on the wire. Then a 4,096-byte record. No newline anywhere.
    c.send(&vec![b'a'; 65_535]);
    c.send(&[b'b'; 4096]);
    c.send(&[b'c'; 4096]);
    assert_eq!(srv.join().expect("server thread"), Ok((69_631, false)));
}

/// The frame `read_frame` makes of one 9,000-byte record with newlines at `newlines`.
fn frame_of_record(tag: &str, newlines: &[usize]) -> (Vec<u8>, Vec<u8>) {
    let (_pki, cfg, cli) = setup(tag);
    let (addr, srv) = server(move |l| {
        let mut s = accept_one(&l, cfg);
        read_frame(&mut s).map_err(|e| e.kind())
    });
    let mut c = Client::connect(addr, cli);
    c.handshake(None).expect("handshake");
    let mut rec = vec![b'q'; 9000];
    for &i in newlines {
        rec[i] = b'\n';
    }
    c.send(&rec);
    let (frame, ragged) = srv.join().expect("server thread").expect("frame");
    assert!(!ragged);
    (frame, rec)
}

#[test]
fn newline_at_chunk_boundary() {
    // A newline at offset 100 is not a chunk end, so it does not end the frame (a loop that
    // stops at the first newline would give 101 bytes); the one at 4095 ends the first chunk.
    let (frame, rec) = frame_of_record("nl4095", &[100, 4095]);
    assert_eq!(frame.len(), 4096);
    assert_eq!(frame, rec[..4096].to_vec());
    // With the second newline at 8191, the first chunk holds a newline but does not end in one,
    // so reading goes on to the end of the second chunk (a loop that stops once the buffer
    // contains a newline would give 4,096 bytes).
    let (frame, rec) = frame_of_record("nl8191", &[100, 8191]);
    assert_eq!(frame.len(), 8192);
    assert_eq!(frame, rec[..8192].to_vec());
}

/// What one raw connection that sends `data` as its first bytes (and then nothing, keeping its
/// socket open) gets: the server's `accept` result and its duration, then every byte the client
/// received and how its stream ended (`Ok` for a FIN).
struct RawFirst {
    accept: Result<(), io::ErrorKind>,
    elapsed: Duration,
    got: Vec<u8>,
    end: Result<(), io::ErrorKind>,
}

fn raw_first(tag: &str, data: &[u8], deadline: Duration) -> RawFirst {
    let (_pki, cfg, _cli) = setup(tag);
    let (addr, srv) = server(move |l| {
        let (sock, _) = l.accept().expect("tcp accept");
        let t = Instant::now();
        let r = RecordStream::accept(cfg, sock, deadline);
        let elapsed = t.elapsed();
        (r.map(|_| ()).map_err(|e| e.kind()), elapsed)
    });
    let mut raw = TcpStream::connect(addr).expect("connect");
    raw.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    raw.write_all(data).expect("write");
    let (accept, elapsed) = srv.join().expect("server thread");
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    let end = loop {
        match raw.read(&mut b) {
            Ok(0) => break Ok(()),
            Ok(n) => got.extend_from_slice(&b[..n]),
            Err(e) => break Err(e.kind()),
        }
    };
    RawFirst {
        accept,
        elapsed,
        got,
        end,
    }
}

/// A plaintext handshake record header (TLS 1.0 record version, as a ClientHello carries) with
/// body length `len`, followed by `body` bytes of its body.
fn hs_header(version_major: u8, len: u16, body: usize) -> Vec<u8> {
    let mut v = vec![22, version_major, 1];
    v.extend_from_slice(&len.to_be_bytes());
    v.extend(std::iter::repeat_n(0u8, body));
    v
}

#[test]
fn non_tls_header_fails_at_once() {
    // "GET /" claims a record of 0x202f = 8,239 bytes; only 21 more bytes ever come. Its
    // version byte is "E", so on the first record nothing is sent (measured on the reference:
    // read of the 5-byte header, then close).
    let r = raw_first("nontls", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", TWO_S);
    assert_eq!(r.accept, Err(io::ErrorKind::InvalidData));
    assert!(
        r.elapsed < Duration::from_millis(500),
        "the header alone must fail the handshake, took {:?}",
        r.elapsed
    );
    assert_eq!(
        r.got, b"",
        "nothing is sent on a first record that is not TLS"
    );
    assert!(
        matches!(r.end, Ok(()) | Err(io::ErrorKind::ConnectionReset)),
        "expected the connection closed, got {:?}",
        r.end
    );
}

#[test]
fn bad_version_first_record_sends_nothing() {
    // The reference's F17-on-the-first-record probe: record version 0x0401, a 2,000-byte body.
    let r = raw_first("ver04", &hs_header(4, 2000, 2000), TWO_S);
    assert_eq!(r.accept, Err(io::ErrorKind::InvalidData));
    assert!(
        r.elapsed < Duration::from_millis(500),
        "took {:?}",
        r.elapsed
    );
    assert_eq!(r.got, b"", "no alert on a first record with a bad version");
    // The body was never read, so the close is an RST.
    assert_eq!(r.end, Err(io::ErrorKind::ConnectionReset));
}

#[test]
fn oversize_plaintext_first_record_gets_record_overflow() {
    const RECORD_OVERFLOW: &[u8] = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x16];
    // Measured on the reference: the length check comes before the content-type check, so a
    // non-handshake first record gets the same alert.
    let mut cases: Vec<(u8, u16)> = vec![(22, 16_385), (22, 16_641)];
    cases.extend([
        (24, 16_385),
        (24, 16_641),
        (23, 16_385),
        (23, 16_641),
        (21, 16_385),
    ]);
    for (typ, len) in cases {
        let mut data = hs_header(3, len, 100);
        data[0] = typ;
        let r = raw_first("overflow", &data, TWO_S);
        assert_eq!(
            r.accept,
            Err(io::ErrorKind::InvalidData),
            "type {typ} len {len}"
        );
        assert!(
            r.elapsed < Duration::from_millis(500),
            "type {typ} len {len}: took {:?}",
            r.elapsed
        );
        assert_eq!(
            r.got, RECORD_OVERFLOW,
            "len {len}: a plaintext record_overflow alert"
        );
        assert_eq!(
            r.end,
            Err(io::ErrorKind::ConnectionReset),
            "len {len}: body unread"
        );
    }
    // 16,384 is within the plaintext limit: the witness waits for the body.
    let r = raw_first(
        "plainmax",
        &hs_header(3, 16_384, 0),
        Duration::from_millis(500),
    );
    assert_eq!(r.accept, Err(io::ErrorKind::TimedOut));
    assert_eq!(r.got, b"");
}

#[test]
fn encrypted_record_limit_is_16640() {
    for (len, expect) in [
        (16_640u16, io::ErrorKind::TimedOut),
        (16_641, io::ErrorKind::InvalidData),
    ] {
        let (_pki, cfg, cli) = setup("enclimit");
        let (addr, srv) = server(move |l| {
            let mut s = accept_one(&l, cfg);
            s.recv(4096, Duration::from_millis(500))
                .map(|_| ())
                .map_err(|e| e.kind())
        });
        let mut c = Client::connect(addr, cli);
        c.handshake(None).expect("handshake");
        let mut hdr = vec![23, 3, 3];
        hdr.extend_from_slice(&len.to_be_bytes());
        c.sock.write_all(&hdr).expect("header");
        assert_eq!(srv.join().expect("server thread"), Err(expect), "len {len}");
    }
}

#[test]
fn split_records_cuts_at_record_boundaries() {
    let rec = |typ: u8, n: usize| {
        let mut v = vec![typ, 3, 3];
        v.extend_from_slice(&u16::try_from(n).expect("len").to_be_bytes());
        v.extend(std::iter::repeat_n(0xab, n));
        v
    };
    let (a, b, c) = (rec(23, 87), rec(23, 87), rec(23, 68));
    let all = [a.clone(), b.clone(), c.clone()].concat();
    assert_eq!(split_records(&all), vec![&a[..], &b[..], &c[..]]);
    assert_eq!(split_records(&a), vec![&a[..]]);
    assert_eq!(split_records(&rec(21, 0)), vec![&rec(21, 0)[..]]);
    assert!(split_records(&[]).is_empty());
    // A tail that is not a whole record is written as it is, never dropped.
    let partial = [&a[..], &b[..10]].concat();
    assert_eq!(split_records(&partial), vec![&a[..], &b[..10]]);
}

/// The child half of `post_handshake_records_leave_in_separate_writes`, run under strace by
/// it. Without its environment it does nothing.
#[test]
#[ignore = "run by post_handshake_records_leave_in_separate_writes"]
fn strace_child_server() {
    let (Ok(port_file), Ok(ca), Ok(crt), Ok(key)) = (
        std::env::var("WOVEN_T8A_PORT_FILE"),
        std::env::var("WOVEN_T8A_CA"),
        std::env::var("WOVEN_T8A_CRT"),
        std::env::var("WOVEN_T8A_KEY"),
    ) else {
        return;
    };
    let cfg = server_config(ca.as_ref(), crt.as_ref(), key.as_ref()).expect("server config");
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    std::fs::write(&port_file, port.to_string()).expect("port file");
    let mut s = accept_one(&l, cfg);
    s.send_all(&long_line(), TWO_S).expect("send");
}

/// A 20,000-byte reply line: two records (TLS caps a record at 2^14 plaintext bytes).
fn long_line() -> Vec<u8> {
    let mut v = b"{\"ok\": true, \"pad\": \"".to_vec();
    v.resize(20_000 - 3, b'x');
    v.extend_from_slice(b"\"}\n");
    v
}

/// The record sizes (header included) in a raw TLS byte stream, parsed here independently of
/// the code under test.
fn record_sizes(raw: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 5 <= raw.len() {
        let n = 5 + usize::from(u16::from_be_bytes([raw[i + 3], raw[i + 4]]));
        out.push(n);
        i += n;
    }
    assert_eq!(i, raw.len(), "the stream is whole records");
    out
}

/// The byte counts of the write-family syscalls on sockets (fd > 2) in an strace log.
fn socket_writes(log: &str) -> Vec<usize> {
    log.lines()
        .filter_map(|l| {
            // "PID  name(fd, ...) = ret" (strace -f pads the pid).
            let call = l.split_once(' ').map_or(l, |(_, rest)| rest).trim_start();
            let (name, args) = call.split_once('(')?;
            if !["write", "writev", "sendto", "sendmsg"].contains(&name) {
                return None;
            }
            let fd: u32 = args.split(',').next()?.trim().parse().ok()?;
            let ret: usize = l.rsplit_once(" = ")?.1.trim().parse().ok()?;
            // Only writes that start with a TLS 1.2-format record header (types 20 to 23,
            // version 0x0303), as strace escapes them: not the child's port file.
            let data = &args[args.find('"')? + 1..];
            let tls = ["\\24\\3\\3", "\\25\\3\\3", "\\26\\3\\3", "\\27\\3\\3"]
                .iter()
                .any(|h| data.starts_with(h));
            (fd > 2 && tls).then_some(ret)
        })
        .collect()
}

#[test]
fn post_handshake_records_leave_in_separate_writes() {
    // OpenSSL (the reference, measured with strace) writes the handshake flight in one write
    // and then each record in its own: ticket, ticket, then each record of the reply. Run the
    // witness's stream in a child process under strace and compare its socket writes with the
    // records received. (rustls puts both tickets in one record, so there is one ticket write.)
    if Command::new("strace").arg("-V").output().is_err() {
        eprintln!("SKIP post_handshake_records_leave_in_separate_writes: strace is not installed");
        return;
    }
    let pki = Pki::new("strace");
    let port_file = pki.dir.join("port");
    let trace = pki.dir.join("trace");
    let mut child = Command::new("strace")
        .args(["-f", "-qq", "-e", "trace=write,writev,sendto,sendmsg", "-o"])
        .arg(&trace)
        .arg("--")
        .arg(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            "strace_child_server",
            "--ignored",
            "--test-threads=1",
        ])
        .env("WOVEN_T8A_PORT_FILE", &port_file)
        .env("WOVEN_T8A_CA", &pki.ca_crt)
        .env("WOVEN_T8A_CRT", &pki.server.crt)
        .env("WOVEN_T8A_KEY", &pki.server.key)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn strace");
    let end = Instant::now() + Duration::from_secs(20);
    let port: u16 = loop {
        if let Some(p) = std::fs::read_to_string(&port_file)
            .ok()
            .and_then(|t| t.trim().parse().ok())
        {
            break p;
        }
        assert!(Instant::now() < end, "the child server never started");
        thread::sleep(Duration::from_millis(20));
    };
    // The client reads everything raw (to see the records) and feeds rustls from that copy.
    let sock = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let mut c = Client {
        conn: ClientConnection::new(pki.client_config(&pki.client), server_name())
            .expect("client connection"),
        sock,
    };
    let mut raw = Vec::new();
    let mut line = Vec::new();
    let mut b = [0u8; 65536];
    loop {
        c.flush().expect("flush");
        let n = match c.sock.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        raw.extend_from_slice(&b[..n]);
        let mut slice = &b[..n];
        while !slice.is_empty() {
            c.conn.read_tls(&mut slice).expect("read_tls");
            c.conn.process_new_packets().expect("client tls");
            let mut p = [0u8; 4096];
            while let Ok(k @ 1..) = c.conn.reader().read(&mut p) {
                line.extend_from_slice(&p[..k]);
            }
        }
    }
    assert_eq!(line, long_line());
    assert!(
        child.wait().expect("strace").success(),
        "the child server failed"
    );
    let writes = socket_writes(&std::fs::read_to_string(&trace).expect("trace"));
    let records = record_sizes(&raw);
    // The first write is the whole flight: some prefix of the records.
    let flight = writes.first().copied().expect("no socket writes traced");
    let mut sum = 0;
    let k = records
        .iter()
        .position(|&r| {
            sum += r;
            sum == flight
        })
        .expect("the first write is not a whole number of records")
        + 1;
    assert_eq!(
        &writes[1..],
        &records[k..],
        "after the flight, one write per record (writes {writes:?}, records {records:?})"
    );
    assert!(
        records.len() - k >= 3,
        "the tickets and the line's two records: {records:?}"
    );
}

/// A first record: content type `typ`, record version `v`, then `len` zero bytes of body.
fn first_record(typ: u8, v: [u8; 2], len: u16) -> Vec<u8> {
    let mut out = vec![typ, v[0], v[1]];
    out.extend_from_slice(&len.to_be_bytes());
    out.extend(std::iter::repeat_n(0u8, usize::from(len)));
    out
}

/// A plaintext fatal alert record: record version `v`, description `desc`.
fn alert(v: [u8; 2], desc: u8) -> Vec<u8> {
    vec![0x15, v[0], v[1], 0, 2, 2, desc]
}

#[test]
fn first_record_type_other_than_handshake_gets_unexpected_message() {
    // Measured on the reference (strace): the whole body is read, then one write of a plaintext
    // unexpected_message alert carrying the record's own version, then a close; nothing is left
    // unread, so the client sees a FIN.
    let cases: Vec<(Vec<u8>, [u8; 2])> = vec![
        (first_record(0, [3, 1], 2000), [3, 1]),
        (first_record(19, [3, 1], 2000), [3, 1]),
        (first_record(24, [3, 1], 2000), [3, 1]),
        (first_record(25, [3, 1], 2000), [3, 1]),
        (first_record(24, [3, 1], 0), [3, 1]),
        (first_record(23, [3, 3], 2000), [3, 3]),
        (first_record(23, [3, 3], 16_384), [3, 3]),
        (first_record(21, [3, 3], 16_384), [3, 3]),
        // The high bit set with a third byte other than 1 is not SSLv2.
        (first_record(0x80, [3, 2], 2000), [3, 2]),
        (first_record(0xff, [3, 3], 2000), [3, 3]),
        (vec![0x14, 3, 3, 0, 1, 1], [3, 3]),
        (vec![0x15, 3, 3, 0, 2, 1, 0], [3, 3]),
        (vec![0x15, 3, 3, 0, 2, 2, 0x28], [3, 3]),
    ];
    for (data, v) in cases {
        let head = format!("{:02x?}", &data[..5]);
        let r = raw_first("type", &data, TWO_S);
        assert_eq!(r.accept, Err(io::ErrorKind::InvalidData), "{head}");
        assert_eq!(r.got, alert(v, 10), "{head}: unexpected_message");
        assert_eq!(r.end, Ok(()), "{head}: the body was read, so a FIN");
    }
}

#[test]
fn first_record_empty_handshake_sends_nothing() {
    // Measured on the reference: the 5-byte header is read, then a close with nothing sent.
    let r = raw_first("hs0", &first_record(22, [3, 1], 0), TWO_S);
    assert_eq!(r.accept, Err(io::ErrorKind::InvalidData));
    assert_eq!(r.got, b"");
    assert_eq!(r.end, Ok(()));
}

/// An SSLv2-format ClientHello record (2-byte header with the high bit set; msg_type 1).
fn v2(ver: u16, cs: &[u8], sid: &[u8], chal: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut body = vec![1];
    for n in [usize::from(ver), cs.len(), sid.len(), chal.len()] {
        body.extend_from_slice(&u16::try_from(n).expect("u16").to_be_bytes());
    }
    for part in [cs, sid, chal, extra] {
        body.extend_from_slice(part);
    }
    let n = u16::try_from(body.len()).expect("u16");
    let mut out = vec![0x80 | (n >> 8) as u8, (n & 0xff) as u8];
    out.extend(body);
    out
}

/// (name, record, alert description, how the stream ends).
type Sslv2Case = (&'static str, Vec<u8>, u8, Result<(), io::ErrorKind>);

#[test]
fn sslv2_first_record_answers() {
    // OpenSSL takes a first record with the high bit set and a third byte of 1 as an SSLv2
    // ClientHello. Every answer is a plaintext alert with record version 0x0303 (measured).
    let suite: &[u8] = &[0, 0, 0x2f];
    let zeros = |head: &[u8], n: usize| [head, &vec![0u8; n][..]].concat();
    let cases: Vec<Sslv2Case> = vec![
        (
            "well formed",
            v2(0x0303, suite, &[], &[7; 16], &[]),
            0x46,
            Ok(()),
        ),
        ("all lengths 0", zeros(&[0x80, 0x09, 0x01], 8), 0x46, Ok(())),
        (
            "no challenge",
            v2(0x0303, suite, &[], &[], &[]),
            0x46,
            Ok(()),
        ),
        (
            "version 0x0002",
            v2(0x0002, suite, &[], &[7; 16], &[]),
            0x46,
            Ok(()),
        ),
        (
            "session id 33",
            v2(0x0303, suite, &[0; 33], &[7; 16], &[]),
            0x2f,
            Ok(()),
        ),
        (
            "session id 32",
            v2(0x0303, suite, &[0; 32], &[7; 16], &[]),
            0x46,
            Ok(()),
        ),
        (
            "trailing byte",
            v2(0x0303, suite, &[], &[7; 16], &[0]),
            0x32,
            Ok(()),
        ),
        (
            "lengths short",
            zeros(&[0x80, 0x2e, 0x01], 45),
            0x32,
            Ok(()),
        ),
        (
            "record of 16,384",
            zeros(&[0xc0, 0x00, 0x01], 16_383),
            0x32,
            Ok(()),
        ),
        // Under 9 or over 16,384 bytes: the alert comes from the header, the rest is unread.
        (
            "record of 8",
            zeros(&[0x80, 0x08, 0x01], 7),
            0x32,
            Err(io::ErrorKind::ConnectionReset),
        ),
        (
            "record of 16,385",
            zeros(&[0xc0, 0x01, 0x01], 16_384),
            0x16,
            Err(io::ErrorKind::ConnectionReset),
        ),
        (
            "ff 03 01",
            zeros(&[0xff, 0x03, 0x01, 0x07, 0xd0], 2000),
            0x16,
            Err(io::ErrorKind::ConnectionReset),
        ),
    ];
    for (name, data, desc, end) in cases {
        let r = raw_first("sslv2", &data, TWO_S);
        assert_eq!(r.accept, Err(io::ErrorKind::InvalidData), "{name}");
        assert_eq!(r.got, alert([3, 3], desc), "{name}");
        assert_eq!(r.end, end, "{name}");
    }
}

#[test]
fn plaintext_handshake_record_after_the_server_flight_gets_unexpected_message() {
    // Measured on the reference: once the server has sent its encrypted flight, a plaintext
    // handshake record (any length, 1 to 17,000 measured) is refused on its header with an
    // encrypted unexpected_message alert, and its body is never read.
    for len in [100u16, 16_385, 17_000] {
        let (_pki, cfg, cli) = setup("second");
        let (addr, srv) = server(move |l| {
            let (sock, _) = l.accept().expect("tcp accept");
            let t = Instant::now();
            let r = RecordStream::accept(cfg, sock, TWO_S);
            (r.map(|_| ()).map_err(|e| e.kind()), t.elapsed())
        });
        let mut c = Client::connect(addr, cli);
        // The ClientHello out, the server's flight in; the client's own flight is never sent.
        c.flush().expect("client hello");
        while c.conn.is_handshaking() {
            assert!(c.conn.read_tls(&mut c.sock).expect("server flight") > 0);
            c.conn.process_new_packets().expect("server flight");
        }
        let mut rec = vec![22, 3, 3];
        rec.extend_from_slice(&len.to_be_bytes());
        rec.extend(std::iter::repeat_n(0u8, usize::from(len)));
        c.sock.write_all(&rec).expect("plaintext record");
        let (r, elapsed) = srv.join().expect("server thread");
        assert_eq!(r, Err(io::ErrorKind::InvalidData), "len {len}");
        assert!(
            elapsed < Duration::from_millis(500),
            "len {len}: {elapsed:?}"
        );
        let (_got, end) = c.read_to_end();
        assert_eq!(
            end,
            End::Tls("received fatal alert: UnexpectedMessage".into()),
            "len {len}"
        );
    }
}

#[test]
fn hello_retry_request_still_completes() {
    // A client whose only key share is X448 (no ring support) gets a HelloRetryRequest, and its
    // second ClientHello is a legitimate plaintext handshake record: it must still be served.
    let (pki, cfg, _cli) = setup("hrr");
    let (addr, srv) = server(move |l| {
        let (sock, _) = l.accept().expect("tcp accept");
        RecordStream::accept(cfg, sock, TWO_S)
            .map(|s| s.leaf_der().is_some())
            .map_err(|e| e.kind())
    });
    let out = Command::new("openssl")
        .args([
            "s_client",
            "-connect",
            &addr.to_string(),
            "-tls1_3",
            "-groups",
            "X448:P-256",
        ])
        .arg("-CAfile")
        .arg(&pki.ca_crt)
        .arg("-cert")
        .arg(&pki.client.crt)
        .arg("-key")
        .arg(&pki.client.key)
        .stdin(Stdio::null())
        .output()
        .expect("openssl s_client");
    assert_eq!(srv.join().expect("server thread"), Ok(true));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("TLSv1.3"), "s_client: {text}");
}

//! Task 4: the record-granular TLS stream (spec §4.1 Close and the H2 race, §4.2, §4.3 layer 1).
//! Each test runs the witness's `RecordStream` against an in-process `rustls` client (ring
//! provider) with certificates made by the `openssl` CLI as the runner's `MeshPKI` makes them.

mod common;

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, ServerConfig};
use woven_witness::framing::read_frame;
use woven_witness::tls::{RecordStream, Recv, server_config};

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

#[test]
fn non_tls_header_fails_at_once() {
    let (_pki, cfg, _cli) = setup("nontls");
    let (addr, srv) = server(move |l| {
        let (sock, _) = l.accept().expect("tcp accept");
        let t = Instant::now();
        let r = RecordStream::accept(cfg, sock, TWO_S);
        let elapsed = t.elapsed();
        (r.map(|_| ()).map_err(|e| e.kind()), elapsed)
    });
    // "GET /" claims a record of 0x202f = 8,239 bytes; only 21 more bytes ever come.
    let mut raw = TcpStream::connect(addr).expect("connect");
    raw.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    raw.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .expect("write");
    let (r, elapsed) = srv.join().expect("server thread");
    assert_eq!(r, Err(io::ErrorKind::InvalidData));
    assert!(
        elapsed < Duration::from_millis(500),
        "the header alone must fail the handshake, took {elapsed:?}"
    );
    // The socket stays open on our side; the server's close reaches us (FIN or RST).
    let mut b = [0u8; 256];
    let closed = loop {
        match raw.read(&mut b) {
            Ok(0) => break Ok(()),
            Ok(_) => continue,
            Err(e) => break Err(e.kind()),
        }
    };
    assert!(
        matches!(closed, Ok(()) | Err(io::ErrorKind::ConnectionReset)),
        "expected the connection closed, got {closed:?}"
    );
}

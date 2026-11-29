//! The witness's TLS 1.3 server stream, read the way the reference's CPython `ssl` socket reads
//! (spec §4.1 Close and H2 race, §4.2, §4.3 layer 1).
//!
//! - Records reach `rustls` one at a time, each from a slice bounded to that record. `read_tls`
//!   (at most 4096 bytes per call) is called until the slice is empty, and never on an empty
//!   slice, which would mark EOF. A record is fed only when no plaintext is pending, so one
//!   `recv` returns bytes of one record, as OpenSSL's `SSL_read` does.
//! - The handshake reads exactly up to the end of the client's `Finished` record, so request
//!   bytes sent right after it stay unread in the kernel, and the close becomes an RST (H2 race).
//! - There is one deadline for the whole handshake, one per `recv` and one per `send_all`; the
//!   socket timeout is set to what is left of it before every raw read and write.
//! - A record header that is not TLS (content type outside 20..=23, a first version byte other
//!   than 0x03, or a length over OpenSSL's limit) fails at once, before any body byte is read,
//!   as OpenSSL fails it on the header alone. The limits are OpenSSL's: 2^14 for a plaintext
//!   record (content types 20 to 22), 2^14 + 256 for an encrypted one (23).
//! - A first record that is not a handshake record within bounds is refused from its 5-byte
//!   header alone (`refuse_first_record`), with the reference's constant plaintext answers
//!   (measured): nothing for a version byte other than 0x03 ("GET /" included);
//!   `record_overflow` for a length over 2^14, body unread; `unexpected_message` with the
//!   record's own version for another content type, after its bounded body.
//! - Nothing else imitates OpenSSL (owner principle, 2026-11-29): no record is made up for
//!   `rustls`, and no legacy format (SSLv2) is parsed. Every other malformed record is refused
//!   by `rustls` with its own alert, or by the header bounds with none, and the connection is
//!   closed.
//! - Writes follow OpenSSL's pattern: the handshake flight goes out in one write (OpenSSL
//!   buffers it), and after the handshake each record has its own write, in `rustls`'s order,
//!   with Nagle on. With Nagle, the write pattern decides what an RST at close discards
//!   (spec §4.1, the H2 race; measured on the reference). One difference remains: `rustls` puts
//!   both session tickets in one record (one write), where OpenSSL sends two records (two
//!   writes), and `rustls` has no setting that splits them.
//! - Nothing here sends `close_notify`. Dropping a `RecordStream` closes the socket as it is.
//! - A TCP EOF without `close_notify` (ragged) reads as EOF, and every later `send_all` fails
//!   without writing, as CPython's `sendall` raises after a suppressed ragged EOF (§4.2 quirk 1).

use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection};

/// The reference's `self.request.settimeout(2.0)`.
pub const SOCKET_TIMEOUT: Duration = Duration::from_secs(2);

const HEADER: usize = 5;
/// OpenSSL's limit for a plaintext record body (`SSL3_RT_MAX_PLAIN_LENGTH`).
const MAX_PLAIN: usize = 16_384;
/// OpenSSL's limit for an encrypted TLS 1.3 record body (`SSL3_RT_MAX_TLS13_ENCRYPTED_LENGTH`).
const MAX_ENCRYPTED: usize = 16_384 + 256;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
// Alert descriptions (RFC 8446 §6).
const UNEXPECTED_MESSAGE: u8 = 10;
const RECORD_OVERFLOW: u8 = 22;

/// A plaintext fatal alert record, as OpenSSL writes it before the handshake keys.
fn plain_alert(version: [u8; 2], description: u8) -> [u8; 7] {
    [0x15, version[0], version[1], 0x00, 0x02, 0x02, description]
}

fn refused(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// OpenSSL's checks on a 5-byte record header: a known content type (change_cipher_spec,
/// alert, handshake, application_data), a `0x03XX` version, and a length within the limit for
/// its content type. Returns the body length, or `None` for a header that is not TLS.
fn header_body_len(h: &[u8]) -> Option<usize> {
    let len = usize::from(u16::from_be_bytes([h[3], h[4]]));
    let limit = if h[0] == APPLICATION_DATA {
        MAX_ENCRYPTED
    } else {
        MAX_PLAIN
    };
    ((20..=23).contains(&h[0]) && h[1] == 0x03 && len <= limit).then_some(len)
}

/// `buf` (whole records, as `rustls` writes them) cut at record boundaries. A tail that is not
/// a whole record is returned as the last piece, never dropped.
pub fn split_records(buf: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = buf;
    while !rest.is_empty() {
        let n = if rest.len() >= HEADER {
            (HEADER + usize::from(u16::from_be_bytes([rest[3], rest[4]]))).min(rest.len())
        } else {
            rest.len()
        };
        let (rec, tail) = rest.split_at(n);
        out.push(rec);
        rest = tail;
    }
    out
}

#[derive(Debug)]
pub enum TlsSetupError {
    /// The CA file could not be read or parsed.
    Ca(String),
    /// The server certificate chain could not be read or parsed, or is empty.
    Chain(String),
    /// The server key could not be read or parsed.
    Key(String),
    /// `rustls` refused the verifier or the configuration.
    Config(String),
}

impl fmt::Display for TlsSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsSetupError::Ca(e) => write!(f, "ca_crt: {e}"),
            TlsSetupError::Chain(e) => write!(f, "srv_crt: {e}"),
            TlsSetupError::Key(e) => write!(f, "srv_key: {e}"),
            TlsSetupError::Config(e) => write!(f, "tls config: {e}"),
        }
    }
}

impl std::error::Error for TlsSetupError {}

/// The reference's `srv_ctx`: TLS 1.3 only, the chain in `crt` with the key in `key`, and a
/// mandatory client certificate checked by the standard `WebPkiClientVerifier` over every
/// certificate in `ca`. The `ring` provider is passed explicitly; no process default is set.
pub fn server_config(
    ca: &Path,
    crt: &Path,
    key: &Path,
) -> Result<Arc<ServerConfig>, TlsSetupError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut roots = RootCertStore::empty();
    let cas = CertificateDer::pem_file_iter(ca).map_err(|e| TlsSetupError::Ca(e.to_string()))?;
    for c in cas {
        let c = c.map_err(|e| TlsSetupError::Ca(e.to_string()))?;
        roots.add(c).map_err(|e| TlsSetupError::Ca(e.to_string()))?;
    }
    if roots.is_empty() {
        return Err(TlsSetupError::Ca("no certificate".into()));
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| TlsSetupError::Config(e.to_string()))?;

    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(crt)
        .map_err(|e| TlsSetupError::Chain(e.to_string()))?
        .collect::<Result<_, _>>()
        .map_err(|e| TlsSetupError::Chain(e.to_string()))?;
    if chain.is_empty() {
        return Err(TlsSetupError::Chain("no certificate".into()));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| TlsSetupError::Key(e.to_string()))?;

    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsSetupError::Config(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| TlsSetupError::Config(e.to_string()))?;
    Ok(Arc::new(cfg))
}

/// One logical `recv`: data from one record, or EOF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recv {
    Data(Vec<u8>),
    /// `ragged` is true for a TCP EOF without `close_notify`, false after `close_notify`.
    Eof {
        ragged: bool,
    },
}

/// A server-side TLS 1.3 connection over a blocking `TcpStream`. Drop closes the socket with no
/// `close_notify`.
pub struct RecordStream {
    conn: ServerConnection,
    sock: TcpStream,
    /// `Some(ragged)` once EOF has been read.
    eof: Option<bool>,
    /// Whether any record has reached `rustls` (OpenSSL's "first record" ends there).
    fed: bool,
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out")
}

/// What is left of `deadline`, or `TimedOut` if nothing is.
fn left(deadline: Instant) -> io::Result<Duration> {
    let d = deadline.saturating_duration_since(Instant::now());
    if d.is_zero() { Err(timed_out()) } else { Ok(d) }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Fills `buf` from the socket by raw reads under `deadline`. `Ok(false)` is EOF before `buf`
/// is full.
fn fill(sock: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> io::Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        sock.set_read_timeout(Some(left(deadline)?))?;
        match sock.read(&mut buf[got..]) {
            Ok(0) => return Ok(false),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted || is_timeout(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// Writes `buf` with its own write calls under `deadline` (one, unless the kernel takes part).
fn write_whole(sock: &mut TcpStream, mut buf: &[u8], deadline: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        sock.set_write_timeout(Some(left(deadline)?))?;
        match sock.write(buf) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted || is_timeout(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

impl RecordStream {
    /// The reference's `wrap_socket(..., server_side=True)`: the whole handshake under one
    /// deadline. It reads record by record and stops at the record that completes it.
    pub fn accept(
        cfg: Arc<ServerConfig>,
        sock: TcpStream,
        deadline: Duration,
    ) -> io::Result<RecordStream> {
        let deadline = Instant::now() + deadline;
        let conn = ServerConnection::new(cfg).map_err(io::Error::other)?;
        let mut s = RecordStream {
            conn,
            sock,
            eof: None,
            fed: false,
        };
        loop {
            s.flush(deadline)?;
            if !s.conn.is_handshaking() {
                return Ok(s);
            }
            match s.read_record(deadline)? {
                Some(rec) => s.feed(&rec, deadline)?,
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF during the handshake",
                    ));
                }
            }
        }
    }

    /// The client's leaf certificate (DER), the reference's `getpeercert(binary_form=True)`.
    pub fn leaf_der(&self) -> Option<&[u8]> {
        self.conn
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref())
    }

    /// One `ssock.recv(max)` under its own deadline: at most `max` bytes, all from one record.
    /// Records that carry no application data are consumed and reading continues.
    pub fn recv(&mut self, max: usize, deadline: Duration) -> io::Result<Recv> {
        let deadline = Instant::now() + deadline;
        if max == 0 {
            return Ok(Recv::Data(Vec::new()));
        }
        let mut buf = vec![0u8; max];
        loop {
            if let Some(ragged) = self.eof {
                return Ok(Recv::Eof { ragged });
            }
            match self.conn.reader().read(&mut buf) {
                // `rustls` reports `Ok(0)` only after `close_notify`.
                Ok(0) => self.eof = Some(false),
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(Recv::Data(buf));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    match self.read_record(deadline)? {
                        Some(rec) => {
                            self.feed(&rec, deadline)?;
                            // A post-handshake message may queue a reply (a KeyUpdate).
                            self.flush(deadline)?;
                        }
                        None => self.eof = Some(true),
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The reference's `ssock.sendall(data)`. CPython's `sendall` is one `SSL_write` of the
    /// whole buffer (no partial-write mode), so there is one deadline for all of `data`.
    /// After a ragged EOF it fails and writes nothing.
    ///
    /// After `Err` the stream is unusable and must be dropped: the failing `flush` has
    /// discarded whatever TLS output it had not yet written, so a retry would send a record
    /// stream with a gap. Every caller closes the connection on `Err` (final review m4).
    pub fn send_all(&mut self, data: &[u8], deadline_per_send: Duration) -> io::Result<()> {
        if self.eof == Some(true) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF occurred in violation of protocol",
            ));
        }
        let deadline = Instant::now() + deadline_per_send;
        let mut off = 0;
        while off < data.len() {
            // The previous flush emptied the send buffer, so `rustls` takes at least one byte.
            let n = io::Write::write(&mut self.conn.writer(), &data[off..])?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            off += n;
            self.flush(deadline)?;
        }
        self.flush(deadline)
    }

    /// Reads one whole record from the socket, and nothing after it. `None` is EOF, at a record
    /// boundary or inside a record. A record refused on its header fails here with
    /// `InvalidData`:
    /// - the first record: see `refuse_first_record`;
    /// - any other header out of bounds: the header goes to `rustls` alone, so it can queue its
    ///   own alert, which is sent if the deadline allows, whatever `rustls` made of it.
    fn read_record(&mut self, deadline: Instant) -> io::Result<Option<Vec<u8>>> {
        let mut rec = vec![0u8; HEADER];
        if !fill(&mut self.sock, &mut rec, deadline)? {
            return Ok(None);
        }
        if !self.fed {
            match self.refuse_first_record(&mut rec, deadline)? {
                None => {}
                Some(None) => return Ok(None),
                Some(Some(answer)) => {
                    let _ = write_whole(&mut self.sock, &answer, deadline);
                    return Err(refused("the first record is not a TLS ClientHello record"));
                }
            }
        }
        let Some(len) = header_body_len(&rec) else {
            let _ = self.feed(&rec, deadline);
            let _ = self.flush(deadline);
            return Err(refused("not a TLS record header"));
        };
        rec.resize(HEADER + len, 0);
        if !fill(&mut self.sock, &mut rec[HEADER..], deadline)? {
            return Ok(None);
        }
        Ok(Some(rec))
    }

    /// The checks on the first record, which `rec` holds the header of: the header bounds, with
    /// the reference's constant plaintext answers (measured), derived from these 5 bytes only.
    /// `None`: a handshake record within bounds, to read and give to `rustls`. `Some(None)`: EOF
    /// while reading a refused record's body. `Some(Some(bytes))`: the record is refused, and
    /// `bytes` (maybe none) is the whole answer, written in one write.
    /// - A version byte other than 0x03: nothing.
    /// - A length over 16,384: `record_overflow` (record version 0x0303), the body unread.
    /// - A content type other than handshake: the bounded body is read, then
    ///   `unexpected_message` with the record's own version.
    fn refuse_first_record(
        &mut self,
        rec: &mut Vec<u8>,
        deadline: Instant,
    ) -> io::Result<Option<Option<Vec<u8>>>> {
        if rec[1] != 0x03 {
            return Ok(Some(Some(Vec::new())));
        }
        let len = usize::from(u16::from_be_bytes([rec[3], rec[4]]));
        if len > MAX_PLAIN {
            return Ok(Some(Some(
                plain_alert([0x03, 0x03], RECORD_OVERFLOW).to_vec(),
            )));
        }
        if rec[0] != HANDSHAKE {
            rec.resize(HEADER + len, 0);
            if !fill(&mut self.sock, &mut rec[HEADER..], deadline)? {
                return Ok(Some(None));
            }
            let alert = plain_alert([rec[1], rec[2]], UNEXPECTED_MESSAGE);
            return Ok(Some(Some(alert.to_vec())));
        }
        Ok(None)
    }

    /// Gives one record to `rustls` and processes it. On a TLS error the alert `rustls` queued
    /// is sent if the deadline allows.
    fn feed(&mut self, rec: &[u8], deadline: Instant) -> io::Result<()> {
        self.fed = true;
        let mut slice = rec;
        while !slice.is_empty() {
            if self.conn.read_tls(&mut slice)? == 0 {
                return Err(io::Error::other("rustls took no bytes of a record"));
            }
        }
        match self.conn.process_new_packets() {
            Ok(_) => Ok(()),
            Err(e) => {
                let _ = self.flush(deadline);
                Err(io::Error::new(io::ErrorKind::InvalidData, e))
            }
        }
    }

    /// Writes everything `rustls` has queued under `deadline`: during the handshake as
    /// `rustls` gives it (the flight in one write, as OpenSSL's buffered flight), after it one
    /// write per record.
    ///
    /// On `Err` the bytes not yet written are dropped: everything queued was moved out of
    /// `rustls` into `out` first, and what `write_whole` did not send is discarded with it, so
    /// the peer may hold part of a record and the stream cannot be resumed. That is safe only
    /// because no caller writes again after an `Err`: `accept`, `recv` and `send_all` propagate
    /// it, and `feed` and the header refusal in `read_record` flush only as a last attempt and
    /// then return an error of their own. The server then drops the stream, which closes the
    /// socket (final review m4).
    fn flush(&mut self, deadline: Instant) -> io::Result<()> {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            self.conn.write_tls(&mut out)?;
        }
        if self.conn.is_handshaking() {
            return write_whole(&mut self.sock, &out, deadline);
        }
        for rec in split_records(&out) {
            write_whole(&mut self.sock, rec, deadline)?;
        }
        Ok(())
    }
}

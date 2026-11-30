//! The witness server: the reference's `run_witness_daemon` and `Handler.handle`, unanchored
//! (spec §3.1, §4.1).
//!
//! - Start-up follows the reference's order: the store is opened (`open_witness_db`), then the
//!   TLS context is built, then `127.0.0.1:port` is bound. Any failure is a `StartError` and
//!   nothing is served. There is no signal handler (spec §4.4).
//! - One thread per accepted connection, unbounded, as `ThreadingMixIn`. A failed spawn drops
//!   the connection. Accepted connections are numbered from 1, and the number names the
//!   connection in the barrier files (spec §7).
//! - Per connection, in the reference's order: the handshake under one 2 s deadline; the pin,
//!   the lower-case hex SHA-256 of the client's leaf DER; an unknown pin gets
//!   `UNAUTHORIZED_PIN_LINE` before anything is read (H2); then one frame, `classify`, and the
//!   decision table. Every error drops the connection without a word; nothing sends
//!   `close_notify`.
//! - Every receipt and every QUERY answer is signed inside `SigningPermit::sign`, from the
//!   watermark the permit carries: CommitSuccess → BarrierSuccess → AuthorizeReceipt → Sign →
//!   Emit (spec §12.5, invariant R). The permit holds the store's mutex and is dropped before
//!   anything is written to the socket. No permit (the store is quarantined, spec §12.3) is
//!   silence. Every signed line is computed by `signed`, which hits barrier BS (test builds
//!   only) immediately before the signature, so BS is wherever the signature is.
//! - After a ragged EOF the request is processed as any other (an ADVANCE commits), and the
//!   reply is withheld because `send_all` fails (spec §4.2 quirk 1, H18).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use rustls::ServerConfig;
use rustls::crypto::hash::HashAlgorithm;
use woven_kernel::pyjson::PyStr;
use woven_kernel::witness::advance::{Step, WitnessConfig};
use woven_kernel::witness::handler::{
    Request, UNAUTHORIZED_PIN_LINE, classify, ping_line, query_receipt, receipt, refusal_line,
};

use crate::barrier::{self, hit};
use crate::config::Config;
use crate::framing::read_frame;
use crate::store::{Advance, Decided, OpenError, SigningPermit, Store};
use crate::tls::{self, RecordStream, SOCKET_TIMEOUT, TlsSetupError};

/// Why the witness does not start.
#[derive(Debug)]
pub enum StartError {
    /// `open_witness_db` refused the database.
    Open(OpenError),
    /// The TLS context could not be built from `ca_crt`, `srv_crt` and `srv_key`.
    Tls(TlsSetupError),
    /// `127.0.0.1:port` could not be bound.
    Bind(io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Open(OpenError::Open) => write!(f, "db_path: cannot open the database"),
            StartError::Open(OpenError::Schema) => write!(f, "db_path: the schema failed"),
            StartError::Open(OpenError::NoOpDigest) => {
                write!(f, "db_path: watermarks has no op_digest column (no migration)")
            }
            StartError::Open(OpenError::Pragma(p)) => {
                write!(f, "db_path: PRAGMA {p} did not read back as set")
            }
            StartError::Open(OpenError::Directory) => {
                write!(f, "db_path: the database's directory cannot be resolved")
            }
            StartError::Open(OpenError::Quarantined(r)) => write!(f, "quarantined: {}", r.as_str()),
            StartError::Open(OpenError::MarkerPresent(p)) => {
                write!(f, "quarantine marker {} present: operator recovery required", p.display())
            }
            StartError::Tls(e) => write!(f, "{e}"),
            StartError::Bind(e) => write!(f, "bind 127.0.0.1: {e}"),
        }
    }
}

impl std::error::Error for StartError {}

/// What every connection thread shares.
struct Shared {
    store: Store,
    tls: Arc<ServerConfig>,
    witness_id: PyStr,
    seed: [u8; 32],
    pin_to_key: BTreeMap<String, String>,
}

/// A started witness: the store is open and the port is bound, nothing is served yet.
pub struct Server {
    listener: TcpListener,
    shared: Arc<Shared>,
}

/// Opens the store, builds the TLS context and binds `127.0.0.1:port`, in that order.
pub fn bind(cfg: Config) -> Result<Server, StartError> {
    let store = Store::open(&cfg.db_path).map_err(StartError::Open)?;
    let tls = tls::server_config(&cfg.ca_crt, &cfg.srv_crt, &cfg.srv_key).map_err(StartError::Tls)?;
    // std sets SO_REUSEADDR on Unix, as `allow_reuse_address`; a port in use still fails here.
    let listener = TcpListener::bind(("127.0.0.1", cfg.port)).map_err(StartError::Bind)?;
    let shared = Arc::new(Shared {
        store,
        tls,
        witness_id: cfg.witness_id,
        seed: cfg.seed,
        pin_to_key: cfg.pin_to_key,
    });
    Ok(Server { listener, shared })
}

/// `bind`, then `serve`: returns only if the witness does not start.
pub fn run(cfg: Config) -> Result<Infallible, StartError> {
    bind(cfg).map(Server::serve)
}

impl Server {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// `serve_forever`: one thread per accepted connection. A failed `accept` is skipped, as
    /// socketserver skips an `OSError` from `get_request`.
    pub fn serve(self) -> Infallible {
        let mut accepted: u64 = 0;
        loop {
            let Ok((sock, _)) = self.listener.accept() else { continue };
            accepted += 1;
            let conn = accepted;
            let shared = Arc::clone(&self.shared);
            // A spawn failure drops the closure, and with it the connection.
            let _ = thread::Builder::new().spawn(move || {
                barrier::set_conn(conn);
                handle(&shared, sock);
            });
        }
    }
}

/// `hashlib.sha256(peer_der).hexdigest()`, with the SHA-256 of the `ring` provider that the
/// TLS stack already uses. `None` (never expected) drops the connection.
fn pin_of(der: &[u8]) -> Option<String> {
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13()?;
    let hash = suite.common.hash_provider;
    if hash.algorithm() != HashAlgorithm::SHA256 {
        return None;
    }
    Some(hash.hash(der).as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

/// `Handler.handle`. Every early return closes the socket without `close_notify`.
fn handle(sh: &Shared, sock: TcpStream) {
    let Ok(mut s) = RecordStream::accept(Arc::clone(&sh.tls), sock, SOCKET_TIMEOUT) else { return };
    let Some(pin) = s.leaf_der().and_then(pin_of) else { return };
    let Some(bound) = sh.pin_to_key.get(&pin) else { let _ = s.send_all(UNAUTHORIZED_PIN_LINE, SOCKET_TIMEOUT); return }; // guard:pin
    let Ok(cfg) = WitnessConfig::new(sh.witness_id.clone(), bound, sh.seed) else { return };
    // The ragged flag needs no branch: after a ragged EOF the request is processed and every
    // `send_all` fails.
    let Ok((framed, _ragged)) = read_frame(&mut s) else { return };
    let line = match classify(&cfg, &framed) {
        Request::Silence | Request::Excluded => return,
        Request::Ping => Some(ping_line(&sh.witness_id)),
        Request::Refusal(code) => Some(refusal_line(code)),
        Request::SeedOp => Some(refusal_line("unknown_op")),
        Request::Query => {
            let Some(permit) = sh.store.query_permit(bound) else { return };
            sign_query(&cfg, permit)
        }
        Request::Advance(fields) => match sh.store.begin_advance(bound, &fields) {
            Decided::Write(pending) => {
                let permit = match pending.commit() { Ok(permit) => permit, Err(a) => return send_unsigned(&mut s, a) }; // guard:commit_call
                hit("B5");
                let line = sign_receipt(&cfg, permit); // guard:sign_committed
                hit("B6");
                let Some(line) = line else { return };
                let _ = send_receipt(&mut s, &line);
                return;
            }
            Decided::Replay(permit) => sign_receipt(&cfg, permit), // guard:sign_replay
            Decided::Done(a) => return send_unsigned(&mut s, a),
        },
    };
    if let Some(line) = line {
        let _ = s.send_all(&line, SOCKET_TIMEOUT);
    }
}

/// Sign: the receipt for the permit's watermark, computed while the permit is held. The permit
/// is consumed, so it (and the store's mutex) is released before the caller sends the line.
fn sign_receipt(cfg: &WitnessConfig, permit: SigningPermit<'_>) -> Option<Vec<u8>> {
    let w = permit.row().cloned()?;
    permit.sign(|| signed(|| receipt(cfg, w))) // guard:sign_receipt
}

/// Sign: the QUERY answer for the permit's row, computed while the permit is held; the permit
/// is consumed, so it is released before the caller sends the line.
fn sign_query(cfg: &WitnessConfig, permit: SigningPermit<'_>) -> Option<Vec<u8>> {
    permit.sign(|| signed(|| query_receipt(cfg, permit.row()))) // guard:sign_query
}

/// The signed line of `step` (a receipt or a QUERY answer, which computes the Ed25519
/// signature). Barrier BS (test builds only) is hit first, immediately before the signature:
/// it is in the one function that computes signed lines, so it moves with the signature
/// wherever the signature is computed (controller ruling, M2.1 Task 4; Q6 pauses there).
fn signed(step: impl FnOnce() -> Step) -> Option<Vec<u8>> {
    hit("BS");
    step().response_line
}

/// An outcome without a permit: a refusal line, or silence. Nothing here is signed.
fn send_unsigned(s: &mut RecordStream, a: Advance) {
    let line = match a {
        Advance::Refused(code) => refusal_line(code),
        Advance::StorageError => refusal_line("storage_error"),
        // `begin_advance` and `commit` report these two only through a permit.
        Advance::Committed(_) | Advance::Replay(_) | Advance::Silence => return,
    };
    let _ = s.send_all(&line, SOCKET_TIMEOUT);
}

/// The committed receipt: one `sendall`.
#[cfg(not(feature = "crash-barriers"))]
fn send_receipt(s: &mut RecordStream, line: &[u8]) -> io::Result<()> {
    s.send_all(line, SOCKET_TIMEOUT)
}

/// The committed receipt in two halves, with barrier B7 between them (test builds only).
#[cfg(feature = "crash-barriers")]
fn send_receipt(s: &mut RecordStream, line: &[u8]) -> io::Result<()> {
    let (first, second) = line.split_at(line.len() / 2);
    s.send_all(first, SOCKET_TIMEOUT)?;
    hit("B7");
    s.send_all(second, SOCKET_TIMEOUT)
}

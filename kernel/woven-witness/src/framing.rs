//! The reference's read loop (spec §4.2), over a `RecordStream`:
//!
//! ```text
//! while not buf.endswith(b"\n") and len(buf) < 65536:
//!     chunk = ssock.recv(4096)
//!     if not chunk: break
//!     buf += chunk
//! ```
//!
//! Each `recv` has its own 2 s deadline. A newline ends the frame only at the end of a chunk,
//! and the last chunk can take the frame past 65,536 bytes (to at most 65,535 + 4,096).

use std::io;

use crate::tls::{RecordStream, Recv, SOCKET_TIMEOUT};

/// `ssock.recv(4096)`.
pub const CHUNK: usize = 4096;
/// The loop stops once the buffer holds this many bytes or more.
pub const FRAME_LIMIT: usize = 65_536;

/// Reads one request frame. The flag is true when the frame ended at a TCP EOF without
/// `close_notify` (the caller must then process the request and withhold the reply, which
/// `send_all` enforces). An `Err` (a timeout, a TLS error) is the reference's silence.
pub fn read_frame(s: &mut RecordStream) -> io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\n") && buf.len() < FRAME_LIMIT {
        match s.recv(CHUNK, SOCKET_TIMEOUT)? {
            Recv::Data(chunk) => buf.extend_from_slice(&chunk),
            Recv::Eof { ragged } => return Ok((buf, ragged)),
        }
    }
    Ok((buf, false))
}

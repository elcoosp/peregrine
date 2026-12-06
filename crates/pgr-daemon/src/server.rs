//! The `pgrd` server loop (M8, architecture doc §7.2): a unix-domain-socket
//! daemon holding one [`ResidentSession`], serving `pgr -resident` clients.
//!
//! Contract (§7.2 constraints, each gated by tests):
//!
//! * **optional and transparent** — the daemon never changes output bytes;
//!   a client that cannot reach it links one-shot (driver side).
//! * **crash-safe** — the daemon never writes the output: the client
//!   writes the file (fresh vnode + rename, the Pass 5 contract), so a
//!   daemon death mid-link leaves at most a dead socket, never a corrupt
//!   output. (The §7.2 output-residency rung adds resident *state* — a
//!   content-addressed copy of served images — never a write path: a
//!   crash loses the cache, the client re-uploads.)
//! * **concurrent-build safe** — links run serialized per daemon (they are
//!   compute-bound anyway); every link is a pure function of its request,
//!   so queued clients observe each other's bytes never.
//! * **idles out** — a connection (or the listener) quiet for longer than
//!   the idle timeout ends the process; the next client restarts it.
//!
//! Single-connection design: one connection is served to completion before
//! the next is accepted. Clients therefore serialize naturally and the
//! session needs no locking.

use crate::protocol::{
    LinkRequest, PROTO_VERSION, TAG_BLOB, TAG_BYE, TAG_ERROR, TAG_HELLO, TAG_HELLO_ACK, TAG_IMAGE,
    TAG_LINK, TAG_NEED, TAG_SHUTDOWN, encode_commons_warnings, encode_duplicate_warnings,
    encode_loaded_objects, encode_map, encode_multiply_warnings, encode_policy_warnings,
    encode_provenance, encode_references, encode_statistics, encode_time_report, encode_trace,
    encode_unused_dylibs, encode_verify_report, put_bytes, put_hash, put_str, put_u8, put_u32,
    put_u64,
};
use crate::session::ResidentSession;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

/// A server-level failure (listener setup, fatal I/O).
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// The socket path could not be bound.
    #[error("binding {path}: {source}")]
    Bind {
        /// The socket path.
        path: String,
        /// The OS error.
        source: std::io::Error,
    },
    /// A fatal I/O error outside one connection.
    #[error("daemon I/O: {0}")]
    Io(#[from] std::io::Error),
}

/// Writes one frame: `u32 LE length | tag | body`.
pub(crate) fn write_frame(w: &mut impl Write, tag: u32, body: &[u8]) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(8 + body.len());
    put_u32(&mut frame, (4 + body.len()) as u32);
    put_u32(&mut frame, tag);
    frame.extend_from_slice(body);
    w.write_all(&frame)
}

/// Reads one frame; `Ok(None)` on clean EOF (peer closed).
pub(crate) fn read_frame(r: &mut impl Read) -> Result<Option<(u32, Vec<u8>)>, std::io::Error> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    // Frame bound: 256 MiB is far beyond any legitimate image or manifest
    // the M8 corpus shapes produce; a hostile length cannot force the
    // allocation.
    if !(4..=(256 << 20)).contains(&len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "protocol: frame length out of bounds",
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    let tag = u32::from_le_bytes(
        payload[..4]
            .try_into()
            .expect("the length guard bounds the payload above 4 bytes"),
    );
    Ok(Some((tag, payload[4..].to_vec())))
}

fn error_body(message: &str) -> Vec<u8> {
    let mut b = Vec::new();
    put_str(&mut b, message);
    b
}

/// Serves until a `SHUTDOWN` message or the idle timeout fires (§7.2 "it idles
/// out after a timeout"): quiet time is measured from the last connection
/// or the last served request. One session for the daemon's lifetime;
/// every accepted connection is handled to completion before the next
/// accept.
///
/// # Errors
/// [`ServerError::Bind`] when the socket cannot be bound;
/// [`ServerError::Io`] on fatal listener errors.
pub fn serve(sock: &Path, idle: Duration) -> Result<(), ServerError> {
    // A stale socket file from a dead daemon would fail bind().
    let _ = std::fs::remove_file(sock);
    if let Some(parent) = sock.parent() {
        std::fs::create_dir_all(parent).map_err(|source| ServerError::Bind {
            path: sock.display().to_string(),
            source,
        })?;
    }
    let listener =
        std::os::unix::net::UnixListener::bind(sock).map_err(|source| ServerError::Bind {
            path: sock.display().to_string(),
            source,
        })?;
    listener.set_nonblocking(true)?;
    let mut session = ResidentSession::default();
    let mut last_activity = std::time::Instant::now();
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false).map_err(ServerError::Io)?;
                // On macOS, set_read_timeout/set_write_timeout don't work on Unix
                // domain sockets (EINVAL). We handle timeouts manually in the
                // accept loop instead.
                #[cfg(not(target_os = "macos"))]
                {
                    stream
                        .set_read_timeout(Some(idle))
                        .map_err(ServerError::Io)?;
                    stream
                        .set_write_timeout(Some(idle))
                        .map_err(ServerError::Io)?;
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = stream.set_read_timeout(Some(idle)); // best effort
                    let _ = stream.set_write_timeout(Some(idle)); // best effort
                }
                match handle_connection(&mut stream, &mut session) {
                    ConnectionOutcome::Shutdown => {
                        let _ = std::fs::remove_file(sock);
                        return Ok(());
                    }
                    ConnectionOutcome::Done => {
                        last_activity = std::time::Instant::now();
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // Nothing waiting: idle out once the quiet time exceeds the
                // policy. A short sleep keeps the loop cheap.
                if last_activity.elapsed() >= idle {
                    let _ = std::fs::remove_file(sock);
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = std::fs::remove_file(sock);
                return Err(ServerError::Io(e));
            }
        }
    }
}

enum ConnectionOutcome {
    Done,
    Shutdown,
}

fn handle_connection(
    stream: &mut std::os::unix::net::UnixStream,
    session: &mut ResidentSession,
) -> ConnectionOutcome {
    loop {
        // Idle timeout, dead peer, or any other I/O failure: drop the
        // connection, keep the session (the daemon itself idles out on the
        // accept loop).
        let Ok(Some(frame)) = read_frame(stream) else {
            return ConnectionOutcome::Done;
        };
        let (tag, body) = frame;
        match tag {
            TAG_HELLO => {
                let mut ok = false;
                if body.len() == 4 {
                    let peer = u32::from_le_bytes(
                        body[..4]
                            .try_into()
                            .expect("the `body.len() == 4` guard bounds the slice"),
                    );
                    if peer == PROTO_VERSION {
                        ok = true;
                    }
                }
                let reply = if ok {
                    let mut b = Vec::new();
                    put_u32(&mut b, PROTO_VERSION);
                    put_str(&mut b, env!("CARGO_PKG_VERSION"));
                    (TAG_HELLO_ACK, b)
                } else {
                    (
                        TAG_ERROR,
                        error_body(&format!(
                            "protocol version mismatch (daemon {PROTO_VERSION})"
                        )),
                    )
                };
                if write_frame(stream, reply.0, &reply.1).is_err() {
                    return ConnectionOutcome::Done;
                }
            }
            TAG_LINK => {
                if serve_link(stream, session, &body).is_err() {
                    return ConnectionOutcome::Done;
                }
            }
            TAG_SHUTDOWN => {
                let _ = write_frame(stream, TAG_BYE, &[]);
                return ConnectionOutcome::Shutdown;
            }
            _ => {
                let _ = write_frame(stream, TAG_ERROR, &error_body("unknown message tag"));
                return ConnectionOutcome::Done;
            }
        }
    }
}

/// The LINK exchange: decode → `NEED` → collect `BLOB`s → link → `IMAGE`
/// or `ERROR`. Any protocol failure just drops the connection.
fn serve_link(
    stream: &mut std::os::unix::net::UnixStream,
    session: &mut ResidentSession,
    body: &[u8],
) -> std::io::Result<()> {
    let req = match LinkRequest::decode(body) {
        Ok(req) => req,
        Err(e) => return write_frame(stream, TAG_ERROR, &error_body(&e.to_string())),
    };
    // Blob negotiation: only the hashes the session lacks travel.
    let needed: Vec<[u8; 32]> = req
        .blob_hashes()
        .into_iter()
        .filter(|h| !session.has_blob(h))
        .collect();
    if !needed.is_empty() {
        let mut b = Vec::with_capacity(4 + needed.len() * 32);
        put_u32(&mut b, needed.len() as u32);
        for h in &needed {
            b.extend_from_slice(h);
        }
        write_frame(stream, TAG_NEED, &b)?;
        let mut remaining = needed.len();
        while remaining > 0 {
            let Some((tag, body)) = read_frame(stream)? else {
                return Ok(());
            };
            if tag != TAG_BLOB {
                let _ = write_frame(stream, TAG_ERROR, &error_body("expected BLOB"));
                return Ok(());
            }
            if body.len() < 40 {
                let _ = write_frame(stream, TAG_ERROR, &error_body("BLOB frame too short"));
                return Ok(());
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&body[..32]);
            let bytes = body[40..].to_vec();
            if let Err(e) = session.store_blob(&hash, bytes) {
                let _ = write_frame(stream, TAG_ERROR, &error_body(&e.to_string()));
                return Ok(());
            }
            remaining -= 1;
        }
    }
    match session.link(&req) {
        Ok(served) => {
            // IMAGE v5: the M8 fields, the M9 fusion tail — the patch
            // outcome (absent on a full link) and the refreshed record
            // (absent when the link neither captured nor renewed one) —
            // the audit verdict (absent unless asked and patched) — then
            // the §7.2 rung's image tail: a tile stream when the session
            // shaped one, else the full image bytes (the v4 shape).
            let mut b = Vec::with_capacity(64 + served.image.len());
            put_u64(&mut b, served.entryoff);
            put_u64(&mut b, served.fixup_slots);
            put_u32(&mut b, session.hits as u32);
            put_u32(&mut b, session.misses as u32);
            match &served.patch {
                Some(p) => {
                    put_u8(&mut b, 1);
                    put_u64(&mut b, p.bytes_patched);
                    put_u32(&mut b, p.dirty_tiles);
                    put_u32(&mut b, p.total_tiles);
                    put_u8(&mut b, u8::from(p.untouched));
                }
                None => put_u8(&mut b, 0),
            }
            match &served.record {
                Some(r) => {
                    put_u8(&mut b, 1);
                    put_bytes(&mut b, r);
                }
                None => put_u8(&mut b, 0),
            }
            match &served.audit {
                Some(a) => {
                    put_u8(&mut b, 1);
                    put_u8(&mut b, u8::from(a.identity_ok));
                    put_u8(&mut b, u8::from(a.healed));
                    put_u32(&mut b, a.verify_blocking.len() as u32);
                    for issue in &a.verify_blocking {
                        put_str(&mut b, issue);
                    }
                }
                None => put_u8(&mut b, 0),
            }
            // The §7.2 rung's image tail: the changed-tile stream when
            // the session shaped one, else the full image (v4 shape).
            if let Some(stream) = &served.tiles {
                put_u8(&mut b, 1);
                put_u64(&mut b, stream.final_size);
                put_u32(&mut b, stream.tiles.len() as u32);
                for (at, bytes) in &stream.tiles {
                    put_u64(&mut b, *at);
                    put_bytes(&mut b, bytes);
                }
                // The replay gate: the patched image's content hash.
                put_hash(&mut b, &stream.image_hash);
            } else {
                put_u8(&mut b, 0);
                put_u64(&mut b, served.image.len() as u64);
                b.extend_from_slice(&served.image);
            }
            // The v40 tail: the time report when the request asked (the
            // session's own observed pipeline), absent otherwise.
            encode_time_report(&mut b, served.time_report.as_ref());
            // The v41 tail: the rendered timeline when the request asked
            // (the session's own observed pipeline), absent otherwise.
            encode_trace(&mut b, served.trace_json.as_deref());
            // The v43 tail: the served verify verdict when the request
            // asked (the session's own strict pass on the final bytes),
            // absent otherwise.
            encode_verify_report(&mut b, served.verify_report.as_ref());
            // The v45 tail: the served provenance answers when the
            // request asked (the session's own Pass-2 product renders),
            // absent otherwise.
            encode_provenance(&mut b, served.provenance.as_ref());
            // The v46 tail: the served link map when the request asked
            // (the session's own walk renders the placed image's
            // report), absent otherwise.
            encode_map(&mut b, served.map_text.as_deref());
            // The v54 tail: the exit policy's unresolved-open entries
            // (M103, `-undefined warning`) — the session's own Pass-2
            // product renders, the client prints the cold lane's face.
            encode_policy_warnings(&mut b, &served.policy_warnings);
            // The v59 tail: the exit policy's collision entries (M108,
            // `-multiply_defined warning`) — the session's own resolved
            // state renders, the client prints the cold lane's face.
            encode_multiply_warnings(&mut b, &served.multiply_warnings);
            // The v67 tail: the common-symbol advisory entries (M116,
            // `-warn_commons`) — the session's own resolved state
            // renders, the client prints the cold lane's face.
            encode_commons_warnings(&mut b, &served.commons_warnings);
            // The v72 tail: the duplicate-symbol advisory entries (M121,
            // `-warn_duplicate`) — the session's own resolved state
            // renders, the client prints the cold lane's face.
            encode_duplicate_warnings(&mut b, &served.duplicate_warnings);
            // The v81 tail: the loaded-object inventory (M134,
            // `-whatsloaded`) — the session's own Pass 1 inventory rides
            // verbatim, the client prints the cold lane's face under the
            // request's decision.
            encode_loaded_objects(&mut b, &served.loaded_objects);
            // The v82 tail: the unused-dylib advisory entries (M136,
            // `-warn_unused_dylibs`) — the session's own resolved state
            // renders, the client prints the cold lane's face.
            encode_unused_dylibs(&mut b, &served.unused_dylibs);
            // The v63 tail: the link-statistics report when the request
            // asked (the session's own run's counts, the M62 convention
            // — the client prints the cold lane's face), absent otherwise.
            encode_statistics(&mut b, served.statistics.as_ref());
            // The v64 tail: the reference trace when the request asked
            // (the session's own Pass 2 visits, the M62 convention — the
            // client renders the cold lane's face).
            encode_references(&mut b, &served.references);
            write_frame(stream, TAG_IMAGE, &b)
        }
        Err(e) => {
            // A real failure (link, emit, session): deterministic, so the
            // client's one-shot fallback reproduces the same error. Report
            // it, keep serving.
            write_frame(stream, TAG_ERROR, &error_body(&e.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{read_frame, write_frame};
    use std::io::Cursor;

    #[test]
    fn frames_round_trip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, 7, b"hello").unwrap();
        let mut cur = Cursor::new(buf);
        let (tag, body) = read_frame(&mut cur).unwrap().unwrap();
        assert_eq!(tag, 7);
        assert_eq!(body, b"hello");
    }

    #[test]
    fn empty_eof_is_clean() {
        let mut cur = Cursor::new(Vec::new());
        assert!(read_frame(&mut cur).unwrap().is_none());
    }

    #[test]
    fn hostile_length_is_rejected() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&u32::MAX.to_le_bytes());
        let mut cur = Cursor::new(buf);
        assert!(read_frame(&mut cur).is_err());
    }

    #[test]
    fn short_length_is_rejected() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&2u32.to_le_bytes());
        let mut cur = Cursor::new(buf);
        assert!(read_frame(&mut cur).is_err());
    }
}

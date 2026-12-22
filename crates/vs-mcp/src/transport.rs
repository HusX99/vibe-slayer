//! Transport trait seam and OOM-proof NDJSON stdio framing.
//!
//! - `TransportRx` / `TransportTx` decouple `ProtocolEngine` from stdio so a
//!   loopback stateless Streamable HTTP transport can plug in later without
//!   rewriting protocol dispatch.
//! - `BoundedLineReader` reads `\n`-delimited frames in O(1) excess RAM: any
//!   line exceeding `MAX_FRAME_BYTES` (1 MiB) is drained cleanly to the next
//!   newline without unbounded allocation.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};

use crate::protocol::{IncomingFrame, JsonRpcResponse, RequestMeta};

/// Maximum permitted inbound JSON-RPC line length (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum consecutive framing violations before closing the session.
pub const MAX_CONSECUTIVE_FRAME_ERRORS: usize = 8;

/// Outcome of reading a single frame from a transport.
#[derive(Debug)]
pub enum ReadFrame {
    Frame(IncomingFrame),
    Oversized { limit: usize },
    InvalidUtf8,
    Eof,
}

/// Transport receiver abstraction (`StdioReader` in v1; pluggable HTTP adapter later).
pub trait TransportRx {
    fn recv_frame(&mut self) -> io::Result<ReadFrame>;
}

/// Transport sender abstraction (single-writer NDJSON `stdout` in v1).
pub trait TransportTx {
    fn send_response(&mut self, resp: &JsonRpcResponse) -> io::Result<()>;
}

/// OOM-proof newline-delimited frame reader over any `BufRead`.
pub struct BoundedLineReader<R> {
    inner: R,
    buf: Vec<u8>,
    max_bytes: usize,
}

impl<R: BufRead> BoundedLineReader<R> {
    pub fn new(inner: R) -> Self {
        Self::with_limit(inner, MAX_FRAME_BYTES)
    }

    pub fn with_limit(inner: R, max_bytes: usize) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(max_bytes.min(8192)),
            max_bytes: max_bytes.max(64),
        }
    }
}

impl<R: BufRead> TransportRx for BoundedLineReader<R> {
    fn recv_frame(&mut self) -> io::Result<ReadFrame> {
        loop {
            self.buf.clear();
            let mut oversized = false;
            let mut saw_any = false;

            loop {
                let avail = match self.inner.fill_buf() {
                    Ok(slice) => slice,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                if avail.is_empty() {
                    // Clean EOF: dispatch trailing non-empty line if valid, else Eof.
                    if !saw_any {
                        return Ok(ReadFrame::Eof);
                    }
                    break;
                }
                saw_any = true;

                if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
                    if !oversized {
                        if self.buf.len().saturating_add(nl_pos) > self.max_bytes {
                            oversized = true;
                            self.buf.clear();
                        } else {
                            self.buf.extend_from_slice(&avail[..nl_pos]);
                        }
                    }
                    self.inner.consume(nl_pos + 1);
                    break;
                }

                let len = avail.len();
                if !oversized {
                    if self.buf.len().saturating_add(len) > self.max_bytes {
                        oversized = true;
                        self.buf.clear();
                    } else {
                        self.buf.extend_from_slice(avail);
                    }
                }
                self.inner.consume(len);
            }

            if oversized {
                return Ok(ReadFrame::Oversized {
                    limit: self.max_bytes,
                });
            }

            // Strip optional single trailing CR (`\r\n`).
            if self.buf.last() == Some(&b'\r') {
                self.buf.pop();
            }

            // Silently ignore empty / whitespace-only lines.
            if self.buf.iter().all(u8::is_ascii_whitespace) {
                continue;
            }

            match std::str::from_utf8(&self.buf) {
                Ok(text) => {
                    return Ok(ReadFrame::Frame(IncomingFrame {
                        raw: text.to_owned(),
                        meta: RequestMeta::default(),
                    }));
                }
                Err(_) => return Ok(ReadFrame::InvalidUtf8),
            }
        }
    }
}

/// Single-line atomic NDJSON writer guaranteeing zero unescaped newlines on `stdout`.
pub struct NdjsonWriter<W> {
    inner: W,
    scratch: Vec<u8>,
}

impl<W: Write> NdjsonWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            scratch: Vec::with_capacity(4096),
        }
    }
}

impl<W: Write> TransportTx for NdjsonWriter<W> {
    fn send_response(&mut self, resp: &JsonRpcResponse) -> io::Result<()> {
        self.scratch.clear();
        serde_json::to_writer(&mut self.scratch, resp)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if self.scratch.iter().any(|&b| b == b'\n' || b == b'\r') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "serialized JSON-RPC frame contains raw newline",
            ));
        }
        self.scratch.push(b'\n');
        self.inner.write_all(&self.scratch)?;
        self.inner.flush()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::protocol::RequestId;
    use std::io::Cursor;

    #[test]
    fn bounded_reader_handles_crlf_empty_lines_and_eof_without_newline() {
        let input = b"\n   \r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}";
        let mut r = BoundedLineReader::new(Cursor::new(&input[..]));
        match r.recv_frame().unwrap() {
            ReadFrame::Frame(f) => assert_eq!(f.raw, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#),
            other => panic!("expected frame 1, got {other:?}"),
        }
        match r.recv_frame().unwrap() {
            ReadFrame::Frame(f) => assert_eq!(f.raw, r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#),
            other => panic!("expected frame 2, got {other:?}"),
        }
        assert!(matches!(r.recv_frame().unwrap(), ReadFrame::Eof));
    }

    #[test]
    fn bounded_reader_drains_oversized_line_in_o1_ram_and_recovers() {
        let mut data = vec![b'x'; 4096];
        data.push(b'\n');
        data.extend_from_slice(br#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#);
        data.push(b'\n');

        let mut r = BoundedLineReader::with_limit(Cursor::new(data), 128);
        assert!(matches!(
            r.recv_frame().unwrap(),
            ReadFrame::Oversized { limit: 128 }
        ));
        match r.recv_frame().unwrap() {
            ReadFrame::Frame(f) => assert!(f.raw.contains("\"id\":7")),
            other => panic!("expected recovery frame after oversized line, got {other:?}"),
        }
        assert!(matches!(r.recv_frame().unwrap(), ReadFrame::Eof));
    }

    #[test]
    fn bounded_reader_rejects_invalid_utf8_and_recovers() {
        let mut data = vec![0xff, 0xfe, b'\n'];
        data.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
        data.push(b'\n');
        let mut r = BoundedLineReader::new(Cursor::new(data));
        assert!(matches!(r.recv_frame().unwrap(), ReadFrame::InvalidUtf8));
        assert!(matches!(r.recv_frame().unwrap(), ReadFrame::Frame(_)));
    }

    #[test]
    fn ndjson_writer_emits_single_parseable_line() {
        let mut out = Vec::new();
        {
            let mut w = NdjsonWriter::new(&mut out);
            let resp = JsonRpcResponse::ok(
                &RequestId::Int(42),
                serde_json::json!({"msg": "line1\nline2\r\nend"}),
            );
            w.send_response(&resp).unwrap();
        }
        assert!(out.ends_with(b"\n"));
        let line = std::str::from_utf8(&out[..out.len() - 1]).unwrap();
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));
        let parsed: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(parsed["id"], 42);
    }
}

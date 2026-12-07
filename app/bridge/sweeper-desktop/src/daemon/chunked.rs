//! `Transfer-Encoding: chunked` body decoding (RFC 9112 §7.1): one
//! buffered reader plus the flat decode loop over it. Every fill honours
//! the connection deadline, decoded bytes are capped at
//! `MAX_REQUEST_BYTES` checked before each chunk is read, and EOF
//! anywhere before the terminating chunk is an incomplete body.

use std::net::TcpStream;
use std::time::Instant;

use serde_json::json;

use super::http::{find, read_with_deadline, DispatchExit};
use super::{MAX_CHUNK_LINE_BYTES, MAX_HEADER_BYTES, MAX_REQUEST_BYTES};

fn framing_error(message: &str) -> DispatchExit {
    DispatchExit::Response((400, json!({ "error": message })))
}

/// Buffered reader decoding one chunked body: `chunk-size [;ext] CRLF data
/// CRLF … 0 [;ext] CRLF trailers CRLF`.
struct ChunkedReader<'a> {
    stream: &'a mut TcpStream,
    chunk: &'a mut [u8; 4096],
    deadline: Instant,
    buffer: Vec<u8>,
    pos: usize,
}

impl<'a> ChunkedReader<'a> {
    /// Fill the buffer from the stream; `false` means EOF. Consumed bytes
    /// are compacted away first so the buffer holds only unread data.
    fn fill_more(&mut self) -> Result<bool, DispatchExit> {
        if self.pos > 0 {
            self.buffer.drain(..self.pos);
            self.pos = 0;
        }
        let n = read_with_deadline(self.stream, self.chunk, self.deadline)?;
        if n == 0 {
            return Ok(false);
        }
        self.buffer.extend_from_slice(&self.chunk[..n]);
        Ok(true)
    }

    /// Read one CRLF-terminated line (returned without the CRLF).
    fn read_line(&mut self) -> Result<Vec<u8>, DispatchExit> {
        loop {
            if let Some(idx) = find(&self.buffer[self.pos..], b"\r\n") {
                let end = self.pos + idx;
                let line = self.buffer[self.pos..end].to_vec();
                self.pos = end + 2;
                return Ok(line);
            }
            if self.buffer.len() - self.pos > MAX_CHUNK_LINE_BYTES {
                return Err(framing_error("invalid chunked body"));
            }
            if !self.fill_more()? {
                return Err(framing_error("incomplete body"));
            }
        }
    }

    /// Append exactly `count` bytes to `decoded`, reading as needed.
    fn read_exact_into(
        &mut self,
        decoded: &mut Vec<u8>,
        mut count: usize,
    ) -> Result<(), DispatchExit> {
        while count > 0 {
            if self.pos < self.buffer.len() {
                let take = count.min(self.buffer.len() - self.pos);
                decoded.extend_from_slice(&self.buffer[self.pos..self.pos + take]);
                self.pos += take;
                count -= take;
            } else if !self.fill_more()? {
                return Err(framing_error("incomplete body"));
            }
        }
        Ok(())
    }

    /// Consume the CRLF that follows each chunk's data.
    fn expect_crlf(&mut self) -> Result<(), DispatchExit> {
        let mut terminator = Vec::new();
        self.read_exact_into(&mut terminator, 2)?;
        if terminator != b"\r\n" {
            return Err(framing_error("invalid chunked body"));
        }
        Ok(())
    }
}

/// Decode a `Transfer-Encoding: chunked` body starting from any bytes
/// buffered past the headers, enforcing the decoded-size cap and the
/// connection deadline while decoding.
pub(crate) fn read_chunked_body(
    stream: &mut TcpStream,
    buffered_body: Vec<u8>,
    chunk: &mut [u8; 4096],
    deadline: Instant,
) -> Result<Vec<u8>, DispatchExit> {
    let mut reader = ChunkedReader {
        stream,
        chunk,
        deadline,
        buffer: buffered_body,
        pos: 0,
    };
    let mut decoded = Vec::new();
    loop {
        let chunk_size = parse_chunk_size(&reader.read_line()?)?;
        if chunk_size == 0 {
            consume_trailers(&mut reader)?;
            break;
        }
        ensure_chunk_within_cap(chunk_size, decoded.len())?;
        reader.read_exact_into(&mut decoded, chunk_size)?;
        reader.expect_crlf()?;
    }
    Ok(decoded)
}

/// Parse one chunk-size line (`chunk-size [;ext]`): the size token must be
/// non-empty hex and fit in a `usize`.
fn parse_chunk_size(line: &[u8]) -> Result<usize, DispatchExit> {
    let line = String::from_utf8_lossy(line);
    let size_token = line.split(';').next().unwrap_or("").trim();
    if size_token.is_empty() || !size_token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(framing_error("invalid chunked body"));
    }
    usize::from_str_radix(size_token, 16).map_err(|_| framing_error("invalid chunked body"))
}

/// Consume the trailer section after the terminating zero chunk: lines
/// until the empty line, total size capped at [`MAX_HEADER_BYTES`].
fn consume_trailers(reader: &mut ChunkedReader) -> Result<(), DispatchExit> {
    let mut trailer_bytes = 0usize;
    loop {
        let trailer = reader.read_line()?;
        if trailer.is_empty() {
            break;
        }
        trailer_bytes += trailer.len() + 2;
        if trailer_bytes > MAX_HEADER_BYTES {
            return Err(framing_error("invalid chunked body"));
        }
    }
    Ok(())
}

/// Reject a chunk that would take the decoded body past the cap. The
/// subtraction is safe: `decoded_len` never exceeds `MAX_REQUEST_BYTES`
/// because every earlier chunk passed this same check before being read.
fn ensure_chunk_within_cap(chunk_size: usize, decoded_len: usize) -> Result<(), DispatchExit> {
    if chunk_size > MAX_REQUEST_BYTES - decoded_len {
        return Err(framing_error("body too large"));
    }
    Ok(())
}

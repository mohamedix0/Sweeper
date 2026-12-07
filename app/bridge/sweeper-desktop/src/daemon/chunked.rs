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

/// Outcome of scanning the unread buffer for one CRLF-terminated line.
/// The [`MAX_CHUNK_LINE_BYTES`] limit is enforced on the completed line
/// and on buffered content alike, so it holds regardless of how the
/// sender's TCP segments split the line.
#[derive(Debug, PartialEq, Eq)]
enum ChunkLineScan {
    /// CRLF found at this content length (within the limit).
    Complete(usize),
    /// No CRLF yet, and the content buffered so far is within the limit.
    Incomplete,
    /// The line exceeds the limit, completed or still incomplete.
    Oversized,
}

fn scan_chunk_line(unread: &[u8]) -> ChunkLineScan {
    if let Some(idx) = find(unread, b"\r\n") {
        return if idx > MAX_CHUNK_LINE_BYTES {
            ChunkLineScan::Oversized
        } else {
            ChunkLineScan::Complete(idx)
        };
    }
    // A trailing CR may be the first half of the CRLF terminator split
    // across segments, so it is not counted as line content yet: an
    // exactly-at-limit line whose CR arrived before its LF stays valid.
    let trailing_cr = usize::from(unread.last() == Some(&b'\r'));
    if unread.len() - trailing_cr > MAX_CHUNK_LINE_BYTES {
        ChunkLineScan::Oversized
    } else {
        ChunkLineScan::Incomplete
    }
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

    /// Read one CRLF-terminated line (returned without the CRLF). The
    /// line-length limit is enforced by [`scan_chunk_line`] on the
    /// completed line and on incomplete buffered content alike, so it
    /// does not depend on how TCP segments deliver the line.
    fn read_line(&mut self) -> Result<Vec<u8>, DispatchExit> {
        loop {
            match scan_chunk_line(&self.buffer[self.pos..]) {
                ChunkLineScan::Complete(idx) => {
                    let end = self.pos + idx;
                    let line = self.buffer[self.pos..end].to_vec();
                    self.pos = end + 2;
                    return Ok(line);
                }
                ChunkLineScan::Oversized => {
                    return Err(framing_error("invalid chunked body"));
                }
                ChunkLineScan::Incomplete => {}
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

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes_of_len(len: usize) -> Vec<u8> {
        vec![b'x'; len]
    }

    #[test]
    fn scan_accepts_completed_line_at_limit() {
        let mut unread = bytes_of_len(MAX_CHUNK_LINE_BYTES);
        unread.extend_from_slice(b"\r\n0\r\n");
        assert_eq!(
            scan_chunk_line(&unread),
            ChunkLineScan::Complete(MAX_CHUNK_LINE_BYTES)
        );
    }

    #[test]
    fn scan_rejects_completed_line_over_limit() {
        let mut unread = bytes_of_len(MAX_CHUNK_LINE_BYTES + 1);
        unread.extend_from_slice(b"\r\n");
        assert_eq!(scan_chunk_line(&unread), ChunkLineScan::Oversized);
    }

    #[test]
    fn scan_incomplete_at_limit_with_trailing_cr_stays_valid() {
        // CR arrived, LF not yet: the CR is terminator, not content.
        let mut unread = bytes_of_len(MAX_CHUNK_LINE_BYTES);
        unread.push(b'\r');
        assert_eq!(scan_chunk_line(&unread), ChunkLineScan::Incomplete);
    }

    #[test]
    fn scan_rejects_incomplete_line_over_limit() {
        assert_eq!(
            scan_chunk_line(&bytes_of_len(MAX_CHUNK_LINE_BYTES + 1)),
            ChunkLineScan::Oversized
        );
        let mut unread = bytes_of_len(MAX_CHUNK_LINE_BYTES + 1);
        unread.push(b'\r');
        assert_eq!(scan_chunk_line(&unread), ChunkLineScan::Oversized);
    }

    #[test]
    fn scan_incomplete_short_line_waits_for_more() {
        assert_eq!(scan_chunk_line(b"abc"), ChunkLineScan::Incomplete);
        assert_eq!(scan_chunk_line(b"abc\r"), ChunkLineScan::Incomplete);
        assert_eq!(scan_chunk_line(b""), ChunkLineScan::Incomplete);
    }
}

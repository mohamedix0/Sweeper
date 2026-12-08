//! Loopback HTTP front end: one connection's request/response cycle,
//! header-block reading and parsing, `Content-Length` body reading, and
//! routing to the application service. Chunked bodies are decoded by
//! [`super::chunked`]; `Host`/`Origin` gating lives in
//! [`super::authority`].

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::clock::Clock;

use super::authority::check_host_and_origin;
use super::chunked::read_chunked_body;
use super::service::DaemonService;
use super::{CONNECTION_DEADLINE_SECS, MAX_HEADER_BYTES, MAX_REQUEST_BYTES};

pub(crate) fn handle_connection<C: Clock>(
    mut stream: TcpStream,
    service: &DaemonService<C>,
    accepted_at: Instant,
) -> std::io::Result<()> {
    let deadline = accepted_at + Duration::from_secs(CONNECTION_DEADLINE_SECS);
    let (status, body) = dispatch(&mut stream, service, deadline)?;
    // A 202 response (accepted MCP notification) carries no body.
    let payload = if status == 202 {
        String::new()
    } else {
        body.to_string()
    };
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(response.as_bytes())
}

/// Parsed HTTP request head: request line plus the headers the daemon
/// acts on. Body bytes already buffered past the header terminator are
/// carried separately by [`read_header_block`].
pub(crate) struct RequestHead {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) content_length: usize,
    /// Final `Transfer-Encoding` token is `chunked`: the body is decoded
    /// chunk-by-chunk (RFC 9112 §7.1) instead of by `Content-Length`.
    pub(crate) chunked: bool,
    pub(crate) authorization: Option<String>,
    pub(crate) origin: Option<String>,
    pub(crate) host: Option<String>,
}

/// Early exit from [`dispatch_inner`]: either a complete HTTP response
/// (framing, gate, size, or timeout) or an I/O error to propagate.
pub(crate) enum DispatchExit {
    Response((u16, Value)),
    Io(std::io::Error),
}

impl From<std::io::Error> for DispatchExit {
    fn from(error: std::io::Error) -> Self {
        if is_timeout(&error) {
            Self::Response((408, json!({ "error": "request timeout" })))
        } else {
            Self::Io(error)
        }
    }
}

fn dispatch<C: Clock>(
    stream: &mut TcpStream,
    service: &DaemonService<C>,
    deadline: Instant,
) -> std::io::Result<(u16, Value)> {
    match dispatch_inner(stream, service, deadline) {
        Ok(response) => Ok(response),
        Err(DispatchExit::Response(response)) => Ok(response),
        Err(DispatchExit::Io(error)) => Err(error),
    }
}

fn dispatch_inner<C: Clock>(
    stream: &mut TcpStream,
    service: &DaemonService<C>,
    deadline: Instant,
) -> Result<(u16, Value), DispatchExit> {
    let mut chunk = [0u8; 4096];
    let (head_text, buffered_body) =
        read_header_block(stream, &mut chunk, deadline)?.map_err(DispatchExit::Response)?;
    let head = parse_head(&head_text).map_err(DispatchExit::Response)?;
    // Host/Origin gate runs before the body is read: a rejected peer cannot
    // make the daemon buffer (or wait for) its body at all.
    check_host_and_origin(&head).map_err(DispatchExit::Response)?;
    let body = if head.chunked {
        // Chunked framing supersedes Content-Length (RFC 9112 §7.1); the
        // decoded byte cap and the connection deadline apply throughout.
        read_chunked_body(stream, buffered_body, &mut chunk, deadline)?
    } else {
        if head.content_length > MAX_REQUEST_BYTES {
            return Ok((400, json!({ "error": "body too large" })));
        }
        read_body(BodyReadParams {
            stream,
            buffered_body,
            content_length: head.content_length,
            chunk: &mut chunk,
            deadline,
        })?
    };
    Ok(route_request(service, &head, &body))
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

/// Read once from `stream`, bounded by the absolute connection `deadline`:
/// the per-read timeout is whatever time remains, so a slow-drip client
/// cannot extend the connection past the deadline one byte at a time.
pub(crate) fn read_with_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8; 4096],
    deadline: Instant,
) -> std::io::Result<usize> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::TimedOut))?;
    if remaining.is_zero() {
        return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
    }
    stream.set_read_timeout(Some(remaining))?;
    stream.read(buf)
}

/// Framing outcome of [`read_header_block`]: the head text plus body
/// bytes buffered past the terminator, or the complete error response.
type HeaderBlockResult = Result<(String, Vec<u8>), (u16, Value)>;

/// Read until the header terminator. On success returns the lossy head
/// text and any body bytes already buffered past the terminator; on a
/// framing error returns the complete error response.
fn read_header_block(
    stream: &mut TcpStream,
    chunk: &mut [u8; 4096],
    deadline: Instant,
) -> std::io::Result<HeaderBlockResult> {
    let mut buffer = Vec::new();
    let header_end = loop {
        if let Some(pos) = find(&buffer, b"\r\n\r\n") {
            // The cap applies to the accumulated header block itself,
            // including the chunk that carried the terminator: a block
            // ending past the cap is rejected even though the terminator
            // was found in the same read.
            if pos + 4 > MAX_HEADER_BYTES {
                return Ok(Err((400, json!({ "error": "headers too large" }))));
            }
            break pos + 4;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Ok(Err((400, json!({ "error": "headers too large" }))));
        }
        let n = read_with_deadline(stream, chunk, deadline)?;
        if n == 0 {
            return Ok(Err((400, json!({ "error": "empty request" }))));
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let buffered_body = buffer[header_end..].to_vec();
    Ok(Ok((head, buffered_body)))
}

/// Parse the request head. A malformed `Content-Length` is a framing
/// error: the caller maps it to a 400 response before any body byte is
/// read, so an unparseable length never silently becomes a zero-length
/// body that gets dispatched.
fn parse_head(head: &str) -> Result<RequestHead, (u16, Value)> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let mut parsed = RequestHead {
        method: parts.next().unwrap_or_default().to_string(),
        path: parts.next().unwrap_or_default().to_string(),
        content_length: 0,
        chunked: false,
        authorization: None,
        origin: None,
        host: None,
    };
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            apply_header(&mut parsed, name, value)?;
        }
    }
    Ok(parsed)
}

fn apply_header(head: &mut RequestHead, name: &str, value: &str) -> Result<(), (u16, Value)> {
    let value = value.trim();
    match name.trim().to_ascii_lowercase().as_str() {
        "content-length" => {
            head.content_length = value
                .parse()
                .map_err(|_| (400, json!({ "error": "invalid content-length" })))?;
        }
        "transfer-encoding" => {
            head.chunked = value
                .rsplit(',')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("chunked"));
        }
        "authorization" => head.authorization = Some(value.to_string()),
        "origin" => head.origin = Some(value.to_string()),
        "host" => head.host = Some(value.to_string()),
        _ => {}
    }
    Ok(())
}

/// Parameters for [`read_body`]: the stream, any body bytes buffered past
/// the headers, the expected length, the scratch buffer, and the deadline.
struct BodyReadParams<'a> {
    stream: &'a mut TcpStream,
    buffered_body: Vec<u8>,
    content_length: usize,
    chunk: &'a mut [u8; 4096],
    deadline: Instant,
}

/// Read exactly `content_length` body bytes (starting from any already
/// buffered past the headers). EOF before the declared length is an
/// incomplete message (RFC 9112 §7.2): a framing error is returned and the
/// partial body is never dispatched.
fn read_body(params: BodyReadParams) -> Result<Vec<u8>, DispatchExit> {
    let BodyReadParams {
        stream,
        buffered_body: mut body,
        content_length,
        chunk,
        deadline,
    } = params;
    while body.len() < content_length {
        let n = read_with_deadline(stream, chunk, deadline)?;
        if n == 0 {
            return Err(DispatchExit::Response((
                400,
                json!({ "error": "incomplete body" }),
            )));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Ok(body)
}

fn route_request<C: Clock>(
    service: &DaemonService<C>,
    head: &RequestHead,
    body: &[u8],
) -> (u16, Value) {
    if head.method != "POST" {
        return (404, json!({ "error": "not found" }));
    }
    let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    match head.path.as_str() {
        "/pairings/redeem" => service.redeem(&parsed),
        "/mcp" => service.handle_mcp(&parsed, head.authorization.as_deref()),
        _ => (404, json!({ "error": "not found" })),
    }
}

pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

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
use super::mcp::McpRequestContext;
use super::service::DaemonService;
use super::{
    protocol_version_for_request, supported_protocol_version, CONNECTION_DEADLINE_SECS,
    MAX_HEADER_BYTES, MAX_REQUEST_BYTES,
};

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
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "Error",
    };
    // 405 responses (only POST is offered, on /mcp) must advertise the
    // allowed method (RFC 9110 §15.5.6).
    let allow = if status == 405 { "Allow: POST\r\n" } else { "" };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{allow}Connection: close\r\n\r\n{payload}",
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
    /// A `Content-Length` field was already supplied: a second one is
    /// ambiguous framing and is rejected before dispatch (RFC 9112 §8.2).
    pub(crate) content_length_seen: bool,
    /// Every nonempty `Transfer-Encoding` coding token supplied, trimmed
    /// and lowercased, accumulated across all fields in order (RFC 9112
    /// §6.1); empty list elements are ignored (RFC 9110 §5.6.1.2). The
    /// daemon only decodes a sole `chunked` coding, so any other token
    /// anywhere is rejected before dispatch.
    pub(crate) transfer_codings: Vec<String>,
    /// A `Transfer-Encoding` field was present at all (even an empty-only
    /// one). Presence with no final `chunked` coding is a 400 framing
    /// error (RFC 9112 §6.3), so this is tracked separately from the
    /// nonempty coding list.
    pub(crate) transfer_encoding_seen: bool,
    /// The codings are exactly `[chunked]`: the body is decoded
    /// chunk-by-chunk (RFC 9112 §7.1) instead of by `Content-Length`.
    pub(crate) chunked: bool,
    pub(crate) authorization: Option<String>,
    /// A second `Authorization` field is rejected before dispatch: a
    /// repeated singleton credential header is ambiguous (mirrors the
    /// `Content-Length` seen-flag handling above).
    pub(crate) authorization_seen: bool,
    pub(crate) origin: Option<String>,
    /// A second `Origin` field is rejected before dispatch (see
    /// `authorization_seen`).
    pub(crate) origin_seen: bool,
    pub(crate) host: Option<String>,
    /// A second `Host` field is rejected before dispatch (see
    /// `authorization_seen`).
    pub(crate) host_seen: bool,
    pub(crate) mcp_protocol_version: Option<String>,
    /// A second `MCP-Protocol-Version` field is rejected before dispatch
    /// (see `authorization_seen`): the negotiated revision must never be
    /// ambiguous between two fields.
    pub(crate) mcp_protocol_version_seen: bool,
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
    validate_protocol_version_header(&head).map_err(DispatchExit::Response)?;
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
    Ok(route_request(service, &head, &body, deadline))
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
        content_length_seen: false,
        transfer_codings: Vec::new(),
        transfer_encoding_seen: false,
        chunked: false,
        authorization: None,
        authorization_seen: false,
        origin: None,
        origin_seen: false,
        host: None,
        host_seen: false,
        mcp_protocol_version: None,
        mcp_protocol_version_seen: false,
    };
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        apply_header(&mut parsed, name, value)?;
    }
    parsed.chunked = evaluate_transfer_encoding(&parsed)?;
    Ok(parsed)
}

/// Validate the accumulated `Transfer-Encoding` codings before dispatch,
/// final framing first, and report whether the body is chunked. RFC 9112
/// §6.3 requires 400 (and connection closure, which every daemon response
/// carries) when a present field's final coding is not `chunked` — a sole
/// `gzip`, `chunked, gzip`, `identity`, or an empty-only field with no
/// nonempty coding at all. Only then does the RFC 9112 §6.1 rule apply:
/// unsupported codings followed by a final `chunked` (e.g.
/// `unknown, chunked`, or a duplicated `chunked, chunked`) are 501, since
/// [`super::chunked`] strips just the chunk framing and an earlier coding
/// would otherwise be silently unhandled while the body is redeemed.
/// Exactly `[chunked]` (empty elements already ignored) is the sole
/// supported form; an absent field is not chunked.
fn evaluate_transfer_encoding(head: &RequestHead) -> Result<bool, (u16, Value)> {
    if !head.transfer_encoding_seen {
        return Ok(false);
    }
    if head.transfer_codings.last().map(String::as_str) != Some("chunked") {
        return Err((
            400,
            json!({ "error": "transfer-encoding missing final chunked coding" }),
        ));
    }
    if head.transfer_codings.len() != 1 {
        return Err((501, json!({ "error": "unsupported transfer-encoding" })));
    }
    Ok(true)
}

fn apply_header(head: &mut RequestHead, name: &str, value: &str) -> Result<(), (u16, Value)> {
    let value = value.trim();
    match name.trim().to_ascii_lowercase().as_str() {
        "content-length" => apply_content_length(head, value)?,
        "transfer-encoding" => apply_transfer_encoding(head, value),
        "authorization" => {
            apply_singleton_header(&mut head.authorization_seen, &mut head.authorization, value)?
        }
        "origin" => apply_singleton_header(&mut head.origin_seen, &mut head.origin, value)?,
        "host" => apply_singleton_header(&mut head.host_seen, &mut head.host, value)?,
        "mcp-protocol-version" => apply_singleton_header(
            &mut head.mcp_protocol_version_seen,
            &mut head.mcp_protocol_version,
            value,
        )?,
        _ => {}
    }
    Ok(())
}

/// Apply one singleton header field (`Host`, `Origin`, or `Authorization`).
/// Any second occurrence — any value, identical or not — is ambiguous and
/// is rejected fail-closed with a fixed 400 reason before dispatch
/// (mirroring [`apply_content_length`]); the first value never silently
/// wins or loses to a later one.
fn apply_singleton_header(
    seen: &mut bool,
    slot: &mut Option<String>,
    value: &str,
) -> Result<(), (u16, Value)> {
    if *seen {
        return Err((400, json!({ "error": "duplicate singleton header" })));
    }
    *seen = true;
    *slot = Some(value.to_string());
    Ok(())
}

/// Apply one `Content-Length` field. Any second field — conflicting or
/// identical — is ambiguous framing for this single-purpose daemon and is
/// rejected fail-closed (RFC 9112 §8.2) before any body byte is read.
fn apply_content_length(head: &mut RequestHead, value: &str) -> Result<(), (u16, Value)> {
    if head.content_length_seen {
        return Err((400, json!({ "error": "conflicting content-length" })));
    }
    head.content_length_seen = true;
    head.content_length = value
        .parse()
        .map_err(|_| (400, json!({ "error": "invalid content-length" })))?;
    Ok(())
}

/// Apply one `Transfer-Encoding` field: record that the field was
/// present, then accumulate every nonempty coding token, comma-split,
/// trimmed, and lowercased. Tokens accumulate across fields in order;
/// empty list elements are ignored when evaluating a nonempty list
/// (RFC 9110 §5.6.1.2), so `, chunked` or `chunked,` still evaluate to
/// `[chunked]`. An empty-only field contributes no tokens but is still
/// recorded as present, and [`parse_head`] rejects it with 400 for lack
/// of a final `chunked` coding.
fn apply_transfer_encoding(head: &mut RequestHead, value: &str) {
    head.transfer_encoding_seen = true;
    head.transfer_codings.extend(
        value
            .split(',')
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty()),
    );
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
    deadline: Instant,
) -> (u16, Value) {
    if head.method != "POST" {
        return route_non_post(service, head, deadline);
    }
    match head.path.as_str() {
        "/pairings/redeem" => route_redeem(service, body, deadline),
        "/mcp" => route_mcp(service, head, body, deadline),
        _ => (404, json!({ "error": "not found" })),
    }
}

/// Route one non-POST request. The MCP endpoint offers no GET SSE stream,
/// so non-POST methods there are 405 (with `Allow: POST`); unknown paths
/// stay 404. Authentication runs first on `/mcp` (#200): an
/// unauthenticated request to the stream route class is rejected with
/// the same 401 shape as every other MCP request, never reaching the
/// 405 method decision.
fn route_non_post<C: Clock>(
    service: &DaemonService<C>,
    head: &RequestHead,
    deadline: Instant,
) -> (u16, Value) {
    if head.path == "/mcp" {
        if let Err(error) = service.authenticate(head.authorization.as_deref(), deadline) {
            return error;
        }
        return (405, json!({ "error": "method not allowed" }));
    }
    (404, json!({ "error": "not found" }))
}

/// Route one POST `/pairings/redeem` body. Malformed JSON is a 400 with a
/// fixed reason and never reaches redeem: it must not be masked as a 401
/// code-invalid (which could consume or mutate code state).
fn route_redeem<C: Clock>(
    service: &DaemonService<C>,
    body: &[u8],
    deadline: Instant,
) -> (u16, Value) {
    let Ok(parsed) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid request body" }));
    };
    service.redeem(&parsed, deadline)
}

/// Reject a present-but-unsupported `MCP-Protocol-Version` header on
/// `/mcp` with 400 before the body is read or any dispatch runs (MCP
/// transport rule for invalid/unsupported version headers). An absent
/// header is not an error: [`protocol_version_for_request`] applies the
/// initialize fallback or the `2025-03-26` backwards-compatibility
/// assumption. Unsupported revisions named in an `initialize` body's
/// `protocolVersion` parameter are unaffected: they still negotiate.
fn validate_protocol_version_header(head: &RequestHead) -> Result<(), (u16, Value)> {
    if head.path != "/mcp" {
        return Ok(());
    }
    match head.mcp_protocol_version.as_deref() {
        None => Ok(()),
        Some(value) if supported_protocol_version(Some(value)).is_some() => Ok(()),
        Some(_) => Err((400, json!({ "error": "unsupported protocol version" }))),
    }
}

/// Whether the parsed body is an `initialize` request (single-object
/// bodies only; batch arrays are never initialize requests here).
fn is_initialize_message(request: &Value) -> bool {
    request.get("method").and_then(Value::as_str) == Some("initialize")
}

/// Route one POST `/mcp` body. A body that is not valid JSON is a JSON-RPC
/// parse error (-32700, id null) returned before method dispatch, never
/// masked as a method-not-found; valid JSON keeps the existing routing.
fn route_mcp<C: Clock>(
    service: &DaemonService<C>,
    head: &RequestHead,
    body: &[u8],
    deadline: Instant,
) -> (u16, Value) {
    let Ok(parsed) = serde_json::from_slice::<Value>(body) else {
        return (
            200,
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": "parse error" },
            }),
        );
    };
    service.handle_mcp(
        &parsed,
        McpRequestContext {
            authorization: head.authorization.as_deref(),
            protocol_version: protocol_version_for_request(
                head.mcp_protocol_version.as_deref(),
                is_initialize_message(&parsed),
            ),
            lock_deadline: deadline,
        },
    )
}

pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

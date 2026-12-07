//! Per-user loopback daemon application service (#192): a versioned MCP
//! status operation over loopback HTTP, plus the one-time-code redemption
//! endpoint a paired test host uses during setup.
//!
//! Trust boundary (ADR 0005): the listener binds `127.0.0.1` only, a
//! foreign `Origin` header is rejected (DNS-rebinding defence), and every
//! tool call requires a bearer credential minted at redemption. Client
//! self-descriptions (`clientInfo`) are never consulted for authorization.
//! This tracer adds no deletion capability of any kind.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::clock::Clock;
use crate::pairing::{AuthenticatedPrincipal, PairingError, PairingStore};

/// The single MCP protocol revision the tracer negotiates.
pub const SUPPORTED_PROTOCOL_VERSION: &str = "2025-11-25";
/// MCP tool name for the tracer status operation.
pub const STATUS_TOOL: &str = "sweeper_status";

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Cap on one chunk-size line in a chunked body (extensions included).
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
/// Absolute per-connection deadline measured from accept time. A client
/// drip-feeding bytes inside the per-read timeout still cannot hold a
/// connection (and its thread) beyond this bound (anti-slowloris).
const CONNECTION_DEADLINE_SECS: u64 = 10;
/// Maximum simultaneous connections handled by worker threads; further
/// connections are dropped immediately once the bound is reached.
const MAX_CONNECTIONS: usize = 32;

/// Daemon application service: pairing redemption + MCP tool calls over the
/// shared [`PairingStore`]. Transport-independent at this seam; the HTTP
/// layer below is a thin loopback front end.
pub struct DaemonService<C: Clock> {
    store: Arc<PairingStore>,
    clock: C,
}

impl<C: Clock> DaemonService<C> {
    /// Create the service over the shared store with an injectable clock.
    pub fn new(store: Arc<PairingStore>, clock: C) -> Self {
        Self { store, clock }
    }

    fn redeem(&self, body: &Value) -> (u16, Value) {
        let code = body.get("code").and_then(Value::as_str).unwrap_or("");
        // The clock is borrowed by the closure so the store samples it
        // inside the locked transaction (see `PairingStore::redeem`).
        match self.store.redeem(code, || self.clock.now_unix_secs()) {
            Ok(redeemed) => (
                200,
                json!({
                    "principal_name": redeemed.principal_name,
                    "credential": redeemed.credential,
                    "scopes": redeemed.scopes,
                }),
            ),
            Err(PairingError::CodeInvalid) => (401, json!({ "error": "pairing code invalid" })),
            Err(_) => (500, json!({ "error": "internal error" })),
        }
    }

    fn authenticate(
        &self,
        authorization: Option<&str>,
    ) -> Result<AuthenticatedPrincipal, (u16, Value)> {
        let credential = authorization
            .and_then(|h| h.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .ok_or_else(unauthorized)?;
        self.store.authenticate(credential).map_err(|e| match e {
            PairingError::Unauthorized => unauthorized(),
            // Store failures (e.g. corrupt state) are a generic 500, never a
            // misleading 401 and never any detail.
            _ => (500, json!({ "error": "internal error" })),
        })
    }

    /// Handle one validated MCP `tools/call` for `sweeper_status`.
    /// Returns the structured status payload: principal name and effective
    /// scopes only — never codes, credentials, or hashes.
    pub fn call_status(&self, principal: &AuthenticatedPrincipal) -> Value {
        json!({
            "principal_name": principal.principal_name,
            "pairing_id": principal.pairing_id,
            "scopes": principal.scopes,
            "protocol_version": SUPPORTED_PROTOCOL_VERSION,
        })
    }

    fn handle_mcp(&self, request: &Value, authorization: Option<&str>) -> (u16, Value) {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        match method {
            "initialize" => jsonrpc_ok(&id, initialize_result()),
            // MCP notifications are accepted with HTTP 202 and no body; the
            // JSON value here is a placeholder that `handle_connection`
            // never serializes for a 202 response.
            "notifications/initialized" => (202, Value::Null),
            "ping" => jsonrpc_ok(&id, json!({})),
            "tools/list" => jsonrpc_ok(&id, tools_list_result()),
            "tools/call" => self.call_status_tool(request, authorization, &id),
            _ => jsonrpc_error(&id, -32601, "method not found"),
        }
    }

    fn call_status_tool(
        &self,
        request: &Value,
        authorization: Option<&str>,
        id: &Value,
    ) -> (u16, Value) {
        let tool = request
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        if tool != STATUS_TOOL {
            return jsonrpc_error(id, -32602, "unknown tool");
        }
        match self.authenticate(authorization) {
            Ok(principal) => jsonrpc_ok(id, self.status_tool_result(&principal)),
            Err((500, _)) => (
                500,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32603, "message": "internal error" },
                }),
            ),
            Err((status, _)) => (status, unauthorized_body(id.clone())),
        }
    }

    fn status_tool_result(&self, principal: &AuthenticatedPrincipal) -> Value {
        let structured = self.call_status(principal);
        json!({
            "content": [{ "type": "text", "text": structured.to_string() }],
            "structuredContent": structured,
            "isError": false,
        })
    }
}

fn initialize_result() -> Value {
    json!({
        "protocolVersion": SUPPORTED_PROTOCOL_VERSION,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "sweeper-daemon", "version": "0.1.0" },
    })
}

fn tools_list_result() -> Value {
    json!({
        "tools": [{
            "name": STATUS_TOOL,
            "description": "Return the authenticated principal name and effective scopes.",
            "inputSchema": { "type": "object", "properties": {} },
        }]
    })
}

fn jsonrpc_ok(id: &Value, result: Value) -> (u16, Value) {
    (200, json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

fn jsonrpc_error(id: &Value, code: i64, message: &str) -> (u16, Value) {
    (
        200,
        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
    )
}

fn unauthorized() -> (u16, Value) {
    (401, json!({ "error": "authentication required" }))
}

fn unauthorized_body(id: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32001, "message": "authentication required" },
    })
}

/// Bind `127.0.0.1:0` and serve in a background thread until the process
/// exits (or the listener is dropped via process teardown). Returns the
/// bound address so hosts/tests can connect.
pub fn spawn_loopback<C: Clock + Send + 'static>(
    service: DaemonService<C>,
) -> std::io::Result<(SocketAddr, std::thread::JoinHandle<()>)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    let handle = std::thread::spawn(move || serve(listener, service));
    Ok((addr, handle))
}

/// Serve forever on a bound loopback listener (used by the daemon binary,
/// which binds its configured port through this same path). Each accepted
/// connection is handled on its own thread, bounded by
/// [`MAX_CONNECTIONS`]; excess connections are dropped immediately.
pub fn serve<C: Clock>(listener: TcpListener, service: DaemonService<C>) {
    let service = Arc::new(service);
    let semaphore = Arc::new(ConnectionSemaphore {
        active: Mutex::new(0),
    });
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let accepted_at = Instant::now();
        let Some(permit) = semaphore.try_acquire() else {
            // At capacity: drop the connection rather than queue unboundedly.
            continue;
        };
        let service = Arc::clone(&service);
        let spawned = std::thread::Builder::new()
            .name("sweeper-daemon-conn".to_string())
            .spawn(move || {
                let _permit = permit;
                let _ = handle_connection(stream, &service, accepted_at);
            });
        if spawned.is_err() {
            // Spawn failed: the closure was dropped un-run, which drops the
            // permit and releases the slot. The connection is simply lost.
        }
        let _ = &semaphore;
    }
}

/// Counting semaphore bounding concurrent connection threads.
struct ConnectionSemaphore {
    active: Mutex<usize>,
}

struct ConnectionPermit {
    semaphore: Arc<ConnectionSemaphore>,
}

impl ConnectionSemaphore {
    fn try_acquire(self: &Arc<Self>) -> Option<ConnectionPermit> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if *active >= MAX_CONNECTIONS {
            return None;
        }
        *active += 1;
        Some(ConnectionPermit {
            semaphore: Arc::clone(self),
        })
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut active = self
            .semaphore
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
    }
}

fn handle_connection<C: Clock>(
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
struct RequestHead {
    method: String,
    path: String,
    content_length: usize,
    /// Final `Transfer-Encoding` token is `chunked`: the body is decoded
    /// chunk-by-chunk (RFC 9112 §7.1) instead of by `Content-Length`.
    chunked: bool,
    authorization: Option<String>,
    origin: Option<String>,
    host: Option<String>,
}

/// Early exit from [`dispatch_inner`]: either a complete HTTP response
/// (framing, gate, size, or timeout) or an I/O error to propagate.
enum DispatchExit {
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
    let head = parse_head(&head_text);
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
fn read_with_deadline(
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

/// Read until the header terminator. On success returns the lossy head
/// text and any body bytes already buffered past the terminator; on a
/// framing error returns the complete error response.
/// Framing outcome of [`read_header_block`]: the head text plus body
/// bytes buffered past the terminator, or the complete error response.
type HeaderBlockResult = Result<(String, Vec<u8>), (u16, Value)>;

fn read_header_block(
    stream: &mut TcpStream,
    chunk: &mut [u8; 4096],
    deadline: Instant,
) -> std::io::Result<HeaderBlockResult> {
    let mut buffer = Vec::new();
    let header_end = loop {
        if let Some(pos) = find(&buffer, b"\r\n\r\n") {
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

fn parse_head(head: &str) -> RequestHead {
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
            apply_header(&mut parsed, name, value);
        }
    }
    parsed
}

fn apply_header(head: &mut RequestHead, name: &str, value: &str) {
    let value = value.trim();
    match name.trim().to_ascii_lowercase().as_str() {
        "content-length" => head.content_length = value.parse().unwrap_or(0),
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

fn framing_error(message: &str) -> DispatchExit {
    DispatchExit::Response((400, json!({ "error": message })))
}

/// Buffered reader decoding one chunked body: `chunk-size [;ext] CRLF data
/// CRLF … 0 [;ext] CRLF trailers CRLF`. Every fill honours the connection
/// deadline; decoded bytes are capped at [`MAX_REQUEST_BYTES`] checked
/// before each chunk is read, and EOF anywhere before the terminating
/// chunk is an incomplete body.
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
fn read_chunked_body(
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
        let line = reader.read_line()?;
        let line = String::from_utf8_lossy(&line);
        let size_token = line.split(';').next().unwrap_or("").trim();
        if size_token.is_empty() || !size_token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(framing_error("invalid chunked body"));
        }
        let chunk_size = usize::from_str_radix(size_token, 16)
            .map_err(|_| framing_error("invalid chunked body"))?;
        if chunk_size == 0 {
            // Trailer section: lines until the empty line, size-capped.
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
            break;
        }
        if chunk_size > MAX_REQUEST_BYTES - decoded.len() {
            return Err(framing_error("body too large"));
        }
        reader.read_exact_into(&mut decoded, chunk_size)?;
        reader.expect_crlf()?;
    }
    Ok(decoded)
}

/// DNS-rebinding defence in depth, checked before any body is read:
/// a present loopback `Host` header is required on every request, and a
/// browser `Origin`, when present, must be a strict loopback origin.
/// Non-browser MCP hosts send no `Origin` at all, but HTTP/1.1 hosts must
/// always send `Host`.
fn check_host_and_origin(head: &RequestHead) -> Result<(), (u16, Value)> {
    if !host_is_allowed(head) {
        return Err((403, json!({ "error": "host not allowed" })));
    }
    if !origin_is_allowed(head) {
        return Err((403, json!({ "error": "origin not allowed" })));
    }
    Ok(())
}

fn host_is_allowed(head: &RequestHead) -> bool {
    matches!(&head.host, Some(host) if is_loopback_authority(host))
}

fn origin_is_allowed(head: &RequestHead) -> bool {
    match &head.origin {
        Some(origin) => is_loopback_origin(origin),
        None => true,
    }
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

/// Strict loopback authority check (`host[:port]`, no scheme): the host
/// must be exactly `localhost` (case-insensitive, no trailing dot or
/// suffix), the bracketed IPv6 literal `[::1]`, or a dotted-quad IPv4
/// address in 127.0.0.0/8. Userinfo (`@`), unbracketed IPv6, empty or
/// non-numeric ports, and any other shape are rejected.
fn is_loopback_authority(authority: &str) -> bool {
    if authority_has_forbidden_chars(authority) {
        return false;
    }
    let Some(parsed) = split_authority(authority) else {
        return false;
    };
    if !port_is_allowed(parsed.port) {
        return false;
    }
    is_loopback_host(parsed.host, parsed.bracketed)
}

/// An authority split into host and optional port. `bracketed` records the
/// `[host]` form, whose only accepted literal is `::1`.
struct ParsedAuthority<'a> {
    host: &'a str,
    port: Option<&'a str>,
    bracketed: bool,
}

fn authority_has_forbidden_chars(authority: &str) -> bool {
    if authority.is_empty() {
        return true;
    }
    if authority.contains('@') {
        return true;
    }
    authority.chars().any(|c| c.is_whitespace())
}

fn split_authority(authority: &str) -> Option<ParsedAuthority<'_>> {
    match authority.strip_prefix('[') {
        Some(rest) => parse_bracketed_authority(rest),
        None => parse_unbracketed_authority(authority),
    }
}

fn parse_bracketed_authority(rest: &str) -> Option<ParsedAuthority<'_>> {
    let end = rest.find(']')?;
    let host = &rest[..end];
    let after = &rest[end + 1..];
    if after.is_empty() {
        return Some(ParsedAuthority {
            host,
            port: None,
            bracketed: true,
        });
    }
    let port = after.strip_prefix(':')?;
    Some(ParsedAuthority {
        host,
        port: Some(port),
        bracketed: true,
    })
}

fn parse_unbracketed_authority(authority: &str) -> Option<ParsedAuthority<'_>> {
    if authority.contains('[') {
        return None;
    }
    if authority.contains(']') {
        return None;
    }
    let Some((host, port)) = authority.rsplit_once(':') else {
        return Some(ParsedAuthority {
            host: authority,
            port: None,
            bracketed: false,
        });
    };
    if host.contains(':') {
        return None; // unbracketed IPv6 or multiple colons
    }
    Some(ParsedAuthority {
        host,
        port: Some(port),
        bracketed: false,
    })
}

fn port_is_allowed(port: Option<&str>) -> bool {
    match port {
        None => true,
        Some(port) => is_valid_port(port),
    }
}

fn is_valid_port(port: &str) -> bool {
    if port.is_empty() {
        return false;
    }
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(port.parse::<u32>(), Ok(v) if v <= 65_535)
}

fn is_loopback_host(host: &str, bracketed: bool) -> bool {
    // Bracketed form: the only accepted literal is ::1 — bracketed
    // `localhost` (or any bracketed IPv4) is rejected per ADR 0005.
    if bracketed {
        return host == "::1";
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    is_loopback_ipv4(host)
}

fn is_loopback_ipv4(host: &str) -> bool {
    match host.parse::<Ipv4Addr>() {
        Ok(ip) => ip.octets()[0] == 127,
        Err(_) => false,
    }
}

/// Strict loopback `Origin` check: `<scheme>://<authority>` with scheme
/// `http` or `https`, no path (a bare trailing `/` is tolerated), and an
/// authority passing [`is_loopback_authority`].
fn is_loopback_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    let after = &rest[authority.len()..];
    if !after.is_empty() && after != "/" {
        return false;
    }
    is_loopback_authority(authority)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

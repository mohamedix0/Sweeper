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
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;

use serde_json::{json, Value};

use crate::clock::Clock;
use crate::pairing::{AuthenticatedPrincipal, PairingError, PairingStore};

/// The single MCP protocol revision the tracer negotiates.
pub const SUPPORTED_PROTOCOL_VERSION: &str = "2025-11-25";
/// MCP tool name for the tracer status operation.
pub const STATUS_TOOL: &str = "sweeper_status";

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;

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
        match self.store.redeem(code, self.clock.now_unix_secs()) {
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
        self.store
            .authenticate(credential)
            .map_err(|_| unauthorized())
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
/// which binds its configured port through this same path).
pub fn serve<C: Clock>(listener: TcpListener, service: DaemonService<C>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let _ = handle_connection(&mut stream, &service);
    }
}

fn handle_connection<C: Clock>(
    stream: &mut std::net::TcpStream,
    service: &DaemonService<C>,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let (status, body) = dispatch(stream, service)?;
    let payload = body.to_string();
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Error",
    };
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
    authorization: Option<String>,
    origin: Option<String>,
}

fn dispatch<C: Clock>(
    stream: &mut std::net::TcpStream,
    service: &DaemonService<C>,
) -> std::io::Result<(u16, Value)> {
    let mut chunk = [0u8; 4096];
    let (head_text, buffered_body) = match read_header_block(stream, &mut chunk)? {
        Ok(block) => block,
        Err(response) => return Ok(response),
    };
    let head = parse_head(&head_text);
    if head.content_length > MAX_REQUEST_BYTES {
        return Ok((400, json!({ "error": "body too large" })));
    }
    let body = read_body(stream, buffered_body, head.content_length, &mut chunk)?;
    if let Err(response) = check_origin(&head.origin) {
        return Ok(response);
    }
    Ok(route_request(service, &head, &body))
}

/// Read until the header terminator. On success returns the lossy head
/// text and any body bytes already buffered past the terminator; on a
/// framing error returns the complete error response.
/// Framing outcome of [`read_header_block`]: the head text plus body
/// bytes buffered past the terminator, or the complete error response.
type HeaderBlockResult = Result<(String, Vec<u8>), (u16, Value)>;

fn read_header_block(
    stream: &mut std::net::TcpStream,
    chunk: &mut [u8; 4096],
) -> std::io::Result<HeaderBlockResult> {
    let mut buffer = Vec::new();
    let header_end = loop {
        if let Some(pos) = find(&buffer, b"\r\n\r\n") {
            break pos + 4;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Ok(Err((400, json!({ "error": "headers too large" }))));
        }
        let n = stream.read(chunk)?;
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
        authorization: None,
        origin: None,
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
        "authorization" => head.authorization = Some(value.to_string()),
        "origin" => head.origin = Some(value.to_string()),
        _ => {}
    }
}

/// Read exactly `content_length` body bytes (starting from any already
/// buffered past the headers), stopping early at end of stream.
fn read_body(
    stream: &mut std::net::TcpStream,
    mut body: Vec<u8>,
    content_length: usize,
    chunk: &mut [u8; 4096],
) -> std::io::Result<Vec<u8>> {
    while body.len() < content_length {
        let n = stream.read(chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Ok(body)
}

/// DNS-rebinding defence: a browser `Origin`, when present, must be a
/// loopback origin. Non-browser MCP hosts send no `Origin` at all.
fn check_origin(origin: &Option<String>) -> Result<(), (u16, Value)> {
    match origin {
        Some(origin) if !is_loopback_origin(origin) => {
            Err((403, json!({ "error": "origin not allowed" })))
        }
        _ => Ok(()),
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

fn is_loopback_origin(origin: &str) -> bool {
    let authority = origin
        .split("://")
        .nth(1)
        .unwrap_or(origin)
        .split('/')
        .next()
        .unwrap_or("");
    let host = authority
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(authority);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "::1"
        || host.ends_with("127.0.0.1")
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

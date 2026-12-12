//! Stdio bridge (#200): a thin MCP-over-stdio front end that forwards
//! every newline-delimited JSON-RPC message to the central loopback
//! daemon over streamable HTTP. The bridge owns no job, plan, or
//! pairing state of its own — it injects the configured bearer
//! credential on every forwarded request and passes the daemon's
//! response line back verbatim, so bridge clients and direct HTTP
//! clients share the same durable store and principal binding. The one
//! exception is a batch whose daemon answer is a transport-only failure
//! (a bare HTTP error body or an unreachable daemon): the bridge then
//! synthesizes one valid MCP error per request id in the batch instead
//! of leaking the bare body to stdout.
//!
//! Configuration (machine-neutral env vars, read by the binary):
//! - `SWEEPER_DAEMON_CREDENTIAL` (required): the bearer credential
//!   minted by pairing redemption. Missing or empty fails fast.
//! - `SWEEPER_DAEMON_URL` (optional): daemon MCP endpoint, default
//!   `http://127.0.0.1:43117/mcp`. Only an `http` loopback URL with
//!   path `/mcp` is accepted; anything else fails fast.

use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde_json::{json, Value};

use super::{mcp::valid_request_id, supported_protocol_version};

/// Fixed message when a forwarded request cannot reach the daemon.
const BRIDGE_CONNECT_TIMEOUT_SECS: u64 = 10;

/// Daemon endpoint + credential a bridge forwards with.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    host: String,
    port: u16,
    credential: String,
}

impl BridgeConfig {
    /// Configure a bridge for one running daemon address (tests).
    pub fn new(addr: SocketAddr, credential: String) -> Self {
        Self {
            host: addr.ip().to_string(),
            port: addr.port(),
            credential,
        }
    }

    /// Read the bridge configuration from the environment (see the
    /// module docs). Failures are fixed diagnostics naming the variable,
    /// never the supplied credential or value.
    pub fn from_env() -> Result<Self, String> {
        let credential = env_value("SWEEPER_DAEMON_CREDENTIAL")?;
        if credential.trim().is_empty() {
            return Err("SWEEPER_DAEMON_CREDENTIAL is required".to_string());
        }
        let url = env_value("SWEEPER_DAEMON_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:43117/mcp".to_string());
        let (host, port) = parse_daemon_url(&url)?;
        Ok(Self {
            host,
            port,
            credential,
        })
    }

    /// The `Host` header value for the configured daemon authority.
    fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Read one env var as a string, mapping absence/non-Unicode to a fixed
/// diagnostic that names only the variable.
fn env_value(name: &str) -> Result<String, String> {
    match std::env::var(name) {
        Ok(value) => Ok(value),
        Err(_) => Err(format!("{name} is not set")),
    }
}

/// Parse the daemon URL: `http://<loopback-authority>/mcp` exactly.
/// The authority host must be `localhost`, a 127.0.0.0/8 dotted quad,
/// or the bracketed IPv6 loopback `[::1]`, with an explicit port.
fn parse_daemon_url(url: &str) -> Result<(String, u16), String> {
    let invalid = || "SWEEPER_DAEMON_URL must be an http loopback URL ending in /mcp".to_string();
    let rest = url.strip_prefix("http://").ok_or_else(invalid)?;
    let (authority, path) = rest.split_once('/').ok_or_else(invalid)?;
    if path != "mcp" {
        return Err(invalid());
    }
    parse_loopback_authority(authority).ok_or_else(invalid)
}

/// Parse `<host>:<port>` accepting only strict loopback hosts.
fn parse_loopback_authority(authority: &str) -> Option<(String, u16)> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, port) = bracketed.split_once("]:")?;
        if host != "::1" {
            return None;
        }
        return port.parse().ok().map(|p| (host.to_string(), p));
    }
    let (host, port) = authority.rsplit_once(':')?;
    if !is_plain_host(host) {
        return None;
    }
    if is_localhost_name(host) {
        return parse_host_port(host, port);
    }
    if is_ipv4_loopback(host) {
        return parse_host_port(host, port);
    }
    None
}

/// Whether a non-bracketed authority host is a single plain name or
/// address (no empty host, no nested colon, no userinfo marker).
fn is_plain_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.contains(':') {
        return false;
    }
    if host.contains('@') {
        return false;
    }
    true
}

fn is_localhost_name(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
}

/// Whether `host` is a dotted-quad IPv4 address in 127.0.0.0/8.
fn is_ipv4_loopback(host: &str) -> bool {
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => ip.octets()[0] == 127,
        Err(_) => false,
    }
}

fn parse_host_port(host: &str, port: &str) -> Option<(String, u16)> {
    port.parse().ok().map(|p| (host.to_string(), p))
}

/// Run the bridge: read newline-delimited JSON-RPC messages from
/// `reader`, forward each to the daemon, and write each response as one
/// line to `writer`. Id-less notifications the daemon accepts with 202
/// produce no output line; a malformed input line produces a JSON-RPC
/// parse error; an unreachable daemon produces an internal-error line
/// carrying the request id (one per request id for a batch). Runs until
/// EOF on `reader`.
pub fn run_stdio_bridge<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    config: &BridgeConfig,
) -> std::io::Result<()> {
    let mut negotiated: Option<&'static str> = None;
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }
        let request = match parse_bridge_line(line.trim()) {
            Ok(request) => request,
            Err(()) => {
                write_line(&mut writer, &parse_error_body())?;
                continue;
            }
        };
        write_forward_result(&mut writer, config, &request, &mut negotiated)?;
        writer.flush()?;
    }
}

/// Parse one trimmed bridge input line as a JSON-RPC request value.
fn parse_bridge_line(trimmed: &str) -> Result<Value, ()> {
    serde_json::from_str(trimmed).map_err(|_| ())
}

/// Whether `request` is an `initialize` request.
fn is_initialize(request: &Value) -> bool {
    request.get("method").and_then(Value::as_str) == Some("initialize")
}

/// Forward one parsed request and write its output line (if any),
/// updating the negotiated revision from a successful initialize
/// response. Transport failures map to the fixed internal-error body;
/// a batch transport failure maps to one internal/auth error per
/// request id instead. Id-less notifications never produce an output
/// line: a daemon success, a daemon error object, and a transport
/// failure alike are dropped to stderr instead, because a notification
/// has no id to correlate with.
fn write_forward_result<W: Write>(
    writer: &mut W,
    config: &BridgeConfig,
    request: &Value,
    negotiated: &mut Option<&'static str>,
) -> std::io::Result<()> {
    match forward(config, request, *negotiated) {
        Ok(Some(_result)) if is_idless_notification(request) => {
            eprintln!("sweeper-stdio-bridge: notification response suppressed");
            Ok(())
        }
        Ok(Some(ref result)) => write_success_response(writer, request, result, negotiated),
        Ok(None) => Ok(()),
        Err(()) => write_forward_failure(writer, request),
    }
}

/// Write one daemon answer that arrived over HTTP. A batch whose answer
/// is a transport-only failure (bare HTTP error body) is converted to
/// per-request-id MCP errors; every other answer — successful batches
/// included — passes through verbatim.
fn write_success_response<W: Write>(
    writer: &mut W,
    request: &Value,
    result: &(u16, Value),
    negotiated: &mut Option<&'static str>,
) -> std::io::Result<()> {
    let (status, response) = result;
    if request.is_array() && is_transport_batch_failure(*status, response) {
        return write_batch_failure(writer, request, Some(*status));
    }
    update_negotiated(request, response, negotiated);
    write_line(writer, response)
}

/// Map a forward (transport/framing) failure to its output: nothing for
/// an id-less notification, one MCP error per request id for a batch,
/// and the fixed internal-error body for a single request.
fn write_forward_failure<W: Write>(writer: &mut W, request: &Value) -> std::io::Result<()> {
    if is_idless_notification(request) {
        eprintln!("sweeper-stdio-bridge: notification forward failed; response suppressed");
        return Ok(());
    }
    if request.is_array() {
        return write_batch_failure(writer, request, None);
    }
    write_line(writer, &internal_error_body(request))
}

/// Write the converted batch failure for `request`: one MCP error per
/// member carrying an id (notifications carry none and are omitted).
/// A batch with no request ids produces no stdout line.
fn write_batch_failure<W: Write>(
    writer: &mut W,
    request: &Value,
    status: Option<u16>,
) -> std::io::Result<()> {
    match batch_error_value(request, status) {
        Some(value) => write_line(writer, &value),
        None => {
            eprintln!("sweeper-stdio-bridge: batch failure without request ids suppressed");
            Ok(())
        }
    }
}

/// The synthesized batch failure body: an array with one fixed-shape
/// error per request id, coded from the HTTP status (`None` when the
/// daemon was unreachable). `None` when the batch carries no ids.
fn batch_error_value(request: &Value, status: Option<u16>) -> Option<Value> {
    let (code, message) = transport_error_shape(status);
    let entries: Vec<Value> = batch_request_ids(request)
        .into_iter()
        .map(|id| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": code, "message": message },
            })
        })
        .collect();
    (!entries.is_empty()).then_some(Value::Array(entries))
}

/// The fixed `(code, message)` a transport-only failure converts to.
fn transport_error_shape(status: Option<u16>) -> (i64, &'static str) {
    match status {
        Some(401) => (-32001, "authentication required"),
        Some(403) => (-32001, "insufficient scope"),
        Some(400) => (-32600, "invalid request"),
        _ => (-32603, "internal error"),
    }
}

/// The ids of a forwarded batch's request members, in order. Members
/// without an `id` (notifications above all) contribute none.
fn batch_request_ids(request: &Value) -> Vec<Value> {
    request
        .as_array()
        .map(|items| items.iter().filter_map(batch_member_error_id).collect())
        .unwrap_or_default()
}

/// The id to synthesize for one batch member: the member's id when it
/// satisfies the shared `valid_request_id` rule (string or integer),
/// `null` when an id is present but invalid, and none when the member
/// carries no id at all.
fn batch_member_error_id(item: &Value) -> Option<Value> {
    let id = item.get("id")?;
    Some(if valid_request_id(item) {
        id.clone()
    } else {
        Value::Null
    })
}

/// Whether a daemon answer to a batch is a transport-only failure
/// rather than a pass-through MCP response: a bare HTTP error body, a
/// non-JSON-RPC array member, or a single uncorrelatable body on an
/// error status. Successful batch arrays (and the one single-object
/// `200` shape for an empty batch) are not failures.
fn is_transport_batch_failure(status: u16, response: &Value) -> bool {
    let pass_through = match response.as_array() {
        Some(entries) => !entries.is_empty() && entries.iter().all(is_mcp_message),
        None => status < 400 && is_mcp_message(response),
    };
    !pass_through
}

/// Whether `value` is one complete MCP message (versioned object with
/// an id and a result or an error).
fn is_mcp_message(value: &Value) -> bool {
    value.is_object()
        && value.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && value.get("id").is_some()
        && (value.get("result").is_some() || value.get("error").is_some())
}

/// Whether the message is an MCP notification (no `id`, `notifications/*`
/// method), mirroring the daemon's notification rule.
fn is_idless_notification(request: &Value) -> bool {
    request.get("id").is_none()
        && request
            .get("method")
            .and_then(Value::as_str)
            .is_some_and(|method| method.starts_with("notifications/"))
}

/// Adopt the revision an initialize response negotiated, when the
/// forwarded request was an `initialize` call.
fn update_negotiated(request: &Value, response: &Value, negotiated: &mut Option<&'static str>) {
    if is_initialize(request) {
        *negotiated = negotiated_version(response, *negotiated);
    }
}

/// The revision a successful initialize response negotiated, else the
/// previously negotiated revision (state survives only in the bridge).
fn negotiated_version(response: &Value, previous: Option<&'static str>) -> Option<&'static str> {
    let reported = response
        .pointer("/result/protocolVersion")
        .and_then(Value::as_str);
    supported_protocol_version(reported).or(previous)
}

/// Forward one request to the daemon. `Ok(Some((status, body)))` is the
/// daemon's JSON response with its HTTP status (the caller decides
/// verbatim pass-through versus batch transport-failure conversion);
/// `Ok(None)` is the empty 202 accepted-notification answer; `Err(())`
/// is any transport or framing failure (the caller maps it to a fixed
/// internal error).
fn forward(
    config: &BridgeConfig,
    request: &Value,
    negotiated: Option<&'static str>,
) -> Result<Option<(u16, Value)>, ()> {
    let body = request.to_string();
    let mut stream = TcpStream::connect((config.host.as_str(), config.port)).map_err(|_| ())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(BRIDGE_CONNECT_TIMEOUT_SECS)))
        .map_err(|_| ())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(BRIDGE_CONNECT_TIMEOUT_SECS)))
        .map_err(|_| ())?;
    let version_header = match negotiated {
        Some(version) if !is_initialize(request) => {
            format!("MCP-Protocol-Version: {version}\r\n")
        }
        _ => String::new(),
    };
    let http = format!(
        "POST /mcp HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n{version_header}\
         Connection: close\r\n\r\n{body}",
        config.host_header(),
        config.credential,
        body.len(),
    );
    stream.write_all(http.as_bytes()).map_err(|_| ())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).map_err(|_| ())?;
    parse_daemon_response(&raw)
}

/// Parse one complete daemon response (status line, headers, body; the
/// daemon always closes the connection). A 202 carries no body and maps
/// to `Ok(None)`; any other status must carry a JSON body and keeps its
/// status for the caller's pass-through decision.
fn parse_daemon_response(raw: &str) -> Result<Option<(u16, Value)>, ()> {
    let (head, body) = raw.split_once("\r\n\r\n").ok_or(())?;
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|token| token.parse().ok())
        .ok_or(())?;
    if status == 202 {
        return Ok(None);
    }
    let parsed = serde_json::from_str(body.trim()).map_err(|_| ())?;
    Ok(Some((status, parsed)))
}

/// Write one compact JSON line (the daemon's serialization never
/// contains a literal newline outside strings, so one value is one line).
fn write_line<W: Write>(writer: &mut W, value: &Value) -> std::io::Result<()> {
    writer.write_all(value.to_string().as_bytes())?;
    writer.write_all(b"\n")
}

fn parse_error_body() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": { "code": -32700, "message": "parse error" },
    })
}

fn internal_error_body(request: &Value) -> Value {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32603, "message": "internal error" },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_url_accepts_only_http_loopback_mcp_endpoints() {
        for (url, host, port) in [
            ("http://127.0.0.1:43117/mcp", "127.0.0.1", 43117),
            ("http://localhost:43117/mcp", "localhost", 43117),
            ("http://[::1]:43117/mcp", "::1", 43117),
            ("http://127.0.0.2:9/mcp", "127.0.0.2", 9),
        ] {
            assert_eq!(parse_daemon_url(url), Ok((host.to_string(), port)), "{url}");
        }
        for url in [
            "https://127.0.0.1:43117/mcp",
            "http://evil.example:43117/mcp",
            "http://localhost.evil.example:43117/mcp",
            "http://user@localhost:43117/mcp",
            "http://127.0.0.1:43117/other",
            "http://127.0.0.1/mcp",
            "127.0.0.1:43117/mcp",
        ] {
            assert!(parse_daemon_url(url).is_err(), "{url} must be rejected");
        }
    }

    #[test]
    fn negotiated_version_tracks_initialize_response() {
        let response = json!({ "result": { "protocolVersion": "2024-11-05" } });
        assert_eq!(
            negotiated_version(&response, None),
            Some("2024-11-05"),
            "supported reported revision is adopted"
        );
        assert_eq!(
            negotiated_version(&json!({}), Some("2025-03-26")),
            Some("2025-03-26"),
            "unreported keeps the previous revision"
        );
    }
}

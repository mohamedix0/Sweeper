//! MCP JSON-RPC surface of the daemon service: method dispatch for
//! `initialize`, notifications, `ping`, `tools/list`, and the five tool
//! calls (`sweeper_status`, `sweeper_start_profile_scan`,
//! `sweeper_get_scan_job`, `sweeper_get_scan_report`,
//! `sweeper_cancel_scan_job`) — the status operation plus the durable
//! profile-scan job operations over the shared job store. Authorization
//! is delegated to [`super::service::DaemonService::authenticate`];
//! client self-descriptions (`clientInfo`) are never consulted.

use std::time::Instant;

use serde_json::{json, Value};

use crate::clock::Clock;
use crate::jobs::{job_json, JobError};
use crate::pairing::AuthenticatedPrincipal;

use super::service::{DaemonService, JobStartError, ScanReportPageRequest};
use super::{
    CANCEL_JOB_TOOL, GET_JOB_TOOL, GET_REPORT_TOOL, KNOWN_TOOLS, START_SCAN_TOOL, STATUS_TOOL,
    SUPPORTED_PROTOCOL_VERSION,
};

struct StatusToolCall<'a> {
    request: &'a Value,
    authorization: Option<&'a str>,
    id: &'a Value,
    lock_deadline: Instant,
}

impl<C: Clock> DaemonService<C> {
    pub(crate) fn handle_mcp(
        &self,
        request: &Value,
        authorization: Option<&str>,
        lock_deadline: Instant,
    ) -> (u16, Value) {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        // MCP notifications (`notifications/*` with no `id` member) never
        // receive a JSON-RPC response: accepted notifications are answered
        // with an empty 202 before request dispatch. The tracer handles
        // requests synchronously, so `notifications/cancelled` needs no
        // bookkeeping and is accepted like `notifications/initialized`.
        if request.get("id").is_none() && method.starts_with("notifications/") {
            return (202, Value::Null);
        }
        match method {
            "initialize" => jsonrpc_ok(&id, initialize_result()),
            // An id-bearing `notifications/initialized` is a request, not a
            // notification (handled above): it falls through to the
            // method-not-found arm below, echoing the request id. Only the
            // id-less form is accepted silently with an empty 202.
            "ping" => jsonrpc_ok(&id, json!({})),
            "tools/list" => jsonrpc_ok(&id, tools_list_result()),
            "tools/call" => self.dispatch_tool_call(StatusToolCall {
                request,
                authorization,
                id: &id,
                lock_deadline,
            }),
            _ => jsonrpc_error(&id, -32601, "method not found"),
        }
    }

    fn dispatch_tool_call(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        // JSON-RPC/MCP request ids are strings or integers; null, missing, or
        // any other type cannot correlate a response, so the call is rejected
        // as invalid_request BEFORE any tool handler runs — an id-less start
        // must never mint a durable job whose success echoes `id: null`.
        // Applied uniformly to every tool (status included): each tool call
        // produces a correlated response, and the id-less `notifications/*`
        // path in `handle_mcp` is unaffected (it never reaches dispatch).
        if !valid_request_id(call.request) {
            return jsonrpc_error(&Value::Null, -32600, "invalid request");
        }
        let tool = call
            .request
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !KNOWN_TOOLS.contains(&tool) {
            return jsonrpc_error(call.id, -32602, "unknown tool");
        }
        match tool {
            STATUS_TOOL => self.call_status_tool(call),
            START_SCAN_TOOL => self.call_start_scan_tool(call),
            GET_JOB_TOOL => self.call_get_job_tool(call),
            GET_REPORT_TOOL => self.call_get_report_tool(call),
            CANCEL_JOB_TOOL => self.call_cancel_job_tool(call),
            // Unreachable behind the KNOWN_TOOLS guard above; fail closed
            // with an internal error rather than ever routing an unknown
            // tool name to the cancel handler.
            _ => jsonrpc_error(call.id, -32603, "internal error"),
        }
    }

    /// Authenticate a tool call, mapping failures to the shared JSON-RPC
    /// auth shapes (401 for a missing/bad credential, 500 for a store
    /// failure, never any detail).
    fn authenticate_tool(
        &self,
        call: &StatusToolCall<'_>,
    ) -> Result<AuthenticatedPrincipal, (u16, Value)> {
        match self.authenticate(call.authorization, call.lock_deadline) {
            Ok(principal) => Ok(principal),
            Err((500, _)) => Err(internal_error_body(call.id.clone())),
            Err((status, _)) => Err((status, unauthorized_body(call.id.clone()))),
        }
    }

    fn require_scope(
        principal: &AuthenticatedPrincipal,
        scope: &str,
        id: &Value,
    ) -> Result<(), (u16, Value)> {
        if principal.scopes.iter().any(|held| held == scope) {
            Ok(())
        } else {
            // Authenticated but not authorized: the tool is never
            // dispatched, with the shared insufficient-scope shape.
            Err(insufficient_scope_body(id.clone()))
        }
    }

    fn call_status_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        match self.authenticate_tool(&call) {
            Ok(principal) => match Self::require_scope(&principal, "status", call.id) {
                Ok(()) => jsonrpc_ok(call.id, self.status_tool_result(&principal)),
                Err(error) => error,
            },
            Err(error) => error,
        }
    }

    fn call_start_scan_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        let principal = match self.authenticate_tool(&call) {
            Ok(principal) => principal,
            Err(error) => return error,
        };
        let arguments = tool_arguments(call.request);
        // A host names a profile, never a path: the argument object may
        // contain ONLY the supported `profile` key. Any other key — a
        // path-shaped name (`directory`, `path`, …) or any unknown key —
        // is rejected outright instead of being ignored or interpreted as
        // scan scope.
        if has_unsupported_start_argument(&arguments) {
            return jsonrpc_error(call.id, -32602, "arbitrary path scope not allowed");
        }
        let profile = arguments
            .get("profile")
            .and_then(Value::as_str)
            .unwrap_or("");
        match self.start_profile_scan(&principal, profile, call.lock_deadline) {
            Ok(started) => jsonrpc_ok(
                call.id,
                tool_result(job_json(&started.job, started.deduped)),
            ),
            Err(JobStartError::InvalidProfile) => jsonrpc_error(call.id, -32602, "invalid profile"),
            Err(JobStartError::InsufficientScope) => insufficient_scope_body(call.id.clone()),
            Err(JobStartError::Internal) => internal_error_body(call.id.clone()),
        }
    }

    fn call_get_job_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        self.with_owned_job_argument(call, |service, principal, job_id, lock_deadline| {
            service.get_scan_job(principal, job_id, lock_deadline)
        })
    }

    fn call_cancel_job_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        self.with_owned_job_argument(call, |service, principal, job_id, lock_deadline| {
            service.cancel_scan_job(principal, job_id, lock_deadline)
        })
    }

    fn call_get_report_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        let principal = match self.authenticate_tool(&call) {
            Ok(principal) => principal,
            Err(error) => return error,
        };
        let arguments = tool_arguments(call.request);
        let Some(job_id) = job_id_argument(&arguments) else {
            return jsonrpc_error(call.id, -32602, "invalid job_id");
        };
        let (limit, offset) = match pagination_arguments(&arguments) {
            Ok(pair) => pair,
            Err(message) => return jsonrpc_error(call.id, -32602, message),
        };
        match self.scan_report_page(ScanReportPageRequest {
            principal: &principal,
            job_id,
            limit,
            offset,
            lock_deadline: call.lock_deadline,
        }) {
            Ok(page) => jsonrpc_ok(call.id, tool_result(page)),
            Err(error) => job_error_response(call.id, error),
        }
    }

    /// Shared shape for the job_id-addressed tools: authenticate, require a
    /// well-formed job_id, then run the ownership-checked operation.
    fn with_owned_job_argument<F>(&self, call: StatusToolCall<'_>, operation: F) -> (u16, Value)
    where
        F: FnOnce(&Self, &AuthenticatedPrincipal, &str, Instant) -> Result<Value, JobError>,
    {
        let principal = match self.authenticate_tool(&call) {
            Ok(principal) => principal,
            Err(error) => return error,
        };
        let arguments = tool_arguments(call.request);
        let Some(job_id) = job_id_argument(&arguments) else {
            return jsonrpc_error(call.id, -32602, "invalid job_id");
        };
        match operation(self, &principal, job_id, call.lock_deadline) {
            Ok(payload) => jsonrpc_ok(call.id, tool_result(payload)),
            Err(error) => job_error_response(call.id, error),
        }
    }

    fn status_tool_result(&self, principal: &AuthenticatedPrincipal) -> Value {
        tool_result(self.call_status(principal))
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
        "tools": [
            {
                "name": STATUS_TOOL,
                "description": "Return the authenticated principal name and effective scopes.",
                "inputSchema": { "type": "object", "properties": {} },
            },
            {
                "name": START_SCAN_TOOL,
                "description": "Start an authorized Sweeper profile scan by name (full or developer-caches) as a durable background job and return its handle.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "profile": { "type": "string" } },
                    "required": ["profile"],
                },
            },
            {
                "name": GET_JOB_TOOL,
                "description": "Read a scan job's status and progress by handle.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "job_id": { "type": "string" } },
                    "required": ["job_id"],
                },
            },
            {
                "name": GET_REPORT_TOOL,
                "description": "Read one minimized, paginated page of a scan job's report.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "job_id": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                        "cursor": { "type": "string" },
                    },
                    "required": ["job_id"],
                },
            },
            {
                "name": CANCEL_JOB_TOOL,
                "description": "Request cancellation of a running scan job by handle.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "job_id": { "type": "string" } },
                    "required": ["job_id"],
                },
            },
        ]
    })
}

/// The `arguments` object of a `tools/call` request (empty object when
/// absent or not an object — callers validate the members they need).
fn tool_arguments(request: &Value) -> Value {
    request
        .pointer("/params/arguments")
        .cloned()
        .filter(|arguments| arguments.is_object())
        .unwrap_or_else(|| json!({}))
}

/// The only argument key a profile-scan start accepts. Hosts name
/// profiles only; Sweeper owns every path decision.
const SUPPORTED_START_KEYS: [&str; 1] = ["profile"];

fn has_unsupported_start_argument(arguments: &Value) -> bool {
    match arguments.as_object() {
        Some(object) => object
            .keys()
            .any(|key| !SUPPORTED_START_KEYS.contains(&key.as_str())),
        None => false,
    }
}

fn job_id_argument(arguments: &Value) -> Option<&str> {
    arguments
        .get("job_id")
        .and_then(Value::as_str)
        .filter(|job_id| !job_id.is_empty())
}

/// Parse `limit` (default `DEFAULT_REPORT_LIMIT`, valid range
/// `1..=MAX_REPORT_LIMIT` — single source in the jobs model) and
/// `cursor` (an opaque decimal offset previously returned as
/// `next_cursor`).
fn pagination_arguments(arguments: &Value) -> Result<(usize, usize), &'static str> {
    let limit = match arguments.get("limit") {
        None | Some(Value::Null) => crate::jobs::DEFAULT_REPORT_LIMIT,
        Some(value) => value
            .as_u64()
            .filter(|limit| (1..=(crate::jobs::MAX_REPORT_LIMIT as u64)).contains(limit))
            .ok_or("invalid limit")? as usize,
    };
    let offset = match arguments.get("cursor") {
        None | Some(Value::Null) => 0,
        Some(Value::String(cursor)) => cursor.parse::<usize>().map_err(|_| "invalid cursor")?,
        Some(_) => return Err("invalid cursor"),
    };
    Ok((limit, offset))
}

fn job_error_response(id: &Value, error: JobError) -> (u16, Value) {
    match error {
        JobError::NotFound => jsonrpc_error(id, -32004, "scan job not found"),
        JobError::InvalidInput => jsonrpc_error(id, -32602, "invalid limit"),
        JobError::PersistFailed | JobError::RandomUnavailable => internal_error_body(id.clone()),
    }
}

fn insufficient_scope_body(id: Value) -> (u16, Value) {
    (
        403,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32001, "message": "insufficient scope" },
        }),
    )
}

fn internal_error_body(id: Value) -> (u16, Value) {
    (
        500,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32603, "message": "internal error" },
        }),
    )
}

fn tool_result(structured: Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": structured.to_string() }],
        "structuredContent": structured,
        "isError": false,
    })
}

/// Whether the request envelope carries a correlatable JSON-RPC id: present
/// and either a string or an integer (negative integers included; unsigned
/// values beyond `i64` still count as integers).
fn valid_request_id(request: &Value) -> bool {
    match request.get("id") {
        Some(Value::String(_)) => true,
        Some(id) => id.as_i64().is_some() || id.as_u64().is_some(),
        None => false,
    }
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

fn unauthorized_body(id: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32001, "message": "authentication required" },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_id_must_be_present_string_or_integer() {
        for valid in [
            json!({ "id": "req-1" }),
            json!({ "id": "" }),
            json!({ "id": 0 }),
            json!({ "id": -3 }),
            json!({ "id": 42 }),
            json!({ "id": u64::MAX }),
        ] {
            assert!(valid_request_id(&valid), "{valid} must be a valid id");
        }
        for invalid in [
            json!({}),
            json!({ "id": null }),
            json!({ "id": true }),
            json!({ "id": 1.5 }),
            json!({ "id": [1] }),
            json!({ "id": { "x": 1 } }),
        ] {
            assert!(!valid_request_id(&invalid), "{invalid} must be rejected");
        }
    }

    #[test]
    fn pagination_defaults_absent_limit_and_cursor() {
        assert_eq!(pagination_arguments(&json!({})), Ok((50, 0)));
        assert_eq!(
            pagination_arguments(&json!({ "limit": null, "cursor": null })),
            Ok((50, 0))
        );
    }

    #[test]
    fn pagination_rejects_zero_oversized_and_non_integer_limits() {
        for limit in [json!(0), json!(201), json!(-1), json!(1.5), json!("50")] {
            let arguments = json!({ "limit": limit });
            assert_eq!(
                pagination_arguments(&arguments),
                Err("invalid limit"),
                "limit {limit} must be rejected"
            );
        }
        assert_eq!(pagination_arguments(&json!({ "limit": 1 })), Ok((1, 0)));
        assert_eq!(pagination_arguments(&json!({ "limit": 200 })), Ok((200, 0)));
    }

    #[test]
    fn pagination_rejects_invalid_cursors() {
        for cursor in [
            json!("abc"),
            json!("1.5"),
            json!("-1"),
            json!(""),
            json!(" 1"),
            json!(5),
        ] {
            let arguments = json!({ "limit": 10, "cursor": cursor });
            assert_eq!(
                pagination_arguments(&arguments),
                Err("invalid cursor"),
                "cursor {cursor} must be rejected"
            );
        }
        assert_eq!(
            pagination_arguments(&json!({ "limit": 10, "cursor": "50" })),
            Ok((10, 50))
        );
    }
}

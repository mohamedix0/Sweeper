//! MCP JSON-RPC surface of the daemon service: method dispatch for
//! `initialize`, notifications, `ping`, `tools/list`, and the
//! `sweeper_status` tool call. Authorization is delegated to
//! [`super::service::DaemonService::authenticate`]; client
//! self-descriptions (`clientInfo`) are never consulted.

use std::time::Instant;

use serde_json::{json, Value};

use crate::clock::Clock;
use crate::pairing::AuthenticatedPrincipal;

use super::service::DaemonService;
use super::{STATUS_TOOL, SUPPORTED_PROTOCOL_VERSION};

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
            "tools/call" => self.call_status_tool(StatusToolCall {
                request,
                authorization,
                id: &id,
                lock_deadline,
            }),
            _ => jsonrpc_error(&id, -32601, "method not found"),
        }
    }

    fn call_status_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        let StatusToolCall {
            request,
            authorization,
            id,
            lock_deadline,
        } = call;
        let tool = request
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        if tool != STATUS_TOOL {
            return jsonrpc_error(id, -32602, "unknown tool");
        }
        match self.authenticate(authorization, lock_deadline) {
            Ok(principal) if principal.scopes.iter().any(|scope| scope == "status") => {
                jsonrpc_ok(id, self.status_tool_result(&principal))
            }
            // Authenticated but not authorized for this tool: the principal
            // lacks the `status` scope, so the tool is never dispatched.
            // Rejection follows the same JSON-RPC auth error shape as an
            // authentication failure, with a fixed message and HTTP 403.
            Ok(_) => (
                403,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32001, "message": "insufficient scope" },
                }),
            ),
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

fn unauthorized_body(id: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32001, "message": "authentication required" },
    })
}

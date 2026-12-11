//! MCP JSON-RPC surface of the daemon service: method dispatch for
//! `initialize`, notifications, `ping`, `tools/list`, and the eight tool
//! calls (`sweeper_status`, `sweeper_start_profile_scan`,
//! `sweeper_get_scan_job`, `sweeper_get_scan_report`,
//! `sweeper_cancel_scan_job`, `sweeper_submit_decisions`,
//! `sweeper_execute_plan`, `sweeper_get_effective_permissions`) — the
//! status operation plus the durable profile-scan job operations and the
//! #194 decision/execution operations over the shared job store. There is
//! intentionally no MCP write operation for the trust policy. Authorization
//! is delegated to [`super::service::DaemonService::authenticate`];
//! client self-descriptions (`clientInfo`) are never consulted.

use std::time::Instant;

use serde_json::{json, Value};

use crate::clock::Clock;
use crate::jobs::{job_json, JobError};
use crate::pairing::AuthenticatedPrincipal;

use super::service::{
    DaemonService, DecisionServiceError, ExecutePlanRequest, JobStartError, ScanReportPageRequest,
    SubmitDecisionsRequest,
};
use super::{
    CANCEL_JOB_TOOL, EFFECTIVE_PERMISSIONS_TOOL, EXECUTE_PLAN_TOOL, GET_JOB_TOOL, GET_REPORT_TOOL,
    KNOWN_TOOLS, START_SCAN_TOOL, STATUS_TOOL, SUBMIT_DECISIONS_TOOL, SUPPORTED_PROTOCOL_VERSION,
};

struct StatusToolCall<'a> {
    request: &'a Value,
    authorization: Option<&'a str>,
    id: &'a Value,
    lock_deadline: Instant,
}

/// The shared `job_id` + `plan_version` + `idempotency_key` argument
/// shape of the decision and execution tools.
struct PlanCallArguments<'a> {
    job_id: &'a str,
    plan_version: u64,
    idempotency_key: &'a str,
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
            SUBMIT_DECISIONS_TOOL => self.call_submit_decisions_tool(call),
            EXECUTE_PLAN_TOOL => self.call_execute_plan_tool(call),
            EFFECTIVE_PERMISSIONS_TOOL => self.call_permissions_tool(call),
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

    /// Authenticate a tool call and require one scope, mapping failures
    /// to the shared JSON-RPC auth shapes.
    fn authenticate_with_scope(
        &self,
        call: &StatusToolCall<'_>,
        scope: &str,
    ) -> Result<AuthenticatedPrincipal, (u16, Value)> {
        let principal = self.authenticate_tool(call)?;
        Self::require_scope(&principal, scope, call.id)?;
        Ok(principal)
    }

    fn call_status_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        match self.authenticate_with_scope(&call, "status") {
            Ok(principal) => jsonrpc_ok(call.id, self.status_tool_result(&principal)),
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

    fn call_permissions_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        match self.authenticate_with_scope(&call, "status") {
            Ok(principal) => match self.effective_permissions(&principal) {
                Ok(payload) => jsonrpc_ok(call.id, tool_result(payload)),
                Err(_) => internal_error_body(call.id.clone()),
            },
            Err(error) => error,
        }
    }

    fn call_submit_decisions_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        let principal = match self.authenticate_tool(&call) {
            Ok(principal) => principal,
            Err(error) => return error,
        };
        let arguments = tool_arguments(call.request);
        let parsed = match plan_call_arguments(
            &call,
            &arguments,
            &["job_id", "plan_version", "idempotency_key", "decisions"],
            "invalid decision request",
        ) {
            Ok(parsed) => parsed,
            Err(error) => return error,
        };
        let Some(decisions) = decisions_argument(&arguments) else {
            return jsonrpc_error(call.id, -32602, "invalid decisions");
        };
        match self.submit_decisions(
            &principal,
            SubmitDecisionsRequest {
                job_id: parsed.job_id,
                expected_plan_version: parsed.plan_version,
                idempotency_key: parsed.idempotency_key,
                decisions,
                lock_deadline: call.lock_deadline,
            },
        ) {
            Ok(payload) => jsonrpc_ok(call.id, tool_result(payload)),
            Err(error) => decision_error_response(call.id, error),
        }
    }

    fn call_execute_plan_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        let principal = match self.authenticate_tool(&call) {
            Ok(principal) => principal,
            Err(error) => return error,
        };
        let arguments = tool_arguments(call.request);
        let parsed = match plan_call_arguments(
            &call,
            &arguments,
            &["job_id", "plan_version", "idempotency_key"],
            "invalid execution request",
        ) {
            Ok(parsed) => parsed,
            Err(error) => return error,
        };
        match self.execute_plan(
            &principal,
            ExecutePlanRequest {
                job_id: parsed.job_id,
                expected_plan_version: parsed.plan_version,
                idempotency_key: parsed.idempotency_key,
                lock_deadline: call.lock_deadline,
            },
        ) {
            Ok(payload) => jsonrpc_ok(call.id, tool_result(payload)),
            Err(error) => execute_error_response(call.id, error),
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
            get_report_tool_listing(),
            {
                "name": CANCEL_JOB_TOOL,
                "description": "Request cancellation of a running scan job by handle.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "job_id": { "type": "string" } },
                    "required": ["job_id"],
                },
            },
            submit_decisions_tool_listing(),
            execute_plan_tool_listing(),
            {
                "name": EFFECTIVE_PERMISSIONS_TOOL,
                "description": "Read your effective scopes and trust-policy permissions. Read-only: the trust policy itself is user-only and can never be modified over MCP.",
                "inputSchema": { "type": "object", "properties": {} },
            },
        ]
    })
}

fn get_report_tool_listing() -> Value {
    json!({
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
    })
}

fn submit_decisions_tool_listing() -> Value {
    json!({
        "name": SUBMIT_DECISIONS_TOOL,
        "description": "Submit per-item approve/reject/defer decisions for a completed scan plan. Requires the current plan version and an idempotency key.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": { "type": "string" },
                "plan_version": { "type": ["integer", "string"] },
                "idempotency_key": { "type": "string" },
                "decisions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "item_id": { "type": "string" },
                            "decision": { "type": "string", "enum": ["approve", "reject", "defer"] },
                        },
                        "required": ["item_id", "decision"],
                    },
                },
            },
            "required": ["job_id", "plan_version", "idempotency_key", "decisions"],
        },
    })
}

fn execute_plan_tool_listing() -> Value {
    json!({
        "name": EXECUTE_PLAN_TOOL,
        "description": "Execute the approved items of a plan. Sweeper revalidates scope, classification, filesystem identity, protected paths, link points, cloud placeholders, and minimum age before any removal, and reports per-item outcomes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": { "type": "string" },
                "plan_version": { "type": ["integer", "string"] },
                "idempotency_key": { "type": "string" },
            },
            "required": ["job_id", "plan_version", "idempotency_key"],
        },
    })
}

/// Parse the plan-addressed arguments shared by the decision and
/// execution tools: allowed-key enforcement first, then each typed
/// argument in order. Failures keep their exact per-argument messages.
fn plan_call_arguments<'a>(
    call: &StatusToolCall<'_>,
    arguments: &'a Value,
    allowed_keys: &[&str],
    invalid_request_message: &str,
) -> Result<PlanCallArguments<'a>, (u16, Value)> {
    if has_unsupported_keys(arguments, allowed_keys) {
        return Err(jsonrpc_error(call.id, -32602, invalid_request_message));
    }
    let Some(job_id) = job_id_argument(arguments) else {
        return Err(jsonrpc_error(call.id, -32602, "invalid job_id"));
    };
    let Some(plan_version) = plan_version_argument(arguments) else {
        return Err(jsonrpc_error(call.id, -32602, "invalid plan_version"));
    };
    let Some(idempotency_key) = idempotency_key_argument(arguments) else {
        return Err(jsonrpc_error(call.id, -32602, "invalid idempotency_key"));
    };
    Ok(PlanCallArguments {
        job_id,
        plan_version,
        idempotency_key,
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

/// Whether the argument object carries any key outside the allowed set
/// (path-shaped or unknown keys are rejected, never interpreted as scope).
fn has_unsupported_keys(arguments: &Value, allowed: &[&str]) -> bool {
    match arguments.as_object() {
        Some(object) => object.keys().any(|key| !allowed.contains(&key.as_str())),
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
        JobError::StalePlan { current_version } => jsonrpc_error(
            id,
            -32010,
            &format!(
                "stale plan: current plan version is {current_version}; re-read the report and resubmit"
            ),
        ),
        JobError::IdempotencyConflict => {
            jsonrpc_error(id, -32011, "idempotency key already used with a different request")
        }
        JobError::ExecutionInProgress { owner_kind } => jsonrpc_error(
            id,
            -32012,
            &format!(
                "execution already in progress for this plan; {}",
                owner_kind.wait_hint()
            ),
        ),
        JobError::JobNotCompleted => jsonrpc_error(id, -32013, "scan job is not completed"),
        JobError::ExecutionFailed => jsonrpc_error(
            id,
            -32014,
            "execution failed; retry with the original idempotency key (recorded outcomes may be preserved on the claim)",
        ),
        JobError::OutcomesUnrecorded => jsonrpc_error(
            id,
            -32017,
            "execution outcomes were not recorded; removal may have occurred and cannot be replayed; rescan before making a new decision",
        ),
        JobError::AbandonFailed { owner_kind } => jsonrpc_error(
            id,
            -32015,
            &format!(
                "execution failed; the claim may still be held: {}",
                owner_kind.recovery_hint()
            ),
        ),
        JobError::SettingsUnavailable => jsonrpc_error(
            id,
            -32016,
            "settings could not be read; execution refused until settings can be read",
        ),
        JobError::PersistFailed | JobError::RandomUnavailable => internal_error_body(id.clone()),
    }
}

/// Execute-tool error mapping (round-15 #6): an in-progress claim on an
/// EXECUTION retry carries the original-idempotency-key instruction on
/// top of wait-first + stuck-restart fallback. Every other error keeps
/// the generic decision mapping.
fn execute_error_response(id: &Value, error: DecisionServiceError) -> (u16, Value) {
    if let DecisionServiceError::Job(JobError::ExecutionInProgress { owner_kind }) = &error {
        return jsonrpc_error(
            id,
            -32012,
            &format!(
                "execution already in progress for this plan; {}",
                owner_kind.execution_wait_hint()
            ),
        );
    }
    decision_error_response(id, error)
}

/// Map a decision/execution service failure to its JSON-RPC shape. The
/// stale-plan message is actionable: it names the current version.
fn decision_error_response(id: &Value, error: DecisionServiceError) -> (u16, Value) {
    match error {
        DecisionServiceError::InsufficientScope => insufficient_scope_body(id.clone()),
        DecisionServiceError::Job(job_error) => job_error_response(id, job_error),
    }
}

/// Parse `plan_version`: a JSON integer or a decimal string (both shapes
/// are accepted; anything else is invalid).
fn plan_version_argument(arguments: &Value) -> Option<u64> {
    match arguments.get("plan_version")? {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn idempotency_key_argument(arguments: &Value) -> Option<&str> {
    let key = arguments.get("idempotency_key")?.as_str()?;
    let trimmed = key.trim();
    (!trimmed.is_empty() && trimmed.chars().count() <= 128).then_some(key)
}

/// Parse the `decisions` array: non-empty, each entry an object with ONLY
/// `item_id` (non-empty string) and `decision` (`approve`/`reject`/`defer`).
fn decisions_argument(arguments: &Value) -> Option<Vec<crate::jobs::ItemDecisionInput>> {
    use crate::jobs::{DecisionKind, ItemDecisionInput};
    let entries = arguments.get("decisions")?.as_array()?;
    if entries.is_empty() || entries.len() > 1000 {
        return None;
    }
    let mut decisions = Vec::with_capacity(entries.len());
    for entry in entries {
        let object = entry.as_object()?;
        if object
            .keys()
            .any(|key| key != "item_id" && key != "decision")
        {
            return None;
        }
        let item_id = object.get("item_id")?.as_str()?;
        if item_id.trim().is_empty() {
            return None;
        }
        let decision = match object.get("decision")?.as_str()? {
            "approve" => DecisionKind::Approve,
            "reject" => DecisionKind::Reject,
            "defer" => DecisionKind::Defer,
            _ => return None,
        };
        decisions.push(ItemDecisionInput {
            item_id: item_id.to_string(),
            decision,
        });
    }
    Some(decisions)
}

/// The shared `(status, JSON-RPC error body)` shape for the fixed-code
/// error responses that carry their own HTTP status.
fn error_response_body(id: Value, status: u16, code: i64, message: &str) -> (u16, Value) {
    (
        status,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message },
        }),
    )
}

fn insufficient_scope_body(id: Value) -> (u16, Value) {
    error_response_body(id, 403, -32001, "insufficient scope")
}

fn internal_error_body(id: Value) -> (u16, Value) {
    error_response_body(id, 500, -32603, "internal error")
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

    /// Round-13 (#8) + round-15 (#6): `ExecutionInProgress` may be a
    /// HEALTHY LIVE execution, so guidance says WAIT first — then, for a
    /// claim that remains stuck (e.g. its GUI died mid-execution and no
    /// sweep has run), an owner-specific restart fallback. The generic
    /// mapping carries NO idempotency-key demand (keyless operations
    /// share it); the execute-tool mapping adds the original-key
    /// instruction (tested below).
    #[test]
    fn execution_in_progress_guidance_says_wait_first_then_restart_fallback() {
        for owner_kind in [
            crate::jobs::ClaimOwnerKind::Gui,
            crate::jobs::ClaimOwnerKind::Daemon,
        ] {
            let (_, body) = job_error_response(
                &json!("req-1"),
                JobError::ExecutionInProgress { owner_kind },
            );
            let text = body.to_string();
            let wait_at = text
                .find("wait for the running execution to finish")
                .expect("live-claim guidance must say wait first");
            let restart_at = text
                .find("remains stuck")
                .expect("stuck-claim fallback must be named");
            assert!(wait_at < restart_at, "wait must come first: {text}");
            assert!(
                text.contains("restart the daemon") || text.contains("close and reopen the GUI"),
                "fallback must name the owning application: {text}"
            );
            assert!(
                !text.contains("original idempotency key"),
                "generic guidance must not demand an idempotency key: {text}"
            );
        }
    }

    /// Round-15 (#6): the EXECUTE tool mapping adds the original-key
    /// instruction on top of wait-first + stuck-restart fallback.
    #[test]
    fn execute_tool_in_progress_guidance_names_original_key() {
        for owner_kind in [
            crate::jobs::ClaimOwnerKind::Gui,
            crate::jobs::ClaimOwnerKind::Daemon,
        ] {
            let (_, body) = execute_error_response(
                &json!("req-1"),
                DecisionServiceError::Job(JobError::ExecutionInProgress { owner_kind }),
            );
            let text = body.to_string();
            assert!(
                text.contains("wait for the running execution to finish"),
                "execute guidance must say wait first: {text}"
            );
            assert!(
                text.contains("original idempotency key"),
                "execute guidance must name the original key: {text}"
            );
            assert!(
                text.contains("remains stuck"),
                "execute guidance must carry the stuck fallback: {text}"
            );
        }
    }

    /// Round-16 (#2): the terminal unrecorded-outcomes mapping names
    /// the situation honestly (removal may have occurred, rescan
    /// before a new decision) and carries NO original-key retry hint.
    #[test]
    fn outcomes_unrecorded_guidance_is_terminal_without_retry_hint() {
        let (_, body) = job_error_response(&json!("req-1"), JobError::OutcomesUnrecorded);
        let text = body.to_string();
        assert!(text.contains("not recorded"), "guidance: {text}");
        assert!(
            text.contains("removal may have occurred"),
            "guidance: {text}"
        );
        assert!(text.contains("rescan"), "guidance: {text}");
        assert!(
            !text.to_lowercase().contains("retry"),
            "terminal guidance must not suggest retrying: {text}"
        );
        assert!(
            !JobError::OutcomesUnrecorded
                .to_string()
                .to_lowercase()
                .contains("retry"),
            "error display must not suggest retrying"
        );
    }

    /// Round-10 #13: ExecutionFailed guidance must tell callers to retry
    /// with the ORIGINAL key (outcomes may be preserved on the claim).
    #[test]
    fn execution_failed_guidance_names_original_key() {
        let (_, body) = job_error_response(&json!("req-1"), JobError::ExecutionFailed);
        assert!(
            body.to_string().contains("original idempotency key"),
            "guidance: {body}"
        );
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

    #[test]
    fn tools_list_has_no_trust_policy_write_operation() {
        let listed = tools_list_result();
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        for expected in [
            super::super::SUBMIT_DECISIONS_TOOL,
            super::super::EXECUTE_PLAN_TOOL,
            super::super::EFFECTIVE_PERMISSIONS_TOOL,
        ] {
            assert!(names.contains(&expected), "{expected} must be listed");
        }
        // The trust policy is user-only: no MCP tool may write it. The only
        // permissions-shaped tool is the read-only effective-permissions one.
        for name in &names {
            assert!(
                !name.contains("trust"),
                "no trust-policy tool may be exposed over MCP: {name}"
            );
        }
        let permissions = listed["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .find(|tool| tool["name"] == super::super::EFFECTIVE_PERMISSIONS_TOOL)
            .expect("permissions tool listed");
        assert_eq!(
            permissions["inputSchema"]["properties"]
                .as_object()
                .expect("props")
                .len(),
            0,
            "effective-permissions is a pure read"
        );
    }

    #[test]
    fn decision_argument_parsing_accepts_only_typed_decisions() {
        let ok = json!({
            "job_id": "j1",
            "plan_version": 3,
            "idempotency_key": "k1",
            "decisions": [
                { "item_id": "item-1", "decision": "approve" },
                { "item_id": "item-2", "decision": "defer" },
            ],
        });
        assert_eq!(plan_version_argument(&ok), Some(3));
        let parsed = decisions_argument(&ok).expect("valid decisions");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].decision.label(), "defer");

        // String plan versions parse; path-shaped extra keys are rejected by
        // the caller's unsupported-key check, and malformed decisions never
        // parse into a submission.
        assert_eq!(
            plan_version_argument(&json!({ "plan_version": "7" })),
            Some(7)
        );
        assert_eq!(plan_version_argument(&json!({ "plan_version": 1.5 })), None);
        assert_eq!(plan_version_argument(&json!({})), None);
        for bad in [
            json!({ "decisions": [] }),
            json!({ "decisions": [{ "item_id": "x", "decision": "delete_everything" }] }),
            json!({ "decisions": [{ "item_id": "x", "path": "y", "decision": "approve" }] }),
            json!({ "decisions": [{ "item_id": "", "decision": "approve" }] }),
            json!({ "decisions": "approve" }),
        ] {
            assert!(decisions_argument(&bad).is_none(), "{bad} must be rejected");
        }
        assert!(has_unsupported_keys(
            &json!({ "job_id": "j", "path": "x" }),
            &["job_id"]
        ));
        assert!(!has_unsupported_keys(
            &json!({ "job_id": "j" }),
            &["job_id"]
        ));
    }

    #[test]
    fn abandon_failed_message_orders_restart_before_original_key_retry() {
        use crate::jobs::ClaimOwnerKind;
        let (_status, body) = job_error_response(
            &json!("req-1"),
            crate::jobs::JobError::AbandonFailed {
                owner_kind: ClaimOwnerKind::Daemon,
            },
        );
        assert_eq!(body["error"]["code"], -32015);
        assert_eq!(
            body["error"]["message"],
            "execution failed; the claim may still be held: restart the daemon, then retry with the original idempotency key"
        );
        let (_status, body) = job_error_response(
            &json!("req-1"),
            crate::jobs::JobError::AbandonFailed {
                owner_kind: ClaimOwnerKind::Gui,
            },
        );
        assert_eq!(
            body["error"]["message"],
            "execution failed; the claim may still be held: close and reopen the GUI, then retry with the original idempotency key"
        );
    }

    #[test]
    fn stale_plan_error_names_current_version() {
        let (_status, body) = job_error_response(
            &json!("req-1"),
            crate::jobs::JobError::StalePlan { current_version: 5 },
        );
        assert_eq!(body["error"]["code"], -32010);
        assert!(
            body["error"]["message"]
                .as_str()
                .expect("message")
                .contains("current plan version is 5"),
            "stale error must be actionable: {body}"
        );
    }
}

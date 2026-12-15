//! MCP JSON-RPC surface of the daemon service: method dispatch for
//! `initialize`, notifications, `ping`, `tools/list`, and the ten tool
//! calls (`sweeper_status`, `sweeper_start_profile_scan`,
//! `sweeper_get_scan_job`, `sweeper_get_scan_report`,
//! `sweeper_cancel_scan_job`, `sweeper_submit_decisions`,
//! `sweeper_execute_plan`, `sweeper_get_effective_permissions`,
//! `sweeper_update_agent_roots`, `sweeper_get_schedule`) — the
//! status operation plus the durable profile-scan job operations, the
//! #194 decision/execution operations, and the #199 agent-settings
//! operations over the shared stores. There is intentionally no MCP
//! write operation for the trust policy: write attempts under the
//! reserved attempt name are denied deterministically and audited.
//! Since
//! #200 every MCP request (initialize, ping, tools/list, notifications,
//! and tool calls alike) is authenticated once at this seam via
//! [`super::service::DaemonService::authenticate`]; client
//! self-descriptions (`clientInfo`) are never consulted. Protocol
//! revisions 2024-11-05, 2025-03-26, and 2025-11-25 share this surface;
//! tool results are shaped per revision (`structuredContent` only from
//! 2025-03-26 onward).

use std::time::Instant;

use serde_json::{json, Value};

use crate::clock::Clock;
use crate::jobs::{job_json, JobError};
use crate::pairing::AuthenticatedPrincipal;

use super::agent_roots::{AgentRootUpdateRequest, AgentSettingsError};
use super::service::{
    DaemonService, DecisionServiceError, ExecutePlanRequest, JobStartError, ScanReportPageRequest,
    SubmitDecisionsRequest,
};
use super::{
    supported_protocol_version, CANCEL_JOB_TOOL, EFFECTIVE_PERMISSIONS_TOOL, EXECUTE_PLAN_TOOL,
    GET_JOB_TOOL, GET_REPORT_TOOL, GET_SCHEDULE_TOOL, KNOWN_TOOLS, START_SCAN_TOOL, STATUS_TOOL,
    SUBMIT_DECISIONS_TOOL, TRUST_WRITE_ATTEMPT_TOOL, UPDATE_AGENT_ROOTS_TOOL,
};
use crate::pairing::AgentRootKind;

struct StatusToolCall<'a> {
    request: &'a Value,
    principal: AuthenticatedPrincipal,
    id: &'a Value,
    lock_deadline: Instant,
    protocol_version: &'static str,
}

/// The shared `job_id` + `plan_version` + `idempotency_key` argument
/// shape of the decision and execution tools.
struct PlanCallArguments<'a> {
    job_id: &'a str,
    plan_version: u64,
    idempotency_key: &'a str,
}

/// Per-request transport context for [`DaemonService::handle_mcp`]: the
/// bearer credential presented for this request, the protocol revision
/// negotiated from the transport headers, and the connection lock
/// deadline. Bundled so the seam stays a two-argument call.
pub(crate) struct McpRequestContext<'a> {
    pub authorization: Option<&'a str>,
    pub protocol_version: &'static str,
    pub lock_deadline: Instant,
}

impl<C: Clock> DaemonService<C> {
    pub(crate) fn handle_mcp(
        &self,
        request: &Value,
        context: McpRequestContext<'_>,
    ) -> (u16, Value) {
        // JSON-RPC batches are a 2025-03-26 feature (batching was removed
        // from later MCP revisions): only that revision's arrays are
        // dispatched element-wise; other arrays keep single-message
        // handling exactly as before.
        if request.is_array() && context.protocol_version == "2025-03-26" {
            return self.handle_batch(request, &context);
        }
        self.handle_single(request, &context)
    }

    fn handle_single(&self, request: &Value, context: &McpRequestContext<'_>) -> (u16, Value) {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        // Every MCP request is authenticated before any dispatch (#200):
        // initialize, ping, tools/list, notifications, and every tool
        // call alike. The one authentication at this seam resolves the
        // principal once and passes it down; client self-descriptions
        // (`clientInfo`) are never consulted.
        let principal = match self.authenticate(context.authorization, context.lock_deadline) {
            Ok(principal) => principal,
            Err(error) => return authentication_failure(request, &id, error),
        };
        self.dispatch_message(request, &principal, context)
    }

    /// Dispatch a 2025-03-26 JSON-RPC batch: authenticate once for the
    /// whole batch, answer each request element in order, omit
    /// notification elements, and map invalid elements to per-element
    /// errors. An empty batch is one `-32600` error; a batch of only
    /// notifications is the empty 202.
    fn handle_batch(&self, request: &Value, context: &McpRequestContext<'_>) -> (u16, Value) {
        let principal = match self.authenticate(context.authorization, context.lock_deadline) {
            Ok(principal) => principal,
            Err(error) => return authentication_failure(request, &Value::Null, error),
        };
        let items = request.as_array().expect("batch array");
        if items.is_empty() {
            return jsonrpc_error(&Value::Null, -32600, "invalid request");
        }
        let responses: Vec<Value> = items
            .iter()
            .filter_map(|item| self.batch_element_response(item, &principal, context))
            .collect();
        if responses.is_empty() {
            return (202, Value::Null);
        }
        (200, Value::Array(responses))
    }

    fn batch_element_response(
        &self,
        item: &Value,
        principal: &AuthenticatedPrincipal,
        context: &McpRequestContext<'_>,
    ) -> Option<Value> {
        // Envelope validation precedes notification classification and
        // dispatch: a malformed member is always a per-element `-32600`,
        // never silently omitted as a notification or routed to a tool.
        // The single-message path keeps its pre-existing semantics.
        if let Some(error) = batch_envelope_error(item) {
            return Some(error);
        }
        if is_idless_notification(item) {
            return None;
        }
        Some(self.dispatch_message(item, principal, context).1)
    }

    fn dispatch_message(
        &self,
        request: &Value,
        principal: &AuthenticatedPrincipal,
        context: &McpRequestContext<'_>,
    ) -> (u16, Value) {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        // MCP notifications (`notifications/*` with no `id` member) never
        // receive a JSON-RPC response: accepted notifications are answered
        // with an empty 202 before request dispatch. The tracer handles
        // requests synchronously, so `notifications/cancelled` needs no
        // bookkeeping and is accepted like `notifications/initialized`.
        if is_idless_notification(request) {
            return (202, Value::Null);
        }
        match method {
            "initialize" => jsonrpc_ok(&id, initialize_result(request, context.protocol_version)),
            // An id-bearing `notifications/initialized` is a request, not a
            // notification (handled above): it falls through to the
            // method-not-found arm below, echoing the request id. Only the
            // id-less form is accepted silently with an empty 202.
            "ping" => jsonrpc_ok(&id, json!({})),
            "tools/list" => jsonrpc_ok(&id, tools_list_result()),
            "tools/call" => self.dispatch_tool_call(StatusToolCall {
                request,
                principal: principal.clone(),
                id: &id,
                lock_deadline: context.lock_deadline,
                protocol_version: context.protocol_version,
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
        // A trust-policy write attempt is never a real tool (#199): it
        // is intercepted before the known-tool guard so the attempt is
        // denied deterministically AND audited, instead of vanishing
        // into the generic unknown-tool arm. It is never listed.
        if tool == TRUST_WRITE_ATTEMPT_TOOL {
            let _ = self.deny_agent_trust_write(&call.principal, call.lock_deadline);
            return error_response_body(
                call.id.clone(),
                403,
                -32001,
                "trust policy can only be modified by the local user",
            );
        }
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
            UPDATE_AGENT_ROOTS_TOOL => self.call_update_roots_tool(call),
            GET_SCHEDULE_TOOL => self.call_schedule_tool(call),
            // Unreachable behind the KNOWN_TOOLS guard above; fail closed
            // with an internal error rather than ever routing an unknown
            // tool name to the cancel handler.
            _ => jsonrpc_error(call.id, -32603, "internal error"),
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

    /// Require one scope on the already-authenticated principal of a tool
    /// call (authentication happened once at the `handle_mcp` seam).
    fn scoped_principal<'a>(
        call: &'a StatusToolCall<'_>,
        scope: &str,
    ) -> Result<&'a AuthenticatedPrincipal, (u16, Value)> {
        Self::require_scope(&call.principal, scope, call.id)?;
        Ok(&call.principal)
    }

    fn call_status_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        match Self::scoped_principal(&call, "status") {
            Ok(principal) => jsonrpc_ok(
                call.id,
                self.status_tool_result(principal, call.protocol_version),
            ),
            Err(error) => error,
        }
    }

    fn call_start_scan_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        let principal = &call.principal;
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
        match self.start_profile_scan(principal, profile, call.lock_deadline) {
            Ok(started) => jsonrpc_ok(
                call.id,
                tool_result_for(
                    call.protocol_version,
                    job_json(&started.job, started.deduped),
                ),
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
        let principal = &call.principal;
        let arguments = tool_arguments(call.request);
        let Some(job_id) = job_id_argument(&arguments) else {
            return jsonrpc_error(call.id, -32602, "invalid job_id");
        };
        let (limit, offset) = match pagination_arguments(&arguments) {
            Ok(pair) => pair,
            Err(message) => return jsonrpc_error(call.id, -32602, message),
        };
        match self.scan_report_page(ScanReportPageRequest {
            principal,
            job_id,
            limit,
            offset,
            lock_deadline: call.lock_deadline,
        }) {
            Ok(page) => jsonrpc_ok(call.id, tool_result_for(call.protocol_version, page)),
            Err(error) => job_error_response(call.id, error),
        }
    }

    fn call_permissions_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        match Self::scoped_principal(&call, "status") {
            Ok(principal) => match self.effective_permissions(principal) {
                Ok(payload) => jsonrpc_ok(call.id, tool_result_for(call.protocol_version, payload)),
                Err(_) => internal_error_body(call.id.clone()),
            },
            Err(error) => error,
        }
    }

    /// `sweeper_update_agent_roots` (#199): replace the caller's own
    /// active roots of one kind. Arguments are exactly `root_kind`
    /// (`scan`/`worktree`) and `roots` (string array); anything else
    /// is invalid outright. Scope, validation, envelope, persistence,
    /// and audit live in the service operation; this handler only
    /// parses and maps its fixed error categories.
    fn call_update_roots_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        let principal = &call.principal;
        let arguments = tool_arguments(call.request);
        let Some(request) = root_update_argument(&arguments) else {
            return jsonrpc_error(call.id, -32602, "invalid root update");
        };
        match self.update_agent_roots(principal, request, call.lock_deadline) {
            Ok(payload) => jsonrpc_ok(call.id, tool_result_for(call.protocol_version, payload)),
            Err(error) => agent_settings_error_response(call.id, error),
        }
    }

    /// `sweeper_get_schedule` (#199): evaluate the caller's schedule
    /// on query and report due-ness. Pull-only by construction —
    /// there is no push/wake operation anywhere in this surface.
    fn call_schedule_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        let principal = &call.principal;
        let arguments = tool_arguments(call.request);
        if has_unsupported_keys(&arguments, &[]) {
            return jsonrpc_error(call.id, -32602, "invalid schedule request");
        }
        match Self::require_scope(principal, "status", call.id) {
            Ok(()) => match self.evaluate_agent_schedule(principal, call.lock_deadline) {
                Ok(payload) => jsonrpc_ok(call.id, tool_result_for(call.protocol_version, payload)),
                Err(error) => agent_settings_error_response(call.id, error),
            },
            Err(error) => error,
        }
    }

    fn call_submit_decisions_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        let principal = &call.principal;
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
            principal,
            SubmitDecisionsRequest {
                job_id: parsed.job_id,
                expected_plan_version: parsed.plan_version,
                idempotency_key: parsed.idempotency_key,
                decisions,
                lock_deadline: call.lock_deadline,
            },
        ) {
            Ok(payload) => jsonrpc_ok(call.id, tool_result_for(call.protocol_version, payload)),
            Err(error) => decision_error_response(call.id, error),
        }
    }

    fn call_execute_plan_tool(&self, call: StatusToolCall<'_>) -> (u16, Value) {
        let principal = &call.principal;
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
            principal,
            ExecutePlanRequest {
                job_id: parsed.job_id,
                expected_plan_version: parsed.plan_version,
                idempotency_key: parsed.idempotency_key,
                lock_deadline: call.lock_deadline,
            },
        ) {
            Ok(payload) => jsonrpc_ok(call.id, tool_result_for(call.protocol_version, payload)),
            Err(error) => execute_error_response(call.id, error),
        }
    }

    /// Shared shape for the job_id-addressed tools: authenticate, require a
    /// well-formed job_id, then run the ownership-checked operation.
    fn with_owned_job_argument<F>(&self, call: StatusToolCall<'_>, operation: F) -> (u16, Value)
    where
        F: FnOnce(&Self, &AuthenticatedPrincipal, &str, Instant) -> Result<Value, JobError>,
    {
        let principal = &call.principal;
        let arguments = tool_arguments(call.request);
        let Some(job_id) = job_id_argument(&arguments) else {
            return jsonrpc_error(call.id, -32602, "invalid job_id");
        };
        match operation(self, principal, job_id, call.lock_deadline) {
            Ok(payload) => jsonrpc_ok(call.id, tool_result_for(call.protocol_version, payload)),
            Err(error) => job_error_response(call.id, error),
        }
    }

    fn status_tool_result(
        &self,
        principal: &AuthenticatedPrincipal,
        protocol_version: &'static str,
    ) -> Value {
        tool_result_for(
            protocol_version,
            self.call_status_for_protocol(principal, protocol_version),
        )
    }
}

/// Validate one batch member's JSON-RPC envelope: an object with
/// `jsonrpc` exactly `"2.0"`, a string `method`, and — when an `id` member
/// is present — a correlatable id (string or integer, the codebase's
/// `valid_request_id` rule). Returns the per-element `-32600` body for an
/// invalid envelope, echoing the id only when it is validly extractable.
fn batch_envelope_error(item: &Value) -> Option<Value> {
    let echo = if valid_request_id(item) {
        item.get("id").cloned().unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let valid = item.is_object()
        && item.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && item.get("method").and_then(Value::as_str).is_some()
        && (item.get("id").is_none() || valid_request_id(item));
    (!valid).then(|| jsonrpc_error(&echo, -32600, "invalid request").1)
}

/// Whether the message is an MCP notification: no `id` member and a
/// `notifications/*` method. Id-bearing notification methods are
/// requests, not notifications, and are dispatched as such.
fn is_idless_notification(request: &Value) -> bool {
    request.get("id").is_none()
        && request
            .get("method")
            .and_then(Value::as_str)
            .is_some_and(|method| method.starts_with("notifications/"))
}

/// Map a failed seam authentication to its deterministic shape: an
/// id-bearing request gets the JSON-RPC auth body (401
/// `authentication required`, or the fixed 500 internal error for a
/// store failure); an id-less notification has no id to echo, so the
/// transport-level error body is returned unchanged.
fn authentication_failure(request: &Value, id: &Value, error: (u16, Value)) -> (u16, Value) {
    if request.get("id").is_none() {
        return error;
    }
    match error.0 {
        500 => internal_error_body(id.clone()),
        status => (status, unauthorized_body(id.clone())),
    }
}

/// The revision an `initialize` request negotiates: its requested
/// `protocolVersion` when supported, else the header-negotiated fallback
/// (itself the latest supported revision when no header was sent).
fn initialize_result(request: &Value, fallback: &'static str) -> Value {
    let requested = request
        .pointer("/params/protocolVersion")
        .and_then(Value::as_str);
    let version = supported_protocol_version(requested).unwrap_or(fallback);
    json!({
        "protocolVersion": version,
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
                "description": "Start an authorized Sweeper profile scan by name (full, developer-caches, or worktrees-only) as a durable background job and return its handle.",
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
            update_agent_roots_tool_listing(),
            {
                "name": GET_SCHEDULE_TOOL,
                "description": "Evaluate your Sweeper schedule at query time and report whether it is due. Pull-only: nothing is pushed to disconnected hosts.",
                "inputSchema": { "type": "object", "properties": {} },
            },
        ]
    })
}

fn update_agent_roots_tool_listing() -> Value {
    json!({
        "name": UPDATE_AGENT_ROOTS_TOOL,
        "description": "Replace your active Sweeper roots of one kind (scan or worktree) with real directories you are authorized for. Roots are validated and must stay within the envelope the user consented; broader roots are denied.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "root_kind": { "type": "string", "enum": ["scan", "worktree"] },
                "roots": { "type": "array", "items": { "type": "string" } },
            },
            "required": ["root_kind", "roots"],
        },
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

/// Map an agent-settings service failure (#199) to its JSON-RPC
/// shape. Messages are fixed categories: they never echo a proposed
/// path back to the caller.
fn agent_settings_error_response(id: &Value, error: AgentSettingsError) -> (u16, Value) {
    match error {
        AgentSettingsError::InsufficientScope => insufficient_scope_body(id.clone()),
        AgentSettingsError::RootBroadeningDenied => error_response_body(
            id.clone(),
            403,
            -32001,
            "root update exceeds consented roots",
        ),
        AgentSettingsError::InvalidRoot => jsonrpc_error(id, -32602, "invalid root"),
        AgentSettingsError::ProtectedRoot => jsonrpc_error(id, -32602, "root is a protected path"),
        AgentSettingsError::LinkPointRoot => jsonrpc_error(id, -32602, "root is a link point"),
        AgentSettingsError::TrustPolicyUserOnly
        | AgentSettingsError::InvalidSchedule(_)
        | AgentSettingsError::ValidationTimedOut
        | AgentSettingsError::Internal => internal_error_body(id.clone()),
    }
}

/// Parse the `sweeper_update_agent_roots` arguments: exactly
/// `root_kind` (`scan`/`worktree`) and `roots` (an array of path
/// strings, at most [`MAX_AGENT_ROOTS`] entries). Any other shape —
/// extra keys, unknown kinds, non-string roots — is invalid; path
/// validity itself is the service pipeline's job.
fn root_update_argument(arguments: &Value) -> Option<AgentRootUpdateRequest> {
    if has_unsupported_keys(arguments, &["root_kind", "roots"]) {
        return None;
    }
    let kind = match arguments.get("root_kind")?.as_str()? {
        "scan" => AgentRootKind::Scan,
        "worktree" => AgentRootKind::Worktree,
        _ => return None,
    };
    let entries = arguments.get("roots")?.as_array()?;
    if entries.len() > MAX_AGENT_ROOTS {
        return None;
    }
    let mut roots = Vec::with_capacity(entries.len());
    for entry in entries {
        roots.push(entry.as_str()?.to_string());
    }
    Some(AgentRootUpdateRequest { kind, roots })
}

/// Upper bound on roots in one agent root update (#199).
const MAX_AGENT_ROOTS: usize = 64;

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

fn tool_result_for(protocol_version: &str, structured: Value) -> Value {
    // `structuredContent` arrived in MCP 2025-03-26; a 2024-11-05 host
    // receives the same payload as text content only.
    if protocol_version == "2024-11-05" {
        return json!({
            "content": [{ "type": "text", "text": structured.to_string() }],
            "isError": false,
        });
    }
    json!({
        "content": [{ "type": "text", "text": structured.to_string() }],
        "structuredContent": structured,
        "isError": false,
    })
}

/// Whether the request envelope carries a correlatable JSON-RPC id: present
/// and either a string or an integer (negative integers included; unsigned
/// values beyond `i64` still count as integers).
pub(crate) fn valid_request_id(request: &Value) -> bool {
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
    fn tool_result_shape_varies_by_protocol_revision() {
        let legacy = tool_result_for("2024-11-05", json!({ "ok": true }));
        assert!(
            legacy.get("structuredContent").is_none(),
            "2024-11-05: {legacy}"
        );
        assert_eq!(legacy["content"][0]["text"], "{\"ok\":true}");
        for revision in ["2025-03-26", "2025-11-25"] {
            let modern = tool_result_for(revision, json!({ "ok": true }));
            assert_eq!(
                modern["structuredContent"],
                json!({ "ok": true }),
                "{revision}"
            );
            assert_eq!(modern["content"][0]["text"], "{\"ok\":true}");
        }
    }

    #[test]
    fn initialize_negotiates_supported_revision_else_fallback() {
        for revision in ["2024-11-05", "2025-03-26", "2025-11-25"] {
            let request = json!({ "params": { "protocolVersion": revision } });
            assert_eq!(
                initialize_result(&request, "2025-11-25")["protocolVersion"],
                revision,
                "supported {revision} must echo"
            );
        }
        let unsupported = json!({ "params": { "protocolVersion": "1999-01-01" } });
        assert_eq!(
            initialize_result(&unsupported, "2025-03-26")["protocolVersion"],
            "2025-03-26",
            "unsupported falls back to the header-negotiated revision"
        );
        assert_eq!(
            initialize_result(&json!({}), "2025-11-25")["protocolVersion"],
            "2025-11-25",
            "absent falls back"
        );
    }

    #[test]
    fn authentication_failure_shape_depends_on_request_id_presence() {
        let unauthorized = (401, json!({ "error": "authentication required" }));
        let with_id = json!({ "id": 3 });
        let (status, body) = authentication_failure(&with_id, &json!(3), unauthorized.clone());
        assert_eq!(status, 401);
        assert_eq!(body["error"]["code"], -32001);
        assert_eq!(body["id"], 3);
        // Id-less notifications keep the transport-level shape unchanged.
        let (status, body) = authentication_failure(&json!({}), &Value::Null, unauthorized);
        assert_eq!(status, 401);
        assert_eq!(body, json!({ "error": "authentication required" }));
    }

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

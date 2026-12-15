# Sweeper daemon MCP transport and host onboarding (#200)

The per-user daemon (`sweeper-daemon`) serves MCP (Model Context
Protocol) over loopback HTTP. This document describes the transports,
authentication, supported protocol revisions, and onboarding flows for
desktop agent hosts. The trust-boundary rationale lives in
[ADR 0005](./adr/0005-local-daemon-trust-boundary.md) (including its
#200 extension), [ADR 0007](./adr/0007-decisions-trust-policy-execution.md),
and [ADR 0009](./adr/0009-agent-settings-and-schedules.md) (agent
settings operations and schedule setup).

## Transports

Two transports reach the same daemon service and therefore the same
durable jobs, plans, and principal binding:

- **Streamable HTTP (primary):** `POST http://127.0.0.1:43117/mcp`
  (port overridable with `SWEEPER_DAEMON_PORT`). One JSON-RPC message
  per POST, except at `2025-03-26` where a JSON-RPC batch array is
  also accepted (see Supported revisions); id-less notifications are
  answered with an empty `202`. There is no GET SSE stream: an
  authenticated non-POST request to `/mcp` is `405` with
  `Allow: POST`.
- **Stdio bridge (`sweeper-stdio-bridge`):** for hosts that launch a
  local command and speak newline-delimited JSON-RPC over
  stdin/stdout. The bridge forwards every message to the daemon over
  HTTP and writes each response back as one line. It keeps no job or
  pairing state of its own, re-sends the revision its `initialize`
  negotiated on later requests, and never writes a response for an
  id-less notification — even when the daemon is unreachable or
  rejects the credential. When a forwarded batch fails at the
  transport level (a bare HTTP error body, or an unreachable daemon),
  the bridge instead synthesizes one valid MCP error per request id
  in the batch (notifications omitted) rather than leaking the bare
  body to stdout; successful batch responses pass through unchanged.

The bridge is configured by environment variables:

- `SWEEPER_DAEMON_CREDENTIAL` (required): the bearer credential from
  pairing redemption.
- `SWEEPER_DAEMON_URL` (optional): `http://127.0.0.1:43117/mcp`;
  only an `http` loopback URL ending in `/mcp` is accepted.

## Authentication and Origin policy

- **Every `/mcp` request is authenticated**, including `initialize`,
  `ping`, `tools/list`, notifications, and every `tools/call`.
  Unauthenticated id-bearing requests fail with HTTP `401` and the
  JSON-RPC error `-32001 authentication required` echoing the request
  id; id-less notifications fail with HTTP `401`
  `{"error":"authentication required"}`. Store failures fail closed
  with the fixed `500` internal-error shape. No detail ever crosses
  this boundary.
- `POST /pairings/redeem` is the one exception: the one-time pairing
  code in the body is the credential there.
- **Hosts:** every request must carry a present, strict-loopback
  `Host` header (the listener binds `127.0.0.1` only).
- **Origin:** a present `Origin` must be a strict loopback origin
  (`http`/`https` scheme; authority exactly `localhost`, `[::1]`, or a
  dotted-quad IPv4 in 127.0.0.0/8; no userinfo, path, trailing dot, or
  suffix lookalike). Cross-origin, opaque (`null`), and malformed
  origins are rejected with `403` before body or authentication.
  A **missing** `Origin` is allowed: non-browser MCP hosts (curl, the
  desktop hosts below, the stdio bridge) send none, and per MCP the
  server validates a present Origin rather than requiring one.
- Client self-descriptions (`clientInfo`) never authenticate; scopes
  come only from the stored pairing record.

## Supported MCP protocol revisions

`2024-11-05`, `2025-03-26`, and `2025-11-25` are supported.
`initialize` echoes the requested revision when supported and answers
the latest supported revision otherwise (and when none is requested);
an unsupported revision named only in the `initialize` parameters
still negotiates this way.

After negotiation, the client must send `MCP-Protocol-Version` with
the negotiated revision on subsequent requests to preserve that
revision's response shape; the stdio bridge does this automatically.
The HTTP transport is stateless and tracks no session, so the
missing-header rule is deterministic: a present-but-unsupported
`MCP-Protocol-Version` header is rejected with `400` before dispatch,
and a missing header on a non-`initialize` request assumes
`2025-03-26` (the MCP backwards-compatibility assumption).

Per-revision behavior on the shared tool surface (the ten tools:
status, profile-scan start/get/report/cancel, decision submission,
plan execution, effective permissions, agent root update, schedule
read):

- Tool list, job handles, pagination cursors, and error codes are
  identical on every revision.
- `structuredContent` in tool results is included on `2025-03-26` and
  later. On `2024-11-05` the same payload is carried as text
  `content` only.
- JSON-RPC batches are dispatched only at `2025-03-26` (batching was
  removed from later revisions): the batch is authenticated once,
  each request element is answered in order, notification elements
  produce no entries, an empty batch is a single `-32600` error, and
  invalid members get per-element errors. Every member's envelope is
  validated before notification classification or dispatch:
  `jsonrpc` must be exactly `"2.0"`, `method` must be a present
  string, and a present `id` must be a string or integer. An invalid
  envelope is a per-element `-32600` (the id echoed when validly
  extractable, otherwise `null`) and never reaches dispatch. A batch
  of only notifications is the empty `202`. At other revisions an
  array keeps the single-message handling.

## Onboarding

1. In the Sweeper GUI, create a pairing for the host (for example
   `OpenCode` or `T3 Code`). The one-time code is shown once and
   expires after 10 minutes. Only its hash is stored.
2. On the host machine, run `sweeper-daemon` (default port 43117).
3. Redeem the code once:

   ```text
   POST http://127.0.0.1:43117/pairings/redeem
   {"code":"<one-time-code>"}
   ```

   The response contains the bearer credential; store it only in the
   host's MCP configuration (a secret, like any API key).
4. Configure the host (below), then make a first `sweeper_status`
   call, then a first `sweeper_start_profile_scan` call.

### OpenCode (streamable HTTP host)

OpenCode connects to a remote MCP server URL with custom headers:

```json
{
  "mcp": {
    "sweeper": {
      "type": "remote",
      "url": "http://127.0.0.1:43117/mcp",
      "headers": { "Authorization": "Bearer <credential>" }
    }
  }
}
```

### T3 Code (local stdio host)

T3 Code launches a local MCP server command; point it at the stdio
bridge with the credential in the environment:

```text
command: sweeper-stdio-bridge
env:
  SWEEPER_DAEMON_CREDENTIAL=<credential>
  SWEEPER_DAEMON_URL=http://127.0.0.1:43117/mcp
```

## Agent settings and schedules (#199)

Two further tools round out the surface; the trust-boundary
rationale lives in [ADR 0009](./adr/0009-agent-settings-and-schedules.md).

- **`sweeper_get_effective_permissions`** (existing since #194)
  now also carries the grants revision, the caller's agent-active
  scan/worktree roots and their revision, the schedule consent
  summary, and `trust_policy_writable: false`. The trust policy is
  user-only: there is no MCP write tool for it, and a write attempt
  under the reserved `sweeper_set_trust_policy` name is denied
  deterministically (`403`, `trust policy can only be modified by
  the local user`) and audited in the pairing trail. The local GUI
  remains the only writer.
- **`sweeper_update_agent_roots`** replaces the caller's own active
  roots of one kind (`root_kind`: `scan` or `worktree`; `roots`:
  path strings) and requires the `settings` scope (minted for
  pairings created since #199). Every proposed root is validated
  as a real directory, denied when it is a Protected Path or is /
  passes through a Link Point, and must sit at-or-under the
  envelope the user consented at setup — narrower-or-equal only.
  Broadening is denied (`403`); applied updates persist with a
  revision bump and are audited, as is every denial category.
- **`sweeper_get_schedule`** evaluates the caller's stored schedule
  at query time and reports `due`, `next_due_at_unix_secs`, and
  (for trigger schedules) `condition_met`. Evaluation is
  pull-only: Sweeper has no timer or push path, and a disconnected
  host is never woken — the host's own polling loop decides when
  to query and when a due verdict starts a scan through the
  existing tools.

### Setup questions

Host setup (the onboarding bundle) asks the user three scheduling
questions before any schedule exists:

1. Should Sweeper run periodic cleanup on a schedule?
2. Should the schedule be interval-based or trigger-based?
3. What interval (seconds) or trigger condition should be used?

Declining installs no schedule at all (an explicit declined state,
audited as such). Accepting without choosing mode/value installs
the proposed default: a weekly interval. Trigger mode requires an
explicit condition (today: free space on a chosen volume dropping
below a threshold). Answers resolve through the same typed consent
operation the local setup path applies, so bundle output
round-trips unchanged into the stored schedule.

## Installation, autostart, and retention (#201)

The NSIS installer (`currentUser` mode — no administrator rights)
ships `sweeper-daemon.exe` and `sweeper-stdio-bridge.exe` beside the
GUI and, through its install hooks, runs
`sweeper-daemon --register-autostart`. That registers one per-user
Task Scheduler task (`SweeperDaemon-<SID>`, ONLOGON trigger,
LIMITED/LeastPrivilege run level, unlimited execution time) for the
installed daemon binary and refuses to overwrite a
same-named task that points at a different executable. Uninstall
runs `--unregister-autostart` first, which removes the task only
when it is provably ours. After logon the daemon is therefore
already serving on loopback and a paired host connects exactly as
above — no GUI launch needed, and authentication is unchanged.
Useful checks (no scheduler writes): `--autostart-plan` prints the
validated plan, `--autostart-status` prints `registered`,
`not-registered`, or `foreign`.

On startup the daemon marks jobs left active by a previous process
`Interrupted` (audited, never blindly resumed) and runs retention
maintenance: terminal reports/plans and audit entries older than
`report_retention_days` (default 30) purge under the store locks —
never jobs with unresolved pending notifications or in-progress
executions. The GUI audit review (`list_audit_history`-backed
surface in Agent Pairings) shows sanitized outcome/decision entries
from both local stores and offers an explicit clear of local audit
history; neither listing nor clearing exists on the MCP surface.

## Disconnects, revocation, and re-pairing

- Client disconnects never lose work: scan jobs run on daemon worker
  threads independent of any connection, and reconnecting with the
  same credential resumes polling the same durable job, plan version,
  and report.
- A different principal never sees another principal's jobs (handles
  are indistinguishable from unknown).
- Revoking a pairing in the GUI kills its credential on the very next
  daemon request; the durable job records are untouched. Re-pairing
  mints a new binding (new credential, possibly new scopes) — it does
  not inherit the old principal's jobs. An expired one-time code is
  redeemed nowhere; create a fresh pairing instead.

---
status: accepted
---

# Local per-user daemon trust boundary (issue #192, spec #191)

Sweeper's target design is an installed, per-user background daemon that serves a versioned MCP
status operation over loopback HTTP. In this tracer (#192) the daemon binary is launched manually;
installation and logon-start are deferred to the daemon lifecycle ticket. The GUI remains a
separate on-demand surface for pairing management. The daemon never dials out to an agent, never
starts an agent session, and runs without administrator rights.

## Decision

- **Loopback only.** The daemon binds `127.0.0.1` exclusively. Every request must carry a
  present, loopback `Host` header (DNS-rebinding defence in depth). A browser `Origin` header,
  when present, must additionally be a strict loopback origin: an `http`/`https` scheme whose
  authority parses as exactly unbracketed `localhost`, the bracketed IPv6 literal `[::1]`, or a
  dotted-quad IPv4 address in 127.0.0.0/8 (bracketed `localhost` is rejected). Suffix/prefix
  lookalikes (`localhost.evil.example`,
  `a127.0.0.1`), trailing-dot names, userinfo (`@`) shapes, and unbracketed IPv6 are rejected —
  never suffix-matched. Non-browser MCP hosts send no `Origin`.
- **Pairing is user-initiated.** The GUI creates a named pairing with a short-lived (10 minute),
  one-time code. Only the code's SHA-256 hash is persisted; the plaintext code is returned
  exactly once by the create command. A paired host redeems the code exactly once over
  `POST /pairings/redeem` and receives a bearer credential; again, only its hash is persisted.
  Replayed, expired, and revoked codes/credentials are rejected with one undifferentiated error.
- **Authentication is server-side state.** In the tracer, `initialize`, `ping`, and `tools/list`
  are intentionally unauthenticated, while every `tools/call` requires the bearer credential. The
  authenticated principal name and scopes come from the stored pairing record — client
  self-descriptions (for example MCP `clientInfo`) are never consulted for authorization.
- **One shared durable store.** Principal/pairing, scope, and audit state live in a single JSON
  file, `daemon-state.json`, next to `settings.json` under the per-user app-data directory
  (`%APPDATA%\Sweeper\daemon-state.json`). The daemon binary listens on loopback port 43117 by
  default and honours the `SWEEPER_DAEMON_PORT` override; a present-but-invalid override
  (non-numeric, empty, or out of range) fails fast with a fixed diagnostic and a nonzero exit,
  never a silent fallback to the default. The GUI (Tauri commands) and the
  daemon binary resolve the state path through one shared helper: a non-empty, absolute
  `SWEEPER_DAEMON_STATE` value when set, otherwise the per-user app-data path above. A relative
  override — and likewise an empty or relative `APPDATA` when no override is set — resolves to no
  path on either side (fail closed, with no fallback), so the processes can never silently
  diverge onto working-directory-relative files. Each process reads the
  variable from its own environment, so the shared-file guarantee holds only when both processes
  resolve the same absolute path — the default, or the same absolute override configured for
  both; configure the override identically for the GUI and the daemon. When both resolve the
  same file, pairing reads (list, credential authentication) reload it under a shared
  interprocess lock, while only mutations (create, redeem, revoke) load-modify-save it under an
  exclusive interprocess lock (atomic temp-file replace on save) — so a GUI-created code redeems
  at the daemon, a GUI revocation is effective on the very next daemon request, and a one-time
  code still redeems exactly once across processes. An unreadable or unparseable state
  file fails closed and is never overwritten. If no state path can be derived, the daemon
  binary exits before serving, while the GUI still starts with an unconfigured store whose
  pairing operations fail closed per-call; neither side falls back to a current-directory
  or in-memory store. Plaintext codes and
  credentials are never written to disk or to the audit trail (audit records event, pairing id,
  and timestamp only).
- **Tracer scope (as shipped in #192; superseded in part by the #193 Extension below).** This
  ticket shipped one MCP protocol revision (2025-11-25) and one tool (`sweeper_status`) with
  scope `status`, and added no deletion capability: at that time the daemon could not scan,
  preview, or clean, and no path crossed the daemon boundary. The #193 Extension below later
  added the four scan-job tools (`sweeper_start_profile_scan`, `sweeper_get_scan_job`,
  `sweeper_get_scan_report`, `sweeper_cancel_scan_job`) — five known tools in total
  (`KNOWN_TOOLS`) — still with no decision or deletion capability. Decisions/trust execution
  (#194) and the stdio bridge plus dual-revision hardening (#200) remain dependent tickets.

> **Scope note (#194):** the "Tracer scope" paragraph above describes the #192
> tracer only. ADR 0007 extends this boundary with decision submission and
> execution under a user-only trust policy; the loopback, pairing, and
> fail-closed store rules here are unchanged.

## Consequences

- Any local process that obtains a credential can call the status tool with that principal's
  scopes; loopback binding plus `Origin` validation are the network-layer defences, and the
  credential is the authorization layer. Credentials are therefore treated as secrets by the
  host that stores them.
- Whole-file state is reloaded under an interprocess file lock on every operation: pairing
  reads (list, credential authentication) take a shared lock, while mutations (create, redeem,
  revoke) take an exclusive lock and load-modify-save (atomically replaced on save), so
  simultaneous GUI/daemon pairing writers cannot lose updates or resurrect a redeemed code. The
  coordinator/lease design in later tickets (#194) still replaces this for job state.
- Revocation is terminal and immediate: it clears both the stored code hash and credential hash
  (persisted), is recorded in the shared audit trail, and re-revoking an already-revoked pairing
  is an idempotent success. An expired-code redemption attempt likewise clears the stored code
  hash and persists that transition.

## Extension for profile scan jobs (#193)

- **Profiles are server-side names, never paths.** `sweeper_start_profile_scan` accepts only a
  profile name (`full`, `developer-caches`): the argument object may contain only the `profile`
  key, and ANY extra key is rejected — not only path-shaped ones. Starting a
  profile additionally requires the matching stored scope (`scan:full` /
  `scan:developer-caches`), granted by default to pairings created since #193; older pairings
  keep exactly their stored scopes. `full` includes a system-drive anchor target in its scan
  plan plus the user's configured locations (the settings sampled at start time);
  `developer-caches` scans Tier 2 targets only. Each `full` start injects a bridge-resolved
  system-drive anchor target (from the `SystemDrive` resolver seam: the first letter of the
  `SystemDrive` value, falling back to the C: letter, plus a fixed subpath) that the scanner
  validates like any other target root (depth, Protected Path, link-point traversal) before
  scanning — so a `full` run's plan always carries a system-drive target even when Windows,
  the Known Folders, and every configured location sit on another drive. That is an
  anchor-attempt, not a guarantee that the system drive's contents were scanned: the anchor
  may end unscanned (root missing, protected, or validation-rejected) and is then present in
  the report as an unscanned target with zero items. `includes_c_scan` on the job record means
  only that the anchor was included in the scan plan — the letter need not even be C: — never
  that system-drive contents were scanned. An unscanned target surfaces the fixed
  `target_not_scanned` skip code only when it carries no other skip codes; the scanner's own
  diagnostic for such a target (which can contain a path) is never propagated to report
  consumers, so only fixed reason codes cross that boundary.
- **Jobs are durable and principal-bound.** A job runs on a daemon worker thread independent of
  any client connection, under a high-entropy handle bound to the owning pairing; another
  principal cannot read, report, or cancel it (the handle is indistinguishable from unknown).
  Job records, progress, and category summaries persist as metadata only in a sibling
  `daemon-jobs.json` beside `daemon-state.json` under the same lock/atomic-save discipline;
  report items persist separately in per-job NDJSON files
  (`daemon-jobs-items/<job_id>.ndjson`, one JSON item per line, in the
  same directory), so the GUI lists jobs and its persisted cancel flag is honored by the
  worker. Equivalent concurrent starts (same principal, profile, and configuration
  fingerprint — Custom Paths enter the fingerprint only as hashes) return the active job. One
  exception: when a terminal durable write fails transiently, the daemon retains the outcome
  in memory in that process — polling reaches the terminal state through the overlay, an
  equivalent start does NOT dedupe onto the retained (dead) handle (it creates a fresh job
  instead), and the next job operation in the same process
  (create/get/list/report/cancel) attempts a flush first so a recovered store persists the
  retained terminal with no manual flush. Retained outcomes are process-local: if the daemon
  exits before a flush succeeds they are lost, and the startup sweep below then marks the
  still-active persisted record interrupted. A worker that cannot even be spawned is retained
  the same way with NO durable write attempt on the start-request thread — the persisted
  handle still returns within the caller's deadline and reconciliation is deferred to the
  flush-on-next-operation. A retained outcome beats a cancel flag persisted afterwards: once
  a finish attempt has retained it, both the polling overlay and the eventual flush keep the
  retained terminal state, while a cancel persisted before any finish attempt still converts
  a completion to `Cancelled`. On daemon startup, jobs left active by a previous process are
  marked interrupted, never blindly resumed.
- **Reports are minimized.** Agent- and GUI-visible items carry only a stable opaque item id,
  category, non-sensitive label, Risk, size, and reason codes, paginated by opaque cursor. Full
  local paths remain only in the local job store (for the GUI/audit and later tickets) and never
  cross the MCP boundary in this ticket. The daemon binary samples the same shared
  `%APPDATA%\Sweeper\settings.json` the GUI writes, resolved through the one settings-path
  resolver both processes use — a `SWEEPER_DAEMON_STATE` override relocates daemon state,
  never settings — through the existing validated loader.
- **Read-only.** #193 adds no decision or deletion capability: the job tools are start, status,
  report page, and cancel. Decisions/execution remain #194, worktree profiles #196+.

## Extension for transport compatibility and host onboarding (#200)

This extension supersedes two tracer-era decisions above: the
intentionally unauthenticated `initialize`/`ping`/`tools/list`, and the
single negotiated revision (`2025-11-25`). The loopback binding, Host
rule, pairing lifecycle, and shared-store discipline are unchanged.

- **Every MCP request is authenticated.** The daemon authenticates at
  the MCP seam before any dispatch — `initialize`, `ping`,
  `tools/list`, notifications, and `tools/call` alike — resolving the
  principal once per request from the stored pairing record (the
  bearer credential is the only input; `clientInfo` is never
  consulted). Unauthenticated id-bearing requests fail with HTTP 401
  and JSON-RPC `-32001 authentication required` echoing the id;
  id-less notifications fail with the transport-level 401 body; store
  failures fail closed with the fixed 500 shape. Authenticated
  non-POST requests to `/mcp` (the stream route class; no GET SSE
  stream is offered) are 405 only after authentication. The redeem
  endpoint stays code-authenticated. Hosts therefore configure the
  bearer credential before the first handshake message.
- **Origin policy (unchanged rule, now also contractual):** a present
  `Origin` must be a strict loopback origin and is rejected with 403
  (before body read or authentication) otherwise — including cross
  origins, the opaque `null` origin, userinfo and path shapes. A
  missing `Origin` remains allowed: non-browser MCP hosts send none,
  and the MCP streamable-HTTP security model requires validating a
  present Origin, not mandating one. `Host` remains mandatory and
  strict-loopback.
- **Three protocol revisions, one surface.** `2024-11-05`,
  `2025-03-26`, and `2025-11-25` are supported. `initialize` echoes a
  supported requested revision and otherwise answers the latest
  supported one. Clients must send the negotiated revision in
  `MCP-Protocol-Version` on subsequent requests to preserve that
  revision's response shape: a present-but-unsupported header is
  rejected with `400` before dispatch (an unsupported revision named
  only in the `initialize` parameters still negotiates, above), and a
  missing header on a non-`initialize` request assumes `2025-03-26`
  per the MCP backwards-compatibility rule, because the stateless
  HTTP transport tracks no session to stick to (the stdio bridge does
  track and re-send its negotiated revision). JSON-RPC batches are
  dispatched element-wise only at `2025-03-26` (authenticated once,
  notification elements omitted, an empty batch is one `-32600`
  error, and every member's envelope — `jsonrpc` exactly `"2.0"`,
  string `method`, string-or-integer `id` when present — is validated
  before classification or dispatch, invalid envelopes taking a
  per-element `-32600` and never reaching a tool); later revisions
  keep single-message handling. Tool list,
  handles, pagination, and error mapping are revision-invariant;
  `structuredContent` is emitted only from `2025-03-26` onward
  (2024-11-05 receives the text payload).
- **Stdio bridge.** `sweeper-stdio-bridge` speaks MCP over
  stdin/stdout and forwards each message to the daemon with the
  configured credential, tracking the negotiated revision in bridge
  memory only. It owns no job/plan/pairing state: bridge clients and
  direct HTTP clients share the same durable store and principal
  binding, and a bridge disconnect or restart cannot corrupt either.
  A batch that fails at transport level (bare HTTP error body or
  unreachable daemon) is converted by the bridge into one valid MCP
  error per request id — notifications omitted — rather than leaking
  the bare body to stdout; successful batch responses pass unchanged.
- **Onboarding.** User-facing transport/auth/onboarding documentation
  lives in [`docs/DAEMON_MCP.md`](../DAEMON_MCP.md). Automated tests
  simulate both primary host shapes (OpenCode-style remote HTTP with
  an Authorization header; T3 Code-style local stdio via the bridge)
  from pairing through first status and scan calls against temp
  stores; the real-host steps remain a manual verification in the PR.

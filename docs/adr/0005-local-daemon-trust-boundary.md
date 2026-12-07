---
status: accepted
---

# Local per-user daemon trust boundary (issue #192, spec #191)

Sweeper gains an installed, per-user background daemon that serves a versioned MCP status
operation over loopback HTTP. The GUI remains a separate on-demand surface for pairing
management. The daemon never dials out to an agent, never starts an agent session, and runs
without administrator rights.

## Decision

- **Loopback only.** The daemon binds `127.0.0.1` exclusively. A browser `Origin` header, when
  present, must name a loopback host or the request is rejected (DNS-rebinding defence);
  non-browser MCP hosts send no `Origin`.
- **Pairing is user-initiated.** The GUI creates a named pairing with a short-lived (10 minute),
  one-time code. Only the code's SHA-256 hash is persisted; the plaintext code is returned
  exactly once by the create command. A paired host redeems the code exactly once over
  `POST /pairings/redeem` and receives a bearer credential; again, only its hash is persisted.
  Replayed, expired, and revoked codes/credentials are rejected with one undifferentiated error.
- **Authentication is server-side state.** Every tool call requires the bearer credential. The
  authenticated principal name and scopes come from the stored pairing record — client
  self-descriptions (for example MCP `clientInfo`) are never consulted for authorization.
- **One shared durable store.** Principal/pairing, scope, and audit state live in a single JSON
  file next to `settings.json` under the per-user app-data directory. The GUI (Tauri commands)
  and the daemon binary load-modify-save the same file per operation, so a GUI revocation is
  effective on the very next daemon request. Plaintext codes and credentials are never written
  to disk or to the audit trail (audit records event, pairing id, and timestamp only).
- **Tracer scope.** This ticket ships one MCP protocol revision (2025-11-25) and one tool
  (`sweeper_status`) with scope `status`. It adds no deletion capability: the daemon cannot
  scan, preview, or clean, and no path crosses the daemon boundary. Dependent tickets own scan
  jobs (#193), decisions/trust execution (#194), and the stdio bridge plus dual-revision
  hardening (#200).

## Consequences

- Any local process that obtains a credential can call the status tool with that principal's
  scopes; loopback binding plus `Origin` validation are the network-layer defences, and the
  credential is the authorization layer. Credentials are therefore treated as secrets by the
  host that stores them.
- Whole-file load-modify-save means simultaneous GUI/daemon writers can lose an update; the
  coordinator/lease design in later tickets (#194) replaces this for job state. Pairing
  creation/redemption/revocation is low-frequency and operator-driven.
- Revocation is terminal and immediate, and is recorded in the shared audit trail.

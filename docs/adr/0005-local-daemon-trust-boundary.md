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
  authority parses as exactly `localhost`, the bracketed IPv6 literal `[::1]`, or a dotted-quad
  IPv4 address in 127.0.0.0/8. Suffix/prefix lookalikes (`localhost.evil.example`,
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
  default and honours the `SWEEPER_DAEMON_PORT` override. The GUI (Tauri commands) and the
  daemon binary resolve the state path through one shared helper: a non-empty
  `SWEEPER_DAEMON_STATE` value when set, otherwise the per-user app-data path above. Both sides
  therefore always load-modify-save the same file per operation under an exclusive interprocess
  lock (atomic temp-file replace on save) — with or without the override — so a GUI-created code
  redeems at the daemon, a GUI revocation is effective on the very next daemon request, and a
  one-time code still redeems exactly once across processes. An unreadable or unparseable state
  file fails closed and is never overwritten. If no state path can be derived, both sides fail
  fast rather than falling back to a current-directory or in-memory store. Plaintext codes and
  credentials are never written to disk or to the audit trail (audit records event, pairing id,
  and timestamp only).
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
- Whole-file load-modify-save is serialized by an exclusive interprocess file lock (reloaded
  under the lock, atomically replaced on save), so simultaneous GUI/daemon pairing writers
  cannot lose updates or resurrect a redeemed code. The coordinator/lease design in later
  tickets (#194) still replaces this for job state.
- Revocation is terminal and immediate: it clears both the stored code hash and credential hash
  (persisted), is recorded in the shared audit trail, and re-revoking an already-revoked pairing
  is an idempotent success. An expired-code redemption attempt likewise clears the stored code
  hash and persists that transition.

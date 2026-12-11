---
status: accepted
---

# Decisions, user-only trust policy, and safe execution (issue #194, spec #191)

A paired host can submit per-item `approve` / `reject` / `defer` decisions for a
completed #193 scan job (the plan) and execute the approved items. Sweeper —
never the agent — decides whether an approval is sufficient, and removal
still goes exclusively through the existing handle-based remover in
`sweeper-core`. This extends the ADR 0005 tracer, whose "adds no deletion
capability" scope applied only to the #192 tracer; the loopback, bearer,
pairing, and fail-closed store rules of ADR 0005 are unchanged.

## Decision

- **Plans and versions.** A completed scan job is the plan. Its plan version
  starts at 1 and bumps on every recorded decision submission, local
  pending-resolution, and completed execution. Decision submission and
  execution both require the current plan version and a client idempotency
  key. A stale version is an actionable error naming the current version and
  deletes nothing. An idempotency replay is checked before staleness and
  returns the recorded result without duplicating effects; reusing a key
  with a different payload is a conflict. Execution claims are single-writer
  per plan (a second live claim fails closed), recorded in the same durable
  job store (`daemon-jobs.json`) under the same interprocess lock.
- **Trust policy is user-only.** The GUI trust-policy matrix is keyed by
  principal (pairing), category, risk, and scope (job profile or scope
  label). Default is deny: with no matching allow rule an agent approval is
  not sufficient. The most specific matching rule wins; ties deny.
  `Protected` and `Unknown` items are never agent-sufficient. MCP exposes
  only a read of the caller's effective permissions
  (`sweeper_get_effective_permissions`) — there is no MCP write operation
  for this setting, and principals can never widen their stored scopes
  (`decisions`/`execute` scopes are granted at pairing time like the #193
  scopes; pre-existing pairings keep their stored scopes until re-paired).
- **Sensitive items wait locally, forever.** An approval the policy does not
  deem sufficient becomes a pending notification in the GUI notification
  center. Pending items are never deleted by timeout; only an explicit local
  approve/reject changes them. A local reject is a hold that wins over any
  agent approval; agent reject/defer likewise win over agent approval.
- **Execution revalidates everything.** Before removal, execution rechecks
  principal scope and plan ownership, current classification (embedded
  target risk/tier against fresh settings, or Custom Path validation), the
  scan-time filesystem identity bound on the opened handle, Protected Paths,
  Link Points, cloud placeholders, and Minimum Age sampled fresh from
  settings — the last five inside the existing remover's
  moment-of-deletion revalidation. A missing scan-time identity or target
  root skips the item fail-closed. Results are per item: `deleted`,
  `skipped` with a fixed reason code, or `failed` with a reason code; every
  outcome is audit-logged in the job store's audit trail (and the remover's
  journal). Pending items report as `skipped` with reason
  `pending_local_confirmation` in execution results while remaining pending
  in the notification center.

## Consequences

- Report items now persist, in the local store only, the resolved target
  root, scan-time mtime, and scan-time filesystem identity needed for that
  revalidation. Legacy records without them execute as `skipped`, never as
  deletions.
- The daemon never self-elevates: a removal the current user cannot perform
  is reported per item by the remover, not prompted through UAC.
- A crashed in-progress execution claim blocks further executions of that
  plan (fail closed) until its claiming process abandons it on a handled
  error path; recorded results are never re-run.

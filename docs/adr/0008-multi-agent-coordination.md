---
status: accepted
---

# Multi-agent coordination and scoped visibility (issue #195, spec #191)

Multiple paired hosts can now work concurrently on one machine without
seeing each other's unauthorized scope or executing conflicting plans.
Sweeper centralizes job coordination in the shared durable job store:
a principal's granted roots/projects bound what it can view and decide,
duplicate scans coalesce across principals by a deterministic key,
execution leases generalize the #194 per-plan claim to item, repository,
and worktree overlaps, and decision-conflict precedence stays
fail-closed. This extends ADR 0005 (daemon trust boundary) and ADR 0007
(decisions/trust/execution); their pairing, loopback, claim-recovery,
and trust-policy rules are unchanged.

## Decision

- **Granted roots/projects are label scopes, stored server-side.** A
  pairing may carry granted root labels (profile names, job scope labels,
  category ids, or target-root labels) and granted project labels.
  The GUI writes them (`PairingStore::set_grants`); the daemon reads
  them from the stored pairing record at authentication (`clientInfo`
  and any client-supplied scope are never consulted). An empty grant
  list keeps the pre-#195 meaning: unrestricted by label, with
  owner-binding still enforced. Labels are normalized (trimmed,
  lowercased, deduped, sorted) and `*` grants a namespace. The job
  store mirrors the authenticated principal's current grants under the
  pairing id (`principal_scopes`), refreshed by the daemon service when
  they change, so every store surface enforces the same scope without
  transport knowledge. Each grants write bumps a monotonic grant
  revision in the pairing record (round 2): the mirror rejects a
  registration carrying an older revision, and a mirror that cannot be
  refreshed at all fails the request closed — an older authenticated
  request can neither restore wider grants nor proceed under the
  previously mirrored scope. The GUI edits grants through the local
  `set_pairing_grants` command (listings show the stored labels;
  empty lists explicitly clear back to unrestricted).
- **Scoped visibility is all-or-nothing per job, filtered per item.**
  A job is visible to a principal only when the principal owns the job
  (or was admitted as a coalesced co-owner, below) AND its granted
  scope covers the job: roots are covered when the profile name or
  every scope label is granted (`*` grants all); project-restricted
  principals additionally require every snapshot project label of the
  job to be granted (a job with no project labels is outside a
  project-restricted scope). Inside a visible job, report pages and
  decision submission are item-filtered: an item is in scope when its
  category or target-root label is granted in every non-empty
  namespace. Restricted report reads filter before slicing, so pages
  and totals stay honest; unrestricted reads keep the streaming path.
  Invisible jobs are indistinguishable from unknown (`NotFound`) on
  every handle surface (get, report, cancel, decide, claim).
- **Scan coalescing is cross-principal by (scope, profile, config).**
  The coalescing key is a hash over the profile name, the sorted scope
  labels, and the configuration fingerprint. A new start coalesces
  onto an active (queued/running), non-retained job with the same key
  when the caller's granted scope covers that job; ties break
  deterministically by (created_at, job_id). A cross-principal hit
  admits the caller as a co-owner (`shared_pairings`, audited
  `scan_job_coalesced`) instead of leaking the handle. Completed,
  failed, cancelled, interrupted, and retained-terminal jobs are never
  coalesced onto. A start whose scope does not cover the active job
  creates its own job — coalescing never widens visibility.
- **Execution leases generalize the #194 claim.** The execution claim
  now carries a lease: expiry (1800s from claim) and the owning pairing
  identity beside the existing pid/creation-token owner. A fresh claim
  is denied (`ExecutionInProgress`, audited `execution_lease_denied`
  with the overlap scope) when a live lease overlaps the candidate
  plan by, in priority order: the same plan, the same item path, a
  shared project label (repository), or the same target root
  (worktree). Round 2: lease expiry is a contention hint, never proof
  of death — an expired lease is abandoned only when the owner
  instance is provably dead or pid-reused (the ADR 0007 tri-state
  probe), for every contender; a live or indeterminate owner keeps
  blocking however long its runner takes, so two removals can never
  overlap. The ADR 0007 dead-owner sweep remains the mechanism that
  reclaims claims whose owner died before expiry. Removal semantics
  (idempotency replay, checkpoints, settlement budgets) are unchanged.
- **Conflict precedence is fail-closed and unchanged in shape.**
  Effective decision order: any reject (including a local-user reject,
  i.e. a local hold) wins over every approval; a local approval wins
  over an agent defer (the ADR 0007 exception: the local user is the
  confirmation authority); a defer wins over agent approval; agent
  approval is last. "Wins" holds across principals — a co-owner's
  reject defeats the owner's approval and vice versa. Trust-policy
  sufficiency at execution is still judged against the plan OWNER's
  rules, regardless of which co-principal approved. Round 2: the
  executing CALLER's item scope bounds execution itself, not only
  plan lookup — a restricted co-owner neither executes nor receives
  recorded results for items outside its granted roots/projects
  (fresh runs evaluate only in-scope items; replays filter recorded
  outcomes), while status/report co-owner access is unchanged. Lease
  listings likewise redact invisible jobs to an anonymous overlap
  indicator (no handle or owner pairing id).
- **Round 3 refinements (grant freshness, caller-scoped execution).**
  The GUI grants write first persists the narrowed scope and its
  bumped revision in the pairing record, then publishes them to the
  job-store mirror. If that publication fails, the command reports
  failure while the mirror retains its previous revision: requests
  holding that revision keep the wider mirrored scope until a later
  authenticated request for the pairing publishes the newer revision
  (the daemon registers the pairing's current grants on each
  authenticated request, and a request whose own refresh fails is
  rejected fail-closed). Atomic publication or revision fencing
  could close this window; neither design is selected here. The
  store additionally re-checks current profile coverage inside the
  create transaction, before coalescing or insertion.
  Execution idempotency is scoped to the executing CALLER (recorded
  separately from the plan owner, who still governs trust-policy
  evaluation): an owner presenting a co-owner's completed key gets a
  fresh claim over its full item set, and each caller replays only its
  own recorded results. Legacy records without a caller identity
  resolve to the plan owner, preserving their replay. A plain
  in-progress claim whose lease expired with a provably dead owner
  reclaims on the original-key retry (removal-ran records keep their
  preserved-replay / `OutcomesUnrecorded` branches via the sweep).
  Pending-approval creation judges trust under the plan owner's
  policy (matching execution), decision replays filter recorded
  outcomes to the caller's current item grants, unrestricted
  execution replays return recorded results without loading the
  report, and the removal-start marker transaction revalidates the
  caller-authorized item set against current grants under the same
  lock (a narrowed scope aborts `StalePlan` before any removal).
- **Round 3 refinements (leases, snapshots, denial durability).**
  Lease lookups are lazy and read-only-safe: plan/lease-free polls
  never load the candidate report, overlap classification uses one
  prebuilt normalized label index per lookup, every ranked blocker
  is rechecked (proof for one holder never clears another's lease),
  and an unreadable candidate/holder report surfaces an
  indeterminate (`unknown`) lease on read-only responses instead of
  failing status/report reads — claim admission still fails closed
  on the same errors. Lease reclamation probes each owner once, the
  single result driving transition, audit, and persistence together.
  Status/report payloads read plan version and conflicts from one
  locked snapshot (conflict-relevant items stream outside the lock),
  and the conflict lookup captures its own denials. Denial audit
  events that cannot persist are retained in memory and retried on
  the next flush after storage recovers — best-effort: the caller-
  visible `NotFound` is unchanged, but retained entries are lost if
  the process restarts before a successful flush, and inserting more
  than 1,024 retained denials evicts the oldest entry.
- **Round 4 refinements (recovery, replay integrity, deadlines).**
  An expired matching claim whose owner is provably dead is reclaimed
  on the original-key retry with ONE liveness probe (transition,
  claiming-pairing audit, and classification together) regardless of
  its removal/checkpoint flags: checkpointed outcomes replay,
  removal-without-outcomes returns the terminal `OutcomesUnrecorded`,
  and only a plain claim reactivates — live or indeterminate owners
  still block. Decision replays and strict lease admission validate
  loaded reports against the committed item count (a report that
  parses short is rejected fail-closed, never filtered into a partial
  result), while an unfinished job's absent report yields no
  indeterminate lease. Preserved-outcome finalization is blocked by
  any live claim holding the plan, scoped by caller rather than key
  string (an already-completed replay stays a no-op). Replay reads
  and retained-denial recovery wait on the original request deadline,
  never a fresh budget.
- **Denials are audited; conflicts and leases are visible.** Every
  cross-principal handle use of an existing job records
  `cross_principal_access_denied` (scope-failing owners/co-owners
  record `scope_access_denied`; out-of-scope item decisions record
  `decision_denied_out_of_scope`; the attempting pairing is the audit
  identity, never the job owner). Decision conflicts — items carrying
  both an approval and a reject/defer/hold — are computed in the store
  (`job_conflicts`, item-scope filtered for restricted callers) and
  projected on MCP job/report payloads (`conflicts`, `leases`) and the
  GUI (`ScanJobDto.conflicts`, rendered per job in AgentScanJobs).

## Consequences

- Coalesced jobs have one owner and may gain co-owners; the owner keeps
  trust-policy authority over execution, co-owners decide only
  in-scope items, and any principal's reject can block execution of an
  item everyone else approved.
- Restricted report reads load the job's items inside the lock to
  filter before slicing (the unrestricted streaming path is unchanged);
  very large restricted reports therefore cost one full items scan per
  page — accepted fail-closed tradeoff, bounded by the job's own items.
- A principal whose grants are narrowed after acting loses visibility
  of out-of-scope jobs immediately (recorded idempotent replays still
  return recorded results — filtered to the caller's current item
  grants — and mutate nothing).
- Legacy pairings and jobs without grants keep working exactly as
  before #195: owner-bound, same-principal dedupe for their own starts
  (cross-principal coalescing now also applies to them, since empty
  grants cover every scope — admitted co-owners still see only the
  minimized report, never local paths).

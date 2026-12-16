# Sweeper

A safety-first Windows tool that finds reclaimable disk space, shows the user exactly what it would remove and why, and removes only what the user confirms. The name is deliberately not tied to one drive, so the product can grow beyond C:.

## Language

### Targets

**Target**:
A known location (a folder, or specific subfolders) that the tool recognises as reclaimable, together with its description, Risk, and Tier.
_Avoid_: Rule, entry, junk

**Allowlist**:
The built-in set of all Targets the tool is permitted to clean. Anything not in it is never removed by default.
_Avoid_: Whitelist, rules list

**Protected Path**:
A location that can never be removed, regardless of the Allowlist, custom paths, or the Analyzer. Fixed in the program and not changeable from the interface.
_Avoid_: Blacklist, excluded path, denylist

**Custom Path**:
A location the user adds themselves in advanced settings to be cleaned. Only its contents are removed, never the folder itself.
_Avoid_: User rule, extra path

**Knowledge Base**:
The built-in catalogue describing known locations: what each is, whether it is temporary, and what removing it risks. The Allowlist is the removable part of it.
_Avoid_: Database, definitions file

### Classification

**Risk**:
The classification shown for every item: Safe, Caution, Unknown, or Protected.
_Avoid_: Severity, danger level

**Safe**:
A known Target whose contents are regenerated automatically and cause no loss when removed. Enabled by default.

**Caution**:
A known Target that is recoverable but costly to regenerate, or could disturb tools. Removable only when its Tier is switched on in settings.

**Unknown**:
A location the tool does not recognise. Its size is shown, but it is removable only after the user turns on "Allow deleting unknown folders" and confirms, and it must still pass Custom Path rules.

**Protected**:
An item or location belonging to a Protected Path (or a non-Allowlist descendant of a protected container root). Displayed for context only and never selectable for Clean.

**Tier**:
A group of Targets that can be switched on or off together in settings (1: system temp and caches, 2: developer caches, 3: heavy or risky items).
_Avoid_: Level, category

### Workflow

**Scan**:
The read-only pass that discovers Targets, measures them, and removes nothing.
_Avoid_: Analyze (reserved for the Analyzer), search

**Preview**:
The screen showing what a Clean would remove, grouped by Target with sizes, where the user can deselect items.
_Avoid_: Dry run, summary

**Clean**:
The confirmed, permanent removal of the previewed items. Bypasses the Recycle Bin.
_Avoid_: Delete all, wipe, purge

**Analyzer**:
The standalone read-only screen showing where space is used across the drive, explaining each item and its Risk, from which the user may select removable items.
_Avoid_: Explorer, disk usage view

**Minimum Age**:
The time since last modification a file must exceed before it is eligible for a Clean (default 24 hours, adjustable).
_Avoid_: Retention, cooldown

**Skipped**:
The outcome for an item that was not removed because it is locked, too recent, or failed re-validation. Always recorded, never forced.
_Avoid_: Failed, ignored

**Link Point**:
A symlink or junction. The tool never follows one; if found inside a Target, only the link itself may be removed, never what it points to.
_Avoid_: Shortcut, reparse point

### Agent access

**Daemon**:
The per-user local background process that serves paired agent hosts over loopback HTTP while the GUI is closed. It runs without administrator rights and never initiates contact with an agent.
_Avoid_: Service (for the Windows SYSTEM sense), server process

**Pairing**:
A named, revocable trust relationship between Sweeper and one agent host installation, created by the user in the GUI. Each pairing defines one Agent Principal.
_Avoid_: Connection, registration

**Pairing Code**:
The short-lived one-time code shown once when a pairing is created. A host redeems it exactly once to receive its credential; replayed, expired, or revoked codes are rejected.
_Avoid_: Invite link, token

**Agent Principal**:
The authenticated identity a paired host acts as, named by its pairing. Status operations report the principal name and its effective scopes; the principal can never widen its own scopes.
_Avoid_: Client, user account

**Scope**:
A named permission granted to a pairing (for example `status`). Effective scopes are read from stored pairing state, never from client self-descriptions.
_Avoid_: Role, capability token

**Cleanup Profile**:
A named, Sweeper-owned scan scope a paired host may start by name (for example `full` or `developer-caches`). The `full` profile includes a validated system-drive anchor target in its scan plan — on whatever drive `SystemDrive` denotes — plus the configured locations; the anchor can still end unscanned (root missing, protected, or validation-rejected), which surfaces per target as the fixed `target_not_scanned` reason when no other skip code applies (scanner path diagnostics never cross to report consumers). `includes_c_scan` records that the anchor was included in the plan, not that system-drive contents were scanned. A host can never name arbitrary paths; Sweeper owns discovery and classification for every profile.
_Avoid_: Scan preset, path scope

**Cleanup Job**:
A durable background scan started from a Cleanup Profile, identified by a high-entropy principal-bound handle. Its status and progress stay queryable after the requesting client disconnects, equivalent concurrent scans coalesce onto the active job — except that an equivalent start never coalesces onto a job whose terminal outcome is retained in memory after a failed terminal write; that start creates a fresh job instead (see ADR 0005) — and cancellation is honored at safe boundaries.
_Avoid_: Scan session (the GUI's in-memory Scan), task

**Trust Policy**:
The user-only policy (ADR 0007) deciding whether an agent's approval is sufficient for a category of item, keyed by principal, category, risk, and scope. Default deny; sensitive approvals become pending notifications in the GUI and are never deleted by timeout. Agent principals may read their effective permissions but can never modify the Trust Policy — there is no MCP write operation for it.
_Avoid_: Agent settings, permissions file

**Plan**:
The versioned, decided-upon report of a completed scan job (ADR 0007). Decision submission and execution require the current plan version plus an idempotency key; a stale plan deletes nothing.
_Avoid_: Report (the read-only minimized view of a plan)

**Worktree Classification**:
The evidence-based label discovery assigns each Git worktree (ADR 0006, ADR 0010): Safe Merged, Likely Merged, or Uncertain, versus blocked states such as Dirty, Locked, Broken, Prunable, Main, Bare, or Submodule Nested. Every classification carries machine-readable reason codes. See also **Sensitive Worktree**.
_Avoid_: Worktree status, branch state

**Autostart**:
The per-user logon registration (ADR 0012) that starts the Daemon with the user session. One Task Scheduler task, LIMITED run level, installed without administrator rights; uninstall removes only that registration.
_Avoid_: Service, scheduled cleanup

**Audit History**:
The local, sanitized record of outcomes and decisions in the job and pairing stores (ADR 0012). It expires under the retention setting, can be reviewed in the GUI, and can be cleared only by an explicit local user action — it never contains credentials or paths.
_Avoid_: Journal (the Clean operation log), event log

**Sensitive Worktree**:
A clean, unlocked linked worktree whose merge evidence is heuristic, absent, detached, or not yet fully proven — Likely Merged (patch-equivalent, e.g. squash/rebase), detached, unmerged/unpushed (ahead of its upstream, or upstream state unverifiable), Safe Merged recently active or with inactivity unproven (#215: automatic cleanup requires BOTH pushed evidence and proven inactivity past `worktree_inactivity_days`), or merge-uncertain. It enters plans under the `git-worktree-sensitive` trust category and requires local confirmation unless the Trust Policy explicitly allows that category for the principal; it is never deleted by timeout and is reclassified immediately before any execution. Approval binds to the validated scan-time HEAD oid (#216): if HEAD advances before execution, the item skips `head_changed` with zero deletions and a fresh scan is required to rebind.
_Avoid_: Risky worktree, uncertain cleanup

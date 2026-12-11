/**
 * Restart-stable GUI execution identity (round-10 #3): derived
 * deterministically from the job and the plan version the user is
 * executing, so a retry after a GUI restart resends the ORIGINAL key
 * and replays/finalizes any preserved outcomes instead of starting a
 * second removal. A legitimately new plan version (the version bumps
 * on every completion) derives a different key, so intentional new
 * executions never replay an old result.
 */
export interface PendingExecutionIdentity {
  jobId: string;
  planVersion: string;
}

/**
 * One OUTSTANDING GUI execution (round-13 #9): the plan version and
 * idempotency key captured BEFORE dispatch. Persisted per job in
 * `localStorage` so a close/reopen reuses the ORIGINAL identity —
 * crucially when the execution completed (and bumped the plan
 * version) before the GUI received its result: deriving from the
 * reopened job's newer version would mint a fresh key and re-run
 * removal instead of replaying the recorded outcomes.
 */
export interface PendingExecutionRequest {
  planVersion: string;
  idempotencyKey: string;
}

/**
 * Reference to one job's persisted outstanding execution. When
 * `planVersion`/`idempotencyKey` are present they name the EXPECTED
 * identity: clearing removes the stored entry only on an exact match,
 * so a late response for an older request can never clear a newer
 * outstanding identity (round-15 #8).
 */
export interface PendingExecutionRef {
  jobId: string;
  planVersion?: string;
  idempotencyKey?: string;
}

/** A full outstanding-execution record to persist for one job. */
export interface PendingExecutionRecord {
  jobId: string;
  planVersion: string;
  idempotencyKey: string;
}

export function stableExecutionKey(identity: PendingExecutionIdentity): string {
  return `gui-exec-${identity.jobId}-v${identity.planVersion}`;
}

const pendingExecutionStorageKey = (ref: PendingExecutionRef): string =>
  `sweeper:pending-execution:${ref.jobId}`;

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value !== '';
}

function hasValidPendingFields(
  parsed: Partial<PendingExecutionRequest>,
): parsed is PendingExecutionRequest {
  return isNonEmptyString(parsed.planVersion) && isNonEmptyString(parsed.idempotencyKey);
}

/** The stored outstanding execution for `ref.jobId`, when valid. */
export function loadPendingExecution(
  ref: PendingExecutionRef,
): PendingExecutionRequest | null {
  try {
    const raw = window.localStorage.getItem(pendingExecutionStorageKey(ref));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PendingExecutionRequest>;
    if (hasValidPendingFields(parsed)) {
      return { planVersion: parsed.planVersion, idempotencyKey: parsed.idempotencyKey };
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Persist the outstanding execution BEFORE dispatch. Returns false when
 * storage is unavailable (private mode/quota): the caller must then NOT
 * dispatch (round-15 #9) — a completed execution whose response is lost
 * could never replay under the original key, and reopening would derive
 * a fresh key from the bumped plan version and re-run removal.
 */
export function savePendingExecution(record: PendingExecutionRecord): boolean {
  try {
    const request: PendingExecutionRequest = {
      planVersion: record.planVersion,
      idempotencyKey: record.idempotencyKey,
    };
    window.localStorage.setItem(
      pendingExecutionStorageKey({ jobId: record.jobId }),
      JSON.stringify(request),
    );
    return true;
  } catch {
    return false;
  }
}

/**
 * Drop the outstanding execution for `ref.jobId` (its result arrived).
 * With an expected identity, removes ONLY on an exact (planVersion,
 * idempotencyKey) match — a stale completion landing after a newer
 * dispatch leaves the newer identity intact (round-15 #8).
 */
/** Whether the caller named an expected identity to match against. */
function hasExpectedIdentity(ref: PendingExecutionRef): boolean {
  if (ref.planVersion !== undefined) return true;
  return ref.idempotencyKey !== undefined;
}

/** Whether the stored outstanding execution exactly matches the expected identity. */
function storedMatchesExpectedIdentity(
  stored: PendingExecutionRequest | null,
  ref: PendingExecutionRef,
): boolean {
  if (stored === null) return false;
  if (stored.planVersion !== ref.planVersion) return false;
  return stored.idempotencyKey === ref.idempotencyKey;
}

/** Whether clearing may proceed: unconditionally, or only on an exact identity match. */
function shouldClearPendingExecution(ref: PendingExecutionRef): boolean {
  if (!hasExpectedIdentity(ref)) return true;
  const stored = loadPendingExecution({ jobId: ref.jobId });
  return storedMatchesExpectedIdentity(stored, ref);
}

export function clearPendingExecution(ref: PendingExecutionRef): void {
  try {
    if (shouldClearPendingExecution(ref)) {
      window.localStorage.removeItem(pendingExecutionStorageKey(ref));
    }
  } catch {
    // Removal failure only leaves a stale entry that resolve reuses
    // deterministically; never fabricate a clear that did not happen.
  }
}

/**
 * The request to dispatch for one execution click: the stored
 * outstanding identity when one exists (per JOB — other jobs are
 * unaffected), otherwise the deterministic key for the presented
 * version, persisted before dispatch.
 */
export function resolvePendingExecution(
  identity: PendingExecutionIdentity,
): PendingExecutionRequest {
  const stored = loadPendingExecution({ jobId: identity.jobId });
  if (stored) return stored;
  const request: PendingExecutionRequest = {
    planVersion: identity.planVersion,
    idempotencyKey: stableExecutionKey(identity),
  };
  const persisted = savePendingExecution({
    jobId: identity.jobId,
    planVersion: request.planVersion,
    idempotencyKey: request.idempotencyKey,
  });
  if (!persisted) {
    // Fail closed (round-15 #9): do not dispatch without a persisted
    // identity. The deterministic key re-derives identically on retry.
    throw new Error(
      'execution identity could not be persisted; execution was not started',
    );
  }
  return request;
}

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

/** Reference to one job's persisted outstanding execution. */
export interface PendingExecutionRef {
  jobId: string;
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

/** Persist the outstanding execution BEFORE dispatch (best effort). */
export function savePendingExecution(record: PendingExecutionRecord): void {
  try {
    const request: PendingExecutionRequest = {
      planVersion: record.planVersion,
      idempotencyKey: record.idempotencyKey,
    };
    window.localStorage.setItem(
      pendingExecutionStorageKey({ jobId: record.jobId }),
      JSON.stringify(request),
    );
  } catch {
    // Storage unavailable (private mode/quota): the deterministic key
    // still covers a same-version retry; nothing else to do.
  }
}

/** Drop the outstanding execution for `ref.jobId` (its result arrived). */
export function clearPendingExecution(ref: PendingExecutionRef): void {
  try {
    window.localStorage.removeItem(pendingExecutionStorageKey(ref));
  } catch {
    // See savePendingExecution: best-effort only.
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
  savePendingExecution({
    jobId: identity.jobId,
    planVersion: request.planVersion,
    idempotencyKey: request.idempotencyKey,
  });
  return request;
}

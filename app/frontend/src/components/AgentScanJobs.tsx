import { useCallback, useEffect, useRef, useState } from 'react';
import {
  formatContractError,
  type PlanExecutionResult,
  type ScanJob,
  type ScanReportPage,
  type SweeperClient,
} from '../api/client';
import { formatBytes } from '../utils/format';

/**
 * Restart-stable GUI execution idempotency key (round-10 #3): derived
 * deterministically from the job and the plan version the user is
 * executing, so a retry after a GUI restart resends the ORIGINAL key
 * and replays/finalizes any preserved outcomes instead of starting a
 * second removal. A legitimately new plan version (the version bumps
 * on every completion) derives a different key, so intentional new
 * executions never replay an old result.
 */
export function stableExecutionKey(jobId: string, planVersion: string): string {
  return `gui-exec-${jobId}-v${planVersion}`;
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

const pendingExecutionStorageKey = (jobId: string): string =>
  `sweeper:pending-execution:${jobId}`;

/** The stored outstanding execution for `jobId`, when valid. */
export function loadPendingExecution(jobId: string): PendingExecutionRequest | null {
  try {
    const raw = window.localStorage.getItem(pendingExecutionStorageKey(jobId));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PendingExecutionRequest>;
    if (
      typeof parsed.planVersion === 'string' &&
      parsed.planVersion !== '' &&
      typeof parsed.idempotencyKey === 'string' &&
      parsed.idempotencyKey !== ''
    ) {
      return { planVersion: parsed.planVersion, idempotencyKey: parsed.idempotencyKey };
    }
    return null;
  } catch {
    return null;
  }
}

/** Persist the outstanding execution BEFORE dispatch (best effort). */
export function savePendingExecution(jobId: string, request: PendingExecutionRequest): void {
  try {
    window.localStorage.setItem(pendingExecutionStorageKey(jobId), JSON.stringify(request));
  } catch {
    // Storage unavailable (private mode/quota): the deterministic key
    // still covers a same-version retry; nothing else to do.
  }
}

/** Drop the outstanding execution for `jobId` (its result arrived). */
export function clearPendingExecution(jobId: string): void {
  try {
    window.localStorage.removeItem(pendingExecutionStorageKey(jobId));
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
  jobId: string,
  planVersion: string,
): PendingExecutionRequest {
  const stored = loadPendingExecution(jobId);
  if (stored) return stored;
  const request: PendingExecutionRequest = {
    planVersion,
    idempotencyKey: stableExecutionKey(jobId, planVersion),
  };
  savePendingExecution(jobId, request);
  return request;
}

/**
 * Whether a thrown contract error definitively answers this execution
 * with a stale plan (the version this identity targeted is gone, so
 * retrying it can never succeed): the outstanding entry is cleared so
 * the NEXT click derives the fresh identity for the current version.
 * Any other error keeps the entry — the result may not have arrived.
 */
function isStalePlanError(e: unknown): boolean {
  if (typeof e !== 'object' || e === null) return false;
  const details = (e as { details?: { reason?: unknown } }).details;
  if (typeof details?.reason === 'string') {
    return details.reason.startsWith('stale plan');
  }
  return e instanceof Error && e.message.startsWith('stale plan');
}

function isActiveStatus(status: ScanJob['status']): boolean {
  return status === 'Queued' || status === 'Running';
}

function isActive(job: ScanJob): boolean {
  return isActiveStatus(job.status);
}

function emptyReportCopy(page: ScanReportPage, jobStatus: ScanJob['status']): string {
  if (isActiveStatus(page.status)) {
    // A still-active cached snapshot for a job that has since reached a
    // terminal state is stale: surface the refresh instead of implying
    // the finished job produced no items.
    return isActiveStatus(jobStatus) ? 'No report items yet.' : 'Report is refreshing…';
  }
  return 'No report items.';
}

function JobReport(props: {
  page: ScanReportPage;
  jobStatus: ScanJob['status'];
  busy: boolean;
  onLoadMore: (jobId: string) => void;
}) {
  const { page, jobStatus, busy, onLoadMore } = props;
  return (
    <>
      {page.items.length === 0 ? (
        <p>{emptyReportCopy(page, jobStatus)}</p>
      ) : (
        <ul aria-label="Scan job report items">
          {page.items.map((item) => (
            <li key={item.itemId}>
              <span>{item.itemId}</span>{' '}
              <span>{item.label}</span>{' '}
              <span>{item.category}</span>{' '}
              <span>{item.risk}</span>{' '}
              <span>{formatBytes({ bytes: item.sizeBytes })}</span>{' '}
              <span>{item.reasonCodes.join(', ')}</span>
            </li>
          ))}
        </ul>
      )}
      {page.nextCursor ? (
        <button
          type="button"
          disabled={busy}
          aria-label="Load more report items"
          onClick={() => onLoadMore(page.jobId)}
        >
          Load more
        </button>
      ) : null}
    </>
  );
}

function canExecuteJob(job: ScanJob, canExecute: boolean): boolean {
  // No durable plan-version token, no execution: an absent/`null`/empty
  // version — and the legacy `0` placeholder — must never be presented
  // as an executable version.
  return (
    canExecute &&
    job.status === 'Completed' &&
    job.planVersion !== undefined &&
    job.planVersion !== null &&
    job.planVersion !== '' &&
    job.planVersion !== '0'
  );
}

/// One-line summary of a successful execution response: per-status
/// counts plus the fixed reason codes of any failed items. A thrown
/// error never reaches this — it surfaces via the action-error notice.
function summarizeExecution(results: PlanExecutionResult['results']): string {
  const countStatus = (status: string) => results.filter((r) => r.status === status).length;
  const deleted = countStatus('deleted');
  const skipped = countStatus('skipped');
  const failed = countStatus('failed');
  const summary = `Execution: ${deleted} deleted, ${skipped} skipped, ${failed} failed`;
  if (failed === 0) return summary;
  const reasons = [...new Set(results.filter((r) => r.status === 'failed').map((r) => r.reason ?? 'clean_failed'))];
  return `${summary} (${reasons.join(', ')})`;
}

function JobCancelControl(props: {
  job: ScanJob;
  busy: boolean;
  onCancel: (jobId: string) => void;
}) {
  const { job, busy, onCancel } = props;
  return (
    <>
      {' '}
      <span role="status">{job.cancelRequested ? 'Cancellation requested' : ''}</span>
      <button
        type="button"
        disabled={busy || job.cancelRequested}
        onClick={() => onCancel(job.jobId)}
        aria-label={`Cancel scan job (${job.principalName})`}
      >
        Cancel
      </button>
    </>
  );
}

function ExecutePlanButton(props: {
  job: ScanJob;
  busy: boolean;
  onExecute: (jobId: string, planVersion: string) => void;
}) {
  const { job, busy, onExecute } = props;
  return (
    <button
      type="button"
      disabled={busy}
      onClick={() => onExecute(job.jobId, job.planVersion as string)}
      aria-label={`Execute plan (${job.principalName})`}
    >
      Execute plan
    </button>
  );
}

function JobCategorySummaries(props: { job: ScanJob }) {
  const { job } = props;
  if (job.categories.length === 0) return null;
  return (
    <ul aria-label="Scan job category summaries">
      {job.categories.map((category) => (
        <li key={category.category}>
          <span>{category.label}</span>{' '}
          <span>{category.risk}</span>{' '}
          <span>{formatBytes({ bytes: category.sizeBytes })}</span>{' '}
          <span>{category.itemCount} items</span>
        </li>
      ))}
    </ul>
  );
}

// A cached page still reporting an active status for a job that has since
// reached a terminal state predates the completion (stale).
function isStaleSnapshot(
  jobStatus: ScanJob['status'],
  pageStatus: ScanReportPage['status'],
): boolean {
  return !isActiveStatus(jobStatus) && isActiveStatus(pageStatus);
}

function JobEntry(props: {
  job: ScanJob;
  busy: boolean;
  canExecute: boolean;
  report: ScanReportPage | undefined;
  onCancel: (jobId: string) => void;
  onViewReport: (jobId: string) => void;
  onLoadMore: (jobId: string) => void;
  onExecute: (jobId: string, planVersion: string) => void;
}) {
  const { job, busy, canExecute, report, onCancel, onViewReport, onLoadMore, onExecute } = props;
  return (
    <li>
      <span>{job.principalName}</span>{' '}
      <span>{job.profile}</span>{' '}
      <span data-status={job.status}>{job.status}</span>{' '}
      <span>
        {job.completedTargets}/{job.totalTargets} targets
      </span>{' '}
      <span>{job.scannedItems} items scanned</span>{' '}
      <span>plan v{job.planVersion}</span>
      {job.failureReason ? <span> ({job.failureReason})</span> : null}
      {isActive(job) ? <JobCancelControl job={job} busy={busy} onCancel={onCancel} /> : null}{' '}
      <button
        type="button"
        disabled={busy}
        onClick={() => onViewReport(job.jobId)}
        aria-label={`View report (${job.principalName})`}
      >
        View report
      </button>{' '}
      {canExecuteJob(job, canExecute) ? (
        <ExecutePlanButton job={job} busy={busy} onExecute={onExecute} />
      ) : null}
      <JobCategorySummaries job={job} />
      {report ? (
        <JobReport page={report} jobStatus={job.status} busy={busy} onLoadMore={onLoadMore} />
      ) : null}
    </li>
  );
}

function JobsErrorNotice(props: { error: string | null; onDismiss?: () => void }) {
  const { error, onDismiss } = props;
  if (!error) return null;
  return (
    <div role="alert" className="notice error">
      {error}{' '}
      {onDismiss ? (
        <button type="button" aria-label="Dismiss error" onClick={onDismiss}>
          Dismiss
        </button>
      ) : null}
    </div>
  );
}

function JobList(props: {
  jobs: ScanJob[];
  busy: boolean;
  canExecute: boolean;
  reports: Record<string, ScanReportPage>;
  onCancel: (jobId: string) => void;
  onViewReport: (jobId: string) => void;
  onLoadMore: (jobId: string) => void;
  onExecute: (jobId: string, planVersion: string) => void;
}) {
  const { jobs, busy, canExecute, reports, onCancel, onViewReport, onLoadMore, onExecute } = props;
  if (jobs.length === 0) {
    return <p>No scan jobs yet.</p>;
  }
  return (
    <ul aria-label="Scan job list">
      {jobs.map((job) => (
        <JobEntry
          key={job.jobId}
          job={job}
          busy={busy}
          canExecute={canExecute}
          report={reports[job.jobId]}
          onCancel={onCancel}
          onViewReport={onViewReport}
          onLoadMore={onLoadMore}
          onExecute={onExecute}
        />
      ))}
    </ul>
  );
}

// Durable profile-scan jobs started by paired agent hosts (#193): the GUI
// shows job state + report summaries and can cancel a running job. Older
// client stubs without the job methods render the empty state instead of
// failing the whole pairings surface.
export function AgentScanJobs(props: { client: SweeperClient }) {
  const { client } = props;
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  // List-poll and user-action failures are separate: a successful poll
  // clears only the list error, while an action error survives polls and
  // clears on retry (see runAction) or explicit dismissal.
  const [listError, setListError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [executionNotice, setExecutionNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [reports, setReports] = useState<Record<string, ScanReportPage>>({});
  const reloadGeneration = useRef(0);
  const reloadInFlight = useRef(false);
  // Mirror of `reports` for use inside async reloads (stale-report
  // refresh), plus a mirror of the latest polled jobs so async report
  // responses can be checked against the current job status before they
  // are applied. `reportRequestSeqRef` holds a per-job request sequence:
  // every report fetch (view / refresh / load-more) increments it, and a
  // response is applied only while its sequence is still current.
  const reportsRef = useRef<Record<string, ScanReportPage>>({});
  const jobsRef = useRef<ScanJob[]>([]);
  const reportRequestSeqRef = useRef<Map<string, number>>(new Map());

  const setReport = useCallback((jobId: string, page: ScanReportPage) => {
    reportsRef.current = { ...reportsRef.current, [jobId]: page };
    setReports(reportsRef.current);
  }, []);

  const beginReportRequest = useCallback((jobId: string): number => {
    const seq = (reportRequestSeqRef.current.get(jobId) ?? 0) + 1;
    reportRequestSeqRef.current.set(jobId, seq);
    return seq;
  }, []);

  // Fetch the first report page and apply it unless it lost the race: a
  // superseded sequence means a newer fetch owns the cache, and a page
  // still reporting an active status for a job that has since reached a
  // terminal state predates the completion — discard it and refetch once
  // (a second stale page is dropped; the cached-status-vs-job-status
  // check on the next poll keeps it retryable). The discriminated result
  // keeps supersession (a newer fetch — usually a poll refresh — owns the
  // cache and will land the fresh page) distinct from stale exhaustion,
  // so only the latter is surfaced to the user as an action error.
  const fetchFreshReport = useCallback(
    async (jobId: string): Promise<'applied' | 'superseded' | 'stale'> => {
      let seq = beginReportRequest(jobId);
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const page = await client.getScanJobReport(jobId, 50, null);
        if (reportRequestSeqRef.current.get(jobId) !== seq) return 'superseded';
        const currentJob = jobsRef.current.find((job) => job.jobId === jobId);
        const stale =
          currentJob !== undefined && isStaleSnapshot(currentJob.status, page.status);
        if (!stale) {
          setReport(jobId, page);
          return 'applied';
        }
        seq = beginReportRequest(jobId);
      }
      return 'stale';
    },
    [beginReportRequest, client, setReport],
  );

  const reload = useCallback(async () => {
    if (typeof client.listScanJobs !== 'function') return;
    reloadGeneration.current += 1;
    const generation = reloadGeneration.current;
    reloadInFlight.current = true;
    try {
      const result = await client.listScanJobs();
      if (generation !== reloadGeneration.current) return;
      jobsRef.current = result;
      // A report opened while its job was unfinished cached an empty/stale
      // page. Derive staleness on EVERY poll from the cached page status
      // versus the current job status: while they differ (cached active,
      // job terminal) the page is refreshed, so a failed refresh stays
      // retryable on the next poll until it succeeds. Pages whose status
      // already matches a terminal job are preserved untouched.
      const staleReports = result.filter((job) => {
        const cached = reportsRef.current[job.jobId];
        return cached !== undefined && isStaleSnapshot(job.status, cached.status);
      });
      setJobs(result);
      setListError(null);
      for (const job of staleReports) {
        try {
          await fetchFreshReport(job.jobId);
          if (generation !== reloadGeneration.current) return;
        } catch (e) {
          if (generation !== reloadGeneration.current) return;
          setListError(formatContractError(e));
        }
      }
    } catch (e) {
      if (generation !== reloadGeneration.current) return;
      setListError(formatContractError(e));
    } finally {
      if (generation === reloadGeneration.current) {
        reloadInFlight.current = false;
      }
    }
  }, [client, fetchFreshReport]);

  useEffect(() => {
    void reload();
  }, [reload]);

  // While any job is active, poll so progress/status stay current without
  // the user reopening the view. Polling also continues while an opened
  // report snapshot mismatches its job's terminal status (ui1): the
  // completion poll's refetches may all see pre-completion snapshots and
  // be discarded as stale, and without the continued poll the mismatched
  // empty page would stick forever with no retry. The next poll is
  // scheduled only after the current one settles (timeout-after-settle,
  // single-flight): a slow list request can never overlap a newer poll
  // that would supersede and discard every response. The generation
  // check in `reload` still discards genuinely superseded requests.
  const hasActive = jobs.some(isActive);
  const hasStaleReport = jobs.some((job) => {
    const cached = reports[job.jobId];
    return cached !== undefined && isStaleSnapshot(job.status, cached.status);
  });
  const shouldPoll = hasActive || hasStaleReport;
  useEffect(() => {
    if (!shouldPoll) return undefined;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const scheduleNext = () => {
      timer = setTimeout(() => {
        if (cancelled) return;
        if (reloadInFlight.current) {
          scheduleNext();
          return;
        }
        void reload().then(() => {
          if (!cancelled) scheduleNext();
        });
      }, 1000);
    };
    scheduleNext();
    return () => {
      cancelled = true;
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [shouldPoll, reload]);

  // Shared runner for the per-job actions: clears any previous action error
  // on retry, records failures as action errors (never list errors), and
  // owns the busy flag for exactly the action's duration.
  const runAction = async (action: () => Promise<void>) => {
    setBusy(true);
    setActionError(null);
    try {
      await action();
    } catch (e) {
      setActionError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  };

  const onCancel = async (jobId: string) =>
    runAction(async () => {
      await client.cancelScanJob(jobId);
      await reload();
    });

  // Local plan execution (#194): the GUI user is the confirmation
  // authority. The idempotency key is STABLE per (job, plan version)
  // (round-10 #3) AND persisted per job BEFORE dispatch (round-13
  // #9): if the execution completes — bumping the plan version —
  // before the GUI receives its result, a reopened GUI resends the
  // ORIGINAL (version, key) pair and replays the recorded outcomes
  // instead of minting a fresh key that re-runs removal. The stored
  // entry clears when the result arrives (success, or a definitive
  // stale-plan answer); other errors keep it for a same-identity
  // retry. A legitimately new execution (entry cleared) derives the
  // fresh key for the now-current version. A stale-plan error
  // surfaces inline via runAction's action-error notice.
  const onExecute = async (jobId: string, planVersion: string) => {
    setExecutionNotice(null);
    await runAction(async () => {
      if (typeof client.executeScanJobPlan !== 'function') return;
      const request = resolvePendingExecution(jobId, planVersion);
      try {
        const result = await client.executeScanJobPlan(
          jobId,
          request.planVersion,
          request.idempotencyKey,
        );
        clearPendingExecution(jobId);
        // A successful response can still carry per-item failures: show the
        // outcome summary instead of discarding the results.
        setExecutionNotice(summarizeExecution(result.results));
        await reload();
      } catch (e) {
        if (isStalePlanError(e)) clearPendingExecution(jobId);
        throw e;
      }
    });
  };

  const onViewReport = async (jobId: string) =>
    runAction(async () => {
      // Sequenced + status-guarded inside fetchFreshReport: a response
      // that resolves after the job completed (stale Running page) is
      // discarded and refetched instead of sticking as the report.
      // Stale exhaustion surfaces as a retryable action error instead of
      // an apparent no-op; supersession does not — the newer fetch that
      // superseded this one (e.g. a poll refresh) owns the cache and
      // lands the fresh page, so an error banner would be stale too.
      const result = await fetchFreshReport(jobId);
      if (result === 'stale') {
        setActionError('Report changed — try View report again');
      }
    });

  // Continuation: fetch the page after the cached page's nextCursor and
  // append its items (deduplicated by opaque id) to the cached report.
  const onLoadMore = async (jobId: string) => {
    const current = reportsRef.current[jobId];
    if (!current?.nextCursor) return;
    await runAction(async () => {
      const seq = beginReportRequest(jobId);
      const page = await client.getScanJobReport(jobId, 50, current.nextCursor);
      if (reportRequestSeqRef.current.get(jobId) !== seq) return;
      const existing = reportsRef.current[jobId];
      const known = new Set((existing?.items ?? []).map((item) => item.itemId));
      setReport(jobId, {
        ...page,
        items: [
          ...(existing?.items ?? []),
          ...page.items.filter((item) => !known.has(item.itemId)),
        ],
      });
    });
  };

  return (
    <section aria-label="Agent scan jobs" className="agent-scan-jobs">
      <h3>Agent scan jobs</h3>
      <p>
        Profile scans started by paired hosts run as durable background jobs. You can watch their
        progress, read their report summaries, and cancel a running job.
      </p>
      <JobsErrorNotice error={listError} />
      <JobsErrorNotice error={actionError} onDismiss={() => setActionError(null)} />
      {executionNotice ? (
        <div role="status" className="notice">
          {executionNotice}{' '}
          <button type="button" aria-label="Dismiss execution result" onClick={() => setExecutionNotice(null)}>
            Dismiss
          </button>
        </div>
      ) : null}
      <button type="button" disabled={busy} onClick={() => void reload()}>
        Reload jobs
      </button>
      <JobList
        jobs={jobs}
        busy={busy}
        canExecute={typeof client.executeScanJobPlan === 'function'}
        reports={reports}
        onCancel={(jobId) => void onCancel(jobId)}
        onViewReport={(jobId) => void onViewReport(jobId)}
        onLoadMore={(jobId) => void onLoadMore(jobId)}
        onExecute={(jobId, planVersion) => void onExecute(jobId, planVersion)}
      />
    </section>
  );
}

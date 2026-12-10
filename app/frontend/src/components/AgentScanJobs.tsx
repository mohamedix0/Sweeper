import { useCallback, useEffect, useRef, useState } from 'react';
import { formatContractError, type ScanJob, type ScanReportPage, type SweeperClient } from '../api/client';
import { formatBytes } from '../utils/format';

function isActiveStatus(status: ScanJob['status']): boolean {
  return status === 'Queued' || status === 'Running';
}

function isActive(job: ScanJob): boolean {
  return isActiveStatus(job.status);
}

function JobReport(props: {
  page: ScanReportPage;
  busy: boolean;
  onLoadMore: (jobId: string) => void;
}) {
  const { page, busy, onLoadMore } = props;
  return (
    <>
      {page.items.length === 0 ? (
        <p>No report items yet.</p>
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

function JobEntry(props: {
  job: ScanJob;
  busy: boolean;
  report: ScanReportPage | undefined;
  onCancel: (jobId: string) => void;
  onViewReport: (jobId: string) => void;
  onLoadMore: (jobId: string) => void;
}) {
  const { job, busy, report, onCancel, onViewReport, onLoadMore } = props;
  return (
    <li>
      <span>{job.principalName}</span>{' '}
      <span>{job.profile}</span>{' '}
      <span data-status={job.status}>{job.status}</span>{' '}
      <span>
        {job.completedTargets}/{job.totalTargets} targets
      </span>{' '}
      <span>{job.scannedItems} items scanned</span>
      {job.failureReason ? <span> ({job.failureReason})</span> : null}
      {isActive(job) ? (
        <>
          {' '}
          <button
            type="button"
            disabled={busy}
            onClick={() => onCancel(job.jobId)}
            aria-label={`Cancel scan job (${job.principalName})`}
          >
            Cancel
          </button>
        </>
      ) : null}{' '}
      <button
        type="button"
        disabled={busy}
        onClick={() => onViewReport(job.jobId)}
        aria-label={`View report (${job.principalName})`}
      >
        View report
      </button>
      {job.categories.length > 0 ? (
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
      ) : null}
      {report ? <JobReport page={report} busy={busy} onLoadMore={onLoadMore} /> : null}
    </li>
  );
}

function JobsErrorNotice(props: { error: string | null }) {
  const { error } = props;
  if (!error) return null;
  return (
    <div role="alert" className="notice error">
      {error}
    </div>
  );
}

function JobList(props: {
  jobs: ScanJob[];
  busy: boolean;
  reports: Record<string, ScanReportPage>;
  onCancel: (jobId: string) => void;
  onViewReport: (jobId: string) => void;
  onLoadMore: (jobId: string) => void;
}) {
  const { jobs, busy, reports, onCancel, onViewReport, onLoadMore } = props;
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
          report={reports[job.jobId]}
          onCancel={onCancel}
          onViewReport={onViewReport}
          onLoadMore={onLoadMore}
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
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [reports, setReports] = useState<Record<string, ScanReportPage>>({});
  const reloadGeneration = useRef(0);
  // Mirror of `reports` for use inside async reloads (transition refresh),
  // plus the previous poll's job statuses to spot unfinished -> terminal.
  const reportsRef = useRef<Record<string, ScanReportPage>>({});
  const previousStatusRef = useRef<Map<string, ScanJob['status']>>(new Map());

  const setReport = useCallback((jobId: string, page: ScanReportPage) => {
    reportsRef.current = { ...reportsRef.current, [jobId]: page };
    setReports(reportsRef.current);
  }, []);

  const reload = useCallback(async () => {
    if (typeof client.listScanJobs !== 'function') return;
    reloadGeneration.current += 1;
    const generation = reloadGeneration.current;
    try {
      const result = await client.listScanJobs();
      if (generation !== reloadGeneration.current) return;
      // A report opened while its job was unfinished cached an empty/stale
      // page; when polling observes that job reach a terminal state,
      // refresh exactly those cached pages. Pages fetched for jobs that
      // were already terminal are preserved untouched.
      const previous = previousStatusRef.current;
      const finishedTransitions = result.filter((job) => {
        const prior = previous.get(job.jobId);
        return (
          prior !== undefined &&
          isActiveStatus(prior) &&
          !isActiveStatus(job.status) &&
          reportsRef.current[job.jobId] !== undefined
        );
      });
      previousStatusRef.current = new Map(result.map((job) => [job.jobId, job.status]));
      setJobs(result);
      setError(null);
      for (const job of finishedTransitions) {
        try {
          const page = await client.getScanJobReport(job.jobId, 50, null);
          if (generation !== reloadGeneration.current) return;
          setReport(job.jobId, page);
        } catch (e) {
          if (generation !== reloadGeneration.current) return;
          setError(formatContractError(e));
        }
      }
    } catch (e) {
      if (generation !== reloadGeneration.current) return;
      setError(formatContractError(e));
    }
  }, [client, setReport]);

  useEffect(() => {
    void reload();
  }, [reload]);

  // While any job is active, poll so progress/status stay current without
  // the user reopening the view.
  const hasActive = jobs.some(isActive);
  useEffect(() => {
    if (!hasActive) return undefined;
    const timer = setInterval(() => {
      void reload();
    }, 1000);
    return () => clearInterval(timer);
  }, [hasActive, reload]);

  const onCancel = async (jobId: string) => {
    setBusy(true);
    setError(null);
    try {
      await client.cancelScanJob(jobId);
      await reload();
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  };

  const onViewReport = async (jobId: string) => {
    setBusy(true);
    setError(null);
    try {
      const page = await client.getScanJobReport(jobId, 50, null);
      setReport(jobId, page);
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  };

  // Continuation: fetch the page after the cached page's nextCursor and
  // append its items (deduplicated by opaque id) to the cached report.
  const onLoadMore = async (jobId: string) => {
    const current = reportsRef.current[jobId];
    if (!current?.nextCursor) return;
    setBusy(true);
    setError(null);
    try {
      const page = await client.getScanJobReport(jobId, 50, current.nextCursor);
      const existing = reportsRef.current[jobId];
      const known = new Set((existing?.items ?? []).map((item) => item.itemId));
      setReport(jobId, {
        ...page,
        items: [
          ...(existing?.items ?? []),
          ...page.items.filter((item) => !known.has(item.itemId)),
        ],
      });
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-label="Agent scan jobs" className="agent-scan-jobs">
      <h3>Agent scan jobs</h3>
      <p>
        Profile scans started by paired hosts run as durable background jobs. You can watch their
        progress, read their report summaries, and cancel a running job.
      </p>
      <JobsErrorNotice error={error} />
      <button type="button" disabled={busy} onClick={() => void reload()}>
        Reload jobs
      </button>
      <JobList
        jobs={jobs}
        busy={busy}
        reports={reports}
        onCancel={(jobId) => void onCancel(jobId)}
        onViewReport={(jobId) => void onViewReport(jobId)}
        onLoadMore={(jobId) => void onLoadMore(jobId)}
      />
    </section>
  );
}

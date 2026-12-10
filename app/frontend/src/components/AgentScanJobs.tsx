import { useCallback, useEffect, useRef, useState } from 'react';
import { formatContractError, type ScanJob, type ScanReportPage, type SweeperClient } from '../api/client';
import { formatBytes } from '../utils/format';

function isActive(job: ScanJob): boolean {
  return job.status === 'Queued' || job.status === 'Running';
}

function JobReport(props: { page: ScanReportPage }) {
  const { page } = props;
  if (page.items.length === 0) {
    return <p>No report items yet.</p>;
  }
  return (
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
  );
}

function JobEntry(props: {
  job: ScanJob;
  busy: boolean;
  report: ScanReportPage | undefined;
  onCancel: (jobId: string) => void;
  onViewReport: (jobId: string) => void;
}) {
  const { job, busy, report, onCancel, onViewReport } = props;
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
      {report ? <JobReport page={report} /> : null}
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
}) {
  const { jobs, busy, reports, onCancel, onViewReport } = props;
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

  const reload = useCallback(async () => {
    if (typeof client.listScanJobs !== 'function') return;
    reloadGeneration.current += 1;
    const generation = reloadGeneration.current;
    try {
      const result = await client.listScanJobs();
      if (generation !== reloadGeneration.current) return;
      setJobs(result);
      setError(null);
    } catch (e) {
      if (generation !== reloadGeneration.current) return;
      setError(formatContractError(e));
    }
  }, [client]);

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
      setReports((current) => ({ ...current, [jobId]: page }));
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
      />
    </section>
  );
}

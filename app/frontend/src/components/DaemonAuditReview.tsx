import { useCallback, useEffect, useRef, useState } from 'react';
import {
  formatContractError,
  type AuditReviewEntry,
  type SweeperClient,
} from '../api/client';

// Local audit review (#201): sanitized outcome/decision entries from the
// job and pairing stores, newest first, with the explicit user clear
// action. Entries arrive already minimized from the bridge — this
// surface renders labels and handles only, never secrets or paths.
// Older client stubs without the audit methods render the empty state.

function entryDetail(entry: AuditReviewEntry): string {
  const parts = [entry.event, `(${entry.source})`];
  if (entry.jobId) parts.push(entry.jobId);
  if (entry.pairingId) parts.push(entry.pairingId);
  if (entry.itemId) parts.push(entry.itemId);
  if (entry.outcome) parts.push(entry.outcome);
  return parts.join(' ');
}

function AuditEntries(props: { entries: AuditReviewEntry[]; stale: boolean }) {
  const { entries, stale } = props;
  if (stale) {
    return <p>Audit history unavailable — reload to refresh.</p>;
  }
  if (entries.length === 0) return <p>No audit history yet.</p>;
  return (
    <ul aria-label="Local audit history entries">
      {entries.map((entry, index) => (
        <li key={`${entry.tsUnixSecs}-${entry.source}-${entry.event}-${index}`}>
          <span>{entryDetail(entry)}</span> <span>{entry.tsUnixSecs}</span>
        </li>
      ))}
    </ul>
  );
}

function ClearAuditControl(props: {
  busy: boolean;
  confirming: boolean;
  onAsk: () => void;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const { busy, confirming, onAsk, onCancel, onConfirm } = props;
  if (!confirming) {
    return (
      <button type="button" disabled={busy} onClick={onAsk} aria-label="Clear local audit history">
        Clear audit history
      </button>
    );
  }
  return (
    <span role="alert">
      {'Clear all local audit history? This cannot be undone. '}
      <button type="button" disabled={busy} onClick={onConfirm} aria-label="Confirm clear audit history">
        Confirm clear
      </button>{' '}
      <button type="button" disabled={busy} onClick={onCancel}>
        Cancel
      </button>
    </span>
  );
}

export function DaemonAuditReview(props: { client: SweeperClient }) {
  const { client } = props;
  const [entries, setEntries] = useState<AuditReviewEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  // True when the displayed snapshot may no longer match the store
  // (a clear succeeded or partially succeeded but no reload has
  // replaced the rows since). Stale rows are never presented as current.
  const [stale, setStale] = useState(false);
  const latestReload = useRef(0);

  const reload = useCallback(async () => {
    if (typeof client.listAuditHistory !== 'function') return;
    const requestId = ++latestReload.current;
    try {
      const next = await client.listAuditHistory();
      // A response from a request started before a clear (or before a
      // newer reload) must not overwrite the newer snapshot.
      if (requestId !== latestReload.current) return;
      setEntries(next);
      setStale(false);
      setError(null);
    } catch (e) {
      if (requestId !== latestReload.current) return;
      setError(formatContractError(e));
    }
  }, [client]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const onClear = async () => {
    if (typeof client.clearAuditHistory !== 'function') return;
    setBusy(true);
    setError(null);
    try {
      const result = await client.clearAuditHistory();
      // The clear committed: drop the displayed snapshot now so a
      // failed follow-up reload can never leave deleted rows on screen
      // beneath the success notice.
      setEntries([]);
      setStale(true);
      setConfirming(false);
      setNotice(
        `Cleared ${result.clearedJobEvents} job and ${result.clearedPairingEvents} pairing audit entries.`,
      );
      await reload();
    } catch (e) {
      // The backend commits the job-store clear before the pairing
      // clear, so a clear error may still mean entries are gone:
      // invalidate the snapshot until a reload succeeds.
      setEntries([]);
      setStale(true);
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-label="Local audit history" className="agent-scan-jobs">
      <h3>Local audit history</h3>
      <p>
        Outcomes and decisions recorded locally for agent scan jobs and pairings. Entries show
        event names and handles only — never credentials. Older entries expire automatically
        under the retention setting; clearing here removes local audit history only.
      </p>
      {error ? (
        <div role="alert" className="notice error">
          {error}{' '}
          <button type="button" aria-label="Dismiss error" onClick={() => setError(null)}>
            Dismiss
          </button>
        </div>
      ) : null}
      {notice ? (
        <div role="status" className="notice">
          {notice}{' '}
          <button type="button" aria-label="Dismiss notice" onClick={() => setNotice(null)}>
            Dismiss
          </button>
        </div>
      ) : null}
      <button type="button" disabled={busy} onClick={() => void reload()}>
        Reload audit history
      </button>{' '}
      <ClearAuditControl
        busy={busy}
        confirming={confirming}
        onAsk={() => setConfirming(true)}
        onCancel={() => setConfirming(false)}
        onConfirm={() => void onClear()}
      />
      <AuditEntries entries={entries} stale={stale} />
    </section>
  );
}

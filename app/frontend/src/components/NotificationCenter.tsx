import { useCallback, useEffect, useState } from 'react';
import { formatContractError, type PendingNotification, type SweeperClient } from '../api/client';

// Short display form of a bound HEAD oid (#216): the first 12 hex
// chars, unambiguous in practice and carrying the full oid in the
// title for exact inspection.
function shortHeadOid(headOid: string): string {
  return headOid.slice(0, 12);
}

// Whether a pending item carries any snapshotted worktree evidence
// (repository, worktree, branch, or bound HEAD).
function hasWorktreeDetail(pending: PendingNotification): boolean {
  return (
    pending.repositoryPath !== null ||
    pending.worktreePath !== null ||
    pending.branch !== null ||
    pending.headOid != null
  );
}

function RepositoryDetail(props: { repositoryPath: string | null }) {
  const { repositoryPath } = props;
  return repositoryPath ? <span>Repository: {repositoryPath}</span> : null;
}

function WorktreePathDetail(props: { worktreePath: string | null }) {
  const { worktreePath } = props;
  return worktreePath ? <span>Worktree: {worktreePath}</span> : null;
}

function BranchDetail(props: { branch: string | null }) {
  const { branch } = props;
  return branch ? <span>Branch: {branch}</span> : null;
}

function HeadDetail(props: { headOid: string | null }) {
  const { headOid } = props;
  return headOid ? <span title={headOid}>Head: {shortHeadOid(headOid)}</span> : null;
}

function ReasonCodesDetail(props: { reasonCodes: string[] }) {
  const { reasonCodes } = props;
  return reasonCodes.length > 0 ? <span>Reasons: {reasonCodes.join(', ')}</span> : null;
}

// Worktree evidence for a pending decision (#198): repository,
// worktree, branch, bound HEAD, and the determining reason codes
// snapshotted at creation. Ordinary items carry none of this and
// render nothing.
function WorktreeDetail(props: { pending: PendingNotification }) {
  const { pending } = props;
  if (!hasWorktreeDetail(pending) && pending.reasonCodes.length === 0) return null;
  return (
    <>
      <RepositoryDetail repositoryPath={pending.repositoryPath} />{' '}
      <WorktreePathDetail worktreePath={pending.worktreePath} />{' '}
      <BranchDetail branch={pending.branch} /> <HeadDetail headOid={pending.headOid} />{' '}
      <ReasonCodesDetail reasonCodes={pending.reasonCodes} />{' '}
    </>
  );
}

function PendingRow(props: {
  pending: PendingNotification;
  busy: boolean;
  onResolve: (notificationId: string, approve: boolean) => void;
}) {
  const { pending, busy, onResolve } = props;
  return (
    <li>
      <span>{pending.principalName}</span> <span>{pending.label || pending.category}</span>{' '}
      <span>{pending.category}</span> <span>{pending.risk}</span> <span>{pending.itemId}</span>{' '}
      <span data-status={pending.status}>{pending.status}</span> <WorktreeDetail pending={pending} />{' '}
      {pending.status === 'pending' ? (
        <>
          <button
            type="button"
            disabled={busy}
            aria-label={`Approve locally (${pending.itemId})`}
            onClick={() => onResolve(pending.notificationId, true)}
          >
            Approve locally
          </button>{' '}
          <button
            type="button"
            disabled={busy}
            aria-label={`Reject (${pending.itemId})`}
            onClick={() => onResolve(pending.notificationId, false)}
          >
            Reject
          </button>
        </>
      ) : null}
    </li>
  );
}

// Notification center for sensitive approvals (#194): items an agent
// approved but the trust policy does not deem sufficient wait here for the
// local user. Pending items are never deleted by timeout — nothing leaves
// this list, and nothing is removed, without your explicit decision (and
// execution still revalidates everything at removal time).
export function NotificationCenter(props: { client: SweeperClient }) {
  const { client } = props;
  const [pending, setPending] = useState<PendingNotification[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const reload = useCallback(async () => {
    if (typeof client.listPendingNotifications !== 'function') return;
    try {
      setPending(await client.listPendingNotifications());
      setError(null);
    } catch (e) {
      setError(formatContractError(e));
    }
  }, [client]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const onResolve = async (notificationId: string, approve: boolean) => {
    setBusy(true);
    setError(null);
    try {
      await client.resolvePendingNotification(notificationId, approve);
      await reload();
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  };

  const awaiting = pending.filter((item) => item.status === 'pending');

  return (
    <section aria-label="Notification center" className="notification-center">
      <h3>Notification center</h3>
      <p>
        Sensitive items an agent approved wait here for your decision. Pending items are never
        deleted by timeout: if you do nothing, nothing is removed. Sensitive worktrees show
        their repository, worktree, branch, bound HEAD, and reason codes so you can see why
        confirmation is needed — approval binds to that exact HEAD. Approving here makes the item eligible for execution, which still revalidates
        scope, classification, filesystem identity, protected paths, link points, cloud
        placeholders, and minimum age before any removal (worktree items are exempt from
        minimum-age checks: their just-in-time Git revalidation is the eligibility evidence).
      </p>
      {error ? (
        <div role="alert" className="notice error">
          {error}
        </div>
      ) : null}
      <button type="button" disabled={busy} onClick={() => void reload()}>
        Reload notifications
      </button>
      {awaiting.length === 0 ? (
        <p>No pending items.</p>
      ) : (
        <ul aria-label="Pending notifications">
          {awaiting.map((item) => (
            <PendingRow
              key={item.notificationId}
              pending={item}
              busy={busy}
              onResolve={(notificationId, approve) => void onResolve(notificationId, approve)}
            />
          ))}
        </ul>
      )}
      {pending.length > awaiting.length ? (
        <ul aria-label="Resolved notifications">
          {pending
            .filter((item) => item.status !== 'pending')
            .map((item) => (
              <li key={item.notificationId}>
                <span>{item.principalName}</span> <span>{item.category}</span>{' '}
                <span data-status={item.status}>{item.status}</span>
              </li>
            ))}
        </ul>
      ) : null}
    </section>
  );
}

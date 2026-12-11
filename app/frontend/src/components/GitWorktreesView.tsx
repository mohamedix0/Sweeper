import { useCallback, useEffect, useState } from 'react';
import {
  formatContractError,
  type Settings,
  type SweeperClient,
  type WorktreeDiscovery,
  type WorktreeRecord,
} from '../api/client';
import { formatBytes } from '../utils/format';

// Read-only Git worktree discovery (#196): configured roots are managed
// here (validated, then persisted through settings), and discovery lists
// repository / worktree / branch / classification / reason codes / size.
// Nothing in this view deletes anything.

function classificationLabel(classification: WorktreeRecord['classification']): string {
  switch (classification) {
    case 'main':
      return 'Main';
    case 'safeMerged':
      return 'Safe Merged';
    case 'likelyMerged':
      return 'Likely Merged';
    case 'dirty':
      return 'Dirty';
    case 'locked':
      return 'Locked';
    case 'prunable':
      return 'Prunable';
    case 'bare':
      return 'Bare';
    case 'submoduleNested':
      return 'Submodule Nested';
    case 'broken':
      return 'Broken';
    case 'uncertain':
      return 'Uncertain';
  }
}

function WorktreeRow(props: { record: WorktreeRecord }) {
  const record = props.record;
  return (
    <tr>
      <td>{record.repositoryPath}</td>
      <td>{record.worktreePath}</td>
      <td>{record.branch ?? '—'}</td>
      <td>{classificationLabel(record.classification)}</td>
      <td>{record.reasonCodes.join(', ')}</td>
      <td>{formatBytes({ bytes: record.sizeBytes })}</td>
      <td>{formatBytes({ bytes: record.prunableResidueBytes })}</td>
    </tr>
  );
}

export function GitWorktreesView(props: { client: SweeperClient }) {
  const { client } = props;
  const [settings, setSettings] = useState<Settings | null>(null);
  const [newRoot, setNewRoot] = useState('');
  const [rootError, setRootError] = useState<string | null>(null);
  const [discovery, setDiscovery] = useState<WorktreeDiscovery | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const roots = settings?.gitWorktreeRoots ?? [];

  const reloadSettings = useCallback(async () => {
    try {
      setSettings(await client.getSettings());
    } catch (e) {
      setError(formatContractError(e));
    }
  }, [client]);

  useEffect(() => {
    void reloadSettings();
  }, [reloadSettings]);

  const persistRoots = useCallback(
    async (nextRoots: string[]) => {
      if (!settings) return;
      const updated = await client.updateSettings({ ...settings, gitWorktreeRoots: nextRoots });
      setSettings(updated);
    },
    [client, settings],
  );

  const addRoot = useCallback(async () => {
    const candidate = newRoot.trim();
    if (!candidate) return;
    setBusy(true);
    setRootError(null);
    try {
      const verdict = await client.validateWorktreeRoot(candidate);
      if (!verdict.allowed) {
        setRootError(verdict.reason);
        return;
      }
      if (roots.some((r) => r.toLowerCase() === verdict.path.toLowerCase())) {
        setRootError('Root already configured.');
        return;
      }
      await persistRoots([...roots, verdict.path]);
      setNewRoot('');
    } catch (e) {
      setRootError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  }, [client, newRoot, persistRoots, roots]);

  const removeRoot = useCallback(
    async (root: string) => {
      setBusy(true);
      setRootError(null);
      try {
        await persistRoots(roots.filter((r) => r !== root));
      } catch (e) {
        setRootError(formatContractError(e));
      } finally {
        setBusy(false);
      }
    },
    [persistRoots, roots],
  );

  const discover = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      setDiscovery(await client.discoverGitWorktrees());
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  }, [client]);

  return (
    <section aria-label="Git worktrees">
      <h2>Git Worktrees</h2>
      <p>
        Read-only discovery of Git repositories and linked worktrees under the configured roots.
        Sizes exclude the shared Git object store; prunable residue is reported separately.
      </p>

      <h3>Worktree roots</h3>
      {roots.length === 0 ? <p>No worktree roots configured.</p> : null}
      <ul>
        {roots.map((root) => (
          <li key={root}>
            <span>{root}</span>{' '}
            <button
              type="button"
              aria-label={`Remove root ${root}`}
              disabled={busy}
              onClick={() => void removeRoot(root)}
            >
              Remove
            </button>
          </li>
        ))}
      </ul>

      <label htmlFor="git-worktree-root-input">New worktree root</label>{' '}
      <input
        id="git-worktree-root-input"
        value={newRoot}
        onChange={(e) => setNewRoot(e.target.value)}
        placeholder="D:\dev\repos"
      />{' '}
      <button type="button" disabled={busy || !newRoot.trim()} onClick={() => void addRoot()}>
        Add root
      </button>
      {rootError ? <p role="alert">{rootError}</p> : null}

      <h3>Discovered worktrees</h3>
      <button type="button" disabled={busy} onClick={() => void discover()}>
        Discover worktrees
      </button>
      {error ? <p role="alert">{error}</p> : null}
      {discovery && discovery.warnings.length > 0 ? (
        <p>Warnings: {discovery.warnings.join(', ')}</p>
      ) : null}
      {discovery ? (
        discovery.worktrees.length === 0 ? (
          <p>No worktrees found under the configured roots.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Repository</th>
                <th>Worktree</th>
                <th>Branch</th>
                <th>Classification</th>
                <th>Reason codes</th>
                <th>Size</th>
                <th>Prunable residue</th>
              </tr>
            </thead>
            <tbody>
              {discovery.worktrees.map((record) => (
                <WorktreeRow key={`${record.repositoryPath}|${record.worktreePath}`} record={record} />
              ))}
            </tbody>
          </table>
        )
      ) : null}
    </section>
  );
}

import { useCallback, useEffect, useMemo, useState } from 'react';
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

const CLASSIFICATION_LABELS: Record<WorktreeRecord['classification'], string> = {
  main: 'Main',
  safeMerged: 'Safe Merged',
  likelyMerged: 'Likely Merged',
  dirty: 'Dirty',
  locked: 'Locked',
  prunable: 'Prunable',
  bare: 'Bare',
  submoduleNested: 'Submodule Nested',
  broken: 'Broken',
  uncertain: 'Uncertain',
};

function classificationLabel(classification: WorktreeRecord['classification']): string {
  return CLASSIFICATION_LABELS[classification];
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

type AddRootOutcome = { ok: true; path: string } | { ok: false; error: string };

async function resolveNewRoot(
  client: SweeperClient,
  candidate: string,
  roots: string[],
): Promise<AddRootOutcome> {
  const verdict = await client.validateWorktreeRoot(candidate);
  if (!verdict.allowed) return { ok: false, error: verdict.reason };
  if (roots.some((r) => r.toLowerCase() === verdict.path.toLowerCase())) {
    return { ok: false, error: 'Root already configured.' };
  }
  return { ok: true, path: verdict.path };
}

function useSettingsReload(
  client: SweeperClient,
  setSettings: (settings: Settings) => void,
  setError: (message: string) => void,
) {
  const reloadSettings = useCallback(async () => {
    try {
      setSettings(await client.getSettings());
    } catch (e) {
      setError(formatContractError(e));
    }
  }, [client, setSettings, setError]);

  useEffect(() => {
    void reloadSettings();
  }, [reloadSettings]);
}

function useGitWorktrees(client: SweeperClient) {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [newRoot, setNewRoot] = useState('');
  const [rootError, setRootError] = useState<string | null>(null);
  const [discovery, setDiscovery] = useState<WorktreeDiscovery | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const roots = useMemo(() => settings?.gitWorktreeRoots ?? [], [settings]);

  useSettingsReload(client, setSettings, setError);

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
      const outcome = await resolveNewRoot(client, candidate, roots);
      if (!outcome.ok) {
        setRootError(outcome.error);
        return;
      }
      await persistRoots([...roots, outcome.path]);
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

  return { roots, newRoot, setNewRoot, rootError, discovery, error, busy, addRoot, removeRoot, discover };
}

function RootsSection(props: { roots: string[]; busy: boolean; onRemove: (root: string) => void }) {
  return (
    <>
      <h3>Worktree roots</h3>
      {props.roots.length === 0 ? <p>No worktree roots configured.</p> : null}
      <ul>
        {props.roots.map((root) => (
          <li key={root}>
            <span>{root}</span>{' '}
            <button
              type="button"
              aria-label={`Remove root ${root}`}
              disabled={props.busy}
              onClick={() => void props.onRemove(root)}
            >
              Remove
            </button>
          </li>
        ))}
      </ul>
    </>
  );
}

function RootForm(props: {
  newRoot: string;
  busy: boolean;
  rootError: string | null;
  onNewRootChange: (value: string) => void;
  onAdd: () => void;
}) {
  return (
    <>
      <label htmlFor="git-worktree-root-input">New worktree root</label>{' '}
      <input
        id="git-worktree-root-input"
        value={props.newRoot}
        onChange={(e) => props.onNewRootChange(e.target.value)}
        placeholder="D:\sandbox\example"
      />{' '}
      <button type="button" disabled={props.busy || !props.newRoot.trim()} onClick={() => void props.onAdd()}>
        Add root
      </button>
      {props.rootError ? <p role="alert">{props.rootError}</p> : null}
    </>
  );
}

function WorktreesTable(props: { worktrees: WorktreeRecord[] }) {
  return (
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
        {props.worktrees.map((record) => (
          <WorktreeRow key={`${record.repositoryPath}|${record.worktreePath}`} record={record} />
        ))}
      </tbody>
    </table>
  );
}

function DiscoveryResults(props: { discovery: WorktreeDiscovery | null }) {
  if (!props.discovery) return null;
  if (props.discovery.worktrees.length === 0) {
    return <p>No worktrees found under the configured roots.</p>;
  }
  return <WorktreesTable worktrees={props.discovery.worktrees} />;
}

function DiscoverySection(props: {
  busy: boolean;
  error: string | null;
  discovery: WorktreeDiscovery | null;
  onDiscover: () => void;
}) {
  const warnings = props.discovery?.warnings ?? [];
  return (
    <>
      <h3>Discovered worktrees</h3>
      <button type="button" disabled={props.busy} onClick={() => void props.onDiscover()}>
        Discover worktrees
      </button>
      {props.error ? <p role="alert">{props.error}</p> : null}
      {warnings.length > 0 ? <p>Warnings: {warnings.join(', ')}</p> : null}
      <DiscoveryResults discovery={props.discovery} />
    </>
  );
}

export function GitWorktreesView(props: { client: SweeperClient }) {
  const state = useGitWorktrees(props.client);
  return (
    <section aria-label="Git worktrees">
      <h2>Git Worktrees</h2>
      <p>
        Read-only discovery of Git repositories and linked worktrees under the configured roots.
        Sizes exclude the shared Git object store; prunable residue is reported separately.
      </p>
      <RootsSection roots={state.roots} busy={state.busy} onRemove={(root) => void state.removeRoot(root)} />
      <RootForm
        newRoot={state.newRoot}
        busy={state.busy}
        rootError={state.rootError}
        onNewRootChange={state.setNewRoot}
        onAdd={() => void state.addRoot()}
      />
      <DiscoverySection
        busy={state.busy}
        error={state.error}
        discovery={state.discovery}
        onDiscover={() => void state.discover()}
      />
    </section>
  );
}

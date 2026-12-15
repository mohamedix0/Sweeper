import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type SetStateAction,
} from 'react';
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

function sizeText(bytes: string, complete: boolean): string {
  const text = formatBytes({ bytes });
  return complete ? text : `${text} (partial)`;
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
      <td>{sizeText(record.sizeBytes, record.sizeComplete)}</td>
      <td>{sizeText(record.prunableResidueBytes, record.prunableResidueComplete)}</td>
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
  setError: Dispatch<SetStateAction<string | null>>,
) {
  // Generation guard: overlapping loads (initial load still pending
  // when Retry is clicked) must apply newest-first only — a stale
  // response arriving after a later load (and any root save through
  // it) is ignored instead of overwriting the saved settings.
  const generationRef = useRef(0);
  const reloadSettings = useCallback(async () => {
    generationRef.current += 1;
    const generation = generationRef.current;
    try {
      const loaded = await client.getSettings();
      if (generation !== generationRef.current) return;
      setSettings(loaded);
      // A successful load clears the load error it supersedes;
      // discovery runs keep clearing/setting their own failures.
      setError(null);
    } catch (e) {
      if (generation !== generationRef.current) return;
      setError(formatContractError(e));
    }
  }, [client, setSettings, setError]);

  useEffect(() => {
    void reloadSettings();
  }, [reloadSettings]);
  return reloadSettings;
}

function normalizedRoot(path: string): string {
  return path.replace(/[\\/]+$/, '').toLowerCase();
}

function rootsContain(roots: string[], path: string): boolean {
  return roots.some((r) => normalizedRoot(r) === normalizedRoot(path));
}

// Null when the saved settings retained `path`; otherwise the error to
// show (the settings layer's diagnostic when it carried one).
function retainedRootError(updated: Settings, path: string): string | null {
  if (rootsContain(updated.gitWorktreeRoots ?? [], path)) return null;
  const diagnostic = updated.warnings?.join('; ');
  return diagnostic || `Root was not retained in settings: ${path}`;
}

function usePersistRoots(props: {
  client: SweeperClient;
  settings: Settings | null;
  onSaved?: (settings: Settings) => void;
  setSettings: Dispatch<SetStateAction<Settings | null>>;
  setRootError: Dispatch<SetStateAction<string | null>>;
}) {
  const { client, settings, onSaved, setSettings, setRootError } = props;
  return useCallback(
    async (nextRoots: string[]): Promise<Settings | null> => {
      if (!settings) {
        setRootError('Settings have not loaded yet; retry loading them before saving roots.');
        return null;
      }
      // Reload at save time and merge only the roots into the latest
      // persisted snapshot: this view's load-time snapshot may predate a
      // Settings save that committed after navigation, and writing it
      // wholesale would silently revert those newer non-root values.
      const fresh = await client.getSettings();
      const updated = await client.updateSettings({ ...fresh, gitWorktreeRoots: nextRoots });
      setSettings(updated);
      // Publish upward (#13): App-held settings are the single source
      // the Settings view later saves from, so root edits must land
      // there too or the next Settings save would resurrect stale roots.
      onSaved?.(updated);
      return updated;
    },
    [client, onSaved, settings, setSettings, setRootError],
  );
}

function useAddRoot(props: {
  client: SweeperClient;
  newRoot: string;
  roots: string[];
  settings: Settings | null;
  persistRoots: (nextRoots: string[]) => Promise<Settings | null>;
  setBusy: Dispatch<SetStateAction<boolean>>;
  setRootError: Dispatch<SetStateAction<string | null>>;
  setNewRoot: Dispatch<SetStateAction<string>>;
}) {
  const { client, newRoot, roots, settings, persistRoots, setBusy, setRootError, setNewRoot } =
    props;
  return useCallback(async () => {
    const candidate = newRoot.trim();
    if (!candidate) return;
    if (!settings) {
      setRootError('Settings have not loaded yet; your draft is kept — retry loading settings.');
      return;
    }
    setBusy(true);
    setRootError(null);
    try {
      const outcome = await resolveNewRoot(client, candidate, roots);
      if (!outcome.ok) {
        setRootError(outcome.error);
        return;
      }
      const updated = await persistRoots([...roots, outcome.path]);
      if (!updated) return;
      // The settings layer re-validates on save (#15): if the root was
      // dropped between validation and persistence, keep the draft and
      // surface the returned diagnostic instead of clearing silently.
      const retainedError = retainedRootError(updated, outcome.path);
      if (retainedError) {
        setRootError(retainedError);
        return;
      }
      // Clear only when the draft is still the submitted value; a draft
      // typed while validation/persistence was pending must survive.
      setNewRoot((current) => (current === newRoot || current === candidate ? '' : current));
    } catch (e) {
      setRootError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  }, [client, newRoot, persistRoots, roots, settings, setBusy, setRootError, setNewRoot]);
}

function useRemoveRoot(props: {
  persistRoots: (nextRoots: string[]) => Promise<Settings | null>;
  roots: string[];
  setBusy: Dispatch<SetStateAction<boolean>>;
  setRootError: Dispatch<SetStateAction<string | null>>;
}) {
  const { persistRoots, roots, setBusy, setRootError } = props;
  return useCallback(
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
    [persistRoots, roots, setBusy, setRootError],
  );
}

function useDiscoverWorktrees(props: {
  client: SweeperClient;
  setBusy: Dispatch<SetStateAction<boolean>>;
  setError: Dispatch<SetStateAction<string | null>>;
  setDiscovery: Dispatch<SetStateAction<WorktreeDiscovery | null>>;
}) {
  const { client, setBusy, setError, setDiscovery } = props;
  return useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      setDiscovery(await client.discoverGitWorktrees());
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  }, [client, setBusy, setError, setDiscovery]);
}

function useGitWorktrees(client: SweeperClient, onSaved?: (settings: Settings) => void) {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [newRoot, setNewRoot] = useState('');
  const [rootError, setRootError] = useState<string | null>(null);
  const [discovery, setDiscovery] = useState<WorktreeDiscovery | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const roots = useMemo(() => settings?.gitWorktreeRoots ?? [], [settings]);
  const settingsLoaded = settings !== null;

  const retrySettings = useSettingsReload(client, setSettings, setError);

  const persistRoots = usePersistRoots({ client, settings, onSaved, setSettings, setRootError });
  const addRoot = useAddRoot({
    client,
    newRoot,
    roots,
    settings,
    persistRoots,
    setBusy,
    setRootError,
    setNewRoot,
  });
  const removeRoot = useRemoveRoot({ persistRoots, roots, setBusy, setRootError });
  const discover = useDiscoverWorktrees({ client, setBusy, setError, setDiscovery });

  return {
    roots,
    settingsLoaded,
    retrySettings,
    newRoot,
    setNewRoot,
    rootError,
    discovery,
    error,
    busy,
    addRoot,
    removeRoot,
    discover,
  };
}

function RootsSection(props: {
  roots: string[];
  busy: boolean;
  settingsLoaded: boolean;
  onRemove: (root: string) => void;
}) {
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
              disabled={props.busy || !props.settingsLoaded}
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
  settingsLoaded: boolean;
  rootError: string | null;
  onNewRootChange: (value: string) => void;
  onAdd: () => void;
  onRetrySettings: () => void;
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
      <button
        type="button"
        disabled={props.busy || !props.settingsLoaded || !props.newRoot.trim()}
        onClick={() => void props.onAdd()}
      >
        Add root
      </button>
      {!props.settingsLoaded ? (
        <button type="button" disabled={props.busy} onClick={() => void props.onRetrySettings()}>
          Retry loading settings
        </button>
      ) : null}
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

export function GitWorktreesView(props: {
  client: SweeperClient;
  onSaved?: (settings: Settings) => void;
}) {
  const state = useGitWorktrees(props.client, props.onSaved);
  return (
    <section aria-label="Git worktrees">
      <h2>Git Worktrees</h2>
      <p>
        Read-only discovery of Git repositories and linked worktrees under the configured roots.
        Sizes exclude the shared Git object store; prunable residue is reported separately.
        Sizes marked partial were capped or unreadable during measurement.
        Warnings such as discovery_truncated or discovery_incomplete mean the listed results
        may be incomplete.
      </p>
      <RootsSection
        roots={state.roots}
        busy={state.busy}
        settingsLoaded={state.settingsLoaded}
        onRemove={(root) => void state.removeRoot(root)}
      />
      <RootForm
        newRoot={state.newRoot}
        busy={state.busy}
        settingsLoaded={state.settingsLoaded}
        rootError={state.rootError}
        onNewRootChange={state.setNewRoot}
        onAdd={() => void state.addRoot()}
        onRetrySettings={() => void state.retrySettings()}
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

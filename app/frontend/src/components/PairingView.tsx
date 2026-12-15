import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type Dispatch,
  type FormEvent,
  type SetStateAction,
} from 'react';
import { formatContractError, type AgentSettings, type CreatePairingResult, type Pairing, type SweeperClient } from '../api/client';
import { AgentScanJobs } from './AgentScanJobs';
import { DaemonAuditReview } from './DaemonAuditReview';
import { NotificationCenter } from './NotificationCenter';
import { TrustPolicyMatrix } from './TrustPolicyMatrix';

// Mirrors the backend cap (pairing.rs MAX_PAIRING_NAME_CHARS): the name is
// trimmed, then counted in Unicode code points — not UTF-16 code units — so
// supplementary characters (e.g. emoji) are not short-changed. The backend
// check remains the final authority.
const MAX_PAIRING_NAME_CODE_POINTS = 128;

function parseGrants(text: string): string[] {
  return text
    .split(',')
    .map((label) => label.trim())
    .filter((label) => label.length > 0);
}

/**
 * Directory lists are newline-separated — never comma-joined: a real
 * directory name may contain a comma (e.g. `C:\Temp\Cache,Old`), and
 * Windows directory names cannot contain newlines, so this format
 * round-trips every storable path exactly.
 */
function parseDirectoryList(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((root) => root.trim())
    .filter((root) => root.length > 0);
}

function formatDirectoryList(roots: string[]): string {
  return roots.join('\n');
}

function grantsSummary(pairing: Pairing): string {
  const roots = pairing.grantedRoots ?? [];
  const projects = pairing.grantedProjects ?? [];
  if (roots.length === 0 && projects.length === 0) return 'unrestricted by label';
  return `roots: ${roots.join(', ') || 'all'}; projects: ${projects.join(', ') || 'all'}`;
}

const STATUS_LABELS: Record<Pairing['status'], string> = {
  PendingRedeem: 'PendingRedeem',
  Redeemed: 'Redeemed',
  Revoked: 'Revoked',
  Expired: 'Expired',
};

function statusLabel(status: Pairing['status']): string {
  return STATUS_LABELS[status];
}

/** Whether a trimmed pairing name exceeds the backend code-point cap. */
function isNameTooLong(trimmedName: string): boolean {
  return Array.from(trimmedName).length > MAX_PAIRING_NAME_CODE_POINTS;
}

/** Clear the displayed one-time code only when it is the pairing's own. */
function clearCreatedIfMatches(
  current: CreatePairingResult | null,
  pairingId: string,
): CreatePairingResult | null {
  return current && current.pairingId === pairingId ? null : current;
}

/** One labeled grant-text input of the per-pairing grant editor.
 * `multiline` renders a textarea (the lossless directory-list
 * fields; single-line inputs strip newlines from their value). */
function GrantTextField(props: {
  id: string;
  label: string;
  value: string;
  disabled: boolean;
  placeholder: string;
  multiline?: boolean;
  onChange: (value: string) => void;
}) {
  const { id, label, value, disabled, placeholder, multiline, onChange } = props;
  return (
    <>
      <label htmlFor={id}>{label}</label>{' '}
      {multiline ? (
        <textarea
          id={id}
          rows={3}
          value={value}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value)}
          placeholder={placeholder}
        />
      ) : (
        <input
          id={id}
          type="text"
          value={value}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value)}
          placeholder={placeholder}
        />
      )}
    </>
  );
}

/** Per-pairing grant editor (#195 round 2): inspect the stored label
 * grants, replace them, or explicitly clear both lists back to
 * unrestricted-by-label. The backend normalizes on write.
 *
 * Round 3: a save (and its reload) disables the editor while pending
 * (`finally`-released), so an earlier Clear can never land after and
 * undo a later successful restriction. */
function PairingGrantEditor(props: {
  pairing: Pairing;
  client: SweeperClient;
  disabled: boolean;
  onSaved: () => Promise<void>;
}) {
  const { pairing, client, disabled, onSaved } = props;
  const [rootsText, setRootsText] = useState((pairing.grantedRoots ?? []).join(', '));
  const [projectsText, setProjectsText] = useState((pairing.grantedProjects ?? []).join(', '));
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const editorDisabled = disabled || saving;

  const save = async (clear: boolean) => {
    setSaving(true);
    setError(null);
    try {
      await client.setPairingGrants(
        pairing.pairingId,
        clear ? [] : parseGrants(rootsText),
        clear ? [] : parseGrants(projectsText),
      );
      if (clear) {
        setRootsText('');
        setProjectsText('');
      }
      await onSaved();
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <span className="pairing-grants">
      {' '}
      <span>Grants: {grantsSummary(pairing)}</span>{' '}
      <GrantTextField
        id={`grants-roots-${pairing.pairingId}`}
        label="Granted roots"
        value={rootsText}
        disabled={editorDisabled}
        placeholder="e.g. full, user-temp"
        onChange={setRootsText}
      />{' '}
      <GrantTextField
        id={`grants-projects-${pairing.pairingId}`}
        label="Granted projects"
        value={projectsText}
        disabled={editorDisabled}
        placeholder="e.g. proj-x"
        onChange={setProjectsText}
      />{' '}
      <button
        type="button"
        disabled={editorDisabled}
        onClick={() => void save(false)}
        aria-label={`Set grants for ${pairing.name}`}
      >
        Set grants
      </button>{' '}
      <button
        type="button"
        disabled={editorDisabled}
        onClick={() => void save(true)}
        aria-label={`Clear grants for ${pairing.name}`}
      >
        Clear grants
      </button>
      {error ? (
        <span role="alert" className="notice error">
          {error}
        </span>
      ) : null}
    </span>
  );
}

/** Per-pairing agent-settings editor (#199): inspect the stored
 * consented envelopes + schedule, consent root envelopes, and answer
 * the setup bundle (scheduling enabled?, interval-or-trigger?, and
 * what value?). Local GUI authority only — MCP callers can neither
 * consent envelopes nor configure schedule consent. The backend
 * validates every consented root as a real directory. */
function AgentSettingsEditor(props: {
  pairing: Pairing;
  client: SweeperClient;
  disabled: boolean;
  onSaved: () => Promise<void>;
}) {
  const { pairing, client, disabled, onSaved } = props;
  const [scanRootsText, setScanRootsText] = useState('');
  const [worktreeRootsText, setWorktreeRootsText] = useState('');
  const [schedulingEnabled, setSchedulingEnabled] = useState(false);
  const [mode, setMode] = useState<'interval' | 'trigger'>('interval');
  const [intervalText, setIntervalText] = useState('');
  const [triggerPathText, setTriggerPathText] = useState('');
  const [thresholdText, setThresholdText] = useState('');
  const [questions, setQuestions] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  // Edits stay disabled until the stored settings have loaded: saving
  // from the still-empty initial fields would silently replace stored
  // envelopes. Partial test clients without the settings surface keep
  // the legacy always-ready empty form.
  const [settingsState, setSettingsState] = useState<'pending' | 'ready' | 'failed'>(
    typeof client.getAgentSettings === 'function' ? 'pending' : 'ready',
  );
  const [loadAttempt, setLoadAttempt] = useState(0);
  const editorDisabled = disabled || saving || settingsState !== 'ready';

  const applyRoots = (settings: AgentSettings) => {
    setScanRootsText(formatDirectoryList(settings.consentedScanRoots));
    setWorktreeRootsText(formatDirectoryList(settings.consentedWorktreeRoots));
  };

  const applySchedule = (settings: AgentSettings) => {
    setSchedulingEnabled(settings.schedule.consent === 'enabled');
    if (settings.schedule.kind === 'trigger') {
      setMode('trigger');
      setTriggerPathText(settings.schedule.triggerPath ?? '');
      setThresholdText(settings.schedule.triggerThresholdBytes ?? '');
    } else {
      setMode('interval');
      setIntervalText(settings.schedule.intervalSecs ?? '');
    }
  };

  // Full apply is for the initial load only. Saves apply just their
  // own section, so an unsaved draft in the other section survives.
  const applySettings = (settings: AgentSettings) => {
    applyRoots(settings);
    applySchedule(settings);
  };

  useEffect(() => {
    // Partial test clients may omit the agent-settings surface; the
    // editor then simply renders its (empty) form without loading.
    if (typeof client.getAgentSettings !== 'function') return;
    let cancelled = false;
    setSettingsState('pending');
    void (async () => {
      try {
        const settings = await client.getAgentSettings(pairing.pairingId);
        if (cancelled) return;
        applySettings(settings);
        setSettingsState('ready');
        if (typeof client.getAgentSetupBundle === 'function') {
          try {
            const bundle = await client.getAgentSetupBundle();
            if (!cancelled) setQuestions(bundle.questions.map((question) => question.prompt));
          } catch (e) {
            if (!cancelled) setError(formatContractError(e));
          }
        }
      } catch (e) {
        if (!cancelled) {
          // Keep edits disabled on failure; the retry control reloads.
          setSettingsState('failed');
          setError(formatContractError(e));
        }
      }
    })();
    return () => {
      cancelled = true;
    };
    // Load once per pairing row (and per retry); saves refresh fields.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pairing.pairingId, loadAttempt]);

  const saveRoots = async () => {
    setSaving(true);
    setError(null);
    try {
      const settings = await client.setConsentedAgentRoots(
        pairing.pairingId,
        parseDirectoryList(scanRootsText),
        parseDirectoryList(worktreeRootsText),
      );
      applyRoots(settings);
      await onSaved();
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setSaving(false);
    }
  };

  const saveSchedule = async () => {
    setSaving(true);
    setError(null);
    try {
      const settings = await client.configureAgentSchedule({
        pairingId: pairing.pairingId,
        schedulingEnabled,
        mode,
        intervalSecs: mode === 'interval' && intervalText.trim() !== '' ? intervalText.trim() : null,
        triggerPath: mode === 'trigger' && triggerPathText.trim() !== '' ? triggerPathText.trim() : null,
        triggerThresholdBytes: mode === 'trigger' && thresholdText.trim() !== '' ? thresholdText.trim() : null,
      });
      applySchedule(settings);
      await onSaved();
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <span className="agent-settings">
      {' '}
      <span>Agent settings</span>{' '}
      {settingsState === 'failed' ? (
        <>
          <button
            type="button"
            disabled={saving}
            onClick={() => {
              setError(null);
              setLoadAttempt((attempt) => attempt + 1);
            }}
            aria-label={`Retry loading agent settings for ${pairing.name}`}
          >
            Retry agent settings
          </button>{' '}
        </>
      ) : null}
      {questions.length > 0 ? (
        <ul aria-label="Agent setup questions">
          {questions.map((prompt) => (
            <li key={prompt}>{prompt}</li>
          ))}
        </ul>
      ) : null}
      <GrantTextField
        id={`agent-scan-roots-${pairing.pairingId}`}
        label="Consented scan roots"
        value={scanRootsText}
        disabled={editorDisabled}
        placeholder="one directory per line"
        multiline
        onChange={setScanRootsText}
      />{' '}
      <GrantTextField
        id={`agent-worktree-roots-${pairing.pairingId}`}
        label="Consented worktree roots"
        value={worktreeRootsText}
        disabled={editorDisabled}
        placeholder="one directory per line"
        multiline
        onChange={setWorktreeRootsText}
      />{' '}
      <button
        type="button"
        disabled={editorDisabled}
        onClick={() => void saveRoots()}
        aria-label={`Set consented roots for ${pairing.name}`}
      >
        Set consented roots
      </button>{' '}
      <label htmlFor={`agent-schedule-enabled-${pairing.pairingId}`}>Scheduling enabled</label>{' '}
      <input
        id={`agent-schedule-enabled-${pairing.pairingId}`}
        type="checkbox"
        checked={schedulingEnabled}
        disabled={editorDisabled}
        onChange={(event) => setSchedulingEnabled(event.target.checked)}
      />{' '}
      <label htmlFor={`agent-schedule-mode-${pairing.pairingId}`}>Schedule mode</label>{' '}
      <select
        id={`agent-schedule-mode-${pairing.pairingId}`}
        value={mode}
        disabled={editorDisabled}
        onChange={(event) => setMode(event.target.value === 'trigger' ? 'trigger' : 'interval')}
      >
        <option value="interval">interval</option>
        <option value="trigger">trigger</option>
      </select>{' '}
      {mode === 'interval' ? (
        <GrantTextField
          id={`agent-schedule-interval-${pairing.pairingId}`}
          label="Interval seconds"
          value={intervalText}
          disabled={editorDisabled}
          placeholder="604800"
          onChange={setIntervalText}
        />
      ) : (
        <>
          <GrantTextField
            id={`agent-trigger-path-${pairing.pairingId}`}
            label="Trigger path"
            value={triggerPathText}
            disabled={editorDisabled}
            placeholder="probe directory"
            onChange={setTriggerPathText}
          />{' '}
          <GrantTextField
            id={`agent-trigger-threshold-${pairing.pairingId}`}
            label="Trigger threshold bytes"
            value={thresholdText}
            disabled={editorDisabled}
            placeholder="0"
            onChange={setThresholdText}
          />
        </>
      )}{' '}
      <button
        type="button"
        disabled={editorDisabled}
        onClick={() => void saveSchedule()}
        aria-label={`Configure schedule for ${pairing.name}`}
      >
        Configure schedule
      </button>
      {error ? (
        <span role="alert" className="notice error">
          {error}
        </span>
      ) : null}
    </span>
  );
}

/** Pairing list load with stale-response suppression: a newer reload
 * that completes while an older one is in flight wins, and failures
 * surface through the shared view error state. */
function usePairingList(
  client: SweeperClient,
  setError: (message: string | null) => void,
): { pairings: Pairing[]; reload: () => Promise<void> } {
  const [pairings, setPairings] = useState<Pairing[]>([]);
  const reloadGeneration = useRef(0);

  const reload = useCallback(async () => {
    reloadGeneration.current += 1;
    const generation = reloadGeneration.current;
    try {
      const result = await client.listPairings();
      // A newer reload may have completed while this one was in flight; its
      // response is stale and must not replace newer pairing data.
      if (generation !== reloadGeneration.current) return;
      setPairings(result);
      setError(null);
    } catch (e) {
      if (generation !== reloadGeneration.current) return;
      setError(formatContractError(e));
    }
  }, [client, setError]);

  useEffect(() => {
    void reload();
  }, [reload]);

  return { pairings, reload };
}

/** The one-time code must not linger once the backend says its pairing
 * is no longer pending (redeemed, revoked, or expired). */
function useClearCreatedOnStatusChange(
  created: CreatePairingResult | null,
  pairings: Pairing[],
  setCreated: Dispatch<SetStateAction<CreatePairingResult | null>>,
) {
  useEffect(() => {
    if (!created) return;
    const match = pairings.find((p) => p.pairingId === created.pairingId);
    if (match && match.status !== 'PendingRedeem') {
      setCreated(null);
    }
  }, [created, pairings, setCreated]);
}

/** Clear the one-time code at its own expiry time (checked per second). */
function useCreatedCodeExpiry(
  created: CreatePairingResult | null,
  setCreated: Dispatch<SetStateAction<CreatePairingResult | null>>,
) {
  useEffect(() => {
    if (!created) return;
    const expiresMs = Number(created.expiresAtUnixSecs) * 1000;
    const createdId = created.pairingId;
    const clearIfExpired = () => {
      if (Date.now() >= expiresMs) {
        setCreated((current) => clearCreatedIfMatches(current, createdId));
      }
    };
    clearIfExpired();
    const timer = setInterval(clearIfExpired, 1000);
    return () => clearInterval(timer);
  }, [created, setCreated]);
}

type CopyOutcome = 'copied' | 'unavailable' | 'failed';

/** Write the one-time code to the clipboard, distinguishing an absent
 * clipboard API from a failed write so the caller can word its error. */
async function copyCodeToClipboard(code: string): Promise<CopyOutcome> {
  const clipboard = navigator.clipboard;
  if (!clipboard?.writeText) return 'unavailable';
  try {
    await clipboard.writeText(code);
    return 'copied';
  } catch {
    return 'failed';
  }
}

/** The create-pairing name form. */
function CreatePairingForm(props: {
  name: string;
  submitDisabled: boolean;
  onNameChange: (value: string) => void;
  onSubmit: () => void;
}) {
  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();
    props.onSubmit();
  };
  return (
    <form onSubmit={handleSubmit}>
      <label htmlFor="pairing-name">Pairing name</label>
      <input
        id="pairing-name"
        type="text"
        value={props.name}
        onChange={(event) => props.onNameChange(event.target.value)}
        placeholder="e.g. Coding agent host"
      />
      <button type="submit" disabled={props.submitDisabled}>
        Create pairing
      </button>
    </form>
  );
}

/** The shown-once one-time code notice with copy/dismiss actions. */
function CreatedCodeNotice(props: {
  created: CreatePairingResult;
  onCopy: () => void;
  onDismiss: () => void;
}) {
  const { created } = props;
  return (
    <div role="status" aria-label="Pairing code created" className="notice">
      One-time code for <strong>{created.name}</strong> (shown once — copy it into the host
      now; it expires soon): <code>{created.code}</code>{' '}
      <button type="button" onClick={props.onCopy}>
        Copy code
      </button>{' '}
      <button type="button" onClick={props.onDismiss}>
        Dismiss
      </button>
    </div>
  );
}

/** The shared view-level error alert (absent when there is no error). */
function ErrorNotice(props: { error: string | null }) {
  if (!props.error) return null;
  return (
    <div role="alert" className="notice error">
      {props.error}
    </div>
  );
}

/** One existing pairing row: identity, status, scopes, grants, revoke. */
function PairingListItem(props: {
  pairing: Pairing;
  busy: boolean;
  client: SweeperClient;
  onRefresh: () => Promise<void>;
  onRevoke: (pairingId: string) => void;
}) {
  const { pairing, busy, client, onRefresh, onRevoke } = props;
  const revoked = pairing.status === 'Revoked';
  return (
    <li>
      <span>{pairing.name}</span>{' '}
      <span data-status={pairing.status}>{statusLabel(pairing.status)}</span>{' '}
      <span>Scopes: {pairing.scopes.join(', ')}</span>{' '}
      {revoked ? null : (
        <PairingGrantEditor pairing={pairing} client={client} disabled={busy} onSaved={onRefresh} />
      )}{' '}
      {revoked ? null : (
        <AgentSettingsEditor pairing={pairing} client={client} disabled={busy} onSaved={onRefresh} />
      )}{' '}
      {revoked ? null : (
        <button
          type="button"
          disabled={busy}
          onClick={() => onRevoke(pairing.pairingId)}
          aria-label={`Revoke ${pairing.name}`}
        >
          Revoke
        </button>
      )}
    </li>
  );
}

/** The existing-pairings section: refresh plus the pairing list (or
 * the empty state). */
function PairingList(props: {
  pairings: Pairing[];
  busy: boolean;
  client: SweeperClient;
  onRefresh: () => Promise<void>;
  onRevoke: (pairingId: string) => void;
}) {
  const { pairings, busy, client, onRefresh, onRevoke } = props;
  return (
    <>
      <h3>Existing pairings</h3>
      <button type="button" disabled={busy} onClick={() => void onRefresh()}>
        Refresh pairings
      </button>
      {pairings.length === 0 ? (
        <p>No pairings yet.</p>
      ) : (
        <ul aria-label="Pairing list">
          {pairings.map((pairing) => (
            <PairingListItem
              key={pairing.pairingId}
              pairing={pairing}
              busy={busy}
              client={client}
              onRefresh={onRefresh}
              onRevoke={onRevoke}
            />
          ))}
        </ul>
      )}
    </>
  );
}

export function PairingView(props: { client: SweeperClient }) {
  const { client } = props;
  const [name, setName] = useState('');
  const [created, setCreated] = useState<CreatePairingResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const { pairings, reload } = usePairingList(client, setError);
  useClearCreatedOnStatusChange(created, pairings, setCreated);
  useCreatedCodeExpiry(created, setCreated);

  const onCopyCode = async () => {
    if (!created) return;
    const copiedId = created.pairingId;
    const outcome = await copyCodeToClipboard(created.code);
    if (outcome === 'unavailable') {
      setError('Clipboard is unavailable — copy the code manually.');
      return;
    }
    if (outcome === 'failed') {
      // Keep the one-time code on screen so the user can retry copying it
      // (or copy it manually) instead of having to create a new pairing.
      setError('Clipboard copy failed — copy the code manually.');
      return;
    }
    // Clear only the code that was copied: a newer pairing created while
    // the clipboard write was pending must keep its code visible.
    setCreated((current) => clearCreatedIfMatches(current, copiedId));
  };

  const onCreate = async () => {
    const trimmedName = name.trim();
    if (!trimmedName) return;
    if (isNameTooLong(trimmedName)) {
      setError('pairing name is too long');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await client.createPairing(name);
      setCreated(result);
      setName('');
      await reload();
    } catch (e) {
      // Retain any already-displayed one-time code: a failed later creation
      // does not invalidate the still-pending earlier pairing, whose code
      // listPairings can never return again.
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  };

  const onRevoke = async (pairingId: string) => {
    setBusy(true);
    setError(null);
    try {
      await client.revokePairing(pairingId);
      // Revocation succeeded: clear the matching one-time code at the
      // confirmed transition, even if the follow-up list request fails.
      setCreated((current) => clearCreatedIfMatches(current, pairingId));
      await reload();
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  };

  const trimmedName = name.trim();
  const nameTooLong = isNameTooLong(trimmedName);

  return (
    <section aria-label="Agent pairings" className="pairing-view">
      <h2>Agent Pairings</h2>
      <p>
        Pair an agent host with Sweeper. Create a named pairing, copy the one-time code into the
        host during its setup, and the host redeems it exactly once. Revoking a pairing takes
        effect immediately.
      </p>

      <CreatePairingForm
        name={name}
        submitDisabled={busy || trimmedName === '' || nameTooLong}
        onNameChange={setName}
        onSubmit={() => void onCreate()}
      />

      {created ? (
        <CreatedCodeNotice
          created={created}
          onCopy={() => void onCopyCode()}
          onDismiss={() => setCreated(null)}
        />
      ) : null}

      <ErrorNotice error={error} />

      <PairingList pairings={pairings} busy={busy} client={client} onRefresh={reload} onRevoke={(id) => void onRevoke(id)} />

      <AgentScanJobs client={client} />
      <DaemonAuditReview client={client} />
      <TrustPolicyMatrix client={client} />
      <NotificationCenter client={client} />
    </section>
  );
}

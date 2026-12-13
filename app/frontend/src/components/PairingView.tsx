import { useCallback, useEffect, useRef, useState } from 'react';
import { formatContractError, type CreatePairingResult, type Pairing, type SweeperClient } from '../api/client';
import { AgentScanJobs } from './AgentScanJobs';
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

function grantsSummary(pairing: Pairing): string {
  const roots = pairing.grantedRoots ?? [];
  const projects = pairing.grantedProjects ?? [];
  if (roots.length === 0 && projects.length === 0) return 'unrestricted by label';
  return `roots: ${roots.join(', ') || 'all'}; projects: ${projects.join(', ') || 'all'}`;
}

/** Per-pairing grant editor (#195 round 2): inspect the stored label
 * grants, replace them, or explicitly clear both lists back to
 * unrestricted-by-label. The backend normalizes on write. */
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

  const save = async (clear: boolean) => {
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
    }
  };

  return (
    <span className="pairing-grants">
      {' '}
      <span>Grants: {grantsSummary(pairing)}</span>{' '}
      <label htmlFor={`grants-roots-${pairing.pairingId}`}>Granted roots</label>{' '}
      <input
        id={`grants-roots-${pairing.pairingId}`}
        type="text"
        value={rootsText}
        disabled={disabled}
        onChange={(event) => setRootsText(event.target.value)}
        placeholder="e.g. full, user-temp"
      />{' '}
      <label htmlFor={`grants-projects-${pairing.pairingId}`}>Granted projects</label>{' '}
      <input
        id={`grants-projects-${pairing.pairingId}`}
        type="text"
        value={projectsText}
        disabled={disabled}
        onChange={(event) => setProjectsText(event.target.value)}
        placeholder="e.g. proj-x"
      />{' '}
      <button
        type="button"
        disabled={disabled}
        onClick={() => void save(false)}
        aria-label={`Set grants for ${pairing.name}`}
      >
        Set grants
      </button>{' '}
      <button
        type="button"
        disabled={disabled}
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

function statusLabel(status: Pairing['status']): string {
  switch (status) {
    case 'PendingRedeem':
      return 'PendingRedeem';
    case 'Redeemed':
      return 'Redeemed';
    case 'Revoked':
      return 'Revoked';
    case 'Expired':
      return 'Expired';
  }
}

export function PairingView(props: { client: SweeperClient }) {
  const { client } = props;
  const [pairings, setPairings] = useState<Pairing[]>([]);
  const [name, setName] = useState('');
  const [created, setCreated] = useState<CreatePairingResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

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
  }, [client]);

  useEffect(() => {
    void reload();
  }, [reload]);

  // The one-time code must not linger on screen: clear it the moment the
  // backend says this pairing is no longer pending (redeemed, revoked, or
  // expired), and at the code's own expiry time.
  useEffect(() => {
    if (!created) return;
    const match = pairings.find((p) => p.pairingId === created.pairingId);
    if (match && match.status !== 'PendingRedeem') {
      setCreated(null);
    }
  }, [created, pairings]);

  useEffect(() => {
    if (!created) return;
    const expiresMs = Number(created.expiresAtUnixSecs) * 1000;
    const createdId = created.pairingId;
    const clearIfExpired = () => {
      if (Date.now() >= expiresMs) {
        setCreated((current) => (current && current.pairingId === createdId ? null : current));
      }
    };
    clearIfExpired();
    const timer = setInterval(clearIfExpired, 1000);
    return () => clearInterval(timer);
  }, [created]);

  const onCopyCode = async () => {
    if (!created) return;
    const copiedId = created.pairingId;
    const copiedCode = created.code;
    const clipboard = navigator.clipboard;
    if (!clipboard?.writeText) {
      setError('Clipboard is unavailable — copy the code manually.');
      return;
    }
    try {
      await clipboard.writeText(copiedCode);
    } catch {
      // Keep the one-time code on screen so the user can retry copying it
      // (or copy it manually) instead of having to create a new pairing.
      setError('Clipboard copy failed — copy the code manually.');
      return;
    }
    // Clear only the code that was copied: a newer pairing created while
    // the clipboard write was pending must keep its code visible.
    setCreated((current) => (current && current.pairingId === copiedId ? null : current));
  };

  const onCreate = async () => {
    const trimmedName = name.trim();
    if (!trimmedName) return;
    if (Array.from(trimmedName).length > MAX_PAIRING_NAME_CODE_POINTS) {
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
      setCreated((current) => (current && current.pairingId === pairingId ? null : current));
      await reload();
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  };

  const trimmedName = name.trim();
  const nameTooLong = Array.from(trimmedName).length > MAX_PAIRING_NAME_CODE_POINTS;

  return (
    <section aria-label="Agent pairings" className="pairing-view">
      <h2>Agent Pairings</h2>
      <p>
        Pair an agent host with Sweeper. Create a named pairing, copy the one-time code into the
        host during its setup, and the host redeems it exactly once. Revoking a pairing takes
        effect immediately.
      </p>

      <form
        onSubmit={(event) => {
          event.preventDefault();
          void onCreate();
        }}
      >
        <label htmlFor="pairing-name">Pairing name</label>
        <input
          id="pairing-name"
          type="text"
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder="e.g. Coding agent host"
        />
        <button type="submit" disabled={busy || trimmedName === '' || nameTooLong}>
          Create pairing
        </button>
      </form>

      {created ? (
        <div role="status" aria-label="Pairing code created" className="notice">
          One-time code for <strong>{created.name}</strong> (shown once — copy it into the host
          now; it expires soon): <code>{created.code}</code>{' '}
          <button type="button" onClick={() => void onCopyCode()}>
            Copy code
          </button>{' '}
          <button type="button" onClick={() => setCreated(null)}>
            Dismiss
          </button>
        </div>
      ) : null}

      {error ? (
        <div role="alert" className="notice error">
          {error}
        </div>
      ) : null}

      <h3>Existing pairings</h3>
      <button type="button" disabled={busy} onClick={() => void reload()}>
        Refresh pairings
      </button>
      {pairings.length === 0 ? (
        <p>No pairings yet.</p>
      ) : (
        <ul aria-label="Pairing list">
          {pairings.map((pairing) => (
            <li key={pairing.pairingId}>
              <span>{pairing.name}</span>{' '}
              <span data-status={pairing.status}>{statusLabel(pairing.status)}</span>{' '}
              <span>Scopes: {pairing.scopes.join(', ')}</span>{' '}
              {pairing.status !== 'Revoked' ? (
                <PairingGrantEditor
                  pairing={pairing}
                  client={client}
                  disabled={busy}
                  onSaved={reload}
                />
              ) : null}{' '}
              {pairing.status !== 'Revoked' ? (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void onRevoke(pairing.pairingId)}
                  aria-label={`Revoke ${pairing.name}`}
                >
                  Revoke
                </button>
              ) : null}
            </li>
          ))}
        </ul>
      )}

      <AgentScanJobs client={client} />
      <TrustPolicyMatrix client={client} />
      <NotificationCenter client={client} />
    </section>
  );
}

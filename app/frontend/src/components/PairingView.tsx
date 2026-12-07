import { useCallback, useEffect, useState } from 'react';
import { formatContractError, type CreatePairingResult, type Pairing, type SweeperClient } from '../api/client';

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

  const reload = useCallback(async () => {
    try {
      setPairings(await client.listPairings());
      setError(null);
    } catch (e) {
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
    try {
      await navigator.clipboard?.writeText(created.code);
    } catch {
      // Clipboard unavailable or denied: the code is still cleared below so
      // it never lingers on screen after the user has tried to copy it.
    }
    setCreated(null);
  };

  const onCreate = async () => {
    setBusy(true);
    setError(null);
    try {
      const result = await client.createPairing(name);
      setCreated(result);
      setName('');
      await reload();
    } catch (e) {
      setCreated(null);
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
      await reload();
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  };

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
          maxLength={128}
        />
        <button type="submit" disabled={busy || name.trim() === ''}>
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
    </section>
  );
}

import { useCallback, useEffect, useState } from 'react';
import { formatContractError, type Pairing, type SweeperClient, type TrustRule } from '../api/client';

const RISK_OPTIONS = ['Safe', 'Caution', 'Unknown', 'Protected', '*'] as const;
// Scope values are the backend matching labels (job profile names and the
// configured-locations label). The bare drive label "C:" is deliberately
// NOT offered: in matching it names the system-drive anchor label and
// therefore applies to every `full` job regardless of drive (ADR 0007).
const SCOPE_OPTIONS = ['full', 'developer-caches', 'configured-locations', '*'] as const;

function RuleRow(props: {
  rule: TrustRule;
  index: number;
  busy: boolean;
  onToggle: (index: number, sufficient: boolean) => void;
  onRemove: (index: number) => void;
}) {
  const { rule, index, busy, onToggle, onRemove } = props;
  return (
    <li>
      <span>{rule.principalName || rule.pairingId}</span>{' '}
      <span>{rule.category}</span> <span>{rule.risk}</span> <span>{rule.scope}</span>{' '}
      <label>
        <input
          type="checkbox"
          checked={rule.agentApprovalSufficient}
          disabled={busy}
          aria-label={`Agent approval sufficient for ${rule.principalName || rule.pairingId} ${rule.category}`}
          onChange={(event) => onToggle(index, event.target.checked)}
        />{' '}
        Agent approval sufficient
      </label>{' '}
      <button
        type="button"
        disabled={busy}
        aria-label={`Remove trust rule for ${rule.category}`}
        onClick={() => onRemove(index)}
      >
        Remove
      </button>
    </li>
  );
}

// User-only trust policy matrix (#194): for each paired principal, whether
// that agent's approval alone is sufficient for a category/risk/scope class
// of items. Only the local user can change this — agent hosts can read
// their effective permissions over MCP but cannot modify them.
export function TrustPolicyMatrix(props: { client: SweeperClient }) {
  const { client } = props;
  const [pairings, setPairings] = useState<Pairing[]>([]);
  const [rules, setRules] = useState<TrustRule[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [draftPairingId, setDraftPairingId] = useState('');
  const [draftCategory, setDraftCategory] = useState('');
  const [draftRisk, setDraftRisk] = useState<string>('Caution');
  const [draftScope, setDraftScope] = useState<string>('full');
  const [draftSufficient, setDraftSufficient] = useState(false);

  const reload = useCallback(async () => {
    if (typeof client.getTrustPolicy !== 'function') return;
    try {
      const [loadedRules, loadedPairings] = await Promise.all([
        client.getTrustPolicy(),
        typeof client.listPairings === 'function' ? client.listPairings() : Promise.resolve([] as Pairing[]),
      ]);
      setRules(loadedRules);
      setPairings(loadedPairings);
      setDraftPairingId((current) => current || loadedPairings[0]?.pairingId || '');
      setError(null);
    } catch (e) {
      setError(formatContractError(e));
    }
  }, [client]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const onToggle = (index: number, sufficient: boolean) => {
    setRules((current) =>
      current.map((rule, i) => (i === index ? { ...rule, agentApprovalSufficient: sufficient } : rule)),
    );
  };

  const onRemove = (index: number) => {
    setRules((current) => current.filter((_, i) => i !== index));
  };

  const onAdd = () => {
    const category = draftCategory.trim();
    const pairingId = draftPairingId || pairings[0]?.pairingId || '';
    if (!category || !pairingId) return;
    const principal = pairings.find((pairing) => pairing.pairingId === pairingId);
    setRules((current) => [
      ...current,
      {
        pairingId,
        principalName: principal?.name ?? '',
        category,
        risk: draftRisk,
        scope: draftScope,
        agentApprovalSufficient: draftSufficient,
      },
    ]);
    setDraftCategory('');
  };

  const onSave = async () => {
    setBusy(true);
    setError(null);
    try {
      const saved = await client.updateTrustPolicy(rules);
      setRules(saved);
    } catch (e) {
      setError(formatContractError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-label="Agent trust policy" className="trust-policy-matrix">
      <h3>Agent trust policy</h3>
      <p>
        Only you can change this policy. Agent hosts can read their effective permissions but
        cannot modify them, and no item is removed without Sweeper revalidating it at execution
        time. Rules not listed here default to deny: the agent&apos;s approval alone is not
        sufficient and the item waits for your confirmation. Git worktrees use two categories:
        `git-worktree` (reserved for directly merged worktrees once automatic cleanup is
        re-enabled; currently unused) and `git-worktree-sensitive` for directly merged,
        likely merged, detached, unmerged, or otherwise uncertain worktrees — allow the
        sensitive category only if you want an agent&apos;s approval alone to suffice for
        those too.
      </p>
      {error ? (
        <div role="alert" className="notice error">
          {error}
        </div>
      ) : null}
      {rules.length === 0 ? (
        <p>No trust rules yet — every agent approval needs your confirmation.</p>
      ) : (
        <ul aria-label="Trust policy rules">
          {rules.map((rule, index) => (
            <RuleRow
              key={`${rule.pairingId}|${rule.category}|${rule.risk}|${rule.scope}|${index}`}
              rule={rule}
              index={index}
              busy={busy}
              onToggle={onToggle}
              onRemove={onRemove}
            />
          ))}
        </ul>
      )}
      <form
        onSubmit={(event) => {
          event.preventDefault();
          onAdd();
        }}
      >
        <label htmlFor="trust-rule-principal">Principal</label>
        <select
          id="trust-rule-principal"
          value={draftPairingId}
          onChange={(event) => setDraftPairingId(event.target.value)}
        >
          {pairings.map((pairing) => (
            <option key={pairing.pairingId} value={pairing.pairingId}>
              {pairing.name}
            </option>
          ))}
        </select>{' '}
        <label htmlFor="trust-rule-category">Category</label>
        <input
          id="trust-rule-category"
          type="text"
          value={draftCategory}
          onChange={(event) => setDraftCategory(event.target.value)}
          placeholder="e.g. gradle-caches"
        />{' '}
        <label htmlFor="trust-rule-risk">Risk</label>
        <select
          id="trust-rule-risk"
          value={draftRisk}
          onChange={(event) => setDraftRisk(event.target.value)}
        >
          {RISK_OPTIONS.map((risk) => (
            <option key={risk} value={risk}>
              {risk}
            </option>
          ))}
        </select>{' '}
        <label htmlFor="trust-rule-scope">Scope</label>
        <select
          id="trust-rule-scope"
          value={draftScope}
          onChange={(event) => setDraftScope(event.target.value)}
        >
          {SCOPE_OPTIONS.map((scope) => (
            <option key={scope} value={scope}>
              {scope}
            </option>
          ))}
        </select>{' '}
        <label>
          <input
            type="checkbox"
            checked={draftSufficient}
            onChange={(event) => setDraftSufficient(event.target.checked)}
          />{' '}
          Agent approval sufficient
        </label>{' '}
        <button type="submit" disabled={busy || draftCategory.trim() === '' || pairings.length === 0}>
          Add rule
        </button>
      </form>
      <button type="button" disabled={busy} onClick={() => void onSave()}>
        Save trust policy
      </button>
    </section>
  );
}

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { TrustPolicyMatrix } from './TrustPolicyMatrix';
import type { Pairing, SweeperClient, TrustRule } from '../api/client';

function makePairing(overrides: Partial<Pairing> = {}): Pairing {
  return {
    pairingId: 'pairing-1',
    name: 'Coding Host',
    status: 'Redeemed',
    createdAtUnixSecs: '1800000000',
    expiresAtUnixSecs: null,
    scopes: ['status', 'decisions', 'execute'],
    ...overrides,
  };
}

function makeRule(overrides: Partial<TrustRule> = {}): TrustRule {
  return {
    pairingId: 'pairing-1',
    principalName: 'Coding Host',
    category: 'user-temp',
    risk: 'Safe',
    scope: 'full',
    agentApprovalSufficient: true,
    ...overrides,
  };
}

function clientWith(overrides: Partial<SweeperClient>): SweeperClient {
  return {
    listPairings: vi.fn(async () => [makePairing()]),
    getTrustPolicy: vi.fn(async () => [makeRule()]),
    updateTrustPolicy: vi.fn(async (rules: TrustRule[]) => rules),
    ...overrides,
  } as unknown as SweeperClient;
}

describe('TrustPolicyMatrix', () => {
  it('shows existing rules by principal, category, risk, and scope', async () => {
    render(<TrustPolicyMatrix client={clientWith({})} />);

    expect(await screen.findByText(/user-temp/)).toBeTruthy();
    expect(screen.getAllByText(/Coding Host/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/full/).length).toBeGreaterThan(0);
    const sufficient = screen.getByRole('checkbox', {
      name: /agent approval sufficient.*user-temp/i,
    }) as HTMLInputElement;
    expect(sufficient.checked).toBe(true);
  });

  it('states the policy is user-only and cannot be modified by agents', async () => {
    render(<TrustPolicyMatrix client={clientWith({})} />);
    expect(
      await screen.findByText(/only you can change this policy/i),
    ).toBeTruthy();
    expect(screen.getByText(/cannot modify/i)).toBeTruthy();
  });

  it('saves edited rules through the GUI-only update command', async () => {
    const user = userEvent.setup();
    const updateTrustPolicy = vi.fn<SweeperClient['updateTrustPolicy']>(
      async (rules: TrustRule[]) => rules,
    );
    render(<TrustPolicyMatrix client={clientWith({ updateTrustPolicy })} />);

    await screen.findByText(/user-temp/);
    const sufficient = screen.getByRole('checkbox', {
      name: /agent approval sufficient.*user-temp/i,
    });
    await user.click(sufficient);
    await user.click(screen.getByRole('button', { name: /save trust policy/i }));

    await waitFor(() => expect(updateTrustPolicy).toHaveBeenCalledTimes(1));
    const saved = updateTrustPolicy.mock.calls[0][0];
    expect(saved[0].agentApprovalSufficient).toBe(false);
    expect(saved[0].pairingId).toBe('pairing-1');
    expect(saved[0].category).toBe('user-temp');
  });

  it('offers only honest scope options (no bare drive label)', async () => {
    render(<TrustPolicyMatrix client={clientWith({})} />);
    await screen.findByText(/user-temp/);
    const scopeSelect = document.getElementById('trust-rule-scope') as HTMLSelectElement;
    const values = Array.from(scopeSelect.options).map((option) => option.value);
    // "C:" labeled the system-drive anchor scope in matching, mapping to
    // EVERY full job regardless of drive — it must not be offered.
    expect(values).not.toContain('C:');
    expect(values).toEqual(['full', 'developer-caches', 'configured-locations', '*']);
  });

  it('adds a new rule row for a principal, category, and scope', async () => {
    const user = userEvent.setup();
    const updateTrustPolicy = vi.fn<SweeperClient['updateTrustPolicy']>(
      async (rules: TrustRule[]) => rules,
    );
    render(<TrustPolicyMatrix client={clientWith({ updateTrustPolicy })} />);

    await screen.findByText(/user-temp/);
    await user.type(screen.getByLabelText(/^category$/i), 'gradle-caches');
    await user.click(screen.getByRole('button', { name: /add rule/i }));
    expect(await screen.findByText(/gradle-caches/)).toBeTruthy();

    await user.click(screen.getByRole('button', { name: /save trust policy/i }));
    await waitFor(() => expect(updateTrustPolicy).toHaveBeenCalledTimes(1));
    const saved = updateTrustPolicy.mock.calls[0][0];
    expect(saved.map((rule) => rule.category)).toContain('gradle-caches');
  });
});

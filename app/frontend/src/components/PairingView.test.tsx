import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { PairingView } from './PairingView';
import type { Pairing, SweeperClient } from '../api/client';

function makePairing(overrides: Partial<Pairing> = {}): Pairing {
  return {
    pairingId: 'pairing-1',
    name: 'Test Host',
    status: 'PendingRedeem',
    createdAtUnixSecs: '1800000000',
    expiresAtUnixSecs: '1800000600',
    scopes: ['status'],
    ...overrides,
  };
}

describe('PairingView', () => {
  it('creates a named pairing and shows the one-time code once', async () => {
    const user = userEvent.setup();
    const createPairing = vi.fn(async (name: string) => ({
      pairingId: 'pairing-1',
      name,
      code: 'one-time-code-123',
      expiresAtUnixSecs: '1800000600',
    }));
    const client = {
      listPairings: vi.fn(async () => [] as Pairing[]),
      createPairing,
      revokePairing: vi.fn(async () => undefined),
    } as unknown as SweeperClient;

    render(<PairingView client={client} />);
    await user.type(screen.getByLabelText(/pairing name/i), 'Test Host');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));

    expect(createPairing).toHaveBeenCalledWith('Test Host');
    expect(await screen.findByText('one-time-code-123')).toBeInTheDocument();
    expect(screen.getByText(/shown once/i)).toBeInTheDocument();
  });

  it('lists pairings and revokes the selected one', async () => {
    const user = userEvent.setup();
    const revokePairing = vi.fn(async (_id: string) => undefined);
    const client = {
      listPairings: vi.fn(async () => [makePairing()]),
      createPairing: vi.fn(async () => {
        throw new Error('unused');
      }),
      revokePairing,
    } as unknown as SweeperClient;

    render(<PairingView client={client} />);
    expect(await screen.findByText('Test Host')).toBeInTheDocument();
    expect(screen.getByText(/PendingRedeem/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /revoke/i }));
    await waitFor(() => expect(revokePairing).toHaveBeenCalledWith('pairing-1'));
  });
});

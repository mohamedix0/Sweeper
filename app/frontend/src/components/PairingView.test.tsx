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

  function futureExpiry(): string {
    return String(Math.floor(Date.now() / 1000) + 600);
  }

  function clientWith(overrides: Partial<SweeperClient>): SweeperClient {
    return {
      listPairings: vi.fn(async () => [] as Pairing[]),
      createPairing: vi.fn(async (name: string) => ({
        pairingId: 'pairing-1',
        name,
        code: 'one-time-code-123',
        expiresAtUnixSecs: futureExpiry(),
      })),
      revokePairing: vi.fn(async () => undefined),
      ...overrides,
    } as unknown as SweeperClient;
  }

  it('clears the displayed code on copy', async () => {
    const user = userEvent.setup();
    const writeText = vi.fn(async (_text: string) => undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    render(<PairingView client={clientWith({})} />);
    await user.type(screen.getByLabelText(/pairing name/i), 'Test Host');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
    expect(await screen.findByText('one-time-code-123')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /copy code/i }));
    expect(writeText).toHaveBeenCalledWith('one-time-code-123');
    await waitFor(() => expect(screen.queryByText('one-time-code-123')).not.toBeInTheDocument());
  });

  it('clears the displayed code on dismiss', async () => {
    const user = userEvent.setup();
    render(<PairingView client={clientWith({})} />);
    await user.type(screen.getByLabelText(/pairing name/i), 'Test Host');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
    expect(await screen.findByText('one-time-code-123')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /dismiss/i }));
    await waitFor(() => expect(screen.queryByText('one-time-code-123')).not.toBeInTheDocument());
  });

  it('does not linger past the backend expiry', async () => {
    const user = userEvent.setup();
    const pastExpiry = String(Math.floor(Date.now() / 1000) - 1);
    const client = clientWith({
      createPairing: vi.fn(async (name: string) => ({
        pairingId: 'pairing-1',
        name,
        code: 'one-time-code-123',
        expiresAtUnixSecs: pastExpiry,
      })),
    });
    render(<PairingView client={client} />);
    await user.type(screen.getByLabelText(/pairing name/i), 'Test Host');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
    await waitFor(() => expect(screen.queryByText('one-time-code-123')).not.toBeInTheDocument());
  });

  it('never shows the code inside a list item', async () => {
    const user = userEvent.setup();
    const client = clientWith({
      listPairings: vi.fn(async () => [makePairing()]),
    });
    render(<PairingView client={client} />);
    await user.type(screen.getByLabelText(/pairing name/i), 'Test Host');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
    expect(await screen.findByText('one-time-code-123')).toBeInTheDocument();

    const item = screen.getByRole('listitem');
    expect(item.textContent).not.toContain('one-time-code-123');
    expect(screen.getAllByText('one-time-code-123')).toHaveLength(1);
  });

  it('updates the UI when a revoke flips the pairing to Revoked', async () => {
    const user = userEvent.setup();
    let status: Pairing['status'] = 'PendingRedeem';
    const listPairings = vi.fn(async () => [makePairing({ status })]);
    const revokePairing = vi.fn(async (_id: string) => {
      status = 'Revoked';
      return undefined;
    });
    render(
      <PairingView
        client={clientWith({ listPairings, revokePairing } as Partial<SweeperClient>)}
      />,
    );
    expect(await screen.findByText('PendingRedeem')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /revoke/i }));
    await waitFor(() => expect(screen.getByText('Revoked')).toBeInTheDocument());
    expect(screen.queryByText('PendingRedeem')).not.toBeInTheDocument();
  });

  it('disables submit for a whitespace-only name', async () => {
    const user = userEvent.setup();
    const createPairing = vi.fn(async (name: string) => ({
      pairingId: 'pairing-1',
      name,
      code: 'one-time-code-123',
      expiresAtUnixSecs: futureExpiry(),
    }));
    render(<PairingView client={clientWith({ createPairing } as Partial<SweeperClient>)} />);

    const submit = screen.getByRole('button', { name: /create pairing/i });
    expect(submit).toBeDisabled();
    await user.type(screen.getByLabelText(/pairing name/i), '   ');
    expect(submit).toBeDisabled();
    expect(createPairing).not.toHaveBeenCalled();
  });

  it('renders an alert when creation fails', async () => {
    const user = userEvent.setup();
    const createPairing = vi.fn(async () => {
      throw { code: 'internal', details: { reason: 'failed to persist pairings' } };
    });
    render(
      <PairingView client={clientWith({ createPairing } as Partial<SweeperClient>)} />,
    );
    await user.type(screen.getByLabelText(/pairing name/i), 'Test Host');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent('failed to persist pairings');
    expect(screen.queryByText('one-time-code-123')).not.toBeInTheDocument();
  });

  it('does not resurrect the code after unmount and remount', async () => {
    const user = userEvent.setup();
    const client = clientWith({});
    const { unmount } = render(<PairingView client={client} />);
    await user.type(screen.getByLabelText(/pairing name/i), 'Test Host');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
    expect(await screen.findByText('one-time-code-123')).toBeInTheDocument();

    unmount();
    render(<PairingView client={client} />);
    await waitFor(() => expect(screen.getByText('Agent Pairings')).toBeInTheDocument());
    expect(screen.queryByText('one-time-code-123')).not.toBeInTheDocument();
  });
});

import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { PairingView } from './PairingView';
import type { Pairing, SweeperClient } from '../api/client';

function futureExpiry(): string {
  return String(Math.floor(Date.now() / 1000) + 600);
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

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
      expiresAtUnixSecs: futureExpiry(),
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

  const ONE_TIME_CODE = 'one-time-code-123';
  type User = ReturnType<typeof userEvent.setup>;

  async function createNamedPairing(user: User): Promise<void> {
    await user.type(screen.getByLabelText(/pairing name/i), 'Test Host');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
  }

  async function expectCodeVisible(): Promise<void> {
    expect(await screen.findByText(ONE_TIME_CODE)).toBeInTheDocument();
  }

  async function renderWithDisplayedCode(user: User, clipboard: unknown): Promise<void> {
    Object.defineProperty(navigator, 'clipboard', { value: clipboard, configurable: true });
    render(<PairingView client={clientWith({})} />);
    await createNamedPairing(user);
    await expectCodeVisible();
  }

  async function expectCopyFailureKeepsCode(user: User): Promise<void> {
    await user.click(screen.getByRole('button', { name: /copy code/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/clipboard/i);
    expect(screen.getByText(ONE_TIME_CODE)).toBeInTheDocument();
  }

  async function renderWithDeferredInitialList(user: User) {
    const initial = deferred<Pairing[]>();
    let listCalls = 0;
    const listPairings = vi.fn(() => {
      listCalls += 1;
      if (listCalls === 1) return initial.promise;
      return Promise.resolve([
        makePairing({ name: 'Listed Host', expiresAtUnixSecs: futureExpiry() }),
      ]);
    });
    render(<PairingView client={clientWith({ listPairings } as Partial<SweeperClient>)} />);
    await createNamedPairing(user);
    expect(await screen.findByText('Listed Host')).toBeInTheDocument();
    return initial;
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

  it('retains the displayed code when a later creation fails', async () => {
    const user = userEvent.setup();
    let createdCount = 0;
    const createPairing = vi.fn(async (name: string) => {
      createdCount += 1;
      if (createdCount === 1) {
        return {
          pairingId: 'pairing-1',
          name,
          code: 'code-A',
          expiresAtUnixSecs: futureExpiry(),
        };
      }
      throw { code: 'internal', details: { reason: 'failed to persist pairings' } };
    });
    render(<PairingView client={clientWith({ createPairing } as Partial<SweeperClient>)} />);
    await user.type(screen.getByLabelText(/pairing name/i), 'Host A');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
    expect(await screen.findByText('code-A')).toBeInTheDocument();

    await user.type(screen.getByLabelText(/pairing name/i), 'Host B');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent('failed to persist pairings');
    expect(screen.getByText('code-A')).toBeInTheDocument();
  });

  it('accepts backend-valid names over 128 UTF-16 units and rejects 129 code points', async () => {
    const user = userEvent.setup();
    const createPairing = vi.fn(async (name: string) => ({
      pairingId: 'pairing-1',
      name,
      code: 'one-time-code-123',
      expiresAtUnixSecs: futureExpiry(),
    }));
    render(<PairingView client={clientWith({ createPairing } as Partial<SweeperClient>)} />);
    const input = screen.getByLabelText(/pairing name/i) as HTMLInputElement;
    const submit = screen.getByRole('button', { name: /create pairing/i });
    expect(input).not.toHaveAttribute('maxlength');

    // 128 supplementary characters are 256 UTF-16 code units but 128 code
    // points after trimming — exactly the backend cap, so valid.
    const maxEmojiName = `  ${'😀'.repeat(128)}  `;
    fireEvent.change(input, { target: { value: maxEmojiName } });
    expect(submit).not.toBeDisabled();
    await user.click(submit);
    expect(createPairing).toHaveBeenCalledWith(maxEmojiName);
    expect(await screen.findByText('one-time-code-123')).toBeInTheDocument();

    // 129 code points after trimming exceed the backend cap.
    fireEvent.change(input, { target: { value: '😀'.repeat(129) } });
    expect(submit).toBeDisabled();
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

  it('keeps the code and shows an error when copying fails', async () => {
    const user = userEvent.setup();
    await renderWithDisplayedCode(user, {
      writeText: vi.fn(async () => {
        throw new Error('denied');
      }),
    });

    await expectCopyFailureKeepsCode(user);
  });

  it('keeps the code when clipboard copying is unavailable', async () => {
    const user = userEvent.setup();
    await renderWithDisplayedCode(user, undefined);

    await expectCopyFailureKeepsCode(user);
  });

  it('does not clear a newer code when an earlier copy completes', async () => {
    const user = userEvent.setup();
    const gate = deferred<void>();
    const writeText = vi.fn(() => gate.promise);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    let createdCount = 0;
    const createPairing = vi.fn(async (name: string) => {
      createdCount += 1;
      return {
        pairingId: `pairing-${createdCount}`,
        name,
        code: createdCount === 1 ? 'code-A' : 'code-B',
        expiresAtUnixSecs: futureExpiry(),
      };
    });
    render(<PairingView client={clientWith({ createPairing } as Partial<SweeperClient>)} />);

    await user.type(screen.getByLabelText(/pairing name/i), 'Host A');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
    expect(await screen.findByText('code-A')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /copy code/i }));

    await user.type(screen.getByLabelText(/pairing name/i), 'Host B');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
    expect(await screen.findByText('code-B')).toBeInTheDocument();

    await act(async () => {
      gate.resolve(undefined);
    });
    expect(screen.getByText('code-B')).toBeInTheDocument();
  });

  it('ignores a stale list response from an older reload', async () => {
    const user = userEvent.setup();
    const initial = await renderWithDeferredInitialList(user);

    await act(async () => {
      initial.resolve([]);
    });
    expect(screen.getByText('Listed Host')).toBeInTheDocument();
  });

  it('ignores a stale reload error from an older reload', async () => {
    const user = userEvent.setup();
    const initial = await renderWithDeferredInitialList(user);

    await act(async () => {
      initial.reject({ code: 'internal', details: { reason: 'stale failure' } });
    });
    expect(screen.getByText('Listed Host')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('clears the matching code after revocation even if the follow-up list fails', async () => {
    const user = userEvent.setup();
    let listCalls = 0;
    const listPairings = vi.fn(async () => {
      listCalls += 1;
      if (listCalls >= 3) {
        throw { code: 'internal', details: { reason: 'list failed' } };
      }
      return [makePairing({ expiresAtUnixSecs: futureExpiry() })];
    });
    render(<PairingView client={clientWith({ listPairings } as Partial<SweeperClient>)} />);
    expect(await screen.findByText(/PendingRedeem/)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/pairing name/i), 'Test Host');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
    expect(await screen.findByText('one-time-code-123')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /revoke/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent('list failed');
    expect(screen.queryByText('one-time-code-123')).not.toBeInTheDocument();
  });

  it('refreshes lifecycle states on demand and clears a redeemed code', async () => {
    const user = userEvent.setup();
    let status: Pairing['status'] = 'PendingRedeem';
    const listPairings = vi.fn(async () => [
      makePairing({ status, expiresAtUnixSecs: futureExpiry() }),
    ]);
    render(<PairingView client={clientWith({ listPairings } as Partial<SweeperClient>)} />);
    await user.type(screen.getByLabelText(/pairing name/i), 'Test Host');
    await user.click(screen.getByRole('button', { name: /create pairing/i }));
    expect(await screen.findByText('one-time-code-123')).toBeInTheDocument();
    expect(screen.getAllByText(/PendingRedeem/).length).toBeGreaterThan(0);

    status = 'Redeemed';
    await user.click(screen.getByRole('button', { name: /refresh/i }));
    await waitFor(() => expect(screen.getByText('Redeemed')).toBeInTheDocument());
    await waitFor(() => expect(screen.queryByText('one-time-code-123')).not.toBeInTheDocument());
  });
});

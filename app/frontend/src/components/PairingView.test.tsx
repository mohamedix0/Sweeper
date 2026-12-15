import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { PairingView } from './PairingView';
import type { AgentSettings, Pairing, SweeperClient } from '../api/client';

const TEST_HOST_NAME = 'Test Host';
const LISTED_HOST_NAME = 'Listed Host';
const FIRST_HOST_NAME = 'Host A';
const SECOND_HOST_NAME = 'Host B';
const ONE_TIME_CODE = 'one-time-code-123';
const FIRST_CODE = 'code-A';
const SECOND_CODE = 'code-B';
const PAIRING_ID = 'pairing-1';
const PENDING_STATUS = 'PendingRedeem' as const;
const REDEEMED_STATUS = 'Redeemed' as const;
const REVOKED_STATUS = 'Revoked' as const;
const FAILURE_REASON = 'failed to persist pairings';
const LIST_FAILURE_REASON = 'list failed';
const AGENT_PAIRINGS_HEADING = 'Agent Pairings';

type User = ReturnType<typeof userEvent.setup>;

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
    pairingId: PAIRING_ID,
    name: TEST_HOST_NAME,
    status: PENDING_STATUS,
    createdAtUnixSecs: '1800000000',
    expiresAtUnixSecs: '1800000600',
    scopes: ['status'],
    ...overrides,
  };
}

function agentSettingsFixture(overrides: Partial<AgentSettings> = {}): AgentSettings {
  return {
    consentedScanRoots: [],
    consentedWorktreeRoots: [],
    scanRoots: [],
    worktreeRoots: [],
    rootsRevision: '0',
    schedule: {
      consent: 'declined',
      kind: null,
      intervalSecs: null,
      triggerPath: null,
      triggerThresholdBytes: null,
      configuredAtUnixSecs: '0',
      lastEvaluatedAtUnixSecs: null,
      lastDueAtUnixSecs: null,
    },
    ...overrides,
  };
}

function pairingNameInput(): HTMLInputElement {
  return screen.getByLabelText(/pairing name/i) as HTMLInputElement;
}

function createPairingButton() {
  return screen.getByRole('button', { name: /create pairing/i });
}

function copyCodeButton() {
  return screen.getByRole('button', { name: /copy code/i });
}

function dismissButton() {
  return screen.getByRole('button', { name: /dismiss/i });
}

function revokeButton() {
  return screen.getByRole('button', { name: /revoke/i });
}

function refreshButton() {
  return screen.getByRole('button', { name: /refresh/i });
}

async function findAlert() {
  return screen.findByRole('alert');
}

type SuccessfulCreateOptions = {
  code?: string;
  expiresAtUnixSecs?: string;
  pairingId?: string;
};

function successfulCreatePairing(options: SuccessfulCreateOptions = {}) {
  return vi.fn(async (name: string) => ({
    pairingId: options.pairingId ?? PAIRING_ID,
    name,
    code: options.code ?? ONE_TIME_CODE,
    expiresAtUnixSecs: options.expiresAtUnixSecs ?? futureExpiry(),
  }));
}

function clientWith(overrides: Partial<SweeperClient>): SweeperClient {
  return {
    listPairings: vi.fn(async () => [] as Pairing[]),
    createPairing: successfulCreatePairing(),
    setPairingGrants: vi.fn(async (pairingId: string, grantedRoots: string[], grantedProjects: string[]) =>
      makePairing({ pairingId, grantedRoots, grantedProjects }),
    ),
    revokePairing: vi.fn(async () => undefined),
    ...overrides,
  } as unknown as SweeperClient;
}

type CreateNamedPairingOptions = {
  hostName?: string;
  user: User;
};

async function createNamedPairing(options: CreateNamedPairingOptions): Promise<void> {
  await options.user.type(pairingNameInput(), options.hostName ?? TEST_HOST_NAME);
  await options.user.click(createPairingButton());
}

async function expectCodeVisible(): Promise<void> {
  expect(await screen.findByText(ONE_TIME_CODE)).toBeInTheDocument();
}

type RenderWithDisplayedCodeOptions = {
  clipboard: unknown;
  user: User;
};

async function renderWithDisplayedCode(options: RenderWithDisplayedCodeOptions): Promise<void> {
  Object.defineProperty(navigator, 'clipboard', { value: options.clipboard, configurable: true });
  render(<PairingView client={clientWith({})} />);
  await createNamedPairing({ user: options.user });
  await expectCodeVisible();
}

async function expectCopyFailureKeepsCode(user: User): Promise<void> {
  await user.click(copyCodeButton());
  expect(await findAlert()).toHaveTextContent(/clipboard/i);
  expect(screen.getByText(ONE_TIME_CODE)).toBeInTheDocument();
}

async function renderWithDeferredInitialList(user: User) {
  const initial = deferred<Pairing[]>();
  let listCalls = 0;
  const listPairings = vi.fn(() => {
    listCalls += 1;
    if (listCalls === 1) return initial.promise;
    return Promise.resolve([
      makePairing({ name: LISTED_HOST_NAME, expiresAtUnixSecs: futureExpiry() }),
    ]);
  });
  render(<PairingView client={clientWith({ listPairings } as Partial<SweeperClient>)} />);
  await createNamedPairing({ user });
  expect(await screen.findByText(LISTED_HOST_NAME)).toBeInTheDocument();
  return initial;
}

describe('PairingView', () => {
  it('creates a named pairing and shows the one-time code once', async () => {
    const user = userEvent.setup();
    const createPairing = successfulCreatePairing();
    const client = clientWith({ createPairing } as Partial<SweeperClient>);

    render(<PairingView client={client} />);
    await createNamedPairing({ user });

    expect(createPairing).toHaveBeenCalledWith(TEST_HOST_NAME);
    expect(await screen.findByText(ONE_TIME_CODE)).toBeInTheDocument();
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
    expect(await screen.findByText(TEST_HOST_NAME)).toBeInTheDocument();
    expect(screen.getByText(/PendingRedeem/)).toBeInTheDocument();

    await user.click(revokeButton());
    await waitFor(() => expect(revokePairing).toHaveBeenCalledWith(PAIRING_ID));
  });

  it('clears the displayed code on copy', async () => {
    const user = userEvent.setup();
    const writeText = vi.fn(async (_text: string) => undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    render(<PairingView client={clientWith({})} />);
    await createNamedPairing({ user });
    expect(await screen.findByText(ONE_TIME_CODE)).toBeInTheDocument();

    await user.click(copyCodeButton());
    expect(writeText).toHaveBeenCalledWith(ONE_TIME_CODE);
    await waitFor(() => expect(screen.queryByText(ONE_TIME_CODE)).not.toBeInTheDocument());
  });

  it('clears the displayed code on dismiss', async () => {
    const user = userEvent.setup();
    render(<PairingView client={clientWith({})} />);
    await createNamedPairing({ user });
    expect(await screen.findByText(ONE_TIME_CODE)).toBeInTheDocument();

    await user.click(dismissButton());
    await waitFor(() => expect(screen.queryByText(ONE_TIME_CODE)).not.toBeInTheDocument());
  });

  it('does not linger past the backend expiry', async () => {
    const user = userEvent.setup();
    const pastExpiry = String(Math.floor(Date.now() / 1000) - 1);
    const client = clientWith({
      createPairing: successfulCreatePairing({ expiresAtUnixSecs: pastExpiry }),
    });
    render(<PairingView client={client} />);
    await createNamedPairing({ user });
    await waitFor(() => expect(screen.queryByText(ONE_TIME_CODE)).not.toBeInTheDocument());
  });

  it('never shows the code inside a list item', async () => {
    const user = userEvent.setup();
    const client = clientWith({
      listPairings: vi.fn(async () => [makePairing()]),
    });
    render(<PairingView client={client} />);
    await createNamedPairing({ user });
    expect(await screen.findByText(ONE_TIME_CODE)).toBeInTheDocument();

    const item = screen.getByRole('listitem');
    expect(item.textContent).not.toContain(ONE_TIME_CODE);
    expect(screen.getAllByText(ONE_TIME_CODE)).toHaveLength(1);
  });

  it('updates the UI when a revoke flips the pairing to Revoked', async () => {
    const user = userEvent.setup();
    let status: Pairing['status'] = PENDING_STATUS;
    const listPairings = vi.fn(async () => [makePairing({ status })]);
    const revokePairing = vi.fn(async (_id: string) => {
      status = REVOKED_STATUS;
      return undefined;
    });
    render(
      <PairingView
        client={clientWith({ listPairings, revokePairing } as Partial<SweeperClient>)}
      />,
    );
    expect(await screen.findByText(PENDING_STATUS)).toBeInTheDocument();

    await user.click(revokeButton());
    await waitFor(() => expect(screen.getByText(REVOKED_STATUS)).toBeInTheDocument());
    expect(screen.queryByText(PENDING_STATUS)).not.toBeInTheDocument();
  });

  it('disables submit for a whitespace-only name', async () => {
    const user = userEvent.setup();
    const createPairing = successfulCreatePairing();
    render(<PairingView client={clientWith({ createPairing } as Partial<SweeperClient>)} />);

    const submit = createPairingButton();
    expect(submit).toBeDisabled();
    await user.type(pairingNameInput(), '   ');
    expect(submit).toBeDisabled();
    expect(createPairing).not.toHaveBeenCalled();
  });

  it('renders an alert when creation fails', async () => {
    const user = userEvent.setup();
    const createPairing = vi.fn(async () => {
      throw { code: 'internal', details: { reason: FAILURE_REASON } };
    });
    render(
      <PairingView client={clientWith({ createPairing } as Partial<SweeperClient>)} />,
    );
    await createNamedPairing({ user });

    expect(await findAlert()).toHaveTextContent(FAILURE_REASON);
    expect(screen.queryByText(ONE_TIME_CODE)).not.toBeInTheDocument();
  });

  it('retains the displayed code when a later creation fails', async () => {
    const user = userEvent.setup();
    let createdCount = 0;
    const createPairing = vi.fn(async (name: string) => {
      createdCount += 1;
      if (createdCount === 1) {
        return {
          pairingId: PAIRING_ID,
          name,
          code: FIRST_CODE,
          expiresAtUnixSecs: futureExpiry(),
        };
      }
      throw { code: 'internal', details: { reason: FAILURE_REASON } };
    });
    render(<PairingView client={clientWith({ createPairing } as Partial<SweeperClient>)} />);
    await createNamedPairing({ user, hostName: FIRST_HOST_NAME });
    expect(await screen.findByText(FIRST_CODE)).toBeInTheDocument();

    await createNamedPairing({ user, hostName: SECOND_HOST_NAME });
    expect(await findAlert()).toHaveTextContent(FAILURE_REASON);
    expect(screen.getByText(FIRST_CODE)).toBeInTheDocument();
  });

  it('accepts backend-valid names over 128 UTF-16 units and rejects 129 code points', async () => {
    const user = userEvent.setup();
    const createPairing = successfulCreatePairing();
    render(<PairingView client={clientWith({ createPairing } as Partial<SweeperClient>)} />);
    const input = pairingNameInput();
    const submit = createPairingButton();
    expect(input).not.toHaveAttribute('maxlength');

    // 128 supplementary characters are 256 UTF-16 code units but 128 code
    // points after trimming — exactly the backend cap, so valid.
    const maxEmojiName = `  ${'😀'.repeat(128)}  `;
    fireEvent.change(input, { target: { value: maxEmojiName } });
    expect(submit).not.toBeDisabled();
    await user.click(submit);
    expect(createPairing).toHaveBeenCalledWith(maxEmojiName);
    expect(await screen.findByText(ONE_TIME_CODE)).toBeInTheDocument();

    // 129 code points after trimming exceed the backend cap.
    fireEvent.change(input, { target: { value: '😀'.repeat(129) } });
    expect(submit).toBeDisabled();
  });

  it('does not resurrect the code after unmount and remount', async () => {
    const user = userEvent.setup();
    const client = clientWith({});
    const { unmount } = render(<PairingView client={client} />);
    await createNamedPairing({ user });
    expect(await screen.findByText(ONE_TIME_CODE)).toBeInTheDocument();

    unmount();
    render(<PairingView client={client} />);
    await waitFor(() => expect(screen.getByText(AGENT_PAIRINGS_HEADING)).toBeInTheDocument());
    expect(screen.queryByText(ONE_TIME_CODE)).not.toBeInTheDocument();
  });

  it('keeps the code and shows an error when copying fails', async () => {
    const user = userEvent.setup();
    await renderWithDisplayedCode({
      user,
      clipboard: {
        writeText: vi.fn(async () => {
          throw new Error('denied');
        }),
      },
    });

    await expectCopyFailureKeepsCode(user);
  });

  it('keeps the code when clipboard copying is unavailable', async () => {
    const user = userEvent.setup();
    await renderWithDisplayedCode({ user, clipboard: undefined });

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
        code: createdCount === 1 ? FIRST_CODE : SECOND_CODE,
        expiresAtUnixSecs: futureExpiry(),
      };
    });
    render(<PairingView client={clientWith({ createPairing } as Partial<SweeperClient>)} />);

    await createNamedPairing({ user, hostName: FIRST_HOST_NAME });
    expect(await screen.findByText(FIRST_CODE)).toBeInTheDocument();
    await user.click(copyCodeButton());

    await createNamedPairing({ user, hostName: SECOND_HOST_NAME });
    expect(await screen.findByText(SECOND_CODE)).toBeInTheDocument();

    await act(async () => {
      gate.resolve(undefined);
    });
    expect(screen.getByText(SECOND_CODE)).toBeInTheDocument();
  });

  it('ignores a stale list response from an older reload', async () => {
    const user = userEvent.setup();
    const initial = await renderWithDeferredInitialList(user);

    await act(async () => {
      initial.resolve([]);
    });
    expect(screen.getByText(LISTED_HOST_NAME)).toBeInTheDocument();
  });

  it('ignores a stale reload error from an older reload', async () => {
    const user = userEvent.setup();
    const initial = await renderWithDeferredInitialList(user);

    await act(async () => {
      initial.reject({ code: 'internal', details: { reason: 'stale failure' } });
    });
    expect(screen.getByText(LISTED_HOST_NAME)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('clears the matching code after revocation even if the follow-up list fails', async () => {
    const user = userEvent.setup();
    let listCalls = 0;
    const listPairings = vi.fn(async () => {
      listCalls += 1;
      if (listCalls >= 3) {
        throw { code: 'internal', details: { reason: LIST_FAILURE_REASON } };
      }
      return [makePairing({ expiresAtUnixSecs: futureExpiry() })];
    });
    render(<PairingView client={clientWith({ listPairings } as Partial<SweeperClient>)} />);
    expect(await screen.findByText(/PendingRedeem/)).toBeInTheDocument();
    await createNamedPairing({ user });
    expect(await screen.findByText(ONE_TIME_CODE)).toBeInTheDocument();

    await user.click(revokeButton());
    expect(await findAlert()).toHaveTextContent(LIST_FAILURE_REASON);
    expect(screen.queryByText(ONE_TIME_CODE)).not.toBeInTheDocument();
  });

  it('refreshes lifecycle states on demand and clears a redeemed code', async () => {
    const user = userEvent.setup();
    let status: Pairing['status'] = PENDING_STATUS;
    const listPairings = vi.fn(async () => [
      makePairing({ status, expiresAtUnixSecs: futureExpiry() }),
    ]);
    render(<PairingView client={clientWith({ listPairings } as Partial<SweeperClient>)} />);
    await createNamedPairing({ user });
    expect(await screen.findByText(ONE_TIME_CODE)).toBeInTheDocument();
    expect(screen.getAllByText(/PendingRedeem/).length).toBeGreaterThan(0);

    status = REDEEMED_STATUS;
    await user.click(refreshButton());
    await waitFor(() => expect(screen.getByText(REDEEMED_STATUS)).toBeInTheDocument());
    await waitFor(() => expect(screen.queryByText(ONE_TIME_CODE)).not.toBeInTheDocument());
  });

  it('shows stored grants and saves edited grant labels', async () => {
    const user = userEvent.setup();
    const setPairingGrants = vi.fn(
      async (_pairingId: string, grantedRoots: string[], grantedProjects: string[]) =>
        makePairing({ grantedRoots, grantedProjects }),
    );
    const listPairings = vi.fn(async () => [
      makePairing({ grantedRoots: ['full'], grantedProjects: [], expiresAtUnixSecs: futureExpiry() }),
    ]);
    render(
      <PairingView client={clientWith({ listPairings, setPairingGrants } as Partial<SweeperClient>)} />,
    );
    expect(await screen.findByText(/roots: full/)).toBeInTheDocument();

    await user.type(screen.getByLabelText(/granted projects/i), 'proj-x');
    await user.click(screen.getByRole('button', { name: /set grants for/i }));
    await waitFor(() =>
      expect(setPairingGrants).toHaveBeenCalledWith(PAIRING_ID, ['full'], ['proj-x']),
    );
  });

  it('clears grants explicitly back to unrestricted by label', async () => {
    const user = userEvent.setup();
    const setPairingGrants = vi.fn(
      async (_pairingId: string, grantedRoots: string[], grantedProjects: string[]) =>
        makePairing({ grantedRoots, grantedProjects }),
    );
    const listPairings = vi.fn(async () => [
      makePairing({ grantedRoots: ['full'], grantedProjects: ['proj-x'], expiresAtUnixSecs: futureExpiry() }),
    ]);
    render(
      <PairingView client={clientWith({ listPairings, setPairingGrants } as Partial<SweeperClient>)} />,
    );
    expect(await screen.findByText(/projects: proj-x/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /clear grants for/i }));
    await waitFor(() => expect(setPairingGrants).toHaveBeenCalledWith(PAIRING_ID, [], []));
  });

  it('disables grant editing while a save is pending so saves cannot overlap', async () => {
    const user = userEvent.setup();
    const pending = deferred<Pairing>();
    const setPairingGrants = vi.fn(() => pending.promise);
    const listPairings = vi.fn(async () => [
      makePairing({ grantedRoots: ['full'], grantedProjects: [], expiresAtUnixSecs: futureExpiry() }),
    ]);
    render(
      <PairingView client={clientWith({ listPairings, setPairingGrants } as Partial<SweeperClient>)} />,
    );
    expect(await screen.findByText(/roots: full/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /clear grants for/i }));
    // While the save (and its reload) is in flight, every grant control
    // is disabled: a second submission cannot overtake the first.
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /set grants for/i })).toBeDisabled(),
    );
    expect(screen.getByRole('button', { name: /clear grants for/i })).toBeDisabled();
    expect(screen.getByLabelText(/granted roots/i)).toBeDisabled();
    expect(screen.getByLabelText(/granted projects/i)).toBeDisabled();
    await user.click(screen.getByRole('button', { name: /set grants for/i }));
    expect(setPairingGrants).toHaveBeenCalledTimes(1);

    await act(async () => {
      pending.resolve(makePairing({ grantedRoots: [], grantedProjects: [] }));
    });
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /set grants for/i })).not.toBeDisabled(),
    );
  });

  it('loads agent settings and saves consented roots and schedule through the GUI editor', async () => {
    const user = userEvent.setup();
    const declined = {
      consent: 'declined',
      kind: null,
      intervalSecs: null,
      triggerPath: null,
      triggerThresholdBytes: null,
      configuredAtUnixSecs: '0',
      lastEvaluatedAtUnixSecs: null,
      lastDueAtUnixSecs: null,
    };
    const stored = {
      consentedScanRoots: ['C:\\Temp\\Cache'],
      consentedWorktreeRoots: [] as string[],
      scanRoots: [] as string[],
      worktreeRoots: [] as string[],
      rootsRevision: '0',
      schedule: declined,
    };
    const getAgentSettings = vi.fn(async () => stored);
    const getAgentSetupBundle = vi.fn(async () => ({
      questions: [
        { id: 'scheduling_enabled', prompt: 'Should Sweeper run periodic cleanup on a schedule?' },
      ],
      proposedDefaultKind: 'interval',
      proposedDefaultIntervalSecs: '604800',
    }));
    const setConsentedAgentRoots = vi.fn(async () => stored);
    const configureAgentSchedule = vi.fn(async () => ({
      ...stored,
      schedule: { ...declined, consent: 'enabled', kind: 'interval', intervalSecs: '3600' },
    }));
    const listPairings = vi.fn(async () => [makePairing({ expiresAtUnixSecs: futureExpiry() })]);
    render(
      <PairingView
        client={clientWith({
          listPairings,
          getAgentSettings,
          getAgentSetupBundle,
          setConsentedAgentRoots,
          configureAgentSchedule,
        } as Partial<SweeperClient>)}
      />,
    );
    // Stored envelope prefill + setup questions render from the bundle.
    expect(await screen.findByLabelText(/consented scan roots/i)).toHaveValue('C:\\Temp\\Cache');
    expect(screen.getByText(/Should Sweeper run periodic cleanup/)).toBeInTheDocument();

    await user.type(screen.getByLabelText(/consented worktree roots/i), 'C:\\Temp\\Repos');
    await user.click(screen.getByRole('button', { name: /set consented roots for/i }));
    await waitFor(() =>
      expect(setConsentedAgentRoots).toHaveBeenCalledWith(PAIRING_ID, ['C:\\Temp\\Cache'], ['C:\\Temp\\Repos']),
    );

    await user.click(screen.getByLabelText(/scheduling enabled/i));
    await user.type(screen.getByLabelText(/interval seconds/i), '3600');
    await user.click(screen.getByRole('button', { name: /configure schedule for/i }));
    await waitFor(() =>
      expect(configureAgentSchedule).toHaveBeenCalledWith({
        pairingId: PAIRING_ID,
        schedulingEnabled: true,
        mode: 'interval',
        intervalSecs: '3600',
        triggerPath: null,
        triggerThresholdBytes: null,
      }),
    );
  });

  it('keeps agent-settings editing disabled until settings load', async () => {
    const pending = deferred<AgentSettings>();
    const getAgentSettings = vi.fn(() => pending.promise);
    const listPairings = vi.fn(async () => [makePairing({ expiresAtUnixSecs: futureExpiry() })]);
    render(
      <PairingView client={clientWith({ listPairings, getAgentSettings } as Partial<SweeperClient>)} />,
    );
    expect(await screen.findByLabelText(/consented scan roots/i)).toBeDisabled();
    expect(screen.getByRole('button', { name: /set consented roots for/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /configure schedule for/i })).toBeDisabled();
    expect(screen.getByLabelText(/scheduling enabled/i)).toBeDisabled();

    await act(async () => {
      pending.resolve(agentSettingsFixture({ consentedScanRoots: ['C:\\Temp\\Cache'] }));
    });
    await waitFor(() =>
      expect(screen.getByLabelText(/consented scan roots/i)).not.toBeDisabled(),
    );
    expect(screen.getByLabelText(/consented scan roots/i)).toHaveValue('C:\\Temp\\Cache');
  });

  it('keeps editing disabled after a failed load and retries', async () => {
    let attempts = 0;
    const stored = agentSettingsFixture({ consentedScanRoots: ['C:\\Temp\\Cache'] });
    const getAgentSettings = vi.fn(async () => {
      attempts += 1;
      if (attempts === 1) throw { code: 'internal', details: { reason: LIST_FAILURE_REASON } };
      return stored;
    });
    const listPairings = vi.fn(async () => [makePairing({ expiresAtUnixSecs: futureExpiry() })]);
    const user = userEvent.setup();
    render(
      <PairingView client={clientWith({ listPairings, getAgentSettings } as Partial<SweeperClient>)} />,
    );
    expect(await screen.findByRole('button', { name: /retry loading agent settings/i })).toBeEnabled();
    expect(screen.getByLabelText(/consented scan roots/i)).toBeDisabled();

    await user.click(screen.getByRole('button', { name: /retry loading agent settings/i }));
    await waitFor(() =>
      expect(screen.getByLabelText(/consented scan roots/i)).not.toBeDisabled(),
    );
    expect(screen.getByLabelText(/consented scan roots/i)).toHaveValue('C:\\Temp\\Cache');
    expect(attempts).toBe(2);
  });

  it('round-trips directory paths containing commas losslessly', async () => {
    const user = userEvent.setup();
    const stored = agentSettingsFixture({
      consentedScanRoots: ['C:\\Temp\\Cache,Old', 'C:\\Temp\\Other'],
    });
    const getAgentSettings = vi.fn(async () => stored);
    const setConsentedAgentRoots = vi.fn(async () => stored);
    const listPairings = vi.fn(async () => [makePairing({ expiresAtUnixSecs: futureExpiry() })]);
    render(
      <PairingView
        client={clientWith({ listPairings, getAgentSettings, setConsentedAgentRoots } as Partial<SweeperClient>)}
      />,
    );
    expect(await screen.findByLabelText(/consented scan roots/i)).toHaveValue(
      'C:\\Temp\\Cache,Old\nC:\\Temp\\Other',
    );

    // Saving unchanged must send each comma path as ONE root.
    await user.click(screen.getByRole('button', { name: /set consented roots for/i }));
    await waitFor(() =>
      expect(setConsentedAgentRoots).toHaveBeenCalledWith(
        PAIRING_ID,
        ['C:\\Temp\\Cache,Old', 'C:\\Temp\\Other'],
        [],
      ),
    );
  });

  it('preserves the schedule draft when saving roots', async () => {
    const user = userEvent.setup();
    const stored = agentSettingsFixture({
      schedule: {
        consent: 'enabled',
        kind: 'interval',
        intervalSecs: '3600',
        triggerPath: null,
        triggerThresholdBytes: null,
        configuredAtUnixSecs: '0',
        lastEvaluatedAtUnixSecs: null,
        lastDueAtUnixSecs: null,
      },
    });
    const getAgentSettings = vi.fn(async () => stored);
    const setConsentedAgentRoots = vi.fn(async () => stored);
    const listPairings = vi.fn(async () => [makePairing({ expiresAtUnixSecs: futureExpiry() })]);
    render(
      <PairingView
        client={clientWith({ listPairings, getAgentSettings, setConsentedAgentRoots } as Partial<SweeperClient>)}
      />,
    );
    const interval = await screen.findByLabelText(/interval seconds/i);
    await user.clear(interval);
    await user.type(interval, '7200');

    await user.click(screen.getByRole('button', { name: /set consented roots for/i }));
    await waitFor(() => expect(setConsentedAgentRoots).toHaveBeenCalled());
    expect(screen.getByLabelText(/interval seconds/i)).toHaveValue('7200');
  });

  it('preserves the roots draft when saving the schedule', async () => {
    const user = userEvent.setup();
    const stored = agentSettingsFixture();
    const getAgentSettings = vi.fn(async () => stored);
    const configureAgentSchedule = vi.fn(async () => stored);
    const listPairings = vi.fn(async () => [makePairing({ expiresAtUnixSecs: futureExpiry() })]);
    render(
      <PairingView
        client={clientWith({ listPairings, getAgentSettings, configureAgentSchedule } as Partial<SweeperClient>)}
      />,
    );
    const scanRoots = await screen.findByLabelText(/consented scan roots/i);
    await user.type(scanRoots, 'C:\\Temp\\DraftCache');

    await user.click(screen.getByRole('button', { name: /configure schedule for/i }));
    await waitFor(() => expect(configureAgentSchedule).toHaveBeenCalled());
    expect(screen.getByLabelText(/consented scan roots/i)).toHaveValue('C:\\Temp\\DraftCache');
  });
});

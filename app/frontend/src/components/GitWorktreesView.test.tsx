import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { Settings, SweeperClient, WorktreeDiscovery } from '../api/client';
import { GitWorktreesView } from './GitWorktreesView';

const ROOT_PATH = 'D:\\sandbox\\roots';
const REPO_PATH = 'D:\\sandbox\\roots\\sample';
const LINKED_PATH = 'D:\\sandbox\\linked\\sample-fix';

function baseSettings(overrides: Partial<Settings> = {}): Settings {
  return {
    enableTier1: true,
    enableTier2: true,
    enableTier3: false,
    enableElevationTargets: false,
    minAgeHours: 24,
    allowDeleteUnknown: false,
    customPaths: [],
    gitWorktreeRoots: [ROOT_PATH],
    staleProjectDays: 30,
    ...overrides,
  };
}

function discoveryFixture(): WorktreeDiscovery {
  return {
    worktrees: [
      {
        repositoryPath: REPO_PATH,
        worktreePath: REPO_PATH,
        branch: 'main',
        classification: 'main',
        reasonCodes: ['main_worktree'],
        sizeBytes: '4096',
        prunableResidueBytes: '0',
      },
      {
        repositoryPath: REPO_PATH,
        worktreePath: LINKED_PATH,
        branch: 'fix-login',
        classification: 'safeMerged',
        reasonCodes: ['branch_merged_into_default'],
        sizeBytes: '1234',
        prunableResidueBytes: '0',
      },
    ],
    warnings: [],
  };
}

function stubClient(overrides: Partial<SweeperClient> = {}): SweeperClient {
  return {
    getSettings: vi.fn(async () => baseSettings()),
    updateSettings: vi.fn(async (s: Settings) => s),
    validateWorktreeRoot: vi.fn(async (path: string) => ({ path, allowed: true, reason: 'ok' })),
    discoverGitWorktrees: vi.fn(async () => discoveryFixture()),
    ...overrides,
  } as unknown as SweeperClient;
}

describe('GitWorktreesView', () => {
  it('shows configured roots and lists discovered worktrees with classification and size', async () => {
    const user = userEvent.setup();
    render(<GitWorktreesView client={stubClient()} />);

    expect(await screen.findByText(ROOT_PATH)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /discover worktrees/i }));

    expect(await screen.findByText('fix-login')).toBeInTheDocument();
    expect(screen.getByText(/Safe Merged/i)).toBeInTheDocument();
    expect(screen.getByText(/branch_merged_into_default/)).toBeInTheDocument();
    expect(screen.getByText(/1\.2 KB/)).toBeInTheDocument();
    expect(screen.getByText('Main')).toBeInTheDocument();
  });

  it('adds a validated root through settings and persists it', async () => {
    const user = userEvent.setup();
    const updated: Settings[] = [];
    const client = stubClient({
      updateSettings: vi.fn(async (s: Settings) => {
        updated.push(s);
        return s;
      }),
    });
    render(<GitWorktreesView client={client} />);
    await screen.findByText(ROOT_PATH);

    await user.type(screen.getByLabelText(/new worktree root/i), 'D:\\sandbox\\code');
    await user.click(screen.getByRole('button', { name: /add root/i }));

    await waitFor(() => expect(updated.length).toBe(1));
    expect(updated[0].gitWorktreeRoots).toContain('D:\\sandbox\\code');
    expect(await screen.findByText('D:\\sandbox\\code')).toBeInTheDocument();
  });

  it('does not add a rejected root and shows the reason', async () => {
    const user = userEvent.setup();
    const client = stubClient({
      validateWorktreeRoot: vi.fn(async (path: string) => ({
        path,
        allowed: false,
        reason: 'worktree root is protected or a protected location',
      })),
    });
    render(<GitWorktreesView client={client} />);
    await screen.findByText(ROOT_PATH);

    await user.type(screen.getByLabelText(/new worktree root/i), 'C:\\Windows');
    await user.click(screen.getByRole('button', { name: /add root/i }));

    expect(await screen.findByText(/protected/i)).toBeInTheDocument();
    expect(screen.queryByText('C:\\Windows')).not.toBeInTheDocument();
  });
});

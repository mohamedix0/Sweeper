import { act, render, screen, waitFor, within } from '@testing-library/react';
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
        sizeComplete: true,
        prunableResidueComplete: true,
      },
      {
        repositoryPath: REPO_PATH,
        worktreePath: LINKED_PATH,
        branch: 'fix-login',
        classification: 'safeMerged',
        reasonCodes: ['branch_merged_into_default'],
        sizeBytes: '1234',
        prunableResidueBytes: '0',
        sizeComplete: false,
        prunableResidueComplete: true,
      },
    ],
    warnings: [],
  };
}

// Size and prunable-residue cells (indexes 5 and 6) of the row whose
// branch cell reads `branch`; scoped so partial markers are proven in
// the cells themselves, not in the explanatory paragraph.
function sizeCellsForBranch(branch: string): HTMLElement[] {
  const row = screen.getByText(branch).closest('tr');
  if (!row) throw new Error(`worktree row for branch ${branch} missing`);
  return within(row).getAllByRole('cell');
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
    expect(screen.getByText('Main')).toBeInTheDocument();
    // Checked-out size and residue completeness are separate: the
    // incomplete fix-login checkout is partial while its proven-zero
    // residue is not; the complete main row's cells never are.
    const fixCells = sizeCellsForBranch('fix-login');
    expect(fixCells[5].textContent).toContain('1.2 KB');
    expect(fixCells[5].textContent).toContain('partial');
    expect(fixCells[6].textContent).not.toContain('partial');
    const mainCells = sizeCellsForBranch('main');
    expect(mainCells[5].textContent).not.toContain('partial');
    expect(mainCells[6].textContent).not.toContain('partial');
  });

  it('marks prunable residue partial independently of a complete zero checkout size', async () => {
    const user = userEvent.setup();
    const discovery: WorktreeDiscovery = {
      worktrees: [
        {
          repositoryPath: REPO_PATH,
          worktreePath: LINKED_PATH,
          branch: 'gone-branch',
          classification: 'prunable',
          reasonCodes: ['worktree_missing'],
          sizeBytes: '0',
          prunableResidueBytes: '0',
          sizeComplete: true,
          prunableResidueComplete: false,
        },
      ],
      warnings: [],
    };
    const client = stubClient({
      discoverGitWorktrees: vi.fn(async () => discovery),
    });
    render(<GitWorktreesView client={client} />);
    await screen.findByText(ROOT_PATH);
    await user.click(screen.getByRole('button', { name: /discover worktrees/i }));

    const cells = sizeCellsForBranch('gone-branch');
    expect(cells[5].textContent).not.toContain('partial');
    expect(cells[6].textContent).toContain('partial');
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

  it('publishes saved roots to the App-level onSaved callback', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    render(<GitWorktreesView client={stubClient()} onSaved={onSaved} />);
    await screen.findByText(ROOT_PATH);

    await user.type(screen.getByLabelText(/new worktree root/i), 'D:\\sandbox\\code');
    await user.click(screen.getByRole('button', { name: /add root/i }));

    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(onSaved.mock.calls[0][0].gitWorktreeRoots).toContain('D:\\sandbox\\code');
  });

  it('keeps Add disabled until settings load and offers a retry', async () => {
    const user = userEvent.setup();
    const getSettings = vi
      .fn()
      .mockRejectedValueOnce(new Error('load failed'))
      .mockResolvedValue(baseSettings());
    render(<GitWorktreesView client={stubClient({ getSettings })} />);

    await user.type(screen.getByLabelText(/new worktree root/i), 'D:\\sandbox\\code');
    expect(screen.getByRole('button', { name: /add root/i })).toBeDisabled();
    await user.click(await screen.findByRole('button', { name: /retry loading settings/i }));
    await screen.findByText(ROOT_PATH);
    expect(screen.getByRole('button', { name: /add root/i })).toBeEnabled();
  });

  it('clears the settings load error after a successful retry', async () => {
    const user = userEvent.setup();
    const getSettings = vi
      .fn()
      .mockRejectedValueOnce(new Error('load failed'))
      .mockResolvedValue(baseSettings());
    render(<GitWorktreesView client={stubClient({ getSettings })} />);

    expect(await screen.findByText('load failed')).toBeInTheDocument();
    await user.type(screen.getByLabelText(/new worktree root/i), 'D:\\sandbox\\code');
    await user.click(screen.getByRole('button', { name: /retry loading settings/i }));
    await screen.findByText(ROOT_PATH);

    await waitFor(() => expect(screen.queryByText('load failed')).not.toBeInTheDocument());
    expect(screen.getByRole('button', { name: /add root/i })).toBeEnabled();
  });

  it('keeps a saved root when an earlier settings load resolves late', async () => {
    const user = userEvent.setup();
    let resolveFirstLoad: ((settings: Settings) => void) | null = null;
    const firstLoad = new Promise<Settings>((resolve) => {
      resolveFirstLoad = resolve;
    });
    const getSettings = vi
      .fn()
      .mockImplementationOnce(() => firstLoad)
      .mockResolvedValue(baseSettings());
    render(<GitWorktreesView client={stubClient({ getSettings })} />);

    // The retry's load lands first and a root is saved through it; the
    // still-pending initial load then resolves with the older snapshot.
    await user.click(await screen.findByRole('button', { name: /retry loading settings/i }));
    await screen.findByText(ROOT_PATH);
    await user.type(screen.getByLabelText(/new worktree root/i), 'D:\\sandbox\\code');
    await user.click(screen.getByRole('button', { name: /add root/i }));
    expect(await screen.findByText('D:\\sandbox\\code')).toBeInTheDocument();

    await act(async () => {
      resolveFirstLoad?.(baseSettings());
    });
    expect(screen.getByText('D:\\sandbox\\code')).toBeInTheDocument();
    expect(screen.getByText(ROOT_PATH)).toBeInTheDocument();
  });

  it('root save merges only roots into fresh settings, preserving newer non-root values', async () => {
    const user = userEvent.setup();
    const updated: Settings[] = [];
    const getSettings = vi
      .fn()
      .mockResolvedValueOnce(baseSettings())
      .mockResolvedValue(baseSettings({ enableTier3: true, minAgeHours: 99 }));
    const client = stubClient({
      getSettings,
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
    expect(updated[0].enableTier3).toBe(true);
    expect(updated[0].minAgeHours).toBe(99);
    expect(updated[0].gitWorktreeRoots).toContain('D:\\sandbox\\code');
  });

  it('keeps a draft typed while a root save is pending', async () => {
    const user = userEvent.setup();
    let resolveValidate: ((v: { path: string; allowed: boolean; reason: string }) => void) | null =
      null;
    const validateWorktreeRoot = vi.fn(
      () =>
        new Promise<{ path: string; allowed: boolean; reason: string }>((resolve) => {
          resolveValidate = resolve;
        }),
    );
    const client = stubClient({ validateWorktreeRoot });
    render(<GitWorktreesView client={client} />);
    await screen.findByText(ROOT_PATH);

    const input = screen.getByLabelText(/new worktree root/i);
    await user.type(input, 'D:\\sandbox\\aaa');
    await user.click(screen.getByRole('button', { name: /add root/i }));
    await user.clear(input);
    await user.type(input, 'D:\\sandbox\\bbb');

    await act(async () => {
      resolveValidate?.({ path: 'D:\\sandbox\\aaa', allowed: true, reason: 'ok' });
    });

    await waitFor(() => expect(screen.getByText('D:\\sandbox\\aaa')).toBeInTheDocument());
    expect(input).toHaveValue('D:\\sandbox\\bbb');
  });

  it('retains the draft and shows the warning when the saved root is dropped', async () => {
    const user = userEvent.setup();
    const client = stubClient({
      updateSettings: vi.fn(async (s: Settings) => ({
        ...s,
        gitWorktreeRoots: [ROOT_PATH],
        warnings: ['git_worktree_roots dropped: path does not exist'],
      })),
    });
    render(<GitWorktreesView client={client} />);
    await screen.findByText(ROOT_PATH);

    const input = screen.getByLabelText(/new worktree root/i);
    await user.type(input, 'D:\\sandbox\\gone');
    await user.click(screen.getByRole('button', { name: /add root/i }));

    expect(await screen.findByText(/git_worktree_roots dropped/)).toBeInTheDocument();
    expect(input).toHaveValue('D:\\sandbox\\gone');
  });
});

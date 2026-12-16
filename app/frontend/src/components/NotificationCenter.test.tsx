import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { NotificationCenter } from './NotificationCenter';
import type { PendingNotification, SweeperClient } from '../api/client';

function makePending(overrides: Partial<PendingNotification> = {}): PendingNotification {
  return {
    notificationId: 'notif-1',
    jobId: 'job-1',
    itemId: 'item-1',
    pairingId: 'pairing-1',
    principalName: 'Coding Host',
    category: 'gradle-caches',
    label: 'Gradle Caches',
    risk: 'Caution',
    reason: 'agent_approval_insufficient',
    status: 'pending',
    createdAtUnixSecs: '1800000000',
    repositoryPath: null,
    worktreePath: null,
    branch: null,
    headOid: null,
    reasonCodes: [],
    ...overrides,
  };
}

function clientWith(overrides: Partial<SweeperClient>): SweeperClient {
  return {
    listPendingNotifications: vi.fn(async () => [] as PendingNotification[]),
    resolvePendingNotification: vi.fn(async () => makePending({ status: 'approved_locally' })),
    ...overrides,
  } as unknown as SweeperClient;
}

describe('NotificationCenter', () => {
  it('lists pending sensitive items and states they are never deleted by timeout', async () => {
    render(
      <NotificationCenter
        client={clientWith({
          listPendingNotifications: vi.fn(async () => [makePending()]),
        })}
      />,
    );

    expect(await screen.findByText(/Coding Host/)).toBeTruthy();
    expect(screen.getByText(/Gradle Caches/)).toBeTruthy();
    expect(screen.getByText(/never deleted by timeout/i)).toBeTruthy();
  });

  it('approving locally resolves the notification via the client', async () => {
    const user = userEvent.setup();
    const resolvePendingNotification = vi.fn<SweeperClient['resolvePendingNotification']>(
      async () => makePending({ status: 'approved_locally' }),
    );
    const listPendingNotifications = vi
      .fn<SweeperClient['listPendingNotifications']>()
      .mockResolvedValueOnce([makePending()])
      .mockResolvedValue([]);
    render(
      <NotificationCenter
        client={clientWith({ listPendingNotifications, resolvePendingNotification })}
      />,
    );

    await screen.findByText(/Coding Host/);
    await user.click(screen.getByRole('button', { name: /approve locally.*item-1/i }));
    await waitFor(() =>
      expect(resolvePendingNotification).toHaveBeenCalledWith('notif-1', true),
    );
    await waitFor(() => expect(screen.queryByText(/Coding Host/)).toBeNull());
  });

  it('rejecting locally records a local hold', async () => {
    const user = userEvent.setup();
    const resolvePendingNotification = vi.fn<SweeperClient['resolvePendingNotification']>(
      async () => makePending({ status: 'rejected_locally' }),
    );
    render(
      <NotificationCenter
        client={clientWith({
          listPendingNotifications: vi.fn(async () => [makePending()]),
          resolvePendingNotification,
        })}
      />,
    );

    await screen.findByText(/Coding Host/);
    await user.click(screen.getByRole('button', { name: /reject.*item-1/i }));
    await waitFor(() =>
      expect(resolvePendingNotification).toHaveBeenCalledWith('notif-1', false),
    );
  });

  it('presents repository, worktree, branch, and reason codes for a sensitive worktree', async () => {
    render(
      <NotificationCenter
        client={clientWith({
          listPendingNotifications: vi.fn(async () => [
            makePending({
              category: 'git-worktree-sensitive',
              label: 'feat',
              risk: 'Caution',
              repositoryPath: 'D:\\sandbox\\demo',
              worktreePath: 'D:\\sandbox\\demo-feat',
              branch: 'feat',
              headOid: 'abcdef1234567890abcdef1234567890abcdef12',
              reasonCodes: ['patch_equivalent_commits', 'sensitive_confirmation'],
            }),
          ]),
        })}
      />,
    );

    expect(await screen.findByText(/Repository: D:\\sandbox\\demo/)).toBeTruthy();
    expect(screen.getByText(/Worktree: D:\\sandbox\\demo-feat/)).toBeTruthy();
    expect(screen.getByText(/Branch: feat/)).toBeTruthy();
    expect(screen.getByText(/Head: abcdef123456/)).toBeTruthy();
    expect(screen.getByText(/Reasons: patch_equivalent_commits, sensitive_confirmation/)).toBeTruthy();
  });

  it('shows an empty state when nothing is pending', async () => {
    render(<NotificationCenter client={clientWith({})} />);
    expect(await screen.findByText(/No pending items/i)).toBeTruthy();
  });
});

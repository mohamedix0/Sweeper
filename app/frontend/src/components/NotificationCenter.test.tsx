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

  it('shows an empty state when nothing is pending', async () => {
    render(<NotificationCenter client={clientWith({})} />);
    expect(await screen.findByText(/No pending items/i)).toBeTruthy();
  });
});

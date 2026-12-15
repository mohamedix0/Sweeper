import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { AuditReviewEntry, SweeperClient } from '../api/client';
import { DaemonAuditReview } from './DaemonAuditReview';

function entry(overrides: Partial<AuditReviewEntry> = {}): AuditReviewEntry {
  return {
    source: 'job',
    tsUnixSecs: '1700000000',
    event: 'execution_item_outcome',
    jobId: 'job-1',
    pairingId: 'pairing-1',
    itemId: 'item-1',
    outcome: 'skipped:locked',
    ...overrides,
  };
}

function auditClient(overrides: Partial<SweeperClient>): SweeperClient {
  return {
    listAuditHistory: vi.fn(async () => [entry()]),
    clearAuditHistory: vi.fn(async () => ({
      clearedJobEvents: '3',
      clearedPairingEvents: '2',
    })),
    ...overrides,
  } as unknown as SweeperClient;
}

describe('DaemonAuditReview', () => {
  it('renders sanitized entries newest-first from the client', async () => {
    render(<DaemonAuditReview client={auditClient({})} />);
    await waitFor(() => {
      expect(screen.getByText(/execution_item_outcome/)).toBeTruthy();
    });
    expect(screen.getByText(/skipped:locked/)).toBeTruthy();
    expect(screen.getByText(/job-1/)).toBeTruthy();
  });

  it('shows the empty state with no history and with an older client stub', async () => {
    const empty = auditClient({ listAuditHistory: vi.fn(async () => []) });
    const { rerender } = render(<DaemonAuditReview client={empty} />);
    await waitFor(() => {
      expect(screen.getByText('No audit history yet.')).toBeTruthy();
    });
    rerender(<DaemonAuditReview client={{} as SweeperClient} />);
    expect(screen.getByText('No audit history yet.')).toBeTruthy();
  });

  it('clears only after explicit confirmation, then reloads and reports counts', async () => {
    const user = userEvent.setup();
    const clear = vi.fn(async () => ({
      clearedJobEvents: '3',
      clearedPairingEvents: '2',
    }));
    const list = vi
      .fn()
      .mockResolvedValueOnce([entry()])
      .mockResolvedValue([entry({ event: 'audit_history_cleared' })]);
    render(<DaemonAuditReview client={auditClient({ clearAuditHistory: clear, listAuditHistory: list })} />);
    await waitFor(() => {
      expect(screen.getByText(/execution_item_outcome/)).toBeTruthy();
    });
    await user.click(screen.getByRole('button', { name: 'Clear local audit history' }));
    expect(clear).not.toHaveBeenCalled();
    expect(screen.getByText(/cannot be undone/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Confirm clear audit history' }));
    await waitFor(() => {
      expect(clear).toHaveBeenCalledOnce();
    });
    await waitFor(() => {
      expect(screen.getByText(/Cleared 3 job and 2 pairing audit entries/)).toBeTruthy();
    });
    expect(await screen.findByText(/audit_history_cleared/)).toBeTruthy();
  });

  it('canceling the confirmation never calls clear', async () => {
    const user = userEvent.setup();
    const clear = vi.fn(async () => ({ clearedJobEvents: '0', clearedPairingEvents: '0' }));
    render(<DaemonAuditReview client={auditClient({ clearAuditHistory: clear })} />);
    await user.click(screen.getByRole('button', { name: 'Clear local audit history' }));
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(clear).not.toHaveBeenCalled();
  });

  it('a pre-clear list response cannot overwrite the post-clear list', async () => {
    const user = userEvent.setup();
    let resolveFirst: (value: AuditReviewEntry[]) => void = () => undefined;
    const firstList = new Promise<AuditReviewEntry[]>((resolve) => {
      resolveFirst = resolve;
    });
    const list = vi
      .fn()
      .mockReturnValueOnce(firstList)
      .mockResolvedValue([entry({ event: 'audit_history_cleared' })]);
    const clear = vi.fn(async () => ({ clearedJobEvents: '1', clearedPairingEvents: '0' }));
    render(<DaemonAuditReview client={auditClient({ clearAuditHistory: clear, listAuditHistory: list })} />);
    await user.click(screen.getByRole('button', { name: 'Clear local audit history' }));
    await user.click(screen.getByRole('button', { name: 'Confirm clear audit history' }));
    expect(await screen.findByText(/audit_history_cleared/)).toBeTruthy();
    // The mount-time list started before the clear resolves late: its
    // stale rows must be discarded, not overwrite the post-clear list.
    await act(async () => {
      resolveFirst([entry()]);
    });
    expect(screen.queryByText(/execution_item_outcome/)).toBeNull();
    expect(screen.getByText(/audit_history_cleared/)).toBeTruthy();
  });

  it('invalidates the snapshot when the post-clear reload fails', async () => {
    const user = userEvent.setup();
    const clear = vi.fn(async () => ({ clearedJobEvents: '3', clearedPairingEvents: '2' }));
    const list = vi
      .fn()
      .mockResolvedValueOnce([entry()])
      .mockRejectedValue({ code: 'internal', details: { reason: 'failed to persist scan jobs' } });
    render(<DaemonAuditReview client={auditClient({ clearAuditHistory: clear, listAuditHistory: list })} />);
    await waitFor(() => {
      expect(screen.getByText(/execution_item_outcome/)).toBeTruthy();
    });
    await user.click(screen.getByRole('button', { name: 'Clear local audit history' }));
    await user.click(screen.getByRole('button', { name: 'Confirm clear audit history' }));
    await waitFor(() => {
      expect(screen.getByText(/failed to persist scan jobs/)).toBeTruthy();
    });
    expect(screen.queryByText(/execution_item_outcome/)).toBeNull();
    expect(screen.getByText(/Audit history unavailable/)).toBeTruthy();
  });

  it('invalidates the snapshot when the clear itself errors (partial clear)', async () => {
    const user = userEvent.setup();
    const clear = vi.fn(async () => {
      throw { code: 'internal', details: { reason: 'failed to persist scan jobs' } };
    });
    render(<DaemonAuditReview client={auditClient({ clearAuditHistory: clear })} />);
    await waitFor(() => {
      expect(screen.getByText(/execution_item_outcome/)).toBeTruthy();
    });
    await user.click(screen.getByRole('button', { name: 'Clear local audit history' }));
    await user.click(screen.getByRole('button', { name: 'Confirm clear audit history' }));
    await waitFor(() => {
      expect(screen.getByText(/failed to persist scan jobs/)).toBeTruthy();
    });
    expect(screen.queryByText(/execution_item_outcome/)).toBeNull();
    expect(screen.getByText(/Audit history unavailable/)).toBeTruthy();
  });

  it('surfaces list failures as a dismissible alert', async () => {
    const user = userEvent.setup();
    const failing = auditClient({
      listAuditHistory: vi.fn(async () => {
        throw { code: 'internal', details: { reason: 'failed to persist scan jobs' } };
      }),
    });
    render(<DaemonAuditReview client={failing} />);
    await waitFor(() => {
      expect(screen.getByText(/failed to persist scan jobs/)).toBeTruthy();
    });
    await user.click(screen.getByRole('button', { name: 'Dismiss error' }));
    expect(screen.queryByText(/failed to persist scan jobs/)).toBeNull();
  });
});

import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import {
  AgentScanJobs,
  clearPendingExecution,
  loadPendingExecution,
  resolvePendingExecution,
  savePendingExecution,
  stableExecutionKey,
} from './AgentScanJobs';
import type { ScanJob, ScanReportPage, SweeperClient } from '../api/client';
import { clientWith, JOB_ID, makeJob, outcomesUnrecordedError, reportItem } from './AgentScanJobs.test-support';

describe('AgentScanJobs', () => {
  it('surfaces cross-principal decision conflicts on the job entry', async () => {
    const conflicted = makeJob({
      status: 'Completed',
      conflicts: [
        {
          itemId: 'item-1',
          effective: 'reject',
          kinds: ['approve', 'reject'],
          pairings: ['pairing-a', 'pairing-b'],
        },
      ],
    });
    render(
      <AgentScanJobs
        client={clientWith({ listScanJobs: vi.fn(async () => [conflicted]) })}
      />,
    );
    expect(await screen.findByText(/1 decision conflict/)).toBeTruthy();
    expect(screen.getByText(/item-1/)).toBeTruthy();
    expect(screen.getByText(/reject wins/)).toBeTruthy();
  });

  it('shows running job state and cancels it from the GUI', async () => {
    const user = userEvent.setup();
    const running = makeJob();
    const cancelled = makeJob({ status: 'Cancelled', cancelRequested: true });
    const listScanJobs = vi
      .fn<SweeperClient['listScanJobs']>()
      .mockResolvedValueOnce([running])
      .mockResolvedValue([cancelled]);
    const cancelScanJob = vi.fn<SweeperClient['cancelScanJob']>(async (jobId: string) =>
      makeJob({ jobId, status: 'Cancelled', cancelRequested: true }),
    );
    render(<AgentScanJobs client={clientWith({ listScanJobs, cancelScanJob })} />);

    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    expect(screen.getByText(/Running/)).toBeTruthy();
    expect(screen.getByText(/3\/10 targets/)).toBeTruthy();

    await user.click(screen.getByRole('button', { name: /cancel scan job/i }));
    await waitFor(() => expect(cancelScanJob).toHaveBeenCalledWith(JOB_ID));
    await waitFor(() => expect(screen.getByText(/Cancelled/)).toBeTruthy());
    expect(screen.queryByRole('button', { name: /cancel scan job/i })).toBeNull();
  });

  it('shows cancellation pending while the worker is still running', async () => {
    const user = userEvent.setup();
    let phase: 'running' | 'pending' | 'cancelled' = 'running';
    const listScanJobs = vi.fn<SweeperClient['listScanJobs']>(async () =>
      phase === 'running'
        ? [makeJob()]
        : phase === 'pending'
          ? [makeJob({ status: 'Running', cancelRequested: true })]
          : [makeJob({ status: 'Cancelled', cancelRequested: true })],
    );
    const cancelScanJob = vi.fn<SweeperClient['cancelScanJob']>(async (jobId: string) => {
      phase = 'pending';
      return makeJob({ jobId, status: 'Running', cancelRequested: true });
    });
    render(<AgentScanJobs client={clientWith({ listScanJobs, cancelScanJob })} />);

    expect(await screen.findByText(/Running/)).toBeTruthy();
    // The live status region is mounted (empty) before any cancellation,
    // so a later text change is announced without remounting it.
    expect(screen.getByRole('status')).toHaveTextContent('');
    await user.click(screen.getByRole('button', { name: /cancel scan job/i }));
    await waitFor(() => expect(cancelScanJob).toHaveBeenCalledWith(JOB_ID));

    // Worker still Running after cancel: pending copy is visible in the
    // live status region, the actual status stays Running, and Cancel
    // is disabled.
    expect(await screen.findByText(/Cancellation requested/)).toBeTruthy();
    expect(screen.getByRole('status')).toHaveTextContent(/Cancellation requested/);
    expect(screen.getByText(/Running/)).toBeTruthy();
    expect(screen.getByRole('button', { name: /cancel scan job/i })).toBeDisabled();

    // Once the worker lands Cancelled, the pending copy clears.
    phase = 'cancelled';
    await user.click(screen.getByRole('button', { name: /reload jobs/i }));
    await waitFor(() => expect(screen.getByText(/Cancelled/)).toBeTruthy());
    expect(screen.queryByText(/Cancellation requested/)).toBeNull();
    expect(screen.queryByRole('button', { name: /cancel scan job/i })).toBeNull();
  });

  it('shows completed summaries and fetches a minimized report page', async () => {
    const user = userEvent.setup();
    const completed = makeJob({
      status: 'Completed',
      completedTargets: 10,
      totalItemCount: '3',
      totalSizeBytes: '600',
      totalSkippedCount: '2',
      categories: [
        {
          category: 'user-temp',
          label: 'User Temp',
          risk: 'Safe',
          sizeBytes: '100',
          itemCount: '2',
          skippedCount: '2',
          skipReasonCodes: ['LinkPoint'],
        },
      ],
    });
    const getScanJobReport = vi.fn<SweeperClient['getScanJobReport']>(async () => ({
      jobId: JOB_ID,
      status: 'Completed',
      items: [
        reportItem('item-abc'),
      ],
      nextCursor: null,
      totalItemCount: '3',
    }));
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          getScanJobReport,
        })}
      />,
    );

    expect(await screen.findByText(/User Temp/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /view report/i }));
    await waitFor(() => expect(getScanJobReport).toHaveBeenCalledWith(JOB_ID, 50, null));
    expect(await screen.findByText(/item-abc/)).toBeTruthy();
  });

  it('marks size_incomplete report items as partial sizes', async () => {
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', totalItemCount: '2' });
    const getScanJobReport = vi.fn<SweeperClient['getScanJobReport']>(async () => ({
      jobId: JOB_ID,
      status: 'Completed',
      items: [
        { ...reportItem('item-partial'), reasonCodes: ['safe_merged', 'size_incomplete'] },
        reportItem('item-complete'),
      ],
      nextCursor: null,
      totalItemCount: '2',
    }));
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          getScanJobReport,
        })}
      />,
    );

    await user.click(await screen.findByRole('button', { name: /view report/i }));
    expect(await screen.findByText(/item-partial/)).toBeTruthy();
    expect(screen.getByText(/\(partial\)/)).toBeTruthy();
    expect(screen.getAllByText(/\(partial\)/)).toHaveLength(1);
  });

  it('shows preserved discovery warnings on an empty category with no skips', async () => {
    const user = userEvent.setup();
    const completed = makeJob({
      status: 'Completed',
      totalItemCount: '0',
      categories: [
        {
          category: 'git-worktree',
          label: 'Git worktree',
          risk: 'Safe',
          sizeBytes: '0',
          itemCount: '0',
          skippedCount: '0',
          skipReasonCodes: ['discovery_incomplete'],
        },
      ],
    });
    render(
      <AgentScanJobs
        client={clientWith({ listScanJobs: vi.fn(async () => [completed]) })}
      />,
    );

    // The preserved warning is visible in the category summary even
    // though nothing was skipped and no items were found.
    expect(await screen.findByText(/discovery_incomplete/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /view report/i }));
    expect(await screen.findByText('No report items.')).toBeTruthy();
    expect(screen.getByText(/discovery_incomplete/)).toBeTruthy();
  });

  it('keeps the bare empty state for a complete empty scan with no warning codes', async () => {
    const user = userEvent.setup();
    const completed = makeJob({
      status: 'Completed',
      totalItemCount: '0',
      categories: [
        {
          category: 'git-worktree',
          label: 'Git worktree',
          risk: 'Safe',
          sizeBytes: '0',
          itemCount: '0',
          skippedCount: '0',
          skipReasonCodes: [],
        },
      ],
    });
    render(
      <AgentScanJobs
        client={clientWith({ listScanJobs: vi.fn(async () => [completed]) })}
      />,
    );

    expect(await screen.findByText(/Git worktree/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /view report/i }));
    expect(await screen.findByText('No report items.')).toBeTruthy();
    expect(screen.queryByText(/discovery_incomplete/)).toBeNull();
  });

  it('loads the next report page via nextCursor and hides the control at the end', async () => {
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', totalItemCount: '51' });
    const pageItem = (n: number): ScanReportPage['items'][number] => reportItem(`item-${n}`);
    const getScanJobReport = vi.fn<SweeperClient['getScanJobReport']>(
      async (_jobId: string, _limit: number, cursor: string | null) =>
        cursor === '50'
          ? {
              jobId: JOB_ID,
              status: 'Completed' as const,
              items: [pageItem(51)],
              nextCursor: null,
              totalItemCount: '51',
            }
          : {
              jobId: JOB_ID,
              status: 'Completed' as const,
              items: Array.from({ length: 50 }, (_, i) => pageItem(i + 1)),
              nextCursor: '50',
              totalItemCount: '51',
            },
    );
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          getScanJobReport,
        })}
      />,
    );

    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /view report/i }));
    expect(await screen.findByText(/item-1\b/)).toBeTruthy();

    const loadMore = screen.getByRole('button', { name: /load more/i });
    await user.click(loadMore);

    await waitFor(() => expect(getScanJobReport).toHaveBeenCalledWith(JOB_ID, 50, '50'));
    expect(await screen.findByText(/item-51/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /load more/i })).toBeNull();
  });

  it('hides the pagination control when the report fits one page', async () => {
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', totalItemCount: '1' });
    const getScanJobReport = vi.fn<SweeperClient['getScanJobReport']>(async () => ({
      jobId: JOB_ID,
      status: 'Completed',
      items: [
        reportItem('item-only'),
      ],
      nextCursor: null,
      totalItemCount: '1',
    }));
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          getScanJobReport,
        })}
      />,
    );

    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /view report/i }));
    expect(await screen.findByText(/item-only/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /load more/i })).toBeNull();
  });

  it('refreshes a cached running report page when the job completes', async () => {
    const user = userEvent.setup();
    let phase: 'running' | 'completed' = 'running';
    const listScanJobs = vi.fn<SweeperClient['listScanJobs']>(async () =>
      phase === 'running'
        ? [makeJob()]
        : [makeJob({ status: 'Completed', totalItemCount: '1' })],
    );
    const getScanJobReport = vi.fn<SweeperClient['getScanJobReport']>(async () =>
      phase === 'running'
        ? {
            jobId: JOB_ID,
            status: 'Running' as const,
            items: [],
            nextCursor: null,
            totalItemCount: '0',
          }
        : {
            jobId: JOB_ID,
            status: 'Completed' as const,
            items: [
              reportItem('item-done'),
            ],
            nextCursor: null,
            totalItemCount: '1',
          },
    );
    render(<AgentScanJobs client={clientWith({ listScanJobs, getScanJobReport })} />);

    expect(await screen.findByText(/Running/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /view report/i }));
    expect(await screen.findByText(/No report items yet/i)).toBeTruthy();
    expect(getScanJobReport).toHaveBeenCalledTimes(1);

    phase = 'completed';
    await user.click(screen.getByRole('button', { name: /reload jobs/i }));

    expect(await screen.findByText(/item-done/)).toBeTruthy();
    expect(getScanJobReport.mock.calls.length).toBeGreaterThan(1);
    expect(getScanJobReport).toHaveBeenCalledWith(JOB_ID, 50, null);
  });

  it('keeps polling a stale opened report until the completed page lands', async () => {
    const user = userEvent.setup();
    let phase: 'running' | 'completed' = 'running';
    let reportCalls = 0;
    const listScanJobs = vi.fn<SweeperClient['listScanJobs']>(async () =>
      phase === 'running'
        ? [makeJob()]
        : [makeJob({ status: 'Completed', totalItemCount: '1' })],
    );
    const getScanJobReport = vi.fn<SweeperClient['getScanJobReport']>(async () => {
      reportCalls += 1;
      // Call 1 opens the report while Running. Calls 2-3 are the first
      // completion poll's refetches: both still see the pre-completion
      // Running snapshot, so they are discarded as stale. Call 4 (a
      // later poll) returns the completed page.
      if (phase === 'running' || reportCalls <= 3) {
        return {
          jobId: JOB_ID,
          status: 'Running' as const,
          items: [],
          nextCursor: null,
          totalItemCount: '0',
        };
      }
      return {
        jobId: JOB_ID,
        status: 'Completed' as const,
        items: [
          reportItem('item-done'),
        ],
        nextCursor: null,
        totalItemCount: '1',
      };
    });
    render(<AgentScanJobs client={clientWith({ listScanJobs, getScanJobReport })} />);

    expect(await screen.findByText(/Running/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /view report/i }));
    expect(await screen.findByText(/No report items yet/i)).toBeTruthy();
    expect(reportCalls).toBe(1);

    // The job completes, but the first completion poll's refetches only
    // see stale Running snapshots. Polling must continue on the stale
    // mismatch (no manual Reload) and the UI must surface the refreshing
    // state instead of completed-empty copy.
    phase = 'completed';
    expect(
      await screen.findByText(/refreshing/i, {}, { timeout: 5000 }),
    ).toBeTruthy();
    expect(screen.queryByText(/No report items yet/i)).toBeNull();
    expect(screen.queryByText('No report items.')).toBeNull();

    // A subsequent poll lands the completed page on its own.
    expect(
      await screen.findByText(/item-done/, {}, { timeout: 6000 }),
    ).toBeTruthy();
    expect(reportCalls).toBeGreaterThanOrEqual(4);
  }, 15000);

  it('preserves an already-completed cached report page across reloads', async () => {
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', totalItemCount: '1' });
    const listScanJobs = vi.fn<SweeperClient['listScanJobs']>(async () => [completed]);
    const getScanJobReport = vi.fn<SweeperClient['getScanJobReport']>(async () => ({
      jobId: JOB_ID,
      status: 'Completed',
      items: [
        reportItem('item-kept'),
      ],
      nextCursor: null,
      totalItemCount: '1',
    }));
    render(<AgentScanJobs client={clientWith({ listScanJobs, getScanJobReport })} />);

    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /view report/i }));
    expect(await screen.findByText(/item-kept/)).toBeTruthy();
    expect(getScanJobReport).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: /reload jobs/i }));
    await waitFor(() => expect(listScanJobs.mock.calls.length).toBeGreaterThan(1));
    await act(async () => {});
    expect(getScanJobReport).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/item-kept/)).toBeTruthy();
  });

  it('keeps an action error visible across a successful list poll', async () => {
    const user = userEvent.setup();
    const listScanJobs = vi.fn<SweeperClient['listScanJobs']>(async () => [makeJob()]);
    const cancelScanJob = vi.fn<SweeperClient['cancelScanJob']>(async () => {
      throw new Error('cancel request failed');
    });
    render(<AgentScanJobs client={clientWith({ listScanJobs, cancelScanJob })} />);

    expect(await screen.findByText(/Running/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /cancel scan job/i }));
    expect(await screen.findByText('cancel request failed')).toBeTruthy();

    // A successful list poll clears only list errors, never the action error.
    await user.click(screen.getByRole('button', { name: /reload jobs/i }));
    await waitFor(() => expect(listScanJobs.mock.calls.length).toBeGreaterThan(1));
    await act(async () => {});
    expect(screen.getByText('cancel request failed')).toBeTruthy();

    // The user can dismiss the action error explicitly.
    await user.click(screen.getByRole('button', { name: /dismiss error/i }));
    expect(screen.queryByText('cancel request failed')).toBeNull();
  });

  it('does not overlap list polls while a poll is still in flight', async () => {
    vi.useFakeTimers();
    try {
      const running = makeJob();
      let resolveFirst: (jobs: ScanJob[]) => void = () => {};
      const first = new Promise<ScanJob[]>((resolve) => {
        resolveFirst = resolve;
      });
      let resolveSecond: (jobs: ScanJob[]) => void = () => {};
      const second = new Promise<ScanJob[]>((resolve) => {
        resolveSecond = resolve;
      });
      const listScanJobs = vi
        .fn<SweeperClient['listScanJobs']>()
        .mockImplementationOnce(() => first)
        .mockImplementationOnce(() => second)
        .mockResolvedValue([running]);
      render(<AgentScanJobs client={clientWith({ listScanJobs })} />);
      expect(listScanJobs).toHaveBeenCalledTimes(1);

      // Several poll intervals pass while the first request is pending:
      // no second list request may start.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3000);
      });
      expect(listScanJobs).toHaveBeenCalledTimes(1);

      // Once the in-flight request settles, polling resumes.
      await act(async () => {
        resolveFirst([running]);
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1000);
      });
      expect(listScanJobs).toHaveBeenCalledTimes(2);

      // While that poll is still pending, further intervals must not start
      // overlapping list requests.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3000);
      });
      expect(listScanJobs).toHaveBeenCalledTimes(2);

      await act(async () => {
        resolveSecond([running]);
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it('retries a failed completion report refresh on the next reload', async () => {
    // Fake timers freeze the 1s poll for the whole test: the scripted
    // failing report call can only be consumed by the explicit Reload
    // clicks below, never by a poll racing the click dispatch.
    vi.useFakeTimers();
    try {
      let phase: 'running' | 'completed' = 'running';
      let reportCalls = 0;
      const listScanJobs = vi.fn<SweeperClient['listScanJobs']>(async () =>
        phase === 'running'
          ? [makeJob()]
          : [makeJob({ status: 'Completed', totalItemCount: '1' })],
      );
      const getScanJobReport = vi.fn<SweeperClient['getScanJobReport']>(async () => {
        reportCalls += 1;
        if (phase === 'running') {
          return {
            jobId: JOB_ID,
            status: 'Running' as const,
            items: [],
            nextCursor: null,
            totalItemCount: '0',
          };
        }
        if (reportCalls === 2) {
          throw new Error('report refresh failed');
        }
        return {
          jobId: JOB_ID,
          status: 'Completed' as const,
          items: [
            reportItem('item-done'),
          ],
          nextCursor: null,
          totalItemCount: '1',
        };
      });
      render(<AgentScanJobs client={clientWith({ listScanJobs, getScanJobReport })} />);
      await act(async () => {});

      expect(screen.getByText(/Running/)).toBeTruthy();
      fireEvent.click(screen.getByRole('button', { name: /view report/i }));
      await act(async () => {});
      expect(screen.getByText(/No report items yet/i)).toBeTruthy();
      expect(reportCalls).toBe(1);

      // Completion refresh fails once: the cached Running page stays stale
      // (and the failure is visible) instead of being marked refreshed.
      // The poll timer is never advanced, so only this Reload click can
      // consume the scripted failing report call.
      phase = 'completed';
      fireEvent.click(screen.getByRole('button', { name: /reload jobs/i }));
      await act(async () => {});
      expect(screen.getByText(/report refresh failed/)).toBeTruthy();
      expect(screen.queryByText(/item-done/)).toBeNull();
      expect(reportCalls).toBe(2);

      // The next reload retries because the cached page status still
      // differs from the terminal job status, and success clears the error.
      fireEvent.click(screen.getByRole('button', { name: /reload jobs/i }));
      await act(async () => {});
      expect(screen.queryByText(/report refresh failed/)).toBeNull();
      expect(screen.getByText(/item-done/)).toBeTruthy();
      expect(reportCalls).toBe(3);
    } finally {
      vi.useRealTimers();
    }
  });

  it('discards a late running report response that resolves after completion', async () => {
    let phase: 'running' | 'completed' = 'running';
    let resolveSlow: (page: ScanReportPage) => void = () => {};
    const slowPage = new Promise<ScanReportPage>((resolve) => {
      resolveSlow = resolve;
    });
    const listScanJobs = vi.fn<SweeperClient['listScanJobs']>(async () =>
      phase === 'running'
        ? [makeJob()]
        : [makeJob({ status: 'Completed', totalItemCount: '1' })],
    );
    const completedPage: ScanReportPage = {
      jobId: JOB_ID,
      status: 'Completed',
      items: [
        reportItem('item-done'),
      ],
      nextCursor: null,
      totalItemCount: '1',
    };
    const getScanJobReport = vi
      .fn<SweeperClient['getScanJobReport']>()
      .mockImplementationOnce(() => slowPage)
      .mockResolvedValue(completedPage);
    render(<AgentScanJobs client={clientWith({ listScanJobs, getScanJobReport })} />);

    expect(await screen.findByText(/Running/)).toBeTruthy();
    // Start the slow report request (do not await it: it stays pending).
    fireEvent.click(screen.getByRole('button', { name: /view report/i }));

    // The job completes and a list poll observes it while the slow
    // Running page is still in flight.
    phase = 'completed';
    await waitFor(() => expect(screen.getByText(/Completed/)).toBeTruthy(), {
      timeout: 5000,
    });

    // The stale Running page resolves late; it must not stick — a fresh
    // completed page is fetched and shown instead.
    resolveSlow({
      jobId: JOB_ID,
      status: 'Running',
      items: [],
      nextCursor: null,
      totalItemCount: '0',
    });
    expect(await screen.findByText(/item-done/)).toBeTruthy();
    expect(getScanJobReport.mock.calls.length).toBeGreaterThanOrEqual(2);
  });

  it('surfaces an action error when the report stays stale after refetch', async () => {
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', totalItemCount: '1' });
    // Every fetch returns a stale Running page for a Completed job, so the
    // sequenced refetch is exhausted and fetchFreshReport resolves
    // 'stale': the user must see a retryable notice instead of a no-op.
    const getScanJobReport = vi.fn<SweeperClient['getScanJobReport']>(async () => ({
      jobId: JOB_ID,
      status: 'Running' as const,
      items: [],
      nextCursor: null,
      totalItemCount: '0',
    }));
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          getScanJobReport,
        })}
      />,
    );

    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /view report/i }));
    expect(await screen.findByText(/Report changed — try View report again/)).toBeTruthy();
    expect(getScanJobReport.mock.calls.length).toBeGreaterThanOrEqual(2);
  });

  it('does not surface an error when a poll supersedes the user report fetch', async () => {
    // True supersession: a Running page is already cached, the user starts
    // a new View-report fetch that stays pending, and a list poll lands in
    // between (job now Completed, cached page stale) — the poll's own
    // refresh supersedes the user's sequence and applies the fresh
    // Completed page. The user's late response must resolve as superseded:
    // no "Report changed" action-error banner, and the fresh page stays.
    let phase: 'running' | 'completed' = 'running';
    let resolveSlow: (page: ScanReportPage) => void = () => {};
    const slowPage = new Promise<ScanReportPage>((resolve) => {
      resolveSlow = resolve;
    });
    const runningPage: ScanReportPage = {
      jobId: JOB_ID,
      status: 'Running',
      items: [],
      nextCursor: null,
      totalItemCount: '0',
    };
    const completedPage: ScanReportPage = {
      jobId: JOB_ID,
      status: 'Completed',
      items: [
        reportItem('item-done'),
      ],
      nextCursor: null,
      totalItemCount: '1',
    };
    const listScanJobs = vi.fn<SweeperClient['listScanJobs']>(async () =>
      phase === 'running'
        ? [makeJob()]
        : [makeJob({ status: 'Completed', totalItemCount: '1' })],
    );
    const getScanJobReport = vi
      .fn<SweeperClient['getScanJobReport']>()
      .mockImplementationOnce(async () => runningPage)
      .mockImplementationOnce(() => slowPage)
      .mockResolvedValue(completedPage);
    render(<AgentScanJobs client={clientWith({ listScanJobs, getScanJobReport })} />);

    expect(await screen.findByText(/Running/)).toBeTruthy();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /view report/i }));
    expect(await screen.findByText(/No report items yet/i)).toBeTruthy();
    expect(getScanJobReport).toHaveBeenCalledTimes(1);

    // Start the slow user fetch (stays pending), then the job completes
    // and the poll refresh runs while it is still in flight.
    fireEvent.click(screen.getByRole('button', { name: /view report/i }));
    phase = 'completed';
    await waitFor(() => expect(screen.getByText(/item-done/)).toBeTruthy(), { timeout: 5000 });

    // The superseded user response resolves late: no stale-failure banner,
    // and the poll-applied fresh page is not displaced.
    resolveSlow(runningPage);
    await act(async () => {});
    expect(screen.queryByText(/Report changed — try View report again/)).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByText(/item-done/)).toBeTruthy();
  });

  it('executes a completed plan with its version and a fresh key, busy while running', async () => {
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', planVersion: '7' });
    let resolveExecute: (value: Awaited<ReturnType<SweeperClient['executeScanJobPlan']>>) => void =
      () => {};
    const executePromise = new Promise<Awaited<ReturnType<SweeperClient['executeScanJobPlan']>>>(
      (resolve) => {
        resolveExecute = resolve;
      },
    );
    const executeScanJobPlan = vi.fn<SweeperClient['executeScanJobPlan']>(() => executePromise);
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          executeScanJobPlan,
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    const execute = screen.getByRole('button', { name: /execute plan/i });
    await user.click(execute);
    await waitFor(() => expect(executeScanJobPlan).toHaveBeenCalledTimes(1));
    const [jobId, planVersion, idempotencyKey] = executeScanJobPlan.mock.calls[0];
    expect(jobId).toBe(JOB_ID);
    expect(planVersion).toBe('7');
    expect(typeof idempotencyKey).toBe('string');
    expect(idempotencyKey.length).toBeGreaterThan(0);
    expect(idempotencyKey).toBe(stableExecutionKey({ jobId: JOB_ID, planVersion: '7' }));
    // Busy while the execution is in flight.
    expect(screen.getByRole('button', { name: /execute plan/i })).toBeDisabled();
    resolveExecute({
      jobId: JOB_ID,
      planVersion: '8',
      idempotencyKey,
      replayed: false,
      results: [],
    });
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /execute plan/i })).not.toBeDisabled(),
    );
  });

  it('surfaces a stale-plan execute error inline', async () => {
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', planVersion: '7' });
    const executeScanJobPlan = vi.fn<SweeperClient['executeScanJobPlan']>(async () => {
      throw {
        code: 'invalidInput',
        details: { reason: 'stale plan: current plan version is 9; re-read the report and resubmit' },
      };
    });
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          executeScanJobPlan,
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    expect(await screen.findByText(/stale plan: current plan version is 9/i)).toBeTruthy();
  });

  it('summarizes per-item execution results including failed reasons', async () => {
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', planVersion: '7' });
    const executeScanJobPlan = vi.fn<SweeperClient['executeScanJobPlan']>(async () => ({
      jobId: JOB_ID,
      planVersion: '8',
      idempotencyKey: 'exec-key',
      replayed: false,
      results: [
        { itemId: 'item-1', status: 'deleted', reason: null },
        { itemId: 'item-2', status: 'failed', reason: 'clean_failed' },
        { itemId: 'item-3', status: 'skipped', reason: 'pending_local_confirmation' },
      ],
    }));
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          executeScanJobPlan,
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    expect(await screen.findByText(/1 deleted/)).toBeTruthy();
    expect(screen.getByText(/1 skipped/)).toBeTruthy();
    expect(screen.getByText(/1 failed/)).toBeTruthy();
    expect(screen.getAllByText(/clean_failed/).length).toBeGreaterThan(0);
    expect(screen.getByText(/item-1: deleted/)).toBeTruthy();
    expect(screen.getByText(/item-3: skipped \(pending_local_confirmation\)/)).toBeTruthy();
  });

  it('shows a deleted summary when every item was deleted', async () => {
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', planVersion: '7' });
    const executeScanJobPlan = vi.fn<SweeperClient['executeScanJobPlan']>(async () => ({
      jobId: JOB_ID,
      planVersion: '8',
      idempotencyKey: 'exec-key',
      replayed: false,
      results: [
        { itemId: 'item-1', status: 'deleted', reason: null },
        { itemId: 'item-2', status: 'deleted', reason: null },
      ],
    }));
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          executeScanJobPlan,
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    expect(await screen.findByText(/2 deleted/)).toBeTruthy();
    expect(screen.queryByText(/clean_failed/)).toBeNull();
  });

  it('hides the execute action without a plan version or before completion', async () => {
    const noVersion = makeJob({ status: 'Completed', planVersion: undefined });
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [noVersion]),
          executeScanJobPlan: vi.fn(async () => {
            throw new Error('must not be called');
          }),
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /execute plan/i })).toBeNull();
  });

  it('keeps persisted execution identities independent per job', () => {
    window.localStorage.clear();
    const mine = resolvePendingExecution({ jobId: JOB_ID, planVersion: '7' });
    expect(mine).toEqual({
      planVersion: '7',
      idempotencyKey: stableExecutionKey({ jobId: JOB_ID, planVersion: '7' }),
    });
    expect(loadPendingExecution({ jobId: JOB_ID })).toEqual(mine);
    // A different job derives and persists its OWN identity; the
    // first job's stored entry is untouched, and a later resolve for
    // the first job returns the stored (original) pair verbatim.
    const other = resolvePendingExecution({ jobId: 'job-other', planVersion: '3' });
    expect(other).toEqual({
      planVersion: '3',
      idempotencyKey: stableExecutionKey({ jobId: 'job-other', planVersion: '3' }),
    });
    expect(loadPendingExecution({ jobId: JOB_ID })).toEqual(mine);
    expect(resolvePendingExecution({ jobId: JOB_ID, planVersion: '8' })).toEqual(mine);
    expect(resolvePendingExecution({ jobId: 'job-other', planVersion: '9' })).toEqual(other);
  });

  it('clears the persisted key on a stale-plan answer but keeps it on other errors', async () => {
    window.localStorage.clear();
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', planVersion: '7' });
    const staleExecute = vi.fn<SweeperClient['executeScanJobPlan']>(async () => {
      throw {
        code: 'invalidInput',
        details: { reason: 'stale plan: current plan version is 9; re-read the report and resubmit' },
      };
    });
    const staleRender = render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          executeScanJobPlan: staleExecute,
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    expect(await screen.findByText(/stale plan: current plan version is 9/i)).toBeTruthy();
    expect(loadPendingExecution({ jobId: JOB_ID })).toBeNull();
    staleRender.unmount();

    const failingExecute = vi.fn<SweeperClient['executeScanJobPlan']>(async () => {
      throw new Error('transport down');
    });
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          executeScanJobPlan: failingExecute,
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    expect(await screen.findByText(/transport down/)).toBeTruthy();
    // The result never arrived: the outstanding identity survives for
    // a same-key retry after reopen.
    expect(loadPendingExecution({ jobId: JOB_ID })).toEqual({
      planVersion: '7',
      idempotencyKey: stableExecutionKey({ jobId: JOB_ID, planVersion: '7' }),
    });
    window.localStorage.clear();
  });

  // Round-20 (MINOR-1): the TERMINAL outcomes-unrecorded answer clears
  // the outstanding entry for that job (same exact-match clear as
  // stale-plan); a retryable execution-failed answer keeps it.
  it('clears the persisted key on outcomes-unrecorded but keeps it on retryable errors', async () => {
    window.localStorage.clear();
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', planVersion: '7' });
    const terminalExecute = vi.fn<SweeperClient['executeScanJobPlan']>(async () => {
      throw outcomesUnrecordedError();
    });
    const terminalRender = render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          executeScanJobPlan: terminalExecute,
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    expect(await screen.findByText(/were not recorded/)).toBeTruthy();
    expect(loadPendingExecution({ jobId: JOB_ID })).toBeNull();
    terminalRender.unmount();

    const retryableExecute = vi.fn<SweeperClient['executeScanJobPlan']>(async () => {
      throw {
        code: 'internal',
        details: {
          reason:
            'execution failed; retry with the original idempotency key (recorded outcomes may be preserved on the claim)',
        },
      };
    });
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          executeScanJobPlan: retryableExecute,
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    expect(await screen.findByText(/retry with the original idempotency key/)).toBeTruthy();
    expect(loadPendingExecution({ jobId: JOB_ID })).toEqual({
      planVersion: '7',
      idempotencyKey: stableExecutionKey({ jobId: JOB_ID, planVersion: '7' }),
    });
    window.localStorage.clear();
  });

  // Round-20 (MINOR-1): a terminal answer for an OLDER request must not
  // clear a NEWER outstanding identity stored while it was in flight.
  it('outcomes-unrecorded for an older request does not clear a newer identity', async () => {
    window.localStorage.clear();
    const user = userEvent.setup();
    const completed = makeJob({ status: 'Completed', planVersion: '7' });
    const newer = {
      jobId: JOB_ID,
      planVersion: '8',
      idempotencyKey: stableExecutionKey({ jobId: JOB_ID, planVersion: '8' }),
    };
    const execute = vi.fn<SweeperClient['executeScanJobPlan']>(async () => {
      savePendingExecution(newer);
      throw outcomesUnrecordedError();
    });
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [completed]),
          executeScanJobPlan: execute,
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    expect(await screen.findByText(/were not recorded/)).toBeTruthy();
    expect(loadPendingExecution({ jobId: JOB_ID })).toEqual({
      planVersion: newer.planVersion,
      idempotencyKey: newer.idempotencyKey,
    });
    window.localStorage.clear();
  });

  it('derives a restart-stable execution key per job and plan version', () => {
    // Round-10 #3: the key must survive a GUI restart so a retry can
    // replay preserved outcomes with the ORIGINAL key; a legitimately
    // new plan version must derive a different key.
    const key = stableExecutionKey({ jobId: JOB_ID, planVersion: '7' });
    expect(stableExecutionKey({ jobId: JOB_ID, planVersion: '7' })).toBe(key);
    expect(stableExecutionKey({ jobId: JOB_ID, planVersion: '8' })).not.toBe(key);
    expect(stableExecutionKey({ jobId: 'job-other', planVersion: '7' })).not.toBe(key);
    expect(key.length).toBeGreaterThan(0);
    expect(key.length).toBeLessThanOrEqual(128);
  });

  // Round-15 (#8): a late v7 response must NOT clear the newer v8/key8
  // outstanding identity; only the completing request's own identity clears.
  it('stale completion does not clear a newer pending identity', () => {
    window.localStorage.clear();
    const newer = resolvePendingExecution({ jobId: JOB_ID, planVersion: '8' });
    clearPendingExecution({
      jobId: JOB_ID,
      planVersion: '7',
      idempotencyKey: stableExecutionKey({ jobId: JOB_ID, planVersion: '7' }),
    });
    expect(loadPendingExecution({ jobId: JOB_ID })).toEqual(newer);
    clearPendingExecution({
      jobId: JOB_ID,
      planVersion: newer.planVersion,
      idempotencyKey: newer.idempotencyKey,
    });
    expect(loadPendingExecution({ jobId: JOB_ID })).toBeNull();
  });

  // Round-15 (#9): when the outstanding identity cannot be persisted,
  // execution must NOT dispatch (fail closed) — a lost response could
  // otherwise never replay under the original key. The deterministic
  // key is re-derived identically on retry.
  it('does not dispatch when the pending identity cannot be persisted', async () => {
    window.localStorage.clear();
    const setItem = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('storage unavailable');
    });
    try {
      const user = userEvent.setup();
      const completed = makeJob({ status: 'Completed', planVersion: '7' });
      const executeScanJobPlan = vi.fn<SweeperClient['executeScanJobPlan']>(async () => ({
        jobId: JOB_ID,
        planVersion: '8',
        idempotencyKey: 'exec-key',
        replayed: false,
        results: [],
      }));
      render(
        <AgentScanJobs
          client={clientWith({
            listScanJobs: vi.fn(async () => [completed]),
            executeScanJobPlan,
          })}
        />,
      );
      expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
      await user.click(screen.getByRole('button', { name: /execute plan/i }));
      expect(await screen.findByText(/could not be persisted/i)).toBeTruthy();
      expect(executeScanJobPlan).not.toHaveBeenCalled();
    } finally {
      setItem.mockRestore();
      window.localStorage.clear();
    }
  });

  // Round-13 (#9): an execution dispatched at v7 that COMPLETES
  // (advancing the plan to v8) before the GUI receives the result
  // must replay with the ORIGINAL v7 key after a close/reopen — not
  // derive a fresh v8 key that re-runs removal against deleted files.
  it('reuses the persisted execution key across reopen when the plan version advanced', async () => {
    window.localStorage.clear();
    const user = userEvent.setup();
    const atV7 = makeJob({ status: 'Completed', planVersion: '7' });
    const neverResolves = new Promise<Awaited<ReturnType<SweeperClient['executeScanJobPlan']>>>(() => {});
    const firstExecute = vi.fn<SweeperClient['executeScanJobPlan']>(() => neverResolves);
    const first = render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [atV7]),
          executeScanJobPlan: firstExecute,
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    await waitFor(() => expect(firstExecute).toHaveBeenCalledTimes(1));
    expect(firstExecute.mock.calls[0]).toEqual([
      JOB_ID,
      '7',
      stableExecutionKey({ jobId: JOB_ID, planVersion: '7' }),
    ]);
    //-close/reopen: execution completed server-side meanwhile, so the
    // job list now presents v8.
    first.unmount();
    const atV8 = makeJob({ status: 'Completed', planVersion: '8' });
    const secondExecute = vi.fn<SweeperClient['executeScanJobPlan']>(async () => ({
      jobId: JOB_ID,
      planVersion: '8',
      idempotencyKey: stableExecutionKey({ jobId: JOB_ID, planVersion: '7' }),
      replayed: true,
      results: [{ itemId: 'item-1', status: 'deleted', reason: null }],
    }));
    render(
      <AgentScanJobs
        client={clientWith({
          listScanJobs: vi.fn(async () => [atV8]),
          executeScanJobPlan: secondExecute,
        })}
      />,
    );
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    await waitFor(() => expect(secondExecute).toHaveBeenCalledTimes(1));
    expect(secondExecute.mock.calls[0]).toEqual([
      JOB_ID,
      '7',
      stableExecutionKey({ jobId: JOB_ID, planVersion: '7' }),
    ]);
  });

  // Round-13 (#9): once the GUI RECEIVES the result the persisted key
  // is cleared, so the next (new-version) execution derives fresh.
  it('clears the persisted execution key after the result arrives', async () => {
    window.localStorage.clear();
    const user = userEvent.setup();
    const atV7 = makeJob({ status: 'Completed', planVersion: '7' });
    const atV8 = makeJob({ status: 'Completed', planVersion: '8' });
    const listScanJobs = vi
      .fn<SweeperClient['listScanJobs']>()
      .mockResolvedValueOnce([atV7])
      .mockResolvedValue([atV8]);
    const executeScanJobPlan = vi.fn<SweeperClient['executeScanJobPlan']>(async () => ({
      jobId: JOB_ID,
      planVersion: '8',
      idempotencyKey: stableExecutionKey({ jobId: JOB_ID, planVersion: '7' }),
      replayed: false,
      results: [{ itemId: 'item-1', status: 'deleted', reason: null }],
    }));
    render(<AgentScanJobs client={clientWith({ listScanJobs, executeScanJobPlan })} />);
    expect(await screen.findByText(/Jobs Host/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    expect(await screen.findByText(/1 deleted/)).toBeTruthy();
    // The reload after the result presents v8; executing again must
    // use the fresh v8 identity (the v7 entry was cleared on receipt).
    await user.click(screen.getByRole('button', { name: /execute plan/i }));
    await waitFor(() => expect(executeScanJobPlan).toHaveBeenCalledTimes(2));
    expect(executeScanJobPlan.mock.calls[1]).toEqual([
      JOB_ID,
      '8',
      stableExecutionKey({ jobId: JOB_ID, planVersion: '8' }),
    ]);
  });

  it('shows an empty state when there are no jobs', async () => {
    render(<AgentScanJobs client={clientWith({})} />);
    expect(await screen.findByText(/No scan jobs yet/i)).toBeTruthy();
  });
});

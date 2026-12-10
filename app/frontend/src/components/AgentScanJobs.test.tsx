import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { AgentScanJobs } from './AgentScanJobs';
import type { ScanJob, ScanReportPage, SweeperClient } from '../api/client';

const JOB_ID = 'job-abc123';

function makeJob(overrides: Partial<ScanJob> = {}): ScanJob {
  return {
    jobId: JOB_ID,
    principalName: 'Jobs Host',
    profile: 'full',
    status: 'Running',
    includesCScan: true,
    scopeLabels: ['C:', 'configured-locations'],
    createdAtUnixSecs: '1800000000',
    updatedAtUnixSecs: '1800000060',
    completedTargets: 3,
    totalTargets: 10,
    scannedItems: '42',
    scannedBytes: '2048',
    cancelRequested: false,
    failureReason: null,
    totalItemCount: '0',
    totalSkippedCount: '0',
    totalSizeBytes: '0',
    categories: [],
    ...overrides,
  };
}

function clientWith(overrides: Partial<SweeperClient>): SweeperClient {
  return {
    listScanJobs: vi.fn(async () => [] as ScanJob[]),
    getScanJobReport: vi.fn(async (): Promise<ScanReportPage> => ({
      jobId: JOB_ID,
      status: 'Completed',
      items: [],
      nextCursor: null,
      totalItemCount: '0',
    })),
    cancelScanJob: vi.fn(async (jobId: string) => makeJob({ jobId, status: 'Cancelled', cancelRequested: true })),
    ...overrides,
  } as unknown as SweeperClient;
}

describe('AgentScanJobs', () => {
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
        {
          itemId: 'item-abc',
          category: 'user-temp',
          label: 'User Temp',
          risk: 'Safe',
          sizeBytes: '100',
          reasonCodes: ['eligible'],
        } as ScanReportPage['items'][number],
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

  it('shows an empty state when there are no jobs', async () => {
    render(<AgentScanJobs client={clientWith({})} />);
    expect(await screen.findByText(/No scan jobs yet/i)).toBeTruthy();
  });
});

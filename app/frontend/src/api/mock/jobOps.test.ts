import { describe, expect, it } from 'vitest';
import type { ScanJob } from '../client';
import { buildJobApi } from './jobOps';
import type { MockCtx, MockJob } from './types';

function makeJob(overrides: Partial<MockJob> = {}): MockJob {
  const job: ScanJob = {
    jobId: 'job-1',
    principalName: 'Jobs Host',
    profile: 'full',
    status: 'Running',
    includesCScan: true,
    scopeLabels: ['C:', 'configured-locations'],
    createdAtUnixSecs: '1800000000',
    updatedAtUnixSecs: '1800000060',
    completedTargets: 1,
    totalTargets: 2,
    scannedItems: '3',
    scannedBytes: '300',
    cancelRequested: false,
    failureReason: null,
    totalItemCount: '3',
    totalSkippedCount: '0',
    totalSizeBytes: '600',
    categories: [],
  };
  return {
    ...job,
    reportItems: [
      { itemId: 'item-1', category: 'user-temp', label: 'Temp A', risk: 'Safe', sizeBytes: '100', reasonCodes: ['eligible'] },
      { itemId: 'item-2', category: 'user-temp', label: 'Temp B', risk: 'Safe', sizeBytes: '200', reasonCodes: ['eligible'] },
      { itemId: 'item-3', category: 'user-temp', label: 'Temp C', risk: 'Safe', sizeBytes: '300', reasonCodes: ['eligible'] },
    ],
    ...overrides,
  };
}

function apiWith(job: MockJob) {
  return buildJobApi({ jobs: [job] } as unknown as MockCtx);
}

describe('mock jobOps report cursor', () => {
  it('accepts a null cursor and a valid decimal cursor', async () => {
    const api = apiWith(makeJob());
    const first = await api.getScanJobReport('job-1', 2, null);
    expect(first.items.map((item) => item.itemId)).toEqual(['item-1', 'item-2']);
    expect(first.nextCursor).toBe('2');

    const rest = await api.getScanJobReport('job-1', 2, '2');
    expect(rest.items.map((item) => item.itemId)).toEqual(['item-3']);
    expect(rest.nextCursor).toBeNull();
  });

  it('rejects cursors that are not complete decimals like the desktop parser', async () => {
    const api = apiWith(makeJob());
    for (const cursor of ['12abc', '', '1.5', ' 1', '1 ']) {
      await expect(api.getScanJobReport('job-1', 50, cursor)).rejects.toMatchObject({
        code: 'invalidInput',
        details: { reason: 'invalid cursor' },
      });
    }
  });
});

describe('mock jobOps cancel', () => {
  it('preserves the Running status and only records the cancel request', async () => {
    const api = apiWith(makeJob());
    const cancelled = await api.cancelScanJob('job-1');
    expect(cancelled.status).toBe('Running');
    expect(cancelled.cancelRequested).toBe(true);

    // The stored job still reports the pending-cancellation state.
    const [listed] = await api.listScanJobs();
    expect(listed.status).toBe('Running');
    expect(listed.cancelRequested).toBe(true);
  });
});

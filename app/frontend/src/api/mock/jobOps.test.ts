import { describe, expect, it } from 'vitest';
import type { ScanJob } from '../client';
import { createMockController } from './controller';
import type { MockJob } from './types';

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
    planVersion: '1',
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

// Seed through the mock controller's `seedScanJob` seam (the same seam
// the E2E surface uses) instead of casting a partial ctx past the type
// system: the controller builds a complete ctx and the real job API.
function apiWith(job: MockJob) {
  const controller = createMockController();
  controller.seedScanJob(job);
  return controller;
}

function apiWithJobs(jobs: MockJob[]) {
  const controller = createMockController();
  for (const job of jobs) {
    controller.seedScanJob(job);
  }
  return controller;
}

describe('mock jobOps report cursor', () => {
  it('accepts a null cursor and a valid decimal cursor', async () => {
    const api = apiWith(makeJob({ status: 'Completed' }));
    const first = await api.getScanJobReport('job-1', 2, null);
    expect(first.items.map((item) => item.itemId)).toEqual(['item-1', 'item-2']);
    expect(first.nextCursor).toBe('2');

    const rest = await api.getScanJobReport('job-1', 2, '2');
    expect(rest.items.map((item) => item.itemId)).toEqual(['item-3']);
    expect(rest.nextCursor).toBeNull();
  });

  it('rejects cursors that are not complete decimals like the desktop parser', async () => {
    const api = apiWith(makeJob({ status: 'Completed' }));
    for (const cursor of ['12abc', '', '1.5', ' 1', '1 ']) {
      await expect(api.getScanJobReport('job-1', 50, cursor)).rejects.toMatchObject({
        code: 'invalidInput',
        details: { reason: 'invalid cursor' },
      });
    }
  });

  it('accepts cursors at and beyond 2^53 like the Rust usize parser (past-end empty page)', async () => {
    const api = apiWith(makeJob({ status: 'Completed' }));
    for (const cursor of ['9007199254740992', '9007199254740993', '18446744073709551615']) {
      const page = await api.getScanJobReport('job-1', 50, cursor);
      expect(page.items).toEqual([]);
      expect(page.totalItemCount).toBe('3');
      expect(page.nextCursor).toBeNull();
    }
  });

  it('rejects cursors above the desktop usize range instead of clamping', async () => {
    const api = apiWith(makeJob({ status: 'Completed' }));
    for (const cursor of ['18446744073709551616', '999999999999999999999999999999']) {
      await expect(api.getScanJobReport('job-1', 50, cursor)).rejects.toMatchObject({
        code: 'invalidInput',
        details: { reason: 'invalid cursor' },
      });
    }
  });

  it('defaults limit 0 to the 50-item page like the GUI parser', async () => {
    const api = apiWith(makeJob({ status: 'Completed' }));
    const page = await api.getScanJobReport('job-1', 0, null);
    expect(page.items.map((item) => item.itemId)).toEqual(['item-1', 'item-2', 'item-3']);
    expect(page.nextCursor).toBeNull();
  });
});

describe('mock jobOps desktop parity', () => {
  it('validates limit and cursor BEFORE job lookup like the GUI command', async () => {
    const api = apiWith(makeJob({ status: 'Completed' }));
    // Unknown job + invalid limit: the invalid-input error wins.
    await expect(api.getScanJobReport('no-such-job', 201, null)).rejects.toMatchObject({
      code: 'invalidInput',
      details: { reason: 'invalid limit' },
    });
    // Unknown job + invalid cursor: cursor error wins over notFound too.
    await expect(api.getScanJobReport('no-such-job', 50, 'abc')).rejects.toMatchObject({
      code: 'invalidInput',
      details: { reason: 'invalid cursor' },
    });
    // Unknown job + valid pagination: notFound.
    await expect(api.getScanJobReport('no-such-job', 50, null)).rejects.toMatchObject({
      code: 'notFound',
    });
  });

  it('lists jobs newest-first like the store', async () => {
    const older = makeJob({ jobId: 'job-old' });
    const newer = makeJob({ jobId: 'job-new', status: 'Completed' });
    const api = apiWithJobs([older, newer]);
    const listed = await api.listScanJobs();
    expect(listed.map((job) => job.jobId)).toEqual(['job-new', 'job-old']);
  });

  it('exposes report items only for Completed jobs (empty page otherwise)', async () => {
    const running = await apiWith(makeJob()).getScanJobReport('job-1', 50, null);
    expect(running.status).toBe('Running');
    expect(running.items).toEqual([]);
    expect(running.totalItemCount).toBe('0');
    expect(running.nextCursor).toBeNull();

    const cancelled = await apiWith(makeJob({ status: 'Cancelled' })).getScanJobReport(
      'job-1',
      50,
      null,
    );
    expect(cancelled.status).toBe('Cancelled');
    expect(cancelled.items).toEqual([]);
    expect(cancelled.totalItemCount).toBe('0');
    expect(cancelled.nextCursor).toBeNull();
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

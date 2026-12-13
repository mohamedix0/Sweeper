import { vi } from 'vitest';
import type { ScanJob, ScanReportPage, SweeperClient } from '../api/client';

export const JOB_ID = 'job-abc123';

export function makeJob(overrides: Partial<ScanJob> = {}): ScanJob {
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
    planVersion: '1',
    categories: [],
    conflicts: [],
    ...overrides,
  };
}

/** The bridge's TERMINAL outcomes-unrecorded contract error (round-20). */
export function outcomesUnrecordedError() {
  return {
    code: 'internal',
    details: {
      reason:
        'outcomes_unrecorded: execution outcomes were not recorded; removal may have occurred and cannot be replayed; rescan before making a new decision',
    },
  };
}

export function clientWith(overrides: Partial<SweeperClient>): SweeperClient {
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

export function reportItem(itemId: string): ScanReportPage['items'][number] {
  return {
    itemId,
    category: 'user-temp',
    label: 'User Temp',
    risk: 'Safe',
    sizeBytes: '100',
    reasonCodes: ['eligible'],
  } as ScanReportPage['items'][number];
}

import { describe, expect, it } from 'vitest';
import type { ScanJob } from '../client';
import { createMockController } from './controller';
import type { MockJob } from './types';

function makeJob(overrides: Partial<MockJob> = {}): MockJob {
  const job: ScanJob = {
    jobId: 'job-1',
    principalName: 'Jobs Host',
    profile: 'full',
    status: 'Completed',
    includesCScan: true,
    scopeLabels: ['configured-locations'],
    createdAtUnixSecs: '1800000000',
    updatedAtUnixSecs: '1800000060',
    completedTargets: 1,
    totalTargets: 1,
    scannedItems: '1',
    scannedBytes: '100',
    cancelRequested: false,
    failureReason: null,
    totalItemCount: '1',
    totalSkippedCount: '0',
    totalSizeBytes: '100',
    categories: [],
  };
  return {
    ...job,
    reportItems: [
      { itemId: 'item-1', category: 'user-temp', label: 'Temp A', risk: 'Safe', sizeBytes: '100', reasonCodes: ['eligible'] },
    ],
    ...overrides,
  };
}

describe('mock decisionOps plan versions', () => {
  it('sets planVersion on job creation (seed) instead of leaving it undefined', async () => {
    const api = createMockController();
    api.seedScanJob(makeJob());
    const [listed] = await api.listScanJobs();
    expect(listed.planVersion).toBe('1');
  });

  it('rejects a stale execution and bumps the version on execution', async () => {
    const api = createMockController();
    api.seedScanJob(makeJob({ planVersion: '1' }));
    await expect(api.executeScanJobPlan('job-1', '99', 'exec-1')).rejects.toMatchObject({
      code: 'invalidInput',
      details: { reason: expect.stringContaining('stale plan: current plan version is 1') },
    });
    const executed = await api.executeScanJobPlan('job-1', '1', 'exec-1');
    expect(executed.replayed).toBe(false);
    expect(executed.planVersion).toBe('1');
    const [listed] = await api.listScanJobs();
    expect(listed.planVersion).toBe('2');
  });

  it('replays a completed execution by key regardless of presented version', async () => {
    const api = createMockController();
    api.seedScanJob(makeJob({ planVersion: '1' }));
    const first = await api.executeScanJobPlan('job-1', '1', 'exec-1');
    const replay = await api.executeScanJobPlan('job-1', '12345', 'exec-1');
    expect(replay.replayed).toBe(true);
    expect(replay.planVersion).toBe(first.planVersion);
    expect(replay.results).toEqual(first.results);
    const [listed] = await api.listScanJobs();
    expect(listed.planVersion).toBe('2');
  });

  it('bumps the version on pending resolution and conflicts on opposite re-resolve', async () => {
    const api = createMockController();
    api.seedScanJob(makeJob({ planVersion: '1' }));
    api.seedPendingNotification({
      notificationId: 'notif-1',
      jobId: 'job-1',
      itemId: 'item-1',
      pairingId: 'pairing-1',
      principalName: 'Jobs Host',
      category: 'user-temp',
      label: 'Temp A',
      risk: 'Caution',
      reason: 'agent_approval_insufficient',
      status: 'pending',
      createdAtUnixSecs: '1800000000',
      repositoryPath: null,
      worktreePath: null,
      branch: null,
      headOid: null,
      reasonCodes: [],
    });
    const resolved = await api.resolvePendingNotification('notif-1', true);
    expect(resolved.status).toBe('approved_locally');
    const [listed] = await api.listScanJobs();
    expect(listed.planVersion).toBe('2');
    const again = await api.resolvePendingNotification('notif-1', true);
    expect(again.status).toBe('approved_locally');
    await expect(api.resolvePendingNotification('notif-1', false)).rejects.toMatchObject({
      code: 'invalidInput',
      details: { reason: expect.stringContaining('idempotency key already used') },
    });
  });
});

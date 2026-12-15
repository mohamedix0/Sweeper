import type { AuditReviewEntry, ContractError, PendingNotification, TrustRule } from '../client';
import { defaultSeedLogs } from './data';
import type { MockCtx, MockJob } from './types';
import { defaultSettings } from './configOps';

export function resetMockCtx(ctx: MockCtx) {
  ctx.sessions.clear();
  ctx.analyzerSessions.clear();
  ctx.previews.clear();
  ctx.state.settingsGeneration = 1;
  ctx.state.scanSeq = 0;
  ctx.state.analyzerSeq = 0;
  ctx.state.logSeq = 0;
  ctx.previewSeq.value = 0;
  ctx.state.nowMs = Date.now();
  ctx.mutable.settingsState = defaultSettings();
  ctx.mutable.elevationStatus = { isElevated: false };
  ctx.mutable.relaunchResult = { launched: true };
  ctx.mutable.scanStepDelayMs = 0;
  ctx.revalidation.clear();
  ctx.pairings.length = 0;
  ctx.jobs.length = 0;
  ctx.auditHistory = [];
  ctx.trustRules = [];
  ctx.pendingNotifications = [];
  ctx.planExecutions.clear();
  ctx.logs.length = 0;
  ctx.logs.push(...defaultSeedLogs({ nowMs: ctx.state.nowMs }));
}

export function buildTestApi(ctx: MockCtx) {
  return {
    advanceTimeMs(ms: number) {
      ctx.state.nowMs += ms;
    },
    invalidateSettings() {
      ctx.bumpSettings();
    },
    setScanStepDelayMs(ms: number) {
      ctx.mutable.scanStepDelayMs = Math.max(0, ms);
    },
    setElevationStatus(status: { isElevated: boolean }) {
      ctx.mutable.elevationStatus = { ...status };
    },
    setRelaunchResult(result: { launched: boolean } | { error: ContractError }) {
      ctx.mutable.relaunchResult = 'error' in result ? result : { ...result };
    },
    seedScanJob(job: MockJob) {
      // Mirror the desktop DTO: planVersion is always present (1 once
      // completed, 0 while incomplete) so the UI never renders undefined.
      job.planVersion ??= job.status === 'Completed' ? '1' : '0';
      ctx.jobs.push(job);
    },
    seedTrustRule(rule: TrustRule) {
      ctx.trustRules.push({ ...rule });
    },
    seedPendingNotification(pending: PendingNotification) {
      ctx.pendingNotifications.push({ ...pending });
    },
    seedAuditHistory(entries: AuditReviewEntry[]) {
      ctx.auditHistory = entries.map((entry) => ({ ...entry }));
    },
    // Mock-only transition seam for E2E cache-refresh coverage: flips a
    // seeded job's status in place (Running -> Completed) so the real
    // component poll/transition wiring can be exercised end to end.
    setScanJobStatus(jobId: string, status: MockJob['status']) {
      const job = ctx.jobs.find((candidate) => candidate.jobId === jobId);
      if (job) {
        job.status = status;
        // Completion starts the plan at version 1 (the mock's version 0
        // while incomplete never reaches the execute surface).
        if (status === 'Completed' && (job.planVersion === undefined || job.planVersion === '0')) {
          job.planVersion = '1';
        }
      }
    },
    invalidateItem(itemId: string, options?: { reason?: string; abort?: boolean }) {
      ctx.revalidation.set(itemId, {
        reason: options?.reason ?? 'failed re-validation',
        abort: options?.abort ?? false,
      });
    },
    reset() {
      resetMockCtx(ctx);
    },
  };
}

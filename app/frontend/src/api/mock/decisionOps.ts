import type { PendingNotification, PlanExecutionResult, TrustRule } from '../client';
import { err } from './helpers';
import type { MockCtx } from './types';

function cloneRule(rule: TrustRule): TrustRule {
  return { ...rule };
}

function clonePending(pending: PendingNotification): PendingNotification {
  return { ...pending };
}

/** Mock #194 decision/trust/execution surface. Mirrors the desktop store:
 * default-deny trust rules, pending items that never expire by timeout,
 * idempotent execution replays, and stale-plan rejection. */
export function buildDecisionApi(ctx: MockCtx) {
  return {
    async getTrustPolicy() {
      return ctx.trustRules.map(cloneRule);
    },
    async updateTrustPolicy(rules: TrustRule[]) {
      for (const rule of rules) {
        if (!ctx.pairings.some((pairing) => pairing.pairingId === rule.pairingId)) {
          err({ code: 'invalidInput', reason: 'trust rule names an unknown pairing' });
        }
        if (!rule.category.trim() || !rule.scope.trim()) {
          err({ code: 'invalidInput', reason: 'invalid input' });
        }
      }
      ctx.trustRules = rules.map(cloneRule);
      return ctx.trustRules.map(cloneRule);
    },
    async listPendingNotifications() {
      return ctx.pendingNotifications.map(clonePending);
    },
    async resolvePendingNotification(notificationId: string, approve: boolean) {
      const pending = ctx.pendingNotifications.find(
        (candidate) => candidate.notificationId === notificationId,
      );
      if (!pending) err({ code: 'notFound', reason: 'scan job not found' });
      if (pending.status === 'pending') {
        pending.status = approve ? 'approved_locally' : 'rejected_locally';
      }
      return clonePending(pending);
    },
    async executeScanJobPlan(
      jobId: string,
      planVersion: string,
      idempotencyKey: string,
    ): Promise<PlanExecutionResult> {
      const job = ctx.jobs.find((candidate) => candidate.jobId === jobId);
      if (!job) err({ code: 'notFound', reason: 'scan job not found' });
      const recordKey = `${jobId}:${idempotencyKey}`;
      const recorded = ctx.planExecutions.get(recordKey);
      if (recorded) {
        if (recorded.planVersion !== planVersion) {
          err({
            code: 'invalidInput',
            reason: 'idempotency key already used with a different request',
          });
        }
        return { ...recorded, replayed: true, results: recorded.results.map((r) => ({ ...r })) };
      }
      const items = job.status === 'Completed' ? job.reportItems : [];
      const results = items.map((item) => {
        const pending = ctx.pendingNotifications.some(
          (candidate) =>
            candidate.jobId === jobId &&
            candidate.itemId === item.itemId &&
            candidate.status === 'pending',
        );
        return {
          itemId: item.itemId,
          status: 'skipped',
          reason: pending ? 'pending_local_confirmation' : 'no_approval',
        };
      });
      const result: PlanExecutionResult = {
        jobId,
        planVersion,
        idempotencyKey,
        replayed: false,
        results,
      };
      ctx.planExecutions.set(recordKey, { ...result, results: results.map((r) => ({ ...r })) });
      return result;
    },
  };
}

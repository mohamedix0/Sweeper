import type { PendingNotification, PlanExecutionResult, TrustRule } from '../client';
import { err } from './helpers';
import type { MockCtx, MockJob } from './types';

function cloneRule(rule: TrustRule): TrustRule {
  return { ...rule };
}

function clonePending(pending: PendingNotification): PendingNotification {
  return { ...pending };
}

type BumpVersionQuery = { ctx: MockCtx; jobId: string };

function bumpPlanVersion(query: BumpVersionQuery): void {
  const job = query.ctx.jobs.find((candidate) => candidate.jobId === query.jobId);
  if (job) job.planVersion = String(Number(job.planVersion ?? 0) + 1);
}

function cloneResults(
  results: PlanExecutionResult['results'],
): PlanExecutionResult['results'] {
  return results.map((r) => ({ ...r }));
}

type FindJobQuery = { ctx: MockCtx; jobId: string };

function findMockJob(query: FindJobQuery): MockJob {
  const job = query.ctx.jobs.find((candidate) => candidate.jobId === query.jobId);
  if (!job) err({ code: 'notFound', reason: 'scan job not found' });
  return job;
}

type AssertExecutableQuery = { job: MockJob; planVersion: string };

function assertJobExecutable(query: AssertExecutableQuery): void {
  const { job, planVersion } = query;
  if (job.status !== 'Completed') {
    err({ code: 'invalidInput', reason: 'scan job is not completed' });
  }
  if (job.planVersion !== undefined && job.planVersion !== planVersion) {
    err({
      code: 'invalidInput',
      reason: `stale plan: current plan version is ${job.planVersion}; re-read the report and resubmit`,
    });
  }
}

type ExecutionResultsQuery = {
  ctx: MockCtx;
  jobId: string;
  items: MockJob['reportItems'];
};

function mockExecutionResults(
  query: ExecutionResultsQuery,
): PlanExecutionResult['results'] {
  return query.items.map((item) => {
    const pending = query.ctx.pendingNotifications.some(
      (candidate) =>
        candidate.jobId === query.jobId &&
        candidate.itemId === item.itemId &&
        candidate.status === 'pending',
    );
    return {
      itemId: item.itemId,
      status: 'skipped' as const,
      reason: pending ? 'pending_local_confirmation' : 'no_approval',
    };
  });
}

/** Mock #194 decision/trust/execution surface. Mirrors the desktop store:
 * default-deny trust rules, pending items that never expire by timeout,
 * idempotent execution replays (key + job is the replay identity and the
 * recorded version is returned), stale-plan rejection for fresh keys, and
 * plan-version bumps on execution and local resolution. */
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
      if (pending.status !== 'pending') {
        const same =
          (pending.status === 'approved_locally' && approve) ||
          (pending.status === 'rejected_locally' && !approve);
        if (!same) {
          err({
            code: 'invalidInput',
            reason: 'idempotency key already used with a different request',
          });
        }
        return clonePending(pending);
      }
      pending.status = approve ? 'approved_locally' : 'rejected_locally';
      bumpPlanVersion({ ctx, jobId: pending.jobId });
      return clonePending(pending);
    },
    async executeScanJobPlan(
      jobId: string,
      planVersion: string,
      idempotencyKey: string,
    ): Promise<PlanExecutionResult> {
      const job = findMockJob({ ctx, jobId });
      const recordKey = `${jobId}:${idempotencyKey}`;
      const recorded = ctx.planExecutions.get(recordKey);
      if (recorded) {
        // Completed-record replay: key + job is the identity; the recorded
        // version/results return regardless of the presented version.
        return { ...recorded, replayed: true, results: cloneResults(recorded.results) };
      }
      assertJobExecutable({ job, planVersion });
      const items = job.status === 'Completed' ? job.reportItems : [];
      const results = mockExecutionResults({ ctx, jobId, items });
      const result: PlanExecutionResult = {
        jobId,
        planVersion,
        idempotencyKey,
        replayed: false,
        results,
      };
      ctx.planExecutions.set(recordKey, { ...result, results: cloneResults(results) });
      bumpPlanVersion({ ctx, jobId });
      return result;
    },
  };
}

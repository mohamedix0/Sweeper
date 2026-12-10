import type { ScanJob, ScanReportPage } from '../client';
import { err } from './helpers';
import type { MockCtx, MockJob } from './types';

const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;

function toScanJob(job: MockJob): ScanJob {
  const { reportItems: _reportItems, ...dto } = job;
  return { ...dto, categories: dto.categories.map((category) => ({ ...category })) };
}

export function buildJobApi(ctx: MockCtx) {
  return {
    async listScanJobs() {
      return ctx.jobs.map(toScanJob);
    },
    async getScanJobReport(jobId: string, limit: number, cursor: string | null): Promise<ScanReportPage> {
      const job = ctx.jobs.find((candidate) => candidate.jobId === jobId);
      if (!job) err({ code: 'notFound', reason: 'scan job not found' });
      const effectiveLimit = limit === 0 ? DEFAULT_LIMIT : limit;
      if (!Number.isInteger(effectiveLimit) || effectiveLimit < 1 || effectiveLimit > MAX_LIMIT) {
        err({ code: 'invalidInput', reason: 'invalid limit' });
      }
      const offset = cursor == null ? 0 : Number.parseInt(cursor, 10);
      if (!Number.isInteger(offset) || offset < 0) {
        err({ code: 'invalidInput', reason: 'invalid cursor' });
      }
      const items = job.reportItems.slice(offset, offset + effectiveLimit);
      const nextOffset = offset + items.length;
      return {
        jobId: job.jobId,
        status: job.status,
        items: items.map((item) => ({ ...item })),
        nextCursor: nextOffset < job.reportItems.length ? String(nextOffset) : null,
        totalItemCount: String(job.reportItems.length),
      };
    },
    async cancelScanJob(jobId: string) {
      const job = ctx.jobs.find((candidate) => candidate.jobId === jobId);
      if (!job) err({ code: 'notFound', reason: 'scan job not found' });
      if (job.status === 'Queued' || job.status === 'Running') {
        job.cancelRequested = true;
        job.status = 'Cancelled';
      }
      return toScanJob(job);
    },
  };
}

import type { ScanJob, ScanReportPage } from '../client';
import { err } from './helpers';
import type { MockCtx, MockJob } from './types';

const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;

function toScanJob(job: MockJob): ScanJob {
  const { reportItems: _reportItems, ...dto } = job;
  return { ...dto, categories: dto.categories.map((category) => ({ ...category })) };
}

function findJob(ctx: MockCtx, jobId: string): MockJob {
  const job = ctx.jobs.find((candidate) => candidate.jobId === jobId);
  if (!job) err({ code: 'notFound', reason: 'scan job not found' });
  return job;
}

function isValidLimit(value: number): boolean {
  if (!Number.isInteger(value)) return false;
  if (value < 1) return false;
  return value <= MAX_LIMIT;
}

function effectiveLimit(limit: number): number {
  const value = limit === 0 ? DEFAULT_LIMIT : limit;
  if (!isValidLimit(value)) err({ code: 'invalidInput', reason: 'invalid limit' });
  return value;
}

function isValidOffset(value: number): boolean {
  if (!Number.isInteger(value)) return false;
  return value >= 0;
}

function parseCursor(cursor: string | null): number {
  const offset = cursor == null ? 0 : Number.parseInt(cursor, 10);
  if (!isValidOffset(offset)) err({ code: 'invalidInput', reason: 'invalid cursor' });
  return offset;
}

function reportPage(job: MockJob, offset: number, limit: number): ScanReportPage {
  const items = job.reportItems.slice(offset, offset + limit);
  const nextOffset = offset + items.length;
  return {
    jobId: job.jobId,
    status: job.status,
    items: items.map((item) => ({ ...item })),
    nextCursor: nextOffset < job.reportItems.length ? String(nextOffset) : null,
    totalItemCount: String(job.reportItems.length),
  };
}

export function buildJobApi(ctx: MockCtx) {
  return {
    async listScanJobs() {
      return ctx.jobs.map(toScanJob);
    },
    async getScanJobReport(jobId: string, limit: number, cursor: string | null): Promise<ScanReportPage> {
      const job = findJob(ctx, jobId);
      const limitValue = effectiveLimit(limit);
      const offset = parseCursor(cursor);
      return reportPage(job, offset, limitValue);
    },
    async cancelScanJob(jobId: string) {
      const job = findJob(ctx, jobId);
      if (job.status === 'Queued' || job.status === 'Running') {
        job.cancelRequested = true;
        job.status = 'Cancelled';
      }
      return toScanJob(job);
    },
  };
}

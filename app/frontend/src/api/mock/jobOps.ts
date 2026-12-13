import type { ScanJob, ScanReportPage } from '../client';
import { err } from './helpers';
import type { MockCtx, MockJob } from './types';

const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;

function toScanJob(job: MockJob): ScanJob {
  const { reportItems: _reportItems, ...dto } = job;
  return {
    ...dto,
    categories: dto.categories.map((category) => ({ ...category })),
    conflicts: (dto.conflicts ?? []).map((conflict) => ({ ...conflict })),
  };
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

/** Desktop `usize::MAX` on the 64-bit desktop parser. */
const MAX_CURSOR = 18446744073709551615n;

function parseCursor(cursor: string | null): number {
  if (cursor == null) return 0;
  // Mirror the desktop parser: the whole string must be a decimal offset
  // (a trailing suffix such as "12abc" is invalid, not offset 12). Values
  // up to `usize::MAX` are ACCEPTED like Rust's `usize` parse (a past-end
  // offset yields an empty page) and clamp to MAX_SAFE_INTEGER for JS
  // slicing; anything above that range is rejected, exactly as the
  // desktop parser rejects it.
  if (!/^\+?\d+$/.test(cursor)) err({ code: 'invalidInput', reason: 'invalid cursor' });
  const parsed = BigInt(cursor);
  if (parsed > MAX_CURSOR) err({ code: 'invalidInput', reason: 'invalid cursor' });
  const offset =
    parsed > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(parsed);
  if (!isValidOffset(offset)) err({ code: 'invalidInput', reason: 'invalid cursor' });
  return offset;
}

function reportPage(job: MockJob, offset: number, limit: number): ScanReportPage {
  // Desktop parity: report items exist only once a job completes; every
  // other status reports a well-formed empty page (total 0).
  const visibleItems = job.status === 'Completed' ? job.reportItems : [];
  const items = visibleItems.slice(offset, offset + limit);
  const nextOffset = offset + items.length;
  return {
    jobId: job.jobId,
    status: job.status,
    items: items.map((item) => ({ ...item })),
    nextCursor: nextOffset < visibleItems.length ? String(nextOffset) : null,
    totalItemCount: String(visibleItems.length),
  };
}

export function buildJobApi(ctx: MockCtx) {
  return {
    async listScanJobs() {
      // Store parity: newest first (jobs are seeded oldest-first).
      return [...ctx.jobs].reverse().map(toScanJob);
    },
    async getScanJobReport(jobId: string, limit: number, cursor: string | null): Promise<ScanReportPage> {
      // Desktop parity: pagination validation runs BEFORE the job lookup
      // (daemon_jobs / MCP validate limit+cursor first).
      const limitValue = effectiveLimit(limit);
      const offset = parseCursor(cursor);
      const job = findJob(ctx, jobId);
      return reportPage(job, offset, limitValue);
    },
    async cancelScanJob(jobId: string) {
      const job = findJob(ctx, jobId);
      if (job.status === 'Queued' || job.status === 'Running') {
        // Mirror the real store: a cancel request only records
        // `cancelRequested`; the worker completion that lands the terminal
        // Cancelled status is simulated separately by other fixtures.
        job.cancelRequested = true;
      }
      return toScanJob(job);
    },
  };
}

import type { AuditReviewEntry } from '../client';
import type { MockCtx } from './types';

// Mock local audit review (#201): mirrors the desktop stores' combined,
// newest-first listing and the explicit clear (which leaves one marker
// entry per store, exactly like the real backends).
export function buildAuditApi(ctx: MockCtx) {
  return {
    async listAuditHistory(): Promise<AuditReviewEntry[]> {
      return [...ctx.auditHistory]
        .sort((a, b) => Number(BigInt(b.tsUnixSecs) - BigInt(a.tsUnixSecs)))
        .map((entry) => ({ ...entry }));
    },
    async clearAuditHistory() {
      const now = String(Math.floor(ctx.state.nowMs / 1000));
      let clearedJobEvents = 0;
      let clearedPairingEvents = 0;
      const survivors: AuditReviewEntry[] = [];
      for (const entry of ctx.auditHistory) {
        if (entry.source === 'job') clearedJobEvents += 1;
        else clearedPairingEvents += 1;
      }
      for (const source of ['job', 'pairing'] as const) {
        survivors.push({
          source,
          tsUnixSecs: now,
          event: 'audit_history_cleared',
          jobId: source === 'job' ? 'audit-history' : null,
          pairingId: 'local-user',
          itemId: null,
          outcome: 'cleared',
        });
      }
      ctx.auditHistory = survivors;
      return {
        clearedJobEvents: String(clearedJobEvents),
        clearedPairingEvents: String(clearedPairingEvents),
      };
    },
  };
}

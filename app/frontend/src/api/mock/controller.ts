import type { ContractError, SweeperClient } from '../client';
import { defaultSeedLogs } from './data';
import { buildScanAnalyzerApi } from './scanAnalyzerOps';
import { buildPreviewApi } from './previewOps';
import { buildCleanApi } from './cleanOps';
import { buildConfigApi, defaultSettings } from './configOps';
import { buildDecisionApi } from './decisionOps';
import { buildWorktreeApi } from './worktreeOps';
import { buildJobApi } from './jobOps';
import { buildAuditApi } from './auditOps';
import { buildPairingApi } from './pairingOps';
import { buildTestApi } from './testOps';
import type { AnalyzerSessionState, PreviewState, RevalidationEntry, ScanSessionState } from './types';

export type { MockCtx } from './types';
export type MockController = ReturnType<typeof createMockController>;

function initialInit() {
  if (typeof globalThis === 'undefined') return undefined;
  const key = '__SWEEPER_MOCK_INIT__';
  const g = globalThis as unknown as {
    [k: string]: { elevationStatus?: { isElevated: boolean }; relaunchResult?: { launched: boolean } | { error: ContractError } } | undefined;
  };
  return g[key];
}

export function createMockController(): SweeperClient & {
  advanceTimeMs: (ms: number) => void;
  setScanStepDelayMs: (ms: number) => void;
  cancelActiveScans: () => void;
  invalidateSettings: () => void;
  setElevationStatus: (status: { isElevated: boolean }) => void;
  setRelaunchResult: (result: { launched: boolean } | { error: ContractError }) => void;
  invalidateItem: (itemId: string, options?: { reason?: string; abort?: boolean }) => void;
  seedScanJob: (job: import('./types').MockJob) => void;
  seedTrustRule: (rule: import('../client').TrustRule) => void;
  seedPendingNotification: (pending: import('../client').PendingNotification) => void;
  seedAuditHistory: (entries: import('../client').AuditReviewEntry[]) => void;
  setScanJobStatus: (jobId: string, status: import('./types').MockJob['status']) => void;
  reset: () => void;
} {
  const init = initialInit();
  const state = { nowMs: Date.now(), settingsGeneration: 1, scanSeq: 0, analyzerSeq: 0, logSeq: 0 };
  const ctx = {
    state,
    previewSeq: { value: 0 },
    mutable: {
      settingsState: defaultSettings(),
      elevationStatus: { isElevated: init?.elevationStatus?.isElevated ?? false },
      relaunchResult: init?.relaunchResult ?? ({ launched: true } as const),
      scanStepDelayMs: 0,
    },
    sessions: new Map<string, ScanSessionState>(),
    analyzerSessions: new Map<string, AnalyzerSessionState>(),
    previews: new Map<string, PreviewState>(),
    logs: defaultSeedLogs({ nowMs: state.nowMs }),
    pairings: [],
    jobs: [],
    auditHistory: [],
    trustRules: [],
    pendingNotifications: [],
    planExecutions: new Map(),
    revalidation: new Map<string, RevalidationEntry>(),
    bumpSettings: () => {
      state.settingsGeneration += 1;
    },
  };
  return { ...buildScanAnalyzerApi(ctx), ...buildPreviewApi(ctx), ...buildCleanApi(ctx), ...buildConfigApi(ctx), ...buildPairingApi(ctx), ...buildJobApi(ctx), ...buildAuditApi(ctx), ...buildDecisionApi(ctx), ...buildWorktreeApi(ctx), ...buildTestApi(ctx) };
}

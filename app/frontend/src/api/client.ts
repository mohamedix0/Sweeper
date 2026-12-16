import { commands, events } from '../contract/bindings';
import type {
  AnalyzerNodeDto,
  ContractError,
  PairingStatusDto,
  RiskDto,
  ScanItemDto,
  SkippedReasonDto,
  TargetScanResultDto,
  TierDto,
} from '../contract/bindings';
import { mockController } from './mock';

export type { AnalyzerNodeDto, ContractError, RiskDto, ScanItemDto, SkippedReasonDto, TargetScanResultDto, TierDto };

export type CleanProgressEvent = {
  previewToken: string;
  targetId: string;
  completedItems: string;
  totalItems: string;
  bytesFreedSoFar: string;
  status: string;
};

export type ExecuteCleanResponse = {
  bytesFreed: string;
  deletedCount: string;
  skippedCount: string;
  skippedReasons: SkippedReasonDto[];
  aborted: boolean;
  abortReason: string | null;
  logId: string | null;
  journalErrors?: string[];
};

// Pairing DTOs come from the generated contract bindings (the command
// signatures in `contract/bindings`), never hand-mirrored here: the
// generated `PairingStatusDto` is the lifecycle union, and the pairing /
// create-result shapes are the `listPairings` / `createPairing` payloads.
export type PairingStatus = PairingStatusDto;

export type Pairing = Extract<
  Awaited<ReturnType<typeof commands.listPairings>>,
  { status: 'ok' }
>['data'][number];

export type CreatePairingResult = Extract<
  Awaited<ReturnType<typeof commands.createPairing>>,
  { status: 'ok' }
>['data'];

// Durable profile-scan job DTOs (#193) come from the generated bindings:
// the GUI lists jobs, pages minimized reports, and cancels by handle only.
export type ScanJob = Extract<
  Awaited<ReturnType<typeof commands.listScanJobs>>,
  { status: 'ok' }
>['data'][number];

export type ScanReportPage = Extract<
  Awaited<ReturnType<typeof commands.getScanJobReport>>,
  { status: 'ok' }
>['data'];

// Decisions/trust/execution DTOs (#194) come from the generated bindings:
// the GUI edits the user-only trust policy and resolves pending items by
// handle only; MCP exposes no trust-policy write operation.
export type TrustRule = Extract<
  Awaited<ReturnType<typeof commands.getTrustPolicy>>,
  { status: 'ok' }
>['data'][number];

export type PendingNotification = Extract<
  Awaited<ReturnType<typeof commands.listPendingNotifications>>,
  { status: 'ok' }
>['data'][number];

export type PlanExecutionResult = Extract<
  Awaited<ReturnType<typeof commands.executeScanJobPlan>>,
  { status: 'ok' }
>['data'];

// Local audit review DTOs (#201) come from the generated bindings: the
// GUI renders sanitized outcome/decision entries and clears local audit
// history explicitly; no credential or free-form detail crosses here.
export type AuditReviewEntry = Extract<
  Awaited<ReturnType<typeof commands.listAuditHistory>>,
  { status: 'ok' }
>['data'][number];

export type AuditClearResult = Extract<
  Awaited<ReturnType<typeof commands.clearAuditHistory>>,
  { status: 'ok' }
>['data'];

// Agent-settings DTOs (#199) come from the generated bindings: the GUI
// inspects consented envelopes/schedule, consents root envelopes, and
// answers the setup bundle locally; MCP callers can neither consent
// envelopes nor configure schedule consent.
export type AgentSettings = Extract<
  Awaited<ReturnType<typeof commands.getAgentSettings>>,
  { status: 'ok' }
>['data'];

// The grouped schedule-configuration inputs come from the generated
// `configureAgentSchedule` signature's single params object.
export type ConfigureAgentScheduleParams = Parameters<typeof commands.configureAgentSchedule>[0]['params'];

export type AgentSetupBundle = Extract<
  Awaited<ReturnType<typeof commands.getAgentSetupBundle>>,
  { status: 'ok' }
>['data'];

// Read-only Git worktree discovery DTOs (#196) come from the generated
// bindings: the GUI lists repository / worktree / branch / classification
// / size and never submits a deletion path.
export type WorktreeDiscovery = Extract<
  Awaited<ReturnType<typeof commands.discoverGitWorktrees>>,
  { status: 'ok' }
>['data'];

export type WorktreeRecord = WorktreeDiscovery['worktrees'][number];

export type ValidateWorktreeRootResult = Extract<
  Awaited<ReturnType<typeof commands.validateWorktreeRoot>>,
  { status: 'ok' }
>['data'];

export type ElevationStatus = { isElevated: boolean };
export type RelaunchResult = { launched: boolean };

export type ScanProgressEvent =
  | { kind: 'started'; session_id: string }
  | {
      kind: 'progress';
      session_id: string;
      completed_targets: number;
      total_targets: number;
      current_target_id: string | null;
      current_target_name: string | null;
      scanned_items: string;
      scanned_bytes: string;
    }
  | { kind: 'cancelled'; session_id: string }
  | { kind: 'completed'; session_id: string }
  | { kind: 'failed'; session_id: string; error: ContractError };

export type ScanProgress = ScanProgressEvent;

export type AnalyzerProgressEvent = {
  sessionId: string;
  /** True only for the run's start event; older/mock clients may omit it. */
  isStart?: boolean;
  scannedDirs: string;
  scannedFiles: string;
  scannedBytes: string;
  currentPath: string | null;
};

export type ScanResults = {
  sessionId: string;
  startedUnixSecs: string;
  minAgeHours: number;
  targets: TargetScanResultDto[];
};

export type PreviewCleanResult = {
  previewToken: string;
  breakdown: { targetId: string; targetName: string; selectedCount: string; selectedBytes: string }[];
  totalSelectedCount: string;
  totalSelectedBytes: string;
  skippedCount?: string;
  skippedReasons?: string[];
};

export type StartAnalyzerResult = {
  sessionId: string;
  rootPath: string;
  totalBytes: string;
  totalItems: string;
  scannedDirs: string;
  scannedFiles: string;
  cancelled: boolean;
  warnings: string[];
  root: AnalyzerNodeDto;
};

export type Settings = {
  enableTier1: boolean;
  enableTier2: boolean;
  enableTier3: boolean;
  enableElevationTargets: boolean;
  minAgeHours: number;
  allowDeleteUnknown: boolean;
  customPaths: string[];
  // Validated read-only Git worktree scan roots (#196). Optional so older
  // persisted payloads and mock fixtures stay compatible.
  gitWorktreeRoots?: string[];
  staleProjectDays: number;
  // Retention window in days for durable agent reports/plans and local
  // audit history (#201). Optional so older fixtures stay compatible;
  // normalized to the backend default (30) when absent.
  reportRetentionDays?: number;
  // Inactivity threshold in days for automatic Git worktree cleanup
  // (#215). Optional so older fixtures stay compatible; normalized
  // to the backend default (30) when absent.
  worktreeInactivityDays?: number;
  // Non-fatal sanitization diagnostics from the store's load/parse (#146).
  // Optional so older persisted payloads and mock clients stay compatible.
  warnings?: string[];
};

export interface SweeperClient {
  startScan(tiers: TierDto[] | null, onProgress?: (e: ScanProgressEvent) => void): Promise<{ sessionId: string }>;
  getScanResults(sessionId: string): Promise<ScanResults>;
  cancelScan(sessionId: string): Promise<void>;
  previewClean(
    sessionId: string,
    itemIds: string[],
    confirmations: { typedConfirmation: string | null } | null,
  ): Promise<PreviewCleanResult>;
  executeClean(previewToken: string, onProgress?: (e: CleanProgressEvent) => void): Promise<ExecuteCleanResponse>;
  startAnalyzer(root: string | null, onProgress?: (e: AnalyzerProgressEvent) => void): Promise<StartAnalyzerResult>;
  cancelAnalyzer(sessionId: string): Promise<void>;
  explainItem(itemId: string): Promise<{ itemId: string; title: string; description: string; risk: RiskDto }>;
  getSettings(): Promise<Settings>;
  updateSettings(settings: Settings): Promise<Settings>;
  getElevationStatus(): Promise<ElevationStatus>;
  relaunchElevated(): Promise<RelaunchResult>;
  validateCustomPath(path: string): Promise<{ path: string; allowed: boolean; reason: string }>;
  listLogs(): Promise<{ id: string; name: string; modifiedUnixSecs: string | null; sizeBytes: string | null }[]>;
  readLog(logId: string): Promise<{ id: string; content: string }>;
  createPairing(name: string): Promise<CreatePairingResult>;
  listPairings(): Promise<Pairing[]>;
  setPairingGrants(pairingId: string, grantedRoots: string[], grantedProjects: string[]): Promise<Pairing>;
  getAgentSetupBundle(): Promise<AgentSetupBundle>;
  getAgentSettings(pairingId: string): Promise<AgentSettings>;
  setConsentedAgentRoots(pairingId: string, consentedScanRoots: string[], consentedWorktreeRoots: string[]): Promise<AgentSettings>;
  configureAgentSchedule(params: ConfigureAgentScheduleParams): Promise<AgentSettings>;
  revokePairing(pairingId: string): Promise<void>;
  listScanJobs(): Promise<ScanJob[]>;
  getScanJobReport(jobId: string, limit: number, cursor: string | null): Promise<ScanReportPage>;
  cancelScanJob(jobId: string): Promise<ScanJob>;
  getTrustPolicy(): Promise<TrustRule[]>;
  updateTrustPolicy(rules: TrustRule[]): Promise<TrustRule[]>;
  listPendingNotifications(): Promise<PendingNotification[]>;
  resolvePendingNotification(notificationId: string, approve: boolean): Promise<PendingNotification>;
  executeScanJobPlan(jobId: string, planVersion: string, idempotencyKey: string): Promise<PlanExecutionResult>;
  listAuditHistory(): Promise<AuditReviewEntry[]>;
  clearAuditHistory(): Promise<AuditClearResult>;
  discoverGitWorktrees(): Promise<WorktreeDiscovery>;
  validateWorktreeRoot(path: string): Promise<ValidateWorktreeRootResult>;
}

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export function shouldUseMockBackend(): boolean {
  const env = (import.meta as unknown as { env?: Record<string, string | undefined> }).env ?? {};
  if (env.VITE_SWEEPER_MOCK === '1' || env.VITE_SWEEPER_MOCK === 'true') return true;
  if (env.MODE === 'test') return true;
  return !isTauriRuntime();
}

function unwrap<T>(res: { status: 'ok'; data: T } | { status: 'error'; error: ContractError }): T {
  if (res.status === 'ok') return res.data;
  throw res.error;
}

function normalizeSettings(settings: Settings & { enableElevationTargets?: boolean }): Settings {
  return {
    ...settings,
    enableElevationTargets: settings.enableElevationTargets ?? false,
    gitWorktreeRoots: settings.gitWorktreeRoots ?? [],
    reportRetentionDays: settings.reportRetentionDays ?? 30,
    worktreeInactivityDays: settings.worktreeInactivityDays ?? 30,
  };
}

async function withScanProgress<T>(onProgress: ((e: ScanProgressEvent) => void) | undefined, run: () => Promise<{ status: 'ok'; data: T } | { status: 'error'; error: ContractError }>): Promise<T> {
  let unlisten: (() => void) | null = null;
  try {
    if (onProgress) unlisten = await events.scanProgressEvent.listen((event) => onProgress(event.payload as ScanProgressEvent));
    return unwrap(await run());
  } finally { if (unlisten) unlisten(); }
}

async function withCleanProgress<T>(previewToken: string, onProgress: ((e: CleanProgressEvent) => void) | undefined, run: () => Promise<{ status: 'ok'; data: T } | { status: 'error'; error: ContractError }>): Promise<T> {
  let unlisten: (() => void) | null = null;
  try {
    if (onProgress) unlisten = await events.cleanProgressEvent.listen((event) => { const payload = event.payload as CleanProgressEvent; if (payload.previewToken === previewToken) onProgress(payload); });
    return unwrap(await run());
  } finally { if (unlisten) unlisten(); }
}

async function withAnalyzerProgress<T>(onProgress: ((e: AnalyzerProgressEvent) => void) | undefined, run: () => Promise<{ status: 'ok'; data: T } | { status: 'error'; error: ContractError }>): Promise<T> {
  let unlisten: (() => void) | null = null;
  // The Tauri event channel is global, so a cancelled earlier run's final event
  // can reach this listener. The backend tags the first event of a run with
  // `isStart`, which carries the authoritative session id. Latch only on that
  // marker; events arriving before it belong to an earlier run and are dropped.
  // Once latched, events are forwarded live — buffering until the command
  // resolves would freeze progress and make Stop a no-op for the whole walk.
  let sessionId: string | null = null;
  const heldBeforeStart: AnalyzerProgressEvent[] = [];
  try {
    if (onProgress) unlisten = await events.analyzerProgressEvent.listen((event) => {
      const payload = event.payload as AnalyzerProgressEvent;
      if (sessionId === null) {
        if (!payload.isStart) {
          heldBeforeStart.push(payload);
          return;
        }
        sessionId = payload.sessionId;
        onProgress(payload);
        for (const held of heldBeforeStart) {
          if (held.sessionId === sessionId) onProgress(held);
        }
        return;
      }
      if (payload.sessionId === sessionId) onProgress(payload);
    });
    return unwrap(await run());
  } finally { if (unlisten) unlisten(); }
}

export function createTauriClient(): SweeperClient {
  return {
    startScan: (tiers, onProgress) => withScanProgress(onProgress, () => commands.startScan({ tiers })),
    getScanResults: async (sessionId) => unwrap(await commands.getScanResults({ sessionId })),
    cancelScan: async (sessionId) => { unwrap(await commands.cancelScan({ sessionId })); },
    previewClean: async (sessionId, itemIds, confirmations) => unwrap(await commands.previewClean({ sessionId, itemIds, confirmations })),
    executeClean: (previewToken, onProgress) => withCleanProgress(previewToken, onProgress, () => commands.executeClean({ previewToken })),
    startAnalyzer: (root, onProgress) => withAnalyzerProgress(onProgress, () => commands.startAnalyzer({ root })),
    cancelAnalyzer: async (sessionId) => { unwrap(await commands.cancelAnalyzer({ sessionId })); },
    explainItem: async (itemId) => unwrap(await commands.explainItem({ itemId })),
    getSettings: async () => normalizeSettings(unwrap(await commands.getSettings()) as Settings & { enableElevationTargets?: boolean }),
    updateSettings: async (settings) => normalizeSettings(unwrap(await commands.updateSettings({ settings })) as Settings & { enableElevationTargets?: boolean }),
    getElevationStatus: async () => unwrap(await commands.getElevationStatus()),
    relaunchElevated: async () => unwrap(await commands.relaunchElevated()),
    validateCustomPath: async (path) => unwrap(await commands.validateCustomPath({ path })),
    listLogs: async () => unwrap(await commands.listLogs()),
    readLog: async (logId) => unwrap(await commands.readLog({ logId })),
    createPairing: async (name) => unwrap(await commands.createPairing({ name })),
    listPairings: async () => unwrap(await commands.listPairings()),
    setPairingGrants: async (pairingId, grantedRoots, grantedProjects) =>
      unwrap(await commands.setPairingGrants({ pairingId, grantedRoots, grantedProjects })),
    getAgentSetupBundle: async () => unwrap(await commands.getAgentSetupBundle()),
    getAgentSettings: async (pairingId) => unwrap(await commands.getAgentSettings({ pairingId })),
    setConsentedAgentRoots: async (pairingId, consentedScanRoots, consentedWorktreeRoots) =>
      unwrap(await commands.setConsentedAgentRoots({ pairingId, consentedScanRoots, consentedWorktreeRoots })),
    configureAgentSchedule: async (params) =>
      unwrap(await commands.configureAgentSchedule({ params })),
    revokePairing: async (pairingId) => { unwrap(await commands.revokePairing({ pairingId })); },
    listScanJobs: async () => unwrap(await commands.listScanJobs()),
    getScanJobReport: async (jobId, limit, cursor) => unwrap(await commands.getScanJobReport({ jobId, limit, cursor })),
    cancelScanJob: async (jobId) => unwrap(await commands.cancelScanJob({ jobId })),
    getTrustPolicy: async () => unwrap(await commands.getTrustPolicy()),
    updateTrustPolicy: async (rules) => unwrap(await commands.updateTrustPolicy({ rules })),
    listPendingNotifications: async () => unwrap(await commands.listPendingNotifications()),
    resolvePendingNotification: async (notificationId, approve) =>
      unwrap(await commands.resolvePendingNotification({ notificationId, approve })),
    executeScanJobPlan: async (jobId, planVersion, idempotencyKey) =>
      unwrap(await commands.executeScanJobPlan({ jobId, planVersion, idempotencyKey })),
    listAuditHistory: async () => unwrap(await commands.listAuditHistory()),
    clearAuditHistory: async () => unwrap(await commands.clearAuditHistory()),
    discoverGitWorktrees: async () => unwrap(await commands.discoverGitWorktrees()),
    validateWorktreeRoot: async (path) => unwrap(await commands.validateWorktreeRoot({ path })),
  };
}

export function createClient(): SweeperClient {
  if (shouldUseMockBackend()) {
    if (typeof window !== 'undefined') {
      (window as unknown as { __sweeperMock?: SweeperClient }).__sweeperMock = mockController;
    }
    return mockController;
  }
  return createTauriClient();
}

export function isContractError(e: unknown): e is ContractError {
  return (
    typeof e === 'object' &&
    e !== null &&
    'code' in e &&
    typeof (e as { code: unknown }).code === 'string' &&
    'details' in e
  );
}

export function formatContractError(e: unknown): string {
  if (isContractError(e)) {
    if (e.code === 'unknownItem') return `Unknown item(s): ${e.details.count}`;
    if (e.code === 'scanCancelled') return 'Scan cancelled.';
    return e.details.reason || e.code;
  }
  if (e instanceof Error) return e.message;
  return 'An unexpected error occurred.';
}
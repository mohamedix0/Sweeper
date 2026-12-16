import type { RiskDto, Settings } from '../client';
import { err } from './helpers';
import { evaluateCustomPath } from './pathPolicy';
import type { CustomPathVerdict } from './pathPolicy';
import type { MockCtx } from './types';

export function defaultSettings(): Settings {
  return {
    enableTier1: true,
    enableTier2: true,
    enableTier3: false,
    enableElevationTargets: false,
    minAgeHours: 24,
    allowDeleteUnknown: false,
    customPaths: [],
    gitWorktreeRoots: [],
    staleProjectDays: 30,
    reportRetentionDays: 30,
    worktreeInactivityDays: 30,
  };
}

function cloneSettings(settings: Settings): Settings {
  return {
    ...settings,
    customPaths: [...settings.customPaths],
    gitWorktreeRoots: [...(settings.gitWorktreeRoots ?? [])],
  };
}

function validatePath(input: { path: string }): CustomPathVerdict {
  const trimmed = input.path.trim();
  // Mirrors the real `validate_custom_path` command: empty input is a typed
  // InvalidInput error, not a denied verdict.
  if (!trimmed) err({ code: 'invalidInput', reason: 'path is required' });
  return evaluateCustomPath(trimmed);
}

function normalizeUpdatedSettings(settings: Settings): Settings {
  return {
    ...settings,
    enableElevationTargets: settings.enableElevationTargets ?? false,
    reportRetentionDays: settings.reportRetentionDays ?? 30,
    worktreeInactivityDays: settings.worktreeInactivityDays ?? 30,
    customPaths: [...(settings.customPaths ?? [])],
    gitWorktreeRoots: [...(settings.gitWorktreeRoots ?? [])],
  };
}

type Explanation = { itemId: string; title: string; description: string; risk: RiskDto };

function toExplanation(input: { itemId: string; title: string; description: string; risk: RiskDto }): Explanation {
  return { itemId: input.itemId, title: input.title, description: input.description, risk: input.risk };
}

function scanTitle(item: { targetName: string }): string {
  return item.targetName;
}

function analyzerTitle(node: { name?: string | null; path: string }): string {
  return node.name || node.path;
}

function explanationForEntry<T extends { description: string; risk: RiskDto }>(input: {
  itemId: string;
  entry: T | undefined;
  titleOf: (entry: T) => string;
}): Explanation | null {
  if (!input.entry) return null;
  return toExplanation({
    itemId: input.itemId,
    title: input.titleOf(input.entry),
    description: input.entry.description,
    risk: input.entry.risk,
  });
}

function pickExplanation(current: Explanation | null, next: Explanation | null): Explanation | null {
  return current ?? next;
}

function findInSessionList<TSession>(input: {
  sessions: Iterable<TSession>;
  resolve: (session: TSession) => Explanation | null;
}): Explanation | null {
  let found: Explanation | null = null;
  for (const session of input.sessions) {
    found = pickExplanation(found, input.resolve(session));
  }
  return found;
}

function findExplanation(input: { ctx: MockCtx; itemId: string }): Explanation | null {
  const fromScan = findInSessionList({
    sessions: input.ctx.sessions.values(),
    resolve: (session) =>
      explanationForEntry({
        itemId: input.itemId,
        entry: session.itemsById.get(input.itemId),
        titleOf: scanTitle,
      }),
  });
  return pickExplanation(
    fromScan,
    findInSessionList({
      sessions: input.ctx.analyzerSessions.values(),
      resolve: (session) =>
        explanationForEntry({
          itemId: input.itemId,
          entry: session.nodesById.get(input.itemId),
          titleOf: analyzerTitle,
        }),
    }),
  );
}

function explainItem(input: { ctx: MockCtx; itemId: string }) {
  const found = findExplanation(input);
  if (found) return found;
  err({ code: 'notFound', reason: 'Item not found.' });
}

function findLog(input: { ctx: MockCtx; logId: string }) {
  return input.ctx.logs.find((entry) => entry.id === input.logId) ?? null;
}

export function buildConfigApi(ctx: MockCtx) {
  return {
    async getSettings() {
      return cloneSettings(ctx.mutable.settingsState);
    },
    async updateSettings(settings: Settings) {
      ctx.mutable.settingsState = normalizeUpdatedSettings(settings);
      ctx.bumpSettings();
      return cloneSettings(ctx.mutable.settingsState);
    },
    async getElevationStatus() {
      return { ...ctx.mutable.elevationStatus };
    },
    async relaunchElevated() {
      if ('error' in ctx.mutable.relaunchResult) throw ctx.mutable.relaunchResult.error;
      return { ...ctx.mutable.relaunchResult };
    },
    async validateCustomPath(path: string) {
      return validatePath({ path });
    },
    async listLogs() {
      return ctx.logs.map((log) => ({
        id: log.id,
        name: log.name,
        modifiedUnixSecs: log.modifiedUnixSecs,
        sizeBytes: log.sizeBytes,
      }));
    },
    async readLog(logId: string) {
      const log = findLog({ ctx, logId });
      if (!log) err({ code: 'notFound', reason: 'Log not found.' });
      return { id: log.id, content: log.content };
    },
    async explainItem(itemId: string) {
      return explainItem({ ctx, itemId });
    },
  };
}

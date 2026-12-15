import type { AgentSettings, ConfigureAgentScheduleParams, Pairing } from '../client';
import { err } from './helpers';
import type { MockCtx, MockPairing } from './types';

const CODE_TTL_SECS = 600;
/** Mirrors the backend weekly proposed default (`WEEKLY_INTERVAL_SECS`). */
const WEEKLY_INTERVAL_SECS = '604800';

const DECLINED_SCHEDULE: AgentSettings['schedule'] = {
  consent: 'declined',
  kind: null,
  intervalSecs: null,
  triggerPath: null,
  triggerThresholdBytes: null,
  configuredAtUnixSecs: '0',
  lastEvaluatedAtUnixSecs: null,
  lastDueAtUnixSecs: null,
};

function toAgentSettings(pairing: MockPairing): AgentSettings {
  return {
    consentedScanRoots: [...(pairing.consentedScanRoots ?? [])],
    consentedWorktreeRoots: [...(pairing.consentedWorktreeRoots ?? [])],
    scanRoots: [...(pairing.agentScanRoots ?? [])],
    worktreeRoots: [...(pairing.agentWorktreeRoots ?? [])],
    rootsRevision: pairing.agentRootsRevision ?? '0',
    schedule: pairing.agentSchedule ?? DECLINED_SCHEDULE,
  };
}

/** Trim, drop empties, dedupe case-insensitively (first spelling wins). */
function normalizeRoots(input: { roots: string[] }): string[] {
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const root of input.roots) {
    const trimmed = root.trim();
    if (!trimmed) continue;
    const key = trimmed.toUpperCase();
    if (seen.has(key)) continue;
    seen.add(key);
    normalized.push(trimmed);
  }
  return normalized;
}

/** Largest value the backend's `u64` fields can carry. */
const MAX_U64 = 18446744073709551615n;

/**
 * Parse a decimal field the way the backend's `u64` parser does:
 * digits only, value within `u64` range, returned as the canonical
 * decimal string (leading zeros stripped, so `00` is `0` and `007`
 * is `7`). Callers check numeric positivity on the canonical form.
 */
function parseDecimalSeconds(input: { value: string | null; reason: string }): string | null {
  if (input.value === null || input.value.trim() === '') return null;
  const trimmed = input.value.trim();
  if (!/^\d+$/.test(trimmed)) err({ code: 'invalidInput', reason: input.reason });
  const parsed = BigInt(trimmed);
  if (parsed > MAX_U64) err({ code: 'invalidInput', reason: input.reason });
  return parsed.toString();
}

/** ASCII-only lowercase, mirroring the backend's `to_ascii_lowercase`
 * grant normalization: non-ASCII letters (e.g. `Ä`) are preserved, so
 * mock and desktop modes store identical grants for the same input. */
function toAsciiLowercase(input: { text: string }): string {
  return input.text.replace(/[A-Z]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) + 32));
}

function toPairing(input: { pairing: MockPairing; nowSecs: number }): Pairing {
  const { pairing } = input;
  const status =
    pairing.status === 'PendingRedeem' && input.nowSecs > Number(pairing.expiresAtUnixSecs)
      ? 'Expired'
      : pairing.status;
  return {
    pairingId: pairing.pairingId,
    name: pairing.name,
    status,
    createdAtUnixSecs: pairing.createdAtUnixSecs,
    expiresAtUnixSecs: status === 'PendingRedeem' ? pairing.expiresAtUnixSecs : null,
    scopes: [...pairing.scopes],
    grantedRoots: [...(pairing.grantedRoots ?? [])],
    grantedProjects: [...(pairing.grantedProjects ?? [])],
  };
}

function requirePairing(input: { ctx: MockCtx; pairingId: string }): MockPairing {
  const pairing = input.ctx.pairings.find((p) => p.pairingId === input.pairingId);
  if (!pairing) err({ code: 'notFound', reason: 'pairing not found' });
  return pairing;
}

/** Validated schedule modes, mirroring the backend `ScheduleMode`. */
type ScheduleMode = 'interval' | 'trigger';

/** A resolved trigger probe (validated path + decimal threshold). */
interface TriggerSpec {
  path: string;
  thresholdBytes: string;
}

type AgentSchedule = AgentSettings['schedule'];

function resolveScheduleMode(input: { mode: string | null }): ScheduleMode {
  const resolvedMode = input.mode ?? 'interval';
  if (resolvedMode !== 'interval' && resolvedMode !== 'trigger') {
    err({ code: 'invalidInput', reason: 'schedule mode is invalid' });
  }
  return resolvedMode;
}

function buildDeclinedSchedule(input: { configuredAtUnixSecs: string }): AgentSchedule {
  return { ...DECLINED_SCHEDULE, configuredAtUnixSecs: input.configuredAtUnixSecs };
}

function buildIntervalSchedule(input: {
  intervalSecs: string | null;
  configuredAtUnixSecs: string;
}): AgentSchedule {
  const interval =
    parseDecimalSeconds({ value: input.intervalSecs, reason: 'schedule interval is invalid' }) ??
    WEEKLY_INTERVAL_SECS;
  if (interval === '0') err({ code: 'invalidInput', reason: 'schedule interval must be positive' });
  return {
    consent: 'enabled',
    kind: 'interval',
    intervalSecs: interval,
    triggerPath: null,
    triggerThresholdBytes: null,
    configuredAtUnixSecs: input.configuredAtUnixSecs,
    lastEvaluatedAtUnixSecs: null,
    lastDueAtUnixSecs: null,
  };
}

function resolveTriggerSpec(input: {
  triggerPath: string | null;
  triggerThresholdBytes: string | null;
}): TriggerSpec {
  if (!input.triggerPath || input.triggerPath.trim() === '') {
    err({ code: 'invalidInput', reason: 'trigger condition is required' });
  }
  return {
    path: input.triggerPath.trim(),
    thresholdBytes:
      parseDecimalSeconds({ value: input.triggerThresholdBytes, reason: 'trigger threshold is invalid' }) ??
      '0',
  };
}

function buildTriggerSchedule(input: {
  params: ConfigureAgentScheduleParams;
  configuredAtUnixSecs: string;
}): AgentSchedule {
  const trigger = resolveTriggerSpec({
    triggerPath: input.params.triggerPath,
    triggerThresholdBytes: input.params.triggerThresholdBytes,
  });
  return {
    consent: 'enabled',
    kind: 'trigger',
    intervalSecs: null,
    triggerPath: trigger.path,
    triggerThresholdBytes: trigger.thresholdBytes,
    configuredAtUnixSecs: input.configuredAtUnixSecs,
    lastEvaluatedAtUnixSecs: null,
    lastDueAtUnixSecs: null,
  };
}

/** Mirrors the backend setup-answer resolution: declined wins first,
 * then the mode resolves, then interval/trigger validation applies. */
function resolveAgentSchedule(input: {
  params: ConfigureAgentScheduleParams;
  configuredAtUnixSecs: string;
}): AgentSchedule {
  if (!input.params.schedulingEnabled) {
    return buildDeclinedSchedule({ configuredAtUnixSecs: input.configuredAtUnixSecs });
  }
  if (resolveScheduleMode({ mode: input.params.mode }) === 'trigger') {
    return buildTriggerSchedule(input);
  }
  return buildIntervalSchedule({
    intervalSecs: input.params.intervalSecs,
    configuredAtUnixSecs: input.configuredAtUnixSecs,
  });
}

/** Backend grant-label normalization: trim, ASCII-lowercase, dedupe, sort. */
function normalizeGrantLabels(input: { labels: string[] }): string[] {
  return [
    ...new Set(input.labels.map((label) => toAsciiLowercase({ text: label.trim() })).filter(Boolean)),
  ].sort();
}

function createPairingRecord(input: { ctx: MockCtx; name: string }) {
  const { ctx } = input;
  const trimmed = input.name.trim();
  if (!trimmed) err({ code: 'invalidInput', reason: 'pairing name is required' });
  if ([...trimmed].length > 128)
    err({ code: 'invalidInput', reason: 'pairing name is too long' });
  const nowSecs = Math.floor(ctx.state.nowMs / 1000);
  const seq = ctx.pairings.length + 1;
  const pairing: MockPairing = {
    pairingId: `pairing-${seq}`,
    name: trimmed,
    status: 'PendingRedeem',
    createdAtUnixSecs: String(nowSecs),
    expiresAtUnixSecs: String(nowSecs + CODE_TTL_SECS),
    scopes: ['status', 'scan:full', 'scan:developer-caches', 'scan:worktrees', 'decisions', 'execute', 'settings'],
    code: `mock-code-${seq}`,
  };
  ctx.pairings.push(pairing);
  return {
    pairingId: pairing.pairingId,
    name: pairing.name,
    code: pairing.code,
    expiresAtUnixSecs: String(nowSecs + CODE_TTL_SECS),
  };
}

function applyPairingGrants(input: {
  ctx: MockCtx;
  pairingId: string;
  grantedRoots: string[];
  grantedProjects: string[];
}): Pairing {
  const pairing = requirePairing({ ctx: input.ctx, pairingId: input.pairingId });
  pairing.grantedRoots = normalizeGrantLabels({ labels: input.grantedRoots });
  pairing.grantedProjects = normalizeGrantLabels({ labels: input.grantedProjects });
  return toPairing({ pairing, nowSecs: Math.floor(input.ctx.state.nowMs / 1000) });
}

function applyConsentedRoots(input: {
  ctx: MockCtx;
  pairingId: string;
  consentedScanRoots: string[];
  consentedWorktreeRoots: string[];
}): AgentSettings {
  const pairing = requirePairing({ ctx: input.ctx, pairingId: input.pairingId });
  pairing.consentedScanRoots = normalizeRoots({ roots: input.consentedScanRoots });
  pairing.consentedWorktreeRoots = normalizeRoots({ roots: input.consentedWorktreeRoots });
  return toAgentSettings(pairing);
}

/**
 * Persistence half of schedule configuration, kept apart from the
 * pure `resolveAgentSchedule`: lookup, resolve, assign — the
 * resolution (validation included) happens before any mutation, so
 * a rejected config leaves the stored schedule untouched.
 */
function applyScheduleConfiguration(input: {
  ctx: MockCtx;
  params: ConfigureAgentScheduleParams;
}): AgentSettings {
  const pairing = requirePairing({ ctx: input.ctx, pairingId: input.params.pairingId });
  pairing.agentSchedule = resolveAgentSchedule({
    params: input.params,
    configuredAtUnixSecs: String(Math.floor(input.ctx.state.nowMs / 1000)),
  });
  return toAgentSettings(pairing);
}

function revokePairingRecord(input: { ctx: MockCtx; pairingId: string }): void {
  const pairing = requirePairing({ ctx: input.ctx, pairingId: input.pairingId });
  pairing.status = 'Revoked';
}

export function buildPairingApi(ctx: MockCtx) {
  return {
    async createPairing(name: string) {
      return createPairingRecord({ ctx, name });
    },
    async listPairings() {
      const nowSecs = Math.floor(ctx.state.nowMs / 1000);
      return ctx.pairings.map((pairing) => toPairing({ pairing, nowSecs }));
    },
    async setPairingGrants(pairingId: string, grantedRoots: string[], grantedProjects: string[]) {
      return applyPairingGrants({ ctx, pairingId, grantedRoots, grantedProjects });
    },
    async getAgentSetupBundle() {
      // Mirrors the backend `build_setup_bundle` (#199) verbatim.
      return {
        questions: [
          { id: 'scheduling_enabled', prompt: 'Should Sweeper run periodic cleanup on a schedule?' },
          { id: 'schedule_mode', prompt: 'Should the schedule be interval-based or trigger-based?' },
          { id: 'schedule_value', prompt: 'What interval or trigger condition should the schedule use?' },
        ],
        proposedDefaultKind: 'interval',
        proposedDefaultIntervalSecs: WEEKLY_INTERVAL_SECS,
      };
    },
    async getAgentSettings(pairingId: string) {
      return toAgentSettings(requirePairing({ ctx, pairingId }));
    },
    async setConsentedAgentRoots(pairingId: string, consentedScanRoots: string[], consentedWorktreeRoots: string[]) {
      return applyConsentedRoots({ ctx, pairingId, consentedScanRoots, consentedWorktreeRoots });
    },
    async configureAgentSchedule(params: ConfigureAgentScheduleParams) {
      return applyScheduleConfiguration({ ctx, params });
    },
    async revokePairing(pairingId: string) {
      revokePairingRecord({ ctx, pairingId });
    },
  };
}

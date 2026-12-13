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
function normalizeRoots(roots: string[]): string[] {
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const root of roots) {
    const trimmed = root.trim();
    if (!trimmed) continue;
    const key = trimmed.toUpperCase();
    if (seen.has(key)) continue;
    seen.add(key);
    normalized.push(trimmed);
  }
  return normalized;
}

function parseDecimalSeconds(input: { value: string | null; reason: string }): string | null {
  if (input.value === null || input.value.trim() === '') return null;
  if (!/^\d+$/.test(input.value.trim())) err({ code: 'invalidInput', reason: input.reason });
  return input.value.trim();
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

export function buildPairingApi(ctx: MockCtx) {
  return {
    async createPairing(name: string) {
      const trimmed = name.trim();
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
        scopes: ['status', 'scan:full', 'scan:developer-caches', 'decisions', 'execute', 'settings'],
        code: `mock-code-${seq}`,
      };
      ctx.pairings.push(pairing);
      return {
        pairingId: pairing.pairingId,
        name: pairing.name,
        code: pairing.code,
        expiresAtUnixSecs: String(nowSecs + CODE_TTL_SECS),
      };
    },
    async listPairings() {
      const nowSecs = Math.floor(ctx.state.nowMs / 1000);
      return ctx.pairings.map((pairing) => toPairing({ pairing, nowSecs }));
    },
    async setPairingGrants(pairingId: string, grantedRoots: string[], grantedProjects: string[]) {
      const pairing = requirePairing({ ctx, pairingId });
      const normalize = (labels: string[]) =>
        [...new Set(labels.map((label) => toAsciiLowercase({ text: label.trim() })).filter(Boolean))].sort();
      pairing.grantedRoots = normalize(grantedRoots);
      pairing.grantedProjects = normalize(grantedProjects);
      return toPairing({ pairing, nowSecs: Math.floor(ctx.state.nowMs / 1000) });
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
      const pairing = requirePairing({ ctx, pairingId });
      pairing.consentedScanRoots = normalizeRoots(consentedScanRoots);
      pairing.consentedWorktreeRoots = normalizeRoots(consentedWorktreeRoots);
      return toAgentSettings(pairing);
    },
    async configureAgentSchedule(params: ConfigureAgentScheduleParams) {
      const pairing = requirePairing({ ctx, pairingId: params.pairingId });
      pairing.agentSchedule = resolveAgentSchedule({
        params,
        configuredAtUnixSecs: String(Math.floor(ctx.state.nowMs / 1000)),
      });
      return toAgentSettings(pairing);
    },
    async revokePairing(pairingId: string) {
      const pairing = requirePairing({ ctx, pairingId });
      pairing.status = 'Revoked';
    },
  };
}

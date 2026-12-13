import type { AgentSettings, Pairing } from '../client';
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

function parseDecimalSeconds(value: string | null, reason: string): string | null {
  if (value === null || value.trim() === '') return null;
  if (!/^\d+$/.test(value.trim())) err({ code: 'invalidInput', reason });
  return value.trim();
}

/** ASCII-only lowercase, mirroring the backend's `to_ascii_lowercase`
 * grant normalization: non-ASCII letters (e.g. `Ä`) are preserved, so
 * mock and desktop modes store identical grants for the same input. */
function toAsciiLowercase(text: string): string {
  return text.replace(/[A-Z]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) + 32));
}

function toPairing(pairing: MockPairing, nowSecs: number): Pairing {
  const status =
    pairing.status === 'PendingRedeem' && nowSecs > Number(pairing.expiresAtUnixSecs)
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
      return ctx.pairings.map((pairing) => toPairing(pairing, nowSecs));
    },
    async setPairingGrants(pairingId: string, grantedRoots: string[], grantedProjects: string[]) {
      const pairing = ctx.pairings.find((p) => p.pairingId === pairingId);
      if (!pairing) err({ code: 'notFound', reason: 'pairing not found' });
      const normalize = (labels: string[]) =>
        [...new Set(labels.map((label) => toAsciiLowercase(label.trim())).filter(Boolean))].sort();
      pairing.grantedRoots = normalize(grantedRoots);
      pairing.grantedProjects = normalize(grantedProjects);
      return toPairing(pairing, Math.floor(ctx.state.nowMs / 1000));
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
      const pairing = ctx.pairings.find((p) => p.pairingId === pairingId);
      if (!pairing) err({ code: 'notFound', reason: 'pairing not found' });
      return toAgentSettings(pairing);
    },
    async setConsentedAgentRoots(pairingId: string, consentedScanRoots: string[], consentedWorktreeRoots: string[]) {
      const pairing = ctx.pairings.find((p) => p.pairingId === pairingId);
      if (!pairing) err({ code: 'notFound', reason: 'pairing not found' });
      pairing.consentedScanRoots = normalizeRoots(consentedScanRoots);
      pairing.consentedWorktreeRoots = normalizeRoots(consentedWorktreeRoots);
      return toAgentSettings(pairing);
    },
    async configureAgentSchedule(
      pairingId: string,
      schedulingEnabled: boolean,
      mode: string | null,
      intervalSecs: string | null,
      triggerPath: string | null,
      triggerThresholdBytes: string | null,
    ) {
      const pairing = ctx.pairings.find((p) => p.pairingId === pairingId);
      if (!pairing) err({ code: 'notFound', reason: 'pairing not found' });
      const nowSecs = String(Math.floor(ctx.state.nowMs / 1000));
      if (!schedulingEnabled) {
        pairing.agentSchedule = { ...DECLINED_SCHEDULE, configuredAtUnixSecs: nowSecs };
        return toAgentSettings(pairing);
      }
      const resolvedMode = mode ?? 'interval';
      if (resolvedMode !== 'interval' && resolvedMode !== 'trigger') {
        err({ code: 'invalidInput', reason: 'schedule mode is invalid' });
      }
      if (resolvedMode === 'trigger') {
        if (!triggerPath || triggerPath.trim() === '') {
          err({ code: 'invalidInput', reason: 'trigger condition is required' });
        }
        pairing.agentSchedule = {
          consent: 'enabled',
          kind: 'trigger',
          intervalSecs: null,
          triggerPath: triggerPath.trim(),
          triggerThresholdBytes: parseDecimalSeconds(triggerThresholdBytes, 'trigger threshold is invalid') ?? '0',
          configuredAtUnixSecs: nowSecs,
          lastEvaluatedAtUnixSecs: null,
          lastDueAtUnixSecs: null,
        };
        return toAgentSettings(pairing);
      }
      const interval = parseDecimalSeconds(intervalSecs, 'schedule interval is invalid') ?? WEEKLY_INTERVAL_SECS;
      if (interval === '0') err({ code: 'invalidInput', reason: 'schedule interval must be positive' });
      pairing.agentSchedule = {
        consent: 'enabled',
        kind: 'interval',
        intervalSecs: interval,
        triggerPath: null,
        triggerThresholdBytes: null,
        configuredAtUnixSecs: nowSecs,
        lastEvaluatedAtUnixSecs: null,
        lastDueAtUnixSecs: null,
      };
      return toAgentSettings(pairing);
    },
    async revokePairing(pairingId: string) {
      const pairing = ctx.pairings.find((p) => p.pairingId === pairingId);
      if (!pairing) err({ code: 'notFound', reason: 'pairing not found' });
      pairing.status = 'Revoked';
    },
  };
}

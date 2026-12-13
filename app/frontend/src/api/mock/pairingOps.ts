import type { Pairing } from '../client';
import { err } from './helpers';
import type { MockCtx, MockPairing } from './types';

const CODE_TTL_SECS = 600;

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
    async revokePairing(pairingId: string) {
      const pairing = ctx.pairings.find((p) => p.pairingId === pairingId);
      if (!pairing) err({ code: 'notFound', reason: 'pairing not found' });
      pairing.status = 'Revoked';
    },
  };
}

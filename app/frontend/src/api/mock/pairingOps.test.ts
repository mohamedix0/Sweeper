import { describe, expect, it } from 'vitest';
import { createMockController } from './controller';

describe('mock pairing controller', () => {
  it('reset() clears pairings created earlier', async () => {
    const client = createMockController();
    await client.createPairing('Host One');
    expect(await client.listPairings()).toHaveLength(1);

    client.reset();

    expect(await client.listPairings()).toEqual([]);
  });

  it('createPairing applies the 600-second one-time-code TTL', async () => {
    const client = createMockController();
    const created = await client.createPairing('TTL Host');

    const [listed] = await client.listPairings();
    expect(listed.status).toBe('PendingRedeem');
    expect(created.expiresAtUnixSecs).toBe(
      String(Number(listed.createdAtUnixSecs) + 600),
    );
    expect(listed.expiresAtUnixSecs).toBe(created.expiresAtUnixSecs);
    expect(listed.scopes).toEqual(['status', 'scan:full', 'scan:developer-caches', 'scan:worktrees', 'decisions', 'execute', 'settings']);
  });

  it('derives Expired status (and null expiry) once the TTL passes', async () => {
    const client = createMockController();
    await client.createPairing('Expiring Host');

    // At exactly creation + 600s the code is still pending (backend:
    // expired only when now > expires).
    client.advanceTimeMs(600_000);
    const [atExpiry] = await client.listPairings();
    expect(atExpiry.status).toBe('PendingRedeem');
    expect(atExpiry.expiresAtUnixSecs).not.toBeNull();

    client.advanceTimeMs(1_000);
    const [pastExpiry] = await client.listPairings();
    expect(pastExpiry.status).toBe('Expired');
    expect(pastExpiry.expiresAtUnixSecs).toBeNull();
  });

  it('caps the trimmed name at 128 Unicode code points', async () => {
    const client = createMockController();

    // 128 supplementary-plane code points (256 UTF-16 units) are allowed.
    const atCap = await client.createPairing(` ${'😀'.repeat(128)} `);
    expect(atCap.name).toBe('😀'.repeat(128));

    await expect(client.createPairing('😀'.repeat(129))).rejects.toMatchObject({
      code: 'invalidInput',
      details: { reason: 'pairing name is too long' },
    });
    // The rejected create persisted nothing.
    expect(await client.listPairings()).toHaveLength(1);
  });

  it('setPairingGrants normalizes ASCII-only, like the backend', async () => {
    const client = createMockController();
    const created = await client.createPairing('Grants Host');

    // `Ä` must survive (backend uses to_ascii_lowercase), while ASCII
    // capitals fold; trimming, empty-drop, dedupe, and sort are kept.
    const updated = await client.setPairingGrants(
      created.pairingId,
      [' FULL ', 'ÄBC', 'full', ''],
      ['Proj-X', 'proj-x'],
    );
    expect(updated.grantedRoots).toEqual(['full', 'Äbc']);
    expect(updated.grantedProjects).toEqual(['proj-x']);
  });

  it('revokePairing of an unknown id rejects notFound', async () => {
    const client = createMockController();
    await client.createPairing('Known Host');

    await expect(client.revokePairing('pairing-999')).rejects.toMatchObject({
      code: 'notFound',
      details: { reason: 'pairing not found' },
    });

    // The known pairing is untouched and still revocable afterwards.
    await expect(client.revokePairing('pairing-1')).resolves.toBeUndefined();
    const [listed] = await client.listPairings();
    expect(listed.status).toBe('Revoked');
  });

  it('serves the backend setup bundle and defaults agent settings to declined', async () => {
    const client = createMockController();
    const created = await client.createPairing('Settings Host');

    const bundle = await client.getAgentSetupBundle();
    expect(bundle.questions.map((q) => q.id)).toEqual([
      'scheduling_enabled',
      'schedule_mode',
      'schedule_value',
    ]);
    expect(bundle.proposedDefaultKind).toBe('interval');
    expect(bundle.proposedDefaultIntervalSecs).toBe('604800');

    const settings = await client.getAgentSettings(created.pairingId);
    expect(settings.consentedScanRoots).toEqual([]);
    expect(settings.schedule.consent).toBe('declined');
    expect(settings.schedule.kind).toBeNull();
  });

  it('setConsentedAgentRoots trims, drops empties, and dedupes case-insensitively', async () => {
    const client = createMockController();
    const created = await client.createPairing('Envelope Host');

    const settings = await client.setConsentedAgentRoots(
      created.pairingId,
      [' C:\\Dev\\Cache ', 'c:\\dev\\cache', ''],
      ['C:\\Temp\\Repos'],
    );
    expect(settings.consentedScanRoots).toEqual(['C:\\Dev\\Cache']);
    expect(settings.consentedWorktreeRoots).toEqual(['C:\\Temp\\Repos']);

    const reread = await client.getAgentSettings(created.pairingId);
    expect(reread.consentedScanRoots).toEqual(['C:\\Dev\\Cache']);
  });

  it('configureAgentSchedule mirrors backend resolution (weekly default, declined wins)', async () => {
    const client = createMockController();
    const created = await client.createPairing('Schedule Host');

    const accepted = await client.configureAgentSchedule({
      pairingId: created.pairingId, schedulingEnabled: true, mode: null, intervalSecs: null, triggerPath: null, triggerThresholdBytes: null,
    });
    expect(accepted.schedule.consent).toBe('enabled');
    expect(accepted.schedule.kind).toBe('interval');
    expect(accepted.schedule.intervalSecs).toBe('604800');

    const custom = await client.configureAgentSchedule({
      pairingId: created.pairingId, schedulingEnabled: true, mode: 'interval', intervalSecs: '3600', triggerPath: null, triggerThresholdBytes: null,
    });
    expect(custom.schedule.intervalSecs).toBe('3600');

    await expect(
      client.configureAgentSchedule({
        pairingId: created.pairingId, schedulingEnabled: true, mode: 'interval', intervalSecs: '0', triggerPath: null, triggerThresholdBytes: null,
      }),
    ).rejects.toMatchObject({ code: 'invalidInput' });
    const intact = await client.getAgentSettings(created.pairingId);
    expect(intact.schedule.intervalSecs).toBe('3600');

    const declined = await client.configureAgentSchedule({
      pairingId: created.pairingId, schedulingEnabled: false, mode: 'trigger', intervalSecs: null, triggerPath: null, triggerThresholdBytes: null,
    });
    expect(declined.schedule.consent).toBe('declined');
    expect(declined.schedule.kind).toBeNull();
  });

  it('configureAgentSchedule parses bounded canonical numerics like the backend', async () => {
    const client = createMockController();
    const created = await client.createPairing('Bounds Host');
    await client.configureAgentSchedule({
      pairingId: created.pairingId, schedulingEnabled: true, mode: 'interval', intervalSecs: '3600', triggerPath: null, triggerThresholdBytes: null,
    });

    // `00` is numerically zero (not a positive interval), and values
    // beyond u64 are rejected — both leave the prior schedule intact.
    for (const bad of ['00', '18446744073709551616']) {
      await expect(
        client.configureAgentSchedule({
          pairingId: created.pairingId, schedulingEnabled: true, mode: 'interval', intervalSecs: bad, triggerPath: null, triggerThresholdBytes: null,
        }),
      ).rejects.toMatchObject({ code: 'invalidInput' });
      const intact = await client.getAgentSettings(created.pairingId);
      expect(intact.schedule.intervalSecs).toBe('3600');
    }

    // Leading zeros canonicalize; the u64 maximum itself is accepted.
    const padded = await client.configureAgentSchedule({
      pairingId: created.pairingId, schedulingEnabled: true, mode: 'interval', intervalSecs: '0003600', triggerPath: null, triggerThresholdBytes: null,
    });
    expect(padded.schedule.intervalSecs).toBe('3600');
    const maxed = await client.configureAgentSchedule({
      pairingId: created.pairingId, schedulingEnabled: true, mode: 'interval', intervalSecs: '18446744073709551615', triggerPath: null, triggerThresholdBytes: null,
    });
    expect(maxed.schedule.intervalSecs).toBe('18446744073709551615');

    // Trigger thresholds canonicalize the same way (`00` reads as 0).
    const triggered = await client.configureAgentSchedule({
      pairingId: created.pairingId, schedulingEnabled: true, mode: 'trigger', intervalSecs: null, triggerPath: 'C:\\Temp', triggerThresholdBytes: '0005',
    });
    expect(triggered.schedule.triggerThresholdBytes).toBe('5');
  });

  it('configureAgentSchedule declines without parsing malformed values', async () => {
    const client = createMockController();
    const created = await client.createPairing('Decline Host');

    // Declining always wins: bogus mode/interval/threshold text still
    // in the form must not block recording the decline.
    const declined = await client.configureAgentSchedule({
      pairingId: created.pairingId, schedulingEnabled: false, mode: 'bogus', intervalSecs: 'bad', triggerPath: 'bad', triggerThresholdBytes: 'bad',
    });
    expect(declined.schedule.consent).toBe('declined');
    expect(declined.schedule.kind).toBeNull();
  });
});

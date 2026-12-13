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
    expect(listed.scopes).toEqual(['status', 'scan:full', 'scan:developer-caches', 'decisions', 'execute', 'settings']);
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
});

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
});

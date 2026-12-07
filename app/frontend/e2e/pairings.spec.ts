import { expect, test } from '@playwright/test';

/**
 * Daemon pairing tracer (#192) against the browser mock backend: create a
 * named pairing, see the one-time code shown once, then revoke it. Runs on
 * the system Edge channel only; makes no network or filesystem changes.
 */
test.describe('Agent pairings (mock backend)', () => {
  test('create shows the one-time code and revoke marks the pairing revoked', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: 'Agent Pairings' }).click();

    await page.getByLabel(/pairing name/i).fill('E2E Host');
    await page.getByRole('button', { name: 'Create pairing' }).click();

    const created = page.getByRole('status', { name: 'Pairing code created' });
    await expect(created).toBeVisible();
    await expect(created).toContainText('shown once');
    await expect(created.locator('code')).not.toBeEmpty();

    const item = page.locator('li', { hasText: 'E2E Host' });
    await expect(item).toContainText('PendingRedeem');

    await item.getByRole('button', { name: /revoke/i }).click();
    await expect(item).toContainText('Revoked');
  });
});

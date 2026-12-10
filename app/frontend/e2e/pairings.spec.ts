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
    const codeText = await created.locator('code').innerText();
    expect(codeText.length).toBeGreaterThan(0);

    const item = page.locator('li', { hasText: 'E2E Host' });
    await expect(item).toContainText('PendingRedeem');
    // The one-time code is never rendered inside the pairing list.
    await expect(item).not.toContainText(codeText);

    // Navigating away and back must not resurrect the displayed code:
    // the view unmounts and the code state is not persisted anywhere.
    await page.getByRole('button', { name: 'Scan & Clean' }).click();
    await page.getByRole('button', { name: 'Agent Pairings' }).click();
    await expect(page.getByText(codeText, { exact: true })).toHaveCount(0);
    const itemAfterReturn = page.locator('li', { hasText: 'E2E Host' });
    await expect(itemAfterReturn).toContainText('PendingRedeem');

    await itemAfterReturn.getByRole('button', { name: /revoke/i }).click();
    await expect(itemAfterReturn).toContainText('Revoked');

    // The scan-job surface (#193) renders its empty state under the pairings.
    const jobs = page.getByRole('region', { name: 'Agent scan jobs' });
    await expect(jobs).toContainText('No scan jobs yet.');
  });
});

import { expect, test, type Page } from '@playwright/test';

type ScanJobStatusForE2e = 'Queued' | 'Running' | 'Completed' | 'Cancelled' | 'Failed' | 'Interrupted';

type MockJobForE2e = {
  jobId: string;
  principalName: string;
  profile: string;
  status: ScanJobStatusForE2e;
  includesCScan: boolean;
  scopeLabels: string[];
  createdAtUnixSecs: string;
  updatedAtUnixSecs: string;
  completedTargets: number;
  totalTargets: number;
  scannedItems: string;
  scannedBytes: string;
  cancelRequested: boolean;
  failureReason: string | null;
  totalItemCount: string;
  totalSkippedCount: string;
  totalSizeBytes: string;
  categories: unknown[];
  reportItems: {
    itemId: string;
    category: string;
    label: string;
    risk: string;
    sizeBytes: string;
    reasonCodes: string[];
  }[];
};

type MockJobsBackend = {
  seedScanJob: (job: MockJobForE2e) => void;
  setScanJobStatus: (jobId: string, status: ScanJobStatusForE2e) => void;
};

function sweeperMock(page: Page) {
  return page.waitForFunction(() => {
    const mock = (window as unknown as { __sweeperMock?: { seedScanJob?: unknown } }).__sweeperMock;
    return typeof mock?.seedScanJob === 'function';
  });
}

function makeE2eJob(jobId: string, status: ScanJobStatusForE2e, itemCount: number): MockJobForE2e {
  return {
    jobId,
    principalName: 'E2E Host',
    profile: 'full',
    status,
    includesCScan: true,
    scopeLabels: ['C:', 'configured-locations'],
    createdAtUnixSecs: '1800000000',
    updatedAtUnixSecs: '1800000060',
    completedTargets: status === 'Completed' ? 2 : 1,
    totalTargets: 2,
    scannedItems: String(itemCount),
    scannedBytes: String(itemCount * 100),
    cancelRequested: false,
    failureReason: null,
    totalItemCount: String(itemCount),
    totalSkippedCount: '0',
    totalSizeBytes: String(itemCount * 100),
    categories: [],
    reportItems: Array.from({ length: itemCount }, (_, index) => {
      const n = index + 1;
      return {
        itemId: `${jobId}-item-${n}`,
        category: 'user-temp',
        label: `E2E Report Item ${n}`,
        risk: 'Safe',
        sizeBytes: '100',
        reasonCodes: ['eligible'],
      };
    }),
  };
}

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

  test('renders a completed job report and loads the next page (51 items)', async ({ page }) => {
    await page.goto('/');
    await sweeperMock(page);
    await page.evaluate((job) => {
      const mock = (window as unknown as { __sweeperMock: MockJobsBackend }).__sweeperMock;
      mock.seedScanJob(job);
    }, makeE2eJob('e2e-job-51', 'Completed', 51));

    await page.getByRole('button', { name: 'Agent Pairings' }).click();
    const jobs = page.getByRole('region', { name: 'Agent scan jobs' });
    await expect(jobs).toContainText('Completed');
    await expect(page.getByText('e2e-job-51-item-51', { exact: true })).toHaveCount(0);

    await jobs.getByRole('button', { name: /view report/i }).click();
    await expect(page.getByText('e2e-job-51-item-1', { exact: true })).toBeVisible();

    const loadMore = page.getByRole('button', { name: /load more/i });
    await expect(loadMore).toBeVisible();
    await loadMore.click();

    await expect(page.getByText('e2e-job-51-item-51', { exact: true })).toBeVisible();
    await expect(loadMore).toHaveCount(0);
  });

  test('refreshes a cached running report when the job completes', async ({ page }) => {
    await page.goto('/');
    await sweeperMock(page);
    await page.evaluate((job) => {
      const mock = (window as unknown as { __sweeperMock: MockJobsBackend }).__sweeperMock;
      mock.seedScanJob(job);
    }, makeE2eJob('e2e-job-transition', 'Running', 2));

    await page.getByRole('button', { name: 'Agent Pairings' }).click();
    const jobs = page.getByRole('region', { name: 'Agent scan jobs' });
    await expect(jobs).toContainText('Running');

    // A report opened while Running caches the desktop-parity empty page.
    await jobs.getByRole('button', { name: /view report/i }).click();
    await expect(page.getByText('No report items yet.')).toBeVisible();

    // Mock-only transition (no prod hook): flip Running -> Completed and
    // let the component's active-job poll refresh the cached page.
    await page.evaluate(() => {
      const mock = (window as unknown as { __sweeperMock: MockJobsBackend }).__sweeperMock;
      mock.setScanJobStatus('e2e-job-transition', 'Completed');
    });
    await expect(
      page.getByText('e2e-job-transition-item-1', { exact: true }),
    ).toBeVisible({ timeout: 15_000 });
    await expect(jobs).toContainText('Completed');
  });
});

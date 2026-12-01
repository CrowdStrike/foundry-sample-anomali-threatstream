import { test, expect } from '../src/fixtures';

test.describe.configure({ mode: 'serial' });

test.describe('Anomali Threatstream E2E Tests', () => {

  test('should install app successfully from catalog', async ({ appCatalogPage, appName }) => {
    const isInstalled = await appCatalogPage.isAppInstalled(appName);
    expect(isInstalled).toBe(true);
  });

  test('should list the anomali-ioc-ingest function in App Manager', async ({ page, appManagerPage, appName }) => {
    await appManagerPage.goto();
    await page.getByTestId('custom-apps-list').getByText(appName, { exact: true }).click();

    const logicHeading = page.getByRole('heading', { name: 'Logic', level: 3 });
    await logicHeading.scrollIntoViewIfNeeded();
    const logicGrid = logicHeading.locator('../..').getByRole('grid').first();
    await expect(logicGrid.getByRole('row').filter({ hasText: 'anomali-ioc-ingest' })).toBeVisible();
  });

  test('should verify "Anomali Threat Intelligence Ingest" workflow exists', async ({ workflowsPage }) => {
    await workflowsPage.navigateToWorkflows();
    await workflowsPage.verifyWorkflowExists('Anomali Threat Intelligence Ingest');
  });

  test('should verify "Anomali Threat Intelligence Ingest" workflow renders properly', async ({ workflowsPage }) => {
    await workflowsPage.navigateToWorkflows();
    await workflowsPage.verifyWorkflowRenders('Anomali Threat Intelligence Ingest');
  });

  test('should show the ingest workflow with a scheduled trigger', async ({ page, workflowsPage }) => {
    await workflowsPage.navigateToWorkflows();
    await workflowsPage.searchWorkflow('Anomali Threat Intelligence Ingest');

    // The workflow list shows each workflow's trigger type; this one runs on a schedule.
    const workflowRow = page.getByRole('row').filter({ has: page.getByRole('link', { name: /Anomali.*Intelligence.*Ingest/i }) });
    await expect(workflowRow).toContainText('Scheduled');
  });
});

import { test, expect } from '@playwright/test';
import { fixture, permission, question } from '../fixtures.mjs';

let f, current, heartbeat;
test.beforeEach(async () => {
  f = await fixture();
  heartbeat = setInterval(() => {
    void f.app.command({ type: 'snapshot', requests: current, total: current.length });
  }, 5000);
});
test.afterEach(async () => { clearInterval(heartbeat); await f.close(); });

const digest = () => ({
  ...question(false), ticket: 'digest-ticket', notificationID: 'digest-notification', category: 'digest', persona: 'digital-vinav',
  sessionName: 'Digital Vinav', request: { ...question().request, id: 'digest-1', title: 'Your digest' }
});
const urgent = () => ({
  ...permission('urgent-ticket'), notificationID: 'urgent-notification', category: 'urgent', persona: 'digital-vinav',
  request: { ...permission().request, id: 'urgent-1', title: 'Build is red' }
});

async function connect(page) {
  await f.app.command({ type: 'snapshot', requests: current, total: current.length });
  await f.app.command({ type: 'invite' });
  const code = f.events.findLast(e => e.type === 'status').status.pairingCode;
  await page.goto(f.app.url);
  await page.getByLabel('Phone name').fill('My iPhone');
  await page.getByLabel('Pairing code').fill(code);
  await page.getByRole('button', { name: 'Pair with Mac', exact: true }).click();
  await expect(page.getByText('Compare on your Mac')).toBeVisible();
  const pending = f.events.findLast(e => e.type === 'pairing');
  await f.app.command({ type: 'pair', id: pending.id, allow: true });
  await expect(page.getByText('Connected', { exact: true })).toBeVisible();
}

test('digest requests appear under Briefings, approvals and urgent under Inbox, with category badges', async ({ page }) => {
  current = [digest(), permission(), urgent()];
  await connect(page);
  const briefings = page.getByRole('button', { name: 'Briefings', exact: true });
  await expect(page.locator('.inbox-badge')).toHaveText('2');
  await expect(page.locator('.briefings-badge')).toHaveText('1');
  await expect(page.getByRole('heading', { name: 'Your digest', exact: true })).toBeHidden();
  await briefings.click();
  await expect(page.getByRole('heading', { name: 'Your digest', exact: true })).toBeVisible();
  await expect(page.getByText('Digest', { exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: permission().request.title, exact: true })).toBeHidden();
  await expect(page.getByLabel('Review request', { exact: true })).toBeHidden();
  await page.getByRole('button', { name: 'Inbox', exact: true }).click();
  await expect(page.getByRole('heading', { name: permission().request.title, exact: true })).toBeVisible();
  await expect(page.getByText('Digest', { exact: true })).toBeHidden();
  await page.getByLabel('Review request', { exact: true }).selectOption('urgent-ticket');
  await expect(page.getByRole('heading', { name: 'Build is red', exact: true })).toBeVisible();
  await expect(page.getByText('Urgent', { exact: true })).toBeVisible();
});

test('Briefings shows a plain empty state when nothing is waiting', async ({ page }) => {
  current = [permission()];
  await connect(page);
  await expect(page.locator('.briefings-badge')).toBeHidden();
  await page.getByRole('button', { name: 'Briefings', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Nothing to read right now', exact: true })).toBeVisible();
  await expect(page.locator('.request:visible')).toHaveCount(0);
});

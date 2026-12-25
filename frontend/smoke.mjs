// Exercise the deployed nginx challenge and built React bundle.
import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { chromium } from 'playwright-core';

const env = parseEnv(readFileSync(new URL('../.env', import.meta.url), 'utf8'));
const origin = 'http://127.0.0.1:' + Number(process.env.LAB_PORT ?? env.LAB_PORT);
const browser = await chromium.launch({ channel: 'chrome' });
async function signIn(page, name, workspace) {
  await page.getByLabel('Username').fill(name);
  await page.getByLabel('Password').fill(env[name.toUpperCase() + '_PASSWORD']);
  await page.getByRole('button', { name: /Sign in/ }).click();
  await page.getByText(workspace, { exact: true }).waitFor();
}
async function signOut(page) {
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Password').waitFor();
  assert.equal((await page.request.get(origin + '/api/v1/me')).status(), 401);
}
async function fits(page) {
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
}
async function inspect(page, width) {
  const queue = await (await page.request.get(origin + '/api/v1/cases')).json();
  const web = queue.items.find((q) => q.first_signal === 'web');
  const cloud = queue.items.find((q) => q.first_signal === 'cloud');
  if (process.env.COMPOSE_PROJECT_NAME === 'cyber-analyst-ci') assert.ok(web && cloud);
  if (!web || !cloud) return;
  const select = async (item) => {
    await page
      .locator('.row')
      .filter({ hasText: item.case_id.slice(0, 8).toUpperCase() })
      .click();
  };
  const match = async (item) => {
    const detail = page.locator('[data-case="' + item.case_id + '"]');
    await detail.waitFor();
    assert.equal(await detail.getAttribute('data-analysis'), item.analysis_id);
    const r = await page.request.get(
      origin + '/api/v1/cases/' + item.case_id + '?analysis_id=' + item.analysis_id,
    );
    const saved = await r.json();
    assert.equal(await detail.locator('.decision h3').innerText(), saved.decision);
    assert.ok((await detail.innerText()).includes(saved.next_record));
    assert.equal(await detail.locator('.timeline li').count(), saved.evidence.length);
  };
  await select(web);
  await match(web);
  await fits(page);
  if (process.env.LAB_PREVIEW)
    await page.screenshot({ path: '../private/queue-' + width + '.png', fullPage: true });
  await select(cloud);
  await match(cloud);
  // Keep the previous response in flight while the reviewer switches rows.
  let release, started;
  const hold = new Promise((done) => {
    release = done;
  });
  const pending = new Promise((done) => {
    started = done;
  });
  const pattern = '**/api/v1/cases/' + web.case_id + '?*';
  await page.route(pattern, async (route) => {
    started();
    await hold;
    await route.continue().catch(() => {});
  });
  await select(web);
  await Promise.race([
    pending,
    page.waitForTimeout(3000).then(() => {
      throw Error('Missing case request');
    }),
  ]);
  assert.equal(await page.locator('.detail').count(), 0);
  await select(cloud);
  release();
  await match(cloud);
  await page.unroute(pattern);
  await page.getByLabel('Search loaded cases').fill('no-such-service');
  await page.getByText(/No matches/).waitFor();
  assert.equal(await page.locator('.detail').count(), 0);
  await page.getByLabel('Search loaded cases').clear();
  await page.getByLabel('Priority', { exact: true }).selectOption('high');
  assert.equal(await page.locator('.row .priority:not(.high)').count(), 0);
  await page.getByRole('button', { name: 'View sources' }).click();
  await page.locator('.source .attention').first().waitFor();
  await fits(page);
  if (process.env.LAB_PREVIEW)
    await page.screenshot({ path: '../private/sources-' + width + '.png' });
}
try {
  for (const width of [1280, 375]) {
    const page = await browser.newPage({ viewport: { width, height: 820 } });
    page.setDefaultTimeout(10000);
    const errors = [];
    page.on('pageerror', (e) => errors.push(e.message));
    assert.equal((await page.goto(origin)).status(), 401);
    await signIn(page, 'north', 'NovaBank Lab');
    await inspect(page, width);
    await page.getByRole('button', { name: 'Datasets', exact: true }).click();
    await page.getByText('Portal summary request').waitFor();
    assert.equal(await page.locator('article').filter({ hasText: 'Case 014' }).count(), 1);
    await fits(page);
    await signOut(page);
    await signIn(page, 'south', 'Harbor Lab');
    await page.getByText('Statement export review').waitFor();
    assert.equal(await page.locator('.row, .detail, .source').count(), 0);
    assert.equal((await page.request.get(origin + '/api/v1/cases')).status(), 403);
    assert.ok(!(await page.locator('body').innerText()).includes('NovaBank'));
    await fits(page);
    await signOut(page);
    assert.deepEqual(errors, []);
    await page.close();
    console.log('Workspace, review navigation and session isolation passed at ' + width + 'px.');
  }
} finally {
  await browser.close();
}

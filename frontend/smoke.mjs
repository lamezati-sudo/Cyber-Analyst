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
async function investigate(page) {
  const detail = page.locator('.detail');
  const drawer = page.getByRole('dialog');
  const close = drawer.getByRole('button', { name: 'Close' });
  const choose = async (bundle, signal) => {
    const button = page
      .locator('.row[data-signal="' + signal + '"]')
      .filter({ hasText: bundle })
      .first();
    await button.press('Enter');
    await detail.locator('.detailTop').filter({ hasText: bundle }).waitFor();
  };
  const event = (name) =>
    detail.locator('.timeline li').filter({ hasText: name }).first().getByRole('button');
  const field = async (name, key) => {
    const ref = event(name);
    await ref.press('Enter');
    await drawer.getByText('Provenance', { exact: true }).waitFor();
    assert.ok(await close.evaluate((el) => document.activeElement === el));
    const value = await drawer
      .locator('dl div')
      .filter({ has: page.getByText(key, { exact: true }) })
      .locator('dd')
      .innerText();
    assert.ok(value && value !== 'Unavailable');
    assert.ok((await drawer.innerText()).includes('service_request_id'));
    await page.keyboard.press('Escape');
    await drawer.waitFor({ state: 'hidden' });
    assert.ok(await ref.evaluate((el) => document.activeElement === el));
    return value;
  };
  for (const [bundle, signal, match] of [
    ['afa2e416834b5d60', 'web', true],
    ['569fc6a88dab3247', 'application', false],
  ]) {
    await choose(bundle, signal);
    const summary = await detail.locator('.decision').innerText();
    assert.ok(summary.includes(match ? 'IDs match' : 'IDs differ'), summary);
    assert.ok(summary.includes('Unresolved impact') && summary.includes('Next evidence'));
    for (const term of [
      'Queue priority',
      'Link confidence',
      'Analyst notes',
      'Derived links',
      'Reported events',
    ])
      assert.ok((await detail.innerText()).includes(term));
    const sdk = await field('Application', 'sdk request id');
    const cloud = await field('CloudTrail', 'request id');
    assert.equal(sdk === cloud, match);
  }
  console.log('W1 and W2 explained by the displayed SDK and S3 request IDs.');
  await choose('b5e1304f0d93c671', 'web');
  await detail.getByRole('link', { name: /Compare claim revisions/ }).click();
  const comparison = detail.locator('.comparison');
  await comparison.getByText('Web read linked · Withdrawn').waitFor();
  const change = await comparison.innerText();
  assert.match(change, /Web read linked · Supported/);
  assert.match(change, /Gateway mappings disagree/);
  assert.match(change, /Unchanged · [^\n]*Cloud read/);
  const conflicts = comparison.locator('.revision').last().locator('.ref');
  assert.equal(await conflicts.count(), 2);
  const mappings = [];
  for (const ref of await conflicts.all()) {
    await ref.click();
    mappings.push(
      await drawer
        .locator('dl div')
        .filter({ hasText: 'interaction id' })
        .locator('dd')
        .innerText(),
    );
    await close.click();
  }
  assert.notEqual(mappings[0], mappings[1]);
  const order = page.getByLabel('Timeline order');
  const times = () =>
    detail.locator('.timeline time').evaluateAll((els) => els.map((e) => Date.parse(e.dateTime)));
  const occurred = await times();
  assert.deepEqual(
    occurred,
    occurred.toSorted((a, b) => a - b),
  );
  await order.selectOption('available_at');
  const received = await times();
  assert.deepEqual(
    received,
    received.toSorted((a, b) => a - b),
  );
  assert.notDeepEqual(received, occurred);
  const filter = page.getByLabel('Event source');
  await filter.selectOption('gateway');
  assert.equal(await detail.locator('.timeline li').count(), 2);
  await filter.selectOption('source_alert');
  await detail.getByText(/No records for this selection/).waitFor();
  await detail.getByText('Show all sources').click();
  assert.deepEqual(await times(), received);
  const cutoff = page.getByLabel(/Saved cutoff/);
  const before = await cutoff
    .locator('option')
    .filter({ hasText: '10:08:00' })
    .first()
    .getAttribute('value');
  await cutoff.selectOption(before);
  await page.locator('[data-analysis="' + before + '"]').waitFor();
  assert.equal(await detail.locator('.timeline li').filter({ hasText: 'Gateway' }).count(), 1);
  assert.equal(await detail.getByText(/Withdrawn/).count(), 0);
  await page.getByText('Reset to latest').click();
  await comparison.getByText('Web read linked · Withdrawn').waitFor();
  console.log('W6 withdrawal, preserved cloud read, cutoff reset, ordering and filters passed.');
  await page.setViewportSize({ width: 320, height: 690 });
  await fits(page);
  const pattern = '**/api/v1/evidence/*';
  let release;
  const hold = new Promise((done) => {
    release = done;
  });
  let first = true;
  const hostile = '<img src=x onerror="window.injected=true">' + 'statement'.repeat(100);
  await page.route(pattern, async (route) => {
    if (first) {
      first = false;
      await hold;
      return route.fulfill({ status: 503 });
    }
    const response = await route.fetch();
    const json = await response.json();
    json.fields.resource = hostile;
    await route.fulfill({ response, json });
  });
  await event('Gateway').press('Enter');
  await drawer.getByRole('status').waitFor();
  release();
  await drawer.getByRole('alert').waitFor();
  await page.keyboard.press('Tab');
  assert.ok(await drawer.getByText('Retry').evaluate((el) => document.activeElement === el));
  await page.keyboard.press('Enter');
  await drawer.getByText(hostile, { exact: true }).waitFor();
  assert.equal(await drawer.locator('img').count(), 0);
  assert.ok(await drawer.evaluate((el) => el.scrollWidth <= el.clientWidth && !window.injected));
  await fits(page);
  await close.click();
  await page.unroute(pattern);
  await page.setViewportSize({ width: 1280, height: 820 });
  if (process.env.LAB_PREVIEW) {
    await event('Gateway').click();
    await drawer.getByText('Provenance', { exact: true }).waitFor();
    await page.screenshot({ path: '../private/inspection.png' });
    await close.click();
  }
  console.log('Keyboard controls, 320px layout, loading, retry and inert resource text passed.');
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
  if (
    width === 1280 &&
    (process.env.COMPOSE_PROJECT_NAME === 'cyber-analyst-ci' ||
      (await page.getByText(/afa2e416834b5d60/).count()))
  ) {
    await investigate(page);
    await select(cloud);
    await match(cloud);
  }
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

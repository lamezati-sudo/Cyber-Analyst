import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { chromium } from 'playwright-core';

assert.equal(process.env.COMPOSE_PROJECT_NAME, 'cyber-analyst-ci');
const env = parseEnv(readFileSync(new URL('../.env', import.meta.url), 'utf8'));
const origin = 'http://127.0.0.1:' + Number(process.env.LAB_PORT ?? env.LAB_PORT);
const browser = await chromium.launch({ channel: 'chrome', slowMo: 110 });
try {
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.setDefaultTimeout(12000);
  await page.goto(origin);
  await page.getByLabel('Username').fill('north');
  await page.getByLabel('Password').fill(env.NORTH_PASSWORD);
  await page.getByRole('button', { name: /Sign in/ }).click();
  await page.getByText('NovaBank Lab', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Datasets', exact: true }).click();
  const review = page.getByRole('region', { name: 'Detection run shared' });
  await review.getByText('Review detections').click();
  await review.getByText('Account at issuance · unresolved').waitFor();
  await review.getByText('Evidence · 35', { exact: true }).waitFor();
  assert.doesNotMatch(await review.innerText(), /\b(Ben|T1)\b/);
  const search = review.getByLabel('Search saved evidence');
  await search.fill('issuance');
  await review.getByText('No matching evidence.').waitFor();
  await search.fill('denied');
  await review.getByText('Evidence · 4', { exact: true }).waitFor();
  await search.fill('');
  await review.getByRole('button', { name: 'C1', exact: true }).click();
  await review.getByText(/^Received /).waitFor();
  await review.getByText(/object · success/).waitFor();
  const [file] = await Promise.all([
    page.waitForEvent('download'), review.getByText('Download review JSON').click()
  ]);
  const chunks = [];
  for await (const chunk of await file.createReadStream()) chunks.push(chunk);
  await file.delete();
  const report = JSON.parse(Buffer.concat(chunks).toString());
  assert.equal(report.account, 'unresolved');
  assert.equal(report.evidence.length, 35);
  assert.equal(report.impact.distinct_keys, 24);
  assert.deepEqual(report.findings, []);
  assert.doesNotMatch(JSON.stringify(report), /\b(Ben|T1)\b/);
  const demo = page.getByRole('region', { name: 'Detection run 13' });
  await demo.getByText('Review detections').click();
  await demo.getByText('J1 Possible approved export. Investigate denials separately.').waitFor();
  await demo.getByText('R2 · high').waitFor();
  for (const width of [375, 1280]) {
    await page.setViewportSize({ width, height: 820 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  }
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Password').waitFor();
  assert.deepEqual(errors, []);
  console.log('P15 workspace, search, evidence and JSON isolation plus P13 review passed.');
} finally {
  await browser.close();
}

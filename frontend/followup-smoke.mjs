// Run from scripts/check_followup.py against the built, authenticated application.
import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { chromium } from 'playwright-core';

const [early, late] = process.argv.slice(2);
assert.ok(early && late && early !== late);
const env = parseEnv(readFileSync(new URL('../.env', import.meta.url), 'utf8'));
const origin = 'http://127.0.0.1:' + Number(process.env.LAB_PORT ?? env.LAB_PORT);
const browser = await chromium.launch({ channel: 'chrome', slowMo: 100 });
try {
  const page = await browser.newPage({ viewport: { width: 375, height: 810 } });
  page.setDefaultTimeout(10000);
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));
  page.on('response', (response) => {
    if (response.status() === 429) errors.push('Rate limited');
  });
  await page.goto(origin);
  await page.getByLabel('Username').fill('north');
  await page.getByLabel('Password').fill(env.NORTH_PASSWORD);
  await page.getByRole('button', { name: /Sign in/ }).click();
  await page
    .locator('.row[data-signal="application"]')
    .filter({ hasText: '098ca9453c28edab' })
    .click();
  const detail = page.locator('.detail');
  const questions = detail.getByRole('region', { name: 'Open questions' });
  const read = questions.getByLabel(/Which SDK attempt/);
  const attempt = questions.getByLabel(/What happened/);
  const at = async (id) => {
    await page.locator('.detail[data-analysis="' + id + '"]').waitFor();
    await read.waitFor();
    assert.equal(await read.isChecked(), false);
    assert.match(await detail.locator('.decision h3').innerText(), /No route escalation/);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  };
  async function inspect(box, field, expected) {
    const button = questions
      .locator('div')
      .filter({ has: page.getByLabel(box) })
      .locator('.ref');
    await button.press('Enter');
    const dialog = page.getByRole('dialog');
    await dialog.getByText('Provenance', { exact: true }).waitFor();
    const value = dialog.locator('dl div').filter({ has: page.getByText(field, { exact: true }) });
    assert.equal(await value.locator('dd').innerText(), expected);
    await page.keyboard.press('Escape');
    await dialog.waitFor({ state: 'hidden' });
    assert.ok(await button.evaluate((el) => document.activeElement === el));
  }
  await at(late);
  await page.getByLabel(/Saved cutoff/).selectOption(early);
  await at(early);
  assert.equal(await questions.getByRole('checkbox').count(), 2);
  await inspect(/Which SDK attempt/, 'request id', '5bab2565e036df7d');
  await inspect(/What happened/, 'sdk request id', '2372f26563b2aa61');
  await read.check();
  assert.ok(!(await attempt.isChecked()));
  await attempt.check();
  await page.getByText('Reset to latest').click();
  await at(late);
  assert.equal(await attempt.count(), 0);
  assert.match(await detail.locator('.decision').innerText(), /linked attempt was denied/i);
  await inspect(/Which SDK attempt/, 'request id', '5bab2565e036df7d');
  await page.getByLabel(/Saved cutoff/).selectOption(early);
  await at(early);
  assert.ok(!(await attempt.isChecked()));
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Password').waitFor();
  assert.deepEqual(errors, []);
  console.log('Two cited questions, separate denial and historical review passed at 375px.');
} finally {
  await browser.close();
}

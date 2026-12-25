// Exercise the deployed nginx challenge and built React bundle with fresh profiles.
import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { chromium } from 'playwright-core';

const env = parseEnv(readFileSync(new URL('../.env', import.meta.url), 'utf8'));
const origin = 'http://127.0.0.1:' + Number(process.env.LAB_PORT ?? env.LAB_PORT);
const browser = await chromium.launch({ channel: 'chrome' });
try {
  for (const [name, workspace, summary, width] of [
    ['north', 'NovaBank Lab', 'Portal summary request', 1280],
    ['south', 'Harbor Lab', 'Statement export review', 375]
  ]) {
    const page = await browser.newPage({ viewport: { width, height: 820 } });
    page.setDefaultTimeout(10000);
    const response = await page.goto(origin);
    assert.equal(response.status(), 401);
    await page.getByLabel('Username').fill(name);
    await page.getByLabel('Password').fill(env[name.toUpperCase() + '_PASSWORD']);
    await page.getByRole('button', {name: /Sign in/}).click();
    await page.getByRole('heading', { name: workspace }).waitFor();
    assert.equal(await page.locator('article').filter({ hasText: 'Case 014' }).count(), 1);
    await page.getByText(summary).waitFor();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    await page.getByRole('button', { name: 'Sign out' }).click();
    await page.getByLabel('Password').waitFor();
    assert.equal((await page.request.get(origin + '/api/v1/me')).status(), 401);
    await page.close();
    console.log('Sign-in, workspace and sign-out passed at ' + width + 'px.');
  }
} finally {
  await browser.close();
}

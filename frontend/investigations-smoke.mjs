import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { chromium } from 'playwright-core';

assert.equal(process.env.COMPOSE_PROJECT_NAME, 'cyber-analyst-ci');
const env = parseEnv(readFileSync(new URL('../.env', import.meta.url), 'utf8'));
const origin = 'http://127.0.0.1:' + Number(process.env.LAB_PORT ?? env.LAB_PORT);
const password = readFileSync(0, 'utf8').trim();
const browser = await chromium.launch({ channel: 'chrome', slowMo: 90 });
const errors = [];
const page = await browser.newPage();
page.setDefaultTimeout(10000);
page.on('pageerror', (e) => errors.push(e.message));
const button = (name) => page.getByRole('button', { name, exact: typeof name === 'string' });
const field = (name) =>
  ['Start from', 'Entity detail', 'Type', 'Owner', 'Team', 'Severity', 'Status'].includes(name)
    ? page.getByRole('combobox', { name, exact: true })
    : page.getByLabel(name, { exact: true });
const panel = page.getByRole('complementary', { name: 'Evidence panel' });
async function login(user, secret) {
  await page.goto(origin);
  await field('Username').fill(user);
  await field('Password').fill(secret);
  await button(/Sign in/).click();
  await button('Explore').click();
}
async function fits() {
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
}
async function signout() {
  await button('Sign out').click();
  await field('Password').waitFor();
}
try {
  await login('north', env.NORTH_PASSWORD);
  await button(/Detection run NovaBank/).waitFor();
  await field('Start from').selectOption('ip');
  await field('Identifier').fill('10.22.0.15');
  await field('From UTC').fill('2027-01-04T02:00:00');
  await button('Search').click();
  await button(/Detection run NovaBank/).click();
  await button(/R5 · high/).click();
  await panel.getByText('Supporting records').waitFor();
  await button('Graph').click();
  const edges = page.locator('.xedge');
  assert.ok((await edges.count()) >= 10);
  for (const edge of await edges.all()) {
    await edge.click();
    assert.match(await panel.innerText(), /Validity[\s\S]*Conflicts[\s\S]*Supporting records/);
    await panel.locator('.xtags button').last().click();
  }
  await page.getByRole('combobox', { name: 'Connected to' }).selectOption('Asha');
  assert.ok((await edges.count()) < 10);
  await button('Health').click();
  await page.getByText('sysmon · Imported').waitFor();
  await button('Entities').click();
  await field('Entity detail').selectOption('Asha');
  await button(/Asha device sign-in/).click();
  await panel.getByText(/registered device ID/).waitFor();
  await button('Timeline').click();
  await field('Type').selectOption('object');
  await button(/reports\/01\.csv/).click();
  await panel.getByText('Source excerpt · redacted').click();
  assert.match(await panel.locator('pre').innerText(), /GetObject/);
  await panel.getByRole('button', { name: /reports\/01\.csv/ }).click();
  await button(/Detection run NovaBank/).click();
  assert.equal((await field('From UTC').inputValue()).slice(0, 16), '2027-01-04T02:00');
  await button('Sources').click();
  await button('Explore').click();
  await button(/Detection run NovaBank/).click();
  assert.equal(await field('Identifier').inputValue(), 'reports/01.csv');
  assert.equal((await field('From UTC').inputValue()).slice(0, 16), '2027-01-04T02:00');
  await button('Start case').click();
  const title = 'Investigate report activity ' + Date.now();
  await field('Case title').fill(title);
  await field('Description').fill('R2 and R5 occurred during the same interval.');
  await field('Owner').selectOption({ label: 'Sam Rivera' });
  await field('Severity').selectOption('high');
  await field('Team').selectOption('Cloud');
  await field('Conclusions').fill('M3 and T1 support Asha at issuance. Device link unresolved.');
  await field('Next steps').fill('Verify the export manifest and delivery.');
  await field('New note').fill('Review <img src=x> as inert text.');
  for (const ref of ['C1', 'T1', 'M3']) await field(ref).check();
  await button('Create case').click();
  await page.getByText(/Revision 1 · Alex Morgan/).waitFor();
  await signout();
  await login('relief', password);
  await page.getByText(title, { exact: true }).click();
  await page.getByText(/Revision 1 · Alex Morgan/).waitFor();
  assert.equal(await field('Identifier').inputValue(), 'reports/01.csv');
  assert.equal(await field('Owner').locator('option:checked').innerText(), 'Sam Rivera');
  assert.ok(await field('T1').isChecked());
  assert.equal(await page.locator('.xentry img').count(), 0);
  await field('New note').fill('Requested delivery evidence.');
  await field('Status').selectOption('Investigating');
  await button('Save revision').click();
  await page.getByText(/Revision 2 · Sam Rivera/).waitFor();
  await page.getByText(/Revision 1 · Alex Morgan/).click();
  await page.getByText(/Review <img/).waitFor();
  for (const width of [1280, 375, 320]) {
    await page.setViewportSize({ width, height: 820 });
    for (const tab of ['Case', 'Overview', 'Graph', 'Timeline', 'Entities', 'Health']) {
      await button(tab).click();
      await fits();
    }
  }
  await signout();
  assert.deepEqual(errors, []);
  console.log(
    'NovaBank search, graph, evidence, health, 320px layout and two-analyst takeover passed.',
  );
} finally {
  await browser.close();
}

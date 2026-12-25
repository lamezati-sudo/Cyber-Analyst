// Black-box replay on the deployed synthetic lab. Print counts only.
import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { chromium } from 'playwright-core';

assert.equal(process.env.COMPOSE_PROJECT_NAME, 'cyber-analyst-ci');
const env = parseEnv(readFileSync('.env', 'utf8'));
const origin = 'http://127.0.0.1:' + Number(process.env.LAB_PORT ?? env.LAB_PORT);
const browser = await chromium.launch({ channel: 'chrome' });
const page = await browser.newPage();
page.setDefaultTimeout(12000);
const errors = [];
page.on('pageerror', () => errors.push('browser error'));
const button = (name) => page.getByRole('button', { name, exact: typeof name === 'string' });
const panel = page.getByRole('complementary', { name: 'Evidence panel' });
async function open(label) {
  const [response] = await Promise.all([
    page.waitForResponse((r) => /\/api\/v1\/investigations\/[a-f0-9-]+$/.test(r.url())),
    button(new RegExp('Detection run ' + label)).click(),
  ]);
  assert.equal(response.status(), 200);
  await panel.waitFor();
  return response.json();
}
try {
  await page.goto(origin);
  await page.getByLabel('Username').fill('north');
  await page.getByLabel('Password').fill(env.NORTH_PASSWORD);
  await button(/Sign in/).click();
  await button('Explore').click();
  const file = await open('NovaBank');
  const records = Object.values(file.records);
  assert.equal(records.length, 49);
  assert.deepEqual(
    file.findings.map((f) => f.rule),
    ['R1', 'R2', 'R3', 'R4', 'R5'],
  );
  assert.equal(file.edges.length, 14);
  assert.equal(file.impact.coverage, 'covered');
  assert.equal(file.account, 'Asha');
  assert.ok(
    file.history.some(
      (x) =>
        x.revision === 2 &&
        file.history.some(
          (prev) =>
            prev.case_id === x.case_id &&
            prev.revision === 1 &&
            prev.actor !== x.actor &&
            prev.owner === x.actor &&
            prev.status !== x.status &&
            prev.note !== x.note &&
            prev.citations.every((ref) => file.records[ref]),
        ),
    ),
  );
  let supports = 0;
  for (const f of file.findings) {
    await button(new RegExp(f.rule + ' · ' + f.severity)).click();
    const refs = await panel.locator('.xtags button').allTextContents();
    assert.deepEqual(refs, f.refs);
    assert.ok(refs.length > 0 && refs.every((ref) => file.records[ref]));
    supports += refs.length;
  }
  await button('Timeline').click();
  const rows = page.locator('.explore .xrow');
  assert.equal(await rows.count(), records.length);
  let last = -Infinity;
  const opened = new Set();
  await panel.getByText('Source excerpt · redacted').click();
  for (const row of await rows.all()) {
    await row.click();
    const ref = (await panel.getByRole('heading', { name: /^Evidence · / }).innerText()).split(
      ' · ',
    )[1];
    const item = file.records[ref];
    assert.ok(
      item && Date.parse(item.at) >= last && Date.parse(item.at) <= Date.parse(item.received),
    );
    assert.equal((await row.locator('small').last().innerText()).split(' ')[0], ref);
    if (['trust', 'bucket'].includes(item.kind))
      assert.match(await row.innerText(), /Permission evidence/);
    if (item.kind === 'object') assert.match(await row.innerText(), /Observation/);
    assert.deepEqual(JSON.parse(await panel.locator('details pre').innerText()), item.original);
    assert.ok(Object.keys(item.original).length > 0);
    assert.equal(await panel.locator('details code').innerText(), item.digest);
    assert.equal(await panel.locator('dt').count(), Object.keys(item.fields).length);
    opened.add(ref);
    last = Date.parse(item.at);
  }
  assert.equal(opened.size, 49);
  await button('← Results').click();
  const conflict = await open('04');
  assert.equal(conflict.account, 'conflicted');
  await button('Graph').click();
  await button(/account at issuance/).click();
  assert.match(await panel.innerText(), /Conflicts · M1, M2/);
  await button('← Results').click();
  const missing = await open('12');
  assert.equal(missing.impact.requests, null);
  assert.equal(missing.account, 'Ben');
  await page.getByText('No object evidence.', { exact: false }).waitFor();
  await page.getByText(/No device-bound cloud request/).waitFor();
  await button('← Results').click();
  const approved = await open('13');
  await button(/R2 · high/).click();
  assert.match(await panel.innerText(), /Possible approved export/);
  assert.equal(approved.impact.denied, 4);
  assert.match(approved.assessment, /No compromise/);
  await button('Sources').click();
  for (const [name, checkpoint, feeds] of [['endpoint-1.0', 2, 6], ['saml-lab-1.0', 38, 7]]) {
    const section = page.locator('.panel.source').filter({hasText:name});
    await section.waitFor();
    const message = 'Checkpoint '+checkpoint+' · Last successful '+checkpoint+' · 0 rejected';
    assert.ok((await section.innerText()).includes(message));
    assert.equal(await section.getByText('Arrival lag', {exact:true}).count(), feeds);
  }
  await button('Sign out').click();
  await page.getByLabel('Password').waitFor();
  assert.deepEqual(errors, []);
  console.log(
    JSON.stringify({
      events: opened.size,
      findings: file.findings.length,
      supports,
      links: file.edges.length,
      feeds: [...new Set(records.map((x) => x.feed))].sort(),
      controls: ['P04', 'P12', 'P13'],
      handoff: true,
    }),
  );
} finally {
  await browser.close();
}

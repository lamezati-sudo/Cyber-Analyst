const test = require('node:test');
const assert = require('node:assert/strict');
const { readCase, visibleAt } = require('../benchmarks/web/inspect');
const { observations } = require('./observations');
const { organization: owner, cutoffs } = require('../config/lab-policy.json');
const inspect = rows => observations([{owner, rows}]);
const get = (rows, source) => rows.find(r => r.source === source);

test('no web attribution before the application trace arrives', () => {
  for (const n of [1, 2, 3, 4]) {
    for (const time of cutoffs.slice(0, 2)) {
      const facts = inspect(visibleAt(readCase(n), time));
      assert.equal(facts.app_handled || facts.web_read_linked || facts.web_attempt_denied, false);
    }
  }
});
test('a confirmed unexpected read warrants escalation', () => {
  const facts = inspect(readCase(1));
  assert.ok(facts.app_handled && facts.web_read_linked && facts.escalate_linked_read);
});
test('a different SDK identifier rules out attribution despite other similarities', () => {
  const facts = inspect(readCase(2));
  assert.ok(facts.app_handled && facts.cloud_read);
  assert.equal(facts.web_read_linked || facts.escalate_linked_read, false);
});
test('the firewall block does not hide a separate cloud read', () => {
  const facts = inspect(readCase(3));
  assert.ok(facts.edge_blocked && facts.cloud_read);
  assert.equal(facts.app_handled || facts.web_read_linked, false);
});
test('denied requests are attempts and never successful reads', () => {
  const facts = inspect(readCase(4));
  assert.ok(facts.cloud_denied && facts.web_attempt_denied);
  assert.equal(facts.cloud_read || facts.web_read_linked || facts.escalate_linked_read, false);
});
test('gateway evidence must be unique, present and trusted', () => {
  const rows = readCase(1);
  const gateway = get(rows, 'gateway');
  const rest = rows.filter(r => r !== gateway);
  for (const sample of [rest, [...rest, {...gateway, producer:'other'}],
    [...rows, {...gateway, id:'duplicate'}]]) {
    assert.equal(inspect(sample).app_handled, false);
    assert.equal(inspect(sample).web_read_linked, false);
  }
});
test('a separate organization cannot supply a missing fact', () => {
  const rows = readCase(1);
  for (const source of ['waf', 'gateway', 'application', 'cloudtrail']) {
    const facts = observations([{owner, rows:rows.filter(r => r.source !== source)},
      {owner:'Harbor Lab', rows:[get(rows, source)]}]);
    assert.equal(facts.web_read_linked, false);
  }
});
test('blank identifiers cannot match and unknown outcomes stay undecided', () => {
  const rows = readCase(1);
  const cloud = get(rows, 'cloudtrail').data;
  get(rows, 'application').data.sdk_request_id = cloud.request_id = '';
  assert.equal(inspect(rows).web_read_linked, false);
  const unknown = readCase(1);
  get(unknown, 'cloudtrail').data.outcome = 'unknown';
  const facts = inspect(unknown);
  assert.equal(facts.cloud_read || facts.cloud_denied || facts.web_attempt_denied || facts.web_read_linked, false);
});
test('behavioral escalation is independent of package inventory and order', () => {
  const rows = readCase(1).filter(r => r.source !== 'inventory').reverse();
  assert.equal(inspect(rows).escalate_linked_read, true);
});

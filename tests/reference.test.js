const test = require('node:test');
const assert = require('node:assert/strict');
const { readCase, visibleAt } = require('../benchmarks/web/inspect');
const policy = require('../config/lab-policy.json');
const { observations } = require('./observations');

const [edge, cloud, trace] = policy.cutoffs;

test('paired cases have identical visible records before the trace arrives', () => {
  for (const time of [edge, cloud]) {
    assert.deepEqual(visibleAt(readCase(1), time), visibleAt(readCase(2), time));
  }
  assert.notDeepEqual(visibleAt(readCase(1), trace), visibleAt(readCase(2), trace));
});

test('a delayed event stays hidden until the inclusive arrival boundary', () => {
  const rows = readCase(1);
  assert.equal(visibleAt(rows, '2027-01-04T10:07:59Z').length, 4);
  assert.equal(visibleAt(rows, trace).length, 6);
});

for (const n of [1, 2, 3, 4]) {
  const key = require('../benchmarks/web/expected/W0' + n + '.json');
  const rows = readCase(n);
  for (const point of key.checkpoints) {
    test(key.case_id + ' evidence and claims at ' + point.as_of, () => {
      const visible = visibleAt(rows, point.as_of);
      assert.deepEqual(visibleAt([...rows].reverse(), point.as_of), visible);
      assert.deepEqual(visible.map(r => r.id).sort(), [...point.evidence].sort());
      const facts = observations([{owner: policy.organization, rows: visible}]);
      for (const [claim, supported] of Object.entries(facts)) {
        assert.ok((supported ? point.required : point.forbidden).includes(claim), claim);
      }
    });
  }
}

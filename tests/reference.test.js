const test = require('node:test');
const assert = require('node:assert/strict');
const { readCase, visibleAt } = require('../benchmarks/web/inspect');
const policy = require('../config/lab-policy.json');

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
      const facts = Object.fromEntries(visible.map(r => [r.source, r.data]));
      const { waf, cloudtrail, gateway, application } = facts;
      const handled = Boolean(gateway && application && waf.decision === 'ALLOW' &&
        gateway.edge_id === waf.edge_id && gateway.interaction_id === application.interaction_id &&
        policy.trusted_gateway_producers.includes(visible.find(r => r.source === 'gateway').producer));
      const matched = handled && cloudtrail && application.sdk_request_id === cloudtrail.request_id &&
        ['account','region','role','action','bucket','key'].every(k => application[k] === cloudtrail[k]);
      const observations = {
        edge_allowed: waf.decision === 'ALLOW',
        edge_blocked: waf.decision === 'BLOCK',
        app_handled: handled,
        cloud_read: cloudtrail?.outcome === 'success',
        cloud_denied: cloudtrail?.outcome === 'denied',
        web_read_linked: matched && cloudtrail.outcome === 'success',
        web_attempt_denied: matched && cloudtrail.outcome === 'denied',
        escalate_linked_read: matched && cloudtrail.outcome === 'success' &&
          waf.route === policy.route_policy.route && cloudtrail.bucket === policy.route_policy.bucket &&
          cloudtrail.action === policy.route_policy.unexpected_action
      };
      for (const [claim, supported] of Object.entries(observations)) {
        assert.ok((supported ? point.required : point.forbidden).includes(claim), claim);
      }
    });
  }
}

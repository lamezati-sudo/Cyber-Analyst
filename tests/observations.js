// Small independent oracle for the single-request synthetic fixtures.
// Each bundle's owner is supplied by the caller, never by an event field.
const policy = require('../config/lab-policy.json');

function observations(bundles, organization = policy.organization) {
  const rows = bundles.filter(b => b.owner === organization).flatMap(b => b.rows);
  function unique(source) {
    const matches = rows.filter(r => r.source === source);
    return matches.length === 1 ? matches[0] : undefined;
  }
  const waf = unique('waf')?.data;
  const gateway = unique('gateway');
  const app = unique('application')?.data;
  const cloud = unique('cloudtrail')?.data;
  const same = (a, b) => typeof a === 'string' && a.trim() !== '' && a === b;
  const handled = waf?.decision === 'ALLOW' &&
    policy.trusted_gateway_producers.includes(gateway?.producer) &&
    same(waf.edge_id, gateway.data.edge_id) &&
    same(gateway.data.interaction_id, app?.interaction_id) &&
    ['service', 'environment'].every(k => same(waf[k], app[k]) && same(waf[k], gateway.data[k])) &&
    same(gateway.data.build, app.build);
  const matched = handled && same(app.sdk_request_id, cloud?.request_id) &&
    ['account', 'region', 'role', 'action', 'bucket', 'key'].every(k => same(app[k], cloud[k]));
  const success = cloud?.outcome === 'success';
  const denied = cloud?.outcome === 'denied';
  return {
    edge_allowed: waf?.decision === 'ALLOW',
    edge_blocked: waf?.decision === 'BLOCK',
    app_handled: handled,
    cloud_read: success,
    cloud_denied: denied,
    web_read_linked: matched && success,
    web_attempt_denied: matched && denied,
    escalate_linked_read: matched && success && waf.route === policy.route_policy.route &&
      cloud.bucket === policy.route_policy.bucket && cloud.action === policy.route_policy.unexpected_action
  };
}

module.exports = { observations };

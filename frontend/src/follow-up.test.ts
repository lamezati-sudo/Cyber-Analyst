import { expect, it } from 'vitest';
import { followUps } from './follow-up';

const app = { ref: 'a', source: 'application', outcome: null };
const read = { ref: 'b', source: 'cloudtrail', outcome: 'success' };
const denial = { ...read, ref: 'c', outcome: 'denied' };
const mismatch = {
  kind: 'sdk_s3',
  origin: 'a',
  candidate: 'b',
  status: 'unresolved',
  reasons: ['service_request_id_mismatch'],
};
const match = { ...mismatch, status: 'supported', reasons: [] };
const early = {
  links: [mismatch],
  evidence: [app, read],
  claims: { unmatched_cloud_operation: ['a', 'b'] },
};

it('separates read attribution from the outcome of the SDK request', () => {
  expect(followUps(early)).toEqual({ reads: ['b'], attempts: ['a'] });
});

it('leaves only the separate read open after a supported denial', () => {
  expect(
    followUps({
      evidence: [app, read, denial],
      links: [mismatch, { ...match, candidate: 'c' }],
      claims: { web_attempt_denied: ['a', 'c'] },
    }),
  ).toEqual({ reads: ['b'], attempts: [] });
});

it('deduplicates by record and retires only the read explained by another attempt', () => {
  const other = { ...app, ref: 'd' };
  const second = { ...read, ref: 'e' };
  expect(
    followUps({
      evidence: [app, read, other, second],
      links: [mismatch, { ...mismatch, candidate: 'e' }, { ...match, origin: 'd' }],
      claims: { unmatched_cloud_operation: ['a', 'b', 'e'] },
    }),
  ).toEqual({ reads: ['e'], attempts: ['a'] });
});

it('ignores matches, missing evidence, unrelated links and other mismatch reasons', () => {
  const empty = { reads: [], attempts: [] };
  for (const link of [
    match,
    { ...mismatch, kind: 'application_gateway' },
    { ...mismatch, candidate: null },
    { ...mismatch, status: 'conflicted' },
    { ...mismatch, reasons: [...mismatch.reasons, 'role_mismatch'] },
  ])
    expect(followUps({ ...early, links: [link] })).toEqual(empty);
  expect(followUps({ ...early, claims: {} })).toEqual(empty);
  expect(followUps({ ...early, evidence: [app] })).toEqual(empty);
  expect(followUps({ ...early, evidence: [app, { ...read, outcome: 'denied' }] })).toEqual(empty);
});

import type { Link, Observation, Snapshot } from './api';

type Evidence = {
  links: Pick<Link, 'kind' | 'origin' | 'candidate' | 'status' | 'reasons'>[];
  evidence: Pick<Observation, 'ref' | 'source' | 'outcome'>[];
  claims: Snapshot['claims'];
};

// Project only this saved cutoff. A later denial can replace the mismatch
// claim without explaining a different, successful operation.
export function followUps(snapshot: Evidence) {
  const rows = new Map(snapshot.evidence.map((row) => [row.ref, row]));
  const unmatched = new Set(snapshot.claims.unmatched_cloud_operation);
  const denied = new Set(snapshot.claims.web_attempt_denied);
  const explained = new Set<string>();
  const answered = new Set<string>();
  const reads = new Set<string>();
  const attempts = new Set<string>();

  for (const { kind, origin, candidate, status, reasons } of snapshot.links) {
    if (kind !== 'sdk_s3' || !candidate || rows.get(origin)?.source !== 'application') continue;
    const cloud = rows.get(candidate);
    if (cloud?.source !== 'cloudtrail') continue;
    if (status === 'supported') {
      explained.add(candidate);
      if (cloud.outcome === 'success' || cloud.outcome === 'denied') answered.add(origin);
    } else if (
      status === 'unresolved' &&
      reasons.length === 1 &&
      reasons[0] === 'service_request_id_mismatch' &&
      cloud.outcome === 'success' &&
      ((unmatched.has(origin) && unmatched.has(candidate)) || denied.has(origin))
    ) {
      reads.add(candidate);
      attempts.add(origin);
    }
  }
  return {
    reads: [...reads].filter((ref) => !explained.has(ref)),
    attempts: [...attempts].filter((ref) => !answered.has(ref)),
  };
}

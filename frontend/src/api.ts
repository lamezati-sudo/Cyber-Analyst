export type Workspace = { id: string; name: string; role: string };
export type Member = { display_name: string; workspaces: Workspace[] };
export type Dataset = { id: string; case_label: string; summary: string };

export class AccessError extends Error {}

export async function read<T>(path: string, signal?: AbortSignal, workspace?: string): Promise<T> {
  const response = await fetch('/api/v1/' + path, {
    cache: 'no-store',
    signal,
    headers: workspace ? { 'X-Workspace': workspace } : {},
  });
  if ([401, 403].includes(response.status)) throw new AccessError('Workspace unavailable');
  if (response.status === 429) throw new Error('Request limit reached. Wait a minute and retry.');
  if (!response.ok) throw new Error('Workspace unavailable');
  return response.json();
}

export async function loadWorkspace(signal?: AbortSignal) {
  const member = await read<Member>('me', signal);
  const workspace = member.workspaces[0];
  if (!workspace) throw new Error('Membership required');
  const datasets = await read<Dataset[]>(
    'organizations/' + encodeURIComponent(workspace.id) + '/datasets',
    signal,
  );
  return { member, workspace, datasets };
}

export type Review = {
  case_id: string;
  analysis_id: string;
  dataset_id: string;
  service: string;
  first_signal: string;
  first_at: string;
  as_of: string;
  updated_at: string;
  priority: string;
  disposition: string;
  changed_claims: string[];
  reason: string;
  sequence: number;
};
export type Observation = {
  ref: string;
  time: string;
  available_at: string;
  outcome: string | null;
  source: string;
};
export type Snapshot = {
  case_id: string;
  analysis_id: string;
  dataset_id: string;
  as_of: string;
  reason: string;
  decision: string;
  explanation: string;
  next_record: string;
  claims: Record<string, string[]>;
  evidence: Observation[];
  rule_version: string;
  catalog_version: string;
  coverage: { resource: string; action: string; status: string }[];
  limits: string[];
  links: { status: string; kind: string; reasons: string[] }[];
};
export type Delivery = {
  dataset_id: string;
  run_id: string;
  status: string;
  parser_version: string;
  rejected: number;
  conflicting: number;
  checkpoint: number;
  last_successful_checkpoint: number | null;
  sources: {
    source: string;
    accepted: number;
    lag_seconds: number | null;
    last_accepted_at: string | null;
    coverage: {
      resource: string;
      status: string;
      action: string | null;
      start: string;
      end: string;
    }[];
  }[];
};
type Envelope = { schema_version: string; analysis_id?: string; case_id?: string };
export type Page<T> = Envelope & { items: T[]; next_cursor: string | null };

export async function review<T>(path: string, signal: AbortSignal, workspace: string): Promise<T> {
  const data = await read<T & Envelope>(path, signal, workspace);
  if (data?.schema_version !== 'review-v1')
    throw new Error('Incompatible investigation API. Reload the lab.');
  return data;
}

export async function decision(item: Review, signal: AbortSignal, workspace: string) {
  const path = 'cases/' + encodeURIComponent(item.case_id);
  const pin = 'analysis_id=' + encodeURIComponent(item.analysis_id);
  const [snapshot, timeline] = await Promise.all([
    review<Snapshot>(path + '?' + pin, signal, workspace),
    review<Page<Observation>>(path + '/timeline?' + pin + '&limit=10', signal, workspace),
  ]);
  for (const data of [snapshot, timeline]) {
    if (data.case_id !== item.case_id || data.analysis_id !== item.analysis_id)
      throw new AccessError('Workspace unavailable');
  }
  if (snapshot.dataset_id !== item.dataset_id) throw new AccessError('Workspace unavailable');
  return { snapshot, timeline };
}

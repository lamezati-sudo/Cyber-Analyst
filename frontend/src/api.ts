export type Workspace = { id: string; name: string; role: string };
export type Member = { display_name: string; workspaces: Workspace[] };
export type Dataset = { id: string; case_label: string; summary: string };

async function read<T>(path: string): Promise<T> {
  const response = await fetch('/api/v1/' + path, {cache: 'no-store'});
  if (!response.ok) throw new Error('Workspace unavailable');
  return response.json();
}

export async function loadWorkspace() {
  const member = await read<Member>('me');
  const workspace = member.workspaces[0];
  if (!workspace) throw new Error('Membership required');
  const datasets = await read<Dataset[]>('organizations/' + encodeURIComponent(workspace.id) + '/datasets');
  return {member, workspace, datasets};
}

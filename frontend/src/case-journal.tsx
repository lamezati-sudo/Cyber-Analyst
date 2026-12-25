import { useState } from 'react';
import { AccessError } from './api';
import { stamp, type Search, type Catalog, type Run } from './explorer';

type Fields = {
  title: string;
  description: string;
  team: string;
  owner: string;
  severity: string;
  status: string;
  next_steps: string;
  conclusion: string;
  note: string;
};
export type Entry = Fields & {
  revision: number;
  actor_name: string;
  owner_name: string;
  created_at: string;
  search: Search;
  case_id: string;
  citations: string[];
};
type Props = {
  data: Catalog;
  history: Entry[];
  run: Run;
  workspace: string;
  zone: string;
  query: Search;
  refs: string[];
  show: (ref: string) => void;
  deny: (err: unknown) => void;
  reopen: (id: string) => void;
};

export function Journal(props: Props) {
  const { data, history, run, refs, workspace, query, zone, show, deny, reopen } = props;
  const prior = history.at(-1);
  const [id] = useState(() => prior?.case_id ?? crypto.randomUUID());
  const [busy, wait] = useState(false);
  const [error, fail] = useState('');
  const [form, set] = useState<Fields>({
    title: prior?.title ?? '',
    description: prior?.description ?? '',
    severity: prior?.severity ?? 'medium',
    owner: prior?.owner ?? data.user,
    team: prior?.team ?? 'Security operations',
    status: prior?.status ?? 'Open',
    conclusion: prior?.conclusion ?? '',
    next_steps: prior?.next_steps ?? '',
    note: '',
  });
  const [selected, select] = useState(prior?.citations ?? []);
  async function save() {
    wait(true);
    fail('');
    try {
      const res = await fetch('/api/v1/investigations/' + run.dataset + '/revisions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Workspace': workspace },
        body: JSON.stringify({
          ...form,
          citations: selected,
          case_id: id,
          analysis: run.analysis,
          previous: prior?.revision ?? 0,
          search: prior?.search ?? query,
        }),
      });
      if (res.status === 401 || res.status === 403) {
        deny(new AccessError());
        return;
      }
      if (res.status === 409) {
        fail('Another analyst saved a revision. Copy your draft before reloading.');
        return;
      }
      if (!res.ok) throw new Error();
      reopen(id);
    } catch {
      fail('Save failed. Check the owner, required fields and citations.');
    } finally {
      wait(false);
    }
  }
  const field = (key: keyof Fields, label: string, required = true) => (
    <label key={key}>
      {label}
      <textarea
        required={required}
        maxLength={1500}
        rows={2}
        value={form[key]}
        onChange={(e) => set({ ...form, [key]: e.target.value })}
      />
    </label>
  );
  return (
    <div>
      <h2>{prior ? 'Update case' : 'Create case'}</h2>
      <p>
        Preserves this search, analysis and all earlier revisions. Use synthetic information only.
      </p>
      <form
        className="xedit"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <label>
          Case title
          <input
            required
            maxLength={140}
            value={form.title}
            onChange={(e) => set({ ...form, title: e.target.value })}
          />
        </label>
        {field('description', 'Description')}
        <div className="xcols">
          <label>
            Owner
            <select
              required
              value={form.owner}
              onChange={(e) => set({ ...form, owner: e.target.value })}
            >
              {!data.owners[form.owner] && <option value="">Select an active analyst</option>}
              {Object.entries(data.owners).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </label>
          {(
            [
              ['team', 'Team', ['Security operations', 'Identity', 'Cloud', 'Endpoint']],
              ['severity', 'Severity', ['low', 'medium', 'high', 'critical']],
              ['status', 'Status', ['Open', 'Investigating', 'Waiting', 'Closed']],
            ] as const
          ).map(([k, label, choices]) => (
            <label key={k}>
              {label}
              <select value={form[k]} onChange={(e) => set({ ...form, [k]: e.target.value })}>
                {choices.map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </label>
          ))}
        </div>
        {field('conclusion', 'Conclusions', form.status === 'Closed')}
        {field('next_steps', 'Next steps', form.status !== 'Closed')}
        {field('note', 'New note')}
        <fieldset>
          <legend>Evidence references · {selected.length} cited</legend>
          <div className="xcites">
            {refs.map((ref) => (
              <label key={ref}>
                <input
                  type="checkbox"
                  checked={selected.includes(ref)}
                  onChange={(e) =>
                    select(
                      e.target.checked ? [...selected, ref] : selected.filter((x) => x !== ref),
                    )
                  }
                />
                {ref}
              </label>
            ))}
          </div>
        </fieldset>
        {error && (
          <p role="alert">
            {error}{' '}
            <button type="button" className="textButton" onClick={() => reopen(id)}>
              Reload case
            </button>
          </p>
        )}
        <button className="xprimary" disabled={busy || !selected.length}>
          {prior ? 'Save revision' : 'Create case'}
        </button>
      </form>
      <h3>Audit history · {history.length}</h3>
      {[...history].reverse().map((x) => (
        <details className="xentry" key={x.revision} open={x.revision === prior?.revision}>
          <summary>
            Revision {x.revision} · {x.actor_name} · {stamp(x.created_at, zone)}
          </summary>
          <b>{x.title}</b>
          <p>{x.description}</p>
          <p>
            {x.owner_name} · {x.team} · {x.severity} · {x.status}
          </p>
          <b>Analyst note</b>
          <p>{x.note}</p>
          <b>Conclusions</b>
          <p>{x.conclusion || 'Undecided'}</p>
          <b>Next steps</b>
          <p>{x.next_steps || 'None recorded'}</p>
          {x.citations.map((ref) => (
            <button className="textButton" key={ref} onClick={() => show(ref)}>
              {ref}
            </button>
          ))}
        </details>
      ))}
    </div>
  );
}

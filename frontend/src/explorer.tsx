import { useEffect, useState } from 'react';
import { AccessError, read } from './api';
import { Icon } from './display';
import { Investigation } from './investigation';
import './explorer.css';

export type Search = { kind: string; term: string; start: string; end: string };
export type Run = {
  dataset: string;
  analysis: string;
  label: string;
  hits: string[];
  alerts: string[];
  coverage: string;
  last: string;
  cutoff: string;
};
export type Summary = {
  case_id: string;
  dataset: string;
  title: string;
  owner_name: string;
  team: string;
  revision: number;
  status: string;
  severity: string;
  search: Search;
};
export type Catalog = {
  user: string;
  owners: Record<string, string>;
  runs: Run[];
  cases: Summary[];
};
export const initial = {
  kind: 'all',
  term: '',
  start: '2027-01-04T01:00:00Z',
  end: '2027-01-04T03:00:00Z',
};
const options = {
  all: 'All records',
  ip: 'IP address',
  device: 'Device',
  account: 'Account or session',
  event: 'Source event',
  alert: 'Alert',
  resource: 'Cloud resource',
};
const examples: Record<string, string> = {
  ip: '10.22.0.15',
  device: 'laptop-15',
  account: 'Asha',
  event: 'C1',
  alert: 'R5',
  resource: 'reports/01.csv',
};

export function stamp(at: string, zone: string) {
  return new Intl.DateTimeFormat('en-GB', {
    timeZone: zone,
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  }).format(new Date(at));
}
export function Explorer({
  workspace,
  deny,
  window,
  remember,
}: {
  workspace: string;
  deny: (error: unknown) => void;
  window: Search;
  remember: (q: Search) => void;
}) {
  const [draft, edit] = useState(window);
  const [query, setQuery] = useState(window);
  const [data, setData] = useState<Catalog>();
  const [error, fail] = useState(false);
  const [opened, open] = useState('');
  const [caseId, choose] = useState('');
  const [zone, change] = useState('UTC');
  const [epoch, reload] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    read<Catalog>('investigations?' + new URLSearchParams(query), controller.signal, workspace)
      .then((result) => {
        if (!controller.signal.aborted) {
          setData(result);
          fail(false);
        }
      })
      .catch((e) => {
        if (controller.signal.aborted) return;
        if (e instanceof AccessError) deny(e);
        else fail(true);
      });
    return () => controller.abort();
  }, [workspace, query, epoch, deny]);
  function find(q: Search, id = '', target = '') {
    remember(q);
    edit(q);
    setQuery({ ...q });
    open(id);
    choose(target);
    setData(undefined);
    fail(false);
  }
  const run = data?.runs.find((x) => x.dataset === opened);
  const active = data?.cases.filter((c) => c.status !== 'Closed') ?? [];
  return (
    <div className="explore">
      <form
        className="panel xquery"
        onSubmit={(e) => {
          e.preventDefault();
          find(draft);
        }}
      >
        <label>
          Start from
          <select
            value={draft.kind}
            onChange={(e) => edit({ ...draft, kind: e.target.value, term: '' })}
          >
            {Object.entries(options).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label className="xterm">
          Identifier
          <input
            maxLength={500}
            required
            disabled={draft.kind === 'all'}
            placeholder={examples[draft.kind] ?? 'All evidence'}
            value={draft.term}
            onChange={(e) => edit({ ...draft, term: e.target.value })}
          />
        </label>
        {(['start', 'end'] as const).map((key) => (
          <label key={key}>
            {key === 'start' ? 'From UTC' : 'Until UTC (exclusive)'}
            <input
              type="datetime-local"
              step="1"
              required
              value={draft[key] ? new Date(draft[key]).toISOString().slice(0, 19) : ''}
              onChange={(e) =>
                edit({
                  ...draft,
                  [key]: e.target.value ? new Date(e.target.value + 'Z').toISOString() : '',
                })
              }
            />
          </label>
        ))}
        <button className="xprimary">
          <Icon name="search" /> Search
        </button>
      </form>
      <div className="spread xbar">
        <div>
          {opened && (
            <button
              className="textButton"
              onClick={() => {
                open('');
                choose('');
              }}
            >
              ← Results
            </button>
          )}
          <strong>{query.term || 'All records'}</strong> ·{' '}
          {query.start.slice(0, 19).replace('T', ' ')} – {query.end.slice(0, 19).replace('T', ' ')}{' '}
          UTC
        </div>
        <label>
          Display time{' '}
          <select value={zone} onChange={(e) => change(e.target.value)}>
            {[
              ...new Set([
                'UTC',
                Intl.DateTimeFormat().resolvedOptions().timeZone,
                ...Intl.supportedValuesOf('timeZone'),
              ]),
            ].map((z) => (
              <option key={z}>{z}</option>
            ))}
          </select>
        </label>
      </div>
      {error ? (
        <p role="alert">
          Search unavailable. Check the identifier and choose a window of up to 31 days.
        </p>
      ) : !data ? (
        <p role="status">Searching the workspace…</p>
      ) : run ? (
        <Investigation
          key={run.dataset + epoch}
          {...{ workspace, deny, run, data, query, caseId, zone }}
          pivot={(kind, term) => find({ ...query, kind, term })}
          reopen={(id) => {
            const saved = data.cases.find((c) => c.case_id === id && c.dataset === run.dataset);
            find(saved?.search ?? query, run.dataset, id);
            reload((n) => n + 1);
          }}
        />
      ) : (
        <div className="xgrid">
          <section className="panel xpanel">
            <h2>Matching investigations · {data.runs.length}</h2>
            <p>
              Each result opens its own evidence set. Shared identifiers can occur across exercises.
            </p>
            {!data.runs.length && (
              <p>
                No matching records. Check the time range or publish an exercise with{' '}
                <code>python scripts/detection_lab.py --demo</code>.
              </p>
            )}
            {data.runs.map((x) => (
              <button
                className="xrow"
                key={x.dataset}
                onClick={() => {
                  choose('');
                  open(x.dataset);
                }}
              >
                <span>
                  <b>{x.label}</b>
                  <small>
                    {x.hits.length} matching records · {x.alerts.join(' · ') || 'No findings'}
                  </small>
                  <small>
                    Last receipt {stamp(x.last, zone)} · Object coverage {x.coverage}
                  </small>
                </span>
                <span>Open →</span>
              </button>
            ))}
          </section>
          <section className="panel xpanel">
            <h2>Workspace cases · {active.length} open</h2>
            <p>All time · select a case to restore its original search</p>
            <div className="xtags">
              {[...new Set(active.map((c) => c.severity + ' · ' + c.status))].map((k) => (
                <span key={k}>
                  {active.filter((c) => c.severity + ' · ' + c.status === k).length} {k}
                </span>
              ))}
            </div>
            {!data.cases.length && <p>Open an investigation to create a case.</p>}
            {data.cases.map((c) => (
              <button
                className="xrow"
                key={c.dataset + c.case_id}
                onClick={() => find(c.search, c.dataset, c.case_id)}
              >
                <span>
                  <b>{c.title}</b>
                  <small>
                    {c.status} · {c.severity} · {c.team}
                  </small>
                  <small>
                    {c.owner_name} · Revision {c.revision}
                  </small>
                </span>
                <span>→</span>
              </button>
            ))}
          </section>
        </div>
      )}
    </div>
  );
}

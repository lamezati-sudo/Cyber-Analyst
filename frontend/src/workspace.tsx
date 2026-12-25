import { useEffect, useRef, useState } from 'react';
import { AccessError, review, type Dataset, type Delivery, type Page, type Review } from './api';

import { Icon, Priority, clock, date, short, failure, label, type Context } from './display';
import { Detail } from './case-view';

function useList<T>(path: string, { workspace, deny }: Context) {
  const [items, setItems] = useState<T[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState('');
  useEffect(() => {
    const abort = new AbortController();
    setBusy(true);
    review<Page<T>>(
      path + '?limit=25' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''),
      abort.signal,
      workspace,
    )
      .then((page) => {
        if (abort.signal.aborted) return;
        if (
          !Array.isArray(page.items) ||
          !(page.next_cursor === null || typeof page.next_cursor === 'string')
        )
          throw new Error('Incompatible page format');
        setItems((old) => (cursor ? [...old, ...page.items] : page.items));
        setNext(page.next_cursor);
      })
      .catch((e) => {
        if (abort.signal.aborted) return;
        if (e instanceof AccessError) deny(e);
        else setError(failure(e));
      })
      .finally(() => {
        if (!abort.signal.aborted) setBusy(false);
      });
    return () => abort.abort();
  }, [cursor, path, workspace, deny]);
  return { items, busy, error, next, more: () => setCursor(next) };
}

function problem(run: Delivery) {
  if (run.status !== 'complete') return 'Check the import checkpoint and rejected records.';
  if (run.sources.some((s) => s.coverage.some((c) => c.status !== 'covered')))
    return 'Verify selector history and delivery health for the affected interval.';
  if (!run.sources.length || run.sources.some((s) => !s.coverage.length))
    return 'Request missing collection intervals before ruling out activity.';
  if (run.sources.some((s) => s.coverage.some((c) => !c.action)))
    return 'Confirm which actions the collection policy includes.';
  return '';
}

function Sources({ runs, datasets }: { runs: Delivery[]; datasets: Dataset[] }) {
  return (
    <div className="sources">
      {runs.map((r) => (
        <section key={r.run_id} className="panel source">
          <div className="sourceTitle">
            <Icon name="Datasets" />
            <h2>
              {datasets.find((d) => d.id === r.dataset_id)?.case_label || short(r.dataset_id)}
            </h2>
            <code>{r.parser_version}</code>
            <span>{label(r.status)}</span>
          </div>
          <p className="muted">
            Checkpoint {r.checkpoint} · Last successful{' '}
            {r.last_successful_checkpoint ?? 'unavailable'} · {r.rejected} rejected ·{' '}
            {r.conflicting} conflicting
          </p>
          {problem(r) && (
            <p className="attention">
              <Icon name="warning" />
              {problem(r)}
            </p>
          )}
          {r.sources.map((s) => (
            <div className="sourceRow" key={s.source}>
              <div>
                <b>{s.source === 'application' ? 'Application' : label(s.source)}</b>
                <small>{s.accepted} accepted</small>
              </div>
              <div>
                {s.last_accepted_at
                  ? date(s.last_accepted_at) + ' · ' + clock(s.last_accepted_at)
                  : 'No accepted input'}
                <small>Last accepted · UTC</small>
              </div>
              <div>
                {s.lag_seconds === null ? 'Unknown' : s.lag_seconds + 's'}
                <small>Arrival lag</small>
              </div>
              <div>
                {s.coverage.length
                  ? s.coverage.map((c, i) => (
                      <p key={i}>
                        {c.resource} / {c.action || 'Action unknown'} · {label(c.status)}
                        <small>
                          {date(c.start)} {clock(c.start)} – {date(c.end)} {clock(c.end)}
                        </small>
                      </p>
                    ))
                  : 'Coverage unknown'}
              </div>
            </div>
          ))}
        </section>
      ))}
    </div>
  );
}

type Props = Context & {
  datasets: Dataset[];
  page: 'Queue' | 'Sources';
  navigate: (view: 'Queue' | 'Sources') => void;
};
export function Investigations(props: Props) {
  const queue = useList<Review>('cases', props);
  const runs = useList<Delivery>('sources', props);
  const [search, setSearch] = useState('');
  const [priority, setPriority] = useState('');
  const [selected, select] = useState('');
  const panel = useRef<HTMLElement>(null);
  const bundle = (q: Review) =>
    props.datasets.find((d) => d.id === q.dataset_id)?.case_label || short(q.dataset_id);
  const filtered = queue.items.filter(
    (q) =>
      (!priority || q.priority === priority) &&
      [
        q.case_id,
        bundle(q),
        q.service,
        label(q.first_signal),
        label(q.disposition),
        q.reason,
        ...q.changed_claims,
      ]
        .join(' ')
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
  );
  const current = filtered.find((q) => q.case_id === selected) || filtered[0];
  const warnings = runs.items.filter(problem).length;
  if (props.page === 'Sources')
    return (
      <>
        <p className="intro">
          Latest delivery per dataset. Coverage declarations describe collection scope, not the
          outcome of a request.
        </p>
        <Sources runs={runs.items} datasets={props.datasets} />
        {runs.error ? (
          <p role="alert">{runs.error}</p>
        ) : runs.busy ? (
          <p role="status">Loading sources…</p>
        ) : !runs.items.length ? (
          <p className="panel empty">No source deliveries yet. Import a synthetic bundle.</p>
        ) : (
          runs.next && (
            <button className="action" onClick={runs.more}>
              Load more sources
            </button>
          )
        )}
      </>
    );
  return (
    <div className="layout">
      <div className="left">
        <section className="panel queue" aria-label="Case queue">
          <div className="tools">
            <label>
              <Icon name="search" />
              <input
                type="search"
                placeholder="Search loaded cases"
                aria-label="Search loaded cases"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
            <select
              aria-label="Priority"
              value={priority}
              onChange={(e) => setPriority(e.target.value)}
            >
              <option value="">All priorities</option>
              {['critical', 'high', 'medium', 'low', 'informational'].map((p) => (
                <option key={p} value={p}>
                  {label(p)}
                </option>
              ))}
            </select>
          </div>
          <div className="grid columns">
            <span>First signal</span>
            <span>Priority</span>
            <span>Review</span>
            <span>Updated</span>
          </div>
          <div className="rows">
            {filtered.map((q) => (
              <button
                key={q.case_id}
                data-signal={q.first_signal}
                className="grid row"
                aria-pressed={current?.case_id === q.case_id}
                onClick={() => {
                  select(q.case_id);
                  panel.current?.focus({ preventScroll: true });
                  if (window.innerWidth < 940) panel.current?.scrollIntoView({ block: 'start' });
                }}
              >
                <span className="signal">
                  <span className={'tile ' + q.first_signal}>
                    <Icon name={q.first_signal} />
                  </span>
                  <span>
                    <b>{label(q.first_signal)}</b>
                    <small>
                      {q.service} · {short(q.case_id)} · {bundle(q)}
                    </small>
                  </span>
                </span>
                <Priority value={q.priority} />
                <span className="disposition">
                  {label(q.disposition)}
                  <small title={q.changed_claims.map(label).join(', ')}>
                    {q.changed_claims.length
                      ? label(q.changed_claims[0]) +
                        (q.changed_claims.length > 1 ? ' +' + (q.changed_claims.length - 1) : '')
                      : 'No claim change'}
                  </small>
                </span>
                <span className="stamp" title={q.updated_at}>
                  {clock(q.updated_at)}
                  <small>{date(q.updated_at)}</small>
                </span>
              </button>
            ))}
          </div>
          {queue.error ? (
            <p className="empty" role="alert">
              {queue.error}. Use Refresh to retry.
            </p>
          ) : queue.busy ? (
            <p role="status" className="empty">
              Loading cases…
            </p>
          ) : (
            !filtered.length && (
              <p className="empty">
                {queue.items.length
                  ? 'No matches. Try another filter.'
                  : 'No published cases yet. Import evidence and run the case command.'}
              </p>
            )
          )}
          <div className="strip">
            {filtered.length} of {queue.items.length} loaded cases
            {queue.next && !queue.busy ? (
              <button className="textButton" onClick={queue.more}>
                Load more
              </button>
            ) : (
              <span>Latest update first · UTC</span>
            )}
          </div>
        </section>
        <section className="panel coverage">
          <div className="spread">
            <h2>
              <Icon name="Sources" />
              Source coverage
            </h2>
            <button className="textButton" onClick={() => props.navigate('Sources')}>
              View sources
              <Icon name="arrow" />
            </button>
          </div>
          {runs.error ? (
            <p role="alert">{runs.error}</p>
          ) : runs.busy ? (
            <p role="status">Checking coverage…</p>
          ) : !runs.items.length ? (
            <p>No imports to inspect.</p>
          ) : (
            <>
              <p className={warnings ? 'attention' : 'muted'}>
                <Icon name={warnings ? 'warning' : 'check'} />
                {warnings
                  ? warnings +
                    ' of ' +
                    runs.items.length +
                    ' loaded datasets need review. Check collection intervals and selectors.'
                  : 'All loaded datasets have coverage declarations.'}
              </p>
            </>
          )}
        </section>
      </div>
      <aside tabIndex={-1} className="panel inspector" aria-label="Saved decision" ref={panel}>
        {current ? (
          <Detail
            key={current.case_id}
            item={current}
            bundle={bundle(current)}
            workspace={props.workspace}
            deny={props.deny}
          />
        ) : (
          <p className="empty">Select a case to inspect its saved decision.</p>
        )}
      </aside>
    </div>
  );
}

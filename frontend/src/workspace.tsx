import { useEffect, useRef, useState } from 'react';
import {
  AccessError,
  decision,
  review,
  type Dataset,
  type Delivery,
  type Observation,
  type Page,
  type Review,
} from './api';

const icons: Record<string, string> = {
  shield: 'M12 2 3 6v6c0 4 4 8 9 10 5-2 9-6 9-10V6L12 2ZM6 12h3l2-4 2 8 2-4h3',
  Queue: 'M3 4h18v16H3z M3 9h18 M9 9v11',
  Sources: 'M2 12h5l3-8 4 16 3-8h5',
  Datasets: 'm12 3 10 5-10 5L2 8l10-5ZM2 12l10 5 10-5M2 16l10 5 10-5',
  refresh: 'M20 11a8 8 0 1 0-2 6M20 4v7h-7',
  logout: 'M10 4H4v16h6M9 12h12m-5-5 5 5-5 5',
  search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6',
  cloud: 'M7 18a5 5 0 0 1-1-10 7 7 0 0 1 13 2 4 4 0 0 1-1 8Z',
  web: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2q-9 10 0 20 9-10 0-20Z',
  package: 'm12 2 9 5v10l-9 5-9-5V7l9-5ZM3 7l9 5 9-5M12 12v10M7 5l9 5',
  application: 'M8 6l-6 6 6 6M16 6l6 6-6 6M14 3l-4 18',
  arrow: 'M5 12h14m-6-6 6 6-6 6',
  warning: 'M12 3 2 21h20L12 3ZM12 10v4m0 3v.2',
  check: 'm4 12 5 5L20 6',
  time: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0Zm-9-5v5l4 2',
};

export function Icon({ name }: { name: string }) {
  return (
    <svg
      aria-hidden="true"
      width="18"
      height="18"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d={icons[name] || icons.Sources} />
    </svg>
  );
}

const names: Record<string, string> = {
  web: 'Web request',
  runtime: 'Runtime alert',
  cloud: 'Cloud alert',
  package: 'Package advisory',
  application: 'SDK attempt',
  investigate: 'Investigate',
  review_attribution: 'Review attribution',
  review_approval: 'Review approval',
  exposure_review: 'Review exposure',
  verify_coverage: 'Verify coverage',
  escalate: 'Escalate',
  retired_build: 'Retired build',
  cloudtrail: 'CloudTrail',
  source_alert: 'Source alert',
  waf: 'WAF',
  sdk_s3: 'SDK to S3',
  app_handled: 'Application handled',
  web_read_linked: 'Web read linked',
  advisory_under_review: 'Advisory under review',
};
function label(s: string) {
  return names[s] || s[0].toUpperCase() + s.slice(1).replaceAll('_', ' ');
}
function clock(s: string) {
  return new Date(s).toISOString().slice(11, 19);
}
function date(s: string) {
  return new Date(s).toLocaleDateString('en-GB', {
    timeZone: 'UTC',
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}
function short(s: string) {
  return s.slice(0, 8).toUpperCase();
}
function failure(e: unknown) {
  return e instanceof Error ? e.message : 'Data unavailable';
}
type Context = { workspace: string; deny: (err: unknown) => void };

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

function Priority({ value }: { value: string }) {
  return (
    <span className={'priority ' + value}>
      <i />
      {label(value)}
    </span>
  );
}

function Detail({ item, workspace, deny }: { item: Review } & Context) {
  const [data, setData] = useState<Awaited<ReturnType<typeof decision>>>();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => {
    const abort = new AbortController();
    controller.current = abort;
    decision(item, abort.signal, workspace)
      .then((res) => {
        if (!abort.signal.aborted) setData(res);
      })
      .catch((e) => {
        if (abort.signal.aborted) return;
        if (e instanceof AccessError) deny(e);
        else setError(failure(e));
      });
    return () => abort.abort();
  }, [item, workspace, deny]);

  async function more() {
    const signal = controller.current?.signal;
    if (!data || !signal || !data.timeline.next_cursor) return;
    setBusy(true);
    try {
      const url =
        'cases/' +
        item.case_id +
        '/timeline?analysis_id=' +
        item.analysis_id +
        '&limit=10&cursor=' +
        encodeURIComponent(data.timeline.next_cursor);
      const page = await review<Page<Observation>>(url, signal, workspace);
      if (signal.aborted) return;
      if (page.analysis_id !== item.analysis_id || page.case_id !== item.case_id)
        throw new AccessError();
      setData({ ...data, timeline: { ...page, items: [...data.timeline.items, ...page.items] } });
    } catch (e) {
      if (!signal.aborted) {
        if (e instanceof AccessError) deny(e);
        else setError(failure(e));
      }
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }
  if (error)
    return (
      <p className="empty" role="alert">
        {error}. Use Refresh to retry.
      </p>
    );
  if (!data)
    return (
      <p className="empty" role="status">
        Loading saved decision…
      </p>
    );
  const { snapshot: s, timeline } = data;
  return (
    <div className="detail" data-case={item.case_id} data-analysis={s.analysis_id}>
      <div className="detailTop">
        <code title={item.case_id}>CASE / {short(item.case_id)}</code>
        <Priority value={item.priority} />
      </div>
      <h2>
        {label(item.first_signal)} <span>·</span> {item.service}
      </h2>
      <p className="muted asof">
        <Icon name="time" />
        Simulated cutoff · {date(s.as_of)}, {clock(s.as_of)} UTC
      </p>
      <div className="decision">
        <h3>{s.decision}</h3>
        <p>{s.explanation}</p>
        <strong>Next check</strong>
        <p>{s.next_record}</p>
      </div>
      {s.coverage
        .filter((c) => c.status !== 'covered')
        .map((c, i) => (
          <p className="attention" key={i}>
            <Icon name="warning" />
            {c.action} coverage for {c.resource} is {c.status}. Verify selector history.
          </p>
        ))}
      <h3 className="subhead">
        Evidence timeline <span className="count">{s.evidence.length}</span>
      </h3>
      <ol className="timeline">
        {timeline.items.map((o) => (
          <li key={o.ref}>
            <time>{clock(o.time)}</time>
            <i />
            <div>
              <b>{o.source === 'application' ? 'Application' : label(o.source)}</b>
              {o.outcome && <span className="outcome">{o.outcome}</span>}
              <code>{o.ref}</code>
            </div>
          </li>
        ))}
      </ol>
      {!timeline.items.length && <p>No records in the 31-day window.</p>}
      {timeline.next_cursor && (
        <button className="textButton" onClick={more} disabled={busy}>
          More events
        </button>
      )}
      <details>
        <summary>Saved claims and links</summary>
        <p>
          First signal · {date(item.first_at)}, {clock(item.first_at)} UTC
        </p>
        <p>
          <b>Changes in update {item.sequence}</b>
          <br />
          {item.changed_claims.map(label).join(' · ') || 'No claim changes'}
        </p>
        {Object.entries(s.claims).map(([k, v]) => (
          <p key={k}>
            <b>{label(k)}</b>
            <code>{v.join(' · ')}</code>
          </p>
        ))}
        {s.links.map((l, i) => (
          <p key={i}>
            {label(l.kind)} · {l.status} {l.reasons.join(', ')}
          </p>
        ))}
        {s.limits.map((l) => (
          <p key={l}>{l}</p>
        ))}
      </details>
      <div className="versions">
        <code>{s.reason}</code>
        <code>
          {s.rule_version} / {s.catalog_version}
        </code>
      </div>
    </div>
  );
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
  const filtered = queue.items.filter(
    (q) =>
      (!priority || q.priority === priority) &&
      [
        q.case_id,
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
                      {q.service} · {short(q.case_id)}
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
      <aside className="panel inspector" aria-label="Saved decision" ref={panel}>
        {current ? (
          <Detail
            key={current.case_id}
            item={current}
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

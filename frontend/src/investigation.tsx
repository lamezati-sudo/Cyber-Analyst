import { useState, useEffect, useRef } from 'react';
import { AccessError, read } from './api';
import { Journal, type Entry } from './case-journal';
import { stamp, type Search, type Catalog, type Run } from './explorer';

type Props = {
  run: Run;
  workspace: string;
  data: Catalog;
  zone: string;
  query: Search;
  caseId: string;
  pivot: (kind: string, term: string) => void;
  reopen: (id: string) => void;
  deny: (err: unknown) => void;
};
type RecordRow = {
  ref: string;
  at: string;
  received: string;
  feed: string;
  source: string;
  kind: string;
  digest: string;
  fields: Record<string, unknown>;
  original: Record<string, unknown>;
};
type Edge = {
  left: string;
  right: string;
  kind: string;
  method: string;
  confidence: string;
  start: string;
  end: string;
  refs: string[];
  conflicts: string[];
};
type Finding = {
  id: string;
  rule: string;
  severity: string;
  refs: string[];
  reason: string;
  details: Record<string, unknown>;
};
type InvestigationFile = {
  records: Record<string, RecordRow>;
  edges: Edge[];
  findings: Finding[];
  gaps: string[];
  account: string;
  analysis: string;
  version: string;
  assessment: string;
  history: Entry[];
  impact: {
    requests: number | null;
    distinct_keys: number | null;
    denied: number | null;
    unknown: number | null;
    coverage: string;
  };
};
const pivots: Record<string, string> = {
  alias: 'account',
  user: 'account',
  credential: 'account',
  session: 'account',
  principal: 'account',
  role: 'account',
  endpoint: 'device',
  device: 'device',
  bucket: 'resource',
  path: 'resource',
  resource: 'resource',
  src: 'ip',
  dst: 'ip',
  ip: 'ip',
};
const pages = ['Overview', 'Timeline', 'Entities', 'Graph', 'Health', 'Case'];
const label = (row: RecordRow) =>
  String(
    row.fields.path ??
      row.fields.image ??
      row.fields.query ??
      row.fields.action ??
      row.fields.alias ??
      row.fields.endpoint ??
      row.fields.dst ??
      row.kind,
  );
function category(r: RecordRow) {
  return ['trust', 'bucket'].includes(r.kind)
    ? 'Permission evidence'
    : r.kind === 'ticket'
      ? 'Approval'
      : 'Observation';
}
const unique = (a: string[]) => [...new Set(a)].sort();

export function Investigation(props: Props) {
  const { workspace, deny, run, caseId, zone, pivot, reopen, query, data } = props;
  const [doc, load] = useState<InvestigationFile>();
  const [error, fail] = useState(false);
  const [page, go] = useState(caseId ? 'Case' : 'Overview');
  const [ref, select] = useState(run.hits[0]);
  const [entity, focus] = useState('');
  const [node, follow] = useState('');
  const [edge, link] = useState<Edge>();
  const [finding, signal] = useState<Finding>();
  const [filter, change] = useState<Record<string, string>>({});
  const panel = useRef<HTMLElement>(null);
  useEffect(() => {
    const controller = new AbortController();
    read<InvestigationFile>('investigations/' + run.dataset, controller.signal, workspace)
      .then((d) => {
        if (!controller.signal.aborted) {
          if (d.analysis !== run.analysis || !d.records[run.hits[0]]) fail(true);
          else load(d);
        }
      })
      .catch((e) => {
        if (controller.signal.aborted) return;
        if (e instanceof AccessError) deny(e);
        else fail(true);
      });
    return () => controller.abort();
  }, [workspace, deny, run]);
  if (error)
    return <p role="alert">The selected evidence is unavailable. Return to results to retry.</p>;
  if (!doc) return <p role="status">Opening evidence…</p>;
  const history = doc.history.filter((x) => x.case_id === caseId);
  const current = history.at(-1);
  const all = Object.values(doc.records).sort(
    (a, b) => Date.parse(a.at) - Date.parse(b.at) || a.ref.localeCompare(b.ref),
  );
  const rows = all.filter(
    (x) => Date.parse(x.at) >= Date.parse(query.start) && Date.parse(x.at) < Date.parse(query.end),
  );
  const edges = doc.edges.filter(
    (x) =>
      Date.parse(x.start) < Date.parse(query.end) && Date.parse(x.end) >= Date.parse(query.start),
  );
  const matches = doc.findings.filter((f) => f.refs.some((id) => rows.some((x) => x.ref === id)));
  const item = doc.records[ref];
  function show(id: string, relation?: Edge, alert?: Finding) {
    link(relation);
    signal(alert);
    select(id);
    panel.current?.focus();
  }
  const related = (r: RecordRow) => edges.filter((x) => x.refs.includes(r.ref));
  const severity = (r: RecordRow) =>
    unique(matches.filter((f) => f.refs.includes(r.ref)).map((f) => f.severity));
  const confidence = (r: RecordRow) => unique(['observed', ...related(r).map((x) => x.confidence)]);
  const names = (r: RecordRow) =>
    unique(
      Object.entries(r.fields)
        .filter(([k, v]) => pivots[k] && typeof v === 'string')
        .map(([, v]) => String(v)),
    );
  const types: Record<string, (r: RecordRow) => string[]> = {
    Source: (r) => [r.feed],
    Type: (r) => [r.kind],
    Entity: names,
    Severity: severity,
    Confidence: confidence,
    Scope: (r) => [run.hits.includes(r.ref) ? 'Search matches' : 'Context'],
  };
  const filtered = rows.filter((r) =>
    Object.entries(types).every(([k, values]) => !filter[k] || values(r).includes(filter[k])),
  );
  const entities = unique(rows.flatMap(names));
  const active =
    entity ||
    entities.find((x) => x.toLowerCase() === query.term.toLowerCase()) ||
    entities.find((x) => names(item).includes(x)) ||
    entities[0];
  const observations = rows.filter((x) => names(x).includes(active));
  const refs = observations.map((x) => x.ref);
  function line(r: RecordRow) {
    return (
      <button className="xrow" key={r.ref} aria-pressed={r.ref === ref} onClick={() => show(r.ref)}>
        <span>
          <small>
            {stamp(r.at, zone)} · {r.feed} · {r.kind} · {category(r)}
          </small>
          <b>{label(r)}</b> {String(r.fields.outcome ?? '')}
          <small>
            {r.ref}
            {run.hits.includes(r.ref) ? ' · match' : ''} {severity(r).join(' · ')}
          </small>
        </span>
        <span>Inspect →</span>
      </button>
    );
  }
  function graph(list: Edge[]) {
    return list.map((e, i) => (
      <button
        key={i}
        className="xedge"
        aria-pressed={edge === e}
        onClick={() => show(e.refs[0], e)}
      >
        <strong>{e.left}</strong>
        <span>
          {e.kind}
          <small>
            {e.confidence} · {e.refs.length} records
          </small>
        </span>
        <strong>{e.right}</strong>
      </button>
    ));
  }
  function alerts(list: Finding[]) {
    return list.map((f) => (
      <button className="xrow" key={f.id} onClick={() => show(f.refs[0], undefined, f)}>
        <span>
          <b>
            {f.rule} · {f.severity}
          </b>{' '}
          {f.reason}
          <small>
            {String(f.details.review ?? 'Derived finding')} · {f.refs.length} supporting records
          </small>
        </span>
        <span>Inspect →</span>
      </button>
    ));
  }
  return (
    <>
      <section className="panel xsummary">
        <div className="spread">
          <div>
            <div className="eyebrow">
              {run.label} · {doc.version}
            </div>
            <h2>{current?.title ?? 'Evidence review'}</h2>
            {current && (
              <p>
                {current.status} · {current.severity} · {current.owner_name} · {current.team}
              </p>
            )}
          </div>
          <button className="xprimary" onClick={() => go('Case')}>
            {current ? 'Review case' : 'Start case'}
          </button>
        </div>
        <div className="xtabs">
          {pages.map((p) => (
            <button key={p} aria-pressed={p === page} onClick={() => go(p)}>
              {p}
            </button>
          ))}
        </div>
      </section>
      <div className="xgrid">
        <section className="panel xpanel">
          {page === 'Overview' && (
            <>
              <h2>Findings · {matches.length}</h2>
              <p>
                {rows.length} events in the selected window. Totals below cover the saved analysis
                at {stamp(run.cutoff, zone)}.
              </p>
              <div className="xstats">
                {Object.entries({
                  'At issuance': doc.account,
                  Requests: doc.impact.requests,
                  'Distinct keys': doc.impact.distinct_keys,
                  Denied: doc.impact.denied,
                  Unknown: doc.impact.unknown,
                }).map(([k, v]) => (
                  <div key={k}>
                    <small>{k}</small>
                    <b>{v ?? 'Unobserved'}</b>
                  </div>
                ))}
              </div>
              {alerts(matches)}
              <h3>Limits and unresolved questions</h3>
              <p>{doc.assessment}</p>
              {doc.gaps.map((x) => (
                <p key={x}>{x}</p>
              ))}
              <h3>Linked cases</h3>
              {data.cases
                .filter((c) => c.dataset === run.dataset)
                .map((c) => (
                  <button key={c.case_id} className="xrow" onClick={() => reopen(c.case_id)}>
                    {c.title} · {c.owner_name} · {c.status}
                  </button>
                ))}
            </>
          )}
          {page === 'Timeline' && (
            <>
              <h2>Event timeline · {filtered.length}</h2>
              <p>
                Chronological observations · severity and confidence reflect associated findings and
                links.
              </p>
              <div className="xcols">
                {Object.entries(types).map(([k, values]) => (
                  <label key={k}>
                    {k}
                    <select
                      value={filter[k] ?? ''}
                      onChange={(e) => change({ ...filter, [k]: e.target.value })}
                    >
                      <option value="">All</option>
                      {unique(rows.flatMap(values)).map((x) => (
                        <option key={x}>{x}</option>
                      ))}
                    </select>
                  </label>
                ))}
              </div>
              {filtered.map(line)}
            </>
          )}
          {page === 'Graph' && (
            <>
              <h2>Relationship graph · {edges.length}</h2>
              <p>
                Select a connection to see its method, validity and conflicts. A shared node alone
                cannot establish causation.
              </p>
              <label>
                Connected to
                <select value={node} onChange={(e) => follow(e.target.value)}>
                  <option value="">All nodes</option>
                  {unique(edges.flatMap((e) => [e.left, e.right])).map((v) => (
                    <option key={v}>{v}</option>
                  ))}
                </select>
              </label>
              {graph(edges.filter((e) => !node || e.left === node || e.right === node))}
            </>
          )}
          {page === 'Entities' && (
            <>
              <label>
                Entity detail
                <select value={active} onChange={(e) => focus(e.target.value)}>
                  {entities.map((x) => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
              </label>
              <p>
                {observations.length} events · {unique(observations.map((x) => x.feed)).join(', ')}
              </p>
              <div className="xtags">
                {unique(observations.flatMap(names))
                  .filter((x) => x !== active)
                  .map((x) => (
                    <button key={x} onClick={() => focus(x)}>
                      {x}
                    </button>
                  ))}
              </div>
              <h3>Relationships and related findings</h3>
              {graph(
                edges.filter(
                  (e) =>
                    e.left === active || e.right === active || e.refs.some((r) => refs.includes(r)),
                ),
              )}
              {alerts(matches.filter((f) => f.refs.some((x) => refs.includes(x))))}
              <h3>Cases citing these events</h3>
              {data.cases
                .filter(
                  (c) =>
                    c.dataset === run.dataset &&
                    doc.history.some(
                      (v) => v.case_id === c.case_id && v.citations.some((x) => refs.includes(x)),
                    ),
                )
                .map((c) => (
                  <button className="xrow" key={c.case_id} onClick={() => reopen(c.case_id)}>
                    {c.title} · {c.status}
                  </button>
                ))}
              {doc.gaps.map((x) => (
                <p key={x}>{x}</p>
              ))}
              {observations.map(line)}
            </>
          )}
          {page === 'Health' && (
            <>
              <h2>Integration health</h2>
              <p>
                Bounded synthetic imports · counts in the selected window. No live polling. Object
                coverage {doc.impact.coverage}.
              </p>
              {unique([
                ...all.map((x) => x.feed),
                'sysmon',
                'conn',
                'dns',
                'cloud',
                'signins',
                'selector',
              ]).map((feed) => {
                const group = rows.filter((x) => x.feed === feed);
                const last = all
                  .filter((x) => x.feed === feed)
                  .map((x) => x.received)
                  .sort()
                  .at(-1);
                const volume = group.reduce<Record<string, number>>((a, r) => {
                  const k = stamp(r.at, zone).slice(0, -3);
                  a[k] = (a[k] ?? 0) + 1;
                  return a;
                }, {});
                return (
                  <div className="xentry" key={feed}>
                    <b>
                      {feed} · {last ? 'Imported' : 'Missing'}
                    </b>
                    <p>
                      {group.length} received ·{' '}
                      {last
                        ? 'Validated · last receipt ' + stamp(last, zone)
                        : 'No successful delivery. Verify export scope and read permissions.'}
                    </p>
                    <small>
                      {Object.entries(volume)
                        .map(([t, n]) => t + ' × ' + n)
                        .join(' · ')}
                    </small>
                  </div>
                );
              })}
              <h3>Configuration checks</h3>
              <p>
                Check read access, selector intervals, Sysmon network logging and the internal
                sensor position. Failed bundles roll back. Only successful snapshots are shown.
              </p>
              {doc.gaps.map((x) => (
                <p key={x}>{x}</p>
              ))}
            </>
          )}
          <div hidden={page !== 'Case'}>
            <Journal {...props} history={history} refs={all.map((r) => r.ref)} show={show} />
          </div>
        </section>
        <aside
          className="panel xpanel xevidence"
          aria-label="Evidence panel"
          tabIndex={-1}
          ref={panel}
        >
          {edge && (
            <>
              <h2>
                {edge.kind} · {edge.confidence}
              </h2>
              <p>
                {edge.left} → {edge.right}
              </p>
              <p>{edge.method}</p>
              <p>
                Validity · {stamp(edge.start, zone)} – {stamp(edge.end, zone)}
              </p>
              <p>Conflicts · {edge.conflicts.join(', ') || 'None recorded'}</p>
            </>
          )}
          {edge && page === 'Graph' && (
            <div className="xtags">
              {[edge.left, edge.right].map((n) => (
                <button key={n} onClick={() => follow(n)}>
                  Follow {n}
                </button>
              ))}
            </div>
          )}
          {finding && (
            <>
              <h2>
                {finding.rule} · {finding.severity}
              </h2>
              <p>{finding.reason}</p>
              <pre>{JSON.stringify(finding.details, null, 2)}</pre>
            </>
          )}
          {(edge || finding) && (
            <>
              <h3>Supporting records</h3>
              <div className="xtags">
                {(edge ?? finding)?.refs.map((x) => (
                  <button key={x} aria-pressed={x === ref} onClick={() => show(x, edge, finding)}>
                    {x}
                  </button>
                ))}
              </div>
            </>
          )}
          <h3>Evidence · {item.ref}</h3>
          <p>
            {category(item)} · {item.feed} · {item.kind}
          </p>
          <p>
            Event {stamp(item.at, zone)} · Received {stamp(item.received, zone)}
          </p>
          {!rows.includes(item) && <p>Supporting context outside the selected time window.</p>}
          <h3>Normalized fields</h3>
          <dl>
            {Object.entries(item.fields).map(([k, v]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd>
                  {pivots[k] && typeof v === 'string' ? (
                    <button
                      className="textButton"
                      title="Search workspace with the same time range"
                      onClick={() => pivot(pivots[k], v)}
                    >
                      {v} ↗
                    </button>
                  ) : typeof v === 'object' ? (
                    JSON.stringify(v)
                  ) : (
                    String(v)
                  )}
                </dd>
              </div>
            ))}
          </dl>
          <details>
            <summary>Source excerpt · redacted</summary>
            <pre>{JSON.stringify(item.original, null, 2)}</pre>
            <p>Source SHA-256</p>
            <code>{item.digest}</code>
          </details>
        </aside>
      </div>
    </>
  );
}

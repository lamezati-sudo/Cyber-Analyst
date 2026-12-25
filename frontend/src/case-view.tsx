import {
  useEffect,
  useRef,
  useState,
  useMemo,
  createContext,
  useContext,
  type ReactNode,
} from 'react';
import {
  AccessError,
  decision,
  detailRecord,
  type Review,
  type Evidence,
  type Link,
  type Revisions,
  type Observation,
} from './api';
import { Icon, Priority, clock, date, short, failure, label, type Context } from './display';
import { Handoff } from './handoff';
import { followUps } from './follow-up';

type Props = Context & { item: Review; bundle: string };
type Data = Awaited<ReturnType<typeof decision>>;
const stamp = (time: string) => date(time) + ' · ' + clock(time);
const sourceName = (source: string) => (source === 'application' ? 'Application' : label(source));
const sources = [
  'waf',
  'gateway',
  'application',
  'cloudtrail',
  'deployment',
  'inventory',
  'source_alert',
  's3_management',
];

function Load<T>({
  load,
  deny,
  children,
}: {
  load: (signal: AbortSignal) => Promise<T>;
  deny: Context['deny'];
  children: (value: T) => ReactNode;
}) {
  const [value, set] = useState<T>();
  const [error, fail] = useState('');
  const [attempt, retry] = useState(0);
  useEffect(() => {
    const abort = new AbortController();
    load(abort.signal)
      .then((result) => {
        if (!abort.signal.aborted) set(result);
      })
      .catch((e) => {
        if (abort.signal.aborted) return;
        if (e instanceof AccessError) deny(e);
        else fail(failure(e));
      });
    return () => abort.abort();
  }, [load, deny, attempt]);
  if (error)
    return (
      <div className="empty" role="alert">
        {error}.{' '}
        <button
          className="textButton"
          onClick={() => {
            fail('');
            retry(attempt + 1);
          }}
        >
          Retry
        </button>
      </div>
    );
  return value ? (
    children(value)
  ) : (
    <p className="empty" role="status">
      Loading saved records…
    </p>
  );
}

const Records = createContext<{
  rows: Map<string, Observation>;
  open: (r: Observation) => void;
} | null>(null);
function References({ refs }: { refs: string[] }) {
  const records = useContext(Records)!;
  return (
    <div className="refs">
      {[...new Set(refs)].map((ref) => {
        const row = records.rows.get(ref);
        return row ? (
          <button
            key={ref}
            aria-haspopup="dialog"
            className="ref"
            onClick={() => records.open(row)}
          >
            {ref}
          </button>
        ) : (
          <span key={ref}>Record unavailable</span>
        );
      })}
    </div>
  );
}

function FollowUpChecklist({ snapshot }: { snapshot: Data['snapshot'] }) {
  const { reads, attempts } = followUps(snapshot);
  if (!reads.length && !attempts.length) return null;
  return (
    <section className="followUp" aria-label="Open questions">
      <h4>Open questions</h4>
      <p>Check each question as you review it. Marks reset when you leave this view.</p>
      {reads.map((ref) => (
        <div key={ref}>
          <label>
            <input type="checkbox" /> Which SDK attempt explains this successful read?
          </label>
          <p>Find the application record with the same request ID as this CloudTrail event.</p>
          <References refs={[ref]} />
        </div>
      ))}
      {attempts.map((ref) => (
        <div key={ref}>
          <label>
            <input type="checkbox" /> What happened to this SDK attempt?
          </label>
          <p>Request the service audit event matching the application’s SDK request ID.</p>
          <References refs={[ref]} />
        </div>
      ))}
      <p>Save a separate cited note for each open question. Review marks stay out of exports.</p>
    </section>
  );
}

function Relation({ link: l, details = false }: { link: Link; details?: boolean }) {
  return (
    <div className="relation">
      <b>
        {label(l.kind)} · {label(l.status)}
      </b>
      <small>Link confidence · {label(l.confidence)}</small>
      <p>Matched fields · {l.matched.join(', ') || 'None'}</p>
      {l.reasons.length > 0 && <p className="why">{l.reasons.map(label).join(' · ')}</p>}
      {details && l.reasons.length > 0 && <code>{l.reasons.join(', ')}</code>}
      {details ? (
        <small>
          {stamp(l.valid_from)} – {stamp(l.valid_to)} UTC · {l.rule_version}
        </small>
      ) : (
        <References refs={l.evidence} />
      )}
    </div>
  );
}

function Fields({ values }: { values: Evidence['fields'] }) {
  return (
    <dl>
      {Object.entries(values).map(([k, v]) => (
        <div key={k}>
          <dt>{k.replaceAll('_', ' ')}</dt>
          <dd>{(Array.isArray(v) ? v.join(', ') : v) ?? 'Unavailable'}</dd>
        </div>
      ))}
    </dl>
  );
}

function Drawer({
  row,
  item,
  workspace,
  deny,
  close,
}: Props & { row: Observation; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const el = dialog.current!;
    el.showModal();
    return () => el.close();
  }, []);
  const load = useMemo(
    () => (s: AbortSignal) =>
      detailRecord<Evidence>(item, 'evidence', row.raw_reference, s, workspace),
    [item, row, workspace],
  );
  return (
    <dialog ref={dialog} aria-labelledby="record-title" onClose={close} className="drawer">
      <div className="drawerTop">
        <h2 id="record-title">{sourceName(row.source)} evidence</h2>
        <button className="action" onClick={() => dialog.current?.close()}>
          Close
        </button>
      </div>
      <code>{row.ref}</code>
      <Load load={load} deny={deny}>
        {(r) => (
          <>
            <h3>Normalized event</h3>
            <Fields
              values={{
                category: r.category,
                action: r.action,
                outcome: r.outcome,
                event_utc: r.event_time,
                received_utc: r.available_at,
              }}
            />
            {[...row.warnings, ...row.rule_actions].map((text, i) => (
              <p key={i}>{text}</p>
            ))}
            <h3>Redacted source fields</h3>
            <p className="muted">
              Only approved fields are shown. Identity and object keys are withheld.
            </p>
            <Fields
              values={{
                original_time: r.original_time,
                original_availability: r.original_availability,
                ...r.fields,
              }}
            />
            <h3>Derived links</h3>
            {!r.matches.length && <p>No matching candidates.</p>}
            {r.matches.map((l, i) => (
              <Relation key={i} link={l} details />
            ))}
            <h3>Provenance</h3>
            <Fields
              values={{
                producer: r.producer,
                event_id: r.source_event_id,
                raw_reference: r.raw_id,
                import_run: r.run_id,
                line: r.line,
                ingested: r.ingested_at,
                parser: r.parser_version,
                normalization: r.normalization_version,
                record_digest: r.digest,
                manifest_digest: r.manifest_digest,
                analysis: item.analysis_id,
              }}
            />
          </>
        )}
      </Load>
    </dialog>
  );
}

function Timeline({ events }: { events: Observation[] }) {
  const [order, sort] = useState<'time' | 'available_at'>('time');
  const [source, filter] = useState('');
  const [limit, show] = useState(10);
  // Use the entire pinned decision, including observations outside the default API window.
  const rows = events
    .filter((r) => !source || r.source === source)
    .sort((a, b) => Date.parse(a[order]) - Date.parse(b[order]) || (a.ref < b.ref ? -1 : 1));
  return (
    <>
      <h3 className="subhead">
        Reported events{' '}
        <span className="count">
          {rows.length} / {events.length}
        </span>
      </h3>
      <div className="filters">
        <select
          aria-label="Timeline order"
          value={order}
          onChange={(e) => {
            sort(e.target.value === 'time' ? 'time' : 'available_at');
            show(10);
          }}
        >
          <option value="time">Event time · UTC</option>
          <option value="available_at">Receipt time · UTC</option>
        </select>
        <select
          aria-label="Event source"
          value={source}
          onChange={(e) => {
            filter(e.target.value);
            show(10);
          }}
        >
          <option value="">All sources</option>
          {sources.map((s) => (
            <option key={s} value={s}>
              {sourceName(s)} ({events.filter((r) => r.source === s).length})
            </option>
          ))}
        </select>
      </div>
      <ol className="timeline">
        {rows.slice(0, limit).map((o) => (
          <li key={o.ref}>
            <time dateTime={o[order]}>
              {clock(o[order])}
              <small>{date(o[order]).slice(0, 6)}</small>
            </time>
            <i />
            <div>
              <b>{sourceName(o.source)}</b>
              {o.outcome && <span className="outcome">{o.outcome}</span>}
              <small>
                {order === 'time' ? 'Received ' : 'Occurred '}
                {stamp(order === 'time' ? o.available_at : o.time)} UTC
              </small>
              <References refs={[o.ref]} />
            </div>
          </li>
        ))}
      </ol>
      {!rows.length && (
        <p role="status">
          No records for this selection. Activity remains unknown.{' '}
          {source && (
            <button className="textButton" onClick={() => filter('')}>
              Show all sources
            </button>
          )}
        </p>
      )}
      {rows.length > limit && (
        <button className="textButton" onClick={() => show(limit + 10)}>
          More events
        </button>
      )}
    </>
  );
}

function Comparison({ id, item, workspace, deny }: Props & { id: string }) {
  const load = useMemo(
    () => (s: AbortSignal) => detailRecord<Revisions>(item, 'claims', id, s, workspace),
    [id, item, workspace],
  );
  return (
    <section className="comparison" id="claim-revisions" tabIndex={-1}>
      <h3 className="subhead">Claim revisions</h3>
      <Load load={load} deny={deny}>
        {(r) =>
          r.changes.map(({ state, as_of, sequence, added, removed, unchanged }, index) => (
            <div className="revision" key={sequence}>
              <small>
                {stamp(as_of)} UTC · Revision {sequence}
              </small>
              <b>
                {label(state.kind)} · {label(state.status)}
              </b>
              <p>{label(state.reason)}</p>
              {index > 0 && removed.length > 0 && <p>Removed · {removed.map(label).join(', ')}</p>}
              {index > 0 && added.length > 0 && <p>Added · {added.map(label).join(', ')}</p>}
              {index > 0 && unchanged.length > 0 && (
                <p>Unchanged · {unchanged.map(label).join(', ')}</p>
              )}
              {state.conflicts.length > 0 && <strong>Conflicting records</strong>}
              <References refs={state.conflicts.length ? state.conflicts : state.evidence} />
            </div>
          ))
        }
      </Load>
    </section>
  );
}

function Saved({ data, choose, ...props }: Props & { data: Data; choose: (id: string) => void }) {
  const { snapshot: s, history: h } = data;
  const { item, bundle } = props;
  const [row, open] = useState<Observation>();
  const latest = h.items[0]?.analysis_id;
  const revised = Object.entries(h.claims).filter(([, claim]) => claim.sequence > 1);
  const [revision, pick] = useState(
    revised.find(([, c]) => c.state.kind === 'web_read_linked')?.[0] || revised[0]?.[0],
  );
  return (
    <Records.Provider value={{ rows: new Map(s.evidence.map((r) => [r.ref, r])), open }}>
      <div className="detail" data-case={item.case_id} data-analysis={s.analysis_id}>
        <div className="detailTop">
          <code title={item.case_id}>
            CASE / {short(item.case_id)} · {bundle}
          </code>
          <span className="ranking">
            Queue priority <Priority value={item.priority} />
          </span>
        </div>
        <h2>
          {label(item.first_signal)} <span>·</span> {item.service}
        </h2>
        <p className="muted asof">
          <Icon name="time" />
          First signal · {stamp(item.first_at)} UTC
        </p>
        <div className="filters">
          <label>
            Saved cutoff · UTC
            <select value={s.analysis_id} onChange={(e) => choose(e.target.value)}>
              {h.items.map((o) => (
                <option key={o.analysis_id} value={o.analysis_id}>
                  {stamp(o.as_of)} · {short(o.analysis_id)}
                </option>
              ))}
            </select>
          </label>
          <button
            className="textButton"
            disabled={latest === s.analysis_id}
            onClick={() => choose(latest)}
          >
            Reset to latest
          </button>
        </div>
        <div className="decision">
          <h3>{s.decision}</h3>
          <b>{label(s.reason)}</b>
          <p>{s.explanation}</p>
          <strong>Unresolved impact</strong>
          <p>{s.limits[1]}</p>
          <strong>Next evidence</strong>
          <p>{s.next_record}</p>
          <FollowUpChecklist snapshot={s} />
          <a className="jump" href="#case-handoff">
            Notes and exports ↓
          </a>
          {revision && (
            <a className="jump" href="#claim-revisions">
              Compare claim revisions ↓
            </a>
          )}
        </div>
        {s.coverage
          .filter((c) => c.status !== 'covered')
          .map((c, i) => (
            <p className="attention" key={i}>
              <Icon name="warning" />
              {c.action} coverage for {c.resource} is {c.status}. Verify selector history.
            </p>
          ))}
        {!s.coverage.length && <p className="muted coverageLimit">{s.limits[0]}</p>}
        <Timeline events={s.evidence} />
        <h3 className="subhead">
          Derived links <span className="count">{s.links.length}</span>
        </h3>
        {!s.links.length && <p>No link candidates at this cutoff.</p>}
        {s.links.map((l, i) => (
          <Relation key={i} link={l} />
        ))}
        {revised.length > 1 && (
          <select
            aria-label="Compare claim"
            value={revision}
            onChange={(e) => pick(e.target.value)}
          >
            {revised.map(([id, c]) => (
              <option key={id} value={id}>
                {label(c.state.kind)} · {short(id)}
              </option>
            ))}
          </select>
        )}
        {revision && <Comparison key={revision} id={revision} {...props} />}
        <details>
          <summary>Saved claims and limits</summary>
          {Object.entries(s.claims).map(([k, refs]) => (
            <div className="claim" key={k}>
              <b>{label(k)}</b>
              <References refs={refs} />
            </div>
          ))}
          {s.limits.map((l) => (
            <p key={l}>{l}</p>
          ))}
        </details>
        <Handoff
          {...props}
          evidence={s.evidence}
          cutoffs={h.items}
          legacy={h.own_notes}
          cite={(refs) => <References refs={refs} />}
        />
        <div className="versions">
          <code>{s.reason}</code>
          <code>
            {s.rule_version} / {s.catalog_version}
          </code>
        </div>
        {row && <Drawer {...props} row={row} close={() => open(undefined)} />}
      </div>
    </Records.Provider>
  );
}

export function Detail(props: Props) {
  const [id, set] = useState(props.item.analysis_id);
  const item = useMemo(() => ({ ...props.item, analysis_id: id }), [props.item, id]);
  const load = useMemo(
    () => (s: AbortSignal) => decision(item, s, props.workspace),
    [item, props.workspace],
  );
  const top = useRef<HTMLDivElement>(null);
  return (
    <div ref={top} tabIndex={-1}>
      <Load key={id} load={load} deny={props.deny}>
        {(data) => (
          <Saved
            {...props}
            item={item}
            data={data}
            choose={(next) => {
              set(next);
              top.current?.focus();
            }}
          />
        )}
      </Load>
    </div>
  );
}

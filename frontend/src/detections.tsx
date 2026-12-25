import { useEffect, useState } from 'react';
import { AccessError, read, type Dataset } from './api';
import './detections.css';

type RecordRow = { ref: string; source: string; kind: string; at: string; received: string; outcome?: string };
type Result = { count: number; evidence: RecordRow[] };
type Finding = { id: string; rule: string; severity: string; reason: string; refs: string[];
  details: { review?: string; tickets?: string[] } };
type Report = Result & {
  version: string;
  cutoff: string;
  account: string;
  impact: { requests: number | null; successes: number | null; distinct_keys: number | null; denied: number | null;
    unknown: number | null; partial: unknown[] };
  findings: Finding[];
  gaps: string[];
  assessment: string;
};

export function Detections({ dataset, workspace, deny }: {
  dataset: Dataset; workspace: string; deny: (error: unknown) => void;
}) {
  const [opened, open] = useState(false);
  const [data, setData] = useState<Report>();
  const [query, setQuery] = useState('');
  const [selected, select] = useState('');
  const [found, setFound] = useState<Result>();
  const [error, fail] = useState(false);
  const path = 'detections/' + encodeURIComponent(dataset.id);
  useEffect(() => {
    if (!opened) return;
    const control = new AbortController();
    const filter = selected ? '?ref=' + encodeURIComponent(selected) :
      query ? '?q=' + encodeURIComponent(query) : '';
    const timer = setTimeout(() => {
      read<Report>(path + filter, control.signal, workspace).then((result) => {
        if (control.signal.aborted) return;
        if (!filter) setData(result);
        setFound(result);
        fail(false);
      }).catch((err) => {
        if (control.signal.aborted) return;
        if (err instanceof AccessError) deny(err);
        else fail(true);
      });
    }, query && !selected ? 180 : 0);
    return () => { control.abort(); clearTimeout(timer); };
  }, [path, workspace, opened, query, selected, deny]);

  function focus(ref: string) {
    if (ref === selected) return;
    setFound(undefined);
    select(ref);
  }

  async function download() {
    try {
      const fresh = await read<Report>(path, undefined, workspace);
      const url = URL.createObjectURL(new Blob([JSON.stringify(fresh, null, 2)], { type: 'application/json' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = 'detection-review.json';
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      if (err instanceof AccessError) deny(err);
      else fail(true);
    }
  }

  return (
    <section className="detections" aria-label={dataset.case_label}>
      <div className="spread">
        <div><b>{dataset.case_label}</b><p>{dataset.summary}</p></div>
        <button className="action" aria-expanded={opened} onClick={() => open(!opened)}>
          {opened ? 'Close review' : 'Review detections'}
        </button>
      </div>
      {opened && (error ? <p role="alert">Review unavailable. Close and reopen to retry.</p> :
        !data ? <p role="status">Loading saved review…</p> :
        <div className="run">
          <div className="spread">
            <h2>Account at issuance · {data.account}</h2>
            <button className="textButton" onClick={download}>Download review JSON</button>
          </div>
          <p>{data.version} · {data.cutoff}</p>
          <dl>{Object.entries({Requests: data.impact.requests, Successful: data.impact.successes, 'Distinct keys': data.impact.distinct_keys,
            Denied: data.impact.denied, Unknown: data.impact.unknown}).map(([label, value]) =>
            <div key={label}><dt>{label}</dt><dd>{value ?? 'Unobserved'}</dd></div>)}</dl>
          {data.impact.partial.length > 0 && <p>Partial responses observed · {data.impact.partial.length}</p>}
          <p>{data.assessment}</p>
          <h3>Findings · {data.findings.length}</h3>
          {data.findings.map((finding) => <div className="finding" key={finding.id}>
            <b>{finding.rule} · {finding.severity}</b> {finding.reason}
            {finding.details.review && <p>{finding.details.tickets?.join(', ')} {finding.details.review}</p>}
            <details><summary>Supporting records · {finding.refs.length}</summary>
              {finding.refs.map((ref) => <button className="textButton" key={ref} onClick={() => focus(ref)}>{ref}</button>)}
            </details>
          </div>)}
          {data.gaps.map((message) => <p key={message}>{message}</p>)}
          <h3>Evidence · {found?.count ?? '…'}</h3>
          <label>Search saved evidence
            <input type="search" maxLength={80} value={query} onChange={(e) => {
              setQuery(e.target.value); select(''); setFound(undefined);
            }} />
          </label>
          {selected && <button className="textButton" onClick={() => focus('')}>Back to results</button>}
          {found?.count === 0 && <p>No matching evidence.</p>}
          <div className="records">
            {found?.evidence.map((item) => <div key={item.ref}>
              <button disabled={selected===item.ref} className="textButton" onClick={() => focus(item.ref)}>{item.ref}</button>
              <span>{item.source} · {item.kind}{item.outcome && ' · ' + item.outcome}</span>
              <time>{item.at}</time>
              {selected && <p>Received {item.received}</p>}
            </div>)}
          </div>
        </div>)}
    </section>
  );
}

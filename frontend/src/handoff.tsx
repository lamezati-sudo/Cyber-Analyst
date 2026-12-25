import { useEffect, useState, useRef, type ReactNode } from 'react';
import { review, AccessError, type Observation, type Review } from './api';
import { short, label, clock, date, failure, type Context } from './display';

type Note = {
  id: string;
  previous: string | null;
  body: string;
  assessment: string;
  citations: string[];
  author: string;
  created_at: string;
  editable: boolean;
  superseded: boolean;
};
type Archive = { id: string; analysis_id: string; created_at: string; superseded: boolean };
type Notebook = { case_id: string; analysis_id: string; notes: Note[]; archives: Archive[] };
type Props = Context & {
  item: Review;
  evidence: Observation[];
  legacy: number;
  cutoffs: { analysis_id: string; as_of: string }[];
  cite: (refs: string[]) => ReactNode;
};
const stamp = (time: string) => date(time) + ' · ' + clock(time) + ' UTC';

export function Handoff({ item, evidence, cutoffs, cite, workspace, legacy, deny }: Props) {
  const base = 'cases/' + encodeURIComponent(item.case_id) + '/';
  const [data, setData] = useState<Notebook>();
  const [status, message] = useState('');
  const [error, fail] = useState('');
  const [busy, wait] = useState(false);
  const [editing, setEdit] = useState<Note>();
  const [body, write] = useState('');
  const [assessment, assess] = useState('follow_up');
  const [citations, select] = useState<string[]>([]);
  const controller = useRef<AbortController | null>(null);
  const field = useRef<HTMLInputElement>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const byId = new Map(evidence.map((row) => [row.raw_reference, row.ref]));
  function edit(n?: Note) {
    setEdit(n);
    write(n?.body ?? '');
    assess(n?.assessment ?? 'follow_up');
    select(n?.citations ?? []);
    if (n) field.current?.focus();
  }
  async function perform(action: 'load' | 'save' | 'json' | 'markdown', archive?: Archive) {
    if (busy) return;
    const abort = new AbortController();
    controller.current = abort;
    const signal = abort.signal;
    wait(true);
    message('');
    fail('');
    try {
      if (action !== 'load') {
        const save = action === 'save';
        const analysis_id = archive?.analysis_id ?? item.analysis_id;
        const response = await fetch('/api/v1/' + base + (save ? 'notes' : 'exports'), {
          method: 'POST',
          signal,
          cache: 'no-store',
          headers: { 'Content-Type': 'application/json', 'X-Workspace': workspace },
          body: JSON.stringify(
            save
              ? { analysis_id, body, assessment, citations, previous: editing?.id }
              : { analysis_id, format: action, report_id: archive?.id },
          ),
        });
        if ([401, 403].includes(response.status)) throw new AccessError();
        if (response.status === 409)
          throw new Error('This note has changed. Reload notes and review the latest version.');
        if (response.status === 422)
          throw new Error('Check the selected decision, plain text and citations.');
        if (!response.ok) throw new Error('Request failed. Reload notes to check its status.');
        if (signal.aborted) return;
        if (save) {
          const result = await response.json();
          if (result.case_id !== item.case_id || result.analysis_id !== item.analysis_id)
            throw new AccessError();
          if (signal.aborted) return;
          edit();
          message('Note saved.');
        } else {
          const id = response.headers.get('X-Report-ID');
          if (!id || !/^([0-9a-f-]{36})$/.test(id) || (archive && id !== archive.id))
            throw new Error('Report identity unavailable.');
          const blob = await response.blob();
          if (signal.aborted) return;
          const link = document.createElement('a');
          link.href = URL.createObjectURL(blob);
          link.download = 'handoff-' + id + (action === 'json' ? '.json' : '.md');
          link.click();
          setTimeout(() => URL.revokeObjectURL(link.href), 30000);
          message('Downloaded report ' + short(id) + '.');
        }
      }
      const result = await review<Notebook>(
        base + 'notes?analysis_id=' + encodeURIComponent(item.analysis_id),
        signal,
        workspace,
      );
      if (signal.aborted) return;
      if (result.case_id !== item.case_id || result.analysis_id !== item.analysis_id)
        throw new AccessError();
      setData(result);
    } catch (error) {
      if (!signal.aborted) {
        if (error instanceof AccessError) deny(error);
        else fail(failure(error));
      }
    } finally {
      if (!signal.aborted) wait(false);
    }
  }
  const formats = (archive?: Archive) => (
    <div className="buttons">
      {(['json', 'markdown'] as const).map((fmt) => (
        <button className="action" key={fmt} disabled={busy} onClick={() => perform(fmt, archive)}>
          {archive ? 'Download' : 'Export'} {fmt === 'json' ? 'JSON' : 'Markdown'}
        </button>
      ))}
    </div>
  );
  return (
    <section className="notebook" id="case-handoff" tabIndex={-1}>
      <h3>Analyst notes</h3>
      <p className="muted">
        Visible to workspace analysts for this cutoff. Notes do not change computed claims.
      </p>
      {legacy > 0 && <small>Private CLI notes · {legacy} (excluded)</small>}
      <button className="textButton" disabled={busy} onClick={() => perform('load')}>
        {data ? 'Reload notes' : 'Open notes and report history'}
      </button>
      {data?.notes.map((n) => (
        <div className="note" key={n.id}>
          <b>
            {label(n.assessment)} ·{' '}
            {n.superseded ? 'Superseded' : n.previous ? 'Edited' : 'Original'}
          </b>
          <small>
            {n.author} · {stamp(n.created_at)}
          </small>
          <p>{n.body}</p>
          {cite(n.citations.map((id) => byId.get(id) ?? ''))}
          {n.editable && (
            <button className="textButton" disabled={busy} onClick={() => edit(n)}>
              Edit note
            </button>
          )}
        </div>
      ))}
      {data && (
        <form
          className="entry"
          onSubmit={(e) => {
            e.preventDefault();
            void perform('save');
          }}
        >
          <label>
            Assessment
            <select value={assessment} disabled={busy} onChange={(e) => assess(e.target.value)}>
              <option value="follow_up">Follow up</option>
              <option value="escalate">Escalate</option>
              <option value="review_context">Review context</option>
            </select>
          </label>
          <label>
            Workspace note
            <input
              type="text"
              ref={field}
              value={body}
              disabled={busy}
              maxLength={2000}
              required
              placeholder="One line of plain text"
              onChange={(e) => write(e.target.value)}
            />
          </label>
          <fieldset disabled={busy}>
            <legend>Cite evidence · {citations.length} of 20 selected</legend>
            <div className="choices">
              {evidence.map((r) => (
                <label key={r.ref}>
                  <input
                    type="checkbox"
                    checked={citations.includes(r.raw_reference)}
                    disabled={citations.length >= 20 && !citations.includes(r.raw_reference)}
                    onChange={(e) =>
                      select(
                        e.target.checked
                          ? [...citations, r.raw_reference]
                          : citations.filter((id) => id !== r.raw_reference),
                      )
                    }
                  />
                  <span>
                    {r.source === 'application' ? 'Application' : label(r.source)} · {clock(r.time)}{' '}
                    UTC<code>{r.ref}</code>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>
          <small>Choose at least one record. Edits keep earlier versions.</small>
          <div className="buttons">
            <button className="action primary" disabled={busy || !body.trim() || !citations.length}>
              {editing ? 'Save revision' : 'Save note'}
            </button>
            {editing && (
              <button type="button" disabled={busy} onClick={() => edit()}>
                Cancel edit
              </button>
            )}
          </div>
        </form>
      )}
      {error && <p role="alert">{error}</p>}
      <p role="status">{busy ? 'Working…' : status}</p>
      <h3>Redacted handoff</h3>
      <p className="muted">
        Includes saved assessments and citations. Excludes note text, identities and object names.
        Both formats freeze together.
      </p>
      {formats()}
      {data && <h3>Report history</h3>}
      {data && !data.archives.length && <p>No reports yet.</p>}
      {data?.archives.map((a) => {
        const cutoff = cutoffs.find((c) => c.analysis_id === a.analysis_id);
        return (
          <div className="archive" key={a.id}>
            <b>
              {a.superseded ? 'Superseded' : 'Current'} · {short(a.id)}
            </b>
            <small>Cutoff · {cutoff ? stamp(cutoff.as_of) : short(a.analysis_id)}</small>
            <small>Saved · {stamp(a.created_at)}</small>
            {formats(a)}
          </div>
        );
      })}
    </section>
  );
}

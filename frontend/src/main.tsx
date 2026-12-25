import { useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { AccessError, loadWorkspace } from './api';
import { Investigations } from './workspace';
import { Icon } from './display';
import './style.css';
import { Explorer, initial } from './explorer';
import { Detections } from './detections';

type Lab = Awaited<ReturnType<typeof loadWorkspace>>;
type View = 'Queue' | 'Sources' | 'Datasets' | 'Explore';

function App() {
  const [lab, setLab] = useState<Lab>();
  const [view, setView] = useState<View>('Queue');
  const [range, remember] = useState(initial);
  const [epoch, setEpoch] = useState(0);
  const [error, setError] = useState('');
  const unavailable = useCallback((err: unknown) => {
    setLab(undefined);
    setError(
      err instanceof AccessError
        ? 'Access changed. Sign in again to open this workspace.'
        : 'Your session or workspace is unavailable.',
    );
  }, []);
  useEffect(() => {
    const control = new AbortController();
    loadWorkspace(control.signal)
      .then((data) => {
        if (control.signal.aborted) return;
        setLab(data);
        if (data.workspace.role === 'reader') setView('Datasets');
      })
      .catch((e) => {
        if (!control.signal.aborted) unavailable(e);
      });
    const channel = new BroadcastChannel('cyber-analyst-session');
    channel.onmessage = () => window.location.replace('/');
    const restore = (e: PageTransitionEvent) => {
      if (e.persisted) window.location.reload();
    };
    window.addEventListener('pageshow', restore);
    return () => {
      control.abort();
      channel.close();
      window.removeEventListener('pageshow', restore);
    };
  }, [unavailable]);

  async function signOut() {
    setLab(undefined);
    try {
      const reply = await fetch('/api/v1/session', { method: 'DELETE' });
      if (!reply.ok && reply.status !== 401) throw new Error();
      new BroadcastChannel('cyber-analyst-session').postMessage('signed-out');
      window.location.replace('/');
    } catch {
      setError('Sign-out could not be confirmed. Reconnect and try again.');
    }
  }

  const canReview = lab && lab.workspace.role !== 'reader';
  return (
    <>
      <header>
        <div className="bar">
          <div className="brand">
            <Icon name="shield" />
            Cyber Analyst
          </div>
          {lab && (
            <nav aria-label="Workspace">
              {(['Queue', 'Explore', 'Sources', 'Datasets'] as const).map(
                (tab) =>
                  (canReview || tab === 'Datasets') && (
                    <button
                      key={tab}
                      aria-current={view === tab ? 'page' : undefined}
                      onClick={() => setView(tab)}
                    >
                      <Icon name={tab} />
                      {tab}
                    </button>
                  ),
              )}
            </nav>
          )}
          <div className="account">
            {lab && (
              <>
                <span className="avatar">
                  {lab.member.display_name
                    .split(' ')
                    .map((s) => s[0])
                    .join('')}
                </span>
                <span className="person">
                  {lab.member.display_name}
                  <small>{lab.workspace.role}</small>
                </span>
              </>
            )}
            <button className="logout" title="Sign out" aria-label="Sign out" onClick={signOut}>
              <Icon name="logout" />
            </button>
          </div>
        </div>
      </header>
      <main>
        {error ? (
          <section className="panel empty" role="alert">
            {error}{' '}
            <button className="action" onClick={() => window.location.reload()}>
              Reload
            </button>
          </section>
        ) : lab ? (
          <>
            <div className="heading">
              <div>
                <div className="eyebrow">
                  <span>{lab.workspace.name}</span>
                  <i />
                  Synthetic lab
                </div>
                <h1>
                  {view === 'Queue'
                    ? 'Investigation queue'
                    : view === 'Sources'
                      ? 'Source coverage'
                      : view === 'Explore' ? 'Investigation workspace' : 'Assigned datasets'}
                </h1>
              </div>
              {canReview && view !== 'Datasets' && view !== 'Explore' && (
                <button className="action" onClick={() => setEpoch((n) => n + 1)}>
                  <Icon name="refresh" />
                  Refresh
                </button>
              )}
            </div>
            {view === 'Explore' && canReview ? (
              <Explorer window={range} remember={remember} workspace={lab.workspace.id} deny={unavailable} />
            ) : view === 'Datasets' ? (
              <section className="panel catalog">
                {lab.datasets.length === 0 && <p>No datasets assigned.</p>}
                {lab.datasets.map((d) => canReview && d.summary === 'Saved detection review' ? (
                  <Detections key={lab.workspace.id + d.id} dataset={d} workspace={lab.workspace.id} deny={unavailable} />
                ) : (
                  <article key={d.id}>
                    <Icon name="Datasets" />
                    <div>
                      <b>{d.case_label}</b>
                      <p>{d.summary}</p>
                    </div>
                    <code>{d.id}</code>
                  </article>
                ))}
              </section>
            ) : (
              canReview && view !== 'Explore' && (
                <Investigations
                  key={lab.workspace.id + epoch}
                  workspace={lab.workspace.id}
                  datasets={lab.datasets}
                  page={view}
                  navigate={setView}
                  deny={unavailable}
                />
              )
            )}
            <footer>Local exercise only. Live collection is disabled. {view === 'Explore' ? 'Search intervals use UTC.' : 'All times are UTC.'}</footer>
          </>
        ) : (
          <p role="status">Loading workspace…</p>
        )}
      </main>
    </>
  );
}

createRoot(document.getElementById('root')!).render(<App />);

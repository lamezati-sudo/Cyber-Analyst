import {useEffect, useState} from 'react';
import {createRoot} from 'react-dom/client';
import {loadWorkspace} from './api';
import './style.css';

type Lab = Awaited<ReturnType<typeof loadWorkspace>>;

function App() {
  const [lab, setLab] = useState<Lab>();
  const [error, setError] = useState('');
  useEffect(() => {
    loadWorkspace().then(setLab).catch(() => setError('Your session or workspace is unavailable.'));
  }, []);

  async function signOut() {
    setLab(undefined);
    try {
      const reply = await fetch('/api/v1/session', {method: 'DELETE'});
      if (reply.ok || reply.status === 401) window.location.replace('/');
      else throw new Error();
    } catch {
      setError('Sign-out could not be confirmed. Reconnect and try again.');
    }
  }

  return <>
    <header><div><strong>CYBER ANALYST</strong><span>Local lab</span>
      <button onClick={signOut}>Sign out</button></div></header>
    <main>
      {error ? <section role="alert">{error} <button onClick={() => window.location.reload()}>Reload</button></section>
        : lab ? <>
          <small>INVESTIGATION WORKSPACE</small>
          <h1>{lab.workspace.name}</h1>
          <p>{lab.member.display_name} · {lab.workspace.role}</p>
          <section>
            <h2>Assigned datasets</h2>
            {lab.datasets.length === 0 && <p>No datasets assigned.</p>}
            {lab.datasets.map(d => <article key={d.id}>
              <code>{d.case_label}</code><b>{d.summary}</b><span>Synthetic</span>
            </article>)}
          </section>
          <p>Local exercise only. Live collection is disabled.</p>
        </> : <p role="status">Loading workspace…</p>}
    </main>
  </>;
}

createRoot(document.getElementById('root')!).render(<App />);

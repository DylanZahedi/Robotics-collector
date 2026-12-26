import { useEffect, useMemo, useState } from 'react';
import { loadItems, label } from './data';

const FACETS = [['risks', 'Risk category'], ['platforms', 'Platform'], ['source', 'Source']];
const FLAGS = [['severe', 'Critical severity (CVSS 9+)'], ['exploited', 'Known exploited'], ['poc', 'Has public PoC'], ['kinetic', 'Possible physical impact']];
const EMPTY = { q: '', type: '', risks: '', platforms: '', source: '', severe: false, poc: false, kinetic: false, exploited: false };
const PAGE = 40;

function matches(item, f, skip) {
  if (f.q && !`${item.title} ${item.summary} ${item.id}`.toLowerCase().includes(f.q.toLowerCase())) return false;
  if (skip !== 'type' && f.type && item.type !== f.type) return false;
  for (const [key] of FACETS)
    if (skip !== key && f[key] && ![item[key]].flat().includes(f[key])) return false;
  return FLAGS.every(([key]) => key === skip || !f[key] || item[key]);
}

// Options always come from the data, so new backend values appear on their own.
function count(items, f, key) {
  const n = new Map();
  for (const item of items) {
    const ok = matches(item, f, key);
    for (const v of [item[key]].flat()) n.set(v, (n.get(v) ?? 0) + (ok ? 1 : 0));
  }
  return [...n].sort((a, b) => b[1] - a[1]);
}

export default function App() {
  const [state, setState] = useState({ items: [], status: 'loading', skipped: 0 });
  const [f, setF] = useState(EMPTY);
  const [sort, setSort] = useState('date');
  const [limit, setLimit] = useState(PAGE);

  useEffect(() => {
    loadItems()
      .then((r) => setState({ ...r, status: 'ready' }))
      .catch(() => setState({ items: [], status: 'error', skipped: 0 }));
  }, []);

  const set = (patch) => { setF((old) => ({ ...old, ...patch })); setLimit(PAGE); };
  const { items, status, skipped } = state;
  const shown = useMemo(
    () => items.filter((i) => matches(i, f)).sort((a, b) =>
      sort === 'score' ? b.score - a.score : b.date.localeCompare(a.date)),
    [items, f, sort]);
  const types = count(items, f, 'type');

  return (
    <div className="page">
      <header>
        <div className="wrap">
          <div>
            <h1>Robotics threat intelligence</h1>
            <p>Vulnerabilities, exploits and research on robots and physical AI.</p>
          </div>
          <input type="search" aria-label="Search records" placeholder="Search by CVE, vendor or keyword"
            value={f.q} onChange={(e) => set({ q: e.target.value })} />
        </div>
      </header>

      <div className="wrap">
      <section className="overview" aria-label="Priority filters">
        {FLAGS.filter(([key]) => items.some((i) => i[key])).map(([key, name]) => (
          <button key={key} aria-pressed={f[key]} onClick={() => set({ [key]: !f[key] })}>
            <b>{items.filter((i) => i[key] && matches(i, f, key)).length}</b>
            {name}
          </button>
        ))}
      </section>

      <nav aria-label="Record type">
        {[['', items.filter((i) => matches(i, f, 'type')).length], ...types].map(([v, n]) => (
          <button key={v} aria-pressed={f.type === v} onClick={() => set({ type: v })}>
            {v || 'All'} <span>{n}</span>
          </button>
        ))}
      </nav>

      <div className="layout">
        <aside>
          {FACETS.map(([key, name]) => (
            <label key={key}>{name}
              <select value={f[key]} onChange={(e) => set({ [key]: e.target.value })}>
                <option value="">All</option>
                {count(items, f, key).map(([v, n]) => <option key={v} value={v}>{label(v)} ({n})</option>)}
              </select>
            </label>
          ))}
          <button className="plain" onClick={() => set(EMPTY)}>Clear filters</button>
        </aside>

        <main>
          <div className="bar">
            <span role="status">{status === 'loading' ? 'Loading records…' : `${shown.length} of ${items.length} records`}</span>
            <select aria-label="Sort by" value={sort} onChange={(e) => setSort(e.target.value)}>
              <option value="date">Newest first</option>
              <option value="score">Highest evidence score</option>
            </select>
          </div>
          {status === 'error' && <p className="note">The data file could not be loaded. Reload the page to try again.</p>}
          {skipped > 0 && <p className="note">{skipped} unreadable records were skipped.</p>}
          {status === 'ready' && !shown.length && <p className="note">No records match. Clear a filter or change the search.</p>}

          {shown.slice(0, limit).map((i) => (
            <article key={i.id} className={i.exploited || i.severe ? 'critical' : i.cvss >= 7 || i.poc ? 'high' : ''}>
              <div className="meta">
                <span className="type">{i.type}</span>
                <span>{i.source}</span>
                <time>{i.date || 'No date'}</time>
                <span className="score">Evidence score <b>{i.score}</b></span>
              </div>
              <h2>{i.url ? <a href={i.url} target="_blank" rel="noreferrer">{i.title}</a> : i.title}</h2>
              {i.summary && <p>{i.summary}</p>}
              <ul>
                {i.cvss > 0 && <li className="sev">CVSS {i.cvss.toFixed(1)}</li>}
                {FLAGS.filter(([key]) => key !== 'severe' && i[key]).map(([key, name]) => <li key={key} className="sev">{name}</li>)}
                {[...i.risks, ...i.platforms]
                  .filter((v) => v !== 'general' && v !== 'UNMAPPED')
                  .map((v) => <li key={v}>{label(v)}</li>)}
              </ul>
            </article>
          ))}
          {shown.length > limit && <button className="more" onClick={() => setLimit(limit + PAGE)}>Show more records</button>}
        </main>
      </div>
      </div>
    </div>
  );
}

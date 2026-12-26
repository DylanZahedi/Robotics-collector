import { useEffect, useState } from 'react';

const files = import.meta.glob('../../data/alerts.json', { eager: true, query: '?url', import: 'default' });
const url = Object.values(files)[0];

export function useAlerts() {
  const [data, setData] = useState(null);
  useEffect(() => {
    if (url) fetch(url).then((r) => (r.ok ? r.json() : null)).then(setData).catch(() => {});
  }, []);
  return data;
}

const days = (date) => (Date.now() - Date.parse(date)) / 86400000;
export const urgent = (data) => data?.records.filter((r) => r.level === 'critical' && (r.exploited || days(r.published) <= 30)) ?? [];

function load() {
  try { return JSON.parse(localStorage.getItem('stack')) || []; } catch { return []; }
}

function Entry({ r, products }) {
  return (
    <li>
      <a href={r.url} target="_blank" rel="noreferrer">{r.id}: {r.title}</a>
      <p>{r.exploited ? 'ACTIVELY EXPLOITED · ' : ''}{r.level} · CVSS {r.score ?? 'not rated'} · {r.published}</p>
      {r.products.map((p) => <p key={p}>Exposed: {products[p]}</p>)}
      {r.versions.map((v, i) => <p key={i}>Affected: {v.affected}{v.fixed && ` · Fixed: ${v.fixed}`}</p>)}
    </li>
  );
}

export default function Alerts({ data }) {
  const [stack, setStack] = useState(load);
  if (!data) return null;
  const toggle = (name) => {
    const next = stack.includes(name) ? stack.filter((n) => n !== name) : [...stack, name];
    setStack(next);
    try { localStorage.setItem('stack', JSON.stringify(next)); } catch { /* private mode */ }
  };
  const critical = urgent(data);
  const mine = data.records.filter((r) => r.products.some((p) => stack.includes(p)));
  const stale = days(data.checked) > 0.5;
  return (
    <>
      {critical.length > 0 && (
        <section className="alarm" role="alert">
          <h2>⚠ Critical robotics vulnerability: act now ({critical.length})</h2>
          <ul>{critical.map((r) => <Entry key={r.id} r={r} products={data.products} />)}</ul>
          <p>Update to a fixed version. If you can’t, take the robot off untrusted networks and read the advisory.</p>
        </section>
      )}
      <section className="mystack">
        <h2>Is my robot at risk?</h2>
        {Object.keys(data.products).map((name) => (
          <button type="button" key={name} aria-pressed={stack.includes(name)} onClick={() => toggle(name)}>{name}</button>
        ))}
        {stack.length > 0 && (mine.length
          ? <ul>{mine.map((r) => <Entry key={r.id} r={r} products={data.products} />)}</ul>
          : <p>No matching record found. This does not mean you are safe.</p>)}
        <p>
          Checked {new Date(data.checked).toLocaleString()}. Compare your version yourself; NVD results cover the last 120 days.
          {(stale || data.errors.length > 0) && <strong> Data may be incomplete: {data.errors.join('; ') || 'not updated for 12 hours'}</strong>}
        </p>
      </section>
    </>
  );
}

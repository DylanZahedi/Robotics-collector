import { useEffect, useState } from 'react';

const files = import.meta.glob(['../../data/alerts.json', '../../data/ai_alerts.json'], { eager: true, query: '?url', import: 'default' });
const fetchJson = (name) => {
  const url = files[`../../data/${name}`];
  return url ? fetch(url).then((r) => (r.ok ? r.json() : null)).catch(() => null) : Promise.resolve(null);
};

// The red banner comes from the AI triage only. A fixed flaw moves to the older tab.
function merge(data, ai) {
  if (!data) return null;
  const records = new Map(data.records.map((r) => [r.id, { ...r, banner: false }]));
  const put = (r, flags) => {
    const old = records.get(r.id);
    records.set(r.id, { ...old, ...r, ...flags, products: old?.products ?? [], possible: old?.possible ?? [],
      versions: r.versions.length ? r.versions : old?.versions ?? [] });
  };
  Object.values(ai?.alerts ?? {}).forEach((r) => put(r, { banner: true, backlog: false }));
  Object.values(ai?.resolved ?? {}).forEach((r) => put(r, { banner: false, backlog: true }));
  return { ...data, records: [...records.values()] };
}

export function useAlerts() {
  const [data, setData] = useState(null);
  useEffect(() => {
    Promise.all([fetchJson('alerts.json'), fetchJson('ai_alerts.json')]).then(([rules, ai]) => setData(merge(rules, ai)));
  }, []);
  return data;
}

const days = (date) => (Date.now() - Date.parse(date)) / 86400000;
const order = { alert: 0, warn: 1, info: 2 };
export const urgent = (data) => data?.records.filter((r) => r.banner)
  .sort((a, b) => b.exploited - a.exploited || b.confirmed.length - a.confirmed.length) ?? [];

export const backlog = (data) => data?.records.filter((r) => r.backlog)
  .sort((a, b) => order[a.level] - order[b.level] || b.confirmed.length - a.confirmed.length
    || (b.score ?? 0) - (a.score ?? 0)) ?? [];

function load() {
  try { return JSON.parse(localStorage.getItem('stack')) || []; } catch { return []; }
}

function Entry({ r }) {
  return (
    <li>
      <a href={r.url} target="_blank" rel="noreferrer">{r.id}: {r.title}</a>
      <p>{r.evidence?.join(' · ') || 'No exploit evidence found'} · CVSS {r.score ?? 'not rated'} · Published {r.published || 'unknown'}</p>
      {!r.versions.some((v) => v.fixed) && <p><strong>No fixed version listed here.</strong> Check with the vendor.</p>}
      {r.why && <p>AI assessment: {r.why}</p>}
      {r.confirmed?.length > 0 && <p><strong>Confirmed robots:</strong> {r.confirmed.join(', ')}</p>}
      {r.possible?.map((x) => <p key={x.robot}><strong>Possibly:</strong> {x.robot}, {x.when} (<a href={x.source} target="_blank" rel="noreferrer">source</a>)</p>)}
      {r.condition && <p>Condition: {r.condition}</p>}
      {r.versions.map((v, i) => <p key={i}>Affected: {v.affected}{v.fixed && ` · Fixed: ${v.fixed}`}</p>)}
      {r.exploit && <p><a href={r.exploit} target="_blank" rel="noreferrer">Exploit evidence</a></p>}
    </li>
  );
}

export function Backlog({ data }) {
  const older = backlog(data);
  return (
    <section className="mystack backlog" aria-labelledby="backlog-heading">
      <h2 id="backlog-heading">Older, still exploitable</h2>
      <p>Not new, but a robot that was never updated is still exposed. Age does not mean a patch exists: check each entry.</p>
      {older.length ? <ul>{older.map((r) => <Entry key={r.id} r={r} />)}</ul> : <p>No records here.</p>}
    </section>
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
  const mine = data.records.filter((r) => r.products.some((p) => stack.includes(p)))
    .sort((a, b) => order[a.level] - order[b.level]);
  const stale = days(data.checked) > 0.5;
  return (
    <>
      {critical.length > 0 && (
        <section className="alarm" role="alert">
          <h2>⚠ Exploitable robotics vulnerability ({critical.length})</h2>
          <ul>{critical.map((r) => <Entry key={r.id} r={r} />)}</ul>
          <p>Read the conditions, update if a fix exists, and otherwise take the robot off untrusted networks.</p>
        </section>
      )}
      <section className="mystack">
        <h2>Is my robot at risk?</h2>
        {Object.keys(data.products).map((name) => (
          <button type="button" key={name} aria-pressed={stack.includes(name)} onClick={() => toggle(name)}>{name}</button>
        ))}
        {stack.length > 0 && (mine.length
          ? <ul>{mine.map((r) => <Entry key={r.id} r={r} />)}</ul>
          : <p>No matching record found. This does not mean you are safe.</p>)}
        <p>
          Checked {new Date(data.checked).toLocaleString()}. Compare your version yourself; NVD keyword searches cover the last 120 days, plus our collected database.
          {(stale || data.errors.length > 0) && <strong> Data may be incomplete: {data.errors.join('; ') || 'not updated for 12 hours'}</strong>}
        </p>
      </section>
    </>
  );
}

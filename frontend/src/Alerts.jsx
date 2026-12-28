import { useEffect, useId, useState } from 'react';
import { ArrowUpRight, Check, ChevronDown, ShieldAlert, ShieldCheck } from 'lucide-react';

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
  const title = r.title || r.id;
  const score = r.score == null ? null : Number(r.score);
  const severity = score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
  return (
    <li className="intel-entry">
      <div className="intel-entry-main">
        <div className="intel-entry-copy">
          <span className="intel-id">{r.id}</span>
          <a className="intel-link" href={r.url} target="_blank" rel="noreferrer">{title}<ArrowUpRight size={13} aria-hidden="true" /></a>
          <p className="intel-meta">{r.evidence?.join(' · ') || 'No exploit evidence found'} · Published {r.published || 'unknown'}</p>
        </div>
        <span className={score == null ? 'intel-score' : `intel-score severity-${severity}`} title={score == null ? 'CVSS not rated' : `CVSS ${score}`}>
          <small>CVSS</small>{score == null ? '—' : score.toFixed(1)}
        </span>
      </div>
      {!r.versions.some((v) => v.fixed) && <p className="intel-patch"><strong>No fixed version listed here.</strong> Check with the vendor.</p>}
      <details className="intel-details">
        <summary>Assessment &amp; evidence <ChevronDown size={14} aria-hidden="true" /></summary>
        <div className="intel-detail-body">
          {r.why && <p><strong>AI assessment:</strong> {r.why}</p>}
          {r.confirmed?.length > 0 && <p><strong>Confirmed robots:</strong> {r.confirmed.join(', ')}</p>}
          {r.possible?.map((x) => <p key={x.robot}><strong>Possibly:</strong> {x.robot}, {x.when} (<a href={x.source} target="_blank" rel="noreferrer">source</a>)</p>)}
          {r.condition && <p><strong>Condition:</strong> {r.condition}</p>}
          {r.versions.map((v, i) => <p key={i}><strong>Affected:</strong> {v.affected}{v.fixed && <> · <strong>Fixed:</strong> {v.fixed}</>}</p>)}
          {r.exploit && <p><a href={r.exploit} target="_blank" rel="noreferrer">Exploit evidence <ArrowUpRight size={12} aria-hidden="true" /></a></p>}
          {!r.why && !r.confirmed?.length && !r.possible?.length && !r.condition && !r.versions.length && !r.exploit && <p>No additional assessment or evidence links listed.</p>}
        </div>
      </details>
    </li>
  );
}

function EntryList({ records, preview = 3 }) {
  const [expanded, setExpanded] = useState(false);
  const id = useId();
  return (
    <>
      <ul className="intel-list" id={id}>{records.slice(0, expanded ? records.length : preview).map((r) => <Entry key={r.id} r={r} />)}</ul>
      {records.length > preview && (
        <button className="intel-more" type="button" aria-expanded={expanded} aria-controls={id} onClick={() => setExpanded(!expanded)}>
          {expanded ? 'Show fewer' : `View all ${records.length} records`} <ChevronDown size={15} aria-hidden="true" />
        </button>
      )}
    </>
  );
}

export function Backlog({ data }) {
  const older = backlog(data);
  return (
    <section className="intel-panel intel-backlog" aria-labelledby="backlog-heading">
      <header className="intel-heading">
        <div><h2 id="backlog-heading">Older, still exploitable <span className="intel-count">{older.length}</span></h2>
          <p>Not new, but a robot that was never updated is still exposed. Age does not mean a patch exists: check each entry.</p></div>
      </header>
      {older.length ? <EntryList records={older} preview={12} /> : <p className="intel-note">No records here.</p>}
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
        <section className="intel-panel intel-alert" aria-labelledby="urgent-heading">
          <header className="intel-heading">
            <ShieldAlert className="intel-heading-icon" size={20} aria-hidden="true" />
            <div><h2 id="urgent-heading">Exploitable robotics vulnerabilities <span className="intel-count">{critical.length}</span></h2>
              <p>Read the conditions, update if a fix exists, and otherwise take the robot off untrusted networks.</p></div>
          </header>
          <EntryList records={critical} preview={2} />
        </section>
      )}
      <section className="intel-panel intel-stack" aria-labelledby="stack-heading">
        <header className="intel-heading">
          <ShieldCheck className="intel-heading-icon" size={20} aria-hidden="true" />
          <div><h2 id="stack-heading">Is my robot at risk?</h2><p>Select the platforms in your stack.</p></div>
        </header>
        <div className="intel-platforms">
          {Object.keys(data.products).map((name) => (
            <button type="button" key={name} aria-pressed={stack.includes(name)} onClick={() => toggle(name)}>
              {stack.includes(name) && <Check size={12} aria-hidden="true" />}{name}
            </button>
          ))}
        </div>
        {stack.length > 0 && <div className="intel-matches" aria-live="polite">
          <p className="intel-match-count">{mine.length ? `${mine.length} matching record${mine.length === 1 ? '' : 's'}` : 'No matching record found. This does not mean you are safe.'}</p>
          {mine.length > 0 && <EntryList records={mine} />}
        </div>}
        <details className="intel-freshness">
          <summary>Data coverage · Checked {new Date(data.checked).toLocaleString()} <ChevronDown size={13} aria-hidden="true" /></summary>
          <p>Compare your version yourself; NVD keyword searches cover the last 120 days, plus our collected database.</p>
        </details>
        {(stale || data.errors.length > 0) && <p className="intel-warning"><strong>Data may be incomplete:</strong> {data.errors.join('; ') || 'not updated for 12 hours'}</p>}
      </section>
    </>
  );
}

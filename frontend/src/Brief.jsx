import { useEffect, useState } from 'react';
import { ArrowUpRight, ChevronLeft, ChevronRight, Radio } from 'lucide-react';

// A glob, so the build still works before the first brief exists.
const files = import.meta.glob('../../data/ai_brief.json', { eager: true, query: '?url', import: 'default' });
const url = Object.values(files)[0];

export function useBrief() {
  const [brief, setBrief] = useState(null);
  useEffect(() => {
    if (!url) return;
    const controller = new AbortController();
    fetch(url, { signal: controller.signal })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => { if (data?.items?.length) setBrief(data); })
      .catch(() => {});
    return () => controller.abort();
  }, []);
  return brief;
}

export default function Brief({ brief }) {
  const [index, setIndex] = useState(0);
  if (!brief) return null;
  const item = brief.items[index % brief.items.length];
  const safe = /^https?:\/\//i.test(item.url);
  const position = index % brief.items.length;
  const step = (direction) => setIndex((current) => (current + direction + brief.items.length) % brief.items.length);
  return (
    <aside className={brief.alert ? 'intel-panel intel-brief intel-brief-alert' : 'intel-panel intel-brief'} aria-label="Robot's daily brief">
      <header className="intel-heading">
        <Radio className="intel-heading-icon" size={20} aria-hidden="true" />
        <div><h2>Today’s picks</h2><p>{brief.date}{brief.alert && ' · Active exploitation reported'}</p></div>
      </header>
      {brief.alert && <p className="intel-warning">Heads up: something here is being actively exploited.</p>}
      <div className="intel-brief-content" aria-live="polite">
        <a className="intel-link" href={safe ? item.url : undefined} target="_blank" rel="noreferrer">{item.title}<ArrowUpRight size={13} aria-hidden="true" /></a>
        {item.line && <p>{item.line} <span className="intel-ai">AI-written</span></p>}
      </div>
      <footer className="intel-brief-footer">
        <span>{position + 1} of {brief.items.length}</span>
        <div className="intel-brief-nav">
          <button type="button" aria-label="Previous pick" disabled={brief.items.length < 2} onClick={() => step(-1)}><ChevronLeft size={17} aria-hidden="true" /></button>
          <button type="button" aria-label="Next pick" disabled={brief.items.length < 2} onClick={() => step(1)}><ChevronRight size={17} aria-hidden="true" /></button>
        </div>
      </footer>
    </aside>
  );
}

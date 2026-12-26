import { useEffect, useState } from 'react';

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
  return (
    <aside className={brief.alert ? 'brief brief-alert' : 'brief'} aria-label="Robot's daily brief">
      <p className="brief-head">
        {brief.alert ? 'Heads up: something here is being actively exploited.' : 'Today’s picks'}
        <span> · {brief.date}</span>
      </p>
      <div aria-live="polite">
        <a href={safe ? item.url : undefined} target="_blank" rel="noreferrer">{item.title}</a>
        {item.line && <p>{item.line} <span className="brief-ai">AI-written</span></p>}
      </div>
      <button type="button" onClick={() => setIndex((index + 1) % brief.items.length)}>
        Next ({(index % brief.items.length) + 1}/{brief.items.length})
      </button>
    </aside>
  );
}

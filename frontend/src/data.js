// The only file that knows the backend's field names and values.
// Renamed a field in the backend? Change it in normalize() and nowhere else.
import dataUrl from '../../data/items.jsonl?url';

const TYPES = { cve: 'Vulnerabilities', vuln: 'Vulnerabilities', advisory: 'Vulnerabilities',
  exploit: 'Exploits', paper: 'Research', repo: 'Code', news: 'News and issues' };

// Display names only. A value missing here still shows up, under its raw name.
const LABELS = {
  R01: 'Middleware (ROS/DDS)', R02: 'Authentication and credentials', R03: 'Safety limit bypass',
  R04: 'Fleet, cloud and apps', R05: 'Firmware and updates', R06: 'AI and VLA manipulation',
  R07: 'Sensor spoofing', R08: 'Wireless and control links', R09: 'SDK and supply chain',
  R10: 'Privacy and surveillance', UNMAPPED: 'Not classified',
  general: 'Not specified', 'uav-drone': 'Drones', 'amr-ugv': 'Mobile robots',
  'autonomous-vehicle': 'Autonomous vehicles', 'physical-ai': 'Physical AI',
  industrial: 'Industrial', humanoid: 'Humanoid and legged', medical: 'Medical',
  consumer: 'Consumer', middleware: 'Middleware',
};
export const label = (v) => LABELS[v] ?? v;

const text = (v) => (typeof v === 'string' ? v : '');
const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);
const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);

export function normalize(r, i) {
  const url = text(r.url);
  return {
    id: text(r.id) || `row-${i}`,
    title: text(r.title) || 'Untitled record',
    summary: text(r.summary),
    url: /^https?:\/\//i.test(url) ? url : undefined,
    date: text(r.published).slice(0, 10),
    source: text(r.source) || 'unknown',
    type: TYPES[r.item_type] ?? (text(r.item_type) || 'Other'),
    risks: list(r.categories),
    platforms: list(r.segments),
    cvss: num(r.cvss_score),
    severe: num(r.cvss_score) >= 9,
    score: num(r.evidence_score),
    poc: r.has_poc === true,
    kinetic: r.kinetic_impact === true,
    exploited: r.known_exploited === true,
  };
}

export async function loadItems() {
  const res = await fetch(dataUrl);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const items = [];
  let skipped = 0;
  for (const line of (await res.text()).split('\n')) {
    if (!line.trim()) continue;
    try { items.push(normalize(JSON.parse(line), items.length)); } catch { skipped++; }
  }
  return { items, skipped };
}

"""Builds data/alerts.json from GitHub advisories and NVD. No AI: versions and severity come from the sources."""
import datetime as dt, json, os, time, urllib.parse, urllib.request

NOW = dt.datetime.now(dt.timezone.utc)
OUT = 'data/alerts.json'

def get(url, headers={}):
    time.sleep(7 if 'nvd.nist' in url else 1)  # NVD allows 5 requests per 30 s without a key
    req = urllib.request.Request(url, headers={'User-Agent': 'robotics-alerts', **headers})
    with urllib.request.urlopen(req, timeout=60) as res:
        return json.load(res)

def level(vector, score, severity, exploited):
    m = dict(p.split(':', 1) for p in (vector or '').split('/') if ':' in p)
    remote = m.get('AV') in ('N', 'A')  # A = same network, e.g. the robot's Wi-Fi
    if exploited or (remote and m.get('PR') == 'N' and m.get('UI') == 'N' and (score or 0) >= 9):
        return 'critical'
    if (score or 0) >= 7 or severity in ('high', 'critical'):
        return 'high'
    return 'other'

def from_github(repo):
    auth = {'Authorization': 'Bearer ' + os.environ['GITHUB_TOKEN']} if os.environ.get('GITHUB_TOKEN') else {}
    for a in get(f'https://api.github.com/repos/{repo}/security-advisories?per_page=100&state=published', auth):
        if a.get('withdrawn_at'):
            continue
        cvss = a.get('cvss') or {}
        yield {'id': a.get('cve_id') or a['ghsa_id'], 'title': a['summary'], 'url': a['html_url'],
               'published': a['published_at'][:10], 'vector': cvss.get('vector_string'), 'score': cvss.get('score'),
               'severity': a.get('severity'), 'exploited': False,
               'versions': [{'affected': v.get('vulnerable_version_range') or '?', 'fixed': v.get('patched_versions') or ''}
                            for v in a.get('vulnerabilities') or []]}

def from_nvd(keyword):
    # NVD limits a publication window to 120 days.
    q = urllib.parse.urlencode({'keywordSearch': keyword, 'keywordExactMatch': '', 'resultsPerPage': 2000,
        'pubStartDate': (NOW - dt.timedelta(days=119)).strftime('%Y-%m-%dT00:00:00.000Z'),
        'pubEndDate': NOW.strftime('%Y-%m-%dT%H:%M:%S.000Z')}).replace('keywordExactMatch=&', 'keywordExactMatch&')
    for w in get('https://services.nvd.nist.gov/rest/json/cves/2.0?' + q)['vulnerabilities']:
        c = w['cve']
        if c.get('vulnStatus') == 'Rejected':
            continue
        metric = {}
        for key in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30'):
            if c['metrics'].get(key):
                metric = c['metrics'][key][0]['cvssData']
                break
        versions = []
        for conf in c.get('configurations', []):
            for node in conf['nodes']:
                for p in node['cpeMatch']:
                    if not p.get('vulnerable'):
                        continue
                    bits = p['criteria'].split(':')
                    rng = ' '.join(f'{sign} {p[k]}' for k, sign in (('versionStartIncluding', '>='), ('versionStartExcluding', '>'),
                                   ('versionEndIncluding', '<='), ('versionEndExcluding', '<')) if k in p)
                    versions.append({'affected': f'{bits[4]} {rng or bits[5]}', 'fixed': ''})
        text = next(d['value'] for d in c['descriptions'] if d['lang'] == 'en')
        yield {'id': c['id'], 'title': text[:200], 'url': 'https://nvd.nist.gov/vuln/detail/' + c['id'],
               'published': c['published'][:10], 'vector': metric.get('vectorString'), 'score': metric.get('baseScore'),
               'severity': (metric.get('baseSeverity') or '').lower(), 'exploited': 'cisaExploitAdd' in c,
               'versions': versions}

def main():
    try:
        with open(OUT) as f:
            old = json.load(f)['records']
    except (OSError, ValueError, KeyError):
        old = []
    with open('alerts/watch.json') as f:
        watch = json.load(f)
    records, errors = {}, []

    def add(r, name):
        cur = records.setdefault(r['id'], {**r, 'products': []})
        if cur is not r:
            cur['exploited'] = cur['exploited'] or r['exploited']
            cur['versions'] = cur['versions'] or r['versions']
            if cur['score'] is None:
                cur['score'], cur['vector'] = r['score'], r['vector']
        if name not in cur['products']:
            cur['products'].append(name)

    for p in watch:
        for source, key in ((from_github, p.get('repo')), (from_nvd, p.get('keyword'))):
            if not key:
                continue
            try:
                for r in list(source(key)):
                    add(r, p['name'])
            except Exception as e:  # keep the last known records; never drop an alert on a failed fetch
                errors.append(f"{p['name']} ({source.__name__[5:]}): {e}")
                for r in old:
                    if p['name'] in r['products']:
                        add(r, p['name'])
    for r in records.values():
        r['level'] = level(r['vector'], r['score'], r['severity'], r['exploited'])
    result = {'checked': NOW.isoformat(timespec='minutes'), 'errors': errors,
              'products': {p['name']: p['exposed'] for p in watch},
              'records': sorted(records.values(), key=lambda r: r['published'], reverse=True)}
    with open(OUT, 'w') as f:
        json.dump(result, f, indent=1)
    print(len(records), 'records;', errors)

if __name__ == '__main__':
    main()

"""Fetches what the source and the linked pages say about one record, for the model to read.

Links come from untrusted data, so only public HTTPS hosts and text pages are read.
"""
import html.parser, ipaddress, json, os, re, socket, urllib.parse, urllib.request

MAX_BYTES = 400_000
KEYWORDS = re.compile(r'execut|command|\broot\b|shell|exploit|proof|\bpoc\b|inject|password|credential|hard.?coded|'
                      r'default|authenticat|crash|denial|patch|fixed|upgrade|affected|remote|network|bluetooth', re.I)

def public(url):
    u = urllib.parse.urlparse(url)
    if u.scheme != 'https' or not u.hostname:
        return False
    try:
        found = socket.getaddrinfo(u.hostname, u.port or 443)
    except (OSError, ValueError):
        return False
    return all(ipaddress.ip_address(a[4][0].split('%')[0]).is_global for a in found)

class Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not public(newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)

OPEN = urllib.request.build_opener(Redirects).open

class Text(html.parser.HTMLParser):
    SKIP = {'script', 'style', 'nav', 'header', 'footer', 'svg', 'form'}

    def __init__(self):
        super().__init__()
        self.out, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        self.skip += tag in self.SKIP

    def handle_endtag(self, tag):
        self.skip -= bool(self.skip) and tag in self.SKIP

    def handle_data(self, data):
        if not self.skip and data.strip():
            self.out.append(data.strip())

def rewrite(url):
    """Points at the plain-text form of a page where there is one."""
    url = re.sub(r'^http://', 'https://', url)
    m = re.match(r'https://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?/?(?:#.*)?$', url)
    if m:
        return f'https://api.github.com/repos/{m[1]}/readme'
    m = re.match(r'https://github\.com/([\w.-]+/[\w.-]+)/(?:issues|pull)/(\d+)', url)
    if m:
        return f'https://api.github.com/repos/{m[1]}/issues/{m[2]}'
    m = re.match(r'https://github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]+)', url)
    if m:
        return f'https://github.com/{m[1]}/commit/{m[2]}.patch'
    m = re.match(r'https://github\.com/([\w.-]+/[\w.-]+)/blob/(.+)', url)
    if m:
        return f'https://raw.githubusercontent.com/{m[1]}/{m[2]}'
    m = re.match(r'https://www\.exploit-db\.com/exploits/(\d+)', url)
    if m:
        return f'https://www.exploit-db.com/raw/{m[1]}'
    return url

def page(url):
    url = rewrite(url)
    if not public(url):
        return ''
    api = url.startswith('https://api.github.com/')
    req = urllib.request.Request(url, headers={'User-Agent': 'robotics-alerts',
                                               'Accept': 'application/vnd.github.raw+json' if api else 'text/html,text/plain'})
    if api and os.environ.get('GITHUB_TOKEN'):  # never follows a redirect to another host
        req.add_unredirected_header('Authorization', 'Bearer ' + os.environ['GITHUB_TOKEN'])
    with OPEN(req, timeout=20) as res:
        kind = res.headers.get_content_type()
        if not (kind.startswith('text/') or 'json' in kind or kind.startswith('application/vnd.github')):
            return ''
        body = res.read(MAX_BYTES).decode('utf-8', 'replace')
    if api and '/issues/' in url:
        j = json.loads(body)
        return f"{j.get('title') or ''}\n{j.get('body') or ''}"
    if kind == 'text/html':
        parser = Text()
        parser.feed(body)
        return '\n'.join(parser.out)
    return body

def excerpt(text, limit):
    """Keeps the start and the lines that talk about the attack or the fix, in page order."""
    if len(text) <= limit:
        return text
    lines = [l.strip()[:600] for l in text.splitlines() if l.strip()]
    keep, size = set(), 0
    for i in sorted(range(len(lines)), key=lambda i: (i >= 8, not KEYWORDS.search(lines[i]), i)):
        if size + len(lines[i]) < limit:
            keep.add(i)
            size += len(lines[i]) + 1
    return '\n'.join(lines[i] for i in sorted(keep))

def gather(x, get, fetch=page):
    """Returns (official advisory text, linked page text, CVSS vector). Whatever fails is left out."""
    official, vector, links = '', '', list(x.get('exploits') or []) + [x.get('url') or '']
    token = os.environ.get('GITHUB_TOKEN')
    try:
        ghsa = re.search(r'github\.com/([\w.-]+/[\w.-]+)/security/advisories/(GHSA[\w-]+)', x.get('url') or '')
        if ghsa:
            a = get(f'https://api.github.com/repos/{ghsa[1]}/security-advisories/{ghsa[2]}',
                    {'Authorization': 'Bearer ' + token} if token else {})
            official = f"{a.get('summary') or ''}\n{a.get('description') or ''}"
        elif x.get('cve_id'):
            for found in get('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + x['cve_id'])['vulnerabilities'][:1]:
                cve = found['cve']
                official = ' '.join(d['value'] for d in cve['descriptions'] if d['lang'] == 'en')
                links += [r['url'] for r in cve.get('references', [])]
                for metrics in cve.get('metrics', {}).values():
                    vector = vector or metrics[0]['cvssData'].get('vectorString', '')
    except Exception as e:
        print(f'        advisory not read: {e}', flush=True)
    pages, tried = [], 0
    for url in dict.fromkeys(links):
        if len(pages) == 3 or tried == 6:
            break
        if not url or 'nvd.nist.gov' in url or '/security/advisories/' in url:
            continue
        tried += 1
        try:
            text = fetch(url).strip()
        except Exception as e:
            print(f'        page not read: {url}: {e}', flush=True)
            continue
        if text:
            pages.append(f'--- {url}\n{excerpt(text, 2200)}')
            print(f'        read {url}', flush=True)
    return excerpt(official, 3000), '\n'.join(pages), vector

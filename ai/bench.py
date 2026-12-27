"""Times one model on a fixed sample and prints what it answers. Writes nothing to data/."""
import datetime as dt, json, os, threading, time
import triage as t

N = int(os.environ.get('RECORDS', '12'))
HARD = ['CVE-2025-35027', 'CVE-2024-38921', 'CVE-2026-76639', 'CVE-2026-7415', 'CVE-2026-25874']

def mem():
    with open('/proc/meminfo') as f:
        m = {k: int(v.split()[0]) / 1048576 for k, v in (line.split(':') for line in f)}
    return m['MemTotal'] - m['MemAvailable'], m['SwapTotal'] - m['SwapFree'], m['MemTotal']

peak = [0, 0]
def watch():
    while True:
        used, swap, total = mem()
        peak[0], peak[1] = max(peak[0], used), max(peak[1], swap)
        time.sleep(2)

def say(line, summary=False):
    print(line, flush=True)
    path = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary and path:
        with open(path, 'a') as f:
            f.write(line + '\n')

stats = {}
send = t.post
def post(url, body):  # keeps Ollama's timing numbers
    reply = send(url, body)
    stats.update(reply)
    return reply
t.post = post

def main():
    with open('data/items.jsonl') as f:
        records = [json.loads(line) for line in f if line.strip()]
    with open(t.ROBOTS) as f:
        confirmed = {c['cve']: c for c in json.load(f)['confirmed']}
    pool = [x for x in records if x['item_type'] in t.TYPES and t.has_evidence(x, confirmed)]
    pool.sort(key=lambda x: x.get('published') or '', reverse=True)
    pool.sort(key=lambda x: HARD.index(t.key(x)) if t.key(x) in HARD else len(HARD))  # hard cases first
    pool = pool[:N]
    threading.Thread(target=watch, daemon=True).start()
    say(f'## {t.MODEL} (think={t.THINK}) on {os.cpu_count()} CPUs, {mem()[2]:.1f} GB RAM', True)
    say('| record | seconds | tok/s | alert | reach | impact | setting | reason |', True)
    say('|---|---|---|---|---|---|---|---|', True)
    times, failed = [], 0
    for i, x in enumerate(pool, 1):
        say(f'[{i}/{len(pool)}] asking about {t.key(x)} | RAM {mem()[0]:.1f} GB, load {os.getloadavg()[0]:.1f}')
        start = time.monotonic()
        stats.clear()
        try:
            a = t.ask((x['title'] + '\n' + (x.get('summary') or ''))[:6000])
        except Exception as e:
            failed += 1
            say(f'| {t.key(x)} | FAILED: {e} |', True)
            continue
        seconds = time.monotonic() - start
        times.append(seconds)
        speed = stats.get('eval_count', 0) / max(stats.get('eval_duration', 0) / 1e9, 1e-9)
        x.setdefault('summary', '')
        reason = ' '.join(a['reason'].split()).replace('|', '/')
        say(f"| {t.key(x)} | {seconds:.0f} | {speed:.1f} | {t.decide(x, a, confirmed)} | {a['reach']} | {a['impact']} "
            f"| {a['needs_non_default_setting']} | {reason} |", True)
    average = sum(times) / len(times) if times else 0
    say(f'\n**{len(times)} answered, {failed} failed, {average:.0f} s per record, '
        f'peak RAM {peak[0]:.1f} GB, peak swap {peak[1]:.1f} GB**', True)

if __name__ == '__main__':
    main()

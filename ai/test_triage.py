import datetime as dt, unittest
import triage

def item(**k):
    return {'id': 'nvd:CVE-1', 'cve_id': 'CVE-1', 'item_type': 'cve', 'title': 'robot RCE', 'url': 'u', 'published': '2026-08-27',
            'summary': 'Unauthenticated remote code execution.', 'cvss_vector': 'CVSS:3.1/AV:A/AC:L/PR:N/C:H', 'has_poc': True, **k}

def answer(**k):
    return {'robot': True, 'reach': 'nearby_radio', 'impact': 'code_execution', 'default_or_hardcoded_credentials': False,
            'needs_non_default_setting': False, 'setting_quote': '', 'fixed_version': '', 'fix_quote': '', 'reason': 'r', **k}

def state():
    return {'queue': {}, 'done': {}, 'alerts': {}, 'resolved': {}}

TODAY = dt.date(2026, 12, 27)

class Triage(unittest.TestCase):
    def test_alert_stays_until_a_fix_is_published(self):
        s = state()
        triage.ingest(s, [item()], {})
        triage.run(s, {}, TODAY, model=lambda t: answer(), fix_of=lambda r, m: '')
        self.assertIn('CVE-1', s['alerts'])
        triage.ingest(s, [], {})  # new.jsonl is empty the next day
        triage.run(s, {}, TODAY, model=None, fix_of=lambda r, m: '')
        self.assertIn('CVE-1', s['alerts'])
        triage.run(s, {}, TODAY, model=None, fix_of=lambda r, m: '2.0')
        self.assertEqual((list(s['alerts']), list(s['resolved'])), ([], ['CVE-1']))

    def test_failures_lose_nothing(self):
        s = state()
        triage.ingest(s, [item()], {})
        def down(*a):
            raise OSError('down')
        triage.run(s, {}, TODAY, model=down, fix_of=down)
        self.assertIn('CVE-1', s['queue'])
        triage.run(s, {}, TODAY, model=lambda t: answer(), fix_of=down)
        self.assertIn('CVE-1', s['alerts'])
        triage.run(s, {}, TODAY, model=None, fix_of=down)
        self.assertIn('CVE-1', s['alerts'])

    def test_rules(self):
        self.assertFalse(triage.decide(item(), answer(robot=False), {}))
        self.assertFalse(triage.decide(item(cvss_vector='CVSS:3.1/AV:L/PR:N/C:H'), answer(), {}))
        self.assertFalse(triage.decide(item(cvss_vector='CVSS:3.1/AV:N/PR:N/C:N/I:N/A:H'), answer(), {}))
        # an invented quote does not hide a flaw
        self.assertTrue(triage.decide(item(), answer(needs_non_default_setting=True, setting_quote='only when debug is on'), {}))

    def test_only_records_with_exploit_evidence_are_queued(self):
        s = state()
        triage.ingest(s, [item(has_poc=False, summary='A bug.'), item(item_type='paper')], {})
        self.assertEqual(s['queue'], {})

if __name__ == '__main__':
    unittest.main()

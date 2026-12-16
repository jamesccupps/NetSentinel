"""
A false-positive verdict can be seen and taken back.
====================================================
The review of 2026-12-16: one click on False positive silenced that rule for
the alert's whole registrable domain, for good; the page said only "this host
or domain", nothing listed what was silenced, and the only undo was editing
confirmed_false_positives.json by hand. The store had entries() and remove(),
called by nothing.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src import headless  # noqa: E402
from src.baseline_whitelist import ConfirmedFalsePositives  # noqa: E402
from src.ids_engine import Alert, Severity  # noqa: E402
from test_headless import _ApiTestCase  # noqa: E402


class TestTheVerdictList(_ApiTestCase):

    def setUp(self):
        super().setUp()
        self.dir = tempfile.mkdtemp(prefix='ns_verdicts_')
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.store = ConfirmedFalsePositives(os.path.join(self.dir, 'confirmed.json'),
                                             local_addresses=lambda: set())
        self.app.baseline_whitelist = SimpleNamespace(confirmed=self.store)
        alert = Alert('DNS-BAD-TLD', Severity.MEDIUM, 'Suspicious TLD', 'demo',
                      src_ip='192.168.10.5', dst_ip='192.168.10.1', category='Suspicious DNS',
                      evidence={'dns_query': 'a1.cdn.example.xyz'})
        self.entry = self.store.add(alert, note='the ad network')

    def verdicts(self):
        return self.get_json('/api/verdicts')

    def test_it_lists_what_each_verdict_silences(self):
        listed = self.verdicts()
        self.assertTrue(listed['controls'])
        [v] = listed['verdicts']
        self.assertEqual((v['rule_id'], v['kind'], v['value']),
                         ('DNS-BAD-TLD', 'domain', 'example.xyz'))    # the whole domain
        self.assertEqual(v['note'], 'the ad network')
        self.assertGreater(v['added'], 0)

    def test_each_says_what_it_silences_in_words(self):
        """The page showed a REMOTE-SERVICE verdict as its raw "device|service"."""
        alert = Alert('REMOTE-SERVICE', Severity.MEDIUM, 'First use of AnyDesk', 'demo',
                      src_ip='192.168.10.5', dst_ip='203.0.113.9', category='Remote access',
                      evidence={'device': '192.168.10.5', 'service_id': 'anydesk.com'})
        self.store.add(alert)
        said = {v['rule_id']: v['subject'] for v in self.verdicts()['verdicts']}
        self.assertEqual(said, {'REMOTE-SERVICE': 'AnyDesk on 192.168.10.5',
                                'DNS-BAD-TLD': 'example.xyz and every name under it'})
        with open(os.path.join(headless.WEBUI_DIR, 'app.js'), encoding='utf-8') as f:
            page = f.read()
        self.assertIn('v.subject', page)
        self.assertIn('s.subject', page)      # the toast after a new verdict

    def test_one_can_be_removed_and_the_rule_alerts_there_again(self):
        key = self.verdicts()['verdicts'][0]['key']
        status, body = self.post('/api/verdicts/remove?key=' + urllib_quote(key))
        self.assertEqual((status, json.loads(body)), (200, {'removed': key}))
        self.assertEqual(self.verdicts()['verdicts'], [])
        self.assertEqual(self.store.entries(), [])

    def test_removing_needs_the_token_and_a_real_key(self):
        key = self.verdicts()['verdicts'][0]['key']
        self.assertEqual(self.post('/api/verdicts/remove?key=' + urllib_quote(key), token='')[0], 403)
        self.assertEqual(self.post('/api/verdicts/remove?key=nothing')[0], 404)
        self.assertEqual(self.post('/api/verdicts/remove')[0], 404)
        self.assertEqual(len(self.store.entries()), 1)

    def test_without_a_store_the_list_is_empty(self):
        del self.app.baseline_whitelist
        self.assertEqual(self.verdicts()['verdicts'], [])

    def test_the_page_lists_them_and_says_what_a_new_one_silenced(self):
        with open(os.path.join(headless.WEBUI_DIR, 'index.html'), encoding='utf-8') as f:
            self.assertIn('id="verdict-list"', f.read())
        with open(os.path.join(headless.WEBUI_DIR, 'app.js'), encoding='utf-8') as f:
            page = f.read()
        self.assertIn("api('/api/verdicts')", page)
        self.assertIn('/api/verdicts/remove?key=', page)
        self.assertIn('is now silent for', page)


def urllib_quote(text):
    from urllib.parse import quote
    return quote(text, safe='')


if __name__ == '__main__':
    unittest.main()

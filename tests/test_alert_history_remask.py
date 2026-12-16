"""
Alert history saved before request URLs were masked.
====================================================
Alerts saved before the forensics fixes can hold a request URL with a password
in its query string, in alerts.json, unmasked. AlertManager._load_alerts now
masks them as forensics.mask_kept_urls does for the vault (beside the old
remask of a credential's value), and writes the file back once when anything
changed, so the password does not stay on disk.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import reset_config  # noqa: E402

from src import alerts as alerts_module  # noqa: E402

SECRET = 'DUMMY-PASSWORD-123456'
PC, NAS = '192.168.10.32', '192.168.10.21'


def saved(rule, evidence):
    return {'rule_id': rule, 'severity': 'HIGH', 'title': 't', 'description': 'd',
            'src_ip': PC, 'dst_ip': NAS, 'src_port': 50000, 'dst_port': 80,
            'protocol': 'TCP', 'evidence': evidence, 'category': 'Credential Exposure',
            'timestamp': 1_790_000_000.0, 'acknowledged': False}


# A dummy password in each place a request's URL was kept.
OLD = [
    saved('FORENSICS-CREDENTIAL', {
        'protocol': 'HTTP Form', 'credential_type': 'password_field', 'value': 'DUMM********',
        'extra': {'host': 'nas.example', 'url': f'/login?user=bob&password={SECRET}'}}),
    saved('FORENSICS-CREDENTIAL', {
        'protocol': 'HTTP Digest Auth', 'credential_type': 'digest_credentials',
        'value': f'demo@cam (uri: /set?key={SECRET})',
        'extra': {'host': 'camera.example', 'realm': 'cam', 'uri': f'/set?key={SECRET}'}}),
    saved('FORENSICS-HTTP-ATTACK', {
        'attack_type': 'SQL Injection attempt', 'destination': 'nas.example:80',
        'url': f'/item?id=1+union+select+1&session={SECRET}',
        'full_request': f'GET /item?id=1+union+select+1&session={SECRET} HTTP'}),
    saved('FORENSICS-USER-AGENT', {
        'matched_signature': 'sqlmap', 'destination': 'nas.example:80',
        'url': f'http://nas.example/login?user=bob&password={SECRET}'}),
    saved('FORENSICS-SENSITIVE-DATA', {
        'data_type': 'HTTP Attack Pattern', 'host': 'nas.example', 'method': 'GET',
        'request': f'/go?next=http://203.0.113.9/&password={SECRET}'}),
]


class TestOldAlerts(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='ns_remask_')
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, 'alerts.json')

    def write(self, items):
        with open(self.path, 'w', encoding='utf-8') as f:
            json.dump(items, f)

    def load(self):
        with mock.patch('src.config.ALERTS_DB', self.path), \
                mock.patch.object(alerts_module, 'SAVE_SOON_SEC', 0):
            manager = alerts_module.AlertManager(reset_config())
            timer = manager._save_timer
            if timer is not None:
                timer.join(5)
        return manager, timer

    def on_disk(self):
        with open(self.path, encoding='utf-8') as f:
            return f.read()

    def test_they_load_masked_and_are_saved_masked(self):
        self.write(OLD)
        manager, timer = self.load()
        self.assertEqual(len(manager.get_alerts(limit=10)), len(OLD))
        for alert in manager.get_alerts(limit=10):
            self.assertNotIn(SECRET, json.dumps(alert.evidence), alert.rule_id)
        self.assertIsNotNone(timer, 'the masked alerts were not written back')
        text = self.on_disk()
        self.assertNotIn(SECRET, text)
        self.assertEqual(len(json.loads(text)), len(OLD))
        # Written once: the next start finds nothing to mask, and writes nothing.
        _, again = self.load()
        self.assertIsNone(again)

    def test_other_rules_and_masked_alerts_are_left_as_they_are(self):
        plain = saved('PORT-SCAN', {'url': '/a?password=kept-as-it-was'})
        self.write([plain])
        manager, timer = self.load()
        self.assertIsNone(timer)
        [alert] = manager.get_alerts(limit=10)
        self.assertEqual(alert.evidence['url'], '/a?password=kept-as-it-was')


if __name__ == '__main__':
    unittest.main()

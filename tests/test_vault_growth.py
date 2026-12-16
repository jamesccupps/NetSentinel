"""
The vault grew with every packet.
=================================
A whole-program review found: every packet over 100 bytes to a printer's
port, and every Elasticsearch query, was a finding of its own and a row in
the encrypted vault, which is re-encrypted whole at each save. One 4.4 MB
print job was 3,000 rows. The vault had no bound, its retention ran only at
startup, and after Clear a credential already seen was taken for a
duplicate and never stored again until a restart.

Addresses are documentation ones or made up; the credential is fake.
"""

import os
import shutil
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import reset_config  # noqa: E402

from test_third_review import DAY, T0, tcp  # noqa: E402

PC = '192.168.10.32'
LAPTOP = '192.168.10.33'
PRINTER = '192.168.10.50'
SEARCH = '192.168.10.60'


def forensics():
    from src.forensics import NetworkForensics
    return NetworkForensics()


def found(f, data_type):
    return [d for d in f.sensitive_data if d['data_type'] == data_type]


class TestAStandingConditionIsOneFinding(unittest.TestCase):

    def test_a_print_job_is_one_finding_not_one_per_packet(self):
        f = forensics()
        for i in range(3000):
            f.analyze_packet(tcp(PC, 50000, PRINTER, 9100, b'\x1b%-12345X@PJL' + b'x' * 1400,
                                 server=9100, ts=T0 + i * 0.001))
        self.assertEqual(len(found(f, 'Network Printer')), 1)

    def test_another_printer_another_computer_or_another_day_is_another(self):
        f = forensics()
        job = b'x' * 1400
        for src, dst, port, ts in ((PC, PRINTER, 9100, T0), (PC, PRINTER, 9100, T0 + 60),
                                   (LAPTOP, PRINTER, 9100, T0 + 1),
                                   (PC, '192.168.10.51', 9100, T0 + 2),
                                   (PC, PRINTER, 631, T0 + 3),
                                   (PC, PRINTER, 9100, T0 + DAY + 1)):
            f.analyze_packet(tcp(src, 50000, dst, port, job, server=port, ts=ts))
        self.assertEqual(len(found(f, 'Network Printer')), 5)

    def test_elasticsearch_queries_are_one_finding_a_day(self):
        f = forensics()
        query = b'GET /logs/_search?q=level:error HTTP/1.1\r\nHost: search\r\n\r\n'
        for i in range(500):
            f.analyze_packet(tcp(PC, 50000 + i % 7, SEARCH, 9200, query, server=9200,
                                 ts=T0 + i))
        self.assertEqual(len(found(f, 'Elasticsearch')), 1)
        f.analyze_packet(tcp(PC, 50000, SEARCH, 9200, query, server=9200, ts=T0 + DAY + 1))
        self.assertEqual(len(found(f, 'Elasticsearch')), 2)


class _Vault(unittest.TestCase):

    def setUp(self):
        from src.config import DB_DIR
        shutil.rmtree(os.path.join(DB_DIR, 'forensics'), ignore_errors=True)
        self.addCleanup(shutil.rmtree, os.path.join(DB_DIR, 'forensics'), True)
        self.db = self.vault()

    @staticmethod
    def vault(**options):
        from src.forensics_db import ForensicsDB
        return ForensicsDB(reset_config(**{'forensics.save_credentials': True,
                                           'forensics.vault_passphrase': '',
                                           'forensics.retention_days': 365, **options}))


class TestTheVaultHasABound(_Vault):

    def test_sensitive_findings_keep_the_newest(self):
        with mock.patch('src.forensics_db.MAX_VAULT_ENTRIES', 100):
            for i in range(250):
                self.db.store_sensitive_data('VNC Session', f'session {i}', PC, PRINTER, 5900,
                                             time.time())
        kept = self.db.get_all_sensitive()
        self.assertLessEqual(len(kept), 100)
        self.assertEqual(kept[-1]['value'], 'session 249')

    def test_credentials_keep_the_newest_and_their_index_follows(self):
        with mock.patch('src.forensics_db.MAX_VAULT_ENTRIES', 100):
            for i in range(250):
                self.db.store_credential('FTP', 'username', '', f'user{i}', PC, PRINTER, 21,
                                         time.time())
            kept = self.db.search_credentials()
            self.assertLessEqual(len(kept), 100)
            self.assertEqual(kept[-1]['value'], 'user249')
            self.assertLessEqual(len(self.db._cred_index), 100)
            # One dropped is new again; one kept is still a duplicate.
            self.assertTrue(self.db.store_credential('FTP', 'username', '', 'user0', PC,
                                                     PRINTER, 21, time.time()))
            self.assertFalse(self.db.store_credential('FTP', 'username', '', 'user249', PC,
                                                      PRINTER, 21, time.time()))


class TestRetentionRunsWhileRunning(_Vault):

    def test_old_findings_go_without_a_restart(self):
        from src import forensics_db
        self.db = self.vault(**{'forensics.retention_days': 1})
        now = time.time()
        self.db.store_sensitive_data('VNC Session', 'old', PC, PRINTER, 5900, now)
        self.db.store_credential('FTP', 'username', '', 'old', PC, PRINTER, 21, now)
        self.db.save_pending()
        later = now + 3 * 86400
        clock = time.monotonic() + forensics_db.RETENTION_EVERY_SEC + 1
        with mock.patch('src.forensics_db.time.time', return_value=later), \
                mock.patch('src.forensics_db.time.monotonic', return_value=clock):
            self.db.store_sensitive_data('VNC Session', 'new', PC, PRINTER, 5900, later)
            self.db.save_pending()
        self.assertEqual([s['value'] for s in self.db.get_all_sensitive()], ['new'])
        self.assertEqual(self.db.search_credentials(), [])
        self.assertEqual([s['value'] for s in self.vault().get_all_sensitive()], ['new'])

    def test_not_on_every_save(self):
        calls = []
        self.db._enforce_retention = lambda: calls.append(1) or 0
        for _ in range(20):
            self.db.store_sensitive_data('VNC Session', 'x', PC, PRINTER, 5900, time.time())
            self.db.save_pending()
        self.assertLessEqual(len(calls), 1)


class TestClearForgetsWhatItHeld(_Vault):

    def test_a_credential_seen_before_clear_is_stored_after_it(self):
        args = ('FTP', 'password', '', '****only', PC, PRINTER, 21)
        self.assertTrue(self.db.store_credential(*args, time.time()))
        self.db.store_service(PRINTER, 21, 'FTP', 'CRITICAL', 'plain FTP')
        self.db.clear_all()
        self.assertTrue(self.db.store_credential(*args, time.time()))
        self.db.store_service(PRINTER, 21, 'FTP', 'CRITICAL', 'plain FTP')
        self.db.flush()
        self.assertEqual(len(self.vault().search_credentials()), 1)
        self.assertEqual(len(self.db.get_all_services()), 1)


if __name__ == '__main__':
    unittest.main()

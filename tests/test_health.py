"""
The Health panel and what NetSentinelApp.problems() says: a save that keeps
failing, a capture the watchdog gave up on, a read-only vault, packets lost
before inspection, a nearly full disk, notifications that fail. Each of these
went to the log file alone, and the program runs for weeks unattended.
"""

import os
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _test_support  # noqa: E402,F401
from _test_support import reset_config  # noqa: E402

from src import config as config_module, presentation  # noqa: E402


class _Config:
    def __init__(self, **values):
        self.values = values

    def get(self, *keys, default=None):
        return self.values.get('.'.join(keys), default)


def _bare_app(stats=None, **parts):
    """A NetSentinelApp with only what problems() and health() read."""
    from src.app import NetSentinelApp
    app = NetSentinelApp.__new__(NetSentinelApp)
    app.review_problem = ''
    app.review = None
    app.config = _Config()
    app.capture_engine = SimpleNamespace(capture_problem=lambda: '',
                                         get_stats=lambda: dict(stats or {}))
    # Plenty of room, unless a test says otherwise.
    app._disk_cache = (time.monotonic(), {'alert_captures': 0, 'review': None, 'logs': 0,
                                          'free': 500 << 30, 'floor_mb': 1024})
    app._autostart_cache = (time.monotonic(), {'supported': True, 'enabled': False})
    for name, value in parts.items():
        setattr(app, name, value)
    return app


class _CleanSaves(unittest.TestCase):

    def setUp(self):
        config_module._save_failures.clear()
        self.addCleanup(config_module._save_failures.clear)
        self.dir = tempfile.mkdtemp(dir=_test_support.TEST_HOME)


class TestSavesThatFail(_CleanSaves):

    def test_a_failing_save_is_counted_until_one_works(self):
        path = os.path.join(self.dir, 'alerts.json')
        with mock.patch.object(config_module, '_write_json', side_effect=OSError(28, 'No space left')):
            for _ in range(3):
                with self.assertRaises(OSError):
                    config_module.atomic_write_json(path, {'a': 1})
        [entry] = config_module.save_failures(min_age=0)
        self.assertEqual((entry['file'], entry['count']), ('alerts.json', 3))
        self.assertIn('No space left', entry['error'])
        self.assertEqual(config_module.save_failures(), [])     # not yet a few minutes
        config_module.atomic_write_json(path, {'a': 1})
        self.assertEqual(config_module.save_failures(min_age=0), [])
        self.assertAlmostEqual(config_module.last_saved(), time.time(), delta=5)

    def test_the_app_says_so_after_a_few_minutes(self):
        path = os.path.join(self.dir, 'exposures.json')
        config_module.note_save(path, PermissionError('held by another program'))
        app = _bare_app()
        self.assertEqual(app.problems(), [])
        config_module._save_failures[os.path.normcase(os.path.abspath(path))]['since'] -= 600
        [problem] = app.problems()
        self.assertIn('exposures.json has not saved for 10 minutes', problem)
        self.assertIn('held by another program', problem)

    def test_the_vaults_own_writer_is_counted(self):
        from src.forensics_db import ForensicsDB
        db = ForensicsDB.__new__(ForensicsDB)
        db._read_only = False
        db._key = None
        path = os.path.join(self.dir, 'forensics_log.json')
        with mock.patch('src.forensics_db._atomic_write', side_effect=OSError('disk full')), \
                self.assertLogs('NetSentinel.ForensicsDB', level='ERROR'):
            db._save_json(path, [])
        self.assertEqual([e['file'] for e in config_module.save_failures(min_age=0)],
                         ['forensics_log.json'])
        db._save_json(path, [])
        self.assertEqual(config_module.save_failures(min_age=0), [])


class TestTheVault(unittest.TestCase):

    def test_a_read_only_vault_is_a_problem(self):
        vault = SimpleNamespace(get_stats=lambda: {'read_only': True})
        [problem] = _bare_app(forensics_db=vault).problems()
        self.assertIn('credential vault', problem)
        self.assertIn('forensics.vault_passphrase', problem)
        vault.get_stats = lambda: {'read_only': False}
        self.assertEqual(_bare_app(forensics_db=vault).problems(), [])

    def test_get_stats_says_whether_it_is_read_only(self):
        from src.forensics_db import ForensicsDB
        db = ForensicsDB.__new__(ForensicsDB)
        for name, value in (('_credentials', []), ('_services', []), ('_sensitive', []),
                            ('_log', []), ('db_dir', ''), ('key_source', 'machine'),
                            ('store_raw', False), ('retention_days', 30), ('_read_only', True)):
            setattr(db, name, value)
        self.assertTrue(db.get_stats()['read_only'])


def _stats(t0, captured, driver=None, cap=0, queue=0, sampled=0, shed=0, pps=2000):
    return {'start_time': t0, 'packets_captured': captured,
            'packets_driver_dropped': driver, 'packets_dropped_cap': cap,
            'packets_dropped_queue': queue, 'packets_dropped': cap + queue,
            'packets_sampled_out': sampled, 'packets_shed': shed, 'max_pps': pps}


class TestPacketsLost(unittest.TestCase):

    def test_loss_by_cause(self):
        loss = presentation.packet_loss(_stats(1.0, 1000, driver=0),
                                        _stats(1.0, 11000, driver=500, queue=100))
        self.assertEqual(loss['arrived'], 10500)
        self.assertEqual(loss['lost'], 600)
        self.assertEqual(dict(loss['causes']), {'dropped by the capture driver': 500,
                                                'dropped with the analysis queue full': 100})
        text = presentation.packet_loss_problem(loss, 2000)
        self.assertIn('5.7%', text)
        self.assertIn('500 dropped by the capture driver', text)
        self.assertIn('capture.bpf_filter', text)

    def test_drops_at_the_cap_say_to_raise_it(self):
        loss = presentation.packet_loss(_stats(1.0, 0), _stats(1.0, 20000, cap=900, sampled=100))
        text = presentation.packet_loss_problem(loss, 2000)
        self.assertIn('capture.max_pps (now 2000)', text)

    def test_a_little_is_not_a_problem(self):
        for after in (_stats(1.0, 100000, queue=500),        # 0.5%
                      _stats(1.0, 500, queue=50)):           # too few to judge
            self.assertEqual(presentation.packet_loss_problem(
                presentation.packet_loss(_stats(1.0, 0), after)), '')

    def test_bulk_not_inspected_and_duplicates_are_not_loss(self):
        loss = presentation.packet_loss(_stats(1.0, 0), _stats(1.0, 10000, shed=8000))
        self.assertEqual(loss['lost'], 0)

    def test_a_restart_between_is_not_compared(self):
        self.assertIsNone(presentation.packet_loss(_stats(1.0, 9000), _stats(2.0, 10)))

    def test_the_app_compares_with_a_few_minutes_ago(self):
        app = _bare_app()
        now = 10_000.0
        self.assertEqual(app._packet_loss(_stats(1.0, 0, driver=0), now=now), '')
        later = _stats(1.0, 50000, driver=2000)
        self.assertIn('dropped by the capture driver', app._packet_loss(later, now=now + 120))
        # Five minutes on, the old sample has aged out: only recent loss counts.
        self.assertEqual(app._packet_loss(later, now=now + 400), '')


class TestCaptureGaveUp(unittest.TestCase):

    def test_the_watchdog_giving_up_is_said_once_and_shown(self):
        import threading
        from src import capture
        self.addCleanup(reset_config)
        engine = capture.CaptureEngine(reset_config())
        engine._running = True
        stop = engine._stop_event = threading.Event()
        engine._thread = SimpleNamespace(is_alive=lambda: False)
        engine._restart_count = engine._max_restarts
        waits = iter([False, False, False, True])
        stop.wait = lambda timeout=None: next(waits)
        with self.assertLogs('NetSentinel.Capture', level='ERROR') as logs:
            engine._watchdog_loop(stop)
        self.assertEqual(sum('exceeded max restarts' in line for line in logs.output), 1)
        self.assertTrue(engine.is_running)          # the run is not over until Stop
        self.assertIn('Packet capture stopped after failing 10 times', engine.capture_problem())
        self.assertTrue(engine.get_stats()['capture_stopped'])
        app = _bare_app()
        app.capture_engine = engine
        self.assertIn('Packet capture stopped', app.problems()[0])


class TestDiskAndNotifications(unittest.TestCase):

    def test_little_free_space_where_captures_go(self):
        app = _bare_app()
        app._disk_cache = (time.monotonic(), {'alert_captures': 0, 'review': None, 'logs': 0,
                                              'free': 1500 << 20, 'floor_mb': 1024})
        [problem] = app.problems()
        self.assertIn('Only 1.5 GB is free', problem)
        self.assertIn('capture.alert_min_free_mb', problem)

    def test_folders_are_measured_once_in_a_while(self):
        app = _bare_app()
        del app._disk_cache
        folder = tempfile.mkdtemp(dir=_test_support.TEST_HOME)
        os.makedirs(os.path.join(folder, 'sub'))
        for name, size in (('a.pcap', 100), (os.path.join('sub', 'b.pcap'), 50)):
            with open(os.path.join(folder, name), 'wb') as f:
                f.write(b'\0' * size)
        app.pcap_writer = SimpleNamespace(alert_dir=folder)
        app.review = SimpleNamespace(directory=os.path.join(folder, 'none-here'))
        disk = app._health_disk(now=1000.0)
        self.assertEqual((disk['alert_captures'], disk['review']), (150, 0))
        self.assertIsNotNone(disk['free'])
        with open(os.path.join(folder, 'c.pcap'), 'wb') as f:
            f.write(b'\0' * 10)
        self.assertEqual(app._health_disk(now=1010.0)['alert_captures'], 150)   # cached
        self.assertEqual(app._health_disk(now=1200.0)['alert_captures'], 160)

    def test_failing_notifications(self):
        notifier = SimpleNamespace(status=lambda: {
            'enabled': True, 'channels': ['webhook'], 'last_error': 'webhook: timed out',
            'last_sent': 0})
        [problem] = _bare_app(notifier=notifier).problems()
        self.assertIn('Notifications are failing (webhook: timed out)', problem)
        notifier.status = lambda: {'enabled': False, 'last_error': 'webhook: timed out'}
        self.assertEqual(_bare_app(notifier=notifier).problems(), [])


class TestHealthRows(_CleanSaves):

    def test_rows(self):
        stats = _stats(1.0, 10000, driver=100, cap=10, queue=20, sampled=70, shed=900)
        stats['packets_duplicate'] = 5
        rows = presentation.health_rows(
            stats, disk={'alert_captures': 2048, 'review': None, 'logs': 1 << 20,
                         'free': 50 << 30, 'floor_mb': 1024},
            last_saved=1000.0, now=1600.0,
            notify={'enabled': True, 'channels': ['email'], 'last_error': '',
                    'last_sent': 1500.0},
            autostart={'supported': True, 'enabled': True, 'this_copy': True})
        values = {label: value for label, value, hint in rows}
        self.assertTrue(all(len(row) == 3 and row[2] for row in rows))
        self.assertEqual(values['Packets inspected'], '89% of 10.1K')
        self.assertEqual(values['Dropped by the driver'], '100 (0.99%)')
        self.assertEqual(values['Duplicates dropped'], '5')
        self.assertEqual(values['Bulk not inspected'], '900')
        self.assertEqual(values['Alert captures'], '2.0 KB')
        self.assertEqual(values['Review folder'], 'Review mode is off')
        self.assertEqual(values['Free space'], '50.0 GB')
        self.assertTrue(values['State last saved'].endswith('(10m ago)'))
        self.assertTrue(values['Notifications'].startswith('On (email), last sent '))
        self.assertEqual(values['Start at sign-in'], 'On')

    def test_unknowns(self):
        values = dict((label, value) for label, value, _ in presentation.health_rows(
            {}, notify={'enabled': False}, autostart={'supported': False}))
        self.assertEqual(values['Dropped by the driver'], 'Not reported by this capture driver')
        self.assertEqual(values['Packets inspected'], 'None yet')
        self.assertEqual(values['State last saved'], 'Not yet in this run')
        self.assertEqual(values['Notifications'], 'Off')
        self.assertNotIn('Start at sign-in', values)

    def test_the_app_puts_it_together_and_asks_schtasks_once_a_minute(self):
        app = _bare_app(stats=_stats(1.0, 10))
        del app._autostart_cache
        with mock.patch('src.autostart.status', return_value={
                'supported': True, 'enabled': False}) as status:
            for _ in range(5):
                health = app.health()
            self.assertEqual(status.call_count, 1)
            app._autostart_cache = (app._autostart_cache[0] - 61, app._autostart_cache[1])
            app.health()
            self.assertEqual(status.call_count, 2)
        self.assertEqual(health['problems'], [])
        self.assertIn(('Start at sign-in', 'Off'), [row[:2] for row in health['rows']])


class TestNotificationsOnTheThreatDataPage(unittest.TestCase):
    """G4: a row like VirusTotal's: off, or on with what it last did. No
    address, no key."""

    def rows(self, **notify):
        from src import data_sources
        from src.notify import Notifier
        values = {'notify.' + k: v for k, v in notify.items()}
        notifier = Notifier(_Config(**values))
        app = SimpleNamespace(notifier=notifier)
        with mock.patch.object(data_sources, '_bundled', return_value=[]), \
                mock.patch.object(data_sources, '_hash_lists', return_value={}), \
                mock.patch.object(data_sources, '_geoip', return_value={}):
            rows = data_sources.collect(app)
        return notifier, [r for r in rows if r.get('name') == 'notifications']

    def test_off(self):
        _, [row] = self.rows()
        self.assertEqual(row['state'], 'off')

    def test_on_then_failing_never_naming_the_address(self):
        secret = 'https://hooks.example.com/services/T000/B000/dummytoken'
        notifier, [row] = self.rows(enabled=True, webhook_url=secret,
                                    email_to='owner@example.com')
        self.assertEqual(row['state'], 'ok')
        self.assertIn('HIGH and above, by webhook and email', row['note'])
        notifier.stats.update(sent=3, failed=1, last_sent=1_700_000_000.0,
                              last_error='webhook: timed out')
        from src import data_sources
        row = data_sources.notifications(notifier.status())
        self.assertEqual(row['state'], 'failed')
        self.assertIn('webhook: timed out', row['note'])
        self.assertEqual((row['entries'], row['updated']), (3, 1_700_000_000.0))
        text = repr(row)
        for part in ('hooks.example.com', 'dummytoken', 'owner@example.com'):
            self.assertNotIn(part, text)


class TestOldLogsGo(unittest.TestCase):
    """G5: a log file a start day, never removed."""

    def test_only_its_own_old_logs_in_its_folder(self):
        import main
        folder = tempfile.mkdtemp(dir=_test_support.TEST_HOME)
        now = time.time()
        old, recent = now - 40 * 86400, now - 5 * 86400
        files = {'netsentinel_20261001.log': old, 'netsentinel_20261210.log': recent,
                 'netsentinel_20261001.log.bak': old, 'other_20261001.log': old,
                 'notes.txt': old}
        for name, when in files.items():
            path = os.path.join(folder, name)
            with open(path, 'w', encoding='utf-8') as f:
                f.write('x')
            os.utime(path, (when, when))
        os.makedirs(os.path.join(folder, 'netsentinel_20260101.log'))    # a folder, kept
        inner = os.path.join(folder, 'sub')
        os.makedirs(inner)
        with open(os.path.join(inner, 'netsentinel_20260101.log'), 'w', encoding='utf-8') as f:
            f.write('x')
        os.utime(os.path.join(inner, 'netsentinel_20260101.log'), (old, old))
        self.assertEqual(main.prune_old_logs(folder, now=now), 1)
        self.assertEqual(sorted(os.listdir(folder)), sorted(
            set(files) - {'netsentinel_20261001.log'} | {'netsentinel_20260101.log', 'sub'}))
        self.assertTrue(os.path.exists(os.path.join(inner, 'netsentinel_20260101.log')))
        self.assertEqual(main.prune_old_logs(os.path.join(folder, 'missing'), now=now), 0)


if __name__ == '__main__':
    unittest.main()

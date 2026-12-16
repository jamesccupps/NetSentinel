"""
What is kept across a restart, and what happens when it cannot be read.
=======================================================================
From the review of 2026-12-16:

- Incidents, learned devices and the baselines were written only at a clean
  stop. Windows restarting for updates is not one, so a week of them went.
- The learned baseline's entries were refreshed only while learning (two
  hours on the clock from the first launch), and pruned at every start when
  30 days old: a month after install it was empty for good.
- A state file that could not be read (one stray comma in a hand edit) was
  taken as empty or as the defaults, and the next save wrote that over it.
- Lowering alerts.max_stored kept the oldest alerts, not the newest.
- A review folder on a drive that was not there stopped the program starting.
"""

import json
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src import config as config_module  # noqa: E402
from src.alerts import AlertManager  # noqa: E402
from src.baseline_whitelist import BaselineWhitelist, ConfirmedFalsePositives  # noqa: E402
from src.config import Config, atomic_write_json, broken_state, set_aside  # noqa: E402
from src.ids_engine import Alert, Severity  # noqa: E402


def fresh_config():
    return _test_support.reset_config()


class _Scratch(unittest.TestCase):

    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp(prefix='ns_state_')
        self._broken_before = len(broken_state())
        self.addCleanup(self._clean)

    def _clean(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)
        with config_module._broken_lock:
            del config_module._broken_state[self._broken_before:]
            config_module._KEEP_AS_IS.clear()

    def path(self, name, text=None):
        p = os.path.join(self.dir, name)
        if text is not None:
            with open(p, 'w', encoding='utf-8') as f:
                f.write(text)
        return p

    def new_broken(self):
        return broken_state()[self._broken_before:]

    def aside(self, name):
        return [n for n in os.listdir(self.dir) if n.startswith(name + '.broken-')]


class TestTheLearnedBaselineLasts(unittest.TestCase):

    def learned(self):
        wl = BaselineWhitelist(fresh_config())
        wl._domains.clear()
        wl._ips.clear()
        wl.learned_for, wl.is_learning = 0.0, True
        return wl

    def test_learning_counts_monitoring_not_the_clock(self):
        wl = self.learned()
        wl.learning_start = time.time() - 30 * 86400        # installed a month ago
        wl.check_learning_complete(1000.0)                  # the first packet ever
        self.assertTrue(wl.is_learning)
        for second in range(1001, 1000 + int(wl.learning_duration) + 2, 30):
            wl.check_learning_complete(float(second))
        self.assertFalse(wl.is_learning)

    def test_time_switched_off_is_not_time_spent_learning(self):
        wl = self.learned()
        wl.check_learning_complete(1000.0)
        wl.check_learning_complete(1010.0)
        wl.check_learning_complete(1010.0 + 86400)          # the next day
        self.assertEqual(wl.learned_for, 10.0)
        self.assertTrue(wl.is_learning)

    def test_what_was_learned_and_is_still_seen_survives_the_pruning(self):
        wl = self.learned()
        long_ago = time.time() - 45 * 86400
        for _ in range(3):
            wl.observe_dns('192.168.10.5', 'mail.example.com', long_ago)
            wl.observe_connection('192.168.10.5', '203.0.113.7', 443, long_ago)
            wl.observe_dns('192.168.10.5', 'gone.example.org', long_ago)
        wl.learned_for, wl.is_learning = wl.learning_duration, False
        wl.touch('imap.example.com', '203.0.113.7')         # seen again today
        wl.prune_stale(max_age_days=30)
        self.assertTrue(wl.is_learned_domain('mail.example.com'))
        self.assertTrue(wl.is_learned_ip('203.0.113.7'))
        self.assertFalse(wl.is_learned_domain('gone.example.org'))

    def test_seeing_something_new_after_learning_teaches_nothing(self):
        wl = self.learned()
        wl.learned_for, wl.is_learning = wl.learning_duration, False
        for _ in range(5):
            wl.touch('c2.example.net', '198.51.100.9')
        self.assertFalse(wl.is_learned_domain('c2.example.net'))
        self.assertFalse(wl.is_learned_ip('198.51.100.9'))

    def test_a_month_switched_off_prunes_nothing(self):
        wl = self.learned()
        then = time.time() - 60 * 86400
        for _ in range(3):
            wl.observe_dns('192.168.10.5', 'mail.example.com', then)
        wl.prune_stale(max_age_days=30)
        self.assertTrue(wl.is_learned_domain('mail.example.com'))

    def test_the_app_keeps_the_baseline_fresh_after_learning(self):
        import inspect
        from src.app import NetSentinelApp
        source = inspect.getsource(NetSentinelApp._on_packet)
        self.assertIn('self.baseline_whitelist.touch(', source)
        self.assertLess(source.index('if self.baseline_whitelist.is_learning:'),
                        source.index('self.baseline_whitelist.touch('))

    def test_a_baseline_the_old_pruning_emptied_is_learned_again(self):
        wl = self.learned()
        wl.learning_start = time.time() - 200 * 86400
        wl.observe_dns('192.168.10.5', 'one.example.com')
        wl.learned_for = 0.0
        wl.save()
        with open(wl._db_path, encoding='utf-8') as f:
            data = json.load(f)
        del data['learned_for']                             # as 1.19 wrote it
        data['is_learning'] = False
        with open(wl._db_path, 'w', encoding='utf-8') as f:
            json.dump(data, f)
        again = BaselineWhitelist(fresh_config())
        self.assertTrue(again.is_learning)
        os.remove(wl._db_path)

    def test_a_full_baseline_from_an_older_version_is_kept_as_learned(self):
        wl = self.learned()
        for n in range(25):
            wl.observe_dns('192.168.10.5', f'site{n}.example')
        wl.save()
        with open(wl._db_path, encoding='utf-8') as f:
            data = json.load(f)
        del data['learned_for']
        with open(wl._db_path, 'w', encoding='utf-8') as f:
            json.dump(data, f)
        again = BaselineWhitelist(fresh_config())
        self.assertFalse(again.is_learning)
        os.remove(wl._db_path)


class TestLearnedDataIsSavedWhileRunning(unittest.TestCase):

    def app(self):
        from src.app import NetSentinelApp
        app = NetSentinelApp.__new__(NetSentinelApp)
        self.saved = []
        for name in ('device_learner', 'baseline_whitelist', 'alert_correlator'):
            setattr(app, name, mock.Mock(save=lambda n=name: self.saved.append(n)))
        app.ml_engine = mock.Mock()
        app.ml_engine.baseline.save = lambda: self.saved.append('ml')
        return app

    def test_one_call_saves_devices_incidents_and_baselines(self):
        app = self.app()
        app.save_learned()
        self.assertEqual(sorted(self.saved),
                         ['alert_correlator', 'baseline_whitelist', 'device_learner', 'ml'])
        self.assertAlmostEqual(app._learned_saved, time.time(), delta=5)

    def test_one_failing_does_not_stop_the_others(self):
        app = self.app()
        app.device_learner.save = mock.Mock(side_effect=OSError('disk full'))
        with self.assertLogs('NetSentinel.App', level='WARNING'):
            app.save_learned()
        self.assertIn('alert_correlator', self.saved)

    def test_the_analysis_loop_saves_them_every_few_minutes(self):
        import inspect
        from src import app as app_module
        loop = inspect.getsource(app_module.NetSentinelApp._analysis_loop)
        self.assertIn('LEARNED_SAVE_EVERY_SEC', loop)
        self.assertIn('self.save_learned()', loop)
        self.assertLessEqual(app_module.LEARNED_SAVE_EVERY_SEC, 600)

    def test_a_stop_and_a_session_end_save_the_same_things(self):
        import inspect
        from src.app import NetSentinelApp
        self.assertIn('self.save_state()', inspect.getsource(NetSentinelApp._stop_monitoring))
        state = inspect.getsource(NetSentinelApp.save_state)
        for part in ('save_alerts', 'save_learned', 'uploads.save', 'exposures.save',
                     'forensics_db.flush'):
            self.assertIn(part, state)


class TestWindowsEndingTheSession(unittest.TestCase):

    def test_the_window_saves_when_windows_says_the_session_is_ending(self):
        gui = _test_support.import_gui(self)
        import inspect
        self.assertIn('self.root.protocol("WM_SAVE_YOURSELF", self._session_ending)',
                      inspect.getsource(gui.NetSentinelGUI.run))
        window = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        window.app = mock.Mock()
        window._session_ending()
        window.app.save_state.assert_called_once_with()

    def test_a_failed_save_then_does_not_raise_into_tk(self):
        gui = _test_support.import_gui(self)
        window = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        window.app = mock.Mock()
        window.app.save_state.side_effect = OSError('disk full')
        with self.assertLogs('NetSentinel.GUI', level='ERROR'):
            window._session_ending()


class TestAnUnreadableFileIsSetAside(_Scratch):

    def test_it_is_kept_under_another_name_and_reported(self):
        p = self.path('alerts.json', '[{"rule_id": "X",]')
        with self.assertLogs('NetSentinel.Config', level='ERROR'):
            where = set_aside(p, 'a stray comma', 'alert history')
        self.assertFalse(os.path.exists(p))
        with open(where, encoding='utf-8') as f:
            self.assertEqual(f.read(), '[{"rule_id": "X",]')
        [entry] = self.new_broken()
        self.assertEqual((entry['file'], entry['what']), ('alerts.json', 'alert history'))
        self.assertEqual(entry['set_aside_as'], os.path.basename(where))

    def test_what_cannot_be_set_aside_is_not_saved_over(self):
        p = self.path('alerts.json', 'not json')
        with mock.patch.object(config_module.os, 'replace', side_effect=PermissionError('in use')), \
                self.assertLogs('NetSentinel.Config', level='ERROR'):
            self.assertIsNone(set_aside(p, 'unreadable'))
        with self.assertRaises(OSError):
            atomic_write_json(p, [])
        with open(p, encoding='utf-8') as f:
            self.assertEqual(f.read(), 'not json')

    def test_alerts(self):
        cfg = fresh_config()
        manager = AlertManager(cfg)
        manager.db_path = self.path('alerts.json', '[{"rule_id": "PORT-SCAN", "severity": "HIGH"},')
        with self.assertLogs('NetSentinel.Config', level='ERROR'):
            manager._load_alerts()
        self.assertEqual(len(self.aside('alerts.json')), 1)
        manager.save_alerts()                               # the autosave that followed
        with open(os.path.join(self.dir, self.aside('alerts.json')[0]), encoding='utf-8') as f:
            self.assertIn('PORT-SCAN', f.read())            # what was there is still there

    def test_settings(self):
        p = self.path('config.json', '{"syslog": {"enabled": true,}}')
        with mock.patch.object(config_module, 'CONFIG_FILE', p), \
                self.assertLogs('NetSentinel.Config', level='ERROR'):
            cfg = Config().load()
            self.assertFalse(cfg.get('syslog', 'enabled'))  # the defaults, and it says so
            cfg.save()
        [name] = self.aside('config.json')
        with open(os.path.join(self.dir, name), encoding='utf-8') as f:
            self.assertIn('"enabled": true', f.read())
        self.assertIn('settings', self.new_broken()[0]['what'])

    def test_verdicts(self):
        good = [{'rule_id': 'DNS-BAD-TLD', 'kind': 'domain', 'value': 'example.xyz'}]
        p = self.path('confirmed_false_positives.json', json.dumps(good))
        store = ConfirmedFalsePositives(p)                  # written by hand: no 'added'
        self.assertEqual(len(store.entries()), 1)
        time.sleep(0.05)
        with open(p, 'w', encoding='utf-8') as f:
            f.write(json.dumps(good)[:-1] + ',]')           # a hand edit gone wrong
        os.utime(p, (time.time() + 5, time.time() + 5))
        with self.assertLogs('NetSentinel.Config', level='ERROR') as logs:
            for _ in range(20):
                store.entries()
        self.assertEqual(len(logs.output), 1)               # once, not per alert checked
        self.assertEqual(len(store.entries()), 1)           # the verdicts stay in force
        self.assertEqual(len(self.aside('confirmed_false_positives.json')), 1)

    def test_exposures(self):
        from src.exposures import ExposureRegistry
        p = self.path('exposures.json', '{"entries": [')
        registry = ExposureRegistry()
        with self.assertLogs('NetSentinel.Config', level='ERROR'):
            registry.attach(p)
        self.assertEqual(len(self.aside('exposures.json')), 1)

    def test_the_app_says_so_in_words(self):
        from src.app import NetSentinelApp
        app = NetSentinelApp.__new__(NetSentinelApp)
        app.review_problem = 'Review mode is off: its folder cannot be used (gone).'
        app.capture_engine = mock.Mock(capture_problem=lambda: '')
        with self.assertLogs('NetSentinel.Config', level='ERROR'):
            set_aside(self.path('config.json', '{'), 'cut short', 'settings (now the defaults)')
        # Not by position: the disk or a save elsewhere can add sentences.
        problems = app.problems()
        [broken] = [p for p in problems if 'config.json could not be read' in p][-1:]
        self.assertIn('config.json.broken-', broken)
        self.assertLess(problems.index(broken), problems.index(app.review_problem))


class TestSavingAtOnce(_Scratch):

    def test_two_saves_of_one_file_at_once_both_work(self):
        p = self.path('state.json')
        errors = []

        def save(n):
            try:
                for i in range(40):
                    atomic_write_json(p, {'writer': n, 'i': i, 'pad': 'x' * 2000})
            except Exception as e:
                errors.append(e)
        threads = [threading.Thread(target=save, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        with open(p, encoding='utf-8') as f:
            self.assertIn('writer', json.load(f))
        self.assertEqual([n for n in os.listdir(self.dir) if n.endswith('.tmp')], [])


class TestAlertsKept(_Scratch):

    def alerts(self, n):
        out = []
        for i in range(n):
            a = Alert('PORT-SCAN', Severity.HIGH, f'alert {i}', 'demo', src_ip='203.0.113.9')
            a.timestamp = 1_700_000_000.0 + i
            out.append(a)
        return out

    def test_a_lower_limit_keeps_the_newest(self):
        cfg = fresh_config()
        manager = AlertManager(cfg)
        manager._alerts.clear()
        for a in self.alerts(10):
            manager._alerts.appendleft(a)                   # newest first, as add_alert keeps them
        manager.db_path = self.path('alerts.json')
        manager.save_alerts()
        # The lower limit is set on the object, not in the config the whole
        # test run shares: saved there, a later module's AlertManager kept 3.
        smaller = AlertManager.__new__(AlertManager)
        smaller.__dict__.update(manager.__dict__)
        from collections import deque
        smaller.max_stored, smaller._alerts = 3, deque(maxlen=3)
        smaller._load_alerts()
        self.assertEqual([a.title for a in smaller._alerts], ['alert 9', 'alert 8', 'alert 7'])

    def test_an_acknowledgement_is_written_within_seconds(self):
        from src import alerts as alerts_module
        manager = AlertManager(fresh_config())
        manager._alerts.clear()
        [alert] = self.alerts(1)
        manager._alerts.append(alert)
        manager.db_path = self.path('alerts.json')
        with mock.patch.object(alerts_module, 'SAVE_SOON_SEC', 0.05):
            self.assertTrue(manager.acknowledge_alert(alert.id))
            manager.acknowledge_all()                       # a second change: still one write
            deadline = time.time() + 5
            while not os.path.exists(manager.db_path) and time.time() < deadline:
                time.sleep(0.02)
        with open(manager.db_path, encoding='utf-8') as f:
            self.assertTrue(json.load(f)[0]['acknowledged'])


class TestAReviewFolderThatIsNotThere(unittest.TestCase):

    def test_the_program_still_starts_and_says_why_review_is_off(self):
        import inspect
        from src.app import NetSentinelApp
        source = inspect.getsource(NetSentinelApp.__init__)
        guarded = source[source.index('if review_dir:'):]
        self.assertIn('except OSError', guarded)
        self.assertIn('self.review_problem', guarded)

    def test_the_recorder_itself_still_refuses_a_missing_drive(self):
        from src.review import ReviewRecorder
        missing = os.path.join(_test_support.TEST_HOME, 'a-file-not-a-folder')
        with open(missing, 'w', encoding='utf-8') as f:
            f.write('x')
        with self.assertRaises(OSError):
            ReviewRecorder(os.path.join(missing, 'review'), None)


if __name__ == '__main__':
    unittest.main()

"""
Notifications, from the desktop window's Settings.
==================================================
src/notify.py could send alerts to a webhook or by email, but only by editing
config.json. Settings now has every notify setting, the webhook address and
mail password masked like the other keys, the reason an address cannot be
used under its field, Save applying them at once, and Send test, which sends
with what is in the form, after the same checks, off the Tk thread.

The notifier is a fake here: no test sends anything anywhere. Every message
box is patched: none may open on the owner's screen.
"""

import os
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src import notify  # noqa: E402

gui = _test_support.import_gui()       # None where tkinter cannot be imported

HOOK = 'https://hooks.example.com/abc'


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestTheChecks(unittest.TestCase):

    def check(self, raw):
        reasons = {}
        values, bad = gui.settings_from_form(raw, reasons)
        return values, bad, reasons

    def test_a_webhook_that_cannot_be_used_says_why(self):
        _values, bad, why = self.check({'notify.webhook_url': 'http://hooks.example.com/x'})
        self.assertEqual(bad, ['notify.webhook_url'])
        self.assertEqual(why['notify.webhook_url'],
                         notify.webhook_problem('http://hooks.example.com/x'))
        values, bad, _ = self.check({'notify.webhook_url': HOOK})
        self.assertEqual((values, bad), ({'notify.webhook_url': HOOK}, []))
        values, bad, _ = self.check({'notify.webhook_url': ''})
        self.assertEqual(bad, [])

    def test_mail_settings(self):
        values, bad, _ = self.check({'notify.email_to': 'me@example.com',
                                     'notify.smtp_host': 'mail.example.com',
                                     'notify.smtp_port': '465', 'notify.max_per_hour': '20'})
        self.assertEqual(bad, [])
        self.assertEqual(values['notify.smtp_port'], 465)
        _values, bad, _ = self.check({'notify.email_to': 'me', 'notify.smtp_host': 'my server',
                                      'notify.smtp_port': '0', 'notify.max_per_hour': '5000'})
        self.assertEqual(sorted(bad), ['notify.email_to', 'notify.max_per_hour',
                                       'notify.smtp_host', 'notify.smtp_port'])


class _NowThread:
    def __init__(self, target=None, name=None, daemon=None, args=()):
        self._target, self._args = target, args

    def start(self):
        self._target(*self._args)


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestTheCard(unittest.TestCase):

    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError as e:           # no display (GitHub's Linux runners)
            self.skipTest(f'no display for Tk: {e}')
        self.root.withdraw()
        for name in ('showerror', 'showinfo', 'showwarning'):
            patcher = mock.patch.object(gui.messagebox, name)
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(gui.messagebox, 'askyesno', return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(gui, 'threading', SimpleNamespace(
            Thread=_NowThread, Lock=threading.Lock))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.sent = []
        self.answer = ''
        test = self

        class _FakeNotifier:
            def __init__(self, config):
                self.config = config

            def send_test(self):
                test.sent.append({k: self.config.get('notify', k, default=None) for k in
                                  ('webhook_url', 'webhook_format', 'email_to', 'smtp_port',
                                   'smtp_password', 'include_details')})
                return test.answer

        patcher = mock.patch.object(notify, 'Notifier', _FakeNotifier)
        patcher.start()
        self.addCleanup(patcher.stop)

        self.saved = {}
        g = self.g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.root = self.root
        g._ui = gui.MainThreadCalls()
        g.app = SimpleNamespace(
            config=SimpleNamespace(
                get=lambda *a, default=None: default,
                set=lambda *a, save=True: self.saved.__setitem__(a[:-1], a[-1]),
                save=mock.Mock()),
            notifier=SimpleNamespace(configure=mock.Mock()))
        g._setting_widgets, g._setting_labels, g._secret_widgets = {}, {}, {}
        frame = tk.Frame(self.root)
        g._build_notify_settings(frame)
        g._blacklist_text = tk.Text(frame)

    def tearDown(self):
        _test_support.destroy_tk(self)

    def type_into(self, key, text):
        entry = self.g._setting_widgets.get(key) or self.g._secret_widgets[key]
        entry.delete(0, 'end')
        entry.insert(0, text)
        entry.event_generate('<KeyRelease>')

    def test_every_setting_is_on_the_form(self):
        from src.config import DEFAULT_CONFIG
        shown = set(self.g._setting_widgets) | set(self.g._secret_widgets)
        self.assertEqual(shown, {f'notify.{k}' for k in DEFAULT_CONFIG['notify']})
        for key in ('notify.webhook_url', 'notify.smtp_password'):
            self.assertEqual(self.g._secret_widgets[key].cget('show'), '•')

    def test_the_webhooks_problem_shows_under_it(self):
        self.type_into('notify.webhook_url', 'http://hooks.example.com/x')
        self.g._show_webhook_problem()
        problem = self.g._webhook_problem.cget('text')
        self.assertEqual(problem, notify.webhook_problem('http://hooks.example.com/x'))
        self.assertNotIn('hooks.example.com', problem)
        self.type_into('notify.webhook_url', HOOK)
        self.g._show_webhook_problem()
        self.assertEqual(self.g._webhook_problem.cget('text'), '')

    def test_send_test_sends_what_is_in_the_form(self):
        self.type_into('notify.webhook_url', HOOK)
        self.type_into('notify.smtp_port', '2525')
        self.g._notify_send_test()
        self.g._ui.run_pending()
        self.assertEqual(self.sent[0]['webhook_url'], HOOK)
        self.assertEqual(self.sent[0]['smtp_port'], 2525)
        self.assertEqual(self.g._notify_test_result.cget('text'), 'Sent.')

    def test_send_test_says_why_not(self):
        self.answer = 'webhook: the server answered 404'
        self.type_into('notify.webhook_url', HOOK)
        self.g._notify_send_test()
        self.g._ui.run_pending()
        self.assertIn('the server answered 404', self.g._notify_test_result.cget('text'))

    def test_send_test_checks_the_form_first(self):
        self.type_into('notify.webhook_url', 'ftp://hooks.example.com/x')
        self.g._notify_send_test()
        self.g._ui.run_pending()
        self.assertEqual(self.sent, [])
        said = self.g._notify_test_result.cget('text')
        self.assertIn('Webhook address', said)
        self.assertNotIn('hooks.example.com', said)

    def test_saving_applies_at_once(self):
        self.type_into('notify.webhook_url', HOOK)
        self.type_into('notify.smtp_password', '12345')
        self.g._save_settings()
        self.assertEqual(self.saved[('notify', 'webhook_url')], HOOK)
        self.assertEqual(self.saved[('notify', 'smtp_password')], '12345')
        self.g.app.notifier.configure.assert_called_once_with(self.g.app.config)

    def test_a_bad_webhook_is_not_saved_and_not_repeated(self):
        self.type_into('notify.webhook_url', 'http://hooks.example.com/secret-token')
        self.g._save_settings()
        self.assertEqual(self.saved, {})
        message = self.showerror.call_args[0][1]
        self.assertIn('Webhook address', message)
        self.assertNotIn('secret-token', message)
        self.g.app.notifier.configure.assert_not_called()


if __name__ == '__main__':
    unittest.main()

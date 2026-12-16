"""
False-positive verdicts, from the desktop window.
=================================================
A "False positive" click silences that rule for the alert's whole
registrable domain (or its address) until removed, and the window neither
said what it would silence nor listed what was silenced: only the browser
dashboard could take one back. Now the question names what will be silenced
and where to undo it, the answer says what was, and the Alerts tab opens a
"Silenced by your verdicts" list with Remove.

Every message box is patched, and every window made here is withdrawn as it
is made: none may open on the owner's screen.
"""

import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src import presentation  # noqa: E402
from src.baseline_whitelist import ConfirmedFalsePositives  # noqa: E402

gui = _test_support.import_gui()       # None where tkinter cannot be imported

ALERT = {'id': 7, 'rule_id': 'IOC-DGA', 'title': 'Odd name', 'severity': 'MEDIUM',
         'src_ip': '192.168.10.5', 'dst_ip': '203.0.113.9',
         'evidence': {'tls_sni': 'cdn7.assets.example.com'}}


class TestTheWords(unittest.TestCase):

    def test_what_a_verdict_silences(self):
        self.assertIn('example.com', presentation.verdict_subject('domain', 'example.com'))
        self.assertIn('every name under it', presentation.verdict_subject('domain', 'example.com'))
        self.assertEqual(presentation.verdict_subject('dst_ip', '203.0.113.9'),
                         'the address 203.0.113.9')
        self.assertLess(len(presentation.verdict_subject('domain', 'a' * 5000)), 200)

    def test_a_remote_service_verdict_names_the_service_and_the_device(self):
        """device_service's value is "<device>|<service id>": shown raw it read
        "device_service 192.168.10.5|anydesk.com"."""
        self.assertEqual(presentation.verdict_subject('device_service', '192.168.10.5|anydesk.com'),
                         'AnyDesk on 192.168.10.5')
        self.assertEqual(
            presentation.verdict_subject('device_service', '00:00:5e:00:53:20|ngrok-agent.com'),
            'ngrok on 00:00:5e:00:53:20')
        # A service no longer in the table: its id, not nothing.
        self.assertEqual(presentation.verdict_subject('device_service', '192.168.10.5|gone.example'),
                         'gone.example on 192.168.10.5')
        self.assertLess(len(presentation.verdict_subject('device_service', 'a' * 5000 + '|x')), 200)

    def test_every_kind_reads_as_words(self):
        for kind, value, said in (
                ('domain', 'example.com', 'example.com and every name under it'),
                ('src_ip', '192.168.10.5', 'the address 192.168.10.5'),
                ('dst_ip', '203.0.113.9', 'the address 203.0.113.9')):
            self.assertEqual(presentation.verdict_subject(kind, value), said)
        # SYN-FLOOD-TARGET's subject is the address flooded (TARGET_IS_SUBJECT).
        from src.baseline_whitelist import alert_subjects
        [(kind, value)] = alert_subjects({'rule_id': 'SYN-FLOOD-TARGET', 'src_ip': '198.51.100.7',
                                          'dst_ip': '192.168.10.5', 'evidence': {}})
        self.assertEqual(presentation.verdict_subject(kind, value), 'the address 192.168.10.5')

    def test_the_rows_newest_first(self):
        entries = [
            {'rule_id': 'IOC-DGA', 'kind': 'domain', 'value': 'example.com', 'note': '',
             'added': 1_700_000_000, 'names_this_pc': False},
            {'rule_id': 'PORT-SCAN', 'kind': 'src_ip', 'value': '192.168.10.2',
             'note': 'n' * 2000, 'names_this_pc': True},
        ]
        rows = presentation.verdict_rows(entries)
        self.assertEqual([key for key, _ in rows], [
            ConfirmedFalsePositives.key('PORT-SCAN', 'src_ip', '192.168.10.2'),
            ConfirmedFalsePositives.key('IOC-DGA', 'domain', 'example.com')])
        rule, what, since, note = rows[0][1]
        self.assertIn('no longer applies', what)
        self.assertEqual(since, '')
        self.assertLess(len(note), 300)
        self.assertTrue(rows[1][1][2].startswith('2023-'))


class _Store:
    key = staticmethod(ConfirmedFalsePositives.key)

    def __init__(self, entries):
        self._entries = {self.key(e['rule_id'], e['kind'], e['value']): e for e in entries}
        self.removed = []

    def entries(self):
        return [dict(e, names_this_pc=False) for e in self._entries.values()]

    def remove(self, key):
        self.removed.append(key)
        return self._entries.pop(key, None) is not None


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestTheWindow(unittest.TestCase):

    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError as e:           # no display (GitHub's Linux runners)
            self.skipTest(f'no display for Tk: {e}')
        self.root.withdraw()

        class _Hidden(tk.Toplevel):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                self.withdraw()

        patcher = mock.patch.object(gui.tk, 'Toplevel', _Hidden)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in ('showerror', 'showinfo', 'showwarning'):
            patcher = mock.patch.object(gui.messagebox, name)
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)
        self.answers = []
        patcher = mock.patch.object(gui.messagebox, 'askyesno',
                                    side_effect=lambda *a, **k: self.answers.pop(0))
        self.askyesno = patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        _test_support.destroy_tk(self)

    def test_the_question_names_what_is_silenced_and_the_answer_says_it(self):
        import tkinter as tk
        app = SimpleNamespace(record_verdict=mock.Mock(return_value={
            'rule_id': 'IOC-DGA', 'kind': 'domain', 'value': 'example.com'}))
        actions = gui.AlertActions(app)
        window = gui.AlertDetailWindow.__new__(gui.AlertDetailWindow)
        window._alert_dict, window._actions, window.win = ALERT, actions, self.root
        window._judgement, window._judge_buttons = tk.Label(self.root), []
        self.answers = [True]
        with mock.patch('src.baseline_whitelist.this_machines_addresses',
                        lambda: frozenset({'192.168.10.5'})):
            window._judge('false_positive')
        question = self.askyesno.call_args[0][1]
        self.assertIn('IOC-DGA', question)
        self.assertIn('example.com', question)
        self.assertNotIn('cdn7', question)
        self.assertIn('Silenced by your verdicts', question)
        app.record_verdict.assert_called_once_with(7, 'false_positive')
        said = window._judgement.cget('text')
        self.assertIn('example.com', said)
        self.assertIn('IOC-DGA', said)

    def test_saying_no_records_nothing(self):
        import tkinter as tk
        app = SimpleNamespace(record_verdict=mock.Mock())
        window = gui.AlertDetailWindow.__new__(gui.AlertDetailWindow)
        window._alert_dict, window._actions, window.win = ALERT, gui.AlertActions(app), self.root
        window._judgement, window._judge_buttons = tk.Label(self.root), []
        self.answers = [False]
        window._judge('false_positive')
        app.record_verdict.assert_not_called()

    def test_the_list_and_remove(self):
        store = _Store([
            {'rule_id': 'IOC-DGA', 'kind': 'domain', 'value': 'example.com', 'note': 'CDN',
             'added': 1_700_000_000},
            {'rule_id': 'PORT-SCAN', 'kind': 'src_ip', 'value': '192.168.10.2',
             'added': 1_700_000_100}])
        g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.root = self.root
        g.app = SimpleNamespace(baseline_whitelist=SimpleNamespace(confirmed=store))
        g._show_verdicts()
        tree = g._verdict_tree
        rows = [tree.item(i, 'values') for i in tree.get_children()]
        self.assertEqual([r[0] for r in rows], ['PORT-SCAN', 'IOC-DGA'])
        domain_row = tree.get_children()[1]
        tree.selection_set(domain_row)
        self.answers = [True]
        g._verdict_remove()
        self.assertEqual(store.removed, [store.key('IOC-DGA', 'domain', 'example.com')])
        self.assertIn('example.com', self.askyesno.call_args[0][1])
        self.assertEqual([tree.item(i, 'values')[0] for i in tree.get_children()],
                         ['PORT-SCAN'])

    def test_the_alerts_tab_opens_it(self):
        import inspect
        source = inspect.getsource(gui.NetSentinelGUI._build_alerts_tab)
        self.assertIn('command=self._show_verdicts', source)


if __name__ == '__main__':
    unittest.main()

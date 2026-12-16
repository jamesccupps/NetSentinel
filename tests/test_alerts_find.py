"""
Finding an alert in the desktop window.
=======================================
The Alerts tab had one control, an exact severity over the newest 1,000. Now it
searches the alert and its evidence, filters by rule and to open alerts, sorts
by a click on a column heading, and says how many match. Export wrote every
alert whatever the filter, and with nothing to write it wrote no file and still
reported success. The alert window was all Labels, so nothing in it could be
copied. Addresses are documentation ranges.
"""

import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from src import presentation as p  # noqa: E402
from src.ids_engine import Alert  # noqa: E402

gui = _test_support.import_gui()       # None where tkinter cannot be imported


def make_alerts():
    alerts = [
        Alert('PORT-SCAN', 'HIGH', 'Port scan', 'One host tried many ports.',
              src_ip='192.0.2.10', dst_ip='198.51.100.5', dst_port=22),
        Alert('DNS-TUNNEL', 'MEDIUM', 'Long DNS names', 'Odd names.',
              src_ip='192.0.2.11', dst_ip='198.51.100.53', dst_port=53,
              evidence={'process': 'chrome.exe', 'sample_domains': ['a.example.com']}),
        Alert('PORT-SCAN', 'LOW', 'Port scan', 'A few ports.',
              src_ip='192.0.2.12', dst_ip='198.51.100.6', dst_port=''),
        Alert('SYN-FLOOD', 'CRITICAL', 'SYN flood', 'Many SYNs.',
              src_ip='203.0.113.9', dst_ip='198.51.100.5', dst_port=443),
    ]
    for i, a in enumerate(alerts):
        a.timestamp = 1_800_000_000 + i
    alerts[0].acknowledged = True
    return alerts[::-1]                    # newest first, as the manager keeps them


class TestFilterAndSort(unittest.TestCase):

    def setUp(self):
        self.alerts = make_alerts()

    def test_rule_and_open_only(self):
        self.assertEqual(len(p.filter_alerts(self.alerts, rule='PORT-SCAN')), 2)
        self.assertEqual(len(p.filter_alerts(self.alerts, rule='PORT-SCAN', acknowledged=False)), 1)
        self.assertEqual(len(p.filter_alerts(self.alerts, rule='ALL')), 4)

    def test_search_reads_the_evidence(self):
        self.assertEqual([a.rule_id for a in p.filter_alerts(self.alerts, search='chrome')],
                         ['DNS-TUNNEL'])

    def test_sort_by_each_column_both_ways(self):
        for column in p.ALERT_SORT_KEYS:
            for descending in (True, False):
                with self.subTest(column=column, descending=descending):
                    out = p.sort_alerts(self.alerts, column, descending)
                    self.assertEqual(len(out), 4)
        by_sev = p.sort_alerts(self.alerts, 'severity', True)
        self.assertEqual([a.severity for a in by_sev], ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'])
        by_title = p.sort_alerts(self.alerts, 'title', False)
        self.assertEqual(by_title[0].title, 'Long DNS names')
        oldest = p.sort_alerts(self.alerts, 'time', False)
        self.assertEqual(oldest[0].rule_id, 'PORT-SCAN')

    def test_rules_offered(self):
        self.assertEqual(p.alert_rules(self.alerts), ['DNS-TUNNEL', 'PORT-SCAN', 'SYN-FLOOD'])

    def test_count_note(self):
        self.assertEqual(p.alerts_count_note(12, 3400, 1000), '12 of 3,400 alerts')
        self.assertEqual(p.alerts_count_note(1, 1, 1000), '1 alert')
        self.assertEqual(p.alerts_count_note(5000, 5000, 1000),
                         '5,000 alerts, the first 1,000 listed')

    def test_alert_as_text(self):
        a = self.alerts[2].to_dict()
        a['evidence']['big'] = 'x' * 50_000
        text = p.alert_text(a)
        self.assertIn('MEDIUM  Long DNS names', text)
        self.assertIn('From: 192.0.2.11', text)
        self.assertIn('To: 198.51.100.53:53', text)
        self.assertIn('    - a.example.com', text)
        self.assertIn('  process: chrome.exe', text)
        self.assertLess(len(text), 10_000)


class TestExportGiven(unittest.TestCase):

    def test_the_manager_writes_the_alerts_it_is_given(self):
        import copy
        import json
        from src.alerts import AlertManager
        from src.config import DEFAULT_CONFIG, Config
        config = Config.__new__(Config)
        config._data = copy.deepcopy(DEFAULT_CONFIG)
        config._data['alerts']['desktop_notifications'] = False    # no toast on this PC
        with mock.patch('src.alerts.AlertManager._load_alerts'):
            manager = AlertManager(config)
        for a in make_alerts():
            manager.add_alert(a)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, 'alerts.json')
            chosen = p.filter_alerts(manager.get_alerts(limit=100), rule='PORT-SCAN')
            self.assertEqual(manager.export_alerts(path, alerts=chosen), 2)
            with open(path, encoding='utf-8') as f:
                self.assertEqual({a['rule_id'] for a in json.load(f)}, {'PORT-SCAN'})


class FakeManager:
    def __init__(self, alerts):
        self.alerts = alerts
        self.max_stored = 5000
        self.exported = None

    def get_alerts(self, limit=100):
        return self.alerts[:limit]

    def export_alerts(self, filepath, format='json', alerts=None):
        self.exported = (filepath, format, list(alerts))
        return len(alerts)


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestAlertsTab(unittest.TestCase):

    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError as e:           # no display (GitHub's Linux runners)
            self.skipTest(f'no display for Tk: {e}')
        self.root.withdraw()
        self.manager = FakeManager(make_alerts())
        g = self.g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.root = self.root
        g.app = SimpleNamespace(alert_manager=self.manager)
        g._alert_actions = None
        g._update_recent_alerts = lambda: None
        frame = tk.Frame(self.root)
        g._build_alerts_tab(frame)

    def tearDown(self):
        _test_support.destroy_tk(self)

    def rules(self):
        table = self.g._alerts_table
        return [table.tree.set(i, 'rule') for i in table.tree.get_children()]

    def test_search_lists_what_matches_and_says_so(self):
        self.g._alert_search.set('scan')
        self.g._alerts_filter_changed()
        self.assertEqual(self.rules(), ['PORT-SCAN', 'PORT-SCAN'])
        self.assertEqual(self.g._alert_count.cget('text'), '2 of 4 alerts')

    def test_open_only_and_rule(self):
        self.g._alert_open_only.set(True)
        self.g._alert_rule.set('PORT-SCAN')
        self.g._alerts_filter_changed()
        self.assertEqual(self.rules(), ['PORT-SCAN'])
        self.g._fill_alert_rules()
        self.assertIn('DNS-TUNNEL', self.g._alert_rule.cget('values'))

    def test_a_heading_click_sorts_and_a_second_reverses(self):
        self.g._sort_alerts_by('severity')
        table = self.g._alerts_table
        sev = [table.tree.set(i, 'severity') for i in table.tree.get_children()]
        self.assertEqual(sev, ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'])
        self.g._sort_alerts_by('severity')
        sev = [table.tree.set(i, 'severity') for i in table.tree.get_children()]
        self.assertEqual(sev, ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'])

    def test_the_selection_holds_across_a_refresh(self):
        table = self.g._alerts_table
        picked = table.tree.get_children()[1]
        wanted = table._rows[picked]['id']
        table.tree.selection_set(picked)
        self.g._sort_alerts_by('rule')
        self.assertEqual(table.selected_id(), wanted)

    def test_a_new_alert_that_does_not_match_is_not_listed(self):
        self.g._alert_rule.set('SYN-FLOOD')
        self.g._alerts_filter_changed()
        new = Alert('ARP-SPOOF', 'HIGH', 'ARP spoof', 'd', src_ip='192.0.2.20')
        self.manager.alerts.insert(0, new)
        self.g._add_alerts_to_gui([new])
        self.g._refresh_alerts_display()     # what the pending refresh does
        self.assertEqual(self.rules(), ['SYN-FLOOD'])

    def test_unfiltered_a_new_alert_goes_on_top(self):
        new = Alert('ARP-SPOOF', 'HIGH', 'ARP spoof', 'd', src_ip='192.0.2.20')
        self.manager.alerts.insert(0, new)
        self.g._add_alerts_to_gui([new])
        self.assertEqual(self.rules()[0], 'ARP-SPOOF')
        self.assertEqual(self.g._alert_count.cget('text'), '5 alerts')

    def test_export_writes_what_the_filter_matches(self):
        self.g._alert_rule.set('PORT-SCAN')
        self.g._alerts_filter_changed()
        path = os.path.join(tempfile.gettempdir(), 'alerts.csv')
        with mock.patch.object(gui.filedialog, 'asksaveasfilename', return_value=path), \
                mock.patch.object(gui.messagebox, 'showinfo') as said:
            self.g._export_alerts()
        filepath, fmt, alerts = self.manager.exported
        self.assertEqual((filepath, fmt), (path, 'csv'))
        self.assertEqual({a.rule_id for a in alerts}, {'PORT-SCAN'})
        self.assertIn('2 alerts exported', said.call_args[0][1])

    def test_export_with_nothing_to_write_says_so(self):
        self.g._alert_search.set('nothing matches this')
        self.g._alerts_filter_changed()
        with mock.patch.object(gui.filedialog, 'asksaveasfilename') as asked, \
                mock.patch.object(gui.messagebox, 'showinfo') as said:
            self.g._export_alerts()
        asked.assert_not_called()
        self.assertIsNone(self.manager.exported)
        self.assertIn('nothing to export', said.call_args[0][1])


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestAlertWindowCopies(unittest.TestCase):

    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError as e:
            self.skipTest(f'no display for Tk: {e}')
        self.root.withdraw()

    def tearDown(self):
        _test_support.destroy_tk(self)

    def test_evidence_is_text_that_can_be_selected(self):
        import tkinter as tk
        frame = tk.Frame(self.root, bg=gui.COLORS['bg_card'])
        gui.AlertDetailWindow._render_evidence(None, frame, [
            ('process', 'chrome.exe'), ('sample_domains', ['a.example.com', 'b.example.com']),
            ('extra', {'host': 'c.example.com'}), ('huge', 'y' * 100_000)])
        texts = [w for row in frame.winfo_children() for w in row.winfo_children()
                 if isinstance(w, tk.Text)]
        self.assertEqual(len(texts), 4)
        contents = [t.get('1.0', 'end-1c') for t in texts]
        self.assertEqual(contents[0], 'chrome.exe')
        self.assertIn('• b.example.com', contents[1])
        self.assertIn('host: c.example.com', contents[2])
        self.assertLess(len(contents[3]), 5000)
        self.assertEqual(str(texts[0].cget('state')), 'disabled')
        texts[0].tag_add('sel', '1.0', '1.6')
        self.assertEqual(texts[0].get('sel.first', 'sel.last'), 'chrome')

    def test_copy_details_puts_the_alert_on_the_clipboard(self):
        import tkinter as tk
        window = gui.AlertDetailWindow.__new__(gui.AlertDetailWindow)
        window.win = self.root
        window._alert_dict = make_alerts()[2].to_dict()
        window._copy_button = tk.Button(self.root)
        with mock.patch.object(self.root, 'clipboard_append') as appended, \
                mock.patch.object(self.root, 'clipboard_clear'):
            window._copy_details()
        self.assertIn('Long DNS names', appended.call_args[0][0])
        self.assertEqual(window._copy_button.cget('text'), 'Copied')


if __name__ == '__main__':
    unittest.main()

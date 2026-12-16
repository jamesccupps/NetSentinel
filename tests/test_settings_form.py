"""
The Settings form says what is wrong and saves nothing until it is right.
=========================================================================
It checked only that a number was a number: "Anomaly Threshold (0-1)" took 25,
which no score reaches, and ML alerts stopped without a word. A text field
typed as digits was saved as a number, and blacklist lines were saved as
typed, so one the rules cannot use was ignored with only a log line. Now each
number is held to config.SETTING_LIMITS (a fraction from 0 to 1 where it has
none), text stays text, the blacklist takes addresses, networks and domains,
and the message names the field and why.
"""

import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

gui = _test_support.import_gui()       # None where tkinter cannot be imported


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestSettingsFromForm(unittest.TestCase):

    def check(self, raw):
        reasons = {}
        values, bad = gui.settings_from_form(raw, reasons)
        return values, bad, reasons

    def test_a_number_out_of_its_range_is_refused(self):
        values, bad, why = self.check({'ml.alert_threshold': '25', 'syslog.port': '70000',
                                       'ml.retrain_interval_min': '0'})
        self.assertEqual(sorted(bad), ['ml.alert_threshold', 'ml.retrain_interval_min',
                                       'syslog.port'])
        self.assertEqual(why['ml.alert_threshold'], 'must be from 0 to 1')
        self.assertEqual(why['syslog.port'], 'must be from 1 to 65535')
        self.assertEqual(why['ml.retrain_interval_min'], 'must be at least 1')
        self.assertEqual(values, {})

    def test_numbers_in_range_are_numbers(self):
        values, bad, _ = self.check({'ml.alert_threshold': ' 0.3 ', 'syslog.port': '5514',
                                     'alerts.cooldown_sec': '1.5', 'ids.large_upload_mb': '0'})
        self.assertEqual(bad, [])
        self.assertEqual(values, {'ml.alert_threshold': 0.3, 'syslog.port': 5514,
                                  'alerts.cooldown_sec': 1.5, 'ids.large_upload_mb': 0})

    def test_a_whole_number_must_be_whole(self):
        _values, bad, why = self.check({'ids.port_scan_threshold': '15.5'})
        self.assertEqual(why['ids.port_scan_threshold'], 'needs a whole number')

    def test_text_that_is_all_digits_stays_text(self):
        values, bad, _ = self.check({'unifi.site': '12345', 'review.directory': ' 2026 '})
        self.assertEqual(bad, [])
        self.assertEqual(values, {'unifi.site': '12345', 'review.directory': '2026'})

    def test_text_with_a_shape(self):
        values, bad, why = self.check({'alerts.severity_filter': 'high',
                                       'syslog.bind': '192.168.10.20',
                                       'syslog.allowed_senders': '192.168.10.1, 192.168.10.2'})
        self.assertEqual(bad, [])
        self.assertEqual(values['alerts.severity_filter'], 'HIGH')
        values, bad, why = self.check({'alerts.severity_filter': 'urgent',
                                       'syslog.bind': 'my pc',
                                       'syslog.allowed_senders': 'gateway'})
        self.assertEqual(sorted(bad), ['alerts.severity_filter', 'syslog.allowed_senders',
                                       'syslog.bind'])
        self.assertIn('LOW, MEDIUM, HIGH or CRITICAL', why['alerts.severity_filter'])
        values, bad, _ = self.check({'syslog.bind': '', 'syslog.allowed_senders': ''})
        self.assertEqual(bad, [])


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestBlacklistLines(unittest.TestCase):

    def test_addresses_networks_and_domains(self):
        ips, domains, bad = gui.list_entries(
            "203.0.113.5\n 203.0.113.0/24 \n2001:db8::/32\n\nbad.example.com\n.Example.NET\n"
            "not a domain\n203.0.113.300\nhttp://example.org/x\n")
        self.assertEqual(ips, ['203.0.113.5', '203.0.113.0/24', '2001:db8::/32'])
        self.assertEqual(domains, ['bad.example.com', 'example.net'])
        self.assertEqual(bad, ['not a domain', '203.0.113.300', 'http://example.org/x'])


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestSaving(unittest.TestCase):

    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError as e:           # no display (GitHub's Linux runners)
            self.skipTest(f'no display for Tk: {e}')
        self.root.withdraw()
        self.saved = {}
        g = self.g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.root = self.root
        g.app = SimpleNamespace(config=SimpleNamespace(
            get=lambda *a, default=None: default,
            set=lambda *a, save=True: self.saved.__setitem__(a[:-1], a[-1]),
            save=mock.Mock()))
        g._setting_widgets, g._setting_labels, g._secret_widgets = {}, {}, {}
        frame = tk.Frame(self.root)
        g._add_setting_row(frame, 'ml.alert_threshold', 'Anomaly Threshold (0-1)', '0.25')
        g._blacklist_text = tk.Text(frame)

    def tearDown(self):
        _test_support.destroy_tk(self)

    def set_field(self, value):
        entry = self.g._setting_widgets['ml.alert_threshold']
        entry.delete(0, 'end')
        entry.insert(0, value)

    def test_nothing_is_saved_and_the_field_is_named(self):
        self.set_field('25')
        self.g._blacklist_text.insert('1.0', 'not an address')
        # Every dialog patched: none may open on the screen, whatever the code does.
        with mock.patch.object(gui.messagebox, 'showerror') as said, \
                mock.patch.object(gui.messagebox, 'askyesno', return_value=False), \
                mock.patch.object(gui.messagebox, 'showinfo'):
            self.g._save_settings()
        self.assertEqual(self.saved, {})
        self.g.app.config.save.assert_not_called()
        message = said.call_args[0][1]
        self.assertIn('Anomaly Threshold (0-1): must be from 0 to 1', message)
        self.assertIn("'not an address' is not an address, a network or a domain", message)

    def test_right_it_is_saved(self):
        self.set_field('0.4')
        self.g._blacklist_text.insert('1.0', '203.0.113.0/24\nbad.example.com\n')
        with mock.patch.object(gui.messagebox, 'askyesno', return_value=False), \
                mock.patch.object(gui.messagebox, 'showerror'), \
                mock.patch.object(gui.messagebox, 'showinfo'):
            self.g._save_settings()
        self.assertEqual(self.saved[('ml', 'alert_threshold')], 0.4)
        self.assertEqual(self.saved[('blacklists', 'ips')], ['203.0.113.0/24'])
        self.assertEqual(self.saved[('blacklists', 'domains')], ['bad.example.com'])
        self.g.app.config.save.assert_called_once()


if __name__ == '__main__':
    unittest.main()

"""
The desktop window's Settings tab, built for real (withdrawn).
==============================================================
The REMOTE-SERVICE rule's off switch (remote_services.enabled) had no place
in the window, nor had whitelists.ips and whitelists.domains, which the
rules read, though the blacklist had a box. Every message box is patched and the "start with Windows"
check, which asks schtasks, is left out: nothing may open on the owner's
screen or touch his scheduled tasks.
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
class _SettingsTab(unittest.TestCase):

    stored = {}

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
        self.saved = {}
        stored = self.stored

        def get(*keys, default=None):
            return stored.get(keys, default)

        g = self.g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.root = self.root
        g._ui = gui.MainThreadCalls()
        g.app = SimpleNamespace(
            config=SimpleNamespace(
                get=get, set=lambda *a, save=True: self.saved.__setitem__(a[:-1], a[-1]),
                save=mock.Mock()),
            notifier=None)
        g._build_autostart = lambda parent: None
        self.frame = tk.Frame(self.root)
        g._build_settings_tab(self.frame)

    def tearDown(self):
        _test_support.destroy_tk(self)


class TestRemoteServicesSwitch(_SettingsTab):

    def test_the_checkbox_is_there_on_by_default_and_saved(self):
        var = self.g._setting_widgets['remote_services.enabled']
        self.assertTrue(var.get())
        var.set(False)
        self.g._save_settings()
        self.showerror.assert_not_called()
        self.assertIs(self.saved[('remote_services', 'enabled')], False)


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestWhitelistEntries(unittest.TestCase):
    """The rules match whitelists.ips by address only (ids_engine's
    _address_entries, networks=False): a network there is never used."""

    def test_addresses_and_domains(self):
        self.assertEqual(gui.whitelist_entries('192.168.10.5\n\n2001:db8::1\n'
                                               'Example.com\n.example.net\n'),
                         (['192.168.10.5', '2001:db8::1'], ['example.com', 'example.net'], []))

    def test_a_network_or_junk_is_refused(self):
        self.assertEqual(gui.whitelist_entries('203.0.113.0/24\nnot a host\n192.0.2.7/32'),
                         (['192.0.2.7/32'], [], ['203.0.113.0/24', 'not a host']))


class TestTheWhitelistBox(_SettingsTab):

    stored = {('whitelists', 'ips'): ['192.168.10.5'],
              ('whitelists', 'domains'): ['example.com']}

    def test_it_shows_what_is_set(self):
        self.assertEqual(self.g._whitelist_text.get('1.0', 'end').split(),
                         ['192.168.10.5', 'example.com'])

    def test_it_says_what_a_whitelisted_entry_is_spared(self):
        import tkinter as tk
        texts = []

        def walk(w):
            if isinstance(w, tk.Label):
                texts.append(w.cget('text'))
            for c in w.winfo_children():
                walk(c)
        walk(self.frame)
        hint = [t for t in texts if 'whitelisted' in t.lower()]
        self.assertEqual(len(hint), 1, texts)
        self.assertIn('intrusion rules', hint[0])

    def test_saved_as_addresses_and_domains(self):
        self.g._whitelist_text.delete('1.0', 'end')
        self.g._whitelist_text.insert('1.0', '192.0.2.9\nupdates.example.org\n')
        self.g._save_settings()
        self.showerror.assert_not_called()
        self.assertEqual(self.saved[('whitelists', 'ips')], ['192.0.2.9'])
        self.assertEqual(self.saved[('whitelists', 'domains')], ['updates.example.org'])

    def test_a_bad_line_saves_nothing_and_says_which(self):
        self.g._whitelist_text.insert('end', '\n203.0.113.0/24')
        self.g._save_settings()
        self.showerror.assert_called_once()
        self.assertIn('203.0.113.0/24', self.showerror.call_args[0][1])
        self.assertIn('Whitelist', self.showerror.call_args[0][1])
        self.assertEqual(self.saved, {})


if __name__ == '__main__':
    unittest.main()

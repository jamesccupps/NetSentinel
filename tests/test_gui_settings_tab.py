"""
The desktop window's Settings tab, built for real (withdrawn).
==============================================================
The REMOTE-SERVICE rule's off switch (remote_services.enabled) had no place
in the window. Every message box is patched and the "start with Windows"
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


if __name__ == '__main__':
    unittest.main()

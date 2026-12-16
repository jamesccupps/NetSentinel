"""
The About window says nothing that is no longer true.
=====================================================
It said NetSentinel watches "every packet on your network" (it sees what
reaches this PC's adapter), listed Wireshark's tshark as what reads capture
files (Scapy does; tshark is only a fallback without it, never in the exe),
and named VirusTotal checks, which happen only with the owner's key. Alerts
can now leave the PC by webhook or email, and a sign-in task can start it:
both only when turned on in Settings.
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
class TestTheAboutText(unittest.TestCase):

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

    def tearDown(self):
        _test_support.destroy_tk(self)

    def about_text(self):
        import tkinter as tk
        g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.root, g.app = self.root, SimpleNamespace()
        before = set(self.root.winfo_children())
        g._show_about()
        (about,) = [w for w in self.root.winfo_children() if w not in before]
        (text,) = [w for w in about.winfo_children() if isinstance(w, tk.Text)]
        return text.get('1.0', 'end')

    def test_nothing_untrue(self):
        text = self.about_text()
        self.assertNotIn('every packet on your network', text)
        self.assertNotIn('tshark', text)
        self.assertIn('VirusTotal (with your API key)', text)
        self.assertIn('webhook or email', text)
        self.assertIn('sign in', text)


if __name__ == '__main__':
    unittest.main()

"""
The Health card on the desktop window's Dashboard tab.
======================================================
app.health() says what needs attention (saves failing, packets lost, a
nearly full disk, notifications failing) and how the capture, the disk and
the sign-in task stand, but only the browser dashboard showed it. The
window's Dashboard tab now has a Health card, and the status line says
"N problems" while there are any. It is asked off the Tk thread (it walks
folders), only while the Dashboard tab is on screen, at most every 30 s.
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

gui = _test_support.import_gui()       # None where tkinter cannot be imported

ROWS = [('Packets inspected', '99.0% of 1,000', 'Since monitoring started.'),
        ('Free space', '500.0 GB', 'On the disk that holds captures.'),
        ('Logs', '1.0 MB', 'A file a day.')]


class _NowThread:
    def __init__(self, target=None, name=None, daemon=None, args=()):
        self._target, self._args = target, args

    def start(self):
        self._target(*self._args)


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestTheHealthCard(unittest.TestCase):

    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError as e:           # no display (GitHub's Linux runners)
            self.skipTest(f'no display for Tk: {e}')
        self.root.withdraw()
        patcher = mock.patch.object(gui, 'threading', SimpleNamespace(
            Thread=_NowThread, Lock=threading.Lock))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.health = {'problems': [], 'rows': ROWS}
        self.asked = 0

        def health():
            self.asked += 1
            return self.health

        g = self.g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.root = self.root
        g._ui = gui.MainThreadCalls()
        g.app = SimpleNamespace(health=health)
        g._tab_dashboard = 'dashboard'
        self.on = 'dashboard'
        g._tab_shown = lambda tab: tab == self.on
        g._statusbar_problems = tk.Label(self.root)
        g._build_health(tk.Frame(self.root))

    def tearDown(self):
        _test_support.destroy_tk(self)

    def refresh(self, now):
        self.g._health_refresh(now=now)
        self.g._ui.run_pending()

    def texts(self, frame):
        return [w.cget('text') for w in frame.winfo_children()]

    def test_nothing_needs_attention(self):
        self.refresh(1000)
        self.assertEqual(self.texts(self.g._health_problems), ['Nothing needs attention.'])
        values = self.texts(self.g._health_rows)
        for label, value, _hint in ROWS:
            self.assertIn(label, values)
            self.assertIn(value, values)
        self.assertEqual(self.g._statusbar_problems.cget('text'), '')

    def test_problems_and_the_status_line(self):
        self.health = {'problems': ['The disk is nearly full.', 'Saves are failing.'],
                       'rows': ROWS}
        self.refresh(1000)
        self.assertEqual(self.texts(self.g._health_problems),
                         ['The disk is nearly full.', 'Saves are failing.'])
        self.assertEqual(self.g._statusbar_problems.cget('text'), '2 problems')
        self.health = {'problems': ['Saves are failing.'], 'rows': ROWS}
        self.refresh(1031)
        self.assertEqual(self.g._statusbar_problems.cget('text'), '1 problem')
        self.health = {'problems': [], 'rows': ROWS}
        self.refresh(1062)
        self.assertEqual(self.g._statusbar_problems.cget('text'), '')

    def test_at_most_every_30_seconds(self):
        self.refresh(1000)
        self.refresh(1010)
        self.refresh(1029)
        self.assertEqual(self.asked, 1)
        self.refresh(1031)
        self.assertEqual(self.asked, 2)

    def test_only_with_the_dashboard_tab(self):
        self.on = 'alerts'
        self.refresh(1000)
        self.assertEqual(self.asked, 0)
        self.on = 'dashboard'
        self.refresh(1001)
        self.assertEqual(self.asked, 1)

    def test_a_failure_is_not_shown_as_health(self):
        def broken():
            raise OSError('no')
        self.g.app.health = broken
        self.refresh(1000)
        self.assertEqual(self.g._statusbar_problems.cget('text'), '')
        self.health = {'problems': ['Saves are failing.'], 'rows': ROWS}
        self.g.app.health = lambda: self.health
        self.refresh(1031)
        self.assertEqual(self.g._statusbar_problems.cget('text'), '1 problem')

    def test_the_window_asks_with_its_updates_and_on_opening_the_tab(self):
        import inspect
        self.assertIn('self._health_refresh()', inspect.getsource(gui.NetSentinelGUI._schedule_update))
        self.assertIn('self._health_refresh()', inspect.getsource(gui.NetSentinelGUI._on_tab_changed))
        self.assertIn('self._build_health(', inspect.getsource(gui.NetSentinelGUI._build_dashboard))


if __name__ == '__main__':
    unittest.main()

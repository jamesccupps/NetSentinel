"""
Start with Windows, from the desktop window's Settings.
=======================================================
src/autostart.py can register a sign-in task, but only for an exe under
Program Files, and the window had no way to turn it on. Settings now has a
checkbox that shows the task's real state (asked off the Tk thread: it runs
schtasks), and that, for an exe elsewhere, offers to copy NetSentinel to
Program Files and start that copy, then to restart into it.

Every autostart function is a fake here: no test may register a task or copy
anything into the real Program Files. Every message box is patched: none may
open on the owner's screen.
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

from src import autostart, presentation  # noqa: E402

gui = _test_support.import_gui()       # None where tkinter cannot be imported

COPY = r'C:\Program Files\NetSentinel\NetSentinel.exe'


class TestTheWords(unittest.TestCase):

    def test_why_it_cannot_be_used(self):
        self.assertIn('Windows', presentation.autostart_unsupported(is_windows=False,
                                                                    frozen=False))
        self.assertIn('from source', presentation.autostart_unsupported(is_windows=True,
                                                                        frozen=False))
        self.assertEqual(presentation.autostart_unsupported(is_windows=True, frozen=True), '')

    def test_the_state(self):
        on = presentation.autostart_note({'enabled': True, 'this_copy': True,
                                          'command': COPY, 'protected': True})
        self.assertTrue(on.startswith('On'))
        other = presentation.autostart_note({'enabled': True, 'this_copy': False,
                                             'command': COPY, 'protected': False})
        self.assertIn(COPY, other)
        self.assertIn('Program Files', presentation.autostart_note(
            {'enabled': False, 'protected': False}))
        self.assertTrue(presentation.autostart_note(
            {'enabled': False, 'protected': True}).startswith('Off'))
        self.assertIn('x' * 10, presentation.autostart_note({'error': 'x' * 10}))
        self.assertLess(len(presentation.autostart_note(
            {'enabled': True, 'command': 'C:\\' + 'a' * 5000})), 300)


class _NowThread:
    """threading.Thread that runs its target at start(), on this thread."""

    def __init__(self, target=None, name=None, daemon=None, args=()):
        self._target, self._args = target, args

    def start(self):
        self._target(*self._args)


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestTheCheckbox(unittest.TestCase):

    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError as e:           # no display (GitHub's Linux runners)
            self.skipTest(f'no display for Tk: {e}')
        self.root.withdraw()
        self.calls = []
        self.state = {'supported': True, 'enabled': False, 'command': None,
                      'this_copy': False, 'protected': False}
        fakes = {
            'supported': lambda: True,
            'status': lambda *a, **k: dict(self.state),
            'is_protected': lambda *a, **k: self.state['protected'],
            'install_folder': lambda *a, **k: os.path.dirname(COPY),
            'install_copy': self._install_copy,
            'enable': self._enable,
            'disable': self._disable,
        }
        for name, fake in fakes.items():
            patcher = mock.patch.object(autostart, name, fake)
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
        # The window's own name for the module only: the process's threads are not touched.
        patcher = mock.patch.object(gui, 'threading', SimpleNamespace(
            Thread=_NowThread, Lock=threading.Lock))
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(gui, 'exe_sha256', lambda path: 'ab' * 32)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.started = []
        patcher = mock.patch.object(gui, 'start_installed_copy',
                                    lambda path, sha, monitor=False: self.started.append(
                                        (path, sha, monitor)))
        patcher.start()
        self.addCleanup(patcher.stop)

        g = self.g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.root = mock.Mock()           # quitting destroys it; this test's Tk stays
        g._ui = gui.MainThreadCalls()
        g.app = SimpleNamespace(is_monitoring=True)
        g._shutdown = mock.Mock()
        g._statusbar_text = tk.Label(self.root)
        self.frame = tk.Frame(self.root)

    def tearDown(self):
        _test_support.destroy_tk(self)

    def _install_copy(self, *a, **k):
        self.calls.append(('install_copy',))
        return COPY

    def _enable(self, exe_path=None, **k):
        self.calls.append(('enable', exe_path))
        self.state.update(enabled=True, command=exe_path or 'this.exe',
                          this_copy=exe_path is None)
        return exe_path

    def _disable(self, *a, **k):
        self.calls.append(('disable',))
        self.state.update(enabled=False, command=None, this_copy=False)
        return True

    def build(self):
        self.g._build_autostart(self.frame)
        self.g._ui.run_pending()

    def click(self, ticked):
        self.g._autostart_var.set(ticked)
        self.g._autostart_clicked()
        for _ in range(4):
            self.g._ui.run_pending()

    def test_it_shows_the_real_state(self):
        self.state.update(enabled=True, command=COPY, this_copy=False)
        self.build()
        self.assertTrue(self.g._autostart_var.get())
        self.assertIn(COPY, self.g._autostart_note.cget('text'))
        self.assertEqual(str(self.g._autostart_check.cget('state')), 'normal')

    def test_from_source_it_is_off_and_says_why(self):
        with mock.patch.object(autostart, 'supported', lambda: False):
            self.build()
        self.assertEqual(str(self.g._autostart_check.cget('state')), 'disabled')
        self.assertTrue(self.g._autostart_note.cget('text'))
        self.assertFalse(self.g._autostart_var.get())

    def test_under_program_files_it_is_turned_on_for_this_exe(self):
        self.state['protected'] = True
        self.build()
        self.click(True)
        self.assertEqual(self.calls, [('enable', None)])
        self.askyesno.assert_not_called()
        self.assertTrue(self.g._autostart_var.get())

    def test_elsewhere_it_offers_the_copy_and_a_restart_into_it(self):
        self.build()
        self.answers = [True, True]
        self.click(True)
        why = self.askyesno.call_args_list[0][0][1]
        self.assertIn('Program Files', why)
        self.assertEqual(self.calls, [('install_copy',), ('enable', COPY)])
        told = self.askyesno.call_args_list[1][0][1]
        self.assertIn(COPY, told)
        self.assertIn('can be deleted', told)
        self.assertEqual(self.started, [(COPY, 'ab' * 32, True)])
        self.g._shutdown.assert_called_once()
        self.g.root.destroy.assert_called_once()

    def test_declining_the_copy_changes_nothing(self):
        self.build()
        self.answers = [False]
        self.click(True)
        self.assertEqual(self.calls, [])
        self.assertFalse(self.g._autostart_var.get())

    def test_the_copy_without_a_restart(self):
        self.build()
        self.answers = [True, False]
        self.click(True)
        self.assertEqual(self.started, [])
        self.g._shutdown.assert_not_called()
        self.assertIn(COPY, self.g._autostart_note.cget('text'))

    def test_unticking_removes_the_task(self):
        self.state.update(enabled=True, command='this.exe', this_copy=True, protected=True)
        self.build()
        self.click(False)
        self.assertEqual(self.calls, [('disable',)])
        self.assertFalse(self.g._autostart_var.get())

    def test_an_autostart_error_is_shown_in_its_words(self):
        self.state['protected'] = True
        self.build()
        with mock.patch.object(autostart, 'enable',
                               side_effect=autostart.AutostartError('Windows said no.')):
            self.click(True)
        self.assertEqual(self.showerror.call_args[0][1], 'Windows said no.')
        self.assertFalse(self.g._autostart_var.get())


class TestStartingTheCopy(unittest.TestCase):

    @unittest.skipIf(gui is None, 'tkinter is not available')
    def test_it_is_started_held_and_checked(self):
        from src import launch_guard
        with mock.patch.object(launch_guard, 'start_held') as start:
            gui.start_installed_copy(COPY, 'cd' * 32, monitor=True)
        command = start.call_args[0][0]
        self.assertEqual(command[0], COPY)
        self.assertIn('--monitor', command)
        self.assertNotIn('--minimized', command)
        self.assertEqual(start.call_args[1]['sha256'], 'cd' * 32)
        self.assertEqual(start.call_args[1]['cwd'], os.path.dirname(COPY))


if __name__ == '__main__':
    unittest.main()

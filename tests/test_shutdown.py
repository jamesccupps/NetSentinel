"""
Stopping a running NetSentinel from outside (src/shutdown.py).
==============================================================
Stopping a server's NetSentinel task ended only the process the task started:
the exe is a PyInstaller onefile build, whose parent unpacks it and runs it in
a child, and the child carried on. Each copy now stops cleanly when that
parent goes away or when `NetSentinel.exe --stop` asks, an event only
Administrators and SYSTEM may set when it is elevated.

The tests never ask every NetSentinel on the machine to stop: the owner's own
copy may be running on it. They name the process to stop.
"""

import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import import_gui  # noqa: E402

from src import shutdown  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WINDOWS = os.name == 'nt'

# A copy of NetSentinel as far as --stop can tell: it creates its stop event,
# says so, and exits once the event is set.
_STOPPABLE = r'''
import os, sys, time
sys.path.insert(0, sys.argv[1])
from src import shutdown
handle = shutdown._create_stop_event()
assert handle, 'no stop event'
shutdown._wait_then(handle, 'test')
with open(sys.argv[2] + '.tmp', 'w') as f:
    f.write(str(os.getpid()))
os.replace(sys.argv[2] + '.tmp', sys.argv[2])
deadline = time.time() + 60
while not shutdown.requested.is_set() and time.time() < deadline:
    time.sleep(0.1)
sys.exit(0 if shutdown.requested.is_set() else 3)
'''


class _Reset(unittest.TestCase):

    def setUp(self):
        shutdown.reset()
        self.addCleanup(shutdown.reset)


class TestRequest(_Reset):

    def test_the_first_reason_is_kept(self):
        self.assertFalse(shutdown.requested.is_set())
        shutdown.request('first')
        shutdown.request('second')
        self.assertTrue(shutdown.requested.is_set())
        self.assertEqual(shutdown.reason(), 'first')

    def test_who_may_set_the_event(self):
        self.assertEqual(shutdown.stop_event_sddl('S-1-5-21-1-2-3-1001', True),
                         'D:P(A;;GA;;;SY)(A;;GA;;;BA)')
        self.assertEqual(shutdown.stop_event_sddl('S-1-5-21-1-2-3-1001', False),
                         'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-1-2-3-1001)')

    def test_event_names_are_per_process(self):
        self.assertEqual(shutdown.event_name(1234), 'Global\\NetSentinel-stop-1234')
        self.assertEqual(shutdown.event_name(1234, 'Local\\'), 'Local\\NetSentinel-stop-1234')


@unittest.skipUnless(WINDOWS, 'named events are Windows')
class TestStopEvent(_Reset):

    def test_this_process_can_be_asked(self):
        handle = shutdown._create_stop_event()
        self.assertTrue(handle)
        _, _, k, _ = shutdown._api()
        self.addCleanup(k.CloseHandle, handle)
        shutdown._wait_then(handle, 'asked in a test')
        self.assertEqual(shutdown._signal(os.getpid()), 'asked')
        self.assertTrue(shutdown.requested.wait(5))
        self.assertEqual(shutdown.reason(), 'asked in a test')

    def test_a_name_someone_else_made_is_not_used(self):
        """Made before this process had the PID: whoever made it could set it."""
        _, _, k, _ = shutdown._api()
        squatted = []
        for namespace in shutdown.NAMESPACES:
            handle = k.CreateEventW(None, True, False, shutdown.event_name(os.getpid(), namespace))
            if handle:
                squatted.append(handle)
                self.addCleanup(k.CloseHandle, handle)
        self.assertTrue(squatted)
        with self.assertLogs('NetSentinel.Shutdown', level='WARNING'):
            self.assertIsNone(shutdown._create_stop_event())

    def test_a_process_with_no_event_is_not_asked(self):
        self.assertIsNone(shutdown._signal(os.getpid()))

    def test_the_account_and_its_elevation(self):
        user, elevated = shutdown._token_facts()
        self.assertTrue(user.startswith('S-1-'))
        self.assertIsInstance(elevated, bool)


@unittest.skipUnless(WINDOWS, 'named events are Windows')
class TestStopRunning(_Reset):

    def test_stop_asks_and_waits_for_the_copy_to_exit(self):
        folder = tempfile.mkdtemp(prefix='ns_stop_')
        ready = os.path.join(folder, 'ready')
        child = subprocess.Popen([sys.executable, '-c', _STOPPABLE, ROOT, ready])
        self.addCleanup(lambda: child.poll() is None and child.kill())
        deadline = time.time() + 30
        while not os.path.exists(ready) and time.time() < deadline:
            self.assertIsNone(child.poll(), 'the copy to stop exited early')
            time.sleep(0.1)
        with open(ready, encoding='utf-8') as f:
            pid = int(f.read())          # a venv's python.exe starts the real one
        asked, still, denied = shutdown.stop_running(timeout=30, pids=[pid])
        self.assertEqual((asked, still, denied), ([pid], [], []))
        self.assertEqual(child.wait(5), 0)

    def test_nothing_to_stop(self):
        asked, still, denied = shutdown.stop_running(timeout=1, pids=[os.getpid()])
        self.assertEqual((asked, still, denied), ([], [], []))


class TestStopCommand(unittest.TestCase):

    def run_command(self, result):
        out = io.StringIO()
        with mock.patch.object(shutdown, 'os', SimpleNamespace(name='nt', path=os.path)), \
                mock.patch.object(shutdown, 'stop_running', return_value=result):
            code = shutdown.stop_command(out=out, timeout=7)
        return code, out.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_command(([42], [], []))[0], 0)
        self.assertEqual(self.run_command(([], [], []))[0], 0)
        code, text = self.run_command(([42], [42], []))
        self.assertEqual(code, 1)
        self.assertIn('still running after 7 seconds', text)
        code, text = self.run_command(([], [], [42]))
        self.assertEqual(code, 2)
        self.assertIn('as Administrator', text)

    def test_main_runs_it_before_asking_for_elevation(self):
        import main
        with mock.patch('src.shutdown.stop_command', return_value=0) as stop, \
                mock.patch.object(main, 'request_admin') as elevate, \
                mock.patch.object(main, 'is_admin', return_value=False):
            self.assertEqual(main.main(['--stop']), 0)
        stop.assert_called_once_with()
        elevate.assert_not_called()

    def test_listed_in_help(self):
        import main
        self.assertTrue(main.parse_args(['--stop']).stop)


class TestOnefileParent(unittest.TestCase):

    def test_not_frozen_watches_no_parent(self):
        with mock.patch.object(sys, 'frozen', False, create=True):
            self.assertIsNone(shutdown._onefile_parent_pid())

    def test_the_parent_is_watched_only_when_it_is_this_exe(self):
        import psutil
        exe = os.path.join(ROOT, 'NetSentinel.exe')
        parent = mock.Mock(pid=4321, exe=lambda: exe, create_time=lambda: 100.0)
        me = mock.Mock(create_time=lambda: 101.0)
        me.parent = lambda: parent
        with mock.patch.object(sys, 'frozen', True, create=True), \
                mock.patch.object(sys, 'executable', exe), \
                mock.patch.object(psutil, 'Process', return_value=me):
            self.assertEqual(shutdown._onefile_parent_pid(), 4321)
            parent.exe = lambda: os.path.join(ROOT, 'cmd.exe')
            self.assertIsNone(shutdown._onefile_parent_pid())
            parent.exe = lambda: exe
            parent.create_time = lambda: 102.0          # its PID, reused after it went
            self.assertIsNone(shutdown._onefile_parent_pid())


class TestHeadless(_Reset):

    class _App:
        last_start_error = ''

        def __init__(self):
            self.stopped = False

        def start_monitoring(self):
            return True

        def stop_monitoring(self):
            self.stopped = True

    def test_a_stop_request_ends_headless_mode_cleanly(self):
        from src import headless
        app = self._App()
        with mock.patch.object(headless.time, 'sleep',
                               side_effect=lambda s: shutdown.request('test')):
            self.assertEqual(headless.run_headless(app, serve_api=False), 0)
        self.assertTrue(app.stopped)

    @unittest.skipIf(WINDOWS, 'SIGTERM from outside is POSIX')
    def test_sigterm_ends_headless_mode_cleanly(self):
        import signal
        from src import headless
        before = signal.getsignal(signal.SIGTERM)
        app = self._App()
        with mock.patch.object(headless.time, 'sleep',
                               side_effect=lambda s: os.kill(os.getpid(), signal.SIGTERM)):
            self.assertEqual(headless.run_headless(app, serve_api=False), 0)
        self.assertTrue(app.stopped)
        self.assertEqual(shutdown.reason(), 'SIGTERM')
        self.assertIs(signal.getsignal(signal.SIGTERM), before)


class TestWindow(_Reset):

    def test_the_window_quits_when_asked(self):
        gui = import_gui(self)
        window = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        window.root = mock.Mock()
        window._quit = mock.Mock()
        window._poll_stop_request()
        window._quit.assert_not_called()
        window.root.after.assert_called_once_with(1000, window._poll_stop_request)
        shutdown.request('test')
        window._poll_stop_request()
        window._quit.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()

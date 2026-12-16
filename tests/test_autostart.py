"""
Starting at sign-in.
====================
Nothing started NetSentinel after a restart. src/autostart.py registers a
sign-in task, and only for an exe in Program Files: the task starts whatever
is at that path as Administrator with nobody looking, so from a folder
ordinary programs can write it would be a way in.

No test here touches the real Task Scheduler: schtasks is a fake.
"""

import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src import autostart  # noqa: E402


class _Scheduler:
    """A stand-in for schtasks.exe: remembers the one task by its XML."""

    def __init__(self):
        self.xml = None
        self.calls = []

    def __call__(self, command, **kw):
        args = command[1:]
        self.calls.append(args)
        if args[0] == '/Create':
            with open(args[args.index('/XML') + 1], encoding='utf-16') as f:
                self.xml = f.read()
            self.xml_path = args[args.index('/XML') + 1]
            return SimpleNamespace(returncode=0, stdout='SUCCESS', stderr='')
        if args[0] == '/Query':
            if self.xml is None:
                return SimpleNamespace(returncode=1, stdout='', stderr='ERROR: not found')
            return SimpleNamespace(returncode=0, stdout=self.xml, stderr='')
        if args[0] == '/Delete':
            self.xml = None
            return SimpleNamespace(returncode=0, stdout='SUCCESS', stderr='')
        raise AssertionError(args)


class _Folders(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix='ns_autostart_')
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.program_files = os.path.join(self.root, 'Program Files')
        self.downloads = os.path.join(self.root, 'Downloads')
        os.makedirs(self.program_files)
        os.makedirs(self.downloads)
        self.roots = [self.program_files]
        self.scheduler = _Scheduler()
        patch = mock.patch.object(autostart, 'system_tool',
                                  lambda *parts: os.path.join(r'C:\Windows\System32', *parts))
        patch.start()
        self.addCleanup(patch.stop)

    def exe(self, folder, data=b'MZ netsentinel'):
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, 'NetSentinel.exe')
        with open(path, 'wb') as f:
            f.write(data)
        return path


class TestWhereItMayStartFrom(_Folders):

    def test_program_files_is_protected_and_downloads_is_not(self):
        inside = self.exe(os.path.join(self.program_files, 'NetSentinel'))
        self.assertTrue(autostart.is_protected(inside, self.roots))
        self.assertFalse(autostart.is_protected(self.exe(self.downloads), self.roots))

    def test_a_name_that_only_starts_like_program_files_is_not(self):
        lookalike = self.exe(self.program_files + ' (copy)')
        self.assertFalse(autostart.is_protected(lookalike, self.roots))
        self.assertFalse(autostart.is_protected(self.program_files, self.roots))

    def test_a_path_that_climbs_back_out_is_not(self):
        outside = self.exe(self.downloads)
        climbing = os.path.join(self.program_files, '..', 'Downloads', 'NetSentinel.exe')
        self.assertTrue(os.path.samefile(outside, climbing))
        self.assertFalse(autostart.is_protected(climbing, self.roots))

    def test_the_task_is_refused_for_an_exe_other_programs_can_replace(self):
        with self.assertRaises(autostart.AutostartError) as ctx:
            autostart.enable(self.exe(self.downloads), user='PC\\owner', roots=self.roots,
                             run=self.scheduler)
        self.assertIn('Program Files', str(ctx.exception))
        self.assertEqual(self.scheduler.calls, [])


class TestTheTask(_Folders):

    def enable(self):
        self.path = self.exe(os.path.join(self.program_files, 'NetSentinel'))
        return autostart.enable(self.path, user='PC\\owner', roots=self.roots,
                                run=self.scheduler)

    def test_it_starts_this_exe_elevated_at_the_owners_sign_in(self):
        self.enable()
        xml = self.scheduler.xml
        self.assertIn(f'<Command>{self.path}</Command>', xml)
        self.assertIn('<Arguments>--monitor --minimized</Arguments>', xml)
        self.assertIn('<LogonTrigger>', xml)
        self.assertEqual(xml.count('<UserId>PC\\owner</UserId>'), 2)
        self.assertIn('<RunLevel>HighestAvailable</RunLevel>', xml)

    def test_it_is_not_stopped_after_three_days_or_on_battery(self):
        """schtasks' own defaults: a 72-hour limit, and mains power only."""
        self.enable()
        self.assertIn('<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>', self.scheduler.xml)
        self.assertIn('<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>',
                      self.scheduler.xml)
        self.assertIn('<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>',
                      self.scheduler.xml)
        # And not at a task's default priority (7: below normal, low I/O priority).
        self.assertIn('<Priority>5</Priority>', self.scheduler.xml)

    def test_the_task_file_is_written_in_the_protected_folder_and_removed(self):
        self.enable()
        self.assertEqual(os.path.dirname(self.scheduler.xml_path), os.path.dirname(self.path))
        self.assertFalse(os.path.exists(self.scheduler.xml_path))

    def test_schtasks_is_run_by_its_full_path_under_its_own_name(self):
        self.enable()
        create = self.scheduler.calls[0]
        self.assertEqual(create[:3], ['/Create', '/TN', autostart.TASK_NAME])
        self.assertNotEqual(autostart.TASK_NAME, 'NetSentinel')    # an owner's own task

    def test_a_name_with_xml_in_it_cannot_add_to_the_task(self):
        folder = os.path.join(self.program_files, 'Net&Sentinel')   # < and > cannot be in a name
        path = self.exe(folder)
        autostart.enable(path, user='PC\\o<wner', roots=self.roots, run=self.scheduler)
        self.assertIn('Net&amp;Sentinel', self.scheduler.xml)
        self.assertNotIn('Net&Sentinel', self.scheduler.xml)
        self.assertIn('PC\\o&lt;wner', self.scheduler.xml)
        self.assertEqual(autostart.status(path, self.roots, self.scheduler)['command'], path)

    def test_status_says_whether_it_is_on_and_for_which_copy(self):
        path = self.exe(os.path.join(self.program_files, 'NetSentinel'))
        off = autostart.status(path, self.roots, self.scheduler)
        self.assertEqual((off['enabled'], off['command'], off['protected']), (False, None, True))
        self.enable()
        on = autostart.status(path, self.roots, self.scheduler)
        self.assertEqual((on['enabled'], on['this_copy']), (True, True))
        elsewhere = autostart.status(self.exe(self.downloads), self.roots, self.scheduler)
        self.assertEqual((elsewhere['enabled'], elsewhere['this_copy'],
                          elsewhere['protected']), (True, False, False))

    def test_turning_it_off_removes_the_task(self):
        self.enable()
        self.assertTrue(autostart.disable(run=self.scheduler))
        self.assertFalse(autostart.status(self.path, self.roots, self.scheduler)['enabled'])
        self.assertFalse(autostart.disable(run=self.scheduler))    # nothing left to remove

    def test_a_refusal_from_windows_is_said_in_words(self):
        path = self.exe(os.path.join(self.program_files, 'NetSentinel'))
        refuse = lambda command, **kw: SimpleNamespace(      # noqa: E731
            returncode=1, stdout='', stderr='ERROR: Access is denied.')
        with self.assertRaises(autostart.AutostartError) as ctx:
            autostart.enable(path, user='PC\\owner', roots=self.roots, run=refuse)
        self.assertIn('Access is denied', str(ctx.exception))


class TestCopyingIntoProgramFiles(_Folders):

    def test_the_running_exe_is_copied_there_unchanged(self):
        source = self.exe(self.downloads, b'MZ the real one')
        target = autostart.install_copy(source, self.roots)
        self.assertEqual(target, os.path.join(self.program_files, 'NetSentinel',
                                              'NetSentinel.exe'))
        with open(target, 'rb') as f:
            self.assertEqual(f.read(), b'MZ the real one')
        self.assertTrue(autostart.is_protected(target, self.roots))
        self.assertEqual(os.listdir(os.path.dirname(target)), ['NetSentinel.exe'])

    def test_already_there_nothing_is_copied(self):
        inside = self.exe(os.path.join(self.program_files, 'NetSentinel'))
        self.assertEqual(autostart.install_copy(inside, self.roots), inside)

    def test_a_copy_that_does_not_match_is_not_left_in_place(self):
        from src import launch_guard
        source = self.exe(self.downloads)
        hashes = iter(['a' * 64, 'b' * 64])
        with mock.patch.object(launch_guard, 'sha256_of', lambda f: next(hashes)), \
                self.assertRaises(autostart.AutostartError):
            autostart.install_copy(source, self.roots)
        self.assertEqual(os.listdir(os.path.join(self.program_files, 'NetSentinel')),
                         ['NetSentinel.exe.part'])


class TestStartingMinimizedAndMonitoring(unittest.TestCase):

    def test_the_command_line_has_minimized(self):
        import main
        self.assertTrue(main.parse_args(['--monitor', '--minimized']).minimized)
        self.assertFalse(main.parse_args([]).minimized)

    def test_a_restart_from_the_window_comes_back_with_the_window(self):
        from src.restart import relaunch_command
        command = relaunch_command(argv=['NetSentinel.exe', '--monitor', '--minimized'],
                                   executable='NetSentinel.exe', frozen=True, monitor=True)
        self.assertEqual(command, ['NetSentinel.exe', '--monitor'])

    def test_monitoring_can_start_with_the_window_by_a_setting(self):
        from src.config import DEFAULT_CONFIG
        self.assertIs(DEFAULT_CONFIG['gui']['monitor_on_start'], False)
        import inspect
        import main
        self.assertIn("'monitor_on_start'", inspect.getsource(main))

    def test_only_the_exe_on_windows_is_offered_it(self):
        with mock.patch.object(sys, 'frozen', True, create=True):
            self.assertEqual(autostart.supported(), os.name == 'nt')
        self.assertFalse(autostart.supported())                     # from source


if __name__ == '__main__':
    unittest.main()

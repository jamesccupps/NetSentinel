"""
An exe started by this elevated process is the one that was checked.
====================================================================
The outside review of 2026-11-14 (N2): the updater checked the download's
SHA-256, returned its path, and started that path later; the new exe put
itself in place and started the target by path; Restart started this exe by
path. In a folder the owner's ordinary programs can write, any of them could
swap the file in between and be started as Administrator with no prompt.
Now each is held (no write, rename or delete) while its hash is compared and
it is started, and this exe holds itself while it runs.
"""

import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src import launch_guard as guard  # noqa: E402
from src import updater as up  # noqa: E402
from test_updater import EXE, PUBLIC, github  # noqa: E402

windows_only = unittest.skipUnless(os.name == 'nt', 'holding a file is a Windows lock')


class _Folder(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='ns_guard_')
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.exe = os.path.join(self.dir, 'NetSentinel.exe')
        with open(self.exe, 'wb') as f:
            f.write(b'MZ old')

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, 'wb') as f:
            f.write(data)
        return path


class TestHolding(_Folder):

    @windows_only
    def test_a_held_file_cannot_be_replaced_renamed_or_written(self):
        other = self.write('other.exe', b'MZ evil')
        with guard.held(self.exe) as f:
            self.assertEqual(f.read(), b'MZ old')
            for attempt in (lambda: os.replace(other, self.exe),
                            lambda: os.replace(self.exe, self.exe + '.moved'),
                            lambda: open(self.exe, 'ab').close()):
                with self.assertRaises(OSError):
                    attempt()
        os.replace(other, self.exe)                     # free again once let go

    def test_a_changed_file_is_not_started(self):
        started = []
        with self.assertRaises(guard.LaunchRefused):
            guard.start_held([self.exe], sha256='0' * 64,
                             popen=lambda cmd, **kw: started.append(cmd))
        self.assertEqual(started, [])

    def test_the_right_file_is_started_with_what_was_asked(self):
        import hashlib
        started = []
        guard.start_held([self.exe, '--monitor'], sha256=hashlib.sha256(b'MZ old').hexdigest(),
                         popen=lambda cmd, **kw: started.append((cmd, kw)), cwd=self.dir)
        self.assertEqual(started, [([self.exe, '--monitor'], {'cwd': self.dir})])


class TestTheUpdater(_Folder):

    def updater(self):
        return up.Updater('1.9.2', fetch=github(), public_key=PUBLIC, exe_path=self.exe,
                          frozen=True)

    def test_a_download_swapped_before_the_click_is_not_started(self):
        u = self.updater()
        path = u.download(u.check())
        self.write(up.UPDATE_NAME, b'MZ evil')          # another program, before the click
        started = []
        with self.assertRaises(up.UpdateError):
            u.hand_over(path, popen=lambda cmd, **kw: started.append(cmd))
        self.assertEqual(started, [])

    def test_only_a_download_it_checked_is_started(self):
        u = self.updater()
        with self.assertRaises(up.UpdateError):
            u.hand_over(self.write(up.UPDATE_NAME, EXE), popen=lambda cmd, **kw: None)

    def test_a_target_swapped_after_the_move_is_not_started(self):
        new = self.write(up.UPDATE_NAME, EXE)
        real_replace = os.replace

        def replace_then_swap(src, dst):
            real_replace(src, dst)
            if src.endswith('.new'):
                with open(dst, 'wb') as f:              # in the gap before the start
                    f.write(b'MZ evil')
        started = []
        with mock.patch.object(up.os, 'replace', replace_then_swap):
            code = up.finish_update(self.exe, '', [], source=new,
                                    popen=lambda cmd, **kw: started.append(cmd), timeout=1)
        self.assertEqual((code, started), (1, []))


class TestRestart(_Folder):

    def tearDown(self):
        guard.release_own_exe()

    def test_restart_starts_this_exe_through_its_hold(self):
        from src import restart
        hold = guard.hold_own_exe(self.exe)
        self.assertIs(guard.own_exe_hold(self.exe), hold)
        if os.name == 'nt':
            with self.assertRaises(OSError):
                os.replace(self.write('other.exe', b'MZ evil'), self.exe)
        through = []
        real = guard.start_held

        def spy(command, **kw):
            through.append(kw.get('held_file'))
            return real(command, **kw)
        started = []
        with mock.patch.object(sys, 'frozen', True, create=True), \
                mock.patch.object(sys, 'executable', self.exe), \
                mock.patch.object(sys, 'argv', [self.exe]), \
                mock.patch.object(guard, 'start_held', spy):
            restart.relaunch(popen=lambda cmd, **kw: started.append(cmd))
        self.assertEqual(started, [[self.exe]])
        self.assertIs(through[0], hold)

    def test_main_holds_the_exe_before_anything_else_runs(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               'main.py'), encoding='utf-8') as f:
            source = f.read()
        self.assertLess(source.index('hold_own_exe()'), source.index('if not is_admin():'))



def sha(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


class TestFinishingChecksWhatItInstalls(_Folder):
    """
    The new exe read itself by path again after the old copy's hold had ended,
    and installed and started whatever was there (review, 2026-12-16): a running
    exe can be renamed and another file put at its name. And when the copy
    failed, the exe in place was started unchecked.
    """

    def finish(self, source, **kw):
        started = []
        code = up.finish_update(self.exe, '', [], source=source, timeout=1,
                                popen=lambda cmd, **k: started.append(cmd), **kw)
        return code, started

    def test_a_file_put_at_the_updates_name_is_not_installed(self):
        swapped = self.write(up.UPDATE_NAME, b'MZ evil')     # where the checked exe was
        code, started = self.finish(swapped, sha256=sha(EXE), replaces=sha(b'MZ old'))
        with open(self.exe, 'rb') as f:
            self.assertEqual(f.read(), b'MZ old')            # nothing was put in place
        self.assertEqual(started, [[self.exe]])              # the old copy, checked
        self.assertEqual(code, 1)

    def test_the_checked_update_is_installed_and_started(self):
        code, started = self.finish(self.write(up.UPDATE_NAME, EXE), sha256=sha(EXE),
                                    replaces=sha(b'MZ old'))
        with open(self.exe, 'rb') as f:
            self.assertEqual(f.read(), EXE)
        self.assertEqual((code, started), (0, [[self.exe]]))

    def test_after_a_failed_install_a_swapped_exe_is_not_started(self):
        os.mkdir(self.exe + '.new')                          # makes the copy fail
        with open(self.exe, 'wb') as f:
            f.write(b'MZ evil')                              # and the exe is swapped
        code, started = self.finish(self.write(up.UPDATE_NAME, EXE), sha256=sha(EXE),
                                    replaces=sha(b'MZ old'))
        self.assertEqual((code, started), (1, []))

    def test_after_a_failed_install_nothing_unchecked_is_started(self):
        # An old copy (1.19 and before) does not say what it was.
        os.mkdir(self.exe + '.new')
        code, started = self.finish(self.write(up.UPDATE_NAME, EXE))
        self.assertEqual((code, started), (1, []))

    def test_the_old_copy_says_what_to_install_and_what_it_was(self):
        u = up.Updater('1.9.2', fetch=github(), public_key=PUBLIC, exe_path=self.exe,
                       frozen=True)
        started = []
        u.hand_over(u.download(u.check()), argv=[self.exe],
                    popen=lambda cmd, **kw: started.append(cmd))
        new, old, rest = up.split_finish_args(started[0][4:])
        self.assertEqual((new, old, rest), (sha(EXE), sha(b'MZ old'), []))

    def test_arguments_from_an_older_copy_are_left_alone(self):
        self.assertEqual(up.split_finish_args(['--monitor', '--review', 'D:\\r']),
                         (None, None, ['--monitor', '--review', 'D:\\r']))
        self.assertEqual(up.split_finish_args([up.FINISH_NEW + 'AB', '--monitor']),
                         ('ab', None, ['--monitor']))

    def test_main_passes_the_checks_on(self):
        import main
        calls = []
        with mock.patch.object(up, 'finish_update',
                               lambda *a, **kw: calls.append((a, kw)) or 0):
            main.main(['--finish-update', self.exe, '12', up.FINISH_NEW + 'aa',
                       up.FINISH_OLD + 'bb', '--monitor'])
        self.assertEqual(calls, [((self.exe, '12', ['--monitor']),
                                  {'sha256': 'aa', 'replaces': 'bb'})])


@unittest.skipUnless(os.name == 'nt', 'the hold is a Windows file lock')
class TestTheHoldOutlastsTheStart(_Folder):
    """
    The exe is a onefile: what is started unpacks and then starts the same path
    again, seconds later. The hold was dropped when the first start returned,
    which left those seconds for a swap.
    """

    def test_the_file_stays_held_until_the_new_copy_says_it_holds_it(self):
        import threading
        import time
        seen = {}

        def popen(cmd, **kw):
            env = kw['env']
            seen['named'] = guard.HELD_EVENT_ENV in env

            def new_copy():
                time.sleep(0.3)                              # still unpacking
                try:
                    os.replace(self.write('other.exe', b'MZ evil'), self.exe)
                    seen['swapped'] = True
                except OSError:
                    seen['swapped'] = False
                seen['told'] = guard.announce_held(env)
                seen['left_in_env'] = guard.HELD_EVENT_ENV in env
            threading.Thread(target=new_copy, daemon=True).start()
            return 'process'

        began = time.monotonic()
        result = guard.start_held([self.exe], sha256=sha(b'MZ old'), popen=popen,
                                  until_held=True, hold_wait=10, env={'PATH': ''})
        took = time.monotonic() - began
        self.assertEqual(result, 'process')
        self.assertEqual(seen, {'named': True, 'swapped': False, 'told': True,
                                'left_in_env': False})
        self.assertGreaterEqual(took, 0.25)
        self.assertLess(took, 5)

    def test_a_copy_that_never_answers_does_not_hold_this_one_up_for_good(self):
        import time
        began = time.monotonic()
        with self.assertLogs('NetSentinel.LaunchGuard', level='WARNING'):
            guard.start_held([self.exe], popen=lambda cmd, **kw: None, until_held=True,
                             hold_wait=0.3)
        self.assertLess(time.monotonic() - began, 5)

    def test_the_new_copy_announces_once_it_holds_itself(self):
        import main
        order = []
        with mock.patch.object(guard, 'hold_own_exe', lambda: order.append('hold') or object()), \
                mock.patch.object(guard, 'announce_held', lambda: order.append('announce')), \
                mock.patch.object(up, 'finish_update', lambda *a, **kw: order.append('finish') or 0):
            main.main(['--finish-update', self.exe, '12'])
        self.assertEqual(order, ['hold', 'announce', 'finish'])

    def test_nothing_is_announced_without_a_name(self):
        self.assertFalse(guard.announce_held({}))
        self.assertFalse(guard.announce_held({guard.HELD_EVENT_ENV: 'Global\\something-else'}))

if __name__ == '__main__':
    unittest.main()

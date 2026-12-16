"""
Opening a folder off Windows starts its opener by absolute path.
================================================================
`_open_path` started `open` / `xdg-open` by bare name, which runs whatever of
that name comes first on the PATH. It resolves the program first now, and does
nothing when there is none.
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

gui = _test_support.import_gui()       # None where tkinter cannot be imported

FOLDER = os.path.join(os.sep, 'srv', 'review')


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestOpenPath(unittest.TestCase):

    def open_on(self, platform, found):
        with mock.patch.object(sys, 'platform', platform), \
                mock.patch('shutil.which', return_value=found) as which, \
                mock.patch('subprocess.Popen') as popen:
            gui.NetSentinelGUI._open_path(FOLDER)
        return which, popen

    def test_linux_by_absolute_path(self):
        which, popen = self.open_on('linux', '/usr/bin/xdg-open')
        which.assert_called_once_with('xdg-open')
        popen.assert_called_once_with(['/usr/bin/xdg-open', FOLDER])

    def test_mac_by_absolute_path(self):
        which, popen = self.open_on('darwin', '/usr/bin/open')
        which.assert_called_once_with('open')
        popen.assert_called_once_with(['/usr/bin/open', FOLDER])

    def test_none_found_nothing_runs(self):
        _which, popen = self.open_on('linux', None)
        popen.assert_not_called()

    def test_a_relative_answer_is_not_run(self):
        _which, popen = self.open_on('linux', 'xdg-open')
        popen.assert_not_called()


if __name__ == '__main__':
    unittest.main()

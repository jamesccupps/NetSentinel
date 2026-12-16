"""
File scan settings, and what "[ignore]" says it does.
=====================================================
file_scan.max_seconds_per_file (0: no limit) had no place in the window.
And ignoring a script finding now hides that command in that file only
(scans used to hide the rule's match everywhere), while the File Analyzer
still said every ignore was "from now on" for every later scan.
"""

import inspect
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

gui = _test_support.import_gui()       # None where tkinter cannot be imported


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestTheSettings(unittest.TestCase):

    def test_the_time_limit_is_on_the_form(self):
        source = inspect.getsource(gui.NetSentinelGUI._build_settings_tab)
        self.assertIn("'file_scan.max_seconds_per_file'", source)
        self.assertIn('0: no limit', source)

    def test_it_is_checked(self):
        values, bad = gui.settings_from_form({'file_scan.max_seconds_per_file': '0'})
        self.assertEqual((values, bad), ({'file_scan.max_seconds_per_file': 0}, []))
        for wrong in ('-5', 'soon', '1.5'):
            _values, bad = gui.settings_from_form({'file_scan.max_seconds_per_file': wrong})
            self.assertEqual(bad, ['file_scan.max_seconds_per_file'], wrong)


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestWhatIgnoringSays(unittest.TestCase):

    def test_a_script_finding_is_ignored_in_its_file_only(self):
        mark, said = gui.ignore_words({'kind': 'ps_iex'}, per_file=True)
        self.assertIn('this file', mark)
        self.assertIn('another file', said)

    def test_a_secret_wherever_it_appears(self):
        mark, said = gui.ignore_words({'kind': 'aws_key', 'ignore_key': 'a' * 64},
                                      per_file=False)
        self.assertNotIn('this file', mark)
        self.assertIn('wherever', said)

    def test_a_card_by_its_line(self):
        from src.file_scan import LOCATION_ONLY
        kind = sorted(LOCATION_ONLY)[0]
        mark, said = gui.ignore_words({'kind': kind}, per_file=False)
        self.assertIn('line', mark)
        self.assertIn('line', said)


class TestWhatTheDashboardSays(unittest.TestCase):
    """The browser's Scan Files page said "ignored from now on" of every
    ignore, and "Later scans leave these out" over the list, as if each were
    ignored everywhere."""

    def page(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, 'src', 'webui', 'app.js'), encoding='utf-8') as f:
            return f.read()

    def test_it_says_where_each_is_ignored(self):
        page = self.page()
        self.assertNotIn("'ignored from now on'", page)
        self.assertNotIn("'Later scans leave these out.", page)
        for words in ('ignored in this file', 'ignored on this line',
                      'ignored wherever it appears'):
            self.assertIn(words, page)
        # A script or macro finding is ignored in its file only.
        self.assertIn("ignoreButton(f, 'file')", page)
        # A card or SSN by its line, as src/file_scan.py's LOCATION_ONLY.
        from src.file_scan import LOCATION_ONLY
        for kind in LOCATION_ONLY:
            self.assertIn(f"'{kind}'", page)


if __name__ == '__main__':
    unittest.main()

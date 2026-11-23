"""
The desktop window at display scalings other than 100%.
=======================================================
NetSentinel is per-monitor DPI aware, so Windows enlarges nothing for it. Its
fonts followed the DPI, but the window (1280x820) and every dialog were sized
in pixels, so at 150% the text grew by half and the windows did not: the tabs
were cut to "Das", "Exp", "Pac", the Start button lost its edges, and the
update dialog's Install button was below its bottom edge until the dialog was
made larger. Tk also took its DPI from the one Windows fixes at sign-in, so a
laptop signed in on its own 150% screen and then docked to a 100% monitor kept
150% text. Seen on the owner's docked laptop, 2026-11-23.
"""

import os
import re
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src import ui_scale  # noqa: E402
from src.ui_scale import Display  # noqa: E402

gui = _test_support.import_gui()       # None where tkinter cannot be imported

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAPTOP = (0, 0, 1920, 1032)             # 1920x1080 less a taskbar
ULTRAWIDE = (0, 0, 3440, 1392)          # 3440x1440 less a taskbar


class TestScale(unittest.TestCase):

    def test_scale_follows_the_dpi(self):
        self.assertEqual(ui_scale.scale_of(96), 1.0)
        self.assertEqual(ui_scale.scale_of(120), 1.25)
        self.assertEqual(ui_scale.scale_of(144), 1.5)
        self.assertEqual(ui_scale.scale_of(192), 2.0)

    def test_never_smaller_than_designed(self):
        self.assertEqual(ui_scale.scale_of(72), 1.0)
        self.assertEqual(ui_scale.scale_of(None), 1.0)
        self.assertEqual(ui_scale.scale_of('wide'), 1.0)


class TestFit(unittest.TestCase):

    def outer(self, fitted, scale):
        w, h, x, y = fitted
        return (x, y, x + w + ui_scale.scaled(ui_scale.FRAME_WIDTH, scale),
                y + h + ui_scale.scaled(ui_scale.FRAME_HEIGHT, scale))

    def assertInside(self, box, work):
        self.assertGreaterEqual(box[0], work[0])
        self.assertGreaterEqual(box[1], work[1])
        self.assertLessEqual(box[2], work[2])
        self.assertLessEqual(box[3], work[3])

    def test_at_100_percent_the_window_is_as_designed_and_centred(self):
        self.assertEqual(ui_scale.fit(1280, 820, 1.0, LAPTOP), (1280, 820, 312, 86))

    def test_at_150_percent_the_window_grows_with_the_text(self):
        """It stayed 1280x820, holding text half again as large."""
        w, h, x, y = fitted = ui_scale.fit(1280, 820, 1.5, ULTRAWIDE)
        self.assertEqual((w, h), (1920, 1230))
        self.assertInside(self.outer(fitted, 1.5), ULTRAWIDE)

    def test_a_screen_too_small_gets_the_whole_work_area_not_more(self):
        fitted = ui_scale.fit(1280, 820, 1.5, LAPTOP)
        self.assertEqual(self.outer(fitted, 1.5), LAPTOP)

    def test_a_monitor_left_of_the_main_one(self):
        work = (-3440, 0, 0, 1392)
        fitted = ui_scale.fit(1280, 820, 1.0, work)
        self.assertInside(self.outer(fitted, 1.0), work)
        self.assertTrue(ui_scale.geometry(*fitted).startswith('1280x820+-'))

    def test_a_dialog_centres_on_its_window_but_stays_on_the_monitor(self):
        w, h, x, y = ui_scale.fit(640, 520, 1.0, LAPTOP, center_on=(400, 200, 1400, 900))
        self.assertAlmostEqual(x + (w + 16) / 2, 900, delta=1)
        self.assertAlmostEqual(y + (h + 39) / 2, 550, delta=1)
        near_edge = ui_scale.fit(640, 520, 1.5, LAPTOP, center_on=(1700, 900, 1920, 1032))
        self.assertInside(self.outer(near_edge, 1.5), LAPTOP)

    def test_a_tiny_work_area_still_gives_a_window(self):
        w, h, _, _ = ui_scale.fit(1280, 820, 2.0, (0, 0, 20, 20))
        self.assertGreaterEqual(min(w, h), 1)


class TestDisplayFor(unittest.TestCase):

    def test_none_away_from_windows(self):
        with mock.patch.object(ui_scale.sys, 'platform', 'linux'):
            self.assertIsNone(ui_scale.display_for())

    @unittest.skipUnless(sys.platform == 'win32', 'Windows only')
    def test_windows_says_the_pointer_monitors_dpi_and_work_area(self):
        display = ui_scale.display_for()
        if display is None:                # a session with no desktop to ask
            self.skipTest('Windows gave no monitor')
        self.assertGreaterEqual(display.dpi, 72)
        left, top, right, bottom = display.work
        self.assertGreater(right - left, 0)
        self.assertGreater(bottom - top, 0)


class TestEverySizeIsScaled(unittest.TestCase):
    """The windows were sized in literal pixels; they go through px() and _place now."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, 'src', 'gui.py'), encoding='utf-8') as f:
            cls.source = f.read()

    def test_no_window_is_sized_in_literal_pixels(self):
        self.assertEqual(re.findall(r'\.geometry\(\s*["\']\d+x\d+', self.source), [])
        self.assertEqual(re.findall(r'\.minsize\(\s*\d', self.source), [])

    def test_no_text_wraps_at_a_literal_width(self):
        self.assertEqual(re.findall(r'wraplength=\d', self.source), [])

    def test_no_table_column_is_a_literal_width(self):
        self.assertEqual(re.findall(r'\.column\([^)]*\bwidth=width\b', self.source), [])


@unittest.skipIf(gui is None, 'tkinter is not available')
class _WithTk(unittest.TestCase):

    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError as e:           # no display (GitHub's Linux runners)
            self.skipTest(f'no display for Tk: {e}')
        self.root.withdraw()
        if hasattr(gui, '_UI_SCALE'):          # module state: put it back for later tests
            self.addCleanup(setattr, gui, '_UI_SCALE', gui._UI_SCALE)

    def tearDown(self):
        _test_support.destroy_tk(self)

    def new_toplevels(self, before):
        import tkinter as tk
        return [w for w in self.root.winfo_children()
                if w not in before and isinstance(w, tk.Toplevel)]

    def buttons_in_view(self, top):
        """The labels of buttons wholly inside the window."""
        import tkinter as tk
        top.update()
        bottom = top.winfo_rooty() + top.winfo_height()
        shown, todo = [], list(top.winfo_children())
        while todo:
            w = todo.pop()
            todo.extend(w.winfo_children())
            if (isinstance(w, tk.Button) and w.winfo_ismapped()
                    and w.winfo_rooty() + w.winfo_height() <= bottom):
                shown.append(w.cget('text'))
        return shown

    def bare_gui(self, **app):
        g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.root = self.root
        g.app = SimpleNamespace(**app)
        return g


class TestTheFontsFollowTheMonitor(_WithTk):

    def scaling(self):
        return float(self.root.tk.call('tk', 'scaling'))

    def test_docked_to_a_100_percent_monitor_after_signing_in_at_150(self):
        """Tk's own DPI is the sign-in one; the monitor the window opens on wins."""
        self.root.tk.call('tk', 'scaling', 2.0)          # 144 DPI, as Tk read it
        with mock.patch.object(gui.ui_scale, 'display_for', return_value=Display(96, ULTRAWIDE)):
            display = gui.apply_display_scaling(self.root)
        self.assertEqual(display.work, ULTRAWIDE)
        self.assertAlmostEqual(self.scaling(), 96 / 72, places=2)
        self.assertEqual(gui.px(1280), 1280)

    def test_a_150_percent_monitor(self):
        with mock.patch.object(gui.ui_scale, 'display_for', return_value=Display(144, LAPTOP)):
            gui.apply_display_scaling(self.root)
        self.assertAlmostEqual(self.scaling(), 2.0, places=2)
        self.assertEqual(gui.px(1280), 1920)

    def test_without_windows_tk_says(self):
        with mock.patch.object(gui.ui_scale, 'display_for', return_value=None), \
                mock.patch.object(self.root, 'winfo_fpixels', return_value=120.0):
            display = gui.apply_display_scaling(self.root)
        self.assertEqual(display.dpi, 120.0)
        self.assertEqual(gui.px(100), 125)

    def test_table_rows_are_as_tall_as_their_text(self):
        """ttk kept rows 20px at any scaling; at 150% the text is 22px."""
        from tkinter import font as tkfont, ttk
        self.root.tk.call('tk', 'scaling', 2.0)
        gui._UI_SCALE = 1.5
        gui.style_tables(self.root)
        text = tkfont.Font(root=self.root, font=('Consolas', 9)).metrics('linespace')
        self.assertGreater(int(ttk.Style(self.root).lookup('Treeview', 'rowheight')), text)


class TestTheTabsFit(_WithTk):

    def notebook(self, labels, page_width=1):
        import tkinter as tk
        from tkinter import ttk
        nb = ttk.Notebook(self.root, style='Dark.TNotebook')
        for label in labels:
            nb.add(tk.Frame(nb, width=page_width, height=1), text=label)
        return nb

    def widened_to(self, nb):
        gui._UI_SCALE = 1.0
        g = self.bare_gui()
        g.notebook = nb
        sizes = []
        g._size_window = sizes.append
        g._fit_tabs()
        return sizes

    def test_a_tab_row_wider_than_the_window_widens_it(self):
        sizes = self.widened_to(self.notebook(['A long tab label ' * 3] * 12))
        self.assertEqual(len(sizes), 1)
        self.assertGreater(sizes[0], 1280)

    def test_a_wide_page_is_not_the_tab_row(self):
        """The notebook asks for its widest page's width: 1700px for Settings."""
        self.assertEqual(self.widened_to(self.notebook(['Short'] * 3, page_width=3000)), [])


class TestButtonsStayInView(_WithTk):
    """Packed after a part that expands, buttons got no room in a short window."""

    def test_the_update_dialogs_buttons(self):
        notes = '\n'.join(f'- Change {i}, with enough words to wrap in the dialog.' for i in range(60))
        info = SimpleNamespace(version='9.9.9', notes=notes, installable=True, exe_size=81e6,
                               page_url='https://example.invalid/')
        g = self.bare_gui(updater=SimpleNamespace(available=info, can_install=True))
        before = set(self.root.winfo_children())
        g._show_update()
        (dialog,) = self.new_toplevels(before)
        dialog.geometry('640x300')
        self.assertEqual(sorted(self.buttons_in_view(dialog)),
                         ['Install and restart', 'Later', 'Release page'])

    def test_the_about_dialogs_close(self):
        g = self.bare_gui()
        before = set(self.root.winfo_children())
        g._show_about()
        (about,) = self.new_toplevels(before)
        about.geometry('600x400')
        self.assertEqual(self.buttons_in_view(about), ['Close'])

    def test_the_alert_windows_buttons(self):
        alert = {'id': None, 'title': 'Port scan', 'severity': 'HIGH', 'rule_id': 'PORT-SCAN',
                 'description': 'One host tried 120 ports on another. ' * 6,
                 'src_ip': '192.0.2.10', 'dst_ip': '198.51.100.20', 'protocol': 'TCP',
                 'evidence': {f'field_{i}': 'a value ' * 6 for i in range(30)}}
        import tkinter as tk
        parent = tk.Toplevel(self.root)        # it is transient: hidden with a hidden parent
        window = gui.AlertDetailWindow(parent, alert)
        window.win.geometry('750x300')
        self.assertIn('Close', self.buttons_in_view(window.win))


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestCharts(unittest.TestCase):

    def test_a_chart_draws_across_its_card(self):
        """It drew 500px wide whatever the card's width."""
        chart = gui.MiniChart.__new__(gui.MiniChart)
        chart._redraw = mock.Mock()
        gui.MiniChart._resized(chart, SimpleNamespace(width=900, height=180))
        self.assertEqual((chart.chart_width, chart.chart_height), (900, 180))
        chart._redraw.assert_called_once()


if __name__ == '__main__':
    unittest.main()

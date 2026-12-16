"""
NetSentinel GUI Dashboard
=========================
Real-time network monitoring dashboard with traffic charts,
alert feed, flow table, ML status, and settings.
Built with tkinter + ttk for zero extra dependencies.
"""

import ipaddress
import os
import queue
import re
import threading
import time
import logging
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, font as tkfont
from collections import deque

from src import presentation, ui_scale, __version__

logger = logging.getLogger("NetSentinel.GUI")

# How much larger than at 100% this display draws (src/ui_scale.py). Every size
# in pixels below was designed for 100% and goes through px(); fonts are in
# points and follow Tk's scaling, which apply_display_scaling sets to match.
_UI_SCALE = 1.0


def px(n):
    """A size in pixels at 100%, for this display."""
    return ui_scale.scaled(n, _UI_SCALE)


def _display_for(window, pointer=False):
    """
    The monitor a window is on (or, with pointer, the one under the pointer),
    from Windows; elsewhere, Tk's idea of the screen.
    """
    hwnd = None if pointer else ui_scale.window_handle(window.winfo_toplevel())
    display = ui_scale.display_for(hwnd)
    if display is None:
        try:
            dpi = window.winfo_fpixels('1i')
        except (tk.TclError, ValueError):
            dpi = ui_scale.BASE_DPI
        display = ui_scale.Display(dpi=dpi, work=(0, 0, window.winfo_screenwidth(),
                                                  window.winfo_screenheight()))
    return display


def apply_display_scaling(root):
    """
    Size fonts and px() for the monitor the window opens on, the one under the
    pointer where the owner just started it. Before this, Tk took the system
    DPI, which Windows fixes at sign-in: docked after signing in on a 150%
    laptop screen, a 100% monitor got 150% text. Returns the Display.
    """
    global _UI_SCALE
    display = _display_for(root, pointer=True)
    _UI_SCALE = ui_scale.scale_of(display.dpi)
    try:
        # Points to pixels: Tk's scaling is pixels per point, 1/72 inch.
        root.tk.call('tk', 'scaling', _UI_SCALE * ui_scale.BASE_DPI / 72.0)
    except tk.TclError:
        pass
    return display


def style_tables(root):
    """Every table's look. ttk keeps rows 20px tall at any scaling, and at 150%
    the text is 22px: rows follow the font now."""
    from tkinter import font as tkfont
    row_font = ('Consolas', 9)
    style = ttk.Style(root)
    style.configure('Treeview',
                    background=COLORS['bg_card'],
                    foreground=COLORS['text'],
                    fieldbackground=COLORS['bg_card'],
                    font=row_font,
                    rowheight=tkfont.Font(root=root, font=row_font).metrics('linespace') + px(6))
    style.configure('Treeview.Heading',
                    background=COLORS['bg_panel'],
                    foreground=COLORS['text_dim'],
                    font=('Segoe UI', 9, 'bold'))


def _place(win, width, height, parent=None):
    """
    Size a window designed at width x height for 100% for this display, inside
    the work area of its monitor and centred on parent. A fixed size in pixels
    held 150% text in a 100% window, and the update dialog's buttons were
    never seen.
    """
    display = _display_for(parent if parent is not None else win)
    box = None
    if parent is not None:
        try:
            x, y = parent.winfo_rootx(), parent.winfo_rooty()
            box = (x, y, x + parent.winfo_width(), y + parent.winfo_height())
        except tk.TclError:
            pass
    win.geometry(ui_scale.geometry(*ui_scale.fit(width, height, _UI_SCALE,
                                                 display.work, center_on=box)))

# ─── Color Palette ─────────────────────────────────────────────────────────────
COLORS = {
    'bg_dark':      '#0d1117',
    'bg_panel':     '#161b22',
    'bg_card':      '#1c2333',
    'bg_input':     '#21262d',
    'border':       '#30363d',
    'text':         '#e6edf3',
    'text_dim':     '#8b949e',
    'accent':       '#58a6ff',
    'accent_hover': '#79c0ff',
    'green':        '#3fb950',
    'green_dim':    '#238636',
    'yellow':       '#d29922',
    'orange':       '#db6d28',
    'red':          '#f85149',
    'red_dim':      '#da3633',
    'purple':       '#bc8cff',
    'cyan':         '#39d2c0',
}

SEVERITY_COLORS = {
    'LOW':      COLORS['cyan'],
    'MEDIUM':   COLORS['yellow'],
    'HIGH':     COLORS['orange'],
    'CRITICAL': COLORS['red'],
}

# Rows the Alerts tab shows, newest first; the alert store keeps more
# (alerts.max_stored), and Export has them all.
ALERTS_SHOWN = 1000

# The Alerts tab's order until a column heading is clicked: newest first.
ALERT_SORT_DEFAULT = ('time', True)
# The File Analyzer's list of what a capture raised.
PCAP_ALERTS_SHOWN = 2000
# How often alerts heard from other threads are added to the window (ms).
ALERT_BATCH_MS = 500

# How often the window runs what other threads handed it (MainThreadCalls).
UI_CALLS_MS = 100

# The Health card asks app.health() at most this often (s): it walks folders.
HEALTH_EVERY_SEC = 30
# Problems the Health card shows, each cut to HEALTH_PROBLEM_CHARS.
HEALTH_PROBLEMS_SHOWN = 10
HEALTH_PROBLEM_CHARS = 600

# The Forensics Vault's services list shows at most this many.
SERVICES_SHOWN = 300

# Settings' choices for bacnet.mode (config.BACNET_MODES), as (value, shown).
BACNET_CHOICES = (
    ('watch', 'Watch it'),
    ('workstation', "This PC runs the building's controls"),
    ('off', 'Off'),
)


class _Choice:
    """A Settings drop-down: shows the text, gives back the value."""

    def __init__(self, var, choices):
        self._var = var
        self._values = {text: value for value, text in choices}

    def get(self):
        return self._values.get(self._var.get(), self._var.get())


class MainThreadCalls:
    """
    Work other threads hand to the window, run on the Tk thread when the window
    drains it (run_pending, on a timer). Tk is not thread-safe, and
    `root.after` from a worker is a Tk call too: a folder scan made one per
    alert, 20,000 of them for a big folder. No Tk in here, so any thread may
    call call, gather and latest.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._pending = deque()     # [key, fn, args, items]
        self._open = {}             # key -> its entry still waiting in _pending

    def call(self, fn, *args):
        """Run fn(*args) on the Tk thread, in turn."""
        with self._lock:
            self._pending.append([None, fn, args, None])

    def gather(self, key, fn, item):
        """
        Collect items for one fn(items) call: a flood of alerts becomes one batch.
        The batch keeps its place among other calls; an item that comes after a
        later call starts a new batch, so nothing runs out of order.
        """
        with self._lock:
            entry = self._open.get(key)
            if entry is None or entry is not (self._pending[-1] if self._pending else None):
                entry = [key, fn, (), []]
                self._pending.append(entry)
                self._open[key] = entry
            entry[3].append(item)

    def latest(self, key, fn, *args):
        """Run fn(*args) on the Tk thread; a newer one for the same key, still
        waiting, replaces it (progress text: only the newest is worth showing)."""
        with self._lock:
            entry = self._open.get(key)
            if entry is not None and entry[3] is None:
                entry[1], entry[2] = fn, args
                return
            entry = [key, fn, args, None]
            self._pending.append(entry)
            self._open[key] = entry

    def run_pending(self):
        """On the Tk thread: run what is waiting. What those calls hand over in
        turn waits for the next drain. Returns how many ran."""
        with self._lock:
            entries, self._pending = self._pending, deque()
            self._open.clear()
        for _key, fn, args, items in entries:
            try:
                if items is None:
                    fn(*args)
                else:
                    fn(items)
            except Exception as e:      # one failure must not stop the others
                logger.error("Window update from another thread failed: %s", e)
        return len(entries)


def sync_tree(tree, rows):
    """
    Make a table show `rows`, [(row id, values)] in order, by changing what
    differs: deleting every row and inserting them again lost the selection and
    the scroll position at each refresh.
    """
    keep = {iid for iid, _values in rows}
    gone = [iid for iid in tree.get_children() if iid not in keep]
    if gone:
        tree.delete(*gone)
    for index, (iid, values) in enumerate(rows):
        if tree.exists(iid):
            tree.item(iid, values=values)
            if tree.index(iid) != index:
                tree.move(iid, '', index)
        else:
            tree.insert('', index, iid=iid, values=values)


# ─── Mouse wheel ───────────────────────────────────────────────────────────────
# A canvas has no wheel binding of its own, so the scrolling pages built on one
# each bound the wheel for the whole application. One turn scrolled all three of
# them at once, on whichever tabs they were, and the other six pages did not
# scroll at all; every alert window opened added another binding, never removed.
# Now one handler scrolls the innermost area under the pointer that has further
# to go. Text, lists, tables and scrollbars scroll themselves.

_SCROLLS_ITSELF = {'Text', 'Listbox', 'Treeview'}
_ACTS_ON_WHEEL = {'TScrollbar', 'Scrollbar', 'TCombobox'}


def wheel_steps(event):
    """Lines to scroll: positive is down. Windows gives 120 a notch, X11 buttons 4/5."""
    if getattr(event, 'num', None) == 4:
        return -1
    if getattr(event, 'num', None) == 5:
        return 1
    delta = getattr(event, 'delta', 0) or 0
    return -round(delta / 120) or (-1 if delta > 0 else 1 if delta < 0 else 0)


def _has_further_to_go(widget):
    try:
        first, last = (float(v) for v in widget.yview())
    except (tk.TclError, TypeError, ValueError):
        return False
    return first > 0 or last < 1


def on_mousewheel(event):
    origin = event.widget
    if isinstance(origin, str):              # Tk's own, e.g. a drop-down's list
        return
    try:
        widget = origin.winfo_containing(event.x_root, event.y_root) or origin
    except (KeyError, tk.TclError):
        widget = origin
    steps = wheel_steps(event)
    while widget is not None and steps:
        kind = widget.winfo_class()
        if kind in _ACTS_ON_WHEEL and widget is origin:
            return
        if (kind in _SCROLLS_ITSELF or getattr(widget, 'wheel_scrolls', False)) \
                and _has_further_to_go(widget):
            if not (widget is origin and kind in _SCROLLS_ITSELF):
                widget.yview_scroll(steps, 'units')
            return
        widget = widget.master


def wheel_scrollable(canvas):
    """Let the wheel scroll this canvas when the pointer is over it."""
    canvas.wheel_scrolls = True
    root = canvas._root()
    if not getattr(root, '_wheel_router', False):
        root.bind_all('<MouseWheel>', on_mousewheel)
        if root.tk.call('tk', 'windowingsystem') == 'x11':
            root.bind_all('<Button-4>', on_mousewheel)
            root.bind_all('<Button-5>', on_mousewheel)
        root._wheel_router = True
    return canvas


def _is_address(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


# Text settings with a shape: (check, what it must be). A blank is allowed.
_TEXT_SHAPES = {
    'alerts.severity_filter': (lambda v: v.upper() in ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'),
                               'must be LOW, MEDIUM, HIGH or CRITICAL'),
    'syslog.bind': (_is_address, "must be one of this PC's addresses, such as 192.168.1.20"),
    'syslog.allowed_senders': (
        lambda v: all(_is_address(a) for a in re.split(r'[,\s]+', v) if a),
        'must be addresses, such as 192.168.1.1, separated by commas'),
    'notify.smtp_host': (
        lambda v: _is_address(v) or bool(_HOST.match(v)),
        'must be a name or an address, such as mail.example.com'),
}


def _email_problem(text):
    if all(_EMAIL.match(part.strip()) for part in text.split(',')):
        return ''
    return 'must be an email address, such as me@example.com'


def _webhook_problem(text):
    from src.notify import webhook_problem
    return webhook_problem(text)


# Text settings checked by a function that says why: '' when it is right.
_TEXT_CHECKS = {
    'notify.webhook_url': _webhook_problem,
    'notify.email_to': _email_problem,
    'notify.email_from': _email_problem,
}


def _range_words(lo, hi):
    if hi is None:
        return f"at least {lo:g}"
    return f"from {lo:g} to {hi:g}"


def settings_from_form(raw, reasons=None):
    """
    The Settings form's values, typed: ({key: value}, [keys that are wrong]).
    `reasons`, a dict, gets why for each wrong key, in words.

    A setting whose default is a number must be one, within its limits
    (config.SETTING_LIMITS; a fraction from 0 to 1 when it has none and its
    default is one). The form used to keep '15x' or '5,514' as a string, which
    then stopped NetSentinel starting (int() in a constructor) or silently
    switched IDS rules off (a threshold compared as a string); and it saved
    25 as the anomaly threshold, which no score reaches, so ML alerts stopped
    without a word. A text setting stays text: one typed as digits was saved
    as a number. A few text settings have a shape they must have.
    """
    from src.config import (DEFAULT_CONFIG, FRACTIONAL_SETTINGS, SETTING_LIMITS,
                            as_float, as_int)
    reasons = {} if reasons is None else reasons
    values, bad = {}, []

    def wrong(key, why):
        bad.append(key)
        reasons[key] = why

    for key, val in raw.items():
        if isinstance(val, bool):
            values[key] = val
            continue
        section, _, name = key.partition('.')
        default = DEFAULT_CONFIG
        for part in key.split('.'):
            default = default.get(part) if isinstance(default, dict) else None
        text = str(val).strip()
        if isinstance(default, (int, float)) and not isinstance(default, bool):
            fractional = isinstance(default, float) or (section, name) in FRACTIONAL_SETTINGS
            limits = SETTING_LIMITS.get((section, name))
            if limits is None:
                limits = (0.0, 1.0) if isinstance(default, float) and 0 < default < 1 \
                    else (0, None)
            lo, hi = limits
            number = (as_float if fractional else as_int)(text, None)
            if number is None:
                wrong(key, 'needs a number' if fractional else 'needs a whole number')
            elif number < lo or (hi is not None and number > hi):
                wrong(key, f"must be {_range_words(lo, hi)}")
            else:
                values[key] = number
            continue
        shape = _TEXT_SHAPES.get(key)
        if shape is not None and text and not shape[0](text):
            wrong(key, shape[1])
            continue
        check = _TEXT_CHECKS.get(key)
        why = check(text) if check is not None and text else ''
        if why:
            wrong(key, why)
            continue
        if key == 'alerts.severity_filter':
            text = text.upper()
        values[key] = text
    return values, bad


def list_entries(text):
    """
    The blacklist box's lines as (addresses and networks, domains, [lines that
    are neither]). They were saved as typed, and a line the rules cannot use
    was ignored with only a log line saying so.
    """
    addresses, domains, bad = [], [], []
    for line in text.splitlines():
        entry = line.strip()
        if not entry:
            continue
        try:
            if '/' in entry:
                ipaddress.ip_network(entry, strict=False)
            else:
                ipaddress.ip_address(entry)
            addresses.append(entry)
            continue
        except ValueError:
            pass
        if _DOMAIN.match(entry):
            domains.append(entry.lower().lstrip('.'))
        else:
            bad.append(entry)
    return addresses, domains, bad


def whitelist_entries(text):
    """
    The whitelist box's lines, as list_entries, except that a network is
    refused: the rules match whitelists.ips by address only
    (ids_engine._address_entries, networks=False), so one there would be
    saved and never used.
    """
    addresses, domains, bad = [], [], []
    for line in text.splitlines():
        a, d, b = list_entries(line)
        if a and '/' in a[0] and ipaddress.ip_network(a[0], strict=False).num_addresses > 1:
            bad.append(a[0])
        else:
            addresses += a
            domains += d
            bad += b
    return addresses, domains, bad


# A domain: dot-separated labels of letters, digits and hyphens, ending in a
# name of letters (a leading dot, as in .example.com, is allowed).
_DOMAIN = re.compile(r'^\.?(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+'
                     r'[a-z][a-z0-9-]{0,62}$', re.IGNORECASE)
# A host name: dot-separated labels, one label allowed (a name on this network).
_HOST = re.compile(r'^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
                   r'(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$', re.IGNORECASE)
_EMAIL = re.compile(r'^[^@\s,]+@[^@\s,]+\.[^@\s,]+$')


def ignore_words(finding, per_file):
    """
    What "[ignore]" did, for the mark left in the report and the status line.
    A script or macro finding is ignored in its own file only (the command in
    that file); a card or SSN on its line; any other secret wherever its
    value appears.
    """
    from src.file_scan import LOCATION_ONLY
    tail = " The browser's Scan Files page lists and removes ignored items."
    if per_file:
        return ("(ignored in this file from now on)",
                "Ignored in this file only: later scans of it leave that command out, and "
                "the same thing in another file is still reported." + tail)
    if str(finding.get('kind') or '') in LOCATION_ONLY or not finding.get('ignore_key'):
        return ("(ignored on this line from now on)",
                "Ignored on this line of this file: later scans leave it out there." + tail)
    return ("(ignored from now on)",
            "Ignored wherever it appears: later scans leave it out." + tail)


class _FormConfig:
    """The Settings form's values where a Config is expected: Send test
    sends with what is in the form, not what was saved."""

    def __init__(self, values):
        self._values = values

    def get(self, *keys, default=None):
        return self._values.get('.'.join(keys), default)


# ─── Start with Windows ────────────────────────────────────────────────────────

def exe_sha256(path):
    """
    SHA-256 of this exe, read through this process's hold on it
    (launch_guard): what autostart.install_copy checked its copy against, so
    the copy is started only if it is still those bytes.
    """
    from src.launch_guard import held, own_exe_hold, sha256_of
    hold = own_exe_hold(path)
    if hold is not None:
        return sha256_of(hold)
    with held(path) as f:
        return sha256_of(f)


def start_installed_copy(exe_path, sha256, monitor=False):
    """
    Start the copy in Program Files in place of this one, as the Restart
    button starts this exe: held, checked against sha256, and kept held until
    the new copy holds its own file. Waits for that: not on the Tk thread.
    """
    import subprocess
    from src.launch_guard import start_held
    from src.restart import relaunch_command, relaunch_environment
    command = relaunch_command(executable=exe_path, frozen=True, monitor=monitor)
    flags = 0
    if os.name == 'nt':
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    return start_held(command, sha256=sha256, until_held=True,
                      cwd=os.path.dirname(exe_path), env=relaunch_environment(),
                      creationflags=flags, close_fds=True)


class StyledFrame(tk.Frame):
    """A dark-themed frame."""
    def __init__(self, parent, **kwargs):
        kwargs.setdefault('bg', COLORS['bg_dark'])
        super().__init__(parent, **kwargs)


class Card(tk.Frame):
    """A card-style container with border."""
    def __init__(self, parent, title="", **kwargs):
        kwargs.setdefault('bg', COLORS['bg_card'])
        kwargs.setdefault('highlightbackground', COLORS['border'])
        kwargs.setdefault('highlightthickness', 1)
        kwargs.setdefault('padx', 12)
        kwargs.setdefault('pady', 8)
        super().__init__(parent, **kwargs)

        if title:
            lbl = tk.Label(self, text=title, font=('Segoe UI', 10, 'bold'),
                          fg=COLORS['text_dim'], bg=COLORS['bg_card'], anchor='w')
            lbl.pack(fill='x', pady=(0, 6))


class MetricWidget(tk.Frame):
    """Displays a single metric with label and value."""
    def __init__(self, parent, label, value="0", color=None, **kwargs):
        kwargs.setdefault('bg', COLORS['bg_card'])
        super().__init__(parent, **kwargs)

        self._label = tk.Label(self, text=label, font=('Segoe UI', 8),
                               fg=COLORS['text_dim'], bg=COLORS['bg_card'])
        self._label.pack(anchor='w')

        self._value = tk.Label(self, text=value,
                               font=('Segoe UI Semibold', 18),
                               fg=color or COLORS['accent'],
                               bg=COLORS['bg_card'])
        self._value.pack(anchor='w')

    def set_value(self, value, color=None):
        self._value.config(text=value)
        if color:
            self._value.config(fg=color)


class MiniChart(tk.Canvas):
    """A simple real-time line/bar chart using Canvas."""
    def __init__(self, parent, width=300, height=80, max_points=60, **kwargs):
        kwargs.setdefault('bg', COLORS['bg_card'])
        kwargs.setdefault('highlightthickness', 0)
        super().__init__(parent, width=width, height=height, **kwargs)
        self.max_points = max_points
        self.data = deque(maxlen=max_points)
        self.chart_width = width
        self.chart_height = height
        # Draw across the card, not the width it was made with.
        self.bind('<Configure>', self._resized)

    def _resized(self, event):
        if event.width > 1 and event.height > 1:
            self.chart_width, self.chart_height = event.width, event.height
            self._redraw()

    def add_point(self, value, draw=True):
        """Record a value; draw=False when the chart is not on screen (its
        history carries on, and it is drawn when its tab is opened)."""
        self.data.append(value)
        if draw:
            self._redraw()

    def _redraw(self):
        self.delete('all')
        if len(self.data) < 2:
            return

        data = list(self.data)
        max_val = max(data) if max(data) > 0 else 1
        w = self.chart_width
        h = self.chart_height
        pad = 4

        # Draw grid lines
        for i in range(4):
            y = pad + (h - 2*pad) * i / 3
            self.create_line(0, y, w, y, fill=COLORS['border'], dash=(2, 4))

        # Draw filled area + line
        points = []
        for i, val in enumerate(data):
            x = pad + (w - 2*pad) * i / (self.max_points - 1)
            y = h - pad - (h - 2*pad) * (val / max_val)
            points.append((x, y))

        if len(points) >= 2:
            # Filled area
            fill_points = [(points[0][0], h - pad)]
            fill_points.extend(points)
            fill_points.append((points[-1][0], h - pad))
            flat = [coord for p in fill_points for coord in p]
            self.create_polygon(flat, fill='#1a3a5c', outline='')

            # Line
            flat_line = [coord for p in points for coord in p]
            self.create_line(flat_line, fill=COLORS['accent'], width=2, smooth=True)

            # Current value text
            self.create_text(
                w - pad, pad + 4,
                text=self._format_value(data[-1]),
                fill=COLORS['accent'], font=('Segoe UI', 8, 'bold'),
                anchor='ne'
            )

    @staticmethod
    def _format_value(val):
        if val >= 1_000_000:
            return f"{val/1_000_000:.1f}M"
        if val >= 1_000:
            return f"{val/1_000:.1f}K"
        return f"{val:.0f}"


# One evidence value shows at most this many characters; Copy details has more.
EVIDENCE_SHOWN = 4000


def selectable_text(parent, text, fg=None, font=('Consolas', 9), width=500, max_lines=30):
    """
    Read-only text that can be selected and copied, sized to its content:
    the alert window's evidence was all Labels, and none of it could be
    copied. width is in pixels at 100%. The text came off the network: cut to
    EVIDENCE_SHOWN.
    """
    text = str(text)
    if len(text) > EVIDENCE_SHOWN:
        text = text[:EVIDENCE_SHOWN] + ' ...'
    char = max(1, tkfont.Font(root=parent, font=font).measure('0'))
    columns = max(10, px(width) // char)
    lines = sum(max(1, -(-len(line) // columns)) for line in text.split('\n'))
    bg = parent.cget('bg')
    widget = tk.Text(parent, font=font, fg=fg or COLORS['text'], bg=bg, relief='flat', bd=0,
                     highlightthickness=0, wrap='word', width=columns,
                     height=min(lines, max_lines), padx=0, pady=0, cursor='xterm',
                     selectbackground=COLORS['accent'], inactiveselectbackground=COLORS['accent'])
    widget.insert('1.0', text)
    widget.config(state='disabled')         # selectable, and copied with Ctrl+C
    return widget


class AlertDetailWindow:
    """Popup window showing full alert details with domain resolution and structured analysis."""

    def __init__(self, parent, alert_dict, actions=None):
        self._actions = actions
        self._alert_dict = alert_dict
        self.win = tk.Toplevel(parent)
        self.win.title(f"Alert Detail — {alert_dict.get('title', '')}")
        _place(self.win, 750, 700, parent)
        self.win.configure(bg=COLORS['bg_dark'])
        self.win.transient(parent)
        self.win.grab_set()

        sev = alert_dict.get('severity', 'LOW')
        color = SEVERITY_COLORS.get(sev, COLORS['text_dim'])
        evidence = alert_dict.get('evidence') or {}

        # ─── Header ────────────────────────────────────────────
        header = tk.Frame(self.win, bg=COLORS['bg_panel'], pady=12, padx=16)
        header.pack(fill='x')

        sev_badge = tk.Label(header, text=f" {sev} ", font=('Consolas', 10, 'bold'),
                             fg=COLORS['bg_dark'], bg=color, padx=8, pady=2)
        sev_badge.pack(side='left')

        title_lbl = tk.Label(header, text=alert_dict.get('title', ''),
                             font=('Segoe UI', 13, 'bold'),
                             fg=COLORS['text'], bg=COLORS['bg_panel'])
        title_lbl.pack(side='left', padx=(12, 0))

        time_lbl = tk.Label(header, text=alert_dict.get('time_str', ''),
                            font=('Consolas', 9), fg=COLORS['text_dim'],
                            bg=COLORS['bg_panel'])
        time_lbl.pack(side='right')

        # ─── Description ────────────────────────────────────────
        desc_frame = tk.Frame(self.win, bg=COLORS['bg_dark'], padx=16, pady=8)
        desc_frame.pack(fill='x')
        tk.Label(desc_frame, text=alert_dict.get('description', ''),
                font=('Segoe UI', 10), fg=COLORS['text'], bg=COLORS['bg_dark'],
                wraplength=px(700), justify='left', anchor='w').pack(fill='x')

        # ─── Main scrollable content ────────────────────────────
        content_frame = tk.Frame(self.win, bg=COLORS['bg_dark'])
        content_frame.pack(fill='both', expand=True, padx=12, pady=4)

        canvas = tk.Canvas(content_frame, bg=COLORS['bg_dark'], highlightthickness=0)
        scrollbar = ttk.Scrollbar(content_frame, orient='vertical', command=canvas.yview)
        scroll_inner = tk.Frame(canvas, bg=COLORS['bg_dark'])
        scroll_inner.bind('<Configure>',
            lambda e: canvas.configure(scrollregion=canvas.bbox('all')))
        inner_id = canvas.create_window((0, 0), window=scroll_inner, anchor='nw')
        # The cards span the window, at any size the display gives it.
        canvas.bind('<Configure>', lambda e: canvas.itemconfigure(inner_id, width=e.width),
                    add='+')
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        wheel_scrollable(canvas)

        # ─── CONNECTION section (with domain resolution) ──────
        conn_card = Card(scroll_inner, title="CONNECTION")
        conn_card.pack(fill='x', pady=(0, 6))

        src_ip = alert_dict.get('src_ip', '')
        dst_ip = alert_dict.get('dst_ip', '')
        src_port = alert_dict.get('src_port', '')
        dst_port = alert_dict.get('dst_port', '')

        # Resolve domains from evidence
        dst_domains = evidence.get('destination_domains', [])
        src_domains = evidence.get('source_domains', [])
        host = evidence.get('extra', {}).get('host', '') or evidence.get('host', '')

        conn_fields = []
        src_str = presentation.endpoint(src_ip, src_port) or '—'
        if src_domains:
            src_str += f"  ({', '.join(str(d) for d in src_domains[:2])})"
        conn_fields.append(('Source', src_str))

        dst_str = presentation.endpoint(dst_ip, dst_port) or '—'
        if dst_domains and dst_domains != ['No domain — direct IP']:
            dst_str += f"  ({', '.join(str(d) for d in dst_domains[:2])})"
        elif host:
            dst_str += f"  ({host})"
        conn_fields.append(('Destination', dst_str))

        conn_fields.append(('Protocol', alert_dict.get('protocol', '') or evidence.get('protocol', '—')))
        conn_fields.append(('Rule ID', alert_dict.get('rule_id', '—')))
        conn_fields.append(('Category', alert_dict.get('category', '—')))

        for label, value in conn_fields:
            row = tk.Frame(conn_card, bg=COLORS['bg_card'])
            row.pack(fill='x', pady=1)
            tk.Label(row, text=f"{label}:", font=('Segoe UI', 9, 'bold'),
                    fg=COLORS['text_dim'], bg=COLORS['bg_card'],
                    width=16, anchor='w').pack(side='left')
            tk.Label(row, text=str(value), font=('Consolas', 9),
                    fg=COLORS['text'], bg=COLORS['bg_card'],
                    anchor='w', wraplength=px(550)).pack(side='left', padx=(4, 0))

        # ─── VERIFICATION VERDICT (prominent) ────────────────
        av = evidence.get('alert_verification', {})
        if av:
            verdict = av.get('verdict', 'UNKNOWN')
            confidence = av.get('confidence', '?')
            summary = av.get('auto_assessment', '')
            reasoning = av.get('reasoning', [])

            verdict_colors = {
                'FALSE_POSITIVE': COLORS['green'],
                'LIKELY_FALSE_POSITIVE': '#66aa66',
                'INCONCLUSIVE': COLORS['yellow'],
                'LIKELY_THREAT': COLORS['orange'],
                'VERIFIED_THREAT': COLORS['red'],
            }
            v_color = verdict_colors.get(verdict, COLORS['text_dim'])

            v_card = Card(scroll_inner, title="VERDICT")
            v_card.pack(fill='x', pady=(0, 6))

            v_header = tk.Frame(v_card, bg=COLORS['bg_card'])
            v_header.pack(fill='x')
            tk.Label(v_header, text=f" {verdict} ", font=('Consolas', 11, 'bold'),
                    fg=COLORS['bg_dark'], bg=v_color, padx=8, pady=2).pack(side='left')
            tk.Label(v_header, text=f"  Confidence: {confidence}",
                    font=('Consolas', 9), fg=COLORS['text_dim'],
                    bg=COLORS['bg_card']).pack(side='left', padx=8)

            if summary:
                tk.Label(v_card, text=summary, font=('Segoe UI', 9),
                        fg=COLORS['text'], bg=COLORS['bg_card'],
                        wraplength=px(650), justify='left', anchor='w').pack(fill='x', pady=(4, 2))

            if reasoning:
                for reason in reasoning:
                    tk.Label(v_card, text=f"  • {reason}", font=('Segoe UI', 9),
                            fg=COLORS['text_dim'], bg=COLORS['bg_card'],
                            wraplength=px(620), justify='left', anchor='w').pack(fill='x')

        # ─── Structured evidence sections ─────────────────────
        # Group evidence into logical sections
        shown_keys = {'alert_verification', 'destination_domains', 'source_domains',
                      'connection', 'protocol', 'flags', 'packet_size', 'payload_size',
                      'encrypted', 'process', 'dns_query'}

        # Section: What was detected
        detect_keys = {'service', 'server', 'port', 'user_agent', 'matched_signature',
                       'method', 'url', 'attack_type', 'full_request',
                       'credential_type', 'value', 'data_type',
                       'packets_observed', 'bytes_transferred', 'clients',
                       'has_https', 'domain_entropy', 'name_score_bits', 'total_dga_domains',
                       'sample_domains', 'latest_domain'}
        detect_items = [(k, v) for k, v in evidence.items()
                        if k in detect_keys and k not in shown_keys]
        if detect_items:
            det_card = Card(scroll_inner, title="WHAT WAS DETECTED")
            det_card.pack(fill='x', pady=(0, 6))
            self._render_evidence(det_card, detect_items)
            shown_keys.update(k for k, _ in detect_items)

        # Section: How this is exploited
        exploit_keys = {'how_this_is_exploited', 'how_exploited'}
        for ek in exploit_keys:
            if ek in evidence:
                exp_card = Card(scroll_inner, title="HOW THIS IS EXPLOITED")
                exp_card.pack(fill='x', pady=(0, 6))
                selectable_text(exp_card, evidence[ek], font=('Segoe UI', 9),
                                width=670).pack(fill='x', padx=4, pady=4)
                shown_keys.add(ek)
                break

        # Section: How to fix
        fix_keys = {'how_to_fix', 'recommendation'}
        for fk in fix_keys:
            if fk in evidence:
                fix_card = Card(scroll_inner, title="HOW TO FIX")
                fix_card.pack(fill='x', pady=(0, 6))
                selectable_text(fix_card, evidence[fk], fg=COLORS['green'],
                                font=('Segoe UI', 9), width=670).pack(fill='x', padx=4, pady=4)
                shown_keys.add(fk)

        # Section: Is this malicious?
        if 'is_this_malicious' in evidence:
            mal_card = Card(scroll_inner, title="IS THIS MALICIOUS?")
            mal_card.pack(fill='x', pady=(0, 6))
            selectable_text(mal_card, evidence['is_this_malicious'], fg=COLORS['yellow'],
                            font=('Segoe UI', 9), width=670).pack(fill='x', padx=4, pady=4)
            shown_keys.add('is_this_malicious')

        # Section: Description (if not already shown)
        if 'description' in evidence and 'description' not in shown_keys:
            desc_card = Card(scroll_inner, title="DETAILS")
            desc_card.pack(fill='x', pady=(0, 6))
            selectable_text(desc_card, evidence['description'], fg=COLORS['text_dim'],
                            font=('Segoe UI', 9), width=670).pack(fill='x', padx=4, pady=4)
            shown_keys.add('description')

        # Section: Extra context fields
        extra = evidence.get('extra', {})
        if extra and isinstance(extra, dict):
            for k, v in extra.items():
                if v:
                    shown_keys.add(f'extra.{k}')

        # Section: Remaining evidence (anything not in a section above)
        remaining = [(k, v) for k, v in evidence.items()
                     if k not in shown_keys and v]
        if remaining:
            rem_card = Card(scroll_inner, title="ADDITIONAL EVIDENCE")
            rem_card.pack(fill='x', pady=(0, 6))
            self._render_evidence(rem_card, remaining)

        # ─── Judge it, acknowledge it, close ─────────────────────
        buttons = tk.Frame(self.win, bg=COLORS['bg_dark'])
        # Packed ahead of the evidence, which expands: after it, a short
        # window had no room left for the buttons.
        buttons.pack(side='bottom', pady=8, before=content_frame)
        self._judgement = tk.Label(buttons, text='', font=('Segoe UI', 9),
                                   fg=COLORS['text_dim'], bg=COLORS['bg_dark'])
        self._judgement.pack(side='left', padx=8)
        self._judge_buttons = []
        if actions is not None and alert_dict.get('id') is not None:
            mine = evidence.get('your_verdict')
            if mine:
                self._judgement.config(
                    text=f"You marked this {'a false positive' if mine == 'false_positive' else 'real'}.")
            else:
                for text, verdict, tip in (
                        ("Real", 'real', None),
                        ("False positive", 'false_positive', None),
                        ("Acknowledge", None, None)):
                    b = tk.Button(buttons, text=text, font=('Segoe UI', 9),
                                  bg=COLORS['bg_input'], fg=COLORS['text'], relief='flat',
                                  padx=12, pady=4, cursor='hand2',
                                  command=lambda v=verdict: self._judge(v))
                    b.pack(side='left', padx=4)
                    self._judge_buttons.append(b)
        # A credential alert says only that one was seen; the vault shows what.
        open_vault = getattr(actions, 'open_vault', None)
        if open_vault is not None and alert_dict.get('rule_id') == 'FORENSICS-CREDENTIAL':
            tk.Button(buttons, text="Open in vault", font=('Segoe UI', 9),
                      bg=COLORS['bg_input'], fg=COLORS['text'], relief='flat',
                      padx=12, pady=4, cursor='hand2',
                      command=lambda: open_vault(alert_dict)).pack(side='left', padx=4)
        self._copy_button = tk.Button(buttons, text="Copy details", font=('Segoe UI', 9),
                                      bg=COLORS['bg_input'], fg=COLORS['text'], relief='flat',
                                      padx=12, pady=4, cursor='hand2',
                                      command=self._copy_details)
        self._copy_button.pack(side='left', padx=4)
        close_btn = tk.Button(buttons, text="Close", font=('Segoe UI', 9),
                             bg=COLORS['bg_input'], fg=COLORS['text'],
                             relief='flat', padx=16, pady=4, cursor='hand2',
                             command=self.win.destroy)
        close_btn.pack(side='left', padx=4)

    def _judge(self, verdict):
        """Real or false positive (which also acknowledge it), or only acknowledge."""
        alert_id = self._alert_dict.get('id')
        rule = self._alert_dict.get('rule_id') or 'this rule'
        if verdict == 'false_positive':
            # Named before the yes: a verdict on one name covers its whole
            # registrable domain, for good.
            subject = self._actions.verdict_subject(self._alert_dict)
            what = (presentation.verdict_subject(*subject) if subject
                    else "this alert's host or domain")
            if not messagebox.askyesno(
                    "False positive",
                    f"Stop {rule} alerts for {what}?\n\nIt stays silent until you remove "
                    f"it: Alerts tab, \"Silenced by your verdicts\".", parent=self.win):
                return
        try:
            if verdict is None:
                self._actions.acknowledge(alert_id)
                said = "Acknowledged."
            else:
                entry = self._actions.verdict(alert_id, verdict)
                if verdict != 'false_positive':
                    said = "Marked real and acknowledged."
                elif isinstance(entry, dict):
                    said = (f"Marked a false positive and acknowledged. "
                            f"{entry.get('rule_id') or rule} is now silent for "
                            f"{presentation.verdict_subject(entry.get('kind'), entry.get('value'))}.")
                else:
                    said = "Marked a false positive and acknowledged."
        except LookupError as e:
            said = str(e)
        except Exception as e:
            logger.debug("Alert judgement failed: %s", e)
            said = f"Could not record that: {e}"
        self._judgement.config(text=said)
        for b in self._judge_buttons:
            b.config(state='disabled')

    def _copy_details(self):
        """The alert as plain text, on the clipboard."""
        self.win.clipboard_clear()
        self.win.clipboard_append(presentation.alert_text(self._alert_dict))
        self._copy_button.config(text="Copied")

    def _render_evidence(self, parent, items):
        """Render a list of (key, value) evidence pairs, as text that can be
        selected and copied."""
        for key, value in items:
            display_key = key.replace('_', ' ').title()
            row = tk.Frame(parent, bg=COLORS['bg_card'])
            row.pack(fill='x', pady=1, padx=4)

            tk.Label(row, text=f"{display_key}:", font=('Segoe UI', 9, 'bold'),
                    fg=COLORS['accent'], bg=COLORS['bg_card'],
                    anchor='nw', width=20).pack(side='left', anchor='n')

            if isinstance(value, list):
                text = '\n'.join(f"• {item}" for item in value[:10])
                if len(value) > 10:
                    text += f"\n  ... and {len(value) - 10} more (Copy details has them)"
                selectable_text(row, text, fg=COLORS['cyan']).pack(
                    side='left', fill='x', expand=True)
            elif isinstance(value, dict):
                text = '\n'.join(f"{k}: {v}" for k, v in value.items() if v)
                selectable_text(row, text).pack(side='left', fill='x', expand=True)
            else:
                selectable_text(row, value).pack(side='left', fill='x', expand=True,
                                                 padx=(4, 0))


class AlertTable(tk.Frame):
    """
    Alerts as a table, newest first, opened with a click. Each alert used to be
    a block of a dozen widgets in one long scrolling frame, and every new one
    made Tk lay out all of them again: 0.15 to 0.4 seconds of frozen window per
    alert with 200 listed, and the dashboard's five rebuilt for each alert added
    as much again. A building network's few hundred alerts froze the window for
    minutes. A table row costs a fraction of a millisecond.
    """
    COLUMNS = (('time', 'Time', 135), ('severity', 'Severity', 75), ('title', 'Alert', 380),
               ('route', 'From → to', 270), ('rule', 'Rule', 160), ('ack', 'Ack', 40))

    def __init__(self, parent, actions=None, lookup=None, limit=ALERTS_SHOWN, height=20,
                 columns=('time', 'severity', 'title', 'route', 'rule', 'ack'), on_sort=None,
                 **kwargs):
        kwargs.setdefault('bg', COLORS['bg_card'])
        super().__init__(parent, **kwargs)
        self._actions = actions
        self._lookup = lookup           # alert id -> its current dict, or None
        self._limit = limit
        self._rows = {}                 # table row -> alert dict
        shown = [c for c in self.COLUMNS if c[0] in columns]
        self._labels = {col: label for col, label, _width in shown}
        tree = ttk.Treeview(self, columns=[c[0] for c in shown], show='headings',
                            height=height, selectmode='browse')
        for col, label, width in shown:
            # A click on a column's heading sorts by it, when the owner sorts.
            if on_sort is not None:
                tree.heading(col, text=label, command=lambda c=col: on_sort(c))
            else:
                tree.heading(col, text=label)
            tree.column(col, width=px(width), minwidth=px(35), anchor='w',
                        stretch=col in ('title', 'route'))
        for sev, colour in SEVERITY_COLORS.items():
            tree.tag_configure(sev, foreground=colour)
        bar = ttk.Scrollbar(self, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=bar.set)
        tree.pack(side='left', fill='both', expand=True)
        bar.pack(side='right', fill='y')
        tree.bind('<ButtonRelease-1>', self._clicked)
        tree.bind('<Return>', lambda e: self._open(tree.focus()))
        self.tree = tree

    @staticmethod
    def values(alert):
        """One alert dict's row."""
        return {
            'time': alert.get('time_str', ''),
            'severity': alert.get('severity', ''),
            'title': alert.get('title', ''),
            'route': (f"{presentation.endpoint(alert.get('src_ip'), alert.get('src_port')) or '—'} → "
                      f"{presentation.endpoint(alert.get('dst_ip'), alert.get('dst_port')) or '—'}"),
            'rule': alert.get('rule_id', ''),
            'ack': '✓' if alert.get('acknowledged') else '',
        }

    def _insert(self, alert, index):
        row = self.values(alert)
        item = self.tree.insert('', index, values=[row[c] for c in self.tree['columns']],
                                tags=(str(alert.get('severity', '')),))
        self._rows[item] = alert

    def set_sort(self, column, descending):
        """Mark the column the rows are sorted by."""
        for col, label in self._labels.items():
            arrow = (' ▼' if descending else ' ▲') if col == column else ''
            self.tree.heading(col, text=label + arrow)

    def selected_id(self):
        """The selected row's alert id, or None."""
        chosen = self.tree.selection()
        alert = self._rows.get(chosen[0]) if chosen else None
        return alert.get('id') if alert else None

    def show(self, alerts):
        """Replace the rows: alerts in the order given, at most the limit. The
        selected alert stays selected, and the list where it was scrolled to."""
        chosen = self.selected_id()
        top = self.tree.yview()[0]
        self.clear()
        for alert in list(alerts)[:self._limit]:
            self._insert(alert, 'end')
        if chosen is not None:
            for item, alert in self._rows.items():
                if alert.get('id') == chosen:
                    self.tree.selection_set(item)
                    self.tree.focus(item)
                    break
        self.tree.yview_moveto(top)

    def add(self, alerts, at_top=True):
        """Add alerts in the order they came, oldest first: at the top, newest
        uppermost, or at the bottom. Past the limit the oldest go."""
        alerts = list(alerts)[-self._limit:]
        for alert in alerts:
            self._insert(alert, 0 if at_top else 'end')
        children = self.tree.get_children()
        if len(children) > self._limit:
            extra = children[self._limit:] if at_top else children[:len(children) - self._limit]
            self.tree.delete(*extra)
            for item in extra:
                self._rows.pop(item, None)

    def clear(self):
        self.tree.delete(*self.tree.get_children())
        self._rows = {}

    def __len__(self):
        return len(self._rows)

    def _clicked(self, event):
        if self.tree.identify_region(event.x, event.y) == 'cell':
            self._open(self.tree.identify_row(event.y))

    def _open(self, item):
        alert = self._rows.get(item)
        if alert is None:
            return
        if self._lookup is not None and alert.get('id') is not None:
            # Its current state: verification can finish, and verdicts be given,
            # after the row was drawn.
            alert = self._lookup(alert['id']) or alert
        AlertDetailWindow(self.winfo_toplevel(), alert, actions=self._actions)


class AlertActions:
    """What the alert detail window may do to a stored alert, through the app."""

    def __init__(self, app, open_vault=None):
        self.app = app
        # Opens the Forensics Vault at a credential alert's entry (the main window's).
        self.open_vault = open_vault

    def acknowledge(self, alert_id):
        return self.app.alert_manager.acknowledge_alert(alert_id)

    def verdict(self, alert_id, verdict):
        """Real or false_positive; NetSentinelApp.record_verdict acknowledges it too."""
        return self.app.record_verdict(alert_id, verdict)

    @staticmethod
    def verdict_subject(alert_dict):
        """(kind, value) a false-positive verdict on this alert would silence, as
        ConfirmedFalsePositives.add will choose it, or None."""
        from src import baseline_whitelist
        try:
            subjects = baseline_whitelist.alert_subjects(
                alert_dict, baseline_whitelist.this_machines_addresses())
        except Exception as e:
            logger.debug("Verdict subject unknown: %s", e)
            return None
        return subjects[0] if subjects else None


# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN GUI
# ═══════════════════════════════════════════════════════════════════════════════

class NetSentinelGUI:
    """Main application GUI."""

    def __init__(self, app, tk_root=None):
        self.app = app
        if tk_root:
            self.root = tk_root
            self.root.deiconify()  # Show if hidden from splash
        else:
            self.root = tk.Tk()
        self.root.title("NetSentinel — Network Monitor & IDS")

        # Fix DPI scaling for crisp rendering on high-DPI displays
        try:
            import ctypes
            # Tell Windows this app handles DPI itself
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            pass

        # Windows then scales nothing for it: fonts and sizes follow the
        # monitor the window opens on (src/ui_scale.py).
        self._display = apply_display_scaling(self.root)
        self._size_window(1280)
        self.root.configure(bg=COLORS['bg_dark'])

        # Try to set icon
        try:
            import sys as _sys
            _app_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            if getattr(_sys, '_MEIPASS', None):
                _app_dir = _sys._MEIPASS
            ico_path = os.path.join(_app_dir, 'assets', 'netsentinel.ico')
            if os.path.exists(ico_path):
                self.root.iconbitmap(ico_path)
        except Exception:
            pass

        # State
        self._monitoring = False
        self._lifecycle_thread = None
        self._lifecycle_was_start = False
        # Alerts from other threads wait here; _drain_alerts adds them a batch at a time.
        self._pending_alerts = deque()
        # Everything else other threads hand the window (MainThreadCalls).
        self._ui = MainThreadCalls()
        self._alert_actions = AlertActions(app, open_vault=self._open_alert_in_vault)
        # gui.max_log_lines was declared in config but never read.
        self._max_log_lines = max(20, int(
            self.app.config.get('gui', 'max_log_lines', default=500)))

        # Build UI
        self._build_ui()
        self._fit_tabs()

        # Register alert listener
        self.app.alert_manager.register_listener(self._on_new_alert)
        self.root.after(ALERT_BATCH_MS, self._drain_alerts)
        self.root.after(UI_CALLS_MS, self._run_ui_calls)

        # The tray icon. With it, closing the window hides it and monitoring
        # carries on; without one (no library, no tray on this desktop), closing
        # quits as it always did.
        self._tray_actions = queue.Queue()
        self._tray = None
        self._told_about_tray = False
        if self.app.config.get('gui', 'close_to_tray', default=True):
            from src import tray
            if tray.available():
                icon = tray.Tray(self._tray_actions.put, lambda: self._monitoring)
                if icon.start():
                    self._tray = icon
                    self.root.after(150, self._poll_tray)

        # Asked to stop from outside: NetSentinel --stop, or the exe that started
        # this one stopped (src/shutdown.py).
        self.root.after(1000, self._poll_stop_request)

        # --monitor, which a restart passes when it was monitoring, or the
        # setting that says to (gui.monitor_on_start).
        if getattr(self.app, 'start_on_launch', False):
            self.root.after(300, self._toggle_monitoring)

        # --minimized, from the sign-in task: in the tray from the start. With
        # no tray icon the window is the only way to reach it, so it stays.
        if getattr(self.app, 'start_minimized', False) and self._tray is not None:
            self.root.withdraw()

        # Start update loop
        self._schedule_update()

    def _size_window(self, width):
        """1280x820 at 100% (wider if the tabs need it), for this display,
        centred in its monitor's work area."""
        w, h, x, y = ui_scale.fit(width, 820, _UI_SCALE, self._display.work)
        self.root.geometry(ui_scale.geometry(w, h, x, y))
        self.root.minsize(min(px(1000), w), min(px(650), h))

    def _fit_tabs(self):
        """
        Widen the window to the tab row, where the monitor has room: a
        narrower notebook cuts every tab's label short.
        """
        needed = self._tab_row_width()
        if needed and needed + px(16) > px(1280):          # 16: the notebook's padx
            self._size_window((needed + px(16)) / _UI_SCALE)

    def _tab_row_width(self):
        """
        The tab row's own width, from a copy of the tabs over empty pages:
        the notebook's requested width is its widest page's (the Settings
        page asks for 1700px at 100%).
        """
        probe = None
        try:
            probe = ttk.Notebook(self.root, style='Dark.TNotebook')
            for tab in self.notebook.tabs():
                probe.add(tk.Frame(probe, width=1, height=1),
                          text=self.notebook.tab(tab, 'text'))
            probe.update_idletasks()
            return probe.winfo_reqwidth()
        except tk.TclError:
            return 0
        finally:
            if probe is not None:
                probe.destroy()

    def _build_ui(self):
        """Construct the entire UI layout."""
        # ─── Top Bar ────────────────────────────────────────────────
        top_bar = tk.Frame(self.root, bg=COLORS['bg_panel'], height=px(56))
        top_bar.pack(fill='x', side='top')
        top_bar.pack_propagate(False)

        # Logo / Title
        logo_frame = tk.Frame(top_bar, bg=COLORS['bg_panel'])
        logo_frame.pack(side='left', padx=16)

        # Try to load icon image, fall back to text
        self._logo_img = None
        try:
            from PIL import Image, ImageTk
            import sys as _sys
            _app_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            if getattr(_sys, '_MEIPASS', None):
                _app_dir = _sys._MEIPASS
            icon_path = os.path.join(_app_dir, 'assets', 'icon_32.png')
            if os.path.exists(icon_path):
                img = Image.open(icon_path).resize((28, 28), Image.LANCZOS)
                self._logo_img = ImageTk.PhotoImage(img)
                tk.Label(logo_frame, image=self._logo_img,
                        bg=COLORS['bg_panel']).pack(side='left', padx=(0, 4))
            else:
                raise FileNotFoundError
        except Exception:
            tk.Label(logo_frame, text="🛡", font=('Segoe UI', 18),
                    fg=COLORS['accent'], bg=COLORS['bg_panel']).pack(side='left')

        tk.Label(logo_frame, text=" NETSENTINEL",
                font=('Segoe UI Semibold', 14),
                fg=COLORS['text'], bg=COLORS['bg_panel']).pack(side='left')
        tk.Label(logo_frame, text=f"  v{__version__}",
                font=('Consolas', 8),
                fg=COLORS['text_dim'], bg=COLORS['bg_panel']).pack(side='left', padx=(4,0))

        # Controls
        ctrl_frame = tk.Frame(top_bar, bg=COLORS['bg_panel'])
        ctrl_frame.pack(side='right', padx=16)

        tk.Button(ctrl_frame, text="🌐  Open in Browser", font=('Segoe UI', 9, 'bold'),
                  bg=COLORS['bg_input'], fg=COLORS['accent'],
                  relief='flat', cursor='hand2', padx=10,
                  command=self._open_dashboard
        ).pack(side='left', padx=(0, 8))

        review_btn = tk.Menubutton(ctrl_frame, text="🧾  Review", font=('Segoe UI', 9),
                                   bg=COLORS['bg_input'], fg=COLORS['text'],
                                   relief='flat', cursor='hand2', padx=10)
        review_menu = tk.Menu(review_btn, tearoff=0)
        review_menu.add_command(label="Build review bundle", command=self._review_build)
        review_menu.add_command(label="Import verdicts…", command=self._review_import)
        review_menu.add_command(label="Open review folder", command=self._review_open_folder)
        review_btn.config(menu=review_menu)
        review_btn.pack(side='left', padx=(0, 8))

        tk.Button(ctrl_frame, text="🔍  Audit", font=('Segoe UI', 9),
                  bg=COLORS['bg_input'], fg=COLORS['text'],
                  relief='flat', cursor='hand2', padx=10,
                  command=lambda: self._open_dashboard('#audit')
        ).pack(side='left', padx=(0, 8))

        tk.Button(ctrl_frame, text="⟳  Restart", font=('Segoe UI', 8),
                  bg=COLORS['bg_input'], fg=COLORS['text_dim'],
                  relief='flat', cursor='hand2', padx=8,
                  command=self._restart
        ).pack(side='left', padx=(0, 8))

        # About button
        tk.Button(ctrl_frame, text="ℹ  About", font=('Segoe UI', 8),
                  bg=COLORS['bg_input'], fg=COLORS['text_dim'],
                  relief='flat', cursor='hand2', padx=8,
                  command=self._show_about
        ).pack(side='left', padx=(0, 12))

        self._status_dot = tk.Label(ctrl_frame, text="●", font=('Segoe UI', 12),
                                     fg=COLORS['text_dim'], bg=COLORS['bg_panel'])
        self._status_dot.pack(side='left', padx=(0, 4))

        self._status_label = tk.Label(ctrl_frame, text="STOPPED",
                                       font=('Consolas', 9, 'bold'),
                                       fg=COLORS['text_dim'], bg=COLORS['bg_panel'])
        self._status_label.pack(side='left', padx=(0, 16))

        self._start_btn = tk.Button(
            ctrl_frame, text="▶  START MONITORING",
            font=('Segoe UI', 9, 'bold'),
            bg=COLORS['green_dim'], fg=COLORS['text'],
            activebackground=COLORS['green'],
            activeforeground=COLORS['text'],
            relief='flat', padx=16, pady=4,
            cursor='hand2',
            command=self._toggle_monitoring
        )
        self._start_btn.pack(side='left', padx=4)

        # ─── Main Content (Notebook with tabs) ──────────────────────
        style = ttk.Style()
        style.theme_use('default')
        style.configure('Dark.TNotebook', background=COLORS['bg_dark'],
                        borderwidth=0)
        style.configure('Dark.TNotebook.Tab',
                        background=COLORS['bg_panel'],
                        foreground=COLORS['text_dim'],
                        padding=[px(12), px(6)],
                        font=('Segoe UI', 9))
        style.map('Dark.TNotebook.Tab',
                  background=[('selected', COLORS['bg_card'])],
                  foreground=[('selected', COLORS['accent'])])

        self.notebook = ttk.Notebook(self.root, style='Dark.TNotebook')
        self.notebook.pack(fill='both', expand=True, padx=8, pady=(4, 8))

        # Tab 1: Dashboard
        self._tab_dashboard = StyledFrame(self.notebook)
        self.notebook.add(self._tab_dashboard, text='📊  Dashboard')
        self._build_dashboard(self._tab_dashboard)

        # Tab 2: Alerts
        self._tab_alerts = StyledFrame(self.notebook)
        self.notebook.add(self._tab_alerts, text='🔔  Alerts')
        self._build_alerts_tab(self._tab_alerts)

        # Tab 2b: Exposures (standing conditions, one per device and issue)
        self._tab_exposures = StyledFrame(self.notebook)
        self.notebook.add(self._tab_exposures, text='🛡  Exposures')
        self._build_exposures_tab(self._tab_exposures)

        # Tab 3: Packet Log
        self._tab_packets = StyledFrame(self.notebook)
        self.notebook.add(self._tab_packets, text='📦  Packet Log')
        self._build_packet_log(self._tab_packets)

        # Tab 4: Flows
        self._tab_flows = StyledFrame(self.notebook)
        self.notebook.add(self._tab_flows, text='🔀  Active Flows')
        self._build_flows_tab(self._tab_flows)

        # Tab 5: ML Engine
        self._tab_ml = StyledFrame(self.notebook)
        self.notebook.add(self._tab_ml, text='🧠  ML Engine')
        self._build_ml_tab(self._tab_ml)

        # Tab 6: PCAP Analyzer
        self._tab_pcap = StyledFrame(self.notebook)
        self.notebook.add(self._tab_pcap, text='📁  File Analyzer')
        self._build_pcap_tab(self._tab_pcap)

        # Tab 7: Forensics Vault
        self._tab_forensics = StyledFrame(self.notebook)
        self.notebook.add(self._tab_forensics, text='🔐  Forensics Vault')
        self._build_forensics_tab(self._tab_forensics)

        # Tab 8: Discovered Devices
        self._tab_devices = StyledFrame(self.notebook)
        self.notebook.add(self._tab_devices, text='📡  Devices')
        self._build_devices_tab(self._tab_devices)

        # Tab 9: Incidents (correlated alerts)
        self._tab_incidents = StyledFrame(self.notebook)
        self.notebook.add(self._tab_incidents, text='🎯  Incidents')
        self._build_incidents_tab(self._tab_incidents)

        # Tab 10: PCAP Capture
        self._tab_capture = StyledFrame(self.notebook)
        self.notebook.add(self._tab_capture, text='💾  Capture')
        self._build_capture_tab(self._tab_capture)

        # Tab 11: Settings
        self._tab_settings = StyledFrame(self.notebook)
        self.notebook.add(self._tab_settings, text='⚙  Settings')
        self._build_settings_tab(self._tab_settings)
        self.notebook.bind('<<NotebookTabChanged>>', lambda e: self._on_tab_changed())

        # ─── Bottom Status Bar ─────────────────────────────────────
        status_bar = tk.Frame(self.root, bg=COLORS['bg_panel'], height=px(28))
        status_bar.pack(fill='x', side='bottom')
        status_bar.pack_propagate(False)

        self._statusbar_text = tk.Label(
            status_bar, text="Ready. Click START MONITORING to begin.",
            font=('Consolas', 8), fg=COLORS['text_dim'],
            bg=COLORS['bg_panel'], anchor='w'
        )
        self._statusbar_text.pack(side='left', padx=12)

        # "N problems" while the Health card has any; a click shows it.
        self._statusbar_problems = tk.Label(
            status_bar, text="", font=('Consolas', 8, 'bold'), fg=COLORS['orange'],
            bg=COLORS['bg_panel'], anchor='w', cursor='hand2')
        self._statusbar_problems.pack(side='left', padx=12)
        self._statusbar_problems.bind(
            '<Button-1>', lambda e: self.notebook.select(self._tab_dashboard))

        self._statusbar_right = tk.Label(
            status_bar, text="",
            font=('Consolas', 8), fg=COLORS['text_dim'],
            bg=COLORS['bg_panel'], anchor='e'
        )
        self._statusbar_right.pack(side='right', padx=12)

        # Shown once the updater finds a newer release (_sync_update_notice).
        self._update_button = tk.Button(
            status_bar, text="", font=('Segoe UI', 8, 'bold'),
            bg=COLORS['accent'], fg=COLORS['bg_dark'], relief='flat', padx=8,
            cursor='hand2', command=self._show_update)
        self._update_shown = None

    # ──────────────────────────────────────────────────────────────────────────
    # Dashboard Tab
    # ──────────────────────────────────────────────────────────────────────────
    def _build_dashboard(self, parent):
        # Top metrics row
        metrics_frame = tk.Frame(parent, bg=COLORS['bg_dark'])
        metrics_frame.pack(fill='x', padx=8, pady=8)

        # Metric cards
        self._m_packets = self._make_metric_card(metrics_frame, "Packets Captured", "0")
        self._m_bandwidth = self._make_metric_card(metrics_frame, "Bandwidth", "0 B/s",
                                                    color=COLORS['cyan'])
        self._m_flows = self._make_metric_card(metrics_frame, "Active Flows", "0",
                                                color=COLORS['purple'])
        self._m_alerts = self._make_metric_card(metrics_frame, "Alerts", "0",
                                                 color=COLORS['yellow'])
        self._m_threat = self._make_metric_card(metrics_frame, "Threat Level", "SAFE",
                                                  color=COLORS['green'])

        # Charts row
        charts_frame = tk.Frame(parent, bg=COLORS['bg_dark'])
        charts_frame.pack(fill='both', expand=True, padx=8, pady=(0, 8))

        # Traffic chart
        traffic_card = Card(charts_frame, title="TRAFFIC RATE (packets/sec)")
        traffic_card.pack(side='left', fill='both', expand=True, padx=(0, 4))

        self._chart_traffic = MiniChart(traffic_card, width=px(500), height=px(120), max_points=60)
        self._chart_traffic.pack(fill='x', expand=True)

        # Bandwidth chart
        bw_card = Card(charts_frame, title="BANDWIDTH (KB/s)")
        bw_card.pack(side='left', fill='both', expand=True, padx=(4, 0))

        self._chart_bandwidth = MiniChart(bw_card, width=px(500), height=px(120), max_points=60)
        self._chart_bandwidth.pack(fill='x', expand=True)

        # Bottom row: protocol breakdown + recent alerts
        bottom_frame = tk.Frame(parent, bg=COLORS['bg_dark'])
        bottom_frame.pack(fill='both', expand=True, padx=8, pady=(0, 8))

        # Protocol breakdown
        proto_card = Card(bottom_frame, title="PROTOCOL BREAKDOWN")
        proto_card.pack(side='left', fill='both', expand=True, padx=(0, 4))
        self._proto_canvas = tk.Canvas(proto_card, bg=COLORS['bg_card'],
                                       highlightthickness=0, height=150)
        self._proto_canvas.pack(fill='both', expand=True)

        # This PC's address and the network around it (presentation.network_rows)
        network_card = Card(bottom_frame, title="THIS NETWORK")
        network_card.pack(side='left', fill='both', expand=True, padx=4)
        self._network_rows = tk.Frame(network_card, bg=COLORS['bg_card'])
        self._network_rows.pack(fill='both', expand=True)
        self._network_shown = None
        self.root.after(500, self._refresh_network)

        # Recent alerts mini
        recent_card = Card(bottom_frame, title="RECENT ALERTS")
        recent_card.pack(side='left', fill='both', expand=True, padx=(4, 0))

        self._recent_alerts = AlertTable(recent_card, actions=self._alert_actions,
                                         lookup=self._current_alert, limit=5, height=5,
                                         columns=('time', 'severity', 'title'))
        self._recent_alerts.pack(fill='both', expand=True)

        # Packed at the bottom before the charts: pack gives each slave its
        # height in packing order, so packed after the two expanding rows it
        # was squeezed to nothing in a short window. Now the charts give way.
        health_card = Card(parent, title="HEALTH")
        health_card.pack(side='bottom', fill='x', padx=8, pady=(0, 8), before=charts_frame)
        self._build_health(health_card)

    # ─── Health (app.health(), presentation.health_rows) ─────────────────

    def _build_health(self, parent):
        self._health_at = None
        self._health_busy = False
        self._health_shown = None
        self._health_problems = tk.Frame(parent, bg=COLORS['bg_card'])
        self._health_problems.pack(fill='x')
        self._health_rows = tk.Frame(parent, bg=COLORS['bg_card'])
        self._health_rows.pack(fill='x', pady=(4, 0))
        # A row's hint, shown while the pointer is on it: thirteen of them
        # under the rows would not leave the charts room.
        self._health_hint = tk.Label(parent, text='', font=('Segoe UI', 8),
                                     fg=COLORS['text_dim'], bg=COLORS['bg_card'], anchor='w',
                                     justify='left', wraplength=px(1100))
        self._health_hint.pack(fill='x')

    def _health_refresh(self, now=None):
        """
        Ask app.health() off the Tk thread, while the Dashboard tab is on
        screen, at most every HEALTH_EVERY_SEC.
        """
        if getattr(self, '_health_rows', None) is None or self._health_busy:
            return
        if not self._tab_shown(self._tab_dashboard):
            return
        now = time.monotonic() if now is None else now
        if self._health_at is not None and now - self._health_at < HEALTH_EVERY_SEC:
            return
        self._health_at = now
        self._health_busy = True
        app = self.app

        def work():
            try:
                health = app.health()
            except Exception as e:
                logger.debug("Health not available: %s", e)
                health = None
            self._ui.latest('health', self._health_show, health)

        threading.Thread(target=work, name='health', daemon=True).start()

    def _health_show(self, health):
        self._health_busy = False
        if not isinstance(health, dict):
            return
        problems = [presentation.truncate_middle(p, HEALTH_PROBLEM_CHARS)
                    for p in (health.get('problems') or [])][:HEALTH_PROBLEMS_SHOWN]
        rows = [tuple(str(v) for v in row[:3]) for row in (health.get('rows') or [])]
        count = len(health.get('problems') or [])
        try:
            self._statusbar_problems.config(
                text=f"{count} problem{'' if count == 1 else 's'}" if count else '')
            if (problems, rows) == self._health_shown:
                return
            self._health_shown = (problems, rows)
            for frame in (self._health_problems, self._health_rows):
                for widget in frame.winfo_children():
                    widget.destroy()
            for text in problems or ["Nothing needs attention."]:
                tk.Label(self._health_problems, text=text, font=('Segoe UI', 9),
                         fg=COLORS['orange'] if problems else COLORS['green'],
                         bg=COLORS['bg_card'], anchor='w', justify='left',
                         wraplength=px(1100)).pack(fill='x')
            # Two pairs of columns, label and value: one tall list would
            # push the charts off a laptop's screen.
            for i, (label, value, hint) in enumerate(rows):
                line, pair = divmod(i, 2)
                cells = (
                    tk.Label(self._health_rows, text=label, font=('Segoe UI', 9),
                             fg=COLORS['text_dim'], bg=COLORS['bg_card'], anchor='w'),
                    tk.Label(self._health_rows, text=presentation.truncate_middle(value, 120),
                             font=('Consolas', 9), fg=COLORS['text'], bg=COLORS['bg_card'],
                             anchor='w'))
                for column, cell in enumerate(cells):
                    cell.grid(row=line, column=pair * 2 + column, sticky='w',
                              padx=(4, 12 if column == 0 else 32), pady=1)
                    cell.bind('<Enter>', lambda e, h=hint: self._health_hint.config(text=h))
                    cell.bind('<Leave>', lambda e: self._health_hint.config(text=''))
        except tk.TclError:
            pass                    # the window is closing

    def _refresh_network(self):
        """Fill THIS NETWORK, and again every 30 seconds, monitoring or not: the
        address can change (DHCP, a VPN coming up)."""
        try:
            rows = self.app.network_rows()
            if rows != self._network_shown:
                self._network_shown = rows
                for widget in self._network_rows.winfo_children():
                    widget.destroy()
                for i, (label, value) in enumerate(rows):
                    tk.Label(self._network_rows, text=label, font=('Segoe UI', 9),
                             fg=COLORS['text_dim'], bg=COLORS['bg_card'], anchor='nw'
                             ).grid(row=i, column=0, sticky='nw', padx=(4, 12), pady=1)
                    tk.Label(self._network_rows, text=value, font=('Consolas', 9),
                             fg=COLORS['text'], bg=COLORS['bg_card'], anchor='w',
                             justify='left', wraplength=px(300)
                             ).grid(row=i, column=1, sticky='w', pady=1)
        except Exception as e:
            logger.debug("Network panel refresh failed: %s", e)
        self.root.after(30000, self._refresh_network)

    def _make_metric_card(self, parent, label, value, color=None):
        card = Card(parent)
        card.pack(side='left', fill='both', expand=True, padx=3)
        widget = MetricWidget(card, label, value, color=color)
        widget.pack(fill='both', expand=True)
        return widget

    # ──────────────────────────────────────────────────────────────────────────
    # Alerts Tab
    # ──────────────────────────────────────────────────────────────────────────
    def _build_alerts_tab(self, parent):
        # Finding an alert: a search over the alert and its evidence, the
        # severity, the rule, open only. It was an exact severity over the
        # newest 1,000 and nothing else.
        filters = tk.Frame(parent, bg=COLORS['bg_dark'])
        filters.pack(fill='x', padx=8, pady=(8, 4))

        def label(text):
            tk.Label(filters, text=text, font=('Segoe UI', 9), fg=COLORS['text_dim'],
                     bg=COLORS['bg_dark']).pack(side='left')

        label("Search:")
        self._alert_search = tk.StringVar()
        tk.Entry(filters, textvariable=self._alert_search, font=('Segoe UI', 9),
                 bg=COLORS['bg_input'], fg=COLORS['text'], insertbackground=COLORS['text'],
                 relief='flat', width=28).pack(side='left', padx=(4, 12), ipady=2)
        # A moment after typing stops: each keystroke searched every alert.
        self._alert_search.trace_add('write', lambda *a: self._alerts_filter_changed(delay=300))

        label("Severity:")
        self._alert_filter = ttk.Combobox(filters, values=['ALL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
                                          state='readonly', width=10)
        self._alert_filter.set('ALL')
        self._alert_filter.pack(side='left', padx=(4, 12))
        self._alert_filter.bind('<<ComboboxSelected>>', lambda e: self._alerts_filter_changed())

        label("Rule:")
        self._alert_rule = ttk.Combobox(filters, values=['ALL'], state='readonly', width=26,
                                        postcommand=self._fill_alert_rules)
        self._alert_rule.set('ALL')
        self._alert_rule.pack(side='left', padx=(4, 12))
        self._alert_rule.bind('<<ComboboxSelected>>', lambda e: self._alerts_filter_changed())

        self._alert_open_only = tk.BooleanVar(value=False)
        tk.Checkbutton(filters, text="Open only", variable=self._alert_open_only,
                       font=('Segoe UI', 9), fg=COLORS['text'], bg=COLORS['bg_dark'],
                       activebackground=COLORS['bg_dark'], activeforeground=COLORS['text'],
                       selectcolor=COLORS['bg_input'],
                       command=self._alerts_filter_changed).pack(side='left')

        self._alert_count = tk.Label(filters, text='', font=('Segoe UI', 9),
                                     fg=COLORS['text_dim'], bg=COLORS['bg_dark'])
        self._alert_count.pack(side='left', padx=12)

        toolbar = tk.Frame(parent, bg=COLORS['bg_dark'])
        toolbar.pack(fill='x', padx=8, pady=(0, 8))

        tk.Button(toolbar, text="🗑  Clear All", font=('Segoe UI', 8),
                 bg=COLORS['bg_input'], fg=COLORS['text_dim'],
                 relief='flat', cursor='hand2',
                 command=self._clear_all_alerts).pack(side='right', padx=4)

        tk.Button(toolbar, text="📤  Export", font=('Segoe UI', 8),
                 bg=COLORS['bg_input'], fg=COLORS['text_dim'],
                 relief='flat', cursor='hand2',
                 command=self._export_alerts).pack(side='right', padx=4)

        tk.Button(toolbar, text="✓  Acknowledge All", font=('Segoe UI', 8),
                 bg=COLORS['bg_input'], fg=COLORS['text_dim'],
                 relief='flat', cursor='hand2',
                 command=lambda: (self.app.alert_manager.acknowledge_all(),
                                  self._refresh_alerts_display())
                 ).pack(side='right', padx=4)

        tk.Button(toolbar, text="🔇  Silenced by your verdicts", font=('Segoe UI', 8),
                 bg=COLORS['bg_input'], fg=COLORS['text_dim'],
                 relief='flat', cursor='hand2',
                 command=self._show_verdicts).pack(side='right', padx=4)

        tk.Button(toolbar, text="📊  Rule record", font=('Segoe UI', 8),
                 bg=COLORS['bg_input'], fg=COLORS['text_dim'],
                 relief='flat', cursor='hand2',
                 command=self._show_rule_record).pack(side='right', padx=4)

        tk.Label(toolbar, text="Open an alert to mark it real or a false positive. "
                               "Click a column's heading to sort by it.",
                 font=('Segoe UI', 8), fg=COLORS['text_dim'],
                 bg=COLORS['bg_dark']).pack(side='left')

        self._alert_sort = ALERT_SORT_DEFAULT
        self._alerts_refresh_pending = None
        self._alerts_table = AlertTable(parent, actions=self._alert_actions,
                                        lookup=self._current_alert,
                                        on_sort=self._sort_alerts_by)
        self._alerts_table.pack(fill='both', expand=True, padx=8, pady=(0, 8))

        # The alerts stored before this window existed: the listener never heard them.
        try:
            self._refresh_alerts_display()
        except Exception as e:
            logger.debug("Failed to load historical alerts into GUI: %s", e)

    # ──────────────────────────────────────────────────────────────────────────
    # Packet Log Tab
    # ──────────────────────────────────────────────────────────────────────────
    def _build_packet_log(self, parent):
        self._packet_text = tk.Text(
            parent, bg=COLORS['bg_card'], fg=COLORS['text'],
            font=('Consolas', 9), wrap='none',
            insertbackground=COLORS['accent'],
            selectbackground=COLORS['accent'],
            relief='flat', padx=8, pady=8
        )
        self._packet_text.pack(fill='both', expand=True, padx=8, pady=8)

        # Tag colors
        self._packet_text.tag_configure('tcp', foreground=COLORS['accent'])
        self._packet_text.tag_configure('udp', foreground=COLORS['purple'])
        self._packet_text.tag_configure('icmp', foreground=COLORS['yellow'])
        self._packet_text.tag_configure('dns', foreground=COLORS['cyan'])
        self._packet_text.tag_configure('arp', foreground=COLORS['orange'])
        self._packet_text.tag_configure('other', foreground=COLORS['text_dim'])
        self._packet_text.tag_configure('timestamp', foreground=COLORS['text_dim'])

    # ──────────────────────────────────────────────────────────────────────────
    # Flows Tab
    # ──────────────────────────────────────────────────────────────────────────
    def _build_flows_tab(self, parent):
        columns = ('src_ip', 'dst_ip', 'protocol', 'packets', 'bytes',
                   'duration', 'bps', 'state')
        self._flows_tree = ttk.Treeview(parent, columns=columns, show='headings',
                                        height=20)

        headers = {
            'src_ip': ('Source IP', 140),
            'dst_ip': ('Destination IP', 140),
            'protocol': ('Proto', 60),
            'packets': ('Packets', 80),
            'bytes': ('Bytes', 90),
            'duration': ('Duration', 80),
            'bps': ('Bytes/s', 90),
            'state': ('State', 80),
        }

        for col, (heading, width) in headers.items():
            self._flows_tree.heading(col, text=heading)
            self._flows_tree.column(col, width=px(width), anchor='center')

        style_tables(self.root)

        scrollbar = ttk.Scrollbar(parent, orient='vertical',
                                  command=self._flows_tree.yview)
        self._flows_tree.configure(yscrollcommand=scrollbar.set)

        self._flows_tree.pack(side='left', fill='both', expand=True, padx=(8,0), pady=8)
        scrollbar.pack(side='right', fill='y', padx=(0,8), pady=8)

    # ──────────────────────────────────────────────────────────────────────────
    # ML Engine Tab
    # ──────────────────────────────────────────────────────────────────────────
    def _build_ml_tab(self, parent):
        # Use a canvas for scrolling
        ml_canvas = tk.Canvas(parent, bg=COLORS['bg_dark'], highlightthickness=0)
        ml_scrollbar = ttk.Scrollbar(parent, orient='vertical', command=ml_canvas.yview)
        ml_scroll_frame = tk.Frame(ml_canvas, bg=COLORS['bg_dark'])
        ml_scroll_frame.bind('<Configure>',
                            lambda e: ml_canvas.configure(scrollregion=ml_canvas.bbox('all')))
        ml_canvas.create_window((0, 0), window=ml_scroll_frame, anchor='nw')
        ml_canvas.configure(yscrollcommand=ml_scrollbar.set)
        ml_canvas.pack(side='left', fill='both', expand=True)
        ml_scrollbar.pack(side='right', fill='y')
        wheel_scrollable(ml_canvas)

        # Status section
        status_card = Card(ml_scroll_frame, title="ML ENGINE STATUS")
        status_card.pack(fill='x', padx=8, pady=8)

        self._ml_status_labels = {}
        fields = [
            ('enabled', 'ML Enabled'),
            ('sklearn_available', 'scikit-learn Available'),
            ('is_trained', 'Model Trained'),
            ('training_samples', 'Training Samples'),
            ('baseline_samples', 'Baseline Samples'),
            ('threshold', 'Anomaly Threshold'),
        ]

        for key, label in fields:
            row = tk.Frame(status_card, bg=COLORS['bg_card'])
            row.pack(fill='x', pady=2)
            tk.Label(row, text=label + ":", font=('Segoe UI', 9),
                    fg=COLORS['text_dim'], bg=COLORS['bg_card'],
                    width=25, anchor='w').pack(side='left')
            val_lbl = tk.Label(row, text="—", font=('Consolas', 9, 'bold'),
                              fg=COLORS['accent'], bg=COLORS['bg_card'],
                              anchor='w')
            val_lbl.pack(side='left', padx=8)
            self._ml_status_labels[key] = val_lbl

        # Feature History Storage stats
        history_card = Card(ml_scroll_frame, title="FEATURE HISTORY STORAGE")
        history_card.pack(fill='x', padx=8, pady=(0, 8))

        self._history_status_labels = {}
        history_fields = [
            ('history_size_mb', 'Disk Usage'),
            ('history_rows', 'Total Vectors Saved'),
            ('history_oldest', 'Oldest Data'),
            ('history_newest', 'Newest Data'),
        ]
        for key, label in history_fields:
            row = tk.Frame(history_card, bg=COLORS['bg_card'])
            row.pack(fill='x', pady=2)
            tk.Label(row, text=label + ":", font=('Segoe UI', 9),
                    fg=COLORS['text_dim'], bg=COLORS['bg_card'],
                    width=25, anchor='w').pack(side='left')
            val_lbl = tk.Label(row, text="—", font=('Consolas', 9, 'bold'),
                              fg=COLORS['cyan'], bg=COLORS['bg_card'],
                              anchor='w')
            val_lbl.pack(side='left', padx=8)
            self._history_status_labels[key] = val_lbl

        desc_lbl = tk.Label(
            history_card,
            text="Feature vectors are saved every 5 seconds as lightweight CSV (~2.5 MB/day).\n"
                 "Historical data is used to retrain the ML model for better accuracy over time.\n"
                 f"Files older than {self.app.config.get('ml', 'feature_history_days', default=90)} "
                 "days are automatically pruned.",
            font=('Segoe UI', 8), fg=COLORS['text_dim'], bg=COLORS['bg_card'],
            justify='left', anchor='w', wraplength=px(600)
        )
        desc_lbl.pack(fill='x', pady=(6, 2))

        # Anomaly score history chart
        score_card = Card(ml_scroll_frame, title="ANOMALY SCORE HISTORY (last 90 minutes)")
        score_card.pack(fill='x', padx=8, pady=(0, 8))

        self._score_history_canvas = tk.Canvas(
            score_card, bg=COLORS['bg_card'], highlightthickness=0, height=140
        )
        self._score_history_canvas.pack(fill='x', expand=True)

        # Current anomaly score
        current_card = Card(ml_scroll_frame, title="CURRENT ANOMALY ANALYSIS")
        current_card.pack(fill='x', padx=8, pady=(0, 8))

        self._ml_score_label = tk.Label(current_card, text="Score: —",
                                         font=('Segoe UI Semibold', 16),
                                         fg=COLORS['green'], bg=COLORS['bg_card'])
        self._ml_score_label.pack(anchor='w', pady=4)

        self._ml_reasons_text = tk.Text(current_card, bg=COLORS['bg_card'],
                                         fg=COLORS['text'], font=('Consolas', 9),
                                         height=6, relief='flat', wrap='word')
        self._ml_reasons_text.pack(fill='x', pady=4)

        # Feature display
        feat_card = Card(ml_scroll_frame, title="EXTRACTED FEATURES (last window)")
        feat_card.pack(fill='both', expand=True, padx=8, pady=(0, 8))

        self._ml_features_text = tk.Text(feat_card, bg=COLORS['bg_card'],
                                          fg=COLORS['text'], font=('Consolas', 9),
                                          height=10, relief='flat', wrap='word')
        self._ml_features_text.pack(fill='both', expand=True)

    # ──────────────────────────────────────────────────────────────────────────
    # PCAP Analyzer Tab
    # ──────────────────────────────────────────────────────────────────────────
    def _build_pcap_tab(self, parent):
        # Top controls
        ctrl_frame = tk.Frame(parent, bg=COLORS['bg_dark'])
        ctrl_frame.pack(fill='x', padx=8, pady=(8, 0))
        # The buttons get the row to themselves so a narrow or scaled window
        # cannot squeeze them out; the description sits underneath.
        tk.Label(parent, text="Scan any files, folders or zips for IP addresses, domains, "
                              "emails and leaked passwords or keys. Packet captures "
                              "(.pcap, .pcapng) get the full traffic analysis.",
                 font=('Segoe UI', 9), fg=COLORS['text_dim'], bg=COLORS['bg_dark'],
                 anchor='w', justify='left').pack(fill='x', padx=10, pady=(4, 6))

        self._pcap_export_btn = tk.Button(
            ctrl_frame, text="📤  Export Results",
            font=('Segoe UI', 8), bg=COLORS['bg_input'],
            fg=COLORS['text_dim'], relief='flat', cursor='hand2',
            command=self._pcap_export_results
        )
        self._pcap_export_btn.pack(side='right', padx=4)

        self._pcap_cancel_btn = tk.Button(
            ctrl_frame, text="✖  Cancel",
            font=('Segoe UI', 8), bg=COLORS['red_dim'],
            fg=COLORS['text'], relief='flat', cursor='hand2',
            command=self._pcap_cancel, state='disabled'
        )
        self._pcap_cancel_btn.pack(side='right', padx=4)

        self._pcap_many_btn = tk.Button(
            ctrl_frame, text="📦  Scan Files / Zips",
            font=('Segoe UI', 10, 'bold'), bg=COLORS['accent'],
            fg=COLORS['bg_dark'], relief='flat', padx=16, pady=6,
            cursor='hand2', command=self._pcap_open_many
        )
        self._pcap_many_btn.pack(side='left', padx=4)

        self._pcap_folder_btn = tk.Button(
            ctrl_frame, text="📁  Scan Folder",
            font=('Segoe UI', 10, 'bold'), bg=COLORS['accent'],
            fg=COLORS['bg_dark'], relief='flat', padx=16, pady=6,
            cursor='hand2', command=self._pcap_open_folder
        )
        self._pcap_folder_btn.pack(side='left', padx=4)

        self._pcap_btn = tk.Button(
            ctrl_frame, text="📂  Open One Capture",
            font=('Segoe UI', 9), bg=COLORS['bg_input'],
            fg=COLORS['text'], relief='flat', padx=10, pady=6,
            cursor='hand2', command=self._pcap_open_file
        )
        self._pcap_btn.pack(side='left', padx=4)

        # Progress bar
        prog_frame = tk.Frame(parent, bg=COLORS['bg_dark'])
        prog_frame.pack(fill='x', padx=8)

        self._pcap_progress_var = tk.IntVar(value=0)
        self._pcap_progress = ttk.Progressbar(prog_frame, variable=self._pcap_progress_var,
                                               maximum=100, length=400)
        self._pcap_progress.pack(side='left', fill='x', expand=True, padx=(0, 8))

        self._pcap_progress_label = tk.Label(prog_frame, text="Ready — select a PCAP file to analyze",
                                              font=('Consolas', 8), fg=COLORS['text_dim'],
                                              bg=COLORS['bg_dark'], anchor='w')
        self._pcap_progress_label.pack(side='left', fill='x', expand=True)

        # Results area (split: stats left, alerts right)
        results_frame = tk.Frame(parent, bg=COLORS['bg_dark'])
        results_frame.pack(fill='both', expand=True, padx=8, pady=(8, 8))

        # Left: Stats
        stats_card = Card(results_frame, title="ANALYSIS SUMMARY")
        stats_card.pack(side='left', fill='both', expand=True, padx=(0, 4))

        stats_scroll = ttk.Scrollbar(stats_card, orient='vertical')
        stats_scroll.pack(side='right', fill='y')
        self._pcap_stats_text = tk.Text(stats_card, bg=COLORS['bg_card'],
                                         fg=COLORS['text'], font=('Consolas', 9),
                                         relief='flat', wrap='word', padx=8, pady=8,
                                         yscrollcommand=stats_scroll.set)
        self._pcap_stats_text.pack(fill='both', expand=True)
        stats_scroll.config(command=self._pcap_stats_text.yview)
        self._pcap_stats_text.tag_configure('header', foreground=COLORS['accent'],
                                             font=('Consolas', 9, 'bold'))
        self._pcap_stats_text.tag_configure('value', foreground=COLORS['text'])
        self._pcap_stats_text.tag_configure('alert_high', foreground=COLORS['red'])
        self._pcap_stats_text.tag_configure('alert_med', foreground=COLORS['yellow'])
        self._pcap_stats_text.tag_configure('safe', foreground=COLORS['green'])
        self._pcap_stats_text.insert('end', "No analysis results yet.\n\n"
            "Click 'Open PCAP File' to load a capture from Wireshark,\n"
            "tcpdump, or any other packet capture tool.\n\n"
            "Supported formats: .pcap, .pcapng, .cap\n"
            "'Scan Files / Zips' and 'Scan Folder' take anything: logs, configs,\n"
            "documents, exports, zips. They list every IP address, domain, URL,\n"
            "email and MAC address found, and every password, key or token that\n"
            "looks leaked (masked), with the file and line it was on.\n\n"
            "The analyzer runs every packet through:\n"
            "  - IDS signature rules (port scan, brute force, etc.)\n"
            "  - Threat intelligence feeds (malicious IPs/domains)\n"
            "  - IOC scanner (TOR, DGA, suspicious processes)\n"
            "  - Alert verification (auto false-positive detection)\n")

        # Right: Alerts found
        alerts_card = Card(results_frame, title="ALERTS FOUND IN CAPTURE")
        alerts_card.pack(side='left', fill='both', expand=True, padx=(4, 0))

        # In the order the capture raised them. Not stored, so nothing to judge.
        self._pcap_alerts = AlertTable(alerts_card, limit=PCAP_ALERTS_SHOWN,
                                       columns=('time', 'severity', 'title', 'route', 'rule'))
        self._pcap_alerts.pack(fill='both', expand=True)
        self._pcap_batch = None

    def _open_dashboard(self, page=''):
        """Open the browser dashboard served alongside this window, at page (#audit)."""
        import webbrowser
        server = getattr(self.app, 'web_server', None)
        if server is None:
            messagebox.showinfo(
                "Browser Dashboard",
                "The dashboard is not running. It starts with NetSentinel unless "
                "--no-api was given; check the log for why it could not start.")
            return
        # A one-time link with the session: the dashboard opens from here only
        # (src/headless.py), not for any program that asks the port for it.
        webbrowser.open(server.open_url(page))

    # ─── Review mode ─────────────────────────────────────────────────────

    def _review_folder(self):
        from src.review import default_directory
        review = self.app.review
        return review.directory if review is not None else default_directory()

    def _review_build(self):
        """Build in the background; a big review folder takes a few seconds."""
        result = {}

        def work():
            try:
                result['ok'] = self.app.build_review_bundle()
            except Exception as e:      # shown to the user, whatever it was
                result['error'] = e

        thread = threading.Thread(target=work, daemon=True, name="ReviewBundle")
        thread.start()
        self._statusbar_text.config(text="Building the review bundle...")

        def poll():
            if thread.is_alive():
                self.root.after(200, poll)
                return
            if 'error' in result:
                self._statusbar_text.config(text="The review bundle was not built.")
                messagebox.showwarning("Review bundle", str(result['error']))
                return
            r = result['ok']
            self._statusbar_text.config(text=f"Review bundle: {r['zip']}")
            if messagebox.askyesno(
                    "Review bundle",
                    f"{r['alerts']} alerts in {r['groups']} groups, {r['digests']} traffic "
                    f"digests, {r['bytes'] // 1024} KB. {r['masked']} values were masked.\n\n"
                    f"{r['zip']}\n\nUpload the zip to Claude and ask it which alerts are "
                    "real; its README says how to answer.\n\nOpen the folder?"):
                self._open_path(os.path.dirname(r['zip']))
        poll()

    def _review_import(self):
        from src.review import import_verdicts
        path = filedialog.askopenfilename(
            title="Open the answer (the JSON the bundle's README asks for)",
            filetypes=[('Answer', '*.json *.txt *.md'), ('All files', '*.*')])
        if not path:
            return
        try:
            with open(path, encoding='utf-8-sig') as f:
                result = import_verdicts(self._review_folder(), f.read(),
                                         self.app.baseline_whitelist.confirmed)
        except (OSError, ValueError) as e:
            messagebox.showerror("Import verdicts", f"Could not import it: {e}")
            return
        lines = [f"{result['false_positive']} false positives (no longer alerted on), "
                 f"{result['real']} real."]
        if result['unknown_ids']:
            lines.append(f"{len(result['unknown_ids'])} ids were not found in this review folder.")
        if result['no_subject']:
            lines.append(f"{len(result['no_subject'])} false positives name no host or "
                         "domain, so nothing is suppressed for them.")
        messagebox.showinfo("Import verdicts", "\n".join(lines))

    def _review_open_folder(self):
        folder = self._review_folder()
        os.makedirs(folder, exist_ok=True)
        self._open_path(folder)

    @staticmethod
    def _open_path(path):
        import posixpath
        import shutil
        import subprocess
        import sys as _sys
        if _sys.platform == 'win32':
            os.startfile(path)
            return
        # By absolute path, as every program NetSentinel starts: by bare name
        # it ran whatever of that name came first on the PATH. None: nothing.
        opener = shutil.which('open' if _sys.platform == 'darwin' else 'xdg-open')
        if not opener or not posixpath.isabs(opener):
            logger.warning("No program to open %s with.", path)
            return
        subprocess.Popen([opener, path])

    def _scan_ignore_link(self, text, finding, per_file=False):
        """An "[ignore]" link after a finding; clicked, later scans leave it out
        (per_file: a script or macro finding, left out in that file only)."""
        self._ignore_links = getattr(self, '_ignore_links', 0) + 1
        tag = f'ignore{self._ignore_links}'
        text.insert('end', '[ignore]', ('link', tag))
        text.tag_configure('link', foreground=COLORS['accent'], underline=True)
        text.tag_bind(tag, '<Enter>', lambda e: text.config(cursor='hand2'))
        text.tag_bind(tag, '<Leave>', lambda e: text.config(cursor=''))
        text.tag_bind(tag, '<Button-1>',
                      lambda e, f=finding, t=tag: self._scan_ignore(text, f, t, per_file))

    def _scan_ignore(self, text, finding, tag, per_file=False):
        from src.scan_ignore import IgnoreList
        try:
            IgnoreList().add_finding(finding)
        except (OSError, ValueError) as e:
            messagebox.showerror("Ignore", f"Could not add it to the ignore list: {e}")
            return
        mark, said = ignore_words(finding, per_file)
        ranges = text.tag_ranges(tag)
        if ranges:
            state = text.cget('state')
            text.config(state='normal')
            text.delete(ranges[0], ranges[1])
            text.insert(ranges[0], mark, 'value')
            text.config(state=state)
        self._statusbar_text.config(text=said)

    def _pcap_set_busy(self, busy):
        state = 'disabled' if busy else 'normal'
        for btn in (self._pcap_btn, self._pcap_folder_btn, self._pcap_many_btn):
            btn.config(state=state)
        self._pcap_cancel_btn.config(state='normal' if busy else 'disabled')

    def _pcap_open_many(self):
        """Pick zips and/or capture files to scan together."""
        paths = filedialog.askopenfilenames(
            title="Select Files or Zips to Scan",
            filetypes=[
                ('All files', '*.*'),
                ('Zip archives', '*.zip'),
                ('Packet Captures', '*.pcap *.pcapng *.cap'),
            ]
        )
        if paths:
            self._pcap_start_batch(list(paths))

    def _pcap_open_folder(self):
        """Pick a folder; every capture and zip under it is scanned."""
        folder = filedialog.askdirectory(title="Select a Folder to Scan")
        if folder:
            self._pcap_start_batch([folder])

    def _pcap_start_batch(self, paths):
        """Scan many captures in the background and show one combined report."""
        from src.batch_scan import scan

        self._pcap_stats_text.delete('1.0', 'end')
        self._pcap_stats_text.insert('end', "Collecting files...\n")
        self._pcap_alerts.clear()
        self._pcap_set_busy(True)
        self._pcap_progress_var.set(0)

        batch = {'running': True, 'cancel': False, 'index': 0, 'total': 0, 'name': ''}
        self._pcap_batch = batch

        def on_alert(alert):
            self._ui.gather('pcap-alerts', self._pcap_add_alerts, alert)

        def on_progress(index, total, name):
            batch.update(index=index, total=total, name=name)

        def run():
            try:
                report = scan(paths, self.app.pcap_analyzer, on_alert=on_alert,
                              on_progress=on_progress, cancelled=lambda: batch['cancel'])
            except Exception as e:
                logger.error("Batch scan failed: %s", e)
                report = {'error': str(e)}
            batch['running'] = False
            self._ui.call(self._pcap_show_batch, report)

        threading.Thread(target=run, daemon=True, name="PcapBatchScan").start()
        self._pcap_update_progress()

    def _pcap_show_batch(self, report):
        """Display the combined report from a folder or zip scan."""
        st = self._pcap_stats_text
        st.delete('1.0', 'end')
        if 'error' in report:
            st.insert('end', f"Scan failed: {report['error']}\n", 'alert_high')
            return
        s = report['summary']
        st.insert('end', 'SCAN SUMMARY\n', 'header')
        st.insert('end', f"  Scanned:   {s['scanned']} of {s['items']} files "
                         f"({s['captures']} packet captures)"
                         f"{' (cancelled)' if report.get('cancelled') else ''}\n")
        st.insert('end', f"  Found:     {s['ipv4'] + s['ipv6']} IP addresses, {s['domain']} domains, "
                         f"{s['url']} URLs, {s['email']} emails, {s['mac']} MAC addresses\n")
        exposed = s['credentials'] + s['secrets']
        st.insert('end', f"  Exposed:   {exposed} passwords, keys or tokens\n",
                  'alert_high' if exposed else 'safe')
        if s['threats']:
            st.insert('end', f"  Known bad: {s['threats']} indicators on threat feeds\n", 'alert_high')
        if s['failed']:
            st.insert('end', f"  Failed:    {s['failed']}\n", 'alert_med')
        if s['skipped']:
            st.insert('end', f"  Skipped:   {s['skipped']}\n")

        if report.get('malware'):
            st.insert('end', '\nKNOWN-BAD FILES (on your hash lists)\n', 'header')
            for m in report['malware']:
                st.insert('end', f"  {m['file']}\n      sha256 {m['sha256']}  "
                                 f"({m.get('feed', '')})\n", 'alert_high')

        if report['threats']:
            st.insert('end', '\nON THREAT FEEDS\n', 'header')
            for t in report['threats']:
                st.insert('end', f"  {t['value']}  ({t.get('feed', '')} {t.get('category', '')})\n"
                                 f"      in {', '.join(t['files'][:5])}\n", 'alert_high')

        if report.get('suspicious'):
            st.insert('end', '\nSUSPICIOUS (weak feed matches, not known-bad)\n', 'header')
            for t in report['suspicious'][:100]:
                st.insert('end', f"  {t['value']}  ({t.get('category') or t.get('description', '')})\n"
                                 f"      in {', '.join(t['files'][:5])}\n", 'alert_med')

        st.insert('end', '\nEXPOSED PASSWORDS, KEYS AND TOKENS\n', 'header')
        if not exposed:
            st.insert('end', "  None found.\n", 'safe')
        for cred in report['credentials']:
            st.insert('end', f"  {cred['protocol']} {cred['credential_type']}: "
                             f"{cred['value']}\n", 'alert_high')
            st.insert('end', f"      {cred['source']}\n"
                             f"      in {', '.join(cred['captures'])}\n")
        for sec in report['secrets'][:1000]:
            st.insert('end', f"  {sec['label']}: {sec['value']}  ", 'alert_high')
            self._scan_ignore_link(st, sec)
            st.insert('end', f"\n      {sec['file']}, line {sec['line']}\n")

        if report.get('findings'):
            st.insert('end', '\nSUSPICIOUS SCRIPTS AND MACROS\n', 'header')
            for f in report['findings'][:500]:
                st.insert('end', f"  {f['label']}: {f['value']}  ", 'alert_med')
                self._scan_ignore_link(st, f, per_file=True)
                st.insert('end', f"\n      {f['file']}, line {f['line']}\n")

        titles = {'ipv4': 'IPv4 ADDRESSES', 'ipv6': 'IPv6 ADDRESSES', 'domain': 'DOMAINS',
                  'url': 'URLS', 'email': 'EMAIL ADDRESSES', 'mac': 'MAC ADDRESSES',
                  'host': 'HOST NAMES', 'unc': 'UNC PATHS'}
        for kind, title in titles.items():
            entries = report['indicators'].get(kind, [])
            if not entries:
                continue
            st.insert('end', f"\n{title} ({len(entries)})\n", 'header')
            for e in entries[:100]:
                scope = f"  [{e['scope']}]" if e.get('scope') else ''
                where = ', '.join(e['files'][:3]) + (' ...' if len(e['files']) > 3 else '')
                st.insert('end', f"  {e['value']}{scope}  x{e['count']}  ", 'value')
                st.insert('end', f"{where}\n")
            if len(entries) > 100:
                st.insert('end', f"  ... and {len(entries) - 100} more (Export Results has them all)\n")

        st.insert('end', '\nFILES\n', 'header')
        files = [f for f in report['files'] if 'error' in f] + \
                [f for f in report['files'] if 'error' not in f]
        for f in files[:500]:
            if 'error' in f:
                st.insert('end', f"  {f['file']}: failed ({f['error']})\n", 'alert_med')
            elif f.get('type') == 'capture':
                st.insert('end', f"  {f['file']}: {f['packets']} packets, "
                                 f"{f['alerts']} alerts, {f['credentials']} credentials\n")
            else:
                st.insert('end', f"  {f['file']}: {f['indicators']} indicators, "
                                 f"{f['secrets']} secrets{'  (' + f['note'] + ')' if f.get('note') else ''}\n")
        for f in report['skipped'][:200]:
            st.insert('end', f"  {f['file']}: skipped ({f['reason']})\n")
        hidden = max(0, len(files) - 500) + max(0, len(report['skipped']) - 200)
        if hidden:
            st.insert('end', f"  ... and {hidden} more (Export Results has them all)\n")

    def _pcap_open_file(self):
        """Open file dialog and start PCAP analysis."""
        filepath = filedialog.askopenfilename(
            title="Select PCAP Capture File",
            filetypes=[
                ('Packet Captures', '*.pcap *.pcapng *.cap'),
                ('PCAP files', '*.pcap'),
                ('PCAPNG files', '*.pcapng'),
                ('All files', '*.*'),
            ]
        )
        if not filepath:
            return

        # Clear previous results
        self._pcap_stats_text.delete('1.0', 'end')
        self._pcap_stats_text.insert('end', f"Loading: {os.path.basename(filepath)}...\n")
        self._pcap_alerts.clear()

        # Update UI state
        self._pcap_batch = None
        self._pcap_set_busy(True)
        self._pcap_progress_var.set(0)

        # Start analysis in background
        def on_alert(alert):
            """From the analysis thread, as each alert is found."""
            self._ui.gather('pcap-alerts', self._pcap_add_alerts, alert)

        def on_done(result):
            """From the analysis thread, when it is done."""
            self._ui.call(self._pcap_show_results, result)

        self.app.pcap_analyzer.analyze_file_async(filepath, callback=on_alert, done_callback=on_done)

        # Start progress updater
        self._pcap_update_progress()

    def _pcap_update_progress(self):
        """Update progress bar during analysis."""
        analyzer = self.app.pcap_analyzer
        batch = self._pcap_batch
        if batch and batch['running']:
            total = max(batch['total'], 1)
            done = batch['index'] + (analyzer.progress / 100 if analyzer.is_analyzing else 0)
            self._pcap_progress_var.set(min(done / total * 100, 100))
            self._pcap_progress_label.config(
                text=f"File {batch['index'] + 1} of {batch['total']}: {batch['name']}"
                if batch['total'] else "Collecting files...")
            self.root.after(200, self._pcap_update_progress)
        elif analyzer.is_analyzing:
            self._pcap_progress_var.set(analyzer.progress)
            self._pcap_progress_label.config(text=analyzer.progress_text)
            self.root.after(200, self._pcap_update_progress)
        else:
            self._pcap_progress_var.set(100)
            self._pcap_progress_label.config(
                text="Scan complete" if batch else analyzer.progress_text)
            self._pcap_set_busy(False)

    def _pcap_add_alerts(self, alerts):
        """Add the alerts a scan found since the last batch to its results."""
        # A big folder can raise thousands. The table keeps the first
        # PCAP_ALERTS_SHOWN; the report and Export Results have every one.
        room = PCAP_ALERTS_SHOWN - len(self._pcap_alerts)
        if room > 0:
            self._pcap_alerts.add([a.to_dict() for a in alerts[:room]], at_top=False)

    def _pcap_show_results(self, result):
        """Display final analysis results."""
        stats = result.get('stats', {})

        self._pcap_stats_text.delete('1.0', 'end')
        st = self._pcap_stats_text

        # File info
        st.insert('end', 'FILE INFORMATION\n', 'header')
        st.insert('end', f"  File:      {stats.get('file', '?')}\n")
        st.insert('end', f"  Size:      {stats.get('file_size_mb', 0)} MB\n")
        st.insert('end', f"  Capture:   {stats.get('capture_start', '?')} to {stats.get('capture_end', '?')}\n")
        st.insert('end', f"  Duration:  {stats.get('capture_duration', '?')}\n")
        st.insert('end', f"  Analysis:  {stats.get('duration_sec', 0)} seconds "
                         f"({stats.get('packets_per_sec', 0):.0f} pkts/sec)\n\n")

        # Traffic summary
        st.insert('end', 'TRAFFIC SUMMARY\n', 'header')
        st.insert('end', f"  Packets:       {stats.get('total_packets', 0):,}\n")
        st.insert('end', f"  Total bytes:   {stats.get('total_bytes', 0):,}\n")
        st.insert('end', f"  Unique IPs:    {stats.get('unique_src_ips', 0)} sources, "
                         f"{stats.get('unique_dst_ips', 0)} destinations\n")
        st.insert('end', f"  Unique ports:  {stats.get('unique_dst_ports', 0)}\n")
        st.insert('end', f"  DNS queries:   {stats.get('unique_dns_queries', 0)} unique\n\n")

        # Protocols
        protocols = stats.get('protocols', {})
        if protocols:
            st.insert('end', 'PROTOCOLS\n', 'header')
            total_pkts = sum(protocols.values())
            for proto, count in sorted(protocols.items(), key=lambda x: -x[1]):
                pct = count / max(total_pkts, 1) * 100
                st.insert('end', f"  {proto:<10} {count:>8,}  ({pct:.1f}%)\n")
            st.insert('end', '\n')

        # Alert summary
        alert_count = stats.get('alerts_generated', 0)
        st.insert('end', 'SECURITY FINDINGS\n', 'header')
        if alert_count == 0:
            st.insert('end', '  No threats detected in this capture.\n', 'safe')
        else:
            st.insert('end', f"  Total alerts: {alert_count}\n",
                      'alert_high' if alert_count > 10 else 'alert_med')

            by_sev = stats.get('alerts_by_severity', {})
            for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                count = by_sev.get(sev, 0)
                if count:
                    tag = 'alert_high' if sev in ('CRITICAL', 'HIGH') else 'alert_med'
                    st.insert('end', f"    {sev}: {count}\n", tag)

            by_verdict = stats.get('alerts_by_verdict', {})
            if by_verdict:
                st.insert('end', '\n  Verification:\n')
                for verdict, count in sorted(by_verdict.items(), key=lambda x: -x[1]):
                    tag = 'safe' if 'FALSE' in verdict else ('alert_high' if 'THREAT' in verdict else 'value')
                    st.insert('end', f"    {verdict}: {count}\n", tag)

            by_cat = stats.get('alerts_by_category', {})
            if by_cat:
                st.insert('end', '\n  By category:\n')
                for cat, count in sorted(by_cat.items(), key=lambda x: -x[1]):
                    st.insert('end', f"    {cat}: {count}\n")

        st.insert('end', '\n')

        # Top talkers
        top_talkers = stats.get('top_talkers', [])
        if top_talkers:
            st.insert('end', 'TOP TALKERS (by bytes)\n', 'header')
            for ip, bytes_count in top_talkers[:10]:
                st.insert('end', f"  {ip:<20} {bytes_count:>12,} bytes\n")
            st.insert('end', '\n')

        # Top DNS
        top_dns = stats.get('top_dns_queries', [])
        if top_dns:
            st.insert('end', 'TOP DNS QUERIES\n', 'header')
            for domain, count in top_dns[:15]:
                st.insert('end', f"  {domain:<45} ({count}x)\n")

        st.insert('end', '\n')

        # Forensics: credentials and insecure services
        forensics = result.get('forensics', {})

        creds = forensics.get('credentials', [])
        if creds:
            st.insert('end', 'CREDENTIALS FOUND IN PLAINTEXT\n', 'header')
            for cred in creds:
                st.insert('end', f"  [{cred.get('time_str', '')}] ", 'value')
                st.insert('end', f"{cred['protocol']} {cred['credential_type']}", 'alert_high')
                st.insert('end', f" — {cred['source_ip']} → {cred['destination_ip']}:{cred['port']}\n")
                st.insert('end', f"    Value: {cred['value']}\n")
                extra = cred.get('extra')
                if isinstance(extra, dict):        # from a capture file: anything
                    for k, v in extra.items():
                        if v:
                            st.insert('end', f"    {k}: {v}\n")
            st.insert('end', '\n')

        sensitive = forensics.get('sensitive_data', [])
        if sensitive:
            st.insert('end', 'SENSITIVE DATA IN TRANSIT\n', 'header')
            for item in sensitive:
                st.insert('end', f"  {item['data_type']}: ", 'alert_high')
                st.insert('end', f"{item['value']} — "
                                 f"{item['source_ip']} → {item['destination_ip']}:{item['port']}\n")
            st.insert('end', '\n')

        insecure = forensics.get('insecure_services', [])
        if insecure:
            st.insert('end', 'INSECURE (UNENCRYPTED) SERVICES\n', 'header')
            for svc in insecure:
                st.insert('end', f"  [{svc.get('risk', '?')}] ", 'alert_high')
                st.insert('end', f"{svc.get('service', '?')} at {svc.get('ip', '?')}:{svc.get('port', '?')}\n", 'alert_med')
                st.insert('end', f"    {svc.get('description', '')}\n")
                st.insert('end', f"    Packets: {svc.get('packet_count', 0)}, "
                                 f"Bytes: {svc.get('bytes', 0):,}\n")
                alt = svc.get('secure_alternative', '')
                if alt:
                    st.insert('end', f"    Fix: Use {alt}\n", 'safe')
                st.insert('end', '\n')

        # Narrative
        narrative = result.get('narrative', '')
        if narrative:
            st.insert('end', '\n')
            st.insert('end', '═' * 50 + '\n', 'header')
            st.insert('end', narrative + '\n')

        # Flow classifications
        flow_data = forensics.get('flow_classifications', {})
        if flow_data:
            st.insert('end', '\n')
            st.insert('end', 'FLOW CLASSIFICATIONS\n', 'header')
            # Group by classification type
            from collections import Counter as FCounter
            type_counts = FCounter()
            for fk, fv in flow_data.items():
                type_counts[fv.get('classification_desc', 'Unknown')] += 1
            for desc, count in type_counts.most_common():
                st.insert('end', f"  {desc}: {count} flows\n")

    def _pcap_cancel(self):
        """Cancel ongoing analysis."""
        if self._pcap_batch:
            self._pcap_batch['cancel'] = True
        self.app.pcap_analyzer.cancel()
        self._pcap_cancel_btn.config(state='disabled')

    def _pcap_export_results(self):
        """Export PCAP analysis results."""
        if not self.app.pcap_analyzer.alerts and not self.app.pcap_analyzer.stats:
            messagebox.showinfo("Export", "No results to export. Run an analysis first.")
            return

        filepath = filedialog.asksaveasfilename(
            defaultextension='.json',
            filetypes=[('JSON', '*.json'), ('CSV', '*.csv')],
            title='Export PCAP Analysis Results'
        )
        if filepath:
            fmt = 'csv' if filepath.endswith('.csv') else 'json'
            self.app.pcap_analyzer.export_results(filepath, format=fmt)
            messagebox.showinfo("Export", f"Results exported to {filepath}")

    # ──────────────────────────────────────────────────────────────────────────
    # Forensics Vault Tab
    # ──────────────────────────────────────────────────────────────────────────
    def _build_forensics_tab(self, parent):
        # Top controls
        ctrl_frame = tk.Frame(parent, bg=COLORS['bg_dark'])
        ctrl_frame.pack(fill='x', padx=8, pady=8)

        tk.Label(ctrl_frame, text="Encrypted credential vault & security findings",
                font=('Segoe UI', 9), fg=COLORS['text_dim'],
                bg=COLORS['bg_dark']).pack(side='left')

        tk.Button(ctrl_frame, text="🗑  Clear All Data", font=('Segoe UI', 8),
                  bg=COLORS['red_dim'], fg=COLORS['text'], relief='flat',
                  cursor='hand2', command=self._forensics_clear
        ).pack(side='right', padx=4)

        tk.Button(ctrl_frame, text="🔄  Refresh", font=('Segoe UI', 8),
                  bg=COLORS['bg_input'], fg=COLORS['text_dim'], relief='flat',
                  cursor='hand2', command=self._forensics_refresh
        ).pack(side='right', padx=4)

        # Search bar
        search_frame = tk.Frame(parent, bg=COLORS['bg_dark'])
        search_frame.pack(fill='x', padx=8, pady=(0, 8))

        tk.Label(search_frame, text="Search:", font=('Segoe UI', 9),
                fg=COLORS['text_dim'], bg=COLORS['bg_dark']).pack(side='left')

        self._forensics_search_var = tk.StringVar()
        search_entry = tk.Entry(search_frame, textvariable=self._forensics_search_var,
                                font=('Consolas', 10), bg=COLORS['bg_input'],
                                fg=COLORS['text'], insertbackground=COLORS['text'],
                                relief='flat', width=30)
        search_entry.pack(side='left', padx=(4, 8), fill='x', expand=True)
        search_entry.bind('<Return>', lambda e: self._forensics_search())

        tk.Label(search_frame, text="Protocol:", font=('Segoe UI', 9),
                fg=COLORS['text_dim'], bg=COLORS['bg_dark']).pack(side='left')
        self._forensics_proto_var = tk.StringVar(value='All')
        proto_menu = ttk.Combobox(search_frame, textvariable=self._forensics_proto_var,
                                   values=['All', 'FTP', 'HTTP', 'Telnet', 'POP3', 'IMAP',
                                           'SMTP', 'SNMP', 'Redis', 'MongoDB', 'RTSP/Camera',
                                           'IRC', 'SIP/VoIP', 'BACnet', 'Modbus/SCADA'],
                                   width=14, state='readonly')
        proto_menu.pack(side='left', padx=4)

        tk.Button(search_frame, text="🔍  Search", font=('Segoe UI', 9, 'bold'),
                  bg=COLORS['accent'], fg=COLORS['bg_dark'], relief='flat',
                  padx=12, cursor='hand2', command=self._forensics_search
        ).pack(side='left', padx=4)

        # Stats bar
        stats_frame = tk.Frame(parent, bg=COLORS['bg_panel'])
        stats_frame.pack(fill='x', padx=8, pady=(0, 4))
        self._forensics_stats_label = tk.Label(stats_frame,
            text="Loading...", font=('Consolas', 8),
            fg=COLORS['text_dim'], bg=COLORS['bg_panel'], anchor='w', padx=8)
        self._forensics_stats_label.pack(fill='x')

        # Main content: three panels
        content = tk.Frame(parent, bg=COLORS['bg_dark'])
        content.pack(fill='both', expand=True, padx=8, pady=(0, 8))

        # Left: Credentials
        left_card = Card(content, title="CAPTURED CREDENTIALS")
        left_card.pack(side='left', fill='both', expand=True, padx=(0, 4))

        # A table, newest first (presentation.VAULT_ROWS_SHOWN). It was a row of
        # widgets per entry, and a building network's thousands of BACnet
        # entries left the window barely able to open or scroll.
        table = tk.Frame(left_card, bg=COLORS['bg_card'])
        table.pack(fill='both', expand=True)
        cols = ('time', 'protocol', 'kind', 'connection', 'value')
        tree = ttk.Treeview(table, columns=cols, show='headings', height=12,
                            selectmode='browse')
        for col, label, width in (('time', 'Last seen', 130), ('protocol', 'Protocol', 110),
                                  ('kind', 'Kind', 110), ('connection', 'Client → server', 230),
                                  ('value', 'Value (masked)', 220)):
            tree.heading(col, text=label)
            tree.column(col, width=px(width), minwidth=px(60), anchor='w')
        tree_sb = ttk.Scrollbar(table, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=tree_sb.set)
        tree.pack(side='left', fill='both', expand=True)
        tree_sb.pack(side='right', fill='y')
        tree.bind('<<TreeviewSelect>>', lambda e: self._forensics_show_selected())
        self._forensics_tree = tree
        self._forensics_rows = {}           # table row -> vault entry

        self._forensics_cred_detail = tk.Text(
            left_card, bg=COLORS['bg_card'], fg=COLORS['text'], font=('Consolas', 9),
            relief='flat', wrap='word', padx=8, pady=6, height=8, state='disabled')
        self._forensics_cred_detail.pack(fill='x', pady=(4, 0))
        cred_buttons = tk.Frame(left_card, bg=COLORS['bg_card'])
        cred_buttons.pack(fill='x', pady=(4, 0))
        self._forensics_reveal_btn = tk.Button(
            cred_buttons, text="🔓 Reveal Full Value", font=('Segoe UI', 8),
            bg=COLORS['bg_input'], fg=COLORS['yellow'], relief='flat', cursor='hand2',
            state='disabled', command=self._forensics_reveal_selected)
        self._forensics_reveal_btn.pack(side='left')
        self._forensics_copy_btn = tk.Button(
            cred_buttons, text="📋 Copy", font=('Segoe UI', 8),
            bg=COLORS['bg_input'], fg=COLORS['text_dim'], relief='flat', cursor='hand2',
            state='disabled', command=self._forensics_copy_selected)
        self._forensics_copy_btn.pack(side='left', padx=4)

        # Right: Services + Sensitive Data
        right_frame = tk.Frame(content, bg=COLORS['bg_dark'])
        right_frame.pack(side='left', fill='both', expand=True, padx=(4, 0))

        # Services
        svc_card = Card(right_frame, title="INSECURE SERVICES FOUND")
        svc_card.pack(fill='both', expand=True, pady=(0, 4))

        self._forensics_svc_text = tk.Text(svc_card, bg=COLORS['bg_card'],
            fg=COLORS['text'], font=('Consolas', 9), relief='flat',
            wrap='word', padx=8, pady=8, height=8)
        self._forensics_svc_text.pack(fill='both', expand=True)
        self._forensics_svc_text.tag_configure('header', foreground=COLORS['accent'],
                                                font=('Consolas', 9, 'bold'))
        self._forensics_svc_text.tag_configure('critical', foreground=COLORS['red'])
        self._forensics_svc_text.tag_configure('high', foreground='#ff8800')
        self._forensics_svc_text.tag_configure('medium', foreground=COLORS['yellow'])
        self._forensics_svc_text.tag_configure('safe', foreground=COLORS['green'])

        # Sensitive data
        sens_card = Card(right_frame, title="SENSITIVE DATA DETECTED")
        sens_card.pack(fill='both', expand=True, pady=(4, 0))

        self._forensics_sens_text = tk.Text(sens_card, bg=COLORS['bg_card'],
            fg=COLORS['text'], font=('Consolas', 9), relief='flat',
            wrap='word', padx=8, pady=8, height=8)
        self._forensics_sens_text.pack(fill='both', expand=True)
        self._forensics_sens_text.tag_configure('header', foreground=COLORS['accent'],
                                                 font=('Consolas', 9, 'bold'))
        self._forensics_sens_text.tag_configure('critical', foreground=COLORS['red'])

        # Loaded whenever the tab is shown (_on_tab_changed), not a second after
        # the window opens, whether anyone looks or not. show_in_vault leaves
        # (protocol, server, port, client, kind) here for that load to select.
        self._forensics_focus = None

    def _forensics_refresh(self):
        """Reload all forensics data from the database."""
        try:
            db = self.app.forensics_db
            stats = db.get_stats()

            # Update stats bar
            self._forensics_stats_label.config(
                text=f"Credentials: {stats['total_credentials']}  |  "
                     f"Services: {stats['total_services']}  |  "
                     f"Sensitive: {stats['total_sensitive']}  |  "
                     f"Protocols: {', '.join(stats.get('protocols_seen', [])) or 'none'}  |  "
                     f"Encrypted: {'Yes (Fernet)' if stats.get('encrypted') else 'No (cryptography is missing)'}")

            # Load credentials (masked), at the entry show_in_vault asked for
            credentials = db.search_credentials()
            focus, self._forensics_focus = self._forensics_focus, None
            if focus is None:
                self._forensics_show_credentials(credentials)
            else:
                self._forensics_search_var.set('')
                self._forensics_proto_var.set('All')
                protocol, server, port, client, kind = focus
                entry = presentation.find_vault_entry(credentials, protocol, server, port,
                                                      client=client, credential_type=kind)
                self._forensics_show_credentials(credentials, select=entry)
                if entry is None:
                    self._forensics_detail(
                        f"The vault has no {protocol} entry for "
                        f"{presentation.endpoint(server, port)}. It is kept only while "
                        "forensics.save_credentials is on, and Clear All Data removes it.")

            # Load services
            self._forensics_show_services(db.get_all_services())

            # Load sensitive data
            self._forensics_show_sensitive(db.get_all_sensitive())

        except Exception as e:
            self._forensics_stats_label.config(text=f"Error: {e}")

    def _forensics_search(self):
        """Search credentials by query/protocol."""
        try:
            db = self.app.forensics_db
            query = self._forensics_search_var.get().strip() or None
            proto = self._forensics_proto_var.get()
            proto = None if proto == 'All' else proto

            results = db.search_credentials(query=query, protocol=proto)
            self._forensics_show_credentials(results)
        except Exception:
            pass

    def _forensics_show_credentials(self, credentials, select=None):
        """Fill the table, newest first; select (a vault entry) is selected and shown."""
        tree = self._forensics_tree
        tree.delete(*tree.get_children())
        self._forensics_rows = {}
        rows, total = presentation.vault_rows(credentials)
        if select is not None and select not in rows:
            rows = [select] + rows[:-1] if len(rows) >= presentation.VAULT_ROWS_SHOWN else [select] + rows
        chosen = None
        for cred in rows:
            item = tree.insert('', 'end', values=(
                cred.get('time_str', ''), cred.get('protocol', '?'),
                cred.get('credential_type', '?'),
                f"{cred.get('source_ip', '?')} → "
                f"{presentation.endpoint(cred.get('destination_ip', '?'), cred.get('port'))}",
                cred.get('value', '')))
            self._forensics_rows[item] = cred
            if cred is select:
                chosen = item
        if chosen is not None:
            tree.selection_set(chosen)
            tree.see(chosen)
            self._forensics_show_selected()     # now, not when the select event comes round
        if total > len(rows):
            note = (f"Showing the newest {len(rows):,} of {total:,}. Search to find the others.")
        elif not total:
            note = ("No credentials found. They are captured from unencrypted protocols "
                    "(FTP, HTTP, Telnet and the like) while monitoring or analyzing a capture.")
        else:
            note = "Select one to see what was found."
        if chosen is None:
            self._forensics_detail(note)

    def _forensics_selected(self):
        selected = self._forensics_tree.selection()
        return self._forensics_rows.get(selected[0]) if selected else None

    def _forensics_detail(self, text):
        box = self._forensics_cred_detail
        box.config(state='normal')
        box.delete('1.0', 'end')
        box.insert('end', text)
        box.config(state='disabled')
        has_id = bool((self._forensics_selected() or {}).get('id'))
        for button in (self._forensics_reveal_btn, self._forensics_copy_btn):
            button.config(state='normal' if has_id else 'disabled')

    def _forensics_show_selected(self):
        cred = self._forensics_selected()
        if cred is None:
            return
        lines = [
            f"{cred.get('protocol', '?')} {cred.get('credential_type', '?')}, "
            f"last seen {cred.get('time_str', '') or '?'}",
            f"From {cred.get('source_ip', '?')} to "
            f"{presentation.endpoint(cred.get('destination_ip', '?'), cred.get('port'))}",
            f"Value (masked): {cred.get('value', '')}",
        ]
        for key, value in (cred.get('extra') or {}).items():
            if value:
                lines.append(f"{key}: {value}")
        self._forensics_detail('\n'.join(lines))

    def _forensics_reveal_selected(self):
        cred = self._forensics_selected()
        if cred and cred.get('id'):
            self._forensics_reveal(cred['id'], cred.get('protocol', '?'),
                                   cred.get('destination_ip', '?'), cred.get('port', '?'))

    def _forensics_copy_selected(self):
        cred = self._forensics_selected()
        if cred and cred.get('id'):
            self._forensics_copy(cred['id'])

    def show_in_vault(self, protocol, server, port, client='', credential_type=''):
        """
        Open the vault at the entry an alert or exposure is about, so what it
        found can be checked: an alert says only that a credential was seen.
        """
        # Switching tabs refreshes the vault (_on_tab_changed), whenever Tk gets
        # round to it; that refresh finds the entry, so it is not overwritten.
        self._forensics_focus = (protocol, server, port, client, credential_type)
        if self.notebook.select() == str(self._tab_forensics):
            self._forensics_refresh()
        else:
            self.notebook.select(self._tab_forensics)

    def _forensics_reveal(self, cred_id, protocol, dst, port):
        """Show the full unmasked credential value."""
        raw = self.app.forensics_db.get_credential_raw(cred_id)
        if raw:
            # Show in a popup
            popup = tk.Toplevel(self.root)
            popup.title("Credential Value")
            _place(popup, 500, 200, self.root)
            popup.configure(bg=COLORS['bg_dark'])
            popup.attributes('-topmost', True)

            tk.Label(popup, text=f"{protocol} credential for {dst}:{port}",
                    font=('Segoe UI', 10, 'bold'), fg=COLORS['accent'],
                    bg=COLORS['bg_dark']).pack(padx=12, pady=(12, 4))

            tk.Label(popup, text="⚠ This is the full unmasked value",
                    font=('Segoe UI', 8), fg=COLORS['yellow'],
                    bg=COLORS['bg_dark']).pack()

            val_frame = tk.Frame(popup, bg=COLORS['bg_panel'], padx=12, pady=8)
            val_frame.pack(fill='x', padx=12, pady=8)

            val_text = tk.Text(val_frame, font=('Consolas', 12), fg=COLORS['green'],
                              bg=COLORS['bg_panel'], relief='flat', height=2, wrap='word')
            val_text.insert('1.0', raw)
            val_text.config(state='disabled')
            val_text.pack(fill='x')

            btn_frame = tk.Frame(popup, bg=COLORS['bg_dark'])
            btn_frame.pack(pady=4)

            tk.Button(btn_frame, text="📋 Copy to Clipboard",
                     font=('Segoe UI', 9), bg=COLORS['accent'],
                     fg=COLORS['bg_dark'], relief='flat', padx=12,
                     command=lambda: [self.root.clipboard_clear(),
                                      self.root.clipboard_append(raw)]
            ).pack(side='left', padx=4)

            tk.Button(btn_frame, text="Close", font=('Segoe UI', 9),
                     bg=COLORS['bg_input'], fg=COLORS['text_dim'],
                     relief='flat', padx=12, command=popup.destroy
            ).pack(side='left', padx=4)
        else:
            # By default only the masked value is kept (forensics_db.store_credential).
            messagebox.showinfo(
                "Not kept", "Only the masked value was kept. The vault stores full values "
                "only when forensics.store_raw_credentials is on in config.json.")

    def _forensics_copy(self, cred_id):
        """Copy credential to clipboard."""
        raw = self.app.forensics_db.get_credential_raw(cred_id)
        if raw:
            self.root.clipboard_clear()
            self.root.clipboard_append(raw)

    def _forensics_show_services(self, services):
        """Display insecure services inventory."""
        st = self._forensics_svc_text
        st.config(state='normal')
        st.delete('1.0', 'end')

        if not services:
            st.insert('end', "No insecure services detected yet.\n\n"
                "Services are flagged when unencrypted protocol\n"
                "traffic is observed (FTP, Telnet, HTTP, etc.).")
            st.config(state='disabled')
            return

        from src.forensics import SECURE_EQUIVALENTS, PROTOCOL_EXPLOITATION, DEFAULT_EXPLOITATION

        # The riskiest first, and a few hundred at most: a building network lists
        # one service per controller.
        shown = sorted(services, key=lambda s: -presentation.severity_rank(s.get('risk')))
        if len(shown) > SERVICES_SHOWN:
            st.insert('end', f"The {SERVICES_SHOWN} riskiest of {len(shown):,}.\n\n", 'header')
            shown = shown[:SERVICES_SHOWN]
        for svc in shown:
            risk = svc.get('risk', 'MEDIUM')
            tag = risk.lower() if risk.lower() in ('critical', 'high', 'medium') else 'medium'
            port = svc.get('port', 0)

            st.insert('end', f"[{risk}] ", tag)
            st.insert('end', f"{svc.get('service', '?')} ", 'header')
            st.insert('end', f"at {svc.get('ip', '?')}:{port}\n")
            st.insert('end', f"  {svc.get('description', '')}\n")
            st.insert('end', f"  Seen {svc.get('seen_count', 1)}x, "
                             f"last: {svc.get('last_seen', '?')}\n" if isinstance(svc.get('last_seen'), str)
                      else f"  Seen {svc.get('seen_count', 1)}x\n")

            alt = SECURE_EQUIVALENTS.get(port, '')
            if alt:
                st.insert('end', "  Fix: ", 'header')
                st.insert('end', f"Use {alt}\n", 'safe')

            exploit = PROTOCOL_EXPLOITATION.get(port, DEFAULT_EXPLOITATION)
            st.insert('end', f"  Risk: {exploit.get('currently_malicious', '')[:100]}\n")
            st.insert('end', '\n')

        st.config(state='disabled')

    def _forensics_show_sensitive(self, items):
        """Display sensitive data findings."""
        st = self._forensics_sens_text
        st.config(state='normal')
        st.delete('1.0', 'end')

        if not items:
            st.insert('end', "No sensitive data detected in transit.\n\n"
                "This monitors for private keys, credit cards,\n"
                "SSNs, and other sensitive data in unencrypted traffic.")
            st.config(state='disabled')
            return

        for item in items[-50:]:  # Show last 50
            risk = item.get('risk', 'HIGH')
            tag = 'critical' if risk == 'CRITICAL' else 'header'

            st.insert('end', f"[{risk}] ", tag)
            st.insert('end', f"{item.get('data_type', '?')}\n", 'header')
            st.insert('end', f"  {item.get('value', '')[:80]}\n")
            st.insert('end', f"  {item.get('source_ip', '?')} → "
                             f"{item.get('destination_ip', '?')}:{item.get('port', '?')}\n")
            if item.get('time_str'):
                st.insert('end', f"  {item['time_str']}\n")
            st.insert('end', '\n')

        st.config(state='disabled')

    def _forensics_clear(self):
        """Clear all forensics data."""
        if messagebox.askyesno("Clear Forensics Data",
                "This will permanently delete all captured credentials,\n"
                "service findings, and sensitive data.\n\n"
                "Are you sure?"):
            self.app.forensics_db.clear_all()
            self._forensics_refresh()

    # ──────────────────────────────────────────────────────────────────────────
    # Settings Tab
    # ──────────────────────────────────────────────────────────────────────────
    def _build_settings_tab(self, parent):
        canvas = tk.Canvas(parent, bg=COLORS['bg_dark'], highlightthickness=0)
        scrollbar = ttk.Scrollbar(parent, orient='vertical', command=canvas.yview)
        scroll_frame = tk.Frame(canvas, bg=COLORS['bg_dark'])
        scroll_frame.bind('<Configure>',
                         lambda e: canvas.configure(scrollregion=canvas.bbox('all')))
        canvas.create_window((0, 0), window=scroll_frame, anchor='nw')
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        wheel_scrollable(canvas)

        # IDS Settings
        ids_card = Card(scroll_frame, title="INTRUSION DETECTION")
        ids_card.pack(fill='x', padx=8, pady=8)

        self._setting_widgets = {}
        self._setting_labels = {}       # key -> what the form calls it, for its errors
        self._secret_widgets = {}
        ids_settings = [
            ('ids.port_scan_threshold', 'Port Scan Threshold (ports)', '15'),
            ('ids.port_scan_window_sec', 'Port Scan Window (sec)', '60'),
            ('ids.brute_force_threshold', 'Brute Force Threshold', '10'),
            ('ids.large_upload_mb', 'Large Upload Alert (MB)', '100'),
        ]
        for key, label, default in ids_settings:
            self._add_setting_row(ids_card, key, label, default)
        self._add_setting_toggle(
            ids_card, 'remote_services.enabled',
            "Alert when a device first uses a remote-control tool, a tunnel or a "
            "paste or file-drop site", True)

        # ML Settings
        ml_card = Card(scroll_frame, title="MACHINE LEARNING")
        ml_card.pack(fill='x', padx=8, pady=(0, 8))

        ml_settings = [
            # alert_threshold, not the pre-1.5 anomaly_threshold this used to
            # write: the engine prefers alert_threshold, so edits here did nothing.
            ('ml.alert_threshold', 'Anomaly Threshold (0-1)', '0.25'),
            ('ml.min_samples_for_training', 'Min Training Samples', '200'),
            ('ml.retrain_interval_min', 'Retrain Interval (min)', '60'),
            ('ml.feature_history_days', 'Feature History Retention (days)', '90'),
            ('ml.feature_history_training_days', 'History Used for Training (days)', '7'),
        ]
        for key, label, default in ml_settings:
            self._add_setting_row(ml_card, key, label, default)

        # Alert Settings
        alert_card = Card(scroll_frame, title="ALERTS")
        alert_card.pack(fill='x', padx=8, pady=(0, 8))

        alert_settings = [
            ('alerts.cooldown_sec', 'Alert Cooldown (sec)', '30'),
            ('alerts.severity_filter', 'Min Severity Filter', 'LOW'),
        ]
        for key, label, default in alert_settings:
            self._add_setting_row(alert_card, key, label, default)

        notify_card = Card(scroll_frame, title="NOTIFICATIONS")
        notify_card.pack(fill='x', padx=8, pady=(0, 8))
        self._build_notify_settings(notify_card)

        start_card = Card(scroll_frame, title="STARTING")
        start_card.pack(fill='x', padx=8, pady=(0, 8))
        self._build_autostart(start_card)
        self._add_setting_toggle(
            start_card, 'gui.monitor_on_start',
            'Start monitoring when NetSentinel opens (applies at next start)', False)

        perf_card = Card(scroll_frame, title="PERFORMANCE (applies at next start)")
        perf_card.pack(fill='x', padx=8, pady=(0, 8))
        self._add_setting_toggle(
            perf_card, 'performance.low_priority',
            'Run at lower priority, so your work comes first', False)
        self._add_setting_toggle(
            perf_card, 'gui.close_to_tray',
            'Closing the window keeps NetSentinel running in the tray', True)

        scan_card = Card(scroll_frame, title="FILE SCANS (File Analyzer)")
        scan_card.pack(fill='x', padx=8, pady=(0, 8))
        self._add_setting_row(scan_card, 'file_scan.max_seconds_per_file',
                              'Longest search of one file (sec, 0: no limit)', '120')
        self._setting_hint(scan_card, "A file still being searched after this is reported "
                                      "as partly scanned, and the scan moves on.")
        self._add_setting_row(scan_card, 'file_scan.archive_max_depth',
                              'Archives inside archives opened (levels)', '3')
        self._add_setting_toggle(scan_card, 'file_scan.entropy_strings',
                                 'Flag random-looking values in settings files', True)
        self._add_setting_toggle(scan_card, 'file_scan.low_priority',
                                 'Folder scans give way to everything else', True)

        review_card = Card(scroll_frame, title="REVIEW MODE (applies at next start)")
        review_card.pack(fill='x', padx=8, pady=(0, 8))
        self._add_setting_toggle(
            review_card, 'review.enabled',
            'Save the traffic behind every alert, for a review bundle', False)
        self._add_setting_toggle(
            review_card, 'review.pseudonymise_lan',
            'Bundles replace LAN addresses with labels', False)
        self._add_setting_row(review_card, 'review.directory',
                              'Folder (blank: ~/.netsentinel/review)', '')
        self._add_setting_row(review_card, 'review.capture_budget_mb',
                              'Rolling capture budget (MB)', '2048')

        intel_card = Card(scroll_frame, title="THREAT DATA (applies at next start)")
        intel_card.pack(fill='x', padx=8, pady=(0, 8))
        self._add_setting_secret(
            intel_card, 'threat_intel.abuse_ch_auth_key', 'abuse.ch Auth-Key')
        tk.Label(intel_card, text=(
            "Free from auth.abuse.ch. Turns on URLhaus, ThreatFox and MalwareBazaar's "
            "hash list. It is sent only to abuse.ch, with each download."),
            font=('Segoe UI', 8), fg=COLORS['text_dim'], bg=COLORS['bg_card'],
            anchor='w', justify='left', wraplength=px(560)).pack(fill='x')
        self._add_setting_secret(
            intel_card, 'verification.virustotal_api_key', 'VirusTotal API key')
        tk.Label(intel_card, text=(
            "Free from virustotal.com (your profile, API key). Each alert about a program "
            "on this PC then gets VirusTotal's verdict on it: only the program's SHA-256 "
            "is sent, never the file, at most 4 a minute."),
            font=('Segoe UI', 8), fg=COLORS['text_dim'], bg=COLORS['bg_card'],
            anchor='w', justify='left', wraplength=px(560)).pack(fill='x')
        self._add_setting_toggle(
            intel_card, 'verification.reverse_dns',
            "Look up the names behind alerts' addresses (asks DNS, which for an "
            "attacker's address can tell the attacker)", False)
        self._add_setting_toggle(
            intel_card, 'vulns.enabled',
            "Check devices' software against CISA's known exploited vulnerabilities "
            "(downloads the list daily)", True)
        tk.Button(intel_card, text="Threat data status", font=('Segoe UI', 9),
                  bg=COLORS['bg_input'], fg=COLORS['text'], relief='flat', padx=12,
                  cursor='hand2', command=self._show_threat_data
                  ).pack(anchor='w', pady=4)

        unifi_card = Card(scroll_frame, title="UNIFI (applies at next start)")
        unifi_card.pack(fill='x', padx=8, pady=(0, 8))
        self._add_setting_toggle(
            unifi_card, 'unifi.enabled',
            "Name devices from my UniFi console (read only, on this network)", False)
        self._add_setting_row(unifi_card, 'unifi.host', 'Console address (e.g. 192.168.1.1)', '')
        self._add_setting_row(unifi_card, 'unifi.site', 'Site', 'default')
        self._add_setting_secret(unifi_card, 'unifi.api_key', 'UniFi API key')
        tk.Label(unifi_card, text=(
            "Make the key in UniFi's Integrations settings. NetSentinel "
            "only reads the client list with it, never changes anything, and sends it "
            "only to this console."),
            font=('Segoe UI', 8), fg=COLORS['text_dim'], bg=COLORS['bg_card'],
            anchor='w', justify='left', wraplength=px(560)).pack(fill='x')

        syslog_card = Card(scroll_frame, title="UNIFI TRAFFIC LOG OVER SYSLOG (applies at next start)")
        syslog_card.pack(fill='x', padx=8, pady=(0, 8))
        self._add_setting_toggle(
            syslog_card, 'syslog.enabled',
            "Receive my gateway's log, keep it by day, and show what each device was blocked from",
            False)
        self._add_setting_row(syslog_card, 'syslog.bind', "This PC's LAN address", '')
        self._add_setting_row(syslog_card, 'syslog.port', 'Port (UDP)', '5514')
        self._add_setting_row(syslog_card, 'syslog.allowed_senders', "Gateway's address", '')
        self._add_setting_row(syslog_card, 'syslog.keep_days', 'Days kept', '30')
        tk.Label(syslog_card, text=(
            "In UniFi (CyberSecure, Traffic Logging), choose SIEM Server with this PC's address "
            "and port; tick Gateway to be able to add Firewall Default Policy. UniFi sends the "
            "connections its firewall blocks, not the ones it allows. Windows Firewall must let "
            "the gateway in on that UDP port. Only the gateway's address is accepted, and "
            "nothing is ever sent back."),
            font=('Segoe UI', 8), fg=COLORS['text_dim'], bg=COLORS['bg_card'],
            anchor='w', justify='left', wraplength=px(560)).pack(fill='x')

        geo_card = Card(scroll_frame, title="GEOIP (applies at next start)")
        geo_card.pack(fill='x', padx=8, pady=(0, 8))
        self._add_setting_toggle(
            geo_card, 'geoip.enabled',
            'Show the country and network of destinations (downloads DB-IP Lite monthly)',
            False)
        from src.geoip import ATTRIBUTION
        tk.Label(geo_card, text=ATTRIBUTION, font=('Segoe UI', 8),
                 fg=COLORS['text_dim'], bg=COLORS['bg_card'], anchor='w'
                 ).pack(fill='x')

        bacnet_card = Card(scroll_frame, title="BUILDING AUTOMATION, BACNET (applies at next start)")
        bacnet_card.pack(fill='x', padx=8, pady=(0, 8))
        self._add_setting_choice(bacnet_card, 'bacnet.mode', 'BACnet traffic', BACNET_CHOICES,
                                 'watch')
        tk.Label(bacnet_card, text=(
            "Watch: discovery from another computer, writes and device resets are alerts. "
            "This PC runs the building's controls: its own discovery, polling and writes are "
            "expected, and BACnet is not listed as an unencrypted service; resets, and writes "
            "from any other computer, are still alerts. Off: BACnet is left out of the "
            "capture altogether."),
            font=('Segoe UI', 8), fg=COLORS['text_dim'], bg=COLORS['bg_card'],
            anchor='w', justify='left', wraplength=px(560)).pack(fill='x')

        audit_card = Card(scroll_frame, title="NETWORK AUDIT")
        audit_card.pack(fill='x', padx=8, pady=(0, 8))
        self._add_setting_toggle(
            audit_card, 'audit.enabled',
            'Allow audits of my own networks, run only when I ask (Audit button)', False)

        updates_card = Card(scroll_frame, title="UPDATES")
        updates_card.pack(fill='x', padx=8, pady=(0, 8))
        self._add_setting_toggle(
            updates_card, 'updates.check',
            'Check GitHub for a new version at start and daily (sends only the version)',
            True)
        tk.Button(updates_card, text="Check now", font=('Segoe UI', 9),
                  bg=COLORS['bg_input'], fg=COLORS['text'], relief='flat', padx=12,
                  cursor='hand2', command=self._check_for_update_now
                  ).pack(anchor='w', pady=4)

        # Blacklist management
        bl_card = Card(scroll_frame, title="BLACKLIST: ADDRESSES, NETWORKS (203.0.113.0/24) "
                                           "OR DOMAINS, ONE PER LINE")
        bl_card.pack(fill='x', padx=8, pady=(0, 8))

        self._blacklist_text = tk.Text(bl_card, bg=COLORS['bg_input'],
                                        fg=COLORS['text'], font=('Consolas', 9),
                                        height=5, relief='flat')
        self._blacklist_text.pack(fill='x', pady=4)
        current_bl = (list(self.app.config.get('blacklists', 'ips', default=[]) or []) +
                      list(self.app.config.get('blacklists', 'domains', default=[]) or []))
        self._blacklist_text.insert('1.0', '\n'.join(str(e) for e in current_bl))

        wl_card = Card(scroll_frame, title="WHITELIST: ADDRESSES OR DOMAINS, ONE PER LINE")
        wl_card.pack(fill='x', padx=8, pady=(0, 8))
        self._whitelist_text = tk.Text(wl_card, bg=COLORS['bg_input'],
                                       fg=COLORS['text'], font=('Consolas', 9),
                                       height=5, relief='flat')
        self._whitelist_text.pack(fill='x', pady=4)
        current_wl = (list(self.app.config.get('whitelists', 'ips', default=[]) or []) +
                      list(self.app.config.get('whitelists', 'domains', default=[]) or []))
        self._whitelist_text.insert('1.0', '\n'.join(str(e) for e in current_wl))
        # What ids_engine skips for them, and no more: other checks (threat
        # lists, files, credentials) still look at this traffic.
        self._setting_hint(wl_card, (
            "The intrusion rules skip all traffic to or from a whitelisted address, and "
            "lookups of a whitelisted domain or a name under it, with traffic to the "
            "addresses it was looked up as. Single addresses only, not networks."))

        # Save button
        save_btn = tk.Button(scroll_frame, text="💾  Save Settings",
                            font=('Segoe UI', 10, 'bold'),
                            bg=COLORS['accent'], fg=COLORS['bg_dark'],
                            relief='flat', padx=20, pady=8,
                            cursor='hand2', command=self._save_settings)
        save_btn.pack(pady=16)

    # ─── Start with Windows (src/autostart.py) ───────────────────────────
    # The checkbox acts at once, not with Save: it is a scheduled task, not a
    # setting. Everything autostart does runs schtasks or copies 80 MB, so it
    # runs off the Tk thread and the box shows what Windows says afterwards.

    def _build_autostart(self, parent):
        import sys
        from src import autostart
        self._autostart_var = tk.BooleanVar(value=False)
        self._autostart_busy = False
        self._autostart_check = tk.Checkbutton(
            parent, text="Start NetSentinel when I sign in to Windows",
            variable=self._autostart_var, command=self._autostart_clicked,
            font=('Segoe UI', 9), fg=COLORS['text'], bg=COLORS['bg_card'],
            activebackground=COLORS['bg_card'], activeforeground=COLORS['text'],
            selectcolor=COLORS['bg_input'], anchor='w', state='disabled')
        self._autostart_check.pack(fill='x', pady=(3, 0))
        self._autostart_note = tk.Label(
            parent, text='', font=('Segoe UI', 8), fg=COLORS['text_dim'],
            bg=COLORS['bg_card'], anchor='w', justify='left', wraplength=px(560))
        self._autostart_note.pack(fill='x', pady=(0, 3))
        if not autostart.supported():
            self._autostart_note.config(text=presentation.autostart_unsupported(
                os.name == 'nt', bool(getattr(sys, 'frozen', False))))
            return
        self._autostart_note.config(text="Asking Windows...")
        self._autostart_run(None, None)

    def _autostart_run(self, job, done):
        """
        job() off the Tk thread, then done(result, state) here with
        autostart.status() as it is after it; or, if it raised, its text
        shown. With no job, only the state is asked for and shown.
        """
        from src import autostart
        self._autostart_busy = True
        self._autostart_check.config(state='disabled')
        if job is not None:
            self._autostart_note.config(text="Working...")

        def work():
            result = None
            try:
                if job is not None:
                    result = job()
            except Exception as e:
                self._ui.call(self._autostart_failed, str(e) or e.__class__.__name__)
                return
            try:
                state = autostart.status()
            except Exception as e:
                state = {'error': str(e) or e.__class__.__name__}
            self._ui.call(self._autostart_show, state, done, result)

        threading.Thread(target=work, name='autostart', daemon=True).start()

    def _autostart_show(self, state, done=None, result=None):
        self._autostart_busy = False
        try:
            self._autostart_var.set(bool(state.get('enabled')))
            self._autostart_check.config(state='normal')
            self._autostart_note.config(text=presentation.autostart_note(state))
        except tk.TclError:
            return                  # the window is closing
        if done is not None:
            done(result)

    def _autostart_failed(self, message):
        messagebox.showerror("Start with Windows", message)
        self._autostart_run(None, None)

    def _autostart_clicked(self):
        import sys
        from src import autostart
        wanted = bool(self._autostart_var.get())
        if self._autostart_busy:
            self._autostart_var.set(not wanted)
            return
        if not wanted:
            self._autostart_run(autostart.disable, None)
            return
        exe = sys.executable
        if autostart.is_protected(exe):
            self._autostart_run(autostart.enable, None)
            return
        folder = autostart.install_folder()
        if folder is None:
            self._autostart_var.set(False)
            messagebox.showerror("Start with Windows",
                                 "Windows did not say where Program Files is.")
            return
        here = os.path.dirname(exe)
        if not messagebox.askyesno(
                "Start with Windows",
                "Windows starts it at sign-in as Administrator, with nobody looking, so "
                "it must be in a folder only an administrator can change. This copy is "
                f"in {presentation.truncate_middle(here, 80)}, where other programs could "
                "put a file of their own in its place.\n\n"
                f"Copy NetSentinel to {folder} and start that copy when you sign in?",
                parent=self.root):
            self._autostart_var.set(False)
            return

        def install():
            copy = autostart.install_copy()
            sha256 = exe_sha256(exe)
            autostart.enable(copy)
            return copy, sha256

        def installed(result):
            copy, sha256 = result
            self._autostart_note.config(
                text=f"On, for the copy at {copy}. The one in "
                     f"{presentation.truncate_middle(here, 80)} can be deleted.")
            if messagebox.askyesno(
                    "Start with Windows",
                    f"NetSentinel is now in {copy}, and that copy starts when you sign "
                    f"in. The one in {presentation.truncate_middle(here, 80)} is no "
                    f"longer needed and can be deleted.\n\n"
                    f"Restart into the copy now? Monitoring resumes if it is running.",
                    parent=self.root):
                self._restart_into(copy, sha256)

        self._autostart_run(install, installed)

    def _restart_into(self, exe_path, sha256):
        """Start the copy in Program Files and quit, as Restart does for this exe."""
        monitor = bool(getattr(self.app, 'is_monitoring', False))
        self._statusbar_text.config(text="Starting the copy in Program Files...")

        def work():
            try:
                start_installed_copy(exe_path, sha256, monitor=monitor)
            except Exception as e:
                self._ui.call(failed, str(e) or e.__class__.__name__)
                return
            self._ui.call(finish)

        def failed(message):
            self._statusbar_text.config(text='')
            messagebox.showerror("Start with Windows",
                                 f"Could not start the copy in Program Files: {message}")

        def finish():
            self._statusbar_text.config(text="Restarting...")
            self._shutdown()
            self.root.destroy()

        threading.Thread(target=work, name='restart-into-copy', daemon=True).start()

    # ─── Notifications (src/notify.py) ───────────────────────────────────

    def _setting_hint(self, parent, text):
        tk.Label(parent, text=text, font=('Segoe UI', 8), fg=COLORS['text_dim'],
                 bg=COLORS['bg_card'], anchor='w', justify='left',
                 wraplength=px(560)).pack(fill='x')

    def _build_notify_settings(self, parent):
        from src.notify import FORMATS
        self._add_setting_toggle(
            parent, 'notify.enabled',
            'Send alerts to a webhook or by email, for when I am away from this PC', False)
        self._add_setting_choice(parent, 'notify.min_severity', 'Lowest severity sent',
                                 [(s, s) for s in ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')],
                                 'HIGH')
        self._add_setting_toggle(parent, 'notify.include_details',
                                 'Include addresses, names and the description', False)
        self._setting_hint(parent, "Without it, only the severity, the rule and its title "
                                   "leave this PC.")
        self._add_setting_secret(parent, 'notify.webhook_url', 'Webhook address')
        # Why the address cannot be used, as it is typed. webhook_problem's
        # words never repeat the address, which is a credential.
        self._webhook_problem = tk.Label(parent, text='', font=('Segoe UI', 8),
                                         fg=COLORS['orange'], bg=COLORS['bg_card'], anchor='w',
                                         justify='left', wraplength=px(560))
        self._webhook_problem.pack(fill='x')
        self._secret_widgets['notify.webhook_url'].bind(
            '<KeyRelease>', lambda e: self._show_webhook_problem())
        self._show_webhook_problem()
        self._add_setting_choice(parent, 'notify.webhook_format', 'Webhook format',
                                 [(f, f) for f in FORMATS], 'json')
        self._setting_hint(parent, "json suits Home Assistant and most others; ntfy, discord "
                                   "and slack send what those services expect.")
        for key, label, default in (
                ('notify.email_to', 'Email to', ''),
                ('notify.email_from', 'Email from (blank: the user name)', ''),
                ('notify.smtp_host', 'Mail server', ''),
                ('notify.smtp_port', 'Mail server port', '587'),
                ('notify.smtp_user', 'Mail user name', '')):
            self._add_setting_row(parent, key, label, default)
        self._add_setting_secret(parent, 'notify.smtp_password', 'Mail password')
        self._add_setting_choice(parent, 'notify.smtp_security', 'Mail security',
                                 (('starttls', 'STARTTLS'), ('ssl', 'SSL'),
                                  ('none', 'None (only a server on this network)')),
                                 'starttls')
        self._add_setting_row(parent, 'notify.max_per_hour', 'At most this many an hour', '20')
        self._add_setting_row(parent, 'notify.label', 'Name for this PC in messages', '')
        row = tk.Frame(parent, bg=COLORS['bg_card'])
        row.pack(fill='x', pady=4)
        self._notify_test_button = tk.Button(
            row, text="Send test", font=('Segoe UI', 9), bg=COLORS['bg_input'],
            fg=COLORS['text'], relief='flat', padx=12, cursor='hand2',
            command=self._notify_send_test)
        self._notify_test_button.pack(side='left')
        self._notify_test_result = tk.Label(
            row, text="Sends one message with what is in this form, saved or not.",
            font=('Segoe UI', 8), fg=COLORS['text_dim'], bg=COLORS['bg_card'], anchor='w',
            justify='left', wraplength=px(440))
        self._notify_test_result.pack(side='left', fill='x', padx=8)

    def _show_webhook_problem(self):
        text = self._secret_widgets['notify.webhook_url'].get().strip()
        self._webhook_problem.config(text=_webhook_problem(text) if text else '')

    def _form_value(self, key):
        widget = self._setting_widgets.get(key) or self._secret_widgets[key]
        return bool(widget.get()) if isinstance(widget, tk.BooleanVar) else widget.get()

    def _notify_send_test(self):
        """One message, with what is in the form, after Save's checks: off the
        Tk thread, since a mail server can take its time."""
        from src import notify
        keys = [k for k in list(self._setting_widgets) + list(self._secret_widgets)
                if k.startswith('notify.')]
        reasons = {}
        values, bad = settings_from_form({k: self._form_value(k) for k in keys}, reasons)
        if bad:
            # The field and why, never what it holds: two of them are secrets.
            self._notify_test_result.config(
                text="Not sent. " + "; ".join(
                    f"{self._setting_labels.get(k, k)}: {reasons.get(k, 'is not right')}"
                    for k in bad), fg=COLORS['red'])
            return
        form = _FormConfig(values)
        self._notify_test_button.config(state='disabled')
        self._notify_test_result.config(text="Sending...", fg=COLORS['text_dim'])

        def work():
            try:
                why = notify.Notifier(form).send_test()
            except Exception as e:
                why = e.__class__.__name__      # never its text: it can hold the address
            self._ui.call(done, why)

        def done(why):
            try:
                self._notify_test_button.config(state='normal')
                self._notify_test_result.config(
                    text=f"Not sent: {presentation.truncate_middle(why, 200)}" if why
                    else "Sent.", fg=COLORS['red'] if why else COLORS['green'])
            except tk.TclError:
                pass                # the window is closing

        threading.Thread(target=work, name='notify-test', daemon=True).start()

    def _add_setting_row(self, parent, key, label, default):
        row = tk.Frame(parent, bg=COLORS['bg_card'])
        row.pack(fill='x', pady=3)
        tk.Label(row, text=label, font=('Segoe UI', 9),
                fg=COLORS['text_dim'], bg=COLORS['bg_card'],
                width=30, anchor='w').pack(side='left')
        entry = tk.Entry(row, bg=COLORS['bg_input'], fg=COLORS['text'],
                        font=('Consolas', 9), relief='flat',
                        insertbackground=COLORS['accent'], width=15)
        # Load current value
        parts = key.split('.')
        current = self.app.config.get(*parts, default=default)
        entry.insert(0, str(current))
        entry.pack(side='left', padx=8)
        self._setting_widgets[key] = entry
        self._setting_labels[key] = label

    def _add_setting_secret(self, parent, key, label):
        """A key, shown as dots and saved as text: the number cast in
        _save_settings would turn an all-digit key into an int."""
        row = tk.Frame(parent, bg=COLORS['bg_card'])
        row.pack(fill='x', pady=3)
        tk.Label(row, text=label, font=('Segoe UI', 9),
                 fg=COLORS['text_dim'], bg=COLORS['bg_card'],
                 width=30, anchor='w').pack(side='left')
        entry = tk.Entry(row, bg=COLORS['bg_input'], fg=COLORS['text'],
                         font=('Consolas', 9), relief='flat', show='•',
                         insertbackground=COLORS['accent'], width=40)
        entry.insert(0, str(self.app.config.get(*key.split('.'), default='') or ''))
        entry.pack(side='left', padx=8)
        self._secret_widgets[key] = entry
        self._setting_labels[key] = label

    def _show_threat_data(self):
        """Each source: in use or not, and why not (src/data_sources.py)."""
        from src import data_sources
        win = tk.Toplevel(self.root)
        win.title("Threat data")
        _place(win, 820, 460, self.root)
        win.configure(bg=COLORS['bg_dark'])
        tree = ttk.Treeview(win, columns=('source', 'state', 'updated', 'entries', 'note'),
                            show='headings')
        for col, title, width in (('source', 'Source', 230), ('state', 'State', 80),
                                  ('updated', 'Updated', 120), ('entries', 'Entries', 80),
                                  ('note', 'Note', 300)):
            tree.heading(col, text=title)
            tree.column(col, width=px(width), anchor='w')
        tree.pack(fill='both', expand=True, padx=8, pady=8)
        for row in data_sources.collect(self.app):
            tree.insert('', 'end', values=(
                row['description'], row['state'], data_sources.when(row.get('updated')),
                f"{row['entries']:,}" if row.get('entries') else '', row.get('note', '')))

    def _add_setting_choice(self, parent, key, label, choices, default):
        """A drop-down of (value, text) pairs; the form reads back the value."""
        row = tk.Frame(parent, bg=COLORS['bg_card'])
        row.pack(fill='x', pady=3)
        tk.Label(row, text=label, font=('Segoe UI', 9), fg=COLORS['text_dim'],
                 bg=COLORS['bg_card'], width=30, anchor='w').pack(side='left')
        current = self.app.config.get(*key.split('.'), default=default)
        texts = dict(choices)
        var = tk.StringVar(value=texts.get(current, texts[default]))
        ttk.Combobox(row, textvariable=var, values=[t for _, t in choices], state='readonly',
                     width=36).pack(side='left', padx=8)
        self._setting_widgets[key] = _Choice(var, choices)

    def _add_setting_toggle(self, parent, key, label, default):
        # A checkbox, because a text box saved "False" as a string, which is true.
        var = tk.BooleanVar(value=bool(self.app.config.get(*key.split('.'), default=default)))
        tk.Checkbutton(parent, text=label, variable=var, font=('Segoe UI', 9),
                       fg=COLORS['text'], bg=COLORS['bg_card'],
                       activebackground=COLORS['bg_card'], activeforeground=COLORS['text'],
                       selectcolor=COLORS['bg_input'], anchor='w'
                       ).pack(fill='x', pady=3)
        self._setting_widgets[key] = var

    def _save_settings(self):
        """Save all settings from the UI to config."""
        raw = {key: self._form_value(key)
               for key in list(self._setting_widgets) + list(self._secret_widgets)}
        reasons = {}
        values, bad = settings_from_form(raw, reasons)
        bl_ips, bl_domains, bl_bad = list_entries(self._blacklist_text.get('1.0', 'end'))
        wl_box = getattr(self, '_whitelist_text', None)
        wl_ips, wl_domains, wl_bad = (whitelist_entries(wl_box.get('1.0', 'end'))
                                      if wl_box is not None else ([], [], []))
        if bad or bl_bad or wl_bad:
            # Nothing is saved until all of it is right.
            labels = getattr(self, '_setting_labels', {})
            # What a field says is repeated, except a secret's (a webhook
            # address is a credential too).
            lines = [f"  {labels.get(key, key)}: {reasons.get(key, 'is not right')}"
                     + ('' if key in self._secret_widgets else
                        f" (it says {presentation.truncate_middle(str(raw[key]), 40)!r})")
                     for key in bad]
            lines += [f"  Blacklist: {presentation.truncate_middle(entry, 60)!r} is not an "
                      "address, a network or a domain" for entry in bl_bad[:10]]
            if len(bl_bad) > 10:
                lines.append(f"  ... and {len(bl_bad) - 10} more blacklist lines")
            lines += [f"  Whitelist: {presentation.truncate_middle(entry, 60)!r} is not an "
                      "address or a domain (networks are not used there)" for entry in wl_bad[:10]]
            if len(wl_bad) > 10:
                lines.append(f"  ... and {len(wl_bad) - 10} more whitelist lines")
            messagebox.showerror("Settings", "Nothing was saved. Please fix:\n\n" +
                                 "\n".join(lines))
            return
        for key, val in values.items():
            self.app.config.set(*key.split('.'), val, save=False)

        # Addresses and networks are blacklists.ips; domains, blacklists.domains.
        self.app.config.set('blacklists', 'ips', bl_ips, save=False)
        self.app.config.set('blacklists', 'domains', bl_domains, save=False)
        if wl_box is not None:
            self.app.config.set('whitelists', 'ips', wl_ips, save=False)
            self.app.config.set('whitelists', 'domains', wl_domains, save=False)

        self.app.config.save()
        # Notifications apply now: an alert in the next minute should go where
        # the form says.
        notifier = getattr(self.app, 'notifier', None)
        if notifier is not None:
            try:
                notifier.configure(self.app.config)
            except Exception as e:
                logger.warning("Notification settings not applied: %s", e.__class__.__name__)
        # Several settings (priority, review mode, GeoIP, thresholds) are read when
        # NetSentinel starts, so offer the restart that applies them.
        if messagebox.askyesno(
                "Settings",
                "Settings saved. Some take effect when NetSentinel starts.\n\n"
                "Restart now? Monitoring resumes if it is running."):
            self._restart()

    # ──────────────────────────────────────────────────────────────────────────
    # Actions
    # ──────────────────────────────────────────────────────────────────────────

    # ──────────────────────────────────────────────────────────────────────────
    # About Dialog
    # ──────────────────────────────────────────────────────────────────────────
    def _show_about(self):
        about = tk.Toplevel(self.root)
        about.title("About NetSentinel")
        _place(about, 600, 720, self.root)
        about.configure(bg='#0a0e1a')
        about.resizable(False, False)
        about.attributes('-topmost', True)

        try:
            import sys as _sys
            _app_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            if getattr(_sys, '_MEIPASS', None):
                _app_dir = _sys._MEIPASS
            ico = os.path.join(_app_dir, 'assets', 'netsentinel.ico')
            if os.path.exists(ico):
                about.iconbitmap(ico)
        except Exception:
            pass

        # Packed, not placed at fixed pixels: in a window scaled for the
        # display, or cut to fit a short screen, Close stays on it.
        w = px(600)
        canvas = tk.Canvas(about, bg='#0a0e1a', highlightthickness=0, height=px(200))
        canvas.pack(fill='x')
        close = tk.Button(about, text="Close", font=('Segoe UI', 10),
                          bg='#1a2535', fg='#88aacc', relief='flat',
                          padx=20, pady=6, cursor='hand2', command=about.destroy)
        close.pack(side='bottom', pady=px(14))

        # Shield icon (drawn on canvas)
        cx, cy = w // 2, px(65)
        sz = px(40)
        shield = [
            (cx, cy - sz), (cx + sz*0.8, cy - sz*0.55),
            (cx + sz*0.7, cy + sz*0.35), (cx, cy + sz*0.85),
            (cx - sz*0.7, cy + sz*0.35), (cx - sz*0.8, cy - sz*0.55),
        ]
        canvas.create_polygon(shield, fill='#0c1220', outline='#00b4ff', width=2)
        for r in [px(10), px(16), px(22)]:
            canvas.create_arc(cx-r, cy-r+px(4), cx+r, cy+r+px(4),
                             start=200, extent=140, style='arc',
                             outline='#0088cc', width=1)
        canvas.create_oval(cx-px(4), cy, cx+px(4), cy+px(8), fill='#00e5ff', outline='white',
                           width=1)
        for nx, ny in [(cx-px(14), cy-px(12)), (cx+px(14), cy-px(10)), (cx-px(10), cy+px(14)),
                       (cx+px(10), cy+px(14)), (cx, cy-px(18))]:
            canvas.create_line(cx, cy+px(4), nx, ny, fill='#005588', width=1)
            canvas.create_oval(nx-px(2), ny-px(2), nx+px(2), ny+px(2), fill='#00ccff', outline='')

        # Title
        canvas.create_text(w//2, px(125), text="NETSENTINEL",
                          font=('Consolas', 22, 'bold'), fill='#00ccff')
        canvas.create_text(w//2, px(150), text="Network Monitor & Intrusion Detection System",
                          font=('Segoe UI', 10), fill='#6688aa')
        canvas.create_text(w//2, px(172), text=f"Version {__version__}",
                          font=('Consolas', 9), fill='#445566')

        # Separator
        canvas.create_line(px(60), px(195), w-px(60), px(195), fill='#1a2535', width=1)

        # What it does - scrollable text area
        info_text = tk.Text(about, bg='#0c1018', fg='#aabbcc',
                           font=('Segoe UI', 9), relief='flat',
                           wrap='word', padx=20, pady=12,
                           highlightthickness=1, highlightbackground='#1a2535')
        info_text.pack(fill='both', expand=True, padx=px(30), pady=(px(10), 0))

        info_text.tag_configure('h1', foreground='#00ccff',
                                font=('Consolas', 11, 'bold'))
        info_text.tag_configure('h2', foreground='#00aadd',
                                font=('Segoe UI', 9, 'bold'))
        info_text.tag_configure('bullet', foreground='#88aacc',
                                font=('Segoe UI', 9))
        info_text.tag_configure('accent', foreground='#00e5ff')
        info_text.tag_configure('warn', foreground='#ffaa00')

        t = info_text
        t.insert('end', 'WHAT IS NETSENTINEL?\n', 'h1')
        t.insert('end', '\n')
        t.insert('end', 'NetSentinel is a network security monitor that watches ')
        t.insert('end', 'the traffic this PC can see, as it happens. It combines signature-based ')
        t.insert('end', 'intrusion detection, machine learning anomaly detection, threat ')
        t.insert('end', 'intelligence feeds, and deep protocol forensics to catch threats that ')
        t.insert('end', 'simpler tools miss.\n\n')

        t.insert('end', 'DETECTION ENGINES\n', 'h1')
        t.insert('end', '\n')
        t.insert('end', '  IDS Engine', 'h2')
        t.insert('end', ' — signature and behaviour rules\n')
        t.insert('end', '  Port scans, brute force, SYN floods, DNS tunneling, ARP spoofing,\n', 'bullet')
        t.insert('end', '  data exfiltration, threat intel IP/domain matching, and more.\n\n', 'bullet')

        t.insert('end', '  ML Anomaly Detector', 'h2')
        t.insert('end', ' — Isolation Forest + statistical baseline\n')
        t.insert('end', '  Learns your network\'s normal behavior, then flags deviations.\n', 'bullet')
        t.insert('end', '  Detects beaconing, unusual port diversity, traffic spikes.\n\n', 'bullet')

        t.insert('end', '  Threat Intelligence', 'h2')
        t.insert('end', ' — free feeds, downloaded and matched here\n')
        t.insert('end', '  Feodo Tracker, SSL Blacklist, URLhaus, Emerging Threats, DShield,\n', 'bullet')
        t.insert('end', '  blocklist.de and more (the Threat data page lists them all).\n\n', 'bullet')

        t.insert('end', '  Network Forensics', 'h2')
        t.insert('end', ' — credential & protocol scanner\n')
        t.insert('end', '  Captures plaintext credentials from 50+ insecure protocols:\n', 'bullet')
        t.insert('end', '  FTP, HTTP, Telnet, SMTP, POP3, SNMP, Redis, MongoDB, VNC,\n', 'bullet')
        t.insert('end', '  cameras (RTSP), IoT (MQTT), SCADA (Modbus, BACnet).\n', 'bullet')
        t.insert('end', '  Masked values are saved to an encrypted vault\n', 'bullet')
        t.insert('end', '  (Fernet / AES-128-CBC). Raw secrets are stored only if\n', 'bullet')
        t.insert('end', '  forensics.store_raw_credentials is enabled.\n\n', 'bullet')

        t.insert('end', '  IOC Scanner', 'h2')
        t.insert('end', ' — indicators of compromise\n')
        t.insert('end', '  Tor relays, DGA domains, DoH bypass, suspicious processes.\n\n', 'bullet')

        t.insert('end', 'KEY FEATURES\n', 'h1')
        t.insert('end', '\n')
        t.insert('end', '  ✓ ', 'accent')
        t.insert('end', 'Unified Alert Verification — every alert auto-analyzed for false positives\n')
        t.insert('end', '  ✓ ', 'accent')
        t.insert('end', 'PCAP Analyzer — load Wireshark captures for offline analysis\n')
        t.insert('end', '  ✓ ', 'accent')
        t.insert('end', 'Encrypted Forensics Vault — search & retrieve captured credentials\n')
        t.insert('end', '  ✓ ', 'accent')
        t.insert('end', 'DHCP Device Inventory — auto-discovers devices joining the network\n')
        t.insert('end', '  ✓ ', 'accent')
        t.insert('end', 'SMBv1 Detection — flags EternalBlue/WannaCry vulnerable systems\n')
        t.insert('end', '  ✓ ', 'accent')
        t.insert('end', 'mDNS/LLMNR Poisoning Detection — catches Responder-style attacks\n')
        t.insert('end', '  ✓ ', 'accent')
        t.insert('end', 'HTTP Server Fingerprinting — finds outdated/leaking web servers\n')
        t.insert('end', '  ✓ ', 'accent')
        t.insert('end', 'Exploitation guides — how each vulnerability is exploited + how to fix\n')
        t.insert('end', '  ✓ ', 'accent')
        t.insert('end', 'Cloud-aware — 300+ cloud domains whitelisted to reduce noise\n')
        t.insert('end', '  ✓ ', 'accent')
        t.insert('end', 'Process Verification — digital signatures, VirusTotal (with your API key), '
                        'parent chain\n')
        t.insert('end', '  ✓ ', 'accent')
        t.insert('end', 'If you turn them on in Settings: alerts by webhook or email, and a start '
                        'when you sign in to Windows\n\n')

        t.insert('end', 'REQUIREMENTS\n', 'h1')
        t.insert('end', '\n')
        t.insert('end', '  • Run as Administrator for full packet capture\n', 'bullet')
        t.insert('end', '  • Npcap installed (npcap.com)\n', 'bullet')
        t.insert('end', '  • Data stored at: %USERPROFILE%\\.netsentinel\\\n\n', 'bullet')

        t.insert('end', 'Written in Python', 'warn')
        t.insert('end', ' — AI-assisted development\n')

        t.config(state='disabled')

    def _toggle_monitoring(self):
        # Off the Tk thread: starting runs the IOC scan and may wait for the last
        # capture to exit, and the window froze for all of it.
        if self._lifecycle_thread is not None:
            return
        stopping = self._monitoring
        self._lifecycle_was_start = not stopping
        self._start_btn.config(text="…  STOPPING" if stopping else "…  STARTING",
                               state='disabled')
        self._lifecycle_thread = threading.Thread(
            target=self.app.stop_monitoring if stopping else self.app.start_monitoring,
            daemon=True, name="MonitoringToggle")
        self._lifecycle_thread.start()

    def _sync_monitoring(self):
        """
        Show what the engine is doing, not what the button last asked for.

        The browser dashboard can start and stop monitoring too, and a start that
        failed used to leave the window saying it was monitoring.
        """
        finished = False
        if self._lifecycle_thread is not None:
            if self._lifecycle_thread.is_alive():
                return
            self._lifecycle_thread = None
            finished = True
        running = self.app.is_monitoring
        if running == self._monitoring and not finished:
            return
        self._monitoring = running
        if getattr(self, '_tray', None) is not None:
            self._tray.update(running)
        if running:
            self._start_btn.config(text="■  STOP MONITORING",
                                   bg=COLORS['red_dim'], state='normal')
            self._status_label.config(text="MONITORING", fg=COLORS['green'])
            self._status_dot.config(fg=COLORS['green'])
            self._statusbar_text.config(text="Monitoring active. Capturing packets...")
        else:
            self._start_btn.config(text="▶  START MONITORING",
                                   bg=COLORS['green_dim'], state='normal')
            self._status_label.config(text="STOPPED", fg=COLORS['text_dim'])
            self._status_dot.config(fg=COLORS['text_dim'])
            error = (self.app.last_start_error
                     if finished and self._lifecycle_was_start else '')
            self._statusbar_text.config(text=error or "Monitoring stopped.")
            if error:
                messagebox.showwarning("Monitoring did not start", error)

    def _on_new_alert(self, alert):
        """Called from a background thread when an alert arrives. No Tk here:
        _drain_alerts picks it up on the main thread."""
        self._pending_alerts.append(alert)

    def _run_ui_calls(self):
        """What other threads handed the window, run here on the Tk thread."""
        self._ui.run_pending()
        self.root.after(UI_CALLS_MS, self._run_ui_calls)

    def _drain_alerts(self):
        """
        Add the alerts that arrived since the last call, in one go, twice a second.
        Each used to be drawn as it came, so a burst of a few hundred was as many
        redraws in a row.
        """
        batch = []
        while self._pending_alerts:
            try:
                batch.append(self._pending_alerts.popleft())
            except IndexError:
                break
        if batch:
            try:
                self._add_alerts_to_gui(batch)
            except Exception as e:
                logger.debug("Adding alerts to the window failed: %s", e)
        self.root.after(ALERT_BATCH_MS, self._drain_alerts)

    def _add_alerts_to_gui(self, alerts):
        """Alerts in the order they came: to the Alerts tab and the
        dashboard's most recent."""
        if self._alerts_filtered() or self._alert_sort != ALERT_SORT_DEFAULT:
            # Where they belong, and whether at all, takes the whole list:
            # once a second at most, however fast they come.
            if self._alerts_refresh_pending is None:
                self._alerts_refresh_pending = self.root.after(
                    1000, self._refresh_alerts_display)
        else:
            self._alerts_table.add([a.to_dict() for a in alerts])
            total = len(self._stored_alerts())
            self._alert_count.config(
                text=presentation.alerts_count_note(total, total, ALERTS_SHOWN))
        self._update_recent_alerts()

    def _current_alert(self, alert_id):
        """A stored alert as it is now, for its detail window; None if it is gone."""
        alert = self.app.alert_manager.get_alert(alert_id)
        return alert.to_dict() if alert is not None else None

    def _stored_alerts(self):
        """Every alert kept, newest first."""
        manager = self.app.alert_manager
        return manager.get_alerts(limit=manager.max_stored)

    def _alert_filters(self):
        """The Alerts tab's filters, as presentation.filter_alerts takes them."""
        return {'search': self._alert_search.get().strip(),
                'severity': self._alert_filter.get(),
                'rule': self._alert_rule.get(),
                'acknowledged': False if self._alert_open_only.get() else None}

    def _alerts_filtered(self):
        f = self._alert_filters()
        return bool(f['search'] or f['severity'] not in ('ALL', '')
                    or f['rule'] not in ('ALL', '') or f['acknowledged'] is not None)

    def _alert_view(self):
        """(The alerts the filter matches, in the table's order; how many are kept.)"""
        stored = self._stored_alerts()
        matched = presentation.filter_alerts(stored, **self._alert_filters())
        if self._alert_sort != ALERT_SORT_DEFAULT:
            matched = presentation.sort_alerts(matched, *self._alert_sort)
        return matched, len(stored)

    def _refresh_alerts_display(self):
        """List what the filter matches, in the chosen order, and say how many."""
        self._alerts_refresh_pending = None
        matched, total = self._alert_view()
        self._alerts_table.show(a.to_dict() for a in matched[:ALERTS_SHOWN])
        self._alert_count.config(
            text=presentation.alerts_count_note(len(matched), total, ALERTS_SHOWN))

    def _alerts_filter_changed(self, delay=0):
        """A filter changed: list again, now or `delay` ms after the last change."""
        if self._alerts_refresh_pending is not None:
            self.root.after_cancel(self._alerts_refresh_pending)
            self._alerts_refresh_pending = None
        if delay:
            self._alerts_refresh_pending = self.root.after(delay, self._refresh_alerts_display)
        else:
            self._refresh_alerts_display()

    def _fill_alert_rules(self):
        """The rule filter offers the rules among the alerts kept, as it opens."""
        self._alert_rule.config(values=['ALL'] + presentation.alert_rules(self._stored_alerts()))

    def _sort_alerts_by(self, column):
        """A column heading was clicked: sort by it, or the other way round."""
        key, descending = self._alert_sort
        if key == column:
            self._alert_sort = (column, not descending)
        else:
            # Newest, worst and acknowledged first; words from A.
            self._alert_sort = (column, column in ('time', 'severity', 'ack'))
        self._alerts_table.set_sort(*self._alert_sort)
        self._refresh_alerts_display()

    def _clear_all_alerts(self):
        if messagebox.askyesno("Clear Alerts", "Clear all alerts?"):
            self.app.alert_manager.clear_alerts()
            self._alerts_table.clear()
            self._update_recent_alerts()

    def _show_rule_record(self):
        """Per rule: alerts, and how many were judged real or a false positive."""
        win = tk.Toplevel(self.root)
        win.title("Rule record")
        _place(win, 760, 420, self.root)
        win.configure(bg=COLORS['bg_dark'])
        tk.Label(win, text="Real and False positive (in an alert's window) acknowledge it and "
                           "record what it was. A rule with many false positives is where "
                           "detection needs work.",
                 font=('Segoe UI', 9), fg=COLORS['text_dim'], bg=COLORS['bg_dark'],
                 wraplength=px(720), justify='left', anchor='w').pack(fill='x', padx=12, pady=8)
        cols = ('rule', 'alerts', 'real', 'fp', 'acked', 'open', 'rate')
        tree = ttk.Treeview(win, columns=cols, show='headings')
        for col, width, label in (('rule', 220, 'Rule'), ('alerts', 70, 'Alerts'),
                                  ('real', 60, 'Real'), ('fp', 100, 'False positive'),
                                  ('acked', 120, 'Only acknowledged'), ('open', 60, 'Open'),
                                  ('rate', 120, 'False positive rate')):
            tree.heading(col, text=label)
            tree.column(col, width=px(width), minwidth=px(40), anchor='w' if col == 'rule' else 'e')
        tree.pack(fill='both', expand=True, padx=8, pady=(0, 8))
        for r in self.app.alert_manager.rule_record():
            rate = r['false_positive_rate']
            tree.insert('', 'end', values=(
                r['rule_id'], r['alerts'], r['real'], r['false_positive'],
                r['acknowledged_only'], r['open'], '—' if rate is None else f"{rate:.0%}"))

    def _verdict_store(self):
        baseline = getattr(self.app, 'baseline_whitelist', None)
        return getattr(baseline, 'confirmed', None)

    def _show_verdicts(self):
        """
        What each false-positive verdict silences, with Remove. A verdict
        stops its rule for a whole registrable domain (or an address) for
        good, and only the browser dashboard listed them or took one back.
        """
        win = tk.Toplevel(self.root)
        win.title("Silenced by your verdicts")
        _place(win, 820, 420, self.root)
        win.configure(bg=COLORS['bg_dark'])
        tk.Label(win, text="Each False positive you gave stops that rule for the alert's domain "
                           "(and every name under it) or its address. Remove one to let the "
                           "rule alert for it again.",
                 font=('Segoe UI', 9), fg=COLORS['text_dim'], bg=COLORS['bg_dark'],
                 wraplength=px(780), justify='left', anchor='w').pack(fill='x', padx=12, pady=8)
        buttons = tk.Frame(win, bg=COLORS['bg_dark'])
        buttons.pack(side='bottom', fill='x', padx=8, pady=(0, 8))
        tk.Button(buttons, text="Remove", font=('Segoe UI', 9), bg=COLORS['bg_input'],
                  fg=COLORS['text'], relief='flat', padx=12, cursor='hand2',
                  command=self._verdict_remove).pack(side='left')
        self._verdict_count = tk.Label(buttons, text='', font=('Segoe UI', 9),
                                       fg=COLORS['text_dim'], bg=COLORS['bg_dark'])
        self._verdict_count.pack(side='left', padx=12)
        tk.Button(buttons, text="Close", font=('Segoe UI', 9), bg=COLORS['bg_input'],
                  fg=COLORS['text'], relief='flat', padx=12, cursor='hand2',
                  command=win.destroy).pack(side='right')
        cols = ('rule', 'what', 'since', 'note')
        tree = ttk.Treeview(win, columns=cols, show='headings', selectmode='browse')
        for col, width, label in (('rule', 140, 'Rule'), ('what', 380, 'Silenced for'),
                                  ('since', 90, 'Since'), ('note', 180, 'Note')):
            tree.heading(col, text=label)
            tree.column(col, width=px(width), minwidth=px(40), anchor='w')
        tree.pack(fill='both', expand=True, padx=8, pady=(0, 8))
        self._verdict_window, self._verdict_tree = win, tree
        self._verdicts_fill()

    def _verdicts_fill(self):
        store = self._verdict_store()
        try:
            rows = presentation.verdict_rows(store.entries() if store is not None else [])
        except Exception as e:
            logger.warning("Could not read the verdicts: %s", e)
            rows = []
        sync_tree(self._verdict_tree, rows)
        self._verdict_count.config(
            text=f"{len(rows)} silenced" if rows else "No verdicts: nothing is silenced.")

    def _verdict_remove(self):
        store = self._verdict_store()
        selected = self._verdict_tree.selection()
        if store is None or not selected:
            return
        key = selected[0]
        rule, what = self._verdict_tree.item(key, 'values')[:2]
        if not messagebox.askyesno("Silenced by your verdicts",
                                   f"Let {rule} alert for {what} again?",
                                   parent=self._verdict_window):
            return
        try:
            if store.remove(key):
                logger.info("A false-positive verdict was removed in the window: %s", rule)
        except Exception as e:
            messagebox.showerror("Silenced by your verdicts", f"Could not remove it: {e}",
                                 parent=self._verdict_window)
        self._verdicts_fill()

    def _export_alerts(self):
        """Write the alerts the filter matches, in the table's order. With none,
        say so: it used to write no file and report success."""
        matched, _total = self._alert_view()
        if not matched:
            messagebox.showinfo("Export", "No alerts match the filter: nothing to export."
                                if self._alerts_filtered() else "There are no alerts to export.")
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension='.json',
            filetypes=[('JSON', '*.json'), ('CSV', '*.csv')],
            title='Export Alerts'
        )
        if not filepath:
            return
        fmt = 'csv' if filepath.lower().endswith('.csv') else 'json'
        try:
            count = self.app.alert_manager.export_alerts(filepath, format=fmt, alerts=matched)
        except OSError as e:
            messagebox.showerror("Export", f"Could not write {filepath}: {e}")
            return
        messagebox.showinfo("Export", f"{count:,} alert{'' if count == 1 else 's'} "
                                      f"exported to {filepath}")

    # ──────────────────────────────────────────────────────────────────────────
    # Update Loop
    # ──────────────────────────────────────────────────────────────────────────

    def _schedule_update(self):
        """Periodic GUI update."""
        self._sync_monitoring()
        self._sync_update_notice()
        self._update_dashboard()
        self._health_refresh()
        refresh = self.app.config.get('gui', 'refresh_rate_ms', default=1000)
        self.root.after(refresh, self._schedule_update)

    def _update_dashboard(self, tab_opened=False):
        """
        Refresh what is on screen: the status bar, and the tab showing. Every
        tab used to be redrawn every second, on screen or not and with the
        window in the tray (the default on closing it), for days, on the
        thread the capture shares: the whole packet log, both charts, and every
        flow copied under the capture's lock and sorted. tab_opened: the tab
        was just opened, so draw it now and add no chart points.
        """
        if not self._monitoring or not self._window_shown():
            return

        try:
            data = self.app.get_dashboard_data()
            cap = data.get('capture', {})
            alerts = data.get('alerts', {})
            ml = data.get('ml', {})
            ml_result = data.get('ml_result', {})
            bw = cap.get('bytes_per_sec', 0)

            # The charts keep their history while another tab is showing.
            on_dashboard = self._tab_shown(self._tab_dashboard)
            if not tab_opened:
                self._chart_traffic.add_point(cap.get('packets_per_sec', 0), draw=on_dashboard)
                self._chart_bandwidth.add_point(bw / 1024, draw=on_dashboard)  # KB/s
            elif on_dashboard:
                self._chart_traffic._redraw()
                self._chart_bandwidth._redraw()

            if on_dashboard:
                self._m_packets.set_value(self._format_number(cap.get('packets_captured', 0)))
                self._m_bandwidth.set_value(self._format_bytes(bw) + "/s")
                self._m_flows.set_value(str(cap.get('flows_active', 0)))
                self._m_alerts.set_value(str(alerts.get('total', 0)),
                                         color=COLORS['red'] if alerts.get('total', 0) > 0
                                         else COLORS['yellow'])
                threat, colour_key = presentation.threat_level(
                    ml_result.get('anomaly_score', 0))
                self._m_threat.set_value(threat, color=COLORS[colour_key])
                self._draw_protocols(cap.get('protocols', {}))
                self._update_recent_alerts()

            if self._tab_shown(self._tab_packets):
                self._update_packet_log(force=tab_opened)
            if self._tab_shown(self._tab_flows):
                self._update_flows(force=tab_opened)
            if self._tab_shown(self._tab_ml):
                self._update_ml_tab(ml, ml_result, data.get('score_history', []))

            # Status bar
            uptime = time.time() - cap.get('start_time', time.time())
            uptime_str = presentation.format_duration(uptime)
            dev_count = data.get('device_learner', {}).get('total_devices', 0)
            inc_count = data.get('correlator', {}).get('active_incidents', 0)
            pcap_buf = data.get('pcap_writer', {}).get('buffer_packets', 0)
            self._statusbar_right.config(
                text=f"Uptime: {uptime_str}  |  "
                     f"PPS: {cap.get('packets_per_sec', 0):.0f}  |  "
                     f"Flows: {cap.get('flows_active', 0)}  |  "
                     f"Devices: {dev_count}  |  "
                     f"Incidents: {inc_count}  |  "
                     f"PCAP buf: {pcap_buf}"
            )

        except Exception as e:
            logger.debug("Dashboard update error: %s", e)

    def _draw_protocols(self, protocols):
        """Draw protocol distribution as horizontal bars."""
        canvas = self._proto_canvas
        canvas.delete('all')
        if not protocols:
            return

        w = canvas.winfo_width() or 300
        h = canvas.winfo_height() or 150

        breakdown = presentation.protocol_breakdown(protocols, limit=8)
        if not breakdown:
            return

        colors = [COLORS['accent'], COLORS['purple'], COLORS['cyan'],
                  COLORS['green'], COLORS['yellow'], COLORS['orange'],
                  COLORS['red'], COLORS['text_dim']]

        bar_h = max(14, (h - 20) // max(len(breakdown), 1))
        y = 10

        for i, (proto, _count, pct) in enumerate(breakdown):
            bar_w = max(4, (w - 120) * pct)
            color = colors[i % len(colors)]

            canvas.create_rectangle(80, y, 80 + bar_w, y + bar_h - 2,
                                   fill=color, outline='')
            canvas.create_text(75, y + bar_h//2, text=proto,
                              fill=COLORS['text'], font=('Consolas', 8),
                              anchor='e')
            canvas.create_text(85 + bar_w, y + bar_h//2,
                              text=f"{pct:.1%}", fill=COLORS['text_dim'],
                              font=('Consolas', 8), anchor='w')
            y += bar_h

    def _update_recent_alerts(self):
        """Update the mini alerts on the dashboard — only when new alerts arrive."""
        alerts = self.app.alert_manager.get_alerts(limit=5)

        # Only rebuild if the latest alert changed (prevents flashing)
        latest_id = alerts[0].id if alerts else None
        if hasattr(self, '_last_alert_id') and self._last_alert_id == latest_id:
            return
        self._last_alert_id = latest_id

        self._recent_alerts.show(alert.to_dict() for alert in alerts[:5])

    def _update_packet_log(self, force=False):
        """
        Add the packets captured since the last update to the packet log, and
        drop the oldest past gui.max_log_lines. It used to delete and re-insert
        every line, so the log could not be scrolled or selected from.
        """
        now = time.time()
        if not force and now - getattr(self, '_last_pkt_update', 0) < 0.5:
            return
        self._last_pkt_update = now

        try:
            packets = list(self.app._packet_window)
        except RuntimeError:            # the capture added one as it was copied
            return
        new = presentation.packets_since(packets, getattr(self, '_packet_log_last', None),
                                         self._max_log_lines)
        if not new:
            return
        self._packet_log_last = new[-1]
        text = self._packet_text
        following = text.yview()[1] >= 0.999       # at the bottom: keep up with it
        for p in new:
            try:
                line, tag = presentation.packet_log_line(p)
            except Exception:
                continue
            text.insert('end', line + '\n', tag)
        lines = int(text.index('end-1c').split('.')[0]) - 1
        excess = lines - self._max_log_lines
        if excess > 0:
            top = int(text.index('@0,0').split('.')[0])
            text.delete('1.0', f'{excess + 1}.0')
            if not following:
                # What was being read stays where it was.
                text.yview(f'{max(1, top - excess)}.0')
        if following:
            text.see('end')

    def _update_flows(self, force=False):
        """The 100 busiest flows, every two seconds, updated in place so the
        selection and the scroll position hold."""
        now = time.time()
        if not force and now - getattr(self, '_last_flow_update', 0) < 2:
            return
        self._last_flow_update = now

        try:
            flows = self.app.capture_engine.get_flows_snapshot()
            rows = [(presentation.flow_key_id(f), presentation.flow_row(f))
                    for f in presentation.top_flows(flows.values(), 100)]
            sync_tree(self._flows_tree, rows)
        except Exception as e:
            logger.debug("Flows update error: %s", e)

    def _update_ml_tab(self, ml_status, ml_result, score_history=()):
        """Update ML engine tab."""
        for key, label in self._ml_status_labels.items():
            val = ml_status.get(key, '—')
            if isinstance(val, bool):
                label.config(text="Yes" if val else "No",
                           fg=COLORS['green'] if val else COLORS['red'])
            else:
                label.config(text=str(val))

        # Feature history storage stats
        hist_vals = {
            'history_size_mb': f"{ml_status.get('history_size_mb', 0)} MB",
            'history_rows': str(ml_status.get('history_rows', 0)),
            'history_oldest': ml_status.get('history_oldest', '—'),
            'history_newest': ml_status.get('history_newest', '—'),
        }
        for key, label in self._history_status_labels.items():
            label.config(text=hist_vals.get(key, '—'))

        # Score
        score = ml_result.get('anomaly_score', 0)
        if score > 0.5:
            color = COLORS['red']
        elif score > 0.2:
            color = COLORS['yellow']
        else:
            color = COLORS['green']
        self._ml_score_label.config(text=f"Anomaly Score: {score:.4f}", fg=color)

        # Reasons
        self._ml_reasons_text.delete('1.0', 'end')
        reasons = ml_result.get('reasons', [])
        if reasons:
            for r in reasons:
                self._ml_reasons_text.insert('end', f"⚠ {r}\n")
        else:
            self._ml_reasons_text.insert('end', "✓ No anomalies detected")

        # Features
        self._ml_features_text.delete('1.0', 'end')
        features = ml_result.get('features', {})
        if features:
            for name, val in features.items():
                self._ml_features_text.insert('end', f"{name:<25} {val:.4f}\n")

        # Draw score history chart
        self._draw_score_history(score_history)

    def _draw_score_history(self, score_history):
        """Draw the anomaly score timeline chart. The scores come with the
        refresh's dashboard data: this fetched all of it a second time."""
        canvas = self._score_history_canvas
        canvas.delete('all')
        score_history = list(score_history or [])

        if len(score_history) < 2:
            canvas.create_text(
                canvas.winfo_width() // 2 or 300, 70,
                text="Collecting data...", fill=COLORS['text_dim'],
                font=('Segoe UI', 10)
            )
            return

        w = canvas.winfo_width() or 700
        h = 140
        pad = 20

        scores = [s['anomaly_score'] for s in score_history]
        max_score = max(max(scores), 0.3)  # At least 0.3 for scale
        threshold = self.app.ml_engine.threshold

        # Background grid
        for i in range(5):
            y = pad + (h - 2 * pad) * i / 4
            val = max_score * (1 - i / 4)
            canvas.create_line(pad, y, w - pad, y, fill=COLORS['border'], dash=(2, 4))
            canvas.create_text(pad - 4, y, text=f"{val:.2f}",
                              fill=COLORS['text_dim'], font=('Consolas', 7), anchor='e')

        # Threshold line
        thresh_y = pad + (h - 2 * pad) * (1 - threshold / max_score)
        canvas.create_line(pad, thresh_y, w - pad, thresh_y,
                          fill=COLORS['red_dim'], dash=(6, 3), width=1)
        canvas.create_text(w - pad + 4, thresh_y, text="threshold",
                          fill=COLORS['red_dim'], font=('Consolas', 7), anchor='w')

        # Plot points
        n = len(scores)
        points = []
        for i, s in enumerate(scores):
            x = pad + (w - 2 * pad) * i / max(n - 1, 1)
            y = pad + (h - 2 * pad) * (1 - s / max_score)
            y = max(pad, min(h - pad, y))
            points.append((x, y))

        # Filled area under curve
        fill_pts = [(points[0][0], h - pad)]
        fill_pts.extend(points)
        fill_pts.append((points[-1][0], h - pad))
        flat_fill = [c for p in fill_pts for c in p]
        canvas.create_polygon(flat_fill, fill='#1a2a3a', outline='')

        # Line
        flat_line = [c for p in points for c in p]
        canvas.create_line(flat_line, fill=COLORS['accent'], width=2, smooth=True)

        # Highlight anomalous points in red
        for i, s in enumerate(score_history):
            if s.get('is_anomalous'):
                x, y = points[i]
                canvas.create_oval(x - 3, y - 3, x + 3, y + 3,
                                  fill=COLORS['red'], outline='')

        # Current value label
        canvas.create_text(
            w - pad, pad + 4,
            text=f"Current: {scores[-1]:.4f}",
            fill=COLORS['accent'], font=('Consolas', 8, 'bold'), anchor='ne'
        )

        # Time labels
        if score_history:
            from datetime import datetime
            first_ts = score_history[0]['timestamp']
            last_ts = score_history[-1]['timestamp']
            t0 = datetime.fromtimestamp(first_ts).strftime('%H:%M')
            t1 = datetime.fromtimestamp(last_ts).strftime('%H:%M')
            canvas.create_text(pad, h - 4, text=t0,
                              fill=COLORS['text_dim'], font=('Consolas', 7), anchor='sw')
            canvas.create_text(w - pad, h - 4, text=t1,
                              fill=COLORS['text_dim'], font=('Consolas', 7), anchor='se')

    # ──────────────────────────────────────────────────────────────────────────
    # Tab: Discovered Devices (passive device inventory)
    # ──────────────────────────────────────────────────────────────────────────

    def _build_devices_tab(self, parent):
        """Build the passively-learned device inventory tab."""
        top = tk.Frame(parent, bg=COLORS['bg_dark'])
        top.pack(fill='x', padx=8, pady=(8, 4))

        tk.Label(top, text="Discovered Devices",
                font=('Segoe UI', 12, 'bold'), fg=COLORS['accent'],
                bg=COLORS['bg_dark']).pack(side='left')

        self._devices_summary = tk.Label(
            top, text="0 devices", font=('Segoe UI', 9),
            fg=COLORS['text_dim'], bg=COLORS['bg_dark'])
        self._devices_summary.pack(side='left', padx=16)

        tk.Label(top, text="Search:", font=('Segoe UI', 9), fg=COLORS['text_dim'],
                 bg=COLORS['bg_dark']).pack(side='left')
        self._devices_search = tk.StringVar()
        tk.Entry(top, textvariable=self._devices_search, font=('Segoe UI', 9),
                 bg=COLORS['bg_input'], fg=COLORS['text'], insertbackground=COLORS['text'],
                 relief='flat', width=24).pack(side='left', padx=(4, 12), ipady=2)
        self._devices_search_pending = None
        self._devices_search.trace_add('write', lambda *a: self._devices_search_changed())

        self._devices_show_all = tk.BooleanVar(value=False)
        tk.Checkbutton(top, text="Show all",
                       variable=self._devices_show_all, font=('Segoe UI', 9),
                       fg=COLORS['text'], bg=COLORS['bg_dark'],
                       activebackground=COLORS['bg_dark'], activeforeground=COLORS['text'],
                       selectcolor=COLORS['bg_input'],
                       command=lambda: self._devices_refresh(once=True)).pack(side='left')

        self._devices_listed = tk.Label(top, text='', font=('Segoe UI', 9),
                                        fg=COLORS['text_dim'], bg=COLORS['bg_dark'])
        self._devices_listed.pack(side='left', padx=12)

        btn_frame = tk.Frame(top, bg=COLORS['bg_dark'])
        btn_frame.pack(side='right')
        tk.Button(btn_frame, text="Refresh", command=lambda: self._devices_refresh(once=True),
                 bg=COLORS['bg_input'], fg=COLORS['text'],
                 font=('Segoe UI', 9), relief='flat').pack(side='left', padx=4)

        # Baseline whitelist status bar, under the table
        self._baseline_status = tk.Label(
            parent, text="Baseline: learning...",
            font=('Consolas', 8), fg=COLORS['yellow'], bg=COLORS['bg_dark'], anchor='w')
        self._baseline_status.pack(side='bottom', fill='x', padx=8, pady=(0, 4))

        # Name: the UniFi console's when it has one, else the device's own;
        # Own name: what the device calls itself, and how that was learned.
        table = tk.Frame(parent, bg=COLORS['bg_dark'])
        table.pack(fill='both', expand=True, padx=8, pady=4)
        self._devices_labels = {
            'ip': 'IP Address', 'mac': 'MAC', 'name': 'Name', 'own_name': 'Own name',
            'type': 'Type', 'confidence': 'Confidence', 'packets': 'Packets',
            'last_seen': 'Last Seen', 'services': 'Services'}
        widths = {'ip': 120, 'mac': 130, 'name': 150, 'own_name': 150, 'type': 100,
                  'confidence': 80, 'packets': 75, 'last_seen': 80, 'services': 160}
        self._devices_tree = ttk.Treeview(table, columns=presentation.DEVICE_COLUMNS,
                                          show='headings', height=20, selectmode='browse')
        for col in presentation.DEVICE_COLUMNS:
            self._devices_tree.heading(col, text=self._devices_labels[col],
                                       command=lambda c=col: self._devices_sort_by(c))
            self._devices_tree.column(col, width=px(widths[col]), minwidth=px(60))
        bar = ttk.Scrollbar(table, orient='vertical', command=self._devices_tree.yview)
        self._devices_tree.configure(yscrollcommand=bar.set)
        self._devices_tree.pack(side='left', fill='both', expand=True)
        bar.pack(side='right', fill='y')
        self._devices_sort = ('last_seen', True)
        self._devices_mark_sort()

        # Auto-refresh
        self.root.after(3000, self._devices_refresh)

    def _devices_mark_sort(self):
        column, descending = self._devices_sort
        for col, label in self._devices_labels.items():
            arrow = (' ▼' if descending else ' ▲') if col == column else ''
            self._devices_tree.heading(col, text=label + arrow)

    def _devices_sort_by(self, column):
        """A column heading was clicked: sort by it, or the other way round."""
        key, descending = self._devices_sort
        self._devices_sort = ((column, not descending) if key == column else
                              (column, column in ('last_seen', 'packets', 'confidence')))
        self._devices_mark_sort()
        self._devices_refresh(once=True)

    def _devices_search_changed(self):
        """A moment after typing stops, list again."""
        if self._devices_search_pending is not None:
            self.root.after_cancel(self._devices_search_pending)
        self._devices_search_pending = self.root.after(
            300, lambda: (setattr(self, '_devices_search_pending', None),
                          self._devices_refresh(once=True)))

    def _device_console_name(self):
        """The UniFi console's name for a device, when it is configured."""
        unifi = getattr(self.app, 'unifi', None)
        if unifi is None or not getattr(unifi, 'count', 0):
            return None
        return lambda ip, mac: unifi.name_for(ip=ip, mac=mac)

    def _devices_refresh(self, once=False):
        """Refresh the device inventory display, while its tab is on screen."""
        if not (once or self._tab_shown(self._tab_devices)):
            self.root.after(5000, self._devices_refresh)
            return
        try:
            data = self.app.device_learner.get_summary(limit=None)
            bl = self.app.baseline_whitelist.get_stats()

            self._devices_summary.config(
                text=f"{data['total_devices']} devices ({data['active_last_hour']} active)")

            # Update baseline status
            if bl['is_learning']:
                self._baseline_status.config(
                    text=f"Baseline learning: {bl['learning_elapsed_min']}min / "
                         f"{bl['learning_hours'] * 60}min — "
                         f"{bl['learned_domains']} domains, {bl['learned_ips']} IPs learned",
                    fg=COLORS['yellow'])
            else:
                self._baseline_status.config(
                    text=f"Baseline complete: {bl['learned_domains']} domains, "
                         f"{bl['learned_ips']} IPs, {bl['learned_beacons']} beacon patterns",
                    fg=COLORS['green'])

            # In place, so the selection and the scroll position hold: it was
            # rebuilt every five seconds, and only the 100 seen last were in it
            # while the header counted them all.
            devices = data.get('devices', [])
            rows, matched = presentation.device_rows(
                devices, names=self._device_console_name(),
                search=self._devices_search.get(), sort=self._devices_sort,
                limit=None if self._devices_show_all.get() else presentation.DEVICES_SHOWN)
            sync_tree(self._devices_tree, rows)
            self._devices_listed.config(
                text=presentation.devices_count_note(len(rows), matched, len(devices)))
        except Exception as e:
            logger.debug("Devices refresh error: %s", e)

        # Always rescheduled: gated on monitoring, the loop ran once at startup,
        # before anyone pressed Start, and never again.
        if not once:
            self.root.after(5000, self._devices_refresh)

    # ──────────────────────────────────────────────────────────────────────────
    # Tab: Exposures (src/exposures.py)
    # ──────────────────────────────────────────────────────────────────────────

    _EXPOSURE_SHOWN = {'Open': ('open',), 'Accepted': ('accepted',), 'Fixed': ('fixed',),
                       'All': ('open', 'accepted', 'fixed')}

    def _build_exposures_tab(self, parent):
        """Standing conditions, one row per device and issue, alerted on once."""
        top = tk.Frame(parent, bg=COLORS['bg_dark'])
        top.pack(fill='x', padx=8, pady=(8, 4))
        tk.Label(top, text="Exposures", font=('Segoe UI', 12, 'bold'),
                 fg=COLORS['accent'], bg=COLORS['bg_dark']).pack(side='left')
        self._exposures_summary = tk.Label(top, text="", font=('Segoe UI', 9),
                                           fg=COLORS['text_dim'], bg=COLORS['bg_dark'])
        self._exposures_summary.pack(side='left', padx=16)

        buttons = tk.Frame(top, bg=COLORS['bg_dark'])
        buttons.pack(side='right')
        self._exposures_show = tk.StringVar(value='Open')
        ttk.Combobox(buttons, textvariable=self._exposures_show, state='readonly', width=9,
                     values=list(self._EXPOSURE_SHOWN)).pack(side='left', padx=4)
        self._exposures_show.trace_add('write', lambda *_: self._exposures_refresh(once=True))
        for text, state in (('Mark fixed', 'fixed'), ('Accept', 'accepted'), ('Reopen', 'open')):
            tk.Button(buttons, text=text, command=lambda s=state: self._exposure_set(s),
                      bg=COLORS['bg_input'], fg=COLORS['text'], font=('Segoe UI', 9),
                      relief='flat').pack(side='left', padx=4)
        # For a plaintext login: the vault entry behind it, to see what was found.
        self._exposure_vault_btn = tk.Button(
            buttons, text='Open in vault', command=self._exposure_open_in_vault,
            bg=COLORS['bg_input'], fg=COLORS['text'], font=('Segoe UI', 9), relief='flat',
            state='disabled')
        self._exposure_vault_btn.pack(side='left', padx=4)

        tk.Label(parent,
                 text="What is set up unsafely: plaintext logins, unencrypted services, software "
                      "with known exploited flaws. Each is alerted once, and again only if it "
                      "gets worse or comes back after you mark it fixed. Accept one you have "
                      "decided to live with.",
                 font=('Segoe UI', 8), fg=COLORS['text_dim'], bg=COLORS['bg_dark'],
                 anchor='w', justify='left', wraplength=px(1100)).pack(fill='x', padx=12, pady=(0, 4))

        cols = ('severity', 'title', 'device', 'count', 'last_seen', 'state')
        self._exposures_tree = ttk.Treeview(parent, columns=cols, show='headings', height=16)
        for col, width, label in (('severity', 80, 'Severity'), ('title', 380, 'Exposure'),
                                  ('device', 220, 'Device'), ('count', 70, 'Seen'),
                                  ('last_seen', 130, 'Last seen'), ('state', 80, 'State')):
            self._exposures_tree.heading(col, text=label)
            self._exposures_tree.column(col, width=px(width), minwidth=px(50))
        for sev, colour in SEVERITY_COLORS.items():
            self._exposures_tree.tag_configure(sev, foreground=colour)
        self._exposures_tree.pack(fill='both', expand=True, padx=8, pady=4)
        self._exposures_tree.bind('<<TreeviewSelect>>', lambda e: self._exposure_details())

        self._exposures_detail = tk.Label(parent, text="", font=('Segoe UI', 9),
                                          fg=COLORS['text'], bg=COLORS['bg_dark'], anchor='w',
                                          justify='left', wraplength=px(1100))
        self._exposures_detail.pack(fill='x', padx=12, pady=(0, 8))
        self._exposures_by_id = {}
        self.root.after(3000, self._exposures_refresh)

    def _exposures_refresh(self, once=False):
        if not (once or self._tab_shown(self._tab_exposures)):
            self.root.after(5000, self._exposures_refresh)
            return
        try:
            registry = self.app.exposures
            counts = registry.counts()
            sev = counts['open_by_severity']
            self._exposures_summary.config(
                text=f"{counts['open']} open ({sev.get('HIGH', 0)} high, "
                     f"{sev.get('MEDIUM', 0)} medium) · {counts['accepted']} accepted · "
                     f"{counts['fixed']} fixed · {counts['repeats_folded']} repeats folded in")
            shown = self._EXPOSURE_SHOWN.get(self._exposures_show.get(), ('open',))
            entries = [e for e in registry.entries() if e['state'] in shown]
            self._exposures_by_id = {e['id']: e for e in entries}
            tree = self._exposures_tree
            selected = set(tree.selection())
            tree.delete(*tree.get_children())
            for e in entries:
                device = e['device'] + (f" ({e['device_name']})" if e.get('device_name') else '')
                if e.get('port'):
                    device += f":{e['port']}"
                tree.insert('', 'end', iid=e['id'], tags=(e['severity'],), values=(
                    e['severity'], e['title'], device, e['count'],
                    time.strftime('%Y-%m-%d %H:%M', time.localtime(e['last_seen'])), e['state']))
            keep = [i for i in selected if tree.exists(i)]
            if keep:
                tree.selection_set(keep)
            self._exposure_details()
        except Exception as e:
            logger.debug("Exposures refresh error: %s", e)
        if not once:
            self.root.after(5000, self._exposures_refresh)   # see _devices_refresh

    def _exposure_details(self):
        selected = self._exposures_tree.selection()
        entry = self._exposures_by_id.get(selected[0]) if selected else None
        self._exposure_vault_btn.config(
            state='normal' if entry is not None and entry.get('kind') == 'credential'
            else 'disabled')
        if entry is None:
            self._exposures_detail.config(text="Select an exposure to see what to do about it.")
            return
        clients = ', '.join(entry.get('clients') or []) or '—'
        self._exposures_detail.config(text=(
            f"{entry['description']}\n\nWhat to do: {entry.get('recommendation') or '—'}\n"
            f"Seen from: {clients} · first seen {entry.get('time_first', '')}"))

    def _exposure_open_in_vault(self):
        """The vault entry behind a plaintext-login exposure. Its key is
        ('credential', protocol, kind, server, port) (exposures.exposure_key)."""
        selected = self._exposures_tree.selection()
        entry = self._exposures_by_id.get(selected[0]) if selected else None
        if entry is None or entry.get('kind') != 'credential':
            return
        key = list(entry.get('key') or []) + [''] * 5
        clients = entry.get('clients') or ['']
        self.show_in_vault(key[1], entry.get('device', ''), entry.get('port', 0),
                           client=clients[-1], credential_type=key[2])

    def _open_alert_in_vault(self, alert_dict):
        """AlertActions.open_vault: a credential alert's vault entry."""
        ev = alert_dict.get('evidence') or {}
        self.show_in_vault(ev.get('protocol', ''), alert_dict.get('dst_ip', ''),
                           alert_dict.get('dst_port', 0), client=alert_dict.get('src_ip', ''),
                           credential_type=ev.get('credential_type', ''))
        self.root.lift()

    def _exposure_set(self, state):
        selected = self._exposures_tree.selection()
        if not selected:
            return
        if state == 'accepted' and not messagebox.askyesno(
                "Accept exposure",
                "Accept this and never be alerted about it again unless it gets worse?"):
            return
        for ident in selected:
            try:
                self.app.exposures.set_state(ident, state)
            except (KeyError, ValueError) as e:
                logger.debug("Exposure %s: %s", ident, e)
        self._exposures_refresh(once=True)

    # ──────────────────────────────────────────────────────────────────────────
    # Tab: Incidents (correlated alerts)
    # ──────────────────────────────────────────────────────────────────────────

    def _build_incidents_tab(self, parent):
        """Build the incident correlation tab."""
        top = tk.Frame(parent, bg=COLORS['bg_dark'])
        top.pack(fill='x', padx=8, pady=(8, 4))

        tk.Label(top, text="Security Incidents",
                font=('Segoe UI', 12, 'bold'), fg=COLORS['accent'],
                bg=COLORS['bg_dark']).pack(side='left')

        self._incidents_summary = tk.Label(
            top, text="0 incidents", font=('Segoe UI', 9),
            fg=COLORS['text_dim'], bg=COLORS['bg_dark'])
        self._incidents_summary.pack(side='left', padx=16)

        tk.Button(top, text="Refresh", command=self._incidents_refresh,
                 bg=COLORS['bg_input'], fg=COLORS['text'],
                 font=('Segoe UI', 9), relief='flat').pack(side='right', padx=4)

        # Info label
        tk.Label(parent,
                text="Related alerts are automatically grouped into incidents. "
                     "Escalation chains (e.g. Recon → Attack) are highlighted.",
                font=('Segoe UI', 8), fg=COLORS['text_dim'],
                bg=COLORS['bg_dark'], anchor='w').pack(fill='x', padx=12, pady=(0, 4))

        # Incidents list
        self._incidents_frame = tk.Frame(parent, bg=COLORS['bg_dark'])
        self._incidents_frame.pack(fill='both', expand=True, padx=8, pady=4)

        # Scrollable frame
        self._incidents_canvas = tk.Canvas(self._incidents_frame, bg=COLORS['bg_dark'],
                          highlightthickness=0)
        scrollbar = ttk.Scrollbar(self._incidents_frame, orient='vertical',
                                  command=self._incidents_canvas.yview)
        self._incidents_scroll = tk.Frame(self._incidents_canvas, bg=COLORS['bg_dark'])
        self._incidents_scroll.bind('<Configure>',
            lambda e: self._incidents_canvas.configure(scrollregion=self._incidents_canvas.bbox('all')))
        self._incidents_canvas_window = self._incidents_canvas.create_window(
            (0, 0), window=self._incidents_scroll, anchor='nw')
        self._incidents_canvas.configure(yscrollcommand=scrollbar.set)

        # Bind canvas resize to stretch inner frame width
        def _on_inc_canvas_resize(event):
            self._incidents_canvas.itemconfig(self._incidents_canvas_window, width=event.width)
        self._incidents_canvas.bind('<Configure>', _on_inc_canvas_resize)

        self._incidents_canvas.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        wheel_scrollable(self._incidents_canvas)

        self.root.after(3000, self._incidents_refresh)

    def _incidents_refresh(self, once=False):
        """Refresh the incidents display, while its tab is on screen."""
        if not (once or self._tab_shown(self._tab_incidents)):
            self.root.after(5000, self._incidents_refresh)
            return
        try:
            stats = self.app.alert_correlator.get_stats()
            incidents = self.app.alert_correlator.get_incidents(limit=30)

            self._incidents_summary.config(
                text=f"{stats['total_incidents']} total, "
                     f"{stats['active_incidents']} active, "
                     f"{stats['escalation_incidents']} escalations")

            # Clear existing
            for child in self._incidents_scroll.winfo_children():
                child.destroy()

            if not incidents:
                tk.Label(self._incidents_scroll,
                        text="No incidents yet. Alerts will be grouped as they arrive.",
                        font=('Segoe UI', 10), fg=COLORS['text_dim'],
                        bg=COLORS['bg_dark']).pack(pady=20)
            else:
                for inc in incidents:
                    inc_data = inc.to_dict()
                    sev_color = SEVERITY_COLORS.get(inc_data['severity'], COLORS['text'])
                    esc_marker = " ⚡ ESCALATION" if inc_data.get('is_escalation') else ""

                    frame = tk.Frame(self._incidents_scroll, bg=COLORS['bg_card'],
                                    highlightbackground=sev_color,
                                    highlightthickness=2, padx=10, pady=6)
                    frame.pack(fill='x', pady=3, padx=4)

                    header = tk.Frame(frame, bg=COLORS['bg_card'])
                    header.pack(fill='x')

                    tk.Label(header, text=f"[{inc_data['severity']}]",
                            font=('Consolas', 9, 'bold'), fg=sev_color,
                            bg=COLORS['bg_card']).pack(side='left')
                    tk.Label(header, text=f"  {inc_data['title']}{esc_marker}",
                            font=('Segoe UI', 10, 'bold'), fg=COLORS['text'],
                            bg=COLORS['bg_card']).pack(side='left')
                    tk.Label(header, text=f"{inc_data['alert_count']} alerts",
                            font=('Segoe UI', 9), fg=COLORS['text_dim'],
                            bg=COLORS['bg_card']).pack(side='right')
                    tk.Label(header, text=inc_data.get('created_str', ''),
                            font=('Consolas', 8), fg=COLORS['text_dim'],
                            bg=COLORS['bg_card']).pack(side='right', padx=8)

                    tk.Label(frame, text=inc_data.get('narrative', ''),
                            font=('Segoe UI', 9), fg=COLORS['text_dim'],
                            bg=COLORS['bg_card'], anchor='w', wraplength=px(900),
                            justify='left').pack(fill='x', pady=(2, 0))

        except Exception as e:
            logger.debug("Incidents refresh error: %s", e)

        if not once:
            self.root.after(5000, self._incidents_refresh)   # see _devices_refresh

    # ──────────────────────────────────────────────────────────────────────────
    # Tab: PCAP Capture (live capture export)
    # ──────────────────────────────────────────────────────────────────────────

    def _build_capture_tab(self, parent):
        """Build the PCAP capture and export tab."""
        top = tk.Frame(parent, bg=COLORS['bg_dark'])
        top.pack(fill='x', padx=8, pady=(8, 4))

        tk.Label(top, text="Packet Capture & Export",
                font=('Segoe UI', 12, 'bold'), fg=COLORS['accent'],
                bg=COLORS['bg_dark']).pack(side='left')

        # Controls
        ctrl = Card(parent, title="Capture Controls")
        ctrl.pack(fill='x', padx=8, pady=4)

        btn_row = tk.Frame(ctrl, bg=COLORS['bg_card'])
        btn_row.pack(fill='x', pady=4)

        self._capture_export_btn = tk.Button(
            btn_row, text="Export Last 5 Min", command=self._pcap_export_buffer,
            bg=COLORS['accent'], fg='white', font=('Segoe UI', 10, 'bold'),
            relief='flat', padx=16, pady=4)
        self._capture_export_btn.pack(side='left', padx=4)

        self._capture_record_btn = tk.Button(
            btn_row, text="Start Recording", command=self._pcap_toggle_recording,
            bg=COLORS['green_dim'], fg='white', font=('Segoe UI', 10, 'bold'),
            relief='flat', padx=16, pady=4)
        self._capture_record_btn.pack(side='left', padx=4)

        self._capture_status = tk.Label(
            ctrl, text="Ring buffer: collecting packets...",
            font=('Consolas', 9), fg=COLORS['text_dim'], bg=COLORS['bg_card'])
        self._capture_status.pack(fill='x', pady=4)

        # Saved captures list
        saved = Card(parent, title="Saved Captures")
        saved.pack(fill='both', expand=True, padx=8, pady=4)

        cols = ('filename', 'size', 'modified')
        self._captures_tree = ttk.Treeview(saved, columns=cols, show='headings', height=12)
        for col, width, label in [
            ('filename', 350, 'Filename'), ('size', 100, 'Size (MB)'),
            ('modified', 180, 'Modified'),
        ]:
            self._captures_tree.heading(col, text=label)
            self._captures_tree.column(col, width=px(width))
        self._captures_tree.pack(fill='both', expand=True)

        self.root.after(3000, self._capture_refresh)

    def _pcap_export_buffer(self):
        """Export the ring buffer to a PCAP file."""
        try:
            path = self.app.pcap_writer.export_buffer(last_minutes=5)
            if path:
                messagebox.showinfo("Export Complete",
                    f"Saved capture to:\n{path}")
                self._capture_refresh()
            else:
                messagebox.showwarning("No Data", "No packets in buffer to export.")
        except Exception as e:
            messagebox.showerror("Error", f"Export failed: {e}")

    def _pcap_toggle_recording(self):
        """Toggle continuous PCAP recording."""
        try:
            if self.app.pcap_writer.is_recording:
                stats = self.app.pcap_writer.stop_recording()
                self._capture_record_btn.config(text="Start Recording",
                                                bg=COLORS['green_dim'])
                if stats:
                    messagebox.showinfo("Recording Stopped",
                        f"Saved {stats['packets']} packets in {stats['duration_sec']}s\n"
                        f"File: {stats['filepath']}")
                self._capture_refresh()
            else:
                path = self.app.pcap_writer.start_recording()
                if path:
                    self._capture_record_btn.config(text="Stop Recording",
                                                    bg=COLORS['red_dim'])
        except Exception as e:
            messagebox.showerror("Error", f"Recording error: {e}")

    def _capture_refresh(self, once=False):
        """Refresh capture status and file list, while its tab is on screen."""
        if not (once or self._tab_shown(self._tab_capture)):
            self.root.after(5000, self._capture_refresh)
            return
        try:
            stats = self.app.pcap_writer.get_buffer_stats()
            status = f"Ring buffer: {stats['buffer_packets']} packets ({stats['buffer_span_sec']}s)"
            if stats['is_recording']:
                status += f"  |  RECORDING: {stats['recording_packets']} packets"
            self._capture_status.config(text=status)

            # Update file list
            self._captures_tree.delete(*self._captures_tree.get_children())
            for f in self.app.pcap_writer.get_capture_files()[:20]:
                self._captures_tree.insert('', 'end', values=(
                    f['filename'], f['size_mb'], f['modified']
                ))
        except Exception as e:
            logger.debug("Capture refresh error: %s", e)

        if not once:
            self.root.after(5000, self._capture_refresh)   # see _devices_refresh

    # ──────────────────────────────────────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────────────────────────────────────

    def _tab_shown(self, tab):
        """
        Is this tab the one on screen? The Devices, Exposures, Incidents and
        Capture tabs each rebuilt their whole page every five seconds, seen or
        not and monitoring or not. On a building network, with hundreds of
        controllers in the device list and on the Exposures page, the window
        stalled every few seconds even with monitoring stopped.
        """
        try:
            return self._window_shown() and self.notebook.select() == str(tab)
        except tk.TclError:
            return False

    def _window_shown(self):
        """Is the window on screen: not in the tray, not minimized?"""
        try:
            return self.root.state() not in ('withdrawn', 'iconic')
        except tk.TclError:
            return False

    def _on_tab_changed(self):
        """Draw the tab just opened now, not at its next five-second turn."""
        try:
            shown = self.notebook.select()
        except tk.TclError:
            return
        refresh = {
            str(self._tab_devices): self._devices_refresh,
            str(self._tab_exposures): self._exposures_refresh,
            str(self._tab_incidents): self._incidents_refresh,
            str(self._tab_capture): self._capture_refresh,
        }.get(shown)
        if refresh is not None:
            refresh(once=True)
        elif shown == str(self._tab_forensics):
            self._forensics_refresh()
        elif shown in (str(self._tab_dashboard), str(self._tab_packets),
                       str(self._tab_flows), str(self._tab_ml)):
            self._update_dashboard(tab_opened=True)
            if shown == str(self._tab_dashboard):
                self._health_refresh()

    _format_bytes = staticmethod(presentation.format_bytes)

    _format_number = staticmethod(presentation.format_number)

    def run(self):
        """Start the GUI main loop."""
        logger.info("GUI started.")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        # Windows shutting down, restarting or signing out: Tk passes its
        # WM_QUERYENDSESSION on under this name, to every top-level window,
        # shown or in the tray. The process is ended a few seconds later
        # whatever it is doing, so this only saves.
        self.root.protocol("WM_SAVE_YOURSELF", self._session_ending)
        self.root.mainloop()

    def _session_ending(self):
        """Save everything kept across a restart: Windows is about to end this
        process, and that is not a stop (see NetSentinelApp.save_state)."""
        logger.info("Windows is ending the session: saving.")
        try:
            self.app.save_state()
        except Exception as e:
            logger.error("Could not save at the end of the session: %s", e)

    def _on_close(self):
        """The window's close button: hide to the tray if there is one, else quit."""
        if self._tray is not None:
            self.root.withdraw()
            if not self._told_about_tray:
                self._told_about_tray = True
                self._tray.notify("NetSentinel is still running. Its tray icon opens "
                                  "it again, or quits.")
            return
        self._quit()

    # ─── Tray, restart and quit ──────────────────────────────────────────

    def _poll_tray(self):
        """Run the tray's menu actions here, on the Tk thread."""
        handlers = {'show': self._show_window, 'dashboard': self._open_dashboard,
                    'toggle': self._toggle_monitoring, 'restart': self._restart,
                    'quit': self._quit}
        while True:
            try:
                action = self._tray_actions.get_nowait()
            except queue.Empty:
                break
            handler = handlers.get(action)
            if handler is not None:
                handler()
            if action in ('restart', 'quit') and self._tray is None:
                return              # the window is gone
        self.root.after(150, self._poll_tray)

    def _show_window(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()
        # Nothing was drawn while it was in the tray.
        self._on_tab_changed()

    def _shutdown(self):
        # Unconditionally: monitoring may have been started from the browser, and
        # stopping saves alerts and learned data either way.
        if self._tray is not None:
            self._tray.stop()
            self._tray = None
        self.app.stop_monitoring()
        server = getattr(self.app, 'web_server', None)
        if server is not None:
            server.stop()           # free the port for the next copy

    def _quit(self):
        self._shutdown()
        self.root.destroy()

    def _poll_stop_request(self):
        """Quit, as the tray's Quit does, once asked to from outside."""
        from src import shutdown
        if shutdown.requested.is_set():
            self._quit()
            return
        self.root.after(1000, self._poll_stop_request)

    # ─── Updates (src/updater.py) ────────────────────────────────────────

    def _sync_update_notice(self):
        """Show the status bar's update button once a newer release is known."""
        updater = getattr(self.app, 'updater', None)
        info = updater.available if updater is not None else None
        version = info.version if info else None
        if version == self._update_shown:
            return
        self._update_shown = version
        if version:
            self._update_button.config(text=f"⬆  Update to {version}")
            self._update_button.pack(side='right', padx=4, pady=3)
        else:
            self._update_button.pack_forget()

    def _check_for_update_now(self):
        updater = getattr(self.app, 'updater', None)
        if updater is None:
            return

        def work():
            info = updater.check()
            self._ui.call(done, info)

        def done(info):
            self._sync_update_notice()
            if info:
                self._show_update()
            elif updater.last_error:
                messagebox.showwarning("Updates", f"Could not reach GitHub: {updater.last_error}")
            else:
                messagebox.showinfo("Updates", f"NetSentinel {__version__} is the latest version.")

        threading.Thread(target=work, name='update-check-now', daemon=True).start()

    def _show_update(self):
        """The release's notes, and Install for the exe."""
        import webbrowser
        updater = getattr(self.app, 'updater', None)
        info = updater.available if updater is not None else None
        if info is None:
            return
        win = tk.Toplevel(self.root)
        win.title(f"NetSentinel {info.version}")
        _place(win, 640, 520, self.root)
        win.configure(bg=COLORS['bg_dark'])
        tk.Label(win, text=f"NetSentinel {info.version} is available. This is {__version__}.",
                 font=('Segoe UI', 11, 'bold'), fg=COLORS['text'], bg=COLORS['bg_dark'],
                 anchor='w').pack(fill='x', padx=12, pady=(12, 6))
        notes = tk.Text(win, bg=COLORS['bg_input'], fg=COLORS['text'], font=('Segoe UI', 9),
                        relief='flat', wrap='word', height=18)
        notes.insert('1.0', info.notes or 'No release notes.')
        notes.config(state='disabled')
        notes.pack(fill='both', expand=True, padx=12)

        if not updater.can_install:
            why = "Running from source: update with git pull, or download the exe."
        elif not info.installable:
            why = "This release has no signature to check. Download it from the release page."
        else:
            why = ("Install downloads the exe, checks its signature and checksum, and "
                   "restarts into it. Monitoring resumes if it is running.")
        # The note and the buttons are packed ahead of the release notes, which
        # expand: after them, long notes left the buttons no room, and at 150%
        # Install never showed until the dialog was made larger.
        status = tk.Label(win, text=why, font=('Segoe UI', 9), fg=COLORS['text_dim'],
                          bg=COLORS['bg_dark'], anchor='w', justify='left', wraplength=px(600))
        status.pack(side='bottom', fill='x', padx=12, pady=6, before=notes)
        status.bind('<Configure>', lambda e: status.config(wraplength=max(px(200), e.width)))

        buttons = tk.Frame(win, bg=COLORS['bg_dark'])
        buttons.pack(side='bottom', fill='x', padx=12, pady=(0, 12), before=status)
        install = tk.Button(buttons, text="Install and restart", font=('Segoe UI', 9, 'bold'),
                            bg=COLORS['accent'], fg=COLORS['bg_dark'], relief='flat',
                            padx=12, cursor='hand2')
        if updater.can_install and info.installable:
            install.pack(side='left')
        tk.Button(buttons, text="Release page", font=('Segoe UI', 9), relief='flat', padx=12,
                  command=lambda: webbrowser.open(info.page_url)).pack(side='left', padx=8)
        tk.Button(buttons, text="Later", font=('Segoe UI', 9), relief='flat', padx=12,
                  command=win.destroy).pack(side='right')

        def show(text):
            try:
                status.config(text=text)
            except tk.TclError:
                pass                # the dialog was closed

        def say(text):
            self._ui.latest('update-status', show, text)

        def work():
            try:
                path = updater.download(info, progress=say)
                say('Starting the new version...')
                # Here, not on the window's thread: the hand-over waits until
                # the new copy holds its own file, a few seconds. A refusal is
                # an UpdateError, which used to go by unshown (only OSError
                # was caught).
                updater.hand_over(path, monitor=self.app.is_monitoring)
            except Exception as e:
                self._ui.call(failed, str(e) or e.__class__.__name__)
                return
            self._ui.call(finish)

        def failed(message):
            try:
                status.config(text=message, fg=COLORS['red'])
                install.config(state='normal')
            except tk.TclError:
                pass                # the dialog was closed

        def finish():
            self._statusbar_text.config(text=f"Updating to {info.version}...")
            self._shutdown()
            self.root.destroy()

        def start():
            install.config(state='disabled')
            size = f" ({info.exe_size / 1e6:.0f} MB)" if info.exe_size else ''
            status.config(text=f"Downloading NetSentinel {info.version}{size}...",
                          fg=COLORS['text_dim'])
            threading.Thread(target=work, name='update-download', daemon=True).start()

        install.config(command=start)

    def _restart(self):
        """Start a new copy with the same arguments, monitoring if this one was, and exit."""
        from src.restart import relaunch
        try:
            relaunch(monitor=self.app.is_monitoring)
        except OSError as e:
            messagebox.showerror("Restart", f"Could not start NetSentinel again: {e}")
            return
        self._statusbar_text.config(text="Restarting...")
        self._shutdown()
        self.root.destroy()

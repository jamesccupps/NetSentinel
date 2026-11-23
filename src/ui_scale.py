"""
Window sizes that follow the display's scaling.
===============================================
NetSentinel is per-monitor DPI aware (main.py), so Windows draws it at the
monitor's own resolution and enlarges nothing for it. Fonts are sized in points
and follow Tk's scaling, but the window and every dialog were sized in pixels
for a 100% display: at 150% the text grew by half and the windows did not, so
the tabs were cut short and the update dialog's buttons fell off its bottom.

Tk also took its scaling from the system DPI, which Windows fixes at sign-in. A
laptop signed in on its own 150% screen and then docked to a 100% monitor kept
150% text in a window sized for 100%. The DPI used here is that of the monitor
the window opens on.

Tk cannot follow a window to a monitor of another DPI once it is open: its
fonts are fixed when made. A restart there picks the new monitor up.
"""

import collections
import sys

BASE_DPI = 96

# work: the monitor's area without the taskbar, as (left, top, right, bottom).
Display = collections.namedtuple('Display', 'dpi work')

# What Windows 11 adds around a window's client area at 100%: the side and
# bottom borders, and the title bar.
FRAME_WIDTH = 16
FRAME_HEIGHT = 39


def scale_of(dpi):
    """How much larger than at 100% to draw. Never smaller than designed."""
    try:
        dpi = float(dpi)
    except (TypeError, ValueError):
        return 1.0
    return max(dpi, BASE_DPI) / BASE_DPI


def scaled(n, scale):
    return int(round(n * scale))


def fit(width, height, scale, work, center_on=None):
    """
    (w, h, x, y) for a window designed at width x height for 100%: scaled, no
    larger than the work area once its frame is added, and centred on
    center_on (a (left, top, right, bottom) box such as the parent window) or
    on the work area, but always wholly inside the work area. w and h are the
    client area, as Tk's geometry takes them; x and y place the frame.
    """
    left, top, right, bottom = work
    frame_w, frame_h = scaled(FRAME_WIDTH, scale), scaled(FRAME_HEIGHT, scale)
    w = max(1, min(scaled(width, scale), right - left - frame_w))
    h = max(1, min(scaled(height, scale), bottom - top - frame_h))
    box = center_on or work
    x = (box[0] + box[2] - (w + frame_w)) // 2
    y = (box[1] + box[3] - (h + frame_h)) // 2
    x = max(left, min(x, right - (w + frame_w)))
    y = max(top, min(y, bottom - (h + frame_h)))
    return w, h, x, y


def geometry(w, h, x, y):
    """Tk's geometry string. A monitor left of or above the main one has
    negative coordinates, which Tk takes as +-x."""
    return f'{w}x{h}+{x}+{y}'


def window_handle(window):
    """The Windows handle of a Tk toplevel's frame, or None."""
    try:
        return int(window.wm_frame(), 16)
    except Exception:
        return None


def display_for(hwnd=None):
    """
    The DPI and work area of the monitor a window is on, or, with no window,
    of the monitor under the pointer (where the owner just started it). None
    away from Windows, or if Windows will not say.
    """
    if sys.platform != 'win32':
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class MONITORINFO(ctypes.Structure):
            _fields_ = [('cbSize', wintypes.DWORD), ('rcMonitor', wintypes.RECT),
                        ('rcWork', wintypes.RECT), ('dwFlags', wintypes.DWORD)]

        # Private instances, so these argtypes touch no other caller's.
        user32 = ctypes.WinDLL('user32')
        shcore = ctypes.WinDLL('shcore')
        user32.MonitorFromWindow.argtypes = [wintypes.HWND, wintypes.DWORD]
        user32.MonitorFromWindow.restype = wintypes.HMONITOR
        user32.MonitorFromPoint.argtypes = [wintypes.POINT, wintypes.DWORD]
        user32.MonitorFromPoint.restype = wintypes.HMONITOR
        user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
        user32.GetMonitorInfoW.argtypes = [wintypes.HMONITOR, ctypes.POINTER(MONITORINFO)]
        shcore.GetDpiForMonitor.argtypes = [wintypes.HMONITOR, ctypes.c_int,
                                            ctypes.POINTER(wintypes.UINT),
                                            ctypes.POINTER(wintypes.UINT)]
        nearest = 2   # MONITOR_DEFAULTTONEAREST
        if hwnd:
            monitor = user32.MonitorFromWindow(hwnd, nearest)
        else:
            point = wintypes.POINT()
            if not user32.GetCursorPos(ctypes.byref(point)):
                return None
            monitor = user32.MonitorFromPoint(point, nearest)
        if not monitor:
            return None
        dpi_x, dpi_y = wintypes.UINT(), wintypes.UINT()
        if shcore.GetDpiForMonitor(monitor, 0, ctypes.byref(dpi_x), ctypes.byref(dpi_y)) != 0:
            return None   # 0 is MDT_EFFECTIVE_DPI, the one the owner's scale setting gives
        info = MONITORINFO()
        info.cbSize = ctypes.sizeof(MONITORINFO)
        if not user32.GetMonitorInfoW(monitor, ctypes.byref(info)):
            return None
        work = info.rcWork
        if dpi_x.value <= 0 or work.right <= work.left or work.bottom <= work.top:
            return None
        return Display(dpi=dpi_x.value, work=(work.left, work.top, work.right, work.bottom))
    except (OSError, AttributeError, ValueError):
        return None

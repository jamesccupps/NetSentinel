#!/usr/bin/env python3
"""
NetSentinel - Network Monitoring & Intrusion Detection System
=============================================================
A lightweight network security monitor for Windows.
Monitors all traffic, detects anomalies, and alerts on suspicious activity.
"""

import sys
import os
import ctypes
import logging
import re
from datetime import datetime

# Fix blurry rendering on high-DPI Windows displays
if sys.platform == 'win32':
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass

# Setup logging
LOG_DIR = os.path.join(os.path.expanduser("~"), ".netsentinel", "logs")
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        # Windows would otherwise use its ANSI code page, and a line holding a
        # character outside it (an international domain name, a file name) is
        # dropped by logging rather than written.
        logging.FileHandler(os.path.join(LOG_DIR, f"netsentinel_{datetime.now():%Y%m%d}.log"),
                            encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("NetSentinel")

APP_VERSION = "1.20.0"
APP_DIR = os.path.dirname(os.path.abspath(__file__))


# Log files are one a start day and were never removed: a PC that ran for a
# year kept a year of them. Older than this (by when last written) go at start.
LOG_KEEP_DAYS = 30
_LOG_NAME = re.compile(r'netsentinel_\d{8}\.log\Z')


def prune_old_logs(folder=None, days=LOG_KEEP_DAYS, now=None):
    """
    Remove NetSentinel's own log files last written more than `days` ago, from
    the logs folder only: names of the form netsentinel_YYYYMMDD.log, plain
    files, nothing in a subfolder. Returns how many went.
    """
    import stat
    import time
    folder = folder or LOG_DIR
    now = time.time() if now is None else now
    removed = 0
    try:
        names = os.listdir(folder)
    except OSError:
        return 0
    for name in names:
        if not _LOG_NAME.match(name):
            continue
        path = os.path.join(folder, name)
        try:
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode) or now - info.st_mtime < days * 86400:
                continue
            os.remove(path)
            removed += 1
        except OSError:
            continue        # in use by another copy, or gone already
    if removed:
        logger.info("Removed %d log file%s older than %d days.", removed,
                    '' if removed == 1 else 's', days)
    return removed


def get_asset_path(filename):
    """Get path to an asset file, works for both dev and PyInstaller."""
    if getattr(sys, '_MEIPASS', None):
        return os.path.join(sys._MEIPASS, 'assets', filename)
    return os.path.join(APP_DIR, 'assets', filename)


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except AttributeError:
        return os.geteuid() == 0 if hasattr(os, 'geteuid') else False


def request_admin():
    """
    Relaunch elevated. Returns False if the user declined, True never returns
    (the elevated copy takes over and this process exits).
    """
    if sys.platform != 'win32':
        return False

    # subprocess.list2cmdline quotes arguments the way CommandLineToArgvW parses
    # them; " ".join breaks on any path containing a space.
    import subprocess
    # From source, sys.executable is python and argv[0] the script; frozen,
    # sys.executable is the exe and argv[0] is the exe again, which would be
    # passed to it as its own first argument.
    args = sys.argv[1:] if getattr(sys, 'frozen', False) else sys.argv
    params = subprocess.list2cmdline(args)
    # The working folder too: without one, the elevated copy starts in System32,
    # and a relative path such as --review captures would land there.
    rc = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, params, os.getcwd(), 1
    )
    # ShellExecuteW returns <= 32 on failure (SE_ERR_ACCESSDENIED == 5 when the
    # UAC prompt is declined). It does not raise, so without this check the
    # process just called sys.exit(0) and vanished with no explanation.
    if rc <= 32:
        logger.warning(
            "Elevation declined or failed (code %s). Continuing without "
            "Administrator rights — packet capture will be limited.", rc)
        return False
    sys.exit(0)


def show_splash():
    """Show a splash screen while the app loads. Returns the Tk root for reuse."""
    import tkinter as tk

    root = tk.Tk()
    root.withdraw()  # Hide the main window initially

    splash = tk.Toplevel(root)
    splash.overrideredirect(True)

    w, h = 520, 340
    sw = splash.winfo_screenwidth()
    sh = splash.winfo_screenheight()
    x = (sw - w) // 2
    y = (sh - h) // 2
    splash.geometry(f'{w}x{h}+{x}+{y}')
    splash.configure(bg='#0a0e1a')
    splash.attributes('-topmost', True)

    try:
        ico = get_asset_path('netsentinel.ico')
        if os.path.exists(ico):
            splash.iconbitmap(ico)
    except Exception:
        pass

    canvas = tk.Canvas(splash, width=w, height=h, bg='#0a0e1a',
                       highlightthickness=0)
    canvas.pack()

    # Border
    canvas.create_rectangle(1, 1, w-1, h-1, outline='#00b4ff', width=2)
    canvas.create_rectangle(4, 4, w-4, h-4, outline='#003366', width=1)

    # Shield
    cx, cy = w // 2, 95
    sz = 50
    shield = [
        (cx, cy - sz), (cx + sz*0.8, cy - sz*0.55),
        (cx + sz*0.7, cy + sz*0.35), (cx, cy + sz*0.85),
        (cx - sz*0.7, cy + sz*0.35), (cx - sz*0.8, cy - sz*0.55),
    ]
    canvas.create_polygon(shield, fill='#0c1220', outline='#00b4ff', width=2)

    for r in [12, 20, 28]:
        canvas.create_arc(cx-r, cy-r+5, cx+r, cy+r+5,
                         start=200, extent=140, style='arc',
                         outline='#0088cc', width=1)
    canvas.create_oval(cx-5, cy, cx+5, cy+10, fill='#00e5ff', outline='white', width=1)
    for nx, ny in [(cx-18, cy-15), (cx+18, cy-12), (cx-12, cy+18),
                   (cx+12, cy+18), (cx, cy-22)]:
        canvas.create_line(cx, cy+5, nx, ny, fill='#005588', width=1)
        canvas.create_oval(nx-3, ny-3, nx+3, ny+3, fill='#00ccff', outline='')

    # Text
    canvas.create_text(w//2, 165, text="NETSENTINEL",
                      font=('Consolas', 28, 'bold'), fill='#00ccff')
    canvas.create_text(w//2, 195, text="Network Monitor & Intrusion Detection",
                      font=('Segoe UI', 11), fill='#6688aa')
    canvas.create_text(w//2, 225, text=f"Version {APP_VERSION}",
                      font=('Consolas', 9), fill='#334466')

    # Progress bar
    bar_y, bar_w, bar_h = 270, 300, 6
    bar_x = (w - bar_w) // 2
    canvas.create_rectangle(bar_x, bar_y, bar_x + bar_w, bar_y + bar_h,
                           fill='#1a2030', outline='#223344')
    status_text = canvas.create_text(w//2, bar_y + 22, text="Initializing...",
                                     font=('Consolas', 8), fill='#446688')
    progress_bar = canvas.create_rectangle(bar_x, bar_y, bar_x, bar_y + bar_h,
                                           fill='#00b4ff', outline='')
    canvas.create_text(w//2, h - 20, text="AI-Powered Network Security",
                      font=('Segoe UI', 8), fill='#334455')

    def update_progress(pct, text=""):
        fill_w = int(bar_w * pct / 100)
        canvas.coords(progress_bar, bar_x, bar_y, bar_x + fill_w, bar_y + bar_h)
        if text:
            canvas.itemconfig(status_text, text=text)
        splash.update()

    splash.update()
    return root, splash, update_progress


def parse_args(argv=None):
    """Command line. Defaults reproduce the previous behaviour exactly."""
    import argparse
    from src.headless import DEFAULT_PORT
    parser = argparse.ArgumentParser(
        prog='netsentinel',
        description='Network monitor and intrusion detection system.',
        epilog='With no arguments, starts the desktop interface.')
    parser.add_argument('--headless', action='store_true',
                        help='run without a GUI, serving the browser dashboard and '
                             'API (for a Pi on a SPAN port, a container, or a server)')
    parser.add_argument('--host', default='127.0.0.1',
                        help='API bind address (default: 127.0.0.1). Binding '
                             'publicly exposes captured credentials and alert '
                             'history — put it behind a firewall.')
    parser.add_argument('--port', type=int, default=DEFAULT_PORT,
                        help=f'API port (default: {DEFAULT_PORT}; 0 asks the OS to choose)')
    parser.add_argument('--no-api', action='store_true',
                        help='no HTTP listener at all: no browser dashboard, no API')
    parser.add_argument('--monitor', action='store_true',
                        help='start monitoring as soon as the window opens (headless '
                             'mode always monitors)')
    parser.add_argument('--minimized', action='store_true',
                        help='start in the tray without showing the window (what the '
                             'sign-in task uses, with --monitor)')
    parser.add_argument('--review', metavar='DIR',
                        help='review mode for this run: save the traffic behind every '
                             'alert to DIR, for a review bundle')
    parser.add_argument('--stop', action='store_true',
                        help='ask the running NetSentinel to stop cleanly, and wait for '
                             'it to exit (for scripts; run as Administrator)')
    parser.add_argument('--version', action='version',
                        version=f'NetSentinel {APP_VERSION}')
    return parser.parse_args(argv)


def start_update_checks(app):
    """
    The updater (src/updater.py): asks GitHub for a newer release at start and
    daily unless `updates.check` is off, and installs one only when asked.
    """
    import threading
    from src.updater import Updater, cleanup_leftovers
    app.updater = Updater(APP_VERSION)
    if app.updater.frozen:
        # What an update left: the old exe, and the installer, which may still be
        # exiting as this copy starts.
        timer = threading.Timer(30, cleanup_leftovers)
        timer.daemon = True
        timer.start()
    app.updater.start_checking(app.config.get('updates', 'check', default=True))


def run_headless_mode(args):
    """Start the engine with no GUI. Returns a process exit code."""
    logger.info("Starting in headless mode.")
    from src.app import NetSentinelApp
    from src.headless import run_headless

    app = NetSentinelApp(review_dir=args.review)
    start_update_checks(app)
    return run_headless(app, host=args.host, port=args.port,
                        serve_api=not args.no_api)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ['--finish-update'] and len(argv) >= 3:
        # A new exe finishing an update (src/updater.py). First, and with no
        # elevation request: the old copy, elevated, started this one.
        # Hold this exe first and tell the copy that started it (which holds
        # it until then): the update is read from this file once that copy exits.
        from src.launch_guard import announce_held, hold_own_exe
        from src.updater import finish_update, split_finish_args
        if hold_own_exe() is not None:
            announce_held()
        new, old, rest = split_finish_args(argv[3:])
        if new is None and old is None:
            return finish_update(argv[1], argv[2], rest)
        return finish_update(argv[1], argv[2], rest, sha256=new, replaces=old)
    if argv[:1] == ['--stop']:
        # Before the elevation request: a script runs this already elevated, and
        # a copy started from an elevation prompt could not return its exit code.
        from src.shutdown import stop_command
        return stop_command()
    args = parse_args(argv)

    logger.info("=" * 60)
    logger.info("NetSentinel %s Starting...", APP_VERSION)
    logger.info("=" * 60)
    prune_old_logs()

    # Hold this exe for as long as it runs, so a restart starts these bytes and
    # not a file another program put in its place (src/launch_guard.py).
    from src.launch_guard import announce_held, hold_own_exe
    if hold_own_exe() is not None:
        announce_held()         # the copy that started this one can let go of it now

    if not is_admin():
        if sys.platform == 'win32':
            try:
                request_admin()
            except Exception as e:
                logger.warning("Could not elevate (%s). Running in limited mode.", e)
        else:
            logger.warning("Not running as root — packet capture will be limited.")

    # Stopping this copy from outside: NetSentinel --stop, or the exe that
    # started this one being stopped (src/shutdown.py).
    from src import shutdown
    shutdown.watch()

    if args.headless:
        return run_headless_mode(args)

    # Splash screen
    splash = None
    tk_root = None
    update_progress = None
    try:
        tk_root, splash, update_progress = show_splash()
    except Exception as e:
        logger.debug("Splash screen error: %s", e)

    # ─── Run heavy initialization in a background thread ─────────
    # Scapy's import alone takes 30-120+ seconds on Windows with
    # multiple network interfaces + Npcap. Running it on the main
    # thread freezes the splash screen (tkinter needs the main thread
    # for event processing). This approach keeps the splash animated.
    import threading
    import time

    init_result = {'app': None, 'error': None, 'status': 'Loading...'}

    def _background_init():
        """Heavy initialization in background thread."""
        try:
            init_result['status'] = 'Importing Scapy (network driver)...'
            logger.info("Importing core modules (Scapy may take a while)...")
            from src.app import NetSentinelApp

            init_result['status'] = 'Configuring NetSentinel...'
            app = NetSentinelApp(review_dir=args.review)
            init_result['app'] = app
            init_result['status'] = 'Ready!'
        except Exception as e:
            init_result['error'] = e
            logger.error("Failed to initialize: %s", e)

    init_thread = threading.Thread(target=_background_init, daemon=True,
                                    name="InitThread")
    init_thread.start()

    # Keep splash responsive while init runs in background
    # Poll every 100ms — tkinter update() pumps the event loop
    progress_pct = 5
    last_status = ''
    while init_thread.is_alive():
        try:
            # Animate progress bar (creep toward 95% but never reach it)
            if progress_pct < 92:
                progress_pct += 0.5
            status = init_result['status']
            if status != last_status:
                last_status = status
                logger.info("Init: %s", status)
            if update_progress:
                update_progress(int(progress_pct), status)
            if splash:
                splash.update()
            time.sleep(0.1)
        except Exception:
            break  # Splash was closed

    # Check result
    if init_result['error']:
        if splash:
            splash.destroy()
        raise init_result['error']

    app = init_result['app']
    if app is None:
        if splash:
            splash.destroy()
        logger.error("Init thread completed but app is None")
        return

    try:
        if update_progress:
            update_progress(100, "Ready!")
        if splash:
            splash.update()
            time.sleep(0.3)
    except Exception:
        pass

    if splash:
        splash.destroy()

    # The browser dashboard runs alongside the window; Open in Browser finds it
    # on app.web_server. A busy port falls back to any free one.
    app.web_server = None
    if not args.no_api:
        try:
            from src.headless import HeadlessServer
            app.web_server = HeadlessServer(app, host=args.host, port=args.port)
            app.web_server.start(fallback=True)
            logger.info("Dashboard: %s", app.web_server.url)
        except Exception as e:
            logger.warning("Browser dashboard unavailable: %s", e)
            app.web_server = None

    start_update_checks(app)
    app.start_on_launch = args.monitor or bool(
        app.config.get('gui', 'monitor_on_start', default=False))
    app.start_minimized = args.minimized
    try:
        app.run(tk_root=tk_root)
    finally:
        if app.web_server is not None:
            app.web_server.stop()


if __name__ == "__main__":
    sys.exit(main() or 0)

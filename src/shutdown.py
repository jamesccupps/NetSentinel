"""
Stopping a running NetSentinel from outside.
============================================
NetSentinel.exe is windowed, so it gets no Ctrl-C, and it is a PyInstaller
onefile build: the exe a program starts unpacks itself and runs NetSentinel in
a child process of the same exe. Stopping that parent (Task Scheduler stopping
a task, Stop-Process on the process it started) left the child running: an
upgrade on a server stopped the task and still found both NetSentinel.exe
processes running, to be killed by hand, which loses what was not saved yet
(alerts are saved once a minute).

Two ways in, both ending in the same clean shutdown as the tray's Quit or
Ctrl-C (monitoring stopped and everything saved):

- The parent going away. A onefile parent exits only after its child, so if it
  is gone while the child runs, it was stopped, and the child follows.
- `NetSentinel.exe --stop`, for scripts. Each running NetSentinel creates a
  named event, Global\\NetSentinel-stop-<its process id>, that only SYSTEM and
  Administrators may set; when NetSentinel is not elevated, the account it
  runs as too, which can stop its own processes anyway. An elevated
  NetSentinel cannot be stopped this way by the owner's ordinary programs,
  which cannot kill it either. --stop sets every such event it finds, then
  waits for those processes and their onefile parents to exit, so the exe can
  be replaced straight after.

An event of that name that already exists was made by someone else, before
this process had the PID: it is not used, so squatting the name cannot stop
NetSentinel. Off Windows, headless mode stops on SIGTERM instead (systemd).
"""

import logging
import os
import sys
import threading
import time

logger = logging.getLogger("NetSentinel.Shutdown")

__all__ = ['requested', 'request', 'reason', 'watch', 'stop_running', 'stop_command',
           'event_name']

# Set when NetSentinel has been asked to stop; the headless loop and the
# desktop window look at it every second.
requested = threading.Event()
_reason = ''
_watching = False
_handles = []                       # kept open for as long as the process runs

EVENT_PREFIX = 'NetSentinel-stop-'
NAMESPACES = ('Global\\', 'Local\\')
STOP_TIMEOUT_SEC = 60

_SYNCHRONIZE = 0x00100000
_EVENT_MODIFY_STATE = 0x0002
_INFINITE = 0xFFFFFFFF
_WAIT_OBJECT_0 = 0
_ERROR_ACCESS_DENIED = 5
_ERROR_ALREADY_EXISTS = 183
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_TOKEN_ELEVATION = 20


def request(why):
    """Ask this NetSentinel to stop (from any thread)."""
    global _reason
    if not requested.is_set():
        _reason = why
        logger.info("Stopping: %s.", why)
        requested.set()


def reason():
    return _reason


def reset():
    """For tests: forget a request."""
    global _reason
    _reason = ''
    requested.clear()


def event_name(pid, namespace=NAMESPACES[0]):
    return f'{namespace}{EVENT_PREFIX}{int(pid)}'


# ─── Windows ─────────────────────────────────────────────────────────────────

def _api():
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    a = ctypes.WinDLL('advapi32', use_last_error=True)
    k.CreateEventW.argtypes = (ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR)
    k.CreateEventW.restype = wintypes.HANDLE
    k.OpenEventW.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR)
    k.OpenEventW.restype = wintypes.HANDLE
    k.SetEvent.argtypes = (wintypes.HANDLE,)
    k.SetEvent.restype = wintypes.BOOL
    k.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    k.OpenProcess.restype = wintypes.HANDLE
    k.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    k.WaitForSingleObject.restype = wintypes.DWORD
    k.CloseHandle.argtypes = (wintypes.HANDLE,)
    k.CloseHandle.restype = wintypes.BOOL
    k.GetCurrentProcess.restype = wintypes.HANDLE
    k.LocalFree.argtypes = (ctypes.c_void_p,)
    k.LocalFree.restype = ctypes.c_void_p
    a.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    a.OpenProcessToken.restype = wintypes.BOOL
    a.GetTokenInformation.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                      wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
    a.GetTokenInformation.restype = wintypes.BOOL
    a.ConvertSidToStringSidW.argtypes = (ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR))
    a.ConvertSidToStringSidW.restype = wintypes.BOOL
    a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG))
    a.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    return ctypes, wintypes, k, a


def _token_facts():
    """(this process's user SID as a string, whether it is elevated)."""
    ctypes, wintypes, k, a = _api()
    token = wintypes.HANDLE()
    if not a.OpenProcessToken(k.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), 'OpenProcessToken')
    try:
        size = wintypes.DWORD()
        a.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))
        buf = ctypes.create_string_buffer(size.value)
        if not a.GetTokenInformation(token, _TOKEN_USER, buf, size, ctypes.byref(size)):
            raise OSError(ctypes.get_last_error(), 'GetTokenInformation')
        sid = ctypes.c_void_p.from_buffer(buf).value      # TOKEN_USER.User.Sid
        text = wintypes.LPWSTR()
        if not a.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise OSError(ctypes.get_last_error(), 'ConvertSidToStringSidW')
        user = text.value
        k.LocalFree(text)
        elevation = wintypes.DWORD()
        if not a.GetTokenInformation(token, _TOKEN_ELEVATION, ctypes.byref(elevation),
                                     ctypes.sizeof(elevation), ctypes.byref(size)):
            raise OSError(ctypes.get_last_error(), 'GetTokenInformation')
        return user, bool(elevation.value)
    finally:
        k.CloseHandle(token)


def stop_event_sddl(user_sid, elevated):
    """Who may set the stop event: SYSTEM and Administrators, and the account
    NetSentinel runs as when it is not elevated."""
    sddl = 'D:P(A;;GA;;;SY)(A;;GA;;;BA)'
    if not elevated and user_sid:
        sddl += f'(A;;GA;;;{user_sid})'
    return sddl


def _create_stop_event():
    """The open handle of this process's stop event, or None."""
    ctypes, wintypes, k, a = _api()

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [('nLength', wintypes.DWORD), ('lpSecurityDescriptor', ctypes.c_void_p),
                    ('bInheritHandle', wintypes.BOOL)]

    user, elevated = _token_facts()
    descriptor = ctypes.c_void_p()
    if not a.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            stop_event_sddl(user, elevated), 1, ctypes.byref(descriptor), None):
        raise OSError(ctypes.get_last_error(), 'ConvertStringSecurityDescriptorToSecurityDescriptorW')
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        for namespace in NAMESPACES:
            name = event_name(os.getpid(), namespace)
            handle = k.CreateEventW(ctypes.byref(attributes), True, False, name)
            error = ctypes.get_last_error()
            if handle and error == _ERROR_ALREADY_EXISTS:
                k.CloseHandle(handle)
                logger.warning("%s already existed, made by another program: NetSentinel "
                               "--stop cannot reach this copy.", name)
                return None
            if handle:
                return handle
            logger.debug("Could not create %s (error %d).", name, error)
        return None
    finally:
        k.LocalFree(descriptor)


def _onefile_parent_pid():
    """The PID of the PyInstaller onefile parent that started this process, or
    None (run from source, a onedir build, or a parent that is not this exe)."""
    if not getattr(sys, 'frozen', False):
        return None
    try:
        import psutil
        me = psutil.Process()
        parent = me.parent()
        if parent is None:
            return None
        if os.path.normcase(parent.exe()) != os.path.normcase(sys.executable):
            return None
        if parent.create_time() > me.create_time():
            return None
        return parent.pid
    except Exception as e:
        logger.debug("No onefile parent: %s", e)
        return None


def _wait_then(handle, why):
    _, _, k, _ = _api()

    def run():
        if k.WaitForSingleObject(handle, _INFINITE) == _WAIT_OBJECT_0:
            request(why)

    threading.Thread(target=run, name='shutdown-watch', daemon=True).start()


def watch():
    """Start listening for a stop from outside. Once per process."""
    global _watching
    if _watching or os.name != 'nt':
        return
    _watching = True
    try:
        handle = _create_stop_event()
        if handle:
            _handles.append(handle)
            _wait_then(handle, 'asked to by NetSentinel --stop')
    except Exception as e:
        logger.warning("NetSentinel --stop cannot reach this copy: %s", e)
    parent = _onefile_parent_pid()
    if parent is not None:
        try:
            _, _, k, _ = _api()
            handle = k.OpenProcess(_SYNCHRONIZE, False, parent)
            if handle:
                _handles.append(handle)
                _wait_then(handle, 'the NetSentinel.exe that started this one was stopped')
        except Exception as e:
            logger.debug("Not watching the onefile parent: %s", e)


# ─── NetSentinel --stop ──────────────────────────────────────────────────────

def _signal(pid):
    """'asked' if pid's stop event was set, 'denied' if it exists and may not
    be set from here, else None."""
    ctypes, _, k, _ = _api()
    for namespace in NAMESPACES:
        handle = k.OpenEventW(_EVENT_MODIFY_STATE, False, event_name(pid, namespace))
        if handle:
            try:
                return 'asked' if k.SetEvent(handle) else 'denied'
            finally:
                k.CloseHandle(handle)
        if ctypes.get_last_error() == _ERROR_ACCESS_DENIED:
            return 'denied'
    return None


def stop_running(timeout=STOP_TIMEOUT_SEC, pids=None):
    """
    Ask every running NetSentinel (or only those of `pids`) to stop and wait for
    it, and for its onefile parent, to exit. Returns (asked, still_running,
    denied): lists of PIDs.
    """
    if os.name != 'nt':
        return [], [], []
    import psutil
    skip = {os.getpid()}
    try:
        skip.add(psutil.Process().ppid())
    except psutil.Error:
        pass
    if pids is None:
        candidates = psutil.process_iter()
    else:
        candidates = []
        for pid in pids:
            try:
                candidates.append(psutil.Process(pid))
            except psutil.Error:
                pass
    asked, denied, waiting = [], [], []
    for proc in candidates:
        if proc.pid in skip or proc.pid <= 4:
            continue
        outcome = _signal(proc.pid)
        if outcome == 'denied':
            denied.append(proc.pid)
        elif outcome == 'asked':
            asked.append(proc.pid)
            waiting.append(proc)
            try:
                parent = proc.parent()
                if (parent is not None and parent.pid not in skip
                        and os.path.normcase(parent.exe()) == os.path.normcase(proc.exe())):
                    waiting.append(parent)
            except psutil.Error:
                pass
    deadline = time.monotonic() + timeout
    alive = waiting
    while alive and time.monotonic() < deadline:
        _, alive = psutil.wait_procs(alive, timeout=min(1.0, max(0.0, deadline - time.monotonic())))
    return asked, sorted(p.pid for p in alive), denied


def stop_command(out=None, timeout=STOP_TIMEOUT_SEC):
    """NetSentinel.exe --stop. Exit code: 0 when nothing is left running, 1 when
    something still is after the timeout, 2 when a copy may not be stopped from
    here (not elevated)."""
    out = out or sys.stdout

    def say(text):
        logger.info(text)
        if out is not None:
            try:
                print(text, file=out, flush=True)
            except Exception:
                pass

    if os.name != 'nt':
        say("--stop is for Windows; elsewhere stop NetSentinel with SIGTERM.")
        return 1
    asked, still, denied = stop_running(timeout)
    if denied:
        say(f"Not allowed to stop NetSentinel (process {', '.join(map(str, denied))}): "
            "run --stop as Administrator.")
    if still:
        say(f"Asked NetSentinel to stop, but process {', '.join(map(str, still))} is still "
            f"running after {timeout} seconds.")
        return 1
    if denied:
        return 2
    say(f"Stopped NetSentinel (process {', '.join(map(str, asked))})." if asked
        else "No running NetSentinel to stop.")
    return 0

"""
Start NetSentinel when the owner signs in to Windows.
=====================================================
Nothing started NetSentinel after a restart: the PC came back up from an
update and was unwatched until someone remembered. This registers a scheduled
task that starts it at sign-in, with monitoring on and in the tray.

NetSentinel needs to be elevated, and a sign-in task is the one way to start
elevated without a prompt each time. That is also why it is only made for an
exe in a folder ordinary programs cannot write (Program Files): the task
starts whatever file is at that path, as Administrator, with nobody looking.
From Downloads or Scoop's folder, a program running as the owner could put
its own file there while NetSentinel is not running. So from such a folder
the offer is to copy NetSentinel into Program Files first (install_copy) and
start that copy. CLAUDE.md: never trust a file a program running as the owner
could write.

The task is written as XML so it has no time limit (schtasks' default stops a
task after three days), starts on battery, and runs at normal priority (a
task's default is below normal, with low I/O priority, which costs a packet
capture its packets under load). The XML is written inside the
protected folder: a file in Temp could be swapped between writing it and
schtasks reading it.

Windows only, and only for the frozen exe. On Linux, use a systemd unit.
"""

import logging
import os
import shutil
import subprocess
import sys
from xml.sax.saxutils import escape

from src.winpaths import program_files_dirs, system_tool

logger = logging.getLogger("NetSentinel.Autostart")

__all__ = ['AutostartError', 'supported', 'is_protected', 'install_folder', 'install_copy',
           'enable', 'disable', 'status', 'TASK_NAME', 'ARGUMENTS']

# Not "NetSentinel": an owner's own task of that name (a headless one, say)
# must not be replaced or removed by a checkbox.
TASK_NAME = 'NetSentinel at sign-in'
FOLDER_NAME = 'NetSentinel'
EXE_NAME = 'NetSentinel.exe'
ARGUMENTS = '--monitor --minimized'
_NO_WINDOW = 0x08000000


class AutostartError(Exception):
    """Why it could not be turned on or off, in words for the person who asked."""


def supported():
    return os.name == 'nt' and bool(getattr(sys, 'frozen', False))


def _inside(path, folder):
    try:
        path = os.path.normcase(os.path.realpath(path))
        folder = os.path.normcase(os.path.realpath(folder))
        return os.path.commonpath([path, folder]) == folder and path != folder
    except (ValueError, OSError):
        return False


def is_protected(exe_path, roots=None):
    """Is this exe under Program Files, where only an administrator can write?"""
    roots = program_files_dirs() if roots is None else roots
    return any(_inside(exe_path, root) for root in roots)


def install_folder(roots=None):
    """Program Files\\NetSentinel, or None when Windows names no Program Files."""
    roots = program_files_dirs() if roots is None else roots
    return os.path.join(roots[0], FOLDER_NAME) if roots else None


def install_copy(exe_path=None, roots=None):
    """
    Copy this exe into Program Files\\NetSentinel and return the copy's path.
    Read through this process's hold on its own file (launch_guard), and the
    copy is checked against it: what lands there is what is running.
    """
    from src.launch_guard import held, own_exe_hold, sha256_of
    exe_path = os.path.abspath(exe_path or sys.executable)
    folder = install_folder(roots)
    if folder is None:
        raise AutostartError("Windows did not say where Program Files is.")
    target = os.path.join(folder, EXE_NAME)
    if os.path.normcase(os.path.realpath(target)) == os.path.normcase(os.path.realpath(exe_path)):
        return target
    try:
        os.makedirs(folder, exist_ok=True)
        hold = own_exe_hold(exe_path)
        partial = target + '.part'
        if hold is not None:
            wanted = sha256_of(hold)
            hold.seek(0)
            with open(partial, 'wb') as out:
                shutil.copyfileobj(hold, out)
        else:
            with held(exe_path) as src, open(partial, 'wb') as out:
                wanted = sha256_of(src)
                src.seek(0)
                shutil.copyfileobj(src, out)
        with held(partial) as copied:
            if sha256_of(copied) != wanted:
                raise AutostartError("The copy in Program Files did not match; nothing "
                                     "was changed.")
        os.replace(partial, target)
    except OSError as e:
        try:
            os.remove(target + '.part')
        except OSError:
            pass
        raise AutostartError(f"Could not copy NetSentinel into {folder}: {e}") from e
    logger.info("NetSentinel copied to %s", target)
    return target


def _current_user():
    """DOMAIN\\user of this process, for the task's trigger and principal."""
    import ctypes
    size = ctypes.c_ulong(512)
    buf = ctypes.create_unicode_buffer(size.value)
    if ctypes.windll.secur32.GetUserNameExW(2, buf, ctypes.byref(size)) and buf.value:
        return buf.value
    raise AutostartError("Windows did not say which account this is.")


def task_xml(exe_path, user, arguments=ARGUMENTS):
    """The task: at this user's sign-in, elevated, no time limit, also on battery."""
    return f'''<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts NetSentinel when you sign in. Turn it off in NetSentinel's Settings.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{escape(user)}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{escape(user)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(exe_path)}</Command>
      <Arguments>{escape(arguments)}</Arguments>
    </Exec>
  </Actions>
</Task>
'''


def _schtasks(args, run=None):
    tool = system_tool('schtasks.exe')
    if tool is None:
        raise AutostartError("This is not Windows.")
    run = run or subprocess.run
    try:
        return run([tool] + args, capture_output=True, text=True, timeout=30,
                   creationflags=_NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as e:
        raise AutostartError(f"Could not run the Task Scheduler's tool: {e}") from e


def enable(exe_path=None, user=None, roots=None, run=None):
    """
    Register the sign-in task for exe_path (this exe by default). Refused for
    an exe outside Program Files: see the module notes, and install_copy().
    """
    exe_path = os.path.abspath(exe_path or sys.executable)
    if not is_protected(exe_path, roots):
        raise AutostartError(
            "NetSentinel can only be started at sign-in from Program Files: from this "
            "folder, another program could put its own file in its place and have "
            "Windows start that as Administrator.")
    user = user or _current_user()
    # Beside the exe, where only an administrator can write, and only for the
    # moment schtasks reads it.
    xml_path = os.path.join(os.path.dirname(exe_path), 'sign-in-task.xml')
    try:
        with open(xml_path, 'w', encoding='utf-16') as f:
            f.write(task_xml(exe_path, user))
        result = _schtasks(['/Create', '/TN', TASK_NAME, '/XML', xml_path, '/F'], run)
    except OSError as e:
        raise AutostartError(f"Could not write the task: {e}") from e
    finally:
        try:
            os.remove(xml_path)
        except OSError:
            pass
    if result.returncode != 0:
        raise AutostartError("Windows would not make the sign-in task: "
                             + ((result.stderr or result.stdout or '').strip()[:300]
                                or f"exit code {result.returncode}"))
    logger.info("Sign-in task registered for %s", exe_path)
    return exe_path


def disable(run=None):
    """Remove the sign-in task. True if there was one."""
    if status(run=run)['command'] is None:
        return False
    result = _schtasks(['/Delete', '/TN', TASK_NAME, '/F'], run)
    if result.returncode != 0:
        raise AutostartError("Windows would not remove the sign-in task: "
                             + (result.stderr or result.stdout or '').strip()[:300])
    logger.info("Sign-in task removed.")
    return True


def status(exe_path=None, roots=None, run=None):
    """
    {'supported', 'enabled', 'command', 'this_copy', 'protected'}: whether the
    task exists, which exe it starts (None without one), whether that is the
    exe running now, and whether the running exe is in Program Files.
    """
    exe_path = os.path.abspath(exe_path or sys.executable)
    out = {'supported': supported(), 'enabled': False, 'command': None, 'this_copy': False,
           'protected': is_protected(exe_path, roots)}
    if os.name != 'nt' and run is None:
        return out
    try:
        result = _schtasks(['/Query', '/TN', TASK_NAME, '/XML'], run)
    except AutostartError:
        return out
    if result.returncode != 0:
        return out
    command = _command_in(result.stdout or '')
    if command:
        out.update(enabled=True, command=command,
                   this_copy=os.path.normcase(command) == os.path.normcase(exe_path))
    return out


def _command_in(xml_text):
    """The <Command> of a task's XML, without a full XML parse of text another
    program printed."""
    start = xml_text.find('<Command>')
    end = xml_text.find('</Command>', start)
    if start < 0 or end < 0:
        return None
    from xml.sax.saxutils import unescape
    return unescape(xml_text[start + len('<Command>'):end]).strip().strip('"') or None

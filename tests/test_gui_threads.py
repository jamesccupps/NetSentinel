"""
Work handed from other threads to the desktop window.
=====================================================
Tk is not thread-safe: only the thread running the window may call a widget or
`root.after`. The live alerts already came over through a deque the window
drains, but the folder scan, the capture-file analysis, the update check and
the update download each called `root.after(0, ...)` from their own thread, one
call per alert: a folder scan raising 20,000 alerts made 20,000 of them. They go
through `MainThreadCalls` now, which the window drains on a timer, and a flood
of alerts arrives as one batch.
"""

import ast
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

gui = _test_support.import_gui()       # None where tkinter cannot be imported

GUI_SOURCE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          'src', 'gui.py')

# Calls that touch Tk (not `update`: a dict has one too). A worker that makes any of them is calling Tk off its thread.
TK_CALLS = {'after', 'after_idle', 'after_cancel', 'config', 'configure', 'insert',
            'delete', 'pack', 'grid', 'destroy', 'update_idletasks',
            'showinfo', 'showwarning', 'showerror', 'askyesno'}


def _call_name(node):
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ''


def _worker_functions(method):
    """
    The functions nested in `method` that run off the Tk thread: thread
    targets, callbacks handed to an `*_async` call, and, from those, every
    nested function they call or hand on as a callback (a progress function
    given to a download, an on_alert given to a scan).
    """
    nested = {n.name: n for n in ast.walk(method)
              if isinstance(n, ast.FunctionDef) and n is not method}
    seeds = set()
    for node in ast.walk(method):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        if name == 'Thread':
            for kw in node.keywords:
                if kw.arg == 'target' and isinstance(kw.value, ast.Name):
                    seeds.add(kw.value.id)
        elif name.endswith('_async'):
            for arg in list(node.args) + [kw.value for kw in node.keywords]:
                if isinstance(arg, ast.Name):
                    seeds.add(arg.id)
    workers, pending = set(), [s for s in seeds if s in nested]
    while pending:
        name = pending.pop()
        if name in workers:
            continue
        workers.add(name)
        for node in ast.walk(nested[name]):
            if not isinstance(node, ast.Call):
                continue
            # What it hands to MainThreadCalls runs on the Tk thread.
            if isinstance(node.func, ast.Attribute) and isinstance(
                    node.func.value, ast.Attribute) and node.func.value.attr == '_ui':
                continue
            names = [node.func] + list(node.args) + [kw.value for kw in node.keywords]
            for n in names:
                if isinstance(n, ast.Name) and n.id in nested:
                    pending.append(n.id)
    return {name: nested[name] for name in workers}


class TestNoTkFromWorkers(unittest.TestCase):

    def setUp(self):
        with open(GUI_SOURCE, encoding='utf-8') as f:
            self.tree = ast.parse(f.read())

    def test_nothing_schedules_itself_on_tk_from_another_thread(self):
        """`root.after(0, ...)` was only ever used from a worker thread."""
        offenders = [node.lineno for node in ast.walk(self.tree)
                     if isinstance(node, ast.Call) and _call_name(node) in ('after', 'after_idle')
                     and node.args and isinstance(node.args[0], ast.Constant)
                     and node.args[0].value == 0]
        self.assertEqual(offenders, [], 'root.after(0, ...) at these lines of src/gui.py')

    def test_worker_threads_never_call_tk(self):
        offenders = []
        workers_seen = 0
        for method in ast.walk(self.tree):
            if not isinstance(method, ast.FunctionDef):
                continue
            for name, fn in _worker_functions(method).items():
                workers_seen += 1
                for node in ast.walk(fn):
                    if isinstance(node, ast.Call) and _call_name(node) in TK_CALLS:
                        offenders.append(f'{method.name}.{name} line {node.lineno}: '
                                         f'{_call_name(node)}')
        # The batch scan, the file analysis, the update check and download.
        self.assertGreaterEqual(workers_seen, 6)
        self.assertEqual(offenders, [])


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestMainThreadCalls(unittest.TestCase):

    def test_calls_run_in_order_only_when_drained(self):
        calls, seen = gui.MainThreadCalls(), []
        calls.call(seen.append, 1)
        calls.call(seen.append, 2)
        self.assertEqual(seen, [])
        self.assertEqual(calls.run_pending(), 2)
        self.assertEqual(seen, [1, 2])
        self.assertEqual(calls.run_pending(), 0)

    def test_a_flood_arrives_as_one_batch_in_its_place(self):
        calls, seen = gui.MainThreadCalls(), []
        for i in range(20000):
            calls.gather('alerts', seen.append, i)
        calls.call(seen.append, 'done')
        self.assertEqual(calls.run_pending(), 2)
        self.assertEqual(seen, [list(range(20000)), 'done'])

    def test_a_batch_after_another_call_is_a_new_batch(self):
        calls, seen = gui.MainThreadCalls(), []
        calls.gather('alerts', seen.append, 1)
        calls.call(seen.append, 'report')
        calls.gather('alerts', seen.append, 2)
        calls.run_pending()
        self.assertEqual(seen, [[1], 'report', [2]])

    def test_latest_keeps_only_the_newest_pending(self):
        calls, seen = gui.MainThreadCalls(), []
        for i in range(50):
            calls.latest('status', seen.append, f'{i}%')
        calls.run_pending()
        self.assertEqual(seen, ['49%'])
        calls.latest('status', seen.append, 'again')
        calls.run_pending()
        self.assertEqual(seen, ['49%', 'again'])

    def test_one_failing_call_does_not_stop_the_rest(self):
        calls, seen = gui.MainThreadCalls(), []
        calls.call(lambda: 1 / 0)
        calls.call(seen.append, 'after')
        with self.assertLogs('NetSentinel.GUI', 'ERROR'):
            calls.run_pending()
        self.assertEqual(seen, ['after'])

    def test_a_call_made_while_draining_waits_for_the_next_turn(self):
        calls, seen = gui.MainThreadCalls(), []
        calls.call(lambda: calls.call(seen.append, 'later'))
        calls.run_pending()
        self.assertEqual(seen, [])
        calls.run_pending()
        self.assertEqual(seen, ['later'])

    def test_many_threads_at_once(self):
        calls, seen = gui.MainThreadCalls(), []

        def flood():
            for i in range(2000):
                calls.gather('alerts', seen.extend, i)

        threads = [threading.Thread(target=flood) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        calls.run_pending()
        self.assertEqual(len(seen), 16000)


if __name__ == '__main__':
    unittest.main()

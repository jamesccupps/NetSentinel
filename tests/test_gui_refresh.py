"""
The window's one-second refresh does only what is on screen.
=============================================================
Every tab was redrawn every second while monitoring, seen or not, and with the
window in the tray (the default on closing it) for days: the whole packet log
deleted and inserted again, both charts, and every 2 s every flow copied under
the capture's lock and sorted, on the thread the capture shares. The packet log
and the flows table were rebuilt from scratch each time, so neither could be
scrolled or selected from, and the dashboard data was fetched twice a refresh.
Addresses are documentation ranges.
"""

import os
import sys
import unittest
from collections import deque
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from src import presentation  # noqa: E402
from src.capture import NetworkFlow, PacketInfo  # noqa: E402

gui = _test_support.import_gui()       # None where tkinter cannot be imported


def packet(i, dns=''):
    p = PacketInfo()
    p.timestamp = 1_800_000_000 + i
    p.protocol = 'TCP'
    p.src_ip, p.src_port = '192.0.2.10', 50000 + i
    p.dst_ip, p.dst_port = '198.51.100.7', 443
    p.length = 60
    p.dns_query = dns
    return p


def flow(i, size):
    f = NetworkFlow(('192.0.2.10', f'198.51.100.{i}', 50000 + i, 443, 'TCP'))
    f.byte_count = size
    f.packet_count = 1
    return f


class TestPacketsSince(unittest.TestCase):

    def test_only_what_came_after_the_last_shown(self):
        packets = [packet(i) for i in range(10)]
        self.assertEqual(presentation.packets_since(packets, packets[6], 100), packets[7:])
        self.assertEqual(presentation.packets_since(packets, packets[9], 100), [])

    def test_first_time_or_last_gone_the_newest(self):
        packets = [packet(i) for i in range(10)]
        self.assertEqual(presentation.packets_since(packets, None, 3), packets[7:])
        self.assertEqual(presentation.packets_since(packets, packet(99), 3), packets[7:])

    def test_by_identity_not_by_equal_fields(self):
        packets = [packet(1), packet(1)]
        self.assertEqual(presentation.packets_since(packets, packets[0], 10), [packets[1]])

    def test_a_long_name_is_cut(self):
        line, tag = presentation.packet_log_line(packet(1, dns='a' * 5000 + '.example.com'))
        self.assertEqual(tag, 'tcp')
        self.assertLess(len(line), 400)
        self.assertIn('198.51.100.7:443', line)


class TestTopFlows(unittest.TestCase):

    def test_the_busiest_most_first(self):
        flows = [flow(i, size) for i, size in enumerate([5, 50, 1, 500, 20])]
        top = presentation.top_flows(flows, 3)
        self.assertEqual([f.byte_count for f in top], [500, 50, 20])

    def test_row_id_is_the_flow(self):
        self.assertEqual(presentation.flow_key_id(flow(3, 1)),
                         '192.0.2.10|198.51.100.3|50003|443|TCP')
        self.assertEqual(presentation.flow_row(flow(3, 2048))[:5],
                         ('192.0.2.10', '198.51.100.3', 'TCP', 1, '2.0 KB'))


class _Counting:
    def __init__(self, value):
        self.value, self.calls = value, 0

    def __call__(self):
        self.calls += 1
        return self.value() if callable(self.value) else self.value


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestRefresh(unittest.TestCase):

    def setUp(self):
        import tkinter as tk
        from tkinter import ttk
        try:
            self.root = tk.Tk()
        except tk.TclError as e:           # no display (GitHub's Linux runners)
            self.skipTest(f'no display for Tk: {e}')
        self.root.withdraw()
        g = self.g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.root = self.root
        g.notebook = ttk.Notebook(self.root)
        for name in ('dashboard', 'alerts', 'packets', 'flows', 'ml'):
            frame = tk.Frame(g.notebook)
            g.notebook.add(frame, text=name)
            setattr(g, f'_tab_{name}', frame)
        for name in ('exposures', 'devices', 'incidents', 'capture', 'forensics'):
            setattr(g, f'_tab_{name}', tk.Frame(self.root))
        self.flows = {}
        self.window = deque(maxlen=5000)
        self.data = _Counting({'capture': {'packets_per_sec': 3}, 'ml': {},
                               'ml_result': {}, 'score_history': []})
        self.snapshot = _Counting(lambda: dict(self.flows))
        g.app = SimpleNamespace(
            get_dashboard_data=self.data, _packet_window=self.window,
            capture_engine=SimpleNamespace(get_flows_snapshot=self.snapshot),
            config=SimpleNamespace(get=lambda *a, default=None: default),
            ml_engine=SimpleNamespace(threshold=0.5))
        g._monitoring = True
        g._max_log_lines = 20
        g._statusbar_right = tk.Label(self.root)
        g._chart_traffic = gui.MiniChart(self.root)
        g._chart_bandwidth = gui.MiniChart(self.root)
        metric = SimpleNamespace(set_value=lambda *a, **k: None)
        g._m_packets = g._m_bandwidth = g._m_flows = g._m_alerts = g._m_threat = metric
        g._proto_canvas = tk.Canvas(self.root)
        g._update_recent_alerts = lambda: None
        g._build_packet_log(g._tab_packets)
        g._build_flows_tab(g._tab_flows)
        g._build_ml_tab(g._tab_ml)
        self.shown = True
        g._window_shown = lambda: self.shown       # the test's window stays withdrawn

    def tearDown(self):
        _test_support.destroy_tk(self)

    def show_tab(self, tab):
        self.g.notebook.select(tab)
        self.root.update_idletasks()

    def log_lines(self):
        return self.g._packet_text.get('1.0', 'end-1c').splitlines()

    def test_in_the_tray_nothing_is_fetched_or_drawn(self):
        self.shown = False
        self.window.extend(packet(i) for i in range(5))
        self.show_tab(self.g._tab_packets)
        self.g._update_dashboard()
        self.assertEqual(self.data.calls, 0)
        self.assertEqual(self.log_lines(), [])

    def test_another_tab_showing_leaves_the_flows_alone(self):
        self.show_tab(self.g._tab_alerts)
        self.g._update_dashboard()
        self.assertEqual(self.snapshot.calls, 0)
        self.assertEqual(self.log_lines(), [])
        self.assertEqual(self.data.calls, 1)
        self.assertEqual(len(self.g._chart_traffic.data), 1)   # history carries on

    def test_the_ml_tab_fetches_the_dashboard_data_once(self):
        self.show_tab(self.g._tab_ml)
        self.g._update_dashboard()
        self.assertEqual(self.data.calls, 1)

    def test_opening_a_tab_draws_it_at_once(self):
        self.flows[1] = flow(1, 100)
        self.show_tab(self.g._tab_flows)
        self.g._update_dashboard()
        self.assertEqual(self.snapshot.calls, 1)
        self.show_tab(self.g._tab_alerts)
        self.show_tab(self.g._tab_flows)
        self.g._on_tab_changed()               # inside the two seconds between turns
        self.assertEqual(self.snapshot.calls, 2)

    def test_the_packet_log_appends_and_keeps_a_selection(self):
        self.show_tab(self.g._tab_packets)
        self.window.extend(packet(i) for i in range(5))
        self.g._update_dashboard(tab_opened=True)
        self.assertEqual(len(self.log_lines()), 5)
        text = self.g._packet_text
        text.tag_add('sel', '2.0', '2.end')
        chosen = text.get('sel.first', 'sel.last')
        self.window.extend(packet(i) for i in range(5, 8))
        self.g._update_dashboard(tab_opened=True)
        self.assertEqual(len(self.log_lines()), 8)
        self.assertEqual(text.get('sel.first', 'sel.last'), chosen)
        self.assertIn(':50007 ', self.log_lines()[-1])

    def test_the_packet_log_drops_the_oldest(self):
        self.show_tab(self.g._tab_packets)
        self.window.extend(packet(i) for i in range(15))
        self.g._update_dashboard(tab_opened=True)
        self.window.extend(packet(i) for i in range(15, 30))
        self.g._update_dashboard(tab_opened=True)
        lines = self.log_lines()
        self.assertEqual(len(lines), 20)
        self.assertIn(':50010 ', lines[0])
        self.assertIn(':50029 ', lines[-1])

    def test_the_flows_table_keeps_its_selection(self):
        for i in range(5):
            self.flows[i] = flow(i, 100 * (i + 1))
        self.show_tab(self.g._tab_flows)
        self.g._update_dashboard(tab_opened=True)
        tree = self.g._flows_tree
        picked = tree.get_children()[2]
        tree.selection_set(picked)
        self.flows[0].byte_count = 10_000              # now the busiest
        del self.flows[4]
        self.g._update_dashboard(tab_opened=True)
        self.assertEqual(tree.selection(), (picked,))
        self.assertEqual(len(tree.get_children()), 4)
        self.assertEqual(tree.set(tree.get_children()[0], 'dst_ip'), '198.51.100.0')


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestSyncTree(unittest.TestCase):

    def setUp(self):
        import tkinter as tk
        from tkinter import ttk
        try:
            self.root = tk.Tk()
        except tk.TclError as e:
            self.skipTest(f'no display for Tk: {e}')
        self.root.withdraw()
        self.tree = ttk.Treeview(self.root, columns=('a',), show='headings')

    def tearDown(self):
        _test_support.destroy_tk(self)

    def test_order_values_and_removal(self):
        gui.sync_tree(self.tree, [('x', (1,)), ('y', (2,)), ('z', (3,))])
        gui.sync_tree(self.tree, [('z', (30,)), ('x', (10,))])
        self.assertEqual(self.tree.get_children(), ('z', 'x'))
        self.assertEqual(self.tree.set('z', 'a'), '30')


if __name__ == '__main__':
    unittest.main()

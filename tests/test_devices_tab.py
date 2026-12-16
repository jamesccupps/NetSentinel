"""
The desktop window's Devices tab.
=================================
It listed the 100 devices seen last while its header counted all of them, with
no note, no search, no sort and no scrollbar, and rebuilt itself every five
seconds, losing the selection. It never showed the UniFi console's names, nor
how a device's own name was learned. Addresses and MACs are documentation
values.
"""

import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from src import presentation as p  # noqa: E402

gui = _test_support.import_gui()       # None where tkinter cannot be imported

COLUMN = {c: i for i, c in enumerate(p.DEVICE_COLUMNS)}


def device(i, hostname='—', source='', packets=10, seen=None):
    return {'ip': f'192.0.2.{i}', 'mac': f'00:00:5e:00:53:{i:02x}', 'hostname': hostname,
            'hostname_source': source, 'type': 'workstation', 'confidence': f'{i}%',
            'packets': packets, 'last_seen': '10:00:00',
            'last_seen_ts': 1_800_000_000 + (seen if seen is not None else i),
            'services': [80, 443]}


class TestDeviceRows(unittest.TestCase):

    def test_the_consoles_name_beside_the_devices_own(self):
        devices = [device(1, 'printer-3', 'dhcp'), device(2, 'laptop', 'mdns'), device(3)]
        names = {'192.0.2.1': 'Front office printer'}.get
        rows, matched = p.device_rows(devices, names=lambda ip, mac: names(ip))
        by_ip = {v[COLUMN['ip']]: v for _iid, v in rows}
        self.assertEqual(by_ip['192.0.2.1'][COLUMN['name']], 'Front office printer')
        self.assertEqual(by_ip['192.0.2.1'][COLUMN['own_name']], 'printer-3 (DHCP)')
        self.assertEqual(by_ip['192.0.2.2'][COLUMN['name']], 'laptop')
        self.assertEqual(by_ip['192.0.2.3'][COLUMN['name']], '—')
        self.assertEqual(matched, 3)

    def test_a_long_console_name_is_cut(self):
        rows, _ = p.device_rows([device(1)], names=lambda ip, mac: 'x' * 5000)
        self.assertLessEqual(len(rows[0][1][COLUMN['name']]), p.DEVICE_NAME_SHOWN)

    def test_limit_search_and_count(self):
        devices = [device(i) for i in range(1, 251)]
        rows, matched = p.device_rows(devices)
        self.assertEqual((len(rows), matched), (100, 250))
        self.assertEqual(p.devices_count_note(len(rows), matched, 250), '100 of 250 listed')
        rows, matched = p.device_rows(devices, limit=None)
        self.assertEqual(p.devices_count_note(len(rows), matched, 250), 'All 250 listed')
        rows, matched = p.device_rows(devices, search='192.0.2.25')
        self.assertEqual(matched, 2)                    # .25 and .250
        self.assertEqual(p.devices_count_note(len(rows), matched, 250), '2 of 250 match')

    def test_sorts(self):
        devices = [device(10, packets=5), device(9, packets=50), device(100, packets=1)]
        ips = lambda rows: [v[COLUMN['ip']] for _i, v in rows]  # noqa: E731
        self.assertEqual(ips(p.device_rows(devices, sort=('ip', False))[0]),
                         ['192.0.2.9', '192.0.2.10', '192.0.2.100'])
        self.assertEqual(ips(p.device_rows(devices, sort=('packets', True))[0]),
                         ['192.0.2.9', '192.0.2.10', '192.0.2.100'])
        self.assertEqual(ips(p.device_rows(devices, sort=('last_seen', True))[0]),
                         ['192.0.2.100', '192.0.2.10', '192.0.2.9'])
        for column in p.DEVICE_COLUMNS:
            with self.subTest(column=column):
                self.assertEqual(len(p.device_rows(devices, sort=(column, False))[0]), 3)

    def test_the_learner_can_give_them_all(self):
        from src.device_learner import DeviceLearner
        self.assertIn('limit', DeviceLearner.get_summary.__code__.co_varnames)


@unittest.skipIf(gui is None, 'tkinter is not available')
class TestDevicesTab(unittest.TestCase):

    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError as e:           # no display (GitHub's Linux runners)
            self.skipTest(f'no display for Tk: {e}')
        self.root.withdraw()
        self.devices = [device(i, seen=i) for i in range(1, 151)]
        stats = {'is_learning': False, 'learned_domains': 0, 'learned_ips': 0,
                 'learned_beacons': 0}

        def summary(limit=100):
            ordered = sorted(self.devices, key=lambda d: -d['last_seen_ts'])
            return {'total_devices': len(self.devices), 'active_last_hour': 1,
                    'devices': ordered[:limit]}

        g = self.g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.root = self.root
        g.app = SimpleNamespace(
            device_learner=SimpleNamespace(get_summary=summary),
            baseline_whitelist=SimpleNamespace(get_stats=lambda: stats),
            unifi=SimpleNamespace(count=1, name_for=lambda ip=None, mac=None:
                                  'Lobby panel' if ip == '192.0.2.150' else None))
        g._build_devices_tab(tk.Frame(self.root))

    def tearDown(self):
        _test_support.destroy_tk(self)

    def ips(self):
        tree = self.g._devices_tree
        return [tree.set(i, 'ip') for i in tree.get_children()]

    def test_says_how_many_are_listed_and_can_list_all(self):
        self.g._devices_refresh(once=True)
        self.assertEqual(len(self.ips()), 100)
        self.assertEqual(self.g._devices_listed.cget('text'), '100 of 150 listed')
        self.g._devices_show_all.set(True)
        self.g._devices_refresh(once=True)
        self.assertEqual(len(self.ips()), 150)

    def test_the_selection_holds_across_a_refresh(self):
        self.g._devices_refresh(once=True)
        tree = self.g._devices_tree
        picked = tree.get_children()[5]
        tree.selection_set(picked)
        self.devices.append(device(200, seen=10_000))     # a new one, on top
        self.g._devices_refresh(once=True)
        self.assertEqual(tree.selection(), (picked,))
        self.assertEqual(self.ips()[0], '192.0.2.200')

    def test_search_sort_and_the_consoles_name(self):
        self.g._devices_search.set('Lobby')
        self.g._devices_refresh(once=True)
        self.assertEqual(self.ips(), ['192.0.2.150'])
        self.g._devices_search.set('')
        self.g._devices_sort_by('ip')
        self.assertEqual(self.ips()[:3], ['192.0.2.1', '192.0.2.2', '192.0.2.3'])
        self.g._devices_sort_by('ip')
        self.assertEqual(self.ips()[0], '192.0.2.150')

    def test_it_has_a_scrollbar(self):
        from tkinter import ttk
        holder = self.g._devices_tree.master
        self.assertTrue(any(isinstance(w, ttk.Scrollbar) for w in holder.winfo_children()))


if __name__ == '__main__':
    unittest.main()

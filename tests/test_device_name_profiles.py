"""
The names devices give themselves, in their profiles.
=====================================================
LanThreatMonitor.on_device_name hands over the names devices give themselves
(DHCP's host name and vendor class, mDNS, LLMNR, NetBIOS), and nothing took
them: DeviceLearner.observe_dhcp had no caller, so every device's host name
was blank. The app now connects the two. A DHCP host name outranks the others,
which are as often a service's or a Bonjour name; a later name of the same or
a better source replaces an older one. The name and where it came from are
saved with the profile, served by /api/devices (where the UniFi console's name
still wins as `name`), searched in the dashboard, and put in a NEW-DEVICE
alert's evidence when it is known by then. Review bundles leave it out, as
they do the console's names.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import reset_config  # noqa: E402

from src.device_learner import DeviceLearner  # noqa: E402
from src.ids_engine import Alert  # noqa: E402
from test_device_names import TV, TV_MAC, _Names, announce, dhcp_client  # noqa: E402

NAS, NAS_MAC = '192.168.1.20', '00:00:5e:00:53:20'


def learner(tmp):
    dl = DeviceLearner(reset_config(), net_env=SimpleNamespace(
        local_ips={'192.168.1.50'}, local_subnet='192.168.1.0/24', gateways=['192.168.1.1']))
    dl._db_path = os.path.join(tmp, 'learned_devices.json')
    return dl


class _Tmp(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ns_names_')
        self.addCleanup(shutil.rmtree, self.tmp, True)


class TestTheProfile(_Tmp):

    def test_a_dhcp_name_outranks_the_others_and_a_later_one_replaces_it(self):
        dl = learner(self.tmp)
        dl.observe_name(NAS_MAC, NAS, 'nas-bonjour', 'mdns')
        self.assertEqual((dl.get_device(ip=NAS).hostname, dl.get_device(ip=NAS).hostname_source),
                         ('nas-bonjour', 'mdns'))
        dl.observe_name(NAS_MAC, NAS, 'NAS-NETBIOS', 'netbios')     # same rank: later wins
        self.assertEqual(dl.get_device(ip=NAS).hostname, 'NAS-NETBIOS')
        dl.observe_name(NAS_MAC, NAS, 'diskstation', 'dhcp')
        dl.observe_name(NAS_MAC, NAS, 'nas-bonjour', 'mdns')          # lower: kept out
        dl.observe_name(NAS_MAC, NAS, 'NAS', 'llmnr')
        self.assertEqual((dl.get_device(ip=NAS).hostname, dl.get_device(ip=NAS).hostname_source),
                         ('diskstation', 'dhcp'))
        dl.observe_name(NAS_MAC, NAS, 'diskstation-2', 'dhcp')
        self.assertEqual(dl.get_device(ip=NAS).hostname, 'diskstation-2')

    def test_the_vendor_class_is_not_a_name(self):
        dl = learner(self.tmp)
        dl.observe_name(NAS_MAC, NAS, 'udhcp 1.36', 'dhcp-vendor-class')
        dev = dl.get_device(ip=NAS)
        self.assertEqual((dev.hostname, dev.vendor_class), ('', 'udhcp 1.36'))

    def test_only_this_networks_devices_and_only_known_sources(self):
        dl = learner(self.tmp)
        dl.observe_name(NAS_MAC, '93.184.1.20', 'far-away', 'dhcp')
        dl.observe_name(NAS_MAC, NAS, 'made-up', 'something-else')
        self.assertIsNone(dl.get_device(ip='93.184.1.20'))
        self.assertFalse(dl.get_device(ip=NAS) and dl.get_device(ip=NAS).hostname)

    def test_a_name_is_kept_short_and_plain_however_it_arrives(self):
        dl = learner(self.tmp)
        dl.observe_name(NAS_MAC, NAS, 'a\x1b[2J\r\n<b>' + 'x' * 300, 'dhcp')
        name = dl.get_device(ip=NAS).hostname
        self.assertLessEqual(len(name), 63)
        self.assertNotIn('\x1b', name)
        self.assertNotIn('\n', name)

    def test_saved_and_loaded_with_the_profile(self):
        dl = learner(self.tmp)
        dl.observe_name(NAS_MAC, NAS, 'diskstation', 'dhcp')
        dl.save()
        with open(dl._db_path, encoding='utf-8') as f:
            saved = json.load(f)
        [entry] = saved.values()
        self.assertEqual((entry['hostname'], entry['hostname_source']), ('diskstation', 'dhcp'))
        # A file anything running as the owner could have written: bounded again.
        entry['hostname'] = 'y' * 500
        with open(dl._db_path, 'w', encoding='utf-8') as f:
            json.dump(saved, f)
        loaded = learner(self.tmp)
        loaded.devices.clear()
        loaded._load()
        dev = loaded.get_device(ip=NAS)
        self.assertEqual((len(dev.hostname), dev.hostname_source), (63, 'dhcp'))
        self.assertEqual(loaded.get_summary()['devices'][0]['hostname_source'], 'dhcp')


class TestTheApp(_Names):

    def test_the_lan_monitors_names_reach_the_profiles(self):
        from src.app import NetSentinelApp
        ids, _ = self.engine(created=0)
        tmp = tempfile.mkdtemp(prefix='ns_names_')
        self.addCleanup(shutil.rmtree, tmp, True)
        app = NetSentinelApp.__new__(NetSentinelApp)
        app.ids_engine, app.device_learner = ids, learner(tmp)
        app._connect_device_names()
        ids.inspect_packet(dhcp_client(3, requested=TV, hostname=b'Living-Room-TV',
                                       vendor=b'android-dhcp-14'))
        ids.inspect_packet(announce(['Bedroom.local']))
        dev = app.device_learner.get_device(ip=TV)
        self.assertEqual((dev.hostname, dev.hostname_source, dev.vendor_class),
                         ('Living-Room-TV', 'dhcp', 'android-dhcp-14'))
        self.assertEqual(dev.mac, TV_MAC)

    def test_the_app_connects_them_when_it_starts(self):
        import inspect
        from src.app import NetSentinelApp
        self.assertIn('self._connect_device_names()', inspect.getsource(NetSentinelApp.__init__))

    def test_a_new_devices_alert_carries_its_own_name_when_known(self):
        from src.app import NetSentinelApp
        tmp = tempfile.mkdtemp(prefix='ns_names_')
        self.addCleanup(shutil.rmtree, tmp, True)
        app = NetSentinelApp.__new__(NetSentinelApp)
        app.unifi = None
        app.device_learner = learner(tmp)
        app.device_learner.observe_name(TV_MAC, TV, 'Living-Room-TV', 'dhcp')
        alert = Alert('NEW-DEVICE', 'LOW', 'New Device on the Network', 'd', src_ip=TV,
                      evidence={'mac': TV_MAC, 'ip_address': TV})
        app._name_devices(alert)
        self.assertEqual((alert.evidence['device_name'], alert.evidence['device_name_source']),
                         ('Living-Room-TV', 'dhcp'))
        unknown = Alert('NEW-DEVICE', 'LOW', 't', 'd', src_ip=NAS,
                        evidence={'mac': NAS_MAC, 'ip_address': NAS})
        app._name_devices(unknown)
        self.assertNotIn('device_name', unknown.evidence)

    def test_review_bundles_leave_the_name_out(self):
        from src import review
        self.assertTrue({'device_name', 'device_name_source'} <= review._DROP_KEYS)


from test_headless import _ApiTestCase  # noqa: E402


class TestDevicesPage(_ApiTestCase):

    def serve(self, unifi=None):
        tmp = tempfile.mkdtemp(prefix='ns_names_')
        self.addCleanup(shutil.rmtree, tmp, True)
        dl = learner(tmp)
        dl.observe_name(TV_MAC, TV, 'Living-Room-TV', 'dhcp')
        dl.observe_name(NAS_MAC, NAS, 'nas-bonjour', 'mdns')
        self.app.device_learner = dl
        self.app.unifi = unifi
        return {d['ip']: d for d in self.get_json('/api/devices')['devices']}

    def test_the_devices_own_name_is_the_name_without_a_console(self):
        devices = self.serve()
        self.assertEqual((devices[TV]['name'], devices[TV]['hostname'],
                          devices[TV]['hostname_source']),
                         ('Living-Room-TV', 'Living-Room-TV', 'dhcp'))
        self.assertEqual(devices[NAS]['name'], 'nas-bonjour')

    def test_the_consoles_name_still_wins(self):
        class Console:
            count = 1

            def client_for(self, ip=None, mac=None):
                return {'name': 'Den TV', 'connection': 'wired'} if ip == TV else None
        devices = self.serve(Console())
        self.assertEqual((devices[TV]['name'], devices[TV]['hostname']),
                         ('Den TV', 'Living-Room-TV'))
        self.assertEqual(devices[NAS]['name'], 'nas-bonjour')


class TestTheDashboard(unittest.TestCase):

    def test_the_device_search_finds_either_name(self):
        from src import headless
        with open(os.path.join(headless.WEBUI_DIR, 'app.js'), encoding='utf-8') as f:
            js = f.read()
        self.assertIn('[x.ip, x.name, x.hostname, x.mac]', js)
        self.assertIn('x.hostname_source', js)


if __name__ == '__main__':
    unittest.main()

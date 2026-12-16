"""
Sweeps of the LAN: one host looking for who is there.
=====================================================
An ARP sweep (nmap -sn, arp-scan, netdiscover) asks the whole range "who has
this address?" in a few seconds; nothing counted the targets of the ARP
requests every host on the segment hears. A sweep of one port across hosts
(every web interface, every SSH server) was caught only on the five ports
LATERAL-MOVEMENT watches.

What tells a sweep from a busy host is where it reaches: a sweep asks for
addresses nobody uses, which never send anything. A home-automation server
restarting, or polling thirty plugs on port 80, reaches only devices that are
there and talk. So each rule wants many targets in a short time and many of
them silent, which this program can only say after it has listened for a few
minutes. The gateway refreshing its neighbor table and this PC's own network
audit are not sweeps.
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from test_lan_threats import _Lan, arp, pkt  # noqa: E402

T0 = 1_790_000_000.0
GATEWAY, GW_MAC = '192.168.1.1', '00:00:5e:00:53:01'
PC = '192.168.1.50'
SCANNER, SCANNER_MAC = '192.168.1.66', '00:00:5e:00:53:66'
HA, HA_MAC = '192.168.1.197', '00:00:5e:00:53:97'
BROADCAST = 'ff:ff:ff:ff:ff:ff'
# The devices that are there: 192.168.1.100 to .139, each heard from.
LIVE = [f'192.168.1.{i}' for i in range(100, 140)]


def who_has(src, mac, target, ts, dst_mac=BROADCAST):
    """An ARP request, broadcast as one for an address not in the asker's cache is."""
    return pkt(ts=ts, protocol='ARP', src_ip=src, dst_ip=target, arp_op=1, arp_hwsrc=mac,
               src_mac=mac, dst_mac=dst_mac)


def syn(src, dst, port, ts, sport=40000):
    return pkt(ts=ts, protocol='TCP', src_ip=src, dst_ip=dst, src_port=sport, dst_port=port,
               flags='S', src_mac='00:00:5e:00:53:20', dst_mac='00:00:5e:00:53:21')


def hear_the_network(ids, ts=T0):
    """Ten minutes of the devices that are there announcing themselves."""
    for i, ip in enumerate(LIVE):
        ids.inspect_packet(arp(ip, f'00:00:5e:00:53:{i + 0x30:02x}', ts=ts + i,
                               target=GATEWAY, op=1))
    ids.inspect_packet(arp(GATEWAY, GW_MAC, ts=ts + 600, target=PC))
    return ts + 600


class _Sweeps(_Lan):

    def setUp(self):
        super().setUp()
        self.env.gateways = [GATEWAY]
        self.env.local_ips = [PC]

    def listening(self):
        ids, alerts = self.engine(created=0)
        return ids, alerts, hear_the_network(ids)

    @staticmethod
    def raised(alerts, rule):
        return [a for a in alerts if a.rule_id == rule]


class TestArpSweep(_Sweeps):

    def test_asking_for_the_whole_range_is_a_sweep(self):
        ids, alerts, t = self.listening()
        for i in range(2, 255):
            ids.inspect_packet(who_has(SCANNER, SCANNER_MAC, f'192.168.1.{i}', t + i * 0.01))
        [alert] = self.raised(alerts, 'ARP-SWEEP')
        self.assertEqual(alert.severity, 'MEDIUM')
        self.assertEqual(alert.evidence['mac'], SCANNER_MAC)
        self.assertGreaterEqual(alert.evidence['silent_addresses'], 12)

    def test_a_slow_sweep_within_the_minute_is_one_too(self):
        ids, alerts, t = self.listening()
        for i in range(2, 60):
            ids.inspect_packet(who_has(SCANNER, SCANNER_MAC, f'192.168.1.{i}', t + i))
        self.assertTrue(self.raised(alerts, 'ARP-SWEEP'))

    def test_a_host_reaching_the_devices_that_are_there_is_not(self):
        """Home Assistant restarting: its cache is empty and it polls forty
        devices at once, every one of which talks."""
        ids, alerts, t = self.listening()
        for i, ip in enumerate(LIVE):
            ids.inspect_packet(who_has(HA, HA_MAC, ip, t + i * 0.05))
        self.assertEqual(self.raised(alerts, 'ARP-SWEEP'), [])

    def test_a_few_silent_addresses_among_them_are_not(self):
        """Devices unplugged since: their addresses are asked for and never answer."""
        ids, alerts, t = self.listening()
        for i, ip in enumerate(LIVE + [f'192.168.1.{i}' for i in range(200, 211)]):
            ids.inspect_packet(who_has(HA, HA_MAC, ip, t + i * 0.05))
        self.assertEqual(self.raised(alerts, 'ARP-SWEEP'), [])

    def test_the_gateway_refreshing_its_neighbor_table_is_not(self):
        """A router asks for every address it routes to, its DHCP pool's
        empty ones included, and keeps asking."""
        ids, alerts, t = self.listening()
        for rnd in range(3):
            for i in range(2, 255):
                ids.inspect_packet(who_has(GATEWAY, GW_MAC, f'192.168.1.{i}',
                                           t + rnd * 30 + i * 0.01))
        self.assertEqual(self.raised(alerts, 'ARP-SWEEP'), [])

    def test_the_gateways_mac_from_another_of_its_addresses_is_not(self):
        ids, alerts, t = self.listening()
        for i in range(2, 255):
            ids.inspect_packet(who_has('192.168.1.254', GW_MAC, f'192.168.1.{i}', t + i * 0.01))
        self.assertEqual(self.raised(alerts, 'ARP-SWEEP'), [])

    def test_this_pcs_own_network_audit_is_not(self):
        ids, alerts, t = self.listening()
        with mock.patch('src.audit.is_running', return_value=True):
            for i in range(2, 255):
                ids.inspect_packet(who_has(PC, '00:00:5e:00:53:50', f'192.168.1.{i}',
                                           t + i * 0.01))
        self.assertEqual(self.raised(alerts, 'ARP-SWEEP'), [])

    def test_nor_its_last_requests_just_after_the_audit_ends(self):
        ids, alerts, t = self.listening()
        with mock.patch('src.audit.is_running', return_value=True):
            ids.inspect_packet(who_has(PC, '00:00:5e:00:53:50', '192.168.1.2', t))
        for i in range(3, 255):
            ids.inspect_packet(who_has(PC, '00:00:5e:00:53:50', f'192.168.1.{i}',
                                       t + 5 + i * 0.01))
        self.assertEqual(self.raised(alerts, 'ARP-SWEEP'), [])

    def test_this_pc_sweeping_with_no_audit_running_is(self):
        ids, alerts, t = self.listening()
        with mock.patch('src.audit.is_running', return_value=False):
            for i in range(2, 255):
                ids.inspect_packet(who_has(PC, '00:00:5e:00:53:50', f'192.168.1.{i}',
                                           t + i * 0.01))
        self.assertTrue(self.raised(alerts, 'ARP-SWEEP'))

    def test_unicast_requests_refresh_a_cache_and_are_not_counted(self):
        """A host checking an entry it has asks the MAC it knows, not everyone."""
        ids, alerts, t = self.listening()
        for i in range(2, 255):
            ids.inspect_packet(who_has(SCANNER, SCANNER_MAC, f'192.168.1.{i}', t + i * 0.01,
                                       dst_mac='00:00:5e:00:53:21'))
        self.assertEqual(self.raised(alerts, 'ARP-SWEEP'), [])

    def test_nothing_is_judged_before_the_network_has_been_heard(self):
        """Just started, every device is silent so far: Home Assistant
        restarting then would look like a sweep."""
        ids, alerts = self.engine(created=0)
        for i, ip in enumerate(LIVE):
            ids.inspect_packet(who_has(HA, HA_MAC, ip, T0 + i * 0.05))
        self.assertEqual(self.raised(alerts, 'ARP-SWEEP'), [])

    def test_a_capture_file_is_judged_from_its_start(self):
        from src.lan_threats import LanThreatMonitor
        lan = LanThreatMonitor(None, net_env=self.env, offline=True)
        found = []
        for i in range(2, 255):
            found += lan.observe(who_has(SCANNER, SCANNER_MAC, f'192.168.1.{i}', T0 + i * 0.01),
                                 T0 + i * 0.01)
        self.assertIn('ARP-SWEEP', [f['rule_id'] for f in found])

    def test_what_is_kept_stays_bounded(self):
        ids, _, t = self.listening()
        for k in range(3):
            for i in range(65536 // 64):
                ids.inspect_packet(who_has(f'10.{k}.{i // 256}.{i % 256}',
                                           f'00:00:5e:00:{k:02x}:{i % 256:02x}',
                                           f'10.9.{i // 256}.{i % 256}', t + i))
        self.assertLessEqual(len(ids.lan._arp_asks), 1024)
        self.assertTrue(all(len(v) <= 512 for v in ids.lan._arp_asks.values()))


class TestPortSweep(_Sweeps):

    def sweep(self, ids, t, port=8080, src=SCANNER, hosts=range(2, 255), flags='S'):
        for i in hosts:
            p = syn(src, f'192.168.1.{i}', port, t + i * 0.01)
            p.flags = flags
            ids.inspect_packet(p)

    def test_one_port_across_the_range_is_a_sweep(self):
        ids, alerts, t = self.listening()
        self.sweep(ids, t)
        [alert] = self.raised(alerts, 'PORT-SWEEP')
        self.assertEqual(alert.severity, 'MEDIUM')
        self.assertEqual((alert.evidence['source_ip'], alert.evidence['port']), (SCANNER, 8080))
        self.assertGreaterEqual(alert.evidence['silent_hosts'], 12)

    def test_on_any_port(self):
        for port in (22, 23, 80, 443, 8443, 1883, 50000):
            ids, alerts, t = self.listening()
            self.sweep(ids, t, port=port)
            self.assertTrue(self.raised(alerts, 'PORT-SWEEP'), port)

    def test_polling_the_devices_that_are_there_is_not(self):
        """Home Assistant asking forty plugs for their state every 30 seconds,
        and a few it still has that are unplugged."""
        ids, alerts, t = self.listening()
        gone = [f'192.168.1.{i}' for i in range(200, 211)]
        for rnd in range(20):
            for i, ip in enumerate(LIVE + gone):
                ids.inspect_packet(syn(HA, ip, 80, t + rnd * 30 + i * 0.05, sport=41000 + i))
        self.assertEqual(self.raised(alerts, 'PORT-SWEEP'), [])

    def test_the_lateral_movement_ports_are_that_rules(self):
        ids, alerts, t = self.listening()
        self.sweep(ids, t, port=445)
        self.assertEqual(self.raised(alerts, 'PORT-SWEEP'), [])
        self.assertTrue(self.raised(alerts, 'LATERAL-MOVEMENT'))

    def test_only_connection_attempts_count(self):
        ids, alerts, t = self.listening()
        self.sweep(ids, t, flags='SA')
        self.sweep(ids, t + 1, flags='A')
        self.sweep(ids, t + 2, flags='R')
        self.assertEqual(self.raised(alerts, 'PORT-SWEEP'), [])

    def test_this_pcs_own_network_audit_is_not(self):
        ids, alerts, t = self.listening()
        with mock.patch('src.audit.is_running', return_value=True):
            self.sweep(ids, t, src=PC, port=22)
        self.assertEqual(self.raised(alerts, 'PORT-SWEEP'), [])

    def test_nothing_is_judged_before_the_network_has_been_heard(self):
        ids, alerts = self.engine(created=0)
        for i, ip in enumerate(LIVE):
            ids.inspect_packet(syn(HA, ip, 80, T0 + i * 0.05))
        self.assertEqual(self.raised(alerts, 'PORT-SWEEP'), [])

    def test_what_is_kept_stays_bounded(self):
        ids, _, t = self.listening()
        for i in range(6000):
            ids.inspect_packet(syn(f'10.1.{i // 256}.{i % 256}', f'10.2.{i % 200}.{i % 250}',
                                   1000 + i % 7, t + i))
        self.assertLessEqual(len(ids.lan._port_sweeps), 4096)


if __name__ == '__main__':
    unittest.main()

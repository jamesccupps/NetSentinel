"""
IPv6 on the LAN: routers, DHCPv6, and who answers for the router.
==================================================================
On a network that runs IPv4 only, every Windows host still asks for IPv6
routers and DHCPv6, and takes the first answer: that is mitm6. The rogue-router
and rogue-DHCPv6 rules learned the sender whenever their list was empty, which
on exactly that network is always, so the attacker was trusted in silence,
weeks after the baseline. Now the baseline is the only time anything is
learned, and an unknown router or server after it is reported even when none
was known before (DHCP too, where no server is configured).

A router advertisement behind a Hop-by-Hop or Destination Options header was
not typed as ICMPv6 at all, so the rule never saw it: hosts accept those, and
it is how RA Guard on a switch is got round (RFC 7113).
"""

import os
import sys
import time
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import SCAPY_REAL, reset_config  # noqa: E402

from test_lan_threats import _Lan, arp, dhcp_payload, pkt  # noqa: E402

GATEWAY, GW_MAC = '192.168.1.1', '00:00:5e:00:53:01'
GW_V6, EVIL_V6, EVIL_MAC = 'fe80::1', 'fe80::66', '00:00:5e:00:53:66'
OTHER_V6, OTHER_MAC = 'fe80::7', '00:00:5e:00:53:07'
PC_V6, PC_MAC = 'fe80::50', '00:00:5e:00:53:50'


def advert(src=EVIL_V6, mac=EVIL_MAC, ts=None):
    return pkt(ts=ts, protocol='ICMPv6', icmp_type=134, src_ip=src, dst_ip='ff02::1',
               src_mac=mac)


def dhcpv6_reply(src=EVIL_V6, mac=EVIL_MAC, ts=None, kind=7):
    payload = bytes([kind]) + b'abc'
    return pkt(ts=ts, protocol='UDP', src_port=547, dst_port=546, src_ip=src, dst_ip=PC_V6,
               src_mac=mac, _raw_payload=payload, payload_size=len(payload))


def dhcp_offer(server, mac=EVIL_MAC, ts=None):
    return pkt(ts=ts, protocol='UDP', src_ip=server, dst_ip='255.255.255.255', src_port=67,
               dst_port=68, src_mac=mac, _raw_payload=dhcp_payload(2, server), payload_size=300)


class TestOnlyTheBaselineLearns(_Lan):

    def past_baseline(self, ids):
        ids.lan.state['created'] = 0

    def test_the_first_router_ever_seen_after_the_baseline_is_reported(self):
        """An IPv4-only network: no router was ever learned, and none is now."""
        ids, alerts = self.engine(created=0)
        ids.inspect_packet(advert())
        [alert] = [a for a in alerts if a.rule_id == 'ROGUE-RA']
        self.assertEqual((alert.severity, alert.evidence['router_mac']), ('HIGH', EVIL_MAC))
        self.assertEqual(ids.lan.state['routers'], [])

    def test_a_router_seen_during_the_baseline_is_known_after_it(self):
        ids, alerts = self.engine(created=time.time())
        ids.inspect_packet(advert(GW_V6, OTHER_MAC))
        self.past_baseline(ids)
        ids.inspect_packet(advert(GW_V6, OTHER_MAC))
        self.assertNotIn('ROGUE-RA', self.rules(alerts))
        ids.inspect_packet(advert())
        self.assertIn('ROGUE-RA', self.rules(alerts))

    def test_the_gateway_turning_ipv6_on_later_is_not_rogue(self):
        """Its advertisements and DHCPv6 answers come from the MAC pinned for it."""
        ids, alerts = self.engine(created=0)
        ids.inspect_packet(arp(GATEWAY, GW_MAC))
        ids.inspect_packet(advert(GW_V6, GW_MAC))
        ids.inspect_packet(dhcpv6_reply(GW_V6, GW_MAC))
        self.assertEqual([r for r in self.rules(alerts) if r.startswith('ROGUE')], [])

    def test_the_first_dhcpv6_server_ever_seen_after_the_baseline_is_reported(self):
        """mitm6: the answer to the DHCPv6 request Windows sends on every network."""
        ids, alerts = self.engine(created=0)
        ids.inspect_packet(dhcpv6_reply())
        [alert] = [a for a in alerts if a.rule_id == 'ROGUE-DHCPV6']
        self.assertEqual((alert.severity, alert.evidence['server_mac']), ('HIGH', EVIL_MAC))
        self.assertEqual(ids.lan.state['dhcpv6_servers'], [])

    def test_a_dhcpv6_server_seen_during_the_baseline_is_known_after_it(self):
        ids, alerts = self.engine(created=time.time())
        ids.inspect_packet(dhcpv6_reply(OTHER_V6, OTHER_MAC))
        self.past_baseline(ids)
        ids.inspect_packet(dhcpv6_reply(OTHER_V6, OTHER_MAC, kind=2))
        self.assertNotIn('ROGUE-DHCPV6', self.rules(alerts))
        ids.inspect_packet(dhcpv6_reply())
        self.assertIn('ROGUE-DHCPV6', self.rules(alerts))

    def unconfigured(self):
        """A PC with a fixed address: no DHCP server of its own to go by."""
        return SimpleNamespace(**dict(vars(self.env), dhcp_servers=[]))

    def test_with_no_dhcp_server_configured_the_first_after_the_baseline_is_reported(self):
        ids, alerts = self.engine(env=self.unconfigured(), created=0)
        ids.inspect_packet(dhcp_offer('192.168.1.66'))
        self.assertIn('ROGUE-DHCP', self.rules(alerts))
        self.assertEqual(ids.lan.state['dhcp_servers'], [])

    def test_with_no_dhcp_server_configured_the_gateway_and_the_baselines_are_known(self):
        ids, alerts = self.engine(env=self.unconfigured(), created=time.time())
        ids.inspect_packet(dhcp_offer('192.168.1.5', mac=OTHER_MAC))
        self.past_baseline(ids)
        ids.inspect_packet(dhcp_offer('192.168.1.5', mac=OTHER_MAC))
        ids.inspect_packet(dhcp_offer(GATEWAY, mac=GW_MAC))
        self.assertNotIn('ROGUE-DHCP', self.rules(alerts))

    def test_a_capture_file_has_no_history_to_judge_by(self):
        from src.lan_threats import LanThreatMonitor
        lan = LanThreatMonitor(reset_config(), net_env=self.unconfigured(), offline=True)
        found = []
        for p in (advert(ts=1000.0), dhcpv6_reply(ts=1001.0),
                  dhcp_offer('192.168.1.66', ts=1002.0)):
            found += lan.observe(p, p.timestamp)
        self.assertEqual([f['rule_id'] for f in found], [])


@unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
class TestAdvertsBehindExtensionHeaders(unittest.TestCase):

    def info(self, *layers):
        from scapy.all import Ether, IPv6
        from src.capture import CaptureEngine
        frame = Ether(src=EVIL_MAC, dst='33:33:00:00:00:01') / IPv6(src=EVIL_V6, dst='ff02::1')
        for layer in layers:
            frame = frame / layer
        return CaptureEngine(reset_config())._extract_packet_info(Ether(bytes(frame)))

    def typed(self, *layers):
        info = self.info(*layers)
        return info.protocol, info.icmp_type

    def test_a_plain_advertisement(self):
        from scapy.all import ICMPv6ND_RA
        self.assertEqual(self.typed(ICMPv6ND_RA()), ('ICMPv6', 134))

    def test_behind_hop_by_hop_or_destination_options_or_both(self):
        from scapy.all import ICMPv6ND_RA, IPv6ExtHdrDestOpt, IPv6ExtHdrHopByHop
        for headers in ((IPv6ExtHdrHopByHop(),), (IPv6ExtHdrDestOpt(),),
                        (IPv6ExtHdrHopByHop(), IPv6ExtHdrDestOpt()),
                        (IPv6ExtHdrDestOpt(), IPv6ExtHdrDestOpt(), IPv6ExtHdrDestOpt())):
            with self.subTest(headers=[type(h).__name__ for h in headers]):
                self.assertEqual(self.typed(*headers, ICMPv6ND_RA()), ('ICMPv6', 134))

    def test_in_a_first_fragment_but_not_a_later_one(self):
        from scapy.all import ICMPv6ND_RA, IPv6ExtHdrFragment, Raw
        self.assertEqual(self.typed(IPv6ExtHdrFragment(offset=0, m=1, nh=58), ICMPv6ND_RA()),
                         ('ICMPv6', 134))
        # A later fragment carries the middle of a message: its first byte is no type.
        self.assertEqual(self.typed(IPv6ExtHdrFragment(offset=8, nh=58), Raw(b'\x86' * 16)),
                         ('IPv6/Other', -1))

    def test_what_else_rides_behind_them_is_still_what_it_is(self):
        from scapy.all import ICMPv6MLReport2, IPv6ExtHdrHopByHop, Raw, TCP, UDP
        from scapy.layers.inet6 import RouterAlert
        self.assertEqual(self.typed(IPv6ExtHdrHopByHop(), TCP(sport=40000, dport=443))[0], 'TCP')
        self.assertEqual(self.typed(IPv6ExtHdrHopByHop(), UDP(sport=40000, dport=53) /
                                    Raw(b'x' * 20))[0], 'UDP')
        # Multicast listener reports carry a router-alert option: every IPv6 host sends them.
        self.assertEqual(self.typed(IPv6ExtHdrHopByHop(options=[RouterAlert()]),
                                    ICMPv6MLReport2()), ('ICMPv6', 143))

    def test_headers_that_lead_nowhere(self):
        from scapy.all import IPv6ExtHdrHopByHop, Raw
        self.assertEqual(self.typed(IPv6ExtHdrHopByHop(nh=59)), ('IPv6/Other', -1))
        chain = [IPv6ExtHdrHopByHop() for _ in range(30)]
        self.assertEqual(self.typed(*chain, Raw(b'\x86' * 8))[0], 'IPv6/Other')

    def test_a_hidden_advertisement_reaches_the_rule(self):
        from scapy.all import ICMPv6ND_RA, IPv6ExtHdrDestOpt, IPv6ExtHdrHopByHop
        from src.lan_threats import LanThreatMonitor
        lan = LanThreatMonitor(reset_config(), net_env=None, state_path=None)
        lan.state['created'] = 0
        info = self.info(IPv6ExtHdrHopByHop(), IPv6ExtHdrDestOpt(), ICMPv6ND_RA())
        self.assertEqual([f['rule_id'] for f in lan.observe(info, info.timestamp)
                          if f['rule_id'] != 'NEW-DEVICE'], ['ROGUE-RA'])


if __name__ == '__main__':
    unittest.main()

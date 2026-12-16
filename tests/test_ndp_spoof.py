"""
Neighbor-advertisement spoofing: ARP spoofing's IPv6 form.
==========================================================
IPv6 hosts learn a neighbor's MAC from its neighbor advertisements, and one
with the Override flag replaces what they had. Sending them for the router's
address (parasite6, bettercap's ndp.spoof) puts the sender in the middle of
every host's IPv6 traffic, as ARP spoofing the gateway does for IPv4. The
capture typed these as ICMPv6 136 and nothing read them.

The IPv6 router's MAC is pinned from its advertisements, once it is a router
this network knows, and kept across restarts. A claim to its address from
another MAC counts only when made twice within two minutes, as in ARP: a
spoofer repeats itself to keep caches poisoned. Failover MACs move by design,
the IPv4 gateway's pinned MAC is the router itself, and a router unheard for
a day of this run is taken as replaced.
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import SCAPY_REAL, reset_config  # noqa: E402

from test_ipv6_lan import (EVIL_MAC, EVIL_V6, GATEWAY, GW_MAC, GW_V6, OTHER_MAC,  # noqa: E402
                           advert)
from test_lan_threats import _Lan, arp, pkt  # noqa: E402

T0 = 1_790_000_000.0
VRRP6_MAC = '00:00:5e:00:02:01'


def neighbor_advert(target=GW_V6, lladdr=EVIL_MAC, mac=None, ts=None, override=True,
                    src=None):
    """A neighbor advertisement as the capture hands it over."""
    return pkt(ts=ts, protocol='ICMPv6', icmp_type=136, src_ip=src or target,
               dst_ip='ff02::1', src_mac=mac or lladdr or EVIL_MAC,
               nd_advert=(target, lladdr, override))


class _Ndp(_Lan):

    def with_router(self, ts=T0, mac=GW_MAC):
        """Past the baseline, the IPv4 gateway pinned and advertising IPv6 too."""
        ids, alerts = self.engine(created=0)
        ids.inspect_packet(arp(GATEWAY, GW_MAC, ts=ts))
        ids.inspect_packet(advert(GW_V6, mac, ts=ts + 1))
        return ids, alerts

    @staticmethod
    def raised(alerts, rule='NDP-SPOOF'):
        return [a for a in alerts if a.rule_id == rule]


class TestNeighborAdvertSpoofing(_Ndp):

    def test_the_routers_mac_is_pinned_from_its_advertisements(self):
        ids, _ = self.with_router()
        self.assertEqual(ids.lan.state['gateway6_macs'][GW_V6]['mac'], GW_MAC)

    def test_claiming_the_routers_address_twice_is_spoofing(self):
        ids, alerts = self.with_router()
        ids.inspect_packet(neighbor_advert(ts=T0 + 10))
        self.assertEqual(self.raised(alerts), [])
        ids.inspect_packet(neighbor_advert(ts=T0 + 12))
        [alert] = self.raised(alerts)
        self.assertEqual(alert.severity, 'HIGH')
        self.assertEqual((alert.evidence['expected_mac'], alert.evidence['new_mac']),
                         (GW_MAC, EVIL_MAC))

    def test_a_claim_made_once_is_not(self):
        """A device rejoining, or an old answer, as ARP's "claimed twice"."""
        ids, alerts = self.with_router()
        ids.inspect_packet(neighbor_advert(ts=T0 + 10))
        ids.inspect_packet(neighbor_advert(ts=T0 + 10 + 600))
        self.assertEqual(self.raised(alerts), [])

    def test_the_routers_own_advertisements_are_not(self):
        ids, alerts = self.with_router()
        for i in range(5):
            ids.inspect_packet(neighbor_advert(lladdr=GW_MAC, ts=T0 + 10 + i))
        self.assertEqual(self.raised(alerts), [])

    def test_failover_macs_move_by_design(self):
        ids, alerts = self.with_router()
        for i in range(3):
            ids.inspect_packet(neighbor_advert(lladdr=VRRP6_MAC, ts=T0 + 10 + i))
        self.assertEqual(self.raised(alerts), [])

    def test_the_ipv4_gateways_mac_is_the_router_itself(self):
        """An IPv6 router pinned on another MAC, answered for by the gateway."""
        ids, alerts = self.with_router(mac=OTHER_MAC)
        ids.lan.state['created'] = time.time()
        ids.inspect_packet(advert(GW_V6, OTHER_MAC, ts=T0 + 2))
        ids.lan.state['created'] = 0
        for i in range(3):
            ids.inspect_packet(neighbor_advert(lladdr=GW_MAC, ts=T0 + 10 + i))
        self.assertEqual(self.raised(alerts), [])

    def test_without_override_or_a_link_layer_address_nothing_changes_hands(self):
        """Hosts keep the entry they have unless told to override it, and an
        advertisement without the address leaves them nothing to learn."""
        ids, alerts = self.with_router()
        for i in range(3):
            ids.inspect_packet(neighbor_advert(override=False, ts=T0 + 10 + i))
            ids.inspect_packet(neighbor_advert(lladdr='', mac=EVIL_MAC, ts=T0 + 20 + i))
        self.assertEqual(self.raised(alerts), [])

    def test_only_the_routers_address_is_pinned(self):
        """Other hosts' addresses: privacy addresses come and go."""
        ids, alerts = self.with_router()
        for i in range(3):
            ids.inspect_packet(neighbor_advert(target='fe80::20', ts=T0 + 10 + i))
        self.assertEqual(self.raised(alerts), [])

    def test_a_rogue_router_is_not_pinned(self):
        ids, alerts = self.engine(created=0)
        ids.inspect_packet(advert(EVIL_V6, EVIL_MAC, ts=T0))
        self.assertIn('ROGUE-RA', self.rules(alerts))
        self.assertEqual(ids.lan.state['gateway6_macs'], {})

    def test_the_pin_is_kept_across_restarts(self):
        ids, _ = self.with_router()
        ids.lan.save(force=True)
        restarted, alerts = self.engine(created=0)
        restarted.inspect_packet(neighbor_advert(ts=T0 + 10))
        restarted.inspect_packet(neighbor_advert(ts=T0 + 11))
        self.assertTrue(self.raised(alerts))

    def test_a_router_unheard_for_a_day_was_replaced(self):
        now = time.time()
        ids, alerts = self.with_router(ts=now)
        ids.inspect_packet(neighbor_advert(lladdr=OTHER_MAC, ts=now + 2 * 86400))
        ids.inspect_packet(neighbor_advert(lladdr=OTHER_MAC, ts=now + 2 * 86400 + 5))
        self.assertEqual(self.raised(alerts), [])
        [changed] = self.raised(alerts, 'NDP-GATEWAY-CHANGED')
        self.assertEqual(changed.severity, 'MEDIUM')
        self.assertEqual(ids.lan.state['gateway6_macs'][GW_V6]['mac'], OTHER_MAC)

    def test_hostile_values_never_raise(self):
        ids, _ = self.with_router()
        for bad in (None, (), ('x',), (GW_V6, None, True), (None, None, None),
                    (GW_V6, 'zz:zz', True), (5, 6, 7)):
            ids.inspect_packet(pkt(ts=T0 + 10, protocol='ICMPv6', icmp_type=136,
                                   src_ip=GW_V6, dst_ip='ff02::1', src_mac=EVIL_MAC,
                                   nd_advert=bad))


@unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
class TestTheCaptureReadsThem(unittest.TestCase):

    def info(self, frame):
        from scapy.all import Ether
        from src.capture import CaptureEngine
        return CaptureEngine(reset_config())._extract_packet_info(Ether(bytes(frame)))

    def frame(self, *layers):
        from scapy.all import Ether, IPv6
        out = Ether(src=EVIL_MAC, dst='33:33:00:00:00:01') / IPv6(src=GW_V6, dst='ff02::1')
        for layer in layers:
            out = out / layer
        return out

    def test_target_link_layer_address_and_override(self):
        from scapy.all import ICMPv6ND_NA, ICMPv6NDOptDstLLAddr
        info = self.info(self.frame(ICMPv6ND_NA(tgt=GW_V6, R=1, S=0, O=1),
                                    ICMPv6NDOptDstLLAddr(lladdr=EVIL_MAC)))
        self.assertEqual((info.protocol, info.icmp_type), ('ICMPv6', 136))
        self.assertEqual(info.nd_advert, (GW_V6, EVIL_MAC, True))

    def test_without_the_option_or_the_flag(self):
        from scapy.all import ICMPv6ND_NA
        info = self.info(self.frame(ICMPv6ND_NA(tgt=GW_V6, O=0)))
        self.assertEqual(info.nd_advert, (GW_V6, '', False))

    def test_behind_extension_headers(self):
        from scapy.all import ICMPv6ND_NA, ICMPv6NDOptDstLLAddr, IPv6ExtHdrDestOpt
        info = self.info(self.frame(IPv6ExtHdrDestOpt(), ICMPv6ND_NA(tgt=GW_V6, O=1),
                                    ICMPv6NDOptDstLLAddr(lladdr=EVIL_MAC)))
        self.assertEqual(info.nd_advert, (GW_V6, EVIL_MAC, True))

    def test_truncated_or_other_messages_carry_none(self):
        from scapy.all import ICMPv6ND_NS, Raw
        self.assertIsNone(self.info(self.frame(ICMPv6ND_NS(tgt=GW_V6))).nd_advert)
        cut = bytes([136, 0, 0, 0, 0x20, 0, 0, 0, 0xfe, 0x80, 0, 0])   # stops in the target
        from scapy.all import Ether, IPv6
        frame = Ether(src=EVIL_MAC, dst='33:33:00:00:00:01') / \
            IPv6(src=GW_V6, dst='ff02::1', nh=58) / Raw(cut)
        self.assertIsNone(self.info(frame).nd_advert)

    def test_a_spoofer_on_the_wire_reaches_the_rule(self):
        from scapy.all import ICMPv6ND_NA, ICMPv6NDOptDstLLAddr
        case = TestNeighborAdvertSpoofing('test_claiming_the_routers_address_twice_is_spoofing')
        case.setUp()
        self.addCleanup(case.doCleanups)
        ids, alerts = case.with_router()
        for i in range(2):
            info = self.info(self.frame(ICMPv6ND_NA(tgt=GW_V6, R=1, O=1),
                                        ICMPv6NDOptDstLLAddr(lladdr=EVIL_MAC)))
            info.timestamp = T0 + 10 + i
            ids.inspect_packet(info)
        self.assertTrue(_Ndp.raised(alerts))


if __name__ == '__main__':
    unittest.main()

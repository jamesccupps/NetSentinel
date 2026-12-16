"""
Which end of a UDP exchange is the server.
==========================================
In host mode capture filled PacketInfo.server_port for TCP only (TcpRoles).
For UDP it stayed 0, which the rules that name a service by its port read as
"either end may be the service": a DNS answer from a public resolver's port 53
to this PC's own port 65535 was a HIGH "Connection to known bad port 65535".
65535 is on the default list and inside the range Windows picks its own ports
from. Now the end the first packet went to is the server (capture.UdpRoles).
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import SCAPY_REAL, reset_config  # noqa: E402

from test_third_review import T0, udp  # noqa: E402

PC, RESOLVER, OUTSIDE = '192.168.10.32', '198.51.100.53', '203.0.113.9'
PC_MAC, GW_MAC = '00:00:5e:00:53:32', '00:00:5e:00:53:01'


def roles(**kw):
    from src.capture import UdpRoles
    return UdpRoles(**kw)


def seen(table, *packets):
    """Packets as capture hands them on: with the server's port filled in."""
    for p in packets:
        p.server_port = table.server_port(p)
    return packets


def ids_engine():
    from src.ids_engine import IDSEngine
    alerts = []
    return IDSEngine(reset_config(), alert_callback=alerts.append), alerts


class TestUdpRoles(unittest.TestCase):

    def test_the_end_asked_first_is_the_server_both_ways(self):
        table = roles()
        ask, answer = seen(table, udp(PC, 65535, RESOLVER, 53),
                           udp(RESOLVER, 53, PC, 65535, ts=T0 + 0.02))
        self.assertEqual((ask.server_port, answer.server_port), (53, 53))

    def test_someone_reaching_a_port_here_makes_it_the_server(self):
        table = roles()
        knock, reply = seen(table, udp(OUTSIDE, 40000, PC, 31337),
                            udp(PC, 31337, OUTSIDE, 40000, ts=T0 + 0.02))
        self.assertEqual((knock.server_port, reply.server_port), (31337, 31337))

    def test_another_exchange_on_the_same_port_is_its_own(self):
        """This PC's port 50000 asked one server and was asked by another host."""
        table = roles()
        ask, knock = seen(table, udp(PC, 50000, RESOLVER, 53),
                          udp(OUTSIDE, 53, PC, 50000, ts=T0 + 1))
        self.assertEqual((ask.server_port, knock.server_port), (53, 50000))

    def test_an_exchange_gone_quiet_is_decided_again(self):
        from src.sensor import UDP_IDLE_SEC
        table = roles()
        first, late, later = seen(
            table, udp(PC, 50000, OUTSIDE, 40000),
            udp(OUTSIDE, 40000, PC, 50000, ts=T0 + UDP_IDLE_SEC - 1),
            udp(OUTSIDE, 40000, PC, 50000, ts=T0 + 3 * UDP_IDLE_SEC))
        self.assertEqual([p.server_port for p in (first, late, later)], [40000, 40000, 50000])

    def test_the_table_is_bounded_and_drops_what_went_quiet(self):
        from src.sensor import UDP_IDLE_SEC
        table = roles(max_flows=100)
        seen(table, *(udp(PC, 20000 + i, RESOLVER, 53, ts=T0 + i * 0.001) for i in range(500)))
        self.assertEqual(len(table._flows), 100)
        # The most recent are the ones kept.
        [answer] = seen(table, udp(RESOLVER, 53, PC, 20499, ts=T0 + 1))
        self.assertEqual(answer.server_port, 53)
        seen(table, *(udp(PC, 30000 + i, RESOLVER, 53, ts=T0 + 2 * UDP_IDLE_SEC + i)
                      for i in range(60)))
        self.assertEqual(len(table._flows), 60)


class TestTheRulesThatNameAPort(unittest.TestCase):

    def test_an_answer_to_this_pcs_own_port_is_not_a_bad_port(self):
        """HIGH "Connection to known bad port 65535": a DNS answer coming back."""
        ids, alerts = ids_engine()
        for p in seen(roles(), udp(PC, 65535, RESOLVER, 53),
                      udp(RESOLVER, 53, PC, 65535, ts=T0 + 0.02)):
            ids.inspect_packet(p)
        self.assertNotIn('BAD-PORT', [a.rule_id for a in alerts])

    def test_sending_to_a_bad_port_still_is(self):
        ids, alerts = ids_engine()
        for p in seen(roles(), udp(PC, 50000, OUTSIDE, 4444)):
            ids.inspect_packet(p)
        self.assertIn('BAD-PORT', [a.rule_id for a in alerts])

    def test_someone_reaching_a_bad_port_here_still_is(self):
        ids, alerts = ids_engine()
        for p in seen(roles(), udp(OUTSIDE, 40000, PC, 31337)):
            ids.inspect_packet(p)
        self.assertIn('BAD-PORT', [a.rule_id for a in alerts])

    def test_answers_to_a_tor_numbered_port_are_not_tor(self):
        from src.ioc_scanner import IOCScanner, TOR_PORTS
        port = sorted(TOR_PORTS)[0]
        scanner = IOCScanner(reset_config())
        found = []
        for p in seen(roles(), udp(PC, port, RESOLVER, 53),
                      udp(RESOLVER, 53, PC, port, ts=T0 + 0.02)):
            found += scanner.check_packet_ioc(p)
        self.assertNotIn('IOC-TOR', [f['rule_id'] for f in found])


@unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
class TestCaptureFillsItIn(unittest.TestCase):

    def frames(self):
        from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, Ether
        name = 'www.example.com'
        ask = Ether(src=PC_MAC, dst=GW_MAC) / IP(src=PC, dst=RESOLVER) / \
            UDP(sport=65535, dport=53) / DNS(id=7, rd=1, qd=DNSQR(qname=name))
        answer = Ether(src=GW_MAC, dst=PC_MAC) / IP(src=RESOLVER, dst=PC) / \
            UDP(sport=53, dport=65535) / DNS(id=7, qr=1, rd=1, ra=1, qd=DNSQR(qname=name),
                                             an=DNSRR(rrname=name, ttl=60, rdata='192.0.2.10'))
        return [Ether(bytes(f)) for f in (ask, answer)]

    def test_a_lookup_and_its_answer_through_live_capture(self):
        from src.capture import CaptureEngine
        engine = CaptureEngine(reset_config())
        ids, alerts = ids_engine()
        infos = [engine._extract_packet_info(f) for f in self.frames()]
        self.assertEqual([i.server_port for i in infos], [53, 53])
        for info in infos:
            ids.inspect_packet(info)
        self.assertNotIn('BAD-PORT', [a.rule_id for a in alerts])

    def test_a_capture_file_is_read_the_same_way(self):
        from src.capture import CaptureEngine
        engine = CaptureEngine(reset_config())
        infos = [engine._extract_packet_info(f, offline=True) for f in self.frames()]
        self.assertEqual([i.server_port for i in infos], [53, 53])

    def test_a_sensors_own_tracker_is_left_to_it(self):
        from src.capture import CaptureEngine
        engine = CaptureEngine(reset_config(**{'sensor.mode': 'network'}))
        self.addCleanup(reset_config, **{'sensor.mode': 'host'})
        infos = [engine._extract_packet_info(f) for f in self.frames()]
        self.assertEqual([i.server_port for i in infos], [53, 53])
        self.assertEqual(len(engine._udp_roles._flows), 0)


if __name__ == '__main__':
    unittest.main()

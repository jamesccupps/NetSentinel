"""
Network sensor mode (sensor.mode "network", src/sensor.py).
===========================================================
NetSentinel on a switch's mirror port, watching a whole network: the false
alarms of its first five hours on a mirror of a gateway's uplink, each of which
must stay quiet in network mode, the attacks that must still alert there, and
host mode left as it was.

Addresses are made up: 10.1.0.0/24 and 10.2.0.0/24 are two networks behind one
router (10.1.0.1 and 10.2.0.1, one MAC), 192.168.50.10 a server with port
forwards and Docker containers (172.17.0.0/16), 5.5.5.5 and 6.6.6.6 internet
hosts on an attacker list. MACs are from the documentation range.
"""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import SCAPY_REAL, reset_config  # noqa: E402

from src.capture import PacketInfo  # noqa: E402
from src.sensor import (  # noqa: E402
    ConnectionTracker, PublishedServices, SensorContext, port_rank, sensor_mode,
)

T0 = 1_790_000_000.0
ROUTER_MAC = '00:00:5e:00:53:01'
EVIL_MAC = '00:00:5e:00:53:66'
ROUTER_A, ROUTER_B = '10.1.0.1', '10.2.0.1'
AP1, AP2 = '10.2.0.157', '10.2.0.249'
CAMERA, RECORDER = '10.1.0.102', '10.2.0.248'
PHONE, TV = '10.1.0.99', '10.1.0.184'
SERVER, CONTAINER = '192.168.50.10', '172.17.0.2'
ATTACKER, SCANNER = '5.5.5.5', '6.6.6.6'
_RANK = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}


class SensorConfig:
    """The shared test config with sensor.* set, leaving the singleton alone."""

    def __init__(self, **sensor):
        self._base = reset_config()
        self._sensor = {'mode': 'network', **sensor}

    def get(self, *keys, default=None):
        if len(keys) == 2 and keys[0] == 'sensor' and keys[1] in self._sensor:
            return self._sensor[keys[1]]
        return self._base.get(*keys, default=default)

    def set(self, *args, **kwargs):
        return self._base.set(*args, **kwargs)


def pkt(ts=T0, **kw):
    p = PacketInfo()
    p.timestamp = ts
    for k, v in kw.items():
        setattr(p, k, v)
    return p


def tcp(src, sport, dst, dport, flags='A', data=0, ts=T0):
    return pkt(ts=ts, protocol='TCP', src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport,
               flags=flags, payload_size=data, length=54 + data)


def udp(src, sport, dst, dport, data=32, ts=T0, **kw):
    return pkt(ts=ts, protocol='UDP', src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport,
               payload_size=data, length=42 + data, **kw)


# ═══════════════════════════════════════════════════════════════════════════
#  The setting
# ═══════════════════════════════════════════════════════════════════════════

class TestSetting(unittest.TestCase):

    def test_host_is_the_default_and_anything_else_is_host(self):
        self.assertEqual(sensor_mode(reset_config()), 'host')
        for value in ('', 'Network ', 'span', None, 3):
            with self.subTest(value=value):
                cfg = SensorConfig(mode=value)
                expected = 'network' if str(value).strip().lower() == 'network' else 'host'
                self.assertEqual(sensor_mode(cfg), expected)

    def test_the_defaults_are_in_the_default_config(self):
        from src.config import DEFAULT_CONFIG
        self.assertEqual(DEFAULT_CONFIG['sensor']['mode'], 'host')
        self.assertEqual(DEFAULT_CONFIG['sensor']['dns_tunnel_min_names'], 3)

    def test_numbers_typed_by_hand_are_numbers(self):
        ctx = SensorContext(SensorConfig(inbound_session_min_bytes='200',
                                         dns_tunnel_min_names='x'))
        self.assertEqual(ctx.session_min_bytes, 200)
        self.assertEqual(ctx.tunnel_min_names, 3)

    def test_addresses_may_be_a_list_or_a_string(self):
        ctx = SensorContext(SensorConfig(router_ips=f'{ROUTER_A}, {ROUTER_B}',
                                         dns_servers=['10.1.0.5', 'not-an-address']))
        self.assertTrue(ctx.is_router_ip(ROUTER_B))
        self.assertTrue(ctx.is_dns_forwarder('10.1.0.5'))
        self.assertTrue(ctx.is_dns_forwarder(ROUTER_A))      # a router resolves names too
        self.assertFalse(ctx.is_dns_forwarder(PHONE))


class TestPublishedServices(unittest.TestCase):

    def test_entries(self):
        pub = PublishedServices([SERVER + ':443', '172.17.0.0/16', '192.168.50.20',
                                 '[2001:db8::20]:8443', 'nonsense', '10.0.0.1:99999'])
        self.assertTrue(pub.configured)
        self.assertTrue(pub.contains(SERVER, 443))
        self.assertFalse(pub.contains(SERVER, 22))
        self.assertTrue(pub.contains(CONTAINER, 25565))
        self.assertTrue(pub.contains('192.168.50.20', 1))
        self.assertTrue(pub.contains('2001:db8::20', 8443))
        self.assertEqual(len(pub.entries), 4)

    def test_empty_is_not_configured(self):
        self.assertFalse(PublishedServices([]).configured)
        self.assertFalse(PublishedServices('').contains(SERVER, 443))


# ═══════════════════════════════════════════════════════════════════════════
#  Which end started a connection
# ═══════════════════════════════════════════════════════════════════════════

class TestConnectionTracker(unittest.TestCase):

    def setUp(self):
        self.t = ConnectionTracker(1000)

    def see(self, p, size=None):
        p.server_port = self.t.observe(p, size)
        return p

    def test_the_syn_says_who_started_it(self):
        syn = self.see(tcp(ATTACKER, 41000, SERVER, 443, 'S'))
        synack = self.see(tcp(SERVER, 443, ATTACKER, 41000, 'SA'))
        self.assertEqual((syn._initiator, syn._opens, syn.server_port), (1, True, 443))
        self.assertEqual((synack._initiator, synack._opens, synack.server_port), (-1, False, 443))
        self.assertIs(syn._conn, synack._conn)
        self.assertEqual(syn._conn.initiator, (ATTACKER, 41000))

    def test_a_syn_ack_alone_says_it_too(self):
        synack = self.see(tcp(SERVER, 25566, ATTACKER, 6884, 'SA'))
        self.assertEqual(synack._initiator, -1)
        self.assertEqual(synack._conn.initiator, (ATTACKER, 6884))

    def test_a_retransmitted_or_routed_twice_syn_is_one_connection(self):
        first = self.see(tcp(CAMERA, 50000, RECORDER, 6666, 'S'))
        again = self.see(tcp(CAMERA, 50000, RECORDER, 6666, 'S'))
        self.assertTrue(first._opens)
        self.assertFalse(again._opens)
        self.assertIs(first._conn, again._conn)

    def test_a_reused_port_is_a_new_connection(self):
        first = self.see(tcp(CAMERA, 50000, RECORDER, 6666, 'S'))
        self.see(tcp(RECORDER, 6666, CAMERA, 50000, 'SA'))
        later = self.see(tcp(CAMERA, 50000, RECORDER, 6666, 'S', ts=T0 + 60))
        self.assertTrue(later._opens)
        self.assertIsNot(first._conn, later._conn)

    def test_joined_midway_the_service_port_is_the_server(self):
        # An access point answering its controller's check: the controller's
        # request went to port 10001 from a port of its own picking.
        reply = self.see(udp(AP1, 10001, ROUTER_B, 45570))
        self.assertEqual((reply._initiator, reply._opens), (-1, False))
        self.assertEqual(reply.server_port, 10001)
        # A Docker container's late FIN, which conntrack let out unrewritten.
        fin = self.see(tcp(CONTAINER, 25565, ATTACKER, 35446, 'FA'))
        self.assertEqual(fin._initiator, -1)

    def test_joined_midway_an_end_that_accepted_connections_is_the_server(self):
        self.see(tcp(SERVER, 25566, '7.7.7.7', 50000, 'SA'))      # learns the server
        # Both ports in the range either end could use: the server is known.
        mid = self.see(tcp(SERVER, 25566, ATTACKER, 6884, 'A'))
        self.assertEqual(mid._initiator, -1)
        self.assertEqual(mid._conn.how, 'known-server')

    def test_a_published_service_is_a_server(self):
        t = ConnectionTracker(1000, servers=PublishedServices([SERVER + ':20001']))
        p = tcp(SERVER, 20001, ATTACKER, 19944, 'A')
        t.observe(p)
        self.assertEqual(p._initiator, -1)

    def test_otherwise_the_first_packet_seen(self):
        p = self.see(udp(PHONE, 41641, '7.7.7.7', 41641))
        self.assertEqual((p._initiator, p._opens, p._conn.how), (1, True, 'first'))

    def test_udp_first_packet_and_its_replies(self):
        q = self.see(udp(PHONE, 53001, ROUTER_A, 53))
        a = self.see(udp(ROUTER_A, 53, PHONE, 53001))
        self.assertEqual((q._initiator, q._opens, a._initiator), (1, True, -1))
        self.assertEqual((q.server_port, a.server_port), (53, 53))

    def test_data_both_ways_and_padding(self):
        syn = self.see(tcp(ATTACKER, 41000, SERVER, 443, 'S', data=2))       # padding
        self.see(tcp(SERVER, 443, ATTACKER, 41000, 'SA', data=2))
        self.see(tcp(ATTACKER, 41000, SERVER, 443, 'A', data=6), size=0)    # padding only
        self.see(tcp(SERVER, 443, ATTACKER, 41000, 'R', data=2))
        self.assertFalse(syn._conn.carried_both_ways())
        self.see(tcp(ATTACKER, 41000, SERVER, 443, 'PA', data=300), size=300)
        self.see(tcp(SERVER, 443, ATTACKER, 41000, 'PA', data=1400), size=1400)
        self.assertTrue(syn._conn.carried_both_ways())
        self.assertFalse(syn._conn.carried_both_ways(min_bytes=2048))

    def test_an_idle_connection_is_forgotten(self):
        first = self.see(udp(PHONE, 53001, ROUTER_A, 53))
        later = self.see(udp(ROUTER_A, 53, PHONE, 53001, ts=T0 + 3600))
        self.assertIsNot(first._conn, later._conn)
        self.assertEqual(later._initiator, -1)             # still the resolver's port

    def test_bounded(self):
        t = ConnectionTracker(100)
        for i in range(1000):
            t.observe(udp(PHONE, 30000 + i, ROUTER_A, 53))
        self.assertLessEqual(len(t), 100)
        for i in range(20000):
            t.observe(tcp(SERVER, 1024 + i % 60000, f'7.7.{i // 250}.{i % 250}', 50000, 'SA'))
        self.assertLessEqual(len(t._servers), 16384)

    def test_not_tcp_or_udp_is_left_alone(self):
        p = pkt(protocol='ICMP', src_ip=PHONE, dst_ip=ROUTER_A)
        self.assertEqual(self.t.observe(p), 0)
        self.assertEqual(p._initiator, 0)

    def test_port_ranks(self):
        self.assertEqual([port_rank(p) for p in (53, 10001, 3478, 20001, 45570)], [0, 0, 0, 1, 2])


@unittest.skipUnless(SCAPY_REAL, "real scapy unavailable")
class TestCaptureInNetworkMode(unittest.TestCase):
    """The capture's own parser, on frames as they come off a mirror port."""

    def setUp(self):
        from src.capture import CaptureEngine
        self.capture = CaptureEngine(SensorConfig())

    def info(self, frame):
        from scapy.all import Ether
        return self.capture._extract_packet_info(Ether(bytes(frame)))

    def test_ethernet_padding_is_not_data(self):
        from scapy.all import IP, TCP, Ether
        frame = (Ether(src=ROUTER_MAC, dst='00:00:5e:00:53:10') /
                 IP(src=ATTACKER, dst=SERVER) / TCP(sport=41000, dport=25566, flags='A'))
        info = self.info(bytes(frame) + b'\x00' * 6)
        self.assertEqual(info.payload_size, 6)              # what Scapy hands on
        self.assertEqual(info._conn.init_bytes + info._conn.resp_bytes, 0)

    def test_data_is_counted_by_the_headers(self):
        from scapy.all import IP, TCP, Ether, Raw
        frame = (Ether(src=ROUTER_MAC, dst='00:00:5e:00:53:10') /
                 IP(src=ATTACKER, dst=SERVER) / TCP(sport=41000, dport=443, flags='PA') /
                 Raw(b'x' * 300))
        info = self.info(frame)
        self.assertEqual(info._conn.init_bytes, 300)
        self.assertEqual(info.server_port, 443)

    def test_udp_replies_get_a_server_port(self):
        from scapy.all import IP, UDP, Ether, Raw
        frame = (Ether(src='00:00:5e:00:53:57', dst=ROUTER_MAC) /
                 IP(src=AP1, dst=ROUTER_B) / UDP(sport=10001, dport=45570) / Raw(b'u' * 40))
        info = self.info(frame)
        self.assertEqual((info.server_port, info._initiator), (10001, -1))

    @staticmethod
    def stun(realm=b'turn.example.net'):
        attr = struct.pack('!HH', 0x0014, len(realm)) + realm
        attr += b'\x00' * (-len(attr) % 4)
        return struct.pack('!HHI', 0x0001, len(attr), 0x2112A442) + b'\x07' * 12 + attr

    def test_stun_on_port_53_is_not_dns(self):
        from scapy.all import IP, UDP, Ether, Raw
        frame = (Ether(src='00:00:5e:00:53:48', dst=ROUTER_MAC) /
                 IP(src=RECORDER, dst='7.7.7.7') / UDP(sport=56769, dport=53) / Raw(self.stun()))
        info = self.info(frame)
        self.assertEqual((info.dns_query, info.dns_rcode), ('', -1))

    def test_a_name_with_control_characters_is_not_a_lookup(self):
        from scapy.all import DNS, DNSQR, IP, UDP, Ether
        frame = (Ether(src='00:00:5e:00:53:48', dst=ROUTER_MAC) /
                 IP(src=RECORDER, dst='7.7.7.7') / UDP(sport=56769, dport=53) /
                 DNS(rd=1, qd=DNSQR(qname=b'abc\x00\x06defg.example.com')))
        self.assertEqual(self.info(frame).dns_query, '')

    def test_ordinary_lookups_are_read(self):
        from scapy.all import DNS, DNSQR, IP, UDP, Ether
        frame = (Ether(src='00:00:5e:00:53:48', dst=ROUTER_MAC) /
                 IP(src=PHONE, dst=ROUTER_A) / UDP(sport=53001, dport=53) /
                 DNS(rd=1, qd=DNSQR(qname='www.example.com')))
        info = self.info(frame)
        self.assertEqual((info.dns_query, info._initiator, info.server_port),
                         ('www.example.com', 1, 53))

    def test_host_mode_still_uses_this_computers_roles(self):
        from scapy.all import IP, UDP, Ether, Raw
        from src.capture import CaptureEngine
        capture = CaptureEngine(reset_config())
        frame = (Ether(src='00:00:5e:00:53:57', dst=ROUTER_MAC) /
                 IP(src=AP1, dst=ROUTER_B) / UDP(sport=10001, dport=45570) / Raw(b'u' * 40))
        info = capture._extract_packet_info(Ether(bytes(frame)))
        self.assertEqual((info.server_port, info._initiator, info._conn), (0, 0, None))


if __name__ == '__main__':
    unittest.main()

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
import shutil
import struct
import sys
import tempfile
import unittest
from types import SimpleNamespace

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


def arp(ip, mac, target, ts=T0):
    return pkt(ts=ts, protocol='ARP', src_ip=ip, dst_ip=target, arp_op=1, arp_hwsrc=mac,
               src_mac=mac)


def env(gateways=(ROUTER_A,)):
    return SimpleNamespace(
        gateways=list(gateways), dhcp_servers=list(gateways), local_ips=['10.1.0.11'],
        local_subnet='10.1.0.0/24', is_known_cloud_domain=lambda d: False,
        is_cloud_hosting_domain=lambda d: False, is_gateway=lambda ip: ip in gateways,
        is_configured_resolver=lambda ip: False, should_skip_ids=lambda *a, **k: False)


class Intel:
    """Threat feeds that list ATTACKER and SCANNER as attacking hosts."""

    def check_ip(self, ip):
        if ip in (ATTACKER, SCANNER):
            return {'feed': 'cins_army', 'category': 'Active Attacker',
                    'description': 'test listing', 'attacker_feed': True}
        return None

    def check_domain(self, domain):
        return None


class Sensor:
    """An IDS engine and a connection tracker, as the capture and worker run them."""

    def __init__(self, case, mode='network', threat_intel=None, **sensor):
        self.tmp = tempfile.mkdtemp(prefix='ns_sensor_')
        case.addCleanup(shutil.rmtree, self.tmp, True)
        from src.ids_engine import IDSEngine
        from src.lan_threats import LanThreatMonitor
        cfg = SensorConfig(**sensor) if mode == 'network' else reset_config()
        self.alerts = []
        self.ids = IDSEngine(cfg, alert_callback=self.alerts.append, net_env=env(),
                             threat_intel=threat_intel)
        self.ids.lan = LanThreatMonitor(cfg, net_env=self.ids.net_env, sensor=self.ids.sensor,
                                        state_path=os.path.join(self.tmp, 'lan_state.json'))
        self.ids.lan.state['created'] = 0                  # the baseline is long over
        self.tracker = (ConnectionTracker(1000, servers=self.ids.sensor.published)
                        if self.ids.sensor is not None else None)

    def feed(self, *packets):
        for p in packets:
            if self.tracker is not None and p.protocol in ('TCP', 'UDP'):
                p.server_port = self.tracker.observe(p)
            self.ids.inspect_packet(p)
        return self.alerts

    def rules(self):
        return [a.rule_id for a in self.alerts]

    def raised(self, rule):
        return [a for a in self.alerts if a.rule_id == rule]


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

    def test_host_mode_builds_none_of_it(self):
        from src.capture import CaptureEngine
        from src.ids_engine import IDSEngine
        self.assertIsNone(CaptureEngine(reset_config())._connections)
        ids = IDSEngine(reset_config())
        self.assertIsNone(ids.sensor)
        self.assertIsNone(ids.lan.sensor)
        self.assertNotIn('sensor', ids.get_stats())

    def test_network_mode_builds_both(self):
        from src.capture import CaptureEngine
        from src.ids_engine import IDSEngine
        self.assertIsNotNone(CaptureEngine(SensorConfig())._connections)
        ids = IDSEngine(SensorConfig(router_macs=[ROUTER_MAC.upper().replace(':', '-')]))
        self.assertIs(ids.lan.sensor, ids.sensor)
        self.assertEqual(ids.get_stats()['sensor']['router_macs'], [ROUTER_MAC])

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
        stats = t.get_stats()
        self.assertEqual((stats['by_ports_or_first_packet'], stats['evicted']), (1000, 900))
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
        # No tracker; the port is the one the first packet went to (capture.UdpRoles).
        self.assertEqual((info.server_port, info._initiator, info._conn), (45570, 0, None))


# ═══════════════════════════════════════════════════════════════════════════
#  The rules on a sensor
# ═══════════════════════════════════════════════════════════════════════════

def controller_checks(sensor, ap, start, checks=20):
    """A UniFi console checking an access point from a new port each time, the
    access point's answers, and its own DNS, STUN and inform traffic."""
    for i in range(checks):
        ts = start + i * 2
        port = 33000 + i * 997
        sensor.feed(udp(ROUTER_B, port, ap, 10001, ts=ts), udp(ap, 10001, ROUTER_B, port, ts=ts))
    for i, (dport, proto) in enumerate(((53, 'UDP'), (3478, 'UDP'), (8080, 'TCP'))):
        ts = start + 50 + i
        if proto == 'UDP':
            sensor.feed(udp(ap, 50000 + i, ROUTER_B, dport, ts=ts),
                        udp(ROUTER_B, dport, ap, 50000 + i, ts=ts))
        else:
            sensor.feed(tcp(ap, 50000 + i, ROUTER_B, dport, 'S', ts=ts),
                        tcp(ROUTER_B, dport, ap, 50000 + i, 'SA', ts=ts))


class TestPortScans(unittest.TestCase):

    def test_access_points_answering_their_console_are_not_scanning(self):
        """43 HIGH "Port Scan Detected", every one an access point -> its console."""
        sensor = Sensor(self)
        controller_checks(sensor, AP1, T0)
        controller_checks(sensor, AP2, T0 + 1)
        self.assertNotIn('PORT-SCAN', sensor.rules())

    def test_the_same_traffic_on_a_host_still_reads_as_before(self):
        """Host mode is unchanged: without the handshake it cannot tell."""
        sensor = Sensor(self, mode='host')
        controller_checks(sensor, AP1, T0)
        self.assertIn('PORT-SCAN', sensor.rules())

    def test_a_syn_scan_seen_on_the_mirror(self):
        sensor = Sensor(self)
        for i in range(20):
            port = 20 + i * 7
            sensor.feed(tcp(PHONE, 40000 + i, SERVER, port, 'S', ts=T0 + i),
                        tcp(SERVER, port, PHONE, 40000 + i, 'RA', ts=T0 + i))
        [alert] = sensor.raised('PORT-SCAN')
        self.assertEqual((alert.src_ip, alert.dst_ip), (PHONE, SERVER))

    def test_a_scan_from_source_port_53_is_still_a_scan(self):
        """nmap -g 53: a host computer took any packet from port 53 for a reply."""
        sensor = Sensor(self)
        for i in range(20):
            sensor.feed(tcp(PHONE, 53, SERVER, 20 + i * 7, 'S', ts=T0 + i))
        self.assertIn('PORT-SCAN', sensor.rules())

    def test_a_udp_scan(self):
        sensor = Sensor(self)
        for i in range(20):
            sensor.feed(udp(PHONE, 40000 + i, SERVER, 20 + i * 7, ts=T0 + i))
        self.assertIn('PORT-SCAN', sensor.rules())


class TestRouterArp(unittest.TestCase):

    def claim_all(self, sensor, mac=ROUTER_MAC, nets=9, ts=T0):
        for n in range(nets):
            sensor.feed(arp(f'10.{n + 1}.0.1', mac, f'10.{n + 1}.0.50', ts=ts + n))

    def test_a_configured_router_mac_answering_for_every_network(self):
        """One HIGH "One MAC Claiming Many IP Addresses" every half hour: the gateway."""
        sensor = Sensor(self, router_macs=[ROUTER_MAC])
        self.claim_all(sensor)
        self.assertNotIn('ARP-MAC-MULTI-IP', sensor.rules())
        self.assertTrue(sensor.ids.sensor.is_router_ip('10.5.0.1'))

    def test_the_pinned_gateway_needs_no_setting(self):
        sensor = Sensor(self)
        sensor.feed(arp(ROUTER_A, ROUTER_MAC, '10.1.0.50'))         # this PC's gateway
        self.claim_all(sensor, ts=T0 + 10)
        self.assertNotIn('ARP-MAC-MULTI-IP', sensor.rules())

    def test_another_mac_claiming_many_still_alerts(self):
        """Poisoning the whole network is one MAC claiming its neighbours' addresses."""
        sensor = Sensor(self)
        sensor.feed(arp(ROUTER_A, ROUTER_MAC, '10.1.0.50'))         # the real gateway
        for n in range(9):
            sensor.feed(arp(f'10.1.0.{100 + n}', EVIL_MAC, ROUTER_A, ts=T0 + 1 + n))
        self.assertIn('ARP-MAC-MULTI-IP', sensor.rules())

    def test_host_mode_is_unchanged(self):
        sensor = Sensor(self, mode='host')
        sensor.feed(arp(ROUTER_A, ROUTER_MAC, '10.1.0.50'))
        self.claim_all(sensor, ts=T0 + 10)
        self.assertIn('ARP-MAC-MULTI-IP', sensor.rules())

    def test_the_routers_other_addresses_are_pinned(self):
        """Learnt from the router's MAC, each is guarded like the gateway."""
        sensor = Sensor(self, router_macs=[ROUTER_MAC])
        sensor.feed(arp(ROUTER_B, ROUTER_MAC, AP1))
        sensor.feed(arp(ROUTER_B, EVIL_MAC, AP1, ts=T0 + 5))
        spoof = sensor.raised('ARP-SPOOF')
        self.assertTrue(spoof)
        self.assertEqual(spoof[0].severity, 'CRITICAL')
        self.assertTrue(spoof[0].evidence['gateway'])


def failed_lookup(resolver, client, name, ts, port=53001):
    return udp(resolver, 53, client, port, ts=ts, dns_query=name, dns_rcode=3)


def lookup(client, resolver, name, ts, qtype=1, port=53001):
    return udp(client, port, resolver, 53, ts=ts, dns_query=name, dns_qtype=qtype)


DGA = ['qzxkvbnmwp', 'xkcdqpwlzm', 'vbnmqwrtyp', 'plmkoqazxw', 'zxcvbnmqwe', 'rtyuqwpzxc',
       'mnbvcxzlkj', 'hgfdsapoiu', 'ytrewqlkjh', 'qazwsxedcr', 'wsxedcrfvt', 'edcrfvtgby',
       'rfvtgbyhnu', 'tgbyhnujmi', 'yhnujmikol', 'ujmikolpqa']


class TestResolvers(unittest.TestCase):

    def burst(self, sensor, resolver, client):
        for i, label in enumerate(DGA):
            sensor.feed(failed_lookup(resolver, client, f'{label}.com', T0 + i))

    def test_a_resolvers_failed_lookups_are_its_clients(self):
        """A server that forwards its clients' lookups is not running a DGA."""
        sensor = Sensor(self, dns_servers=['10.1.0.5'])
        self.burst(sensor, '9.9.9.9', '10.1.0.5')
        self.assertNotIn('DNS-NXDOMAIN-BURST', sensor.rules())

    def test_a_router_forwarding_to_an_internal_server(self):
        sensor = Sensor(self, router_ips=[ROUTER_A])
        self.burst(sensor, '10.1.0.5', ROUTER_A)
        self.assertNotIn('DNS-NXDOMAIN-BURST', sensor.rules())

    def test_a_client_of_the_resolver_is_still_judged(self):
        sensor = Sensor(self, router_ips=[ROUTER_A])
        self.burst(sensor, ROUTER_A, PHONE)
        [alert] = sensor.raised('DNS-NXDOMAIN-BURST')
        # Shown as the client's, not the resolver "reaching" it.
        self.assertEqual((alert.src_ip, alert.dst_ip), (PHONE, ROUTER_A))

    def test_a_resolver_is_learnt_from_answering_others(self):
        sensor = Sensor(self)
        for i, client in enumerate(('10.1.0.20', '10.1.0.21', '10.2.0.22')):
            sensor.feed(lookup(client, '10.1.0.5', 'example.com', T0 + i, port=50000 + i),
                        udp('10.1.0.5', 53, client, 50000 + i, ts=T0 + i,
                            dns_query='example.com', dns_rcode=0, dns_answers=('192.0.2.1',)))
        self.assertTrue(sensor.ids.sensor.is_dns_forwarder('10.1.0.5'))
        self.burst(sensor, '9.9.9.9', '10.1.0.5')
        self.assertNotIn('DNS-NXDOMAIN-BURST', sensor.rules())

    def test_answers_nobody_asked_for_make_no_resolver(self):
        """Answers alone, which any host can send, made a device a "resolver",
        and a resolver's own lookups are not judged: three unasked answers, and
        its DNS tunnel went unreported."""
        from test_dns_tunnel import encoded
        sensor = Sensor(self)
        for i, client in enumerate(('10.1.0.20', '10.1.0.21', '10.2.0.22')):
            sensor.feed(udp(PHONE, 53, client, 50000 + i, ts=T0 + i,
                            dns_query='example.com', dns_rcode=0, dns_answers=('192.0.2.1',)))
        self.assertFalse(sensor.ids.sensor.is_dns_forwarder(PHONE))
        sensor.feed(*(lookup(PHONE, ROUTER_A, f'{encoded(40, i)}.t.tunnel-domain.example',
                             T0 + 10 + i, port=40000 + i) for i in range(5)))
        self.assertIn('DNS-TUNNEL', sensor.rules())

    def test_a_resolvers_forwarded_lookups_are_not_its_tunnel(self):
        from test_dns_tunnel import encoded
        sensor = Sensor(self, router_ips=[ROUTER_A], dns_tunnel_min_names=1)
        sensor.feed(lookup(ROUTER_A, '10.1.0.5', f'{encoded(40)}.t.tunnel-domain.example', T0))
        self.assertNotIn('DNS-TUNNEL', sensor.rules())
        sensor.feed(lookup(PHONE, ROUTER_A, f'{encoded(40, 1)}.t.tunnel-domain.example', T0))
        self.assertIn('DNS-TUNNEL', sensor.rules())

    def test_a_page_load_through_the_networks_resolver_is_not_a_flood(self):
        """Two "Excessive DNS Queries": 51 lookups in 10 s to the router."""
        sensor = Sensor(self, router_ips=[ROUTER_A])
        for i in range(60):
            sensor.feed(lookup(PHONE, ROUTER_A, f'cdn{i}.example.com', T0 + i * 0.1,
                               port=40000 + i))
        self.assertNotIn('DNS-FLOOD', sensor.rules())

    def test_the_ioc_dga_check_leaves_a_resolver_alone(self):
        from src.ioc_scanner import IOCScanner
        from test_dga_names import GENERATED
        sensor = Sensor(self, router_ips=[ROUTER_A])
        ioc = IOCScanner(reset_config())
        ioc.sensor = sensor.ids.sensor
        found = []
        for i, name in enumerate(GENERATED):
            found += ioc.check_packet_ioc(lookup(ROUTER_A, '10.1.0.5', name, T0 + i * 20))
        self.assertEqual([f['rule_id'] for f in found if f['rule_id'] == 'IOC-DGA'], [])
        for i, name in enumerate(GENERATED):
            found += ioc.check_packet_ioc(lookup(PHONE, ROUTER_A, name, T0 + i * 20))
        self.assertIn('IOC-DGA', [f['rule_id'] for f in found])


class TestTunnelling(unittest.TestCase):

    def test_one_long_name_from_a_device_is_not_reported(self):
        """A phone's fraud-check lookup and a TV's voice assistant, once each."""
        from test_dns_tunnel import encoded
        sensor = Sensor(self)
        sensor.feed(lookup(PHONE, ROUTER_A, f'{encoded(40)}.g.aa.fraud-check.example', T0),
                    lookup(TV, ROUTER_A, f'{encoded(40, 2)}.prod.voice.example', T0 + 1))
        self.assertNotIn('DNS-TUNNEL', sensor.rules())

    def test_the_same_name_again_is_still_one(self):
        from test_dns_tunnel import encoded
        sensor = Sensor(self)
        name = f'{encoded(40)}.prod.voice.example'
        sensor.feed(*(lookup(TV, ROUTER_A, name, T0 + i, port=40000 + i) for i in range(10)))
        self.assertNotIn('DNS-TUNNEL', sensor.rules())

    def test_a_tunnel_sends_many(self):
        from test_dns_tunnel import encoded
        sensor = Sensor(self)
        sensor.feed(*(lookup(PHONE, ROUTER_A, f'{encoded(40, i)}.t.tunnel-domain.example',
                             T0 + i, port=40000 + i) for i in range(3)))
        [alert] = sensor.raised('DNS-TUNNEL')
        self.assertEqual(alert.severity, 'HIGH')
        self.assertEqual(alert.evidence['long_names_in_window'], 3)

    def test_host_mode_still_reports_the_first(self):
        from test_dns_tunnel import encoded
        sensor = Sensor(self, mode='host')
        sensor.feed(lookup(PHONE, ROUTER_A, f'{encoded(40)}.t.tunnel-domain.example', T0))
        self.assertIn('DNS-TUNNEL', sensor.rules())


def connect_in(sensor, src=ATTACKER, sport=41000, port=25566, ts=T0, data=False):
    """A connection from the internet to the published server: the handshake,
    with data=True a request and its answer, and the close."""
    sensor.feed(tcp(src, sport, SERVER, port, 'S', ts=ts),
                tcp(SERVER, port, src, sport, 'SA', ts=ts),
                tcp(src, sport, SERVER, port, 'A', ts=ts))
    if data:
        sensor.feed(tcp(src, sport, SERVER, port, 'PA', data=120, ts=ts + 0.1),
                    tcp(SERVER, port, src, sport, 'PA', data=900, ts=ts + 0.2))
    sensor.feed(tcp(SERVER, port, src, sport, 'FA', ts=ts + 0.3),
                tcp(src, sport, SERVER, port, 'FA', ts=ts + 0.3))


class TestListedAddresses(unittest.TestCase):

    probe = staticmethod(connect_in)

    def test_a_probe_without_a_session_is_low_and_hourly(self):
        """44 HIGH "Known Malicious IP (Active Attacker)" for internet scanners."""
        sensor = Sensor(self, threat_intel=Intel())
        for i in range(10):
            self.probe(sensor, sport=41000 + i, ts=T0 + i * 60)
        self.assertNotIn('THREAT-INTEL-IP', sensor.rules())
        [alert] = sensor.raised('THREAT-INTEL-INBOUND')
        self.assertEqual(alert.severity, 'LOW')
        self.assertEqual((alert.src_ip, alert.dst_ip, alert.dst_port), (ATTACKER, SERVER, 25566))
        self.probe(sensor, sport=42000, ts=T0 + 3700)
        self.assertEqual(len(sensor.raised('THREAT-INTEL-INBOUND')), 2)
        self.assertGreaterEqual(sensor.raised('THREAT-INTEL-INBOUND')[1]
                                .evidence['connections_today'], 10)

    def test_the_servers_replies_are_not_it_reaching_out(self):
        """'Server -> listed address:56186', joined mid-way, was the server's reply."""
        sensor = Sensor(self, threat_intel=Intel())
        sensor.feed(tcp(SERVER, 443, ATTACKER, 56186, 'FA'),
                    tcp(CONTAINER, 25565, ATTACKER, 35446, 'FA', ts=T0 + 1),
                    tcp(SERVER, 25566, SCANNER, 6884, 'SA', ts=T0 + 2))
        self.assertNotIn('THREAT-INTEL-IP', sensor.rules())
        for alert in sensor.raised('THREAT-INTEL-INBOUND'):
            self.assertIn(alert.src_ip, (ATTACKER, SCANNER))
            self.assertEqual(alert.evidence['direction'], 'inbound')

    def test_a_session_from_a_listed_address_is_raised(self):
        sensor = Sensor(self, threat_intel=Intel())
        self.probe(sensor, data=True)
        [alert] = sensor.raised('THREAT-INTEL-IP')
        self.assertEqual(alert.severity, 'HIGH')
        self.assertEqual((alert.src_ip, alert.dst_ip, alert.dst_port), (ATTACKER, SERVER, 25566))
        self.assertEqual(alert.evidence['direction'], 'inbound')
        self.assertTrue(alert.evidence['session_established'])
        self.assertIn('data both ways', alert.description)
        # Once an hour for that service, not every 30 seconds.
        self.probe(sensor, sport=41001, ts=T0 + 120, data=True)
        self.assertEqual(len(sensor.raised('THREAT-INTEL-IP')), 1)

    def test_the_session_threshold_is_a_setting(self):
        sensor = Sensor(self, threat_intel=Intel(), inbound_session_min_bytes=2048)
        self.probe(sensor, data=True)
        self.assertNotIn('THREAT-INTEL-IP', sensor.rules())

    def test_reaching_a_service_that_is_not_published_is_raised(self):
        sensor = Sensor(self, threat_intel=Intel(), published_services=[SERVER + ':443'])
        self.probe(sensor, port=22)
        [alert] = sensor.raised('THREAT-INTEL-IP')
        self.assertFalse(alert.evidence['published_service'])
        self.assertIn('not in sensor.published_services', alert.description)
        self.probe(sensor, sport=41001, port=443, ts=T0 + 10)
        self.assertEqual(len(sensor.raised('THREAT-INTEL-IP')), 1)

    def test_a_device_here_connecting_to_a_listed_address(self):
        sensor = Sensor(self, threat_intel=Intel())
        sensor.feed(tcp(PHONE, 50123, ATTACKER, 8443, 'S'),
                    tcp(ATTACKER, 8443, PHONE, 50123, 'SA'))
        [alert] = sensor.raised('THREAT-INTEL-IP')
        self.assertEqual((alert.src_ip, alert.dst_ip), (PHONE, ATTACKER))
        self.assertEqual(alert.evidence['direction'], 'outbound')
        self.assertTrue(alert.description.startswith('Connection to'))

    def test_host_mode_still_raises_the_probe(self):
        sensor = Sensor(self, mode='host', threat_intel=Intel())
        self.probe(sensor)
        self.assertIn('THREAT-INTEL-IP', sensor.rules())
        self.assertNotIn('THREAT-INTEL-INBOUND', sensor.rules())


class TestKnownBadPorts(unittest.TestCase):

    def test_a_camera_and_its_recorder_on_6666(self):
        """102 HIGH "Known Malicious Port": a camera talking to its recorder."""
        sensor = Sensor(self)
        for i in range(20):
            sensor.feed(tcp(CAMERA, 50000 + i, RECORDER, 6666, 'S', ts=T0 + i * 60),
                        tcp(RECORDER, 6666, CAMERA, 50000 + i, 'SA', ts=T0 + i * 60))
        [alert] = sensor.raised('BAD-PORT')
        self.assertEqual(alert.severity, 'LOW')
        self.assertTrue(alert.evidence['internal_only'])

    def test_to_the_internet_it_is_still_high(self):
        sensor = Sensor(self)
        sensor.feed(tcp(PHONE, 50000, ATTACKER, 4444, 'S'))
        [alert] = sensor.raised('BAD-PORT')
        self.assertEqual(alert.severity, 'HIGH')

    def test_a_reply_from_the_port_is_not_a_connection_to_it(self):
        sensor = Sensor(self)
        sensor.feed(udp(ATTACKER, 53, PHONE, 6666), udp(PHONE, 6666, ATTACKER, 53))
        self.assertNotIn('BAD-PORT', sensor.rules())

    def test_host_mode_is_unchanged(self):
        sensor = Sensor(self, mode='host')
        sensor.feed(tcp(CAMERA, 50000, RECORDER, 6666, 'S'))
        [alert] = sensor.raised('BAD-PORT')
        self.assertEqual(alert.severity, 'HIGH')


class TestAlertsReadTheWayTheConnectionWent(unittest.TestCase):

    def test_a_reply_is_turned_round(self):
        from src.ids_engine import IDSEngine
        ids = IDSEngine(SensorConfig())
        t = ConnectionTracker(100)
        t.observe(tcp(PHONE, 50000, SERVER, 443, 'S'))
        reply = tcp(SERVER, 443, PHONE, 50000, 'SA')
        t.observe(reply)
        alert = ids._create_alert('TEST', 'LOW', 't', 'd', reply)
        self.assertEqual((alert.src_ip, alert.src_port, alert.dst_ip, alert.dst_port),
                         (PHONE, 50000, SERVER, 443))
        self.assertEqual((reply.src_ip, reply.dst_ip), (SERVER, PHONE))    # left as it was

    def test_an_upload_alert_names_who_sent_it(self):
        """A published server's answers are its uploads, whoever connected."""
        from src.ids_engine import IDSEngine
        ids = IDSEngine(SensorConfig())
        t = ConnectionTracker(100)
        t.observe(tcp(ATTACKER, 50000, SERVER, 25566, 'S'))
        answer = tcp(SERVER, 25566, ATTACKER, 50000, 'PA', data=1400)
        t.observe(answer)
        for rule in ('DATA-EXFIL', 'UPLOAD-SPIKE', 'ODD-HOURS'):
            with self.subTest(rule=rule):
                self.assertEqual(ids._create_alert(rule, 'LOW', 't', 'd', answer).src_ip, SERVER)

    def test_not_in_host_mode(self):
        from src.ids_engine import IDSEngine
        ids = IDSEngine(reset_config())
        reply = tcp(SERVER, 443, PHONE, 50000, 'SA')
        reply._initiator = -1
        alert = ids._create_alert('TEST', 'LOW', 't', 'd', reply)
        self.assertEqual(alert.src_ip, SERVER)


class TestEndToEnd(unittest.TestCase):
    """Frames through the capture's parser and the IDS, as the app runs them."""

    @unittest.skipUnless(SCAPY_REAL, "real scapy unavailable")
    def test_access_point_answers_through_the_whole_pipeline(self):
        from scapy.all import IP, UDP, Ether, Raw
        from src.capture import CaptureEngine
        from src.ids_engine import IDSEngine
        cfg = SensorConfig()
        capture = CaptureEngine(cfg)
        alerts = []
        ids = IDSEngine(cfg, alert_callback=alerts.append, net_env=env())
        for i in range(30):
            port = 33000 + i * 997
            for frame in (Ether(src=ROUTER_MAC, dst='00:00:5e:00:53:57') /
                          IP(src=ROUTER_B, dst=AP1) / UDP(sport=port, dport=10001) / Raw(b'q' * 4),
                          Ether(src='00:00:5e:00:53:57', dst=ROUTER_MAC) /
                          IP(src=AP1, dst=ROUTER_B) / UDP(sport=10001, dport=port) /
                          Raw(b'a' * 120)):
                info = capture._extract_packet_info(Ether(bytes(frame)))
                info.timestamp = T0 + i
                ids.inspect_packet(info)
        self.assertNotIn('PORT-SCAN', [a.rule_id for a in alerts])


if __name__ == '__main__':
    unittest.main()

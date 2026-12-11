"""
Network use by device (src/activity.py, activity.enabled).
==========================================================
The sites each device names and the data sent to each, the protocols told apart
by their first bytes, which end of a packet is the device, the 24-hour window,
the limits, the file another program reads, and the capture's part.

Addresses are made up: 10.1.0.0/24 is a network behind a router (10.1.0.1),
10.2.0.0/24 another one routed to it, 10.1.0.53 a resolver for the others;
5.5.5.5, 7.7.7.7 and 9.9.9.9 are internet hosts. MACs are from the
documentation range.
"""

import json
import os
import shutil
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import SCAPY_REAL, reset_config  # noqa: E402

from src import activity  # noqa: E402
from src.activity import ActivityTracker, payload_signature, site_name  # noqa: E402
from src.capture import PacketInfo  # noqa: E402
from src.sensor import SensorContext  # noqa: E402

T0 = 1_790_000_000.0
ROUTER, RESOLVER = '10.1.0.1', '10.1.0.53'
LAPTOP, PHONE, ROUTED = '10.1.0.20', '10.1.0.21', '10.2.0.22'
ROUTER_MAC = '00:00:5e:00:53:01'
LAPTOP_MAC, PHONE_MAC, RESOLVER_MAC = '00:00:5e:00:53:20', '00:00:5e:00:53:21', '00:00:5e:00:53:35'
WEB, PEER, RELAY = '7.7.7.7', '5.5.5.5', '9.9.9.9'


class _Config:
    def __init__(self, **sections):
        self.sections = sections

    def get(self, section, key, default=None):
        return self.sections.get(section, {}).get(key, default)


def sensor(**settings):
    values = {'router_macs': [ROUTER_MAC], 'router_ips': [ROUTER], 'dns_servers': [RESOLVER]}
    values.update(settings)
    return SensorContext(_Config(sensor=values))


def pkt(ts=T0, **kw):
    p = PacketInfo()
    p.timestamp = ts
    for k, v in kw.items():
        setattr(p, k, v)
    return p


def out(src, sport, dst, dport, size=100, proto='TCP', ts=T0, mac=LAPTOP_MAC, **kw):
    """A packet from a device on this network to the internet (through the router)."""
    return pkt(ts=ts, protocol=proto, src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport,
               src_mac=mac, dst_mac=ROUTER_MAC, length=size, payload_size=max(0, size - 54), **kw)


def back(src, sport, dst, dport, size=1500, proto='TCP', ts=T0, mac=LAPTOP_MAC, **kw):
    """A packet from the internet to a device (through the router)."""
    return pkt(ts=ts, protocol=proto, src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport,
               src_mac=ROUTER_MAC, dst_mac=mac, length=size, payload_size=max(0, size - 54), **kw)


def lookup(name, asker=LAPTOP, mac=LAPTOP_MAC, ts=T0, server=ROUTER):
    return pkt(ts=ts, protocol='UDP', src_ip=asker, src_port=53000, dst_ip=server, dst_port=53,
               src_mac=mac, dst_mac=ROUTER_MAC, length=80, payload_size=38, dns_query=name)


def answer(name, *addresses, asker=LAPTOP, mac=LAPTOP_MAC, ts=T0, server=ROUTER):
    return pkt(ts=ts, protocol='UDP', src_ip=server, src_port=53, dst_ip=asker, dst_port=53000,
               src_mac=ROUTER_MAC, dst_mac=mac, length=120, payload_size=78, dns_query=name,
               dns_rcode=0, dns_answers=tuple(addresses))


def udp_out(src, sport, dst, dport, payload, ts=T0, mac=LAPTOP_MAC):
    return out(src, sport, dst, dport, size=42 + len(payload), proto='UDP', ts=ts, mac=mac,
               _head=payload[:activity.HEAD_BYTES])


def udp_back(src, sport, dst, dport, payload, ts=T0, mac=LAPTOP_MAC):
    return back(src, sport, dst, dport, size=42 + len(payload), proto='UDP', ts=ts, mac=mac,
                _head=payload[:activity.HEAD_BYTES])


def fix_sizes(p):
    """UDP payload sizes as the capture gives them."""
    p.payload_size = p.length - 42
    return p


def tracker(**kw):
    kw.setdefault('sensor', sensor())
    kw.setdefault('pool_for', lambda name: None)
    kw.setdefault('clock', lambda: T0)
    return ActivityTracker(kw.pop('config', None), **kw)


def device(snapshot, ip):
    for d in snapshot['devices']:
        if d['ip'] == ip:
            return d
    return None


def host(record, name):
    for h in record['hostnames']:
        if h['name'] == name:
            return h
    return None


def protocol(record, name):
    for p in record['protocols']:
        if p['name'] == name:
            return p
    return None


# ─── Payloads ────────────────────────────────────────────────────────────────

BT_HANDSHAKE = b'\x13BitTorrent protocol' + bytes(8) + b'H' * 20 + b'P' * 20
DHT_QUERY = b'd1:ad2:id20:' + b'N' * 20 + b'e1:q4:ping1:t2:aa1:y1:qe'
DHT_REPLY = b'd1:rd2:id20:' + b'N' * 20 + b'e1:t2:aa1:y1:re'
DHT_REPLY_WITH_IP = b'd2:ip6:' + b'\x05\x05\x05\x05\x1a\xe1' + b'1:rd2:id20:' + b'N' * 20 + b'e1:y1:re'
UDP_TRACKER_CONNECT = b'\x00\x00\x04\x17\x27\x10\x19\x80' + bytes(4) + b'\x12\x34\x56\x78'
UTP_HEADER = bytes([0x01, 0x00]) + b'\x11' * 18
UTP_WITH_EXTENSION = bytes([0x01, 0x02]) + b'\x11' * 18 + bytes([0x00, 0x04]) + b'\xff' * 4
WG_INITIATION = b'\x01\x00\x00\x00' + b'\xaa' * 144
WG_RESPONSE = b'\x02\x00\x00\x00' + b'\xbb' * 88
WG_DATA = b'\x04\x00\x00\x00' + b'\xcc' * 140
SESSION = b'\x5a' * 8
TIME = b'\x67\x45\x23\x01'                      # a Unix time in 2024
OVPN_PLAIN = b'\x38' + SESSION + b'\x00' + bytes(4)
OVPN_26 = OVPN_PLAIN + b'\x00\x0f\x00\x02\x00\x01\x00\x00'
OVPN_TLS_AUTH = b'\x38' + SESSION + b'\x77' * 20 + b'\x00\x00\x00\x01' + TIME + b'\x00' + bytes(4)
OVPN_TLS_AUTH_256 = b'\x38' + SESSION + b'\x77' * 32 + b'\x00\x00\x00\x01' + TIME + b'\x00' + bytes(4)
OVPN_TLS_CRYPT = b'\x38' + SESSION + b'\x00\x00\x00\x01' + TIME + b'\x99' * 32 + b'\x42' * 5
OVPN_TLS_CRYPT_V2 = b'\x50' + SESSION + b'\x00\x00\x00\x01' + TIME + b'\x99' * 280


class TestSiteNames(unittest.TestCase):

    def test_names_are_lowercase_without_the_root_dot(self):
        self.assertEqual(site_name('WWW.Example.COM.'), 'www.example.com')
        self.assertEqual(site_name('xn--bcher-kva.example'), 'xn--bcher-kva.example')

    def test_what_is_not_a_site_is_left_out(self):
        for value in ('', None, '7.7.7.7', 'printer', 'nas.local', '20.1.0.10.in-addr.arpa',
                      'router.home.arpa', 'a\x00b.example.com', 'has space.example.com',
                      '[2001:db8::1]', 'x' * 250 + '.com', 'example.123'):
            self.assertEqual(site_name(value), '', value)

    def test_an_http_host_loses_its_port(self):
        self.assertEqual(site_name(activity._http_host('Example.com:8080')), 'example.com')
        self.assertEqual(site_name(activity._http_host('7.7.7.7:80')), '')


class TestSignatures(unittest.TestCase):

    def sig(self, proto, payload):
        return payload_signature(proto, payload[:activity.HEAD_BYTES], len(payload))

    def test_bittorrent(self):
        self.assertEqual(self.sig('TCP', BT_HANDSHAKE), ('bittorrent', 'peer handshake', False))
        self.assertEqual(self.sig('UDP', DHT_QUERY), ('bittorrent', 'DHT', False))
        self.assertEqual(self.sig('UDP', DHT_REPLY), ('bittorrent', 'DHT', True))
        self.assertEqual(self.sig('UDP', DHT_REPLY_WITH_IP), ('bittorrent', 'DHT', True))
        self.assertEqual(self.sig('UDP', UDP_TRACKER_CONNECT), ('bittorrent', 'UDP tracker', False))
        self.assertEqual(self.sig('UDP', UTP_HEADER + BT_HANDSHAKE),
                         ('bittorrent', 'peer handshake over uTP', False))
        self.assertEqual(self.sig('UDP', UTP_WITH_EXTENSION + BT_HANDSHAKE),
                         ('bittorrent', 'peer handshake over uTP', False))

    def test_bittorrent_lookalikes_are_not(self):
        self.assertIsNone(self.sig('UDP', BT_HANDSHAKE))            # TCP's, on UDP
        self.assertIsNone(self.sig('UDP', UTP_HEADER + b'\x00' * 68))
        self.assertIsNone(self.sig('UDP', b'd8:announce' + b'x' * 30))
        self.assertIsNone(self.sig('UDP', UDP_TRACKER_CONNECT + b'\x00' * 4))

    def test_wireguard_handshakes_by_type_and_size(self):
        self.assertEqual(self.sig('UDP', WG_INITIATION), ('wireguard', 'handshake initiation', False))
        self.assertEqual(self.sig('UDP', WG_RESPONSE), ('wireguard', 'handshake response', True))
        self.assertIsNone(self.sig('UDP', WG_INITIATION + b'\x00'))
        self.assertIsNone(self.sig('UDP', WG_DATA))
        self.assertIsNone(self.sig('TCP', WG_INITIATION))

    def test_openvpn_client_resets(self):
        for payload in (OVPN_PLAIN, OVPN_26, OVPN_TLS_AUTH, OVPN_TLS_AUTH_256, OVPN_TLS_CRYPT,
                        OVPN_TLS_CRYPT_V2):
            self.assertEqual(self.sig('UDP', payload), ('openvpn', 'client hard reset', False),
                             payload[:16])
        framed = struct.pack('>H', len(OVPN_TLS_AUTH)) + OVPN_TLS_AUTH
        self.assertEqual(self.sig('TCP', framed), ('openvpn', 'client hard reset', False))

    def test_openvpn_lookalikes_are_not(self):
        # A QUIC short header starts 0x40 to 0x7f, so 0x50 alone is not OpenVPN.
        self.assertIsNone(self.sig('UDP', b'\x50' + bytes(range(1, 60))))
        self.assertIsNone(self.sig('UDP', b'\x38' + SESSION + b'\x01' + bytes(4)))
        self.assertIsNone(self.sig('UDP', OVPN_PLAIN + b'\x00'))
        self.assertIsNone(self.sig('UDP', OVPN_TLS_AUTH[:-1] + b'\x01'))
        self.assertIsNone(self.sig('TCP', struct.pack('>H', 200) + OVPN_PLAIN))

    def test_nothing_from_nothing(self):
        self.assertIsNone(payload_signature('UDP', b'', 0))
        self.assertIsNone(payload_signature('ICMP', WG_INITIATION, 148))
        self.assertIsNone(self.sig('UDP', b'\x16\x03\x01' + b'\x00' * 60))


class TestSites(unittest.TestCase):

    def test_a_devices_lookup_is_a_sighting(self):
        t = tracker()
        t.observe(lookup('WWW.Example.com.'))
        t.observe(lookup('www.example.com', ts=T0 + 5))
        d = device(t.snapshot(T0 + 10), LAPTOP)
        self.assertEqual(d['mac'], LAPTOP_MAC)
        h = host(d, 'www.example.com')
        self.assertEqual((h['count'], h['dns'], h['tls'], h['http']), (2, 2, 0, 0))
        self.assertEqual(h['first'], activity._iso(T0))
        self.assertEqual(h['last'], activity._iso(T0 + 5))

    def test_the_answer_names_the_connection_and_its_data(self):
        t = tracker()
        t.observe(lookup('cdn.example.net'))
        t.observe(answer('cdn.example.net', 'edge.example-cdn.net', WEB))
        t.observe(out(LAPTOP, 50000, WEB, 443, size=100))
        t.observe(back(WEB, 443, LAPTOP, 50000, size=1500))
        t.observe(back(WEB, 443, LAPTOP, 50000, size=1500))
        d = device(t.snapshot(T0 + 10), LAPTOP)
        h = host(d, 'cdn.example.net')
        self.assertEqual((h['bytes_out'], h['bytes_in'], h['count']), (100, 3000, 1))
        self.assertEqual((d['bytes_out'], d['bytes_in']), (100, 3000))
        self.assertIsNone(host(d, 'edge.example-cdn.net'))

    def test_an_answer_is_only_for_the_device_that_asked(self):
        t = tracker()
        t.observe(answer('cdn.example.net', WEB))
        t.observe(out(PHONE, 50000, WEB, 443, mac=PHONE_MAC))
        self.assertEqual(device(t.snapshot(T0 + 1), PHONE)['hostnames'], [])

    def test_the_server_name_names_the_connection(self):
        t = tracker()
        t.observe(answer('a.example.com', WEB))
        t.observe(out(LAPTOP, 50001, WEB, 443, size=600, tls_sni='b.example.org'))
        t.observe(back(WEB, 443, LAPTOP, 50001, size=4000))
        d = device(t.snapshot(T0 + 1), LAPTOP)
        h = host(d, 'b.example.org')
        self.assertEqual((h['tls'], h['bytes_out'], h['bytes_in']), (1, 600, 4000))
        self.assertIsNone(host(d, 'a.example.com'))

    def test_quic_names_count_as_tls(self):
        t = tracker()
        t.observe(out(LAPTOP, 50002, WEB, 443, proto='UDP', size=1300, tls_sni='video.example.com'))
        self.assertEqual(host(device(t.snapshot(T0 + 1), LAPTOP), 'video.example.com')['tls'], 1)

    def test_plaintext_http_hosts(self):
        t = tracker()
        t.observe(out(LAPTOP, 50003, WEB, 80, http_host='Plain.Example.com:8080', http_path='/x'))
        t.observe(out(LAPTOP, 50003, WEB, 80, http_host='Plain.Example.com:8080', http_path='/y'))
        t.observe(out(LAPTOP, 50004, WEB, 80, http_host='7.7.7.7'))
        d = device(t.snapshot(T0 + 1), LAPTOP)
        self.assertEqual([h['name'] for h in d['hostnames']], ['plain.example.com'])
        self.assertEqual(d['hostnames'][0]['http'], 2)

    def test_a_name_from_the_far_end_is_not_the_devices(self):
        """An internet client's server name names the published server, not a
        site the device visited."""
        t = tracker()
        t.observe(back(PEER, 40000, LAPTOP, 443, tls_sni='hub.example.org'))
        self.assertEqual(device(t.snapshot(T0 + 1), LAPTOP)['hostnames'], [])


class TestWhichEndIsTheDevice(unittest.TestCase):

    def test_the_router_and_resolvers_lookups_are_left_out(self):
        t = tracker()
        t.observe(lookup('upstream.example.com', asker=ROUTER, mac=ROUTER_MAC, server='9.9.9.9'))
        t.observe(lookup('for-a-client.example.com', asker=RESOLVER, mac=RESOLVER_MAC,
                         server='9.9.9.9'))
        t.observe(out(RESOLVER, 50000, WEB, 443, mac=RESOLVER_MAC, tls_sni='updates.example.com'))
        t.observe(out(ROUTER, 50000, WEB, 443, mac=ROUTER_MAC, tls_sni='firmware.example.com'))
        snap = t.snapshot(T0 + 1)
        self.assertIsNone(device(snap, ROUTER))
        resolver = device(snap, RESOLVER)
        self.assertEqual([h['name'] for h in resolver['hostnames']], ['updates.example.com'])

    def test_a_learnt_resolvers_lookups_are_left_out(self):
        ctx = sensor(dns_servers=[])
        server = '10.1.0.54'
        for client in ('10.1.0.30', '10.1.0.31', '10.1.0.32'):
            ctx.note_dns_answer(server, client)
        t = tracker(sensor=ctx)
        t.observe(lookup('for-a-client.example.com', asker=server, mac=RESOLVER_MAC,
                         server='9.9.9.9'))
        self.assertEqual(device(t.snapshot(T0 + 1), server)['hostnames'], [])

    def test_traffic_inside_the_network_or_outside_it_is_not_counted(self):
        t = tracker()
        t.observe(pkt(protocol='TCP', src_ip=LAPTOP, src_port=50000, dst_ip=PHONE, dst_port=445,
                      src_mac=LAPTOP_MAC, dst_mac=PHONE_MAC, length=1000))
        t.observe(pkt(protocol='TCP', src_ip=WEB, src_port=443, dst_ip=PEER, dst_port=50000,
                      src_mac=ROUTER_MAC, dst_mac=ROUTER_MAC, length=1000))
        t.observe(pkt(protocol='UDP', src_ip=LAPTOP, src_port=5353, dst_ip='224.0.0.251',
                      dst_port=5353, src_mac=LAPTOP_MAC, length=100, dns_query='nas.example.com'))
        t.observe(pkt(protocol='ICMP', src_ip=LAPTOP, dst_ip=WEB, src_mac=LAPTOP_MAC, length=98))
        self.assertEqual(t.snapshot(T0 + 1)['devices'], [])

    def test_a_routed_device_has_no_mac(self):
        """From another network its frames carry the router's MAC."""
        t = tracker()
        t.observe(out(ROUTED, 50000, WEB, 443, mac=ROUTER_MAC, tls_sni='site.example.com'))
        d = device(t.snapshot(T0 + 1), ROUTED)
        self.assertIsNone(d['mac'])
        self.assertEqual(d['macs'], [])

    def test_an_internet_address_of_the_network_by_its_mac(self):
        """IPv6 devices have internet addresses; on a mirror their frames are
        not the router's."""
        t = tracker()
        t.observe(out('2600::20', 50000, '2a00::1', 443, tls_sni='v6.example.com'))
        t.observe(back('2a00::1', 443, '2600::20', 50000))
        d = device(t.snapshot(T0 + 1), '2600::20')
        self.assertEqual((d['bytes_out'], d['bytes_in']), (100, 1500))
        self.assertIsNone(device(t.snapshot(T0 + 1), '2a00::1'))

    def test_host_mode_knows_this_computers_own_addresses(self):
        t = tracker(sensor=None, own_addresses=lambda: {'2600::20'})
        t.observe(out('2600::20', 50000, '2a00::1', 443, mac=LAPTOP_MAC, tls_sni='v6.example.com'))
        t.observe(out(LAPTOP, 50000, WEB, 443, tls_sni='v4.example.com'))
        snap = t.snapshot(T0 + 1)
        self.assertEqual(snap['sensor_mode'], 'host')
        self.assertEqual(device(snap, '2600::20')['mac'], LAPTOP_MAC)
        self.assertIsNotNone(device(snap, LAPTOP))

    def test_a_mac_seen_with_an_address_is_listed_newest_first(self):
        t = tracker()
        t.observe(out(LAPTOP, 50000, WEB, 443, mac=PHONE_MAC))
        t.observe(out(LAPTOP, 50001, WEB, 443, ts=T0 + 60))
        d = device(t.snapshot(T0 + 61), LAPTOP)
        self.assertEqual(d['mac'], LAPTOP_MAC)
        self.assertEqual(d['macs'], [LAPTOP_MAC, PHONE_MAC])


class TestProtocols(unittest.TestCase):

    def test_wireguard_and_the_data_after_its_handshake(self):
        t = tracker()
        t.observe(fix_sizes(udp_out(LAPTOP, 40000, PEER, 51820, WG_INITIATION)))
        t.observe(fix_sizes(udp_back(PEER, 51820, LAPTOP, 40000, WG_RESPONSE)))
        t.observe(fix_sizes(udp_out(LAPTOP, 40000, PEER, 51820, WG_DATA)))
        p = protocol(device(t.snapshot(T0 + 1), LAPTOP), 'wireguard')
        self.assertEqual((p['count'], p['inbound']), (1, 0))
        self.assertEqual(p['how'], ['handshake initiation'])
        self.assertEqual(p['bytes_out'], 2 * 42 + len(WG_INITIATION) + len(WG_DATA))
        self.assertEqual(p['bytes_in'], 42 + len(WG_RESPONSE))

    def test_a_reply_seen_first_still_names_who_started(self):
        t = tracker()
        t.observe(fix_sizes(udp_back(PEER, 51820, LAPTOP, 40000, WG_RESPONSE)))
        t.observe(fix_sizes(udp_out(LAPTOP, 40001, PEER, 6881, DHT_REPLY)))
        d = device(t.snapshot(T0 + 1), LAPTOP)
        self.assertEqual(protocol(d, 'wireguard')['inbound'], 0)
        self.assertEqual(protocol(d, 'bittorrent')['inbound'], 1)

    def test_bittorrent_each_way(self):
        t = tracker()
        t.observe(fix_sizes(udp_back(PEER, 6881, LAPTOP, 6881, DHT_QUERY)))
        t.observe(fix_sizes(udp_out(LAPTOP, 6881, '5.5.5.6', 6881, DHT_QUERY)))
        t.observe(out(LAPTOP, 50000, '5.5.5.7', 51413, size=54 + len(BT_HANDSHAKE),
                      _head=BT_HANDSHAKE))
        t.observe(fix_sizes(udp_out(LAPTOP, 6881, '5.5.5.8', 6969, UDP_TRACKER_CONNECT)))
        t.observe(out(LAPTOP, 50001, WEB, 80, http_host='tracker.example.org',
                      http_path='/announce?info_hash=%12%34&peer_id=x'))
        p = protocol(device(t.snapshot(T0 + 1), LAPTOP), 'bittorrent')
        self.assertEqual((p['count'], p['inbound']), (5, 1))
        self.assertEqual(p['how'], ['DHT', 'HTTP tracker announce', 'UDP tracker',
                                    'peer handshake'])

    def test_openvpn(self):
        t = tracker()
        t.observe(fix_sizes(udp_out(LAPTOP, 40000, PEER, 1194, OVPN_TLS_CRYPT)))
        p = protocol(device(t.snapshot(T0 + 1), LAPTOP), 'openvpn')
        self.assertEqual((p['count'], p['how']), (1, ['client hard reset']))

    def test_stratum_and_mining_pools_by_name(self):
        t = tracker(pool_for=activity._mining_pool_lookup())
        t.observe(out(LAPTOP, 50000, PEER, 3333, app_protocol='stratum'))
        t.observe(out(LAPTOP, 50001, WEB, 443, tls_sni='eu.2miners.com'))
        d = device(t.snapshot(T0 + 1), LAPTOP)
        self.assertEqual(protocol(d, 'stratum')['how'], ['Stratum JSON-RPC'])
        self.assertEqual(protocol(d, 'mining-pool')['how'], ['pool 2miners.com'])

    def test_a_mining_pool_named_by_its_lookup(self):
        t = tracker(pool_for=activity._mining_pool_lookup())
        t.observe(answer('xmr.2miners.com', PEER, asker=PHONE, mac=PHONE_MAC))
        t.observe(out(PHONE, 50000, PEER, 2222, mac=PHONE_MAC))
        t.observe(back(PEER, 2222, PHONE, 50000, mac=PHONE_MAC))
        p = protocol(device(t.snapshot(T0 + 1), PHONE), 'mining-pool')
        self.assertEqual((p['count'], p['bytes_out'], p['bytes_in']), (1, 100, 1500))

    def test_tor_by_the_relay_list(self):
        relays = {(RELAY, 9001)}
        t = tracker(is_tor_relay=lambda ip, port: (ip, port) in relays)
        t.observe(out(LAPTOP, 50000, RELAY, 9001))
        t.observe(back(RELAY, 9001, LAPTOP, 50000))
        t.observe(out(LAPTOP, 50001, RELAY, 443))
        p = protocol(device(t.snapshot(T0 + 1), LAPTOP), 'tor')
        self.assertEqual((p['count'], p['bytes_out'], p['bytes_in']), (1, 100, 1500))

    def test_only_a_flows_first_packets_are_looked_at(self):
        t = tracker()
        for i in range(activity.CLASSIFY_PACKETS):
            t.observe(out(LAPTOP, 40000, PEER, 51820, proto='UDP', size=100, ts=T0 + i))
        t.observe(fix_sizes(udp_out(LAPTOP, 40000, PEER, 51820, WG_INITIATION, ts=T0 + 20)))
        self.assertEqual(device(t.snapshot(T0 + 21), LAPTOP)['protocols'], [])


class TestWindowAndLimits(unittest.TestCase):

    def test_the_window_is_the_last_24_hours(self):
        t = tracker()
        t.observe(lookup('old.example.com', ts=T0))
        t.observe(lookup('new.example.com', ts=T0 + 20 * 3600))
        snap = t.snapshot(T0 + 23 * 3600)
        self.assertEqual(len(device(snap, LAPTOP)['hostnames']), 2)
        self.assertEqual(snap['since'], activity._iso(T0))
        snap = t.snapshot(T0 + 26 * 3600)
        self.assertEqual([h['name'] for h in device(snap, LAPTOP)['hostnames']],
                         ['new.example.com'])
        self.assertEqual(snap['since'], activity._iso((int((T0 + 26 * 3600) // 3600) - 24) * 3600))
        self.assertEqual(t.snapshot(T0 + 46 * 3600)['devices'], [])

    def test_the_busiest_names_are_kept(self):
        t = tracker(config=_Config(activity={'max_hostnames': 10}))
        for i in range(15):
            t.observe(out(LAPTOP, 50000 + i, WEB, 443, size=100 + i, tls_sni=f's{i}.example.com'))
        d = device(t.snapshot(T0 + 1), LAPTOP)
        self.assertEqual(d['hostnames_seen'], 15)
        self.assertTrue(d['hostnames_truncated'])
        self.assertEqual([h['name'] for h in d['hostnames']],
                         [f's{i}.example.com' for i in range(14, 4, -1)])

    def test_a_flood_of_names_in_an_hour_is_capped(self):
        t = tracker()
        with mock.patch.object(activity, 'MAX_HOSTS_PER_HOUR', 5):
            for i in range(8):
                t.observe(lookup(f'n{i}.example.com'))
        d = device(t.snapshot(T0 + 1), LAPTOP)
        self.assertEqual(d['hostnames_seen'], 5)
        self.assertTrue(d['hostnames_truncated'])

    def test_idle_connections_are_forgotten(self):
        t = tracker()
        t.observe(out(LAPTOP, 50000, WEB, 443))
        self.assertEqual(len(t._flows), 1)
        t.observe(out(LAPTOP, 50001, WEB, 443, ts=T0 + activity.FLOW_IDLE_SEC + 61))
        self.assertEqual(list(t._flows), [('TCP', LAPTOP, 50001, WEB, 443)])

    def test_a_bad_packet_is_not_counted_and_not_raised(self):
        t = tracker()
        t.observe(pkt(protocol='TCP', timestamp='soon', src_ip=LAPTOP, dst_ip=WEB))
        t.observe(object())
        self.assertEqual(t.snapshot(T0 + 1)['devices'], [])


class TestTheFile(unittest.TestCase):
    """The shape another program reads: changing it breaks that program."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='ns_activity_')
        self.path = os.path.join(self.dir, 'activity.json')

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_shape(self):
        t = tracker(path=self.path, version='9.9.9')
        t.observe(lookup('site.example.com'))
        t.observe(out(LAPTOP, 50000, WEB, 443, tls_sni='site.example.com'))
        t.observe(fix_sizes(udp_out(LAPTOP, 40000, PEER, 51820, WG_INITIATION)))
        self.assertTrue(t.write(T0 + 1))
        with open(self.path, encoding='utf-8') as f:
            data = json.load(f)
        self.assertEqual(set(data), {'format', 'generator', 'generated', 'since', 'window_hours',
                                     'sensor_mode', 'devices_not_kept', 'devices'})
        self.assertEqual((data['format'], data['generator'], data['window_hours'],
                          data['sensor_mode']), (1, 'NetSentinel 9.9.9', 24, 'network'))
        self.assertEqual(data['generated'], activity._iso(T0 + 1))
        d = data['devices'][0]
        self.assertEqual(set(d), {'ip', 'mac', 'macs', 'first', 'last', 'bytes_out', 'bytes_in',
                                  'hostnames_seen', 'hostnames_truncated', 'hostnames',
                                  'protocols'})
        self.assertEqual(set(d['hostnames'][0]), {'name', 'count', 'dns', 'tls', 'http',
                                                  'bytes_out', 'bytes_in', 'first', 'last'})
        self.assertEqual(set(d['protocols'][0]), {'name', 'how', 'count', 'inbound', 'bytes_out',
                                                  'bytes_in', 'first', 'last'})
        self.assertTrue(d['first'].endswith('Z'))

    def test_written_every_five_minutes(self):
        clock = [T0]
        t = tracker(path=self.path, clock=lambda: clock[0])
        t.observe(lookup('site.example.com'))
        clock[0] = T0 + 60
        self.assertFalse(t.maybe_write())
        self.assertFalse(os.path.exists(self.path))
        clock[0] = T0 + activity.WRITE_EVERY_SEC
        self.assertTrue(t.maybe_write())
        self.assertTrue(os.path.exists(self.path))
        self.assertFalse(os.path.exists(self.path + '.tmp'))
        self.assertFalse(t.maybe_write())

    def test_a_failed_write_is_tried_again_and_not_raised(self):
        os.makedirs(self.path)                 # a folder where the file goes
        clock = [T0]
        t = tracker(path=self.path, clock=lambda: clock[0])
        clock[0] = T0 + activity.WRITE_EVERY_SEC
        self.assertFalse(t.maybe_write())
        clock[0] += 5
        self.assertFalse(t.maybe_write())      # tried again at the next tick
        self.assertEqual(t._write_failing_since, T0 + activity.WRITE_EVERY_SEC)

    def test_snapshot_while_packets_arrive(self):
        t = tracker()
        stop = threading.Event()
        errors = []

        def feed():
            i = 0
            while not stop.is_set():
                t.observe(out(LAPTOP, 40000 + i % 1000, WEB, 443, tls_sni=f's{i % 50}.example.com',
                              ts=T0 + i * 0.01))
                i += 1

        worker = threading.Thread(target=feed, daemon=True)
        worker.start()
        try:
            for _ in range(20):
                try:
                    json.dumps(t.snapshot(T0 + 1))
                except Exception as e:     # noqa: BLE001 - any is a failure
                    errors.append(e)
        finally:
            stop.set()
            worker.join(5)
        self.assertEqual(errors, [])


class TestSettings(unittest.TestCase):

    def test_off_by_default(self):
        from src.config import DEFAULT_CONFIG
        self.assertIs(DEFAULT_CONFIG['activity']['enabled'], False)
        self.assertEqual(DEFAULT_CONFIG['activity']['max_hostnames'], 300)

    def test_max_hostnames_is_a_number_in_range(self):
        from src.config import typed_settings, DEFAULT_CONFIG
        import copy
        data = copy.deepcopy(DEFAULT_CONFIG)
        data['activity']['max_hostnames'] = '3'
        self.assertEqual(typed_settings(data)['activity']['max_hostnames'], 10)


class TestCapture(unittest.TestCase):

    def test_the_worker_tells_the_observer_of_every_packet(self):
        """Shed and sampled-out packets too: the observer counts bytes."""
        from src.capture import CaptureEngine
        engine = CaptureEngine(reset_config())
        seen, inspected = [], []
        engine.observer = seen.append
        engine.packet_callback = inspected.append
        for i in range(1500):                    # backlog > 1000 -> 1 in 4 inspected
            p = out(LAPTOP, 50000, WEB, 443)
            p.account_only = i % 10 == 0
            engine._packet_queue.put_nowait(p)
        stop = threading.Event()
        worker = threading.Thread(target=engine._worker_loop, args=(stop,), daemon=True)
        worker.start()
        deadline = time.time() + 10
        while len(seen) < 1500 and time.time() < deadline:
            time.sleep(0.05)
        stop.set()
        worker.join(2)
        self.assertEqual(len(seen), 1500)
        self.assertLess(len(inspected), 1500)

    def test_an_observer_that_fails_does_not_stop_inspection(self):
        from src.capture import CaptureEngine
        engine = CaptureEngine(reset_config())
        inspected = []
        engine.packet_callback = inspected.append

        def broken(p):
            raise RuntimeError('broken')
        engine.observer = broken
        engine._packet_queue.put_nowait(out(LAPTOP, 50000, WEB, 443))
        stop = threading.Event()
        worker = threading.Thread(target=engine._worker_loop, args=(stop,), daemon=True)
        worker.start()
        deadline = time.time() + 5
        while not inspected and time.time() < deadline:
            time.sleep(0.05)
        stop.set()
        worker.join(2)
        self.assertEqual(len(inspected), 1)

    @unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
    def test_the_payloads_first_bytes_are_kept_only_while_observed(self):
        from scapy.all import Ether, IP, UDP, Raw
        from src.capture import CaptureEngine
        frame = Ether(bytes(Ether(src=LAPTOP_MAC, dst=ROUTER_MAC) / IP(src=LAPTOP, dst=PEER)
                            / UDP(sport=40000, dport=51820) / Raw(WG_INITIATION)))
        engine = CaptureEngine(reset_config())
        self.assertEqual(engine._extract_packet_info(frame)._head, b'')
        engine.observer = lambda p: None
        info = engine._extract_packet_info(frame)
        self.assertEqual(info._head, WG_INITIATION[:activity.HEAD_BYTES])
        self.assertEqual(payload_signature(info.protocol, info._head, info.payload_size),
                         ('wireguard', 'handshake initiation', False))


if __name__ == '__main__':
    unittest.main()

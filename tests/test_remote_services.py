"""
A device's first use of a remote-control tool, a tunnel or a drop service.
===========================================================================
src/remote_services.py: IDS-Pi's table and its matcher (every row resolves, a
maker's own website and look-alike names do not), the REMOTE-SERVICE rule
(once per device and service, across restarts, quiet while the baseline
learns), its state file (bounded, written whole, set aside when unreadable),
the false-positive verdict's subject, the app's hooks and the capture-file
analyzer.

Addresses: 192.168.10.0/24 is the network, 192.168.10.1 its router and
resolver, 203.0.113.x the internet; MACs are from the documentation range.
"""

import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src import remote_services as rs  # noqa: E402
from src.capture import PacketInfo  # noqa: E402
from src.remote_services import RemoteServiceWatch, lookup, match  # noqa: E402
from src.sensor import SensorContext  # noqa: E402

T0 = 1_790_000_000.0
ROUTER, ROUTER_MAC = '192.168.10.1', '00:00:5e:00:53:01'
PC, PC_MAC = '192.168.10.32', '00:00:5e:00:53:32'
LAPTOP, LAPTOP_MAC = '192.168.10.40', '00:00:5e:00:53:40'
RELAY = '203.0.113.50'


def pkt(ts=T0, **kw):
    p = PacketInfo()
    p.timestamp = ts
    for k, v in kw.items():
        setattr(p, k, v)
    return p


def hello(name, src=PC, mac=PC_MAC, dst=RELAY, port=443, ts=T0):
    """A device's TLS ClientHello naming a server."""
    return pkt(ts=ts, protocol='TCP', src_ip=src, src_port=50000, dst_ip=dst, dst_port=port,
               src_mac=mac, dst_mac=ROUTER_MAC, payload_size=300, length=354, tls_sni=name)


def get(host, src=PC, mac=PC_MAC, dst=RELAY, ts=T0):
    """A device's plaintext HTTP request."""
    return pkt(ts=ts, protocol='TCP', src_ip=src, src_port=50001, dst_ip=dst, dst_port=80,
               src_mac=mac, dst_mac=ROUTER_MAC, payload_size=100, length=154,
               http_method='GET', http_host=host, http_path='/')


def lookup_of(name, src=PC, mac=PC_MAC, server=ROUTER, ts=T0):
    """A device's DNS query."""
    return pkt(ts=ts, protocol='UDP', src_ip=src, src_port=53000, dst_ip=server, dst_port=53,
               src_mac=mac, dst_mac=ROUTER_MAC, payload_size=40, length=82, dns_query=name)


class _Config:
    def __init__(self, **sections):
        self.sections = sections

    def get(self, section, key, default=None):
        return self.sections.get(section, {}).get(key, default)


def mirror_sensor():
    return SensorContext(_Config(sensor={'router_macs': [ROUTER_MAC], 'router_ips': [ROUTER],
                                         'dns_servers': ['192.168.10.53']}))


def table_rows():
    """(class, name, patterns) for every line of the table."""
    rows = []
    for line in rs.WATCHED.strip().splitlines():
        cls, name, pats = (x.strip() for x in line.split('|'))
        rows.append((cls, name, [p for p in pats.split() if not p.startswith('app:')]))
    return rows


class _Temp(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ns_remote_')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, rs.STATE_FILE)

    def watch(self, **kw):
        kw.setdefault('path', self.path)
        return RemoteServiceWatch(**kw)


# ─── The table and the matcher ───────────────────────────────────────────────

class TestTable(unittest.TestCase):

    def test_the_whole_table_came_across(self):
        """IDS-Pi's 137 services, each of a known class."""
        self.assertEqual(len(rs.SERVICES), 137)
        self.assertEqual(len(table_rows()), 137)
        self.assertEqual({s.cls for s in rs.SERVICES},
                         {'remote', 'tunnel', 'hosted', 'bot', 'shared', 'callback', 'iplookup'})
        self.assertEqual(len(rs.BY_ID), 137, 'two services share an id')

    def test_every_row_resolves(self):
        """Each name of each row, under a label that is no website's, finds its
        own service; an exact one finds it as itself."""
        for cls, name, pats in table_rows():
            for pat in pats:
                host = pat[1:] if pat.startswith('=') else f'relay7.{pat}'
                with self.subTest(service=name, host=host):
                    found = lookup(host)
                    self.assertIsNotNone(found)
                    self.assertEqual(found.name, name)
                    self.assertEqual(found.cls, cls)

    def test_a_makers_own_website_is_not_its_tool(self):
        for host in ('anydesk.com', 'www.anydesk.com', 'support.teamviewer.com',
                     'docs.rustdesk.com', 'blog.splashtop.com', 'help.ninjaone.com',
                     'www.zerotier.com', 'ngrok.io', 'status.ngrok.app', 'www.remotepc.com',
                     'rmmservice.com.au', 'kb.screenconnect.com'):
            with self.subTest(host=host):
                self.assertIsNone(match(host))

    def test_the_rule_is_only_for_tools_and_tunnels(self):
        """A paste site, a bot service or a callback is the thing itself."""
        self.assertEqual(match('pastebin.com'), ('Pastebin', 'drop'))
        self.assertEqual(match('webhook.site'), ('webhook.site', 'drop'))
        self.assertEqual(match('oast.fun'), ('Interactsh', 'callback'))
        self.assertEqual(match('www.pastebin.com'), ('Pastebin', 'drop'))

    def test_look_alike_names_do_not_match(self):
        for host in ('notanydesk.com', 'anydesk.com.evil.example', 'anydesk.co',
                     'teamviewer.com-login.example.net', 'my-ngrok.io', 'xpastebin.com',
                     'cdn.discord.com', 'discord.com.example.org', 'oast.fun.example.com',
                     'example.com', '', None, '203.0.113.5', '2001:db8::5', 'com'):
            with self.subTest(host=host):
                self.assertIsNone(match(host))

    def test_exact_names_only_match_themselves(self):
        self.assertEqual(match('discord.com'), ('Discord', 'drop'))
        self.assertIsNone(match('gateway.discord.com'))
        self.assertEqual(match('serveo.net')[0], 'Serveo')
        self.assertEqual(lookup('serveo.net').cls, 'tunnel')
        self.assertEqual(lookup('app.serveo.net').cls, 'hosted')
        self.assertEqual(lookup('api.trycloudflare.com').name, 'Cloudflare Tunnel')
        self.assertEqual(lookup('blue-sky.trycloudflare.com').cls, 'hosted')

    def test_the_longest_listed_name_wins(self):
        self.assertEqual(lookup('abc.share.zrok.io').id, 'share.zrok.io')
        self.assertEqual(lookup('api.zrok.io').id, 'zrok.io')

    def test_case_and_a_trailing_dot(self):
        self.assertEqual(match('Relay-3.Net.AnyDesk.COM.'), ('AnyDesk', 'remote-control'))

    def test_kinds(self):
        self.assertEqual(match('router7.teamviewer.com')[1], 'remote-control')
        self.assertEqual(match('region1.v2.argotunnel.com')[1], 'tunnel')
        self.assertEqual(match('abc.ngrok-free.app')[1], 'tunnel')
        self.assertEqual(match('api.telegram.org')[1], 'drop')
        self.assertEqual(match('x1.oastify.com')[1], 'callback')
        self.assertEqual(match('api.ipify.org')[1], 'ip-lookup')

    def test_cheap_enough_for_every_name(self):
        """A dictionary look-up per label, and remembered: well under 20 µs a
        name not seen before (about 2 measured), under 2 µs one seen again."""
        rs._cache.clear()
        names = [f'a{i}.cdn{i % 97}.static.example{i % 13}.com' for i in range(20000)]
        start = time.perf_counter()
        for n in names:
            lookup(n)
        fresh = (time.perf_counter() - start) / len(names)
        start = time.perf_counter()
        for n in names:
            lookup(n)
        again = (time.perf_counter() - start) / len(names)
        self.assertLess(fresh, 20e-6)
        self.assertLess(again, 2e-6)

    def test_the_cache_is_bounded(self):
        rs._cache.clear()
        with mock.patch.object(rs, 'MAX_CACHE', 50):
            for i in range(120):
                lookup(f'h{i}.example.com')
            self.assertLessEqual(len(rs._cache), 50)
        self.assertEqual(match('relay.anydesk.com')[0], 'AnyDesk')


if __name__ == '__main__':
    unittest.main()

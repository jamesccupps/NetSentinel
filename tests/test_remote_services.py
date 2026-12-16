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

import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from collections import deque
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import SCAPY_REAL, reset_config  # noqa: E402

from src import remote_services as rs  # noqa: E402
from src.capture import PacketInfo  # noqa: E402
from src.remote_services import RemoteServiceWatch, lookup, match  # noqa: E402
from src.sensor import SensorContext  # noqa: E402

if SCAPY_REAL:
    from scapy.all import DNS, DNSQR, IP, UDP, Ether, wrpcap  # noqa: E402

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


# ─── The rule ────────────────────────────────────────────────────────────────

class TestFirstUse(_Temp):

    def test_first_use_alerts_and_the_second_does_not(self):
        watch = self.watch()
        first = watch.observe(hello('relay-1.net.anydesk.com'))
        self.assertEqual(len(first), 1)
        alert = first[0]
        self.assertEqual(alert.rule_id, 'REMOTE-SERVICE')
        self.assertEqual(alert.severity, 'MEDIUM')
        self.assertEqual(alert.src_ip, PC)
        self.assertEqual(alert.dst_ip, RELAY)
        self.assertEqual(alert.timestamp, T0)
        ev = alert.evidence
        self.assertEqual(ev['service'], 'AnyDesk')
        self.assertEqual(ev['kind'], 'remote-control')
        self.assertEqual(ev['host_name'], 'relay-1.net.anydesk.com')
        self.assertEqual(ev['seen_in'], 'TLS')
        self.assertEqual(ev['device'], PC_MAC)
        self.assertEqual(ev['device_mac'], PC_MAC)
        self.assertIn('AnyDesk', alert.title)
        self.assertIn('install or run AnyDesk', ev['recommendation'])
        self.assertIn('relay-1.net.anydesk.com', alert.description)
        self.assertEqual(watch.observe(hello('relay-2.net.anydesk.com', ts=T0 + 5)), [])
        self.assertEqual(watch.observe(lookup_of('boot.net.anydesk.com', ts=T0 + 6)), [])

    def test_another_device_alerts_for_itself(self):
        watch = self.watch()
        self.assertEqual(len(watch.observe(hello('relay.anydesk.com'))), 1)
        other = watch.observe(hello('relay.anydesk.com', src=LAPTOP, mac=LAPTOP_MAC))
        self.assertEqual(len(other), 1)
        self.assertEqual(other[0].src_ip, LAPTOP)

    def test_another_service_alerts_for_the_same_device(self):
        watch = self.watch()
        self.assertEqual(len(watch.observe(hello('relay.anydesk.com'))), 1)
        self.assertEqual(len(watch.observe(hello('router3.teamviewer.com'))), 1)

    def test_a_drop_site_is_low_and_a_tunnel_medium(self):
        watch = self.watch()
        self.assertEqual(watch.observe(get('pastebin.com'))[0].severity, 'LOW')
        self.assertEqual(watch.observe(hello('tunnel.us.ngrok.com'))[0].severity, 'MEDIUM')
        self.assertEqual(watch.observe(hello('x9.oast.pro'))[0].severity, 'MEDIUM')
        alert = watch.observe(get('paste.ee:8080'))[0]
        self.assertEqual(alert.evidence['seen_in'], 'HTTP')
        self.assertEqual(alert.evidence['host_name'], 'paste.ee')

    def test_an_ip_lookup_is_recorded_not_alerted(self):
        watch = self.watch()
        self.assertEqual(watch.observe(hello('api.ipify.org')), [])
        self.assertTrue(watch.known(PC_MAC, 'ipify.org'))

    def test_a_lookup_counts_for_tools_not_for_web_services(self):
        """TeamViewer names no server in its own protocol, so its lookup is
        the sign; a browser looks up the links of a page it shows."""
        watch = self.watch()
        found = watch.observe(lookup_of('router7.teamviewer.com'))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence['seen_in'], 'DNS')
        self.assertEqual(found[0].dst_ip, '')
        self.assertEqual(watch.observe(lookup_of('pastebin.com')), [])
        self.assertEqual(watch.observe(lookup_of('abc.ngrok-free.app')), [])
        self.assertEqual(len(watch.observe(lookup_of('x1.oast.fun'))), 1)

    def test_a_dns_answer_is_not_a_use(self):
        watch = self.watch()
        answer = pkt(protocol='UDP', src_ip=ROUTER, src_port=53, dst_ip=PC, dst_port=53000,
                     src_mac=ROUTER_MAC, dst_mac=PC_MAC, dns_query='router7.teamviewer.com',
                     dns_rcode=0, dns_answers=('203.0.113.7',))
        self.assertEqual(watch.observe(answer), [])

    def test_the_makers_website_is_quiet(self):
        watch = self.watch()
        for p in (hello('anydesk.com'), hello('www.anydesk.com'), get('www.teamviewer.com'),
                  lookup_of('support.rustdesk.com')):
            self.assertEqual(watch.observe(p), [])
        self.assertEqual(watch.snapshot(T0)['devices'], [])

    def test_ordinary_traffic_costs_one_look(self):
        watch = self.watch()
        plain = pkt(protocol='TCP', src_ip=PC, dst_ip=RELAY, src_port=50000, dst_port=443)
        start = time.perf_counter()
        for _ in range(20000):
            watch.observe(plain)
        self.assertLess((time.perf_counter() - start) / 20000, 20e-6)

    def test_a_device_without_its_own_mac_is_its_address(self):
        watch = self.watch()
        alert = watch.observe(hello('relay.anydesk.com', mac=''))[0]
        self.assertEqual(alert.evidence['device'], PC)
        self.assertIsNone(alert.evidence['device_mac'])

    def test_an_internet_hosts_name_is_not_a_device(self):
        """Only names devices here send count."""
        watch = self.watch()
        self.assertEqual(watch.observe(hello('relay.anydesk.com', src='224.0.0.251')), [])
        self.assertEqual(watch.observe(hello('relay.anydesk.com', src='127.0.0.1')), [])

    def test_never_raises(self):
        watch = self.watch()
        broken = pkt(tls_sni='relay.anydesk.com', src_ip=None, timestamp='later')
        self.assertEqual(watch.observe(broken), [])


class TestOnAMirror(_Temp):

    def test_a_resolvers_lookups_for_others_do_not_count(self):
        watch = self.watch(sensor=mirror_sensor())
        self.assertEqual(watch.observe(lookup_of('router7.teamviewer.com', src='192.168.10.53',
                                                 mac='00:00:5e:00:53:35', server='203.0.113.53')),
                         [])
        self.assertEqual(watch.observe(lookup_of('router7.teamviewer.com', src=ROUTER,
                                                 mac=ROUTER_MAC, server='203.0.113.53')), [])

    def test_a_device_routed_from_another_network_is_its_address(self):
        watch = self.watch(sensor=mirror_sensor())
        alert = watch.observe(hello('relay.anydesk.com', src='10.2.0.22', mac=ROUTER_MAC))[0]
        self.assertEqual(alert.evidence['device'], '10.2.0.22')

    def test_every_device_on_the_mirror(self):
        watch = self.watch(sensor=mirror_sensor())
        self.assertEqual(len(watch.observe(hello('relay.anydesk.com'))), 1)
        self.assertEqual(len(watch.observe(hello('relay.anydesk.com', src=LAPTOP,
                                                 mac=LAPTOP_MAC))), 1)


class TestLearning(_Temp):

    def test_nothing_alerts_while_learning_and_known_pairs_stay_quiet(self):
        learning = [True]
        watch = self.watch(learning=lambda: learning[0])
        self.assertEqual(watch.observe(hello('relay.anydesk.com')), [])
        self.assertEqual(watch.observe(lookup_of('router1.teamviewer.com', src=LAPTOP,
                                                 mac=LAPTOP_MAC)), [])
        learning[0] = False
        self.assertEqual(watch.observe(hello('relay.anydesk.com', ts=T0 + 9000)), [])
        self.assertEqual(watch.observe(hello('router2.teamviewer.com', src=LAPTOP,
                                             mac=LAPTOP_MAC, ts=T0 + 9001)), [])
        self.assertEqual(len(watch.observe(hello('router2.teamviewer.com', ts=T0 + 9002))), 1)
        services = {s['id']: s for d in watch.snapshot(T0)['devices'] for s in d['services']
                    if d['device'] == PC_MAC}
        self.assertTrue(services['anydesk.com']['baseline'])
        self.assertFalse(services['anydesk.com']['alerted'])
        self.assertFalse(services['teamviewer.com']['baseline'])
        self.assertTrue(services['teamviewer.com']['alerted'])

    def test_learned_pairs_stay_quiet_after_a_restart(self):
        watch = self.watch(learning=lambda: True)
        watch.observe(hello('relay.anydesk.com'))
        self.assertTrue(watch.write(T0))
        again = self.watch(learning=lambda: False)
        self.assertEqual(again.observe(hello('relay.anydesk.com', ts=T0 + 86400)), [])


# ─── The state file ──────────────────────────────────────────────────────────

class TestStateFile(_Temp):

    def test_a_restart_stays_quiet(self):
        watch = self.watch(version='9.9.9')
        watch.observe(hello('relay-1.net.anydesk.com'))
        watch.observe(hello('relay-2.net.anydesk.com', ts=T0 + 60))
        watch.observe(lookup_of('relay-2.net.anydesk.com', ts=T0 + 61))
        self.assertTrue(watch.write(T0 + 100))
        again = self.watch()
        self.assertEqual(again.observe(hello('relay-3.net.anydesk.com', ts=T0 + 7200)), [])
        self.assertEqual(len(again.observe(hello('relay.anydesk.com', src=LAPTOP,
                                                 mac=LAPTOP_MAC))), 1)

    def test_the_files_shape(self):
        watch = self.watch(version='9.9.9')
        watch.observe(hello('relay-1.net.anydesk.com'))
        watch.observe(lookup_of('relay-2.net.anydesk.com', ts=T0 + 60))
        watch.observe(get('pastebin.com', ts=T0 + 30))
        watch.write(T0 + 100)
        with open(self.path, encoding='utf-8') as f:
            data = json.load(f)
        self.assertEqual(data['format'], 1)
        self.assertEqual(data['generator'], 'NetSentinel 9.9.9')
        self.assertEqual(data['generated'], '2026-09-21T14:15:00Z')
        self.assertIn('505695a', data['table'])
        self.assertEqual(data['pairs_not_kept'], 0)
        self.assertEqual(len(data['devices']), 1)
        device = data['devices'][0]
        self.assertEqual((device['device'], device['ip'], device['mac']), (PC_MAC, PC, PC_MAC))
        self.assertEqual([s['id'] for s in device['services']], ['anydesk.com', 'pastebin.com'])
        anydesk = device['services'][0]
        self.assertEqual(anydesk, {
            'id': 'anydesk.com', 'name': 'AnyDesk', 'kind': 'remote-control',
            'class': 'remote', 'first': '2026-09-21T14:13:20Z', 'last': '2026-09-21T14:14:20Z',
            'count': 2, 'hosts': ['relay-1.net.anydesk.com', 'relay-2.net.anydesk.com'],
            'how': ['dns', 'tls'], 'alerted': True, 'baseline': False})
        self.assertEqual(device['services'][1]['kind'], 'drop')

    def test_bounded(self):
        with mock.patch.object(rs, 'MAX_PAIRS', 3):
            watch = self.watch()
            for i, host in enumerate(('relay.anydesk.com', 'router1.teamviewer.com',
                                      'relay.rustdesk.com', 'x.splashtop.com')):
                watch.observe(hello(host, ts=T0 + i))
            watch.observe(hello('relay.anydesk.com', src=LAPTOP, mac=LAPTOP_MAC, ts=T0 + 9))
            data = watch.snapshot(T0 + 10)
        pairs = [(d['device'], s['id']) for d in data['devices'] for s in d['services']]
        self.assertEqual(len(pairs), 3)
        self.assertEqual(data['pairs_not_kept'], 2)
        self.assertNotIn((PC_MAC, 'anydesk.com'), pairs)     # the longest unused went first

    def test_a_pairs_names_are_bounded(self):
        watch = self.watch()
        for i in range(20):
            watch.observe(hello(f'relay-{i}.net.anydesk.com', ts=T0 + i))
        service = watch.snapshot(T0)['devices'][0]['services'][0]
        self.assertEqual(len(service['hosts']), rs.MAX_HOSTS)
        self.assertEqual(service['count'], 20)

    def test_a_failed_write_leaves_the_old_file(self):
        """Written to a file of its own and swapped in (config.atomic_write_json)."""
        watch = self.watch()
        watch.observe(hello('relay.anydesk.com'))
        self.assertTrue(watch.write(T0))
        with open(self.path, encoding='utf-8') as f:
            before = f.read()
        watch.observe(hello('router1.teamviewer.com', ts=T0 + 1))
        with mock.patch('src.config._write_json', side_effect=OSError('disk full')):
            self.assertFalse(watch.write(T0 + 1))
        with open(self.path, encoding='utf-8') as f:
            self.assertEqual(f.read(), before)
        self.assertEqual(sorted(os.listdir(self.tmp)), [rs.STATE_FILE])
        self.assertTrue(watch.maybe_write(T0 + 1000), 'a failed write is tried again')

    def test_an_unreadable_file_is_set_aside(self):
        with open(self.path, 'w', encoding='utf-8') as f:
            f.write('{"devices": [ not json')
        watch = self.watch()
        self.assertFalse(os.path.exists(self.path))
        aside = [n for n in os.listdir(self.tmp) if n.startswith(rs.STATE_FILE + '.broken-')]
        self.assertEqual(len(aside), 1)
        self.assertEqual(len(watch.observe(hello('relay.anydesk.com'))), 1)
        self.assertTrue(watch.write(T0))

    def test_a_file_of_the_wrong_shape_is_set_aside(self):
        with open(self.path, 'w', encoding='utf-8') as f:
            json.dump(['not', 'a', 'record'], f)
        self.watch()
        self.assertFalse(os.path.exists(self.path))

    def test_a_bad_entry_is_skipped(self):
        good = self.watch()
        good.observe(hello('relay.anydesk.com'))
        data = good.snapshot(T0)
        data['devices'].append({'device': LAPTOP_MAC, 'services': [{'id': 'x', 'first': 'soon'}]})
        with open(self.path, 'w', encoding='utf-8') as f:
            json.dump(data, f)
        watch = self.watch()
        self.assertTrue(os.path.exists(self.path))
        self.assertEqual(watch.observe(hello('relay.anydesk.com', ts=T0 + 5)), [])

    def test_written_at_most_every_two_minutes_and_only_when_changed(self):
        clock = [T0]
        watch = self.watch(clock=lambda: clock[0])
        self.assertFalse(watch.maybe_write(), 'nothing to write')
        watch.observe(hello('relay.anydesk.com'))
        self.assertTrue(watch.maybe_write())
        watch.observe(hello('relay.anydesk.com', ts=T0 + 1))
        clock[0] = T0 + 60
        self.assertFalse(watch.maybe_write())
        clock[0] = T0 + rs.WRITE_EVERY_SEC
        self.assertTrue(watch.maybe_write())
        clock[0] = T0 + 10 * rs.WRITE_EVERY_SEC
        self.assertFalse(watch.maybe_write(), 'unchanged')

    def test_no_path_no_file(self):
        watch = RemoteServiceWatch()
        watch.observe(hello('relay.anydesk.com'))
        self.assertFalse(watch.write(T0))


# ─── The verdict ─────────────────────────────────────────────────────────────

class TestVerdict(_Temp):

    def alert(self, host='relay.anydesk.com', **kw):
        return RemoteServiceWatch().observe(hello(host, **kw))[0]

    def test_the_subject_is_the_device_and_the_service(self):
        from src.baseline_whitelist import alert_subjects
        self.assertEqual(alert_subjects(self.alert(), frozenset({PC})),
                         [('device_service', f'{PC_MAC}|anydesk.com')])
        self.assertEqual(alert_subjects(self.alert().to_dict()),
                         [('device_service', f'{PC_MAC}|anydesk.com')])

    def test_a_verdict_sticks_to_the_device_and_service(self):
        """Even on this PC, whose address is never a subject by itself."""
        from src.baseline_whitelist import ConfirmedFalsePositives
        verdicts = ConfirmedFalsePositives(os.path.join(self.tmp, 'fp.json'),
                                           local_addresses=lambda: frozenset({PC}))
        entry = verdicts.add(self.alert(), note='mine')
        self.assertEqual((entry['kind'], entry['value']),
                         ('device_service', f'{PC_MAC}|anydesk.com'))
        self.assertIsNotNone(verdicts.matches(self.alert('relay-9.net.anydesk.com')))
        self.assertIsNone(verdicts.matches(self.alert(src=LAPTOP, mac=LAPTOP_MAC)))
        self.assertIsNone(verdicts.matches(self.alert('router1.teamviewer.com')))
        self.assertFalse(verdicts.entries()[0]['names_this_pc'])


# ─── The app ─────────────────────────────────────────────────────────────────

def bare_app(watch):
    from src.app import NetSentinelApp
    app = NetSentinelApp.__new__(NetSentinelApp)
    app.ids_engine = app.ioc_scanner = app.device_learner = app.baseline_whitelist = None
    app.forensics_enabled = False
    app.net_env = SimpleNamespace(local_ips=[PC])
    app._packet_window = deque(maxlen=10)
    app.remote_services = watch
    raised = []
    app._alert_gateway = raised.append
    return app, raised


class TestApp(_Temp):

    def test_each_packet_is_checked_and_its_alert_raised(self):
        app, raised = bare_app(self.watch())
        app._on_packet(hello('relay.anydesk.com'))
        app._on_packet(hello('relay.anydesk.com', ts=T0 + 1))
        self.assertEqual([a.rule_id for a in raised], ['REMOTE-SERVICE'])

    def test_a_stop_writes_the_file(self):
        app, _ = bare_app(self.watch())
        app._on_packet(hello('relay.anydesk.com'))
        app.save_state()
        self.assertTrue(os.path.exists(self.path))

    def test_the_checker_explains_it_and_keeps_its_severity(self):
        from src.alert_verify import AlertVerifier
        alert = RemoteServiceWatch().observe(hello('relay.anydesk.com'))[0]
        AlertVerifier(reset_config()).verify_alert(alert)
        self.assertEqual(alert.severity, 'MEDIUM')
        check = alert.evidence['alert_verification']
        self.assertIn('AnyDesk', check['reasoning'][0])
        self.assertIn('AnyDesk', check['auto_assessment'])


class TestOffSwitch(_Temp):
    """remote_services.enabled off: nothing recorded, nothing alerts, no file."""

    def test_on_by_default(self):
        from src.config import DEFAULT_CONFIG
        self.assertIs(DEFAULT_CONFIG['remote_services']['enabled'], True)

    def test_off_nothing_alerts_and_no_file(self):
        watch = self.watch()
        app, raised = bare_app(watch)
        app.config = _Config(remote_services={'enabled': False})
        app._on_packet(hello('relay.anydesk.com'))
        app.save_state()
        self.assertEqual(raised, [])
        self.assertEqual(len(watch._pairs), 0)
        self.assertFalse(os.path.exists(self.path))

    def test_on_alerts(self):
        app, raised = bare_app(self.watch())
        app.config = _Config(remote_services={'enabled': True})
        app._on_packet(hello('relay.anydesk.com'))
        self.assertEqual([a.rule_id for a in raised], ['REMOTE-SERVICE'])


class TestOffSwitch(_Temp):
    """remote_services.enabled off: nothing recorded, nothing alerts, no file."""

    def test_on_by_default(self):
        from src.config import DEFAULT_CONFIG
        self.assertIs(DEFAULT_CONFIG['remote_services']['enabled'], True)

    def test_off_nothing_alerts_and_no_file(self):
        watch = self.watch()
        app, raised = bare_app(watch)
        app.config = _Config(remote_services={'enabled': False})
        app._on_packet(hello('relay.anydesk.com'))
        app.save_state()
        self.assertEqual(raised, [])
        self.assertEqual(len(watch._pairs), 0)
        self.assertFalse(os.path.exists(self.path))

    def test_on_alerts(self):
        app, raised = bare_app(self.watch())
        app.config = _Config(remote_services={'enabled': True})
        app._on_packet(hello('relay.anydesk.com'))
        self.assertEqual([a.rule_id for a in raised], ['REMOTE-SERVICE'])


# ─── The capture-file analyzer ───────────────────────────────────────────────

@unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
class TestCaptureFile(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ns_remote_pcap_')
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def analyse(self, frames):
        for i, frame in enumerate(frames):
            frame.time = T0 + i
        path = os.path.join(self.tmp, 'cap.pcap')
        wrpcap(path, frames)
        from src.pcap_analyzer import PcapAnalyzer
        return PcapAnalyzer(reset_config()).analyze_file(path)

    @staticmethod
    def query(name, src=PC, mac=PC_MAC, sport=53000):
        return (Ether(src=mac, dst=ROUTER_MAC) / IP(src=src, dst=ROUTER) /
                UDP(sport=sport, dport=53) / DNS(id=7, rd=1, qd=DNSQR(qname=name)))

    def test_first_uses_in_a_capture_are_reported(self):
        from test_handshakes import big_hello, tcp_frame
        frames = [self.query('router7.teamviewer.com'),
                  self.query('router8.teamviewer.com', sport=53001),
                  self.query('router7.teamviewer.com', src=LAPTOP, mac=LAPTOP_MAC),
                  tcp_frame(big_hello(b'tunnel.eu.ngrok.com'), src=PC, dst=RELAY),
                  self.query('www.anydesk.com', sport=53002)]
        result = self.analyse(frames)
        found = [(a['src_ip'], a['evidence']['service'], a['evidence']['seen_in'])
                 for a in result['alerts'] if a['rule_id'] == 'REMOTE-SERVICE']
        self.assertEqual(sorted(found), [(PC, 'TeamViewer', 'DNS'), (PC, 'ngrok', 'TLS'),
                                         (LAPTOP, 'TeamViewer', 'DNS')])

    def test_off_the_capture_file_reports_none(self):
        reset_config(**{'remote_services.enabled': False})
        self.addCleanup(reset_config, **{'remote_services.enabled': True})
        result = self.analyse([self.query('router7.teamviewer.com')])
        self.assertNotIn('REMOTE-SERVICE', [a['rule_id'] for a in result['alerts']])

    def test_off_the_capture_file_reports_none(self):
        reset_config(**{'remote_services.enabled': False})
        self.addCleanup(reset_config, **{'remote_services.enabled': True})
        result = self.analyse([self.query('router7.teamviewer.com')])
        self.assertNotIn('REMOTE-SERVICE', [a['rule_id'] for a in result['alerts']])

    def test_nothing_is_kept_between_files(self):
        frames = [self.query('router7.teamviewer.com')]
        for _ in range(2):
            result = self.analyse([f.copy() for f in frames])
            self.assertIn('REMOTE-SERVICE', [a['rule_id'] for a in result['alerts']])


if __name__ == '__main__':
    unittest.main()

"""
Tailscale's relays are Tailscale's.
===================================
On the owner's networks a tailnet device raised "Unusual Off-Hours Network
Activity", and BEACON saw a relay reached by bare address: Tailscale clients
find their relays (DERP servers) without ordinary DNS, so only the TLS server
name, derpN.tailscale.com, names one, and nothing confirms a name a client
writes. Tailscale publishes the map of its relays; NetSentinel keeps it, once
Tailscale is seen here, and a relay on it is then explained.

Nothing here touches the network: the map is a fixture in its shape, fetched
through an injected opener or fetch. Addresses are 2001:db8::/32 and, where the
code needs a public IPv4, 93.184.1.x (Python counts the documentation IPv4
ranges as private).
"""

import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import urllib.request
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import reset_config  # noqa: E402

from src import cloud_ranges  # noqa: E402
from src.cloud_ranges import CloudRanges, TailscaleRelays, parse_derp_map  # noqa: E402
from test_third_review import tcp, udp  # noqa: E402

PC = '192.168.10.32'
RELAY, RELAY6 = '93.184.1.10', '2001:db8:1::10'
RELAY_B = '93.184.1.20'
NOT_A_RELAY = '93.184.77.5'
PEER = '93.184.1.200'           # another tailnet device, reached directly
THREE_AM = datetime(2026, 11, 14, 3, 10).timestamp()

DERP_MAP = {
    'Regions': {
        '1': {'RegionID': 1, 'RegionCode': 'nyc', 'RegionName': 'New York City',
              'Nodes': [{'Name': '1a', 'RegionID': 1, 'HostName': 'derp1.tailscale.com',
                         'IPv4': RELAY, 'IPv6': RELAY6}]},
        '2': {'RegionID': 2, 'RegionCode': 'sfo', 'RegionName': 'San Francisco',
              'Nodes': [
                  {'Name': '2a', 'RegionID': 2, 'HostName': 'derp2.tailscale.com',
                   'IPv4': RELAY_B, 'IPv6': 'none'},
                  # What is not a relay of Tailscale's, or not an address, is left out.
                  {'Name': '2b', 'HostName': 'relay.example.com', 'IPv4': '93.184.1.30'},
                  {'Name': '2c', 'HostName': 'derp2c.tailscale.com', 'IPv4': '192.168.10.1',
                   'IPv6': 'fe80::1'},
                  {'Name': '2d', 'HostName': 'derp2d.tailscale.com', 'IPv4': ['93.184.1.40']},
                  'not a node',
              ]},
        '3': 'not a region',
    },
}
FIXTURE = json.dumps(DERP_MAP).encode()


class TestTheMap(unittest.TestCase):

    def test_only_addresses_of_relays_named_under_tailscale_com_are_taken(self):
        parsed = parse_derp_map(FIXTURE)
        self.assertEqual(parsed['addresses'], sorted([RELAY, RELAY6, RELAY_B]))
        self.assertEqual(parsed['hosts'], ['derp1.tailscale.com', 'derp2.tailscale.com'])
        self.assertEqual(parsed['regions'], 2)

    def test_a_malformed_or_empty_map_is_refused(self):
        for text in (b'not json', b'[]', b'{"Regions": []}', b'{"Regions": {}}',
                     json.dumps({'Regions': {'1': {'Nodes': [
                         {'HostName': 'derp1.tailscale.com.evil.example', 'IPv4': RELAY}]}}})):
            with self.subTest(text=text[:40]):
                with self.assertRaises(ValueError):
                    parse_derp_map(text)

    def test_the_number_of_nodes_is_capped(self):
        nodes = [{'HostName': f'derp{i}.tailscale.com', 'IPv4': f'93.184.{i // 250}.{i % 250 + 1}'}
                 for i in range(cloud_ranges.DERP_MAP_MAX_NODES + 200)]
        parsed = parse_derp_map(json.dumps({'Regions': {'1': {'Nodes': nodes}}}))
        self.assertEqual(parsed['nodes'], cloud_ranges.DERP_MAP_MAX_NODES)

    def test_a_relay_counts_as_tailscales_ahead_of_its_cloud(self):
        relays = TailscaleRelays([RELAY, RELAY6])
        ranges = CloudRanges({'providers': {'linode': {'kind': 'cloud', 'v4': ['93.184.1.0/24']}}},
                             relays=relays)
        self.assertEqual(ranges.provider(RELAY), 'tailscale')
        self.assertEqual(ranges.provider(RELAY6), 'tailscale')
        self.assertEqual(ranges.provider(RELAY_B), 'linode')
        self.assertEqual(ranges.kind(RELAY), 'relay')
        self.assertIsNone(CloudRanges({}).provider(RELAY))


class _Response:
    def __init__(self, url, body):
        self.url, self.body = url, body

    def geturl(self):
        return self.url

    def read(self, limit=-1):
        return self.body if limit < 0 else self.body[:limit]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Opener:
    """Answers as if from final_url, without a network."""

    def __init__(self, body=FIXTURE, final_url=cloud_ranges.DERP_MAP_URL):
        self.body, self.final_url, self.opened = body, final_url, []

    def open(self, req, timeout=None):
        self.opened.append(req.full_url)
        return _Response(self.final_url, self.body)


class TestTheDownload(unittest.TestCase):

    def test_the_map_from_its_own_host(self):
        opener = _Opener()
        self.assertEqual(cloud_ranges.fetch_derp_map(opener=opener), FIXTURE)
        self.assertEqual(opener.opened, [cloud_ranges.DERP_MAP_URL])

    def test_plain_http_or_another_host_is_never_asked(self):
        for url in ('http://login.tailscale.com/derpmap/default',
                    'https://derpmap.example.com/derpmap/default',
                    'https://login.tailscale.com.example.net/derpmap/default',
                    'https://user@login.tailscale.com/derpmap/default',
                    'https://login.tailscale.com:8443/derpmap/default'):
            with self.subTest(url=url):
                opener = _Opener()
                with self.assertRaises(ValueError):
                    cloud_ranges.fetch_derp_map(url, opener=opener)
                self.assertEqual(opener.opened, [])

    def test_a_redirect_to_another_host_or_to_http_is_refused(self):
        handler = cloud_ranges._SameHostRedirects()
        req = urllib.request.Request(cloud_ranges.DERP_MAP_URL)
        for target in ('https://evil.example.com/map', 'http://login.tailscale.com/derpmap/default'):
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    handler.redirect_request(req, None, 302, 'Found', {}, target)
                # And if an opener followed one anyway, the answer is not used.
                with self.assertRaises(ValueError):
                    cloud_ranges.fetch_derp_map(opener=_Opener(final_url=target))
        moved = handler.redirect_request(req, None, 302, 'Found', {},
                                         'https://login.tailscale.com/derpmap/default?v=2')
        self.assertEqual(moved.full_url, 'https://login.tailscale.com/derpmap/default?v=2')

    def test_more_than_a_megabyte_is_refused(self):
        big = b' ' * (cloud_ranges.DERP_MAP_MAX_BYTES + 1)
        with self.assertRaises(ValueError):
            cloud_ranges.fetch_derp_map(opener=_Opener(body=big))


class _Engine(unittest.TestCase):
    """A ThreatIntelEngine with its own data folder and relay set, and no network."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ns_tailscale_')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fetches = []

    def tearDown(self):
        reset_config(**{'threat_intel.tailscale_relays': True})

    def engine(self, fetch=None, **overrides):
        from src.threat_intel import ThreatIntelEngine
        cfg = reset_config(**overrides)
        relays = TailscaleRelays()
        with mock.patch('src.config.DB_DIR', self.tmp), \
                mock.patch('src.cloud_ranges.get_tailscale_relays', return_value=relays), \
                mock.patch('src.threat_intel.ThreatIntelEngine._update_loop'):
            intel = ThreatIntelEngine(cfg)
        # As the background updater would run, with downloads allowed.
        intel.auto_update = overrides.get('threat_intel.auto_update', True)

        def fake_fetch():
            self.fetches.append(time.time())
            return fetch() if callable(fetch) else (FIXTURE if fetch is None else fetch)
        intel._tailscale_fetch = fake_fetch
        return intel

    def row(self, intel):
        [row] = [r for r in intel.feed_status() if r['name'] == 'tailscale_relays']
        return row


class TestWhenItIsFetched(_Engine):

    def test_never_on_a_network_where_tailscale_was_not_seen(self):
        intel = self.engine()
        self.assertFalse(intel._update_tailscale_relays())
        self.assertEqual(self.fetches, [])
        self.assertEqual(len(intel.tailscale_relays), 0)
        row = self.row(intel)
        self.assertEqual(row['state'], 'waiting')
        self.assertIn('Tailscale', row['note'])

    def test_once_seen_daily_and_remembered_across_restarts(self):
        intel = self.engine()
        intel.note_tailscale_seen()
        self.assertTrue(intel._update_tailscale_relays())
        self.assertIn(RELAY, intel.tailscale_relays)
        self.assertIn(RELAY6, intel.tailscale_relays)
        self.assertFalse(intel._update_tailscale_relays())       # not again within the day
        self.assertEqual(len(self.fetches), 1)
        row = self.row(intel)
        self.assertEqual((row['state'], row['entries'], row['refresh_hours']), ('ok', 3, 24))
        self.assertIsNotNone(row['updated'])
        # A restart: the map is in use from the saved copy, and Tailscale is
        # still known to be here, so a day later it is fetched again.
        again = self.engine()
        self.assertIn(RELAY_B, again.tailscale_relays)
        self.assertTrue(again._tailscale_seen)
        self.assertTrue(again._update_tailscale_relays(now=time.time() + 86400 + 60))

    def test_not_with_downloads_off_or_the_setting_off(self):
        intel = self.engine(**{'threat_intel.auto_update': False})
        intel.note_tailscale_seen()
        self.assertFalse(intel._update_tailscale_relays())
        off = self.engine(**{'threat_intel.tailscale_relays': False})
        off.note_tailscale_seen()
        self.assertFalse(off._update_tailscale_relays())
        self.assertEqual(self.fetches, [])
        self.assertEqual(self.row(off)['state'], 'off')
        self.assertIn('threat_intel.tailscale_relays', self.row(off)['note'])

    def test_the_setting_off_drops_a_saved_map(self):
        intel = self.engine()
        intel.note_tailscale_seen()
        intel._update_tailscale_relays()
        off = self.engine(**{'threat_intel.tailscale_relays': False})
        self.assertEqual(len(off.tailscale_relays), 0)

    def test_a_refused_or_broken_answer_keeps_the_last_good_map(self):
        intel = self.engine()
        intel.note_tailscale_seen()
        intel._update_tailscale_relays()
        saved = os.path.join(self.tmp, 'threat_intel', 'tailscale_derp.json')
        with open(saved, 'rb') as f:
            good = f.read()

        def refused(reason):
            def fetch():
                raise ValueError(reason)
            return fetch
        later = time.time()
        for answer in (refused('not the relay map: http://login.tailscale.com'),
                       refused('not the relay map: https://evil.example.com'),
                       refused('relay map over 1 MB'),
                       lambda: b'{"Regions": {"1": {"Nodes": [{"HostName": "x.example"}]}}}',
                       lambda: b'<html>maintenance</html>'):
            later += 86400 + 3700
            intel._tailscale_fetch = answer
            self.assertFalse(intel._update_tailscale_relays(now=later))
            self.assertIn(RELAY, intel.tailscale_relays)
            with open(saved, 'rb') as f:
                self.assertEqual(f.read(), good)
        self.assertEqual(self.row(intel)['state'], 'ok')

    def test_a_map_two_weeks_old_is_no_longer_used(self):
        intel = self.engine()
        intel.note_tailscale_seen()
        intel._update_tailscale_relays()
        saved = os.path.join(self.tmp, 'threat_intel', 'tailscale_derp.json')
        old = time.time() - 15 * 86400
        os.utime(saved, (old, old))
        self.assertEqual(len(self.engine(**{'threat_intel.auto_update': False}).tailscale_relays), 0)

    def test_the_threat_data_page_shows_it(self):
        from src import data_sources
        intel = self.engine()
        intel.note_tailscale_seen()
        intel._update_tailscale_relays()
        rows = data_sources.collect(mock.Mock(threat_intel=intel, vulns=None, unifi=None,
                                              syslog=None, ids_engine=None,
                                              process_verifier=None, notifier=None))
        [row] = [r for r in rows if r['name'] == 'tailscale_relays']
        self.assertEqual(row['entries'], 3)
        self.assertIn('2 regions', row['note'])


class _Intel:
    """Threat intel with nothing listed, counting what it is told."""

    def __init__(self):
        self.noted = 0

    def note_tailscale_seen(self):
        self.noted += 1

    def __getattr__(self, name):
        if name.startswith('check_') or name == 'is_tor_relay':
            return lambda *a, **k: None
        raise AttributeError(name)


def ids_engine(relays=(RELAY, RELAY6, RELAY_B), threat_intel=None):
    from src.ids_engine import IDSEngine
    alerts = []
    ids = IDSEngine(reset_config(), alert_callback=alerts.append, offline=True,
                    threat_intel=threat_intel)
    ids.cloud_ranges = CloudRanges({}, relays=TailscaleRelays(relays))
    return ids, alerts


def hello(ids, server, name, ts=THREE_AM):
    p = tcp(PC, 50000, server, 443, b'\x16\x03\x01' + b'\x00' * 200, server=443, ts=ts)
    p.tls_sni = name
    ids.inspect_packet(p)


class TestWhatARelayExplains(unittest.TestCase):

    def test_a_relays_tls_name_is_vouched_only_on_the_map(self):
        ids, _ = ids_engine()
        hello(ids, RELAY, 'derp1.tailscale.com')
        hello(ids, NOT_A_RELAY, 'derp1.tailscale.com')
        self.assertEqual(ids._vouched_domains_for_ip(RELAY), {'derp1.tailscale.com'})
        self.assertEqual(ids._vouched_domains_for_ip(NOT_A_RELAY), set())
        # Its name is one only Tailscale can hold; its customers' are under ts.net.
        from src.net_detect import is_first_party_cloud_domain
        self.assertTrue(is_first_party_cloud_domain('derp1.tailscale.com'))
        self.assertFalse(is_first_party_cloud_domain('laptop.tail1234.ts.net'))

    def test_tailscale_is_noted_from_its_names_or_its_peer_port(self):
        for packet in (udp(PC, 41641, PEER, 60123), udp(PEER, 60123, PC, 41641),
                       tcp(PC, 50000, RELAY, 443)):
            with self.subTest(packet=(packet.src_port, packet.dst_port)):
                intel = _Intel()
                ids, _ = ids_engine(threat_intel=intel)
                if packet.protocol == 'TCP':
                    packet.tls_sni = 'derp1.tailscale.com'
                ids.inspect_packet(packet)
                ids.inspect_packet(packet)
                self.assertEqual(intel.noted, 1)

    def test_ordinary_traffic_says_nothing_of_tailscale(self):
        intel = _Intel()
        ids, _ = ids_engine(threat_intel=intel)
        ids.inspect_packet(udp(PC, 50000, PEER, 443))
        hello(ids, NOT_A_RELAY, 'www.example.com')
        # Passing by, between two addresses elsewhere (a sensor's mirror port).
        ids.inspect_packet(udp('93.184.1.7', 41641, PEER, 41641))
        self.assertEqual(intel.noted, 0)

    def test_uploads_to_any_relay_share_one_history(self):
        ids, _ = ids_engine()
        self.assertEqual(ids._upload_owner_keys(RELAY), ['dom:tailscale.com'])
        self.assertEqual(ids._upload_owner_keys(RELAY_B), ['dom:tailscale.com'])
        self.assertEqual(ids._upload_owner_keys(NOT_A_RELAY), [])


def sent(ids, mb, dst, protocol='TCP', ts=THREE_AM, pieces=40):
    """mb in the hour, as sampled packets each standing for sample_weight."""
    weight = int(mb * 1024 * 1024 / 1400 / pieces) + 1
    for i in range(pieces):
        if protocol == 'UDP':
            p = udp(PC, 41641, dst, 41641, b'\x00' * 1400, ts=ts + i * 30)
        else:
            p = tcp(PC, 50000, dst, 443, b'\x00' * 1400, server=443, ts=ts + i * 30)
        p.sample_weight = weight
        ids.inspect_packet(p)


def odd(alerts):
    return [a for a in alerts if a.rule_id == 'ODD-HOURS']


class TestOddHours(unittest.TestCase):

    def test_traffic_to_a_relay_does_not_count(self):
        ids, alerts = ids_engine()
        sent(ids, 60, RELAY)
        self.assertEqual(odd(alerts), [])
        # The same to an address not on the map does.
        ids, alerts = ids_engine()
        sent(ids, 60, NOT_A_RELAY)
        self.assertEqual(len(odd(alerts)), 1)

    def test_tailscale_between_devices_is_reported_and_says_so(self):
        ids, alerts = ids_engine()
        sent(ids, 60, PEER, protocol='UDP')
        [alert] = odd(alerts)
        self.assertEqual(alert.severity, 'LOW')
        self.assertIn('mostly Tailscale between devices', alert.description)
        self.assertIn('Tailscale between devices: a VPN in use at that hour',
                      alert.evidence['tailscale'])
        self.assertEqual(alert.evidence['tailscale_share_pct'], 100)

    def test_mostly_something_else_says_nothing_of_tailscale(self):
        ids, alerts = ids_engine()
        sent(ids, 15, PEER, protocol='UDP')
        sent(ids, 50, NOT_A_RELAY, ts=THREE_AM + 1300)
        [alert] = odd(alerts)
        self.assertNotIn('Tailscale', alert.description)
        self.assertNotIn('tailscale', alert.evidence)


if __name__ == '__main__':
    unittest.main()

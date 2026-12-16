"""
What the whole-program review found in the detection rules.
===========================================================
Rules that could not fire on the attack they are named for, rules a scanner
could switch off by its choice of port or address, and settings that turned a
rule off without a word. Each test here failed on the code before its fix.
Addresses are documentation ones or made up, MACs are from 00:00:5e:00:53:xx,
and names are example.* ones.
"""

import copy
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import reset_config  # noqa: E402

from test_lan_threats import pkt  # noqa: E402
from test_third_review import T0, tcp, udp  # noqa: E402

PC, PC6 = '192.168.10.32', 'fe80::32'
GATEWAY, GATEWAY6 = '192.168.10.1', 'fe80::1'
NAS, NAS6 = '192.168.10.21', 'fe80::21'
EVIL, EVIL6 = '192.168.10.66', 'fe80::66'
PEER = '203.0.113.9'
# Python counts the documentation ranges as private, so a rule about the
# internet needs an address outside them: these are ones the tests already use.
INTERNET = '45.155.205.80'


class Settings:
    """Today's defaults with some settings replaced, kept off the disk: the
    shared Config is one object for the whole run, and saves what is set."""

    def __init__(self, **changed):
        from src.config import DEFAULT_CONFIG
        self._data = copy.deepcopy(DEFAULT_CONFIG)
        self._data['threat_intel']['auto_update'] = False
        for name, value in changed.items():
            section, key = name.split('.', 1)
            self._data[section][key] = value

    def get(self, *keys, default=None):
        node = self._data
        for key in keys:
            if not isinstance(node, dict) or key not in node:
                return default
            node = node[key]
        return node

    def set(self, *args, **kwargs):
        pass


def environment():
    """The real NetworkEnvironment on a made-up network, nothing detected."""
    from src.net_detect import NetworkEnvironment
    env = NetworkEnvironment()
    env.gateways = [GATEWAY]
    env.configured_dns_servers = [GATEWAY]
    env.local_ips = [PC, PC6]
    env.local_subnet = '192.168.10.0/24'
    return env


def engine(net_env=None, **settings):
    """An IDS engine and the alerts it raises. Its LAN monitor keeps what it
    learns to itself: the default state file is shared by every test."""
    from src.ids_engine import IDSEngine
    alerts = []
    config = Settings(**settings) if settings else reset_config()
    ids = IDSEngine(config, alert_callback=alerts.append, net_env=net_env)
    ids.lan.state_path = None
    return ids, alerts


def rules(alerts):
    return [a.rule_id for a in alerts]


def ioc_rules(packets):
    from src.ioc_scanner import IOCScanner
    scanner = IOCScanner(reset_config())
    return [f['rule_id'] for p in packets for f in scanner.check_packet_ioc(p)]


# ─── IOC-TOR by port ─────────────────────────────────────────────────────────

class TestTorPortsAreTcp(unittest.TestCase):

    def test_a_udp_packet_to_9050_is_not_tor(self):
        """Tor's SOCKS and control ports are TCP. A WireGuard or BitTorrent peer
        that happened to listen on UDP 9050 was a HIGH "Possible TOR Connection"."""
        self.assertNotIn('IOC-TOR', ioc_rules([udp(PC, 51820, PEER, 9050)]))
        self.assertNotIn('IOC-TOR', ioc_rules([udp(PC, 51820, PEER, 9150, server_port=9150)]))

    def test_a_tcp_connection_to_9050_still_is(self):
        self.assertIn('IOC-TOR', ioc_rules([tcp(PC, 50000, PEER, 9050, flags='S', server=9050)]))


# ─── Certificates with a name that does not parse ────────────────────────────

def certificate_with_unreadable_names(self_signed=True):
    """A certificate whose subject (and issuer, when self-signed) holds bytes
    that are not UTF-8: cryptography raises ValueError on reading either name."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from datetime import datetime, timedelta, timezone
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'AAAAAAAAAAAA')])
    issuer = subject if self_signed else x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, 'Example CA')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=90))
            .sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    return der.replace(b'AAAAAAAAAAAA', b'\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7\xf6\xf5\xf4')


class TestCertificateNamesThatDoNotParse(unittest.TestCase):

    def test_inspection_does_not_raise_on_an_unreadable_name(self):
        """`cert.issuer == cert.subject` raised ValueError out of inspect_certificate."""
        from src.tls_certs import inspect_certificate
        info = inspect_certificate(certificate_with_unreadable_names())
        self.assertTrue(info['self_signed'], 'the same bytes as issuer and subject')
        self.assertEqual((info['subject'], info['issuer']), ('', ''))
        other = inspect_certificate(certificate_with_unreadable_names(self_signed=False))
        self.assertFalse(other['self_signed'])
        self.assertEqual(other['issuer'], 'CN=Example CA')

    def test_inspection_does_not_raise_on_anything(self):
        from src.tls_certs import inspect_certificate
        der = certificate_with_unreadable_names()
        for junk in (None, '', b'', 7, b'\x30\x03garbage', der[:40], der[:-1] + b'\x00',
                     b'\x30\x82\xff\xff' + der[4:]):
            inspect_certificate(junk)
        for when in (-1, float('inf'), float('nan'), 1e300, 'soon'):
            inspect_certificate(der, when)

    def test_the_packets_other_rules_still_run(self):
        """The error left inspect_packet: the rules after the certificate's were
        skipped, and the alerts already built for the packet were dropped."""
        ids, alerts = engine(**{'blacklists.ips': [INTERNET]})
        ids.inspect_packet(pkt(ts=T0, src_ip=INTERNET, src_port=443, dst_ip=PC,
                               dst_port=50000, protocol='TCP', flags='PA',
                               _tls_certs=(certificate_with_unreadable_names(),)))
        self.assertIn('BL-IP-SRC', rules(alerts))
        self.assertIn('TLS-CERT-SELF-SIGNED', rules(alerts))

    def test_an_error_in_the_certificate_rule_costs_only_that_rule(self):
        ids, alerts = engine(**{'blacklists.ips': [INTERNET]})
        with mock.patch('src.tls_certs.inspect_certificate', side_effect=ValueError('boom')):
            ids.inspect_packet(pkt(ts=T0, src_ip=INTERNET, src_port=443, dst_ip=PC,
                                   dst_port=50000, protocol='TCP', flags='PA',
                                   _tls_certs=(b'\x30\x00',)))
        self.assertEqual(rules(alerts), ['BL-IP-SRC'])


# ─── List settings typed by hand ─────────────────────────────────────────────

class TestListSettings(unittest.TestCase):

    def test_a_clean_list_of_text(self):
        from src.config import as_list
        self.assertEqual(as_list(['a.example', ' b.example ', '', None, 5, ['c']]),
                         ['a.example', 'b.example'])
        self.assertEqual(as_list(('a.example',)), ['a.example'])
        self.assertEqual(as_list(None), [])
        self.assertEqual(as_list({'a.example': 1}), [])
        self.assertEqual(as_list(True), [])

    def test_one_string_is_its_entries_not_its_characters(self):
        from src.config import as_list
        self.assertEqual(as_list('203.0.113.5'), ['203.0.113.5'])
        self.assertEqual(as_list(' 203.0.113.5, 203.0.113.6 ,'), ['203.0.113.5', '203.0.113.6'])
        self.assertEqual(as_list('4444, 5555', int), [4444, 5555])
        self.assertEqual(as_list(4444, int), [4444])

    def test_a_clean_list_of_numbers(self):
        from src.config import as_list
        self.assertEqual(
            as_list(['4444', 5555, ' 6666 ', '80x', None, True, 70000, -1, 3.0, 2.5],
                    int, lo=0, hi=65535),
            [4444, 5555, 6666, 3])

    def test_a_clean_list_of_entries_with_fields(self):
        from src.config import as_list
        device = {'name': 'Printer', 'ip': '192.168.10.9'}
        self.assertEqual(as_list([device, None, 'printer', 7], dict), [device])
        self.assertEqual(as_list(device, dict), [device])

    def test_what_is_dropped_is_logged_once(self):
        from src.config import as_list
        with self.assertLogs('NetSentinel.Config', 'WARNING') as logged:
            as_list(['a.example', None, 5], name='test.dropped_once')
        self.assertEqual(len(logged.output), 1)
        self.assertIn('test.dropped_once', logged.output[0])
        with self.assertNoLogs('NetSentinel.Config', 'WARNING'):
            as_list(['a.example', None, 5], name='test.dropped_once')
            as_list(['a.example'], name='test.clean')

    def test_a_blacklist_written_as_one_string(self):
        """set('45.155.205.80') is the characters '4', '5', '.', '1'... : the
        address was never matched, and nothing said so."""
        ids, alerts = engine(**{'blacklists.ips': INTERNET})
        self.assertIn(INTERNET, ids.blacklist_ips)
        ids.inspect_packet(tcp(INTERNET, 443, PC, 50000))
        self.assertIn('BL-IP-SRC', rules(alerts))

    def test_bad_ports_in_quotes(self):
        ids, alerts = engine(**{'ids.known_bad_ports': ['4444', ' 31337 ']})
        self.assertEqual(ids.known_bad_ports, {4444, 31337})
        ids.inspect_packet(tcp(PC, 50000, INTERNET, 4444, flags='S', server=4444))
        self.assertIn('BAD-PORT', rules(alerts))

    def test_nulls_do_not_stop_the_start(self):
        """blocked_ja3: [null] and whitelists.ips: null raised in the constructor."""
        ids, alerts = engine(**{
            'ids.blocked_ja3': [None, 'ABCDEF0123456789abcdef0123456789'],
            'ids.blocked_ja4': None, 'ids.known_bad_ports': None,
            'whitelists.ips': None, 'whitelists.domains': [None, 7, 'Example.ORG'],
            'whitelists.processes': None, 'blacklists.ips': None,
            'blacklists.domains': 'bad.example.net'})
        self.assertEqual(ids.blocked_ja3, {'abcdef0123456789abcdef0123456789'})
        self.assertEqual(ids.whitelist_domains, {'example.org'})
        self.assertEqual(ids.blacklist_domains, {'bad.example.net'})
        ids.inspect_packet(tcp(PC, 50000, INTERNET, 443, flags='S', server=443))

    def test_the_ioc_scanners_lists(self):
        """A suffix list written as one string was a set of its characters, and
        every name ending in one of them (the m of .com) was never scored."""
        from src.ioc_scanner import IOCScanner
        scanner = IOCScanner(Settings(**{
            'whitelists.dga_whitelist_suffixes': '.example.com',
            'whitelists.dga_whitelist_exact': None,
            'known_devices.devices': [None, 'printer', {'ip': 7, 'mac': None},
                                      {'ip': '192.168.10.9', 'mac': '00:00:5E:00:53:09'}]}))
        self.assertIn('.example.com', scanner._dga_whitelist_suffixes)
        self.assertNotIn('m', scanner._dga_whitelist_suffixes)
        self.assertEqual(scanner._known_device_ips, {'192.168.10.9'})
        self.assertEqual(scanner._known_device_macs, {'00:00:5e:00:53:09'})
        IOCScanner(Settings(**{'known_devices.devices': None,
                               'whitelists.dga_whitelist_suffixes': [None, 3]}))


# ─── Networks in the address blacklist ───────────────────────────────────────

class TestBlacklistedNetworks(unittest.TestCase):

    LISTED = ['203.0.113.0/24', '2001:db8:bad::/48', '198.51.100.7', '198.51.100.99/32',
              '2001:DB8:0:0:0:0:0:1']

    def blacklisted(self, src, dst, **settings):
        ids, alerts = engine(**{'blacklists.ips': self.LISTED, **settings})
        ids.inspect_packet(tcp(src, 50000, dst, 443, flags='S', server=443))
        return [a for a in alerts if a.rule_id.startswith('BL-IP')]

    def test_an_address_inside_a_listed_network(self):
        """'203.0.113.0/24' was compared with each packet's address as a string,
        so it matched nothing, and nothing said so."""
        [alert] = self.blacklisted('203.0.113.77', PC)
        self.assertEqual(alert.rule_id, 'BL-IP-SRC')
        self.assertEqual(alert.evidence['blacklisted_ip'], '203.0.113.77')
        self.assertEqual(alert.evidence['blacklist_entry'], '203.0.113.0/24')
        [alert] = self.blacklisted(PC, '203.0.113.9')
        self.assertEqual(alert.rule_id, 'BL-IP-DST')
        self.assertEqual(alert.evidence['blacklist_entry'], '203.0.113.0/24')
        [alert] = self.blacklisted('2001:db8:bad:0:1::5', '2001:db8::32')
        self.assertEqual(alert.evidence['blacklist_entry'], '2001:db8:bad::/48')

    def test_an_address_outside_every_listed_network(self):
        self.assertEqual(self.blacklisted('203.0.114.77', PC), [])
        self.assertEqual(self.blacklisted('2001:db8:bae::5', '2001:db8::32'), [])
        self.assertEqual(self.blacklisted('192.0.2.1', PC), [])

    def test_single_addresses_still_match(self):
        self.assertEqual(len(self.blacklisted('198.51.100.7', PC)), 1)
        self.assertEqual(len(self.blacklisted(PC, '198.51.100.99')), 1)
        self.assertEqual(self.blacklisted('198.51.100.8', PC), [])

    def test_an_address_typed_another_way_round(self):
        """An IPv6 address is compared as the packet writes it."""
        self.assertEqual(len(self.blacklisted('2001:db8::1', '2001:db8::32')), 1)

    def test_a_network_with_host_bits_is_its_network(self):
        [alert] = self.blacklisted('192.0.2.200', PC, **{'blacklists.ips': ['192.0.2.5/24']})
        self.assertEqual(alert.evidence['blacklist_entry'], '192.0.2.0/24')

    def test_an_entry_that_is_neither_is_logged_once(self):
        listed = {'blacklists.ips': ['198.51.100.0/24', 'bad.example.net', '10.0.0.300',
                                    '192.0.2.0/33']}
        with self.assertLogs('NetSentinel.IDS', 'WARNING') as logged:
            ids, _ = engine(**listed)
        [line] = [m for m in logged.output if 'blacklists.ips' in m]
        for entry in ('bad.example.net', '10.0.0.300', '192.0.2.0/33'):
            self.assertIn(entry, line)
        self.assertNotIn('198.51.100.0/24', line)
        self.assertEqual(ids.blacklist_ips, set())
        self.assertEqual([str(n) for n in ids.blacklist_networks], ['198.51.100.0/24'])
        with self.assertNoLogs('NetSentinel.IDS', 'WARNING'):
            engine(**listed)

    def test_a_network_in_the_whitelist_is_said_not_to_match(self):
        """whitelists.ips is matched by address only: a network there skips
        nothing, which the log now says."""
        with self.assertLogs('NetSentinel.IDS', 'WARNING') as logged:
            ids, _ = engine(**{'whitelists.ips': ['192.168.10.0/24', '192.168.10.9']})
        [line] = [m for m in logged.output if 'whitelists.ips' in m]
        self.assertIn('192.168.10.0/24', line)
        self.assertIn('192.168.10.9', ids.whitelist_ips)


# ─── What the noise skip skips ───────────────────────────────────────────────

def echo(src, dst, ts, icmp_type=128):
    return pkt(ts=ts, src_ip=src, dst_ip=dst, protocol='ICMPv6', icmp_type=icmp_type,
               payload_size=56)


class TestTheNoiseSkip(unittest.TestCase):
    """should_skip_ids ends a packet's inspection before the heuristic rules.
    It did so for any link-local address and for fourteen destination ports
    wherever the packet was going."""

    def test_discovery_chatter_is_still_skipped(self):
        skip = environment().should_skip_ids
        for src, dst, port in (
                (PC6, 'ff02::fb', 5353), (PC, '224.0.0.251', 5353),
                (PC, '239.255.255.250', 1900), (PC6, 'ff02::c', 3702),
                (PC, '224.0.0.252', 5355), ('0.0.0.0', '255.255.255.255', 67),
                (PC, '192.168.10.255', 137), (PC, '192.168.10.255', 138),
                (PC, GATEWAY, 67), (GATEWAY, PC, 68), (PC6, 'ff02::1:2', 547),
                (GATEWAY6, PC6, 546), (NAS, PC, 5353), (NAS6, PC6, 5353),
                (NAS, PC, 139), ('192.168.10.54', PC, 8008), (PC, '192.168.10.54', 8008),
                ('192.168.10.7', PC, 8443), (PC, GATEWAY, 8443), ('192.168.10.7', PC, 10001)):
            with self.subTest(src=src, dst=dst, port=port):
                self.assertTrue(skip(src, dst, port, 'UDP'))

    def test_link_local_addresses_are_inspected(self):
        skip = environment().should_skip_ids
        self.assertFalse(skip(EVIL6, NAS6, 22, 'TCP'))
        self.assertFalse(skip(EVIL6, PC6, 445, 'TCP'))
        self.assertFalse(skip('169.254.3.4', PC, 445, 'TCP'))

    def test_a_discovery_port_on_the_internet_is_inspected(self):
        skip = environment().should_skip_ids
        for port in (8443, 8008, 10001, 139, 137, 5353, 1900):
            with self.subTest(port=port):
                self.assertFalse(skip(PC, INTERNET, port, 'TCP'))
                self.assertFalse(skip(INTERNET, PC, port, 'TCP'))
        self.assertFalse(skip(PC, '100.64.0.5', 8443, 'TCP'), 'carrier NAT is not this network')

    def test_a_port_scan_between_link_local_addresses(self):
        ids, alerts = engine(environment())
        for i in range(20):
            ids.inspect_packet(tcp(EVIL6, 40000 + i, NAS6, 20 + i * 7, flags='S', ts=T0 + i))
        self.assertIn('PORT-SCAN', rules(alerts))

    def test_a_syn_flood_between_link_local_addresses(self):
        ids, alerts = engine(environment())
        for i in range(600):
            ids.inspect_packet(tcp(EVIL6, 20000 + i, NAS6, 445, flags='S', ts=T0 + i * 0.01))
        self.assertIn('SYN-FLOOD', rules(alerts))

    def test_an_upload_to_the_internet_on_a_discovery_port(self):
        """150 MB to a public address on 8443 raised no DATA-EXFIL."""
        ids, alerts = engine(environment(), **{'ids.large_upload_mb': 1})
        for i in range(900):
            p = tcp(PC, 50000, INTERNET, 8443, b'\x00' * 1460, server=8443, ts=T0 + i * 0.01)
            p.process_name = 'unknown_tool.exe'
            ids.inspect_packet(p)
        self.assertIn('DATA-EXFIL', rules(alerts))

    def test_a_page_load_through_the_routers_link_local_address(self):
        """A router that hands out its fe80:: address as the resolver: every
        lookup went unseen, and seen, 51 in ten seconds must not be a flood.
        The resolver's address is not among the configured ones, which are
        read as IPv4 only."""
        ids, alerts = engine(environment())
        for i in range(80):
            ids.inspect_packet(udp(PC6, 50000 + i, GATEWAY6, 53, ts=T0 + i * 0.1,
                                   dns_query=f'cdn{i}.example.com'))
        self.assertNotIn('DNS-FLOOD', rules(alerts))

    def test_lookups_through_a_link_local_resolver_are_judged(self):
        from test_dns_tunnel import encoded
        ids, alerts = engine(environment())
        ids.inspect_packet(udp(PC6, 50000, GATEWAY6, 53, ts=T0,
                               dns_query=f'{encoded(40)}.t.tunnel-domain.example'))
        self.assertIn('DNS-TUNNEL', rules(alerts))


class TestIcmpv6IsCounted(unittest.TestCase):
    """The flood and sweep rules tested for "ICMP"; a ping over IPv6 is "ICMPv6"."""

    def test_a_ping_flood_over_ipv6(self):
        ids, alerts = engine(environment())
        for i in range(1500):
            ids.inspect_packet(echo(EVIL6, PC6, T0 + i * 0.005))
        self.assertIn('ICMP-FLOOD', rules(alerts))

    def test_a_ping_sweep_over_ipv6(self):
        ids, alerts = engine(environment())
        for i in range(2, 60):
            ids.inspect_packet(echo(EVIL6, f'fe80::{i:x}', T0 + i * 0.02))
        self.assertIn('PING-SWEEP', rules(alerts))

    def test_an_error_flood_over_ipv6(self):
        ids, alerts = engine(environment())
        for i in range(4000):
            ids.inspect_packet(echo('2001:db8::66', '2001:db8::32', T0 + i * 0.0005,
                                    icmp_type=1))
        self.assertIn('ICMP-FLOOD', rules(alerts))

    def test_neighbor_discovery_is_neither(self):
        """Solicitations, advertisements and multicast listener reports are how
        IPv6 finds its neighbors: every host sends them to many others."""
        ids, alerts = engine(environment())
        for i in range(600):
            ids.inspect_packet(echo(PC6, f'fe80::{2 + i % 40:x}', T0 + i * 0.01, icmp_type=135))
            ids.inspect_packet(echo(f'fe80::{2 + i % 40:x}', PC6, T0 + i * 0.01, icmp_type=136))
            ids.inspect_packet(echo(GATEWAY6, PC6, T0 + i * 0.01, icmp_type=134))
        self.assertEqual([r for r in rules(alerts) if r in ('ICMP-FLOOD', 'PING-SWEEP')], [])

    def test_a_few_pings_a_second_over_ipv6_are_not_a_flood(self):
        ids, alerts = engine(environment())
        for i in range(600):
            ids.inspect_packet(echo(PC6, GATEWAY6, T0 + i * 0.25))
            ids.inspect_packet(echo(GATEWAY6, PC6, T0 + i * 0.25 + 0.01, icmp_type=129))
        self.assertEqual([r for r in rules(alerts) if r in ('ICMP-FLOOD', 'PING-SWEEP')], [])


# ─── Port scans, whatever ports the scanner chooses ──────────────────────────

SERVICES_ABOVE_1023 = (1433, 1521, 2049, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379,
                       8080, 8443, 9200, 11211, 27017)


class TestPortScansByChoiceOfPorts(unittest.TestCase):

    def scans(self, packets, net_env=None):
        ids, alerts = engine(net_env)
        for p in packets:
            ids.inspect_packet(p)
        return [a for a in alerts if a.rule_id == 'PORT-SCAN']

    def test_a_syn_scan_from_a_service_port(self):
        """nmap -g 53: any packet from port 53, 80 or 443 was taken for a reply,
        a bare SYN included, which no reply is."""
        for source_port in (53, 80, 443):
            with self.subTest(source_port=source_port):
                [scan] = self.scans(tcp(EVIL, source_port, NAS, 20 + i * 7, flags='S',
                                        server=20 + i * 7, ts=T0 + i) for i in range(20))
                self.assertEqual((scan.src_ip, scan.dst_ip), (EVIL, NAS))

    def test_replies_from_a_service_port_are_still_replies(self):
        self.assertEqual(self.scans(
            tcp(NAS, 443, PC, 50000 + i * 7, flags=flags, server=443, ts=T0 + i)
            for i in range(30) for flags in ('SA', 'PA')), [])
        self.assertEqual(self.scans(
            tcp(NAS, 443, PC, 50000 + i * 7, flags='PA', ts=T0 + i) for i in range(30)), [])
        self.assertEqual(self.scans(
            udp(GATEWAY, 53, PC, 50000 + i * 7, ts=T0 + i) for i in range(30)), [])

    def test_a_syn_scan_of_ports_above_1023(self):
        """An alert needed a target with a probed port below 1024."""
        [scan] = self.scans(tcp(EVIL, 40000 + i, NAS, 2000 + i * 211, flags='S', ts=T0 + i)
                            for i in range(20))
        self.assertEqual((scan.src_ip, scan.dst_ip), (EVIL, NAS))
        self.assertEqual(scan.evidence['unique_port_count'], 15)

    def test_a_scan_for_services_above_1023_on_two_hosts(self):
        """Databases, remote desktops and the like: eight ports on each host,
        so neither has the fifteen that make a scan by number alone."""
        [scan] = self.scans(
            tcp(EVIL, 40000 + i, (NAS, '192.168.10.22')[i % 2], port, flags='S', ts=T0 + i)
            for i, port in enumerate(SERVICES_ABOVE_1023))
        self.assertIn(scan.dst_ip, (NAS, '192.168.10.22'))

    def test_a_server_answering_one_client_on_many_ports(self):
        """Not connection attempts: a server on a port of its own answering the
        ports its client connected from, seen with the handshake and without."""
        for server in (8123, 0):
            with self.subTest(server_port=server):
                self.assertEqual(self.scans(
                    tcp(NAS, 8123, PC, 1024 + i * 331, flags=flags, server=server, ts=T0 + i)
                    for i in range(40) for flags in ('SA', 'PA')), [])

    def test_a_vpn_reaching_many_peers_behind_one_nat(self):
        """Not connection attempts either: one UDP socket, twenty peers' ports
        on one address, some of them numbers a service also uses."""
        ports = [3306, 3389, 8080] + [20011 + i * 1777 for i in range(17)]
        packets = [udp(PC, 41641, PEER, port, ts=T0 + i) for i, port in enumerate(ports)]
        packets += [udp(PC, 50000 + port, GATEWAY, port, ts=T0 + 30) for port in (53, 123)]
        self.assertEqual(self.scans(packets), [])

    def test_a_page_of_services_on_one_host(self):
        """Ten connections to ten ports of a server that runs ten services, in
        a minute of ordinary traffic elsewhere."""
        packets = [tcp(PC, 50000 + i, NAS, port, flags='S', server=port, ts=T0 + i)
                   for i, port in enumerate((3000, 5000, 7878, 8080, 8096, 8123, 8989, 9000,
                                             19999, 32400))]
        packets += [tcp(PC, 51000 + port, INTERNET, port, flags='S', server=port, ts=T0 + 20)
                    for port in (80, 443, 853, 993, 5228)]
        packets += [udp(PC, 52000 + port, GATEWAY, port, ts=T0 + 21) for port in (53, 123)]
        self.assertEqual(self.scans(packets), [])


# ─── Brute force: logins, not resets ─────────────────────────────────────────

def connection(client, port, server, service, ts, lasted=1.0, accepted=True, close='FA'):
    """One TCP connection's packets: the SYN, the service's answer (SYN-ACK, or
    a reset when nothing listens), a little data and the close from both ends."""
    if not accepted:
        return [tcp(client, port, server, service, flags='S', server=service, ts=ts),
                tcp(server, service, client, port, flags='RA', server=service, ts=ts + 0.001)]
    return [tcp(client, port, server, service, flags='S', server=service, ts=ts),
            tcp(server, service, client, port, flags='SA', server=service, ts=ts + 0.001),
            tcp(client, port, server, service, flags='A', server=service, ts=ts + 0.002),
            tcp(client, port, server, service, b'x' * 600, server=service, ts=ts + 0.1),
            tcp(server, service, client, port, b'y' * 400, server=service, ts=ts + 0.2),
            tcp(client, port, server, service, flags=close, server=service, ts=ts + lasted),
            tcp(server, service, client, port, flags=close, server=service,
                ts=ts + lasted + 0.001)]


class TestBruteForceCountsLogins(unittest.TestCase):

    def brute(self, packets, **settings):
        ids, alerts = engine(**settings)
        for p in packets:
            ids.inspect_packet(p)
        self.ids = ids
        return [a for a in alerts if a.rule_id == 'BRUTE-FORCE']

    def test_logins_one_after_another_each_closed_normally(self):
        """300 SSH connections in three and a half minutes, each closed with a
        FIN: the rule counted resets, and there were none."""
        raised = self.brute(p for i in range(300)
                            for p in connection(EVIL, 40000 + i, NAS, 22, T0 + i * 0.7))
        self.assertEqual(len(raised), 1, 'once for the run, not every thirty seconds')
        alert = raised[0]
        self.assertEqual((alert.src_ip, alert.dst_ip, alert.dst_port), (EVIL, NAS, 22))
        self.assertEqual(alert.evidence['attacker_ip'], EVIL)
        self.assertEqual(alert.evidence['target'], f'{NAS}:22')
        self.assertEqual(alert.evidence['target_service'], 'SSH')
        self.assertEqual(alert.evidence['failed_attempts'], 10)

    def test_a_client_retrying_a_service_that_is_not_running(self):
        """Four tries at a stopped file server, each SYN and its two repeats
        refused: twelve resets in thirty seconds were a HIGH "Brute Force (SMB)"."""
        packets = [p for attempt in range(4) for retry in range(3)
                   for p in connection(PC, 50000 + attempt, NAS, 445,
                                       T0 + attempt * 7 + retry * 0.5, accepted=False)]
        self.assertEqual(self.brute(packets), [])
        self.assertEqual(self.brute(
            p for i in range(200) for p in connection(PC, 50000 + i, NAS, 3389, T0 + i * 0.1,
                                                     accepted=False)), [])

    def test_connections_the_service_resets_count(self):
        raised = self.brute(p for i in range(12)
                            for p in connection(EVIL, 40000 + i, NAS, 3389, T0 + i,
                                                close='RA'))
        self.assertEqual(len(raised), 1)
        self.assertEqual(raised[0].evidence['attacker_ip'], EVIL)

    def test_the_alert_names_the_client_whoever_closed(self):
        """The tenth connection is closed by the server first."""
        packets = [p for i in range(9) for p in connection(EVIL, 40000 + i, NAS, 22, T0 + i)]
        packets += [tcp(EVIL, 41000, NAS, 22, flags='S', server=22, ts=T0 + 9),
                    tcp(NAS, 22, EVIL, 41000, flags='SA', server=22, ts=T0 + 9.001),
                    tcp(NAS, 22, EVIL, 41000, flags='FA', server=22, ts=T0 + 9.5)]
        [alert] = self.brute(packets)
        self.assertEqual((alert.src_ip, alert.src_port, alert.dst_ip, alert.dst_port),
                         (EVIL, 41000, NAS, 22))

    def test_fewer_than_the_threshold(self):
        self.assertEqual(self.brute(p for i in range(9)
                                    for p in connection(PC, 50000 + i, NAS, 22, T0 + i)), [])

    def test_sessions_through_the_day(self):
        """A session every ten seconds is three in any thirty."""
        self.assertEqual(self.brute(p for i in range(60)
                                    for p in connection(PC, 50000 + i, NAS, 22, T0 + i * 10)), [])

    def test_connections_that_stay_open_are_not_attempts(self):
        """A program opening twelve database connections at once and keeping
        them: closed an hour later, none was a short one."""
        packets = [p for i in range(12)
                   for p in connection(PC, 50000 + i, NAS, 5432, T0 + i * 0.05)[:5]]
        packets += [tcp(PC, 50000 + i, NAS, 5432, flags='FA', server=5432, ts=T0 + 3600 + i)
                    for i in range(12)]
        self.assertEqual(self.brute(packets), [])

    def test_other_services_are_not_login_services(self):
        self.assertEqual(self.brute(p for i in range(40)
                                    for p in connection(PC, 50000 + i, INTERNET, 443, T0 + i)), [])

    def test_the_threshold_and_window_are_the_settings(self):
        packets = [p for i in range(4) for p in connection(EVIL, 40000 + i, NAS, 22, T0 + i * 15)]
        self.assertEqual(self.brute(packets), [])
        self.assertEqual(len(self.brute(packets, **{'ids.brute_force_threshold': 4,
                                                    'ids.brute_force_window_sec': 60})), 1)

    def test_open_connections_are_not_remembered_without_limit(self):
        """A SYN to a login port from each of 20,000 made-up addresses."""
        self.brute(tcp(f'10.{i >> 16}.{(i >> 8) & 255}.{i & 255}', 40000, NAS, 22, flags='S',
                       server=22, ts=T0 + i * 0.0001) for i in range(20000))
        self.assertLessEqual(len(self.ids._login_opens), 4096)


# ─── SYN floods from many sources, and state that cannot grow ────────────────

def made_up(i):
    """The i-th of 16 million private addresses nobody here has."""
    return f'10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}'


def syn(src, dst, ts, port=80, sport=40000):
    return tcp(src, sport, dst, port, flags='S', server=port, ts=ts)


class TestSynFloodFromManySources(unittest.TestCase):

    def floods(self, packets, net_env=None):
        self.ids, alerts = engine(net_env)
        for p in packets:
            self.ids.inspect_packet(p)
        return [a for a in alerts if a.rule_id in ('SYN-FLOOD', 'SYN-FLOOD-TARGET')]

    def test_a_flood_from_made_up_sources(self):
        """4,000 SYNs a second at one host, each from an address of its own:
        SYNs were counted per source and destination, so there was no alert,
        and every source left a window and a queue behind."""
        raised = self.floods(syn(made_up(i * 7919), NAS, T0 + i / 4000) for i in range(30000))
        self.assertEqual(len(raised), 1, 'one alert for the target, not one per source')
        alert = raised[0]
        self.assertEqual(alert.rule_id, 'SYN-FLOOD-TARGET')
        self.assertEqual(str(getattr(alert.severity, 'name', alert.severity)), 'CRITICAL')
        self.assertEqual((alert.dst_ip, alert.evidence['target_ip']), (NAS, NAS))
        self.assertGreater(alert.evidence['syn_count'], 1000)
        self.assertGreaterEqual(alert.evidence['distinct_sources'], 64)
        self.assertNotIn(NAS, alert.evidence['sample_sources'])

    def test_a_flood_from_a_few_sources_each_under_its_own_bar(self):
        raised = self.floods(syn(f'192.168.10.{70 + i % 5}', NAS, T0 + i * 0.006)
                             for i in range(1250))
        self.assertEqual(len(raised), 1)
        self.assertEqual(raised[0].evidence['distinct_sources'], 5)

    def test_a_flood_from_one_source_is_one_alert(self):
        raised = self.floods(syn(EVIL, NAS, T0 + i * 0.005, sport=20000 + i) for i in range(1500))
        self.assertEqual(len(raised), 1)
        self.assertEqual(raised[0].rule_id, 'SYN-FLOOD')
        self.assertEqual(raised[0].evidence['attacker_ip'], EVIL)

    def test_a_verdict_on_a_flood_from_many_sources_is_about_its_target(self):
        """SYN-FLOOD's subject is its source, and the many-source alert named
        whichever source sent the last packet: a verdict on it never matched
        the next flood, which came from other addresses. It is its own rule
        now, about the target, and only the target."""
        import tempfile
        from src.baseline_whitelist import ConfirmedFalsePositives, alert_subjects
        first = self.floods(syn(made_up(i * 7919), NAS, T0 + i / 4000) for i in range(8000))
        second = self.floods(syn(made_up(i * 7919 + 3), NAS, T0 + 3600 + i / 4000)
                             for i in range(8000))
        self.assertNotEqual(first[0].src_ip, second[0].src_ip)
        self.assertEqual(alert_subjects(first[0]), [('dst_ip', NAS)])
        folder = tempfile.mkdtemp(prefix='ns_verdicts_')
        self.addCleanup(__import__('shutil').rmtree, folder, True)
        verdicts = ConfirmedFalsePositives(os.path.join(folder, 'fp.json'),
                                           local_addresses=lambda: frozenset())
        verdicts.add(first[0], note='the NAS backup window')
        self.assertIsNotNone(verdicts.matches(second[0]))
        elsewhere = self.floods(syn(made_up(i * 7919), PC, T0 + i / 4000) for i in range(8000))
        self.assertIsNone(verdicts.matches(elsewhere[0]))

    def test_a_flood_at_this_pc_names_no_source_as_its_subject(self):
        from src.baseline_whitelist import alert_subjects
        [alert] = self.floods(syn(made_up(i * 7919), NAS, T0 + i / 4000) for i in range(8000))
        self.assertEqual(alert_subjects(alert, frozenset({NAS})), [])

    def test_the_checker_weighs_it_as_a_flood_from_many(self):
        from src.alert_verify import AlertVerifier
        [alert] = self.floods(syn(made_up(i * 7919), NAS, T0 + i / 4000) for i in range(8000))
        AlertVerifier(reset_config()).verify_alert(alert)
        self.assertEqual(str(getattr(alert.severity, 'name', alert.severity)), 'CRITICAL')
        reasoning = ' '.join(alert.evidence['alert_verification']['reasoning'])
        self.assertIn('sources at once', reasoning)
        self.assertNotIn(alert.src_ip, reasoning, 'the last source is not the attacker')

    def test_many_clients_connecting_to_one_server(self):
        """Sixty clients opening ten connections each in ten seconds, and three
        hundred keeping fifty a second up for a minute: under a hundred a
        second, and a server doing its job."""
        self.assertEqual(self.floods(syn(f'192.168.10.{100 + i % 60}', NAS, T0 + i / 60,
                                         port=443) for i in range(600)), [])
        self.assertEqual(self.floods(syn(made_up(i % 300), NAS, T0 + i / 50, port=443)
                                     for i in range(3000)), [])

    def test_the_gateway_is_left_out_as_it_is_for_one_source(self):
        self.assertEqual(self.floods((syn(made_up(i), GATEWAY, T0 + i / 4000)
                                      for i in range(5000)), environment()), [])

    def test_path_probes_are_not_counted(self):
        packets = []
        for i in range(3000):
            p = syn(f'192.168.10.{100 + i % 50}', INTERNET, T0 + i / 1000, port=443)
            p.ttl = 1 + i % 12
            packets.append(p)
        self.assertEqual(self.floods(packets), [])


class TestStateIsBounded(unittest.TestCase):
    """Tables keyed by addresses off the wire: a flood from made-up sources
    gave each a new key, pruned only after five idle minutes."""

    def setUp(self):
        from src.ids_engine import _TRACKED_MAX
        self.limit = _TRACKED_MAX
        self.ids, self.alerts = engine()
        self.many = range(self.limit + 4000)

    def sizes(self, *tables):
        return {name: len(getattr(self.ids, name)) for name in tables}

    def assertBounded(self, *tables):
        for name, size in self.sizes(*tables).items():
            self.assertLessEqual(size, self.limit, name)
            self.assertGreater(size, 0, f'{name} is not used any more')

    def test_the_recent_table(self):
        from src.ids_engine import _RecentTable
        table = _RecentTable(3, list)
        for key in 'abc':
            table.touch(key).append(key)
        self.assertEqual(table.touch('a'), ['a'])            # used: now the most recent
        table.touch('d')
        self.assertEqual(list(table), ['c', 'a', 'd'], 'b was used longest ago')
        self.assertEqual(table.get('b', ()), ())

    def test_syns_from_made_up_sources(self):
        for i in self.many:
            self.ids.inspect_packet(syn(made_up(i), NAS, T0 + i / 4000, port=22))
        self.assertBounded('_port_access', '_syn_times', '_login_opens')
        self.assertEqual(len(self.ids._syn_targets), 1)

    def test_syns_to_made_up_destinations(self):
        for i in self.many:
            self.ids.inspect_packet(syn(EVIL, made_up(i), T0 + i / 4000))
        self.assertBounded('_syn_times', '_syn_targets')

    def test_pings_from_made_up_sources(self):
        for i in self.many:
            self.ids.inspect_packet(pkt(ts=T0 + i / 4000, src_ip=made_up(i), dst_ip=NAS,
                                        protocol='ICMP', icmp_type=8, payload_size=56))
            self.ids.inspect_packet(pkt(ts=T0 + i / 4000, src_ip=made_up(i), dst_ip=NAS,
                                        protocol='ICMP', icmp_type=3, payload_size=56))
        self.assertBounded('_icmp_flood_tracker', '_icmp_error_counts', '_ping_targets')

    def test_lookups_from_made_up_sources(self):
        for i in self.many:
            self.ids.inspect_packet(udp(made_up(i), 50000, GATEWAY, 53, ts=T0 + i / 4000,
                                        dns_query='www.example.com'))
        self.assertBounded('_dns_queries_by_ip')

    def test_an_alert_from_each_made_up_source(self):
        """Every alert leaves a cooldown or a hold behind, by source and destination."""
        from src.ids_engine import _ALERT_KEYS_MAX
        for i in range(_ALERT_KEYS_MAX + 3000):
            self.ids.inspect_packet(tcp(made_up(i), 40000, INTERNET, 4444, flags='PA',
                                        server=4444, ts=T0 + i / 4000))
        self.assertGreater(len(self.alerts), _ALERT_KEYS_MAX)
        self.assertLessEqual(len(self.ids._alert_cooldowns), _ALERT_KEYS_MAX)
        self.ids._alert_cooldowns.clear()
        for i in range(_ALERT_KEYS_MAX + 3000):
            self.ids._create_alert('TEST-HOLD', 'LOW', 't', 'd', syn(made_up(i), NAS, T0),
                                   hold_sec=86400)
        self.assertLessEqual(len(self.ids._holds), _ALERT_KEYS_MAX)

    def test_a_key_in_use_outlives_a_flood_of_new_ones(self):
        """The scanner keeps its window while it keeps scanning."""
        for i in range(20):
            self.ids.inspect_packet(tcp(EVIL, 40000 + i, NAS, 20 + i * 7, flags='S',
                                        ts=T0 + i * 0.5))
            for k in range(1000):
                self.ids.inspect_packet(syn(made_up(i * 1000 + k), '192.168.10.99',
                                            T0 + i * 0.5 + k / 4000, port=8081))
        self.assertIn('PORT-SCAN', rules(self.alerts))


if __name__ == '__main__':
    unittest.main()

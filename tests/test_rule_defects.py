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

PC = '192.168.10.32'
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


def engine(**settings):
    """An IDS engine with no network environment, and the alerts it raises."""
    from src.ids_engine import IDSEngine
    alerts = []
    config = Settings(**settings) if settings else reset_config()
    return IDSEngine(config, alert_callback=alerts.append), alerts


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


if __name__ == '__main__':
    unittest.main()

"""
What the whole-program review found in the detection rules.
===========================================================
Rules that could not fire on the attack they are named for, rules a scanner
could switch off by its choice of port or address, and settings that turned a
rule off without a word. Each test here failed on the code before its fix.
Addresses are documentation ones or made up, MACs are from 00:00:5e:00:53:xx,
and names are example.* ones.
"""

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


def engine(**settings):
    """An IDS engine with no network environment, and the alerts it raises."""
    from src.ids_engine import IDSEngine
    alerts = []
    return IDSEngine(reset_config(**settings), alert_callback=alerts.append), alerts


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


if __name__ == '__main__':
    unittest.main()

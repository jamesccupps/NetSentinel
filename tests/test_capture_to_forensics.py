"""
From the frame on the wire to the finding.
==========================================
Forensics reads HTTP on any port: Home Assistant's API on 8123 takes a
long-lived Bearer token in plain HTTP, and 1.10.1 said that was found. The
tests for it built the packet by hand, payload attached. Live, capture
attaches a payload only for the ports on its list, 8123 is not on it, and
forensics never saw one: the token went by unseen.

Capture now keeps the payload of a plain HTTP request on any port. These
tests start from real frames and go through capture's own extraction, the
step the others skip, for that case and for some of the detection corpus's.
Addresses, names and credentials are made up; the card number is the public
test number.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import SCAPY_REAL, reset_config  # noqa: E402

from test_card_boundaries import apt_by_hash, card_post  # noqa: E402
from test_detection_corpus import (  # noqa: E402
    CONTROLLER, EVIL, FAKE_TOKEN, HA, METER, NAS, PC, _Pipeline, bacnet, ha_token_request, sev)
from test_fourth_review import confirmed  # noqa: E402
from test_snmp_community import snmp  # noqa: E402
from test_third_review import http_get, tcp, udp  # noqa: E402

if SCAPY_REAL:
    from scapy.all import IP, TCP, UDP, Ether, Raw


def mac_of(ip):
    """A documentation MAC for a made-up address."""
    return '00:00:5e:00:53:%02x' % (int(ip.split('.')[-1]) % 256)


def frame_of(p):
    """The frame a hand-built packet stands for, dissected from its bytes as a
    captured one is."""
    if p.protocol == 'TCP':
        transport = TCP(sport=p.src_port, dport=p.dst_port, flags=p.flags or 'PA', seq=1000)
    else:
        transport = UDP(sport=p.src_port, dport=p.dst_port)
    frame = (Ether(src=mac_of(p.src_ip), dst=mac_of(p.dst_ip))
             / IP(src=p.src_ip, dst=p.dst_ip) / transport)
    if p._raw_payload:
        frame = frame / Raw(load=p._raw_payload)
    return Ether(bytes(frame))


def opened(request):
    """A TCP request with the handshake that came before it, as capture sees a
    connection that starts while it is watching."""
    client = (request.src_ip, request.src_port)
    server = (request.dst_ip, request.dst_port)
    return (tcp(*client, *server, flags='S'), tcp(*server, *client, flags='SA'),
            tcp(*client, *server, flags='A'), request)


class _Wire(_Pipeline):
    """The corpus's pipeline, fed frames: capture's extraction, then forensics
    and the app's step from findings to alerts."""

    def __init__(self, **options):
        from src.capture import CaptureEngine
        super().__init__(**options)
        self.capture = CaptureEngine(reset_config())
        self.infos = []

    def feed(self, *packets):
        infos = [self.capture._extract_packet_info(frame_of(p)) for p in packets]
        self.infos += infos
        return super().feed(*infos)


@unittest.skipUnless(SCAPY_REAL, 'needs scapy')
class TestHttpOnAPortNotOnTheList(unittest.TestCase):

    def test_a_token_sent_to_home_assistant(self):
        """The case 1.10.1 was for, from the wire."""
        from src.capture import _CREDENTIAL_PORTS
        self.assertNotIn(8123, _CREDENTIAL_PORTS)
        wire = _Wire()
        raised = wire.feed(*opened(ha_token_request()))
        [alert] = [a for a in raised if a.rule_id == 'FORENSICS-CREDENTIAL']
        self.assertEqual(alert.evidence['protocol'], 'HTTP Auth Token')
        self.assertEqual((alert.dst_ip, alert.dst_port), (HA, 8123))
        self.assertNotIn(FAKE_TOKEN.split()[1], repr(alert.evidence))

    def test_it_is_found_without_the_handshake_too(self):
        """A connection already open when capture started."""
        raised = _Wire().feed(ha_token_request())
        self.assertEqual([a.rule_id for a in raised], ['FORENSICS-CREDENTIAL'])

    def test_a_login_form_posted_to_a_device(self):
        body = b'user=demo&password=example-only-pw'
        post = http_get('printer.example:8090', '/login', method='POST', body=body)
        raised = _Wire().feed(*opened(tcp(PC, 50100, NAS, 8090, post)))
        [alert] = [a for a in raised if a.rule_id == 'FORENSICS-CREDENTIAL']
        self.assertEqual(alert.evidence['protocol'], 'HTTP Form')

    def test_the_server_is_listed_as_unencrypted_http(self):
        wire = _Wire()
        request = tcp(PC, 50101, HA, 8123, http_get('homeassistant.local:8123', '/lovelace'))
        wire.feed(*opened(request), *[request] * 5)
        [alert] = [a for a in wire.raised if a.rule_id == 'FORENSICS-INSECURE-SVC']
        self.assertEqual((alert.dst_ip, alert.dst_port, sev(alert)), (HA, 8123, 'LOW'))


@unittest.skipUnless(SCAPY_REAL, 'needs scapy')
class TestWhatCaptureKeeps(unittest.TestCase):
    """The payload stays with the packet only where it will be read."""

    def kept(self, p):
        from src.capture import CaptureEngine
        return CaptureEngine(reset_config())._extract_packet_info(frame_of(p))._raw_payload

    def test_a_plain_http_request_on_any_port(self):
        request = http_get('device.example', '/status')
        for port in (8123, 49152, 5357, 32400):
            self.assertEqual(self.kept(tcp(PC, 50000, NAS, port, request)), request, port)

    def test_not_what_only_starts_like_one(self):
        for payload in (b'GARBAGE that starts with a G\r\n\r\n',
                        b'POST-IT notes\r\n',
                        b'GET /no-version-follows\r\n\r\n',
                        b'PUT'):
            self.assertIsNone(self.kept(tcp(PC, 50000, NAS, 8123, payload)), payload)

    def test_not_the_reply_and_not_other_traffic(self):
        self.assertIsNone(self.kept(tcp(NAS, 8123, PC, 50000,
                                        b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}')))
        self.assertIsNone(self.kept(tcp(PC, 50000, NAS, 8123, b'\x16\x03\x01\x02\x00' * 40)))
        self.assertIsNone(self.kept(tcp(PC, 50000, NAS, 8123, os.urandom(900))))
        self.assertIsNone(self.kept(udp(PC, 50000, NAS, 8123, http_get('x.example', '/'))))

    def test_the_listed_ports_as_before(self):
        self.assertEqual(self.kept(tcp(PC, 50000, NAS, 21, b'USER demo\r\n')), b'USER demo\r\n')
        self.assertEqual(self.kept(tcp(NAS, 80, PC, 50000, b'HTTP/1.1 200 OK\r\n\r\n')),
                         b'HTTP/1.1 200 OK\r\n\r\n')


@unittest.skipUnless(SCAPY_REAL, 'needs scapy')
class TestCorpusCasesFromTheWire(unittest.TestCase):
    """Detection-corpus cases again, this time through capture."""

    def raised(self, *packets, **options):
        return _Wire(**options).feed(*packets)

    def titles(self, alerts, rule):
        return [a.title for a in alerts if a.rule_id == rule]

    def test_a_plaintext_ftp_login(self):
        login = opened(tcp(PC, 50000, NAS, 21, b'USER demo\r\n'))
        raised = self.raised(*login, tcp(PC, 50000, NAS, 21, b'PASS example-only\r\n'))
        found = self.titles(raised, 'FORENSICS-CREDENTIAL')
        self.assertEqual(len(found), 2, raised)
        self.assertTrue(all('Plaintext Credential (FTP)' in title for title in found), found)

    def test_an_attack_tools_user_agent(self):
        wire = _Wire()
        wire.feed(*opened(tcp(EVIL, 50000, NAS, 80, http_get(NAS, '/', 'sqlmap/1.8'))))
        [item] = [d for d in wire.forensics.sensitive_data
                  if d['data_type'] == 'Suspicious User Agent']
        self.assertEqual((item['risk'], item['evidence']['matched']), ('CRITICAL', 'sqlmap'))

    def test_a_device_that_answers_the_default_write_community(self):
        raised = self.raised(udp(PC, 50001, METER, 161, snmp(b'private')),
                             udp(METER, 161, PC, 50001, snmp(b'private', 0xa2)))
        self.assertTrue([t for t in self.titles(raised, 'FORENSICS-CREDENTIAL')
                         if "Device answers SNMP's default community" in t], raised)

    def test_a_card_number_posted_over_plain_http(self):
        raised = self.raised(*opened(card_post()))
        self.assertTrue([t for t in self.titles(raised, 'FORENSICS-SENSITIVE-DATA')
                         if 'Credit Card' in t], raised)

    def test_a_redis_that_answers_anyone(self):
        get = b'*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n'
        raised = self.raised(*opened(tcp(PC, 50000, NAS, 6379, get)),
                             tcp(NAS, 6379, PC, 50000, b'$5\r\nvalue\r\n'))
        self.assertTrue([t for t in self.titles(raised, 'FORENSICS-SENSITIVE-DATA')
                         if 'Redis No Auth' in t], raised)

    def test_a_bacnet_write_from_another_computer(self):
        raised = self.raised(bacnet(EVIL, CONTROLLER, confirmed(service=15, invoke=1)))
        self.assertTrue([t for t in self.titles(raised, 'FORENSICS-SENSITIVE-DATA')
                         if 'BACnet WRITE' in t], raised)

    def test_a_hash_in_a_package_path_is_still_no_card(self):
        """A false alarm the corpus keeps quiet, quiet from the wire too."""
        raised = self.raised(*opened(apt_by_hash()))
        self.assertEqual([t for t in self.titles(raised, 'FORENSICS-SENSITIVE-DATA')
                          if 'Credit Card' in t], [])

    def test_a_password_field_in_what_a_server_sends(self):
        page = (b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n'
                b'<form>password=example-only&remember=1</form>')
        for port in (80, 8123):
            request = tcp(PC, 50000, NAS, port, http_get('nas.example', '/login.html'))
            raised = self.raised(*opened(request), tcp(NAS, port, PC, 50000, page))
            self.assertEqual(self.titles(raised, 'FORENSICS-CREDENTIAL'), [], port)


if __name__ == '__main__':
    unittest.main()

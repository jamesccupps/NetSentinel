"""
LAN discovery over HTTP is not an insecure service.
===================================================
Replay of the owner's traffic, 2026-12-16: Windows fetching UPnP device
descriptions (TCP 2869, 5000 and device-chosen high ports) and Web Services
for Devices metadata (TCP 5357/5358), over IPv4 and fe80:: link-local, each
became a LOW "Unencrypted HTTP Service". That is how those protocols work,
and nothing the owner can change. Anything else asked of the same host and
port still is one.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from test_third_review import T0, _Alerts, forensics, http_get, tcp  # noqa: E402

PC = '192.168.10.20'
DEVICE = '192.168.10.77'
PC6, DEVICE6 = 'fe80::1', 'fe80::77'
UPNP_AGENT = 'Microsoft-Windows/10.0 UPnP/1.0'


def wsd_get(host):
    envelope = (b'<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
                b'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
                b'<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Get'
                b'</wsa:Action></soap:Header><soap:Body/></soap:Envelope>')
    head = (f'POST /0a1b2c3d-0000-0000-0000-000000000001/ HTTP/1.1\r\nHost: {host}\r\n'
            f'Content-Type: application/soap+xml\r\nUser-Agent: WSDAPI\r\n'
            f'Content-Length: {len(envelope)}\r\n\r\n').encode()
    return head, envelope


def fetched(f, src, dst, port, payloads, times=6):
    """Each payload list sent `times` times, each time on a new connection."""
    for n in range(times):
        for i, payload in enumerate(payloads):
            f.analyze_packet(tcp(src, 50000 + n, dst, port, payload, server=port,
                                 ts=T0 + n * 60 + i * 0.01))


def reported(f):
    return [(a.dst_ip, a.dst_port) for a in _Alerts(f).insecure()]


class TestDiscoveryFetches(unittest.TestCase):

    def test_upnp_device_descriptions(self):
        cases = (
            (2869, '/upnphost/udhisapi.dll?content=uuid:00000000-0000-0000-0000-000000000001',
             UPNP_AGENT),
            (5000, '/rootDesc.xml', UPNP_AGENT),
            (49152, '/description.xml', None),            # known by its path alone
            (49153, '/dmr/DeviceDescription.xml', None),
            (49154, '/anything', UPNP_AGENT),             # known by its user agent alone
        )
        for src, dst in ((PC, DEVICE), (PC6, DEVICE6)):
            for port, path, agent in cases:
                with self.subTest(dst=dst, port=port):
                    f = forensics()
                    fetched(f, src, dst, port, [http_get(f'[{dst}]:{port}' if ':' in dst
                                                         else f'{dst}:{port}', path, agent)])
                    self.assertEqual(f.insecure_services, {})
                    self.assertEqual(reported(f), [])

    def test_wsd_metadata(self):
        for src, dst in ((PC, DEVICE), (PC6, DEVICE6)):
            for port in (5357, 5358):
                with self.subTest(dst=dst, port=port):
                    f = forensics()
                    head, body = wsd_get(f'{dst}:{port}')
                    fetched(f, src, dst, port, [head, body])       # the body comes after
                    fetched(f, src, dst, port, [head + body])
                    self.assertEqual(reported(f), [])

    def test_a_wsd_path(self):
        f = forensics()
        fetched(f, PC, DEVICE, 5357, [http_get(f'{DEVICE}:5357', '/wsd/printer')])
        self.assertEqual(reported(f), [])


class TestEverythingElseStillIs(unittest.TestCase):

    def test_an_admin_page_on_the_same_port(self):
        for port in (2869, 5000, 5357):
            with self.subTest(port=port):
                f = forensics()
                fetched(f, PC, DEVICE, port, [http_get(f'{DEVICE}:{port}', '/rootDesc.xml',
                                                       UPNP_AGENT)])
                fetched(f, PC, DEVICE, port, [http_get(f'{DEVICE}:{port}', '/admin/login')])
                self.assertEqual(reported(f), [(DEVICE, port)])

    def test_an_admin_page_after_discovery_on_one_open_connection(self):
        f = forensics()
        for n in range(6):
            for i, path in enumerate(('/description.xml', '/admin')):
                f.analyze_packet(tcp(PC, 50000, DEVICE, 49152, http_get(DEVICE, path),
                                     server=49152, ts=T0 + n * 60 + i))
        self.assertEqual(reported(f), [(DEVICE, 49152)])

    def test_soap_on_a_port_that_is_not_wsds(self):
        f = forensics()
        head, body = wsd_get(f'{DEVICE}:8080')
        fetched(f, PC, DEVICE, 8080, [head + body])
        self.assertEqual(reported(f), [(DEVICE, 8080)])


if __name__ == '__main__':
    unittest.main()

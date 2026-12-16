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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import reset_config  # noqa: E402

from test_third_review import tcp, udp  # noqa: E402

PC = '192.168.10.32'
PEER = '203.0.113.9'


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


if __name__ == '__main__':
    unittest.main()

"""
Device names from what hosts say about themselves.
==================================================
The device list's host name was always blank: DeviceLearner.observe_dhcp had
no caller. A device names itself in its DHCP requests (option 12, and option
60 for its DHCP client's vendor class), in the mDNS records it announces, in
LLMNR answers for its own name and in its NetBIOS name registrations. The LAN
monitor reads all of those already, and now hands each name to
LanThreatMonitor.on_device_name(mac, ip, name, source).

A name is the sender's to choose: it is only ever shown, cut to 63
characters, with control and formatting characters taken out. A host's name
is one it gives for its own address, unasked: Responder answering a lookup
for "wpad" with its own address does not make it "wpad", and a sleep proxy
answering for a sleeping Mac does not make it that Mac.
"""

import ipaddress
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from test_lan_threats import _Lan, _wire, name_query, name_response, pkt  # noqa: E402

TV, TV_MAC = '192.168.1.77', '00:00:5e:00:53:77'
PC = '192.168.1.50'
T0 = 1_790_000_000.0


def dhcp_client(msg_type, mac=TV_MAC, ciaddr='0.0.0.0', requested=None, hostname=None,
                vendor=None):
    """A DHCP message from a client: DISCOVER 1, REQUEST 3, INFORM 8."""
    bootp = bytearray(236)
    bootp[0], bootp[1], bootp[2] = 1, 1, 6
    bootp[12:16] = ipaddress.IPv4Address(ciaddr).packed
    bootp[28:34] = bytes(int(b, 16) for b in mac.split(':'))
    options = b'\x63\x82\x53\x63' + bytes([53, 1, msg_type])
    if requested:
        options += bytes([50, 4]) + ipaddress.IPv4Address(requested).packed
    if hostname is not None:
        options += bytes([12, len(hostname)]) + hostname
    if vendor is not None:
        options += bytes([60, len(vendor)]) + vendor
    payload = bytes(bootp) + options + b'\xff'
    return pkt(ts=T0, protocol='UDP', src_ip=ciaddr, dst_ip='255.255.255.255', src_port=68,
               dst_port=67, src_mac=mac, dst_mac='ff:ff:ff:ff:ff:ff',
               _raw_payload=payload, payload_size=len(payload))


def announce(names, src=TV, mac=TV_MAC, address=None, port=5353, netbios=False, ts=T0):
    payload = name_response(names, address or src, netbios=netbios)
    return pkt(ts=ts, protocol='UDP', src_ip=src, dst_ip='224.0.0.251', src_port=port,
               dst_port=port, src_mac=mac, _raw_payload=payload, payload_size=len(payload))


def netbios_registration(name, src=TV, mac=TV_MAC):
    """NBT-NS name registration (opcode 5), broadcast as Windows does at start."""
    out = struct.pack('>HHHHHH', 0x4321, 0x2910, 1, 0, 0, 1)
    out += _wire(name, netbios=True) + struct.pack('>HH', 0x20, 1)
    out += b'\xc0\x0c' + struct.pack('>HHIH', 0x20, 1, 300000, 6)
    out += b'\x00\x00' + ipaddress.IPv4Address(src).packed
    return pkt(ts=T0, protocol='UDP', src_ip=src, dst_ip='192.168.1.255', src_port=137,
               dst_port=137, src_mac=mac, _raw_payload=out, payload_size=len(out))


class _Names(_Lan):

    def listening(self):
        ids, alerts = self.engine(created=0)
        told = []
        ids.lan.on_device_name = lambda *args: told.append(args)
        return ids, told


class TestDhcp(_Names):

    def test_a_request_names_the_device_and_its_dhcp_client(self):
        ids, told = self.listening()
        ids.inspect_packet(dhcp_client(3, requested=TV, hostname=b'Living-Room-TV',
                                       vendor=b'android-dhcp-14'))
        self.assertEqual(told, [(TV_MAC, TV, 'Living-Room-TV', 'dhcp'),
                                (TV_MAC, TV, 'android-dhcp-14', 'dhcp-vendor-class')])

    def test_an_inform_from_an_address_it_has(self):
        ids, told = self.listening()
        ids.inspect_packet(dhcp_client(8, ciaddr=TV, hostname=b'NAS'))
        self.assertEqual(told, [(TV_MAC, TV, 'NAS', 'dhcp')])

    def test_a_discover_has_no_address_yet(self):
        ids, told = self.listening()
        ids.inspect_packet(dhcp_client(1, requested=TV, hostname=b'Living-Room-TV'))
        self.assertEqual(told, [])

    def test_the_name_is_only_ever_shown(self):
        ids, told = self.listening()
        ids.inspect_packet(dhcp_client(3, requested=TV, hostname=b'evil\x1b[31m\r\nname\x00'))
        ids.inspect_packet(dhcp_client(3, requested='192.168.1.78', mac='00:00:5e:00:53:78',
                                       hostname=b'x' * 200))
        ids.inspect_packet(dhcp_client(3, requested='192.168.1.79', mac='00:00:5e:00:53:79',
                                       hostname='invoice‮txt.exe'.encode()))
        ids.inspect_packet(dhcp_client(3, requested='192.168.1.80', mac='00:00:5e:00:53:80',
                                       hostname=b'\x00\x01\x02'))
        names = [t[2] for t in told]
        self.assertEqual(names[0], 'evil[31mname')
        self.assertEqual(names[1], 'x' * 63)
        self.assertEqual(names[2], 'invoicetxt.exe')
        self.assertEqual(len(names), 3)

    def test_hostile_payloads_never_raise(self):
        ids, told = self.listening()
        good = dhcp_client(3, requested=TV, hostname=b'tv')._raw_payload
        for cut in range(0, len(good), 7):
            p = dhcp_client(3)
            p._raw_payload = good[:cut]
            ids.inspect_packet(p)
        p = dhcp_client(3)
        p._raw_payload = good[:-1] + bytes([12, 250]) + b'short'
        ids.inspect_packet(p)


class TestNameServices(_Names):

    def test_an_mdns_announcement_of_its_own_address(self):
        ids, told = self.listening()
        ids.inspect_packet(announce(['Kitchen-Speaker.local']))
        self.assertEqual(told, [(TV_MAC, TV, 'kitchen-speaker', 'mdns')])

    def test_over_ipv6_too(self):
        ids, told = self.listening()
        ids.inspect_packet(announce(['kitchen-speaker.local'], src='fe80::77'))
        self.assertEqual(told, [(TV_MAC, 'fe80::77', 'kitchen-speaker', 'mdns')])

    def test_a_netbios_registration(self):
        ids, told = self.listening()
        ids.inspect_packet(netbios_registration('DESKTOP-01'))
        self.assertEqual(told, [(TV_MAC, TV, 'desktop-01', 'netbios')])

    def test_told_once_not_at_every_announcement(self):
        ids, told = self.listening()
        for i in range(5):
            ids.inspect_packet(announce(['kitchen-speaker.local'], ts=T0 + i))
        self.assertEqual(len(told), 1)

    def test_answering_for_another_address_is_not_a_name(self):
        """A Bonjour sleep proxy answers for the Macs that sleep."""
        ids, told = self.listening()
        ids.inspect_packet(announce(['office-mac.local'], address='192.168.1.90'))
        self.assertEqual(told, [])

    def test_responder_answering_what_was_asked_is_not_named_by_it(self):
        ids, told = self.listening()
        for name in ('wpad', 'fileserver'):
            q = name_query([name])
            ids.inspect_packet(pkt(ts=T0, protocol='UDP', src_ip=PC, dst_ip='224.0.0.252',
                                   src_port=50000, dst_port=5355, src_mac='00:00:5e:00:53:50',
                                   _raw_payload=q, payload_size=len(q)))
            ids.inspect_packet(announce([name], src='192.168.1.66', mac='00:00:5e:00:53:66',
                                        port=5355, ts=T0 + 0.01))
        self.assertEqual(told, [])

    def test_webrtcs_random_names_are_not_names(self):
        ids, told = self.listening()
        ids.inspect_packet(announce(['0f3e2a1b-1c2d-4e5f-8a9b-0c1d2e3f4a5b.local']))
        self.assertEqual(told, [])


class TestTheCallback(_Names):

    def test_none_by_default(self):
        ids, alerts = self.engine(created=0)
        self.assertIsNone(ids.lan.on_device_name)
        ids.inspect_packet(announce(['kitchen-speaker.local']))
        ids.inspect_packet(dhcp_client(3, requested=TV, hostname=b'tv'))

    def test_one_that_fails_does_not_stop_detection(self):
        ids, alerts = self.engine(created=0)

        def broken(*args):
            raise RuntimeError('nope')

        ids.lan.on_device_name = broken
        offer = pkt(ts=T0, protocol='UDP', src_ip='192.168.1.66', dst_ip='255.255.255.255',
                    src_port=67, dst_port=68, src_mac='00:00:5e:00:53:66')
        from test_lan_threats import dhcp_payload
        offer._raw_payload = dhcp_payload(2, '192.168.1.66')
        ids.inspect_packet(dhcp_client(3, requested=TV, hostname=b'tv'))
        ids.inspect_packet(offer)
        self.assertIn('ROGUE-DHCP', self.rules(alerts))


if __name__ == '__main__':
    unittest.main()

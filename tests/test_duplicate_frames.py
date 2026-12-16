"""
Frames an adapter delivers more than once.
==========================================
A driver or filter in the adapter's stack, or a mirror port that copies both
directions, hands the capture the same frame two or three times, microseconds
apart. A capture from the owner's docked laptop held each SYN about 2.8 times.
Every copy was counted: SYN floods, ICMP floods and failed connections two or
three times over, the byte counters with them, and one stale ARP announcement
seen twice met ARP-SPOOF's "claimed twice within 120 seconds".

The capture now drops a frame that is byte for byte one it was handed within
a few milliseconds (capture.DuplicateFrames) and counts it. A retransmission
comes much later, and over IPv4 with another IP ID. What that does to the
rules is in the corpus (tests/test_detection_corpus.py).
"""

import os
import queue
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import SCAPY_REAL, reset_config  # noqa: E402

T0 = 1_790_000_000.0
PC, GATEWAY, OUTSIDE = '192.168.10.32', '192.168.10.1', '203.0.113.9'
PC_MAC, GW_MAC = '00:00:5e:00:53:32', '00:00:5e:00:53:01'
PLUG, PLUG_MAC, OLD_MAC = '192.168.10.80', '00:00:5e:00:53:80', '00:00:5e:00:53:81'


def filter_(**kw):
    from src.capture import DuplicateFrames
    return DuplicateFrames(**kw)


def frame(n=0, size=60):
    """A frame's bytes: n in its first bytes, as an IP ID or a sequence number is."""
    return n.to_bytes(4, 'big') + bytes(size - 4)


class TestDuplicateFrames(unittest.TestCase):

    def test_the_same_bytes_again_at_once_are_a_copy(self):
        frames = filter_()
        self.assertFalse(frames.seen(frame(1), T0))
        self.assertTrue(frames.seen(frame(1), T0 + 0.00002))
        self.assertTrue(frames.seen(frame(1), T0 + 0.00004))        # delivered three times

    def test_other_frames_between_the_copies(self):
        frames = filter_()
        first = [frames.seen(frame(n), T0 + n * 0.00001) for n in range(20)]
        again = [frames.seen(frame(n), T0 + 0.0003 + n * 0.00001) for n in range(20)]
        self.assertEqual((any(first), all(again)), (False, True))

    def test_the_same_bytes_later_are_another_frame(self):
        """A retransmission over IPv6, an ARP request asked again: later, and real."""
        from src.capture import DUPLICATE_WINDOW_SEC
        frames = filter_()
        self.assertFalse(frames.seen(frame(1), T0))
        self.assertFalse(frames.seen(frame(1), T0 + DUPLICATE_WINDOW_SEC * 1.5))
        self.assertFalse(frames.seen(frame(1), T0 + 1.0))

    def test_frames_alike_at_the_start_are_each_remembered(self):
        """Datagrams of one flow can share every header byte: no IP ID over IPv6,
        and no checksum yet in what this PC sends."""
        frames = filter_()
        a, b = bytes(200) + b'a', bytes(200) + b'b'
        self.assertEqual([frames.seen(f, T0 + i * 0.00001)
                          for i, f in enumerate((a, b, a[:150], a, b, a[:150]))],
                         [False, False, False, True, True, True])

    def test_frames_alike_at_both_ends_are_compared_all_through(self):
        frames = filter_()
        a, b = bytes(150) + b'a' + bytes(150), bytes(150) + b'b' + bytes(150)
        self.assertFalse(frames.seen(a, T0))
        self.assertFalse(frames.seen(b, T0 + 0.00001))
        self.assertTrue(frames.seen(b, T0 + 0.00002))

    def test_a_flood_of_one_frame_is_thinned_not_hidden(self):
        """Counted from the copy let through, not from the last one dropped: a
        flood of one frame over and over still arrives, at one a window."""
        from src.capture import DUPLICATE_WINDOW_SEC
        frames = filter_()
        passed = sum(not frames.seen(frame(7), T0 + i * 0.0005) for i in range(4000))  # 2 s
        self.assertGreaterEqual(passed, int(2 / DUPLICATE_WINDOW_SEC) * 0.8)
        self.assertLess(passed, 4000)

    def test_it_holds_a_few_milliseconds_of_frames_and_no_more(self):
        frames = filter_()
        for n in range(50000):
            frames.seen(frame(n, 1500), T0 + n * 0.00001)
        self.assertLess(len(frames._new) + len(frames._old), 1000)
        for n in range(5000):                       # a clock that does not move
            frames.seen(frame(n, 1500), T0)
        self.assertLess(len(frames._new) + len(frames._old), 1000)

    def test_a_clock_set_back_is_not_a_reason_to_forget_how_to_count(self):
        frames = filter_()
        self.assertFalse(frames.seen(frame(1), T0))
        self.assertFalse(frames.seen(frame(2), T0 - 3600))
        self.assertTrue(frames.seen(frame(2), T0 - 3600 + 0.00001))


def wire(packet, when):
    """The packet as a capture delivers it: dissected from its bytes, stamped."""
    from scapy.all import Ether
    delivered = Ether(bytes(packet))
    delivered.time = when
    return delivered


def arp_announcement(ip, mac):
    from scapy.all import ARP, Ether
    return Ether(src=mac, dst='ff:ff:ff:ff:ff:ff') / ARP(op=1, hwsrc=mac, psrc=ip, pdst=ip)


def syn(sport=40000, ip_id=1):
    from scapy.all import IP, TCP, Ether
    return Ether(src=GW_MAC, dst=PC_MAC) / IP(src=OUTSIDE, dst=PC, id=ip_id) / \
        TCP(sport=sport, dport=8080, flags='S', seq=1000)


def captured(engine, deliveries):
    """What the capture callback sends on for (packet, time) deliveries."""
    for packet, when in deliveries:
        engine._capture_callback(wire(packet, when))
    out = []
    while not engine._packet_queue.empty():
        out.append(engine._packet_queue.get_nowait())
    return out


def thrice(packets, start=T0, gap=1.0):
    """Each packet delivered about 2.8 times: three copies 20 microseconds apart."""
    return [(p, start + i * gap + copy * 0.00002) for i, p in enumerate(packets)
            for copy in range(3)]


def plug_then(claims):
    """A smart plug announcing its address, twice, and a minute later these
    deliveries claiming it for another MAC."""
    return [(arp_announcement(PLUG, PLUG_MAC), T0), (arp_announcement(PLUG, PLUG_MAC), T0 + 5)] + \
        thrice([arp_announcement(PLUG, OLD_MAC)] * claims, start=T0 + 60, gap=2.0)


def capture_engine(**kw):
    from src.capture import CaptureEngine
    engine = CaptureEngine(reset_config(), **kw)
    engine._max_pps = 10 ** 6                   # the analysis cap is another matter
    engine._packet_queue = queue.Queue()
    return engine


@unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
class TestTheCaptureDropsThem(unittest.TestCase):

    engine = staticmethod(capture_engine)

    def test_a_frame_delivered_three_times_is_one_packet(self):
        saved = []
        engine = self.engine(raw_packet_callback=saved.append)
        infos = captured(engine, thrice([syn(40000 + i, ip_id=i) for i in range(10)]))
        self.assertEqual(len(infos), 10)
        self.assertEqual(len(saved), 10)
        self.assertEqual((engine._atomic_packets, engine._atomic_bytes), (10, 10 * 54))
        self.assertEqual(engine._duplicate_frames, 20)

    def test_the_count_is_in_the_statistics(self):
        engine = self.engine()
        self.assertEqual(engine.get_stats()['packets_duplicate'], 0)
        engine._last_rate_calc = 0
        captured(engine, thrice([syn(40000, 1), syn(40001, 2)]))
        engine._last_rate_calc = 0                      # the next packet syncs the counters
        captured(engine, [(syn(40002, 3), T0 + 5)])
        self.assertEqual(engine.get_stats()['packets_duplicate'], 4)

    def test_a_retransmission_is_not_a_copy(self):
        """A second later, and the IPv4 ID moved on; even with the same bytes."""
        engine = self.engine()
        infos = captured(engine, [(syn(40000, 1), T0), (syn(40000, 2), T0 + 1),
                                  (syn(40000, 2), T0 + 3)])
        self.assertEqual((len(infos), engine._duplicate_frames), (3, 0))

    def test_a_read_with_nothing_in_it_is_not_a_frame(self):
        """Nothing shorter than an Ethernet header is compared."""
        from unittest import mock
        from src.capture import PacketInfo
        engine = self.engine()
        with mock.patch.object(engine, '_extract_packet_info', side_effect=[PacketInfo(),
                                                                            PacketInfo()]), \
                mock.patch.object(engine, '_raw_bytes', return_value=b''):
            engine._capture_callback(object())
            engine._capture_callback(object())
        self.assertEqual((engine._packet_queue.qsize(), engine._duplicate_frames), (2, 0))


if __name__ == '__main__':
    unittest.main()

"""
Above capture.max_pps.
======================
Over the cap, bulk data is counted to its flow and not inspected. Three things
were wrong with that (whole-program review, 2026-12):

- A shed segment never reached the rules that add up bytes, so an upload fast
  enough to be shed was mostly invisible to them: 477 MB at 100 Mbit/s raised
  no "Large Data Transfer", 143 MB at 10 Mbit/s did.
- The shed segments counted toward the bound of twice the cap, so one fast
  download used it up and every lookup, SYN and ARP after it in that second
  was dropped: the opposite of what shedding bulk first is for.
- The capture driver's own count of what it dropped was never read.
"""

import os
import queue
import shutil
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import SCAPY_REAL, reset_config  # noqa: E402

from test_third_review import T0  # noqa: E402
from test_upload_history import MB, engine as upload_engine, exfil  # noqa: E402

PC, PEER, OTHER = '192.168.10.32', '93.184.216.34', '5.5.5.5'


def segment(payload_size=1460, dst=PEER, sport=50000, flags='A', ts=T0, **kw):
    from src.capture import PacketInfo
    p = PacketInfo()
    p.timestamp = ts
    p.protocol, p.flags, p.payload_size, p.length = 'TCP', flags, payload_size, payload_size + 54
    p.src_ip, p.dst_ip, p.src_port, p.dst_port = PC, dst, sport, 443
    for k, v in kw.items():
        setattr(p, k, v)
    return p


def offered(engine, packets, max_pps=None):
    """Run packets through the capture callback as one second's traffic."""
    if max_pps is not None:
        engine._max_pps = max_pps
    engine._pps_window_start = time.time() + 60        # one window for the lot
    engine._pps_window_count = 0
    with mock.patch.object(engine, '_extract_packet_info', side_effect=list(packets)), \
            mock.patch.object(engine, '_raw_bytes', return_value=b''):
        for _ in packets:
            engine._capture_callback(object())


def worked(engine, done, timeout=10):
    """Run the worker until done() or the timeout."""
    # The worker waits half a second for a packet before it looks at anything
    # else: an empty one, kept from the callback, ends the wait.
    wake, callback = segment(0), engine.packet_callback
    engine.packet_callback = lambda p: None if p is wake else callback(p)
    stop = threading.Event()
    worker = threading.Thread(target=engine._worker_loop, args=(stop,), daemon=True)
    worker.start()
    deadline = time.time() + timeout
    try:
        while not done() and time.time() < deadline:
            if engine._packet_queue.empty():
                engine._packet_queue.put(wake)
            time.sleep(0.02)
    finally:
        stop.set()
        engine._packet_queue.put(wake)
        worker.join(5)
        engine.packet_callback = callback
        while not engine._packet_queue.empty():
            engine._packet_queue.get_nowait()


class TestShedBulkStillCounts(unittest.TestCase):

    def engine(self, **settings):
        from src import capture
        patcher = mock.patch.object(capture, 'SHED_REPORT_SEC', 0.03, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.delivered = []
        return capture.CaptureEngine(reset_config(**settings),
                                     packet_callback=self.delivered.append)

    def counted(self, dst=None):
        return sum(p.payload_size * p.sample_weight for p in self.delivered
                   if dst is None or p.dst_ip == dst)

    def test_the_bytes_of_shed_segments_reach_the_rules(self):
        engine = self.engine()
        packets = [segment(sport=50000) for _ in range(900)] + \
                  [segment(1200, dst=OTHER, sport=50001) for _ in range(600)]
        offered(engine, packets, max_pps=100)
        sent = {PEER: 900 * 1460, OTHER: 600 * 1200}
        worked(engine, lambda: self.counted() >= sum(sent.values()))
        self.assertEqual(engine._shed_packets, 1400)
        self.assertEqual({dst: self.counted(dst) for dst in sent}, sent)
        # Counted, not inspected: a packet a flow stands for the rest of it.
        self.assertLess(len(self.delivered), 200)

    def test_what_stands_for_shed_bulk_says_so(self):
        engine = self.engine()
        offered(engine, [segment() for _ in range(50)], max_pps=10)
        worked(engine, lambda: self.counted() >= 50 * 1460)
        self.assertEqual(self.counted(), 50 * 1460)
        self.assertEqual([p.account_only for p in self.delivered[:10]], [False] * 10)
        standing = self.delivered[10:]
        self.assertTrue(standing)
        self.assertTrue(all(p.account_only for p in standing))

    def test_segments_of_different_sizes_count_to_the_nearest_one(self):
        engine = self.engine()
        sizes = [1460, 600, 9000, 1460, 513, 64000, 1460]
        offered(engine, [segment(size) for size in sizes], max_pps=0)
        worked(engine, lambda: len(self.delivered) >= 1)
        self.assertAlmostEqual(self.counted(), sum(sizes), delta=1460 / 2)

    def test_a_flow_that_ends_while_shed_is_still_counted(self):
        """Nothing of the flow is inspected again: the count must not wait for it."""
        engine = self.engine()
        offered(engine, [segment() for _ in range(300)] + [segment(0, flags='FA')], max_pps=50)
        worked(engine, lambda: self.counted() >= 300 * 1460)
        self.assertEqual(self.counted(), 300 * 1460)

    def test_a_fast_upload_is_reported_like_a_slow_one(self):
        """477 MB at 100 Mbit/s raised nothing; 143 MB at 10 Mbit/s did."""
        ids, alerts = upload_engine(floor_mb=40)
        engine = self.engine()
        engine._packet_queue = queue.Queue()            # the worker runs after, not beside

        def inspect(p):
            p.process_name = 'rclone.exe'
            ids.inspect_packet(p)
        engine.packet_callback = inspect
        per_second = 8500                               # 100 Mbit/s of 1460-byte segments
        for second in range(4):                         # 47 MB
            offered(engine, [segment(ts=T0 + second + i / per_second)
                             for i in range(per_second)], max_pps=2000)
            worked(engine, lambda: engine._packet_queue.empty()
                   and not getattr(engine, '_shed_flows', None))
        self.assertGreater(4 * per_second * 1460, 45 * MB)
        self.assertEqual(len(exfil(alerts)), 1, 'an upload over the cap was not counted')


class TestTheBoundIsOnWhatIsInspected(unittest.TestCase):

    def test_a_download_does_not_use_up_the_room_for_everything_else(self):
        """At 93 Mbit/s half the small packets of the second were dropped."""
        from src.capture import CaptureEngine
        engine = CaptureEngine(reset_config())
        engine._packet_queue = queue.Queue()
        bulk = [segment(1460, sport=443) for _ in range(8000)]
        small = [segment(0, flags='S', sport=40000 + i) for i in range(300)]
        # A second of download, then the lookups and handshakes of that second.
        offered(engine, bulk + small, max_pps=2000)
        queued = []
        while not engine._packet_queue.empty():
            queued.append(engine._packet_queue.get_nowait())
        self.assertEqual(engine._dropped_cap, 0)
        self.assertEqual(sum(1 for p in queued if p.flags == 'S'), 300)
        self.assertEqual(sum(1 for p in queued if p.account_only), 6000)

    def test_twice_the_cap_is_still_the_most_inspected(self):
        from src.capture import CaptureEngine
        engine = CaptureEngine(reset_config())
        engine._packet_queue = queue.Queue()
        offered(engine, [segment(0, flags='S', sport=1024 + i) for i in range(50)], max_pps=10)
        self.assertEqual(engine._packet_queue.qsize(), 20)
        self.assertEqual((engine._dropped_cap, engine._dropped_packets), (30, 30))


class _Handle:
    """A capture handle whose driver has counted `received` and `dropped`."""

    def __init__(self, received=0, dropped=0):
        self.received, self.dropped = received, dropped


def fake_pcap(fail=False):
    """scapy.libs.winpcapy as far as the statistics go."""
    import ctypes

    class pcap_stat(ctypes.Structure):
        _fields_ = [('ps_recv', ctypes.c_uint), ('ps_drop', ctypes.c_uint),
                    ('ps_ifdrop', ctypes.c_uint)]

    def pcap_stats(handle, ref):
        if fail:
            return -1
        stat = ref._obj
        stat.ps_recv, stat.ps_drop, stat.ps_ifdrop = handle.received, handle.dropped, 0
        return 0
    return SimpleNamespace(pcap_stat=pcap_stat, pcap_stats=pcap_stats)


class TestTheDriversOwnCount(unittest.TestCase):

    def engine(self):
        from src.capture import CaptureEngine
        return CaptureEngine(reset_config())

    def socket(self, received=0, dropped=0):
        return SimpleNamespace(pcap_fd=SimpleNamespace(pcap=_Handle(received, dropped)))

    def test_unknown_until_the_driver_has_been_asked(self):
        stats = self.engine().get_stats()
        self.assertIsNone(stats['packets_driver_received'])
        self.assertIsNone(stats['packets_driver_dropped'])

    def test_what_the_driver_received_and_dropped(self):
        from src import capture
        engine = self.engine()
        sock = self.socket(5000, 0)
        engine._capture_local.socket = sock
        with mock.patch.dict(sys.modules, {'scapy.libs.winpcapy': fake_pcap()}):
            engine._read_driver_stats()
            sock.pcap_fd.pcap.received, sock.pcap_fd.pcap.dropped = 90000, 1200
            engine._read_driver_stats()
        stats = engine.get_stats()
        self.assertEqual((stats['packets_driver_received'], stats['packets_driver_dropped']),
                         (90000, 1200))
        self.assertTrue(callable(capture.driver_statistics))

    def test_a_restarted_capture_adds_to_the_count(self):
        """A new handle counts from nothing: moving to another adapter is one."""
        engine = self.engine()
        with mock.patch.dict(sys.modules, {'scapy.libs.winpcapy': fake_pcap()}):
            engine._capture_local.socket = self.socket(1000, 10)
            engine._read_driver_stats()
            engine._note_listen_socket(self.socket(0, 0))
            engine._capture_local.socket.pcap_fd.pcap.received = 500
            engine._capture_local.socket.pcap_fd.pcap.dropped = 5
            engine._read_driver_stats()
        stats = engine.get_stats()
        self.assertEqual((stats['packets_driver_received'], stats['packets_driver_dropped']),
                         (1500, 15))

    def test_a_32_bit_counter_wrapping_is_not_a_fall(self):
        engine = self.engine()
        sock = self.socket(2 ** 32 - 10, 0)
        engine._capture_local.socket = sock
        with mock.patch.dict(sys.modules, {'scapy.libs.winpcapy': fake_pcap()}):
            engine._read_driver_stats()
            sock.pcap_fd.pcap.received = 90
            engine._read_driver_stats()
        self.assertEqual(engine.get_stats()['packets_driver_received'], 2 ** 32 + 90)

    def test_a_socket_without_a_pcap_handle_or_a_driver_that_refuses(self):
        from src.capture import driver_statistics
        self.assertIsNone(driver_statistics(SimpleNamespace()))
        self.assertIsNone(driver_statistics(None))
        with mock.patch.dict(sys.modules, {'scapy.libs.winpcapy': fake_pcap(fail=True)}):
            self.assertIsNone(driver_statistics(self.socket(1, 1)))
        engine = self.engine()
        engine._capture_local.socket = SimpleNamespace()
        engine._read_driver_stats()
        self.assertIsNone(engine.get_stats()['packets_driver_dropped'])

    @unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
    def test_scapys_own_binding_takes_the_question(self):
        """Asked of a capture file through the real library, where Scapy loaded
        it: a file has no driver, so the answer is no answer, cleanly."""
        from scapy.all import Ether, conf, wrpcap
        from src.capture import driver_statistics
        if not getattr(conf, 'use_pcap', False) or 'scapy.libs.winpcapy' not in sys.modules:
            self.skipTest('Scapy is not using libpcap here')
        from scapy.arch.libpcap import open_pcap
        tmp = tempfile.mkdtemp(prefix='ns_pcapstats_')
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, 'one.pcap')
        wrpcap(path, [Ether(src='00:00:5e:00:53:01', dst='00:00:5e:00:53:02')])
        try:
            handle = open_pcap(path, offline=True)
        except TypeError:
            self.skipTest('this Scapy opens capture files another way')
        try:
            self.assertIsNone(driver_statistics(SimpleNamespace(pcap_fd=handle)))
        finally:
            handle.close()

    @unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
    def test_the_socket_is_the_one_the_sniffer_would_open(self):
        from src import capture
        engine = self.engine()
        adapter = SimpleNamespace(l2listen=lambda: 'the adapter\'s own')
        conf = SimpleNamespace(iface='eth-test', L2listen='the default')
        with mock.patch.object(capture, 'conf', conf), \
                mock.patch('scapy.interfaces.resolve_iface', return_value=adapter) as resolve:
            self.assertEqual(engine._listen_socket_class(None), "the adapter's own")
            resolve.assert_called_once_with('eth-test')
            resolve.side_effect = ValueError("Interface 'eth-gone' not found !")
            self.assertEqual(engine._listen_socket_class('eth-gone'), 'the default')

    def test_the_sniffer_opens_its_socket_through_the_engine(self):
        """So the engine holds the handle whose statistics it reads."""
        from src import capture
        made = []

        class Sniffer:
            def __init__(self, **options):
                self.options, self.running, self.thread = options, True, None
                made.append(self)

            def start(self):
                pass

            def stop(self, join=True):
                self.running = False

        engine = self.engine()
        engine._stop_event = threading.Event()
        opened = self.socket(7, 0)
        listen = mock.Mock(return_value=opened)
        with mock.patch.object(capture, 'AsyncSniffer', Sniffer, create=True), \
                mock.patch.object(capture, 'SCAPY_AVAILABLE', True), \
                mock.patch.object(engine, '_select_interface', return_value='eth-test'), \
                mock.patch.object(engine, '_supported_sniff_kwargs', return_value={}), \
                mock.patch.object(engine, '_listen_socket_class', return_value=listen):
            engine._start_capture_thread(engine._stop_event)
            factory = made[0].options['L2socket']
            self.assertIs(factory(type=3, iface='eth-test', promisc=False), opened)
        listen.assert_called_once_with(type=3, iface='eth-test', promisc=False)
        self.assertIs(engine._capture_local.socket, opened)


if __name__ == '__main__':
    unittest.main()

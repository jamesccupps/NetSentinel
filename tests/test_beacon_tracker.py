"""
Beacons, found in the running program.
======================================
The review of 2026-12-16: the analysis loop gave beacon scoring the packets
of the last five seconds, and scoring needs twelve arrivals a second or more
apart, so live it never fired. A check-in every minute for two hours scored
0.96 given whole and 0.0 in every slice. src/beacon_tracker.py keeps the
check-in times; the anomaly model reads them, and NetSentinelApp._check_beacons
reports a schedule nothing ordinary explains.
"""

import os
import random
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src import app as app_module  # noqa: E402
from src import beacon_tracker  # noqa: E402
from src.beacon_tracker import BeaconTracker  # noqa: E402
from src.beaconing import score_beacon  # noqa: E402
from src.capture import PacketInfo  # noqa: E402
from src.ids_engine import Severity  # noqa: E402
from src.net_detect import tenant_named_suffix  # noqa: E402

PC = '192.168.10.20'
# Not a documentation address: Python counts TEST-NET as private, and a beacon
# goes to a public one (tests/test_beaconing.py uses this block too).
C2 = '93.184.1.66'
T0 = 1_700_000_000.0


def check_ins(tracker, dst=C2, port=443, every=60.0, jitter=0.1, count=120, start=T0,
              packets=8, size=180, src=PC, seed=7):
    """A check-in every `every` seconds, each a burst of packets. Returns the end time."""
    rng = random.Random(seed)
    t = start
    for _ in range(count):
        for n in range(packets):
            tracker.note(src, dst, port, t + n * 0.03, size)
        t += every * (1 + rng.uniform(-jitter, jitter))
    return t


class TestTheTracker(unittest.TestCase):

    def test_a_check_in_every_minute_for_two_hours_is_seen_as_one(self):
        tracker = BeaconTracker()
        end = check_ins(tracker)
        [(src, dst, port, times, sizes)] = tracker.due(end)
        self.assertEqual((src, dst, port), (PC, C2, 443))
        self.assertEqual(len(times), beacon_tracker.MAX_EVENTS)
        # One event per check-in, however many packets each was.
        self.assertEqual(sizes[0], 8 * 180)
        result = score_beacon(times, sizes)
        self.assertTrue(result['qualified'])
        self.assertGreaterEqual(result['score'], 0.75)
        self.assertAlmostEqual(result['interval'], 60, delta=6)

    def test_it_is_reported_once_until_there_is_more(self):
        tracker = BeaconTracker()
        end = check_ins(tracker)
        self.assertEqual(len(tracker.due(end)), 1)
        self.assertEqual(tracker.due(end + 1), [])
        tracker.note(PC, C2, 443, end + 60, 180)
        self.assertEqual(len(tracker.due(end + 61)), 1)

    def test_a_download_or_a_stream_is_one_event(self):
        tracker = BeaconTracker()
        t = T0
        for _ in range(60 * 60 * 2):                        # a packet every half second, an hour
            tracker.note(PC, '93.184.1.7', 443, t, 1400)
            t += 0.5
        self.assertEqual(tracker.due(t), [])

    def test_a_few_retries_are_not_a_schedule(self):
        tracker = BeaconTracker()
        end = check_ins(tracker, every=5.0, count=14)       # regular for a minute
        self.assertEqual(tracker.due(end), [])

    def test_the_callers_bar_can_be_higher(self):
        tracker = BeaconTracker()
        end = check_ins(tracker, count=18)                  # 18 minutes of it
        self.assertEqual(tracker.due(end, min_events=20, min_span=3600), [])
        end = check_ins(tracker, count=70, start=end)
        self.assertEqual(len(tracker.due(end, min_events=20, min_span=3600)), 1)

    def test_the_table_is_bounded(self):
        tracker = BeaconTracker()
        for n in range(beacon_tracker.MAX_PAIRS + 500):
            tracker.note(PC, f'198.51.{n // 250}.{n % 250 + 1}', 443, T0 + n, 100)
        self.assertEqual(len(tracker), beacon_tracker.MAX_PAIRS)

    def test_what_went_quiet_a_day_ago_is_forgotten(self):
        tracker = BeaconTracker()
        end = check_ins(tracker)
        tracker.due(end)
        tracker.due(end + beacon_tracker.KEEP_SEC + 1)
        self.assertEqual(len(tracker), 0)

    def test_the_anomaly_model_reads_the_tracker_not_five_seconds_of_packets(self):
        from src.config import Config
        from src.ml_engine import AnomalyDetector
        detector = AnomalyDetector(Config().load())
        tracker = BeaconTracker()
        end = check_ins(tracker)
        # What the analysis loop hands over: the last five seconds.
        window = []
        for n in range(8):
            p = PacketInfo()
            p.timestamp, p.src_ip, p.dst_ip, p.dst_port = end - 5 + n * 0.03, PC, C2, 443
            p.payload_size = 180
            window.append(p)
        self.assertEqual(detector._check_beaconing(window), 0.0)     # as it was, live
        detector.beacon_tracker = tracker
        with mock.patch('src.ml_engine.time.time', return_value=end):
            self.assertGreaterEqual(detector._check_beaconing(window), 0.75)
        self.assertEqual(detector.last_beacon['destination'], C2)


def packet(dst=C2, port=443, payload=180, flags='PA', src=PC, server_port=0, ts=T0):
    p = PacketInfo()
    p.src_ip, p.dst_ip, p.dst_port, p.timestamp = src, dst, port, ts
    p.protocol, p.flags, p.payload_size, p.server_port = 'TCP', flags, payload, server_port
    return p


class _App:
    """NetSentinelApp with only what the beacon code touches."""

    def __new__(cls, learning=False, names=None, learned=(), cloud=()):
        app = app_module.NetSentinelApp.__new__(app_module.NetSentinelApp)
        app.beacons = BeaconTracker()
        app._beacons_checked = 0.0
        app._beacon_alerted = {}
        app.alerts = []
        app._alert_gateway = app.alerts.append
        app.config = mock.Mock()
        app.config.get = lambda *keys, default=None: default
        app.net_env = mock.Mock(local_ips={PC})
        app.net_env.is_known_cloud_domain = lambda name: name in cloud
        # As NetworkEnvironment answers it: a cloud's name its customers cannot have.
        app.net_env.is_first_party_cloud_domain = \
            lambda name: name in cloud and not tenant_named_suffix(name)
        app.ids_engine = mock.Mock(whitelist_ips=set(), whitelist_domains=set())
        app.ids_engine._vouched_domains_for_ip = lambda ip: set((names or {}).get(ip, ()))
        wl = mock.Mock(learning_beacons=learning, learned=set(learned), seen=[])
        wl.is_learned_beacon = lambda src, dst: (src, dst) in wl.learned
        wl.is_learned_ip = lambda ip: False
        wl.is_learned_domain = lambda name: False
        wl.observe_beacon = lambda src, dst, interval: wl.seen.append((src, dst))
        app.baseline_whitelist = wl
        return app


class TestWhatCountsAsACheckIn(unittest.TestCase):

    def noted(self, **kw):
        app = _App()
        app._note_check_in(packet(**kw))
        return len(app.beacons)

    def test_data_or_a_syn_going_out_to_a_public_address(self):
        self.assertEqual(self.noted(), 1)
        self.assertEqual(self.noted(payload=0, flags='S'), 1)

    def test_not_a_keep_alive_probe_or_a_bare_acknowledgement(self):
        self.assertEqual(self.noted(payload=0, flags='A'), 0)
        self.assertEqual(self.noted(payload=1, flags='A'), 0)
        self.assertEqual(self.noted(payload=0, flags='SA'), 0)

    def test_not_traffic_inside_the_network_or_coming_in(self):
        self.assertEqual(self.noted(dst='192.168.10.1'), 0)
        self.assertEqual(self.noted(src='45.60.10.9', dst='93.184.1.5'), 0)

    def test_not_a_reply_from_a_server_here(self):
        self.assertEqual(self.noted(port=51000, server_port=443), 0)


class TestTheBeaconRule(unittest.TestCase):

    def run_rule(self, app, **kw):
        end = check_ins(app.beacons, **kw)
        app._check_beacons(end)
        return app.alerts

    def test_regular_check_ins_to_a_bare_address_are_reported(self):
        [alert] = self.run_rule(_App())
        self.assertEqual(alert.rule_id, 'BEACON')
        self.assertEqual(alert.severity, Severity.MEDIUM)
        self.assertEqual((alert.src_ip, alert.dst_ip, alert.dst_port), (PC, C2, 443))
        self.assertAlmostEqual(alert.evidence['interval_seconds'], 60, delta=6)
        self.assertIn('every ~', alert.description)

    def test_with_a_name_it_is_low(self):
        [alert] = self.run_rule(_App(names={C2: {'api.example.net'}}))
        self.assertEqual(alert.severity, Severity.LOW)
        self.assertEqual(alert.evidence['destination_names'], ['api.example.net'])

    def test_once_a_week_for_one_device_and_destination(self):
        app = _App()
        end = check_ins(app.beacons)
        app._check_beacons(end)
        end = check_ins(app.beacons, start=end, count=30)
        app._check_beacons(end)
        self.assertEqual(len(app.alerts), 1)
        end = check_ins(app.beacons, start=end + app_module.BEACON_REPEAT_SEC, count=70)
        app._check_beacons(end)
        self.assertEqual(len(app.alerts), 2)

    def test_the_first_day_learns_what_it_finds_and_says_nothing(self):
        app = _App(learning=True, names={C2: {'poll.vendor.example'}})
        self.assertEqual(self.run_rule(app), [])
        self.assertEqual(app.baseline_whitelist.seen, [(PC, 'vendor.example')])

    def test_a_learned_schedule_stays_quiet_when_the_address_changes(self):
        other = '93.184.1.99'
        app = _App(names={other: {'poll.vendor.example'}}, learned={(PC, 'vendor.example')})
        self.assertEqual(self.run_rule(app, dst=other), [])

    def test_a_known_providers_name_explains_it(self):
        app = _App(names={C2: {'push.example.com'}}, cloud={'push.example.com'})
        self.assertEqual(self.run_rule(app), [])

    def test_a_name_anyone_can_have_under_a_cloud_does_not_explain_it(self):
        """Anyone can rent the machine behind ec2-...amazonaws.com, or a
        CloudFront endpoint: the name says whose platform, not whose program."""
        for name in ('ec2-93-184-1-66.compute-1.amazonaws.com', 'd1a2b3c4example.cloudfront.net'):
            with self.subTest(name=name):
                app = _App(names={C2: {name}}, cloud={name})
                [alert] = self.run_rule(app)
                self.assertEqual(alert.evidence['destination_names'], [name])

    def test_a_software_updater_explains_it(self):
        app = _App(names={C2: {'ctldl.windowsupdate.com'}})
        self.assertEqual(self.run_rule(app), [])

    def test_a_whitelisted_address_or_domain_explains_it(self):
        app = _App()
        app.ids_engine.whitelist_ips = {C2}
        self.assertEqual(self.run_rule(app), [])
        app = _App(names={C2: {'cam.example.org'}})
        app.ids_engine.whitelist_domains = {'example.org'}
        self.assertEqual(self.run_rule(app), [])

    def test_services_that_poll_by_design_are_not_reported(self):
        for port in (123, 53, 3478, 41641, 51820):
            with self.subTest(port=port):
                self.assertEqual(self.run_rule(_App(), port=port), [])

    def test_a_page_left_open_for_twenty_minutes_is_not_reported(self):
        self.assertEqual(self.run_rule(_App(), every=30.0, count=40), [])

    def test_random_arrivals_are_not_a_beacon(self):
        app = _App()
        rng = random.Random(3)
        t = T0
        for _ in range(200):
            app.beacons.note(PC, C2, 443, t, rng.randint(40, 4000))
            t += rng.expovariate(1 / 60.0) + 2.1
        app._check_beacons(t)
        self.assertEqual(app.alerts, [])

    def test_watching_time_is_counted_toward_the_learning_day(self):
        app = _App(learning=True)
        app._check_beacons(T0)
        app._check_beacons(T0 + 60)
        app.baseline_whitelist.watched_beacons_for.assert_called_with(60)
        app._check_beacons(T0 + 60 + 86400)                 # switched off for a day
        app.baseline_whitelist.watched_beacons_for.assert_called_with(
            2 * app_module.BEACON_CHECK_EVERY_SEC)


class TestTheLearningDay(unittest.TestCase):

    def test_a_day_of_watching_then_reporting(self):
        from src.baseline_whitelist import BEACON_LEARNING_SEC, BaselineWhitelist
        wl = BaselineWhitelist(_test_support.reset_config())
        wl.learned_for, wl.is_learning = wl.learning_duration, False
        wl.beacons_learned_for = 0.0
        self.assertTrue(wl.learning_beacons)
        wl.watched_beacons_for(BEACON_LEARNING_SEC - 60)
        self.assertTrue(wl.learning_beacons)
        wl.watched_beacons_for(60)
        self.assertFalse(wl.learning_beacons)

    def test_learned_schedules_are_bounded_and_saved(self):
        from src import baseline_whitelist as module
        wl = module.BaselineWhitelist(_test_support.reset_config())
        with mock.patch.object(module, 'MAX_LEARNED_BEACONS', 5):
            for n in range(9):
                wl.observe_beacon(PC, f'site{n}.example', 60.0)
        self.assertEqual(len(wl._periodic_ips), 5)
        self.assertTrue(wl.is_learned_beacon(PC, 'site8.example'))
        wl.beacons_learned_for = 1234.0
        wl.save()
        again = module.BaselineWhitelist(_test_support.reset_config())
        self.assertEqual(again.beacons_learned_for, 1234.0)
        self.assertTrue(again.is_learned_beacon(PC, 'site8.example'))
        os.remove(wl._db_path)


if __name__ == '__main__':
    unittest.main()

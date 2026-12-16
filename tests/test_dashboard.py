"""
The dashboard's charts and wording.
====================================
The charts drew only what the page had seen since it opened, with no axes and
no readout: a fresh page showed one line. The server now keeps a day of traffic
rates (src/metrics_history.py) and the page asks for a range. Incidents also
read "1 alerts ... within 0s".
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src.metrics_history import MetricsHistory  # noqa: E402
from test_headless import _ApiTestCase  # noqa: E402

T0 = 1_790_000_000.0


class Counters:
    """A capture's running totals, moved on by hand."""

    def __init__(self):
        self.value = {'packets': 0, 'bytes': 0, 'alerts': 0, 'dropped': 0}
        self.running = True

    def __call__(self):
        return dict(self.value) if self.running else None

    def add(self, packets=0, bytes_=0, alerts=0):
        self.value['packets'] += packets
        self.value['bytes'] += bytes_
        self.value['alerts'] += alerts


class TestHistory(unittest.TestCase):

    def setUp(self):
        self.counters = Counters()
        self.history = MetricsHistory(self.counters, interval=5)
        self.history.sample(now=T0)

    def test_rates_are_the_change_over_the_interval(self):
        self.counters.add(packets=500, bytes_=50_000, alerts=2)
        t, pps, bps, alerts, dropped = self.history.sample(now=T0 + 5)
        self.assertEqual((pps, bps, alerts, dropped), (100.0, 10_000.0, 2, 0))

    def test_a_restarted_capture_is_a_gap_not_a_negative_rate(self):
        self.counters.add(packets=500)
        self.history.sample(now=T0 + 5)
        self.counters.value['packets'] = 10          # a new capture engine
        self.assertIsNone(self.history.sample(now=T0 + 10))
        self.counters.add(packets=50)
        self.assertEqual(self.history.sample(now=T0 + 15)[1], 10.0)

    def test_stopped_monitoring_and_a_long_pause_are_gaps(self):
        self.counters.running = False
        self.assertIsNone(self.history.sample(now=T0 + 5))
        self.counters.running = True
        self.assertIsNone(self.history.sample(now=T0 + 10))   # first reading back
        self.assertIsNone(self.history.sample(now=T0 + 60))   # 50 s since the last
        self.assertEqual(self.history.series(minutes=5, now=T0 + 60)['points'], [])

    def test_a_long_range_is_bucketed_with_average_and_peak(self):
        start = (T0 // 120 + 1) * 120                 # buckets sit on whole periods
        self.history = MetricsHistory(self.counters, interval=5)
        self.history.sample(now=start)
        for i in range(1, 24):                        # one bucket's samples
            self.counters.add(packets=50 if i != 7 else 5000)
            self.history.sample(now=start + 5 * i)
        series = self.history.series(minutes=60, max_points=30, now=start + 119)
        self.assertEqual(series['bucket_sec'], 120)
        [point] = series['points']
        fields = dict(zip(series['fields'], point, strict=True))
        self.assertEqual(fields['pps_peak'], 1000.0)
        self.assertAlmostEqual(fields['pps'], (22 * 10 + 1000) / 23, places=1)

    def test_only_the_asked_for_range_is_returned(self):
        for i in range(1, 200):
            self.counters.add(packets=5)
            self.history.sample(now=T0 + 5 * i)
        series = self.history.series(minutes=1, now=T0 + 5 * 199)
        self.assertEqual(len(series['points']), 12)
        self.assertTrue(all(p[0] >= T0 + 5 * 199 - 60 for p in series['points']))


class TestHistoryOutlastsARestart(unittest.TestCase):
    """The charts were memory only: every restart emptied them."""

    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp(prefix='ns_history_')
        self.addCleanup(__import__('shutil').rmtree, self.dir, ignore_errors=True)
        self.path = os.path.join(self.dir, 'traffic_history.json')
        self.counters = Counters()

    def run_for(self, history, start, seconds, packets=50):
        history.sample(now=start)
        for i in range(1, seconds // 5 + 1):
            self.counters.add(packets=packets, bytes_=packets * 100)
            history.sample(now=start + 5 * i)
        return start + seconds

    def test_the_next_run_shows_what_came_before_it(self):
        clock = [T0]
        first = MetricsHistory(self.counters, interval=5, path=self.path, clock=lambda: clock[0])
        end = self.run_for(first, T0, 600)                  # ten minutes at 10 packets a second
        clock[0] = end
        first.stop()                                        # a stop saves
        clock[0] = end + 120                                # back two minutes later
        again = MetricsHistory(Counters(), interval=5, path=self.path, clock=lambda: clock[0])
        series = again.series(minutes=15, now=clock[0])
        self.assertGreaterEqual(len(series['points']), 9)
        self.assertTrue(all(abs(p[1] - 10.0) < 0.01 for p in series['points']))
        self.assertLess(series['points'][-1][0], end + 1)   # and a gap since, not zeros

    def test_it_is_saved_every_few_minutes_not_only_at_a_stop(self):
        from src import metrics_history
        clock = [T0]
        history = MetricsHistory(self.counters, interval=5, path=self.path,
                                 clock=lambda: clock[0])
        self.run_for(history, T0, 120)
        clock[0] = T0 + metrics_history.SAVE_EVERY_SEC + 1
        history._stop.wait = lambda interval: history._stop.is_set() or bool(history._stop.set())
        history._run()                                      # one turn of the sampling loop
        self.assertTrue(os.path.exists(self.path))

    def test_a_week_is_kept_at_a_minute_each(self):
        from src import metrics_history
        clock = [T0]
        history = MetricsHistory(self.counters, interval=5, path=self.path,
                                 clock=lambda: clock[0])
        # Two days ago, an hour of traffic: beyond the day of 5-second samples.
        history._minutes.extend([T0 - 2 * 86400 + 60 * m, 20.0, 40.0, 2000.0, 4000.0, 1, 0]
                                for m in range(60))
        series = history.series(minutes=7 * 24 * 60, now=T0)
        self.assertTrue(series['points'])
        self.assertEqual(max(p[2] for p in series['points']), 40.0)      # peaks survive
        self.assertEqual(sum(p[5] for p in series['points']), 60)        # and the alerts
        self.assertEqual(history._minutes.maxlen, metrics_history.KEEP_MINUTES)

    def test_a_file_that_cannot_be_read_starts_a_new_history(self):
        for junk in ('not json', '{"minute_rows": [[1, 2], "x", [1, 2, 3, 4, 5, 6, "seven"]]}'):
            with open(self.path, 'w', encoding='utf-8') as f:
                f.write(junk)
            history = MetricsHistory(self.counters, interval=5, path=self.path)
            self.assertEqual(len(history._minutes), 0)

    def test_what_is_older_than_a_week_is_not_read_back(self):
        import json
        with open(self.path, 'w', encoding='utf-8') as f:
            json.dump({'minute_rows': [[T0 - 8 * 86400, 1, 1, 1, 1, 0, 0],
                                       [T0 - 3600, 2, 2, 2, 2, 0, 0]]}, f)
        history = MetricsHistory(self.counters, interval=5, path=self.path, clock=lambda: T0)
        self.assertEqual([row[1] for row in history._minutes], [2])


class TestHistoryRoute(_ApiTestCase):

    def test_a_week_can_be_asked_for(self):
        self.app.metrics_history = MetricsHistory(Counters(), interval=5)
        self.assertEqual(self.get_json('/api/history?minutes=10080')['to']
                         - self.get_json('/api/history?minutes=10080')['from'] > 86400 * 6.9, True)
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               'src', 'webui', 'app.js'), encoding='utf-8') as f:
            self.assertIn("[10080, '7 days']", f.read())


    def test_the_route_serves_the_apps_history(self):
        counters = Counters()
        self.app.metrics_history = MetricsHistory(counters, interval=5)
        self.app.metrics_history.sample()
        counters.add(packets=10)
        import time
        self.app.metrics_history.sample(now=time.time() + 5)
        data = self.get_json('/api/history?minutes=15')
        self.assertEqual(data['fields'][:3], ['t', 'pps', 'pps_peak'])
        self.assertEqual(len(data['points']), 1)

    def test_without_history_the_route_answers_empty(self):
        self.assertEqual(self.get_json('/api/history')['points'], [])

    def test_the_page_has_the_range_picker(self):
        page = self.get('/')[2]
        self.assertIn('id="ranges"', page)
        self.assertIn('id="pps-summary"', page)


class TestFindingAnAlert(_ApiTestCase):
    """
    The page fetched the newest 1,000 of up to 5,000 alerts and searched six
    of their fields itself: an older alert, or one known by its domain or its
    program, could not be found, and nothing could be exported or its capture
    fetched (review, 2026-12-16).
    """

    def setUp(self):
        super().setUp()
        from src.ids_engine import Alert, Severity
        self.app.alert_manager.items.clear()
        for n in range(1500):
            a = Alert('DNS-BAD-TLD', Severity.MEDIUM, f'Suspicious TLD {n}', 'demo',
                      src_ip='192.168.10.5', dst_ip='192.168.10.1', category='Suspicious DNS',
                      evidence={'dns_query': f'host{n}.example.xyz', 'process': 'updater.exe'})
            a.timestamp = 1_700_000_000.0 + n
            a.acknowledged = n % 2 == 0
            self.app.alert_manager.items.append(a)
        oldest = self.app.alert_manager.items[0]
        oldest.evidence['dns_query'] = 'needle.example.org'
        oldest.severity = 'HIGH'

    def test_an_old_alert_is_found_by_what_its_evidence_holds(self):
        found = self.get_json('/api/alerts?q=needle.example.org')
        self.assertEqual((found['total'], found['stored']), (1, 1500))
        self.assertEqual(found['alerts'][0]['title'], 'Suspicious TLD 0')
        self.assertEqual(self.get_json('/api/alerts?q=UPDATER.EXE&limit=5')['total'], 1500)

    def test_the_counts_are_of_everything_that_matches(self):
        data = self.get_json('/api/alerts?limit=10&severity=HIGH')
        self.assertEqual(data['total'], 1)
        self.assertEqual((data['matching_by_severity']['MEDIUM'],
                          data['matching_by_severity']['HIGH']), (1499, 1))

    def test_the_rest_are_reached_by_offset_newest_first(self):
        first = self.get_json('/api/alerts?limit=1000')
        rest = self.get_json('/api/alerts?limit=1000&offset=1000')
        self.assertEqual((first['count'], rest['count'], first['total']), (1000, 500, 1500))
        self.assertEqual(first['alerts'][0]['title'], 'Suspicious TLD 1499')
        self.assertEqual(rest['alerts'][-1]['title'], 'Suspicious TLD 0')

    def test_open_only_and_a_time_range(self):
        self.assertEqual(self.get_json('/api/alerts?open=1&limit=1')['total'], 750)
        recent = self.get_json(f'/api/alerts?since={1_700_000_000 + 1400}&limit=1')
        self.assertEqual(recent['total'], 100)
        window = self.get_json(f'/api/alerts?since={1_700_000_000 + 10}'
                               f'&until={1_700_000_000 + 19}&limit=1')
        self.assertEqual(window['total'], 10)
        self.assertEqual(self.get_json('/api/alerts?since=nonsense&limit=1')['total'], 1500)

    def test_the_page_searches_on_the_server_and_can_export(self):
        page = self.get('/')[2]
        for control in ('id="alert-range"', 'id="alert-open"', 'id="alert-export"'):
            self.assertIn(control, page)
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               'src', 'webui', 'app.js'), encoding='utf-8') as f:
            script = f.read()
        self.assertIn("q.set('q', alertView.search)", script)
        self.assertIn("download('netsentinel-alerts.csv'", script)


class TestAnAlertsCapture(_ApiTestCase):

    def setUp(self):
        super().setUp()
        import tempfile
        from types import SimpleNamespace
        self.dir = tempfile.mkdtemp(prefix='ns_capture_')
        self.addCleanup(__import__('shutil').rmtree, self.dir, ignore_errors=True)
        self.alert_dir = os.path.join(self.dir, 'captures', 'alerts')
        os.makedirs(self.alert_dir)
        self.app.pcap_writer = SimpleNamespace(alert_dir=self.alert_dir)
        self.alert = self.app.alert_manager.items[0]
        self.alert.id = 4242
        self.app.alert_manager.get_alert = lambda alert_id: next(
            (a for a in self.app.alert_manager.items if a.id == alert_id), None)

    def save(self, folder, name='alert.pcap', data=b'pcap capture bytes'):
        path = os.path.join(folder, name)
        with open(path, 'wb') as f:
            f.write(data)
        self.alert.evidence['packet_capture'] = path
        return path

    def test_the_saved_capture_is_served(self):
        self.save(self.alert_dir)
        request = self.request('/api/alerts/capture?id=4242')
        self.assertEqual(request[0], 200)
        self.assertIn('capture', request[1])

    def test_a_ticket_fetches_it_for_a_plain_download(self):
        import json
        self.save(self.alert_dir)
        ticket = json.loads(self.post('/api/ticket')[1])['ticket']
        status, _ = self.request(f'/api/alerts/capture?id=4242&ticket={ticket}',
                                 headers={'X-NetSentinel-Token': ''})
        self.assertEqual(status, 200)

    def test_only_from_the_folders_alert_captures_are_written_to(self):
        """Whatever path a stored alert names."""
        self.save(self.dir, 'secrets.txt', b'not a capture')
        self.assertEqual(self.request('/api/alerts/capture?id=4242')[0], 404)
        self.alert.evidence['packet_capture'] = os.path.join(self.alert_dir, '..', '..', 'secrets.txt')
        self.assertEqual(self.request('/api/alerts/capture?id=4242')[0], 404)

    def test_no_capture_no_alert_or_a_file_since_removed(self):
        self.assertEqual(self.request('/api/alerts/capture?id=4242')[0], 404)
        self.assertEqual(self.request('/api/alerts/capture?id=999999')[0], 404)
        self.assertEqual(self.request('/api/alerts/capture?id=x')[0], 400)
        os.remove(self.save(self.alert_dir))
        self.assertEqual(self.request('/api/alerts/capture?id=4242')[0], 404)

    def test_not_off_loopback(self):
        from src.headless import HeadlessServer, RequestRefused
        self.save(self.alert_dir)
        public = HeadlessServer(self.app, host='0.0.0.0', port=0)
        with self.assertRaises(RequestRefused):
            public._route_alert_capture({'id': ['4242']})


class TestIncidentWording(unittest.TestCase):

    def incident(self, count, span):
        from src.alert_correlator import Incident
        from src.ids_engine import Alert
        incident = Incident()
        for _ in range(count):
            incident.add_alert(Alert('FORENSICS-INSECURE-SVC', 'LOW', 't', 'd',
                                     src_ip='192.168.1.50', category='Insecure Service'))
        incident.created, incident.updated = T0, T0 + span    # it keeps wall-clock times
        incident._update_narrative()
        return incident

    def test_one_alert_reads_as_one(self):
        incident = self.incident(1, 0)
        self.assertEqual(incident.title, 'Insecure Service (1 alert)')
        self.assertEqual(incident.narrative, '1 Insecure Service alert from 192.168.1.50.')

    def test_several_give_the_span(self):
        incident = self.incident(3, 200)
        self.assertEqual(incident.narrative,
                         '3 Insecure Service alerts from 192.168.1.50 over 3 minutes.')


if __name__ == '__main__':
    unittest.main()

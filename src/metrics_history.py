"""
Traffic history for the dashboard's charts.
===========================================
The charts drew only what the page had seen since it opened, so a fresh page
showed one point, and nothing said what a line stood for. This keeps the last
day: every 5 seconds, the capture's packet and byte counters and the alert
total, turned into rates from the change since the last sample. That is the
real average over the interval, every packet captured, before the analysis cap.

A gap (monitoring stopped, a counter reset by a restart of capture) is left as
a gap, not drawn as zero.

It was kept in memory only, so every restart emptied the charts. Now each
minute is also kept as one row (average and peak rates, alerts, drops) for a
week, written to a file every few minutes and read back at the next start:
the charts show what came before the restart, at a minute's resolution, and a
week can be looked at.
"""

import json
import logging
import math
import threading
import time
from collections import deque

logger = logging.getLogger("NetSentinel.History")

INTERVAL_SEC = 5
KEEP_SEC = 24 * 3600
MAX_POINTS = 720
MINUTE = 60
KEEP_MINUTES = 7 * 24 * 60
SAVE_EVERY_SEC = 300


class MetricsHistory:
    """
    `source()` returns the current counters, or None while nothing is being
    captured: {'packets': total, 'bytes': total, 'alerts': total,
    'dropped': total}.
    """

    def __init__(self, source, interval=INTERVAL_SEC, keep_sec=KEEP_SEC, clock=time.time,
                 path=None):
        self._source = source
        self.interval = interval
        self._clock = clock
        self._samples = deque(maxlen=int(keep_sec // interval) + 1)
        # One closed row a minute: [t, pps, pps_peak, bps, bps_peak, alerts, dropped].
        self._minutes = deque(maxlen=KEEP_MINUTES)
        self._open_minute = None   # [minute number, t, [pps], [bps], alerts, dropped]
        self._last = None          # (time, counters) of the previous reading
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self.path = path
        self._saved = self._clock()
        if path:
            self._load()

    def sample(self, now=None):
        """Take one reading. Returns the stored sample, or None for a gap."""
        now = self._clock() if now is None else now
        try:
            counters = self._source()
        except Exception:
            counters = None
        last, self._last = self._last, (now, counters) if counters else None
        if not counters or last is None:
            return None
        then, before = last
        elapsed = now - then
        deltas = {k: counters.get(k, 0) - before.get(k, 0)
                  for k in ('packets', 'bytes', 'alerts', 'dropped')}
        # A reset counter (capture restarted) or a stalled clock is a gap.
        if elapsed <= 0 or elapsed > 3 * self.interval or deltas['packets'] < 0:
            return None
        point = (now, deltas['packets'] / elapsed, deltas['bytes'] / elapsed,
                 max(0, deltas['alerts']), max(0, deltas['dropped']))
        with self._lock:
            self._samples.append(point)
            self._fold(point)
        return point

    def _fold(self, point):
        """Add a sample to its minute's row; a new minute closes the last one."""
        t, pps, bps, alerts, dropped = point
        number = int(t // MINUTE)
        current = self._open_minute
        if current is not None and current[0] != number:
            self._minutes.append(_close(current))
            current = None
        if current is None:
            current = self._open_minute = [number, t, [], [], 0, 0]
        current[2].append(pps)
        current[3].append(bps)
        current[4] += alerts
        current[5] += dropped

    def _minute_rows(self):
        """Every minute kept, the one still open included. Call with the lock held."""
        rows = list(self._minutes)
        if self._open_minute is not None and self._open_minute[2]:
            rows.append(_close(self._open_minute))
        return rows

    def save(self):
        """Write the minute rows to the file, if there is one."""
        if not self.path:
            return False
        with self._lock:
            rows = self._minute_rows()
        try:
            from src.config import atomic_write_json
            atomic_write_json(self.path, {'minute_rows': rows})
        except Exception as e:
            logger.debug("Could not save the traffic history: %s", e)
            return False
        self._saved = self._clock()
        return True

    def _load(self):
        try:
            with open(self.path, encoding='utf-8') as f:
                rows = json.load(f).get('minute_rows', [])
        except FileNotFoundError:
            return
        except Exception as e:
            # Only the charts' past: started afresh, nothing set aside.
            logger.info("The saved traffic history could not be read (%s); starting a new "
                        "one.", e.__class__.__name__)
            return
        cutoff = self._clock() - KEEP_MINUTES * MINUTE
        for row in rows[-KEEP_MINUTES:]:
            try:
                if len(row) == 7 and row[0] > cutoff and all(
                        isinstance(v, (int, float)) and not isinstance(v, bool)
                        and math.isfinite(v) for v in row):
                    self._minutes.append(list(row))
            except TypeError:
                continue

    def series(self, minutes=60, max_points=MAX_POINTS, now=None):
        """
        The last `minutes`, in buckets of whole intervals so there are at most
        `max_points`: per bucket the time, the average and peak packet and byte
        rates, and the alerts raised and packets dropped.
        """
        now = self._clock() if now is None else now
        span = max(1, minutes) * 60
        bucket = self.interval * max(1, math.ceil(span / max_points / self.interval))
        start = now - span
        with self._lock:
            samples = [s for s in self._samples if s[0] > start]
            # Before the first sample of this run (or beyond the day of samples
            # kept): the minute rows, which a restart does not lose.
            first = samples[0][0] if samples else float('inf')
            older = [r for r in self._minutes if start < r[0] < first - MINUTE]
        points, current = [], None
        for row in older:
            t, pps, pps_peak, bps, bps_peak, alerts, dropped = row
            key = int(t // bucket)
            if current is None or current[0] != key:
                if current is not None:
                    points.append(_close(current))
                current = [key, t, [], [], 0, 0, 0.0, 0.0]
            current[2].append(pps)
            current[3].append(bps)
            current[4] += alerts
            current[5] += dropped
            current[6] = max(current[6], pps_peak)
            current[7] = max(current[7], bps_peak)
        for t, pps, bps, alerts, dropped in samples:
            key = int(t // bucket)
            if current is None or current[0] != key:
                if current is not None:
                    points.append(_close(current))
                current = [key, t, [], [], 0, 0, 0.0, 0.0]
            current[2].append(pps)
            current[3].append(bps)
            current[4] += alerts
            current[5] += dropped
        if current is not None:
            points.append(_close(current))
        return {'interval': self.interval, 'bucket_sec': bucket, 'from': start, 'to': now,
                'fields': ['t', 'pps', 'pps_peak', 'bps', 'bps_peak', 'alerts', 'dropped'],
                'points': points}

    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, daemon=True,
                                            name='MetricsHistory')
            self._thread.start()

    def stop(self):
        self._stop.set()
        self.save()

    def _run(self):
        while not self._stop.wait(self.interval):
            self.sample()
            if self.path and self._clock() - self._saved >= SAVE_EVERY_SEC:
                self.save()


def _close(bucket):
    """A bucket as a row. Its peaks are its samples' highest, or, for a bucket
    made of minute rows, those rows' own peaks."""
    _, t, pps, bps, alerts, dropped = bucket[:6]
    pps_peak = max(max(pps), bucket[6] if len(bucket) > 6 else 0.0)
    bps_peak = max(max(bps), bucket[7] if len(bucket) > 7 else 0.0)
    return [round(t, 1), round(sum(pps) / len(pps), 2), round(pps_peak, 2),
            round(sum(bps) / len(bps), 1), round(bps_peak, 1), alerts, dropped]

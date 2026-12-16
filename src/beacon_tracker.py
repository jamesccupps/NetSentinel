"""
Check-ins, kept long enough to see a schedule.
==============================================
src/beaconing.py scores how scheduled a series of arrival times is. It needs
at least twelve of them, a second or more apart. The analysis loop handed it
the packets of the last five seconds, out of a buffer of 5,000 packets, so in
the running program it never had twelve: a check-in every minute for two
hours scored 0.96 given whole and 0.0 in every five-second slice, and no
beacon was ever reported (review, 2026-12-16).

This keeps, for each (device here, destination out there, port), the times
its check-ins started over the last day, in a bounded table. A check-in is a
burst: packets to the destination with no more than BURST_GAP_SEC between
them. That makes one event of a whole request however many packets it is,
whether each check-in opens a connection or rides one that stays open, and
makes nothing regular out of a download or a stream, which never pauses.

The packet worker calls note() for packets going out to a public address that
open a connection or carry data; the analysis loop reads due() about once a
minute. Bare acknowledgements and TCP keep-alive probes (no data, or one
byte) are left out by the caller: an idle connection a browser keeps open is
probed on a timer, and is not a check-in.
"""

import ipaddress
import re
import threading
from collections import OrderedDict, deque

from src.beaconing import MIN_OBSERVATIONS

__all__ = ['BeaconTracker', 'BURST_GAP_SEC', 'MAX_PAIRS', 'MAX_EVENTS', 'KEEP_SEC',
           'MIN_SPAN_SEC', 'HOLD_GAP_FACTOR', 'schedule_held_for', 'claim_subject']

# Silence that separates one check-in from the next. Anything that repeats
# faster is a keep-alive or a stream, and is below what beaconing.py scores.
BURST_GAP_SEC = 2.0
# Pairs kept, least recently active dropped first. A busy desktop talks to a
# few hundred destinations an hour; a mirror port sees a few thousand.
MAX_PAIRS = 4000
# Check-ins kept per pair: an hour of a one-minute schedule.
MAX_EVENTS = 64
# Nothing older than this counts: an hourly schedule shows 24 times in it.
KEEP_SEC = 24 * 3600
# A schedule seen for less than this is not yet one: twelve retries of a
# connection that is failing are regular for a minute.
MIN_SPAN_SEC = 15 * 60
# A gap up to this many intervals is the schedule still holding (a missed
# check-in or two, or jitter); a longer one is the program gone quiet.
HOLD_GAP_FACTOR = 3.0


def schedule_held_for(times, interval, factor=HOLD_GAP_FACTOR):
    """
    Seconds of the series during which the schedule held: the sum of the
    gaps no longer than `factor` intervals. A first and last check-in an hour
    apart are not an hour of schedule when most of that hour was one silence:
    an agent polling every 3 s with a 56-minute pause inside the 64 check-ins
    kept spans an hour and held for three minutes (replay, 2026-12-16).
    """
    if len(times) < 2 or interval <= 0:
        return 0.0
    ordered = sorted(times)
    limit = factor * interval
    return float(sum(b - a for a, b in zip(ordered, ordered[1:]) if b - a <= limit))


def claim_subject(name, ip):
    """
    What a schedule to an address with only a claimed name (a TLS server
    name, the sender's own word) is learned and repeat-limited under: the
    claimed registrable domain together with the address's /24 (IPv4) or /48
    (IPv6). A relay that moves within its network is the same schedule; the
    same name claimed from some other network is not, since anyone can put
    any name in a handshake. Space-separated: the learned table is saved with
    '>' between source and subject.
    """
    from src.public_suffix import registrable_domain
    domain = registrable_domain(name) or name.lower().strip('.')
    # The name came off the network: nothing in it may split the saved key.
    domain = re.sub(r'[^a-z0-9._-]', '', domain) or '?'
    addr = ipaddress.ip_address(ip)
    network = ipaddress.ip_network(f"{addr}/{24 if addr.version == 4 else 48}", strict=False)
    return f"{domain} {network}"


class _Pair:
    __slots__ = ('times', 'sizes', 'last', 'changed')

    def __init__(self):
        self.times = deque(maxlen=MAX_EVENTS)
        self.sizes = deque(maxlen=MAX_EVENTS)
        self.last = 0.0
        self.changed = False


class BeaconTracker:

    def __init__(self):
        self._pairs = OrderedDict()         # (src, dst, port) -> _Pair, oldest first
        self._lock = threading.Lock()

    def __len__(self):
        return len(self._pairs)

    def note(self, src_ip, dst_ip, dst_port, timestamp, size=0):
        """A packet from a device here to a public address. Per packet: keep it cheap."""
        key = (src_ip, dst_ip, dst_port)
        with self._lock:
            pair = self._pairs.get(key)
            if pair is not None and timestamp - pair.last < BURST_GAP_SEC:
                # The same check-in still going on.
                if timestamp > pair.last:
                    pair.last = timestamp
                pair.sizes[-1] += size
                return
            if pair is None:
                pair = self._pairs[key] = _Pair()
                if len(self._pairs) > MAX_PAIRS:
                    self._pairs.popitem(last=False)
            else:
                self._pairs.move_to_end(key)
            pair.times.append(timestamp)
            pair.sizes.append(size)
            pair.last = timestamp
            pair.changed = True

    def _series(self, pair, now, min_events=MIN_OBSERVATIONS, min_span=MIN_SPAN_SEC):
        """(times, sizes) of a pair's check-ins within KEEP_SEC, or None if too few."""
        cutoff = now - KEEP_SEC
        kept = [(t, s) for t, s in zip(pair.times, pair.sizes) if t >= cutoff]
        if len(kept) < min_events or kept[-1][0] - kept[0][0] < min_span:
            return None
        return [t for t, _ in kept], [s for _, s in kept]

    def due(self, now, min_events=MIN_OBSERVATIONS, min_span=MIN_SPAN_SEC):
        """
        [(src, dst, port, times, sizes)] for every pair with a new check-in
        since the last call and at least min_events of them over min_span
        seconds. Also forgets pairs silent for KEEP_SEC.
        """
        out = []
        with self._lock:
            while self._pairs:
                key, pair = next(iter(self._pairs.items()))
                if now - pair.last < KEEP_SEC:
                    break
                del self._pairs[key]
            for (src, dst, port), pair in self._pairs.items():
                if not pair.changed:
                    continue
                pair.changed = False
                series = self._series(pair, now, min_events, min_span)
                if series is not None:
                    out.append((src, dst, port) + series)
        return out

    def by_destination(self, now):
        """
        {dst: (times, sizes, sources, port)} for destinations with enough
        check-ins to judge, every source's together: what the anomaly model's
        beacon term reads in place of five seconds of packets.
        """
        merged = {}
        with self._lock:
            for (src, dst, port), pair in self._pairs.items():
                series = self._series(pair, now)
                if series is None:
                    continue
                entry = merged.setdefault(dst, ([], [], set(), port))
                entry[0].extend(series[0])
                entry[1].extend(series[1])
                entry[2].add(src)
        return merged

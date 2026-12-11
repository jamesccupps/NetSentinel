"""
Network use by device.
======================
What each device on the network uses the internet for: the sites it names (its
DNS lookups, TLS and QUIC server names, plaintext HTTP Host headers) with the
data that went to each, and a few protocols told apart by their first bytes.
Written to data/activity.json every five minutes, covering the last 24 hours,
for a program on this computer to read beside a gateway's flow log (a UniFi
gateway names only the flows whose lookups it answered itself).

Off until activity.enabled: it is a record of what everyone on the network
visits. Nothing about it leaves this computer.

A device is an address on this network: a private one, one of this computer's
own, or in network sensor mode one whose frames do not come from a router. Only
its traffic with internet addresses counts, and only lookups and connections it
made itself name a site. The routers' own traffic and the lookups resolvers make
for others are left out (src/sensor.py knows which they are). Protocols:

- bittorrent: the peer handshake (over TCP or uTP), DHT messages, the UDP
  tracker's connect request, an HTTP tracker announce;
- wireguard: the handshake initiation (148 bytes) and response (92 bytes);
- openvpn: a client's hard reset, the first packet of a session, without
  tls-auth, with it, or with tls-crypt;
- tor: a connection to a running relay's OR port, from the Tor Project's list
  of relays in the threat data;
- stratum: mining pool JSON-RPC in the clear (the capture's app_protocol);
- mining-pool: a connection to a name on rules/mining_pools.json (Stratum over
  TLS shows only this).

Bytes are the packets analysed: the capture drops what is over twice
capture.max_pps before it gets here, so on a saturated link they are a floor.
The hours are kept in memory, so after a restart the file starts again; its
"since" says from when.
"""

import logging
import re
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timezone

from src.ipcache import classify, is_global

logger = logging.getLogger("NetSentinel.Activity")

__all__ = ['ActivityTracker', 'payload_signature', 'site_name', 'HEAD_BYTES', 'STATE_FILE']

STATE_FILE = 'activity.json'
FORMAT = 1
WINDOW_HOURS = 24
WRITE_EVERY_SEC = 300
# Payload bytes the capture keeps per packet while this runs: enough for a uTP
# header with extensions and the BitTorrent handshake after it.
HEAD_BYTES = 96
# Packets of a flow looked at for a protocol signature. Every one is still
# looked at for a server name or HTTP Host.
CLASSIFY_PACKETS = 12
FLOW_IDLE_SEC = 600
MAX_FLOWS = 50000
# How long a DNS answer names its addresses, for the device that asked.
NAME_FOR_SEC = 3600
MAX_NAMES = 100000
MAX_DEVICES = 4096           # per hour
MAX_HOSTS_PER_HOUR = 1000    # per device and hour
DEFAULT_MAX_HOSTNAMES = 300  # per device, in the file

# Host and protocol records: lists, as there are many of them.
DNS, TLS, HTTP, OUT, IN, FIRST, LAST = range(7)
FLOWS, INBOUND, P_OUT, P_IN, P_FIRST, P_LAST, HOW = range(7)


# ─── Site names ──────────────────────────────────────────────────────────────

_NAME = re.compile(r'[a-z0-9_-]+(?:\.[a-z0-9_-]+)+')


def site_name(value):
    """value as a host name to report, or '' for anything else: an address, a
    name with no domain, a local (.local, .arpa) name, or bytes that are not a
    name at all (they come off the network)."""
    name = str(value or '').strip().lower().rstrip('.')
    if not name or len(name) > 253 or not _NAME.fullmatch(name):
        return ''
    tld = name.rsplit('.', 1)[1]
    if tld in ('arpa', 'local') or not any(c.isalpha() for c in tld):
        return ''
    return name


def _http_host(value):
    """An HTTP Host header without its port."""
    host = str(value or '')
    if host.count(':') == 1:
        host = host.split(':', 1)[0]
    return host


# ─── Protocol signatures ─────────────────────────────────────────────────────
# Each is a few byte comparisons on a packet's first payload bytes, and true
# only of its own protocol: a packet that merely starts with the right byte is
# not enough.

_BT_HANDSHAKE = b'\x13BitTorrent protocol'
# BEP 15: the protocol id, then action 0 (connect); 16 bytes with the
# transaction id.
_UDP_TRACKER_CONNECT = b'\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00'
# BEP 5: a bencoded query ("a") or response ("r") whose first key is the
# node id. Keys are sorted, so a response that says the asker's address
# (BEP 42, "ip") puts it first.
_DHT_STARTS = (b'd1:ad2:id20:', b'd1:rd2:id20:')
_DHT_REPLY_BODY = b'1:rd2:id20:'
_WG_INITIATION, _WG_RESPONSE = b'\x01\x00\x00\x00', b'\x02\x00\x00\x00'
_ZERO5 = bytes(5)


def _utp_data_start(head):
    """Where a uTP packet's data starts (BEP 29: a 20-byte header, then a chain
    of extensions), or -1 if head is not uTP version 1."""
    if len(head) < 20 or head[0] & 0x0F != 1 or head[0] >> 4 > 4:
        return -1
    ext, at = head[1], 20
    for _ in range(4):
        if ext == 0:
            return at
        if at + 2 > len(head):
            return -1
        ext, at = head[at], at + 2 + head[at + 1]
    return -1


def _first_packet_id(b):
    """A control channel's replay counter at its start: 1, or a little more
    when the first packet was sent again."""
    return len(b) == 4 and b[:3] == b'\x00\x00\x00' and 1 <= b[3] <= 32


def _recent_time(byte):
    """The first byte of a Unix time between 2020 and 2038."""
    return 0x5E <= byte <= 0x7F


def _openvpn_client_reset(p, size):
    """
    The first packet of an OpenVPN session: the client's hard reset (opcode 7,
    or 10 with tls-crypt-v2; key id 0) of `size` bytes.

    Without tls-auth it is the session id, no acknowledgements and message 0;
    tls-auth puts an HMAC (SHA-1 or SHA-256), a replay counter and the time in
    front of those; tls-crypt encrypts them but leaves the counter and time in
    the clear after the session id. OpenVPN 2.6 adds 8 bytes of early
    negotiation.
    """
    if len(p) < 14 or p[0] not in (0x38, 0x50):
        return False
    if p[0] == 0x38:
        if size in (14, 22) and p[9:14] == _ZERO5:
            return True
        for hmac in (20, 32):
            at = 9 + hmac
            if (size in (at + 13, at + 21) and len(p) >= at + 13
                    and _first_packet_id(p[at:at + 4]) and _recent_time(p[at + 4])
                    and p[at + 8:at + 13] == _ZERO5):
                return True
    return size >= 54 and _first_packet_id(p[9:13]) and _recent_time(p[13])


def payload_signature(protocol, head, size):
    """
    (protocol, how, is_reply) for a packet whose payload is `size` bytes and
    starts with `head`, or None. is_reply: the packet answers one from the
    other end (which then started the exchange).
    """
    if not head:
        return None
    if protocol == 'TCP':
        if head.startswith(_BT_HANDSHAKE):
            return ('bittorrent', 'peer handshake', False)
        if len(head) >= 16:
            # OpenVPN over TCP: each packet after a 2-byte length.
            n = int.from_bytes(head[:2], 'big')
            if 14 <= n <= size - 2 and _openvpn_client_reset(head[2:], n):
                return ('openvpn', 'client hard reset', False)
        return None
    if protocol != 'UDP':
        return None
    first = head[0]
    if size == 148 and head[:4] == _WG_INITIATION:
        return ('wireguard', 'handshake initiation', False)
    if size == 92 and head[:4] == _WG_RESPONSE:
        return ('wireguard', 'handshake response', True)
    if first == 0x64:                  # 'd': a bencoded dictionary
        start = head[:12]
        if start in _DHT_STARTS:
            return ('bittorrent', 'DHT', start == _DHT_STARTS[1])
        if head[:5] == b'd2:ip' and _DHT_REPLY_BODY in head[:48]:
            return ('bittorrent', 'DHT', True)
        return None
    if size == 16 and head[:12] == _UDP_TRACKER_CONNECT:
        return ('bittorrent', 'UDP tracker', False)
    if first in (0x38, 0x50) and _openvpn_client_reset(head, size):
        return ('openvpn', 'client hard reset', False)
    if first & 0x0F == 1 and size >= 40:
        at = _utp_data_start(head)
        if at >= 0 and head[at:at + 20] == _BT_HANDSHAKE:
            return ('bittorrent', 'peer handshake over uTP', False)
    return None


def _packet_signature(p):
    """payload_signature, plus what the capture recognised already."""
    if getattr(p, 'app_protocol', '') == 'stratum':
        return ('stratum', 'Stratum JSON-RPC', False)
    path = getattr(p, 'http_path', '')
    if path and 'info_hash=' in path and 'announce' in path:
        return ('bittorrent', 'HTTP tracker announce', False)
    return payload_signature(p.protocol, getattr(p, '_head', b''), p.payload_size)


def _mining_pool_lookup():
    try:
        from src.ids_engine import _pool_suffix
        return _pool_suffix
    except Exception as e:                      # the list is optional
        logger.debug("Mining pool list unavailable: %s", e)
        return lambda name: None


# ─── The tracker ─────────────────────────────────────────────────────────────

def _mac(value):
    return str(value or '').strip().lower().replace('-', ':')


def _group_mac(mac):
    """A broadcast or multicast MAC (the first octet's low bit)."""
    try:
        return bool(int(mac[:2], 16) & 1)
    except ValueError:
        return True


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class _Flow:
    """A connection between a device and an internet address."""
    __slots__ = ('host', 'label', 'packets', 'last')

    def __init__(self, now):
        self.host = ''
        self.label = None          # (protocol, how)
        self.packets = 0
        self.last = now


class _DeviceHour:
    """One device's activity in one hour (or, merged, in the window)."""
    __slots__ = ('macs', 'out', 'inn', 'first', 'last', 'hosts', 'protocols', 'hosts_dropped')

    def __init__(self, now):
        self.macs = {}             # mac -> last seen
        self.out = self.inn = 0
        self.first = self.last = now
        self.hosts = {}            # name -> [dns, tls, http, out, in, first, last]
        self.protocols = {}        # name -> [flows, inbound, out, in, first, last, {how}]
        self.hosts_dropped = 0

    def merge(self, other):
        """Add other's records to these (copying them: other may be shared)."""
        for mac, seen in other.macs.items():
            if seen > self.macs.get(mac, 0):
                self.macs[mac] = seen
        self.out += other.out
        self.inn += other.inn
        self.first = min(self.first, other.first)
        self.last = max(self.last, other.last)
        self.hosts_dropped += other.hosts_dropped
        for name, rec in other.hosts.items():
            mine = self.hosts.get(name)
            if mine is None:
                self.hosts[name] = rec[:]
                continue
            for i in (DNS, TLS, HTTP, OUT, IN):
                mine[i] += rec[i]
            mine[FIRST] = min(mine[FIRST], rec[FIRST])
            mine[LAST] = max(mine[LAST], rec[LAST])
        for name, rec in other.protocols.items():
            mine = self.protocols.get(name)
            if mine is None:
                self.protocols[name] = rec[:HOW] + [set(rec[HOW])]
                continue
            for i in (FLOWS, INBOUND, P_OUT, P_IN):
                mine[i] += rec[i]
            mine[P_FIRST] = min(mine[P_FIRST], rec[P_FIRST])
            mine[P_LAST] = max(mine[P_LAST], rec[P_LAST])
            mine[HOW] |= rec[HOW]


class ActivityTracker:
    """
    Per-device sites and protocols over the last 24 hours (see the module's
    docstring). observe() is the capture worker's, for every packet before
    sampling; snapshot() and write() are for another thread.
    """

    def __init__(self, config=None, sensor=None, own_addresses=None, is_tor_relay=None,
                 pool_for=None, path=None, version='', clock=time.time):
        from src.config import as_int
        limit = config.get('activity', 'max_hostnames', default=DEFAULT_MAX_HOSTNAMES) \
            if config is not None else DEFAULT_MAX_HOSTNAMES
        self.max_hostnames = as_int(limit, DEFAULT_MAX_HOSTNAMES, lo=10, hi=5000,
                                    name='activity.max_hostnames')
        self.sensor = sensor
        self.path = path
        self.version = version
        self._own_addresses = own_addresses or (lambda: ())
        self._own = frozenset()
        self._is_tor_relay = is_tor_relay
        self._pool_for = pool_for or _mining_pool_lookup()
        self._clock = clock
        # The capture worker's alone: no lock.
        self._flows = {}
        self._names = OrderedDict()      # (device, address) -> (name, until)
        self._last_prune = 0.0
        self._errors_logged = set()
        # Shared with the thread that writes the file.
        self._lock = threading.Lock()
        self._hour = -1
        self._current = {}               # device -> _DeviceHour, this hour
        self._done = deque()             # (hour, {device: _DeviceHour}), finished
        self._started = None
        self._devices_dropped = 0
        self._last_write = clock()
        self._write_failing_since = None

    # Packets

    def observe(self, p):
        """Count one packet. Never raises: it runs on the capture's worker."""
        try:
            self._observe(p)
        except Exception as e:
            kind = type(e).__name__
            if kind not in self._errors_logged and len(self._errors_logged) < 20:
                self._errors_logged.add(kind)
                logger.warning("Network use: a packet could not be counted: %s", e)

    def _observe(self, p):
        proto = p.protocol
        if proto not in ('TCP', 'UDP'):
            return
        ts = float(p.timestamp) if p.timestamp else self._clock()
        if self._started is None:
            self._started = ts
        if ts - self._last_prune >= 60:
            self._prune(ts)
        if p.dns_query and (p.dst_port == 53 or p.src_port == 53):
            self._note_dns(p, ts)

        ends = self._ends(p)
        if ends is None:
            return
        device, mac, device_port, remote, remote_port, outbound = ends

        key = (proto, device, device_port, remote, remote_port)
        flow = self._flows.get(key)
        new_label = None
        named_now = False
        if flow is None:
            flow = _Flow(ts)
            if len(self._flows) < MAX_FLOWS:
                self._flows[key] = flow
            named = self._names.get((device, remote))
            if named is not None and named[1] >= ts:
                flow.host = named[0]
                named_now = True
            if (proto == 'TCP' and self._is_tor_relay is not None
                    and self._is_tor_relay(remote, remote_port)):
                new_label = ('tor', 'Tor relay', False)
        flow.last = ts
        flow.packets += 1

        sighting = None
        if outbound:
            if p.tls_sni:
                sighting = (site_name(p.tls_sni), TLS)
            elif p.http_host:
                sighting = (site_name(_http_host(p.http_host)), HTTP)
            if sighting and sighting[0]:
                named_now = named_now or flow.host != sighting[0]
                flow.host = sighting[0]
            else:
                sighting = None

        if flow.label is None and new_label is None:
            if flow.packets <= CLASSIFY_PACKETS:
                found = _packet_signature(p)
                if found:
                    # Started by the other end: it sent this, or this answers it.
                    new_label = (found[0], found[1], outbound == found[2])
            if new_label is None and named_now:
                pool = self._pool_for(flow.host)
                if pool:
                    new_label = ('mining-pool', f'pool {pool}', False)

        size = p.length or 0
        with self._lock:
            dh = self._device_hour(device, ts)
            if dh is None:
                return
            if mac:
                dh.macs[mac] = ts
            if outbound:
                dh.out += size
            else:
                dh.inn += size
            if ts > dh.last:
                dh.last = ts
            if sighting:
                rec = self._host(dh, sighting[0], ts)
                if rec is not None:
                    rec[sighting[1]] += 1
            if flow.host:
                rec = self._host(dh, flow.host, ts)
                if rec is not None:
                    rec[OUT if outbound else IN] += size
            if new_label is not None:
                flow.label = new_label[:2]
                rec = self._protocol(dh, new_label[0], ts)
                rec[FLOWS] += 1
                if new_label[2]:
                    rec[INBOUND] += 1
                rec[HOW].add(new_label[1])
            if flow.label is not None:
                rec = self._protocol(dh, flow.label[0], ts)
                rec[P_OUT if outbound else P_IN] += size

    def _note_dns(self, p, ts):
        """A device's lookup is a sighting of the name; the answer names the
        addresses it got, for its connections to them."""
        if p.dns_rcode < 0:
            if p.dst_port != 53 or not self._asks_for_itself(p.src_ip, p.src_mac):
                return
            name = site_name(p.dns_query)
            if not name:
                return
            mac = self._device_mac(p.src_mac)
            with self._lock:
                dh = self._device_hour(p.src_ip, ts)
                if dh is None:
                    return
                if mac:
                    dh.macs[mac] = ts
                rec = self._host(dh, name, ts)
                if rec is not None:
                    rec[DNS] += 1
            return
        if p.src_port != 53 or p.dns_rcode != 0 or not p.dns_answers:
            return
        asker = p.dst_ip
        if not self._asks_for_itself(asker, p.dst_mac):
            return
        name = site_name(p.dns_query)
        if not name:
            return
        until = ts + NAME_FOR_SEC
        for answer in p.dns_answers:
            if is_global(answer):          # addresses; not the CNAMEs on the way
                key = (asker, answer)
                self._names[key] = (name, until)
                self._names.move_to_end(key)
        while len(self._names) > MAX_NAMES:
            self._names.popitem(last=False)

    # Which end is the device

    def _local(self, ip, mac):
        """An address on this network (see the module's docstring)."""
        valid, private, multicast, link_local, loopback = classify(ip)
        if not valid or multicast or link_local or loopback:
            return False
        if private or ip in self._own:
            return True
        sensor = self.sensor
        return bool(sensor is not None and sensor.router_macs and mac
                    and not sensor.is_router_mac(mac) and not _group_mac(_mac(mac)))

    def _device_mac(self, mac):
        mac = _mac(mac)
        if not mac or _group_mac(mac):
            return ''
        if self.sensor is not None and self.sensor.is_router_mac(mac):
            return ''          # routed from another network: the router's, not its
        return mac

    def _asks_for_itself(self, ip, mac):
        """A device whose lookups are its own: not a router or a resolver
        looking names up for others."""
        if not self._local(ip, mac):
            return False
        return self.sensor is None or not self.sensor.is_dns_forwarder(ip)

    def _ends(self, p):
        """(device, mac, device port, remote, remote port, outbound) for a
        packet between a device and the internet, else None."""
        src, dst = p.src_ip, p.dst_ip
        if self._local(src, p.src_mac):
            if self._local(dst, p.dst_mac) or not is_global(dst):
                return None
            ends = (src, p.src_mac, p.src_port, dst, p.dst_port, True)
        elif is_global(src) and self._local(dst, p.dst_mac):
            ends = (dst, p.dst_mac, p.dst_port, src, p.src_port, False)
        else:
            return None
        if self.sensor is not None and self.sensor.is_router_ip(ends[0]):
            return None
        return (ends[0], self._device_mac(ends[1])) + ends[2:]

    # Records (under the lock)

    def _device_hour(self, device, ts):
        hour = int(ts // 3600)
        if hour > self._hour:
            self._roll(hour)
        dh = self._current.get(device)
        if dh is None:
            if len(self._current) >= MAX_DEVICES:
                self._devices_dropped += 1
                return None
            dh = self._current[device] = _DeviceHour(ts)
        return dh

    def _roll(self, hour):
        if self._current:
            self._done.append((self._hour, self._current))
        self._hour, self._current = hour, {}
        while self._done and self._done[0][0] < hour - WINDOW_HOURS:
            self._done.popleft()

    @staticmethod
    def _host(dh, name, ts):
        rec = dh.hosts.get(name)
        if rec is None:
            if len(dh.hosts) >= MAX_HOSTS_PER_HOUR:
                dh.hosts_dropped += 1
                return None
            rec = dh.hosts[name] = [0, 0, 0, 0, 0, ts, ts]
        elif ts > rec[LAST]:
            rec[LAST] = ts
        elif ts < rec[FIRST]:
            rec[FIRST] = ts
        return rec

    @staticmethod
    def _protocol(dh, name, ts):
        rec = dh.protocols.get(name)
        if rec is None:
            rec = dh.protocols[name] = [0, 0, 0, 0, ts, ts, set()]
        elif ts > rec[P_LAST]:
            rec[P_LAST] = ts
        return rec

    def _prune(self, now):
        self._last_prune = now
        idle = now - FLOW_IDLE_SEC
        self._flows = {k: f for k, f in self._flows.items() if f.last >= idle}
        names = self._names
        while names:
            key, (_, until) = next(iter(names.items()))
            if until >= now:
                break
            del names[key]
        try:
            self._own = frozenset(self._own_addresses() or ())
        except Exception:
            pass

    # The file

    def snapshot(self, now=None):
        """The file's contents: every device of the last 24 hours."""
        now = self._clock() if now is None else now
        with self._lock:
            if int(now // 3600) > self._hour:
                self._roll(int(now // 3600))
            hours = [devices for _, devices in self._done]
            current = {}
            for device, dh in self._current.items():
                copy = _DeviceHour(dh.first)
                copy.merge(dh)
                current[device] = copy
            hours.append(current)
            window_start = (self._hour - WINDOW_HOURS) * 3600
            devices_dropped = self._devices_dropped
        merged = {}
        for devices in hours:
            for device, dh in devices.items():
                mine = merged.get(device)
                if mine is None:
                    mine = merged[device] = _DeviceHour(dh.first)
                mine.merge(dh)
        started = self._started if self._started is not None else now
        listed = sorted(merged.items(), key=lambda kv: kv[1].out + kv[1].inn, reverse=True)
        return {
            'format': FORMAT,
            'generator': f'NetSentinel {self.version}'.strip(),
            'generated': _iso(now),
            'since': _iso(max(window_start, started)),
            'window_hours': WINDOW_HOURS,
            'sensor_mode': 'network' if self.sensor is not None else 'host',
            'devices_not_kept': devices_dropped,
            'devices': [self._device_record(ip, dh) for ip, dh in listed],
        }

    def _device_record(self, ip, dh):
        macs = [mac for mac, _ in sorted(dh.macs.items(), key=lambda kv: kv[1], reverse=True)]
        hosts = sorted(dh.hosts.items(), reverse=True,
                       key=lambda kv: (kv[1][OUT] + kv[1][IN], kv[1][DNS] + kv[1][TLS] + kv[1][HTTP]))
        kept = hosts[:self.max_hostnames]
        return {
            'ip': ip,
            'mac': macs[0] if macs else None,
            'macs': macs,
            'first': _iso(dh.first),
            'last': _iso(dh.last),
            'bytes_out': dh.out,
            'bytes_in': dh.inn,
            'hostnames_seen': len(hosts),
            'hostnames_truncated': len(hosts) > len(kept) or dh.hosts_dropped > 0,
            'hostnames': [{
                'name': name,
                'count': rec[DNS] + rec[TLS] + rec[HTTP],
                'dns': rec[DNS], 'tls': rec[TLS], 'http': rec[HTTP],
                'bytes_out': rec[OUT], 'bytes_in': rec[IN],
                'first': _iso(rec[FIRST]), 'last': _iso(rec[LAST]),
            } for name, rec in kept],
            'protocols': [{
                'name': name,
                'how': sorted(rec[HOW]),
                'count': rec[FLOWS],
                'inbound': rec[INBOUND],
                'bytes_out': rec[P_OUT], 'bytes_in': rec[P_IN],
                'first': _iso(rec[P_FIRST]), 'last': _iso(rec[P_LAST]),
            } for name, rec in sorted(dh.protocols.items())],
        }

    def write(self, now=None):
        """Replace the file (atomically). False if it could not be written:
        the program reading it may have it open, so the next try is soon."""
        if not self.path:
            return False
        from src.config import atomic_write_json
        now = self._clock() if now is None else now
        try:
            data = self.snapshot(now)
        except Exception as e:        # the analysis loop calls this: never raise into it
            logger.warning("Network use: the record could not be put together: %s", e)
            self._last_write = now
            return False
        try:
            atomic_write_json(self.path, data, separators=(',', ':'))
        except (OSError, ValueError) as e:
            if self._write_failing_since is None:
                self._write_failing_since = now
            elif now - self._write_failing_since >= 3 * WRITE_EVERY_SEC:
                logger.warning("Network use: %s could not be written for %d minutes: %s",
                               self.path, (now - self._write_failing_since) // 60, e)
                self._write_failing_since = now
            return False
        self._write_failing_since = None
        self._last_write = now
        return True

    def maybe_write(self, now=None):
        """write(), every WRITE_EVERY_SEC."""
        now = self._clock() if now is None else now
        if now - self._last_write < WRITE_EVERY_SEC:
            return False
        return self.write(now)

"""
Signature-Based Intrusion Detection System (IDS)
=================================================
Rule-based detection for known attack patterns, port scans,
brute force attempts, suspicious payloads, and protocol anomalies.
"""

import copy
import ipaddress
import os
import sys
import json
import time
import logging
import itertools
from collections import Counter, OrderedDict, defaultdict, deque
from datetime import datetime

from src.cloud_ranges import get_cloud_ranges
from src.config import as_float, as_int, as_list
from src.dns_analysis import DnsResponseMonitor, DnsTunnelMonitor
from src.ipcache import is_link_local_addr, is_private
from src.lan_threats import LanThreatMonitor
from src.net_detect import tenant_named_suffix
from src.sensor import SensorContext, sensor_mode
from src.upload_history import UploadHistory

# Networks whose addresses are shared edges (anycast proxies, egress), by AS
# number: an address in one is many customers', so an attacker list's entry for
# it says little about the one this machine reached. See IDSEngine.edge_network.
EDGE_NETWORKS = {13335: 'Cloudflare', 20940: 'Akamai', 16625: 'Akamai',
                 32787: 'Akamai', 54113: 'Fastly'}

# ICMP to one target in 10 seconds above which it is a flood: a ping flood
# runs to hundreds a second; a VPN's peer checking the path, a few.
ICMP_FLOOD_PER_10S = 50
# ICMP errors (unreachable, source quench, redirect, time exceeded, parameter
# problem) answer packets the target itself sent, so a dropped path makes a
# burst of them. As a flood they are BlackNurse's unreachables, tens of
# thousands a second, and are held to that.
ICMP_ERROR_TYPES = frozenset({3, 4, 5, 11, 12})
ICMP_ERROR_FLOOD_PER_10S = 1000
# The same over IPv6: echo request and reply, and the errors (unreachable,
# packet too big, time exceeded, parameter problem). The other ICMPv6 types
# are how IPv6 itself works (neighbor and router discovery, multicast
# listeners): every host sends those to many others all day, and they are
# neither a ping flood nor a sweep.
ICMP6_ECHO_REQUEST = 128
ICMP6_ECHO_TYPES = frozenset({128, 129})
ICMP6_ERROR_TYPES = frozenset({1, 2, 3, 4})
# A packet from this network with a TTL this low was sent as a path probe:
# traceroute, mtr and path monitors like PingerPlot step the TTL up from 1 so
# that each router on the way answers "time exceeded". No system starts its
# packets below 32. Sent to the internet, every probe but the last dies at a
# router before the target, so probes are not flood traffic. A work laptop
# mapping eleven hops to 8.8.8.8 and twelve to Outlook once a second raised
# 56 HIGH "ICMP Flood" and two CRITICAL "SYN Flood" alerts in two hours. On
# the LAN no router stands in the way, and a low TTL proves nothing.
PATH_PROBE_MAX_TTL = 30
# One host pinging this many local addresses within the window is a sweep.
PING_SWEEP_HOSTS = 20
PING_SWEEP_WINDOW = 30

logger = logging.getLogger("NetSentinel.IDS")


class Severity:
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    _order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

    @classmethod
    def gte(cls, a, b):
        return cls._order.get(a, 0) >= cls._order.get(b, 0)


# ─── Hot-path constants (evaluated once at import, not per-packet) ────────────
# Ports where a source sending FROM them is a service response, not a scan
_COMMON_SERVICE_PORTS = frozenset({
    21, 22, 25, 53, 67, 68, 80, 110, 123, 143, 161, 443, 445,
    993, 995, 1883, 3306, 5060, 5353, 5432, 8008, 8009, 8080,
    8443, 8888, 9090, 27017,
})

# Ports above 1023 that well-known services listen on: databases, remote
# desktops and shells, management interfaces. A scan for services looks for
# these as it does for the ports below 1024.
_HIGH_SERVICE_PORTS = frozenset({
    1433, 1521, 1723, 2049, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379,
    8080, 8443, 9200, 11211, 27017,
})

# Standard outbound ports where local machines legitimately open many connections
_STANDARD_OUTBOUND_PORTS = frozenset({80, 443, 8080, 8443, 27015, 27016, 27017, 27018})

# Known malware/backdoor port names for alert descriptions
_BUILTIN_PORT_NAMES = {
    4444: 'Metasploit/Meterpreter', 5555: 'Android ADB/Trojan',
    6666: 'IRC Backdoor', 1337: 'Common Backdoor',
    31337: 'Back Orifice', 12345: 'NetBus Trojan',
    65535: 'Backdoor', 6667: 'IRC Botnet C2',
}

# TLDs with a high rate of abuse. Stored WITHOUT the leading dot and compared
# against the final label only — `query.endswith('top')` also matches 'laptop',
# 'desktop' and 'rooftop', which single-label LLMNR/NetBIOS lookups produce
# constantly on Windows networks.
_BUILTIN_HIGH_ABUSE_TLDS = frozenset({'xyz', 'top', 'buzz', 'tk', 'ml', 'ga', 'cf', 'gq'})


def load_rule_pack():
    """
    Load rules/default_rules.json, shipped alongside the source (and bundled by
    PyInstaller). It was previously packaged and documented but never read, so the
    ports and TLDs in it had quietly drifted away from the hardcoded values.

    A user copy at ~/.netsentinel/rules/default_rules.json overrides the bundled one.
    Returns (bad_ports: dict[int, str], tlds: set[str]).
    """
    candidates = []
    try:
        from src.config import RULES_DIR
        candidates.append(os.path.join(RULES_DIR, 'default_rules.json'))
    except Exception:
        pass
    base = getattr(sys, '_MEIPASS', None) or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates.append(os.path.join(base, 'rules', 'default_rules.json'))

    for path in candidates:
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding='utf-8') as f:
                data = json.load(f)
            ports = {}
            for port_str, name in data.get('known_bad_ports', {}).get('ports', {}).items():
                try:
                    ports[int(port_str)] = str(name)
                except (TypeError, ValueError):
                    logger.warning("Ignoring non-numeric port %r in %s", port_str, path)
            tlds = {str(t).lstrip('.').lower() for t in data.get('suspicious_tlds', [])}
            logger.info("Loaded rule pack from %s: %d ports, %d TLDs",
                        path, len(ports), len(tlds))
            return ports, tlds
        except Exception as e:
            logger.error("Could not load rule pack %s: %s", path, e)
    return {}, set()


_RULE_PACK_PORTS, _RULE_PACK_TLDS = load_rule_pack()

# Rule-pack entries merge on top of the built-ins, so editing the JSON has an effect.
_PORT_NAMES = {**_BUILTIN_PORT_NAMES, **_RULE_PACK_PORTS}
_HIGH_ABUSE_TLDS = frozenset(_BUILTIN_HIGH_ABUSE_TLDS | _RULE_PACK_TLDS)


def load_mining_pools():
    """
    rules/mining_pools.json: pool domains (matched as suffixes) and Stratum
    ports. A user copy in ~/.netsentinel/rules/ overrides the bundled one, as
    for the rule pack. Returns (domains: frozenset, ports: frozenset).
    """
    candidates = []
    try:
        from src.config import RULES_DIR
        candidates.append(os.path.join(RULES_DIR, 'mining_pools.json'))
    except Exception:
        pass
    base = getattr(sys, '_MEIPASS', None) or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates.append(os.path.join(base, 'rules', 'mining_pools.json'))
    for path in candidates:
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding='utf-8') as f:
                data = json.load(f)
            domains = frozenset(str(d).lower().strip('.') for d in data.get('domains', []) if d)
            ports = frozenset(int(p) for p in data.get('ports', []))
            return domains, ports
        except Exception as e:
            logger.error("Could not load mining pool list %s: %s", path, e)
    return frozenset(), frozenset()


_MINING_POOLS, _MINING_PORTS = load_mining_pools()

# DNS record types tunnels use for the data coming back (for evidence wording).
_QTYPE_NAMES = {1: 'A', 5: 'CNAME', 10: 'NULL', 15: 'MX', 16: 'TXT', 28: 'AAAA', 255: 'ANY'}


def _domain_matches(domain, domain_set):
    """Match a domain against a set of suffixes, walking up the label hierarchy."""
    if not domain or not domain_set:
        return False
    domain = domain.lower().rstrip('.')
    if domain in domain_set:
        return True
    idx = 0
    while True:
        idx = domain.find('.', idx)
        if idx == -1:
            return False
        idx += 1
        if domain[idx:] in domain_set:
            return True


# Names each published range belongs to (src/cloud_ranges.py). A TLS server name
# is the client's own claim, so on its own it may vouch for an address only when
# the address is inside the ranges of the provider that owns the name: malware
# that sends "drive.google.com" to its own server is not on Google's addresses.
# googleusercontent.com is left out: it names customers' machines.
PROVIDER_NAMES = {
    'google': frozenset({
        'google.com', 'googleapis.com', 'gstatic.com', 'googlevideo.com', 'youtube.com',
        'ytimg.com', 'ggpht.com', 'gvt1.com', 'gvt2.com', 'android.com', 'gmail.com',
        'doubleclick.net', 'google-analytics.com', 'googletagmanager.com',
        'googlesyndication.com', 'withgoogle.com'}),
    'aws': frozenset({'amazonaws.com', 'amazon.com', 'a2z.com'}),
    'aws-cloudfront': frozenset({'cloudfront.net', 'amazon.com', 'media-amazon.com'}),
    'cloudflare': frozenset({'cloudflare.com', 'cloudflare-dns.com', 'one.one.one.one'}),
    'fastly': frozenset({'fastly.net', 'fastly.com', 'fastlylb.net'}),
    'oracle': frozenset({'oracle.com', 'oraclecloud.com'}),
    'digitalocean': frozenset({'digitalocean.com'}),
    'linode': frozenset({'linode.com', 'akamai.com'}),
    # The relays on Tailscale's published map (cloud_ranges.TailscaleRelays):
    # derpN.tailscale.com, which its clients reach without ordinary DNS.
    'tailscale': frozenset({'tailscale.com'}),
}

# Tailscale's fixed port for WireGuard between devices.
TAILSCALE_PEER_PORT = 41641

# How long a DNS query waits for its answer, and how many may wait at once.
_DNS_PENDING_SEC = 30
_DNS_PENDING_MAX = 4096


def _tld_of(domain):
    """Return the final DNS label, lowercased. Empty for single-label names."""
    if not domain:
        return ''
    domain = domain.rstrip('.').lower()
    return domain.rsplit('.', 1)[-1] if '.' in domain else ''


_warned_address_lists = set()


def _address_entries(entries, name, networks=True):
    """
    An address list from the settings as (addresses, networks): the address
    strings to match as they are, and an ipaddress network for each CIDR entry.

    Entries were compared with a packet's address as strings, so 203.0.113.0/24
    in blacklists.ips matched nothing, as did an IPv6 address not written the
    way a packet's is, and nothing said so. An address is kept as typed and as
    ipaddress writes it. An entry that is neither an address nor a network is
    logged, once. `networks=False` is for a list matched by address only.
    """
    addresses, nets, unusable = set(), [], []
    for entry in entries:
        try:
            if '/' in entry:
                net = ipaddress.ip_network(entry, strict=False)
                if net.num_addresses == 1:
                    addresses.add(str(net.network_address))
                elif networks:
                    nets.append(net)
                else:
                    unusable.append(entry)
            else:
                addresses.add(str(ipaddress.ip_address(entry)))
                addresses.add(entry)
        except ValueError:
            unusable.append(entry)
    if unusable and (name, tuple(unusable)) not in _warned_address_lists:
        _warned_address_lists.add((name, tuple(unusable)))
        logger.warning(
            "Setting %s: %d entr%s ignored, %s: %s%s", name, len(unusable),
            'y' if len(unusable) == 1 else 'ies',
            'neither an address nor a network (such as 203.0.113.0/24)' if networks
            else 'not an address (this list is matched by address only, not by network)',
            ', '.join(repr(e)[:60] for e in unusable[:10]),
            ', ...' if len(unusable) > 10 else '')
    return addresses, nets


# Verdicts on addresses checked against the blacklist's networks, kept per engine.
_BLACKLIST_CACHE_MAX = 8192


def _is_address(value):
    """An IPv4/IPv6 literal (a DNS answer that is an address, not a CNAME)."""
    if not isinstance(value, str) or not value:
        return False
    if ':' in value:
        return True
    parts = value.split('.')
    return len(parts) == 4 and all(p.isdigit() and len(p) <= 3 for p in parts)


def _pool_suffix(name):
    """The mining-pool domain `name` is (or is under), or None."""
    name = (name or '').lower().rstrip('.')
    if name in _MINING_POOLS:
        return name
    idx = name.find('.')
    while idx != -1:
        if name[idx + 1:] in _MINING_POOLS:
            return name[idx + 1:]
        idx = name.find('.', idx + 1)
    return None


def _request_url(pkt_info):
    """The absolute URL of a plaintext HTTP request, as the feed would list it."""
    host = pkt_info.http_host or pkt_info.dst_ip
    if ':' in pkt_info.dst_ip and host == pkt_info.dst_ip:
        host = f'[{host}]'
    if pkt_info.dst_port not in (0, 80) and not host.endswith(f':{pkt_info.dst_port}') \
            and not host.endswith(']') and host.count(':') == 0:
        host = f'{host}:{pkt_info.dst_port}'
    return f"http://{host}{pkt_info.http_path or '/'}"


# Service names for brute force alert descriptions
_SERVICE_NAMES = {
    22: 'SSH', 3389: 'RDP', 21: 'FTP', 23: 'Telnet',
    445: 'SMB', 1433: 'MSSQL', 3306: 'MySQL', 5432: 'PostgreSQL',
}


class _RecentTable(OrderedDict):
    """
    A state table that keeps its `limit` most recently used keys.

    The rules' tables are keyed by addresses off the wire, and a flood from
    made-up sources supplies new ones without end. Pruning the idle every few
    minutes does not bound that: beyond the limit the key used longest ago is
    dropped as a new one arrives, so no traffic can grow a table past it.
    """

    def __init__(self, limit, factory=None):
        super().__init__()
        self.limit = limit
        self._factory = factory

    def touch(self, key):
        """The entry for `key`, made if it is new, and marked the most recent."""
        try:
            value = self[key]
        except KeyError:
            value = self[key] = self._factory()
            self._trim()
        else:
            self.move_to_end(key)
        return value

    def put(self, key, value):
        """Sets `key`, and marks it the most recent."""
        self[key] = value
        self.move_to_end(key)
        self._trim()

    def _trim(self):
        while len(self) > self.limit:
            self.popitem(last=False)


# Sources, pairs and targets each rule follows at once. A scanner or a flood
# in progress keeps its own entry fresh, so it is the idle that go first.
_TRACKED_MAX = 4096
# Connections to login services followed from their SYN, and client and
# service pairs whose short connections are counted (Rule 6).
_LOGIN_TABLE_MAX = _TRACKED_MAX
# What one refused login carries each way, in TCP payload bytes, with room to
# spare (Rule 6). SSH's post-quantum key exchange with an RSA host key and six
# refused passwords comes to about 4 KB from the server; RDP's certificate and
# NTLM challenge to about 3 KB; a database's or file server's refusal, TLS
# and all, to 2 KB. More from the server is a service rendered (a command's
# output, a query's rows, a desktop): a session. More from the client is work
# it sent (an upload, a query), not a password.
_LOGIN_EXCHANGE_BYTES = {22: 6144, 3389: 16384}
_LOGIN_EXCHANGE_DEFAULT = 4096
# A connection is followed this long for its bytes, so a session that grows
# after the brute-force window still counts as one.
_LOGIN_FOLLOW_SEC = 300
# A client that held a session with a service has its short connections to it
# left uncounted for this long, unless the service says they failed.
_LOGIN_SESSION_MEMORY_SEC = 3600
# SQL Server's login errors: failed, untrusted domain, disabled, locked out,
# password expired, password must change.
_TDS_LOGIN_ERRORS = frozenset({18456, 18452, 18470, 18486, 18487, 18488})
_TDS_VERSIONS = frozenset({b'\x74\x00\x00\x04', b'\x73\x0b\x00\x03', b'\x73\x0a\x00\x03',
                           b'\x72\x09\x00\x02', b'\x71\x00\x00\x01', b'\x07\x00\x00\x00'})
# MySQL's: access denied (to the server, to a database, without a password),
# host blocked, host not allowed, account locked.
_MYSQL_LOGIN_ERRORS = frozenset({1044, 1045, 1129, 1130, 1698, 3118})
_SMB_MORE_PROCESSING = 0xC0000016


def _login_verdict(service_port, payload):
    """
    What a login service's reply says of the login, where it says it in the
    clear: 'ok', 'failed', or None (encrypted, not a login reply, or a
    service that never says). FTP's 230 and 530; SMB2's status on SESSION_SETUP
    (encryption starts after it); MySQL's OK and ERR packets, PostgreSQL's
    AuthenticationOk and its 28xxx errors, and SQL Server's LOGINACK and login
    errors, when they run without TLS. Read only from the server's packets.
    """
    if not payload:
        return None
    if service_port == 21:
        for line in payload.split(b'\n')[:20]:
            if line[:3] == b'230':
                return 'ok'
            if line[:3] == b'530':
                return 'failed'
        return None
    if service_port == 445:
        # NetBIOS session header, then SMB2's: status at 8, command at 12.
        if len(payload) < 68 or payload[4:8] != b'\xfeSMB' or \
                int.from_bytes(payload[16:18], 'little') != 1:
            return None
        status = int.from_bytes(payload[12:16], 'little')
        if status == 0:
            return 'ok'
        if status != _SMB_MORE_PROCESSING and status >> 30 == 3:
            return 'failed'
        return None
    if service_port == 3306:
        # Three bytes of length and one of sequence. A TLS record's length
        # field is never one packet's.
        length = int.from_bytes(payload[:3], 'little')
        if len(payload) < 4 + length or length < 7:
            return None
        if payload[4] == 0x00:
            return 'ok'
        if payload[4] == 0xff and \
                int.from_bytes(payload[5:7], 'little') in _MYSQL_LOGIN_ERRORS:
            return 'failed'
        return None
    if service_port == 5432:
        # Messages one after another: a type byte and a length. SCRAM's last
        # one comes in the same segment as AuthenticationOk.
        at = 0
        for _ in range(8):
            kind, length = payload[at:at + 1], int.from_bytes(payload[at + 1:at + 5], 'big')
            if length < 4 or at + 1 + length > len(payload):
                return None
            if kind == b'R' and payload[at + 1:at + 9] == b'\x00\x00\x00\x08\x00\x00\x00\x00':
                return 'ok'
            if kind == b'E':
                fields = payload[at + 5:at + 1 + length]
                if b'C28P01\x00' in fields or b'C28000\x00' in fields:
                    return 'failed'
                return None
            if kind != b'R':
                return None
            at += 1 + length
        return None
    if service_port == 1433:
        # A TDS reply (type 4) and its tokens: LOGINACK (0xAD) names the TDS
        # version, ERROR (0xAA) its number.
        if len(payload) < 16 or payload[0] != 0x04:
            return None
        tokens = payload[8:2048]
        at = tokens.find(b'\xaa')
        while at != -1:
            if int.from_bytes(tokens[at + 3:at + 7], 'little') in _TDS_LOGIN_ERRORS:
                return 'failed'
            at = tokens.find(b'\xaa', at + 1)
        at = tokens.find(b'\xad')
        while at != -1:
            if tokens[at + 3:at + 4] in (b'\x00', b'\x01') and \
                    tokens[at + 4:at + 8] in _TDS_VERSIONS:
                return 'ok'
            at = tokens.find(b'\xad', at + 1)
        return None
    return None
# Alert cooldowns and holds, one per rule and address pair: an alert per
# made-up source left one each behind until the next pruning.
_ALERT_KEYS_MAX = 16384
# SYNs to one host on this network within ten seconds, from two sources or
# more, above which it is a flood. One source has its own bar (Rule 7); a
# flood from many, or from made-up addresses, stays under that bar for every
# one of them. A thousand is a hundred new connections a second for ten
# seconds: a home or office server's busiest clients come nowhere near it.
SYN_FLOOD_TARGET_PER_10S = 1000
# Sources of SYNs remembered per target: enough to show a flood comes from
# many, bounded whatever it comes from.
_SYN_SOURCES_KEPT = 64


class SlidingPortWindow:
    """
    Distinct destination ports seen from one source within a time window.

    The port-scan rule needs the distinct-port count on *every* packet. Rebuilding
    a set from the history each time is O(window) per packet — the profiler recorded
    ~1000 set operations per packet against a 500-entry history.

    Instead, keep the history in arrival order alongside a Counter of live ports.
    Each entry is appended once and evicted once, so maintaining the count is
    amortised O(1) and `unique_ports` is a plain len().
    """

    __slots__ = ('_events', '_port_counts', '_window', '_max_events')

    def __init__(self, window_sec, max_events=2000):
        self._events = deque()          # (timestamp, port, dst_ip, attempt), oldest first
        self._port_counts = Counter()   # port -> occurrences still inside the window
        self._window = window_sec
        self._max_events = max_events

    def add(self, timestamp, port, dst_ip, attempt=False):
        """`attempt`: the packet opens a TCP connection (a SYN without ACK)."""
        self._events.append((timestamp, port, dst_ip, attempt))
        self._port_counts[port] += 1
        self._evict(timestamp)

    def _evict(self, now):
        cutoff = now - self._window
        events = self._events
        # Time-based eviction, then a hard cap so a burst cannot grow this without
        # bound before the window advances.
        while events and (events[0][0] < cutoff or len(events) > self._max_events):
            port = events.popleft()[1]
            if self._port_counts[port] <= 1:
                del self._port_counts[port]
            else:
                self._port_counts[port] -= 1

    @property
    def unique_ports(self):
        return len(self._port_counts)

    def ports(self):
        """Sorted distinct ports. Only called when an alert actually fires."""
        return sorted(self._port_counts)

    def destinations(self):
        """Distinct destinations in the window. Only called when an alert fires."""
        return {event[2] for event in self._events if event[2]}

    def ports_per_destination(self):
        """
        destination -> the distinct ports it received. A scan probes many ports
        on its targets; peer-to-peer and voice apps reach many peers on one or
        two ports each, which adds up to many ports but few per peer.
        """
        return self.per_destination()[0]

    def per_destination(self):
        """
        (destination -> the distinct ports it received, destination -> those
        of them it was sent a connection attempt on). An attempt is the one
        packet that is never a reply, whatever port it comes from or goes to.
        """
        per_dst, attempted = {}, {}
        for _, port, dst, attempt in self._events:
            per_dst.setdefault(dst, set()).add(port)
            if attempt:
                attempted.setdefault(dst, set()).add(port)
        return per_dst, attempted

    @property
    def last_seen(self):
        return self._events[-1][0] if self._events else 0

    def __len__(self):
        return len(self._events)


class Alert:
    """Represents a security alert."""
    _id_gen = itertools.count(1)

    def __init__(self, rule_id, severity, title, description,
                 src_ip="", dst_ip="", src_port=0, dst_port=0,
                 protocol="", evidence=None, category="", timestamp=None):
        self.id = next(Alert._id_gen)
        self.timestamp = timestamp if timestamp else time.time()
        self.rule_id = rule_id
        self.severity = severity
        self.title = title
        self.description = description
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
        self.evidence = evidence or {}
        self.category = category
        self.acknowledged = False

    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp,
            'time_str': datetime.fromtimestamp(self.timestamp).strftime('%Y-%m-%d %H:%M:%S'),
            'rule_id': self.rule_id,
            'severity': self.severity,
            'title': self.title,
            'description': self.description,
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'protocol': self.protocol,
            'evidence': self.evidence,
            'category': self.category,
            'acknowledged': self.acknowledged,
        }

    def __repr__(self):
        return f"<Alert [{self.severity}] {self.title} from {self.src_ip}>"


# ODD-HOURS: what one device on this network sends between 2 and 5 in the
# morning, within an hour, before it is worth a LOW alert.
ODD_HOURS_BYTES = 50 * 1024 * 1024

# Rules about what one host sent. Their alerts name the sender as the source
# even on a sensor, where the others read from the end that started the
# connection (IDSEngine._oriented): a server's replies are its uploads.
_ABOUT_THE_SENDER = frozenset({'DATA-EXFIL', 'UPLOAD-SPIKE', 'ODD-HOURS'})


class IDSEngine:
    """
    Rule-based Intrusion Detection System.
    Detects: port scans, brute force, suspicious ports, protocol anomalies,
    data exfiltration, ARP spoofing, and more.
    """

    def __init__(self, config, alert_callback=None, threat_intel=None, net_env=None,
                 offline=False):
        self.config = config
        self.alert_callback = alert_callback
        self.threat_intel = threat_intel
        self.net_env = net_env
        # Offline = reading a capture file. Every time window then runs on packet
        # time (always true, live or not: see _now), and alerts carry the time of
        # the packet that raised them rather than the moment of analysis.
        self.offline = offline
        self.enabled = config.get('ids', 'enabled', default=True)
        self.baseline_whitelist = None  # Set by app after init

        # Alert dedup / cooldown
        self._alert_cooldowns = _RecentTable(_ALERT_KEYS_MAX)  # {rule_id+ip: last_alert_time}
        self.cooldown_sec = config.get('alerts', 'cooldown_sec', default=30)

        # Suppressions measured in hours rather than seconds, kept separate so the
        # short-cooldown pruner cannot discard them.
        self._long_suppressions = {}
        self._odd_hours_bytes = {}      # (source, hour slot) -> payload bytes, ODD-HOURS
        self._odd_hours_tailscale = {}  # the part of it that was UDP on port 41641
        self._tailscale_noted = False   # told threat_intel Tailscale is in use here

        # Whitelists/Blacklists
        # Every list through as_list: one typed as a single string was a set of
        # its characters here, ports in quotes never matched, and a null (the
        # list, or an entry) raised, so the engine did not start.
        def names(value, name):
            return as_list(value, name=name)

        def ports(value, name):
            return as_list(value, int, lo=0, hi=65535, name=name)

        self.whitelist_ips, _ = _address_entries(names(
            config.get('whitelists', 'ips', default=[]), 'whitelists.ips'),
            'whitelists.ips', networks=False)
        self.whitelist_ports = set(ports(
            config.get('whitelists', 'ports', default=[]), 'whitelists.ports'))
        # Addresses, and networks written as CIDR (see _blacklist_entry).
        self.blacklist_ips, self.blacklist_networks = _address_entries(names(
            config.get('blacklists', 'ips', default=[]), 'blacklists.ips'), 'blacklists.ips')
        self._blacklist_checked = {}    # address -> the network it is in, or None
        self.blacklist_ports = set(ports(
            config.get('blacklists', 'ports', default=[]), 'blacklists.ports'))
        # Domain and process lists existed in DEFAULT_CONFIG but were never consulted,
        # so entering one appeared to work and silently did nothing.
        self.whitelist_domains = {d.lower().lstrip('.') for d in names(
            config.get('whitelists', 'domains', default=[]), 'whitelists.domains')}
        self.whitelist_processes = {p.lower() for p in names(
            config.get('whitelists', 'processes', default=[]), 'whitelists.processes')}
        self.blacklist_domains = {d.lower().lstrip('.') for d in names(
            config.get('blacklists', 'domains', default=[]), 'blacklists.domains')}
        self.known_bad_ports = set(ports(
            config.get('ids', 'known_bad_ports', default=[]), 'ids.known_bad_ports'))
        self.blocked_ja3 = {f.lower() for f in names(
            config.get('ids', 'blocked_ja3', default=[]), 'ids.blocked_ja3')}
        self.blocked_ja4 = {f.lower() for f in names(
            config.get('ids', 'blocked_ja4', default=[]), 'ids.blocked_ja4')}

        # Thresholds
        # As numbers: a threshold typed as '15x' was compared as a string, which
        # raised on every SYN and silently skipped the rules after it.
        self.port_scan_threshold = as_int(config.get('ids', 'port_scan_threshold', default=15),
                                          15, lo=2, name='ids.port_scan_threshold')
        self.port_scan_window = as_float(config.get('ids', 'port_scan_window_sec', default=60),
                                         60, lo=1, name='ids.port_scan_window_sec')
        self.brute_force_threshold = as_int(
            config.get('ids', 'brute_force_threshold', default=10), 10, lo=2,
            name='ids.brute_force_threshold')
        self.brute_force_window = as_float(
            config.get('ids', 'brute_force_window_sec', default=30), 30, lo=1,
            name='ids.brute_force_window_sec')
        self.large_upload_mb = as_float(config.get('ids', 'large_upload_mb', default=100),
                                        100, lo=1, name='ids.large_upload_mb')
        # What each program has uploaded where, by day (src/upload_history.py).
        # In memory until the app gives it a file.
        self.uploads = UploadHistory(self.large_upload_mb)

        # State tracking
        # Each table below keyed by addresses off the wire is a _RecentTable,
        # so a flood from made-up addresses cannot grow it without end.
        self._port_access = _RecentTable(  # {src_ip: SlidingPortWindow}
            _TRACKED_MAX, lambda: SlidingPortWindow(self.port_scan_window))
        # Rule 7: SYN times per (source, target), and per target
        # [window start, SYNs in it, some of their sources].
        self._syn_times = _RecentTable(_TRACKED_MAX, lambda: deque(maxlen=600))
        self._syn_targets = _RecentTable(_TRACKED_MAX, lambda: [0.0, 0, set()])
        # Rule 6. Connections to login services, from their SYN until they
        # close: (client, its port, server, service port) -> [opened, accepted,
        # client's bytes, server's bytes, the service's verdict]. When each
        # client's short ones to a service ended, and whether the service said
        # they failed. And when each client last held a session with one.
        self._login_opens = OrderedDict()
        self._short_logins = _RecentTable(_LOGIN_TABLE_MAX, lambda: deque(maxlen=500))
        self._login_sessions = _RecentTable(_LOGIN_TABLE_MAX)
        self._arp_table = {}  # {ip: mac}
        self._dns_queries_by_ip = _RecentTable(_TRACKED_MAX, lambda: deque(maxlen=200))
        self._icmp_flood_tracker = _RecentTable(  # (src, dst)
            _TRACKED_MAX, lambda: deque(maxlen=200))
        # (src, dst) -> [window start, ICMP errors in it]
        self._icmp_error_counts = _RecentTable(_TRACKED_MAX)
        self._ping_targets = _RecentTable(_TRACKED_MAX, dict)  # src -> {address: last time}

        # DNS resolution tracking: maps IPs to domains and vice versa
        # When we see DNS query "docs.google.com" followed by a connection to 142.x.x.x,
        # we know that IP was resolved from docs.google.com
        self._dns_to_ip = {}        # {domain: (ip, timestamp)} - from DNS responses
        self._ip_to_domains = defaultdict(set)  # {ip: {domain1, domain2}} - reverse mapping
        self._latest_dns_by_ip = {}  # {src_ip: (domain, timestamp)} - O(1) lookup for inference
        self._ip_to_domains_max = 20  # Max domains to track per IP
        # The names above, less those only claimed: names a DNS answer to a query
        # seen from this side gave the address. Only these (and TLS names inside
        # the owning provider's ranges) may lower an alert (_vouched_domains_for_ip).
        self._ip_vouched = defaultdict(set)
        # Queries waiting for their answer: (client, client port, server, name) -> time.
        self._dns_pending = {}

        # Distinct JA4 fingerprints observed, for the dashboard and for spotting a
        # client stack that has never been seen on this network before.
        self._ja4_seen = {}

        # Network sensor mode (src/sensor.py): a whole network from a mirror port.
        # None in host mode, and every rule then runs as it always has.
        self.sensor = SensorContext(config) if sensor_mode(config) == 'network' else None
        # Listed addresses probing published services, per address and day.
        self._inbound_probes = OrderedDict()
        if self.sensor is not None:
            logger.info("Network sensor mode: %s", self.sensor.get_stats())

        # DNS response analysis: NXDOMAIN bursts (DGA) and fast-flux hosting.
        # Queries alone cannot see either — both live in the answer section.
        self.dns_monitor = DnsResponseMonitor(config, owner_of=self._address_owner)

        # DNS tunnelling: long encoded names, many names under one domain, and
        # TXT-heavy query rates, per host and registered domain. A sensor sees
        # every device's lookups, so one long name is not enough there.
        self.dns_tunnel = DnsTunnelMonitor(
            config, exempt=self._dns_trusted,
            min_names=self.sensor.tunnel_min_names if self.sensor else 1)

        # Attacks on the LAN itself, and new devices. See src/lan_threats.py.
        self.lan = LanThreatMonitor(config, net_env=net_env, offline=offline,
                                    sensor=self.sensor)

        # Published cloud/CDN ranges, to keep attacker feeds from condemning
        # shared infrastructure this machine connects to.
        self.cloud_ranges = get_cloud_ranges()
        self.cloud_exempted = 0

        # Country and ASN in alert evidence, from local DB-IP files. Off unless
        # geoip.enabled; the module is only imported when it is on.
        self.geoip = None
        if config.get('geoip', 'enabled', default=False):
            try:
                from src.geoip import get_geoip
                self.geoip = get_geoip(config)
            except Exception as e:
                logger.warning("GeoIP unavailable: %s", e)

        # Hold-downs set by the modules' findings: {key: until}. Separate from
        # the cooldowns, which are pruned at 5x cooldown_sec.
        self._holds = _RecentTable(_ALERT_KEYS_MAX)

        # The latest packet time seen. Pruning and windows run on this clock, so a
        # capture file replays at its own pace rather than in a two-second burst.
        self._clock = 0.0

        # Statistics
        self.alerts_generated = 0
        self.total_packets_inspected = 0
        self.threat_intel_hits = 0
        self.certificates_checked = 0

        # Threat intel lookup cache: avoid checking the same IP/domain repeatedly
        # {ip_or_domain: (result_or_None, timestamp)}
        self._ti_cache = {}
        self._ti_cache_ttl = 300  # Cache results for 5 minutes
        self._ti_cache_max = 10000

        # Periodic state cleanup. 0 until the first run: seeding it from the wall
        # clock meant a capture replayed with older packet times never pruned.
        self._last_cleanup = 0
        self._cleanup_interval = 60  # Prune stale state every 60 seconds
        self._packets_since_cleanup = 0

        logger.info("IDS Engine initialized. Rules active. Threat intel: %s",
                     "enabled" if threat_intel else "disabled")

    def _now(self, pkt_info):
        """
        The time to judge a packet by: its own timestamp. Live, that is the moment
        it was captured; in a capture file, when it was sent. Every window and
        cooldown runs on this, so replaying a ten-minute capture in two seconds
        does not look like a ten-minute flood in two seconds.
        """
        ts = getattr(pkt_info, 'timestamp', 0) or 0
        if ts <= 0:
            ts = time.time()
        if ts > self._clock:
            self._clock = ts
        return ts

    def _periodic_cleanup(self, force=False, now=None):
        """Prune stale entries from all state-tracking dicts to prevent memory leaks."""
        # Only check time every 1000 packets to avoid time.time() overhead
        if not force:
            self._packets_since_cleanup += 1
            if self._packets_since_cleanup < 1000:
                return
            self._packets_since_cleanup = 0

        now = now or self._clock or time.time()
        if self._last_cleanup and 0 <= now - self._last_cleanup < self._cleanup_interval:
            return
        self._last_cleanup = now

        for k in [k for k, until in self._holds.items() if until < now]:
            del self._holds[k]

        # Prune alert cooldowns older than 5x the cooldown window
        max_cooldown_age = self.cooldown_sec * 5
        stale_keys = [k for k, t in self._alert_cooldowns.items()
                      if now - t > max_cooldown_age]
        for k in stale_keys:
            del self._alert_cooldowns[k]

        # Upload counters: yesterday's into the history, days past 30 dropped.
        self.uploads.flush(now)
        if not self.offline:
            self.uploads.save()

        # Prune dns_to_ip cache — remove entries older than 10 minutes
        stale_dns = [d for d, (ip, ts) in self._dns_to_ip.items()
                     if now - ts > 600]
        for d in stale_dns:
            del self._dns_to_ip[d]

        # Prune _latest_dns_by_ip — remove entries older than 60 seconds
        stale_latest = [ip for ip, (_, ts) in self._latest_dns_by_ip.items()
                        if now - ts > 60]
        for ip in stale_latest:
            del self._latest_dns_by_ip[ip]

        # Cap ip_to_domains — remove IPs with oldest inferred associations
        max_ip_entries = 5000
        if len(self._ip_to_domains) > max_ip_entries:
            # Keep only the most recently active IPs (heuristic: smaller sets first)
            sorted_ips = sorted(self._ip_to_domains.keys(),
                                key=lambda ip: len(self._ip_to_domains[ip]))
            for ip in sorted_ips[:len(sorted_ips) // 4]:
                del self._ip_to_domains[ip]
                self._ip_vouched.pop(ip, None)
        for ip in [ip for ip in self._ip_vouched if ip not in self._ip_to_domains]:
            del self._ip_vouched[ip]
        for key in [k for k, ts in self._dns_pending.items() if now - ts > _DNS_PENDING_SEC]:
            del self._dns_pending[key]

        # Prune port_access / SYN / dns_queries / icmp trackers
        # — remove IPs not seen in 5 minutes
        stale_sources = [ip for ip, w in self._port_access.items()
                         if len(w) and now - w.last_seen > 300]
        for ip in stale_sources:
            del self._port_access[ip]
        for target in [t for t, (start, _, _) in self._syn_targets.items()
                       if now - start > 300]:
            del self._syn_targets[target]

        for tracker in (self._syn_times, self._dns_queries_by_ip,
                        self._icmp_flood_tracker):
            stale = [k for k, dq in tracker.items()
                     if dq and (now - (dq[-1][0] if isinstance(dq[-1], tuple) else dq[-1])) > 300]
            for k in stale:
                del tracker[k]

        for src in [s for s, hosts in self._ping_targets.items()
                    if not hosts or now - max(hosts.values()) > 300]:
            del self._ping_targets[src]
        for pair in [p for p, (start, _) in self._icmp_error_counts.items()
                     if now - start > 300]:
            del self._icmp_error_counts[pair]

        # Prune long-lived suppressions once their window has fully elapsed
        stale_long = [k for k, t in self._long_suppressions.items() if now - t > 7200]
        for k in stale_long:
            del self._long_suppressions[k]
        slot = int(now // 3600)
        self._odd_hours_bytes = {k: v for k, v in self._odd_hours_bytes.items()
                                 if slot - k[1] <= 1}
        self._odd_hours_tailscale = {k: v for k, v in self._odd_hours_tailscale.items()
                                     if k in self._odd_hours_bytes}

        # Cap the ARP table. Bounded by LAN size in normal use, but an ARP flood
        # from a hostile host would otherwise grow it without limit.
        if len(self._arp_table) > 4096:
            for k in list(self._arp_table)[:len(self._arp_table) // 2]:
                del self._arp_table[k]

    def inspect_packet(self, pkt_info):
        """
        Run all detection rules against a single packet.
        Returns list of Alert objects generated.
        """
        if not self.enabled:
            return []

        self.total_packets_inspected += 1
        now = self._now(pkt_info)
        self._periodic_cleanup(now=now)
        alerts = []
        is_dns_query = bool(pkt_info.dns_query) and pkt_info.dns_rcode < 0

        # ─── TLS SNI: the destination name for encrypted traffic ──────
        # The ClientHello is plaintext even under TLS 1.3, so this is a direct
        # IP -> name mapping that does not depend on observing the DNS lookup.
        # It is also the only one that survives DNS-over-HTTPS.
        if pkt_info.tls_ja4:
            entry = self._ja4_seen.get(pkt_info.tls_ja4)
            if entry is None:
                if len(self._ja4_seen) < 5000:
                    self._ja4_seen[pkt_info.tls_ja4] = [now, 1]
            else:
                entry[0] = now
                entry[1] += 1

        # The TLS server name is what the client says it is connecting to: shown
        # with the address, but on its own never a reason to trust it. Never
        # filed under this PC's own address, which no server name belongs to: one
        # that got there made this PC "outlook.office365.com" in a gateway alert.
        if pkt_info.tls_sni and pkt_info.dst_ip and \
                pkt_info.dst_ip not in (getattr(self.net_env, 'local_ips', None) or ()):
            known = self._ip_to_domains.get(pkt_info.dst_ip)
            if known is None or len(known) < self._ip_to_domains_max:
                self._ip_to_domains[pkt_info.dst_ip].add(pkt_info.tls_sni)

        # ─── DNS Resolution Tracking (always runs, lightweight) ────────
        # An address is tied to a name only when the answer said so, or the
        # handshake named it (above). The old guess — whatever the host connects
        # to within 30 seconds of a lookup came from that lookup — tied random
        # addresses to whatever was last looked up, which is how an unrelated
        # address became "github.com" in a threat-intel alert.
        if pkt_info.dns_query:
            if is_dns_query:
                # O(1) index: remember most recent DNS query per source IP
                self._latest_dns_by_ip[pkt_info.src_ip] = (pkt_info.dns_query, now)
                self._note_dns_query(pkt_info, now)
            if pkt_info.dns_rcode in (-1, 0):
                addresses = [a for a in (pkt_info.dns_answers or ()) if _is_address(a)]
                if not addresses and pkt_info.dns_response and _is_address(pkt_info.dns_response):
                    addresses = [pkt_info.dns_response]
                if addresses:
                    self._dns_to_ip[pkt_info.dns_query] = (addresses[0], now)
                # Any host can send an answer nobody asked for, mDNS answers go to
                # everyone, and the first names bound stay: only an answer to a
                # query seen going out vouches for the addresses in it.
                answered = bool(addresses) and pkt_info.dns_rcode == 0 and \
                    self._answers_a_query(pkt_info)
                for resp_ip in addresses[:16]:
                    if len(self._ip_to_domains.get(resp_ip, ())) < self._ip_to_domains_max:
                        self._ip_to_domains[resp_ip].add(pkt_info.dns_query)
                    if answered and \
                            len(self._ip_vouched.get(resp_ip, ())) < self._ip_to_domains_max:
                        self._ip_vouched[resp_ip].add(pkt_info.dns_query)

        if not self._tailscale_noted and self.threat_intel is not None:
            self._note_tailscale(pkt_info)

        # Manual whitelist = skip everything entirely
        if pkt_info.src_ip in self.whitelist_ips or pkt_info.dst_ip in self.whitelist_ips:
            return []
        if self.whitelist_processes and pkt_info.process_name and \
                pkt_info.process_name.lower() in self.whitelist_processes:
            return []
        if self.whitelist_domains and self._matches_domain_list(
                pkt_info, self.whitelist_domains):
            return []

        # Explicitly blacklisted domain
        blacklist_target = pkt_info.dns_query or pkt_info.tls_sni
        if self.blacklist_domains and blacklist_target and \
                _domain_matches(blacklist_target, self.blacklist_domains):
            alerts.append(self._create_alert(
                "BL-DOMAIN", Severity.HIGH,
                "Blacklisted Domain",
                f"Connection to blacklisted domain: {blacklist_target}",
                pkt_info,
                evidence={
                    'queried_domain': blacklist_target,
                    'requesting_ip': pkt_info.src_ip,
                    'process': pkt_info.process_name or 'Unknown',
                    'recommendation': 'This domain is on your configured blacklist. '
                        'Identify the process that requested it.',
                },
                category="Blacklist"
            ))

        # Skip HEURISTIC rules only for traffic that is noise by nature (multicast,
        # broadcast, link-local discovery) and for devices the user listed. This
        # machine's own traffic, its gateway and its DNS servers are inspected.
        skip_heuristics = False
        if self.net_env:
            skip_heuristics = self.net_env.should_skip_ids(
                pkt_info.src_ip, pkt_info.dst_ip,
                pkt_info.dst_port, pkt_info.protocol
            )

        # === Rule 1: Threat Intel - IP Reputation (cloud-aware) ===
        # One alert per connection: both directions of a connection to a listed
        # address used to raise their own alert, since the cooldown key had the
        # addresses in packet order. The key now names the listed address and its
        # peer, whichever way the packet goes.
        if self.threat_intel:
            ends = ((pkt_info.src_ip, pkt_info.src_port, pkt_info.dst_ip, pkt_info.dst_port),
                    (pkt_info.dst_ip, pkt_info.dst_port, pkt_info.src_ip, pkt_info.src_port))
            # Network sensor mode: who started the connection, from its handshake
            # (or first packet), not from which port is lower.
            started_by = self._started_by(pkt_info)
            for ip_field, ip_port, peer_ip, peer_port in ends:
                result = self._cached_ti_check('ip', ip_field)
                # A C2 listed with its port (ThreatFox's ip:port) is that service:
                # the same address on another port is a hosting provider's next
                # tenant, or the provider itself.
                if result and result.get('ports') and ip_port not in result['ports']:
                    result = None
                if result:
                    # Which end is the server: the lower port, when there are ports.
                    if started_by:
                        listed_is_server = ip_field != started_by
                    elif ip_port and peer_port:
                        listed_is_server = ip_port < peer_port or (
                            ip_port == peer_port and ip_field == pkt_info.dst_ip)
                    else:
                        listed_is_server = ip_field == pkt_info.dst_ip
                    direction = 'outbound' if listed_is_server else 'inbound'

                    # A listed address reaching a published service from the
                    # internet, without getting a session going: what every
                    # service on the internet gets all day. Noted, once an hour.
                    if (started_by == ip_field and self._is_local_ip(peer_ip)
                            and not self._is_local_ip(ip_field)
                            and not self._sensor_session(pkt_info)
                            and self._published_service(peer_ip, peer_port)):
                        self.threat_intel_hits += 1
                        alerts.append(self._inbound_probe_alert(
                            pkt_info, ip_field, peer_ip, peer_port, result, now))
                        continue

                    # A feed of attacking hosts says where scans came from. When
                    # this machine is the one connecting, to an address a cloud
                    # or CDN publishes as its own, the address is shared or
                    # recycled and the listing is about someone else.
                    if result.get('attacker_feed') and listed_is_server:
                        provider = (self.cloud_ranges.provider(ip_field)
                                    or self.edge_network(ip_field))
                        if provider:
                            self.cloud_exempted += 1
                            continue

                    self.threat_intel_hits += 1

                    # Get all domains associated with this IP
                    associated_domains = self._get_domains_for_ip(ip_field)

                    # Cloud-aware severity: check if this IP is serving known
                    # legitimate cloud services. Only vouched names count as cloud:
                    # one TLS handshake naming docs.google.com made a C2 address
                    # "Shared Cloud IP... probably a false positive" at LOW.
                    # And only names the provider itself holds: anyone has a
                    # name under amazonaws.com or cloudfront.net, the C2's
                    # operator included (net_detect.TENANT_NAMED_DOMAINS).
                    vouched = self._vouched_domains_for_ip(ip_field)
                    is_cloud_service = False
                    cloud_domains = []
                    non_cloud_domains = []
                    if self.net_env and associated_domains:
                        for d in associated_domains:
                            if d in vouched and self.net_env.is_known_cloud_domain(d) \
                                    and not tenant_named_suffix(d):
                                is_cloud_service = True
                                cloud_domains.append(d)
                            else:
                                non_cloud_domains.append(d)

                    # Determine severity based on cloud context
                    if is_cloud_service and not non_cloud_domains:
                        # All associated domains are known cloud services
                        # This is almost certainly shared infrastructure (e.g., GCP IP
                        # serving docs.google.com but also flagged for hosting something bad)
                        sev = Severity.LOW
                        title = f"Shared Cloud IP in Threat Feed ({result['category']})"
                        desc = (f"IP {ip_field} appears in threat feed but is associated with "
                                f"known cloud service: {', '.join(cloud_domains[:3])}. "
                                f"Likely shared infrastructure — probably a false positive.")
                        recommendation = (
                            'This IP is in a threat feed, but your traffic is going to a '
                            'recognized cloud service (e.g., Google, Microsoft, AWS). '
                            'Shared cloud IPs often get flagged because other customers '
                            'on the same infrastructure run malicious services. '
                            'If the domain shown is one you recognize and use, this is '
                            'almost certainly safe. If you see an unfamiliar domain here, '
                            'investigate further.'
                        )
                    elif is_cloud_service and non_cloud_domains:
                        # Mix of cloud and unknown domains — moderate concern
                        sev = Severity.MEDIUM
                        title = f"Suspicious Cloud IP ({result['category']})"
                        desc = (f"IP {ip_field} hosts both known services ({', '.join(cloud_domains[:2])}) "
                                f"and unknown domains ({', '.join(non_cloud_domains[:2])})")
                        recommendation = (
                            'This cloud IP serves both legitimate and unrecognized domains. '
                            'Check which domain YOUR connection is going to. If it\'s a '
                            'known service you use, it\'s likely fine. If it\'s an '
                            'unfamiliar domain on cloud infrastructure, it could be '
                            'malicious content hosted on a legitimate cloud platform.'
                        )
                    else:
                        # No cloud association — standard threat intel alert
                        sev = Severity.CRITICAL if result['category'] in ('Botnet C2', 'Malicious SSL') \
                            else Severity.HIGH
                        title = f"Known Malicious IP ({result['category']})"
                        desc = (f"{'Connection from' if direction == 'inbound' else 'Connection to'} "
                                f"known malicious IP {ip_field}")
                        if associated_domains:
                            desc += f" (domain: {', '.join(list(associated_domains)[:3])})"
                        recommendation = (
                            'This IP was found in a threat intelligence feed with NO '
                            'association to known cloud services. This is a strong indicator '
                            'of malicious activity. Investigate which process made this '
                            'connection and consider blocking this IP in your firewall.'
                        )

                    # Network sensor mode: shown the way the connection went (a
                    # reply is not the server reaching out), and an inbound
                    # session once an hour per service rather than every 30 s.
                    shown = self._oriented(pkt_info)
                    cooldown_key, hold, sensor_evidence = \
                        f"THREAT-INTEL-IP:{ip_field}:{peer_ip}", None, {}
                    if started_by:
                        session = self._sensor_session(pkt_info)
                        sensor_evidence = {'started_by': started_by,
                                           'session_established': session}
                        if direction == 'inbound' and self._is_local_ip(peer_ip):
                            published = self._published_service(peer_ip, peer_port)
                            if self.sensor.published.configured:
                                sensor_evidence['published_service'] = published
                            if session:
                                desc += (f": a session with {peer_ip}:{peer_port}, "
                                         f"data both ways")
                            elif not published:
                                desc += (f": {peer_ip}:{peer_port} is not in "
                                         f"sensor.published_services")
                            cooldown_key += f":{peer_port}"
                            hold = 3600

                    alerts.append(self._create_alert(
                        "THREAT-INTEL-IP", sev, title, desc, shown,
                        evidence={
                            'matched_ip': ip_field,
                            'direction': direction,
                            'threat_feed': result['feed'],
                            'threat_category': result['category'],
                            'feed_description': result['description'],
                            'associated_domains': list(associated_domains)[:10] if associated_domains else ['No domain resolved — direct IP connection'],
                            'cloud_domains': cloud_domains[:5] if cloud_domains else [],
                            'unknown_domains': non_cloud_domains[:5] if non_cloud_domains else [],
                            'is_shared_cloud_ip': is_cloud_service,
                            'connection': f"{shown.src_ip}:{shown.src_port} → {shown.dst_ip}:{shown.dst_port} ({shown.protocol})",
                            'dst_port': shown.dst_port,
                            'protocol': pkt_info.protocol,
                            'process': pkt_info.process_name or 'Unknown',
                            'recommendation': recommendation,
                            **({'matched_network': result['matched_network']}
                               if result.get('matched_network') else {}),
                            **sensor_evidence,
                        },
                        category="Threat Intelligence",
                        cooldown_key=cooldown_key, hold_sec=hold,
                    ))

        # === Rule 1b: Threat Intel - exact malware URL ===
        # URLhaus lists download links. Only plaintext HTTP shows the path; that
        # is also where most malware loaders still fetch their payloads.
        if self.threat_intel and getattr(pkt_info, 'http_path', ''):
            url = _request_url(pkt_info)
            result = self._cached_ti_check('url', url)
            if result:
                self.threat_intel_hits += 1
                alerts.append(self._create_alert(
                    "THREAT-INTEL-URL", Severity.CRITICAL,
                    f"Malware Download URL ({result.get('category', 'URLhaus')})",
                    f"HTTP request for a URL listed as distributing malware: {url[:200]}",
                    pkt_info,
                    evidence={
                        'url': url[:500],
                        'http_method': pkt_info.http_method,
                        'host': pkt_info.http_host,
                        'threat_feed': result.get('feed', ''),
                        'threat_category': result.get('category', ''),
                        'feed_description': result.get('description', ''),
                        'requesting_ip': pkt_info.src_ip,
                        'process': pkt_info.process_name or 'Unknown',
                        'description': ('This exact URL is in URLhaus, a list of links '
                                        'currently serving malware. Unlike a domain match, '
                                        'an exact URL match is specific even on shared '
                                        'hosting.'),
                        'recommendation': ('Find what made this request and whether the '
                                           'file was downloaded or run. Scan the machine.'),
                    },
                    category="Threat Intelligence",
                    cooldown_key=f"THREAT-INTEL-URL:{pkt_info.src_ip}:{url}",
                ))

        # === Rule 2: Threat Intel - Domain Reputation ===
        # observed_domain is the DNS query when we saw one, otherwise the TLS SNI.
        # Before SNI was parsed, this rule could not fire at all on HTTPS traffic.
        # Only the query, not the response carrying the same name back: each raised
        # its own alert, from the resolver's side and the client's.
        observed_domain = (pkt_info.dns_query if is_dns_query else '') or pkt_info.tls_sni
        if self.threat_intel and observed_domain:
            # FIRST: Check if this is a first-party cloud domain (docs.google.com,
            # outlook.office365.com, etc.). These appear in feeds like URLhaus
            # because users share malware THROUGH the service, but the domain
            # itself is legitimate. Skip entirely. Not a name its tenant chose
            # (a bucket under s3.amazonaws.com, a CloudFront endpoint): that one
            # is the tenant's, and a listing of it is about the tenant.
            is_first_party_cloud = False
            is_cloud_hosting = False
            if self.net_env:
                if tenant_named_suffix(observed_domain):
                    is_cloud_hosting = bool(
                        self.net_env.is_known_cloud_domain(observed_domain)
                        or self.net_env.is_cloud_hosting_domain(observed_domain))
                elif self.net_env.is_known_cloud_domain(observed_domain):
                    is_first_party_cloud = True
                elif self.net_env.is_cloud_hosting_domain(observed_domain):
                    is_cloud_hosting = True

            if not is_first_party_cloud:
                result = self._cached_ti_check('domain', observed_domain)
                if result and result.get('confidence') in ('HIGH', 'MEDIUM'):
                    self.threat_intel_hits += 1

                    if is_cloud_hosting:
                        # Cloud hosting domain (appspot.com, herokuapp.com, etc.)
                        # Anyone can deploy here — flag but note context
                        sev = Severity.HIGH
                        desc_extra = ('This domain is on a cloud hosting platform where '
                                      'anyone can deploy sites. Both legitimate and malicious '
                                      'content exists on these platforms.')
                    else:
                        # Not cloud at all — standard threat
                        sev = Severity.CRITICAL if result['confidence'] == 'HIGH' else Severity.HIGH
                        desc_extra = 'The domain itself is the concern, not the IP.'

                    alerts.append(self._create_alert(
                        "THREAT-INTEL-DOMAIN", sev,
                        f"Malicious Domain ({result['category']})",
                        (f"DNS lookup for known malicious domain: {observed_domain}"
                         if pkt_info.dns_query else
                         f"TLS connection to known malicious domain: {observed_domain}"),
                        pkt_info,
                        evidence={
                            'queried_domain': observed_domain,
                            'observed_via': 'DNS query' if pkt_info.dns_query else 'TLS SNI',
                            'threat_feed': result['feed'],
                            'threat_category': result['category'],
                            'feed_description': result['description'],
                            'confidence': result['confidence'],
                            'match_type': result.get('match_type', 'exact'),
                            'matched_domain': result.get('matched_domain', observed_domain),
                            'hosted_on_cloud': is_cloud_hosting,
                            'connection': f"{pkt_info.src_ip}:{pkt_info.src_port} → "
                                          f"{pkt_info.dst_ip}:{pkt_info.dst_port}",
                            'requesting_ip': pkt_info.src_ip,
                            'process': pkt_info.process_name or 'Unknown',
                            'description': (
                                f'This domain appeared in a malware/threat database. '
                                f'{desc_extra}'
                            ),
                            'recommendation': (
                                'Identify which application made this DNS request. '
                                'If you don\'t recognize this domain, it may indicate '
                                'malware, a phishing attempt, or unwanted software. '
                                'Check your browser history and running processes.'
                            ),
                        },
                        category="Threat Intelligence"
                    ))

            # === Rule 2a: Newly registered domain ===
            # Weak alone (new domains are mostly harmless), but phishing and fresh
            # C2 almost always use one, so it is worth a LOW line once a day.
            if not is_first_party_cloud and not self._dns_trusted(observed_domain):
                fresh = self._cached_ti_check('nrd', observed_domain)
                if fresh:
                    alerts.append(self._create_alert(
                        "NEWLY-REGISTERED-DOMAIN", Severity.LOW,
                        "Newly Registered Domain",
                        f"{observed_domain} belongs to {fresh['registered_domain']}, "
                        f"registered in the last few days",
                        pkt_info,
                        evidence={
                            'queried_domain': observed_domain,
                            'registered_domain': fresh['registered_domain'],
                            'observed_via': 'DNS query' if is_dns_query else 'TLS SNI',
                            'lists_checked': fresh.get('lists_checked', ''),
                            'source': 'WhoisDS daily newly registered domains',
                            'requesting_ip': pkt_info.src_ip,
                            'process': pkt_info.process_name or 'Unknown',
                            'description': fresh['description'] + (
                                ' Phishing sites and new command-and-control servers '
                                'usually use domains days old; most new domains are '
                                'harmless.'),
                            'recommendation': ('If nothing you use explains it, check what '
                                               'made this lookup.'),
                        },
                        category="Suspicious DNS",
                        cooldown_key=f"NRD:{fresh['registered_domain']}",
                        hold_sec=86400,
                    ))

        # === LAN attacks and inventory (before the skip below) ===
        # ARP, DHCP, router advertisements and the name protocols are broadcast
        # and multicast by design, which is exactly what the skip below drops.
        try:
            for finding in self.lan.observe(pkt_info, now, outbound=self._is_outbound(pkt_info)):
                alerts.append(self._alert_from_finding(finding, pkt_info))
        except Exception as e:
            logger.debug("LAN monitor error: %s", e)

        # Traffic that is noise by nature (multicast, broadcast, link-local) and
        # user-listed known devices: emit what was found above, skip the
        # heuristic rules below.
        if skip_heuristics:
            return self._emit(alerts)

        # === Rule 2b: Known-bad TLS client fingerprint ===
        # JA3/JA4 identify the client *stack*, not the site, so this matches malware
        # using a distinctive TLS library even when everything it sends is encrypted
        # and the destination is one nobody has reported yet.
        if self.blocked_ja3 or self.blocked_ja4:
            matched = None
            if pkt_info.tls_ja3 and pkt_info.tls_ja3.lower() in self.blocked_ja3:
                matched = ('JA3', pkt_info.tls_ja3)
            elif pkt_info.tls_ja4 and pkt_info.tls_ja4.lower() in self.blocked_ja4:
                matched = ('JA4', pkt_info.tls_ja4)
            if matched:
                kind, value = matched
                alerts.append(self._create_alert(
                    "TLS-FINGERPRINT", Severity.HIGH,
                    f"Known Malicious TLS Client ({kind})",
                    f"TLS client fingerprint {value} is on the blocklist",
                    pkt_info,
                    evidence={
                        'fingerprint_type': kind,
                        'fingerprint': value,
                        'server_name': pkt_info.tls_sni or 'none (direct IP)',
                        'tls_version': pkt_info.tls_version,
                        'process': pkt_info.process_name or 'Unknown',
                        'description': (
                            'This fingerprint is a hash of the TLS options the client '
                            'offered. It identifies the software making the connection, '
                            'not the site it is visiting, so it still works when the '
                            'traffic itself is encrypted.'),
                        'recommendation': (
                            'Identify the process making this connection. A fingerprint '
                            'that matches no browser or tool you installed is a strong '
                            'indicator of malware using its own TLS stack.'),
                    },
                    category="Threat Intelligence"
                ))

        # JA3 against the downloaded list (abuse.ch SSLBL). MEDIUM, not HIGH: the
        # list stopped growing in 2021, was never tested against good traffic, and
        # JA3 itself collides between unrelated clients.
        if pkt_info.tls_ja3 and self.threat_intel and \
                pkt_info.tls_ja3.lower() not in self.blocked_ja3:
            listed = self._cached_ti_check('ja3', pkt_info.tls_ja3)
            sni = pkt_info.tls_sni
            # A collision with a provider's own service is let go. Not any cloud
            # name: the client writes the server name, and anyone has one under
            # cloudfront.net or blob.core.windows.net.
            if listed and not (sni and self.net_env
                               and self.net_env.is_first_party_cloud_domain(sni)):
                alerts.append(self._create_alert(
                    "TLS-FINGERPRINT-FEED", Severity.MEDIUM,
                    f"TLS Client Matches Malware Fingerprint ({listed.get('malware') or 'JA3'})",
                    f"JA3 {pkt_info.tls_ja3} is listed by abuse.ch as "
                    f"{listed.get('malware') or 'a malware client'}",
                    pkt_info,
                    evidence={
                        'fingerprint_type': 'JA3',
                        'fingerprint': pkt_info.tls_ja3,
                        'listed_as': listed.get('malware', ''),
                        'list_last_seen': listed.get('last_seen', ''),
                        'threat_feed': listed.get('feed', ''),
                        'server_name': sni or 'none (direct IP)',
                        'tls_ja4': pkt_info.tls_ja4,
                        'process': pkt_info.process_name or 'Unknown',
                        'description': (
                            'The TLS options this client offered hash to a fingerprint '
                            'abuse.ch recorded for malware. JA3 is a weak identifier on '
                            'its own (unrelated software can share one), and the list '
                            'has not been updated since 2021.'),
                        'recommendation': (
                            'Check the process behind this connection. If it is a '
                            'browser or a tool you know, this is a collision.'),
                    },
                    category="Threat Intelligence",
                    cooldown_key=f"TLS-FINGERPRINT-FEED:{pkt_info.src_ip}:{pkt_info.tls_ja3}",
                    hold_sec=3600,
                ))

        # === Rule 2d: Server certificate (TLS 1.2 and earlier) ===
        # Guarded like the LAN monitor above: the certificate is the server's
        # to write, and an error reading one must cost this rule only, not the
        # rules below and the alerts already built for the packet.
        if getattr(pkt_info, '_tls_certs', ()):
            try:
                alerts.extend(self._check_certificate(pkt_info, now))
            except Exception as e:
                logger.debug("Certificate check error: %s", e)

        # === Rule 2c: DNS response analysis (DGA bursts, fast-flux) ===
        # A sensor learns which hosts resolve names for others; their failed
        # lookups are their clients', not their own DGA.
        if pkt_info.dns_rcode >= 0 and pkt_info.dns_query:
            requester = pkt_info.dst_ip or pkt_info.src_ip
            forwarded = False
            if self.sensor is not None:
                if pkt_info.src_port == 53 and self._answers_a_query(pkt_info):
                    self.sensor.note_dns_answer(pkt_info.src_ip, requester)
                forwarded = pkt_info.dns_rcode != 0 and self.sensor.is_dns_forwarder(requester)
            for finding in () if forwarded else self.dns_monitor.observe_response(
                    requester,
                    pkt_info.dns_query,
                    pkt_info.dns_rcode,
                    pkt_info.dns_answers,
                    pkt_info.dns_ttl,
                    pkt_info.timestamp):
                alerts.append(self._alert_from_dns_finding(finding, pkt_info))

        # === Rule 3: Blacklisted IP ===
        listed = self._blacklist_entry(pkt_info.src_ip)
        if listed:
            alerts.append(self._create_alert(
                "BL-IP-SRC", Severity.HIGH,
                "Blacklisted Source IP",
                f"Traffic from blacklisted IP: {pkt_info.src_ip}"
                + (f" (in {listed})" if listed != pkt_info.src_ip else ""),
                pkt_info,
                evidence={
                    'blacklisted_ip': pkt_info.src_ip,
                    'blacklist_entry': listed,
                    'direction': 'inbound',
                    'destination': f"{pkt_info.dst_ip}:{pkt_info.dst_port}",
                    'protocol': pkt_info.protocol,
                    'process': pkt_info.process_name or 'Unknown',
                },
                category="Blacklist"
            ))
        listed = self._blacklist_entry(pkt_info.dst_ip)
        if listed:
            alerts.append(self._create_alert(
                "BL-IP-DST", Severity.HIGH,
                "Blacklisted Destination IP",
                f"Traffic to blacklisted IP: {pkt_info.dst_ip}"
                + (f" (in {listed})" if listed != pkt_info.dst_ip else ""),
                pkt_info,
                evidence={
                    'blacklisted_ip': pkt_info.dst_ip,
                    'blacklist_entry': listed,
                    'direction': 'outbound',
                    'source': f"{pkt_info.src_ip}:{pkt_info.src_port}",
                    'protocol': pkt_info.protocol,
                    'process': pkt_info.process_name or 'Unknown',
                },
                category="Blacklist"
            ))

        # === Rule 3b: Cryptocurrency mining ===
        # A lookup or handshake for a pool, the Stratum protocol itself, or a
        # Stratum port on an address that a pool name resolved to.
        pool = self._mining_pool(pkt_info, observed_domain)
        if pool or getattr(pkt_info, 'app_protocol', '') == 'stratum':
            alerts.append(self._mining_alert(pkt_info, pool, observed_domain))

        # === Rule 4: Suspicious Ports ===
        # 4444 and 5555 are also two of the commonest Stratum ports; to a known
        # pool, the mining alert above is the right description, not
        # "Metasploit" or "Android ADB". And only when it is the server's port
        # (capture.TcpRoles): a reply to this computer's outgoing port 6666 is not
        # a connection to one.
        # On a sensor, two devices of this network on such a port (a camera and
        # its recorder on 6666) are LOW, once a day: the danger in these ports is
        # a connection to or from the internet.
        bad_port = pkt_info.dst_port in self.known_bad_ports and not (
            pool and pkt_info.dst_port in _MINING_PORTS) and \
            getattr(pkt_info, 'server_port', 0) in (0, pkt_info.dst_port)
        if bad_port and self.sensor is not None and is_private(pkt_info.src_ip) \
                and is_private(pkt_info.dst_ip):
            usage = _PORT_NAMES.get(pkt_info.dst_port, 'Suspicious')
            alerts.append(self._create_alert(
                "BAD-PORT", Severity.LOW,
                "Known Malicious Port (inside the network)",
                f"{pkt_info.src_ip} connected to {pkt_info.dst_ip}:{pkt_info.dst_port} "
                f"({usage}); both are on this network",
                pkt_info,
                evidence={
                    'port': pkt_info.dst_port,
                    'known_usage': _PORT_NAMES.get(pkt_info.dst_port, 'Unknown malicious service'),
                    'source': f"{pkt_info.src_ip}:{pkt_info.src_port}",
                    'destination': f"{pkt_info.dst_ip}:{pkt_info.dst_port}",
                    'protocol': pkt_info.protocol,
                    'internal_only': True,
                    'description': ('Malware is known for this port, but devices use '
                                    'several of these ports for their own protocols: '
                                    'cameras and recorders, TVs, printers. Between two '
                                    'devices on this network it is reported once a day.'),
                    'recommendation': ('If neither device should use this port, find what '
                                       'is listening on the destination.'),
                },
                category="Suspicious Port",
                cooldown_key=f"BAD-PORT:{pkt_info.src_ip}:{pkt_info.dst_ip}:{pkt_info.dst_port}",
                hold_sec=86400,
            ))
        elif bad_port:
            alerts.append(self._create_alert(
                "BAD-PORT", Severity.HIGH,
                "Known Malicious Port",
                f"Connection to known bad port {pkt_info.dst_port} "
                f"({_PORT_NAMES.get(pkt_info.dst_port, 'Suspicious')})",
                pkt_info,
                evidence={
                    'port': pkt_info.dst_port,
                    'known_usage': _PORT_NAMES.get(pkt_info.dst_port, 'Unknown malicious service'),
                    'source': f"{pkt_info.src_ip}:{pkt_info.src_port}",
                    'destination': f"{pkt_info.dst_ip}:{pkt_info.dst_port}",
                    'protocol': pkt_info.protocol,
                    'process': pkt_info.process_name or 'Unknown',
                    'recommendation': 'This port is commonly used by malware. Investigate the '
                        'process making this connection.',
                },
                category="Suspicious Port"
            ))

        # === Rule 5: Port Scan Detection (with full port list) ===
        # A port scan probes many SERVICE ports on a target to find open services.
        # Key exclusions to avoid false positives:
        #   - Server response traffic: a DNS server (src_port 53) sending replies to
        #     many ephemeral dst_ports is NOT a scan — it's answering queries.
        #   - Ephemeral-only: where ALL the ports a host received are >= 1024 and
        #     the packets could be replies, the source is a server responding to
        #     client connections, not probing for services. Connection attempts
        #     cannot be replies, and are judged on their own (below).
        #   - Single-service fan-out: a device responding on one service port (8008,
        #     8009, 80, 443) to many clients' ephemeral ports is normal.
        #   - Spread over many peers: peer-to-peer and voice apps reach dozens of
        #     peers on one high port each. Now that this machine's own traffic is
        #     inspected, that added up to a "scan"; a real one probes many ports on
        #     its targets.
        if pkt_info.src_ip and pkt_info.dst_port:
            # Don't track as "scanning" if src is sending FROM a well-known service
            # port — that's response traffic, not reconnaissance. Nor when the
            # handshake says the destination is the client (capture.TcpRoles).
            # A SYN without ACK opens a connection and is never a reply: taken
            # for one by its source port, a scan sent from port 53 (nmap -g 53)
            # was not counted at all.
            server = getattr(pkt_info, 'server_port', 0)
            initiator = getattr(pkt_info, '_initiator', 0) if self.sensor is not None else 0
            flags = pkt_info.flags or ''
            attempt = pkt_info.protocol == 'TCP' and 'S' in flags and 'A' not in flags
            if initiator:
                # A sensor knows which end started each connection: only what
                # that end sends counts, and never a reply (src/sensor.py).
                src_is_service_response = initiator < 0
            elif attempt:
                src_is_service_response = False
            else:
                src_is_service_response = (pkt_info.src_port in _COMMON_SERVICE_PORTS
                                           or server not in (0, pkt_info.dst_port))

            if not src_is_service_response:
                window = self._port_access.touch(pkt_info.src_ip)
                window.add(now, pkt_info.dst_port, pkt_info.dst_ip, attempt)
                unique_ports = window.unique_ports

                if unique_ports >= self.port_scan_threshold:
                    # Only materialised when an alert fires, not on every packet.
                    scanned_ports = window.ports()
                    # A scanned host gets many ports, service ports among them; a
                    # server answering many clients reaches only their high ports.
                    # Both are judged on the same host. Across hosts, Tailscale
                    # reaching three peers behind one NAT, each on its own high
                    # port, plus DNS to the router and HTTPS elsewhere, was a scan.
                    per_dst, attempted = window.per_destination()
                    needed = max(2, self.port_scan_threshold // 2)
                    probed = {d: p for d, p in per_dst.items()
                              if len(p) >= needed and min(p) < 1024}
                    # That test never saw a scan of the ports from 1024 up, nor
                    # one for MySQL, RDP, VNC and the like. Only connection
                    # attempts are judged without a port below 1024: one host
                    # sent them on as many ports as make a scan, or on half as
                    # many with service ports among them. Two, since a peer
                    # behind a NAT can be on any one port. A VPN's UDP to its
                    # peers and a server's answers are not attempts.
                    for d, tried in attempted.items():
                        if d not in probed and (
                                len(tried) >= self.port_scan_threshold
                                or (len(tried) >= needed
                                    and len(tried & _HIGH_SERVICE_PORTS) >= 2)):
                            probed[d] = per_dst[d]

                    if probed:
                        # One alert per scanner, about its main target. The count
                        # is per scanner, but the alert went to whatever packet
                        # crossed the line, one per destination: a 7-second audit
                        # of three hosts raised 87, most naming internet servers
                        # this computer was only browsing.
                        targets = sorted((d for d in per_dst if len(per_dst[d]) >= 2),
                                         key=lambda d: -len(per_dst[d]))
                        target = copy.copy(pkt_info)
                        target.dst_ip = max(probed, key=lambda d: len(probed[d]))
                        alerts.append(self._create_alert(
                            "PORT-SCAN", Severity.HIGH,
                            "Port Scan Detected",
                            f"{pkt_info.src_ip} scanned {unique_ports} ports in {self.port_scan_window}s",
                            target,
                            cooldown_key=f"PORT-SCAN:{pkt_info.src_ip}",
                            hold_sec=600,
                            evidence={
                                'scanner_ip': pkt_info.src_ip,
                                'unique_port_count': unique_ports,
                                'ports_scanned': scanned_ports[:50],
                                'window_seconds': self.port_scan_window,
                                'target_ips': targets[:10],
                                'scan_rate': f"{unique_ports / self.port_scan_window:.1f} ports/sec",
                                'process': pkt_info.process_name or 'Unknown',
                                'recommendation': 'A port scan probes for open services. This may indicate '
                                    'reconnaissance before an attack. If source is external, block it.',
                            },
                            category="Reconnaissance"
                        ))

        # === Rule 6: Brute Force ===
        # Only on login services, per client and service. What is counted is
        # what looks like failed logins: connections the service accepted that
        # closed again within the window, and that the service said failed, or,
        # where it says nothing readable, that carried no more than a refused
        # login each way, from a client holding no larger session with it.
        # Every short connection used to count, so a web application opening
        # a database connection per request, a scripted ssh loop and an SMB
        # client reconnecting were all "Brute Force", all day. Before that it
        # was resets, which a guessing tool's FIN-closed connections have none
        # of, and which a client retrying a stopped service had three per try.
        ended = self._login_connection_ended(pkt_info, now) if pkt_info.flags else None
        if ended:
            (client, client_port, server, service_port), refused = ended
            times = self._short_logins.touch((client, server, service_port))
            times.append((now, refused))
            recent = [r for t, r in times if 0 <= now - t < self.brute_force_window]
            if len(recent) >= self.brute_force_threshold and \
                    not self._login_run_is_normal(client, server, service_port):
                refused = sum(recent)
                recent = len(recent)
                service = _SERVICE_NAMES.get(service_port, f'port {service_port}')
                # About the connection, from the client: the packet that closed
                # it may be the server's.
                shown = pkt_info
                if pkt_info.src_ip != client or pkt_info.src_port != client_port:
                    shown = copy.copy(pkt_info)
                    shown.src_ip, shown.dst_ip = pkt_info.dst_ip, pkt_info.src_ip
                    shown.src_port, shown.dst_port = pkt_info.dst_port, pkt_info.src_port
                    shown.src_mac, shown.dst_mac = pkt_info.dst_mac, pkt_info.src_mac
                    shown._initiator = 1
                if refused:
                    description = (
                        f'{service} accepted each of these connections and closed '
                        'again within seconds; it refused the login on '
                        f'{refused} of them, in so many words.')
                else:
                    description = (
                        f'{service} accepted each of these connections, and each '
                        'closed again within seconds, having carried no more than a '
                        'refused login does: what one failed attempt after another '
                        'looks like. Whether the logins failed is inside the '
                        'encrypted session and cannot be seen from the network; a '
                        'script that connects over and over and does next to nothing '
                        'each time looks the same.')
                alerts.append(self._create_alert(
                    "BRUTE-FORCE", Severity.HIGH,
                    f"Potential Brute Force ({service})",
                    f"{recent} short connections to {service} from {client} in "
                    f"{self.brute_force_window:.0f}s",
                    shown,
                    evidence={
                        'attacker_ip': client,
                        'target': f"{server}:{service_port}",
                        'target_service': service,
                        'short_connections': recent,
                        'refused_logins': refused,
                        # The name the alert checker reads the count under.
                        'failed_attempts': recent,
                        'window_seconds': self.brute_force_window,
                        'rate': f"{recent / self.brute_force_window:.1f} attempts/sec",
                        'description': description,
                        'recommendation': 'If nothing you run explains it, this is '
                            'credential guessing: check the authentication log on '
                            f'{server} and consider blocking {client}.',
                    },
                    category="Brute Force",
                    cooldown_key=f"BRUTE-FORCE:{client}:{server}:{service_port}",
                    hold_sec=600,
                ))

        # === Rule 7: SYN Flood Detection ===
        # A real SYN flood hammers ONE target with many SYNs to exhaust its
        # connection table. Normal browsing fans SYNs out to MANY different
        # destinations — that's parallel connection setup, not an attack.
        #
        # Fix: track SYNs per (src → dst) pair. Only alert when one source
        # sends many SYNs to ONE destination. Also apply higher thresholds
        # for local machines making outbound connections to standard ports.
        # A TCP traceroute's SYNs die at the routers on the way (PATH_PROBE_MAX_TTL).
        if pkt_info.protocol == "TCP" and pkt_info.flags and not self._is_path_probe(pkt_info):
            if 'S' in pkt_info.flags and 'A' not in pkt_info.flags:
                # Track per (src, dst) pair — this is the key change
                syns = self._syn_times.touch((pkt_info.src_ip, pkt_info.dst_ip))
                syns.append(now)
                recent = [t for t in syns if now - t < 10]

                # Determine if this is local outbound (browsing) vs external inbound (attack)
                src_is_local = self._is_local_ip(pkt_info.src_ip)

                # Higher threshold for local outbound to standard service ports
                # (browser opening many tabs = dozens of SYNs to one CDN IP)
                is_outbound_to_service = (
                    src_is_local and pkt_info.dst_port in _STANDARD_OUTBOUND_PORTS
                )

                # A SYN flood is thousands a second. 50 in ten seconds was this
                # computer retrying a Raspberry Pi's service five times a second,
                # as a CRITICAL "SYN Flood Attack".
                if is_outbound_to_service:
                    threshold = 500  # Local machine → CDN, much higher bar
                else:
                    threshold = 300  # External → internal, or non-standard ports

                if len(recent) > threshold:
                    # Final check: skip if destination is a known gateway or whitelisted
                    skip = False
                    if self.net_env and hasattr(self.net_env, 'gateways'):
                        if pkt_info.dst_ip in (self.net_env.gateways or []):
                            skip = True
                    if pkt_info.dst_ip in self.whitelist_ips:
                        skip = True

                    if not skip:
                        alerts.append(self._create_alert(
                            "SYN-FLOOD", Severity.CRITICAL,
                            "SYN Flood Attack",
                            f"{len(recent)} SYN packets from {pkt_info.src_ip} "
                            f"to {pkt_info.dst_ip} in 10 seconds",
                            pkt_info,
                            evidence={
                                'attacker_ip': pkt_info.src_ip,
                                'target_ip': pkt_info.dst_ip,
                                'syn_count': len(recent),
                                'rate': f"{len(recent) / 10:.0f} SYNs/sec",
                                'target': pkt_info.dst_ip,
                                'threshold_used': threshold,
                                'is_local_outbound': is_outbound_to_service,
                                'description': 'SYN flood exhausts server resources by sending '
                                    'many connection requests without completing the handshake.',
                                'recommendation': 'This is a denial-of-service attack. Block the '
                                    'source IP immediately.' if not src_is_local else
                                    'High volume outbound SYN traffic from local machine. '
                                    'Check for malware or runaway application.',
                            },
                            category="DoS"
                        ))

                alerts.append(self._syn_flood_at_target(pkt_info, now))

        # === Rule 8: ICMP Flood, and ping sweeps ===
        # Not from the gateway: during a traceroute or a path-MTU problem it sends
        # this machine streams of time-exceeded and unreachable messages.
        # A flood is one target hit hard, so it is counted per source and target.
        # Counted per source, Tailscale timing its 29 relay servers at a few pings
        # a second each was 160 HIGH "ICMP Flood" alerts in four minutes, six per
        # server. One host pinging many on the LAN is a sweep: reconnaissance, its
        # own alert, which the per-source count used to catch as a "flood".
        # Over IPv6 too: the rule tested for "ICMP", and a ping over IPv6 is
        # "ICMPv6", so neither a flood nor a sweep of one was ever counted.
        icmp6 = pkt_info.protocol == "ICMPv6"
        if (pkt_info.protocol == "ICMP" or (
                icmp6 and pkt_info.icmp_type in ICMP6_ECHO_TYPES | ICMP6_ERROR_TYPES)) \
                and not (self.net_env and self.net_env.is_gateway(pkt_info.src_ip)):
            pair = (pkt_info.src_ip, pkt_info.dst_ip)
            errors = pkt_info.icmp_type in (ICMP6_ERROR_TYPES if icmp6 else ICMP_ERROR_TYPES)
            if errors:
                # A Tailscale exit node that lost its uplink answered each HTTPS
                # connection this PC tried with "host unreachable": 492 in 4.5
                # minutes, up to 86 in ten seconds, a HIGH alert at the echo bar.
                # Counted per ten-second window: a deque long enough for this bar
                # would be a thousand entries per pair.
                window = self._icmp_error_counts.get(pair)
                if window is None or now - window[0] >= 10:
                    window = [now, 0]
                self._icmp_error_counts.put(pair, window)
                window[1] += 1
                count, limit = window[1], ICMP_ERROR_FLOOD_PER_10S
            elif self._is_path_probe(pkt_info):
                count, limit = 0, ICMP_FLOOD_PER_10S
            else:
                pings = self._icmp_flood_tracker.touch(pair)
                pings.append(now)
                count = len([t for t in pings if now - t < 10])
                limit = ICMP_FLOOD_PER_10S
            if count > limit:
                kind = 'ICMP error messages' if errors else 'ICMP packets'
                alerts.append(self._create_alert(
                    "ICMP-FLOOD", Severity.HIGH,
                    "ICMP Flood Detected",
                    f"{count} {kind} from {pkt_info.src_ip} to "
                    f"{pkt_info.dst_ip} in 10 seconds",
                    pkt_info,
                    evidence={
                        'source_ip': pkt_info.src_ip,
                        'target_ip': pkt_info.dst_ip,
                        'icmp_count': count,
                        'icmp_type': pkt_info.icmp_type,
                        'rate': f"{count / 10:.0f} per second",
                        'description': (
                            'A flood of ICMP errors (unreachable, time exceeded) far '
                            'beyond what a lost route produces: an attack on a '
                            "firewall's CPU, such as BlackNurse."
                            if errors else
                            'A high rate of ICMP at one host can be a ping flood '
                            '(denial of service).'),
                        'recommendation': 'Block ICMP from this source if not expected.',
                    },
                    category="DoS",
                    cooldown_key=f"ICMP-FLOOD:{pkt_info.src_ip}:{pkt_info.dst_ip}",
                    hold_sec=300,
                ))
            echo_request = (pkt_info.icmp_type == ICMP6_ECHO_REQUEST if icmp6
                            else pkt_info.icmp_type in (8, -1))
            if echo_request and is_private(pkt_info.dst_ip):
                swept = self._ping_targets.touch(pkt_info.src_ip)
                swept[pkt_info.dst_ip] = now
                if len(swept) > 512:
                    for ip in sorted(swept, key=swept.get)[:256]:
                        del swept[ip]
                hosts = [ip for ip, t in swept.items() if now - t < PING_SWEEP_WINDOW]
                if len(hosts) >= PING_SWEEP_HOSTS:
                    alerts.append(self._create_alert(
                        "PING-SWEEP", Severity.MEDIUM,
                        "Ping Sweep of the Local Network",
                        f"{pkt_info.src_ip} pinged {len(hosts)} local addresses in "
                        f"{PING_SWEEP_WINDOW} seconds",
                        pkt_info,
                        evidence={
                            'source_ip': pkt_info.src_ip,
                            'hosts_pinged': len(hosts),
                            'window_seconds': PING_SWEEP_WINDOW,
                            'sample_targets': sorted(hosts)[:20],
                            'process': pkt_info.process_name or 'Unknown',
                            'description': 'One host pinging many on the network is finding '
                                'which are there, the first step of a scan.',
                            'recommendation': (f'If {pkt_info.src_ip} is not running a network '
                                'scanner or monitoring tool you know of, find out what is.'),
                        },
                        category="Reconnaissance",
                        cooldown_key=f"PING-SWEEP:{pkt_info.src_ip}",
                        hold_sec=600,
                    ))

        # === Rule 9: Suspicious DNS (with full detail) ===
        # Runs on the TLS SNI as well: a connection to a high-abuse TLD is the same
        # signal whether the name came from a DNS query or the handshake. Never on
        # a response, which carries the question back: it doubled every alert and
        # charged the resolver with its clients' lookups.
        query = (pkt_info.dns_query if is_dns_query else '') or pkt_info.tls_sni
        # On a sensor, a resolver's lookups for its clients are theirs: judged
        # where the clients' own queries to it are seen, not here.
        if query and is_dns_query and self.sensor is not None and \
                self.sensor.is_dns_forwarder(pkt_info.src_ip):
            query = ''
        if query:
            if is_dns_query:
                self._dns_queries_by_ip.touch(pkt_info.src_ip).append((now, query))

            # Skip DNS heuristics for known cloud/CDN domains
            is_known_cloud = False
            if self.net_env and self.net_env.is_known_cloud_domain(query):
                is_known_cloud = True

            # Skip DNS heuristics for domains learned during baseline period
            is_learned = False
            if self.baseline_whitelist and self.baseline_whitelist.is_learned_domain(query):
                is_learned = True

            # DNS tunnelling: query type, volume per registered domain, TXT rate,
            # and an entropy gate on long names. See dns_analysis.DnsTunnelMonitor.
            if is_dns_query:
                for finding in self.dns_tunnel.observe_query(
                        pkt_info.src_ip, query, getattr(pkt_info, 'dns_qtype', 0), now):
                    alerts.append(self._alert_from_tunnel_finding(finding, pkt_info))

            # Suspicious TLD check — skip for known cloud or learned domains
            tld = _tld_of(query)
            if not is_known_cloud and not is_learned and tld in _HIGH_ABUSE_TLDS:
                recent_same_tld = [
                    q for _, q in self._dns_queries_by_ip.get(pkt_info.src_ip, ())
                    if _tld_of(q) == tld
                ]
                alerts.append(self._create_alert(
                    "DNS-BAD-TLD", Severity.MEDIUM,
                    f"Suspicious TLD Query (.{tld})",
                    f"DNS query to high-abuse TLD: {query}",
                    pkt_info,
                    evidence={
                        'full_query': query,
                        'suspicious_tld': f'.{tld}',
                        'recent_queries_same_tld': recent_same_tld[-10:],
                        'total_queries_this_tld': len(recent_same_tld),
                        'requesting_ip': pkt_info.src_ip,
                        'process': pkt_info.process_name or 'Unknown',
                        'description': f'The .{tld} TLD has a high rate of abuse and is '
                            'frequently used for phishing, malware distribution, and C2.',
                    },
                    category="Suspicious DNS"
                ))

            # High DNS query rate from single source. Not to this machine's own
            # resolver: a browser opening a news page makes 50 lookups in seconds.
            # Tunnels through that resolver are what DnsTunnelMonitor is for.
            # Judged on the lookups themselves: run on the handshakes that came
            # next, it charged a page load to the web servers, twice in a second.
            to_own_resolver = bool(self.net_env) and \
                self.net_env.is_configured_resolver(pkt_info.dst_ip)
            if self.sensor is not None and self.sensor.is_dns_forwarder(pkt_info.dst_ip):
                to_own_resolver = True      # the network's resolver, for every client
            # A resolver at a link-local address is on this link: the router,
            # handing out its fe80:: address. The configured resolvers are read
            # as IPv4 only, and these lookups were never seen here while every
            # link-local packet was skipped as noise.
            if is_link_local_addr(pkt_info.dst_ip):
                to_own_resolver = True
            recent_dns = [t for t, _ in self._dns_queries_by_ip.get(pkt_info.src_ip, ())
                          if now - t < 10] if is_dns_query else ()
            if len(recent_dns) > 50 and not to_own_resolver:  # 50+ DNS queries in 10 seconds
                recent_domains = [q for t, q in self._dns_queries_by_ip.get(pkt_info.src_ip, ())
                                  if now - t < 10]
                unique_domains = list(set(recent_domains))
                alerts.append(self._create_alert(
                    "DNS-FLOOD", Severity.MEDIUM,
                    "Excessive DNS Queries",
                    f"{len(recent_dns)} DNS queries in 10s from {pkt_info.src_ip}",
                    pkt_info,
                    cooldown_key=f"DNS-FLOOD:{pkt_info.src_ip}",
                    hold_sec=300,
                    evidence={
                        'query_count': len(recent_dns),
                        'unique_domains': len(unique_domains),
                        'sample_domains': unique_domains[:20],
                        'rate': f"{len(recent_dns) / 10:.0f} queries/sec",
                        'requesting_ip': pkt_info.src_ip,
                        'process': pkt_info.process_name or 'Unknown',
                        'description': 'Extremely high DNS query rates can indicate DNS '
                            'tunneling, DGA malware (domain generation algorithms), or '
                            'DNS-based data exfiltration.',
                    },
                    category="Suspicious DNS"
                ))

        # === Rule 10: ARP Spoofing ===
        # In LanThreatMonitor (above the skip), which reads the sender from the ARP
        # payload, pins the gateway's MAC and knows failover and randomised MACs.

        # === Rule 11: Large Data Transfer (potential exfil) ===
        # Only outbound counts. Accumulating against dst_ip unconditionally meant every
        # large download was reported as data "sent to" the user's own machine.
        # Scaled by the sampling weight: under load one packet stands for several.
        # Per program and destination, against that pair's own last 30 days
        # (src/upload_history.py): its first large upload, then only a day past
        # four times its biggest.
        if pkt_info.payload_size > 0 and self._is_outbound(pkt_info):
            weight = max(1, int(getattr(pkt_info, 'sample_weight', 1) or 1))
            dst_ip = pkt_info.dst_ip
            crossed = self.uploads.add(
                pkt_info.process_name, dst_ip, pkt_info.payload_size * weight, now,
                owner_keys=lambda: self._upload_owner_keys(dst_ip))
            if crossed:
                alerts.append(self._upload_alert(pkt_info, crossed))

        # === Rule 12: Unusual time-of-day activity ===
        # Only alert once per source IP per hour window (not per packet). Offline,
        # the hour is the packet's, so a capture file is judged by when it was
        # recorded (live, the two are the same). Added up per device on this
        # network over the hour: it needed one packet of over 50,000 bytes,
        # which only segmentation offload makes, so it almost never fired
        # (outside review, 2026-11-14, N9).
        # What goes to one of Tailscale's published relays is not counted: the
        # map lists them, whoever is talking. What goes straight to a peer on
        # UDP 41641 is, since anyone can pick a port, but an alert that is
        # mostly that says so.
        hour = (datetime.fromtimestamp(now) if self.offline else datetime.now()).hour
        if 2 <= hour <= 5 and pkt_info.payload_size > 0 and self._is_local_ip(pkt_info.src_ip) \
                and not self.is_tailscale_relay(pkt_info.dst_ip):
            weight = max(1, int(getattr(pkt_info, 'sample_weight', 1) or 1))
            slot = (pkt_info.src_ip, int(now // 3600))
            if slot not in self._odd_hours_bytes and len(self._odd_hours_bytes) >= 4096:
                self._odd_hours_bytes.clear()
                self._odd_hours_tailscale.clear()
            sent = self._odd_hours_bytes.get(slot, 0) + pkt_info.payload_size * weight
            self._odd_hours_bytes[slot] = sent
            if pkt_info.protocol == 'UDP' and TAILSCALE_PEER_PORT in (pkt_info.src_port,
                                                                      pkt_info.dst_port):
                self._odd_hours_tailscale[slot] = (self._odd_hours_tailscale.get(slot, 0)
                                                   + pkt_info.payload_size * weight)
            if sent >= ODD_HOURS_BYTES:
                # Custom cooldown: source IP + hour, so max 1 alert per IP per hour
                odd_key = f"ODD-HOURS:{pkt_info.src_ip}:h{hour}"
                # Kept out of _alert_cooldowns: that dict is pruned at cooldown_sec*5
                # (150s by default), which silently reduced this to ~24 alerts/hour.
                if now - self._long_suppressions.get(odd_key, 0) > 3600:
                    self._long_suppressions[odd_key] = now
                    peer = self._odd_hours_tailscale.get(slot, 0)
                    tailscale = peer * 2 > sent
                    evidence = {
                        'hour': hour,
                        'bytes_this_hour': sent,
                        'source': f"{pkt_info.src_ip}:{pkt_info.src_port}",
                        'destination': f"{pkt_info.dst_ip}:{pkt_info.dst_port}",
                        'process': pkt_info.process_name or 'Unknown',
                        'description': 'Network activity between 2-5 AM is unusual for '
                            'most users and may indicate unauthorized access or malware.',
                    }
                    if tailscale:
                        evidence['tailscale_share_pct'] = round(100 * peer / sent)
                        evidence['tailscale'] = (
                            'Mostly Tailscale between devices: a VPN in use at that hour. '
                            'UDP on port 41641, which Tailscale uses; any program can use '
                            'that port, so check that this device runs Tailscale.')
                    alerts.append(self._create_alert(
                        "ODD-HOURS", Severity.LOW,
                        "Unusual Off-Hours Network Activity",
                        f"{sent / 1048576:.0f} MB sent by {pkt_info.src_ip} in the "
                        f"{hour}:00 hour"
                        + (f", {round(100 * peer / sent)}% of it UDP on port 41641: mostly "
                           f"Tailscale between devices, a VPN in use at that hour"
                           if tailscale else ''),
                        pkt_info,
                        evidence=evidence,
                        category="Anomaly"
                    ))

        return self._emit(alerts)

    def _emit(self, alerts):
        """Deliver this packet's alerts (dropping the ones a cooldown suppressed)."""
        valid_alerts = [a for a in alerts if a is not None]
        for alert in valid_alerts:
            if self.alert_callback:
                self.alert_callback(alert)

        self.alerts_generated += len(valid_alerts)
        return valid_alerts

    def _matches_domain_list(self, pkt_info, domain_set):
        """True if the query, or any domain vouched for either endpoint, is in the
        set. A whitelisted name skips every rule, so a name the traffic merely
        claimed must not reach it."""
        if pkt_info.dns_query and _domain_matches(pkt_info.dns_query, domain_set):
            return True
        for ip in (pkt_info.dst_ip, pkt_info.src_ip):
            for domain in self._vouched_domains_for_ip(ip):
                if _domain_matches(domain, domain_set):
                    return True
        return False

    # ─── Network sensor mode (src/sensor.py) ───────────────────────────────

    def _started_by(self, pkt_info):
        """The address that started this packet's connection, on a sensor that
        saw it start (or worked it out); else None. Always None in host mode."""
        if self.sensor is None:
            return None
        conn = getattr(pkt_info, '_conn', None)
        return conn.initiator[0] if conn is not None else None

    @staticmethod
    def _answers_a_query(pkt_info):
        """A DNS answer on a connection its receiver started, having sent
        something: the reply to a query that was seen. Any host can send answers
        nobody asked for, and three of those to three devices made it a
        "resolver" whose own lookups were no longer judged for tunnelling, DGA
        or floods."""
        conn = getattr(pkt_info, '_conn', None)
        return (conn is not None and getattr(pkt_info, '_initiator', 0) < 0
                and conn.init_packets > 0)

    def _sensor_session(self, pkt_info):
        """Whether this packet's connection has carried data both ways (a TCP
        server sends data only after the handshake)."""
        conn = getattr(pkt_info, '_conn', None)
        return conn is not None and conn.carried_both_ways(self.sensor.session_min_bytes)

    def _published_service(self, ip, port):
        """Whether ip:port is a published service: listed in
        sensor.published_services, or anything when that is empty."""
        published = self.sensor.published
        return not published.configured or published.contains(ip, port)

    def _oriented(self, pkt_info):
        """On a sensor, a packet sent by the end that did not start its
        connection, turned round: the initiator as source. Otherwise itself."""
        if self.sensor is None or getattr(pkt_info, '_initiator', 0) >= 0:
            return pkt_info
        turned = copy.copy(pkt_info)
        turned.src_ip, turned.dst_ip = pkt_info.dst_ip, pkt_info.src_ip
        turned.src_port, turned.dst_port = pkt_info.dst_port, pkt_info.src_port
        turned.src_mac, turned.dst_mac = pkt_info.dst_mac, pkt_info.src_mac
        turned._initiator = 1
        return turned

    def _inbound_probe_alert(self, pkt_info, listed_ip, server_ip, server_port, result, now):
        """
        A listed address reaching a published service from the internet with no
        session (no data both ways): LOW, once an hour per address, with what it
        tried today. Scanners on attacker lists reach every published service
        all day; one that gets a session going is THREAT-INTEL-IP as before.
        """
        day = int(now // 86400)
        probes = self._inbound_probes
        entry = probes.get(listed_ip)
        if entry is None or entry['day'] != day:
            entry = probes[listed_ip] = {'day': day, 'connections': 0, 'services': set()}
            while len(probes) > 4096:
                probes.popitem(last=False)
        else:
            probes.move_to_end(listed_ip)
        if getattr(pkt_info, '_opens', False):
            entry['connections'] += 1
        if len(entry['services']) < 32:
            entry['services'].add(f"{server_ip}:{server_port}")
        shown = self._oriented(pkt_info)
        category = result.get('category', 'listed')
        return self._create_alert(
            "THREAT-INTEL-INBOUND", Severity.LOW,
            f"Listed Address Probing a Published Service ({category})",
            f"{listed_ip}, listed as {category}, reached {server_ip}:{server_port} "
            f"without getting a session going",
            shown,
            evidence={
                'matched_ip': listed_ip,
                'direction': 'inbound',
                'threat_feed': result.get('feed', ''),
                'threat_category': category,
                'feed_description': result.get('description', ''),
                'target_service': f"{server_ip}:{server_port}",
                'session_established': False,
                'connections_today': entry['connections'],
                'services_tried_today': sorted(entry['services']),
                'connection': f"{shown.src_ip}:{shown.src_port} → "
                              f"{shown.dst_ip}:{shown.dst_port} ({shown.protocol})",
                'description': ('Every service reachable from the internet is probed '
                                'all day, much of it by addresses on attacker lists. '
                                'This one did not get a session going (data both '
                                'ways), so it is noted once an hour, not raised.'),
                'recommendation': ('Nothing to do unless it recurs as "Known Malicious '
                                   'IP": that is a session from a listed address, and '
                                   'worth checking on the server.'),
                **({'matched_network': result['matched_network']}
                   if result.get('matched_network') else {}),
            },
            category="Threat Intelligence",
            cooldown_key=f"THREAT-INTEL-INBOUND:{listed_ip}",
            hold_sec=3600,
        )

    def _blacklist_entry(self, ip):
        """
        The blacklists.ips entry an address is under: the address itself, the
        network (as CIDR) it is in, or None. With no networks listed this is
        the set lookup it always was; with some, each address is parsed and
        compared once and the answer kept.
        """
        if ip in self.blacklist_ips:
            return ip
        if not self.blacklist_networks or not ip:
            return None
        checked = self._blacklist_checked
        if ip in checked:
            return checked[ip]
        entry = None
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            address = None
        if address is not None:
            for net in self.blacklist_networks:
                if net.version == address.version and address in net:
                    entry = str(net)
                    break
        if len(checked) >= _BLACKLIST_CACHE_MAX:
            checked.clear()
        checked[ip] = entry
        return entry

    def _login_connection_ended(self, pkt_info, now):
        """
        Follows TCP connections to the login services (_SERVICE_NAMES) from
        their SYN, with the bytes each end sent and what the service said of
        the login (_login_verdict). For the packet that closes one, by FIN or
        reset, returns ((client, its port, server, service port), refused) if
        it was a login attempt: the service accepted it (answered SYN-ACK), it
        lasted no longer than the brute-force window, and the service said the
        login failed (refused is True), or said nothing and the connection
        carried no more than a refused login (_LOGIN_EXCHANGE_BYTES) from a
        client that has held no session with the service within the hour.
        Else None. A SYN answered with a reset was refused, and is no attempt.

        A server that says the login succeeded, or sends more than a refusal,
        has given the client a session: noted for _LOGIN_SESSION_MEMORY_SEC.
        Only the server's bytes count for that: the client's are the client's
        to choose.
        """
        src_port, dst_port = pkt_info.src_port, pkt_info.dst_port
        if dst_port not in _SERVICE_NAMES and src_port not in _SERVICE_NAMES:
            return None
        flags = pkt_info.flags
        opens = self._login_opens
        if 'S' in flags:
            if 'A' in flags:
                entry = opens.get((pkt_info.dst_ip, dst_port, pkt_info.src_ip, src_port))
                if entry is not None:
                    entry[1] = True
            elif dst_port in _SERVICE_NAMES:
                key = (pkt_info.src_ip, src_port, pkt_info.dst_ip, dst_port)
                opens[key] = [now, False, 0, 0, None]
                opens.move_to_end(key)
                # Oldest first. The table is bounded whatever arrives.
                follow = max(self.brute_force_window, _LOGIN_FOLLOW_SEC)
                while opens:
                    oldest = next(iter(opens))
                    if len(opens) <= _LOGIN_TABLE_MAX and now - opens[oldest][0] <= follow:
                        break
                    del opens[oldest]
            return None
        for key, from_client in (
                ((pkt_info.src_ip, src_port, pkt_info.dst_ip, dst_port), True),
                ((pkt_info.dst_ip, dst_port, pkt_info.src_ip, src_port), False)):
            entry = opens.get(key) if key[3] in _SERVICE_NAMES else None
            if entry is not None:
                break
        else:
            return None
        size = pkt_info.payload_size or 0
        if size:
            limit = _LOGIN_EXCHANGE_BYTES.get(key[3], _LOGIN_EXCHANGE_DEFAULT)
            if from_client:
                entry[2] += size
                if entry[2] > limit and entry[4] != 'failed':
                    del opens[key]
                    return None
            else:
                entry[3] += size
                verdict = _login_verdict(key[3], getattr(pkt_info, '_raw_payload', None))
                if verdict and entry[4] != 'ok':
                    entry[4] = verdict
                if entry[4] == 'ok' or (entry[4] is None and entry[3] > limit):
                    self._login_sessions.put((key[0], key[2], key[3]), now)
                    del opens[key]
                    return None
        if 'F' not in flags and 'R' not in flags:
            return None
        del opens[key]
        opened, accepted, refused = entry[0], entry[1], entry[4] == 'failed'
        if not accepted or not 0 <= now - opened <= self.brute_force_window:
            return None
        if not refused:
            held = self._login_sessions.get((key[0], key[2], key[3]))
            if held is not None and 0 <= now - held <= _LOGIN_SESSION_MEMORY_SEC:
                return None
        return key, refused

    def _login_run_is_normal(self, client, server, service_port):
        """
        Whether the learned baseline has this client making runs of short
        connections to this service. While it is being learned, a run is
        noted, and still reported.
        """
        baseline = self.baseline_whitelist
        if baseline is None or not hasattr(baseline, 'is_learned_login_run'):
            return False
        if getattr(baseline, 'is_learning', False):
            baseline.observe_login_run(client, server, service_port)
            return False
        return bool(baseline.is_learned_login_run(client, server, service_port))

    def _syn_flood_at_target(self, pkt_info, now):
        """
        Rule 7 by target: SYNs to one host on this network from two sources or
        more, above SYN_FLOOD_TARGET_PER_10S in ten seconds. Counted per
        (source, target) alone, a flood from many addresses, or from made-up
        ones, kept every source under its bar and raised nothing. Only this
        network's hosts: many clients reaching one internet server at once is
        what a busy service looks like from here.
        """
        target = pkt_info.dst_ip
        if not self._is_local_ip(target):
            return None
        window = self._syn_targets.touch(target)
        if now - window[0] >= 10:
            window[:] = [now, 0, set()]
        window[1] += 1
        sources = window[2]
        if len(sources) < _SYN_SOURCES_KEPT:
            sources.add(pkt_info.src_ip)
        count = window[1]
        if count <= SYN_FLOOD_TARGET_PER_10S or len(sources) < 2:
            return None
        if self.net_env and target in (getattr(self.net_env, 'gateways', None) or ()):
            return None
        if target in self.whitelist_ips:
            return None
        many = len(sources) >= _SYN_SOURCES_KEPT
        counted = f"{len(sources)}{' or more' if many else ''}"
        # Its own rule: SYN-FLOOD is about its source (ACTOR_IS_SOURCE), and a
        # verdict on this one was tied to whichever source sent the last SYN,
        # so it never matched the next flood. This one is about the target.
        return self._create_alert(
            "SYN-FLOOD-TARGET", Severity.CRITICAL,
            "SYN Flood from Many Sources",
            f"{count} SYN packets to {target} from {counted} sources in 10 seconds",
            pkt_info,
            evidence={
                'target_ip': target,
                'target': target,
                'syn_count': count,
                'rate': f"{count / 10:.0f} SYNs/sec",
                'distinct_sources': len(sources),
                'sources_capped': many,
                'sample_sources': sorted(sources)[:10],
                'threshold_used': SYN_FLOOD_TARGET_PER_10S,
                'description': 'SYN flood exhausts server resources by sending '
                    'many connection requests without completing the handshake. '
                    'These come from many addresses, which are often forged.',
                'recommendation': 'This is a denial-of-service attack on '
                    f'{target}. Blocking single sources will not stop it if '
                    'they are forged; rate-limit new connections to it at the '
                    'firewall, or turn on SYN cookies there.',
            },
            category="DoS",
            cooldown_key=f"SYN-FLOOD-TARGET:{target}",
            hold_sec=300,
        )

    def _is_path_probe(self, pkt_info):
        """A traceroute-style probe from this network to the internet (see
        PATH_PROBE_MAX_TTL). An unknown TTL (0) is not one."""
        ttl = getattr(pkt_info, 'ttl', 0) or 0
        return (0 < ttl <= PATH_PROBE_MAX_TTL and self._is_local_ip(pkt_info.src_ip)
                and not self._is_local_ip(pkt_info.dst_ip))

    def is_tailscale_relay(self, ip):
        """Whether ip is on Tailscale's published relay map (cloud_ranges)."""
        ranges = getattr(self, 'cloud_ranges', None)
        return bool(ip and ranges is not None and ranges.provider(ip) == 'tailscale')

    def _note_tailscale(self, pkt_info):
        """
        Tell threat_intel once that a device here uses Tailscale: a name under
        tailscale.com, or UDP on its peer port, to or from this network. Only
        then is its relay map fetched.
        """
        name = (pkt_info.dns_query or pkt_info.tls_sni or '').lower().rstrip('.')
        seen = name == 'tailscale.com' or name.endswith('.tailscale.com')
        if not seen and pkt_info.protocol == 'UDP':
            seen = TAILSCALE_PEER_PORT in (pkt_info.src_port, pkt_info.dst_port)
        if not seen or not (self._is_local_ip(pkt_info.src_ip)
                            or self._is_local_ip(pkt_info.dst_ip)):
            return
        self._tailscale_noted = True
        note = getattr(self.threat_intel, 'note_tailscale_seen', None)
        if callable(note):
            try:
                note()
            except Exception as e:
                logger.debug("Could not note Tailscale: %s", e)

    def _is_local_ip(self, ip):
        """
        Is this address one of ours, or on a private network? Not "any address in
        the auto-whitelist": that holds 8.8.8.8 and 1.1.1.1, so an upload to a
        public resolver's address was never treated as leaving the network.
        """
        if not ip:
            return False
        if self.net_env and ip in getattr(self.net_env, 'local_ips', ()):
            return True
        return is_private(ip)

    def _address_owner(self, ip):
        """'AS25751 Conversant, Inc.' from the local GeoIP files, or None when
        GeoIP is off or does not know the address."""
        geoip = getattr(self, 'geoip', None)
        if geoip is None:
            return None
        info = geoip.lookup(ip)
        if info.get('asn') is None:
            return None
        return f"AS{info['asn']} {info.get('as_org', '')}".strip()

    def edge_network(self, ip):
        """
        'Cloudflare' (or Akamai, Fastly) when GeoIP puts the address in that
        network's own AS: anycast edges and egress shared by every customer.
        Their published ranges cover only the CDN; Discord's voice servers on
        Cloudflare's 104.29.0.0/16, two of them on the CINS list, are outside
        them, and testing them was two HIGH "Known Malicious IP" alerts and a
        blocked reply at the gateway. Not clouds' compute: an address there is
        one tenant's for as long as it runs, an attacker's own when listed.
        """
        geoip = getattr(self, 'geoip', None)
        if geoip is None or not ip:
            return None
        try:
            asn = geoip.lookup(ip).get('asn')
        except Exception:
            return None
        return EDGE_NETWORKS.get(asn)

    def _upload_owner_keys(self, ip):
        """
        The upload history's other names for a destination: the registrable
        domains DNS answers to this side's own queries gave it, so one service's
        many addresses share a history. Not its network: one network hosts
        unrelated sites, and a program's routine uploads to one would cover its
        uploads to another.
        """
        from src.public_suffix import registrable_domain
        # Tailscale's relays, wherever they are, are one destination: a device's
        # traffic moves between them as relays come and go.
        if self.is_tailscale_relay(ip):
            return ['dom:tailscale.com']
        names = sorted({registrable_domain(n) or n for n in self._ip_vouched.get(ip, ())})
        return [f'dom:{n}' for n in names[:3]]

    def _upload_alert(self, pkt_info, crossed):
        dst_ip = pkt_info.dst_ip
        process = pkt_info.process_name or 'Unknown'
        mb, days, usual = crossed['mb'], crossed['history_days'], crossed['usual_max_mb']
        # Contacted during baseline learning: a normal transfer target, so MEDIUM.
        is_learned = bool(self.baseline_whitelist
                          and self.baseline_whitelist.is_learned_ip(dst_ip))
        first = not days or crossed['held']
        if crossed['held']:
            story = (f"{process} sent {mb:.0f} MB here today. An upload from it here was "
                     f"marked real exfiltration, so it is reported from "
                     f"{self.large_upload_mb:.0f} MB again.")
        elif first:
            story = (f"The first large upload from {process} to this destination in the "
                     f"last 30 days: {mb:.0f} MB today.")
        else:
            story = (f"{process} sent {mb:.0f} MB here today. Its biggest day here in the "
                     f"last 30 days was {usual:.0f} MB, over {days} day"
                     f"{'' if days == 1 else 's'} with uploads.")
        return self._create_alert(
            "DATA-EXFIL", Severity.MEDIUM if is_learned else Severity.HIGH,
            "Large Data Transfer" + (" (to known destination)" if is_learned else ""),
            f"{mb:.1f} MB sent to {dst_ip} today by {process}",
            pkt_info,
            evidence={
                'destination_ip': dst_ip,
                'megabytes_transferred': round(mb, 2),
                'threshold_mb': round(crossed['level'], 1),
                'next_alert_at_mb': round(crossed['next_mb'], 1),
                'destination_port': pkt_info.dst_port,
                'protocol': pkt_info.protocol,
                'process': process,
                'pid': getattr(pkt_info, 'process_pid', 0) or 0,
                'known_destination': is_learned,
                'first_large_upload': first,
                'days_with_uploads': days,
                'usual_daily_max_mb': usual,
                'description': story + (
                    ' This destination was seen during baseline learning, so it may be a '
                    'normal transfer target (cloud backup, update server).'
                    if is_learned else ''),
                'recommendation': 'Verify this transfer was intentional. Check what '
                    'application sent this data and whether the destination is trusted.',
            },
            category="Exfiltration")

    def _dns_trusted(self, name):
        """Names the DNS heuristics leave alone: first-party cloud services and
        domains learned during the baseline period."""
        if not name:
            return False
        if self.net_env and self.net_env.is_known_cloud_domain(name):
            return True
        if self.baseline_whitelist and self.baseline_whitelist.is_learned_domain(name):
            return True
        return False

    def _mining_pool(self, pkt_info, observed_domain):
        """The pool domain this packet is about, by name or by a Stratum port on
        an address a pool name resolved to; else None."""
        if not _MINING_POOLS:
            return None
        if observed_domain:
            pool = _pool_suffix(observed_domain)
            if pool:
                return pool
        if pkt_info.dst_port in _MINING_PORTS and pkt_info.protocol == 'TCP':
            for name in self._get_domains_for_ip(pkt_info.dst_ip):
                pool = _pool_suffix(name)
                if pool:
                    return pool
        return None

    def _mining_alert(self, pkt_info, pool, observed_domain):
        stratum = getattr(pkt_info, 'app_protocol', '') == 'stratum'
        how = ('Stratum mining protocol seen in the payload' if stratum and not pool else
               f'lookup of mining pool {pool}' if observed_domain and pool and
               _pool_suffix(observed_domain) else
               f'connection to {pkt_info.dst_ip}:{pkt_info.dst_port}, an address of {pool}')
        return self._create_alert(
            "MINING-POOL" if not stratum else "MINING-STRATUM", Severity.HIGH,
            "Cryptocurrency Mining",
            f"{pkt_info.src_ip}: {how}",
            pkt_info,
            evidence={
                'pool': pool or 'unknown (protocol match)',
                'observed_name': observed_domain or None,
                'stratum_protocol_seen': stratum,
                'destination': f"{pkt_info.dst_ip}:{pkt_info.dst_port}",
                'miner_ip': pkt_info.src_ip,
                'process': pkt_info.process_name or 'Unknown',
                'description': ('Mining pools hand out work to miners over Stratum. '
                                'On a machine nobody set up to mine, this is cryptojacking '
                                'malware using its CPU or GPU.'),
                'recommendation': ('Find the process. Unexplained high CPU or GPU use '
                                   'alongside this confirms it.'),
            },
            category="Cryptomining",
            cooldown_key=f"MINING:{pkt_info.src_ip}:{pool or pkt_info.dst_ip}",
            hold_sec=3600,
        )

    def _check_certificate(self, pkt_info, now):
        """
        Self-signed or expired server certificates, from a TLS <= 1.2 handshake.
        Only for servers on the internet: printers, NAS boxes and router admin
        pages on the LAN use self-signed certificates as a matter of course (the
        subnet audit is the place to judge those).
        """
        server = pkt_info.src_ip
        if self._is_local_ip(server):
            return []
        from src.tls_certs import inspect_certificate
        info = inspect_certificate(pkt_info._tls_certs[0], now)
        self.certificates_checked += 1
        if not info:
            return []
        problems = [p for p, flag in (('self-signed', info['self_signed']),
                                      ('expired', info['expired']),
                                      ('not yet valid', info['not_yet_valid'])) if flag]
        if not problems:
            return []
        # A provider's own host is let go; a name its customers choose is not:
        # anyone has a machine under amazonaws.com and decides its certificate.
        names = self._vouched_domains_for_ip(server)
        if any(self.net_env and self.net_env.is_first_party_cloud_domain(n) for n in names):
            return []
        rule = "TLS-CERT-SELF-SIGNED" if info['self_signed'] else "TLS-CERT-INVALID"
        return [self._create_alert(
            rule, Severity.MEDIUM,
            f"Untrusted Server Certificate ({', '.join(problems)})",
            f"{server}:{pkt_info.src_port} presented a {' and '.join(problems)} certificate",
            pkt_info,
            evidence={
                'server': f"{server}:{pkt_info.src_port}",
                'server_names': sorted(names)[:5],
                'certificate_subject': info['subject'],
                'certificate_issuer': info['issuer'],
                'certificate_names': info['dns_names'],
                'valid_from': info['not_before'],
                'valid_until': info['not_after'],
                'days_past_expiry': info['days_past_expiry'],
                'self_signed': info['self_signed'],
                'sha256': info['sha256'],
                'chain_length': len(pkt_info._tls_certs),
                'description': ('A browser would refuse this certificate. Malware '
                                'command-and-control servers often use self-signed or '
                                'long-expired ones, because nothing they talk to checks.'),
                'recommendation': ('Find the client making this connection. Software you '
                                   'trust connecting to a server like this is still worth '
                                   'questioning.'),
            },
            category="Suspicious TLS",
            cooldown_key=f"{rule}:{server}",
            hold_sec=3600,
        )]

    def _alert_from_finding(self, finding, pkt_info):
        """An alert from a LanThreatMonitor finding."""
        evidence = dict(finding.get('evidence') or {})
        evidence.setdefault('process', pkt_info.process_name or 'Unknown')
        return self._create_alert(
            finding['rule_id'], finding['severity'], finding['title'],
            finding['description'], pkt_info, evidence=evidence,
            category=finding.get('category', ''),
            cooldown_key=finding.get('cooldown_key'),
            hold_sec=finding.get('hold_sec'))

    def _alert_from_tunnel_finding(self, finding, pkt_info):
        """An alert from a DnsTunnelMonitor finding. The long-name case keeps the
        DNS-TUNNEL rule and the evidence fields the verifier reads."""
        query = finding.get('query') or finding.get('sample_query', '')
        if finding['type'] == 'long_name':
            labels = query.split('.')
            rule, title = "DNS-TUNNEL", "Possible DNS Tunneling"
            evidence = {
                'full_query': query,
                'query_length': len(query),
                'subdomain': labels[0][:80] if labels else '',
                'subdomain_length': len(labels[0]) if labels else 0,
                'encoded_length': finding['encoded_length'],
                'subdomain_entropy': finding['entropy'],
                'domain_levels': len(labels),
                'registered_domain': finding['domain'],
                'record_type': finding.get('record_type', ''),
            }
            if 'long_names_in_window' in finding:       # a sensor's (min_names)
                evidence['long_names_in_window'] = finding['long_names_in_window']
        elif finding['type'] == 'volume':
            rule, title = "DNS-TUNNEL-VOLUME", "Possible DNS Tunneling (many names)"
            evidence = {
                'registered_domain': finding['domain'],
                'distinct_names': finding['distinct_names'],
                'window_seconds': finding['window_sec'],
                'mean_encoded_length': finding['mean_encoded_length'],
                'mean_entropy': finding['mean_entropy'],
                'sample_query': query,
            }
        else:
            rule, title = "DNS-TUNNEL-TXT", "Possible DNS Tunneling (record-type rate)"
            evidence = {
                'registered_domain': finding['domain'],
                'queries_per_minute': finding['queries_per_minute'],
                'record_type': finding.get('record_type', ''),
                'sample_query': query,
            }
        evidence.update({
            'requesting_ip': finding['src_ip'],
            'process': pkt_info.process_name or 'Unknown',
            'description': finding['description'] + (
                ' DNS tunneling encodes data in DNS queries to exfiltrate information '
                'or establish covert communication channels.'),
            'recommendation': finding['recommendation'],
        })
        # The volume and rate findings repeat on every query past the threshold,
        # so they are held for ten minutes; one long name is one alert per cooldown.
        return self._create_alert(
            rule, finding['severity'], title, finding['description'], pkt_info,
            evidence=evidence, category="Exfiltration",
            cooldown_key=f"{rule}:{finding['src_ip']}:{finding['domain']}",
            hold_sec=None if finding['type'] == 'long_name' else 600)

    def _is_outbound(self, pkt_info):
        """True when traffic leaves a local host for an external destination."""
        return self._is_local_ip(pkt_info.src_ip) and not self._is_local_ip(pkt_info.dst_ip)

    def _alert_from_dns_finding(self, finding, pkt_info):
        """Turn a DnsResponseMonitor finding into an alert."""
        if finding['type'] == 'nxdomain_burst':
            return self._create_alert(
                "DNS-NXDOMAIN-BURST", finding['severity'],
                "Burst of Failed DNS Lookups (possible DGA)",
                finding['description'], pkt_info,
                evidence={
                    'requesting_ip': finding['src_ip'],
                    'failed_lookups': finding['failure_count'],
                    'window_seconds': finding['window_sec'],
                    'distinct_domains': finding['distinct_domains'],
                    'machine_generated_ratio': finding['algorithmic_ratio'],
                    'mean_name_entropy': finding['mean_entropy'],
                    'sample_domains': finding['sample_domains'],
                    'process': pkt_info.process_name or 'Unknown',
                    'description': finding['description'],
                    'recommendation': finding['recommendation'],
                },
                category="Suspicious DNS")

        if finding['type'] == 'fast_flux':
            return self._create_alert(
                "DNS-FAST-FLUX", finding['severity'],
                "Fast-Flux Hosting Detected",
                finding['description'], pkt_info,
                evidence={
                    'domain': finding['domain'],
                    'distinct_addresses': finding['address_count'],
                    'distinct_networks': finding.get('network_count'),
                    'network_owners': finding.get('network_owners') or [],
                    'ttl_seconds': finding['min_ttl'],
                    'window_seconds': finding['window_sec'],
                    'sample_addresses': finding['sample_addresses'],
                    'process': pkt_info.process_name or 'Unknown',
                    'description': finding['description'],
                    'recommendation': finding['recommendation'],
                },
                category="Suspicious DNS")
        return None

    def _get_domains_for_ip(self, ip):
        """Every name seen for an address (DNS answers and TLS server names), for
        display. Use _vouched_domains_for_ip for anything that lowers an alert."""
        return self._ip_to_domains.get(ip, set())

    def _vouched_domains_for_ip(self, ip):
        """
        The names an address may be trusted under: those a DNS answer to a query
        seen going out gave it, and a TLS server name only where the address is
        in the published ranges of the provider that owns the name. Everything
        else in _get_domains_for_ip is a claim: malware names its own server
        drive.google.com in the handshake for free.
        """
        names = set(self._ip_vouched.get(ip, ()))
        claimed = self._ip_to_domains.get(ip, set()) - names
        if claimed and self.cloud_ranges:
            owner = PROVIDER_NAMES.get(self.cloud_ranges.provider(ip) or '')
            if owner:
                names |= {n for n in claimed if _domain_matches(n, owner)}
        return names

    def _note_dns_query(self, pkt_info, now):
        if not (pkt_info.src_ip and pkt_info.dst_ip):
            return
        if len(self._dns_pending) >= _DNS_PENDING_MAX:
            self._dns_pending.pop(next(iter(self._dns_pending)))
        self._dns_pending[(pkt_info.src_ip, pkt_info.src_port, pkt_info.dst_ip,
                           pkt_info.dns_query)] = now

    def _answers_a_query(self, pkt_info):
        """This response goes back to the address and port a query for the same
        name went out from, from the server it went to. The query stays until it
        expires: the A and AAAA answers often share one socket."""
        key = (pkt_info.dst_ip, pkt_info.dst_port, pkt_info.src_ip, pkt_info.dns_query)
        return key in self._dns_pending

    def _get_connection_context(self, pkt_info):
        """Build a rich context dict for any alert, including domain info."""
        dst_domains = self._get_domains_for_ip(pkt_info.dst_ip)
        src_domains = self._get_domains_for_ip(pkt_info.src_ip)
        return {
            'connection': f"{pkt_info.src_ip}:{pkt_info.src_port} → "
                          f"{pkt_info.dst_ip}:{pkt_info.dst_port} ({pkt_info.protocol})",
            'destination_domains': list(dst_domains)[:5] if dst_domains else ['No domain — direct IP'],
            'source_domains': list(src_domains)[:5] if src_domains else [],
            'protocol': pkt_info.protocol,
            'flags': pkt_info.flags or 'none',
            'packet_size': f"{pkt_info.length} bytes",
            'payload_size': f"{pkt_info.payload_size} bytes",
            'encrypted': 'Yes (TLS/SSL)' if pkt_info.is_encrypted else 'No',
            'process': pkt_info.process_name or 'Unknown',
            'dns_query': pkt_info.dns_query if pkt_info.dns_query else None,
            'tls_sni': pkt_info.tls_sni or None,
            'tls_version': pkt_info.tls_version or None,
            'tls_ja4': pkt_info.tls_ja4 or None,
        }

    def _cached_ti_check(self, check_type, value):
        """
        Cached threat intel lookup. Avoids hitting the threat intel
        engine for the same IP/domain on every single packet.
        """
        if not value or not self.threat_intel:
            return None

        # Wall clock, not packet time: this caches the feed's answer, and the
        # feed changes in real time whatever the packets say.
        now = time.time()
        cache_key = f"{check_type}:{value}"

        # Check cache first
        if cache_key in self._ti_cache:
            result, cached_at = self._ti_cache[cache_key]
            if now - cached_at < self._ti_cache_ttl:
                return result  # Cache hit (may be None = known clean)

        # Cache miss — do the actual lookup. The newer lookups are optional on
        # the threat-intel object, so a stand-in (tests, a minimal feed) works.
        if check_type == 'ip':
            result = self.threat_intel.check_ip(value)
        elif check_type == 'domain':
            result = self.threat_intel.check_domain(value)
        elif check_type == 'url' and hasattr(self.threat_intel, 'check_url'):
            result = self.threat_intel.check_url(value)
        elif check_type == 'ja3' and hasattr(self.threat_intel, 'check_ja3'):
            result = self.threat_intel.check_ja3(value)
        elif check_type == 'nrd' and hasattr(self.threat_intel, 'check_new_domain'):
            result = self.threat_intel.check_new_domain(value)
        else:
            result = None

        # Store in cache (including None results = "this IP is clean")
        if len(self._ti_cache) >= self._ti_cache_max:
            # Evict oldest 20%
            sorted_keys = sorted(self._ti_cache, key=lambda k: self._ti_cache[k][1])
            for k in sorted_keys[:len(sorted_keys)//5]:
                del self._ti_cache[k]

        self._ti_cache[cache_key] = (result, now)
        return result

    def _create_alert(self, rule_id, severity, title, description,
                      pkt_info, evidence=None, category="", cooldown_key=None,
                      hold_sec=None):
        """
        Create an alert with cooldown deduplication and auto-enriched context.

        `cooldown_key` replaces the default rule:src:dst key when a rule knows
        better what "the same alert" means (a connection either way, a host, a
        domain). `hold_sec` suppresses repeats of that key for that long instead
        of the ordinary cooldown.
        """
        # A sensor shows an alert the way its connection went, so a reply is
        # never the other end "connecting" (src/sensor.py). Not the ones about
        # what a host sent, whichever end it is.
        if rule_id not in _ABOUT_THE_SENDER:
            pkt_info = self._oriented(pkt_info)
        now = self._now(pkt_info)
        if hold_sec:
            key = cooldown_key or f"{rule_id}:{pkt_info.src_ip}:{pkt_info.dst_ip}"
            if self._holds.get(key, -1.0) >= now:
                return None
            self._holds.put(key, now + hold_sec)
        else:
            cooldown_key = cooldown_key or f"{rule_id}:{pkt_info.src_ip}:{pkt_info.dst_ip}"
            if cooldown_key in self._alert_cooldowns:
                if 0 <= now - self._alert_cooldowns[cooldown_key] < self.cooldown_sec:
                    return None  # Suppress duplicate
            self._alert_cooldowns.put(cooldown_key, now)

        # Auto-enrich evidence with connection context
        # This gives every alert domain info, packet details, etc.
        context = self._get_connection_context(pkt_info)
        if evidence is None:
            evidence = {}

        # Merge context under the evidence — rule-specific fields take priority
        enriched = {}
        # Add context fields first (lower priority)
        for k, v in context.items():
            if v is not None:  # Skip None values
                enriched[k] = v
        # Add rule-specific evidence on top (higher priority)
        for k, v in evidence.items():
            enriched[k] = v

        # Country and network operator of the public end(s), from local files.
        if self.geoip is not None:
            try:
                for ip, prefix in ((pkt_info.src_ip, 'src'), (pkt_info.dst_ip, 'dst')):
                    for k, v in self.geoip.annotate(ip, prefix).items():
                        enriched.setdefault(k, v)
            except Exception as e:
                logger.debug("GeoIP enrichment failed: %s", e)

        return Alert(
            timestamp=pkt_info.timestamp if self.offline else None,
            rule_id=rule_id,
            severity=severity,
            title=title,
            description=description,
            src_ip=pkt_info.src_ip,
            dst_ip=pkt_info.dst_ip,
            src_port=pkt_info.src_port,
            dst_port=pkt_info.dst_port,
            protocol=pkt_info.protocol,
            evidence=enriched,
            category=category,
        )

    def get_stats(self):
        stats = {
            'enabled': self.enabled,
            'alerts_generated': self.alerts_generated,
            'packets_inspected': self.total_packets_inspected,
            'tracked_sources': len(self._port_access),
            'arp_entries': len(self.lan._arp),
            'threat_intel_hits': self.threat_intel_hits,
            'tls_fingerprints_seen': len(self._ja4_seen),
            'dns': self.dns_monitor.get_stats(),
            'dns_tunnel': self.dns_tunnel.get_stats(),
            'lan': self.lan.get_stats(),
            'cloud_range_exemptions': self.cloud_exempted,
            'certificates_checked': self.certificates_checked,
        }
        if self.geoip is not None:
            stats['geoip'] = self.geoip.get_stats()
        if self.threat_intel:
            stats['threat_intel'] = self.threat_intel.get_stats()
        if self.sensor is not None:
            stats['sensor'] = self.sensor.get_stats()
        return stats

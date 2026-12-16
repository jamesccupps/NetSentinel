"""
Network packet capture engine using Scapy.
Captures packets, extracts metadata, and feeds them to the analysis pipeline.
"""

import inspect
import ipaddress
import re
import socket
import sys
import threading
import time
import logging
from collections import OrderedDict, defaultdict, deque
from ctypes import byref

from src.activity import HEAD_BYTES
from src.sensor import (
    UDP_IDLE_SEC, ConnectionTracker, PublishedServices, sensor_mode,
    transport_payload_length,
)
from src.tls_inspect import (
    ClientHelloReassembler, QuicHelloReassembler, looks_like_quic,
)
from src.tls_certs import ServerHandshakeReassembler

logger = logging.getLogger("NetSentinel.Capture")

try:
    from scapy.all import (
        sniff, conf,
        IP, IPv6, TCP, UDP, ICMP, DNS, ARP, Ether
    )
    from scapy.packet import NoPayload
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    NoPayload = ()
    logger.warning("Scapy not available. Install with: pip install scapy")

try:
    # Separate from the import above so a stub scapy (tests) still loads the rest.
    from scapy.all import AsyncSniffer
except ImportError:
    AsyncSniffer = None

# Cap on the per-flow list of names looked up, which used to grow without limit
# for a long-lived DNS flow (every query to the resolver shares one flow).
MAX_FLOW_DNS_QUERIES = 64

_HTTP_METHODS = (b'GET ', b'POST ', b'HEAD ', b'PUT ', b'DELETE ', b'OPTIONS ',
                 b'PATCH ')
_HTTP_HEADER_LIMIT = 4096


def parse_http_request(payload):
    """
    (method, host, path) from the start of a plaintext HTTP request, or None.

    Only the request line and Host header, read from the first few KB. Values are
    reduced to printable ASCII so a crafted request cannot carry control
    characters into alerts.
    """
    if not payload or not payload.startswith(_HTTP_METHODS):
        return None
    head = payload[:_HTTP_HEADER_LIMIT]
    line_end = head.find(b'\r\n')
    if line_end < 0:
        line_end = head.find(b'\n')
    if line_end < 0:
        return None
    parts = head[:line_end].split(b' ')
    if len(parts) < 3 or not parts[2].startswith(b'HTTP/'):
        return None
    method = parts[0].decode('ascii', 'replace')
    target = parts[1][:2048]
    host = b''
    lower = head.lower()
    idx = lower.find(b'\nhost:')
    if idx >= 0:
        end = head.find(b'\n', idx + 1)
        host = head[idx + 6:end if end >= 0 else len(head)].strip()
    if target.startswith((b'http://', b'https://')):
        # Absolute form, as sent to a proxy: the host is in the target.
        rest = target.split(b'://', 1)[1]
        slash = rest.find(b'/')
        host = host or (rest[:slash] if slash >= 0 else rest)
        target = rest[slash:] if slash >= 0 else b'/'

    def _clean(value, limit):
        text = value.decode('ascii', 'replace')[:limit]
        return ''.join(c for c in text if 32 < ord(c) < 127)

    host = _clean(host, 253).lower()
    path = _clean(target, 2048)
    if not path.startswith('/'):
        return None
    return method, host, path


# DNS and mDNS: small, and the lookups name what comes next.
_NAME_PORTS = frozenset({53, 5353, 5355})

# Bulk shed over the cap is added up per flow, and this often one packet of each
# flow is handed to the rules standing for the rest (CaptureEngine._report_shed).
SHED_REPORT_SEC = 1.0
# Flows held between reports; past it they are reported early.
MAX_SHED_FLOWS = 1024


def _sheddable(info):
    """
    Whether a packet is the one to skip when analysis is over its cap: a full
    data segment that told extraction nothing. Handshakes, lookups, requests,
    server names and certificates are what the rules read; the middle of a
    download is not.
    """
    if info.protocol not in ('TCP', 'UDP') or info.payload_size < 512:
        return False
    if info.protocol == 'TCP' and any(f in (info.flags or '') for f in 'SFR'):
        return False
    if info.src_port in _NAME_PORTS or info.dst_port in _NAME_PORTS:
        return False
    return not (info.tls_sni or info.tls_ja3 or info.http_method or info.app_protocol
                or info.dns_query or info._tls_certs)


# IPv6 extension headers, by next-header number: hop-by-hop options, routing,
# fragment, authentication, destination options, mobility, HIP and Shim6.
_IPV6_EXTENSION_HEADERS = frozenset({0, 43, 44, 51, 60, 135, 139, 140})


def _icmpv6_message(ip_layer):
    """
    The ICMPv6 message an IPv6 packet carries, or None: straight after the IPv6
    header, or behind its extension headers. Only the first was looked at, so a
    router advertisement behind a Hop-by-Hop or Destination Options header was
    "IPv6/Other" and the rogue-router rule never saw it. Hosts accept those,
    and it is how RA Guard on a switch is got round (RFC 7113). A fragment
    that is not the first holds the middle of a message, not its type.
    """
    nh, body = ip_layer.nh, ip_layer.payload
    for _ in range(8):                  # a real chain is one or two headers
        if nh == 58:
            return body
        if nh not in _IPV6_EXTENSION_HEADERS or (nh == 44 and getattr(body, 'offset', 0)):
            return None
        nh, body = getattr(body, 'nh', None), getattr(body, 'payload', None)
    return None


def _neighbor_advert(body):
    """
    (target address, target link-layer address or '', Override flag) from a
    neighbor advertisement (RFC 4861 4.4), or None. Read from the message's
    bytes, which every byte of is the sender's to choose, so a short one or
    a bad option ends the reading rather than raising.
    """
    try:
        data = bytes(body)
    except Exception:
        return None
    if len(data) < 24 or data[0] != 136:
        return None
    lladdr = ''
    pos = 24
    for _ in range(16):
        if pos + 8 > len(data) or data[pos + 1] == 0:
            break
        if data[pos] == 2 and data[pos + 1] == 1:
            lladdr = ':'.join(f'{b:02x}' for b in data[pos + 2:pos + 8])
            break
        pos += data[pos + 1] * 8
    return str(ipaddress.IPv6Address(data[8:24])), lladdr, bool(data[4] & 0x20)


# STUN's magic cookie (RFC 5389), four bytes into every message. Cloudflare's
# TURN servers listen on UDP 53 among other ports, and Scapy reads anything on
# port 53 as DNS: a camera recorder's TURN keepalives came out as 82-character
# "names" under cloudflare.com with NUL bytes in them, HIGH "DNS Tunneling".
_STUN_COOKIE = b'\x21\x12\xa4\x42'
# A host name holds no control characters; a "name" that does was read out of
# something that is not DNS.
_CONTROL_CHARS = re.compile(r'[\x00-\x1f\x7f]')


def _not_dns(payload):
    """A STUN message on DNS's port (network sensor mode)."""
    return len(payload) >= 20 and payload[4:8] == _STUN_COOKIE


def _clear_dns(info):
    info.dns_query = info.dns_response = ''
    info.dns_qtype = 0
    info.dns_rcode = info.dns_ttl = -1
    info.dns_answers = ()


# A frame handed over again this soon, byte for byte, is the adapter's copy
# of one delivery (DuplicateFrames). A sender's own repeat comes far later: a
# retransmission after 200 ms at the least, an ARP or a multicast announcement
# after a second.
DUPLICATE_WINDOW_SEC = 0.003
# Frames are told apart by this much of their start (the addresses, the IP ID
# and checksum, the ports and sequence numbers, and a few bytes more) and of
# their end. Only two that agree in both are compared all through, so the cost
# does not grow with the frame.
_DUPLICATE_PREFIX = 96
_DUPLICATE_SUFFIX = 32
# Frames held per generation, should the clock not move.
_DUPLICATE_HELD = 128


class DuplicateFrames:
    """
    The frames an adapter delivers more than once.

    A driver or filter in the adapter's stack, or a mirror port that copies
    both directions, hands the capture one frame two or three times,
    microseconds apart: a capture from the owner's docked laptop held each SYN
    about 2.8 times. Each copy was counted, so SYN floods, ICMP floods and
    failed connections came to two or three times what happened, the byte
    counters with them, and one stale ARP announcement seen twice met
    ARP-SPOOF's "claimed twice".

    seen() says whether these bytes were delivered within the window, and
    remembers them if not. The window runs from the copy that was let through,
    never from one that was dropped, so a flood of one frame over and over is
    thinned to one a window, not hidden. Two generations of a window each: a
    frame is found for at least one window and forgotten after two.
    """

    __slots__ = ('window', '_new', '_old', '_turned')

    def __init__(self, window=DUPLICATE_WINDOW_SEC):
        self.window = window
        self._new, self._old = {}, {}
        self._turned = 0.0

    def seen(self, raw, when):
        key = (raw[:_DUPLICATE_PREFIX], raw[-_DUPLICATE_SUFFIX:])
        new = self._new
        held = new.get(key) or self._old.get(key)
        if held is not None and abs(when - held[0]) <= self.window and held[1] == raw:
            return True
        if not 0 <= when - self._turned < self.window or len(new) >= _DUPLICATE_HELD:
            self._old, self._new = new, {}
            self._turned = when
            new = self._new
        new[key] = (when, raw)
        return False


def driver_statistics(sock):
    """
    (received, dropped) as the capture driver counts them for a listen socket
    since it was opened, or None when it cannot say.

    libpcap's pcap_stats(), which Npcap's wpcap.dll provides too: packets the
    driver received for this handle, and those it could not keep because its
    buffer was full (this program was not reading fast enough) or the adapter
    lost them. Scapy binds the call (scapy.libs.winpcapy) and never makes it;
    its libpcap sockets keep the handle at .pcap_fd.pcap. Never imported from
    here: where Scapy uses its own sockets instead (Linux by default), loading
    the binding would go looking for libpcap.

    Only for a socket that is open, from the thread that will close it: the
    handle is freed memory after that.
    """
    handle = getattr(getattr(sock, 'pcap_fd', None), 'pcap', None)
    pcap = sys.modules.get('scapy.libs.winpcapy')
    if not handle or pcap is None:
        return None
    try:
        stat = pcap.pcap_stat()
        if pcap.pcap_stats(handle, byref(stat)) != 0:
            return None
        return int(stat.ps_recv), int(stat.ps_drop) + int(stat.ps_ifdrop)
    except Exception:
        return None


def _looks_like_stratum(payload):
    """Plaintext Stratum (mining pool JSON-RPC): cheap enough for the packet path."""
    if not payload or payload[:1] != b'{':
        return False
    head = payload[:512]
    return (b'"mining.' in head or
            (b'"method"' in head and b'"login"' in head and b'"agent"' in head))

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False


class PacketInfo:
    """Structured packet metadata extracted from raw capture."""
    __slots__ = [
        'timestamp', 'src_ip', 'dst_ip', 'src_port', 'dst_port',
        'protocol', 'length', 'flags', 'payload_size', 'ttl',
        'dns_query', 'dns_response', 'is_encrypted', 'raw_summary',
        'src_mac', 'dst_mac', 'process_name', 'process_pid',
        'tls_sni', 'tls_ja3', 'tls_ja4', 'tls_version',
        'dns_rcode', 'dns_ttl', 'dns_answers', 'dns_qtype',
        'arp_op', 'arp_hwsrc', 'icmp_type', 'nd_advert',
        'http_method', 'http_host', 'http_path', 'app_protocol',
        'sample_weight', 'server_port', 'account_only',
        '_raw_payload', '_tls_certs', '_initiator', '_opens', '_conn', '_head',
    ]

    def __init__(self):
        self.timestamp = time.time()
        self.src_ip = ""
        self.dst_ip = ""
        self.src_port = 0
        self.dst_port = 0
        self.protocol = ""
        self.length = 0
        self.flags = ""
        self.payload_size = 0
        self.ttl = 0
        self.dns_query = ""
        self.dns_response = ""
        self.is_encrypted = False
        self.raw_summary = ""
        self.src_mac = ""
        self.dst_mac = ""
        self.process_name = ""
        self.process_pid = 0
        # Recovered from the (plaintext) TLS ClientHello. For encrypted traffic this
        # is the only destination name and client identity available.
        self.tls_sni = ""
        self.tls_ja3 = ""
        self.tls_ja4 = ""
        self.tls_version = ""
        # DNS response detail. Responses previously carried only a single rdata
        # string and no question name, so nothing could correlate an answer with
        # what was asked or notice that it failed.
        self.dns_rcode = -1        # -1 = not a response; 0 = NOERROR, 3 = NXDOMAIN
        self.dns_ttl = -1          # Lowest TTL across the answers
        self.dns_answers = ()      # Every rdata in the answer section
        self.dns_qtype = 0         # Question type: 1 = A, 16 = TXT, 28 = AAAA ...
        # ARP sender detail from the ARP payload itself. The Ethernet source is
        # the frame's sender, which a proxy or a spoofing tool can make differ.
        self.arp_op = 0            # 1 = who-has (request), 2 = is-at (reply)
        self.arp_hwsrc = ""
        self.icmp_type = -1        # ICMP or ICMPv6 type (134 = router advertisement)
        # A neighbor advertisement's (target, target link-layer address or '',
        # Override flag): IPv6's ARP reply, which the rules pin as ARP's.
        self.nd_advert = None
        # Plaintext HTTP request line, for exact-URL threat matching.
        self.http_method = ""
        self.http_host = ""
        self.http_path = ""
        self.app_protocol = ""     # 'http' or 'stratum' when recognised in the payload
        # How many packets this one stands for: under adaptive sampling only one in
        # N reaches the rules, so byte-counting rules scale by this. With
        # account_only, how many of its own flow's shed packets, itself included.
        self.sample_weight = 1
        # The port of the end that accepted the connection, 0 if unknown (see
        # TcpRoles), or for UDP of the end the first packet went to (UdpRoles).
        # Rules that name a service by its port go by this one. In network
        # sensor mode both come from src/sensor.py: ConnectionTracker.
        self.server_port = 0
        # Bulk data past the analysis cap: counted to its flow, not inspected.
        # The rules see one such packet a flow each second, whose sample_weight
        # stands for the rest, so what they add up stays whole.
        self.account_only = False
        self._raw_payload = None
        self._tls_certs = ()       # DER certificates from a TLS <= 1.2 server flight
        # Network sensor mode only (ConnectionTracker): 1 from the end that started
        # the connection, -1 from the other, 0 unknown; whether this is that end's
        # first packet; and the connection, with what each end has sent.
        self._initiator = 0
        self._opens = False
        self._conn = None
        # The payload's first bytes, while network use is recorded (src/activity.py).
        self._head = b''

    def to_dict(self):
        return {attr: getattr(self, attr) for attr in self.__slots__ if not attr.startswith('_')}

    @property
    def domain(self):
        """Best available destination name: the TLS SNI, else the DNS query."""
        return self.tls_sni or self.dns_query

    @property
    def flow_key(self):
        """Bidirectional flow key."""
        ips = tuple(sorted([self.src_ip, self.dst_ip]))
        ports = tuple(sorted([self.src_port, self.dst_port]))
        return (ips[0], ips[1], ports[0], ports[1], self.protocol)

    def __repr__(self):
        return (f"<Packet {self.protocol} {self.src_ip}:{self.src_port} -> "
                f"{self.dst_ip}:{self.dst_port} len={self.length}>")


class NetworkFlow:
    """Tracks a bidirectional network conversation."""

    def __init__(self, flow_key):
        self.flow_key = flow_key
        self.start_time = time.time()
        self.last_seen = self.start_time
        self.packet_count = 0
        self.byte_count = 0
        self.payload_bytes = 0
        self.src_packets = 0
        self.dst_packets = 0
        self.flags_seen = set()
        self.inter_arrival_times = deque(maxlen=500)
        self._last_packet_time = self.start_time
        self.dns_queries = deque(maxlen=MAX_FLOW_DNS_QUERIES)
        self.is_established = False
        self.syn_count = 0
        self.rst_count = 0
        self.fin_count = 0

    def add_packet(self, pkt_info: PacketInfo):
        now = time.time()
        self.last_seen = now
        self.packet_count += 1
        self.byte_count += pkt_info.length
        self.payload_bytes += pkt_info.payload_size

        iat = now - self._last_packet_time
        if iat > 0:
            self.inter_arrival_times.append(iat)
        self._last_packet_time = now

        if pkt_info.flags:
            self.flags_seen.add(pkt_info.flags)
            if 'S' in pkt_info.flags and 'A' not in pkt_info.flags:
                self.syn_count += 1
            if 'R' in pkt_info.flags:
                self.rst_count += 1
            if 'F' in pkt_info.flags:
                self.fin_count += 1
            if 'SA' in pkt_info.flags or ('S' in pkt_info.flags and 'A' in pkt_info.flags):
                self.is_established = True

        if pkt_info.src_ip == self.flow_key[0]:
            self.src_packets += 1
        else:
            self.dst_packets += 1

        if pkt_info.dns_query:
            self.dns_queries.append(pkt_info.dns_query)

    @property
    def duration(self):
        return max(self.last_seen - self.start_time, 0.001)

    @property
    def bytes_per_sec(self):
        return self.byte_count / self.duration

    @property
    def packets_per_sec(self):
        return self.packet_count / self.duration

    @property
    def avg_packet_size(self):
        return self.byte_count / max(self.packet_count, 1)

    @property
    def direction_ratio(self):
        total = self.src_packets + self.dst_packets
        return self.src_packets / max(total, 1)


class TcpRoles:
    """
    Which end of each TCP connection is the server.

    A rule that names a service by its port number has to look at the server's
    port. This computer's outgoing connections used local ports from 1024 up
    (Windows can be set that way), so a reply from Google to local port 5900 was
    an "Unencrypted VNC Service" here, and one from a Raspberry Pi to 9050 was Tor.

    The handshake says it: a SYN goes to the server, a SYN-ACK comes from it.
    For a connection already open when capture started, this computer's own end
    is the server only if something listens on that port. Otherwise, as for a
    connection between two other hosts joined mid-way, it is unknown (0), and
    rules keep their old reading of both ports.
    """

    def __init__(self, max_connections=50000):
        self._servers = OrderedDict()     # connection key -> server's (ip, port)
        self._max = max_connections

    def server_port(self, info, local_ips=(), listening=()):
        a, b = (info.src_ip, info.src_port), (info.dst_ip, info.dst_port)
        key = (a, b) if a <= b else (b, a)
        flags = info.flags or ''
        server = None
        if 'S' in flags:
            server = a if 'A' in flags else b
        elif key in self._servers:
            self._servers.move_to_end(key)
            return self._servers[key][1]
        elif info.src_ip in local_ips:
            server = a if info.src_port in listening else b
        elif info.dst_ip in local_ips:
            server = b if info.dst_port in listening else a
        if server is None:
            return 0
        self._servers[key] = server
        self._servers.move_to_end(key)
        while len(self._servers) > self._max:
            self._servers.popitem(last=False)
        return server[1]


class UdpRoles:
    """
    Which end of each UDP exchange is the server: the one the first packet
    went to.

    UDP has no handshake to say it, and server_port stayed 0 for it, which the
    rules read as "either port may be the service". A DNS answer from a public
    resolver's port 53 to this computer's own port 65535 was a HIGH "Connection
    to known bad port 65535": on the default list, and inside the range Windows
    picks its own ports from.

    Whoever sends first is asking, which is also how a sensor's
    ConnectionTracker settles a UDP exchange between two ports of a kind. One
    quiet for UDP_IDLE_SEC is over, and the next packet between the two ends
    decides again. An exchange joined mid-way (capture started late) can be
    read backwards until then, which leaves its packets judged as they all
    were before. Bounded like TcpRoles, and it lets go of what went quiet.
    """

    def __init__(self, max_flows=20000):
        self._flows = OrderedDict()       # (end, end) -> [server's port, last packet]
        self._max = max_flows

    def server_port(self, info):
        a, b = (info.src_ip, info.src_port), (info.dst_ip, info.dst_port)
        key = (a, b) if a <= b else (b, a)
        now = info.timestamp
        flows = self._flows
        flow = flows.get(key)
        if flow is not None and now - flow[1] <= UDP_IDLE_SEC:
            flow[1] = now
            flows.move_to_end(key)
            return flow[0]
        flows[key] = [b[1], now]
        flows.move_to_end(key)
        # Each new exchange lets go of up to two that have ended, so the table
        # holds about what the last two minutes did, not the most it may.
        for _ in range(2):
            oldest = next(iter(flows.values()))
            if now - oldest[1] <= UDP_IDLE_SEC and len(flows) <= self._max:
                break
            flows.popitem(last=False)
        return b[1]


# Map port numbers to process (Windows)
_port_process_cache = {}
# The same by (port, 'TCP'|'UDP'): a TCP and a UDP socket on one port number
# are different programs as often as not.
_port_process_by_proto = {}
_port_cache_time = 0
_PORT_CACHE_TTL = 2  # seconds between full psutil enumerations
# Refreshed with it, for TcpRoles: this computer's addresses and listening ports.
_local_addresses = frozenset()
_listening_ports = frozenset()
# (local port, remote address) -> (process name, pid, last seen), for a few
# minutes after the connection is gone: the gateway's report of a connection
# from here arrives over syslog after the fact (process_for_connection).
_recent_connections = {}
_RECENT_CONNECTION_SEC = 300


def _refresh_port_process_map(force=False):
    """Build a map of local ports to process names using psutil."""
    global _port_process_cache, _port_cache_time, _local_addresses, _listening_ports
    global _recent_connections, _port_process_by_proto
    if not PSUTIL_AVAILABLE:
        return
    now = time.time()
    if not force and now - _port_cache_time < _PORT_CACHE_TTL:
        return
    try:
        new_map, by_proto, listening = {}, {}, set()
        recent = {key: seen for key, seen in _recent_connections.items()
                  if now - seen[2] < _RECENT_CONNECTION_SEC}
        for conn in psutil.net_connections(kind='inet'):
            if conn.laddr and conn.status == psutil.CONN_LISTEN:
                listening.add(conn.laddr.port)
            if conn.laddr and conn.pid:
                try:
                    proc = psutil.Process(conn.pid)
                    new_map[conn.laddr.port] = (proc.name(), conn.pid)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                kind = getattr(conn, 'type', None)
                if kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    proto = 'TCP' if kind == socket.SOCK_STREAM else 'UDP'
                    by_proto[(conn.laddr.port, proto)] = new_map[conn.laddr.port]
                if conn.raddr:
                    recent[(conn.laddr.port, conn.raddr.ip)] = (new_map[conn.laddr.port][0],
                                                               conn.pid, now)
        _port_process_cache = new_map
        _port_process_by_proto = by_proto
        _recent_connections = recent
        _listening_ports = frozenset(listening)
        _local_addresses = frozenset(
            a.address.split('%')[0] for addrs in psutil.net_if_addrs().values()
            for a in addrs if a.family in (socket.AF_INET, socket.AF_INET6))
        _port_cache_time = now
    except Exception:
        pass


def _get_process_for_port(port):
    """Look up which process owns a given local port. Pure dict read — no syscalls."""
    return _port_process_cache.get(port, ("", 0))


def _process_for_packet(info):
    """
    (name, pid) of the program at this PC's end of a packet, or ('', 0). Dict
    reads only.

    By this PC's own end: on a mirror port or in promiscuous mode, a packet
    between two other hosts whose port matched a local program's was put down
    to that program, and the IOC scanner could then call it a suspicious
    process and count uploads against it (outside review, 2026-11-14, N9).
    The exact connection first, the local port with the remote address, since
    Windows soon reuses a port for another program; then the port and the
    protocol; then the port.
    """
    local = _local_addresses
    src, dst = (info.src_ip or '').split('%')[0], (info.dst_ip or '').split('%')[0]
    if src in local:
        port, remote = info.src_port, dst
    elif dst in local:
        port, remote = info.dst_port, src
    else:
        return ("", 0)
    if not port:
        return ("", 0)
    seen = _recent_connections.get((port, remote))
    if seen:
        return seen[0], seen[1]
    by_proto = _port_process_by_proto.get((port, info.protocol))
    if by_proto:
        return by_proto
    return _port_process_cache.get(port, ("", 0))


def process_for_connection(local_port, remote_ip, refresh=True):
    """
    (process name, pid) of what had this local port connected to remote_ip
    in the last few minutes, or None. Both, because Windows reuses a port for
    another program's connection soon after. refresh looks at the connections
    open now as well: NetSentinel may not be monitoring.
    """
    if refresh:
        _refresh_port_process_map(force=True)
    seen = _recent_connections.get((local_port, remote_ip))
    return (seen[0], seen[1]) if seen else None


def _process_map_refresher(stop):
    """
    Keep the port->process map warm from a background thread.

    psutil.net_connections() takes tens of milliseconds and used to run inline in the
    capture callback, stalling packet capture every couple of seconds.

    `stop` is the run's threading.Event, so the thread exits as soon as that run
    ends instead of after its next sleep — or, after a quick restart, never.
    """
    while not stop.is_set():
        try:
            _refresh_port_process_map(force=True)
        except Exception as e:
            logger.debug("Process map refresh error: %s", e)
        stop.wait(_PORT_CACHE_TTL)


# Ports where raw payloads are extracted for credential scanning.
# Defined at module level to avoid rebuilding the set on every packet.
# A plain HTTP request is kept on any port as well (_inspect_payload), so an
# HTTP service does not need to be listed here for its logins to be read.
_CREDENTIAL_PORTS = frozenset({
    # Classic insecure protocols
    21, 23, 25, 69, 80, 110, 143, 161, 162, 389,
    445, 513, 514, 587,
    # Network discovery (DHCP, mDNS, LLMNR)
    67, 68, 5353, 5355,
    # Databases (often no TLS)
    1433, 1521, 3306, 5432, 6379, 9042, 27017,
    # Search / cache / message (no auth by default)
    9200, 11211, 5672, 15672,
    # VoIP / streaming / IoT
    554, 1883, 5060, 5061,
    # Remote access
    5900, 5901, 5800,
    # File sharing / sync
    873, 2049,
    # HTTP alternatives (dev servers, admin panels)
    3000, 4200, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9090,
    # Network services
    1812, 1813,
    # Industrial / SCADA
    502, 47808,
    # Parking systems (cleartext XML on control channels)
    31769,
    # Printers
    515, 631, 9100,
    # IRC / chat
    6667, 6668, 6669,
    # CouchDB
    5984,
    # NetBIOS name service and IPv6 DHCP, for the LAN-attack checks
    137, 546, 547,
})


# Ports where a TLS handshake is expected. The ClientHello on these is parsed for
# SNI and JA3/JA4 — the payload itself stays opaque, but the handshake is not.
_TLS_PORTS = frozenset({
    443, 465, 563, 636, 853, 989, 990, 993, 995,
    1443, 2083, 2087, 2096, 4443, 5061, 5986,
    8443, 8883, 9443, 10443,
})


def _iter_dns_records(section, count):
    """
    Yield the records in a DNS section.

    Scapy changed the representation: 2.7 exposes an iterable list, while older
    releases chain records through .payload. Supporting only the chain silently
    returned just the first answer on 2.7 — enough to look like it worked.
    """
    if section is None:
        return

    # Scapy 2.7 wraps the section in a list subclass that ALSO proxies attribute
    # access to its first element, so `hasattr(section, 'rdata')` is true either
    # way and cannot be used to tell the two representations apart. isinstance
    # against list can.
    if isinstance(section, list):
        yield from section
        return

    record = section
    for _ in range(max(int(count or 0), 1)):
        if record is None or type(record).__name__ == 'NoPayload':
            return
        yield record
        record = getattr(record, 'payload', None)


# ─── Which adapter to capture ───────────────────────────────────────────────
# A documentation address (RFC 5737). Connecting a UDP socket to it sends
# nothing; it only asks the OS which of this PC's addresses it would send from.
_ROUTE_PROBE = '192.0.2.1'
# Monitoring this long without a packet is reported on both dashboards.
NO_PACKETS_WARN_SEC = 120


def routed_source_address(probe=_ROUTE_PROBE):
    """This PC's address on the route the OS uses for the internet, with its
    own metrics, or '' when there is no such route."""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect((probe, 9))
        return sock.getsockname()[0]
    except OSError:
        return ''
    finally:
        if sock is not None:
            sock.close()


def _flag_text(iface):
    try:
        return str(getattr(iface, 'flags', '') or '').upper()
    except Exception:
        return ''


def is_wireless(iface):
    """A Wi-Fi adapter. Npcap flags one WIRELESS; its name says so otherwise."""
    if iface is None or isinstance(iface, str):
        return False
    if 'WIRELESS' in _flag_text(iface):
        return True
    text = f"{getattr(iface, 'name', '')} {getattr(iface, 'description', '')}".lower()
    return any(word in text for word in ('wi-fi', 'wifi', 'wireless', 'wlan', '802.11'))


def interface_with_address(ifaces, address):
    """The connected adapter holding this IPv4 address, or None."""
    for iface in ifaces:
        try:
            addresses = (getattr(iface, 'ips', None) or {}).get(4) or ()
        except Exception:
            continue
        if address in addresses and 'DISCONNECTED' not in _flag_text(iface):
            return iface
    return None


def _iface_key(iface):
    """What tells two adapters apart: Scapy's objects carry a GUID on Windows."""
    if iface is None or isinstance(iface, str):
        return iface
    return (getattr(iface, 'guid', None) or getattr(iface, 'network_name', None)
            or getattr(iface, 'name', None) or str(iface))


def _iface_label(iface):
    if iface is None:
        return 'no adapter'
    return str(getattr(iface, 'name', '') or iface)


class CaptureEngine:
    """
    Core packet capture engine.
    Uses a queue-based architecture to decouple capture from processing.
    Capture thread → Queue → Worker thread(s) → Callbacks
    
    This prevents heavy processing (IDS, threat intel) from blocking
    the kernel capture buffer, which causes network lag and drops.
    """

    def __init__(self, config, packet_callback=None, raw_packet_callback=None):
        self.config = config
        self.packet_callback = packet_callback
        self.raw_packet_callback = raw_packet_callback  # For PCAP writer
        # Told of every packet, before sampling (src/activity.py: network use).
        # Set, the payload's first bytes are kept for it too.
        self.observer = None
        self._running = False
        # Each run gets its own stop event, and every thread of that run waits on
        # it. One shared flag let a quick stop()+start() revive the old run's
        # threads beside the new ones.
        self._stop_event = threading.Event()
        self._stop_event.set()
        self._lifecycle_lock = threading.Lock()
        self._sniffer = None
        self._thread = None
        # The adapter the sniffer runs on, since when, and the packet count then.
        self._capture_iface = None
        self._sniffer_started = 0.0
        self._packets_at_sniffer_start = 0
        self._no_packets_logged = False
        self._lock = threading.Lock()

        # Handshakes that span packets, joined per flow (bounded; see each class).
        self._hello_reassembler = ClientHelloReassembler()
        self._quic_reassembler = QuicHelloReassembler()
        self._cert_reassembler = ServerHandshakeReassembler()
        self._tcp_roles = TcpRoles()
        self._udp_roles = UdpRoles()
        self._stats_lock = threading.Lock()  # Lightweight lock for rate calculations

        # Queue-based processing: capture thread enqueues, worker dequeues
        import queue
        self._packet_queue = queue.Queue(maxsize=2000)
        self._dropped_packets = 0       # not analysed at all: the two below
        self._dropped_cap = 0           # over twice max_pps
        self._dropped_queue = 0         # the queue was full
        self._shed_packets = 0          # bulk data over max_pps: counted, not inspected
        self._duplicates = DuplicateFrames()
        self._duplicate_frames = 0      # the adapter's second and third copies
        # Shed bulk not yet reported to the rules, by flow and direction:
        # [the flow's first shed packet, payload bytes shed after it].
        self._shed_flows = {}
        self._shed_since = 0.0
        self._callback_errors_seen = set()
        # The listen socket each capture thread opened, for the driver's own
        # counts. Per thread: only the thread that will close a handle may read it.
        self._capture_local = threading.local()
        self._driver_received = 0
        self._driver_dropped = 0

        # Sampling: under load, only process 1 in N packets for IDS
        # (stats always count everything)
        self._sample_rate = 1  # 1 = process all, 2 = every other, etc.
        self._sample_counter = 0
        self._load_check_interval = 2  # seconds
        self._last_load_check = 0

        # Flow tracking
        self.flows = {}
        self.flow_timeout = config.get('analysis', 'flow_timeout_sec', default=120)
        self.max_flows = config.get('analysis', 'max_flows_tracked', default=50000)

        # Network sensor mode (a mirror port): which end started each connection,
        # in place of TcpRoles, which goes by this computer's own addresses.
        self._connections = None
        if sensor_mode(config) == 'network':
            self._connections = ConnectionTracker(
                self.max_flows, servers=PublishedServices(
                    config.get('sensor', 'published_services', default=[])))
            logger.info("Network sensor mode: connections are followed from both ends.")

        # Statistics
        self.stats = {
            'packets_captured': 0,
            'bytes_captured': 0,
            'flows_active': 0,
            'packets_per_sec': 0,
            'bytes_per_sec': 0,
            'start_time': 0,
            'protocols': defaultdict(int),
            'top_talkers': defaultdict(int),
            'dns_queries': deque(maxlen=1000),
            'packets_dropped': 0,
            # Why: over twice the analysis cap, or a full queue. One number
            # could not say which, and the cap was the cause.
            'packets_dropped_cap': 0,
            'packets_dropped_queue': 0,
            # Bulk data over the cap, counted to its flow and not inspected.
            'packets_shed': 0,
            # Copies of a frame the adapter delivered again within milliseconds
            # (DuplicateFrames): dropped on arrival, in no other count here.
            'packets_duplicate': 0,
            # Packets adaptive sampling kept from the rules. Counted apart from
            # drops: they were captured and tracked, just not inspected.
            'packets_sampled_out': 0,
            'sample_rate': 1,
            # The capture driver's own counts (driver_statistics): what it
            # received, and what it lost before this program read it, which no
            # counter above can see. None until the driver has been asked, and
            # for good where it cannot be (Scapy's own sockets on Linux).
            'packets_driver_received': None,
            'packets_driver_dropped': None,
        }
        self._sampled_out = 0
        self._pps_counter = 0
        self._bps_counter = 0
        self._last_rate_calc = 0
        # Atomic counters for capture thread (avoid lock contention)
        self._atomic_packets = 0
        self._atomic_bytes = 0

        # Interface
        self.interface = config.get('capture', 'interface', default='auto')

        # Hard PPS cap: never enqueue more than this many packets per second
        # Prevents CPU saturation during heavy traffic (browsing, streaming)
        self._max_pps = config.get('capture', 'max_pps', default=2000)
        self.stats['max_pps'] = self._max_pps
        self._pps_window_count = 0      # sent on for inspection this second
        self._pps_window_start = 0

        # Watchdog: auto-restart capture if it dies
        self._restart_count = 0
        self._max_restarts = 10

        # Set when capture failed for a reason restarting cannot fix.
        self._fatal_capture_error = False
        # Why the watchdog stopped restarting the capture, or ''. is_running
        # stays true (the run is not over until Stop), so the status said
        # Monitoring while nothing was captured; capture_problem says this.
        self._capture_stopped = ''

        # Declared up front so the watchdog can never touch an undefined attribute.
        self._worker_thread = None
        self._cleanup_thread = None
        self._watchdog_thread = None
        self._procmap_thread = None

    def _select_interface(self):
        """Auto-detect the best network interface."""
        if not SCAPY_AVAILABLE:
            return None
        if self.interface != 'auto':
            return self.interface
        try:
            iface = self._routed_interface()
            logger.info("Auto-selected interface: %s", iface)
            return iface
        except Exception as e:
            logger.error("Could not auto-detect interface: %s", e)
            return None

    def _routed_interface(self, reload=True):
        """
        The adapter the OS sends internet traffic through, by asking it which
        address it would send from. Scapy's conf.iface is worked out once, when
        Scapy loads, and by its own reading of the routes: a docked laptop
        captured its Wi-Fi, which carried none of the traffic, through Stop
        and Start. `reload` reads the adapters again when none holds the
        address (one connected since Scapy loaded); the dashboards pass False.
        """
        source = routed_source_address()
        ifaces = getattr(conf, 'ifaces', None)
        if source and ifaces is not None:
            found = interface_with_address(list(ifaces.values()), source)
            if found is None and reload:
                try:
                    ifaces.reload()
                except Exception as e:
                    logger.debug("Could not read the adapters again: %s", e)
                found = interface_with_address(list(ifaces.values()), source)
            if found is not None:
                return found
        return conf.iface

    def _iface_object(self, iface):
        """Scapy's adapter for a name from capture.interface, when it knows one."""
        if not isinstance(iface, str):
            return iface
        ifaces = getattr(conf, 'ifaces', None)
        for candidate in (ifaces.values() if ifaces is not None else ()):
            names = {str(getattr(candidate, attr, '') or '')
                     for attr in ('name', 'network_name', 'description', 'guid')}
            if iface in names:
                return candidate
        return None

    def interface_info(self):
        """
        The adapter the capture uses, or would at its next start: name,
        description and IPv4 address, for the dashboards' "This network",
        and `problem` when monitoring has seen no packets on it.
        Without _select_interface's logging: the dashboards ask every few seconds.
        """
        if not SCAPY_AVAILABLE:
            return {}
        try:
            iface = getattr(self, '_capture_iface', None) if getattr(self, '_running', False) \
                else None
            if iface is None:
                iface = (self._routed_interface(reload=False) if self.interface == 'auto'
                         else self.interface)
        except Exception:
            return {}
        if iface is None:
            return {}
        problem = self.capture_problem()
        if isinstance(iface, str):
            info = {'name': iface}
        else:
            name = str(getattr(iface, 'name', '') or iface)
            description = str(getattr(iface, 'description', '') or '')
            try:
                ip = str(getattr(iface, 'ip', '') or '')
            except Exception:
                ip = ''
            info = {'name': name, 'description': description if description != name else '',
                    'ip': ip}
        if problem:
            info['problem'] = problem
        return info

    def capture_problem(self, now=None):
        """Why monitoring shows nothing, or '': no packet on the adapter in
        NO_PACKETS_WARN_SEC. "Monitoring" with a count stuck at 0 said nothing."""
        if not getattr(self, '_running', False):
            return ''
        stopped = getattr(self, '_capture_stopped', '')
        if stopped:
            return stopped
        started = getattr(self, '_sniffer_started', 0.0)
        now = time.time() if now is None else now
        if not started or now - started < NO_PACKETS_WARN_SEC:
            return ''
        if getattr(self, '_atomic_packets', 0) > getattr(self, '_packets_at_sniffer_start', 0):
            return ''
        minutes = int((now - started) // 60)
        return (f"No packets on {_iface_label(getattr(self, '_capture_iface', None))} "
                f"in {minutes} minutes")

    def follow_routed_adapter(self):
        """
        Move the capture when the OS starts sending traffic through another
        adapter: docked, undocked, from Wi-Fi to a cable. Only with
        capture.interface "auto". True when it moved.
        """
        if self.interface != 'auto' or not SCAPY_AVAILABLE or not self._running:
            return False
        with self._lifecycle_lock:
            if not self._running:
                return False
            wanted = self._routed_interface()
            current = self._capture_iface
            if wanted is None or _iface_key(wanted) == _iface_key(current):
                return False
            logger.warning("Traffic now goes through %s, not %s: moving the capture there.",
                           _iface_label(wanted), _iface_label(current))
            if self._sniffer is not None:
                self._stop_sniffer(self._sniffer)
            old = self._thread
            if old is not None and old.is_alive() and old is not threading.current_thread():
                old.join(timeout=3)
            self._start_capture_thread(self._stop_event)
            return True

    @staticmethod
    def _extract_dns(dns, info):
        """
        Pull the question and, for responses, the full answer detail.

        The question name is recorded for responses too. Without it an answer
        cannot be tied to what was asked, which is what NXDOMAIN-burst and
        fast-flux analysis need.
        """
        try:
            question = dns.qd
            if isinstance(question, list):
                # Scapy 2.7+: a list (which also proxies to its first element,
                # with a deprecation warning on every packet).
                question = question[0] if len(question) else None
            if question is not None:
                qname = getattr(question, 'qname', b'')
                if qname:
                    info.dns_query = qname.decode('utf-8', errors='ignore').rstrip('.').lower()
                try:
                    info.dns_qtype = int(getattr(question, 'qtype', 0) or 0)
                except (TypeError, ValueError):
                    info.dns_qtype = 0

            if dns.qr != 1:
                return

            info.dns_rcode = int(dns.rcode)

            answers = []
            ttls = []
            for record in _iter_dns_records(dns.an, getattr(dns, 'ancount', 0)):
                rdata = getattr(record, 'rdata', None)
                if rdata is not None:
                    answers.append(rdata.decode('utf-8', errors='ignore').rstrip('.')
                                   if isinstance(rdata, bytes) else str(rdata))
                ttl = getattr(record, 'ttl', None)
                if ttl is not None:
                    ttls.append(int(ttl))

            info.dns_answers = tuple(answers)
            if answers:
                info.dns_response = answers[0]
            if ttls:
                info.dns_ttl = min(ttls)
        except Exception as e:
            logger.debug("DNS extraction error: %s", e)

    @staticmethod
    def _transport_payload(packet):
        """
        The bytes carried above TCP/UDP, however Scapy chose to dissect them.

        `packet.haslayer(Raw)` is only true when Scapy had no dissector for the
        payload. With scapy.layers.tls loaded — which `from scapy.all import *`
        does — port-443 traffic dissects into a TLS layer instead, and DNS, and
        anything else Scapy recognises. Keying off Raw therefore silently reported
        payload_size = 0 for every one of those, which is most of a real capture.
        """
        transport = packet.getlayer(TCP) or packet.getlayer(UDP)
        if transport is None:
            return b''
        payload = transport.payload
        if payload is None or isinstance(payload, NoPayload):
            return b''
        original = getattr(payload, 'original', None)
        return original if original else bytes(payload)

    @staticmethod
    def _raw_bytes(packet):
        """
        The packet's wire bytes, without asking Scapy to rebuild it.

        A packet dissected from the wire keeps its original buffer in `.original`.
        `len(packet)` and `bytes(packet)` both go through build(), which re-serialises
        every layer — the dominant cost in this function, and it runs per packet.
        """
        original = getattr(packet, 'original', None)
        return original if original else bytes(packet)

    def _extract_packet_info(self, packet, offline=False, raw=None) -> PacketInfo:
        """
        Extract structured metadata from a Scapy packet.

        `offline` is for reading a capture file: the timestamp comes from the
        packet rather than the clock, and there is no process lookup (the
        processes that sent it are long gone, and the ports now belong to others).
        This is the one parser for live capture and file analysis, so a file
        gets the same SNI, DNS and IPv6 detail as the live view.
        """
        info = PacketInfo()
        if offline:
            try:
                info.timestamp = float(packet.time)
            except (AttributeError, TypeError, ValueError):
                info.timestamp = time.time()
        else:
            info.timestamp = time.time()
        if raw is None:
            raw = self._raw_bytes(packet)
        info.length = len(raw)
        payload = b''
        tcp_seq = None

        # Ethernet layer
        if packet.haslayer(Ether):
            info.src_mac = packet[Ether].src
            info.dst_mac = packet[Ether].dst

        # IP layer
        ip_layer = None
        is_v6 = False
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            info.src_ip = ip_layer.src
            info.dst_ip = ip_layer.dst
            info.ttl = ip_layer.ttl
        elif packet.haslayer(IPv6):
            ip_layer = packet[IPv6]
            is_v6 = True
            info.src_ip = ip_layer.src
            info.dst_ip = ip_layer.dst
            info.ttl = ip_layer.hlim

        connections = getattr(self, '_connections', None)
        if ip_layer is not None:
            # IPv6 carries TCP/UDP the same way as IPv4
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                info.protocol = "TCP"
                info.src_port = tcp.sport
                info.dst_port = tcp.dport
                info.flags = str(tcp.flags)
                if connections is None:
                    # A capture file is someone else's network: only its handshakes count.
                    info.server_port = self._tcp_roles.server_port(
                        info, () if offline else _local_addresses,
                        () if offline else _listening_ports)
                tcp_seq = tcp.seq
                payload = self._transport_payload(packet)
                info.payload_size = len(payload)
                if info.dst_port == 443 or info.src_port == 443:
                    info.is_encrypted = True
                if connections is not None:
                    info.server_port = connections.observe(info, transport_payload_length(
                        ip_layer, is_v6, tcp, info.payload_size))
            elif packet.haslayer(UDP):
                info.protocol = "UDP"
                udp = packet[UDP]
                info.src_port = udp.sport
                info.dst_port = udp.dport
                payload = self._transport_payload(packet)
                info.payload_size = len(payload)
                if connections is not None:
                    info.server_port = connections.observe(info, transport_payload_length(
                        ip_layer, is_v6, udp, info.payload_size))
                else:
                    info.server_port = self._udp_roles.server_port(info)
            elif is_v6 and (body := _icmpv6_message(ip_layer)) is not None:
                # ICMPv6 dissects into a class per message type, none of them ICMP,
                # so it used to fall through to "IPv6/Other" and lose the type that
                # tells a router advertisement from an echo.
                info.protocol = "ICMPv6"
                first = getattr(body, 'type', None)
                if first is None:
                    load = getattr(body, 'load', b'')
                    first = load[0] if load else None
                info.icmp_type = int(first) if first is not None else -1
                if info.icmp_type == 136:
                    info.nd_advert = _neighbor_advert(body)
            elif packet.haslayer(ICMP):
                info.protocol = "ICMPv6" if is_v6 else "ICMP"
                info.icmp_type = int(packet[ICMP].type)
            else:
                info.protocol = "IPv6/Other" if is_v6 else "IP/Other"

        elif packet.haslayer(ARP):
            arp = packet[ARP]
            info.protocol = "ARP"
            info.src_ip = arp.psrc
            info.dst_ip = arp.pdst
            info.arp_op = int(arp.op)
            info.arp_hwsrc = str(arp.hwsrc or '').lower()

        else:
            info.protocol = "Other"

        # DNS layer
        if packet.haslayer(DNS):
            if connections is None:
                self._extract_dns(packet[DNS], info)
            elif not _not_dns(payload):
                self._extract_dns(packet[DNS], info)
                if info.dns_query and _CONTROL_CHARS.search(info.dns_query):
                    _clear_dns(info)

        # Process attribution. The expensive part (enumerating sockets) happens on a
        # background thread; this is a dict lookup, so every packet can be attributed
        # instead of roughly one per refresh interval.
        if not offline:
            info.process_name, info.process_pid = _process_for_packet(info)

        if info.payload_size > 0:
            self._inspect_payload(info, payload, tcp_seq)

        return info

    def _inspect_payload(self, info, payload, tcp_seq):
        """What can be read from the transport payload: kept bytes for the
        credential scanners, TLS and QUIC handshakes, and plaintext requests."""
        # Raw payload ONLY for unencrypted protocols where we scan for credentials.
        # This is a tiny fraction of traffic.
        if info.dst_port in _CREDENTIAL_PORTS or info.src_port in _CREDENTIAL_PORTS:
            info._raw_payload = payload
        if self.observer is not None:
            info._head = payload[:HEAD_BYTES]

        if info.protocol == 'TCP':
            # TLS handshakes. A separate test from the one above, not an elif: 8443
            # and 5061 are on both lists, so their handshakes were never parsed.
            # The reassemblers reject anything that is not a handshake start in a
            # few byte comparisons, so established connections cost almost nothing.
            if info.dst_port in _TLS_PORTS or info.src_port in _TLS_PORTS:
                key = (info.src_ip, info.src_port, info.dst_ip, info.dst_port)
                hello = self._hello_reassembler.feed(key, payload, tcp_seq, info.timestamp)
                if hello:
                    info.tls_sni = hello['sni'] or ''
                    info.tls_ja3 = hello['ja3']
                    info.tls_ja4 = hello['ja4']
                    info.tls_version = hello['version']
                elif info.src_port in _TLS_PORTS:
                    certs = self._cert_reassembler.feed(
                        key, payload, tcp_seq, info.timestamp)
                    if certs:
                        info._tls_certs = certs

            if payload[:1] in (b'G', b'P', b'H', b'D', b'O'):
                request = parse_http_request(payload)
                if request:
                    info.http_method, info.http_host, info.http_path = request
                    info.app_protocol = 'http'
                    # A plain HTTP request is read for credentials whatever
                    # its port: forensics has done so since 1.10.1, but was
                    # only ever handed a payload for the ports listed above,
                    # so a Bearer token sent to Home Assistant on 8123 went
                    # by unseen. It costs nothing here: the request line is
                    # already parsed.
                    info._raw_payload = payload
            elif _looks_like_stratum(payload):
                info.app_protocol = 'stratum'

        elif info.protocol == 'UDP' and (info.dst_port == 443 or info.src_port == 443):
            # QUIC rides UDP/443 and would otherwise be indistinguishable from any
            # other UDP traffic — no flags, and is_encrypted left False.
            info.is_encrypted = True
            info.tls_version = 'QUIC'
            if info.dst_port == 443 and looks_like_quic(payload):
                hello = self._quic_reassembler.feed(payload, info.timestamp)
                if hello:
                    info.tls_sni = hello['sni'] or ''
                    info.tls_ja3 = hello['ja3']
                    info.tls_ja4 = hello['ja4']

    def _capture_callback(self, packet):
        """
        Called by Scapy for each captured packet.
        This runs in the capture thread — must be FAST.
        Only extracts minimal info and enqueues for processing.
        """
        try:
            raw = self._raw_bytes(packet)
            # The adapter's own copies go first, before anything is read from
            # them or counted. By the driver's clock, which a busy analysis
            # thread does not stretch. Nothing shorter than an Ethernet header
            # is a frame to compare.
            if len(raw) >= 14:
                when = getattr(packet, 'time', None)
                if type(when) is not float:
                    try:
                        when = float(when)
                    except (TypeError, ValueError):
                        when = time.time()
                if self._duplicates.seen(raw, when):
                    self._duplicate_frames += 1
                    return
            pkt_info = self._extract_packet_info(packet, raw=raw)

            # Buffer raw bytes for PCAP writer (before PPS cap for complete captures).
            # The wire bytes as captured: bytes(packet) re-serialised every layer,
            # once more per packet on this thread, and could differ from the wire.
            if self.raw_packet_callback:
                try:
                    self.raw_packet_callback(raw)
                except Exception:
                    pass

            # Lightweight counter updates (single-writer from capture thread,
            # read-only from GUI — CPython GIL makes simple int assignment safe)
            self._atomic_packets += 1
            self._atomic_bytes += pkt_info.length
            self._pps_counter += 1
            self._bps_counter += pkt_info.length

            # Rate calculation — sync atomic counters to stats dict under lock
            now = time.time()
            elapsed = now - self._last_rate_calc
            if elapsed >= 1.0:
                with self._stats_lock:
                    self.stats['packets_captured'] = self._atomic_packets
                    self.stats['bytes_captured'] = self._atomic_bytes
                    self.stats['packets_per_sec'] = self._pps_counter / elapsed
                    self.stats['bytes_per_sec'] = self._bps_counter / elapsed
                    self.stats['packets_duplicate'] = self._duplicate_frames
                    self._pps_counter = 0
                    self._bps_counter = 0
                    self._last_rate_calc = now
                self._read_driver_stats()

            # Enqueue for deep processing (IDS, threat intel, ML)
            # Hard PPS cap: skip enqueueing if we're over budget this second
            now2 = time.time()
            if now2 - self._pps_window_start >= 1.0:
                self._pps_window_start = now2
                self._pps_window_count = 0

            # Over the cap, bulk data goes first. It used to be whatever came
            # next: a download over 500 a second took the lookups and handshakes
            # of everything else with it. A bulk segment is still counted to its
            # flow, just not inspected; anything else gets up to twice the cap.
            # Only what is inspected counts toward that: the shed segments did
            # too, so a fast download alone passed twice the cap and every
            # lookup, SYN and ARP after it in that second was dropped.
            if self._pps_window_count >= self._max_pps and _sheddable(pkt_info):
                pkt_info.account_only = True
            else:
                self._pps_window_count += 1
                if self._pps_window_count > 2 * self._max_pps:
                    self._dropped_cap += 1
                    self._dropped_packets += 1
                    return

            # If queue is full, drop the packet (better than blocking capture)
            try:
                self._packet_queue.put_nowait(pkt_info)
            except Exception:
                self._dropped_queue += 1
                self._dropped_packets += 1

        except Exception as e:
            # Once per kind at WARNING: an error here repeats on every packet,
            # and at DEBUG alone analysis could stop with nothing in the log.
            kind = (type(e).__name__, str(e)[:200])
            seen = self.__dict__.setdefault('_callback_errors_seen', set())
            if kind not in seen and len(seen) < 50:
                seen.add(kind)
                logger.warning("Capture callback error, packets are not being analysed: %s", e)
            else:
                logger.debug("Capture callback error: %s", e)

    def _listen_socket_class(self, iface):
        """The listen socket AsyncSniffer opens on an adapter when left to itself."""
        try:
            from scapy.interfaces import resolve_iface
            return resolve_iface(iface or conf.iface).l2listen()
        except Exception:
            return conf.L2listen

    def _open_listen_socket(self, *args, **kwargs):
        """
        AsyncSniffer's L2socket: the socket it would have opened itself, kept
        for the driver's counts. The sniffer builds no reference to its socket
        that anything else can reach, and still owns and closes this one.
        """
        sock = self._listen_socket_class(kwargs.get('iface'))(*args, **kwargs)
        self._note_listen_socket(sock)
        return sock

    def _note_listen_socket(self, sock):
        """This thread's capture runs on sock, whose driver counts from nothing."""
        local = self._capture_local
        local.socket, local.last = sock, (0, 0)

    def _read_driver_stats(self):
        """
        Add what the capture driver has counted since the last look to the
        totals. Called on the capture thread only, about its own socket, which
        is open for as long as that thread is delivering packets.
        """
        local = self._capture_local
        sock = getattr(local, 'socket', None)
        if sock is None:
            return
        counted = driver_statistics(sock)
        if counted is None:
            local.socket = None         # this driver does not say: stop asking
            return
        last = getattr(local, 'last', (0, 0))
        local.last = counted
        with self._stats_lock:
            # The driver's counters are 32 bits wide: lower than last time is a
            # wrap, not a fall.
            self._driver_received += (counted[0] - last[0]) & 0xffffffff
            self._driver_dropped += (counted[1] - last[1]) & 0xffffffff
            self.stats['packets_driver_received'] = self._driver_received
            self.stats['packets_driver_dropped'] = self._driver_dropped

    def _hold_shed(self, info):
        """
        Count a shed segment to its flow, for the rules that add up bytes
        (uploads, activity at odd hours). They never saw shed bulk, so an
        upload fast enough to be shed was mostly not counted: 477 MB at
        100 Mbit/s raised nothing where 143 MB at 10 Mbit/s did. A flow's first
        shed packet is kept, and _report_shed gives it the rest as its weight.
        """
        key = (info.src_ip, info.src_port, info.dst_ip, info.dst_port, info.protocol)
        held = self._shed_flows.get(key)
        if held is not None:
            held[1] += info.payload_size
            return
        if len(self._shed_flows) >= MAX_SHED_FLOWS:
            self._report_shed()
        if not self._shed_flows:
            self._shed_since = time.time()
        self._shed_flows[key] = [info, 0]

    def _report_shed(self):
        """Hand the rules one packet for each flow with shed bulk, weighted to
        stand for all of it."""
        flows, self._shed_flows = self._shed_flows, {}
        callback = self.packet_callback
        if not callback:
            return
        for info, more in flows.values():
            size = info.payload_size
            if size > 0:
                # The rules multiply the payload by the weight: the nearest
                # whole number of this packet.
                info.sample_weight = 1 + (more + size // 2) // size
            try:
                callback(info)
            except Exception as e:
                logger.debug("Worker packet error: %s", e)

    def _worker_loop(self, stop=None):
        """
        Worker thread that processes packets from the queue.
        Handles IDS inspection, flow tracking, and ML callbacks.
        Runs separately from the capture thread so processing
        never blocks packet capture.
        """
        import queue
        stop = stop or self._stop_event
        logger.info("Packet processing worker started.")
        batch = []
        batch_size = 10  # Process up to 10 packets at a time

        while not stop.is_set():
            try:
                # Collect a batch of packets (with timeout so we can check _running)
                try:
                    pkt = self._packet_queue.get(timeout=0.5)
                    batch.append(pkt)
                except queue.Empty:
                    pass

                # Drain more if available (up to batch_size)
                while len(batch) < batch_size:
                    try:
                        pkt = self._packet_queue.get_nowait()
                        batch.append(pkt)
                    except queue.Empty:
                        break

                # Here, not after the batch: the bulk may be the last traffic
                # there is.
                if self._shed_flows and time.time() - self._shed_since >= SHED_REPORT_SEC:
                    self._report_shed()

                if not batch:
                    continue

                # Adaptive sampling: if queue is backing up, increase sample rate
                qsize = self._packet_queue.qsize()
                if qsize > 1000:
                    self._sample_rate = 4  # Process 1 in 4
                elif qsize > 500:
                    self._sample_rate = 2  # Process 1 in 2
                else:
                    self._sample_rate = 1  # Process all
                self.stats['sample_rate'] = self._sample_rate
                self.stats['packets_dropped'] = self._dropped_packets
                self.stats['packets_dropped_cap'] = self._dropped_cap
                self.stats['packets_dropped_queue'] = self._dropped_queue
                self.stats['packets_shed'] = self._shed_packets
                self.stats['packets_sampled_out'] = self._sampled_out

                for pkt_info in batch:
                    try:
                        # Flow tracking (always, lightweight)
                        with self._lock:
                            self.stats['protocols'][pkt_info.protocol] += 1
                            if pkt_info.src_ip:
                                self.stats['top_talkers'][pkt_info.src_ip] += pkt_info.length
                            if pkt_info.dns_query:
                                self.stats['dns_queries'].append(
                                    (pkt_info.timestamp, pkt_info.dns_query))

                            if pkt_info.src_ip and pkt_info.dst_ip:
                                key = pkt_info.flow_key
                                if key not in self.flows:
                                    if len(self.flows) < self.max_flows:
                                        self.flows[key] = NetworkFlow(key)
                                if key in self.flows:
                                    self.flows[key].add_packet(pkt_info)
                            self.stats['flows_active'] = len(self.flows)

                        # Every packet, the shed and sampled-out ones too: it
                        # counts bytes.
                        observer = self.observer
                        if observer is not None:
                            try:
                                observer(pkt_info)
                            except Exception as e:
                                logger.debug("Packet observer error: %s", e)

                        if getattr(pkt_info, 'account_only', False):
                            self._shed_packets += 1
                            self._hold_shed(pkt_info)
                            continue

                        # IDS / ML callback (sampling under load). A skipped packet
                        # is counted, and the one that goes through carries the
                        # rate, so volume rules can scale what they see.
                        self._sample_counter += 1
                        if self._sample_counter >= self._sample_rate:
                            self._sample_counter = 0
                            pkt_info.sample_weight = self._sample_rate
                            if self.packet_callback:
                                self.packet_callback(pkt_info)
                        else:
                            self._sampled_out += 1

                    except Exception as e:
                        logger.debug("Worker packet error: %s", e)

                batch.clear()

            except Exception as e:
                logger.debug("Worker loop error: %s", e)
                batch.clear()

        logger.info("Packet processing worker stopped.")

    def _cleanup_flows(self, stop=None):
        """Remove expired flows and prune stats periodically."""
        stop = stop or self._stop_event
        while not stop.wait(30):
            now = time.time()
            with self._lock:
                expired = [
                    k for k, f in self.flows.items()
                    if now - f.last_seen > self.flow_timeout
                ]
                for k in expired:
                    del self.flows[k]
                if expired:
                    logger.debug("Cleaned up %d expired flows", len(expired))

                # Prune top_talkers to prevent unbounded growth
                # Keep only the top 500 by bytes
                tt = self.stats['top_talkers']
                if len(tt) > 1000:
                    top_keys = sorted(tt, key=tt.get, reverse=True)[:500]
                    pruned = defaultdict(int, {k: tt[k] for k in top_keys})
                    self.stats['top_talkers'] = pruned

    def _watchdog_loop(self, stop=None):
        """
        Monitors the capture thread and restarts it if it dies.
        Also monitors the worker thread.
        """
        stop = stop or self._stop_event
        while not stop.wait(5):
            # Check capture thread
            self._note_sniffer_failure()
            if self._fatal_capture_error:
                logger.error("Capture cannot start with the current configuration. "
                             "Watchdog standing down.")
                self._capture_stopped = (
                    "Packet capture stopped: the capture driver rejected an option of this "
                    "Scapy build, so nothing is being monitored. The log has the error; "
                    "updating NetSentinel or Npcap may fix it. Stop and start monitoring "
                    "to try again.")
                return
            problem = self.capture_problem()
            if problem and not self._no_packets_logged and not self._capture_stopped:
                self._no_packets_logged = True
                logger.warning("%s: is the traffic going through another adapter?", problem)
            # Not while follow_routed_adapter (or stop) holds the lock: between
            # its stopping one sniffer and starting the next, this would see a
            # dead thread and start a second.
            if not self._lifecycle_lock.acquire(blocking=False):
                continue
            try:
                dead = self._thread and not self._thread.is_alive() and not stop.is_set()
                if dead and self._restart_count < self._max_restarts:
                    self._restart_count += 1
                    logger.warning(
                        "Capture thread died. Restarting (attempt %d/%d)...",
                        self._restart_count, self._max_restarts
                    )
                    self._start_capture_thread(stop)
                elif dead and not self._capture_stopped:
                    # Once: this loop goes on every five seconds.
                    logger.error("Capture thread exceeded max restarts (%d). Giving up.",
                                 self._max_restarts)
                    self._capture_stopped = (
                        f"Packet capture stopped after failing {self._max_restarts} times, "
                        "so nothing is being monitored. The log says why (often the "
                        "adapter went away or Npcap stopped). Stop and start monitoring "
                        "to try again.")
            finally:
                self._lifecycle_lock.release()

            # Check worker thread
            if self._worker_thread and not self._worker_thread.is_alive() \
                    and not stop.is_set():
                logger.warning("Worker thread died. Restarting...")
                self._worker_thread = threading.Thread(
                    target=self._worker_loop, args=(stop,), daemon=True,
                    name="PacketWorker")
                self._worker_thread.start()

    def _note_sniffer_failure(self):
        """
        Log why a sniffer thread ended, once. AsyncSniffer catches the exception
        its thread raised and keeps it; a TypeError means an option this Scapy
        build rejects, which restarting cannot fix.
        """
        sniffer = self._sniffer
        error = getattr(sniffer, 'exception', None) if sniffer is not None else None
        if error is None or getattr(sniffer, '_ns_reported', False):
            return
        sniffer._ns_reported = True
        if isinstance(error, PermissionError):
            logger.error("Permission denied. Run as Administrator (Windows) or "
                         "as root / with CAP_NET_RAW (Linux) for packet capture.")
        elif isinstance(error, TypeError):
            logger.error("Capture rejected an option (%s). Not retrying.", error)
            self._fatal_capture_error = True
        else:
            logger.error("Capture error: %s", error)

    def _supported_sniff_kwargs(self, desired):
        """
        Keep only the options this Scapy build's listen socket accepts.

        sniff() takes **kwargs and forwards anything it does not recognise
        straight to the socket constructor, where an unsupported name raises
        TypeError and kills the capture thread. The accepted set varies by Scapy
        version and by platform — Linux PF_PACKET takes `promisc`, and no Linux
        socket takes `snaplen` at all — so ask rather than assume.
        """
        try:
            listener = getattr(conf, 'L2listen', None)
            accepted = set(inspect.signature(listener.__init__).parameters)
        except (AttributeError, TypeError, ValueError) as e:
            logger.debug("Could not introspect the listen socket (%s); "
                         "passing no extra options.", e)
            return {}

        supported, skipped = {}, []
        for name, value in desired.items():
            if name in accepted:
                supported[name] = value
            else:
                skipped.append(name)
        if skipped:
            logger.info("Capture options not supported by this Scapy build, "
                        "ignoring: %s", ', '.join(sorted(skipped)))
        return supported

    def _start_capture_thread(self, stop=None):
        """
        Start (or restart) the capture for the run that owns `stop`.

        AsyncSniffer, because plain sniff() checks stop_filter only when a packet
        arrives: on a quiet interface a stopped capture stayed blocked, and after
        a quick restart the old sniffer kept capturing beside the new one.
        AsyncSniffer.stop() wakes its loop directly. `_thread` is the sniffer's
        thread, which the app joins before it starts a new run.
        """
        stop = stop or self._stop_event
        if stop.is_set() or stop is not self._stop_event:
            return      # a late restart from a run that has already been stopped
        iface = self._select_interface()
        from src.config import capture_filter
        bpf = capture_filter(self.config)
        promisc = bool(self.config.get('capture', 'promiscuous', default=True))
        if promisc and is_wireless(self._iface_object(iface)):
            # A Wi-Fi adapter shows only this PC's traffic in any mode, and some
            # Wi-Fi drivers deliver no packets at all once asked for promiscuous
            # mode: a laptop on Wi-Fi monitored for an hour and counted none.
            promisc = False
            logger.info("%s is a Wi-Fi adapter: capturing without promiscuous mode.",
                        _iface_label(iface))
        sniff_options = self._supported_sniff_kwargs({
            'promisc': promisc,
            'snaplen': self.config.get('capture', 'snap_length', default=65535),
        })
        logger.info("Capture starting on interface: %s", iface)
        self._capture_iface = iface
        self._sniffer_started = time.time()
        self._packets_at_sniffer_start = self._atomic_packets
        self._no_packets_logged = False

        if AsyncSniffer is not None:
            sniffer = AsyncSniffer(
                iface=iface,
                prn=self._capture_callback,
                store=False,
                stop_filter=lambda _: stop.is_set(),
                filter=bpf if bpf else None,
                L2socket=self._open_listen_socket,
                **sniff_options,
            )
            sniffer.start()
            self._sniffer = sniffer
            self._thread = sniffer.thread
            if stop.is_set():           # stopped while this was starting
                self._stop_sniffer(sniffer)
            return

        # A Scapy too old for AsyncSniffer: sniff in one-second slices, so the
        # loop notices the stop event even when nothing arrives.
        def _capture_loop():
            try:
                while not stop.is_set():
                    sniff(iface=iface, prn=self._capture_callback, store=False,
                          stop_filter=lambda _: stop.is_set(), timeout=1,
                          filter=bpf if bpf else None, **sniff_options)
            except PermissionError:
                logger.error("Permission denied. Run as Administrator (Windows) or "
                             "as root / with CAP_NET_RAW (Linux) for packet capture.")
            except TypeError as e:
                logger.error("Capture rejected an option (%s). Not retrying.", e)
                self._fatal_capture_error = True
            except Exception as e:
                logger.error("Capture error: %s", e)
            finally:
                logger.info("Capture thread exited.")

        self._sniffer = None
        self._thread = threading.Thread(
            target=_capture_loop, daemon=True, name="CaptureThread")
        self._thread.start()

    @staticmethod
    def _stop_sniffer(sniffer, wait=1.0):
        """
        Stop an AsyncSniffer. Its stop() refuses until the thread has marked
        itself running, which a stop straight after a start can beat, so allow
        it a moment to get there rather than leave it capturing.
        """
        deadline = time.time() + wait
        while True:
            thread = getattr(sniffer, 'thread', None)
            if getattr(sniffer, 'running', False):
                try:
                    sniffer.stop(join=False)
                except Exception as e:
                    logger.debug("Sniffer stop: %s", e)
                return
            if thread is None or not thread.is_alive() or time.time() >= deadline:
                return
            time.sleep(0.02)

    def start(self):
        """Start the capture engine with worker threads and watchdog."""
        if not SCAPY_AVAILABLE:
            logger.error("Cannot start capture: Scapy is not installed.")
            return False

        with self._lifecycle_lock:
            if self._running:
                return True

            stop = self._stop_event = threading.Event()
            self._running = True
            self._fatal_capture_error = False
            self._capture_stopped = ''
            self.stats['start_time'] = time.time()
            self._last_rate_calc = time.time()
            self._restart_count = 0

            # Start capture thread
            try:
                self._start_capture_thread(stop)
            except Exception as e:
                logger.error("Capture could not start: %s", e)
                stop.set()
                self._running = False
                return False

            # Start worker thread (processes packets from queue)
            self._worker_thread = threading.Thread(
                target=self._worker_loop, args=(stop,), daemon=True, name="PacketWorker")
            self._worker_thread.start()

            # Start flow cleanup
            self._cleanup_thread = threading.Thread(
                target=self._cleanup_flows, args=(stop,), daemon=True, name="FlowCleanup")
            self._cleanup_thread.start()

            # Start watchdog (auto-restarts crashed threads)
            self._watchdog_thread = threading.Thread(
                target=self._watchdog_loop, args=(stop,), daemon=True, name="Watchdog")
            self._watchdog_thread.start()

            # Keep the port->process map warm without blocking the capture thread
            if PSUTIL_AVAILABLE:
                self._procmap_thread = threading.Thread(
                    target=_process_map_refresher, args=(stop,),
                    daemon=True, name="ProcMapRefresh")
                self._procmap_thread.start()

            logger.info("Capture engine started with queue-based processing.")
            return True

    def stop(self):
        """Stop the capture engine and wait for its threads to wind down."""
        with self._lifecycle_lock:
            self._running = False
            self._stop_event.set()
            if self._sniffer is not None:
                self._stop_sniffer(self._sniffer)
            # Every thread of this run waits on the event, so these return promptly.
            for t in (self._thread, self._worker_thread, self._watchdog_thread,
                      self._cleanup_thread, self._procmap_thread):
                if t is not None and t.is_alive() and t is not threading.current_thread():
                    t.join(timeout=5)
            logger.info("Capture engine stopped. Dropped packets: %d (%d over twice the cap, "
                        "%d queue full); bulk not inspected: %d; sampled out: %d; "
                        "duplicate frames: %d",
                        self._dropped_packets, self._dropped_cap, self._dropped_queue,
                        self._shed_packets, self._sampled_out, self._duplicate_frames)

    def get_flows_snapshot(self):
        """Return a snapshot of current flows for analysis."""
        with self._lock:
            return {k: v for k, v in self.flows.items()}

    def get_stats(self):
        """
        Return a real snapshot of current statistics.

        dict(self.stats) is shallow, so callers used to receive the live protocols and
        top_talkers dicts and the dns_queries deque, which the worker thread keeps
        mutating — iterating the deque raises RuntimeError, and nothing was actually
        isolated despite the lock.
        """
        with self._stats_lock:
            with self._lock:
                snap = dict(self.stats)
                snap['protocols'] = dict(self.stats['protocols'])
                snap['top_talkers'] = dict(self.stats['top_talkers'])
                snap['dns_queries'] = list(self.stats['dns_queries'])
                snap['capture_stopped'] = bool(getattr(self, '_capture_stopped', ''))
                return snap

    @property
    def is_running(self):
        return self._running

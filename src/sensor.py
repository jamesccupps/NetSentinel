"""
Network sensor mode.
====================
NetSentinel was written to watch the computer it runs on. On a switch's mirror
(SPAN) port it watches a whole network instead, and several things its rules
take for granted stop being true there:

- Both ends of a conversation are other machines, so this computer's own
  listening ports cannot say which end is the server, and a reply looks like a
  connection of its own. Access points answering their UniFi console's checks,
  each from a new port of the console's, were 43 HIGH "Port Scans" in the first
  five hours on a mirror of a gateway's uplink.
- Every packet routed between networks carries the router's MAC, and the router
  has an address on each network, so in ARP it "claims many addresses".
- A router, or a server such as a domain controller, looks names up for
  everyone: its lookups are its clients'.
- Published services (port forwards) are probed from the internet all day, and
  their replies go back to the probing addresses.

`sensor.mode` "network" turns on what this module provides. ConnectionTracker,
run by the capture on every packet, records which end started each TCP and UDP
connection and whether it carried data both ways; SensorContext tells the rules
what the network's own infrastructure is. In "host" mode, the default, neither
exists and nothing changes.
"""

import ipaddress
import logging
from collections import OrderedDict
from functools import lru_cache

from src.ipcache import is_private

logger = logging.getLogger("NetSentinel.Sensor")

__all__ = ['SENSOR_MODES', 'sensor_mode', 'ConnectionTracker', 'Connection',
           'SensorContext', 'PublishedServices', 'port_rank', 'transport_payload_length']

SENSOR_MODES = ('host', 'network')


def sensor_mode(config):
    """sensor.mode, or 'host' when it is missing or not one of SENSOR_MODES
    (config.json is edited by hand)."""
    mode = str(config.get('sensor', 'mode', default='host') or '').strip().lower()
    return mode if mode in SENSOR_MODES else 'host'


# ─── Which end started a connection ──────────────────────────────────────────

# Ports services listen on above 1023 that a client does not pick for its own
# end. For a connection joined mid-way, the end on one of these (or below 1024)
# is the server. 10001 is UniFi's device discovery, 3478 STUN, 8080 the UniFi
# inform port among others.
SERVICE_PORTS = frozenset({
    1080, 1194, 1433, 1521, 1723, 1812, 1813, 1883, 1900, 2049, 2083, 2087, 2096,
    2375, 2376, 3000, 3128, 3306, 3389, 3478, 3479, 4443, 4500, 5000, 5060, 5061,
    5222, 5349, 5353, 5355, 5432, 5671, 5672, 5683, 5900, 5901, 5984, 5985, 5986,
    6379, 6443, 6881, 7547, 8000, 8008, 8009, 8080, 8081, 8443, 8843, 8880, 8883,
    8888, 9000, 9090, 9100, 9200, 9443, 10001, 10443, 11211, 15672, 25565, 27017,
    27015, 32400, 47808,
})
# Linux and most NATs pick a connection's own port from here up; Windows from
# 49152. Below it, and not a known service, a port could be either.
EPHEMERAL_FROM = 32768
# How long a connection is remembered without a packet before a packet on the
# same addresses and ports counts as a new one.
TCP_IDLE_SEC = 900
UDP_IDLE_SEC = 120
# Endpoints that have accepted a TCP connection (sent a SYN-ACK), kept to tell
# a server's end from a client's when a connection is joined mid-way.
MAX_KNOWN_SERVERS = 16384


def port_rank(port):
    """0 for a service's port, 2 for one a client picks, 1 for either."""
    if port < 1024 or port in SERVICE_PORTS:
        return 0
    if port >= EPHEMERAL_FROM:
        return 2
    return 1


# Ethernet pads a frame to 60 bytes, so padding reaches a segment's payload
# only when IP, its header and the payload come to under 46: at most 18 bytes
# (UDP, 20 + 8 of headers).
_MAX_PADDED = 18


def transport_payload_length(ip_layer, is_v6, transport, fallback):
    """
    The bytes a TCP or UDP segment carries, from its headers. Scapy hands
    Ethernet's padding on as the segment's payload, so a bare ACK or SYN of a
    short frame "carried" 2 or 6 bytes, and a scanner's handshake would look
    like data both ways. `fallback` (the dissected payload's length) when the
    headers are not filled in, as in a packet built rather than captured. A
    payload longer than any padding is taken as it is: reading Scapy's fields
    costs more than the rest of the tracking.
    """
    if fallback > _MAX_PADDED:
        return fallback
    try:
        if transport.name == 'UDP':
            length = transport.len
            if length is None:
                return fallback
            size = int(length) - 8
        else:
            total = ip_layer.plen if is_v6 else ip_layer.len
            if total is None or transport.dataofs is None:
                return fallback
            header = 0 if is_v6 else int(ip_layer.ihl or 5) * 4
            size = int(total) - header - int(transport.dataofs) * 4
    except (AttributeError, TypeError, ValueError):
        return fallback
    return max(0, min(size, fallback))


class Connection:
    """One TCP or UDP connection: who started it and what each end sent."""

    __slots__ = ('initiator', 'how', 'first', 'last', 'syn', 'synack',
                 'init_packets', 'resp_packets', 'init_bytes', 'resp_bytes')

    def __init__(self, initiator, how, now):
        self.initiator = initiator      # (ip, port) of the end that started it
        self.how = how                  # 'syn', 'syn-ack', 'known-server', 'port' or 'first'
        self.first = self.last = now
        self.syn = self.synack = False
        self.init_packets = self.resp_packets = 0
        self.init_bytes = self.resp_bytes = 0   # payload, from the headers

    def carried_both_ways(self, min_bytes=1):
        """Both ends sent at least min_bytes of data. A TCP server sends data only
        once the handshake is complete, so for TCP this is a session."""
        return self.init_bytes >= min_bytes and self.resp_bytes >= min_bytes


class ConnectionTracker:
    """
    Which end started each TCP and UDP connection, for a sensor that sees
    other machines' traffic. Run on every captured packet, before the analysis
    cap, so the handshake is never the packet that was skipped.

    - TCP: the SYN's sender started it; a SYN-ACK's receiver did.
    - Joined mid-way (capture started late, a connection forgotten, UDP): an
      end known to have accepted connections is the server; else the end on a
      service's port (below 1024 or SERVICE_PORTS) against one a client picks
      (32768 and up); else whoever sent the first packet seen.

    observe() sets on the packet: _initiator (1 from the end that started it,
    -1 from the other, 0 not TCP or UDP), _opens (its first packet from that
    end) and _conn (the Connection), and returns the server's port, which is
    what PacketInfo.server_port holds. Bounded: the least recently used
    connection goes first.
    """

    def __init__(self, max_connections=50000, servers=None):
        self._conns = OrderedDict()
        self._max = max(100, int(max_connections))
        self._servers = OrderedDict()           # (ip, port) that sent a SYN-ACK
        # PublishedServices from the settings: its endpoints are servers too.
        self._published = servers
        # How each connection's direction was decided, and how many were let go.
        self.stats = {'by_handshake': 0, 'by_ports_or_first_packet': 0, 'evicted': 0}

    def __len__(self):
        return len(self._conns)

    def observe(self, info, payload_len=None):
        proto = info.protocol
        if proto not in ('TCP', 'UDP'):
            return 0
        a = (info.src_ip, info.src_port)
        b = (info.dst_ip, info.dst_port)
        key = (a, b, proto) if a <= b else (b, a, proto)
        now = info.timestamp
        flags = (info.flags or '') if proto == 'TCP' else ''
        syn, ack, rst = 'S' in flags, 'A' in flags, 'R' in flags
        conns = self._conns
        conn = conns.get(key)
        if conn is not None and \
                now - conn.last > (TCP_IDLE_SEC if proto == 'TCP' else UDP_IDLE_SEC):
            conn = None
        opens = created = False
        if syn and not ack:
            # A repeated SYN (a retransmission, or the second copy of a packet
            # routed between two mirrored networks) is the same connection; a SYN
            # after the answer, a moment later, is the port reused.
            if conn is None or conn.initiator != a or (conn.synack and now - conn.first > 2):
                conn = self._new(key, a, 'syn', now)
                opens = created = True
            conn.syn = True
        elif syn:
            self._note_server(a)
            if conn is None or conn.initiator != b:
                conn = self._new(key, b, 'syn-ack', now)
                created = True
            conn.synack = True
        elif conn is None:
            initiator, how = self._guess(a, b)
            conn = self._new(key, initiator, how, now)
            opens = initiator == a
            created = True
        if not created:
            conns.move_to_end(key)
        conn.last = now
        from_initiator = conn.initiator == a
        size = info.payload_size if payload_len is None else payload_len
        # A SYN's or RST's "payload" is not a conversation (and is usually
        # padding).
        if syn or rst:
            size = 0
        if from_initiator:
            conn.init_packets += 1
            conn.init_bytes += size
        else:
            conn.resp_packets += 1
            conn.resp_bytes += size
        info._initiator = 1 if from_initiator else -1
        info._opens = opens
        info._conn = conn
        return b[1] if from_initiator else a[1]

    def _new(self, key, initiator, how, now):
        conn = Connection(initiator, how, now)
        conns = self._conns
        conns[key] = conn
        conns.move_to_end(key)
        self.stats['by_handshake' if how in ('syn', 'syn-ack')
                   else 'by_ports_or_first_packet'] += 1
        while len(conns) > self._max:
            conns.popitem(last=False)
            self.stats['evicted'] += 1
        return conn

    def _note_server(self, end):
        servers = self._servers
        if end in servers:
            servers.move_to_end(end)
            return
        servers[end] = True
        while len(servers) > MAX_KNOWN_SERVERS:
            servers.popitem(last=False)

    def _is_server(self, end):
        if end in self._servers:
            return True
        published = self._published
        return published is not None and published.contains(end[0], end[1])

    def _guess(self, a, b):
        """(the end that started it, how that was decided) for a packet from a
        to b on a connection not seen starting."""
        a_serves, b_serves = self._is_server(a), self._is_server(b)
        if a_serves != b_serves:
            return (b, 'known-server') if a_serves else (a, 'known-server')
        rank_a, rank_b = port_rank(a[1]), port_rank(b[1])
        if rank_a < rank_b:
            return b, 'port'
        if rank_b < rank_a:
            return a, 'port'
        return a, 'first'

    def get_stats(self):
        return dict(self.stats, tracked=len(self._conns), known_servers=len(self._servers))


# ─── What the network's own infrastructure is ────────────────────────────────

class PublishedServices:
    """
    sensor.published_services: the internal services the internet can reach
    (port forwards, a DMZ). Each entry is an address ("192.168.1.20", any port),
    an address and port ("192.168.1.20:443", "[2001:db8::20]:443") or a network
    ("172.17.0.0/16", any port: a server's container addresses). Empty means not
    set, and then nothing is judged by it.
    """

    def __init__(self, entries=()):
        self._endpoints = set()          # (ip, port)
        self._addresses = set()          # ip, any port
        self._networks = []              # ip_network, any port
        self.entries = []
        if isinstance(entries, str):
            entries = [e for e in entries.replace(',', ' ').split() if e]
        for entry in entries or ():
            if self._add(str(entry).strip()):
                self.entries.append(str(entry).strip())

    def _add(self, entry):
        if not entry:
            return False
        if '/' in entry:
            try:
                self._networks.append(ipaddress.ip_network(entry, strict=False))
                return True
            except ValueError:
                pass
        else:
            try:
                self._addresses.add(str(ipaddress.ip_address(entry)))
                return True
            except ValueError:
                pass
            host, sep, port = entry.rpartition(':')
            host = host[1:-1] if host.startswith('[') and host.endswith(']') else host
            if sep and port.isdigit() and 0 < int(port) < 65536:
                try:
                    self._endpoints.add((str(ipaddress.ip_address(host)), int(port)))
                    return True
                except ValueError:
                    pass
        logger.warning("sensor.published_services: %r is not an address, address:port "
                       "or network; ignored.", entry)
        return False

    @property
    def configured(self):
        return bool(self.entries)

    def contains(self, ip, port):
        if not ip:
            return False
        if ip in self._addresses or (ip, port) in self._endpoints:
            return True
        if self._networks:
            addr = _address(ip)
            return addr is not None and any(addr in net for net in self._networks)
        return False


@lru_cache(maxsize=4096)
def _address(ip):
    """ip_address(ip), or None; cached, as the tracker asks for every new flow."""
    try:
        return ipaddress.ip_address(ip)
    except ValueError:
        return None


def _mac(value):
    return str(value or '').strip().lower().replace('-', ':')


def _addresses(values, setting):
    out = set()
    if isinstance(values, str):
        values = [v for v in values.replace(',', ' ').split() if v]
    for value in values or ():
        try:
            out.add(str(ipaddress.ip_address(str(value).strip())))
        except ValueError:
            logger.warning("%s: %r is not an address; ignored.", setting, value)
    return frozenset(out)


# A host on this network answering the DNS queries of this many others is a
# resolver, and its own lookups are theirs. Only answers to queries seen count
# (IDSEngine._answers_a_query): any host can send answers nobody asked for.
RESOLVER_MIN_CLIENTS = 3
_MAX_LEARNED = 256


class SensorContext:
    """
    What the rules need to know about the network a sensor watches, from the
    settings and from what it sees:

    - routers: sensor.router_macs and sensor.router_ips, plus every address a
      router's MAC claims in ARP (LanThreatMonitor tells this, and counts the
      gateway MAC it pins as a router's);
    - DNS resolvers that look names up for others: sensor.dns_servers, the
      routers' addresses, and any host on the network answering DNS for
      RESOLVER_MIN_CLIENTS others;
    - published services (PublishedServices);
    - how much data both ways makes an inbound connection a session, and how
      many encoded names one device sends before tunnelling is reported.
    """

    def __init__(self, config):
        from src.config import as_int
        macs = config.get('sensor', 'router_macs', default=[])
        if isinstance(macs, str):
            macs = [m for m in macs.replace(',', ' ').split() if m]
        self.router_macs = frozenset(_mac(m) for m in macs or () if _mac(m))
        self.router_ips = _addresses(config.get('sensor', 'router_ips', default=[]),
                                     'sensor.router_ips')
        self.dns_servers = _addresses(config.get('sensor', 'dns_servers', default=[]),
                                      'sensor.dns_servers')
        self.published = PublishedServices(
            config.get('sensor', 'published_services', default=[]))
        self.session_min_bytes = as_int(
            config.get('sensor', 'inbound_session_min_bytes', default=1), 1, lo=1,
            name='sensor.inbound_session_min_bytes')
        self.tunnel_min_names = as_int(
            config.get('sensor', 'dns_tunnel_min_names', default=3), 3, lo=1, hi=1000,
            name='sensor.dns_tunnel_min_names')
        self._learned_router_ips = OrderedDict()
        self._resolver_clients = OrderedDict()
        self._resolvers = OrderedDict()

    # Routers
    def is_router_mac(self, mac):
        return _mac(mac) in self.router_macs

    def note_router_ip(self, ip):
        learned = self._learned_router_ips
        if ip in self.router_ips or not ip:
            return
        if ip in learned:
            learned.move_to_end(ip)
            return
        learned[ip] = True
        logger.info("Network sensor: %s is one of the router's addresses.", ip)
        while len(learned) > _MAX_LEARNED:
            learned.popitem(last=False)

    def router_addresses(self):
        return list(self.router_ips) + [ip for ip in self._learned_router_ips
                                        if ip not in self.router_ips]

    def is_router_ip(self, ip):
        return bool(ip) and (ip in self.router_ips or ip in self._learned_router_ips)

    # DNS
    def note_dns_answer(self, server, client):
        """A DNS answer from server (port 53) to client, to a query of the
        client's that was seen."""
        if not server or not client or server in self._resolvers or server == client:
            return
        if not (is_private(server) and is_private(client)):
            return
        clients = self._resolver_clients.get(server)
        if clients is None:
            clients = self._resolver_clients[server] = set()
            while len(self._resolver_clients) > _MAX_LEARNED:
                self._resolver_clients.popitem(last=False)
        clients.add(client)
        if len(clients) >= RESOLVER_MIN_CLIENTS:
            del self._resolver_clients[server]
            self._resolvers[server] = True
            logger.info("Network sensor: %s answers DNS for others; its own lookups are "
                        "taken as theirs.", server)
            while len(self._resolvers) > _MAX_LEARNED:
                self._resolvers.popitem(last=False)

    def is_dns_forwarder(self, ip):
        """A resolver that looks names up for other hosts."""
        return bool(ip) and (ip in self.dns_servers or self.is_router_ip(ip)
                             or ip in self._resolvers)

    def get_stats(self):
        return {
            'mode': 'network',
            'router_macs': sorted(self.router_macs),
            'router_addresses': self.router_addresses()[:64],
            'dns_resolvers': sorted(set(self.dns_servers) | set(self._resolvers))[:64],
            'published_services': list(self.published.entries)[:64],
        }

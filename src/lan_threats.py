"""
Attacks on the local network.
=============================
The ways another machine on the same LAN takes over traffic, and the signs of an
intruder moving across it. All passive: nothing here sends a packet.

- **ARP spoofing.** A host claiming another's IP address (the gateway's, above
  all) so traffic flows through it. The sender's MAC and the opcode come from the
  ARP payload, not the Ethernet header, which a relaying or spoofing host can
  make differ. The gateway's MAC is pinned and kept across restarts.
- **Neighbor-advertisement spoofing.** The same over IPv6: a host claiming the
  IPv6 router's address in neighbor advertisements. The router's MAC is pinned
  from its router advertisements, as the gateway's is from ARP.
- **Rogue DHCP, router advertisements and DHCPv6.** Whoever answers DHCP decides
  a client's gateway and DNS server; an unknown server is a classic redirect, and
  on IPv6 the same is done with router advertisements or DHCPv6 (mitm6).
- **LLMNR / NBT-NS / mDNS poisoning.** Responder answers every name lookup on
  the segment with its own address and harvests the credentials that follow.
  The tell is one host answering for many names that are not its own.
- **Lateral movement.** One LAN host reaching many others over SMB, RDP,
  WinRM or RPC in a few minutes.
- **Sweeps.** One host asking ARP for many addresses, or trying one port on
  many hosts, most of which never speak: finding out who is there.
- **Uploads.** A host sending far more to the internet than it normally does.
- **New devices.** A MAC address first seen after the learning period.

Note that a PC sees other hosts' unicast traffic only through a SPAN/mirror port
or a hub; without one, lateral movement and most LAN detections here can only
see what touches this machine (and broadcasts, which is how ARP, DHCP and the
name protocols work, so those still see the whole segment).

Each monitor returns finding dicts; IDSEngine turns them into alerts, which is
where cooldowns apply. The names devices give themselves go to on_device_name.
"""

import ipaddress
import logging
import os
import re
import struct
import threading
import time
import unicodedata
from collections import OrderedDict, deque

from src.config import as_float, as_int
from src.ipcache import classify

logger = logging.getLogger("NetSentinel.LAN")

__all__ = ['LanThreatMonitor', 'is_randomized_mac', 'is_failover_mac',
           'parse_dns_wire', 'parse_name_message', 'vendor_for_mac']

STATE_FILE = 'lan_state.json'

# An address changes hands only when the new MAC claims it twice this close
# together. A device rejoining Wi-Fi announces, once, the address it had on the
# network it was set up on, and moves on to its real one: two smart-home devices
# that both remembered 192.168.1.80 took turns "stealing" it hours apart, as a
# CRITICAL. A spoofer repeats itself every few seconds to keep caches poisoned,
# and a device that really owns an address keeps using it.
ARP_CONFIRM_SECONDS = 120
# A change is contested only if the previous owner was heard this recently.
ARP_CONTEST_SECONDS = 600

# The name services Responder answers, by port.
NAME_PORTS = {5355: 'LLMNR', 5353: 'mDNS', 137: 'NBT-NS'}
# An answer counts as answering a lookup when the lookup was this recent.
# Responder answers at once, and mDNS waits at most half a second (RFC 6762).
NAME_ASKED_SECONDS = 5

# An ARP sweep: one host broadcasting requests for this many addresses within
# the window, this many of them addresses that have sent nothing since this
# program started listening. nmap -sn or arp-scan asks a /24 for 254 in a
# few seconds. A host reaches only addresses it talks to, and a host that
# just started (Home Assistant, cache empty, polling forty devices at once)
# reaches devices that are there, which announce themselves: a handful of
# unplugged ones, not a dozen. Hosts refreshing an entry they have ask its MAC
# directly, not everyone. The gateway, which does ask for every address it
# routes, its DHCP pool's empty ones too, is not judged.
ARP_SWEEP_HOSTS = 24
ARP_SWEEP_SILENT = 12
ARP_SWEEP_WINDOW = 60
# A sweep of one port: connection attempts from one host to this many LAN hosts
# on the same port within the window, this many of them silent, for the same
# reason. Home Assistant polling forty plugs on port 80 reaches forty devices
# that answer. The five LATERAL_PORTS are LATERAL-MOVEMENT's, at a lower bar.
PORT_SWEEP_HOSTS = 24
PORT_SWEEP_SILENT = 12
PORT_SWEEP_WINDOW = 300
# Which addresses are silent can be said only after listening this long: at
# first, every device is.
SWEEP_LISTEN_SECONDS = 300
# NetSentinel's own network audit sweeps from this PC; its last requests can
# reach the rules a little after it ends.
AUDIT_GRACE_SECONDS = 60

# A name a device gives itself, as on_device_name receives it: at most this long
# (a DNS label's limit), and told again only when it changes or after this long.
DEVICE_NAME_MAX = 63
DEVICE_NAME_RETELL_SECONDS = 3600

# ─── MAC helpers ─────────────────────────────────────────────────────────────

# Virtual MACs that move between routers by design (RFC 5798 VRRP, Cisco HSRP
# and GLBP, CARP uses VRRP's). A gateway IP moving to one of these, or between
# them, is a failover, not an attack.
_FAILOVER_PREFIXES = ('00:00:5e:00:01:', '00:00:5e:00:02:', '00:00:0c:07:ac:',
                      '00:00:0c:9f:f', '00:07:b4:')


def _norm_mac(mac):
    return (mac or '').lower().replace('-', ':')


def is_multicast_mac(mac):
    try:
        return bool(int(_norm_mac(mac)[:2], 16) & 0x01)
    except ValueError:
        return True


def is_randomized_mac(mac):
    """Locally administered: phones and laptops pick these per network."""
    try:
        return bool(int(_norm_mac(mac)[:2], 16) & 0x02)
    except ValueError:
        return False


def is_failover_mac(mac):
    return _norm_mac(mac).startswith(_FAILOVER_PREFIXES)


def _usable_mac(mac):
    mac = _norm_mac(mac)
    return bool(mac) and mac != '00:00:00:00:00:00' and not is_multicast_mac(mac)


def _arp_sender_mac(mac):
    """
    A sender address worth tracking in ARP. Unlike a device identity, a group
    address here is kept: no real host sends ARP from one, so a binding to it
    is itself a sign of tampering.
    """
    mac = _norm_mac(mac)
    return bool(mac) and mac not in ('00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff')


def vendor_for_mac(mac):
    """The OUI vendor from Scapy's manufacturer database, or ''."""
    mac = _norm_mac(mac)
    if not mac or is_randomized_mac(mac):
        return ''
    try:
        from scapy.all import conf
        db = getattr(conf, 'manufdb', None)
        if db is None:
            return ''
        name = db._get_manuf(mac)
    except Exception:
        return ''
    if not name or _norm_mac(name) == mac:
        return ''
    return str(name)[:80]


def _is_lan(ip):
    if not ip:
        return False
    valid, private, multicast, link_local, loopback = classify(ip)
    return valid and (private or link_local) and not multicast and not loopback


# ─── DNS wire format (LLMNR, mDNS and NetBIOS name service share it) ──────────

def _read_name(buf, pos, depth=0):
    labels = []
    jumped_to = None
    for _ in range(128):
        if pos >= len(buf):
            raise ValueError('name past end')
        length = buf[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xc0 == 0xc0:
            if pos + 1 >= len(buf) or depth > 8:
                raise ValueError('bad pointer')
            target = ((length & 0x3f) << 8) | buf[pos + 1]
            if jumped_to is None:
                jumped_to = pos + 2
            pos = target
            depth += 1
            continue
        if length > 63 or pos + 1 + length > len(buf):
            raise ValueError('bad label')
        labels.append(buf[pos + 1:pos + 1 + length])
        pos += 1 + length
    return labels, (jumped_to if jumped_to is not None else pos)


def _decode_netbios(label):
    """First-level NetBIOS name encoding: 32 letters A-P for 16 bytes."""
    if len(label) != 32:
        return None
    try:
        raw = bytes(((label[i] - 0x41) << 4) | (label[i + 1] - 0x41)
                    for i in range(0, 32, 2))
    except ValueError:
        return None
    return raw[:15].decode('ascii', 'replace').rstrip(' \x00')


def _wire_name(labels, netbios=False):
    if netbios:
        name = _decode_netbios(labels[0]) if labels else None
        return name.lower() if name else ''
    return b'.'.join(labels).decode('utf-8', 'replace').lower()


def _target_name(buf, pos):
    """A name inside record data, or '' if it does not parse."""
    try:
        return _wire_name(_read_name(buf, pos)[0])
    except (ValueError, IndexError):
        return ''


def parse_name_message(payload, netbios=False):
    """
    A DNS-format message as the name-poisoning check needs it, or None if it
    does not parse:
      response   whether it is an answer
      questions  the names asked for
      answers    [(name, address)] for its address records
      own        names the sender gives as its own: the targets of its service
                 (SRV) records, and of reverse-lookup (PTR) records
    Names are lowercased; NetBIOS names are decoded. Bounded and strict: every
    byte here is attacker-supplied.
    """
    try:
        if len(payload) < 12:
            return None
        flags, qd, an, ns, ar = struct.unpack('>HHHHH', payload[2:12])
        msg = {'response': bool(flags & 0x8000), 'questions': [], 'answers': [], 'own': []}
        pos = 12
        for _ in range(min(qd, 16)):
            labels, pos = _read_name(payload, pos)
            pos += 4
            name = _wire_name(labels, netbios)
            if name:
                msg['questions'].append(name)
        for _ in range(min(an + ns + ar, 64)):
            labels, pos = _read_name(payload, pos)
            if pos + 10 > len(payload):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack('>HHIH', payload[pos:pos + 10])
            start = pos + 10
            rdata = payload[start:start + rdlen]
            pos = start + rdlen
            if len(rdata) != rdlen:
                break
            if netbios:
                if rtype == 0x20 and labels and rdlen >= 6:
                    name = _wire_name(labels, netbios=True)
                    if name:
                        msg['answers'].append((name, str(ipaddress.IPv4Address(rdata[2:6]))))
                continue
            name = _wire_name(labels)
            if rtype == 1 and rdlen == 4:
                msg['answers'].append((name, str(ipaddress.IPv4Address(rdata))))
            elif rtype == 28 and rdlen == 16:
                msg['answers'].append((name, str(ipaddress.IPv6Address(rdata))))
            elif rtype == 33 and rdlen > 6:
                msg['own'].append(_target_name(payload, start + 6))
            elif rtype == 12 and name.endswith(('.in-addr.arpa', '.ip6.arpa')):
                msg['own'].append(_target_name(payload, start))
        return msg
    except (ValueError, struct.error, IndexError):
        return None


def parse_dns_wire(payload, netbios=False):
    """
    (is_response, [(name, address)]) for the address records in a DNS-format
    message, or None if it does not parse.
    """
    msg = parse_name_message(payload, netbios)
    return None if msg is None else (msg['response'], msg['answers'])


def _short_name(name):
    name = name.lower().rstrip('.')
    return name[:-6] if name.endswith('.local') else name


# A browser in a WebRTC call hides its local addresses behind random UUID names in
# .local (draft-ietf-mmusic-mdns-ice-candidates) and answers mDNS for each one, so
# a single call made this computer "answer for 4 different names". Responder
# answers whatever is asked, wpad and mistyped names included, so leaving these
# out does not hide it.
_WEBRTC_NAME = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')


# ─── The monitor ─────────────────────────────────────────────────────────────

class LanThreatMonitor:
    """
    One object, several checks, one small persisted state file (the pinned
    gateway MAC, DHCP servers and routers learned, MACs already seen).
    `offline` (PCAP analysis) neither reads nor writes that file, and skips
    the checks that only mean something against this network's own history.
    """

    def __init__(self, config=None, net_env=None, state_path=None, offline=False, sensor=None):
        self.net_env = net_env
        self.offline = offline
        # Network sensor mode (src/sensor.py: SensorContext), else None. On a mirror
        # of a router's link, the router answers ARP for an address on every
        # network it routes, all from one MAC.
        self.sensor = sensor
        get = (lambda *keys, default=None: default) if config is None else config.get
        self.baseline_hours = as_float(get('ids', 'lan_baseline_hours', default=24), 24,
                                       lo=0, name='ids.lan_baseline_hours')
        self.arp_max_ips_per_mac = as_int(get('ids', 'arp_max_ips_per_mac', default=5), 5,
                                          lo=1, name='ids.arp_max_ips_per_mac')
        self.lateral_threshold = as_int(get('ids', 'lateral_fanout_hosts', default=10), 10,
                                        lo=2, name='ids.lateral_fanout_hosts')
        self.upload_floor_mb = as_float(get('ids', 'upload_spike_min_mb', default=50), 50,
                                        lo=1, name='ids.upload_spike_min_mb')
        self.new_device_alerts = bool(get('ids', 'new_device_alerts', default=True))

        if state_path is None and not offline and config is not None:
            try:
                from src.config import DB_DIR
                state_path = os.path.join(DB_DIR, STATE_FILE)
            except Exception:
                state_path = None
        self.state_path = None if offline else state_path
        self._lock = threading.Lock()
        self._dirty = False
        self._last_save = 0.0
        self.state = {'created': time.time(), 'gateway_macs': {}, 'dhcp_servers': [],
                      'routers': [], 'dhcpv6_servers': [], 'known_macs': {},
                      'gateway6_macs': {}}
        self._load()
        # This computer is never its own gateway. Before 1.9.0 read the route table
        # properly it was taken for one, and its MAC pinned; the pin outlived the fix.
        own = set(getattr(net_env, 'local_ips', None) or [])
        for ip in [ip for ip in self.state['gateway_macs'] if ip in own]:
            del self.state['gateway_macs'][ip]
            self._dirty = True

        # ARP
        self._started = time.time()
        self._gw_heard = {}               # gateway ip -> last time its pinned MAC spoke
        self._arp = {}                    # ip -> {'mac', 'last', 'history': [mac...]}
        self._mac_ips = {}                # mac -> {ip: last}
        self._garp = {}                   # mac -> deque[timestamps]
        # Neighbor advertisements: IPv6 router -> last time its pinned MAC spoke,
        # and the claims to its address waiting for a second ({'pending': ...}).
        self._gw6_heard = {}
        self._nd_claims = {}
        # Name poisoning: responder -> {'names': {name: last}, 'ips': set}
        self._responders = OrderedDict()
        self._name_owners = {}            # name -> {responder ids}
        self._asked = OrderedDict()       # name -> when someone last looked it up
        # Lateral movement: src -> {dst: last}
        self._fanout = {}
        # Sweeps: LAN address -> when it last sent anything, and the first
        # packet's time (silent means not heard since listening began).
        self._heard = {}
        self._listening_since = None
        self._audit_seen = None
        self._arp_asks = {}               # mac -> {target: last asked}
        self._port_sweeps = {}            # (src, port) -> {dst: last tried}
        # Uploads: src -> state
        self._uploads = {}
        self.stats = {'arp_seen': 0, 'dhcp_server_messages': 0, 'router_adverts': 0,
                      'name_responses': 0, 'new_devices': 0}
        # Called as on_device_name(mac, ip, name, source) with a name a device
        # gave itself, for the device list: source is 'dhcp' (option 12),
        # 'dhcp-vendor-class' (option 60), 'mdns', 'llmnr' or 'netbios'. mac is
        # '' when the frame carried none worth keeping. The name is the
        # sender's choice, cut and cleaned for display (_display_name), and is
        # never used to decide anything. None: names are not read.
        self.on_device_name = None
        self._names_told = {}             # (mac, ip, source) -> (name, when)

    # ─── State ──────────────────────────────────────────────────────────────

    def _load(self):
        if not self.state_path or not os.path.exists(self.state_path):
            return
        try:
            import json
            with open(self.state_path, encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict):
                for key, value in data.items():
                    if key in self.state and isinstance(value, type(self.state[key])):
                        self.state[key] = value
        except Exception as e:
            logger.warning("LAN state %s unreadable, starting fresh: %s", self.state_path, e)

    def save(self, force=False):
        if not self.state_path:
            return
        now = time.time()
        if not force and (not self._dirty or now - self._last_save < 60):
            return
        with self._lock:
            known = self.state['known_macs']
            if len(known) > 10000:
                for mac in sorted(known, key=known.get)[:len(known) - 10000]:
                    del known[mac]
            snapshot = {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
                        for k, v in self.state.items()}
            self._dirty = False
            self._last_save = now
        try:
            from src.config import atomic_write_json
            atomic_write_json(self.state_path, snapshot, indent=1)
        except Exception as e:
            logger.debug("LAN state save failed: %s", e)

    def in_baseline(self, now):
        if self.offline:
            return False
        return now - self.state.get('created', now) < self.baseline_hours * 3600

    def _gateways(self):
        gateways = list(getattr(self.net_env, 'gateways', None) or [])
        if self.sensor is not None:
            # Every router address on the networks a sensor watches is a gateway
            # to the hosts there: pinned to its MAC like this computer's own.
            for ip in self.sensor.router_addresses() + list(self.state['gateway_macs']):
                if ip not in gateways:
                    gateways.append(ip)
        return gateways

    def _is_router_mac(self, mac):
        """A sensor's router: a MAC in sensor.router_macs, or a pinned gateway's."""
        if self.sensor is None:
            return False
        return self.sensor.is_router_mac(mac) or any(
            p.get('mac') == mac for p in self.state['gateway_macs'].values())

    # ─── Entry point ────────────────────────────────────────────────────────

    def observe(self, pkt, now, outbound=False):
        """All checks for one packet. Returns a list of finding dicts."""
        findings = []
        proto = pkt.protocol
        self._hear(pkt.src_ip, now)
        if proto == 'ARP':
            findings.extend(self._observe_arp(pkt, now))
        elif proto == 'UDP':
            if pkt.src_port == 67 and pkt.dst_port == 68:
                findings.extend(self._observe_dhcp(pkt, now))
            elif pkt.src_port == 68 and pkt.dst_port == 67:
                self._observe_dhcp_client(pkt, now)
            elif pkt.src_port == 547 and pkt.dst_port == 546:
                findings.extend(self._observe_dhcpv6(pkt, now))
            elif pkt._raw_payload and (pkt.src_port in NAME_PORTS
                                       or pkt.dst_port in NAME_PORTS):
                findings.extend(self._observe_name_message(pkt, now))
        elif proto == 'ICMPv6' and pkt.icmp_type == 134:
            findings.extend(self._observe_router_advert(pkt, now))
        elif proto == 'ICMPv6' and pkt.icmp_type == 136:
            findings.extend(self._observe_neighbor_advert(pkt, now))

        if proto == 'TCP' and pkt.dst_port in LATERAL_PORTS:
            findings.extend(self._observe_lateral(pkt, now))
        elif proto == 'TCP' and 'S' in pkt.flags and 'A' not in pkt.flags:
            findings.extend(self._observe_port_sweep(pkt, now))
        if outbound and pkt.payload_size > 0:
            findings.extend(self._observe_upload(pkt, now))
        if self.new_device_alerts and not self.offline:
            findings.extend(self._observe_device(pkt, now))

        if self._dirty:
            self.save()
        return findings

    # ─── ARP ────────────────────────────────────────────────────────────────

    def _observe_arp(self, pkt, now):
        mac = _norm_mac(pkt.arp_hwsrc or pkt.src_mac)
        ip = pkt.src_ip
        if not ip or ip == '0.0.0.0' or not _arp_sender_mac(mac):
            return []          # RFC 5227 probes come from 0.0.0.0
        self.stats['arp_seen'] += 1
        findings = []
        router = self._is_router_mac(mac)
        if router:
            self.sensor.note_router_ip(ip)

        gratuitous = bool(pkt.dst_ip) and pkt.dst_ip == ip
        if gratuitous:
            burst = self._garp.setdefault(mac, deque(maxlen=64))
            burst.append(now)
            recent = sum(1 for t in burst if now - t <= 60)
            if recent >= 20:
                findings.append(self._finding(
                    'ARP-GRATUITOUS-BURST', 'MEDIUM', 'Burst of Gratuitous ARP',
                    f"{mac} sent {recent} gratuitous ARP announcements in 60 seconds",
                    {'mac': mac, 'ip_claimed': ip, 'announcements_60s': recent,
                     'vendor': vendor_for_mac(mac),
                     'description': ('Gratuitous ARP tells every host to update its '
                                     'cache. A failover sends a few; a steady stream is '
                                     'what ARP-poisoning tools send to keep caches '
                                     'pointed at them.'),
                     'recommendation': 'Find the device with this MAC on your switch '
                                       'or router and confirm what it is.'},
                    'MITM', key=f"ARP-GRATUITOUS-BURST:{mac}", hold=600))

        if pkt.arp_op == 1 and not gratuitous and \
                _norm_mac(pkt.dst_mac) in ('', 'ff:ff:ff:ff:ff:ff'):
            findings.extend(self._observe_arp_sweep(pkt, mac, ip, now, router))

        # The gateway's pinned MAC.
        if ip in self._gateways():
            findings.extend(self._check_gateway(ip, mac, now))

        entry = self._arp.get(ip)
        if entry is None:
            self._arp[ip] = {'mac': mac, 'last': now, 'history': [mac], 'pending': {}}
        elif entry['mac'] == mac:
            entry['last'] = now
        elif self._claim_confirmed(entry, mac, now):
            previous, prev_last = entry['mac'], entry['last']
            history = entry['history']
            flapping = mac in history[:-1]
            entry.update(mac=mac, last=now)
            history.append(mac)
            del history[:-6]
            failover = is_failover_mac(mac) or is_failover_mac(previous)
            # Both must be using the address at once. "Flapping" used to count on
            # its own, so a back-and-forth hours apart was two hosts fighting.
            contested = now - prev_last <= ARP_CONTEST_SECONDS
            if not failover and ip not in self._gateways() and contested:
                both_random = is_randomized_mac(mac) and is_randomized_mac(previous)
                severity = 'CRITICAL' if flapping else ('MEDIUM' if both_random else 'HIGH')
                findings.append(self._finding(
                    'ARP-SPOOF', severity, 'ARP Spoofing Detected',
                    f"IP {ip} changed MAC address",
                    {'ip_address': ip, 'previous_mac': previous, 'new_mac': mac,
                     'previous_vendor': vendor_for_mac(previous),
                     'new_vendor': vendor_for_mac(mac),
                     'seconds_since_previous_claim': round(now - prev_last, 1),
                     'flapping': flapping,
                     'arp_operation': {1: 'request', 2: 'reply'}.get(pkt.arp_op, 'unknown'),
                     'description': ('ARP spoofing is a man-in-the-middle attack where '
                                     'an attacker sends fake ARP messages to associate '
                                     'their MAC address with a legitimate IP, allowing '
                                     'traffic interception.'
                                     + (' The address is switching back and forth between '
                                        'MACs, which is two hosts fighting over it.'
                                        if flapping else '')
                                     + (' Both MACs are randomised, which can also be one '
                                        'phone or laptop changing its private address.'
                                        if both_random else '')),
                     'recommendation': 'Find both MACs in your router\'s list of clients. '
                                       'One you do not recognise is the one to look at; '
                                       'two of your own on one address is an address '
                                       'conflict, fixed by giving one another address.'},
                    'MITM'))

        # One MAC claiming many IPs. Not a sensor's router: it has an address on
        # every network it routes.
        claims = self._mac_ips.setdefault(mac, {})
        claims[ip] = now
        if len(claims) > self.arp_max_ips_per_mac:
            for stale in [a for a, t in claims.items() if now - t > 600]:
                del claims[stale]
            if len(claims) > self.arp_max_ips_per_mac and not is_failover_mac(mac) \
                    and not router:
                findings.append(self._finding(
                    'ARP-MAC-MULTI-IP', 'HIGH', 'One MAC Claiming Many IP Addresses',
                    f"{mac} claimed {len(claims)} IP addresses in 10 minutes",
                    {'mac': mac, 'vendor': vendor_for_mac(mac),
                     'ip_addresses': sorted(claims)[:20], 'count': len(claims),
                     'description': ('Poisoning a whole subnet means claiming every '
                                     'victim\'s address at the gateway. A Wi-Fi range '
                                     'extender in MAC-translation mode also does this, '
                                     'legitimately.'),
                     'recommendation': 'If this MAC is not a range extender or router you '
                                       'own, find it on your network.'},
                    'MITM', key=f"ARP-MAC-MULTI-IP:{mac}", hold=1800))

        if len(self._arp) > 4096:
            for k in list(self._arp)[:2048]:
                del self._arp[k]
        if len(self._mac_ips) > 4096:
            for k in list(self._mac_ips)[:2048]:
                del self._mac_ips[k]
        if len(self._garp) > 1024:
            for k in list(self._garp)[:512]:
                del self._garp[k]
        return findings

    def _observe_arp_sweep(self, pkt, mac, ip, now, router):
        target = pkt.dst_ip
        if router or not _is_lan(target) or is_failover_mac(mac) or \
                ip in self._gateways() or \
                any(p.get('mac') == mac for p in self.state['gateway_macs'].values()):
            return []
        if self._own_audit(ip, now):
            return []
        asked = self._arp_asks.get(mac)
        if asked is None:
            if len(self._arp_asks) >= 1024:
                for k in list(self._arp_asks)[:512]:
                    del self._arp_asks[k]
            asked = self._arp_asks[mac] = {}
        asked[target] = now
        if len(asked) > 256:
            for stale in [a for a, t in asked.items() if now - t > ARP_SWEEP_WINDOW]:
                del asked[stale]
            while len(asked) > 512:
                del asked[next(iter(asked))]
        if len(asked) < ARP_SWEEP_HOSTS or not self._sweeps_judged(now):
            return []
        recent = [a for a, t in asked.items() if now - t <= ARP_SWEEP_WINDOW]
        silent = [a for a in recent if a not in self._heard]
        if len(recent) < ARP_SWEEP_HOSTS or len(silent) < ARP_SWEEP_SILENT:
            return []
        return [self._finding(
            'ARP-SWEEP', 'MEDIUM', 'ARP Sweep of the Local Network',
            f"{ip} ({mac}) asked for {len(recent)} addresses in {ARP_SWEEP_WINDOW} seconds, "
            f"{len(silent)} of them silent",
            {'source_ip': ip, 'mac': mac, 'vendor': vendor_for_mac(mac),
             'addresses_asked': len(recent), 'silent_addresses': len(silent),
             'window_seconds': ARP_SWEEP_WINDOW, 'sample_targets': sorted(recent)[:20],
             'description': ('One host asking who has address after address, most of '
                             'which no device uses, is finding out what is on the '
                             'network: the first step of a scan or an intruder looking '
                             'around. Network inventory tools and some phone apps do it '
                             'too.'),
             'recommendation': 'If this host is not running a scanner you know of, '
                               'find out what is.'},
            'Reconnaissance', key=f"ARP-SWEEP:{mac}", hold=600)]

    # ─── What every sweep rule needs ────────────────────────────────────────

    def _hear(self, ip, now):
        """Note that a LAN address sent something: it is in use."""
        if self._listening_since is None:
            self._listening_since = now
        heard = self._heard
        if ip in heard:
            heard[ip] = now
        elif ip and ip != '0.0.0.0' and _is_lan(ip):
            if len(heard) >= 16384:
                for k in list(heard)[:8192]:
                    del heard[k]
            heard[ip] = now

    def _sweeps_judged(self, now):
        """Whether silent addresses mean anything yet: live, only after
        listening a while. A capture file is judged as it stands."""
        return self.offline or now - self._listening_since >= SWEEP_LISTEN_SECONDS

    def _own_audit(self, ip, now):
        """Whether ip is this PC's and its network audit is running, or just ended."""
        if ip not in (getattr(self.net_env, 'local_ips', None) or ()):
            return False
        try:
            from src import audit
            running = audit.is_running()
        except Exception:
            running = False
        if running:
            self._audit_seen = now
        return self._audit_seen is not None and now - self._audit_seen <= AUDIT_GRACE_SECONDS

    @staticmethod
    def _claim_confirmed(entry, mac, now):
        """Whether mac has now claimed the address twice within ARP_CONFIRM_SECONDS."""
        pending = entry.setdefault('pending', {})
        first = pending.pop(mac, None)
        if first is not None and now - first <= ARP_CONFIRM_SECONDS:
            return True
        pending[mac] = now
        while len(pending) > 8:
            pending.pop(min(pending, key=pending.get))
        return False

    def _check_gateway(self, ip, mac, now):
        pins = self.state['gateway_macs']
        pin = pins.get(ip)
        if pin is None:
            # Pinned on first sight, and kept across restarts (offline analysis
            # keeps it only for the file being read).
            with self._lock:
                pins[ip] = {'mac': mac, 'pinned_at': now, 'last_seen': now}
                self._dirty = True
            self._gw_heard[ip] = now
            return []
        if pin['mac'] == mac:
            self._gw_heard[ip] = now
            if now - pin.get('last_seen', 0) > 3600:
                pin['last_seen'] = now
                self._dirty = True
            return []
        if is_failover_mac(mac) or is_failover_mac(pin['mac']):
            return []
        # The router really was replaced: the pinned MAC has not been heard for a
        # whole day of this run while another answers. Re-pin, and say so once at
        # a lower level. Counted from this run's start, so a restart after a long
        # break does not hand the pin to whoever answers first.
        if now - self._gw_heard.get(ip, self._started) > 86400:
            with self._lock:
                old = pin['mac']
                pins[ip] = {'mac': mac, 'pinned_at': now, 'last_seen': now}
                self._dirty = True
            self._gw_heard[ip] = now
            return [self._finding(
                'ARP-GATEWAY-CHANGED', 'MEDIUM', 'Gateway MAC Address Changed',
                f"Gateway {ip} now answers from {mac} (was {old}, not seen for a day)",
                {'gateway_ip': ip, 'previous_mac': old, 'new_mac': mac,
                 'new_vendor': vendor_for_mac(mac),
                 'description': 'The router was probably replaced. The new MAC is now '
                                'the one expected.',
                 'recommendation': 'If you did not change your router, check what owns '
                                   'this MAC.'},
                'MITM')]
        return [self._finding(
            'ARP-SPOOF', 'CRITICAL', 'Gateway Impersonation (ARP Spoofing)',
            f"Gateway {ip} claimed by {mac}; it has always been {pin['mac']}",
            {'ip_address': ip, 'gateway': True, 'expected_mac': pin['mac'],
             'previous_mac': pin['mac'], 'new_mac': mac,
             'expected_vendor': vendor_for_mac(pin['mac']), 'new_vendor': vendor_for_mac(mac),
             'pinned_since': time.strftime('%Y-%m-%d %H:%M', time.localtime(pin['pinned_at'])),
             'description': ('Another device is answering for your gateway. Traffic to '
                             'the internet from hosts that believe it passes through '
                             'that device first.'),
             'recommendation': 'Treat this network as hostile until the device with '
                               'this MAC is found. Check the gateway\'s real MAC on '
                               'its label or admin page.'},
            'MITM', key=f"ARP-SPOOF-GW:{ip}:{mac}")]

    # ─── DHCP, router advertisements, DHCPv6 ──────────────────────────────

    def _known(self, configured, learned_key):
        return set(configured) | set(self.state[learned_key])

    def _learn(self, learned_key, value):
        with self._lock:
            if value not in self.state[learned_key]:
                self.state[learned_key].append(value)
                del self.state[learned_key][:-32]
                self._dirty = True

    def _learning(self, learned_key, value, now):
        """
        Whether an unknown DHCP server or router is taken as this network's own
        and not reported: during the baseline, when it is learned, and in a
        capture file, which has no history to judge by. The first one seen
        used to be learned whenever the list was empty, baseline or not. On a
        network with no IPv6 of its own the list is always empty, and that is
        the network mitm6 is for: the attacker's router advertisement and
        DHCPv6 answer were trusted in silence.
        """
        if self.offline:
            return True
        if not self.in_baseline(now):
            return False
        self._learn(learned_key, value)
        return True

    def _observe_dhcp(self, pkt, now):
        self.stats['dhcp_server_messages'] += 1
        msg_type, server_id = _dhcp_fields(pkt._raw_payload)
        if msg_type not in (None, 2, 5, 6):        # OFFER, ACK, NAK
            return []
        server = server_id or pkt.src_ip
        configured = list(getattr(self.net_env, 'dhcp_servers', None) or [])
        known = self._known(configured, 'dhcp_servers')
        if not configured:
            known |= set(self._gateways())
        if server in known or pkt.src_ip in known:
            return []
        # The router itself, serving one of its other networks: a trunk port hears
        # those broadcasts too, from the gateway's pinned MAC (as router adverts).
        pinned = {p['mac'] for p in self.state['gateway_macs'].values()}
        if _norm_mac(pkt.src_mac) in pinned:
            return []
        if not configured and self._learning('dhcp_servers', server, now):
            return []
        name = {2: 'OFFER', 5: 'ACK', 6: 'NAK'}.get(msg_type, 'server message')
        return [self._finding(
            'ROGUE-DHCP', 'HIGH', 'Unknown DHCP Server',
            f"DHCP {name} from {server}, which is not a known DHCP server",
            {'dhcp_server': server, 'source_ip': pkt.src_ip, 'source_mac': pkt.src_mac,
             'vendor': vendor_for_mac(pkt.src_mac), 'message': name,
             'known_servers': sorted(known)[:10],
             'description': ('Whoever answers DHCP tells clients which gateway and DNS '
                             'server to use. A second server, by mistake or on purpose, '
                             'redirects every client that listens to it.'),
             'recommendation': 'Find the device at this address. A travel router, a '
                               'misconfigured access point or an attack tool are the '
                               'usual causes.'},
            'MITM', key=f"ROGUE-DHCP:{server}", hold=3600)]

    def _observe_dhcp_client(self, pkt, now):
        """The host name and vendor class a client puts in its REQUEST or
        INFORM, for on_device_name. A DISCOVER has no address yet."""
        if self.on_device_name is None:
            return
        payload = pkt._raw_payload
        options = _dhcp_options(payload)
        if not options or options.get(53) not in (b'\x03', b'\x08'):
            return
        if payload[1] != 1 or payload[2] != 6:
            return                       # not an Ethernet address
        mac = ':'.join(f'{b:02x}' for b in payload[28:34])
        ip = str(ipaddress.IPv4Address(payload[12:16]))
        if ip == '0.0.0.0':
            requested = options.get(50, b'')
            if len(requested) != 4:
                return
            ip = str(ipaddress.IPv4Address(requested))
        if not _usable_mac(mac) or not _is_lan(ip):
            return
        for code, source in ((12, 'dhcp'), (60, 'dhcp-vendor-class')):
            if code in options:
                self._tell_name(mac, ip, options[code].decode('utf-8', 'replace'), source, now)

    def _observe_router_advert(self, pkt, now):
        self.stats['router_adverts'] += 1
        ident = _norm_mac(pkt.src_mac) or pkt.src_ip
        known = set(self.state['routers'])
        pinned = {p['mac'] for p in self.state['gateway_macs'].values()}
        if ident in known or ident in pinned or pkt.src_ip in known or \
                self._learning('routers', ident, now):
            self._pin_router6(pkt.src_ip, _norm_mac(pkt.src_mac), now)
            return []
        return [self._finding(
            'ROGUE-RA', 'HIGH', 'Unknown IPv6 Router Advertisement',
            f"{pkt.src_ip} ({pkt.src_mac or 'unknown MAC'}) is advertising itself as an "
            f"IPv6 router",
            {'router_ip': pkt.src_ip, 'router_mac': pkt.src_mac,
             'vendor': vendor_for_mac(pkt.src_mac), 'known_routers': sorted(known)[:10],
             'description': ('Hosts accept IPv6 router advertisements by default, even on '
                             'IPv4-only networks, so an unknown router can take over '
                             'their IPv6 routing and DNS.'),
             'recommendation': 'Identify the device. If IPv6 is not used here, consider '
                               'RA Guard on the switch.'},
            'MITM', key=f"ROGUE-RA:{ident}", hold=3600)]

    def _pin_router6(self, ip, mac, now):
        """
        A router this network knows advertised from ip: pin its MAC, for the
        neighbor-advertisement check, on first sight and across restarts, as
        _check_gateway pins the IPv4 gateway's. A rogue one is never pinned.
        """
        if not ip or not _usable_mac(mac):
            return
        pins = self.state['gateway6_macs']
        pin = pins.get(ip)
        if pin is None:
            with self._lock:
                pins[ip] = {'mac': mac, 'pinned_at': now, 'last_seen': now}
                while len(pins) > 32:
                    del pins[next(iter(pins))]
                self._dirty = True
        elif pin['mac'] != mac:
            return
        self._gw6_heard[ip] = now

    def _observe_neighbor_advert(self, pkt, now):
        """
        Someone claiming the IPv6 router's address. Only a claim hosts act on
        counts: one with the Override flag, which replaces the entry they have,
        and a link-layer address to put in it. Like ARP, a claim counts when
        made twice within ARP_CONFIRM_SECONDS; failover MACs move by design;
        the IPv4 gateway's pinned MAC (or a sensor's router's) is the router
        itself; and a router unheard for a day of this run was replaced.
        """
        advert = getattr(pkt, 'nd_advert', None)
        try:
            target, lladdr, override = advert
        except (TypeError, ValueError):
            return []
        if not isinstance(target, str) or not isinstance(lladdr, str):
            return []
        mac = _norm_mac(lladdr)
        pin = self.state['gateway6_macs'].get(target)
        if pin is None or not override or not _usable_mac(mac):
            return []
        if pin['mac'] == mac:
            self._gw6_heard[target] = now
            if now - pin.get('last_seen', 0) > 3600:
                pin['last_seen'] = now
                self._dirty = True
            return []
        if is_failover_mac(mac) or is_failover_mac(pin['mac']) or self._is_router_mac(mac) \
                or any(p.get('mac') == mac for p in self.state['gateway_macs'].values()):
            return []
        claims = self._nd_claims.setdefault(target, {})
        if len(self._nd_claims) > 64:
            self._nd_claims = {target: claims}
        if not self._claim_confirmed(claims, mac, now):
            return []
        if now - self._gw6_heard.get(target, self._started) > 86400:
            with self._lock:
                old = pin['mac']
                self.state['gateway6_macs'][target] = {'mac': mac, 'pinned_at': now,
                                                       'last_seen': now}
                self._dirty = True
            self._gw6_heard[target] = now
            return [self._finding(
                'NDP-GATEWAY-CHANGED', 'MEDIUM', 'IPv6 Router MAC Address Changed',
                f"IPv6 router {target} now answers from {mac} (was {old}, not seen for a day)",
                {'router_ip': target, 'previous_mac': old, 'new_mac': mac,
                 'new_vendor': vendor_for_mac(mac),
                 'description': 'The router was probably replaced. The new MAC is now '
                                'the one expected.',
                 'recommendation': 'If you did not change your router, check what owns '
                                   'this MAC.'},
                'MITM')]
        return [self._finding(
            'NDP-SPOOF', 'HIGH', 'IPv6 Router Impersonation (Neighbor Spoofing)',
            f"IPv6 router {target} claimed by {mac}; it has always been {pin['mac']}",
            {'ip_address': target, 'gateway': True, 'expected_mac': pin['mac'],
             'previous_mac': pin['mac'], 'new_mac': mac, 'sender_ip': pkt.src_ip,
             'expected_vendor': vendor_for_mac(pin['mac']), 'new_vendor': vendor_for_mac(mac),
             'pinned_since': time.strftime('%Y-%m-%d %H:%M',
                                           time.localtime(pin.get('pinned_at', now))),
             'description': ('Another device is sending neighbor advertisements for your '
                             'IPv6 router\'s address, telling hosts to send their IPv6 '
                             'traffic to it: ARP spoofing\'s IPv6 form (parasite6, '
                             'bettercap). It repeated the claim, as these tools do to keep '
                             'caches poisoned.'),
             'recommendation': 'Find the device with this MAC. RA Guard and ND '
                               'inspection on a managed switch stop this.'},
            'MITM', key=f"NDP-SPOOF:{target}:{mac}")]

    def _observe_dhcpv6(self, pkt, now):
        payload = pkt._raw_payload or b''
        msg_type = payload[0] if payload else None
        if msg_type not in (None, 2, 7):           # ADVERTISE, REPLY
            return []
        ident = _norm_mac(pkt.src_mac) or pkt.src_ip
        known = set(self.state['dhcpv6_servers'])
        # The gateway's pinned MAC is the router itself, as for DHCP and router
        # advertisements: it may turn IPv6 on long after the baseline.
        pinned = {p['mac'] for p in self.state['gateway_macs'].values()}
        if ident in known or ident in pinned or pkt.src_ip in known:
            return []
        if self._learning('dhcpv6_servers', ident, now):
            return []
        return [self._finding(
            'ROGUE-DHCPV6', 'HIGH', 'Unknown DHCPv6 Server',
            f"DHCPv6 {'REPLY' if msg_type == 7 else 'ADVERTISE'} from {pkt.src_ip}, "
            f"not a known DHCPv6 server",
            {'server_ip': pkt.src_ip, 'server_mac': pkt.src_mac,
             'vendor': vendor_for_mac(pkt.src_mac), 'known_servers': sorted(known)[:10],
             'description': ('Windows asks for DHCPv6 even on IPv4 networks, and an '
                             'answer can set its DNS server. That is how mitm6 takes '
                             'over name resolution.'),
             'recommendation': 'Identify the device answering. Disable IPv6 on hosts '
                               'that do not need it, or filter DHCPv6 at the switch.'},
            'MITM', key=f"ROGUE-DHCPV6:{ident}", hold=3600)]

    # ─── Name poisoning ─────────────────────────────────────────────────────

    def _observe_name_message(self, pkt, now):
        # A query goes to the service's port and an answer comes from it. Port
        # numbers alone are not enough: this PC's ordinary DNS lookups can leave
        # from 5353 or 5355, and their answers come back to it from port 53.
        protocol = NAME_PORTS.get(pkt.src_port) or NAME_PORTS.get(pkt.dst_port)
        msg = parse_name_message(pkt._raw_payload, netbios=(protocol == 'NBT-NS'))
        if not msg:
            return []
        if self.on_device_name is not None:
            self._names_announced(pkt, msg, protocol, now)
        if not msg['response']:
            if pkt.dst_port in NAME_PORTS:
                for name in msg['questions']:
                    short = _short_name(name)
                    if short:
                        self._asked[short] = now
                        self._asked.move_to_end(short)
                while len(self._asked) > 4096:
                    self._asked.popitem(last=False)
            return []
        if pkt.src_port not in NAME_PORTS or not msg['answers']:
            return []
        protocol = NAME_PORTS[pkt.src_port]
        self.stats['name_responses'] += 1
        # One identity per host: its MAC when the frame has one, so the answers it
        # sends over IPv4 and over IPv6 are one responder, not two.
        responder = _norm_mac(pkt.src_mac) or pkt.src_ip
        entry = self._responders.get(responder)
        if entry is None:
            entry = self._responders[responder] = {'names': {}, 'ips': set(),
                                                   'protocols': set(), 'own': set()}
            while len(self._responders) > 1024:
                self._responders.popitem(last=False)
        entry['ips'].add(pkt.src_ip)
        entry['protocols'].add(protocol)
        own = entry['own']
        for name in msg['own']:
            short = _short_name(name)
            if short and len(own) < 64:
                own.add(short)
        for name, _address in msg['answers']:
            short = _short_name(name)
            if not short or (protocol == 'mDNS' and _WEBRTC_NAME.fullmatch(short)):
                continue
            owners = self._name_owners.setdefault(short, set())
            owners.add(responder)
            # Responder answers lookups. Home Assistant announcing its own names
            # unasked (its hostname, its instance ID, its Matter name, an add-on)
            # answered nothing, nor does a host answering for the names its own
            # services point to.
            asked = self._asked.get(short)
            if asked is None or now - asked > NAME_ASKED_SECONDS or short in own:
                continue
            entry['names'][short] = now
        for stale in [n for n, t in entry['names'].items() if now - t > 600]:
            del entry['names'][stale]
        if len(self._name_owners) > 8192:
            self._name_owners.clear()

        names = entry['names']
        if len(names) < 4:
            return []
        conflicts = {n: sorted(self._name_owners.get(n, ()))[:5] for n in names
                     if len(self._name_owners.get(n, ())) > 1}
        return [self._finding(
            'NAME-POISONING', 'HIGH', 'Name Poisoning (Responder Pattern)',
            f"{responder} answered {protocol} lookups for {len(names)} different names",
            {'responder': responder, 'responder_ips': sorted(entry['ips'])[:5],
             'protocols': sorted(entry['protocols']),
             'names_answered': sorted(names)[:20],
             'names_also_answered_by_others': conflicts,
             'vendor': vendor_for_mac(responder) if ':' in responder and
             len(responder) == 17 else '',
             'description': ('A host normally answers name lookups only for its own name. '
                             'Answering for many is what Responder and similar tools do, '
                             'to collect the password hashes clients then send. (An Apple '
                             'Bonjour sleep proxy answers for sleeping Macs, and can '
                             'look similar.)'),
             'recommendation': 'Find this host. Disable LLMNR and NetBIOS over TCP/IP '
                               'by group policy where they are not needed.'},
            'MITM', key=f"NAME-POISONING:{responder}", hold=1800)]

    def _names_announced(self, pkt, msg, protocol, now):
        """
        The names a host gives for its own address, for on_device_name: in an
        answer nobody just asked for (mDNS announces itself so; Responder
        answers what was asked, with its own address), or in a NetBIOS name
        registration. An answer for another address is not the sender's
        name: a Bonjour sleep proxy answers for the Macs that sleep.
        """
        if msg['response']:
            if pkt.src_port not in NAME_PORTS:
                return
        elif not (protocol == 'NBT-NS' and pkt.dst_port == 137):
            return
        source = {'mDNS': 'mdns', 'LLMNR': 'llmnr', 'NBT-NS': 'netbios'}[protocol]
        mac = _norm_mac(pkt.src_mac)
        for name, address in msg['answers'][:8]:
            if address != pkt.src_ip:
                continue
            short = _short_name(name)
            if not short or _WEBRTC_NAME.fullmatch(short):
                continue
            if msg['response']:
                asked = self._asked.get(short)
                if asked is not None and now - asked <= NAME_ASKED_SECONDS:
                    continue
            self._tell_name(mac if _usable_mac(mac) else '', pkt.src_ip, short, source, now)

    def _tell_name(self, mac, ip, name, source, now):
        name = _display_name(name)
        if not name:
            return
        key = (mac, ip, source)
        told = self._names_told.get(key)
        if told is not None and told[0] == name and now - told[1] < DEVICE_NAME_RETELL_SECONDS:
            return
        if len(self._names_told) >= 4096:
            for k in list(self._names_told)[:2048]:
                del self._names_told[k]
        self._names_told[key] = (name, now)
        try:
            self.on_device_name(mac, ip, name, source)
        except Exception as e:
            logger.debug("on_device_name failed: %s", e)

    # ─── Lateral movement ───────────────────────────────────────────────────

    def _observe_lateral(self, pkt, now):
        if not (_is_lan(pkt.src_ip) and _is_lan(pkt.dst_ip)):
            return []
        if pkt.flags and not ('S' in pkt.flags and 'A' not in pkt.flags):
            return []          # count connection attempts, not every segment
        targets = self._fanout.setdefault(pkt.src_ip, {})
        targets[pkt.dst_ip] = (now, pkt.dst_port)
        for stale in [d for d, (t, _) in targets.items() if now - t > 300]:
            del targets[stale]
        if len(self._fanout) > 4096:
            for k in list(self._fanout)[:2048]:
                del self._fanout[k]
        if len(targets) < self.lateral_threshold:
            return []
        ports = sorted({p for _, p in targets.values()})
        return [self._finding(
            'LATERAL-MOVEMENT', 'HIGH', 'Possible Lateral Movement',
            f"{pkt.src_ip} connected to {len(targets)} LAN hosts over "
            f"{', '.join(LATERAL_PORTS[p] for p in ports)} in 5 minutes",
            {'source_ip': pkt.src_ip, 'targets': sorted(targets)[:25],
             'target_count': len(targets), 'ports': ports, 'window_seconds': 300,
             'description': ('Reaching many machines over SMB, RDP, WinRM or RPC in a short '
                             'time is how ransomware and intruders spread. Backup servers, '
                             'management tools and network scanners also do it.'),
             'recommendation': 'If this host is not a server or admin tool that is '
                               'expected to do this, isolate it and check it.'},
            'Lateral Movement', key=f"LATERAL-MOVEMENT:{pkt.src_ip}", hold=1800)]

    def _observe_port_sweep(self, pkt, now):
        src, dst, port = pkt.src_ip, pkt.dst_ip, pkt.dst_port
        if not (_is_lan(src) and _is_lan(dst)) or self._own_audit(src, now):
            return []
        key = (src, port)
        tried = self._port_sweeps.get(key)
        if tried is None:
            if len(self._port_sweeps) >= 4096:
                for k in list(self._port_sweeps)[:2048]:
                    del self._port_sweeps[k]
            tried = self._port_sweeps[key] = {}
        tried[dst] = now
        if len(tried) > 256:
            for stale in [d for d, t in tried.items() if now - t > PORT_SWEEP_WINDOW]:
                del tried[stale]
            while len(tried) > 512:
                del tried[next(iter(tried))]
        if len(tried) < PORT_SWEEP_HOSTS or not self._sweeps_judged(now):
            return []
        recent = [d for d, t in tried.items() if now - t <= PORT_SWEEP_WINDOW]
        silent = [d for d in recent if d not in self._heard]
        if len(recent) < PORT_SWEEP_HOSTS or len(silent) < PORT_SWEEP_SILENT:
            return []
        return [self._finding(
            'PORT-SWEEP', 'MEDIUM', 'Sweep of One Port Across the Network',
            f"{src} tried port {port} on {len(recent)} LAN hosts in "
            f"{PORT_SWEEP_WINDOW // 60} minutes, {len(silent)} of them silent",
            {'source_ip': src, 'port': port, 'hosts_tried': len(recent),
             'silent_hosts': len(silent), 'window_seconds': PORT_SWEEP_WINDOW,
             'sample_targets': sorted(recent)[:20],
             'description': ('One host trying the same port on address after address, '
                             'most of which no device uses, is looking for every '
                             'machine that runs one service: a scan, or a worm or '
                             'intruder looking for its next target.'),
             'recommendation': 'If this host is not running a scanner you know of, '
                               'find out what is.'},
            'Reconnaissance', key=f"PORT-SWEEP:{src}:{port}", hold=1800)]

    # ─── Uploads ────────────────────────────────────────────────────────────

    def _observe_upload(self, pkt, now):
        src = pkt.src_ip
        state = self._uploads.get(src)
        if state is None:
            if len(self._uploads) >= 1024:
                del self._uploads[next(iter(self._uploads))]
            state = self._uploads[src] = {'start': now, 'bytes': 0.0, 'windows': 0,
                                          'mean': 0.0, 'var': 0.0, 'alerted': False,
                                          'dests': {}}
        elapsed = now - state['start']
        if elapsed >= UPLOAD_WINDOW_SEC:
            # Close the window, plus any idle ones since: a host idle for an hour
            # has an hour of zero windows, which belong in its baseline.
            closed = min(int(elapsed // UPLOAD_WINDOW_SEC), 288)
            for i in range(closed):
                self._update_baseline(state, state['bytes'] if i == 0 else 0.0)
            state['start'] += closed * UPLOAD_WINDOW_SEC
            if now - state['start'] >= UPLOAD_WINDOW_SEC:
                state['start'] = now
            state['bytes'] = 0.0
            state['alerted'] = False
            state['dests'] = {}
        weight = max(1, int(getattr(pkt, 'sample_weight', 1) or 1))
        size = pkt.payload_size * weight
        state['bytes'] += size
        dests = state['dests']
        if pkt.dst_ip in dests or len(dests) < 64:
            dests[pkt.dst_ip] = dests.get(pkt.dst_ip, 0) + size

        if state['alerted'] or state['windows'] < UPLOAD_MIN_WINDOWS:
            return []
        mb = state['bytes'] / (1024 * 1024)
        mean_mb = state['mean'] / (1024 * 1024)
        std_mb = (state['var'] ** 0.5) / (1024 * 1024)
        limit = max(self.upload_floor_mb, mean_mb + 4 * std_mb, mean_mb * 4)
        if mb <= limit:
            return []
        state['alerted'] = True
        top = sorted(dests.items(), key=lambda kv: kv[1], reverse=True)[:5]
        return [self._finding(
            'UPLOAD-SPIKE', 'MEDIUM', 'Unusual Upload Volume',
            f"{src} sent {mb:.0f} MB to the internet in {UPLOAD_WINDOW_SEC // 60} minutes "
            f"(normally about {mean_mb:.1f} MB)",
            {'source_ip': src, 'megabytes_this_window': round(mb, 1),
             'window_seconds': UPLOAD_WINDOW_SEC,
             'baseline_mean_mb': round(mean_mb, 2), 'baseline_std_mb': round(std_mb, 2),
             'baseline_windows': state['windows'], 'threshold_mb': round(limit, 1),
             'top_destinations': [{'ip': ip, 'mb': round(b / (1024 * 1024), 1)} for ip, b in top],
             'sampling_compensated': weight > 1,
             'description': ('This host is uploading far more than its own normal. Cloud '
                             'backups, video calls and large shares do this; so does data '
                             'theft.'),
             'recommendation': 'Check which process is sending, and to where.'},
            'Exfiltration', key=f"UPLOAD-SPIKE:{src}", hold=UPLOAD_WINDOW_SEC)]

    @staticmethod
    def _update_baseline(state, value):
        if state['windows'] == 0:
            state['mean'], state['var'] = value, 0.0
        else:
            diff = value - state['mean']
            state['mean'] += UPLOAD_ALPHA * diff
            state['var'] = (1 - UPLOAD_ALPHA) * (state['var'] + UPLOAD_ALPHA * diff * diff)
        state['windows'] += 1

    # ─── New devices ────────────────────────────────────────────────────────

    def _observe_device(self, pkt, now):
        if pkt.protocol == 'ARP':
            mac, ip = _norm_mac(pkt.arp_hwsrc or pkt.src_mac), pkt.src_ip
        else:
            mac, ip = _norm_mac(pkt.src_mac), pkt.src_ip
        if not _usable_mac(mac) or not _is_lan(ip) or ip == '0.0.0.0':
            return []
        known = self.state['known_macs']
        if mac in known:
            return []
        with self._lock:
            known[mac] = now
            self._dirty = True
        if is_randomized_mac(mac) or self.in_baseline(now):
            # Randomised MACs are per-network and may rotate: alerting on each
            # would report the same phone again and again.
            return []
        if ip in (getattr(self.net_env, 'local_ips', None) or ()):
            return []
        self.stats['new_devices'] += 1
        vendor = vendor_for_mac(mac)
        return [self._finding(
            'NEW-DEVICE', 'LOW', 'New Device on the Network',
            f"First sighting of {mac}{' (' + vendor + ')' if vendor else ''} at {ip}",
            {'mac': mac, 'ip_address': ip, 'vendor': vendor or 'unknown',
             'first_seen': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now)),
             'description': 'A device this network has not seen before, after the '
                            'learning period.',
             'recommendation': 'If you do not recognise it, find it on your router\'s '
                               'client list.'},
            'Inventory', key=f"NEW-DEVICE:{mac}")]

    # ─── Helpers ────────────────────────────────────────────────────────────

    @staticmethod
    def _finding(rule_id, severity, title, description, evidence, category,
                 key=None, hold=None):
        return {'rule_id': rule_id, 'severity': severity, 'title': title,
                'description': description, 'evidence': evidence,
                'category': category, 'cooldown_key': key, 'hold_sec': hold}

    def get_stats(self):
        return dict(self.stats,
                    gateway_pins=dict((ip, p['mac']) for ip, p in
                                      self.state['gateway_macs'].items()),
                    known_devices=len(self.state['known_macs']),
                    in_baseline=self.in_baseline(time.time()))


LATERAL_PORTS = {445: 'SMB', 3389: 'RDP', 5985: 'WinRM', 5986: 'WinRM/TLS', 135: 'RPC'}

UPLOAD_WINDOW_SEC = 300
UPLOAD_MIN_WINDOWS = 12          # an hour of history before judging
UPLOAD_ALPHA = 0.1


def _display_name(raw):
    """
    A name off the network, fit only to be shown: control and formatting
    characters out (a terminal escape, a line break, a right-to-left override
    that makes 'invoice\u202etxt.exe' read as something else), trimmed, and
    at most DEVICE_NAME_MAX characters.
    """
    clean = ''.join(c for c in str(raw)[:4 * DEVICE_NAME_MAX]
                    if unicodedata.category(c) not in ('Cc', 'Cf'))
    return clean.strip()[:DEVICE_NAME_MAX].strip()


def _dhcp_options(payload):
    """{code: value} from a BOOTP/DHCP payload's options, {} if it has none."""
    if not payload or len(payload) < 240 or payload[236:240] != b'\x63\x82\x53\x63':
        return {}
    options = {}
    pos = 240
    while pos + 1 < len(payload) and len(options) < 64:
        code = payload[pos]
        if code == 255:
            break
        if code == 0:
            pos += 1
            continue
        length = payload[pos + 1]
        value = payload[pos + 2:pos + 2 + length]
        if len(value) != length:
            break
        options.setdefault(code, value)
        pos += 2 + length
    return options


def _dhcp_fields(payload):
    """(message type, server identifier) from a BOOTP/DHCP payload, if present."""
    if not payload or len(payload) < 240 or payload[236:240] != b'\x63\x82\x53\x63':
        return None, None
    msg_type = server = None
    pos = 240
    while pos < len(payload):
        code = payload[pos]
        if code == 255:
            break
        if code == 0:
            pos += 1
            continue
        if pos + 1 >= len(payload):
            break
        length = payload[pos + 1]
        value = payload[pos + 2:pos + 2 + length]
        if code == 53 and length == 1 and value:
            msg_type = value[0]
        elif code == 54 and length == 4 and len(value) == 4:
            server = str(ipaddress.IPv4Address(value))
        pos += 2 + length
    return msg_type, server

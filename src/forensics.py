"""
Network Forensics & Security Audit Engine
===========================================
Analyzes packet captures for:

1. CREDENTIAL EXPOSURE - Finds plaintext passwords, auth tokens, API keys
   in unencrypted protocols (FTP, HTTP, Telnet, SMTP, POP3, SNMP, etc.)

2. FLOW CLASSIFICATION - ML-based behavioral classification of network flows
   (streaming, browsing, file transfer, VoIP, etc.) using packet patterns

3. SECURITY AUDIT - Identifies insecure protocols, misconfigurations, and
   policy violations on the network

4. NARRATIVE TIMELINE - Plain-English summary of what happened in a capture

Designed for PCAP analysis but can also run on live traffic.
"""

import ipaddress
import re
import logging
import base64
import itertools
from collections import defaultdict, Counter, deque
from datetime import datetime

from src.ipcache import is_multicast_addr, is_private as _is_private

logger = logging.getLogger("NetSentinel.Forensics")

# Live, this engine runs for as long as the app does, and every one of these
# grew without limit. The caps keep the newest findings.
MAX_CREDENTIALS = 1000
MAX_SENSITIVE = 2000
MAX_SECURITY_FINDINGS = 2000
MAX_TIMELINE = 5000
MAX_FLOWS = 20000
MAX_CONTEXT_IPS = 20000
# Insecure services and DHCP devices kept: well past a LAN's, short of a scan's.
MAX_SERVICES = 5000
MAX_DHCP_DEVICES = 5000


class BoundedLog:
    """
    An append-only list that keeps only the newest `maxlen` entries.

    len() and indices count every entry ever appended, so a reader holding a
    cursor (`log[cursor:]`, then `cursor = len(log)`, as the app does to alert
    on new findings) keeps working after old entries are dropped. Iteration
    yields what is retained.
    """

    __slots__ = ('_items', '_total')

    def __init__(self, maxlen):
        self._items = deque(maxlen=maxlen)
        self._total = 0

    def append(self, item):
        self._items.append(item)
        self._total += 1

    def __len__(self):
        return self._total

    def __iter__(self):
        return iter(list(self._items))

    @property
    def dropped(self):
        return self._total - len(self._items)

    def __getitem__(self, index):
        offset = self._total - len(self._items)    # absolute index of the oldest kept
        if isinstance(index, slice):
            start, stop, step = index.indices(self._total)
            if step != 1:
                return [self[i] for i in range(start, stop, step) if i >= offset]
            lo = max(start, offset) - offset
            hi = max(stop, offset) - offset
            return list(itertools.islice(self._items, lo, hi))
        if index < 0:
            index += self._total
        if index < offset or index >= self._total:
            raise IndexError('entry no longer retained')
        return self._items[index - offset]

    def __repr__(self):
        return f"<BoundedLog {len(self._items)} kept of {self._total}>"


# ═══════════════════════════════════════════════════════════════════════════════
#  CREDENTIAL & SENSITIVE DATA PATTERNS
# ═══════════════════════════════════════════════════════════════════════════════

# FTP commands that carry credentials
# BACnet service numbering is per-APDU-type: confirmed and unconfirmed services
# are separate namespaces that both start at 0. Merging them into one dict made
# Time-Synchronization(6) and Who-Has(7) resolve to CreateObject/DeleteObject.
BACNET_APDU_TYPES = {
    0: 'Confirmed-Request', 1: 'Unconfirmed-Request', 2: 'Simple-ACK',
    3: 'Complex-ACK', 4: 'Segment-ACK', 5: 'Error', 6: 'Reject', 7: 'Abort',
}

BACNET_UNCONFIRMED_SERVICES = {
    0: 'I-Am (device discovery response)',
    1: 'I-Have',
    2: 'Unconfirmed-COV-Notification',
    3: 'Unconfirmed-Event-Notification',
    4: 'Unconfirmed-Private-Transfer',
    5: 'Unconfirmed-Text-Message',
    6: 'Time-Synchronization',
    7: 'Who-Has',
    8: 'Who-Is (device discovery)',
    9: 'UTC-Time-Synchronization',
}

BACNET_CONFIRMED_SERVICES = {
    6: 'AtomicReadFile',
    7: 'AtomicWriteFile',
    10: 'CreateObject',
    11: 'DeleteObject',
    12: 'ReadProperty',
    14: 'ReadPropertyMultiple',
    15: 'WriteProperty — CONTROL COMMAND',
    16: 'WritePropertyMultiple — CONTROL COMMAND',
    17: 'DeviceCommunicationControl',
    20: 'ReinitializeDevice — DEVICE RESET',
}

# BACnet/IP's UDP ports (0xBAC0 to 0xBACF), as config.BACNET_CAPTURE_EXCLUSION.
BACNET_PORT_RANGE = range(47808, 47824)


def is_bacnet_traffic(pkt_info):
    """UDP to or from one of BACnet/IP's ports."""
    return pkt_info.protocol == 'UDP' and (pkt_info.dst_port in BACNET_PORT_RANGE
                                           or pkt_info.src_port in BACNET_PORT_RANGE)


def bacnet_request(payload):
    """
    (APDU type, service choice, APDU offset) for a BACnet/IP request, or None
    for anything else: an acknowledgement, a network-layer message, or too short.
    The caller has checked the BVLC header.

    Per ASHRAE 135 clauses 6.2 and 20.1. The old reading took a confirmed
    request's invoke ID for its service, so any request numbered 15, 16 or 20
    was a CRITICAL "BACnet WRITE" or "RESET"; wanted a byte past the end of a
    global Who-Is, the commonest discovery there is; and skipped neither a
    forwarded broadcast's origin nor a routed packet's addresses.
    """
    if payload[1] not in (0x04, 0x09, 0x0a, 0x0b):   # BVLC functions with an NPDU
        return None
    i = 10 if payload[1] == 0x04 else 4      # Forwarded-NPDU carries its origin
    if len(payload) < i + 2 or payload[i] != 0x01:   # NPDU version 1
        return None
    control = payload[i + 1]
    i += 2
    if control & 0x80:                       # network-layer message: no APDU
        return None
    if control & 0x20:                       # DNET, DLEN, DADR
        if len(payload) < i + 3:
            return None
        i += 3 + payload[i + 2]
    if control & 0x08:                       # SNET, SLEN, SADR
        if len(payload) < i + 3:
            return None
        i += 3 + payload[i + 2]
    if control & 0x20:                       # hop count
        i += 1
    if len(payload) <= i:
        return None
    apdu_type = payload[i] >> 4
    if apdu_type == 1:                       # type, service
        choice = i + 1
    elif apdu_type == 0:                     # type, max segs/APDU, invoke ID,
        choice = i + (5 if payload[i] & 0x08 else 3)   # [sequence, window], service
    else:
        return None
    if len(payload) <= choice:
        return None
    return apdu_type, payload[choice], i


_TEXT_BYTES = frozenset(range(0x20, 0x7f)) | {0x09, 0x0a, 0x0d}


def looks_like_text(payload, sample=512):
    """
    Whether a payload reads as text: nine bytes in ten printable ASCII, judged
    on its start. A form or JSON body does; compressed or encrypted data has
    about four in ten, and a field-like "pwd:" turns up in it by chance.
    """
    head = payload[:sample]
    if not head:
        return False
    return sum(b in _TEXT_BYTES for b in head) >= 0.9 * len(head)


def is_private_address(ip):
    """
    RFC1918 / loopback / link-local check.

    Not str.startswith('172.') — that covers 172.0.0.0/8, so it wrongly treats the
    public ranges 172.0-15.x and 172.32-255.x as internal. Only 172.16.0.0/12 is private.
    """
    return _is_private(ip)


# Updaters that download over plain HTTP by design: what they fetch is signed and
# checked before use, so the transport protects nothing. Windows Update and Edge's
# updater were reported as insecure services. Matched on a dot boundary, so
# eset.com.example.net is not ESET (a substring match used to say it was).
# ESET's LiveGrid reputation lookups (eset.systems) go over plain HTTP too, with
# a body ESET encrypts itself: 77 bytes as random as 77 bytes can be.
SOFTWARE_UPDATE_HOSTS = (
    'windowsupdate.com', 'update.microsoft.com', 'delivery.mp.microsoft.com',
    'download.microsoft.com', 'officecdn.microsoft.com', 'eset.com', 'eset.systems',
    'edgedl.me.gvt1.com', 'dl.google.com', 'steamcontent.com',
)


def is_modbus_frame(payload):
    """A Modbus/TCP message: an MBAP header (protocol id 0, a length that covers
    the rest) and a function code."""
    if len(payload) < 8 or payload[2:4] != b'\x00\x00':
        return False
    return int.from_bytes(payload[4:6], 'big') == len(payload) - 6


def service_ports(pkt_info):
    """
    A packet's (destination, source) ports, as services. Once capture knows
    which end of a TCP connection is the server (capture.TcpRoles), the client's
    port is 0, so it matches no service. Taking either port for the service made
    this computer's outgoing ports into services: an HTTP GET sent from local
    port 6379 was "Redis", the reply to one sent from 5900 "VNC".
    """
    server = getattr(pkt_info, 'server_port', 0) if pkt_info.protocol == 'TCP' else 0
    if not server:
        return pkt_info.dst_port, pkt_info.src_port
    return (pkt_info.dst_port if pkt_info.dst_port == server else 0,
            pkt_info.src_port if pkt_info.src_port == server else 0)


def host_matches(host, suffixes):
    """Whether host is one of these names or under one, on a dot boundary."""
    host = (host or '').lower().strip().rstrip('.').split(':')[0]
    return any(host == s or host.endswith('.' + s) for s in suffixes)


def is_software_update_host(host):
    return host_matches(host, SOFTWARE_UPDATE_HOSTS)


# Certificate checks go over plain HTTP by design too (RFC 5280, RFC 6960): a
# revocation list, an OCSP answer or an issuer's certificate is signed by the
# certificate authority. Let's Encrypt, HARICA and DigiCert fetches were each
# an "Unencrypted HTTP Service".
_CERTIFICATE_HOSTS = ('c.lencr.org', 'o.lencr.org', 'i.lencr.org', 'pki.goog')
_SIGNED_FILE_SUFFIXES = (b'.crl', b'.crt', b'.cer', b'.p7c')
# Windows Update and Store downloads, also from a cache server addressed by IP
# (Microsoft Connected Cache, often inside the ISP), where no host name matches:
# Delivery Optimization asking for its own path.
_SIGNED_PATH_PREFIXES = (b'/filestreamingservice/files/',)
_SIGNED_PATH_AGENT = b'user-agent: microsoft-delivery-optimization/'


# Every pattern in this file is compiled here, at the top level, and none is
# given to re.search() as text inside a function: tests/test_forensics_patterns.py
# runs each one it finds here over hostile payloads, and fails on a slow one.
_PERCENT_ESCAPE_RE = re.compile(rb'%([0-9A-Fa-f]{2})')
_SLASHES_RE = re.compile(rb'/{2,}')


def is_ocsp_get(path):
    """
    An OCSP check sent by GET (RFC 6960, appendix A.1): the last segment of the
    path is the DER request, base64 and URL-encoded. Recognised by what it is,
    since the responders' names vary: status.thawte.com, oneocsp.microsoft.com.
    """
    segment = path.split(b'?')[0].rsplit(b'/', 1)[-1]
    segment = _PERCENT_ESCAPE_RE.sub(lambda m: bytes([int(m.group(1), 16)]), segment)
    if not 8 <= len(segment) <= 2048:
        return False
    try:
        der = base64.b64decode(segment + b'=' * (-len(segment) % 4), validate=True)
    except ValueError:
        return False
    if len(der) < 2 or der[0] != 0x30:          # a DER SEQUENCE...
        return False
    size = der[1]
    if size < 0x80:
        return len(der) == size + 2              # ...exactly as long as it says
    width = size & 0x7f
    if width not in (1, 2) or len(der) < 2 + width:
        return False
    return len(der) == int.from_bytes(der[2:2 + width], 'big') + 2 + width


# LAN discovery over HTTP (replay, 2026-12-16): Windows fetches UPnP device
# and service descriptions and Web Services for Devices metadata in plain HTTP,
# over IPv4 and fe80::, because that is how those protocols work. Each was an
# "Unencrypted HTTP Service" the owner could do nothing about.
_UPNP_AGENT_RE = re.compile(rb'^User-Agent:[^\r\n]*\bUPnP/', re.IGNORECASE | re.MULTILINE)
_UPNP_PATH_PREFIXES = (b'/upnphost/',)
_UPNP_FILE_ENDINGS = (b'desc.xml', b'description.xml', b'scpd.xml')
WSD_PORTS = (5357, 5358)
_WSD_CONTENT_TYPE_RE = re.compile(rb'^Content-Type:[ \t]*application/soap\+xml',
                                  re.IGNORECASE | re.MULTILINE)


def is_discovery_fetch(payload, port):
    """
    An HTTP request that is LAN discovery: a UPnP description fetch (a UPnP
    user agent, or a description's path) on any port, or WSD metadata (a path
    under /wsd, or a SOAP request) on WSD's own ports.
    """
    request = HTTP_REQUEST_RE.match(payload)
    if not request:
        return False
    path = request.group(2).split(b'?')[0].lower()
    if _UPNP_AGENT_RE.search(payload) or path.startswith(_UPNP_PATH_PREFIXES):
        return True
    if path.rsplit(b'/', 1)[-1].endswith(_UPNP_FILE_ENDINGS):
        return True
    return port in WSD_PORTS and (path.startswith(b'/wsd')
                                  or bool(_WSD_CONTENT_TYPE_RE.search(payload)))


def is_signed_fetch(host, payload):
    """An HTTP request for something signed: a software update, a revocation
    list, an OCSP check or a certificate."""
    if is_software_update_host(host) or host_matches(host, _CERTIFICATE_HOSTS):
        return True
    if (host or '').lower().startswith(('ocsp', 'crl')):
        return True
    request = HTTP_REQUEST_RE.search(payload)
    target = request.group(2).split(b'?')[0] if request else b''
    # Windows Update asks for /filestreamingservice//files/ as often as not.
    path = _SLASHES_RE.sub(b'/', target.lower())
    lowered = payload.lower()
    return (path.endswith(_SIGNED_FILE_SUFFIXES)
            or (path.startswith(_SIGNED_PATH_PREFIXES) and _SIGNED_PATH_AGENT in lowered)
            or b'application/ocsp-request' in lowered
            or (request is not None and request.group(1).upper() == b'GET'
                and is_ocsp_get(target)))


FTP_USER_RE = re.compile(rb'USER\s+(\S+)', re.IGNORECASE)
FTP_PASS_RE = re.compile(rb'PASS\s+(\S+)', re.IGNORECASE)

# HTTP Basic Auth (Authorization: Basic base64encoded)
HTTP_BASIC_AUTH_RE = re.compile(rb'Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)', re.IGNORECASE)

# HTTP form POST data with password-like fields. Read only in a form's
# fields, the query string and the body (form_fields): in the headers it took
# "token:" in a header's name, "X-Helper-Token: ...", for a form's password.
HTTP_POST_CRED_RE = re.compile(
    rb'(?:password|passwd|pass|pwd|secret|token|api_key|apikey|auth)'
    rb'\s*[=:]\s*([^\s&\r\n]{1,200})', re.IGNORECASE
)

# A header's value, for the patterns that read one whole: the header starts a
# line and the value runs to the line's end, which must be there. They were
# "Name:\s*(.+?)(?:\r?\n)", tried at every "Name:" in the payload and, when no
# line end followed, at every length of the spaces after it: a 64 KB payload of
# "User-Agent:" and spaces took 33 s, with capture, the dashboard and the
# window stopped while it ran (`re` holds the interpreter). Tied to the start
# of a line and with no two neighbors that can match the same byte, each of
# these reads a payload once. A value cut off by the end of the packet is not
# read, as before: half a version number is another version.
_HEADER_REST = rb'([^ \t\r\n][^\r\n]*)\r?\n'
_HEADER_VALUE = rb'[ \t]*' + _HEADER_REST
_HEADER_FLAGS = re.IGNORECASE | re.MULTILINE

# HTTP Cookie headers (may contain session tokens)
# Not the end of "Set-Cookie:", which HTTP_SET_COOKIE_RE reads: one header was two findings.
HTTP_COOKIE_RE = re.compile(rb'^Cookie:' + _HEADER_VALUE, _HEADER_FLAGS)
HTTP_SET_COOKIE_RE = re.compile(rb'^Set-Cookie:' + _HEADER_VALUE, _HEADER_FLAGS)

# HTTP Authorization headers (Bearer tokens, API keys). The value ends at the
# line: "\s" ran across the line break, so a bare key with no scheme (AMD's
# telemetry upload) came out as the key plus the next header's name.
HTTP_AUTH_RE = re.compile(rb'Authorization:[ \t]*([^\r\n]+)', re.IGNORECASE)
# A request header's name and value, for secret_header below.
HTTP_HEADER_LINE_RE = re.compile(rb'^([A-Za-z0-9-]{1,64}):[ \t]*(\S+)', re.MULTILINE)
# Headers that carry a key by name, and the last word of a custom header's
# name that says it carries a secret (X-Api-Key, X-Auth-Token, X-Helper-Token).
_KEY_HEADERS = frozenset({'api-key', 'apikey', 'x-api-key', 'x-apikey'})
_SECRET_HEADER_ENDINGS = ('-token', '-key', '-apikey', '-secret')
# A CSRF token is the page's own, handed to every visitor: not a secret.
_NOT_SECRET_HEADER_WORDS = ('csrf', 'xsrf')

# Vendor services that put their own key in the Authorization header over
# plain HTTP, by design: the key is the vendor's, not the owner's, so there is
# nothing to change. AMD's User Experience Program upload was "CRITICAL, change
# this password immediately".
VENDOR_TOKEN_SERVICES = (
    (('eset.com',), 'Update Service',
     'Nothing to change: the key is ESET\'s, sent to its update servers by design.'),
    (('amd-auep.com',), 'Vendor Telemetry',
     'Nothing to change: the key is AMD\'s, for its User Experience Program '
     'upload. Turn that program off in AMD Software\'s settings if you would '
     'rather it not send.'),
)

# HTTP Digest Auth (used by many routers, cameras, HVAC controllers)
HTTP_DIGEST_RE = re.compile(
    rb'^Authorization:[ \t]*Digest[ \t]+' + _HEADER_REST, _HEADER_FLAGS
)
HTTP_DIGEST_USER_RE = re.compile(rb'username="([^"]+)"', re.IGNORECASE)
HTTP_DIGEST_REALM_RE = re.compile(rb'realm="([^"]+)"', re.IGNORECASE)
HTTP_DIGEST_URI_RE = re.compile(rb'uri="([^"]+)"', re.IGNORECASE)
HTTP_DIGEST_NONCE_RE = re.compile(rb'nonce="([^"]+)"', re.IGNORECASE)
HTTP_DIGEST_RESPONSE_RE = re.compile(rb'response="([^"]+)"', re.IGNORECASE)

# HTTP Host and URL (for context)
HTTP_HOST_RE = re.compile(rb'Host:\s*(\S+)', re.IGNORECASE)
HTTP_REQUEST_RE = re.compile(rb'^(GET|POST|PUT|DELETE|PATCH)\s+(\S+)\s+HTTP', re.IGNORECASE)

# SMTP AUTH
SMTP_AUTH_RE = re.compile(rb'AUTH\s+(LOGIN|PLAIN)\s*(.*)', re.IGNORECASE)
SMTP_USER_RE = re.compile(rb'^[A-Za-z0-9+/=]{4,}$')  # base64 encoded username

# POP3/IMAP credentials
POP3_USER_RE = re.compile(rb'USER\s+(\S+)', re.IGNORECASE)
POP3_PASS_RE = re.compile(rb'PASS\s+(\S+)', re.IGNORECASE)
IMAP_LOGIN_RE = re.compile(rb'LOGIN\s+"?(\S+?)"?\s+"?(\S+?)"?', re.IGNORECASE)

# Telnet: a login is what the client types after the server's prompt. The
# prompt's last word, before the closing colon, says which it asks for.
TELNET_NAME_PROMPTS = (b'login', b'username', b'name', b'user')
TELNET_PASSWORD_PROMPTS = (b'password', b'passwd', b'passcode')
TELNET_MAX_TYPED = 128     # longer than any login: not one


def telnet_prompt(payload):
    """'username' or 'password' when a Telnet server's text ends asking for
    one ("nas login: ", "User Name:", "Password: "), else None. Only the end
    counts: "Last login: Mon Dec 14" answers nothing."""
    tail = payload[-48:].rstrip().lower()
    if not tail.endswith(b':'):
        return None
    words = tail[:-1].split()
    word = words[-1] if words else b''
    if word.endswith(TELNET_PASSWORD_PROMPTS):
        return 'password'
    if word.endswith(TELNET_NAME_PROMPTS):
        return 'username'
    return None


def telnet_data(payload):
    """A Telnet payload without its option negotiation (IAC sequences)."""
    if b'\xff' not in payload:
        return payload
    out, i, n = bytearray(), 0, len(payload)
    while i < n:
        b = payload[i]
        if b != 0xff:
            out.append(b)
            i += 1
        elif i + 1 < n and payload[i + 1] == 0xff:      # an escaped 0xff
            out.append(0xff)
            i += 2
        elif i + 1 < n and payload[i + 1] == 0xfa:      # subnegotiation, to IAC SE
            end = payload.find(b'\xff\xf0', i + 2)
            i = n if end < 0 else end + 2
        elif i + 1 < n and 0xfb <= payload[i + 1] <= 0xfe:  # WILL/WONT/DO/DONT opt
            i += 3
        else:
            i += 2
    return bytes(out)

# SNMP v1/v2c messages: a BER SEQUENCE of version, community and PDU. The
# community is the only password those versions have, in every message. Only
# the well-known defaults are recognised, and they are no secret.
SNMP_DEFAULT_COMMUNITIES = (b'public', b'private')
SNMP_PDUS = {0xa0: 'GetRequest', 0xa1: 'GetNextRequest', 0xa2: 'Response',
             0xa3: 'SetRequest', 0xa4: 'Trap', 0xa5: 'GetBulkRequest',
             0xa6: 'InformRequest', 0xa7: 'SNMPv2-Trap'}
SNMP_NOTIFICATIONS = ('Trap', 'SNMPv2-Trap', 'InformRequest')


def _ber_length(data, i):
    """(length, index after it) for the BER length at data[i]; (None, i) if bad."""
    if i >= len(data):
        return None, i
    first = data[i]
    if first < 0x80:
        return first, i + 1
    count = first & 0x7f
    if count == 0 or count > 2 or i + 1 + count > len(data):
        return None, i
    return int.from_bytes(data[i + 1:i + 1 + count], 'big'), i + 1 + count


def parse_snmp(payload):
    """
    (version, community, PDU name) of an SNMP v1 or v2c message, or None. The
    PDU itself may be cut off: only the header is read. v3 has no community.
    """
    if not payload or len(payload) < 7 or payload[0] != 0x30:
        return None
    length, i = _ber_length(payload, 1)
    if length is None or bytes(payload[i:i + 3]) not in (b'\x02\x01\x00', b'\x02\x01\x01'):
        return None
    version = 'v1' if payload[i + 2] == 0 else 'v2c'
    i += 3
    if i >= len(payload) or payload[i] != 0x04:
        return None
    size, i = _ber_length(payload, i + 1)
    if size is None or i + size > len(payload):
        return None
    community = bytes(payload[i:i + size])
    pdu = SNMP_PDUS.get(payload[i + size]) if i + size < len(payload) else None
    return version, community, pdu

# Redis AUTH command
REDIS_AUTH_RE = re.compile(rb'AUTH\s+(\S+)', re.IGNORECASE)

# MongoDB authentication
MONGO_AUTH_RE = re.compile(rb'(?:authenticate|createUser|pwd)\s*[=:]\s*["\']?(\S+)', re.IGNORECASE)

# VNC authentication (RFB protocol challenge-response, flag the attempt)
VNC_AUTH_RE = re.compile(rb'RFB\s+\d+\.\d+')

# SIP Authorization
SIP_AUTH_RE = re.compile(rb'^(?:Authorization|Proxy-Authorization):[ \t]*Digest[ \t]+'
                         + _HEADER_REST, _HEADER_FLAGS)

# rsync module listing (indicates open access)
RSYNC_MODULE_RE = re.compile(rb'@RSYNCD:', re.IGNORECASE)

# IRC credentials
IRC_PASS_RE = re.compile(rb'PASS\s+(\S+)', re.IGNORECASE)

# Modbus/SCADA (any traffic on these ports is concerning)
# No specific credential pattern — the protocol itself has no auth

# Private keys in transit: every PEM kind file_scan knows (src/file_scan.py:
# _PEM_KEY), OpenSSH's own (what ssh-keygen writes) and an armored PGP key.
PRIVATE_KEY_RE = re.compile(
    rb'-----BEGIN\s+(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED)\s+)?PRIVATE\s+KEY-----'
    rb'|-----BEGIN\s+PGP\s+PRIVATE\s+KEY\s+BLOCK-----')

# Credit card patterns (basic). The number must stand on its own: 16 digits in
# the middle of a hash, a longer number or a word are not a card. Apt's by-hash
# paths are SHA-256s, and one in ten 16-digit runs inside them passes Luhn. A
# percent-escape before it (%22, %3D in an encoded form or JSON) still counts.
CC_PATTERN_RE = re.compile(
    rb'(?:(?<![0-9A-Za-z])|(?<=%[0-9A-Fa-f]{2}))'
    rb'(?:4\d{15}|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})'
    rb'(?![0-9A-Za-z])')

# Card-shaped numbers Luhn-checked in one packet, at most.
_MAX_CARD_CANDIDATES = 64

# SSN pattern
SSN_RE = re.compile(rb'\b\d{3}-\d{2}-\d{4}\b')


# ═══════════════════════════════════════════════════════════════════════════════
#  PARKING SYSTEM PROTOCOL PATTERNS
#  Cleartext XML over UDP 31769 on parking controller overlay networks
# ═══════════════════════════════════════════════════════════════════════════════

# Skidata XML command types
SKIDATA_COMMAND_RE = re.compile(
    rb'<(?:Command|CommandType)>\s*(Update(?:CreditCard|Ticket|Rfid)|'
    rb'Reset(?:Ticket|Rfid)|Remove(?:Rfid|Ticket)|'
    rb'GETEIP|GetTicket|OpenGate|CloseGate)\s*</(?:Command|CommandType)>',
    re.IGNORECASE
)
# Credit card last-four in XML
SKIDATA_LASTFOUR_RE = re.compile(rb'<LastFour>\s*(\d{4})\s*</LastFour>', re.IGNORECASE)
SKIDATA_CARDTYPE_RE = re.compile(rb'<CardType>\s*(\w+)\s*</CardType>', re.IGNORECASE)
# Ticket numbers
SKIDATA_TICKET_RE = re.compile(rb'<TicketNumber>\s*(\d+)\s*</TicketNumber>', re.IGNORECASE)
# Entry credentials (EZPass RFID, NFC, credit-card-as-ticket)
SKIDATA_ENTRY_CRED_RE = re.compile(
    rb'<EntryCredential>\s*:?(\d{1,3}:\d+)\s*</EntryCredential>', re.IGNORECASE
)
# Account IDs and pricing UUIDs. This and the sender were "\s*([^<]+)\s*": a
# space fits all three parts, so every way of sharing out a run of spaces was
# tried before giving up, and the time grew with the cube of the run. 800
# spaces after "<SenderId>" took 0.3 s; a full datagram of them, hours. The
# value now starts at its first character that is not a space and ends at the
# tag, one way only; the code trims the spaces after it.
SKIDATA_ACCOUNT_RE = re.compile(rb'<AccountId>\s*([^<\s][^<]*)</AccountId>', re.IGNORECASE)
SKIDATA_PRICING_RE = re.compile(
    rb'<(?:PricingId|PricingUuid)>\s*([0-9a-f-]{36})\s*</(?:PricingId|PricingUuid)>',
    re.IGNORECASE
)
# Sender/Gate PC identification
SKIDATA_SENDER_RE = re.compile(rb'<SenderId>\s*([^<\s][^<]*)</SenderId>', re.IGNORECASE)
# A card used as the ticket: its last four after a colon
SKIDATA_CARD_ENTRY_RE = re.compile(rb'<EntryCredential>\s*:(\d{4})\s*</EntryCredential>',
                                   re.IGNORECASE)
# Names from the wire go into alerts and the vault: no more of one than this.
MAX_PARKING_NAME = 100
# GETEIP heartbeat: MAC + device ID + command + WAN IP + token
GETEIP_RE = re.compile(
    rb'([0-9a-f]{12})\s+(K\d+)\s+GETEIP\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{40})',
    re.IGNORECASE
)
# Skidata UDP command port
SKIDATA_PORT = 31769

# E-ZPass IAG Agency Codes → Issuing Authority
# Source: NIOP ICD Appendix C (National Interoperability)
EZPASS_AGENCY_CODES = {
    1:  ('NJ', 'New Jersey Highway Authority (Garden State Parkway)'),
    2:  ('NJ', 'New Jersey Highway Authority'),
    3:  ('NJ', 'New Jersey Turnpike Authority'),
    4:  ('NY', 'New York State Thruway Authority'),
    5:  ('NY', 'Port Authority of NY & NJ'),
    6:  ('PA', 'Pennsylvania Turnpike Commission'),
    7:  ('NJ', 'South Jersey Transportation Authority'),
    8:  ('NY', 'MTA Bridges & Tunnels'),
    9:  ('NJ', 'Delaware River Port Authority'),
    10: ('VA', 'Virginia DOT'),
    11: ('ON', 'Highway 407 (Ontario, Canada)'),
    12: ('DE', 'Delaware DOT'),
    13: ('NY', 'Peace Bridge Authority'),
    14: ('WV', 'West Virginia Parkways Authority'),
    15: ('IL', 'Illinois Tollway (I-PASS)'),
    16: ('MD', 'Maryland Transportation Authority'),
    17: ('NC', 'North Carolina Turnpike Authority'),
    18: ('NY', 'New York State Bridge Authority'),
    19: ('MA', 'Massachusetts DOT (MassDOT)'),
    20: ('IN', 'Indiana Finance Authority'),
    21: ('KY', 'Kentucky Public Transportation (RiverLink)'),
    22: ('VA', 'Elizabeth River Crossings'),
    23: ('VA', 'Chesapeake Bay Bridge-Tunnel'),
    24: ('MN', 'Minnesota DOT (MnPASS)'),
    25: ('FL', 'Central Florida Expressway Authority'),
    26: ('NH', 'New Hampshire DOT'),
    27: ('NJ', 'Burlington County Bridge Commission'),
    28: ('ME', 'Maine Turnpike Authority'),
    29: ('NJ', 'Delaware River Joint Toll Bridge Commission'),
    30: ('IN', 'Indiana Toll Road (ITR Concession)'),
    31: ('OH', 'Ohio Turnpike & Infrastructure Commission'),
    32: ('RI', 'Rhode Island Turnpike & Bridge Authority'),
    33: ('VA', 'Transurban (Express Lanes VA)'),
    34: ('PA', 'Delaware River Bridge (Burlington-Bristol)'),
    35: ('NC', 'Triangle Expressway (NCDOT)'),
    36: ('KY', 'RiverLink (Louisville-Southern IN Bridge)'),
    37: ('NY', 'Central NY Regional Transportation Authority'),
    38: ('VA', 'Dulles Greenway'),
    39: ('PA', 'Turnpike Commission (PA E-ZPass Flex)'),
    40: ('MI', 'Michigan DOT (Ambassador Bridge)'),
    50: ('FL', 'SunPass (Florida)'),
    64: ('--', 'Parking System / Private Facility'),
    65: ('--', 'Parking System / Private Facility'),
    66: ('--', 'Parking System / Private Facility'),
    67: ('--', 'Parking System / Private Facility'),
    # 68+ are typically NFC/contactless or parking-specific
    68: ('--', 'NFC/Contactless Credential'),
    69: ('--', 'NFC/Contactless Credential'),
}

def lookup_ezpass_agency(agency_code):
    """Look up E-ZPass agency by numeric code. Returns (state, agency_name) or None."""
    try:
        code = int(agency_code)
        return EZPASS_AGENCY_CODES.get(code)
    except (ValueError, TypeError):
        return None

# ─── Detailed exploitation/fix info per insecure protocol ─────────────────

PROTOCOL_EXPLOITATION = {
    21: {
        'how_exploited': 'An attacker on the same network runs a packet sniffer (like Wireshark or tcpdump) '
            'and sees FTP USER and PASS commands in plaintext. They now have full credentials to '
            'the FTP server. They can also see every file being uploaded or downloaded.',
        'how_to_fix': '1. Replace FTP with SFTP (SSH File Transfer, port 22) — most FTP clients support this.\n'
            '2. If SFTP is not possible, use FTPS (FTP over TLS, port 990).\n'
            '3. Never reuse FTP passwords for other services.\n'
            '4. Restrict FTP access to specific IP ranges via firewall rules.',
        'currently_malicious': 'If you did not initiate this FTP connection, it could indicate malware '
            'exfiltrating data or an unauthorized user accessing files. Check which process initiated it.',
    },
    23: {
        'how_exploited': 'The entire Telnet session (including typed commands and their output) is visible '
            'in plaintext. An attacker sees every password typed, every command run, and every response. '
            'They can also inject commands mid-session (session hijacking).',
        'how_to_fix': '1. Replace Telnet with SSH (port 22) immediately.\n'
            '2. Disable the Telnet service/daemon on the server.\n'
            '3. Block port 23 at the firewall.\n'
            '4. Change all credentials that have ever been used over Telnet.',
        'currently_malicious': 'Telnet should not exist on modern networks. If this is an IoT device '
            'or legacy equipment, it is a critical vulnerability. If unexpected, it may indicate '
            'a backdoor or reverse shell.',
    },
    80: {
        'how_exploited': 'HTTP traffic is unencrypted. Login forms, cookies, session tokens, and page '
            'content are visible to anyone on the network. Most HTTP on modern sites is just a redirect '
            'to HTTPS, but if a site serves actual content or login pages over HTTP, credentials are exposed.',
        'how_to_fix': '1. Enable HTTPS on the web server with a valid TLS certificate (free via Let\'s Encrypt).\n'
            '2. Add HSTS headers to force HTTPS.\n'
            '3. Redirect all HTTP to HTTPS.\n'
            '4. If this is a local admin panel, access it via https:// instead of http://.',
        'currently_malicious': 'Most HTTP is benign (browser redirects to HTTPS). Only concerning if '
            'you see login forms, API calls, or large data transfers over HTTP.',
    },
    445: {
        'how_exploited': 'SMB file sharing can expose NTLM hashes which can be cracked offline or '
            'relayed (NTLM relay attack) to access other systems. SMBv1 specifically is vulnerable to '
            'EternalBlue (CVE-2017-0144) which gives remote code execution without authentication.',
        'how_to_fix': '1. Disable SMBv1: PowerShell: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol\n'
            '2. Require SMB signing: Set-SmbServerConfiguration -RequireSecuritySignature $true\n'
            '3. Enable SMB encryption: Set-SmbServerConfiguration -EncryptData $true\n'
            '4. Block port 445 from the internet at your firewall.',
        'currently_malicious': 'If SMBv1 is in use, the system is vulnerable to worm-class attacks. '
            'SMBv2/3 with signing enabled is generally safe for internal use.',
    },
    5900: {
        'how_exploited': 'VNC transmits screen contents and keyboard/mouse input with weak or no encryption. '
            'An attacker can see everything on screen and capture password hashes. Many VNC servers use '
            'a single shared password with no username requirement.',
        'how_to_fix': '1. Tunnel VNC through SSH: ssh -L 5900:localhost:5900 user@server\n'
            '2. Switch to RDP with Network Level Authentication (NLA).\n'
            '3. If VNC must be used, set a strong password and restrict access by IP.\n'
            '4. Never expose VNC to the internet.',
        'currently_malicious': 'VNC from an unexpected source could indicate unauthorized remote access. '
            'Check which machine is being controlled and who initiated the session.',
    },
    6379: {
        'how_exploited': 'Redis often runs with NO authentication. Anyone who can reach port 6379 can read '
            'all data, write arbitrary data, and in many configurations execute system commands via '
            'EVAL or module loading. This is a common entry point for crypto-mining malware.',
        'how_to_fix': '1. Set a strong password: requirepass in redis.conf\n'
            '2. Enable TLS: tls-port 6380, tls-cert-file, tls-key-file\n'
            '3. Bind to localhost only: bind 127.0.0.1\n'
            '4. Use ACLs (Redis 6+) to restrict commands per user.',
        'currently_malicious': 'An exposed Redis without auth is almost certainly being scanned and '
            'potentially exploited. Check for unauthorized keys, especially SSH keys written to disk.',
    },
    27017: {
        'how_exploited': 'MongoDB with default settings has NO authentication. Anyone can connect and '
            'dump the entire database. This has caused thousands of real-world data breaches. '
            'Attackers often ransom the data after deleting it.',
        'how_to_fix': '1. Enable authentication: security.authorization: enabled in mongod.conf\n'
            '2. Create admin user: use admin; db.createUser({...})\n'
            '3. Bind to localhost: bindIp: 127.0.0.1\n'
            '4. Enable TLS: net.tls.mode: requireTLS',
        'currently_malicious': 'If this MongoDB is reachable from outside your network, assume it has '
            'already been accessed. Check for ransom notes in collections.',
    },
    9200: {
        'how_exploited': 'Elasticsearch with default settings has no authentication and exposes a REST API '
            'on port 9200. Anyone can read all indices, delete data, or use it for data exfiltration. '
            'The /_cat/indices endpoint lists all available data.',
        'how_to_fix': '1. Enable Elasticsearch security features (X-Pack).\n'
            '2. Set xpack.security.enabled: true in elasticsearch.yml\n'
            '3. Enable TLS for HTTP and transport layers.\n'
            '4. Put Elasticsearch behind a reverse proxy with authentication.',
        'currently_malicious': 'Any external access to Elasticsearch is a data breach. Check access logs '
            'for unfamiliar IPs.',
    },
    502: {
        'how_exploited': 'Modbus has ZERO authentication. Any device that can send TCP to port 502 can '
            'read sensor values, write to registers, and control physical equipment. A write command '
            'could open a valve, change a temperature setpoint, or disable safety systems.',
        'how_to_fix': '1. Segment SCADA networks from IT networks with firewalls.\n'
            '2. Use a Modbus-aware firewall/gateway that filters by function code.\n'
            '3. Implement Modbus/TCP security extensions if equipment supports it.\n'
            '4. Monitor all Modbus write commands with NetSentinel.',
        'currently_malicious': 'Any Modbus traffic from an IT network to SCADA equipment is suspicious. '
            'Write commands from unauthorized sources are critical incidents.',
    },
    47808: {
        'how_exploited': 'BACnet has no authentication or encryption. Anyone on the network can discover '
            'all building automation devices, read their properties (temperature, occupancy, schedules), '
            'and write new values (change HVAC setpoints, unlock doors, disable fire systems).',
        'how_to_fix': '1. Segment BACnet traffic to its own VLAN.\n'
            '2. Use BACnet Secure Connect (BACnet/SC) if devices support it.\n'
            '3. Deploy a BACnet firewall/gateway.\n'
            '4. Monitor all WriteProperty commands.',
        'currently_malicious': 'Unexpected BACnet discovery (Who-Is) from IT devices is suspicious. '
            'WriteProperty commands from unauthorized sources are critical.',
    },
    554: {
        'how_exploited': 'RTSP camera feeds and credentials are unencrypted. An attacker can view live '
            'camera feeds, capture login credentials, and in some cases control PTZ (pan-tilt-zoom). '
            'Many cameras use default credentials (admin/admin, admin/12345).',
        'how_to_fix': '1. Enable HTTPS/RTSPS on cameras that support it.\n'
            '2. Change default credentials on ALL cameras.\n'
            '3. Put cameras on a separate VLAN from the main network.\n'
            '4. Use a VPN for remote camera access instead of port forwarding.',
        'currently_malicious': 'If someone is accessing cameras from outside your network, assume they '
            'can see all feeds. Check for port forwarding rules on your router.',
    },
    1883: {
        'how_exploited': 'MQTT IoT devices send data without encryption. An attacker can subscribe to all '
            'topics (#) and see every message — sensor readings, device states, commands. They can also '
            'publish messages to control devices.',
        'how_to_fix': '1. Use MQTTS (port 8883) with TLS certificates.\n'
            '2. Require username/password authentication.\n'
            '3. Use ACLs to restrict which clients can publish/subscribe to which topics.\n'
            '4. Segment IoT devices on their own VLAN.',
        'currently_malicious': 'Unencrypted MQTT is common on IoT devices. It becomes malicious when '
            'unauthorized clients subscribe to topics or publish commands.',
    },
    31769: {
        'how_exploited': 'Certain parking systems transmit cleartext XML over UDP containing '
            'credit card last-four digits and card type (PCI-DSS Req 4 violation), EZPass/RFID transponder '
            'IDs (cloneable with a $30 RFID writer for toll fraud), NFC credentials, ticket numbers, gate '
            'PC identities, and full transaction metadata. The protocol has zero authentication — any device '
            'on the network can passively capture all data or actively inject commands to open gates, create '
            'fake tickets, or inject fake transactions.',
        'how_to_fix': '1. Require TLS encryption on all inter-gate communication.\n'
            '2. Implement command authentication (HMAC or similar) so only legitimate gate PCs can issue commands.\n'
            '3. Isolate the parking overlay from the parking VLAN via firewall rules.\n'
            '4. Contact the parking system vendor to remediate the PCI-DSS violation.\n'
            '5. Document findings for PCI compliance audit trail.',
        'currently_malicious': 'This is a confirmed PCI-DSS Requirement 4 violation. Cardholder data '
            '(last four + card type) is transmitted unencrypted. EZPass RFID tags are directly cloneable. '
            'The unauthenticated command protocol allows gate manipulation from any device on the network.',
    },
}

# Default for protocols without specific exploitation info
DEFAULT_EXPLOITATION = {
    'how_exploited': 'This protocol transmits data without encryption. Anyone on the same network '
        'segment can capture and read all traffic using standard packet capture tools.',
    'how_to_fix': 'Switch to the encrypted version of this protocol. '
        'Restrict access to authorized IPs via firewall rules.',
    'currently_malicious': 'Check if this connection was expected. Unexpected connections to '
        'insecure services may indicate misconfiguration or unauthorized access.',
}

# HTTP Response headers (server info leakage)
HTTP_RESPONSE_RE = re.compile(rb'^HTTP/\d\.\d\s+\d+', re.MULTILINE)
HTTP_SERVER_RE = re.compile(rb'^Server:' + _HEADER_VALUE, _HEADER_FLAGS)
HTTP_POWERED_BY_RE = re.compile(rb'^X-Powered-By:' + _HEADER_VALUE, _HEADER_FLAGS)
HTTP_ASPNET_RE = re.compile(rb'^X-AspNet-Version:' + _HEADER_VALUE, _HEADER_FLAGS)
HTTP_PHP_RE = re.compile(rb'^X-PHP-Version:' + _HEADER_VALUE, _HEADER_FLAGS)
HTTP_GENERATOR_RE = re.compile(rb'^X-Generator:' + _HEADER_VALUE, _HEADER_FLAGS)

# What a server's headers show of software long out of support. The last was
# "ASP\.NET.*[1-3]\.", tried again from every "ASP.NET" in the value: now each
# is read only as far as the next.
OLD_SERVER_SOFTWARE = (
    (re.compile(r'Apache/2\.[0-2]\.'), 'Apache 2.0-2.2 (end-of-life, known vulnerabilities)'),
    (re.compile(r'PHP/[45]\.'), 'PHP 4.x or 5.x (end-of-life)'),
    (re.compile(r'IIS/[5-7]\.'), 'IIS 5-7 (very old, many vulnerabilities)'),
    (re.compile(r'nginx/1\.[0-9]\.'), 'nginx 1.0-1.9 (outdated)'),
    (re.compile(r'OpenSSL/0\.'), 'OpenSSL 0.x (Heartbleed era)'),
    (re.compile(r'ASP\.NET(?:(?!ASP\.NET).)*[1-3]\.'), 'Old ASP.NET version'),
)
# A server names its software in a few dozen characters. The value is kept for
# the alert and the vulnerability check, so no more of it than that is.
MAX_SERVER_HEADER = 200


def header_text(match):
    """A server header's value as kept: text, trimmed, MAX_SERVER_HEADER at most."""
    return match.group(1).decode('utf-8', errors='replace').strip()[:MAX_SERVER_HEADER]


# HTTP Request inspection
HTTP_USER_AGENT_RE = re.compile(rb'^User-Agent:' + _HEADER_VALUE, _HEADER_FLAGS)

# ─── Known suspicious/malicious user agents ──────────────────────────────────
# Based on Emerging Threats ET USER_AGENTS ruleset categories.
# These are tools, bots, and malware that identify themselves in the UA string.

# CRITICAL: Known malware, exploit tools, and attack frameworks
MALICIOUS_USER_AGENTS = [
    # Exploit tools / attack frameworks
    b'nikto', b'sqlmap', b'nmap', b'masscan', b'zmap',
    b'dirbuster', b'gobuster', b'feroxbuster', b'ffuf',
    b'wfuzz', b'burpsuite', b'burp suite', b'owasp',
    b'metasploit', b'cobalt strike', b'empire',
    # Known malicious crawlers / scanners
    b'blacksun', b'black sun', b'zmeu', b'morfeus',
    b'masscan', b'openvas', b'nessus',
    b'havij', b'acunetix', b'netsparker', b'appscan',
    b'w3af', b'arachni', b'skipfish', b'vega/',
    # Malware families that identify in UA
    b'botnet', b'mirai', b'muhstik', b'tsunami',
    b'gafgyt', b'hajime', b'satori',
    # Shell / command injection markers
    b'${jndi', b'() { :',  # Log4Shell, Shellshock
]
# Each name with the test for it standing on its own. Looked for anywhere,
# "AgeOfEmpiresLauncher/2.1" was the Empire attack framework, "SatoriReader"
# and "TsunamiAlertWidget" botnets and "unmapped" Nmap, CRITICAL each. A
# letter or digit next to a name makes it part of another word; "-", "_", "/"
# and brackets do not ("DirBuster-1.0", "(Nikto/2.1.6)", "acunetix_wvs"). The
# two markers at the end are not names and count wherever they are.
MALICIOUS_USER_AGENT_RES = tuple(
    (_name, re.compile((rb'(?<![a-z0-9])' if _name[:1].isalnum() else b'')
                       + re.escape(_name)
                       + (rb'(?![a-z0-9])' if _name[:1].isalnum() and _name[-1:].isalnum()
                          else b'')))
    for _name in MALICIOUS_USER_AGENTS)

# Programming-library and command-line clients. They used to be in the CRITICAL
# list above, which called Windows' own curl.exe and every Android app (okhttp is
# Android's default HTTP stack) an attack framework. Malware does use them, so
# they are still noted, at the level that fits a library: LOW for the ones every
# device runs, MEDIUM for scripting libraries a workstation rarely needs.
SCRIPTED_CLIENT_USER_AGENTS = [
    (b'okhttp', 'LOW'), (b'curl/', 'LOW'), (b'winhttp', 'LOW'),
    (b'python-requests', 'MEDIUM'), (b'python-urllib', 'MEDIUM'),
    (b'go-http-client', 'MEDIUM'), (b'libwww-perl', 'MEDIUM'), (b'lwp-', 'MEDIUM'),
    (b'wget/', 'MEDIUM'), (b'java/', 'MEDIUM'), (b'httpie', 'MEDIUM'),
]

# HIGH: Suspicious but may have legitimate uses (flag with context)
SUSPICIOUS_USER_AGENTS = [
    b'scrapy', b'mechanize', b'phantom', b'headless',
    b'selenium', b'puppeteer', b'playwright',
    b'httpclient', b'aiohttp', b'httpx',
    b'zgrab', b'censys', b'shodan',
    b'crawler', b'spider', b'bot/',
]

# A browser's own background jobs run it headless and fetch from its maker: Edge
# sent "HeadlessChrome/... Edg/..." to edge.microsoft.com over plain HTTP, a
# HIGH "Suspicious User Agent" five days of six. Automation tools send the same
# user agent, but to the sites they automate, so only the maker's hosts are
# passed, and they do not use up the once-per-source note for the rest. Edge's
# token is looked for first: its user agent names Chrome too.
HEADLESS_BROWSER_MAKERS = (
    (b'edg/', ('microsoft.com', 'msedge.net', 'bing.com')),
    (b'chrome/', ('google.com', 'googleapis.com', 'gvt1.com', 'gstatic.com')),
)


def headless_browser_at_home(ua_lower, host):
    """True for a headless browser asking its own maker, by its user agent and the Host."""
    if b'headless' not in ua_lower or not host:
        return False
    for token, domains in HEADLESS_BROWSER_MAKERS:
        if token in ua_lower:
            return host_matches(host, domains)
    return False


# Parameter names that hold a credential, by the words in them: the ones
# HTTP_POST_CRED_RE reads a password from.
_CREDENTIAL_WORDS = ('pass', 'pwd', 'secret', 'token', 'api_key', 'apikey', 'auth')
_ABSOLUTE_URL_RE = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*://')
_PLAIN_HOST_RE = re.compile(r'(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?')
_PARAM_BREAK_RE = re.compile(r'([&;])')
# As much of a request's target as is masked and kept.
MAX_TARGET = 400


def secret_header(name):
    """
    'API Key' or 'HTTP Token Header' for a request header that carries a
    secret by its name, else ''. A standard header is not one: Authorization
    and Cookie have their own checks.
    """
    name = name.lower()
    if name in _KEY_HEADERS:
        return 'API Key'
    if not name.startswith('x-') or any(w in name for w in _NOT_SECRET_HEADER_WORDS):
        return ''
    if not name.endswith(_SECRET_HEADER_ENDINGS):
        return ''
    return 'API Key' if name.endswith(('-key', '-apikey')) else 'HTTP Token Header'


def form_fields(payload):
    """
    Where a form's fields are in a request: the query string and the body,
    never the headers. A payload with no request line is the rest of a body.
    """
    request = HTTP_REQUEST_RE.match(payload)
    if not request:
        return payload
    query = request.group(2).partition(b'?')[2]
    end = payload.find(b'\r\n\r\n')
    return query + b'\n' + (payload[end + 4:] if end >= 0 else b'')


def _hide_credential_params(params):
    """
    A masked query string with the value of any parameter named like a
    credential hidden too. The file scanner's mask_url shows a number under
    ten digits and a date as they are, whatever the parameter is called: right
    for page=2, and "password=482913" came through with it.
    """
    from src.file_scan import mask
    parts = _PARAM_BREAK_RE.split(params)
    for i, part in enumerate(parts):
        name, equals, value = part.partition('=')
        if (equals and value and not value.endswith('*' * 8)
                and any(word in name.lower() for word in _CREDENTIAL_WORDS)):
            parts[i] = name + '=' + mask('password', value)
    return ''.join(parts)


def masked_target(target, host=''):
    """
    A request's target (the "/path?query" of a request line, a Digest login's
    uri) with whatever could be a credential hidden, as the file scanner hides
    it in a URL it finds in a file. Anything that keeps a request's URL keeps
    this: the URL of `GET /login?user=bob&password=...` went into the alert as
    it came, beside the password the same finding had masked.
    """
    from src.file_scan import mask_url
    if len(target) > MAX_TARGET:
        # Cut where a value ends: cut in the middle, the start of a long number
        # could pass for a page number and be shown.
        target = target[:MAX_TARGET]
        target = target[:max(target.rfind(c) for c in '/?&;') + 1]
    if _ABSOLUTE_URL_RE.match(target):
        base, url = '', target
    else:
        # mask_url reads whole URLs. The host matters to it only for webhook
        # paths, so one that is not plainly a host name is left out.
        base = 'http://' + (host if _PLAIN_HOST_RE.fullmatch(host or '') else 'host')
        url = base + (target if target.startswith('/') else '/' + target)
    shown, mark, fragment = mask_url(url)[len(base):].partition('#')
    path, question, query = shown.partition('?')
    return (path + question + _hide_credential_params(query)
            + mark + _hide_credential_params(fragment))


# A value as mask() leaves it: up to four characters and the stars.
_HIDDEN_VALUE_RE = re.compile(r'[^=&;/?#*]{0,4}\*{8,}')


def _mask_again(holder, key, shown):
    """Put `shown` in place of holder[key] unless they differ only in how much
    of an already hidden value shows; True if it was put. Masking what is
    masked shows two characters of a value where four were shown, and counting
    that as a change would rewrite everything kept on every start."""
    if _HIDDEN_VALUE_RE.sub('*', shown) == _HIDDEN_VALUE_RE.sub('*', holder[key]):
        return False
    holder[key] = shown
    return True


def mask_kept_urls(kept):
    """
    Masks, in place, the request URLs in something kept before they were
    masked when found: a vault entry, or the evidence of a saved
    FORENSICS-CREDENTIAL, FORENSICS-HTTP-ATTACK, FORENSICS-USER-AGENT or
    FORENSICS-SENSITIVE-DATA alert. They are 'url', 'uri' and 'request', in it
    and in its 'extra'; 'full_request'; the uri a Digest login's value quotes;
    and the URL an attack pattern's value ends with. ('request' and a user
    agent's 'url' were masked by mask_url alone, which let a target with
    "://" inside it, and a credential that was a short number, through.)
    True if anything changed, so what was loaded can be saved again.
    """
    changed = False
    extra = kept.get('extra')
    for holder in (kept, extra if isinstance(extra, dict) else {}):
        host = holder.get('host')
        host = host if isinstance(host, str) else ''
        for key in ('url', 'uri', 'request'):
            value = holder.get(key)
            if isinstance(value, str) and value not in ('', '?'):
                changed |= _mask_again(holder, key, masked_target(value, host))
        request = holder.get('full_request')
        if isinstance(request, str) and ' ' in request:
            words = request.split(' ', 2)       # method, target, what followed
            words[1] = masked_target(words[1], host)
            changed |= _mask_again(holder, 'full_request', ' '.join(words))
    for key in ('value', 'value_masked'):
        value = kept.get(key)
        if not isinstance(value, str):
            continue
        if kept.get('data_type') == 'HTTP Attack Pattern':
            # "<attack>: <from> → <to> (<url>)"; a request's URL has no space
            # in it, so its bracket is the last.
            head, found, url = value.rpartition(' (')
        elif 'Digest' in str(kept.get('protocol', '')):
            # "<user>@<realm> (uri: <uri>)", and any of the three may hold
            # anything: from the first, so nothing after it is left as it is.
            head, found, url = value.partition(' (uri: ')
        else:
            continue
        if found and url.endswith(')') and url != '?)':
            changed |= _mask_again(kept, key, f'{head}{found}{masked_target(url[:-1])})')
    return changed


def http_request_details(payload):
    """
    The Host, method and URL of an HTTP request, for an alert to show. The URL
    goes through the file scanner's masking, so a token in its path or query
    is hidden as it is in a scanned file.
    """
    host = method = request = ''
    m = HTTP_HOST_RE.search(payload)
    if m:
        host = m.group(1).decode('utf-8', errors='replace')[:200]
    m = HTTP_REQUEST_RE.search(payload)
    if m:
        method = m.group(1).decode('ascii', errors='replace').upper()
        target = m.group(2).decode('utf-8', errors='replace')
        request = masked_target(target, host)
        # A target is a whole URL only if it starts as one. "://" anywhere in
        # it used to count, so "/go?next=http://..." was shown unmasked.
        if not _ABSOLUTE_URL_RE.match(target):
            request = f"http://{host if _PLAIN_HOST_RE.fullmatch(host) else 'host'}{request}"
        request = request[:200]
    return {'host': host, 'method': method, 'request': request}

# Empty or very short user agents are suspicious
# (malware often forgets to set UA or uses minimal strings)

# ─── Suspicious URL patterns (SQL injection, path traversal, etc.) ────────────
# NOTE: These are matched against the HTTP REQUEST LINE ONLY (method + URL),
# not the full payload body, to avoid false positives from response content.
# Two of these have "anything" in the middle: "select+ ... +from" and
# "/wp-admin/ ... .php?". Written ".*", each was tried again from every
# "select+" in the request, to the end of the line each time. The middle now
# stops at the next "select+" (or WordPress path), which is where the next try
# starts, so a request is read once and the same requests match.
_WORDPRESS_PATH = rb'/wp-(?:admin|login|content/uploads)/'
COMMAND_INJECTION = 'Command injection attempt'
_FORM_CONTENT_TYPE_RE = re.compile(
    rb'^content-type:[ \t]*application/x-www-form-urlencoded', re.IGNORECASE | re.MULTILINE)


def _injection_region(target, payload, header_end):
    """What a command injection is sent in: the request target, and the
    fields of a posted form. Not the other headers: "Cookie: lang=en;id=42",
    "Accept: text/x;ls" and "Referer: .../list;cat=3" are ordinary, and a
    request's headers are not run by a shell. Not a body that is not a form
    either: escaped markup and JSON are full of ";" before short words."""
    if header_end > 0 and _FORM_CONTENT_TYPE_RE.search(payload, 0, header_end):
        return target + b'\n' + payload[header_end + 4:header_end + 4 + 2048]
    return target
SUSPICIOUS_URL_PATTERNS = [(re.compile(_pattern, re.IGNORECASE), _name) for _pattern, _name in (
    # SQL injection — require URI context (query string indicators)
    (rb"(?:union\+select|union%20select|select\+(?:(?!select\+).)*\+from|insert\+into"
     rb"|drop\+table|'%20or%20'1'='1|%27%20or)", 'SQL Injection attempt'),
    # Path traversal
    (rb'(?:\.\./\.\./|\.\.\\\.\.\\|%2e%2e%2f|%252e%252e)', 'Path traversal attempt'),
    # Command injection — require shell metachar + command. Read only where an
    # injection rides (see _injection_region), not in the headers.
    (rb'(?:;(?:ls|cat|id|whoami|uname|wget|curl|nc|bash|sh)\b|\|(?:ls|cat|id|whoami)\b)', COMMAND_INJECTION),
    # Log4Shell
    (rb'\$\{jndi:', 'Log4Shell (CVE-2021-44228) exploit attempt'),
    # Shellshock — specifically in headers, not URL
    (rb'\(\)\s*\{\s*:', 'Shellshock (CVE-2014-6271) exploit attempt'),
    # Common webshell paths (specific filenames)
    (rb'(?:/(?:cmd|shell|c99|r57|b374k|wso)\.(php|asp|jsp))', 'Webshell access attempt'),
    # WordPress exploit paths
    (_WORDPRESS_PATH + rb'(?:(?!' + _WORDPRESS_PATH + rb').)*\.php\?', 'WordPress exploit probe'),
    # Admin panel probes — standalone paths only (not /api/v1/admin/settings)
    (rb'^(?:GET|POST|PUT)\s+/(?:phpmyadmin|adminer|manager/html|jenkins|solr)(?:/|\s)', 'Admin panel probe'),
)]


# ═══════════════════════════════════════════════════════════════════════════════
#  INSECURE PROTOCOL DEFINITIONS
# ═══════════════════════════════════════════════════════════════════════════════

INSECURE_PROTOCOLS = {
    # ─── Classic Insecure ─────────────────────────────────────
    21:   {'name': 'FTP',        'risk': 'CRITICAL', 'desc': 'File Transfer Protocol — all data including credentials sent in plaintext'},
    23:   {'name': 'Telnet',     'risk': 'CRITICAL', 'desc': 'Telnet — entire session including passwords in plaintext'},
    25:   {'name': 'SMTP',       'risk': 'HIGH',     'desc': 'Email (SMTP) — may transmit credentials and emails unencrypted'},
    69:   {'name': 'TFTP',       'risk': 'HIGH',     'desc': 'Trivial FTP — no authentication at all, plaintext transfers'},
    80:   {'name': 'HTTP',       'risk': 'MEDIUM',   'desc': 'Unencrypted HTTP — forms, cookies, and content visible to anyone on the network'},
    110:  {'name': 'POP3',       'risk': 'HIGH',     'desc': 'Email retrieval (POP3) — credentials and emails in plaintext'},
    143:  {'name': 'IMAP',       'risk': 'HIGH',     'desc': 'Email retrieval (IMAP) — credentials and emails in plaintext'},
    161:  {'name': 'SNMP v1/v2', 'risk': 'HIGH',     'desc': 'Network management — community strings (passwords) in plaintext'},
    162:  {'name': 'SNMP Trap',  'risk': 'HIGH',     'desc': 'SNMP traps — network alerts with community strings in plaintext'},
    389:  {'name': 'LDAP',       'risk': 'HIGH',     'desc': 'Directory services — may transmit credentials unencrypted'},
    445:  {'name': 'SMB',        'risk': 'MEDIUM',   'desc': 'File sharing — older SMB versions transmit credentials weakly'},
    513:  {'name': 'rlogin',     'risk': 'CRITICAL', 'desc': 'Remote login — no encryption, trust-based authentication'},
    514:  {'name': 'rsh/syslog', 'risk': 'HIGH',     'desc': 'Remote shell or syslog — plaintext commands/logs'},
    587:  {'name': 'SMTP Sub',   'risk': 'MEDIUM',   'desc': 'SMTP submission — should use STARTTLS but may fall back to plaintext'},

    # ─── Databases ────────────────────────────────────────────
    1433: {'name': 'MSSQL',      'risk': 'HIGH',     'desc': 'SQL Server — may transmit queries and credentials unencrypted'},
    1521: {'name': 'Oracle DB',  'risk': 'HIGH',     'desc': 'Oracle Database — may transmit queries and credentials unencrypted'},
    3306: {'name': 'MySQL',      'risk': 'HIGH',     'desc': 'MySQL — may transmit queries and credentials unencrypted'},
    5432: {'name': 'PostgreSQL', 'risk': 'MEDIUM',   'desc': 'PostgreSQL — may transmit data unencrypted'},
    6379: {'name': 'Redis',      'risk': 'CRITICAL', 'desc': 'Redis — often deployed with NO authentication, full database access'},
    9042: {'name': 'Cassandra',  'risk': 'HIGH',     'desc': 'Cassandra — may have no authentication configured'},
    27017:{'name': 'MongoDB',    'risk': 'CRITICAL', 'desc': 'MongoDB — frequently left open with no auth, massive breach vector'},
    5984: {'name': 'CouchDB',    'risk': 'HIGH',     'desc': 'CouchDB — REST API often exposed without authentication'},

    # ─── Search / Cache / Message Queues ─────────────────────
    9200: {'name': 'Elasticsearch', 'risk': 'CRITICAL', 'desc': 'Elasticsearch — no auth by default, entire databases exposed'},
    11211:{'name': 'Memcached',  'risk': 'HIGH',     'desc': 'Memcached — no authentication, used in DDoS amplification attacks'},
    5672: {'name': 'AMQP',       'risk': 'MEDIUM',   'desc': 'RabbitMQ/AMQP — message queue, may expose credentials'},
    15672:{'name': 'RabbitMQ UI','risk': 'HIGH',     'desc': 'RabbitMQ management UI — admin interface often with default credentials'},

    # ─── Remote Access ────────────────────────────────────────
    5900: {'name': 'VNC',        'risk': 'CRITICAL', 'desc': 'VNC remote desktop — password often sent in weak encoding, screen visible'},
    5901: {'name': 'VNC-1',      'risk': 'CRITICAL', 'desc': 'VNC display :1 — unencrypted remote desktop access'},
    5800: {'name': 'VNC HTTP',   'risk': 'HIGH',     'desc': 'VNC over HTTP — web-based remote desktop, unencrypted'},

    # ─── VoIP / Streaming / IoT ──────────────────────────────
    554:  {'name': 'RTSP',       'risk': 'HIGH',     'desc': 'Security cameras/streaming — credentials and video feed unencrypted'},
    1883: {'name': 'MQTT',       'risk': 'HIGH',     'desc': 'IoT messaging — smart devices sending data without encryption'},
    5060: {'name': 'SIP',        'risk': 'HIGH',     'desc': 'VoIP signaling — call metadata and credentials in plaintext'},

    # ─── File Sharing / Sync ─────────────────────────────────
    873:  {'name': 'rsync',      'risk': 'HIGH',     'desc': 'rsync file sync — can expose entire filesystems without authentication'},
    2049: {'name': 'NFS',        'risk': 'HIGH',     'desc': 'Network File System — file shares often misconfigured, no encryption'},

    # ─── HTTP Alternatives (dev servers, admin panels) ───────
    3000: {'name': 'HTTP-Dev',   'risk': 'MEDIUM',   'desc': 'Development server (Node.js, Grafana, etc.) — likely unencrypted'},
    4200: {'name': 'HTTP-Dev',   'risk': 'MEDIUM',   'desc': 'Angular dev server — unencrypted'},
    5000: {'name': 'HTTP-Dev',   'risk': 'MEDIUM',   'desc': 'Flask/Docker Registry — likely unencrypted'},
    8000: {'name': 'HTTP-Alt',   'risk': 'MEDIUM',   'desc': 'Alternative HTTP — likely unencrypted web service'},
    8008: {'name': 'HTTP-Alt',   'risk': 'MEDIUM',   'desc': 'Alternative HTTP — likely unencrypted web service'},
    8080: {'name': 'HTTP-Proxy', 'risk': 'MEDIUM',   'desc': 'HTTP proxy/alt — unencrypted web traffic'},
    8081: {'name': 'HTTP-Alt',   'risk': 'MEDIUM',   'desc': 'Alternative HTTP — likely unencrypted web service'},
    8888: {'name': 'HTTP-Alt',   'risk': 'MEDIUM',   'desc': 'Alternative HTTP / Jupyter — likely unencrypted'},
    9090: {'name': 'HTTP-Admin', 'risk': 'HIGH',     'desc': 'Admin panel (Prometheus, Cockpit, etc.) — likely unencrypted'},

    # ─── Network Services ────────────────────────────────────
    1812: {'name': 'RADIUS',     'risk': 'HIGH',     'desc': 'RADIUS authentication — shared secrets may be weakly protected'},
    1813: {'name': 'RADIUS Acct','risk': 'MEDIUM',   'desc': 'RADIUS accounting — user activity data unencrypted'},

    # ─── Industrial / SCADA / Building ───────────────────────
    502:  {'name': 'Modbus',     'risk': 'CRITICAL', 'desc': 'Industrial control (SCADA) — NO authentication, can control physical equipment'},
    47808:{'name': 'BACnet',     'risk': 'HIGH',     'desc': 'Building automation — HVAC, elevators, access control with no encryption'},

    # ─── Printers ─────────────────────────────────────────────
    515:  {'name': 'LPD',        'risk': 'MEDIUM',   'desc': 'Line Printer Daemon — print jobs visible, may leak documents'},
    631:  {'name': 'IPP',        'risk': 'MEDIUM',   'desc': 'Internet Printing Protocol — print jobs and printer info unencrypted'},
    9100: {'name': 'JetDirect',  'risk': 'MEDIUM',   'desc': 'HP JetDirect — raw printing, can send commands to printer'},

    # ─── Chat / IRC ───────────────────────────────────────────
    6667: {'name': 'IRC',        'risk': 'MEDIUM',   'desc': 'IRC chat — unencrypted, also commonly used for malware C2'},
    6668: {'name': 'IRC-Alt',    'risk': 'MEDIUM',   'desc': 'IRC alternate — unencrypted chat'},
    6669: {'name': 'IRC-Alt',    'risk': 'MEDIUM',   'desc': 'IRC alternate — unencrypted chat'},

    # ─── Parking / Access Control ──────────────────────────────
    31769:{'name': 'Skidata/Parking', 'risk': 'CRITICAL', 'desc': 'Parking system — cleartext XML with credit card data, EZPass tags, and transaction metadata (PCI-DSS violation)'},
}

# What each service above runs over; TCP unless listed. A port number names a
# service only on its own transport: Tailscale's encrypted WireGuard to a peer
# whose NAT had given it UDP port 8081 was an "Unencrypted HTTP-Alt Service".
_SERVICE_TRANSPORTS = {
    69: ('UDP',), 161: ('UDP',), 162: ('UDP',), 1812: ('UDP',), 1813: ('UDP',),
    47808: ('UDP',),
    389: ('TCP', 'UDP'), 514: ('TCP', 'UDP'), 2049: ('TCP', 'UDP'),
    5060: ('TCP', 'UDP'), 11211: ('TCP', 'UDP'),
}


def runs_over(port, protocol):
    """Whether the insecure service on `port` uses `protocol`. A packet whose
    transport is not known is given the benefit of the doubt."""
    if protocol not in ('TCP', 'UDP'):
        return True
    return protocol in _SERVICE_TRANSPORTS.get(port, ('TCP',))


# Secure equivalents
SECURE_EQUIVALENTS = {
    21: 'SFTP (port 22) or FTPS (port 990)',
    23: 'SSH (port 22)',
    25: 'SMTPS (port 465) or SMTP+STARTTLS (port 587)',
    80: 'HTTPS (port 443)',
    110: 'POP3S (port 995)',
    143: 'IMAPS (port 993)',
    161: 'SNMP v3 with encryption',
    389: 'LDAPS (port 636)',
    445: 'SMB v3 with encryption',
    554: 'RTSPS (RTSP over TLS)',
    873: 'rsync over SSH',
    1433: 'MSSQL with TLS encryption',
    1521: 'Oracle with TLS encryption',
    1883: 'MQTTS (port 8883)',
    3306: 'MySQL with TLS encryption',
    5060: 'SIPS (port 5061) or SIP over TLS',
    5432: 'PostgreSQL with TLS (sslmode=require)',
    5672: 'AMQPS (port 5671)',
    5900: 'VNC over SSH tunnel or RDP with NLA',
    5984: 'CouchDB with TLS enabled',
    6379: 'Redis with TLS (redis:// → rediss://)',
    6667: 'IRC over TLS (port 6697)',
    8080: 'HTTPS (port 443 or 8443)',
    9042: 'Cassandra with TLS encryption',
    9200: 'Elasticsearch with TLS and authentication',
    27017: 'MongoDB with TLS and SCRAM authentication',
    31769: 'Skidata inter-gate communication with TLS + authenticated commands',
}


_SESSION_WORDS = ('session', 'auth', 'token', 'sid')


def session_cookie_names(header, set_cookie=False):
    """
    The names of session-like cookies in a Cookie or Set-Cookie header, never
    their values. A Set-Cookie line sets one cookie; the rest is attributes.
    """
    pairs = header.split(';')[:1] if set_cookie else header.split(';')
    names = []
    for pair in pairs:
        name = pair.split('=', 1)[0].strip()[:40]
        if name and '=' in pair and any(w in name.lower() for w in _SESSION_WORDS)                 and name not in names:
            names.append(name)
    return names[:5]


def cookie_names_value(names):
    """What the vault and the File Analyzer show for a session cookie."""
    return f"names: {', '.join(names)} (values not kept)"


def credential_alert(cred):
    """
    The alert for one credential found in traffic, live or in a capture. Rated
    by the finding (LOW for an updater's own login, CRITICAL otherwise), and a
    digest is called what it is: a hash, not the password.
    """
    from src.ids_engine import Alert
    is_digest = 'digest' in cred.get('credential_type', '').lower()
    title_prefix = "Hashed Credential" if is_digest else "Plaintext Credential"
    desc_suffix = (" (hashed response, not plaintext password)" if is_digest
                   else ". Anyone on the same network can capture this credential.")
    return Alert(
        rule_id='FORENSICS-CREDENTIAL',
        severity=cred.get('risk', 'CRITICAL'),
        title=cred.get('title') or f"{title_prefix} ({cred['protocol']})",
        description=cred.get('description') or (
            f"{cred['protocol']} {cred['credential_type']} "
            f"transmitted unencrypted{desc_suffix}"),
        src_ip=cred.get('source_ip', ''),
        dst_ip=cred.get('destination_ip', ''),
        dst_port=cred.get('port', 0),
        category="Credential Exposure",
        evidence={
            'protocol': cred['protocol'],
            'credential_type': cred['credential_type'],
            'value': cred['value'],
            'connection': f"{cred.get('source_ip', '')} → "
                          f"{cred.get('destination_ip', '')}:{cred.get('port', 0)}",
            'extra': cred.get('extra', {}),
            'description': cred.get('description') or (
                f"A {cred['credential_type']} for {cred['protocol']} "
                f"was found in network traffic{desc_suffix}"),
            'recommendation': cred.get('recommendation') or (
                'Switch to the encrypted version of this protocol.' if is_digest else
                'Change this password immediately. Switch to the encrypted version '
                'of this protocol.'),
        },
    )


def sensitive_alert(item):
    """
    The alert for one sensitive-data finding, live or in a capture. It shows
    what the finding put in its 'evidence' (the user agent and the pattern it
    matched, the host, the request with tokens hidden), which is only what is
    safe to show. Never the finding's value: for cards, SSNs, cookies and
    parking credentials that is the data itself, masked or not. Before this an
    alert said "Suspicious User Agent found in unencrypted traffic" and nothing
    else, so nobody could tell what had matched.
    """
    from src.ids_engine import Alert
    shown = dict(item.get('evidence') or {})
    summary = shown.pop('summary', '')
    src, dst = item.get('source_ip', ''), item.get('destination_ip', '')
    port = item.get('port', 0)
    evidence = {'data_type': item['data_type'], 'connection': f"{src} → {dst}:{port}"}
    evidence.update(shown)
    evidence.setdefault('recommendation',
                        'Ensure all sensitive data is transmitted over encrypted connections.')
    return Alert(
        rule_id='FORENSICS-SENSITIVE-DATA',
        severity=item.get('risk', 'HIGH'),
        title=f"Sensitive Data in Transit ({item['data_type']})",
        description=summary or f"{item['data_type']} found in unencrypted traffic",
        src_ip=src, dst_ip=dst, dst_port=port,
        category="Data Exposure",
        evidence=evidence,
    )


# ═══════════════════════════════════════════════════════════════════════════════
#  FLOW BEHAVIOR CLASSIFICATION
# ═══════════════════════════════════════════════════════════════════════════════

class FlowClassifier:
    """Classifies network flows by behavioral patterns."""

    # Flow behavior signatures based on packet characteristics
    SIGNATURES = {
        'web_browsing': {
            'ports': {80, 443, 8080, 8443},
            'avg_pkt_size': (200, 1500),
            'direction_ratio': (0.2, 0.8),  # Bidirectional
            'desc': 'Web browsing / HTTP(S)',
        },
        'video_streaming': {
            'ports': {443, 80, 1935, 554},
            'avg_pkt_size': (1000, 1500),
            'direction_ratio': (0.05, 0.3),  # Mostly download
            'min_bytes': 1000000,  # > 1MB
            'desc': 'Video/audio streaming',
        },
        'file_transfer': {
            'ports': {20, 21, 22, 990, 443, 80},
            'avg_pkt_size': (800, 1500),
            'direction_ratio': (0.0, 0.15),  # Very one-directional
            'min_bytes': 100000,
            'desc': 'File download/upload',
        },
        'voip_video_call': {
            'ports': {3478, 3479, 5060, 5061, 16384, 32767},
            'protocol': 'UDP',
            'avg_pkt_size': (100, 300),
            'desc': 'Voice/video call (VoIP/RTP)',
        },
        'dns_lookup': {
            'ports': {53, 5353},
            'protocol': 'UDP',
            'avg_pkt_size': (40, 512),
            'desc': 'DNS resolution',
        },
        'email': {
            'ports': {25, 110, 143, 465, 587, 993, 995},
            'desc': 'Email (SMTP/POP3/IMAP)',
        },
        'ssh_terminal': {
            'ports': {22},
            'avg_pkt_size': (40, 200),
            'desc': 'SSH terminal session',
        },
        'database': {
            'ports': {1433, 3306, 5432, 6379, 27017, 9200},
            'desc': 'Database connection',
        },
        'gaming': {
            'protocol': 'UDP',
            'avg_pkt_size': (40, 200),
            'high_pps': True,
            'desc': 'Online gaming',
        },
    }

    @classmethod
    def classify_flow(cls, flow_info):
        """
        Classify a flow based on its characteristics.
        flow_info: dict with port, protocol, avg_pkt_size, bytes, packets, direction_ratio
        """
        port = flow_info.get('dst_port', 0)
        protocol = flow_info.get('protocol', 'TCP')
        avg_size = flow_info.get('avg_pkt_size', 0)
        total_bytes = flow_info.get('total_bytes', 0)
        direction = flow_info.get('direction_ratio', 0.5)

        best_match = 'unknown'
        best_score = 0

        for sig_name, sig in cls.SIGNATURES.items():
            score = 0

            if 'ports' in sig and port in sig['ports']:
                score += 3
            if 'protocol' in sig and protocol == sig['protocol']:
                score += 2
            if 'avg_pkt_size' in sig:
                low, high = sig['avg_pkt_size']
                if low <= avg_size <= high:
                    score += 2
            if 'direction_ratio' in sig:
                low, high = sig['direction_ratio']
                if low <= direction <= high:
                    score += 1
            if 'min_bytes' in sig and total_bytes >= sig['min_bytes']:
                score += 1

            if score > best_score:
                best_score = score
                best_match = sig_name

        return best_match, cls.SIGNATURES.get(best_match, {}).get('desc', 'Unknown traffic')


# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN FORENSICS ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class NetworkForensics:
    """
    Comprehensive network forensics analysis.
    Feed it packets and it produces security findings, credential exposure
    alerts, flow classifications, and a narrative timeline.
    """

    def __init__(self, forensics_db=None, net_env=None, bacnet_mode='watch'):
        self.db = forensics_db  # ForensicsDB for persistent storage
        # This PC's addresses come from net_env (read live: they change with
        # the network). bacnet_mode is config.bacnet_mode()'s answer.
        self._net_env = net_env
        self.bacnet_mode = bacnet_mode if bacnet_mode in ('watch', 'workstation', 'off') else 'watch'
        # Told each BACnet device that announces itself (I-Am), for the device list.
        self.on_bacnet_device = None
        # Credential findings (bounded; see BoundedLog for why len() is a total)
        self.credentials_found = BoundedLog(MAX_CREDENTIALS)
        self.sensitive_data = BoundedLog(MAX_SENSITIVE)

        # Security audit findings
        self.insecure_services = {}  # {(ip, port): service_info}
        # Keys of insecure_services changed since the app last looked
        # (take_services_touched): it walked every one not yet alerted on, on
        # every packet, and those under 5 packets never left that list.
        self.services_touched = set()
        self._seen_on = {}           # _seen_today: key -> when last reported
        self.security_findings = BoundedLog(MAX_SECURITY_FINDINGS)

        # DHCP device inventory
        self.dhcp_devices = {}  # {mac: {ip, hostname, vendor_class, first_seen, last_seen}}

        # mDNS/LLMNR responder tracking for poisoning detection
        self._mdns_responders = defaultdict(set)  # {query: {responding_ips}}
        self._llmnr_responders = defaultdict(set)
        self._mdns_poisoning_alerts = set()  # Dedup

        # SMB version tracking
        self._smb_sessions = {}  # {(src,dst): version}

        # HTTP server info leakage
        self._http_servers = {}  # {(ip, port): {server, powered_by, ...}}

        # ═══ Session Context (for cross-referencing alerts) ═══════════
        # Tracks relationships between IPs, ports, domains, and protocols
        # so we can make smarter decisions about what's legitimate

        # IPs that have active TLS/HTTPS sessions
        self._tls_ips = set()  # {ip} — IPs we've seen on port 443
        # Redis: clients seen authenticating to a server, servers that answered
        # NOAUTH, connections seen starting, and commands sent on one of those
        # without either, waiting for the answer.
        self._redis_authed = set()       # {(client, server)}
        self._redis_needs_auth = set()   # {server}
        self._redis_opened = set()       # {(client, client port, server)}
        self._redis_pending = {}         # {(client, client port, server): ts}
        # Telnet logins under way: what the server asked for, what was typed.
        self._telnet_typing = {}         # {(client, client port, server): (kind, bytes)}
        # (ip, port) sent an HTTP request on a port INSECURE_PROTOCOLS lacks
        self._odd_http_servers = set()
        # Connections whose last request was LAN discovery (is_discovery_fetch):
        # the rest of that request, a SOAP body in the next packet, is too.
        self._discovery_conns = set()    # {(client, client port, server, port)}
        # What LAN servers say they run (headers, greetings), once per server,
        # for the app to check against known exploited vulnerabilities.
        self.software_seen = deque(maxlen=256)
        self._greeted = set()

        # DNS resolution map: IP → domains
        self._ip_to_domains = defaultdict(set)  # {ip: {domain1, domain2}}

        # HTTP methods seen per (src_ip, dst_ip, dst_port)
        self._http_methods = defaultdict(set)  # {(src,dst,port): {'GET','POST',...}}

        # Track payload context per (src_ip, dst_ip) for field-name analysis
        self._http_has_form_fields = defaultdict(bool)  # {(src,dst): True/False}

        # Known CDN IP ranges (by ASN-associated prefixes)
        # We track dynamically: if an IP has served content for a known cloud domain
        self._cdn_ips = set()  # {ip} — IPs associated with known CDNs/cloud

        # IPs that have had BOTH port 80 and 443 traffic (redirect pattern)
        self._dual_port_ips = defaultdict(set)  # {ip: {80, 443, ...}}

        # HTTP request inspection: dedup to avoid spam
        self._http_ua_alerted = set()  # {(src_ip, user_agent_fragment)}
        self._http_attack_alerted = set()  # {(src_ip, dst_ip, attack_type)}

        # Parking system dedup
        self._parking_cards_seen = set()    # {last_four} — dedup card alerts
        self._parking_tags_seen = set()     # {tag_value} — dedup RFID/NFC alerts
        self._parking_geteip_seen = set()   # {mac:token} — dedup heartbeat credentials
        self._parking_geteip_alerted = set() # {mac} — dedup heartbeat alerts (one per device)

        # Flow tracking for classification
        self.flows = defaultdict(lambda: {
            'src_ip': '', 'dst_ip': '', 'dst_port': 0, 'protocol': '',
            'packets': 0, 'bytes': 0, 'payload_bytes': 0,
            'src_packets': 0, 'dst_packets': 0,
            'first_seen': 0, 'last_seen': 0,
            'packet_sizes': [], 'dns_query': '',
            'has_payload': False,
        })

        # Timeline events
        self.timeline = BoundedLog(MAX_TIMELINE)

        # Stats
        self.packets_scanned = 0
        self.unencrypted_packets = 0

    def _evict_flows(self):
        """Drop the least recently seen quarter of the flow table."""
        oldest = sorted(self.flows, key=lambda k: self.flows[k]['last_seen'])
        for key in oldest[:max(1, len(oldest) // 4)]:
            del self.flows[key]

    def take_services_touched(self):
        """The insecure services changed since the last call, and forget them."""
        touched, self.services_touched = self.services_touched, set()
        return touched

    def _bound_context(self):
        """The session-context maps grow per address; clear them past a cap."""
        for store in (self._tls_ips, self._odd_http_servers, self._discovery_conns,
                      self._greeted,
                      self._cdn_ips, self._ip_to_domains,
                      self._dual_port_ips, self._http_methods, self._http_has_form_fields,
                      self._mdns_responders, self._llmnr_responders,
                      self._redis_authed, self._redis_needs_auth, self._redis_opened,
                      self._redis_pending, self._telnet_typing,
                      # Dedup sets and per-server notes, which grew for as long as
                      # it ran (outside review, 2026-11-14, N10).
                      self._http_ua_alerted, self._http_attack_alerted, self._http_servers,
                      self._smb_sessions, self._mdns_poisoning_alerts, self.services_touched,
                      self._parking_geteip_seen):
            if len(store) > MAX_CONTEXT_IPS:
                store.clear()
        if len(self.insecure_services) > MAX_SERVICES:
            # The ones that never got past a few packets go first, oldest first.
            ranked = sorted(self.insecure_services.items(),
                            key=lambda kv: (kv[1].get('packet_count', 0) >= 5,
                                            kv[1].get('first_seen') or 0))
            for key, _ in ranked[:len(self.insecure_services) - MAX_SERVICES]:
                del self.insecure_services[key]
        if len(self.dhcp_devices) > MAX_DHCP_DEVICES:
            oldest = sorted(self.dhcp_devices,
                            key=lambda mac: self.dhcp_devices[mac].get('last_seen') or 0)
            for mac in oldest[:len(self.dhcp_devices) - MAX_DHCP_DEVICES]:
                del self.dhcp_devices[mac]

    def analyze_packet(self, pkt_info, payload=None):
        """
        Analyze a single packet for all forensic indicators. `payload` is the raw
        transport payload when the caller has it; otherwise pkt_info's own.
        """
        self.packets_scanned += 1
        if self.packets_scanned % 5000 == 0:
            self._bound_context()
        # Live capture already leaves BACnet out in its filter (config.capture_filter);
        # this is for captures opened in the File Analyzer.
        if self.bacnet_mode == 'off' and is_bacnet_traffic(pkt_info):
            return

        # Update flow. One flow per conversation, keyed by the service's port
        # (the server's, else the lower of the two, which both directions
        # share), so a reply is the same flow and not a second one keyed by the
        # client's port. src is the client and dst the server, fixed when the
        # flow starts: they were set from every packet just before the test
        # below, so dst_packets stayed 0, every flow read as one-way, and the
        # classifier's direction ratios never matched.
        sport, dport = pkt_info.src_port or 0, pkt_info.dst_port or 0
        service = (getattr(pkt_info, 'server_port', 0)
                   or (min(sport, dport) if sport and dport else dport))
        if sport == service and dport != service:
            client, server = pkt_info.dst_ip, pkt_info.src_ip
        else:
            client, server = pkt_info.src_ip, pkt_info.dst_ip
        flow_key = (
            min(pkt_info.src_ip, pkt_info.dst_ip),
            max(pkt_info.src_ip, pkt_info.dst_ip),
            service, pkt_info.protocol
        )
        if flow_key not in self.flows and len(self.flows) >= MAX_FLOWS:
            self._evict_flows()
        flow = self.flows[flow_key]
        if not flow['src_ip']:
            flow['src_ip'], flow['dst_ip'] = client, server
            flow['dst_port'] = service
            flow['protocol'] = pkt_info.protocol
        flow['packets'] += 1
        flow['bytes'] += pkt_info.length
        flow['payload_bytes'] += pkt_info.payload_size
        if len(flow['packet_sizes']) < 200:  # Cap to prevent memory growth
            flow['packet_sizes'].append(pkt_info.length)
        if not flow['first_seen']:
            flow['first_seen'] = pkt_info.timestamp
        flow['last_seen'] = pkt_info.timestamp
        if pkt_info.dns_query:
            flow['dns_query'] = pkt_info.dns_query
        if pkt_info.payload_size > 0:
            flow['has_payload'] = True
        if pkt_info.src_ip == flow['src_ip']:
            flow['src_packets'] += 1
        else:
            flow['dst_packets'] += 1

        # ─── Build session context ────────────────────────────
        # Track TLS/HTTPS IPs
        if pkt_info.dst_port == 443 or pkt_info.src_port == 443:
            if pkt_info.dst_port == 443:
                self._tls_ips.add(pkt_info.dst_ip)
            if pkt_info.src_port == 443:
                self._tls_ips.add(pkt_info.src_ip)

        # Track which ports each IP uses (for redirect detection)
        if pkt_info.dst_port in (80, 443, 8080, 8443):
            self._dual_port_ips[pkt_info.dst_ip].add(pkt_info.dst_port)
        if pkt_info.src_port in (80, 443, 8080, 8443):
            self._dual_port_ips[pkt_info.src_ip].add(pkt_info.src_port)

        # Track DNS resolutions
        if pkt_info.dns_query and pkt_info.dns_response:
            try:
                resp_ip = pkt_info.dns_response.strip()
                if resp_ip and not resp_ip.startswith(('0.', '<')):
                    self._ip_to_domains[resp_ip].add(pkt_info.dns_query)
                    # Mark CDN IPs based on resolved domain (O(k) suffix walk)
                    from src.net_detect import NetworkEnvironment, KNOWN_CLOUD_DOMAINS
                    if NetworkEnvironment._domain_in_suffix_set(
                            pkt_info.dns_query, KNOWN_CLOUD_DOMAINS):
                        self._cdn_ips.add(resp_ip)
            except Exception:
                pass

        # A Redis connection seen from its start: only those are judged open.
        if (pkt_info.dst_port == 6379 and pkt_info.protocol == 'TCP'
                and 'S' in (pkt_info.flags or '') and 'A' not in (pkt_info.flags or '')):
            self._redis_opened.add((pkt_info.src_ip, pkt_info.src_port, pkt_info.dst_ip))

        # Scan payload for credentials and sensitive data — once.
        if payload is None:
            payload = pkt_info._raw_payload

        # Check for insecure protocols
        self._check_insecure_protocol(pkt_info, payload)
        if payload:
            self._scan_payload_bytes(pkt_info, payload)
        elif pkt_info.payload_size > 0:
            # Even without raw payload, flag based on port
            self._flag_unencrypted_data(pkt_info)

    def analyze_packet_with_payload(self, pkt_info, raw_payload):
        """
        Analyze a packet that includes raw payload bytes. This used to call
        analyze_packet, which already scanned pkt_info._raw_payload, and then scan
        the same bytes again — every finding was looked for twice, and the
        timeline got every event twice.
        """
        self.analyze_packet(pkt_info, payload=raw_payload or None)

    def _seen_today(self, key, ts):
        """True if key was reported in the last day; otherwise notes it now."""
        last = self._seen_on.get(key)
        if last is not None and 0 <= ts - last < 86400:
            return True
        if len(self._seen_on) > 4096:
            self._seen_on.clear()
        self._seen_on[key] = ts
        return False

    def _snmp_default_community(self, parsed, src, dst, port, sport, ts):
        """
        A default community on the wire. The default is no secret, so the news is
        who sends it (once a day per sender, not per host it went to) and, apart
        from that, any device that answers to it: anyone who can reach that
        device can read it, and "private" is the usual write default.
        """
        version, community, pdu = parsed
        name = community.decode('ascii')
        if sport == 161 and pdu == 'Response':
            if self._seen_today(('snmp-default-answer', src, name), ts):
                return
            writes = (", and 'private' is often its write community too"
                      if name == 'private' else '')
            # Asker to device, so the device is the alert's destination.
            self._add_credential(
                'SNMP (Default Community)', 'community_string', name, dst, src, 161, ts,
                extra={'version': version, 'pdu': pdu, 'answered': True},
                raw_value=name, risk='CRITICAL' if name == 'private' else 'HIGH',
                title=f"Device answers SNMP's default community '{name}'",
                description=(
                    f"{src} answered an SNMP {version} request made with the default "
                    f"community '{name}'. Anyone who can reach it can read its "
                    f"configuration that way{writes}."),
                recommendation=(
                    f"Give {src} a community of its own, or turn SNMP v1/v2c off and use "
                    f"SNMPv3 with authentication and encryption."))
            return
        if pdu == 'Response':
            return
        if self._seen_today(('snmp-default-sent', src, name), ts):
            return
        if pdu in SNMP_NOTIFICATIONS:
            description = (f"{src} sends SNMP {pdu}s to {dst} with the default community "
                           f"'{name}'.")
            recommendation = (f"Set a community of its own on {src}, or move it to SNMPv3. "
                              f"The default is no secret, so nothing was given away.")
        else:
            description = (f"{src} sent an SNMP {pdu or 'request'} with the default "
                           f"community '{name}' to {dst}:{port}, which is how scanners and "
                           f"monitoring tools find devices that still accept it.")
            recommendation = (
                "The default is no secret, so nothing was given away. If this host is not "
                "a scanner or monitoring tool you run, find out what is probing. A device "
                "that answers to it is reported on its own.")
        self._add_credential(
            'SNMP (Default Community)', 'community_string', name, src, dst, port, ts,
            extra={'version': version, 'pdu': pdu or '', 'answered': False},
            raw_value=name, risk='HIGH' if pdu == 'SetRequest' else 'MEDIUM',
            title=f"Default SNMP community '{name}' sent",
            description=description, recommendation=recommendation)

    def _odd_port_http(self, pkt_info, port):
        """
        The service entry for HTTP on a port INSECURE_PROTOCOLS does not name,
        once a request line has been sent to it; else None. Home Assistant's 8123
        is plain HTTP and was never called so. LOW on the LAN, where devices
        serve their pages on all sorts of ports; MEDIUM to the internet.
        """
        if not port or port in INSECURE_PROTOCOLS or pkt_info.protocol != 'TCP':
            return None
        key = (pkt_info.dst_ip, port)
        if key not in self._odd_http_servers:
            payload = pkt_info._raw_payload
            if not (payload and HTTP_REQUEST_RE.match(payload)):
                return None
            self._odd_http_servers.add(key)
        internal = is_private_address(pkt_info.dst_ip)
        return {'name': 'HTTP', 'risk': 'LOW' if internal else 'MEDIUM',
                'desc': (f'Unencrypted HTTP on port {port}: pages, logins and tokens '
                         'sent to it can be read on the way'),
                'advice_port': 80}

    def _is_discovery(self, pkt_info, port, payload):
        """
        Whether this packet is a LAN discovery request or the rest of one
        (is_discovery_fetch). Judged per request, so another request on the
        same host and port, or on the same open connection, is still a service.
        """
        if not port or pkt_info.protocol != 'TCP':
            return False
        conn = (pkt_info.src_ip, pkt_info.src_port, pkt_info.dst_ip, port)
        if payload and HTTP_REQUEST_RE.match(payload):
            if is_discovery_fetch(payload, port):
                self._discovery_conns.add(conn)
                return True
            self._discovery_conns.discard(conn)
            return False
        return conn in self._discovery_conns

    def _is_own(self, ip):
        """Is ip one of this PC's own addresses?"""
        return bool(ip) and ip in (getattr(self._net_env, 'local_ips', None) or ())

    def _addressed_to_many(self, ip):
        """A broadcast or multicast address. Without the subnet to go on, a /24's
        broadcast (.255), the commonest; this PC's own subnet may not be the
        building network's."""
        if not ip:
            return False
        if ip == '255.255.255.255' or ip.endswith('.255') or is_multicast_addr(ip):
            return True
        subnet = getattr(self._net_env, 'local_subnet', None)
        if not subnet:
            return False
        try:
            return (ipaddress.ip_address(ip)
                    == ipaddress.ip_network(subnet, strict=False).broadcast_address)
        except ValueError:
            return False

    def _bacnet_is_routine(self, pkt_info):
        """On a building-controls PC (bacnet.mode 'workstation') BACnet's lack of
        encryption is the site's known condition, not a finding: listed, it was
        one "Unencrypted BACnet Service" per controller, hundreds of them."""
        return self.bacnet_mode == 'workstation' and is_bacnet_traffic(pkt_info)

    def _check_insecure_protocol(self, pkt_info, payload=None):
        """Flag insecure protocol usage."""
        if self._bacnet_is_routine(pkt_info):
            return
        port, _ = service_ports(pkt_info)
        if self._is_discovery(pkt_info, port, payload):
            return
        service = (INSECURE_PROTOCOLS[port] if port in INSECURE_PROTOCOLS
                   and runs_over(port, pkt_info.protocol) else None)
        if service is None and pkt_info.payload_size > 0:
            service = self._odd_port_http(pkt_info, port)
        if service is not None and pkt_info.payload_size > 0:
            self.unencrypted_packets += 1
            # Sent to everyone, so no device's service: BACnet controllers answer
            # discovery to the broadcast address, and that address was listed as
            # an "Unencrypted BACnet Service" of its own.
            if self._addressed_to_many(pkt_info.dst_ip):
                return
            key = (pkt_info.dst_ip, port)
            if key not in self.insecure_services:
                advice_port = service.get('advice_port', port)
                self.insecure_services[key] = {
                    'ip': pkt_info.dst_ip,
                    'port': port,
                    'advice_port': advice_port,
                    'service': service['name'],
                    'risk': service['risk'],
                    'description': service['desc'],
                    'secure_alternative': SECURE_EQUIVALENTS.get(advice_port,
                                                                 'Use encrypted version'),
                    'first_seen': pkt_info.timestamp,
                    'packet_count': 0,
                    'bytes': 0,
                    'src_ips': set(),
                    'has_https': False,  # Will be True if same IP also has TLS
                }
            svc = self.insecure_services[key]
            svc['packet_count'] += 1
            self.services_touched.add(key)
            svc['bytes'] += pkt_info.length
            svc['src_ips'].add(pkt_info.src_ip)

            # Session context: check if this IP also has HTTPS traffic
            if port == 80 and pkt_info.dst_ip in self._tls_ips:
                svc['has_https'] = True
                # Downgrade risk if this is clearly a redirect pattern
                if svc['bytes'] < 5000 and svc['packet_count'] < 20:
                    svc['risk'] = 'LOW'
                    svc['description'] = ('HTTP→HTTPS redirect — server also serves '
                        'HTTPS, minimal HTTP traffic indicates automatic redirect')

    def _flag_unencrypted_data(self, pkt_info):
        """Flag unencrypted data transfer even without payload access."""
        if self._bacnet_is_routine(pkt_info):
            return
        port, _ = service_ports(pkt_info)
        if (port in INSECURE_PROTOCOLS and pkt_info.payload_size > 5
                and runs_over(port, pkt_info.protocol)):
            proto_info = INSECURE_PROTOCOLS[port]
            self._add_timeline_event(pkt_info.timestamp, 'security',
                f"Unencrypted {proto_info['name']} data: "
                f"{pkt_info.src_ip} → {pkt_info.dst_ip}:{port} "
                f"({pkt_info.payload_size} bytes)")

    def _telnet_login(self, pkt_info, payload, port, sport):
        """Follow a Telnet login: the server's prompt says what is asked, and
        the client's keys up to Enter are the answer. Read from the server's
        text, "Last login: Mon" was the username "Mon". Keys come one packet
        each in character mode, so this runs before the 4-byte floor."""
        if sport == 23:
            conn = (pkt_info.dst_ip, pkt_info.dst_port, pkt_info.src_ip)
            kind = telnet_prompt(telnet_data(payload))
            if kind:
                self._telnet_typing[conn] = (kind, bytearray())
            return
        conn = (pkt_info.src_ip, pkt_info.src_port, pkt_info.dst_ip)
        typing = self._telnet_typing.get(conn)
        if typing is None:
            return
        kind, typed = typing
        for b in telnet_data(payload):
            if b in (0x0d, 0x0a):
                del self._telnet_typing[conn]
                value = typed.decode('utf-8', errors='replace').strip()
                if value:
                    shown = value if kind == 'username' else self._mask(value)
                    self._add_credential('Telnet', kind, shown, pkt_info.src_ip,
                                         pkt_info.dst_ip, port, pkt_info.timestamp,
                                         raw_value=value)
                return
            if b in (0x08, 0x7f):
                if typed:
                    typed.pop()
            elif b >= 0x20:
                typed.append(b)
        if len(typed) > TELNET_MAX_TYPED:
            del self._telnet_typing[conn]

    def _scan_payload_bytes(self, pkt_info, payload):
        """Deep scan of raw payload bytes for credentials and sensitive data."""
        if payload and pkt_info.protocol == 'TCP':
            telnet_port, telnet_sport = service_ports(pkt_info)
            if 23 in (telnet_port, telnet_sport):
                self._telnet_login(pkt_info, payload, telnet_port, telnet_sport)
        if not payload or len(payload) < 4:
            return

        ts = pkt_info.timestamp
        src = pkt_info.src_ip
        dst = pkt_info.dst_ip
        port, sport = service_ports(pkt_info)

        # A LAN server's greeting names its software: SSH says it first, and FTP
        # and mail servers open with a 220 line. Kept once per server. A client
        # sends "SSH-" too, so for SSH the sender must be known to be the server.
        greeting = payload[:4]
        if (sport and pkt_info.protocol == 'TCP' and greeting in (b'SSH-', b'220 ', b'220-')
                and (greeting != b'SSH-' or getattr(pkt_info, 'server_port', 0) == sport)
                and (src, sport) not in self._greeted and is_private_address(src)):
            self._greeted.add((src, sport))
            line = payload.split(b'\n', 1)[0][:200].decode('utf-8', errors='replace').strip()
            self.software_seen.append({'ip': src, 'port': sport, 'timestamp': ts, 'text': line})

        # ─── FTP Credentials ─────────────────────────────────
        # The client's commands only: the server's replies ("230 User logged
        # in", "331 PASS required") are not a login.
        if port == 21:
            match = FTP_USER_RE.search(payload)
            if match:
                username = match.group(1).decode('utf-8', errors='replace')
                self._add_credential('FTP', 'username', username, src, dst, port, ts,
                                      raw_value=username)

            match = FTP_PASS_RE.search(payload)
            if match:
                password = match.group(1).decode('utf-8', errors='replace')
                self._add_credential('FTP', 'password', self._mask(password), src, dst, port, ts,
                                      raw_value=password)

        # ─── HTTP Credentials ─────────────────────────────────
        # By port, and by a request line on any other port: Home Assistant's API
        # on 8123 took a long-lived Bearer token in plain HTTP, unseen, because
        # 8123 was not on the list. Readable at all means it is not encrypted.
        HTTP_PORTS = {80, 3000, 4200, 5000, 8000, 8008, 8080, 8081, 8888, 9090}
        if (port in HTTP_PORTS or sport in HTTP_PORTS
                or (port and HTTP_REQUEST_RE.match(payload))):
            # Credentials are what a client sends. Reading the server's side too
            # made a Windows Update download two "[CONFIRMED] Plaintext
            # Credential" alerts: 27,000 packets of compressed data held "Token:"
            # and "pwD:" by chance. A form is text, too; a binary upload is not.
            to_server = bool(port in HTTP_PORTS or HTTP_REQUEST_RE.match(payload))
            # Track HTTP method for session context
            req_match = HTTP_REQUEST_RE.search(payload)
            if req_match:
                method = req_match.group(1).decode('utf-8', errors='replace').upper()
                self._http_methods[(src, dst, port)].add(method)
                # Track if form fields exist (credit card context)
                if method == 'POST' and any(field in payload.lower()
                    for field in [b'card', b'cc_num', b'credit', b'payment',
                                  b'pan=', b'cardnumber']):
                    self._http_has_form_fields[(src, dst)] = True

            # ─── HTTP Request Inspection ──────────────────────
            # Only inspect outbound requests (dst is HTTP port)
            if port in HTTP_PORTS:
                self._inspect_http_request(pkt_info, payload, ts, src, dst, port)
            # Basic Auth
            match = HTTP_BASIC_AUTH_RE.search(payload) if to_server else None
            if match:
                try:
                    decoded = base64.b64decode(match.group(1)).decode('utf-8', errors='replace')
                    if ':' in decoded:
                        user, passwd = decoded.split(':', 1)
                        host = ''
                        host_match = HTTP_HOST_RE.search(payload)
                        if host_match:
                            host = host_match.group(1).decode('utf-8', errors='replace')
                        self._add_credential('HTTP Basic Auth', 'credentials',
                            f"{user}:{self._mask(passwd)}", src, dst, port, ts,
                            extra={'host': host}, raw_value=f"{user}:{passwd}")
                except Exception:
                    pass

            # Digest Auth (routers, cameras, HVAC, older web interfaces)
            match = HTTP_DIGEST_RE.search(payload) if to_server else None
            if match:
                digest_data = match.group(1)
                user_match = HTTP_DIGEST_USER_RE.search(digest_data)
                realm_match = HTTP_DIGEST_REALM_RE.search(digest_data)
                uri_match = HTTP_DIGEST_URI_RE.search(digest_data)
                nonce_match = HTTP_DIGEST_NONCE_RE.search(digest_data)
                resp_match = HTTP_DIGEST_RESPONSE_RE.search(digest_data)

                username = user_match.group(1).decode('utf-8', errors='replace') if user_match else '?'
                realm = realm_match.group(1).decode('utf-8', errors='replace') if realm_match else '?'
                uri = uri_match.group(1).decode('utf-8', errors='replace') if uri_match else '?'
                nonce = nonce_match.group(1).decode('utf-8', errors='replace') if nonce_match else ''
                response = resp_match.group(1).decode('utf-8', errors='replace') if resp_match else ''

                host = ''
                host_match = HTTP_HOST_RE.search(payload)
                if host_match:
                    host = host_match.group(1).decode('utf-8', errors='replace')
                # The uri is the request's URL, query and all: shown masked.
                # Only raw_value, for a vault told to keep secrets, has it whole.
                shown_uri = masked_target(uri, host)[:200] if uri_match else '?'

                # Check if this is a known software update service using Digest Auth
                # (ESET updates use HTTP Digest Auth by design — not a real credential leak
                # since Digest Auth sends a hashed response, not the plaintext password)
                is_known_update = host_matches(host, ('eset.com', 'nod32.com'))

                raw_digest = (f"username={username}, realm={realm}, uri={uri}, "
                             f"nonce={nonce}, response={response}")

                if is_known_update:
                    # Downgrade: Digest Auth is hashed, not plaintext, and this is
                    # a known update service that uses it by design. Once a day
                    # per account: ESET checks every hour, each one another alert.
                    if not self._seen_today(('update-login', src, host.lower(), username), ts):
                        self._add_credential('HTTP Digest Auth (Update Service)', 'digest_hash',
                            f"{username}@{realm} via {host} (hashed, not plaintext)",
                            src, dst, port, ts,
                            extra={'host': host, 'realm': realm, 'uri': shown_uri,
                                   'note': 'Digest Auth sends a hashed response, not the actual '
                                           'password. This is a known software update service '
                                           'using HTTP Digest by design.'},
                            raw_value=raw_digest, risk='LOW')
                else:
                    self._add_credential('HTTP Digest Auth', 'digest_credentials',
                        f"{username}@{realm} (uri: {shown_uri})",
                        src, dst, port, ts,
                        extra={'host': host, 'realm': realm, 'uri': shown_uri},
                        raw_value=raw_digest)

            # Bearer / API tokens; Basic and Digest are read above
            match = HTTP_AUTH_RE.search(payload) if to_server else None
            words = match.group(1).split() if match else []
            if words and words[0].lower() not in (b'basic', b'digest'):
                token = match.group(1).strip().decode('utf-8', errors='replace')
                # Shown as its scheme and the masked token: masking "Bearer abc..."
                # whole would show only "Bear".
                scheme, _, secret = token.partition(' ')
                shown_token = (f'{scheme} {self._mask(secret.strip())}' if secret.strip()
                               else self._mask(token))
                host_for_token = ''
                hm = HTTP_HOST_RE.search(payload)
                if hm:
                    host_for_token = hm.group(1).decode('utf-8', errors='replace').lower()
                vendor = next((v for v in VENDOR_TOKEN_SERVICES
                               if host_matches(host_for_token, v[0])), None)
                if vendor:
                    self._add_credential(f'HTTP Auth Token ({vendor[1]})', 'token',
                        shown_token + f' via {host_for_token}', src, dst, port, ts,
                        extra={'host': host_for_token, 'note': vendor[2]},
                        raw_value=token, risk='LOW', recommendation=vendor[2])
                else:
                    self._add_credential('HTTP Auth Token', 'token',
                        shown_token, src, dst, port, ts,
                        extra={'host': host_for_token} if host_for_token else None,
                        raw_value=token)

            # Headers that carry a key or token by their name: once per
            # request, under a label that says which.
            if to_server and req_match:
                end = payload.find(b'\r\n\r\n')
                end = end if end >= 0 else len(payload)
                for line in HTTP_HEADER_LINE_RE.finditer(payload, 0, end):
                    name = line.group(1).decode('ascii', errors='replace')
                    label = secret_header(name)
                    if label:
                        key = line.group(2).decode('utf-8', errors='replace')
                        hm = HTTP_HOST_RE.search(payload)
                        extra = {'header': name}
                        if hm:
                            extra['host'] = hm.group(1).decode('utf-8', errors='replace')
                        self._add_credential(label, 'key',
                            self._mask(key), src, dst, port, ts, extra=extra, raw_value=key)
                        break

            # Form fields with passwords, in the query string or the body
            match = (HTTP_POST_CRED_RE.search(form_fields(payload))
                     if to_server and looks_like_text(payload) else None)
            if match:
                value = match.group(1).decode('utf-8', errors='replace')
                host = ''
                host_match = HTTP_HOST_RE.search(payload)
                if host_match:
                    host = host_match.group(1).decode('utf-8', errors='replace')
                url = ''
                url_match = HTTP_REQUEST_RE.search(payload)
                if url_match:
                    url = url_match.group(2).decode('utf-8', errors='replace')
                self._add_credential('HTTP Form', 'password_field',
                    self._mask(value), src, dst, port, ts,
                    extra={'host': host, 'url': masked_target(url, host)[:100] if url else ''},
                    raw_value=value)

            # Session cookies — only flag on external connections
            # Internal web UIs (UniFi, Pi-hole, HA) legitimately use session cookies
            is_internal_dst = is_private_address(dst)
            if not is_internal_dst:
                for regex, set_cookie in ((HTTP_COOKIE_RE, False), (HTTP_SET_COOKIE_RE, True)):
                    match = regex.search(payload)
                    if match:
                        header = match.group(1).decode('utf-8', errors='replace')
                        names = session_cookie_names(header, set_cookie)
                        if names:
                            # Names only: the value is the session, and the
                            # sensitive store keeps what it is given.
                            self._add_sensitive_data(
                                'Session Cookie', cookie_names_value(names), src, dst, port,
                                ts, evidence={'cookie_names': ', '.join(names)})

        # ─── Email (SMTP/POP3/IMAP) ─────────────────────────
        if port in (25, 587):
            match = SMTP_AUTH_RE.search(payload)
            if match:
                self._add_credential('SMTP', 'auth_attempt',
                    f"Method: {match.group(1).decode()}", src, dst, port, ts)

        if port == 110 or sport == 110:
            match = POP3_USER_RE.search(payload)
            if match:
                username = match.group(1).decode('utf-8', errors='replace')
                self._add_credential('POP3', 'username',
                    username, src, dst, port, ts, raw_value=username)
            match = POP3_PASS_RE.search(payload)
            if match:
                password = match.group(1).decode('utf-8', errors='replace')
                self._add_credential('POP3', 'password',
                    self._mask(password), src, dst, port, ts, raw_value=password)

        if port == 143:
            match = IMAP_LOGIN_RE.search(payload)
            if match:
                user = match.group(1).decode('utf-8', errors='replace')
                passwd = match.group(2).decode('utf-8', errors='replace')
                self._add_credential('IMAP', 'login',
                    f"{user}:{self._mask(passwd)}", src, dst, port, ts,
                    raw_value=f"{user}:{passwd}")

        # ─── SNMP default communities ────────────────────────
        # Read from the message's header: "public" anywhere in the payload used
        # to count, and every match was a CRITICAL per destination. A scanner
        # sent "public" to 310 hosts, no device answered, and that was 159
        # alerts saying to change a password.
        if port in (161, 162) or sport == 161:
            parsed = parse_snmp(payload)
            if parsed and parsed[1] in SNMP_DEFAULT_COMMUNITIES:
                self._snmp_default_community(parsed, src, dst, port, sport, ts)

        # ─── Redis AUTH ──────────────────────────────────────
        if port == 6379 or sport == 6379:
            match = REDIS_AUTH_RE.search(payload)
            if match:
                redis_pass = match.group(1).decode('utf-8', errors='replace')
                self._add_credential('Redis', 'auth_password',
                    self._mask(redis_pass), src, dst, port, ts, raw_value=redis_pass)
            # An open database is one that answers a client that never
            # authenticated. AUTH is sent once per connection, so a command
            # packet without AUTH in it, the old test, was every session with
            # a password too. The server's answer settles it: data, or NOAUTH.
            # Only a connection seen from its SYN is judged: one that was open
            # before capture started (every pooled connection, at each start of
            # NetSentinel) sent its AUTH where nobody saw it.
            if port == 6379:
                conn = (src, getattr(pkt_info, 'src_port', 0), dst)
                if match or (b'HELLO' in payload[:32].upper() and b'AUTH' in payload.upper()):
                    self._redis_authed.add((src, dst))
                    self._redis_opened.discard(conn)
                    self._redis_pending.pop(conn, None)
                elif (payload.startswith(b'*') and (b'SET' in payload or b'GET' in payload)
                      and conn in self._redis_opened
                      and (src, dst) not in self._redis_authed
                      and dst not in self._redis_needs_auth):
                    self._redis_pending.setdefault(conn, ts)
            elif sport == 6379:
                pair = (dst, getattr(pkt_info, 'dst_port', 0), src)
                if payload.startswith((b'-NOAUTH', b'-NOPERM', b'-WRONGPASS')):
                    self._redis_needs_auth.add(src)
                    self._redis_opened.discard(pair)
                    self._redis_pending.pop(pair, None)
                elif pair in self._redis_pending and payload[:1] and payload[:1] in b'+:$*_%#,(=~>':
                    del self._redis_pending[pair]
                    self._redis_opened.discard(pair)
                    self._add_sensitive_data('Redis No Auth',
                        'Redis answered commands from a client that never authenticated '
                        '— database is open',
                        dst, src, sport, ts, risk='CRITICAL')

        # ─── MongoDB ─────────────────────────────────────────
        if port == 27017 or sport == 27017:
            match = MONGO_AUTH_RE.search(payload)
            if match:
                mongo_val = match.group(1).decode('utf-8', errors='replace')
                self._add_credential('MongoDB', 'auth_data',
                    self._mask(mongo_val), src, dst, port, ts, raw_value=mongo_val)

        # ─── VNC ─────────────────────────────────────────────
        if port in (5900, 5901, 5800) or sport in (5900, 5901):
            if VNC_AUTH_RE.search(payload):
                self._add_sensitive_data('VNC Session',
                    'VNC remote desktop connection — screen contents visible on network',
                    src, dst, port, ts, risk='CRITICAL')

        # ─── SIP (VoIP) ─────────────────────────────────────
        if port == 5060 or sport == 5060:
            match = SIP_AUTH_RE.search(payload)
            if match:
                sip_auth = match.group(1).decode('utf-8', errors='replace')
                self._add_credential('SIP/VoIP', 'digest_auth',
                    self._mask(sip_auth), src, dst, port, ts, raw_value=sip_auth)

        # ─── RTSP (Cameras) ─────────────────────────────────
        if port == 554 or sport == 554:
            match = HTTP_BASIC_AUTH_RE.search(payload)
            if match:
                try:
                    decoded = base64.b64decode(match.group(1)).decode('utf-8', errors='replace')
                    if ':' in decoded:
                        user, passwd = decoded.split(':', 1)
                        self._add_credential('RTSP/Camera', 'credentials',
                            f"{user}:{self._mask(passwd)}", src, dst, port, ts,
                            raw_value=f"{user}:{passwd}")
                except Exception:
                    pass

        # ─── MQTT (IoT) ─────────────────────────────────────
        if port == 1883:
            if payload and payload[0:1] == b'\x10':
                self._add_sensitive_data('MQTT/IoT',
                    'Unencrypted MQTT connection — IoT device data visible',
                    src, dst, port, ts, risk='HIGH')

        # ─── rsync ───────────────────────────────────────────
        if port == 873 or sport == 873:
            if RSYNC_MODULE_RE.search(payload):
                self._add_sensitive_data('rsync',
                    'rsync server responding — file shares may be exposed',
                    src, dst, port, ts, risk='HIGH')

        # ─── IRC ─────────────────────────────────────────────
        if port in (6667, 6668, 6669) or sport in (6667, 6668, 6669):
            match = IRC_PASS_RE.search(payload)
            if match:
                irc_pass = match.group(1).decode('utf-8', errors='replace')
                self._add_credential('IRC', 'password',
                    self._mask(irc_pass), src, dst, port, ts, raw_value=irc_pass)

        # ─── Modbus/SCADA ────────────────────────────────────
        if port == 502 or sport == 502:
            # Modbus TCP: 7-byte MBAP header + function code
            # Byte 7 (index 7 after MBAP) is the function code. Only a real MBAP
            # header counts: protocol id 0 and a length that matches. Anything
            # shorter than one used to be "Modbus traffic, NO authentication",
            # CRITICAL; a printer and a router answering a port probe were that.
            if is_modbus_frame(payload):
                # MBAP header: transaction_id(2) + protocol_id(2) + length(2) + unit_id(1)
                func_code = payload[7] if len(payload) > 7 else 0

                MODBUS_FUNCTIONS = {
                    1: 'Read Coils (digital outputs)',
                    2: 'Read Discrete Inputs',
                    3: 'Read Holding Registers',
                    4: 'Read Input Registers',
                    5: 'Write Single Coil — CONTROL COMMAND',
                    6: 'Write Single Register — CONTROL COMMAND',
                    15: 'Write Multiple Coils — CONTROL COMMAND',
                    16: 'Write Multiple Registers — CONTROL COMMAND',
                    22: 'Mask Write Register — CONTROL COMMAND',
                    23: 'Read/Write Multiple Registers — CONTROL COMMAND',
                    43: 'Read Device Identification',
                }

                func_name = MODBUS_FUNCTIONS.get(func_code, f'Function {func_code}')
                is_write = func_code in (5, 6, 15, 16, 22, 23)

                if is_write:
                    # WRITE commands are critical — someone is controlling equipment
                    unit_id = payload[6] if len(payload) > 6 else 0

                    # Try to extract register address and value
                    details = f"Unit {unit_id}, Function: {func_name}"
                    if len(payload) >= 12:
                        reg_addr = int.from_bytes(payload[8:10], 'big')
                        reg_value = int.from_bytes(payload[10:12], 'big')
                        details += f", Register {reg_addr} = {reg_value}"

                    # The write is the finding; it is no credential. Filed in the
                    # vault as one too, it was also a "Plaintext Credential" alert
                    # saying to change a password nobody had sent.
                    self._add_sensitive_data('Modbus WRITE',
                        f'Modbus write command to industrial equipment: {details}',
                        src, dst, port, ts, risk='CRITICAL')
                else:
                    # Read commands — still noteworthy, someone is polling
                    self._add_timeline_event(ts, 'scada',
                        f"Modbus READ: {func_name} from {src} → {dst}:{port}")

        # ─── BACnet (Building Automation) ─────────────────────
        # Only trigger on actual BACnet port 47808 — exclude UniFi discovery (10001)
        # and other protocols that may share the 0x81 BVLC byte signature. BACnet/IP
        # is UDP: a TCP connection whose client port happened to be 47808 (Linux
        # picks client ports up to 60999) was "BACnet" on a web server.
        BACNET_PORT = 47808
        BACNET_FALSE_POSITIVE_PORTS = {10001, 8443}  # UniFi discovery, UniFi controller
        is_bacnet_port = pkt_info.protocol == 'UDP' and (port == BACNET_PORT
                                                          or sport == BACNET_PORT)
        is_fp_port = (port in BACNET_FALSE_POSITIVE_PORTS or
                      sport in BACNET_FALSE_POSITIVE_PORTS)
        if is_bacnet_port and not is_fp_port:
            # BACnet/IP: starts with 0x81 (BACnet Virtual Link Control)
            if payload and len(payload) >= 4:
                bvlc_type = payload[0]

                # BACnet/IP is type 0x81 with its own length in bytes 2-3. Both,
                # because one port is no proof: an SSDP search whose random
                # source port was 47808 was "BACnet" HIGH.
                bvlc_len = int.from_bytes(payload[2:4], 'big')
                if bvlc_type == 0x81 and bvlc_len == len(payload):
                    request = bacnet_request(payload)
                    if request:
                        apdu_type, service, apdu_start = request
                        apdu_name = BACNET_APDU_TYPES.get(apdu_type, f'Type {apdu_type}')
                        services = (BACNET_UNCONFIRMED_SERVICES if apdu_type == 1
                                    else BACNET_CONFIRMED_SERVICES)
                        svc_name = services.get(service, f'Service {service}')
                        is_unconfirmed = apdu_type == 1
                        # bacnet.mode 'workstation': this PC runs the building's
                        # controls, so what it sends and what it is sent is its
                        # job: it discovers, polls and writes all day.
                        workstation = self.bacnet_mode == 'workstation'
                        routine = workstation and (self._is_own(src) or self._is_own(dst))

                        # Discovery — someone scanning for BACnet devices
                        if is_unconfirmed and service == 8:  # Who-Is
                            if not routine:
                                self._add_timeline_event(ts, 'bacnet',
                                    f"BACnet Who-Is discovery: {src} scanning for devices")
                                self._add_sensitive_data('BACnet Discovery',
                                    f'BACnet device discovery scan from {src}',
                                    src, dst, port, ts, risk='MEDIUM')

                        elif is_unconfirmed and service == 0:  # I-Am response
                            # A device saying what it is. No secret is in it: as a
                            # vault "credential" every controller on a building
                            # network was a CRITICAL "Plaintext Credential (BACnet)",
                            # filed under the broadcast address, saying to change
                            # its password. It goes to the device list instead.
                            if self.on_bacnet_device is not None:
                                try:
                                    self.on_bacnet_device(src)
                                except Exception as e:
                                    logger.debug("BACnet device note failed: %s", e)
                            if not workstation:
                                self._add_timeline_event(ts, 'bacnet',
                                    f"BACnet I-Am: device at {src} responded to discovery")

                        # Write commands — someone controlling the building
                        elif not is_unconfirmed and service in (15, 16):
                            if not routine:
                                self._add_sensitive_data('BACnet WRITE',
                                    f'BACnet write command: {svc_name} — '
                                    f'building equipment being controlled by {src}',
                                    src, dst, port, ts, risk='CRITICAL')

                        # Device reset — very dangerous, and rare enough to report
                        # whoever sends it.
                        elif not is_unconfirmed and service == 20:
                            self._add_sensitive_data('BACnet RESET',
                                f'BACnet ReinitializeDevice command from {src} — '
                                f'attempting to reset building automation device!',
                                src, dst, port, ts, risk='CRITICAL')

                        # Read property — monitoring/surveillance
                        elif not is_unconfirmed and service in (12, 14):
                            if not routine:
                                self._add_timeline_event(ts, 'bacnet',
                                    f"BACnet ReadProperty: {src} reading from {dst}")

                        elif not routine:
                            self._add_timeline_event(ts, 'bacnet',
                                f"BACnet {apdu_name}: {svc_name} — {src} → {dst}")
                # Anything else on the port is not BACnet. It used to be "BACnet/IP
                # traffic detected", HIGH, which real BACnet (0x81) never reached.

        # ─── Parking System Protocol Detection ─────────
        # Cleartext XML commands on UDP 31769 (parking controller overlay)
        # Detects: credit card last-4 + type, EZPass RFID tags, NFC credentials,
        # ticket metadata, gate PC identity, and GETEIP heartbeats
        if port == SKIDATA_PORT or sport == SKIDATA_PORT:
            # Identify the command type
            cmd_match = SKIDATA_COMMAND_RE.search(payload)
            cmd_type = cmd_match.group(1).decode('utf-8', errors='replace') if cmd_match else 'Unknown'
            sender_match = SKIDATA_SENDER_RE.search(payload)
            sender = (sender_match.group(1).decode('utf-8', errors='replace').strip()
                      [:MAX_PARKING_NAME] if sender_match else src)
            ticket_match = SKIDATA_TICKET_RE.search(payload)
            ticket_num = ticket_match.group(1).decode('utf-8', errors='replace') if ticket_match else ''

            # ── Credit Card Data (PCI-DSS violation) ──────────
            last4_match = SKIDATA_LASTFOUR_RE.search(payload)
            cardtype_match = SKIDATA_CARDTYPE_RE.search(payload)
            if last4_match:
                last4 = last4_match.group(1).decode('utf-8', errors='replace')
                card_type = cardtype_match.group(1).decode('utf-8', errors='replace') if cardtype_match else 'Unknown'

                # Dedup — only alert once per unique card
                card_key = f"{last4}:{card_type}"
                if card_key not in self._parking_cards_seen:
                    self._parking_cards_seen.add(card_key)

                    raw_value = (f"Command={cmd_type}, LastFour={last4}, CardType={card_type}, "
                                 f"Ticket={ticket_num}, GatePC={sender}, Time={datetime.fromtimestamp(ts)}")

                    self._add_credential('Parking/Skidata', 'credit_card_last4',
                        f"{card_type} ****{last4} (ticket {ticket_num})",
                        src, dst, port, ts,
                        extra={
                            'command': cmd_type,
                            'card_type': card_type, 'ticket_number': ticket_num,
                            'gate_pc': sender, 'pci_violation': True,
                        },
                        raw_value=raw_value, risk='CRITICAL')

                    self._add_sensitive_data('Parking Card Data (PCI-DSS Violation)',
                        f'{card_type} ending {last4} — cleartext over UDP, '
                        f'ticket #{ticket_num}, gate {sender}',
                        src, dst, port, ts, risk='CRITICAL')

                self._add_timeline_event(ts, 'parking_pci',
                    f"⚠ PCI-DSS VIOLATION: {card_type} ****{last4} in cleartext XML "
                    f"({cmd_type}, ticket {ticket_num}, gate {sender})")

            # ── EZPass / RFID Transponder IDs ─────────────────
            entry_cred_match = SKIDATA_ENTRY_CRED_RE.search(payload)
            if entry_cred_match:
                cred_value = entry_cred_match.group(1).decode('utf-8', errors='replace')
                # Determine credential type by agency prefix
                parts = cred_value.split(':')
                agency = parts[0] if len(parts) == 2 else ''
                tag_id = parts[1] if len(parts) == 2 else cred_value

                # Agency 28 = E-ZPass, 68 = NFC/contactless (common patterns)
                if agency == '68' or (agency and int(agency) > 60 and len(tag_id) <= 5):
                    cred_type = 'NFC/Contactless'
                    risk = 'HIGH'
                    agency_info = None
                else:
                    cred_type = 'EZPass/RFID'
                    risk = 'CRITICAL'
                    agency_info = lookup_ezpass_agency(agency)

                # The label goes into alerts, the timeline, logs and review bundles,
                # so it names the tag only by agency and its last two digits: the
                # full number is a cloneable credential. Only raw_value holds it,
                # and the vault keeps that only with store_raw_credentials on.
                masked_tag = f"{agency + ':' if agency else ''}****{tag_id[-2:]}"
                if agency_info:
                    state, agency_name = agency_info
                    display_label = f"{cred_type} tag {masked_tag} ({state} — {agency_name})"
                else:
                    display_label = f"{cred_type} tag {masked_tag}"

                # Dedup — only alert once per unique tag, but always log timeline
                if cred_value not in self._parking_tags_seen:
                    self._parking_tags_seen.add(cred_value)

                    raw_value = (f"Type={cred_type}, Tag={cred_value}, Command={cmd_type}, "
                                 f"Ticket={ticket_num}, GatePC={sender}, Time={datetime.fromtimestamp(ts)}"
                                 f"{f', Agency={agency_info[1]} ({agency_info[0]})' if agency_info else ''}")

                    extra_fields = {
                        'command': cmd_type, 'credential_type': cred_type,
                        'tag_masked': masked_tag, 'agency_code': agency,
                        'ticket_number': ticket_num, 'gate_pc': sender,
                    }
                    if agency_info:
                        extra_fields['issuing_state'] = agency_info[0]
                        extra_fields['issuing_agency'] = agency_info[1]

                    self._add_credential('Parking/Skidata', cred_type.lower().replace('/', '_'),
                        f"{display_label} (ticket {ticket_num})",
                        src, dst, port, ts,
                        extra=extra_fields,
                        raw_value=raw_value, risk=risk)

                    self._add_sensitive_data(f'Parking {cred_type} in Cleartext',
                        f'{display_label} — cloneable RFID, '
                        f'ticket #{ticket_num}, gate {sender}',
                        src, dst, port, ts, risk=risk)

                self._add_timeline_event(ts, 'parking_rfid',
                    f"⚠ {cred_type} TAG EXPOSED: {display_label} in cleartext XML "
                    f"({cmd_type}, gate {sender})")

            # ── Credit-card-as-ticket (EntryCredential with :NNNN) ──
            elif not entry_cred_match and not last4_match:
                # Check for colon-prefixed last-four in EntryCredential
                cc_entry_re = SKIDATA_CARD_ENTRY_RE.search(payload)
                if cc_entry_re:
                    last4 = cc_entry_re.group(1).decode('utf-8', errors='replace')
                    raw_value = (f"EntryCredential=:{last4}, Command={cmd_type}, "
                                 f"Ticket={ticket_num}, GatePC={sender}")
                    self._add_credential('Parking/Skidata', 'card_as_ticket',
                        f"Card entry :{last4} (ticket {ticket_num})",
                        src, dst, port, ts,
                        extra={'command': cmd_type,
                               'ticket_number': ticket_num, 'gate_pc': sender},
                        raw_value=raw_value, risk='HIGH')

            # ── General transaction metadata logging ──────────
            if cmd_match and not last4_match and not entry_cred_match:
                account_match = SKIDATA_ACCOUNT_RE.search(payload)
                account = (account_match.group(1).decode('utf-8', errors='replace').strip()
                           [:MAX_PARKING_NAME] if account_match else '')

                self._add_timeline_event(ts, 'parking_cmd',
                    f"Parking {cmd_type}: ticket={ticket_num}, "
                    f"gate={sender}, account={account or 'n/a'}")

        # ─── GETEIP Heartbeat (parking cloud service) ────────────────
        # Leaks device MAC, model, WAN IP, and auth token in cleartext UDP
        geteip_match = GETEIP_RE.search(payload)
        if geteip_match:
            mac = geteip_match.group(1).decode('utf-8', errors='replace')
            device_id = geteip_match.group(2).decode('utf-8', errors='replace')
            wan_ip = geteip_match.group(3).decode('utf-8', errors='replace')
            token = geteip_match.group(4).decode('utf-8', errors='replace')

            raw_value = (f"MAC={mac}, DeviceID={device_id}, WAN_IP={wan_ip}, "
                         f"Token={token}, CloudServer={dst}")

            # Always vault the token (rotates every 60s, want full history)
            # but only create a credential entry for NEW tokens
            token_key = f"{mac}:{token}"
            if token_key not in self._parking_geteip_seen:
                self._parking_geteip_seen.add(token_key)

                self._add_credential('ParkingCloud/GETEIP', 'heartbeat_token',
                    f"Device {device_id} (MAC {mac}) → WAN {wan_ip}, "
                    f"token {self._mask(token)}",
                    src, dst, port, ts,
                    extra={
                        'device_mac': mac, 'device_id': device_id,
                        'wan_ip': wan_ip, 'cloud_server': dst,
                        'token_preview': self._mask(token),
                        'note': 'Rotating auth token for parking cloud service, '
                                'cleartext and potentially replayable within 60s window',
                    },
                    raw_value=raw_value, risk='HIGH')

            # Only one sensitive data alert per device MAC
            if mac not in self._parking_geteip_alerted:
                self._parking_geteip_alerted.add(mac)
                self._add_sensitive_data('Parking System Heartbeat',
                    f'Device {device_id} (MAC {mac}) leaking WAN IP {wan_ip} '
                    f'and auth token to {dst}',
                    src, dst, port, ts, risk='MEDIUM')

        # ─── Elasticsearch ───────────────────────────────────
        # This and the printer below are standing conditions: once a day per
        # sender, server and port. Per packet, one print job was 3,000 findings
        # and as many rows in the vault.
        if port == 9200 or sport == 9200:
            if ((b'/_search' in payload or b'/_cat' in payload or b'/_cluster' in payload)
                    and not self._seen_today(('Elasticsearch', src, dst, port), ts)):
                self._add_sensitive_data('Elasticsearch',
                    'Elasticsearch API access without TLS — database queries visible',
                    src, dst, port, ts, risk='CRITICAL')

        # ─── Printer ─────────────────────────────────────────
        if port in (515, 631, 9100):
            if (pkt_info.payload_size > 100
                    and not self._seen_today(('Network Printer', src, dst, port), ts)):
                self._add_sensitive_data('Network Printer',
                    f'Unencrypted print data ({pkt_info.payload_size} bytes) — document contents visible',
                    src, dst, port, ts, risk='MEDIUM')

        # ─── Private Keys in Transit ─────────────────────────
        if PRIVATE_KEY_RE.search(payload):
            self._add_sensitive_data('Private Key', 'PRIVATE KEY detected in transit!',
                                     src, dst, port, ts, risk='CRITICAL')

        # ─── Credit Card Numbers ─────────────────────────────
        # Full session context analysis to minimize false positives:
        # 1. Direction: only outbound (user → server)
        # 2. Luhn validation: must be a mathematically valid card number
        # 3. HTTPS coexistence: if same IP also has TLS, this is a redirect
        # 4. CDN check: known CDN IPs serve millions of sites, not card skimmers
        # 5. HTTP method: POST with card-like form fields is serious, GET is not
        # 6. Domain check: known cloud/CDN domain resolving to this IP = benign
        HTTP_SERVER_PORTS = {80, 443, 3000, 4200, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9090}
        is_server_response = sport in HTTP_SERVER_PORTS

        if not is_server_response:
            # Each card-shaped number is checked, not only the first: an order
            # or account number before the card used to hide it. The first that
            # passes Luhn is the finding; a packet of numbers is read to a bound.
            for match in itertools.islice(CC_PATTERN_RE.finditer(payload),
                                          _MAX_CARD_CANDIDATES):
                cc = match.group(0).decode('utf-8', errors='replace')
                if self._luhn_check(cc):
                    # Build context verdict
                    cc_context = self._assess_sensitive_data_context(
                        pkt_info, payload, 'credit_card')

                    if cc_context['should_alert']:
                        self._add_sensitive_data('Credit Card',
                            f"****{cc[-4:]} ({cc_context['confidence']})",
                            src, dst, port, ts, risk=cc_context['risk'])
                    else:
                        self._add_timeline_event(ts, 'context_suppressed',
                            f"CC pattern ****{cc[-4:]} suppressed: {cc_context['reason']}")
                    break

        # ─── SSN ─────────────────────────────────────────────
        if not is_server_response:
            match = SSN_RE.search(payload)
            if match:
                ssn_context = self._assess_sensitive_data_context(
                    pkt_info, payload, 'ssn')

                if ssn_context['should_alert']:
                    self._add_sensitive_data('SSN',
                        '***-**-' + match.group(0).decode()[-4:],
                        src, dst, port, ts, risk=ssn_context['risk'])
                else:
                    self._add_timeline_event(ts, 'context_suppressed',
                        f"SSN pattern suppressed: {ssn_context['reason']}")

        # ═════════════════════════════════════════════════════
        # FEATURE 1: DHCP Device Snooping
        # ═════════════════════════════════════════════════════
        if port in (67, 68) or sport in (67, 68):
            self._parse_dhcp(pkt_info, payload, ts)

        # ═════════════════════════════════════════════════════
        # FEATURE 2: mDNS / LLMNR Poisoning Detection
        # ═════════════════════════════════════════════════════
        if port == 5353 or sport == 5353:
            self._check_mdns_poisoning(pkt_info, payload, ts)
        if port == 5355 or sport == 5355:
            self._check_llmnr_poisoning(pkt_info, payload, ts)

        # ═════════════════════════════════════════════════════
        # FEATURE 3: SMB Version Detection (SMBv1 = critical risk)
        # ═════════════════════════════════════════════════════
        if port == 445 or sport == 445:
            self._check_smb_version(pkt_info, payload, ts)

        # ═════════════════════════════════════════════════════
        # FEATURE 4: HTTP Response Header Info Leakage
        # ═════════════════════════════════════════════════════
        HTTP_PORTS = {80, 3000, 4200, 5000, 8000, 8008, 8080, 8081, 8888, 9090}
        if sport in HTTP_PORTS:
            # This is a response FROM a web server
            self._check_http_response_headers(pkt_info, payload, ts)

    # ─── HTTP Request Inspection ─────────────────────────────

    def _note_scripted_client(self, ua_lower, ua_str, payload, src, dst, port, ts):
        """A library or command-line HTTP client: noted once per source at its
        own level (see SCRIPTED_CLIENT_USER_AGENTS). True if one matched."""
        for sig, risk in SCRIPTED_CLIENT_USER_AGENTS:
            if sig not in ua_lower:
                continue
            dedup_key = (src, sig.decode('ascii'))
            if dedup_key not in self._http_ua_alerted:
                self._http_ua_alerted.add(dedup_key)
                evidence = self._ua_evidence(ua_str, sig.decode('ascii'), payload, src)
                self._add_sensitive_data('Scripted HTTP Client',
                    f'Library or command-line HTTP client: "{ua_str[:80]}" → '
                    f'{evidence["host"] or dst}:{port}',
                    src, dst, port, ts, risk=risk, evidence=evidence)
            return True
        return False

    @staticmethod
    def _ua_evidence(ua_str, matched, payload, src, with_request=False):
        """What a user-agent alert shows: the user agent, what in it matched, and where it went."""
        details = http_request_details(payload)
        evidence = {'user_agent': ua_str[:200], 'matched': matched,
                    'host': details['host'], 'method': details['method']}
        if with_request:
            evidence['request'] = details['request']
        evidence['summary'] = (f'User agent "{ua_str[:120]}" matched "{matched}", in a '
                               f'request to {details["host"] or "a server that named no host"}')
        evidence['recommendation'] = (
            f'Find which program on {src} sent it. A tool or browser you run yourself '
            f'explains it; if nothing there should, that machine may be running something '
            f'you did not install.')
        return evidence

    def _inspect_http_request(self, pkt_info, payload, ts, src, dst, port):
        """
        Inspect outbound HTTP requests for:
        - Suspicious/malicious user agents (tools, bots, malware)
        - Attack patterns in URLs (SQLi, path traversal, command injection)
        - Exploit signatures (Log4Shell, Shellshock)
        """
        host_match = HTTP_HOST_RE.search(payload)
        request_host = (host_match.group(1).decode('utf-8', errors='replace').lower()
                        if host_match else '')
        svc = self.insecure_services.get((dst, port))
        if svc is not None and request_host and HTTP_REQUEST_RE.search(payload):
            # One address can serve other sites too, so the service counts as
            # signed downloads only while every request to it has been for one.
            svc['signed_only'] = (is_signed_fetch(request_host, payload)
                                  and svc.get('signed_only', True))

        # Extract user agent
        ua_match = HTTP_USER_AGENT_RE.search(payload)
        if ua_match:
            user_agent = ua_match.group(1)
            ua_lower = user_agent.lower()
            ua_str = user_agent.decode('utf-8', errors='replace').strip()

            # Check for MALICIOUS user agents (CRITICAL): the name is in it,
            # and as a word of its own
            for bad_ua, on_its_own in MALICIOUS_USER_AGENT_RES:
                if bad_ua in ua_lower and on_its_own.search(ua_lower):
                    dedup_key = (src, bad_ua.decode('utf-8', errors='replace'))
                    if dedup_key not in self._http_ua_alerted:
                        self._http_ua_alerted.add(dedup_key)

                        evidence = self._ua_evidence(
                            ua_str, bad_ua.decode('utf-8', errors='replace'), payload, src,
                            with_request=True)
                        host, method = evidence['host'], evidence['method']
                        url = evidence['request']

                        self._add_sensitive_data('Suspicious User Agent',
                            f'Malicious user agent detected: "{ua_str[:80]}" '
                            f'({method} {url[:80]})',
                            src, dst, port, ts, risk='CRITICAL', evidence=evidence)

                        self.security_findings.append({
                            'type': 'malicious_user_agent',
                            'risk': 'CRITICAL',
                            'title': f'Malicious User Agent: {bad_ua.decode()}',
                            'description': (
                                f'HTTP request from {src} to {dst}:{port} '
                                f'used user agent "{ua_str[:100]}" which matches '
                                f'known attack tool/malware signature "{bad_ua.decode()}".'
                            ),
                            'details': {
                                'user_agent': ua_str[:200],
                                'matched_signature': bad_ua.decode(),
                                'source_ip': src,
                                'destination': f'{host or dst}:{port}',
                                'method': method,
                                'url': url[:200],
                            },
                            'recommendation': (
                                'Investigate which process on the source machine sent this request. '
                                'This user agent is associated with attack tools, vulnerability '
                                'scanners, or malware. If you ran a security tool intentionally, '
                                'this is expected. If not, the machine may be compromised.'
                            ),
                        })
                    break  # Only match first

            # Check for SUSPICIOUS user agents (HIGH), after the scripted-client
            # tier (LOW or MEDIUM) and a headless browser asking its own maker
            else:
                for sus_ua in ([] if headless_browser_at_home(ua_lower, request_host)
                               or self._note_scripted_client(
                                   ua_lower, ua_str, payload, src, dst, port, ts)
                               else SUSPICIOUS_USER_AGENTS):
                    if sus_ua in ua_lower:
                        dedup_key = (src, sus_ua.decode('utf-8', errors='replace'))
                        if dedup_key not in self._http_ua_alerted:
                            self._http_ua_alerted.add(dedup_key)
                            evidence = self._ua_evidence(
                                ua_str, sus_ua.decode('utf-8', errors='replace'), payload, src)
                            self._add_sensitive_data('Suspicious User Agent',
                                f'Uncommon user agent: "{ua_str[:80]}" → '
                                f'{evidence["host"] or dst}:{port}',
                                src, dst, port, ts, risk='HIGH', evidence=evidence)
                        break

                # Check for empty/very short user agent (suspicious)
                else:
                    if len(ua_str.strip()) < 5 and ua_str.strip():
                        dedup_key = (src, 'short_ua')
                        if dedup_key not in self._http_ua_alerted:
                            self._http_ua_alerted.add(dedup_key)
                            self._add_sensitive_data('Suspicious User Agent',
                                f'Unusually short user agent: "{ua_str}" — '
                                f'may indicate malware or automated tool',
                                src, dst, port, ts, risk='MEDIUM',
                                evidence=self._ua_evidence(
                                    ua_str, 'shorter than 5 characters', payload, src))
        else:
            # No User-Agent header at all (many attack tools omit it)
            # But skip known software update services that legitimately omit UA
            if HTTP_REQUEST_RE.search(payload):
                if not is_software_update_host(request_host):
                    dedup_key = (src, 'no_ua')
                    if dedup_key not in self._http_ua_alerted:
                        self._http_ua_alerted.add(dedup_key)
                        # LOW: plenty of updaters and devices send none, and on
                        # its own it shows nothing being exposed.
                        details = http_request_details(payload)
                        self._add_sensitive_data('Missing User Agent',
                            f'HTTP request with no User-Agent header from {src} → {dst}:{port}',
                            src, dst, port, ts, risk='LOW', evidence={
                                'matched': 'no User-Agent header',
                                'host': details['host'], 'method': details['method'],
                                'summary': (f'An HTTP request to '
                                            f'{details["host"] or dst} had no User-Agent header'),
                            })

        # ─── Check URL for attack patterns ────────────────────
        # Only scan the request line and headers, not response bodies
        # or POST data (which would cause massive false positives)
        url_match = HTTP_REQUEST_RE.search(payload)
        if url_match:
            url_bytes = url_match.group(2)

            # Extract just the request line + headers (up to \r\n\r\n or first 2KB)
            header_end = payload.find(b'\r\n\r\n')
            scan_region = payload[:min(header_end if header_end > 0 else 2048, 2048)]

            for pattern, attack_name in SUSPICIOUS_URL_PATTERNS:
                region = (_injection_region(url_bytes, payload, header_end)
                          if attack_name == COMMAND_INJECTION else scan_region)
                if pattern.search(region):
                    dedup_key = (src, dst, attack_name)
                    if dedup_key not in self._http_attack_alerted:
                        self._http_attack_alerted.add(dedup_key)

                        host = ''
                        host_match = HTTP_HOST_RE.search(payload)
                        if host_match:
                            host = host_match.group(1).decode('utf-8', errors='replace')
                        # Masked: this goes to the vault and, from a capture
                        # file, into the alert.
                        url = masked_target(url_bytes.decode('utf-8', errors='replace'),
                                            host)[:200]
                        details = http_request_details(payload)

                        self._add_sensitive_data('HTTP Attack Pattern',
                            f'{attack_name}: {src} → {host or dst}:{port} ({url[:80]})',
                            src, dst, port, ts, risk='CRITICAL', evidence={
                                'matched': attack_name, **details,
                                'summary': (f'{attack_name} in a request from {src} to '
                                            f'{host or dst}:{port}'),
                                'recommendation': (
                                    f'Find what on {src} sent it. A vulnerability scanner '
                                    f'you ran explains it; otherwise treat {src} as '
                                    f'compromised, and check {host or dst} for signs it '
                                    f'worked.'),
                            })

                        self.security_findings.append({
                            'type': 'http_attack',
                            'risk': 'CRITICAL',
                            'title': f'HTTP Attack: {attack_name}',
                            'description': (
                                f'Detected {attack_name} in HTTP request from {src} '
                                f'to {host or dst}:{port}.'
                            ),
                            'details': {
                                'attack_type': attack_name,
                                'source_ip': src,
                                'destination': f'{host or dst}:{port}',
                                'url': url,
                                'full_request': f"{details['method']} {url}",
                            },
                            'recommendation': (
                                'This HTTP request contains a known attack pattern. '
                                'If you are running security testing tools, this is expected. '
                                'If this originated from an unknown process, investigate immediately.'
                            ),
                        })
                    break  # One attack type per request is enough

    # ─── FEATURE 1: DHCP Device Snooping ───────────────────

    def _parse_dhcp(self, pkt_info, payload, ts):
        """
        Parse DHCP packets to build a device inventory.
        DHCP Discover/Request from clients reveal: MAC, requested hostname, vendor.
        DHCP Offer/ACK from servers reveal: assigned IP.
        """
        if len(payload) < 240:  # Minimum DHCP packet size
            return

        try:
            hlen = payload[2]   # Hardware address length

            # Client MAC at offset 28-33
            if hlen == 6 and len(payload) > 34:
                mac = ':'.join(f'{payload[28+i]:02x}' for i in range(6))
            else:
                mac = pkt_info.src_mac or ''

            if not mac or mac == '00:00:00:00:00:00':
                return

            # Client IP (ciaddr) at offset 12-15 (if renewing)
            ciaddr = '.'.join(str(payload[12+i]) for i in range(4))
            # Your IP (yiaddr) at offset 16-19 (assigned by server)
            yiaddr = '.'.join(str(payload[16+i]) for i in range(4))

            # Parse DHCP options starting at offset 240 (after magic cookie at 236)
            hostname = ''
            msg_type = 0
            vendor_class = ''
            requested_ip = ''

            if len(payload) > 240 and payload[236:240] == b'\x63\x82\x53\x63':
                i = 240
                while i < len(payload) - 1:
                    opt = payload[i]
                    if opt == 255:  # End
                        break
                    if opt == 0:  # Padding
                        i += 1
                        continue
                    if i + 1 >= len(payload):
                        break
                    opt_len = payload[i + 1]
                    opt_data = payload[i + 2:i + 2 + opt_len]

                    if opt == 53 and opt_len == 1:  # DHCP Message Type
                        msg_type = opt_data[0]
                    elif opt == 12:  # Hostname
                        hostname = opt_data.decode('utf-8', errors='replace')
                    elif opt == 60:  # Vendor Class
                        vendor_class = opt_data.decode('utf-8', errors='replace')
                    elif opt == 50 and opt_len == 4:  # Requested IP
                        requested_ip = '.'.join(str(b) for b in opt_data)

                    i += 2 + opt_len

            # Determine IP
            ip = ''
            if yiaddr and yiaddr != '0.0.0.0':
                ip = yiaddr  # Server assigned this IP
            elif ciaddr and ciaddr != '0.0.0.0':
                ip = ciaddr  # Client is renewing this IP
            elif requested_ip and requested_ip != '0.0.0.0':
                ip = requested_ip  # Client is requesting this IP

            DHCP_TYPES = {1: 'Discover', 2: 'Offer', 3: 'Request',
                         4: 'Decline', 5: 'ACK', 6: 'NAK', 7: 'Release', 8: 'Inform'}
            type_name = DHCP_TYPES.get(msg_type, f'Type-{msg_type}')

            # Update device inventory
            if mac not in self.dhcp_devices:
                self.dhcp_devices[mac] = {
                    'mac': mac, 'ip': ip, 'hostname': hostname,
                    'vendor_class': vendor_class, 'first_seen': ts, 'last_seen': ts,
                    'dhcp_type': type_name,
                }
                self._add_timeline_event(ts, 'dhcp',
                    f"New device: {hostname or 'unknown'} ({mac}) "
                    f"{'→ ' + ip if ip else ''} [{type_name}]")
            else:
                dev = self.dhcp_devices[mac]
                dev['last_seen'] = ts
                if ip:
                    dev['ip'] = ip
                if hostname:
                    dev['hostname'] = hostname
                if vendor_class:
                    dev['vendor_class'] = vendor_class

        except Exception:
            pass

    # ─── FEATURE 2: mDNS / LLMNR Poisoning Detection ────────

    def _note_name_responder(self, responders, protocol, query_name, pkt_info, port, ts,
                             risk):
        """
        Record who answered a name, and note a name answered by more than one
        host. A host is its MAC when the frame has one: one machine answering
        over IPv4 and IPv6 used to count as two responders and was reported as
        poisoning itself.

        Filed as a security finding (man-in-the-middle), not as "sensitive data in
        transit", which it never was. The live alert for this is the IDS engine's
        NAME-POISONING (src/lan_threats.py), which looks for the Responder
        pattern: one host answering for many names.
        """
        identity = (pkt_info.src_mac or '').lower() or pkt_info.src_ip
        owners = responders[query_name]
        owners.add((identity, pkt_info.src_ip))
        hosts = {ident for ident, _ in owners}
        if len(hosts) <= 1:
            return
        alert_key = f"{protocol}:{query_name}"
        if alert_key in self._mdns_poisoning_alerts:
            return
        self._mdns_poisoning_alerts.add(alert_key)
        addresses = sorted({ip for _, ip in owners})
        self.security_findings.append({
            'type': 'name_poisoning',
            'risk': risk,
            'title': f'Several hosts answering "{query_name}" over {protocol}',
            'description': (f'{len(hosts)} different hosts answered {protocol} lookups for '
                            f'"{query_name}": {", ".join(addresses[:6])}. One of them may be '
                            f'answering for a name it does not own (Responder and similar '
                            f'tools do this to capture credentials).'),
            'details': {'name': query_name, 'protocol': protocol,
                        'responders': addresses[:10], 'hosts': len(hosts)},
            'recommendation': ('Find which host owns this name. Disable LLMNR and NetBIOS '
                               'name resolution where they are not needed.'),
        })
        self._add_timeline_event(ts, 'security',
            f"{protocol}: several hosts answered for {query_name} ({', '.join(addresses[:4])})")

    def _note_smb1_service(self, pkt_info, size, ts):
        """SMBv1 on a server, as an insecure service (the server is the 445 side)."""
        server = pkt_info.dst_ip if pkt_info.dst_port == 445 else pkt_info.src_ip
        client = pkt_info.src_ip if server == pkt_info.dst_ip else pkt_info.dst_ip
        key = (server, 445, 'smbv1')
        svc = self.insecure_services.get(key)
        if svc is None:
            svc = self.insecure_services[key] = {
                'ip': server,
                'port': 445,
                'service': 'SMBv1',
                'risk': 'CRITICAL',
                'description': ('SMBv1 is responsible for EternalBlue, WannaCry, NotPetya '
                                'and many other major attacks. It should be disabled on all '
                                'systems.'),
                'secure_alternative': 'SMB 3 (disable SMBv1: Disable-WindowsOptionalFeature '
                                      '-Online -FeatureName SMB1Protocol)',
                'first_seen': ts,
                'packet_count': 0,
                'bytes': 0,
                'src_ips': set(),
                'has_https': False,
            }
        svc['packet_count'] += 1
        self.services_touched.add(key)
        svc['bytes'] += size
        if isinstance(svc['src_ips'], set):
            svc['src_ips'].add(client)

    def _check_mdns_poisoning(self, pkt_info, payload, ts):
        """
        Detect mDNS poisoning. In normal mDNS, devices respond about themselves.
        Poisoning: an attacker responds to queries for OTHER devices' names,
        redirecting traffic to themselves.
        """
        if len(payload) < 12:
            return
        try:
            # DNS-like header: QR bit is in byte 2, bit 7
            flags = int.from_bytes(payload[2:4], 'big')
            is_response = (flags >> 15) & 1
            ancount = int.from_bytes(payload[6:8], 'big')

            if is_response and ancount > 0:
                # Simple heuristic: if the same query gets responses from
                # different IPs, one of them might be poisoning
                # Extract query name (simplified)
                try:
                    name_parts = []
                    i = 12
                    while i < len(payload) and payload[i] > 0 and payload[i] < 64:
                        label_len = payload[i]
                        name_parts.append(payload[i+1:i+1+label_len].decode('utf-8', errors='replace'))
                        i += 1 + label_len
                    query_name = '.'.join(name_parts) if name_parts else ''
                except Exception:
                    query_name = ''

                if query_name:
                    self._note_name_responder(self._mdns_responders, 'mDNS', query_name,
                                              pkt_info, 5353, ts, risk='HIGH')
        except Exception:
            pass

    def _check_llmnr_poisoning(self, pkt_info, payload, ts):
        """
        Detect LLMNR poisoning. Similar to mDNS — an attacker responds
        to name queries to redirect traffic.
        """
        if len(payload) < 12:
            return
        try:
            flags = int.from_bytes(payload[2:4], 'big')
            is_response = (flags >> 15) & 1
            ancount = int.from_bytes(payload[6:8], 'big')

            if is_response and ancount > 0:
                try:
                    name_parts = []
                    i = 12
                    while i < len(payload) and payload[i] > 0 and payload[i] < 64:
                        label_len = payload[i]
                        name_parts.append(payload[i+1:i+1+label_len].decode('utf-8', errors='replace'))
                        i += 1 + label_len
                    query_name = '.'.join(name_parts) if name_parts else ''
                except Exception:
                    query_name = ''

                if query_name:
                    self._note_name_responder(self._llmnr_responders, 'LLMNR', query_name,
                                              pkt_info, 5355, ts, risk='CRITICAL')
        except Exception:
            pass

    # ─── FEATURE 3: SMB Version Detection ────────────────────

    def _check_smb_version(self, pkt_info, payload, ts):
        """
        Detect SMBv1 negotiate. SMBv1 is catastrophically insecure
        (EternalBlue, WannaCry, NotPetya all exploited it).
        """
        if len(payload) < 10:
            return
        try:
            src = pkt_info.src_ip
            dst = pkt_info.dst_ip
            session_key = (min(src, dst), max(src, dst))

            # SMBv1 starts with \xFF\x53\x4D\x42 (\xFFSMB)
            smb1_marker = b'\xff\x53\x4d\x42'
            # SMBv2/3 starts with \xFE\x53\x4D\x42 (\xFESMB)
            smb2_marker = b'\xfe\x53\x4d\x42'

            # Check NetBIOS session header (4 bytes) then SMB header
            smb_offset = 0
            if len(payload) > 8:
                # NetBIOS session service: first byte 0x00, then 3 bytes length
                if payload[0] == 0x00:
                    smb_offset = 4

            if len(payload) > smb_offset + 4:
                header = payload[smb_offset:smb_offset + 4]

                if header == smb1_marker:
                    if session_key not in self._smb_sessions or self._smb_sessions[session_key] != 'SMBv1':
                        self._smb_sessions[session_key] = 'SMBv1'

                        # Get SMB command byte
                        cmd = payload[smb_offset + 4] if len(payload) > smb_offset + 4 else 0
                        SMB_CMDS = {0x72: 'Negotiate', 0x73: 'Session Setup',
                                    0x75: 'Tree Connect', 0x25: 'Transaction'}
                        cmd_name = SMB_CMDS.get(cmd, f'Cmd 0x{cmd:02x}')

                        self._add_timeline_event(ts, 'security',
                            f"SMBv1 in use: {src} ↔ {dst} ({cmd_name})")
                    # Filed as the insecure service it is. It used to be "sensitive
                    # data in transit", which it is not, and a separate security
                    # finding, which the live app never turned into an alert.
                    self._note_smb1_service(pkt_info, len(payload), ts)

                elif header == smb2_marker:
                    self._smb_sessions[session_key] = 'SMBv2/3'
                    # SMBv2/3 is fine, just track it
        except Exception:
            pass

    # ─── FEATURE 4: HTTP Response Header Info Leakage ────────

    def _check_http_response_headers(self, pkt_info, payload, ts):
        """
        Analyze HTTP responses for server information disclosure.
        Headers like Server, X-Powered-By reveal exact software versions,
        making targeted attacks trivial.
        """
        if not HTTP_RESPONSE_RE.search(payload):
            return  # Not an HTTP response

        src = pkt_info.src_ip  # Server IP (this is a response)
        sport = pkt_info.src_port
        server_key = (src, sport)

        # What software someone else's server runs is theirs to hide. Reporting
        # it made every plain-HTTP fetch from ESET, Windows Update or Steam a
        # "Sensitive Data in Transit" alert; on this network it is worth knowing.
        if not is_private_address(src):
            return

        if server_key in self._http_servers:
            return  # Already reported this server

        findings = {}

        # Server header (e.g., "Apache/2.2.3 (CentOS)")
        match = HTTP_SERVER_RE.search(payload)
        if match:
            findings['server'] = header_text(match)

        # X-Powered-By (e.g., "PHP/5.3.3", "ASP.NET")
        match = HTTP_POWERED_BY_RE.search(payload)
        if match:
            findings['x_powered_by'] = header_text(match)

        # ASP.NET version
        match = HTTP_ASPNET_RE.search(payload)
        if match:
            findings['aspnet_version'] = header_text(match)

        # PHP version
        match = HTTP_PHP_RE.search(payload)
        if match:
            findings['php_version'] = header_text(match)

        # X-Generator
        match = HTTP_GENERATOR_RE.search(payload)
        if match:
            findings['generator'] = header_text(match)

        if not findings:
            return

        self._http_servers[server_key] = findings
        self.software_seen.append({'ip': src, 'port': sport, 'timestamp': ts,
                                   'text': ' '.join(str(v) for v in findings.values())})

        # Check for particularly dangerous disclosures
        risk = 'LOW'
        details_parts = []

        for header, value in findings.items():
            details_parts.append(f"{header}: {value}")

            # A version number on its own stays LOW: it says what a device runs,
            # not that anything is wrong with it. Home Assistant talking to two new
            # smart plugs was two MEDIUM "Sensitive Data in Transit" alerts.

            # Very old/known-vulnerable versions
            for pattern, desc in OLD_SERVER_SOFTWARE:
                if pattern.search(value):
                    risk = 'HIGH'
                    details_parts.append(f"  ⚠ {desc}")

        details_str = '\n'.join(details_parts)

        self._add_sensitive_data('HTTP Server Info',
            f'Server at {src}:{sport} discloses: {details_str}',
            pkt_info.dst_ip, src, sport, ts, risk=risk)

        self.security_findings.append({
            'type': 'http_info_leak',
            'risk': risk,
            'title': f'HTTP Server Info Disclosure: {src}:{sport}',
            'description': 'Server reveals software details that help attackers target specific vulnerabilities.',
            'details': findings,
            'recommendation': ('Remove or minimize server headers. '
                'Apache: ServerTokens Prod, ServerSignature Off. '
                'nginx: server_tokens off. '
                'Remove X-Powered-By header entirely.'),
        })

    def _add_credential(self, protocol, cred_type, value, src, dst, port, ts,
                         extra=None, raw_length=0, raw_value=None, risk='CRITICAL',
                         recommendation=None, title=None, description=None):
        """Record a found credential. value=masked for display, raw_value=full for storage.
        title and description replace the alert's generic ones."""
        finding = {
            'timestamp': ts,
            'time_str': datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S') if ts else '',
            'protocol': protocol,
            'credential_type': cred_type,
            'value': value,  # Masked for display
            'source_ip': src,
            'destination_ip': dst,
            'port': port,
            'risk': risk,
            'extra': extra or {},
            'recommendation': recommendation,
        }
        if title:
            finding['title'] = title
        if description:
            finding['description'] = description
        self.credentials_found.append(finding)
        self._add_timeline_event(ts, 'credential',
            f"CREDENTIAL EXPOSED: {protocol} {cred_type} found — "
            f"{src} → {dst}:{port}")
        logger.warning("Credential found: %s %s at %s:%d", protocol, cred_type, dst, port)

        # Persist to encrypted database
        if self.db:
            try:
                self.db.store_credential(
                    protocol, cred_type,
                    raw_value or value,  # Raw if available, masked otherwise
                    value,  # Masked for search display
                    src, dst, port, ts, extra=extra
                )
            except Exception as e:
                logger.debug("ForensicsDB credential store error: %s", e)

    def _add_sensitive_data(self, data_type, value, src, dst, port, ts, risk='HIGH',
                            evidence=None):
        """
        Record sensitive data found in transit. value may be the data itself
        (a card's last digits, a cookie) and stays out of alerts; evidence is
        what the alert may show, and 'summary' in it becomes its description.
        """
        finding = {
            'timestamp': ts,
            'time_str': datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S') if ts else '',
            'data_type': data_type,
            'value': value,
            'source_ip': src,
            'destination_ip': dst,
            'port': port,
            'risk': risk,
        }
        if evidence:
            finding['evidence'] = dict(evidence)
        self.sensitive_data.append(finding)
        self._add_timeline_event(ts, 'sensitive_data',
            f"SENSITIVE DATA: {data_type} detected in transit — "
            f"{src} → {dst}:{port}")

        # Persist to encrypted database
        if self.db:
            try:
                self.db.store_sensitive_data(data_type, value, src, dst, port, ts, risk)
            except Exception as e:
                logger.debug("ForensicsDB sensitive store error: %s", e)

    def _add_timeline_event(self, ts, event_type, description):
        """Add an event to the narrative timeline."""
        self.timeline.append({
            'timestamp': ts,
            'time_str': datetime.fromtimestamp(ts).strftime('%H:%M:%S') if ts else '',
            'type': event_type,
            'description': description,
        })

    # ─── Finalization / Report Generation ─────────────────────

    def finalize(self):
        """
        Call after all packets are processed.
        Classifies flows and generates the narrative report.
        """
        # Classify all flows
        flow_classifications = {}
        for key, flow in self.flows.items():
            if flow['packets'] < 3:
                continue
            avg_size = flow['bytes'] / max(flow['packets'], 1)
            total = flow['src_packets'] + flow['dst_packets']
            direction = flow['src_packets'] / max(total, 1)

            flow_type, desc = FlowClassifier.classify_flow({
                'dst_port': flow['dst_port'],
                'protocol': flow['protocol'],
                'avg_pkt_size': avg_size,
                'total_bytes': flow['bytes'],
                'direction_ratio': direction,
            })

            flow_classifications[key] = {
                **flow,
                'classification': flow_type,
                'classification_desc': desc,
                'avg_packet_size': round(avg_size, 0),
                'duration': flow['last_seen'] - flow['first_seen'],
            }
            # Remove non-serializable sets
            flow_classifications[key]['packet_sizes'] = []

        # Generate insecure service findings
        for key, svc in self.insecure_services.items():
            svc['src_ips'] = list(svc['src_ips'])[:20]
            if svc.get('signed_only'):
                continue        # signed downloads (is_signed_fetch)
            self.security_findings.append({
                'type': 'insecure_protocol',
                'risk': svc['risk'],
                'title': f"Unencrypted {svc['service']} Service ({svc['ip']}:{svc['port']})",
                'description': svc['description'],
                'details': {
                    'server_ip': svc['ip'],
                    'port': svc['port'],
                    'service': svc['service'],
                    'packets_observed': svc['packet_count'],
                    'bytes_transferred': svc['bytes'],
                    'clients': svc['src_ips'],
                    'secure_alternative': svc['secure_alternative'],
                },
                'recommendation': f"Replace {svc['service']} with {svc['secure_alternative']}. "
                    f"All data on this service is visible to anyone on the network.",
            })

        return {
            'credentials': list(self.credentials_found),
            'sensitive_data': list(self.sensitive_data),
            'insecure_services': [
                {k: v for k, v in svc.items() if k != 'src_ips' or not isinstance(v, set)}
                for svc in self.insecure_services.values()
            ],
            'security_findings': list(self.security_findings),
            'flow_classifications': flow_classifications,
            'dhcp_devices': self.dhcp_devices,
            'http_servers': self._http_servers,
            'smb_sessions': self._smb_sessions,
            'timeline': sorted(self.timeline, key=lambda e: e.get('timestamp', 0)),
            'stats': {
                'packets_scanned': self.packets_scanned,
                'unencrypted_packets': self.unencrypted_packets,
                'credentials_found': len(self.credentials_found),
                'sensitive_data_found': len(self.sensitive_data),
                'insecure_services_found': len(self.insecure_services),
                'total_flows': len(self.flows),
                'classified_flows': len(flow_classifications),
                'dhcp_devices_found': len(self.dhcp_devices),
                'http_servers_profiled': len(self._http_servers),
                'smb_v1_sessions': sum(1 for v in self._smb_sessions.values() if v == 'SMBv1'),
            },
        }

    def generate_narrative(self):
        """
        Generate a plain-English narrative of what happened in the capture.
        Call after finalize().
        """
        lines = []
        lines.append("NETWORK ACTIVITY NARRATIVE")
        lines.append("=" * 50)
        lines.append("")

        # Overview
        total_flows = len(self.flows)
        total_bytes = sum(f['bytes'] for f in self.flows.values())
        timestamps = [f['first_seen'] for f in self.flows.values() if f['first_seen']]

        if timestamps:
            start = datetime.fromtimestamp(min(timestamps))
            end = datetime.fromtimestamp(max(timestamps))
            duration = max(timestamps) - min(timestamps)
            lines.append(f"This capture covers {duration:.0f} seconds of network activity "
                        f"from {start.strftime('%H:%M:%S')} to {end.strftime('%H:%M:%S')}.")
        lines.append(f"A total of {self.packets_scanned:,} packets ({total_bytes:,} bytes) "
                     f"were exchanged across {total_flows} conversations.")
        lines.append("")

        # Security summary
        cred_count = len(self.credentials_found)
        insecure_count = len(self.insecure_services)
        sensitive_count = len(self.sensitive_data)

        if cred_count or insecure_count or sensitive_count:
            lines.append("SECURITY CONCERNS")
            lines.append("-" * 30)
            if cred_count:
                lines.append(f"  *** {cred_count} CREDENTIALS FOUND IN PLAINTEXT ***")
                for cred in list(self.credentials_found)[:10]:
                    lines.append(f"    - {cred['protocol']} {cred['credential_type']}: "
                               f"{cred['source_ip']} → {cred['destination_ip']}:{cred['port']}")
            if insecure_count:
                lines.append(f"  {insecure_count} unencrypted services detected:")
                for svc in self.insecure_services.values():
                    lines.append(f"    - {svc['service']} at {svc['ip']}:{svc['port']} "
                               f"({svc['packet_count']} packets)")
            if sensitive_count:
                lines.append(f"  {sensitive_count} sensitive data items in transit")
            lines.append("")
        else:
            lines.append("No credential exposure or insecure protocols detected.")
            lines.append("")

        # DHCP device inventory
        if self.dhcp_devices:
            lines.append("DEVICES DISCOVERED (via DHCP)")
            lines.append("-" * 30)
            for mac, dev in sorted(self.dhcp_devices.items()):
                hostname = dev.get('hostname', '') or 'unknown'
                ip = dev.get('ip', '') or '?'
                vendor = dev.get('vendor_class', '')
                lines.append(f"  {hostname:<25} {ip:<16} {mac}  {vendor}")
            lines.append("")

        # SMBv1 warnings
        smb1_sessions = [(k, v) for k, v in self._smb_sessions.items() if v == 'SMBv1']
        if smb1_sessions:
            lines.append("SMBv1 DETECTED (CRITICAL RISK)")
            lines.append("-" * 30)
            for (host1, host2), ver in smb1_sessions:
                lines.append(f"  {host1} ↔ {host2} — SMBv1 active (EternalBlue/WannaCry vulnerable)")
            lines.append("  ACTION: Disable SMBv1 on all affected systems immediately.")
            lines.append("")

        # HTTP server disclosures
        if self._http_servers:
            lines.append("HTTP SERVER INFORMATION DISCLOSURE")
            lines.append("-" * 30)
            for (ip, port), info in self._http_servers.items():
                lines.append(f"  {ip}:{port}")
                for header, value in info.items():
                    lines.append(f"    {header}: {value}")
            lines.append("  ACTION: Remove version information from server headers.")
            lines.append("")

        # Activity timeline (major events)
        if self.timeline:
            lines.append("KEY EVENTS")
            lines.append("-" * 30)
            # Deduplicate and limit
            seen = set()
            for event in sorted(self.timeline, key=lambda e: e.get('timestamp', 0))[:30]:
                desc = event['description']
                if desc not in seen:
                    seen.add(desc)
                    lines.append(f"  [{event['time_str']}] {desc}")
            lines.append("")

        # Flow summary by type
        type_counts = Counter()
        type_bytes = Counter()
        for flow in self.flows.values():
            if flow['packets'] >= 3:
                avg_size = flow['bytes'] / max(flow['packets'], 1)
                total = flow['src_packets'] + flow['dst_packets']
                direction = flow['src_packets'] / max(total, 1)
                ft, _ = FlowClassifier.classify_flow({
                    'dst_port': flow['dst_port'], 'protocol': flow['protocol'],
                    'avg_pkt_size': avg_size, 'total_bytes': flow['bytes'],
                    'direction_ratio': direction,
                })
                type_counts[ft] += 1
                type_bytes[ft] += flow['bytes']

        if type_counts:
            lines.append("TRAFFIC BREAKDOWN")
            lines.append("-" * 30)
            for flow_type, count in type_counts.most_common():
                bytes_val = type_bytes[flow_type]
                desc = FlowClassifier.SIGNATURES.get(flow_type, {}).get('desc', flow_type)
                lines.append(f"  {desc}: {count} flows, "
                           f"{self._format_bytes(bytes_val)}")

        return "\n".join(lines)

    # ─── Session Context Assessment ─────────────────────────

    def _assess_sensitive_data_context(self, pkt_info, payload, data_type):
        """
        Assess whether a sensitive data detection (credit card, SSN) is
        legitimate or a false positive by cross-referencing session context.

        Returns dict with:
            should_alert: bool
            risk: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
            confidence: str description
            reason: str explanation
        """
        dst_ip = pkt_info.dst_ip
        src_ip = pkt_info.src_ip
        port = pkt_info.dst_port
        reasons = []
        score = 5  # Start at 5 (suspicious), subtract for benign signals

        # ─── Check 1: Does this IP also have HTTPS traffic? ──────────
        # If we've seen TLS to the same IP, this HTTP is likely a redirect
        if dst_ip in self._tls_ips:
            score -= 3
            reasons.append(f"HTTPS also active to {dst_ip} — likely HTTP redirect")

        # ─── Check 2: Does this IP serve both port 80 and 443? ───────
        dst_ports = self._dual_port_ips.get(dst_ip, set())
        if 80 in dst_ports and 443 in dst_ports:
            score -= 2
            reasons.append(f"Server {dst_ip} uses both port 80 and 443 — redirect pattern")

        # ─── Check 3: Is this a known CDN/cloud IP? ──────────────────
        if dst_ip in self._cdn_ips:
            score -= 3
            reasons.append("Known CDN/cloud IP — serves legitimate websites")

        # ─── Check 4: Does a known domain resolve to this IP? ────────
        domains = self._ip_to_domains.get(dst_ip, set())
        if domains:
            domain_list = list(domains)[:3]
            reasons.append(f"Resolved domains: {', '.join(domain_list)}")
            # Check if any are known cloud/CDN
            from src.net_detect import KNOWN_CLOUD_DOMAINS
            for d in domains:
                for cloud in KNOWN_CLOUD_DOMAINS:
                    # On a label boundary: "evilgoogle.com" is not google.com.
                    if d == cloud or d.endswith('.' + cloud):
                        score -= 2
                        reasons.append(f"Domain {d} is a known service")
                        break

        # ─── Check 5: HTTP method context ────────────────────────────
        methods = self._http_methods.get((src_ip, dst_ip, port), set())
        has_card_fields = self._http_has_form_fields.get((src_ip, dst_ip), False)

        if data_type == 'credit_card':
            if 'POST' in methods and has_card_fields:
                score += 3
                reasons.append("POST request with card-related form fields — likely real submission")
            elif 'GET' in methods and 'POST' not in methods:
                score -= 2
                reasons.append("Only GET requests seen — card number likely in URL/cookie, not form")

        # ─── Check 6: Is this to a private/internal IP? ──────────────
        if is_private_address(dst_ip):
            score -= 2
            reasons.append("Destination is internal/private IP")

        # ─── Check 7: Payload context ────────────────────────────────
        # Look for surrounding context that suggests this is NOT a real card
        context_clues_benign = [b'order_id', b'transaction_id', b'ref=',
                                b'tracking', b'confirmation', b'"id":', b'product_id']
        context_clues_real = [b'card_number', b'cc_num', b'cardnumber', b'pan=',
                              b'credit_card', b'payment_method', b'cvv']

        for clue in context_clues_benign:
            if clue in payload.lower():
                score -= 1
                reasons.append(f"Payload contains '{clue.decode()}' — likely ID field, not card")
                break

        for clue in context_clues_real:
            if clue in payload.lower():
                score += 2
                reasons.append(f"Payload contains '{clue.decode()}' — likely real card submission")
                break

        # ─── Verdict ─────────────────────────────────────────────────
        if score >= 5:
            return {'should_alert': True, 'risk': 'CRITICAL',
                    'confidence': 'HIGH — real submission likely',
                    'reason': '; '.join(reasons) or 'No benign signals found'}
        elif score >= 3:
            return {'should_alert': True, 'risk': 'HIGH',
                    'confidence': 'MEDIUM — suspicious but inconclusive',
                    'reason': '; '.join(reasons) or 'Some benign signals but not enough'}
        elif score >= 1:
            return {'should_alert': True, 'risk': 'MEDIUM',
                    'confidence': 'LOW — likely benign but flagged for review',
                    'reason': '; '.join(reasons) or 'Multiple benign signals'}
        else:
            return {'should_alert': False, 'risk': 'LOW',
                    'confidence': 'SUPPRESSED',
                    'reason': '; '.join(reasons) or 'Strong benign signals — likely false positive'}

    @staticmethod
    def _luhn_check(number_str):
        """Luhn algorithm to validate credit card numbers. Reduces false positives."""
        try:
            digits = [int(d) for d in number_str if d.isdigit()]
            if len(digits) < 13 or len(digits) > 19:
                return False
            checksum = 0
            reverse = digits[::-1]
            for i, d in enumerate(reverse):
                if i % 2 == 1:
                    d *= 2
                    if d > 9:
                        d -= 9
                checksum += d
            return checksum % 10 == 0
        except Exception:
            return False

    @staticmethod
    def _mask(value):
        """
        A credential as it may be shown: the file scanner's rule (file_scan.mask),
        nothing of one under 8 characters, 2 of one under 16, 4 of a longer one,
        and always eight stars. It showed the first 3 (8 of a token, 20 of a SIP
        header) and the exact length, so a 4-character password was three
        quarters shown, in alerts.json, on /api/alerts and in the alert window.
        """
        from src.file_scan import mask
        return mask('password', str(value))

    @staticmethod
    def _format_bytes(b):
        for unit in ['B', 'KB', 'MB', 'GB']:
            if abs(b) < 1024:
                return f"{b:.1f} {unit}"
            b /= 1024
        return f"{b:.1f} TB"

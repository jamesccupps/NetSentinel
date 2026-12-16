"""
Presentation logic.
===================
Pure functions for turning engine output into something a person reads: number
formatting, threat-level thresholds, protocol bar proportions, alert filtering and
sorting.

These lived inside `gui.py` methods, interleaved with widget calls, which meant
1,772 statements of the codebase could not be tested at all — the one module the
audit could not cover. Nothing here imports tkinter, so it is testable on a
headless machine and reusable by anything that is not the tkinter GUI: a web
dashboard, a CLI summary, a report generator.

Everything here is a pure function of its arguments. No I/O, no globals, no
widgets.
"""

import heapq
import ipaddress
from datetime import datetime

__all__ = [
    'SEVERITY_ORDER', 'THREAT_LEVELS',
    'format_bytes', 'format_number', 'format_rate', 'format_duration',
    'format_timestamp', 'threat_level', 'severity_rank', 'severity_at_least',
    'protocol_breakdown', 'filter_alerts', 'sort_alerts', 'top_talkers',
    'summarise_alert_counts', 'truncate_middle',
    'endpoint', 'vault_rows', 'find_vault_entry', 'VAULT_ROWS_SHOWN',
    'network_rows', 'packet_loss', 'packet_loss_problem', 'health_rows',
    'packets_since', 'packet_log_line', 'top_flows', 'flow_key_id', 'flow_row',
    'ALERT_SORT_KEYS', 'alert_rules', 'alerts_count_note', 'alert_text',
    'DEVICE_COLUMNS', 'DEVICES_SHOWN', 'device_rows', 'devices_count_note',
    'autostart_unsupported', 'autostart_note', 'verdict_subject', 'verdict_rows',
]

SEVERITY_ORDER = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}

# (minimum score, label, colour key). Checked high to low.
THREAT_LEVELS = (
    (0.7, 'CRITICAL', 'red'),
    (0.4, 'ELEVATED', 'orange'),
    (0.2, 'GUARDED', 'yellow'),
    (0.0, 'SAFE', 'green'),
)


# ─── Formatting ──────────────────────────────────────────────────────────────

def format_bytes(value):
    """Human-readable byte count. Handles negatives and non-numerics."""
    try:
        value = float(value)
    except (TypeError, ValueError):
        return '—'
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if abs(value) < 1024:
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} PB"


def format_number(value):
    """Compact count: 1234 -> '1.2K'."""
    try:
        value = float(value)
    except (TypeError, ValueError):
        return '—'
    if abs(value) >= 1_000_000_000:
        return f"{value / 1_000_000_000:.1f}B"
    if abs(value) >= 1_000_000:
        return f"{value / 1_000_000:.1f}M"
    if abs(value) >= 1_000:
        return f"{value / 1_000:.1f}K"
    return str(int(value))


def format_rate(value, unit='/s'):
    return f"{format_bytes(value)}{unit}"


def format_duration(seconds):
    """Uptime as '3d 4h 5m', '4h 5m' or '5m'."""
    try:
        seconds = max(0, int(seconds))
    except (TypeError, ValueError):
        return '—'
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def format_timestamp(ts, fmt='%H:%M:%S'):
    try:
        return datetime.fromtimestamp(float(ts)).strftime(fmt)
    except (TypeError, ValueError, OSError, OverflowError):
        return '—'


def truncate_middle(text, limit=40):
    """Shorten from the middle so both ends stay readable (paths, domains)."""
    text = str(text)
    if len(text) <= limit or limit < 5:
        return text
    keep = limit - 1
    head = (keep + 1) // 2
    tail = keep // 2
    return f"{text[:head]}…{text[-tail:]}" if tail else f"{text[:head]}…"


# ─── Severity ────────────────────────────────────────────────────────────────

def severity_rank(severity):
    return SEVERITY_ORDER.get(str(severity).upper(), 0)


def severity_at_least(severity, minimum):
    return severity_rank(severity) >= severity_rank(minimum)


def threat_level(score):
    """Map an anomaly score to (label, colour_key)."""
    try:
        score = float(score)
    except (TypeError, ValueError):
        score = 0.0
    for threshold, label, colour in THREAT_LEVELS:
        if score > threshold:
            return label, colour
    return THREAT_LEVELS[-1][1], THREAT_LEVELS[-1][2]


# ─── Aggregation ─────────────────────────────────────────────────────────────

def protocol_breakdown(protocols, limit=8):
    """
    Protocol counts to [(name, count, fraction)], largest first.

    Fractions always sum to <= 1.0 and are computed against the *full* total, not
    the truncated one, so a bar chart of the top N does not overstate them.
    """
    if not protocols:
        return []
    total = sum(protocols.values())
    if total <= 0:
        return []
    ordered = sorted(protocols.items(), key=lambda kv: (-kv[1], kv[0]))
    return [(name, count, count / total) for name, count in ordered[:limit]]


def top_talkers(talkers, limit=10):
    """Byte counts per address to [(address, bytes)], largest first."""
    if not talkers:
        return []
    return sorted(talkers.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]


# ─── Packet log and flows ────────────────────────────────────────────────────

# A packet's DNS name and program name came off the network or the PC: each is
# cut to this many characters in its log line.
PACKET_TEXT_SHOWN = 120


def packets_since(packets, last, limit):
    """
    The packets after `last` (by identity: the capture's window holds the same
    objects), at most the newest `limit`. With `last` gone from the window, or
    None, the newest `limit`. The packet log adds these to what it shows instead
    of rebuilding itself, so its scroll position and selection hold.
    """
    if limit <= 0:
        return []
    if last is not None:
        for i in range(len(packets) - 1, -1, -1):
            if packets[i] is last:
                return packets[i + 1:][-limit:]
    return packets[-limit:]


def packet_log_line(p):
    """One packet as (line, colour tag) for the packet log."""
    protocol = str(p.protocol)
    tag = protocol.lower() if protocol.lower() in ('tcp', 'udp', 'icmp', 'dns', 'arp') else 'other'
    ts = datetime.fromtimestamp(p.timestamp).strftime('%H:%M:%S.%f')[:-3]
    line = (f"{ts}  {protocol:<6} {p.src_ip}:{p.src_port} → "
            f"{p.dst_ip}:{p.dst_port}  len={p.length}")
    if p.dns_query:
        line += f"  DNS:{truncate_middle(str(p.dns_query), PACKET_TEXT_SHOWN)}"
    if p.process_name:
        line += f"  [{truncate_middle(str(p.process_name), PACKET_TEXT_SHOWN)}]"
    return line, tag


def top_flows(flows, limit=100):
    """The `limit` flows that moved the most bytes, most first. Of up to
    50,000, without sorting them all."""
    return heapq.nlargest(limit, flows, key=lambda f: f.byte_count)


def flow_key_id(flow):
    """A flow's row id in the flows table, the same from one refresh to the next."""
    return '|'.join(str(part) for part in flow.flow_key)


def flow_row(flow):
    """The flows table's columns for one flow."""
    state = "EST" if flow.is_established else "NEW"
    if flow.fin_count > 0:
        state = "FIN"
    if flow.rst_count > 0:
        state = "RST"
    return (flow.flow_key[0], flow.flow_key[1], flow.flow_key[4], flow.packet_count,
            format_bytes(flow.byte_count), f"{flow.duration:.1f}s",
            format_bytes(flow.bytes_per_sec), state)


# ─── Devices ─────────────────────────────────────────────────────────────────

# The desktop window's device table lists this many until asked for all.
DEVICES_SHOWN = 100

# A name from the UniFi console is cut to this length: it came off the network.
DEVICE_NAME_SHOWN = 64

# Where a device's own name was learned, in words.
_NAME_SOURCES = {'dhcp': 'DHCP', 'mdns': 'mDNS', 'llmnr': 'LLMNR', 'netbios': 'NetBIOS'}

DEVICE_COLUMNS = ('ip', 'mac', 'name', 'own_name', 'type', 'confidence', 'packets',
                  'last_seen', 'services')


def _ip_order(ip):
    """Addresses in numeric order: 192.0.2.9 before 192.0.2.10."""
    try:
        address = ipaddress.ip_address(str(ip))
        return (address.version, int(address))
    except ValueError:
        return (9, 0)


def _percent_value(text):
    try:
        return float(str(text).rstrip('%'))
    except ValueError:
        return 0.0


def _device_values(device, console_name):
    own = device.get('hostname') or ''
    if own == '—':
        own = ''
    source = _NAME_SOURCES.get(device.get('hostname_source') or '', '')
    own_shown = f"{own} ({source})" if own and source else own
    console_name = truncate_middle(str(console_name), DEVICE_NAME_SHOWN) if console_name else ''
    services = ', '.join(str(p) for p in (device.get('services') or [])[:5])
    return {
        'ip': device.get('ip', ''), 'mac': device.get('mac', ''),
        # The console's name when it has one, else the device's own.
        'name': console_name or own or '—',
        'own_name': own_shown or '—',
        'type': device.get('type', '?'), 'confidence': device.get('confidence', ''),
        'packets': device.get('packets', 0), 'last_seen': device.get('last_seen', ''),
        'services': services or '—',
    }


_DEVICE_SORT = {
    'ip': lambda d, v: _ip_order(v['ip']),
    'mac': lambda d, v: str(v['mac']).lower(),
    'name': lambda d, v: str(v['name']).lower(),
    'own_name': lambda d, v: str(v['own_name']).lower(),
    'type': lambda d, v: str(v['type']).lower(),
    'confidence': lambda d, v: _percent_value(v['confidence']),
    'packets': lambda d, v: v['packets'] or 0,
    'last_seen': lambda d, v: d.get('last_seen_ts') or 0,
    'services': lambda d, v: str(v['services']).lower(),
}


def device_rows(devices, names=None, search='', sort=('last_seen', True),
                limit=DEVICES_SHOWN):
    """
    The device table's rows: [(row id, values in DEVICE_COLUMNS order)] and how
    many devices the search matched. `names(ip, mac)` gives the UniFi console's
    name for a device, or None. The search reads every column; `limit` None
    lists all that match.
    """
    rows = []
    needle = (search or '').strip().lower()
    for device in devices:
        try:
            console = names(device.get('ip'), device.get('mac')) if names else None
        except Exception:
            console = None
        values = _device_values(device, console)
        if needle and needle not in ' '.join(str(v) for v in values.values()).lower():
            continue
        rows.append((device, values))
    column, descending = sort
    order = _DEVICE_SORT.get(column, _DEVICE_SORT['last_seen'])
    rows.sort(key=lambda r: order(*r), reverse=descending)
    matched = len(rows)
    if limit is not None:
        rows = rows[:limit]
    return ([(f"{v['mac']}|{v['ip']}", tuple(v[c] for c in DEVICE_COLUMNS))
             for _d, v in rows], matched)


def devices_count_note(listed, matched, total):
    """What the device table says about itself: '100 of 240 listed'."""
    if matched != total:
        note = f"{matched:,} of {total:,} match"
        return note if listed == matched else note + f", {listed:,} listed"
    if listed == total:
        return f"All {total:,} listed"
    return f"{listed:,} of {total:,} listed"


def filter_alerts(alerts, severity=None, category=None, since=None,
                  acknowledged=None, search=None, until=None, rule=None):
    """
    Apply display filters. `severity` is an exact match, matching the GUI dropdown;
    use severity_at_least for a threshold. `rule` is a rule id.
    """
    result = list(alerts)
    if severity and severity != 'ALL':
        result = [a for a in result if _get(a, 'severity') == severity]
    if rule and rule != 'ALL':
        result = [a for a in result if _get(a, 'rule_id') == rule]
    if category and category != 'ALL':
        result = [a for a in result if _get(a, 'category') == category]
    if since is not None:
        result = [a for a in result if (_get(a, 'timestamp') or 0) >= since]
    if until is not None:
        result = [a for a in result if (_get(a, 'timestamp') or 0) <= until]
    if acknowledged is not None:
        result = [a for a in result if bool(_get(a, 'acknowledged')) is acknowledged]
    if search:
        needle = search.lower()
        result = [a for a in result if needle in _searchable(a)]
    return result


def _route(alert):
    try:
        port = int(_get(alert, 'dst_port') or 0)
    except (TypeError, ValueError):
        port = 0
    return (str(_get(alert, 'src_ip') or ''), str(_get(alert, 'dst_ip') or ''), port)


# What the desktop window's alert columns sort on. Ties break on time.
ALERT_SORT_KEYS = {
    'time': lambda a: 0,
    'severity': lambda a: severity_rank(_get(a, 'severity')),
    'title': lambda a: str(_get(a, 'title') or '').lower(),
    'route': _route,
    'rule': lambda a: str(_get(a, 'rule_id') or ''),
    'ack': lambda a: bool(_get(a, 'acknowledged')),
}


def sort_alerts(alerts, key='time', newest_first=True):
    """
    Sort by a column of ALERT_SORT_KEYS ('time', 'severity', 'title', 'route',
    'rule', 'ack'); newest_first: descending. Ties break on time, in the same
    direction.
    """
    column = ALERT_SORT_KEYS.get(key, ALERT_SORT_KEYS['time'])
    return sorted(alerts, key=lambda a: (column(a), _get(a, 'timestamp') or 0),
                  reverse=newest_first)


def alert_rules(alerts):
    """The rule ids among these alerts, for a rule filter, in order."""
    return sorted({str(r) for r in (_get(a, 'rule_id') for a in alerts) if r})


def alerts_count_note(matched, total, shown):
    """What the alert list says about itself: '12 of 3,400 alerts', and
    when more match than fit, which part is listed."""
    if matched == total:
        note = f"{total:,} alert{'' if total == 1 else 's'}"
    else:
        note = f"{matched:,} of {total:,} alerts"
    if matched > shown:
        note += f", the first {shown:,} listed"
    return note


# Copy details: at most this much of any one evidence value. Evidence comes
# off the network.
ALERT_TEXT_VALUE_LIMIT = 4000


def _text_value(value, limit=ALERT_TEXT_VALUE_LIMIT):
    text = str(value)
    return text if len(text) <= limit else text[:limit] + ' ...'


def alert_text(alert):
    """An alert as plain text, for the clipboard: its fields, then its evidence."""
    lines = [f"{_get(alert, 'severity') or ''}  {_get(alert, 'title') or ''}".strip()]
    when = _get(alert, 'time_str') or (format_timestamp(_get(alert, 'timestamp'),
                                                        '%Y-%m-%d %H:%M:%S')
                                       if _get(alert, 'timestamp') else '')
    for label, value in (
            ('Time', when),
            ('From', endpoint(_get(alert, 'src_ip'), _get(alert, 'src_port'))),
            ('To', endpoint(_get(alert, 'dst_ip'), _get(alert, 'dst_port'))),
            ('Protocol', _get(alert, 'protocol')),
            ('Rule', _get(alert, 'rule_id')),
            ('Category', _get(alert, 'category')),
            ('Acknowledged', 'yes' if _get(alert, 'acknowledged') else '')):
        if value:
            lines.append(f"{label}: {_text_value(value)}")
    description = _get(alert, 'description')
    if description:
        lines += ['', _text_value(description)]
    evidence = _get(alert, 'evidence')
    if isinstance(evidence, dict) and evidence:
        lines += ['', 'Evidence:']
        for key, value in evidence.items():
            if isinstance(value, (list, tuple, set)):
                lines.append(f"  {key}:")
                items = list(value)
                lines += [f"    - {_text_value(item)}" for item in items[:100]]
                if len(items) > 100:
                    lines.append(f"    ... and {len(items) - 100} more")
            elif isinstance(value, dict):
                lines.append(f"  {key}:")
                lines += [f"    {k}: {_text_value(v)}" for k, v in list(value.items())[:100]]
            else:
                lines.append(f"  {key}: {_text_value(value)}")
    return '\n'.join(lines) + '\n'


def summarise_alert_counts(alerts):
    """Counts by severity, always including every level so the UI shape is stable."""
    counts = {level: 0 for level in SEVERITY_ORDER}
    for alert in alerts:
        sev = str(_get(alert, 'severity') or '').upper()
        if sev in counts:
            counts[sev] += 1
    counts['TOTAL'] = len(alerts)
    return counts


def _get(alert, field):
    """Read a field from either an Alert object or its to_dict() form."""
    if isinstance(alert, dict):
        return alert.get(field)
    return getattr(alert, field, None)


# How much of one alert's evidence a search reads: an alert can carry a list
# of hundreds of names, and the search runs over thousands of alerts.
_EVIDENCE_SEARCHED = 4000


def _searchable(alert):
    """
    What a search reads: the alert's own fields and what its evidence holds,
    so the domain, the program or the device's name finds it. It used to be
    six fields, and "why did chrome.exe alert" found nothing.
    """
    parts = [_get(alert, f) for f in
             ('title', 'description', 'src_ip', 'dst_ip', 'category', 'rule_id')]
    text = ' '.join(str(p) for p in parts if p)
    evidence = _get(alert, 'evidence')
    if isinstance(evidence, dict):
        extra, size = [], 0
        for value in evidence.values():
            for item in (value if isinstance(value, (list, tuple, set)) else
                         value.values() if isinstance(value, dict) else (value,)):
                if isinstance(item, (str, int, float)) and not isinstance(item, bool):
                    item = str(item)
                    extra.append(item)
                    size += len(item)
            if size > _EVIDENCE_SEARCHED:
                break
        text += ' ' + ' '.join(extra)[:_EVIDENCE_SEARCHED]
    return text.lower()


# ─── Addresses and the forensics vault ───────────────────────────────────────

def endpoint(ip, port):
    """'ip:port', or the address alone when the port is not known (0 or none):
    an alert's detail showed a BACnet device's source as 'address:0'."""
    if not ip:
        return ''
    return f"{ip}:{port}" if port not in (None, '', 0, '0') else str(ip)


# The vault table shows this many, newest first; search finds the rest. It drew
# every entry as its own row of widgets, and a building network's thousands
# made the desktop window slow to open and stall on every scroll.
VAULT_ROWS_SHOWN = 2000


def vault_rows(credentials, limit=VAULT_ROWS_SHOWN):
    """(the newest `limit` vault entries, newest first; how many there are)."""
    rows = sorted(credentials, key=lambda c: c.get('timestamp') or 0, reverse=True)
    return rows[:limit], len(rows)


def find_vault_entry(credentials, protocol, server, port, client='', credential_type=''):
    """
    The vault entry an alert or exposure is about, or None: one with the same
    protocol, server and port, preferring the same client and kind of
    credential, then the newest. Matched on what the alert carries, since
    alerts never had the vault entry's id.
    """
    def same(a, b):
        return str(a or '') == str(b or '')

    def port_of(value):
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    matches = [c for c in credentials
               if same(c.get('protocol'), protocol) and same(c.get('destination_ip'), server)
               and port_of(c.get('port')) == port_of(port)]
    if not matches:
        return None
    return max(matches, key=lambda c: (
        bool(client) and same(c.get('source_ip'), client),
        bool(credential_type) and same(c.get('credential_type'), credential_type),
        c.get('timestamp') or 0))


# ─── This network ─────────────────────────────────────────────────────────────

def _address(text):
    import ipaddress
    try:
        return ipaddress.ip_address(str(text).split('%')[0])
    except ValueError:
        return None


def network_rows(env, adapter=None):
    """
    "This network" on both dashboards, as (label, value) rows: this PC's
    address on the network it captures, the subnet, gateway, DHCP and DNS
    servers, the adapter, and this PC's other addresses. env is
    NetworkEnvironment.get_summary(); adapter is CaptureEngine.interface_info().
    NetSentinel found all of this at start and used it for detection, and
    neither dashboard showed any of it.

    Link-local addresses (169.254.x.x, fe80::) are left out: Windows gives one
    to every adapter that is not connected anywhere.
    """
    env = env or {}
    adapter = adapter or {}
    if not env.get('detected'):
        return [('This PC', 'Not detected yet')]
    usable = []
    for text in env.get('local_ips') or ():
        addr = _address(text)
        if addr is not None and not (addr.is_link_local or addr.is_loopback) and text not in usable:
            usable.append(text)
    # IPv4 first, each in order: the list comes from a set, and the panel
    # should not reshuffle on every refresh.
    usable.sort(key=lambda a: (_address(a).version, _address(a)))
    subnet = env.get('local_subnet') or ''
    in_subnet = []
    if subnet:
        import ipaddress
        try:
            network = ipaddress.ip_network(subnet, strict=False)
            in_subnet = [a for a in usable if _address(a) in network]
        except ValueError:
            pass
    ipv4 = [a for a in usable if _address(a).version == 4]
    # The captured adapter's own address; else the one on the subnet. A VPN's
    # address (Tailscale's 100.x) is this PC's too, but not on this network.
    own = _address(adapter.get('ip') or '')
    if own is not None and not (own.is_link_local or own.is_loopback or own.is_unspecified):
        primary = str(own)
    else:
        primary = next(iter(in_subnet or ipv4 or usable), '')
    rows = [('This PC', primary or 'No address found')]
    if subnet:
        rows.append(('Subnet', subnet))
    for label, key in (('Gateway', 'gateways'), ('DHCP server', 'dhcp_servers')):
        values = [str(v) for v in env.get(key) or () if v]
        if values:
            rows.append((label, ', '.join(values)))
    # The DNS servers this PC uses, and apart from them the public ones
    # NetSentinel recognises. One "DNS servers" row of both read as eight
    # servers in use, and it was cut to eight from a set, so on a PC using only
    # its router the router's address was the one left out (2026-12-01).
    in_use = [str(v) for v in env.get('configured_dns_servers') or () if v]
    rows.append(('DNS in use', ', '.join(in_use) or 'None found'))
    # A provider per line; a narrow panel may wrap the name under the addresses,
    # but never splits a pair (no-break space).
    known = [', '.join(addresses) + ' (' + name + ')'
             for name, addresses in env.get('public_dns') or () if addresses]
    if known:
        rows.append(('Known public DNS', '\n'.join(known)))
    name, description = adapter.get('name') or '', adapter.get('description') or ''
    if name:
        rows.append(('Adapter', f"{name} ({description})" if description and description != name
                     else name))
    if adapter.get('problem'):
        rows.append(('Capture', adapter['problem']))
    others = [a for a in usable if a != primary]
    if others:
        rows.append(('Other addresses', ', '.join(others)))
    return rows



# ─── Health ──────────────────────────────────────────────────────────────────

# Lost before inspection over the last few minutes: more than this share of
# what arrived, of at least this many packets, is worth saying.
LOSS_WINDOW_SEC = 300
LOSS_SHARE = 0.01
LOSS_MIN_PACKETS = 1000

# Where a packet can be lost before the rules see it, in CaptureEngine's
# counters. Bulk shed over the cap is not among them: it is still counted to
# its connection for the rules that add up bytes, and a download would make
# it a "problem" every time.
_LOSS_CAUSES = (
    ('packets_driver_dropped', 'dropped by the capture driver'),
    ('packets_dropped_cap', 'dropped past twice capture.max_pps'),
    ('packets_dropped_queue', 'dropped with the analysis queue full'),
    ('packets_sampled_out', 'skipped by sampling while busy'),
)


def _count(stats, key):
    value = (stats or {}).get(key)
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _percent(part, whole):
    share = 100.0 * part / whole if whole else 0.0
    return f"{share:.2f}%" if 0 < share < 1 else f"{share:.0f}%" if share >= 10 else f"{share:.1f}%"


def packet_loss(before, after):
    """
    What was lost before inspection between two CaptureEngine.get_stats()
    snapshots: {'arrived', 'lost', 'share', 'causes': [(what, count)]}, or None
    when they cannot be compared (monitoring restarted in between). What
    arrived is what the capture read plus what the driver dropped, when the
    driver says; adapter duplicates are neither.
    """
    captured = (_count(after, 'packets_captured') or 0) - (_count(before, 'packets_captured') or 0)
    if captured < 0 or (after or {}).get('start_time') != (before or {}).get('start_time'):
        return None
    causes = []
    for key, what in _LOSS_CAUSES:
        now, then = _count(after, key), _count(before, key)
        if now is None:
            continue
        delta = now - (then or 0)
        if delta < 0:
            return None
        causes.append((what, delta))
    driver = dict(causes).get(_LOSS_CAUSES[0][1], 0)
    arrived = captured + driver
    lost = sum(n for _, n in causes)
    return {'arrived': arrived, 'lost': lost, 'share': lost / arrived if arrived else 0.0,
            'causes': [(what, n) for what, n in causes if n]}


def packet_loss_problem(loss, max_pps=None, minutes=LOSS_WINDOW_SEC // 60):
    """One sentence when more than LOSS_SHARE of what arrived was lost before
    inspection (packet_loss), else ''."""
    if not loss or loss['arrived'] < LOSS_MIN_PACKETS or loss['share'] <= LOSS_SHARE:
        return ''
    causes = ', '.join(f"{format_number(n)} {what}" for what, n in loss['causes'])
    driver = dict(loss['causes']).get(_LOSS_CAUSES[0][1], 0)
    if driver * 2 >= loss['lost']:
        advice = ("The PC is not reading packets as fast as the adapter delivers them: "
                  "close what is using the CPU, or narrow capture.bpf_filter to leave out "
                  "traffic you do not need inspected (backups, streaming).")
    else:
        cap = f" (now {max_pps})" if max_pps else ''
        advice = (f"Raise capture.max_pps{cap} if the CPU has room, or narrow "
                  f"capture.bpf_filter to leave out traffic you do not need inspected.")
    return (f"In the last {minutes} minutes {_percent(loss['lost'], loss['arrived'])} of "
            f"packets were not inspected ({causes}), so attacks in them could be missed. "
            f"{advice}")


def health_rows(capture, disk=None, last_saved=None, notify=None, autostart=None,
                now=None):
    """
    The Health panel's rows on both dashboards, as (label, value, hint).

    capture: CaptureEngine.get_stats(), counts since monitoring started.
    disk: {'alert_captures', 'review', 'logs', 'free', 'floor_mb'}, bytes (None
      where unknown; review None when review mode is off).
    last_saved: when a state file was last saved (config.last_saved()).
    notify: Notifier.status(), or None. autostart: autostart.status(), or None.
    """
    capture = capture or {}
    rows = []
    captured = _count(capture, 'packets_captured') or 0
    driver = _count(capture, 'packets_driver_dropped')
    arrived = captured + (driver or 0)
    not_inspected = sum(_count(capture, k) or 0 for k in (
        'packets_dropped', 'packets_shed', 'packets_sampled_out'))
    inspected = max(0, captured - not_inspected)
    rows.append(('Packets inspected',
                 f"{_percent(inspected, arrived)} of {format_number(arrived)}" if arrived
                 else 'None yet',
                 'Since monitoring started. The rest were dropped, skipped by sampling, '
                 'or bulk counted to its connection without being read.'))
    rows.append(('Dropped by the driver',
                 'Not reported by this capture driver' if driver is None else
                 f"{format_number(driver)} ({_percent(driver, arrived)})" if arrived
                 else format_number(driver),
                 'Lost before NetSentinel could read them: the PC did not keep up '
                 'with the adapter.'))
    dropped = _count(capture, 'packets_dropped') or 0
    rows.append(('Dropped before inspection', format_number(dropped),
                 f"{format_number(_count(capture, 'packets_dropped_cap') or 0)} past twice "
                 f"capture.max_pps, {format_number(_count(capture, 'packets_dropped_queue') or 0)} "
                 f"with the analysis queue full."))
    rows.append(('Duplicates dropped', format_number(_count(capture, 'packets_duplicate') or 0),
                 'Second copies of a frame the adapter delivered twice: not lost traffic.'))
    max_pps = _count(capture, 'max_pps')
    rows.append(('Bulk not inspected', format_number(_count(capture, 'packets_shed') or 0),
                 f"Past {format_number(max_pps) if max_pps else 'capture.max_pps'} packets a "
                 f"second, the middle of a download is counted to its connection but not read."))
    disk = disk or {}

    def size(key):
        value = disk.get(key)
        return '—' if value is None else format_bytes(value)
    rows.append(('Alert captures', size('alert_captures'),
                 'Traffic saved around alerts. Kept for good: nothing deletes them.'))
    rows.append(('Review folder', 'Review mode is off' if disk.get('review') is None
                 else size('review'), 'What review mode saved for Claude review bundles.'))
    rows.append(('Logs', size('logs'), 'A file a day; ones older than 30 days are removed at start.'))
    floor = disk.get('floor_mb')
    rows.append(('Free space', size('free'),
                 'On the disk that holds captures.' + (
                     f" Below {format_number(floor)} MB (capture.alert_min_free_mb) new "
                     f"alert captures are skipped." if floor else '')))
    if last_saved:
        when = format_timestamp(last_saved, '%Y-%m-%d %H:%M:%S')
        if now is not None:
            when += f" ({format_duration(now - last_saved)} ago)"
    else:
        when = 'Not yet in this run'
    rows.append(('State last saved', when, 'Alerts, settings and what was learned, saved as they change.'))
    if notify is not None:
        rows.append(('Notifications', _notify_value(notify),
                     'Alerts sent to a webhook or by email (Settings, Notifications).'))
    if autostart is not None and autostart.get('supported', True):
        on = autostart.get('enabled')
        value = ('On' + ('' if autostart.get('this_copy', True) else ', for another copy')
                 if on else 'Off')
        rows.append(('Start at sign-in', value, 'A scheduled task starts NetSentinel when you sign in.'))
    return rows


def _notify_value(status):
    """Notifications in a few words: off, or on with how it last went. Never
    an address: Notifier.status() carries none, and its errors are kinds."""
    if not status.get('enabled'):
        return 'Off'
    channels = status.get('channels') or ()
    if not channels:
        return 'On, but no webhook or email is set'
    parts = ['On (' + ', '.join(channels) + ')']
    if status.get('last_error'):
        parts.append('last failed: ' + str(status['last_error'])[:160])
    elif status.get('last_sent'):
        parts.append('last sent ' + format_timestamp(status['last_sent'], '%Y-%m-%d %H:%M'))
    else:
        parts.append('nothing sent yet')
    return ', '.join(parts)


def autostart_unsupported(is_windows, frozen):
    """Why NetSentinel cannot start at sign-in from here, in one line, or ''."""
    if not is_windows:
        return "Only on Windows. On Linux, start it with a systemd unit."
    if not frozen:
        return ("Only NetSentinel.exe can start at sign-in; this is running from source, "
                "so use a scheduled task of your own.")
    return ''


def autostart_note(state):
    """
    The line under "Start NetSentinel when I sign in to Windows", from
    autostart.status(). The task's command comes from schtasks' output, so
    its length is bounded.
    """
    if state.get('error'):
        return "Could not ask Windows: " + truncate_middle(state['error'], 160)
    if state.get('enabled'):
        if state.get('this_copy', True):
            return ("On: when you sign in, NetSentinel starts in the tray and starts "
                    "monitoring.")
        return ("On, for the copy at " + truncate_middle(state.get('command') or '?', 120)
                + ". Untick to remove it.")
    if state.get('protected'):
        return "Off."
    return ("Off. Only a copy in Program Files can start at sign-in: ticking this offers "
            "to make one.")


# A verdict's subject (baseline_whitelist.alert_subjects), as the lists say it.
_VERDICT_KINDS = {'src_ip': 'the address', 'dst_ip': 'the address',
                  'dst_service': 'the service', 'src_mac': 'the device'}


def verdict_subject(kind, value):
    """
    What a false-positive verdict silences, in words. A domain is the whole
    registrable domain: a verdict on cdn7.assets.example.com covers every
    name under example.com, which the person should know before saying yes.
    """
    if kind == 'device_service':
        # REMOTE-SERVICE's: "<device>|<service id>", the device a MAC or an
        # address. The service by its name in the table, else its id.
        from src.remote_services import BY_ID
        device, _, service_id = str(value or '').rpartition('|')
        service = BY_ID.get(service_id)
        name = service.name if service is not None else (service_id or '?')
        return f"{truncate_middle(name, 60)} on {truncate_middle(device or '?', 60)}"
    value = truncate_middle(value or '?', 120)
    if kind == 'domain':
        return f"{value} and every name under it"
    return f"{_VERDICT_KINDS.get(kind, kind or 'the subject')} {value}"


def verdict_rows(entries):
    """
    The "Silenced by your verdicts" list, newest first, from
    ConfirmedFalsePositives.entries() (oldest first): [(key, (rule, what it
    silences, since, note))]. The value can be a name off the network and
    the note was typed: both are bounded.
    """
    from src.baseline_whitelist import ConfirmedFalsePositives
    rows = []
    for e in reversed(list(entries)):
        rule, kind, value = e.get('rule_id', ''), e.get('kind', ''), e.get('value', '')
        what = verdict_subject(kind, value)
        if e.get('names_this_pc'):
            what += " (names this PC, so it no longer applies: remove it)"
        try:
            since = format_timestamp(float(e.get('added') or 0), '%Y-%m-%d') \
                if e.get('added') else ''
        except (TypeError, ValueError):
            since = ''
        rows.append((ConfirmedFalsePositives.key(rule, kind, value),
                     (truncate_middle(rule, 60), what, since,
                      truncate_middle(str(e.get('note') or '').replace('\n', ' '), 200))))
    return rows


def spreadsheet_safe(value):
    """
    A CSV cell Excel will not run as a formula. A cell starting with = + - or @
    is one, and alerts carry text from the network (a domain, a user agent, a
    file name). The dashboard's export already guarded this; the desktop app's
    two did not (outside review, 2026-11-14). Numbers are left as they are.
    """
    if isinstance(value, str) and value[:1] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + value
    return value

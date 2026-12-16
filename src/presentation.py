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

from datetime import datetime

__all__ = [
    'SEVERITY_ORDER', 'THREAT_LEVELS',
    'format_bytes', 'format_number', 'format_rate', 'format_duration',
    'format_timestamp', 'threat_level', 'severity_rank', 'severity_at_least',
    'protocol_breakdown', 'filter_alerts', 'sort_alerts', 'top_talkers',
    'summarise_alert_counts', 'truncate_middle',
    'endpoint', 'vault_rows', 'find_vault_entry', 'VAULT_ROWS_SHOWN',
    'network_rows',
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


def filter_alerts(alerts, severity=None, category=None, since=None,
                  acknowledged=None, search=None, until=None):
    """
    Apply display filters. `severity` is an exact match, matching the GUI dropdown;
    use severity_at_least for a threshold.
    """
    result = list(alerts)
    if severity and severity != 'ALL':
        result = [a for a in result if _get(a, 'severity') == severity]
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


def sort_alerts(alerts, key='time', newest_first=True):
    """Sort by 'time' or 'severity'. Severity ties break on recency."""
    if key == 'severity':
        return sorted(alerts,
                      key=lambda a: (severity_rank(_get(a, 'severity')),
                                     _get(a, 'timestamp') or 0),
                      reverse=True)
    return sorted(alerts, key=lambda a: _get(a, 'timestamp') or 0,
                  reverse=newest_first)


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

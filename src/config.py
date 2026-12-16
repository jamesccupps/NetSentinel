"""
Configuration management for NetSentinel.
"""

import os
import json
import copy
import math
import stat
import time
import logging
import threading

logger = logging.getLogger("NetSentinel.Config")

APP_DIR = os.path.join(os.path.expanduser("~"), ".netsentinel")
CONFIG_FILE = os.path.join(APP_DIR, "config.json")
DB_DIR = os.path.join(APP_DIR, "data")
RULES_DIR = os.path.join(APP_DIR, "rules")
MODELS_DIR = os.path.join(APP_DIR, "models")
ALERTS_DB = os.path.join(DB_DIR, "alerts.json")
BASELINE_DB = os.path.join(DB_DIR, "baseline.json")

# Ensure directories exist. These hold captured credentials, alert history and the
# VirusTotal API key, so restrict them to the owner where the platform supports it.
for d in [APP_DIR, DB_DIR, RULES_DIR, MODELS_DIR]:
    os.makedirs(d, exist_ok=True)
    try:
        os.chmod(d, stat.S_IRWXU)  # 0700
    except OSError:
        pass  # Windows/ACL filesystems — nothing portable to do here


def atomic_write_json(path, data, secure=True, **dump_kwargs):
    """
    Write JSON atomically: full write to a temp file, fsync, then rename.

    Every persistence path in NetSentinel used to be a bare open(path, 'w') full
    rewrite, so an interruption mid-write truncated the file and the loader then
    silently started from empty.
    """
    if os.path.normcase(os.path.abspath(path)) in _KEEP_AS_IS:
        raise OSError(f"{path} could not be read and could not be set aside; "
                      f"it is left as it is until that is sorted out")
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    # A name of its own for each write: two saves of one file at once (the
    # autosave and a click) shared "path.tmp", and on Windows one of them
    # failed with PermissionError.
    tmp = f"{path}.{os.getpid()}-{threading.get_ident()}.tmp"
    try:
        try:
            _write_json(tmp, path, data, secure, dump_kwargs)
        except Exception as e:
            note_save(path, e)
            raise
        note_save(path)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def _write_json(tmp, path, data, secure, dump_kwargs):
    """The write itself: a temp file, fsync, then rename over the file."""
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(data, f, **dump_kwargs)
        f.flush()
        os.fsync(f.fileno())
    if secure:
        try:
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)  # 0600
        except OSError:
            pass
    for attempt in range(5):
        try:
            os.replace(tmp, path)
            break
        except PermissionError:
            # Windows refuses while another thread's replace of the same
            # file is in flight; that lasts a moment.
            if attempt == 4:
                raise
            time.sleep(0.05)


# Saves that are failing, by file, since the last one of that file that worked;
# and when anything was last saved. A save that kept failing (a full disk, a
# file another program held) was a line in the log each time and nothing else,
# while what it held lived only in memory.
_save_failures = {}
_last_saved = [0.0]
_save_lock = threading.Lock()
# A file failing this long is a problem worth the owner's attention; a moment's
# lock by an antivirus scan is not.
SAVE_FAILING_SEC = 180


def note_save(path, error=None):
    """Record how a save of `path` went: None for success, else the error."""
    key = os.path.normcase(os.path.abspath(path))
    now = time.time()
    with _save_lock:
        if error is None:
            _save_failures.pop(key, None)
            _last_saved[0] = now
            return
        entry = _save_failures.get(key)
        if entry is None:
            entry = _save_failures[key] = {'file': os.path.basename(path), 'since': now,
                                           'count': 0}
        entry['count'] += 1
        entry['last'] = now
        entry['error'] = (f"{type(error).__name__}: {error}" if str(error)
                          else type(error).__name__)[:200]


def save_failures(min_age=SAVE_FAILING_SEC, now=None):
    """Files whose saves have failed for at least min_age seconds, each
    {'file', 'since', 'count', 'last', 'error'}, longest failing first."""
    now = time.time() if now is None else now
    with _save_lock:
        failing = [dict(e) for e in _save_failures.values() if now - e['since'] >= min_age]
    return sorted(failing, key=lambda e: e['since'])


def last_saved():
    """When a state file was last saved in this run (epoch seconds), or None."""
    with _save_lock:
        return _last_saved[0] or None


# State files found unreadable since this process started: what the window and
# the dashboard say, since the log alone is where nobody looks.
_broken_state = []
_KEEP_AS_IS = set()
_broken_lock = threading.Lock()


def set_aside(path, why, what='saved state'):
    """
    Move a state file that cannot be read out of the way, as
    <name>.broken-<date>, and remember that it happened (broken_state()).

    The loaders used to carry on from empty or from the defaults, and the next
    save wrote that over the file: one stray comma in a hand-edited
    config.json lost every setting, in alerts.json every alert, in the
    verdicts file every verdict, with one line in the log (review,
    2026-12-16). Set aside, the file is still there to be mended and put back.
    If it cannot be moved either, saving over it is refused
    (atomic_write_json). Returns where it went, or None.
    """
    aside = f"{path}.broken-{time.strftime('%Y%m%d-%H%M%S')}"
    try:
        os.replace(path, aside)
    except OSError as e:
        logger.error("%s cannot be read (%s) and could not be set aside (%s). It is left "
                     "as it is, and nothing will be saved over it.", path, why, e)
        aside = None
        with _broken_lock:
            _KEEP_AS_IS.add(os.path.normcase(os.path.abspath(path)))
    else:
        logger.error("%s cannot be read (%s). It was set aside as %s; NetSentinel carries "
                     "on without what it held. Mend it and put it back, then restart.",
                     path, why, os.path.basename(aside))
    with _broken_lock:
        _broken_state.append({'file': os.path.basename(path), 'what': what,
                              'why': str(why)[:200],
                              'set_aside_as': os.path.basename(aside) if aside else None,
                              'when': time.time()})
    return aside


def broken_state():
    """What set_aside has recorded in this run, oldest first."""
    with _broken_lock:
        return [dict(entry) for entry in _broken_state]


_warned_settings = set()


def _setting(value, default, lo, hi, name, kind):
    try:
        if isinstance(value, bool) or value is None:
            raise ValueError
        if isinstance(value, str):
            value = value.strip()
        number = float(value)
        if not math.isfinite(number):
            raise ValueError
        if kind is int:
            if not number.is_integer():
                raise ValueError
            number = int(number)
    except (TypeError, ValueError, OverflowError):
        if name and (name, repr(value)) not in _warned_settings:
            _warned_settings.add((name, repr(value)))
            logger.warning("Setting %s is not a number (%r); using %s.", name, value, default)
        return default
    clamped = number
    if lo is not None:
        clamped = max(lo, clamped)
    if hi is not None:
        clamped = min(hi, clamped)
    if clamped != number and name and (name, repr(value)) not in _warned_settings:
        _warned_settings.add((name, repr(value)))
        logger.warning("Setting %s is out of range (%r); using %s.", name, value, clamped)
    return clamped


def as_int(value, default, lo=None, hi=None, name=''):
    """
    A setting as a whole number within [lo, hi], or default if it is not one.

    Settings are typed by hand, in config.json or the Settings dialog, and a typo
    such as '15x' used to reach the code as a string. A constructor's int() then
    raised and NetSentinel would not start; a threshold compared as a string raised
    TypeError on every SYN, which the packet loop logged at DEBUG, so the IDS rules
    after it silently stopped running.
    """
    return _setting(value, default, lo, hi, name, int)


def as_float(value, default, lo=None, hi=None, name=''):
    """A setting as a finite number within [lo, hi], or default. See as_int."""
    return _setting(value, default, lo, hi, name, float)


_LIST_KINDS = {str: 'text', int: 'a whole number', dict: 'an entry with fields'}


def as_list(value, kind=str, lo=None, hi=None, name=''):
    """
    A list setting as a clean list of `kind`: str, int (within [lo, hi]) or dict.

    Lists are typed by hand as well, and their readers took them as they came.
    A list written as one string became, through set(), a set of its
    characters: a blacklist of '2', '0', '3' and '.', which matches nothing.
    Port numbers in quotes never equalled a packet's. A null, as the list or in
    it, raised in the constructor reading it, and NetSentinel did not start.

    Here one string is its comma-separated entries, a single value of the right
    kind is a list of one, text is stripped, a number in quotes is a number,
    and null is an empty list. Anything else is dropped, and what was dropped
    is logged once, under `name`.
    """
    if value is None:
        items = []
    elif isinstance(value, str) and kind is not dict:
        items = value.split(',')
    elif isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
    elif isinstance(value, kind) and not isinstance(value, bool):
        items = [value]
    else:
        items = [value]                 # not a list nor one entry of one: dropped below
    clean, dropped = [], []
    for item in items:
        if isinstance(item, str) and not item.strip():
            continue                    # a trailing comma, an empty line
        if kind is int:
            entry = _setting(item, None, None, None, '', int)
            if entry is not None and ((lo is not None and entry < lo)
                                      or (hi is not None and entry > hi)):
                entry = None
        elif kind is str:
            entry = item.strip() if isinstance(item, str) else None
        else:
            entry = item if isinstance(item, kind) and not isinstance(item, bool) else None
        if entry is None:
            dropped.append(item)
        else:
            clean.append(entry)
    if dropped and name and (name, repr(value)) not in _warned_settings:
        _warned_settings.add((name, repr(value)))
        shown = ', '.join(repr(item)[:40] for item in dropped[:5])
        logger.warning("Setting %s: ignored %d entr%s that %s not %s%s (%s%s).",
                       name, len(dropped), 'y' if len(dropped) == 1 else 'ies',
                       'is' if len(dropped) == 1 else 'are', _LIST_KINDS.get(kind, 'usable'),
                       f' from {lo} to {hi}' if kind is int and None not in (lo, hi) else '',
                       shown, ', ...' if len(dropped) > 5 else '')
    return clean


DEFAULT_CONFIG = {
    "capture": {
        "interface": "auto",            # "auto" picks the default interface
        "promiscuous": True,            # Put the interface in promiscuous mode
        "snap_length": 65535,           # Bytes captured per packet
        # Drop only *pure* ACKs on 443 — packets with no payload and no control
        # flags. The previous filter matched "ACK set, SYN clear", which also
        # catches PSH+ACK data segments, so it discarded the entire TLS
        # conversation including the ClientHello that carries SNI and JA3/JA4.
        # IPv4-only (tcp[...] does not apply to IPv6), so IPv6 passes unfiltered.
        "bpf_filter": (
            "not (tcp port 443 "
            "and (tcp[tcpflags] & (tcp-syn|tcp-fin|tcp-rst|tcp-push)) == 0 "
            "and (ip[2:2] - ((ip[0]&0x0f)<<2) - ((tcp[12]&0xf0)>>2)) == 0)"
        ),
        # Hard cap on packets/sec handed to the analysis pipeline. Measured cost is
        # ~72 us/packet after the v1.5.0 optimisations (was ~950 us), so 2000 pps is
        # roughly 15% of one core. Raise it if you need full visibility on a busy link.
        "max_pps": 2000,
        "pcap_buffer_packets": 150000,  # Ring buffer size for PCAP export (~225 MB at 1500B avg)
        "pcap_max_file_mb": 100,        # Max PCAP recording file size before rotation
        "pcap_max_files": 20,           # Recordings kept on disk before the oldest are pruned
        "alert_min_free_mb": 1024,      # Alert captures are kept for good; below this free, new ones are skipped
        "pcap_on_alert": True,         # Save the traffic behind serious alerts
        "pcap_on_alert_severity": "CRITICAL",  # Minimum severity that triggers a save
        "pcap_on_alert_seconds": 60,    # Seconds of buffered traffic to save
        "pcap_link_type": 1,            # libpcap DLT: 1=Ethernet, 101=raw IP, 0=loopback
    },
    "analysis": {
        "flow_timeout_sec": 120,        # Inactive flow expiry
        "stats_interval_sec": 5,        # How often to compute stats
        "max_flows_tracked": 50000,
        "max_devices": 2000,            # Device table cap (keyed by MAC)
    },
    "ml": {
        "enabled": True,
        "baseline_learning_hours": 2,   # Hours of initial baseline learning
        # Fraction of training data the Isolation Forest should treat as outliers.
        # This shapes the model; it is NOT the alerting threshold.
        "contamination": 0.25,
        # Combined anomaly score (0-1) above which a window is flagged.
        "alert_threshold": 0.25,
        "retrain_interval_min": 60,     # Retrain model periodically
        "min_samples_for_training": 200,
        "feature_history_days": 90,              # Days of feature vectors to retain
        "feature_history_training_days": 7,      # Days of history to use for training
    },
    "ids": {
        "enabled": True,
        "port_scan_threshold": 15,      # Ports in window = scan
        "port_scan_window_sec": 60,
        "brute_force_threshold": 10,    # Failed conns in window
        "brute_force_window_sec": 30,
        "dns_tunnel_max_subdomain_len": 50,
        "large_upload_mb": 100,
        # Combined beacon score (0-1) required to report a periodic destination.
        # Replaces beaconing_tolerance, which gated on coefficient of variation and
        # so only caught beacons with no jitter at all.
        "beaconing_score_threshold": 0.75,
        # Failed DNS lookups from one host in 60s before a DGA burst is reported.
        # Chrome probes with 3 at startup and Windows suffix search multiplies a
        # single failure, so this sits well clear of both.
        "dns_nxdomain_threshold": 15,
        # Distinct addresses for one name inside 15 minutes, with a short TTL,
        # before fast-flux is reported.
        "dns_flux_address_threshold": 8,
        # DNS tunnelling beyond one long name: distinct subdomains of one parent
        # in a window, and TXT lookups a minute.
        "dns_tunnel_unique_subdomains": 100,
        "dns_tunnel_txt_per_min": 20,
        # LAN detections (src/lan_threats.py). They learn for this long first.
        "lan_baseline_hours": 24,
        "arp_max_ips_per_mac": 5,       # More addresses on one MAC looks like spoofing
        "lateral_fanout_hosts": 10,     # LAN hosts one host reaches over SMB/RDP/WinRM/RPC
        "upload_spike_min_mb": 50,      # Smallest upload worth comparing to a baseline
        "new_device_alerts": True,
        "known_bad_ports": [4444, 5555, 6666, 1337, 31337, 12345, 65535],
        # JA3/JA4 client fingerprints to alert on. Public threat intel publishes
        # these for C2 frameworks; they match on encrypted traffic.
        "blocked_ja3": [],
        "blocked_ja4": [],
    },
    "threat_intel": {
        "enabled": True,
        "auto_update": True,              # Auto-download fresh threat feeds
        # WhoisDS's free daily list of newly registered domains, checked locally.
        "newly_registered_domains": True,
        "nrd_days": 7,                    # How long a domain counts as new
        # abuse.ch now wants a free Auth-Key for URLhaus (and MalwareBazaar). Its
        # terms allow free use for not-for-profit purposes. Never logged.
        "abuse_ch_auth_key": "",
        "ja3_feed": False,                # SSLBL's JA3 list, unchanged since 2021
        # Tailscale's public relay map, daily, once Tailscale is seen here: its
        # relays are then Tailscale's, not new places or beacons.
        "tailscale_relays": True,
    },
    "geoip": {
        # Country and network operator of destinations, from DB-IP Lite (CC BY 4.0),
        # downloaded monthly and looked up on this machine. Off until you turn it on.
        "enabled": False,
        "auto_update": True,
    },
    "updates": {
        # Ask GitHub for a newer NetSentinel at start and daily. Only the version
        # goes out; installing is always a click (src/updater.py).
        "check": True,
    },
    "verification": {
        "auto_verify": True,              # Auto-verify process alerts
        "virustotal_api_key": "",         # Free VT API key (4 lookups/min); sends hashes to VirusTotal
        "check_signatures": True,         # Verify Authenticode signatures
        # Ask DNS for the name behind an alert's address. Off: the question goes
        # to that address's own name server, which for an attacker's address is
        # the attacker's, and nothing about the owner's traffic is to leave.
        "reverse_dns": False,
    },
    "forensics": {
        "enabled": True,                  # Credential scanning and insecure protocol detection
        "save_credentials": True,         # Persist findings to the encrypted vault
        "store_raw_credentials": False,   # Keep FULL plaintext secrets (off by default)
        "vault_passphrase": "",           # Set this for real confidentiality (scrypt KDF)
        "retention_days": 365,            # Findings older than this are pruned at startup
    },
    "alerts": {
        "max_stored": 5000,
        "sound_enabled": True,
        "desktop_notifications": True,
        "severity_filter": "LOW",       # LOW, MEDIUM, HIGH, CRITICAL
        "cooldown_sec": 30,             # Min time between duplicate alerts
    },
    # Messages about alerts sent off this PC, to a webhook or by email
    # (src/notify.py). Off until enabled. A message holds the severity, rule
    # and title; addresses, names and the description only with
    # include_details. webhook_url and smtp_password are credentials.
    "notify": {
        "enabled": False,
        "min_severity": "HIGH",         # LOW, MEDIUM, HIGH, CRITICAL
        "include_details": False,
        "webhook_url": "",
        "webhook_format": "json",       # json, ntfy, discord, slack
        "email_to": "",
        "email_from": "",
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_user": "",
        "smtp_password": "",
        "smtp_security": "starttls",    # starttls, ssl, none (this network only)
        "max_per_hour": 20,
        "label": "",                    # which NetSentinel this is, in the message
    },
    "gui": {
        "refresh_rate_ms": 1000,
        "max_log_lines": 500,           # Max rows kept in the live packet log
        # Closing the window hides it to the tray and monitoring carries on; the
        # tray icon's menu quits. Off, closing quits.
        "close_to_tray": True,
        # Start monitoring as soon as NetSentinel opens, as --monitor does.
        # Opened after a restart, the window used to sit idle until Start.
        "monitor_on_start": False,
    },
    "performance": {
        # Below-normal CPU and I/O priority, so the desktop wins over the monitor.
        # Under load the capture then samples sooner. Takes effect at the next start.
        "low_priority": False,
    },
    "review": {
        # Keep what it takes to judge alerts: a capture behind every alert, a rolling
        # full capture and alerts.jsonl, for a review bundle. --review DIR turns it
        # on for one run. See src/review.py.
        "enabled": False,
        "directory": "",                # Default: ~/.netsentinel/review
        "snippet_seconds": 60,          # Traffic saved before each alert, kept for good
        "capture_budget_mb": 2048,      # Rolling full capture
        "capture_max_hours": 24,
        "pseudonymise_lan": False,      # Bundles replace LAN addresses with labels
    },
    "file_scan": {
        "entropy_strings": True,        # Flag random-looking values in settings
        "max_secrets_per_kind": 50,     # Listed per file; the true count is kept
        "internal_domains": [],         # Extra suffixes that are internal (never sent to feeds)
        "yara_rules_dir": "",           # Your own YARA rules, used if yara-python is installed
        "evtx_max_records": 200000,     # Event log records read per file
        "max_seconds_per_file": 120,    # A file still being searched after this is reported partly scanned
        "archive_max_depth": 3,         # How deep nested archives are opened
        "archive_max_bytes": 8589934592,  # Decompressed bytes per archive (8 GiB)
        "archive_max_ratio": 250,       # Expansion past this is treated as a zip bomb
        "low_priority": True,           # Folder scans give way to everything else
        "pause_fraction": 0.05,         # Pause after each file, as a share of its time
        "hash_lists_dir": "",           # Known-bad SHA-256 lists; blank: ~/.netsentinel/data/hash_lists
    },
    "audit": {
        # An active check of your own networks, run only when you ask: hosts, risky
        # open ports, certificates. Never tries a password. See src/audit.py.
        "enabled": False,
        "networks": [],                 # Remembered choices; never scanned unasked
        "gentle_networks": [],          # Always scanned gently (building/OT controllers)
        "concurrency": 32,
        "max_rate": 200,                # Connection attempts per second, all hosts
        "host_delay_ms": 20,            # Minimum gap between attempts on one host
        "gentle_concurrency": 2,
        "gentle_max_rate": 5,
        "gentle_host_delay_ms": 500,
        "connect_timeout_sec": 1.0,
        "cert_warn_days": 30,
        "keep_reports": 20,             # Saved audits kept per network
    },
    "whitelists": {
        "ips": [],
        "domains": [],
        "ports": [80, 443, 53, 22, 3389],
        "processes": [],
        "dga_whitelist_suffixes": [],       # Extra DGA whitelist suffixes (merged with built-in)
        "dga_whitelist_exact": [],           # Exact domain matches to skip DGA checks
    },
    "blacklists": {
        "ips": [],
        "domains": [],
        "ports": [4444, 5555, 1337, 31337],
    },
    "known_devices": {
        # Named devices on the network — reduces false positives for known infrastructure
        # Format: {"name": "...", "ip": "...", "mac": "...", "type": "...", "expected_ports": [...]}
        "devices": [],
    },
    "vulns": {
        # CISA's Known Exploited Vulnerabilities, with NVD's affected versions,
        # downloaded daily and matched here against the software devices on this
        # network announce (src/vulns.py). Nothing about them is sent out.
        "enabled": True,
        "auto_update": True,
    },
    "unifi": {
        # Names of the devices on this network, read from the owner's UniFi
        # console (Network Integration API, read only; src/unifi.py). Off until
        # the console's address and an API key made in UniFi are set.
        "enabled": False,
        "host": "",                     # The console on this network, e.g. 192.168.1.1
        "site": "default",
        "api_key": "",                  # A secret: Settings shows it masked, logs never
        "cert_sha256": "",              # Pinned on first use; clear it to trust a new one
        "refresh_minutes": 5,
    },
    "syslog": {
        # Receive a UniFi gateway's traffic log over syslog, store it by day and
        # show what each device talks to (src/syslog_receiver.py). Off until the
        # address to listen on and the gateway allowed to send are set.
        "enabled": False,
        "bind": "",                     # This PC's LAN address, e.g. 192.168.1.20
        "port": 5514,
        "allowed_senders": "",          # The gateway's address(es), comma-separated; others dropped
        "keep_days": 30,
        "max_mb": 500,
    },
    "bacnet": {
        # Building automation (BACnet/IP, UDP 47808). "watch": discovery from
        # another host, writes and resets are alerts. "workstation": this PC runs
        # the building's controls, so its own discovery, reads and writes are
        # expected and BACnet is not listed as an unencrypted service. "off":
        # BACnet is left out of the capture altogether. See bacnet_mode().
        "mode": "watch",
    },
    "sensor": {
        # What the capture sees. "host": this computer's own traffic (and what
        # reaches it). "network": a whole network from a switch's mirror (SPAN)
        # port, where both ends of a connection are other machines, routed
        # packets carry the router's MAC and the router resolves names for
        # everyone. See src/sensor.py and the README. Applies at the next start.
        "mode": "host",
        "router_macs": [],              # The routers' MACs; the pinned gateway's counts too
        "router_ips": [],               # Their addresses on each network; learnt from ARP too
        "dns_servers": [],              # Resolvers that look names up for others (AD DNS, Pi-hole)
        # Internal services the internet reaches: "ip", "ip:port" or "net/len".
        # Empty: any internal end accepting an internet connection counts.
        "published_services": [],
        # Data each end must send before an inbound connection from a listed
        # address counts as a session (and not a probe).
        "inbound_session_min_bytes": 1,
        # Distinct long encoded names one device looks up under one domain in
        # five minutes before DNS tunnelling is reported.
        "dns_tunnel_min_names": 3,
    },
    "activity": {
        # Network use by device: the sites each device names (lookups, TLS and
        # QUIC server names, HTTP Host) with the data sent to each, and
        # BitTorrent, WireGuard, OpenVPN, Tor and mining by their traffic,
        # written to data/activity.json every 5 minutes for the last 24 hours,
        # for a program on this PC to read (src/activity.py). Off by default:
        # it records what everyone on the network visits. Applies at the next start.
        "enabled": False,
        "max_hostnames": 300,           # Per device in the file, the busiest kept
    },
    "remote_services": {
        # Each device's first use of a remote-control tool, a tunnel or a
        # paste or file-drop site: a REMOTE-SERVICE alert, remembered in
        # data/remote_services.json (src/remote_services.py). Off: nothing is
        # recorded, nothing alerts and the file is not written.
        "enabled": True,
    },
    "migrations": {
        "applied": [],                  # STALE_DEFAULTS already handled
    },
}

BACNET_MODES = ('watch', 'workstation', 'off')
# BACnet/IP's range (0xBAC0 to 0xBACF); a site with several BACnet networks
# runs them on 47809 and up.
BACNET_CAPTURE_EXCLUSION = 'not udp portrange 47808-47823'


def bacnet_mode(config):
    """The bacnet.mode setting, or 'watch' when it is missing or not one of
    BACNET_MODES (it is typed by hand in config.json too)."""
    mode = str(config.get('bacnet', 'mode', default='watch') or '').strip().lower()
    return mode if mode in BACNET_MODES else 'watch'


def capture_filter(config):
    """The capture's BPF filter: capture.bpf_filter, with BACnet left out when
    bacnet.mode is 'off'. Left out in the filter, so the driver drops it and
    none of it is parsed here: on a building-controls PC it is most of the
    traffic."""
    bpf = str(config.get('capture', 'bpf_filter', default='') or '').strip()
    if bacnet_mode(config) == 'off':
        return f"{BACNET_CAPTURE_EXCLUSION} and ({bpf})" if bpf else BACNET_CAPTURE_EXCLUSION
    return bpf

# Numbers in config.json are typed by hand, and most readers take a setting as
# it comes: alerts.max_stored as "5000" stopped NetSentinel starting, and
# capture.max_pps as "2000" raised on every packet, so nothing reached the IDS
# and nothing said so. load() makes every number a number first, of its
# default's kind (whole numbers stay whole, except the durations and sizes in
# FRACTIONAL_SETTINGS), within these limits; one not listed must not be
# negative. A value that is not a number falls back to the default, with a
# warning in the log.
SETTING_LIMITS = {
    ('notify', 'smtp_port'): (1, 65535),
    ('notify', 'max_per_hour'): (1, 1000),
    ('capture', 'snap_length'): (64, 262144),
    ('capture', 'max_pps'): (1, None),
    ('capture', 'pcap_max_file_mb'): (1, None),
    ('capture', 'pcap_max_files'): (1, None),
    ('capture', 'pcap_on_alert_seconds'): (1, 3600),
    ('analysis', 'flow_timeout_sec'): (1, None),
    ('analysis', 'stats_interval_sec'): (1, 3600),
    ('analysis', 'max_flows_tracked'): (100, None),
    ('analysis', 'max_devices'): (10, None),
    ('ml', 'contamination'): (0.001, 0.5),      # scikit-learn refuses others
    ('ml', 'alert_threshold'): (0.0, 1.0),
    ('ml', 'retrain_interval_min'): (1, None),
    ('ml', 'min_samples_for_training'): (10, None),
    ('ml', 'feature_history_days'): (1, None),
    ('ids', 'beaconing_score_threshold'): (0.0, 1.0),
    ('alerts', 'max_stored'): (1, None),
    ('gui', 'refresh_rate_ms'): (100, 60000),
    ('gui', 'max_log_lines'): (10, None),
    ('syslog', 'port'): (1, 65535),
    ('sensor', 'inbound_session_min_bytes'): (1, None),
    ('sensor', 'dns_tunnel_min_names'): (1, 1000),
    ('activity', 'max_hostnames'): (10, 5000),
}
FRACTIONAL_SETTINGS = {
    ('capture', 'pcap_max_file_mb'), ('capture', 'alert_min_free_mb'),
    ('capture', 'pcap_on_alert_seconds'), ('analysis', 'flow_timeout_sec'),
    ('analysis', 'stats_interval_sec'), ('ml', 'baseline_learning_hours'),
    ('alerts', 'cooldown_sec'), ('review', 'capture_max_hours'),
}
# Names older versions used, still read when present.
LEGACY_NUMBERS = {('ml', 'anomaly_threshold'): (0.001, 0.5)}


def typed_settings(data):
    """Every number in a loaded config as a number. See SETTING_LIMITS."""
    for section, defaults in DEFAULT_CONFIG.items():
        if not isinstance(defaults, dict):
            continue
        values = data.get(section)
        if not isinstance(values, dict):
            logger.warning("Settings section %s is not a section (%r); using the defaults.",
                           section, values)
            data[section] = copy.deepcopy(defaults)
            continue
        for key, default in defaults.items():
            if isinstance(default, bool) or not isinstance(default, (int, float)) \
                    or key not in values:
                continue
            lo, hi = SETTING_LIMITS.get((section, key), (0, None))
            fractional = isinstance(default, float) or (section, key) in FRACTIONAL_SETTINGS
            values[key] = (as_float if fractional else as_int)(
                values[key], default, lo, hi, name=f'{section}.{key}')
    for (section, key), (lo, hi) in LEGACY_NUMBERS.items():
        values = data.get(section)
        if isinstance(values, dict) and values.get(key) is not None:
            # None, not a default: a reader falls back to today's setting.
            values[key] = as_float(values[key], None, lo, hi, name=f'{section}.{key}')
    return data


# Defaults a saved config froze in place. save() writes every value, so a
# default changed in a later version never reached an install that had saved
# once: the capture filter that hid HTTPS was fixed in September, and the
# owner's 1.10.1 still ran it, with analysis capped at the old 500 packets a
# second. Each is replaced once, only while it still holds that old default,
# and recorded in migrations.applied so a value set on purpose later stays.
STALE_DEFAULTS = {
    'capture-bpf-filter-2026-09': (
        'capture', 'bpf_filter',
        'not (port 443 and tcp[tcpflags] & tcp-ack != 0 and tcp[tcpflags] & tcp-syn == 0)'),
    'capture-max-pps-1.5': ('capture', 'max_pps', 500),
}


class Config:
    """Manages application configuration with persistence."""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._data = None
        return cls._instance

    def load(self):
        """Load config from disk, merging with defaults."""
        if os.path.exists(CONFIG_FILE):
            from src.outside_edits import changed_outside
            changed_outside(CONFIG_FILE, 'settings')       # logged; hand edits are allowed
            try:
                # utf-8-sig: Notepad saves UTF-8 with a BOM. Read in the Windows
                # code page, an edited name like "Küche" could fail to decode, and
                # the whole file was then replaced by defaults.
                with open(CONFIG_FILE, encoding='utf-8-sig') as f:
                    saved = json.load(f)
                if not isinstance(saved, dict):
                    raise ValueError('the file does not hold a set of settings')
                self._data = typed_settings(self._deep_merge(DEFAULT_CONFIG, saved))
                logger.info("Configuration loaded from %s", CONFIG_FILE)
                if self._migrate():
                    self.save()
            except Exception as e:
                # Set aside before anything saves: the defaults used to be
                # written over the owner's settings at the next save.
                set_aside(CONFIG_FILE, e, 'settings (now the defaults)')
                self._data = copy.deepcopy(DEFAULT_CONFIG)
        else:
            self._data = copy.deepcopy(DEFAULT_CONFIG)
            # A new install has today's defaults: nothing old to replace, and a
            # value chosen later must not be taken for an old default.
            self._data['migrations']['applied'] = sorted(STALE_DEFAULTS)
            self.save()
            logger.info("Default configuration created at %s", CONFIG_FILE)
        return self

    def _migrate(self):
        """Replace old defaults a saved config froze (STALE_DEFAULTS), once each.
        True if anything was recorded."""
        applied = set(self.get('migrations', 'applied', default=None) or ())
        self._data.setdefault('migrations', {})
        pending = [m for m in sorted(STALE_DEFAULTS) if m not in applied]
        for name in pending:
            section, key, old = STALE_DEFAULTS[name]
            if self._data.get(section, {}).get(key) == old:
                self._data[section][key] = copy.deepcopy(DEFAULT_CONFIG[section][key])
                logger.warning("Replaced the old default %s.%s with today's (%s).",
                               section, key, name)
            applied.add(name)
        self._data['migrations']['applied'] = sorted(applied)
        return bool(pending)

    def save(self):
        """Persist current config to disk (atomically; contains the VirusTotal key)."""
        try:
            atomic_write_json(CONFIG_FILE, self._data, indent=2)
            from src.outside_edits import record
            record(CONFIG_FILE)
        except Exception as e:
            logger.error("Failed to save config: %s", e)

    def get(self, *keys, default=None):
        """Get a nested config value. Usage: config.get('ml', 'enabled')"""
        node = self._data
        for key in keys:
            if isinstance(node, dict) and key in node:
                node = node[key]
            else:
                return default
        return node

    def set(self, *keys_and_value, save=True):
        """Set a nested config value. Last arg is the value. save=False leaves the
        write to the caller, which sets many: Settings rewrote config.json once
        per key."""
        keys = keys_and_value[:-1]
        value = keys_and_value[-1]
        node = self._data
        for key in keys[:-1]:
            node = node.setdefault(key, {})
        node[keys[-1]] = value
        if save:
            self.save()

    @property
    def data(self):
        if self._data is None:
            self.load()
        return self._data

    @staticmethod
    def _deep_merge(base, override):
        """Deep merge override into base, returning new dict."""
        result = copy.deepcopy(base)
        for key, value in override.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = Config._deep_merge(result[key], value)
            else:
                result[key] = copy.deepcopy(value)
        return result

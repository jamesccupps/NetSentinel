"""
Baseline Whitelist Learner
============================
Automatically learns which domains, IPs, and traffic patterns are normal
for THIS specific network during the ML baseline learning period.

The key insight: instead of hardcoding known-good domains (which makes
the tool network-specific), we LEARN them. During the initial baseline
period (configurable, default 2 hours), every domain queried, every IP
contacted, and every port used is recorded as "normal for this network."

After baseline completes, these learned patterns are used to:
- Suppress DGA false positives for domains seen during baseline
- Reduce alert severity for IPs that were contacted during baseline
- Skip beaconing detection for devices with learned periodic patterns
- Auto-whitelist internal infrastructure discovered during baseline

The whitelist is saved to disk and grows over time. Domains/IPs that
haven't been seen in 30 days are pruned.

Network-agnostic: works identically on a home network, office, or data center.
"""

import os
import json
import time
import logging
import threading
from collections import Counter

from src.public_suffix import registrable_domain

logger = logging.getLogger("NetSentinel.BaselineWL")


def _field(alert, name):
    """Read a field from an Alert or from its to_dict() form."""
    if isinstance(alert, dict):
        return alert.get(name)
    return getattr(alert, name, None)


# Rules about what the source did to others (scans, floods, spoofing, rogue
# servers): a verdict on one is about that actor. Keyed on the destination, a
# verdict on "ICMP flood from my NAS" silenced every ICMP flood against this PC.
ACTOR_IS_SOURCE = frozenset({
    'PORT-SCAN', 'BRUTE-FORCE', 'SYN-FLOOD', 'ICMP-FLOOD', 'DNS-FLOOD', 'ARP-SPOOF',
    'ROGUE-DHCP', 'ROGUE-DHCPV6', 'ROGUE-RA', 'NAME-POISONING', 'LLMNR',
    'LATERAL-MOVEMENT', 'BL-IP-SRC', 'NEW-DEVICE', 'ARP-SWEEP',
    'PORT-SWEEP', 'NDP-SPOOF', 'PING-SWEEP',
})
# Rules about what was done to the destination by many sources at once: the
# source an alert names is just the one that sent the last packet, so only the
# destination is their subject.
TARGET_IS_SUBJECT = frozenset({'SYN-FLOOD-TARGET'})
# Rules about an address's reputation. A name the traffic claimed (a TLS server
# name) is not their subject: a verdict on "gstatic.com" would hide any server
# that says it is one.
IP_REPUTATION_RULES = frozenset({'THREAT-INTEL-IP', 'BL-IP-SRC', 'BL-IP-DST', 'IOC-TOR'})
# Rules about one device's use of one service (src/remote_services.py): the
# pair is the subject. The service alone would hide it on every device, and the
# device alone every service it might start using; the device is often this PC,
# which is never a subject by itself.
DEVICE_SERVICE_RULES = frozenset({'REMOTE-SERVICE'})


def _bare(ip):
    return str(ip).split('%')[0].lower()


_local_cache = {'at': 0.0, 'addresses': frozenset()}


def this_machines_addresses():
    """This PC's own addresses (cached for a minute): never a verdict's subject."""
    now = time.time()
    if now - _local_cache['at'] > 60:
        found = {'127.0.0.1', '::1'}
        try:
            import psutil
            import socket
            for addrs in psutil.net_if_addrs().values():
                for a in addrs:
                    if a.family in (socket.AF_INET, socket.AF_INET6):
                        found.add(_bare(a.address))
        except Exception:
            pass
        _local_cache.update(at=now, addresses=frozenset(found))
    return _local_cache['addresses']


def alert_subjects(alert, local_addresses=frozenset()):
    """
    What an alert is about, most specific first: (kind, value) pairs.

    Domains come only from what the traffic itself said (SNI, the DNS query), not
    from destination_domains, which is a guess from recent lookups and can name an
    unrelated site. This PC's own addresses are never a subject: every alert names
    one, so a verdict on it silenced the rule for this PC entirely.
    """
    rule_id = _field(alert, 'rule_id') or ''
    evidence = _field(alert, 'evidence') or {}
    if rule_id in DEVICE_SERVICE_RULES:
        device = evidence.get('device') if isinstance(evidence, dict) else None
        service = evidence.get('service_id') if isinstance(evidence, dict) else None
        return [('device_service', f"{device}|{service}")] if device and service else []
    subjects = []
    if rule_id not in IP_REPUTATION_RULES:
        for key in ('tls_sni', 'dns_query', 'query', 'domain'):
            name = evidence.get(key) if isinstance(evidence, dict) else None
            if isinstance(name, str) and '.' in name:
                name = name.lower().strip('.')
                subjects.append(('domain', registrable_domain(name) or name))
                break
    if rule_id in TARGET_IS_SUBJECT:
        order = ('dst_ip',)
    elif rule_id in ACTOR_IS_SOURCE:
        order = ('src_ip', 'dst_ip')
    else:
        order = ('dst_ip', 'src_ip')
    for kind in order:
        ip = _field(alert, kind)
        if ip and not _is_group_address(ip) and _bare(ip) not in local_addresses:
            subjects.append((kind, ip))
    return subjects


def _is_group_address(ip):
    """
    Multicast and broadcast are not hosts. A verdict on an mDNS alert was tied to
    224.0.0.251 and would have silenced that rule for every device on the network.
    """
    import ipaddress
    try:
        addr = ipaddress.ip_address(str(ip).split('%')[0])
    except ValueError:
        return False
    return addr.is_multicast or addr.is_unspecified or str(addr) == '255.255.255.255'


def _added(entry):
    try:
        return float(entry.get('added') or 0)
    except (TypeError, ValueError):
        return 0.0


class ConfirmedFalsePositives:
    """
    Alerts a person marked as false positives, by rule and subject.

    Unlike learned entries these never expire: someone decided. Kept in their own
    file and re-read when it changes, so a verdict recorded from the command line
    reaches a running NetSentinel without a restart, and the running app's saves
    cannot overwrite it.
    """

    def __init__(self, path, local_addresses=None):
        self.path = path
        self._local = local_addresses or this_machines_addresses
        self._lock = threading.Lock()
        self._entries = {}
        self._mtime = None
        self._reload()
        for e in self.entries():
            if e['names_this_pc']:
                logger.warning("The false-positive verdict %s for %s %s names this PC, so it "
                               "no longer applies; remove it from %s.", e.get('rule_id'),
                               e.get('kind'), e.get('value'), os.path.basename(self.path))

    @staticmethod
    def key(rule_id, kind, value):
        return f"{rule_id}|{kind}|{value}"

    def add(self, alert, note='', review_id=''):
        """Confirm an alert as a false positive. None if it names nothing to match."""
        subjects = alert_subjects(alert, self._local())
        if not subjects:
            return None
        kind, value = subjects[0]
        rule_id = _field(alert, 'rule_id') or ''
        entry = {'rule_id': rule_id, 'kind': kind, 'value': value,
                 'note': str(note or '')[:500], 'review_id': review_id,
                 'added': time.time()}
        with self._lock:
            self._reload()
            self._entries[self.key(rule_id, kind, value)] = entry
            self._save()
        logger.info("Confirmed false positive: %s for %s %s", rule_id, kind, value)
        return entry

    def remove(self, key):
        with self._lock:
            self._reload()
            if self._entries.pop(key, None) is None:
                return False
            self._save()
            return True

    def entries(self):
        """Every verdict. One that names this PC's own address (saved before that
        was refused) is marked names_this_pc: it no longer matches, so remove it."""
        local = self._local()
        with self._lock:
            self._reload()
            # .get: an entry written by hand has no 'added', and that stopped
            # NetSentinel from starting.
            out = sorted(self._entries.values(), key=_added)
        return [dict(e, names_this_pc=e.get('kind') in ('src_ip', 'dst_ip')
                     and _bare(e.get('value', '')) in local) for e in out]

    def matches(self, alert):
        """The entry that suppresses this alert, or None."""
        with self._lock:
            self._reload()
            if not self._entries:
                return None
            rule_id = _field(alert, 'rule_id') or ''
            for kind, value in alert_subjects(alert, self._local()):
                entry = self._entries.get(self.key(rule_id, kind, value))
                if entry is not None:
                    return entry
        return None

    def _reload(self):
        try:
            mtime = os.stat(self.path).st_mtime
        except OSError:
            return
        if mtime == self._mtime:
            return
        # Logged, not refused: a verdict may come from the command line, which
        # need not run elevated (src/outside_edits.py).
        from src.outside_edits import changed_outside
        changed_outside(self.path, 'alerts confirmed as false positives')
        try:
            with open(self.path, encoding='utf-8') as f:
                data = json.load(f)
            if not isinstance(data, list):
                raise ValueError('the file does not hold a list of verdicts')
            self._entries = {self.key(e['rule_id'], e['kind'], e['value']): e
                             for e in data if isinstance(e, dict) and 'rule_id' in e}
            self._mtime = mtime
        except OSError as e:
            logger.error("Could not read confirmed false positives: %s", e)
        except (ValueError, KeyError, TypeError) as e:
            # Edited by hand into something unreadable. It was read again, and
            # an error logged, for every alert checked, and the next verdict
            # wrote the few entries in memory over it. The verdicts read
            # before stay in force; the file is set aside to be mended.
            from src.config import set_aside
            set_aside(self.path, e, 'verdicts (confirmed false positives)')
            self._mtime = None

    def _save(self):
        from src.config import atomic_write_json
        from src.outside_edits import record
        atomic_write_json(self.path, list(self._entries.values()), indent=1)
        record(self.path)
        try:
            self._mtime = os.stat(self.path).st_mtime
        except OSError:
            pass


# Packets further apart than this are not one stretch of monitoring: the time
# between them is not time spent learning.
LEARNING_GAP_SEC = 60
# A file from before learning was counted in monitored time, holding fewer
# learned domains than this, is one the old pruning emptied: learn again.
RELEARN_BELOW_DOMAINS = 20
# Monitored time during which the schedules that are found are taken as this
# network's normal ones and learned, not reported: every program that polls
# its maker's servers is a "beacon", and the first day would be all of them.
BEACON_LEARNING_SEC = 24 * 3600
MAX_LEARNED_BEACONS = 2000
# Clients that made runs of short connections to a login service while the
# baseline was learned (BRUTE-FORCE): a backup or a monitor, not a guesser.
MAX_LEARNED_LOGIN_RUNS = 2000


class BaselineWhitelist:
    """
    Learns and maintains a whitelist of normal network behavior.
    No hardcoded values — everything is learned from observed traffic.

    Learning lasts ml.baseline_learning_hours of monitoring. It used to be
    that long on the clock from the first launch, monitoring or not, and
    last_seen was written only while learning: thirty days after install the
    pruning at each start removed every entry, and nothing was ever learned
    again, so the DNS rules and DATA-EXFIL lost the baseline for good
    (review, 2026-12-16). Now what was learned is kept fresh by touch() for
    as long as it keeps being seen, and pruned only when it is not.
    """

    def __init__(self, config):
        self.config = config

        # Baseline learning duration (seconds)
        self.learning_hours = config.get('ml', 'baseline_learning_hours', default=2)
        self.learning_duration = self.learning_hours * 3600

        # Learning state
        self.learning_start = time.time()
        self.is_learning = True
        self.learned_for = 0.0          # seconds of monitoring learned from
        self.beacons_learned_for = 0.0  # seconds the beacon tracker has watched
        self._last_observed = 0.0
        self._counted_learning = True   # False for a file from before learned_for

        # Learned data
        self._domains = {}          # {domain: {first_seen, last_seen, count, source_ips}}
        self._ips = {}              # {ip: {first_seen, last_seen, count, ports, domains}}
        self._port_patterns = Counter()  # {port: count during baseline}
        self._periodic_ips = {}     # {(src, dst): avg_interval} - learned beacons
        self._login_runs = {}       # {(client, server, port): True} - see observe_login_run

        # Config-driven exclusions (user can add via config, but starts empty)
        user_dga_suffixes = config.get('whitelists', 'dga_whitelist_suffixes', default=[])
        user_dga_exact = config.get('whitelists', 'dga_whitelist_exact', default=[])
        self._user_dga_suffixes = set(user_dga_suffixes)
        self._user_dga_exact = set(user_dga_exact)

        self._lock = threading.Lock()

        # Persistence
        from src.config import DB_DIR
        self._db_path = os.path.join(DB_DIR, "baseline_whitelist.json")
        self._load()
        self.confirmed = ConfirmedFalsePositives(
            os.path.join(DB_DIR, "confirmed_false_positives.json"))

        if not self._counted_learning:
            if len(self._domains) >= RELEARN_BELOW_DOMAINS:
                self.learned_for = float(self.learning_duration)
            else:
                logger.info("The learned baseline holds %d domains, which an old pruning "
                            "fault left; learning normal traffic again for %s hours of "
                            "monitoring.", len(self._domains), self.learning_hours)
        self.is_learning = self.learned_for < self.learning_duration

        logger.info(
            "Baseline whitelist: %d domains, %d IPs learned. Learning: %s",
            len(self._domains), len(self._ips), self.is_learning
        )

    def observe_dns(self, src_ip, domain, timestamp=None):
        """Record a DNS query observed on the network."""
        if not domain:
            return
        ts = timestamp or time.time()
        domain = domain.lower().strip('.')

        # Extract base domain (last 2 labels for standard, 3 for co.uk etc.)
        base = self._base_domain(domain)

        with self._lock:
            if base not in self._domains:
                self._domains[base] = {
                    'first_seen': ts,
                    'last_seen': ts,
                    'count': 0,
                    'source_ips': set(),
                    'full_domains': set(),
                }
            entry = self._domains[base]
            entry['last_seen'] = ts
            entry['count'] += 1
            entry['source_ips'].add(src_ip)
            if len(entry['full_domains']) < 50:
                entry['full_domains'].add(domain)

    def observe_connection(self, src_ip, dst_ip, dst_port, timestamp=None):
        """Record a connection observed on the network."""
        if not dst_ip:
            return
        ts = timestamp or time.time()

        with self._lock:
            if dst_ip not in self._ips:
                self._ips[dst_ip] = {
                    'first_seen': ts,
                    'last_seen': ts,
                    'count': 0,
                    'ports': Counter(),
                    'source_ips': set(),
                }
            entry = self._ips[dst_ip]
            entry['last_seen'] = ts
            entry['count'] += 1
            entry['ports'][str(dst_port)] += 1
            entry['source_ips'].add(src_ip)

            if dst_port:
                self._port_patterns[dst_port] += 1

    def observe_beacon(self, src_ip, dst_ip, avg_interval):
        """Record a learned periodic pattern (not necessarily malicious). The
        destination is an address, or the registrable domain it was looked up
        under: a service's addresses change, its name does not."""
        with self._lock:
            self._periodic_ips[(src_ip, dst_ip)] = avg_interval
            while len(self._periodic_ips) > MAX_LEARNED_BEACONS:
                self._periodic_ips.pop(next(iter(self._periodic_ips)))

    def observe_login_run(self, client, server, port):
        """Record a client's run of short connections to a login service."""
        with self._lock:
            self._login_runs[(str(client), str(server), int(port))] = True
            while len(self._login_runs) > MAX_LEARNED_LOGIN_RUNS:
                self._login_runs.pop(next(iter(self._login_runs)))

    def is_learned_login_run(self, client, server, port):
        """Whether this client made such runs to this service during baseline."""
        with self._lock:
            return (str(client), str(server), int(port)) in self._login_runs

    @property
    def learning_beacons(self):
        """Still taking the schedules it finds as normal (see BEACON_LEARNING_SEC)."""
        return self.is_learning or self.beacons_learned_for < BEACON_LEARNING_SEC

    def watched_beacons_for(self, seconds):
        """The beacon tracker has watched for this much longer."""
        if 0 < seconds and self.beacons_learned_for < BEACON_LEARNING_SEC:
            self.beacons_learned_for += seconds

    def check_learning_complete(self, now=None):
        """Count the monitoring since the last packet, and end learning once
        there has been enough of it. Called per packet while learning."""
        if self.is_learning:
            now = now or time.time()
            gap = now - self._last_observed
            if 0 < gap <= LEARNING_GAP_SEC:
                self.learned_for += gap
            self._last_observed = now
            if self.learned_for >= self.learning_duration:
                self.is_learning = False
                self.save()
                logger.info(
                    "Baseline learning complete. Learned %d domains, %d IPs, %d port patterns",
                    len(self._domains), len(self._ips), len(self._port_patterns)
                )
        return not self.is_learning

    def touch(self, domain, ip, now=None):
        """
        Note that something already learned was seen again, so pruning keeps
        it. Adds nothing: after learning, a name or address an attacker uses
        must not make itself normal.
        """
        now = now or time.time()
        if ip:
            entry = self._ips.get(ip)
            if entry is not None:
                entry['last_seen'] = now
        if domain:
            entry = self._domains.get(self._base_domain(domain))
            if entry is not None:
                entry['last_seen'] = now

    def is_learned_domain(self, domain):
        """Check if this domain was seen during baseline (normal traffic)."""
        if not domain:
            return False
        domain = domain.lower().strip('.')
        base = self._base_domain(domain)

        # Check user-configured exact matches
        if domain in self._user_dga_exact or base in self._user_dga_exact:
            return True

        # Check user-configured suffix matches, on a label boundary: a bare
        # endswith let "ample.com" vouch for "example.com".
        for suffix in self._user_dga_suffixes:
            suffix = suffix.lower().strip('.')
            if suffix and (domain == suffix or domain.endswith('.' + suffix)):
                return True

        with self._lock:
            entry = self._domains.get(base)
            if entry and entry['count'] >= 3:
                return True

        return False

    def is_learned_ip(self, ip):
        """Check if this IP was contacted during baseline."""
        with self._lock:
            entry = self._ips.get(ip)
            return entry is not None and entry['count'] >= 3

    def is_learned_beacon(self, src_ip, dst_ip):
        """Check if this src→dst pair had a regular pattern during baseline."""
        with self._lock:
            return (src_ip, dst_ip) in self._periodic_ips

    def is_learned_port(self, port):
        """Check if this port was commonly used during baseline."""
        with self._lock:
            return self._port_patterns.get(port, 0) >= 5

    def get_domain_confidence(self, domain):
        """
        Return confidence (0-1) that this domain is normal for this network.
        Higher = more likely normal. 0 = never seen.
        """
        if not domain:
            return 0.0
        base = self._base_domain(domain)

        with self._lock:
            entry = self._domains.get(base)
            if not entry:
                return 0.0
            # More source IPs querying = more confidence it's legitimate
            src_count = len(entry['source_ips']) if isinstance(entry['source_ips'], set) else entry.get('source_ip_count', 1)
            query_count = entry['count']

            # Score based on how many devices query this and how often
            score = min(1.0, (src_count / 3.0) * 0.5 + (query_count / 50.0) * 0.5)
            return score

    def get_stats(self):
        """Return whitelist statistics for dashboard."""
        with self._lock:
            return {
                'is_learning': self.is_learning,
                'learning_hours': self.learning_hours,
                'learned_domains': len(self._domains),
                'learned_ips': len(self._ips),
                'learned_port_patterns': len(self._port_patterns),
                'learned_beacons': len(self._periodic_ips),
                'learning_elapsed_min': int(self.learned_for / 60),
                'learning_remaining_min': max(0, int(
                    (self.learning_duration - self.learned_for) / 60
                )) if self.is_learning else 0,
            }

    def confirm_false_positive(self, alert, note='', review_id=''):
        """Never alert on this rule for this alert's subject again. See ConfirmedFalsePositives."""
        return self.confirmed.add(alert, note=note, review_id=review_id)

    def suppresses(self, alert):
        """The confirmed false positive matching this alert, or None."""
        return self.confirmed.matches(alert)

    @staticmethod
    def _base_domain(domain):
        """
        The registrable domain: what one owner controls.

        It was the last two labels, with six two-part suffixes special-cased, so
        learning one site under .co.za, or one tenant of github.io or duckdns.org,
        whitelisted every other one.
        """
        domain = domain.lower().strip('.')
        return registrable_domain(domain) or domain

    def save(self):
        """Persist whitelist to disk."""
        with self._lock:
            data = {
                'learning_start': self.learning_start,
                'learned_for': self.learned_for,
                'beacons_learned_for': self.beacons_learned_for,
                'is_learning': self.is_learning,
                'domains': {
                    k: {
                        'first_seen': v['first_seen'],
                        'last_seen': v['last_seen'],
                        'count': v['count'],
                        'source_ip_count': len(v['source_ips']) if isinstance(v['source_ips'], set) else v.get('source_ip_count', 0),
                        'sample_domains': list(v['full_domains'])[:10] if isinstance(v.get('full_domains'), set) else v.get('sample_domains', []),
                    }
                    for k, v in self._domains.items()
                },
                'ips': {
                    k: {
                        'first_seen': v['first_seen'],
                        'last_seen': v['last_seen'],
                        'count': v['count'],
                        'ports': dict(v['ports']) if isinstance(v['ports'], Counter) else v.get('ports', {}),
                        'source_ip_count': len(v['source_ips']) if isinstance(v['source_ips'], set) else v.get('source_ip_count', 0),
                    }
                    for k, v in self._ips.items()
                },
                'port_patterns': dict(self._port_patterns),
                'periodic_ips': {
                    f"{k[0]}>{k[1]}": v for k, v in self._periodic_ips.items()
                },
                'login_runs': [list(k) for k in self._login_runs],
            }
        try:
            from src.config import atomic_write_json
            atomic_write_json(self._db_path, data, indent=1, default=str)
            logger.info("Saved baseline whitelist (%d domains, %d IPs)",
                       len(data['domains']), len(data['ips']))
        except Exception as e:
            logger.error("Failed to save baseline whitelist: %s", e)

    def _load(self):
        """Load previously learned whitelist."""
        if not os.path.exists(self._db_path):
            return
        try:
            with open(self._db_path, encoding='utf-8') as f:
                data = json.load(f)

            self.learning_start = data.get('learning_start', time.time())
            self._counted_learning = 'learned_for' in data
            try:
                self.learned_for = max(0.0, float(data.get('learned_for', 0)))
            except (TypeError, ValueError):
                self.learned_for = 0.0
            try:
                self.beacons_learned_for = max(0.0, float(data.get('beacons_learned_for', 0)))
            except (TypeError, ValueError):
                self.beacons_learned_for = 0.0

            # Restore domains
            for k, v in data.get('domains', {}).items():
                self._domains[k] = {
                    'first_seen': v['first_seen'],
                    'last_seen': v['last_seen'],
                    'count': v['count'],
                    'source_ips': set(),  # Can't fully restore, but that's OK
                    'full_domains': set(v.get('sample_domains', [])),
                }

            # Restore IPs
            for k, v in data.get('ips', {}).items():
                self._ips[k] = {
                    'first_seen': v['first_seen'],
                    'last_seen': v['last_seen'],
                    'count': v['count'],
                    'ports': Counter(v.get('ports', {})),
                    'source_ips': set(),
                }

            self._port_patterns = Counter(data.get('port_patterns', {}))

            for k, v in data.get('periodic_ips', {}).items():
                parts = k.split('>')
                if len(parts) == 2:
                    self._periodic_ips[(parts[0], parts[1])] = v

            for run in data.get('login_runs', [])[-MAX_LEARNED_LOGIN_RUNS:]:
                try:
                    client, server, port = run
                    self._login_runs[(str(client), str(server), int(port))] = True
                except (TypeError, ValueError):
                    continue

            logger.info("Loaded baseline whitelist: %d domains, %d IPs",
                       len(self._domains), len(self._ips))
        except Exception as e:
            from src.config import set_aside
            set_aside(self._db_path, e, 'the learned baseline')
            self._domains, self._ips = {}, {}

    def prune_stale(self, max_age_days=30):
        """
        Remove entries last seen max_age_days before the newest one. Measured
        from the newest, not from now: after a month switched off, everything
        is a month old and nothing has gone out of use.
        """
        with self._lock:
            seen = [v['last_seen'] for v in self._domains.values()] + \
                   [v['last_seen'] for v in self._ips.values()]
            if not seen:
                return
            cutoff = min(time.time(), max(seen)) - (max_age_days * 86400)
            stale_d = [k for k, v in self._domains.items() if v['last_seen'] < cutoff]
            for k in stale_d:
                del self._domains[k]
            stale_i = [k for k, v in self._ips.items() if v['last_seen'] < cutoff]
            for k in stale_i:
                del self._ips[k]
            if stale_d or stale_i:
                logger.info("Pruned %d stale domains, %d stale IPs from whitelist",
                           len(stale_d), len(stale_i))

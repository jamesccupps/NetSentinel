"""
NetSentinel Application Orchestrator
=====================================
Ties together all components: capture, analysis, ML, IDS, alerts, and GUI.
"""

import time
import logging
import threading
from collections import deque

from src.beaconing import is_expected_periodic
from src.ids_engine import Severity
from src.ipcache import is_global

logger = logging.getLogger("NetSentinel.App")

# How long a restart waits for the last run's capture threads to exit.
CAPTURE_EXIT_WAIT = 6
# What was learned (devices, incidents, the baselines) is written this often
# while monitoring, not only at a clean stop.
LEARNED_SAVE_EVERY_SEC = 300
# How often the check-in times the beacon tracker keeps are scored, and how
# long one device's schedule to one destination stays reported once.
BEACON_CHECK_EVERY_SEC = 60
BEACON_REPEAT_SEC = 7 * 86400
# What it takes to report one by itself: this many check-ins, kept up for this
# long. A page left open in a browser polls on a timer too, for as long as it
# is open; an implant keeps it up for hours.
BEACON_MIN_CHECK_INS = 20
BEACON_MIN_SPAN_SEC = 3600
# ...and a schedule no faster than this. Faster is a program's keep-alive or
# an agent polling an open connection (a tunnel agent asked its API every 3 s,
# replay of 2026-12-16), not a check-in. The anomaly model's use of the
# tracker keeps its own floor.
BEACON_MIN_INTERVAL_SEC = 10.0

# How often to look for a change of network (NetSentinelApp._check_network_change).
NETWORK_CHECK_SEC = 60

# The Health panel: folder sizes are walked at most this often (the review
# folder can hold thousands of files, and the dashboard asks every 2 seconds),
# and whether NetSentinel starts at sign-in, which costs a schtasks run.
HEALTH_DISK_EVERY_SEC = 120
HEALTH_AUTOSTART_EVERY_SEC = 60
# A folder walk stops after this many entries: a size, not an inventory.
HEALTH_WALK_MAX_ENTRIES = 50000
# Packet counts are sampled this often for the loss over the last few minutes.
HEALTH_LOSS_SAMPLE_SEC = 30

# Rules whose verification does file hashing, PowerShell and VirusTotal lookups.
# Those run with 10-second timeouts, so doing them inline on the packet worker
# stalls the whole capture pipeline exactly when something interesting happens.
_SLOW_VERIFY_RULES = frozenset({
    'IOC-SUSPICIOUS-PROC', 'IOC-PROC-NAME', 'IOC-LISTEN-PORT', 'IOC-ACTIVE-THREAT',
    # Its check reads the uploading program's signature (alert_verify._exfil_program).
    'DATA-EXFIL',
    # And this one the connecting program's (alert_verify._verify_bad_port).
    'BAD-PORT',
})

# What NetSentinel's own network audit looks like to its own IDS: a port scan
# from this computer, connects to many hosts, TLS handshakes that fetch
# certificates. Raised during an audit, they are the audit.
_AUDIT_LOOKALIKES = frozenset({
    'PORT-SCAN', 'BRUTE-FORCE', 'SYN-FLOOD', 'LATERAL-MOVEMENT',
    'TLS-CERT-SELF-SIGNED', 'TLS-CERT-INVALID',
})
# Alerts trail the traffic that caused them; this long after an audit still counts.
_AUDIT_GRACE_SEC = 60


def _note_severity_change(alert, before):
    """
    Keep the severity an alert had before verification changed it.

    The verifier lowers likely false positives to LOW. Those are what a reviewer
    most needs to see, with what the detection itself thought.
    """
    if alert.severity != before:
        alert.evidence['severity_before_verification'] = before

# Human-readable names and units for ML feature vector elements.
# Defined at module level to avoid rebuilding on every alert.
_FEATURE_INFO = {
    'bytes_per_sec':       ('Bandwidth',           '{:.0f} bytes/sec',  'How much data is flowing per second'),
    'packets_per_sec':     ('Packet Rate',         '{:.0f} pkts/sec',   'Number of packets per second'),
    'avg_packet_size':     ('Avg Packet Size',     '{:.0f} bytes',      'Average size of each packet'),
    'unique_dst_ports':    ('Unique Dest Ports',   '{:.0f} ports',      'Number of different ports being contacted'),
    'unique_dst_ips':      ('Unique Dest IPs',     '{:.0f} IPs',        'Number of different IPs being contacted'),
    'syn_ratio':           ('SYN Ratio',           '{:.1%}',            'Percentage of packets that are new connection requests'),
    'dns_query_rate':      ('DNS Query Rate',      '{:.1f} queries/sec','DNS lookups per second'),
    'failed_conn_ratio':   ('Failed Connections',  '{:.1%}',            'Percentage of connections that were rejected'),
    'entropy_dst_port':    ('Port Entropy',        '{:.2f} bits',       'Randomness of destination ports (high = scanning)'),
    'avg_inter_arrival':   ('Avg Time Between Pkts', '{:.4f} sec',      'Average gap between consecutive packets'),
    'std_inter_arrival':   ('Timing Variability',  '{:.4f} sec',        'How irregular the packet timing is'),
    'payload_ratio':       ('Payload Ratio',       '{:.1%}',            'Proportion of packets carrying actual data'),
    'direction_asymmetry': ('Traffic Asymmetry',   '{:.1%}',            'Imbalance between upload and download'),
    'small_packet_ratio':  ('Small Packets',       '{:.1%}',            'Proportion of very small packets (<100 bytes)'),
    'large_packet_ratio':  ('Large Packets',       '{:.1%}',            'Proportion of large packets (>1400 bytes)'),
    'rst_ratio':           ('Reset Ratio',         '{:.1%}',            'Percentage of TCP reset/rejected packets'),
    'unique_protocols':    ('Protocol Count',      '{:.0f}',            'Number of different protocols in use'),
    'encrypted_ratio':     ('Encrypted Traffic',   '{:.1%}',            'Proportion of encrypted (HTTPS/TLS) traffic'),
}


class NetSentinelApp:
    """Main application class that orchestrates all components."""

    def __init__(self, review_dir=None):
        from src.config import Config
        self.config = Config().load()

        from src.resources import ResourceMonitor, set_low_priority
        self.resources = ResourceMonitor()
        if self.config.get('performance', 'low_priority', default=False):
            set_low_priority()

        # Detect network environment (gateway, DNS, local IPs, etc.)
        from src.net_detect import NetworkEnvironment
        self.net_env = NetworkEnvironment().detect()

        # Load known devices from config into network environment
        known_devices = self.config.get('known_devices', 'devices', default=[])
        self.net_env.load_known_devices(known_devices)

        # Initialize components
        from src.alerts import AlertManager
        self.alert_manager = AlertManager(self.config)
        # Off until notify.enabled; then HIGH and CRITICAL alerts are also sent
        # to the webhook or mailbox the owner set (src/notify.py).
        from src.notify import Notifier
        self.notifier = self.alert_manager.notifier = Notifier(self.config)

        # Threat Intelligence Engine (downloads and caches threat feeds)
        from src.threat_intel import ThreatIntelEngine
        self.threat_intel = ThreatIntelEngine(self.config)

        # Known exploited vulnerabilities, matched against what LAN servers say
        # they run. Downloaded daily in the background (src/vulns.py).
        from src import vulns
        self.vulns = vulns.get_catalog(self.config)
        self.vulns.start_updating()
        self._vulns_alerted = {}       # (ip, port, cves) -> last alert

        # What the owner's UniFi console calls each device (opt-in, read only).
        from src.unifi import UnifiInventory
        self.unifi = UnifiInventory(self.config)
        self.unifi.start()

        # The gateway's own traffic log, sent here over syslog (opt-in).
        from src.syslog_receiver import SyslogReceiver
        self.syslog = SyslogReceiver(self.config, names=lambda ip: self.unifi.name_for(ip=ip))
        self.syslog.start()

        # Process Verifier: deep process investigation
        from src.process_verify import ProcessVerifier
        self.process_verifier = ProcessVerifier(self.config)

        # ─── Unified Alert Verifier ──────────────────────────────
        # This is the SINGLE GATEWAY for all alerts. Every alert from
        # every detection engine passes through here before reaching
        # the user. It verifies, scores, and may adjust severity.
        from src.alert_verify import AlertVerifier
        self.alert_verifier = AlertVerifier(
            self.config,
            net_env=self.net_env,
            threat_intel=self.threat_intel,
            process_verifier=self.process_verifier,
        )

        # The single gateway every alert passes through; see _verified_alert_gateway.
        self._alert_gateway = self._verified_alert_gateway
        self.suppressed_alerts = 0

        # Standing conditions, one entry per device and issue (src/exposures.py).
        import os
        from src.config import DB_DIR
        from src.exposures import ExposureRegistry, STATE_FILE as EXPOSURES_FILE
        self.exposures = ExposureRegistry()
        self.exposures.attach(os.path.join(DB_DIR, EXPOSURES_FILE))

        # Bounded so a burst cannot grow without limit; dropping deep verification is
        # survivable because the alert itself has already been delivered.
        import queue
        self._verify_queue = queue.Queue(maxsize=500)
        self._verify_thread = None

        # IDS Engine — uses the verified gateway
        from src.ids_engine import IDSEngine
        self.ids_engine = IDSEngine(
            self.config,
            alert_callback=self._alert_gateway,
            threat_intel=self.threat_intel,
            net_env=self.net_env,
        )
        # What each program uploads where, kept across runs so a routine upload is
        # judged by its own last 30 days and not from scratch each morning.
        from src.upload_history import STATE_FILE as UPLOADS_FILE
        self.ids_engine.uploads.attach(os.path.join(DB_DIR, UPLOADS_FILE))

        # The gateway's IDS/IPS detections, which arrive over syslog, as alerts
        # (src/gateway_threats.py). Set once the IDS engine exists: their check
        # asks it who owns the remote address.
        self._gateway_threats_seen = {}
        self.syslog.on_threat = self._gateway_threat

        # Feature history store (persistent feature vectors for ML training)
        from src.feature_store import FeatureStore
        self.feature_store = FeatureStore(self.config)

        from src.ml_engine import AnomalyDetector
        self.ml_engine = AnomalyDetector(self.config, feature_store=self.feature_store)

        from src.capture import CaptureEngine
        self.capture_engine = CaptureEngine(
            self.config,
            packet_callback=self._on_packet,
            raw_packet_callback=self._on_raw_packet,
        )

        # Network use by device (opt-in): data/activity.json, the last 24 hours
        # of each device's sites and protocols, for a program on this PC.
        self.activity = None
        if self.config.get('activity', 'enabled', default=False):
            from src import __version__
            from src.activity import ActivityTracker, STATE_FILE as ACTIVITY_FILE
            self.activity = ActivityTracker(
                self.config, sensor=self.ids_engine.sensor,
                own_addresses=self._own_addresses,
                is_tor_relay=self.threat_intel.is_tor_relay,
                path=os.path.join(DB_DIR, ACTIVITY_FILE), version=__version__)
            self.capture_engine.observer = self.activity.observe
            logger.info("Network use by device is on: written to %s every 5 minutes.",
                        self.activity.path)

        # Each device's first use of a remote-control tool, a tunnel or a drop
        # service (src/remote_services.py), remembered in data/remote_services.json
        # so a tool in use alerts once, not after every restart.
        from src import __version__ as _version
        from src.remote_services import RemoteServiceWatch, STATE_FILE as REMOTE_FILE
        self.remote_services = RemoteServiceWatch(
            sensor=self.ids_engine.sensor, own_addresses=self._own_addresses,
            learning=lambda: self.baseline_whitelist.is_learning,
            path=os.path.join(DB_DIR, REMOTE_FILE), version=_version)

        # The dashboard's charts: a day of traffic rates, sampled every 5 s.
        from src.metrics_history import MetricsHistory
        from src.config import DB_DIR
        self.metrics_history = MetricsHistory(
            self._history_counters, path=os.path.join(DB_DIR, 'traffic_history.json'))
        self.metrics_history.start()

        # IOC Scanner — also uses the verified gateway
        from src.ioc_scanner import IOCScanner
        self.ioc_scanner = IOCScanner(
            self.config,
            threat_intel=self.threat_intel,
            alert_callback=self._alert_gateway,
            # Without it, DNS-over-HTTPS to the resolver this PC is configured to
            # use is reported as bypassing it.
            net_env=self.net_env,
        )
        # Network sensor mode: what the IDS knows about the network's resolvers.
        self.ioc_scanner.sensor = self.ids_engine.sensor

        # Forensics database: encrypted credential storage
        from src.forensics_db import ForensicsDB
        self.forensics_db = ForensicsDB(self.config)

        # Live forensics engine: credential scanning, insecure protocol detection
        from src.config import bacnet_mode
        from src.forensics import NetworkForensics
        self.forensics = NetworkForensics(forensics_db=self.forensics_db, net_env=self.net_env,
                                          bacnet_mode=bacnet_mode(self.config))

        # PCAP File Analyzer
        from src.pcap_analyzer import PcapAnalyzer
        self.pcap_analyzer = PcapAnalyzer(
            self.config,
            ids_engine=self.ids_engine,
            threat_intel=self.threat_intel,
            ioc_scanner=self.ioc_scanner,
            alert_verifier=self.alert_verifier,
            net_env=self.net_env,
            forensics_db=self.forensics_db,
        )

        # ─── New learning & correlation systems ──────────────────

        # Passive device learner: discovers and profiles devices from traffic
        from src.device_learner import DeviceLearner
        self.device_learner = DeviceLearner(self.config, net_env=self.net_env)
        # A BACnet device announcing itself is a building controller in the
        # device list (it used to be a "credential" in the vault).
        self.forensics.on_bacnet_device = self.device_learner.note_bacnet_device
        self._connect_device_names()

        # Baseline whitelist: learns normal domains/IPs/ports automatically
        from src.baseline_whitelist import BaselineWhitelist
        self.baseline_whitelist = BaselineWhitelist(self.config)

        # Alert correlator: groups related alerts into incidents
        from src.alert_correlator import AlertCorrelator
        self.alert_correlator = AlertCorrelator(self.config)

        # PCAP writer: ring buffer + on-demand export + continuous recording
        from src.pcap_writer import PcapWriter
        self.pcap_writer = PcapWriter(self.config)

        # Pass baseline whitelist to IDS engine for learned-domain suppression
        self.ids_engine.baseline_whitelist = self.baseline_whitelist
        # Pass baseline whitelist to ML engine for learned-beacon suppression
        self.ml_engine.baseline_whitelist = self.baseline_whitelist
        # Check-in times per destination, for the anomaly model's beacon term
        # and the BEACON rule (src/beacon_tracker.py).
        from src.beacon_tracker import BeaconTracker
        self.beacons = BeaconTracker()
        self.ml_engine.beacon_tracker = self.beacons
        self._beacons_checked = 0.0
        self._beacon_alerted = {}

        self.review = None
        self.review_problem = ''

        self.forensics_enabled = self.config.get('forensics', 'enabled', default=True)

        # Track which insecure services we've already alerted on (avoid spam)
        self._forensics_alerted_services = set()
        self._forensics_alerted_sensitive = set()
        # (port, host name) -> when an insecure-service alert last named it
        self._insecure_names_alerted = {}
        # (protocol, type, source, destination, port, masked value) -> last alert
        self._credentials_alerted = {}

        # High-water marks into the forensics result lists. _check_forensics_alerts runs
        # once per packet; rescanning every finding each time was O(findings) per packet
        # and grew for the whole session.
        self._forensics_cred_cursor = 0
        self._forensics_sensitive_cursor = 0

        # PCAP-on-alert: automatically save the traffic behind serious alerts
        self._pcap_on_alert = self.config.get('capture', 'pcap_on_alert', default=True)
        self._pcap_on_alert_severity = self.config.get(
            'capture', 'pcap_on_alert_severity', default='CRITICAL')
        self._pcap_on_alert_seconds = self.config.get(
            'capture', 'pcap_on_alert_seconds', default=60)
        self._pcap_alert_cooldown = 60
        self._pcap_alert_cooldowns = {}
        # In review mode, alerts inside the cooldown share the capture that was saved.
        self._pcap_alert_last = {}

        # Alerts raised outside the IDS engine (IOC, ML) skip its cooldown, so a rule
        # that matches every packet of a connection alerted on every packet.
        self._alert_cooldown = self.config.get('alerts', 'cooldown_sec', default=30)
        self._alert_cooldowns = {}

        # Packet window for ML analysis
        self._packet_window = deque(maxlen=5000)
        self._analysis_interval = self.config.get('analysis', 'stats_interval_sec', default=5)
        self._running = False
        # The desktop window and the browser dashboard can both start and stop
        # monitoring, from different threads; one change at a time.
        self._lifecycle_lock = threading.Lock()
        # Each run's threads wait on their own event. A shared flag let a quick
        # stop-then-start leave the last run's loops going beside the new ones.
        self._stop_event = threading.Event()
        self._stop_event.set()
        self.last_start_error = ''

        # ML analysis results
        self.last_ml_result = {}

        # Review mode: --review DIR for this run, or the Settings toggle. Last, so
        # everything it reaches for exists.
        if not review_dir and self.config.get('review', 'enabled', default=False):
            review_dir = self.config.get('review', 'directory', default='') or True
        if review_dir:
            try:
                self.enable_review(None if review_dir is True else review_dir)
            except OSError as e:
                # A review folder on a drive that is not there (USB, a share)
                # stopped the whole program from starting, for an optional part.
                self.review = None
                self.review_problem = f"Review mode is off: its folder cannot be used ({e})."
                logger.error(self.review_problem)

        logger.info("NetSentinel App initialized.")

    def _capture_alert_evidence(self, alert):
        """
        Save the traffic around a serious alert so it can be examined later.

        The ring buffer already holds recent packets, so the evidence is usually
        still in memory when the alert fires — this writes it out before it ages
        away. Without it, a CRITICAL alert names an IP and a rule and leaves the
        user with nothing to actually look at.
        """
        review = self.review
        if review is None:
            if not self._pcap_on_alert:
                return
            if not Severity.gte(alert.severity, self._pcap_on_alert_severity):
                return
        # In review mode, every alert, whatever its severity: the ones verification
        # lowered to LOW are the ones a reviewer most needs to see.

        now = time.time()
        # One capture per rule+source per cooldown, so an alert storm cannot fill
        # the disk with near-identical files. The later alerts point at the same
        # one, which is safe because alert captures are never deleted.
        key = f"{alert.rule_id}:{alert.src_ip}"
        if now - self._pcap_alert_cooldowns.get(key, 0) < self._pcap_alert_cooldown:
            shared = self._pcap_alert_last.get(key)
            if shared:
                alert.evidence['packet_capture'] = shared
            return
        self._pcap_alert_cooldowns[key] = now
        if len(self._pcap_alert_cooldowns) > 500:
            cutoff = now - self._pcap_alert_cooldown
            self._pcap_alert_cooldowns = {
                k: t for k, t in self._pcap_alert_cooldowns.items() if t >= cutoff}
            self._pcap_alert_last = {
                k: p for k, p in self._pcap_alert_last.items() if k in self._pcap_alert_cooldowns}

        try:
            if review is not None:
                path = review.snippet(alert)
            else:
                path = self.pcap_writer.export_for_alert(
                    alert, seconds=self._pcap_on_alert_seconds)
            if path:
                self._pcap_alert_last[key] = path
                alert.evidence['packet_capture'] = path
                alert.evidence['packet_capture_note'] = (
                    'Traffic around this alert was saved. Open it in Wireshark to '
                    'see exactly what triggered the detection.')
        except Exception as e:
            logger.debug("Alert capture error: %s", e)

    def _verified_alert_gateway(self, alert):
        """Universal alert gateway — enriches and verifies ALL alerts before emitting."""
        # Someone already judged this rule for this host or domain a false positive.
        whitelist = getattr(self, 'baseline_whitelist', None)
        if whitelist is not None and whitelist.suppresses(alert):
            self.suppressed_alerts += 1
            return

        if alert.rule_id in _AUDIT_LOOKALIKES and self._during_own_audit(alert):
            alert.severity = Severity.LOW
            alert.evidence['during_own_audit'] = (
                "Raised while NetSentinel's network audit was running from this "
                "computer; the audit's own probes look like this.")

        # Enrich with domain resolution from IDS engine's DNS tracker
        # Never for this PC's own address: a server's name filed under it (see
        # IDSEngine's TLS server names) made this PC "outlook.office365.com".
        own = self._own_addresses()
        try:
            if self.ids_engine and alert.dst_ip and alert.dst_ip not in own:
                domains = self.ids_engine._get_domains_for_ip(alert.dst_ip)
                if domains and 'destination_domains' not in alert.evidence:
                    alert.evidence['destination_domains'] = list(domains)[:5]
            if self.ids_engine and alert.src_ip and alert.src_ip not in own:
                domains = self.ids_engine._get_domains_for_ip(alert.src_ip)
                if domains and 'source_domains' not in alert.evidence:
                    alert.evidence['source_domains'] = list(domains)[:5]
        except Exception:
            pass

        # Enrich with forensics domain map
        try:
            forensics = getattr(self, 'forensics', None)
            if forensics and alert.dst_ip and alert.dst_ip not in own:
                f_domains = forensics._ip_to_domains.get(alert.dst_ip, set())
                if f_domains:
                    existing = set(alert.evidence.get('destination_domains', []))
                    alert.evidence['destination_domains'] = list(existing | f_domains)[:5]
        except Exception:
            pass

        if alert.rule_id in _SLOW_VERIFY_RULES:
            # Publish now, deepen later: the user sees the alert immediately and the
            # verification verdict is merged into its evidence when it completes.
            alert.evidence.setdefault('alert_verification', {
                'verdict': 'PENDING',
                'confidence': '—',
                'reasoning': ['Deep process verification queued'],
            })
            self._emit_alert(alert)
            try:
                self._verify_queue.put_nowait(alert)
            except Exception:
                logger.debug("Verification queue full; skipping deep verify for %s",
                             alert.rule_id)
            return

        before = alert.severity
        try:
            self.alert_verifier.verify_alert(alert, ids_engine=self.ids_engine)
        except Exception as e:
            logger.debug("Alert verification error: %s", e)
        _note_severity_change(alert, before)

        # A standing condition (plaintext login, unencrypted service, known
        # exploited software) is one entry under Exposures: alerted once, then
        # only if it gets worse or comes back after being fixed. See src/exposures.py.
        exposures = getattr(self, 'exposures', None)
        if exposures is not None:
            try:
                seen = exposures.observe(alert)
            except Exception as e:
                logger.debug("Exposure tracking error: %s", e)
                seen = None
            if seen is not None and not seen['report']:
                return
        self._emit_alert(alert)

    def _gateway_threat(self, record, now=None):
        """
        One IDS/IPS detection from the UniFi gateway, as a UNIFI-IPS alert. The
        same signature between the same two addresses is one alert per ten
        minutes: a blocked scan arrives as one event per packet.
        """
        from src.gateway_threats import sides, started_here, threat_alert
        own = self._own_addresses()
        local, local_port, remote, _ = sides(record, own)
        key = (record.get('rule', ''), record.get('signature_id') or record.get('signature', ''),
               remote, local)
        now = now or time.time()
        seen = self._gateway_threats_seen
        if now - seen.get(key, 0) < 600:
            return None
        seen[key] = now
        if len(seen) > 2000:
            for k in sorted(seen, key=seen.get)[:1000]:
                del seen[k]
        program = ''
        if started_here(record, own) and local_port:
            program = self._program_for_connection(local_port, remote)
        alert = threat_alert(record, own=own, program=program)
        also = self._own_alerts_about(remote, alert.timestamp)
        if also:
            alert.evidence['netsentinel_also_saw'] = also
        self._alert_gateway(alert)
        return alert

    def _own_addresses(self):
        """This PC's addresses, as the network environment last found them."""
        return frozenset(getattr(getattr(self, 'net_env', None), 'local_ips', None) or ())

    def _program_for_connection(self, local_port, remote):
        """'name (process N)' for what had this PC's end of a connection, or ''."""
        try:
            from src.capture import process_for_connection
            found = process_for_connection(local_port, remote)
        except Exception as e:
            logger.debug("Program lookup failed: %s", e)
            return ''
        return f"{found[0]} (process {found[1]})" if found else ''

    def _own_alerts_about(self, ip, when, within=600):
        """NetSentinel's own alerts naming this address within ten minutes, for a gateway event."""
        manager = getattr(self, 'alert_manager', None)
        if manager is None or not ip:
            return []
        out = []
        for a in manager.get_alerts(limit=300):
            if a.rule_id == 'UNIFI-IPS' or abs(a.timestamp - when) > within:
                continue
            if ip in (a.src_ip, a.dst_ip, (a.evidence or {}).get('matched_ip')):
                out.append(f"{a.rule_id} at {time.strftime('%H:%M:%S', time.localtime(a.timestamp))}"
                           f" ({a.severity})")
        return out[:5]

    def _during_own_audit(self, alert):
        """Whether an audit from this computer is running, or just finished, and
        the alert involves this computer."""
        from src import audit
        now = time.time()
        if audit.is_running():
            self._audit_seen_at = now
        if now - getattr(self, '_audit_seen_at', 0) > _AUDIT_GRACE_SEC:
            return False
        local = set(getattr(self.net_env, 'local_ips', None) or ())
        return alert.src_ip in local or alert.dst_ip in local

    def _cooldown_ok(self, alert):
        """
        The IDS engine's cooldown, for alerts that are raised outside it.

        Keyed the same way (rule, source, destination), so one connection that keeps
        matching alerts once per cooldown rather than once per packet.
        """
        now = time.time()
        key = f"{alert.rule_id}:{alert.src_ip}:{alert.dst_ip}"
        if now - self._alert_cooldowns.get(key, 0) < self._alert_cooldown:
            return False
        self._alert_cooldowns[key] = now
        if len(self._alert_cooldowns) > 2000:
            cutoff = now - self._alert_cooldown
            self._alert_cooldowns = {
                k: t for k, t in self._alert_cooldowns.items() if t >= cutoff}
        return True

    def _connect_device_names(self):
        """
        The names devices give themselves on the LAN (DHCP, mDNS, LLMNR,
        NetBIOS), which the LAN monitor reads, into their profiles. Nothing
        took them before: DeviceLearner.observe_dhcp had no caller, and every
        device's host name was blank.
        """
        lan = getattr(self.ids_engine, 'lan', None)
        if lan is not None:
            lan.on_device_name = self.device_learner.observe_name

    def _name_devices(self, alert):
        """
        The UniFi console's names for the alert's hosts, when it knows them;
        and for a new device, the name it gave itself if it has by now.
        """
        if alert.rule_id == 'NEW-DEVICE':
            self._name_new_device(alert)
        unifi = getattr(self, 'unifi', None)
        if unifi is None or not unifi.count:
            return
        for side in ('src', 'dst'):
            name = unifi.name_for(ip=getattr(alert, f'{side}_ip', ''))
            if name:
                alert.evidence[f'{side}_name'] = name

    def _name_new_device(self, alert):
        """A NEW-DEVICE alert's device's own name, when one has been heard.
        It is usually first seen in the same DHCP exchange that names it."""
        learner = getattr(self, 'device_learner', None)
        if learner is None:
            return
        ev = alert.evidence
        # By its MAC first: that is the device the alert is about.
        dev = learner.get_device(mac=ev['mac']) if ev.get('mac') else None
        if dev is None:
            dev = learner.get_device(ip=ev.get('ip_address') or alert.src_ip)
        if dev is not None and dev.hostname:
            ev['device_name'] = dev.hostname
            ev['device_name_source'] = dev.hostname_source

    def _emit_alert(self, alert):
        """Deliver a finished alert to storage, the GUI and the correlator."""
        self._name_devices(alert)
        self._capture_alert_evidence(alert)
        alert.stored = self.alert_manager.add_alert(alert)
        review = self.review
        verdict = alert.evidence.get('alert_verification', {}).get('verdict')
        if review is not None and alert.stored and verdict != 'PENDING':
            review.record(alert)       # deferred ones are recorded once verified
        try:
            self.alert_correlator.process_alert(alert)
        except Exception as e:
            logger.debug("Alert correlation error: %s", e)

    # ─── Review mode ─────────────────────────────────────────────────────

    def enable_review(self, directory=None):
        """Turn review mode on, recording to directory (default ~/.netsentinel/review)."""
        from src.review import ReviewRecorder
        if self.review is None:
            self.review = ReviewRecorder(directory, self.pcap_writer, config=self.config)
            logger.info("Review mode on, recording to %s", self.review.directory)
            # getattr: called from __init__ too, and --review used to crash there
            # because _running did not exist yet.
            if getattr(self, '_running', False):
                self.review.start()
        return self.review

    def build_review_bundle(self, **options):
        """Build a bundle from this run's review folder. See src.review.build_bundle."""
        from src import __version__
        from src.review import build_bundle, default_directory
        options.setdefault('pseudonymise',
                           self.config.get('review', 'pseudonymise_lan', default=False))
        directory = self.review.directory if self.review is not None else default_directory()
        return build_bundle(directory, version=__version__, **options)

    def record_verdict(self, alert_id, verdict, note=''):
        """
        A person's verdict on a stored alert. A false positive stops that rule for
        that alert's host or domain. Returns the confirmed entry (None for 'real').
        Raises KeyError for an unknown alert, ValueError for a verdict that is not
        one, and LookupError for a false positive with nothing to tie it to.
        """
        from src.review import normalise_verdict, record_verdict, review_id
        alert = self.alert_manager.get_alert(alert_id)
        if alert is None:
            raise KeyError(alert_id)
        normalised = normalise_verdict(verdict)
        if normalised is None:
            raise ValueError(verdict)
        record = alert.to_dict()
        record['review_id'] = review_id(alert)
        directory = self.review.directory if self.review is not None else None
        entry = record_verdict(directory, record, normalised,
                               self.baseline_whitelist.confirmed, note=note)
        if normalised == 'false_positive' and entry is None:
            raise LookupError('This alert names no host or domain to tie a verdict to.')
        alert.evidence['your_verdict'] = normalised
        # Judged is dealt with: a verdict acknowledges the alert too, so judging
        # one is one click and the per-rule record (AlertManager.rule_record)
        # fills up from what people already do.
        self.alert_manager.acknowledge_alert(alert_id)
        if normalised == 'real' and alert.rule_id == 'DATA-EXFIL':
            # Real exfiltration must not become the pair's normal: hold its history,
            # so it is reported from the floor again and learns nothing from this.
            engine = self.ids_engine
            dst = alert.evidence.get('destination_ip') or alert.dst_ip
            engine.uploads.hold(alert.evidence.get('process'), dst,
                                engine._upload_owner_keys(dst))
        return entry

    def _verification_loop(self, stop):
        """Run slow verification off the packet path and update alerts in place."""
        import queue
        while not stop.is_set():
            try:
                alert = self._verify_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            before = alert.severity
            try:
                self.alert_verifier.verify_alert(alert, ids_engine=self.ids_engine)
            except Exception as e:
                logger.debug("Deferred verification error: %s", e)
                alert.evidence['alert_verification'] = {
                    'verdict': 'INCONCLUSIVE',
                    'confidence': '0%',
                    'reasoning': [f'Verification error: {e}'],
                }
            _note_severity_change(alert, before)
            review = self.review
            if review is not None and getattr(alert, 'stored', True):
                review.record(alert)

    def _on_raw_packet(self, raw_bytes):
        """Called for each raw packet (from capture thread). Feeds PCAP writer."""
        try:
            if hasattr(self, 'pcap_writer'):
                self.pcap_writer.buffer_packet(raw_bytes)
        except Exception:
            pass

    def _on_packet(self, pkt_info):
        """Called for each captured packet (from worker thread)."""
        try:
            # Feed to IDS (alerts go through _alert_gateway automatically)
            self.ids_engine.inspect_packet(pkt_info)
        except Exception as e:
            logger.debug("IDS inspection error: %s", e)

        # IOC checks (absolute rules, baseline-independent)
        try:
            ioc_findings = self.ioc_scanner.check_packet_ioc(pkt_info)
            if ioc_findings:
                from src.ids_engine import Alert
                for f in ioc_findings:
                    alert = Alert(
                        rule_id=f['rule_id'],
                        severity=f['severity'],
                        title=f['title'],
                        description=f['description'],
                        src_ip=pkt_info.src_ip,
                        dst_ip=pkt_info.dst_ip,
                        src_port=pkt_info.src_port,
                        dst_port=pkt_info.dst_port,
                        protocol=pkt_info.protocol,
                        evidence=f.get('evidence', {}),
                        category="IOC",
                    )
                    if self._cooldown_ok(alert):
                        self._alert_gateway(alert)
        except Exception as e:
            logger.debug("IOC check error: %s", e)

        # Live forensics: credential and insecure protocol scanning
        if self.forensics_enabled:
            try:
                raw_payload = pkt_info._raw_payload
                if raw_payload:
                    self.forensics.analyze_packet_with_payload(pkt_info, raw_payload)
                else:
                    self.forensics.analyze_packet(pkt_info)

                # Generate alerts for new credential findings
                self._check_forensics_alerts()
            except Exception as e:
                logger.debug("Forensics error: %s", e)

        # ─── Learning systems (lightweight, always run) ────────────
        # Device learner: profile all devices from traffic patterns
        try:
            self.device_learner.observe_packet(pkt_info)
        except Exception as e:
            logger.debug("Device learner error: %s", e)

        # Baseline whitelist: learn normal domains/IPs during the baseline period ONLY.
        # Without this gate the whitelist keeps learning forever, so any domain or IP an
        # attacker touches three times marks itself "normal" and permanently suppresses
        # DNS-TUNNEL, DNS-BAD-TLD, beaconing and full-severity DATA-EXFIL for it.
        try:
            if self.baseline_whitelist.is_learning:
                # pkt_info.domain is the SNI when there is one, else the DNS query,
                # so encrypted destinations are learned as normal too.
                if pkt_info.domain:
                    self.baseline_whitelist.observe_dns(pkt_info.src_ip, pkt_info.domain)
                if pkt_info.dst_ip and pkt_info.dst_port:
                    self.baseline_whitelist.observe_connection(
                        pkt_info.src_ip, pkt_info.dst_ip, pkt_info.dst_port)
                self.baseline_whitelist.check_learning_complete(pkt_info.timestamp)
            else:
                # What was learned stays fresh while it keeps being seen; nothing
                # new is added (see BaselineWhitelist).
                self.baseline_whitelist.touch(pkt_info.domain, pkt_info.dst_ip,
                                              pkt_info.timestamp)
        except Exception as e:
            logger.debug("Baseline whitelist error: %s", e)

        try:
            self._note_check_in(pkt_info)
        except Exception as e:
            logger.debug("Beacon tracker error: %s", e)

        remote_services = self._remote_watch()
        if remote_services is not None:
            try:
                for alert in remote_services.observe(pkt_info):
                    self._alert_gateway(alert)
            except Exception as e:
                logger.debug("Remote services alert error: %s", e)

        # Buffer for ML (always, even if IDS errored)
        self._packet_window.append(pkt_info)

    def _remote_watch(self):
        """The REMOTE-SERVICE watch, or None while remote_services.enabled is
        off. Read on each use, so Settings' checkbox applies at once: off,
        nothing is recorded, nothing alerts and the file is not written."""
        watch = getattr(self, 'remote_services', None)
        config = getattr(self, 'config', None)
        if watch is None or (config is not None and
                             not config.get('remote_services', 'enabled', default=True)):
            return None
        return watch

    def _note_check_in(self, pkt_info):
        """
        Check-in times, for beacon scoring: what a device here sends to a
        public address, on the port it connected to. Only a packet that opens
        a connection or carries data: an idle connection's keep-alive probes,
        empty or one byte, come on a timer and are not check-ins.
        """
        dst = pkt_info.dst_ip
        if not (dst and pkt_info.dst_port and is_global(dst)
                and getattr(pkt_info, 'server_port', 0) in (0, pkt_info.dst_port)):
            return
        flags = pkt_info.flags or ''
        if not (pkt_info.payload_size > 1 or ('S' in flags and 'A' not in flags)):
            return
        # A VPN peer's keep-alive leaves from the client's fixed port (41641,
        # 51820) for whatever high port the peer has: a keep-alive by its
        # source. UDP only: a TCP client's ephemeral port can be anything.
        if pkt_info.protocol == 'UDP' and is_expected_periodic(src_port=pkt_info.src_port):
            return
        src = pkt_info.src_ip
        if not is_global(src) or src in getattr(self.net_env, 'local_ips', ()):
            self.beacons.note(src, dst, pkt_info.dst_port, pkt_info.timestamp,
                              pkt_info.payload_size or 0)

    def _insecure_service_named_today(self, svc, now=None):
        """
        Whether an insecure-service alert in the last day already named every
        host this server answers for. A service behind a CDN gets a new address
        every few hours, and each one was a new alert: Steam's client config and
        ESET's LiveGrid were five each in a day. Records the names either way.
        """
        names = set()
        try:
            if self.ids_engine:
                names |= set(self.ids_engine._get_domains_for_ip(svc['ip']) or ())
            forensics = getattr(self, 'forensics', None)
            if forensics:
                names |= set(forensics._ip_to_domains.get(svc['ip'], ()))
        except Exception:
            return False
        if not names:
            return False
        now = now or time.time()
        seen = self._insecure_names_alerted
        keys = {(svc['port'], name) for name in names}
        covered = all(k in seen and now - seen[k] < 86400 for k in keys)
        if not covered:
            for k in keys:
                seen[k] = now
        if len(seen) > 4096:
            for k in sorted(seen, key=seen.get)[:2048]:
                del seen[k]
        return covered

    def _credential_alerted_today(self, cred, now=None):
        """
        Whether this credential, from this host to this server, was alerted on in
        the last day. A program that sends one token on every request was one
        CRITICAL per 30-second cooldown: once is the news. A different token, or
        the same one somewhere else, is a new alert. Records it either way.
        """
        now = now or time.time()
        # 'answered' too: a device answering SNMP's default community is recorded
        # asker to device, the same ends, port and value as the asker's own alert
        # when that device was the first it asked, and was dropped as its repeat.
        key = tuple(str(cred.get(k, '')) for k in (
            'protocol', 'credential_type', 'source_ip', 'destination_ip', 'port', 'value')
        ) + (str((cred.get('extra') or {}).get('answered', '')),)
        seen = self._credentials_alerted
        if now - seen.get(key, 0) < 86400:
            return True
        seen[key] = now
        if len(seen) > 4096:
            for k in sorted(seen, key=seen.get)[:2048]:
                del seen[k]
        return False

    def _check_software_seen(self, now=None):
        """
        A VULN-KEV alert for each LAN server whose announced software and version
        fall in a range NVD lists for a vulnerability CISA says is exploited.
        Once a day per server and set of CVEs.
        """
        forensics = getattr(self, 'forensics', None)
        catalog = getattr(self, 'vulns', None)
        if not getattr(forensics, 'software_seen', None):
            return
        from src import vulns
        from src.ids_engine import Alert
        while forensics.software_seen:
            seen = forensics.software_seen.popleft()
            if catalog is None or not catalog.ready:
                continue
            matches = catalog.match(seen['text'])
            if not matches:
                continue
            now = now or time.time()
            key = (seen['ip'], seen['port'], tuple(sorted(m['cve'] for m in matches)))
            if now - self._vulns_alerted.get(key, 0) < 86400:
                continue
            self._vulns_alerted[key] = now
            if len(self._vulns_alerted) > 2048:
                cutoff = now - 86400
                self._vulns_alerted = {k: t for k, t in self._vulns_alerted.items()
                                       if t >= cutoff}
            first = matches[0]
            label = f"{first['product']} {first['version']}"
            self._alert_gateway(Alert(
                rule_id='VULN-KEV',
                severity='HIGH' if any(m['ransomware'] for m in matches) else 'MEDIUM',
                title=f"Known exploited vulnerability: {label}",
                description=(f"{seen['ip']}:{seen['port']} says it runs {label}, a version "
                             f"NVD lists for {vulns.describe(matches, 3)}. CISA lists "
                             f"{'it' if len(matches) == 1 else 'these'} as exploited."),
                dst_ip=seen['ip'], dst_port=seen['port'],
                category='Vulnerability',
                evidence={
                    'software': label,
                    'announced': seen['text'][:200],
                    'server': f"{seen['ip']}:{seen['port']}",
                    'cves': [{k: m[k] for k in ('cve', 'name', 'date_added', 'ransomware',
                                                'every_version')} for m in matches[:10]],
                    'cve_count': len(matches),
                    'recommendation': (
                        f"Update {first['product']} on {seen['ip']}, or the firmware of the "
                        f"device it runs on. {first['required_action']} "
                        f"{vulns.caveat(matches)}").strip(),
                    'source': vulns.NVD_NOTICE,
                },
            ))

    def _check_forensics_alerts(self):
        """Generate alerts for new forensics findings (credentials, insecure services)."""
        from src.ids_engine import Alert
        from src.forensics import credential_alert, sensitive_alert

        self._check_software_seen()

        # Check for new credentials — only entries appended since the last call.
        creds = self.forensics.credentials_found
        if self._forensics_cred_cursor < len(creds):
            new_creds = creds[self._forensics_cred_cursor:]
            self._forensics_cred_cursor = len(creds)
        else:
            new_creds = ()
        for cred in new_creds:
            if not self._credential_alerted_today(cred):
                self._alert_gateway(credential_alert(cred))

        # Check the insecure services that changed since the last look. Every one
        # not yet alerted on was walked on every packet, and one under 5 packets
        # never left that list, so the cost per packet rose with uptime (outside
        # review, 2026-11-14, N10). One under 5 is looked at again when it grows.
        services = self.forensics.insecure_services
        take = getattr(self.forensics, 'take_services_touched', None)
        keys = take() if take is not None else list(services)
        pending_services = [(k, services[k]) for k in keys
                            if k in services and k not in self._forensics_alerted_services]
        for key, svc in pending_services:
            # A signed update or certificate check over plain HTTP is not exposed.
            # Not marked as alerted, so any other request to the same server is.
            if svc.get('signed_only'):
                continue
            # Only alert after seeing some traffic (not a single SYN)
            if svc['packet_count'] >= 5:
                self._forensics_alerted_services.add(key)
                if self._insecure_service_named_today(svc):
                    continue
                from src.forensics import SECURE_EQUIVALENTS, PROTOCOL_EXPLOITATION, DEFAULT_EXPLOITATION
                # HTTP on an unlisted port takes port 80's advice.
                advice_port = svc.get('advice_port', svc['port'])
                exploit_info = PROTOCOL_EXPLOITATION.get(advice_port, DEFAULT_EXPLOITATION)
                alert = Alert(
                    rule_id='FORENSICS-INSECURE-SVC',
                    severity=svc['risk'],
                    title=f"Unencrypted {svc['service']} Service",
                    description=svc['description'],
                    dst_ip=svc['ip'],
                    dst_port=svc['port'],
                    category="Insecure Service",
                    evidence={
                        'service': svc['service'],
                        'server': f"{svc['ip']}:{svc['port']}",
                        'port': svc['port'],
                        'packets_observed': svc['packet_count'],
                        'bytes_transferred': svc['bytes'],
                        'clients': list(svc['src_ips'])[:10],
                        'description': svc['description'],
                        'has_https': svc.get('has_https', False),
                        'how_this_is_exploited': exploit_info['how_exploited'],
                        'how_to_fix': exploit_info['how_to_fix'],
                        'is_this_malicious': exploit_info['currently_malicious'],
                        'recommendation': (
                            f"Replace {svc['service']} with "
                            f"{SECURE_EQUIVALENTS.get(advice_port, 'encrypted alternative')}. "
                            f"All data on this service is visible to anyone on the network."
                        ),
                    },
                )
                self._alert_gateway(alert)

        # Check for new sensitive data — likewise cursor-based.
        sens = self.forensics.sensitive_data
        if self._forensics_sensitive_cursor < len(sens):
            new_sensitive = sens[self._forensics_sensitive_cursor:]
            self._forensics_sensitive_cursor = len(sens)
        else:
            new_sensitive = ()
        for item in new_sensitive:
            # By what matched and the site's name where the finding has them: one
            # site behind several addresses (Microsoft's front ends) was one alert
            # per address.
            shown = item.get('evidence') or {}
            item_key = (item['data_type'], item.get('source_ip', ''), shown.get('matched', ''),
                        (shown.get('host') or item.get('destination_ip', '')).lower(),
                        item.get('port', 0))
            if item_key not in self._forensics_alerted_sensitive:
                self._forensics_alerted_sensitive.add(item_key)
                self._alert_gateway(sensitive_alert(item))

    def _check_network_change(self, now=None):
        """At most once a minute: detect the network again if this PC's
        addresses changed (NetworkEnvironment.refresh_if_changed)."""
        now = time.time() if now is None else now
        if now - getattr(self, '_last_network_check', 0.0) < NETWORK_CHECK_SEC:
            return False
        self._last_network_check = now
        engine = getattr(self, 'capture_engine', None)
        if engine is not None:
            try:
                engine.follow_routed_adapter()
            except Exception as e:
                logger.warning("Could not move the capture to the new adapter: %s", e)
        try:
            return self.net_env.refresh_if_changed()
        except Exception as e:
            logger.debug("Network re-detection failed: %s", e)
            return False

    def _analysis_loop(self, stop):
        """Periodic ML analysis of traffic windows."""
        while not stop.wait(self._analysis_interval):
            # Alerts reached disk only when monitoring stopped cleanly, so a crash
            # or a killed process lost the whole session. At most once a minute.
            self.alert_manager.maybe_autosave()
            self._check_network_change()
            vault = getattr(self, 'forensics_db', None)
            if vault is not None:
                vault.save_pending()        # new findings, written at most every few seconds
            exposures = getattr(self, 'exposures', None)
            if exposures is not None:
                exposures.save()        # at most every 30 seconds, and only when changed
            activity = getattr(self, 'activity', None)
            if activity is not None:
                activity.maybe_write()  # every 5 minutes
            remote_services = self._remote_watch()
            if remote_services is not None:
                remote_services.maybe_write()   # at most every 2 minutes, when changed
            if time.time() - getattr(self, '_learned_saved', 0) >= LEARNED_SAVE_EVERY_SEC:
                self.save_learned()
            try:
                if time.time() - self._beacons_checked >= BEACON_CHECK_EVERY_SEC:
                    self._check_beacons()
            except Exception as e:
                # Nothing here may end the loop: it also saves the alerts.
                logger.debug("Beacon check error: %s", e)
            try:
                # Only packets from the interval just elapsed. _packet_window is a
                # rolling buffer that is never cleared, so passing all of it while
                # claiming a 5-second window pinned packets_per_sec at maxlen/5.
                cutoff = time.time() - self._analysis_interval
                packets = [p for p in list(self._packet_window) if p.timestamp >= cutoff]
                flows = self.capture_engine.get_flows_snapshot()
                if packets:
                    result = self.ml_engine.analyze_window(
                        flows, packets, self._analysis_interval,
                        local_ips=getattr(self.net_env, 'local_ips', None),
                    )
                    self.last_ml_result = result

                    if result.get('is_anomalous') and result.get('reasons'):
                        # Don't alert if the ML model hasn't trained yet —
                        # without the Isolation Forest, we only have statistical
                        # baseline and DNS heuristics, which are too noisy alone
                        if not self.ml_engine.is_trained:
                            continue

                        # Require at least 2 independent reasons to alert
                        # (prevents single-factor false positives like "just DNS")
                        reasons = result.get('reasons', [])
                        if len(reasons) < 2:
                            continue

                        from src.ids_engine import Alert, Severity
                        severity = Severity.MEDIUM
                        score = result.get('anomaly_score', 0)
                        if score > 0.5:
                            severity = Severity.HIGH
                        if score > 0.8:
                            severity = Severity.CRITICAL

                        # Build human-readable evidence
                        features = result.get('features', {})
                        evidence = self._build_ml_evidence(result, features)

                        alert = Alert(
                            rule_id="ML-ANOMALY",
                            severity=severity,
                            title="ML Anomaly Detected",
                            description="; ".join(result['reasons']),
                            category="ML Anomaly",
                            evidence=evidence,
                        )
                        if self._cooldown_ok(alert):
                            self._alert_gateway(alert)
            except Exception as e:
                logger.debug("Analysis error: %s", e)

    def _check_beacons(self, now=None):
        """
        Score the schedules the beacon tracker has seen and report a device
        that keeps checking in with one destination. About once a minute.

        Not reported: a service whose job is to poll (NTP, DNS and the like);
        a destination whose name, as this network's own DNS gave it, is a
        known provider's or a software updater's, is whitelisted, or was
        learned as normal; and every schedule found in the first day of
        watching, which is learned as this network's own (most programs poll
        their maker's servers on a timer). Nor a schedule faster than
        BEACON_MIN_INTERVAL_SEC, or one that has not held for
        BEACON_MIN_SPAN_SEC (schedule_held_for: long silences do not count).

        A destination with no vouched name but a TLS server name has only the
        sender's claim: it explains nothing away, but is shown, rates the alert
        LOW, and is learned and repeat-limited under the claimed domain and the
        address's network (claim_subject), so a relay that moves within its
        network is the same schedule. What is left is rated LOW when the
        destination has a name, vouched or claimed, and MEDIUM when it has
        none, once a week per device and destination.
        """
        from src.beacon_tracker import claim_subject, schedule_held_for
        from src.beaconing import score_beacon
        from src.ids_engine import Alert
        from src.public_suffix import registrable_domain
        now = time.time() if now is None else now
        whitelist = self.baseline_whitelist
        if self._beacons_checked:
            # Counted only while it is being watched, like the baseline.
            whitelist.watched_beacons_for(min(now - self._beacons_checked,
                                              2 * BEACON_CHECK_EVERY_SEC))
        self._beacons_checked = now
        learning = whitelist.learning_beacons
        threshold = self.config.get('ids', 'beaconing_score_threshold', default=0.75)
        for src, dst, port, times, sizes in self.beacons.due(
                now, BEACON_MIN_CHECK_INS, BEACON_MIN_SPAN_SEC):
            if is_expected_periodic(dst_port=port):
                continue
            names = sorted(self.ids_engine._vouched_domains_for_ip(dst))
            claimed = [] if names else sorted(
                set(self.ids_engine._get_domains_for_ip(dst) or ()) - set(names))
            # A service's addresses change and its name does not: learned and
            # reported under the name when there is one.
            if names:
                subject = registrable_domain(names[0]) or names[0]
            elif claimed:
                subject = claim_subject(claimed[0], dst)
            else:
                subject = dst
            if whitelist.is_learned_beacon(src, subject) or whitelist.is_learned_beacon(src, dst):
                continue
            result = score_beacon(times, sizes)
            if not result['qualified'] or result['score'] < threshold:
                continue
            if result['interval'] < BEACON_MIN_INTERVAL_SEC or \
                    schedule_held_for(times, result['interval']) < BEACON_MIN_SPAN_SEC:
                continue
            if learning:
                whitelist.observe_beacon(src, subject, result['interval'])
                continue
            if self._beacon_explained(dst, names):
                continue
            if now - self._beacon_alerted.get((src, subject), 0) < BEACON_REPEAT_SEC:
                continue
            self._beacon_alerted[(src, subject)] = now
            if len(self._beacon_alerted) > 2000:
                self._beacon_alerted = {k: t for k, t in self._beacon_alerted.items()
                                        if now - t < BEACON_REPEAT_SEC}
            if names:
                where = f"{names[0]} ({dst})"
                named = "That name is the one this network's own DNS gave the address."
                name_source = "a name this network's own DNS gave it"
            elif claimed:
                where = dst
                named = (f"It has no name from this network's DNS; it calls itself "
                         f"{claimed[0]} in its TLS handshake, which it claims and "
                         f"nothing confirms.")
                name_source = "a name the destination claims (TLS server name), not confirmed"
            else:
                where = dst
                named = "It has no name at all: no DNS answer or TLS server name was seen for it."
                name_source = "no name: a bare address"
            span_min = int((times[-1] - times[0]) // 60)
            self._alert_gateway(Alert(
                rule_id='BEACON',
                severity=Severity.LOW if (names or claimed) else Severity.MEDIUM,
                title='Regular Check-ins to One Destination',
                description=(f"{src} contacts {where} on port {port} {result['reason']}, "
                             f"for the last {span_min} minutes. {named} Malware calling "
                             f"home looks like this; so does a program polling its own "
                             f"service."),
                src_ip=src, dst_ip=dst, dst_port=port, category='Command and Control',
                evidence={
                    'destination': dst,
                    'destination_names': names[:5],
                    'claimed_names': claimed[:5],
                    'name_source': name_source,
                    'interval_seconds': round(result['interval'], 1),
                    'median_deviation_pct': round(result['deviation_pct'], 1),
                    'check_ins': result['observations'],
                    'seen_for_minutes': span_min,
                    'beacon_score': result['score'],
                    'payload_sizes_alike': result['volume'] >= 0.8,
                    'what_to_check': ('Which program on that device makes these connections, '
                                      'and whether you know it. If you do, mark this a false '
                                      'positive and it will not be raised again.'),
                }))

    def _beacon_explained(self, dst, names):
        """Is a schedule to this destination one that ordinary software keeps?"""
        from src.forensics import is_software_update_host
        whitelist = self.baseline_whitelist
        engine = self.ids_engine
        if dst in engine.whitelist_ips or whitelist.is_learned_ip(dst):
            return True
        # A relay on Tailscale's published map: its clients keep a connection
        # to their home relay and ping the others. The map, not the name the
        # address gives itself, says so; derp1.tailscale.com claimed by an
        # address not on it explains nothing.
        is_relay = getattr(engine, 'is_tailscale_relay', None)
        if callable(is_relay) and is_relay(dst) is True:
            return True
        for name in names:
            if whitelist.is_learned_domain(name) or is_software_update_host(name):
                return True
            if any(name == d or name.endswith('.' + d) for d in engine.whitelist_domains):
                return True
            # A provider's own service (Google's, Microsoft's) polls on a
            # timer. A name its customers choose explains nothing: anyone can
            # rent the machine behind ec2-...amazonaws.com and beacon to it.
            if self.net_env is not None and self.net_env.is_first_party_cloud_domain(name):
                return True
        return False

    def _build_ml_evidence(self, result, features):
        """
        Build human-readable evidence for ML anomaly alerts.
        Compares current features against baseline and explains what's unusual.
        """

        evidence = {}

        # Overall scores
        evidence['anomaly_score'] = f"{result.get('anomaly_score', 0):.4f} (threshold: {self.ml_engine.threshold})"
        evidence['baseline_deviation'] = f"{result.get('baseline_deviation', 0):.4f}"
        evidence['isolation_forest_score'] = f"{result.get('isolation_score', 0):.4f}"

        # Compare to baseline and find what's unusual
        baseline = self.ml_engine.baseline
        deviations = []

        if baseline.global_mean is not None and features:
            from datetime import datetime
            hour = datetime.now().hour

            # Pick the right baseline (hourly if available)
            if hour in baseline.hourly_means:
                mean = baseline.hourly_means[hour]
                std = baseline.hourly_stds[hour]
                baseline_type = f"hourly baseline (hour {hour}:00)"
            else:
                mean = baseline.global_mean
                std = baseline.global_std
                baseline_type = "global baseline"

            evidence['compared_against'] = f"{baseline_type} built from {baseline.samples_count} samples"

            feature_names = list(features.keys())
            for i, fname in enumerate(feature_names):
                if i >= len(mean):
                    break
                current_val = features[fname]
                baseline_val = mean[i]
                std_val = std[i] if i < len(std) else 1

                if std_val > 0:
                    z_score = abs(current_val - baseline_val) / std_val
                else:
                    z_score = 0

                if z_score > 2.0:  # More than 2 standard deviations = notable
                    info = _FEATURE_INFO.get(fname, (fname, '{:.4f}', ''))
                    readable_name, fmt, explanation = info
                    direction = "above" if current_val > baseline_val else "below"

                    deviations.append({
                        'feature': readable_name,
                        'z_score': z_score,
                        'current': fmt.format(current_val),
                        'baseline': fmt.format(baseline_val),
                        'direction': direction,
                        'explanation': explanation,
                    })

            # Sort by most deviant first
            deviations.sort(key=lambda d: d['z_score'], reverse=True)

        # Format the deviations as the key evidence
        if deviations:
            unusual_features = []
            for d in deviations[:8]:  # Top 8 most unusual
                unusual_features.append(
                    f"{d['feature']}: {d['current']} ({d['direction']} normal baseline of {d['baseline']}, "
                    f"z-score: {d['z_score']:.1f}σ) — {d['explanation']}"
                )
            evidence['what_is_unusual'] = unusual_features
        else:
            evidence['what_is_unusual'] = ["Could not determine specific deviations (baseline still learning)"]

        # Format current traffic snapshot readably
        if features:
            snapshot = []
            for fname, val in features.items():
                info = _FEATURE_INFO.get(fname, (fname, '{:.4f}', ''))
                readable_name, fmt, _ = info
                try:
                    snapshot.append(f"{readable_name}: {fmt.format(val)}")
                except (ValueError, TypeError):
                    snapshot.append(f"{readable_name}: {val}")
            evidence['current_traffic_snapshot'] = snapshot

        # Reasons from ML engine
        reasons = result.get('reasons', [])
        if reasons:
            evidence['detection_reasons'] = reasons

        evidence['description'] = (
            "The ML engine detected that your current network traffic pattern differs "
            "significantly from what it has learned as your normal baseline. The baseline "
            "is built from your historical traffic patterns, broken down by time of day. "
            "The 'what is unusual' section above shows exactly which metrics deviated "
            "and by how much."
        )

        evidence['recommendation'] = (
            "Check the unusual features listed above. High port diversity or SYN ratios "
            "may indicate scanning. Sudden bandwidth spikes could mean large transfers "
            "or streaming. If the deviations match your current activity (e.g., you just "
            "started a download), this is likely a false positive. If you don't recognize "
            "the activity, investigate which process is generating the traffic."
        )

        return evidence

    @property
    def is_monitoring(self):
        return self._running and self.capture_engine.is_running

    def start_monitoring(self):
        """
        Start all monitoring components. Calling it while running does nothing.

        Returns whether monitoring is running afterwards; when it is not,
        last_start_error says why, in words fit for the user.
        """
        with self._lifecycle_lock:
            if self._running:
                return self.capture_engine.is_running

            # Scapy checks its stop condition only when a packet arrives, so on a
            # quiet interface the last run's capture thread can still be waiting,
            # and its watchdog sleeps for 5 seconds. Starting beside them would put
            # two captures on the interface.
            for name in ('_thread', '_watchdog_thread'):
                previous = getattr(self.capture_engine, name, None)
                if previous is not None and previous.is_alive():
                    previous.join(timeout=CAPTURE_EXIT_WAIT)
                    if previous.is_alive():
                        self.last_start_error = (
                            'The previous capture is still shutting down. '
                            'Try again in a few seconds.')
                        logger.warning(self.last_start_error)
                        return False

            # Prune stale learned data on startup
            try:
                self.device_learner.prune_stale(max_age_days=30)
                self.baseline_whitelist.prune_stale(max_age_days=30)
            except Exception as e:
                logger.debug("Stale data pruning error: %s", e)

            # Run IOC scan BEFORE starting capture and ML baseline training
            # This catches pre-existing compromise indicators
            logger.info("Running pre-monitoring IOC scan...")
            try:
                findings = self.ioc_scanner.run_startup_scan()
                if findings:
                    logger.warning(
                        "IOC scan found %d indicators BEFORE monitoring started. "
                        "ML baseline may be compromised — review alerts.",
                        len(findings)
                    )
            except Exception as e:
                logger.error("IOC startup scan failed: %s", e)

            if not self.capture_engine.start():
                self.last_start_error = (
                    'Packet capture failed to start. Check that Npcap is installed '
                    'and that NetSentinel has permission to capture.')
                logger.warning("Capture engine failed to start.")
                return False

            self.last_start_error = ''
            self._running = True
            self._learned_saved = time.time()      # the first periodic save is a while off
            stop = self._stop_event = threading.Event()
            self.feature_store.start()
            if self.review is not None:
                self.review.start()
            self._analysis_thread = threading.Thread(
                target=self._analysis_loop, args=(stop,), daemon=True,
                name="AnalysisThread")
            self._analysis_thread.start()
            self._verify_thread = threading.Thread(
                target=self._verification_loop, args=(stop,), daemon=True,
                name="VerifyThread")
            self._verify_thread.start()
            logger.info("Monitoring started.")
            return True

    def stop_monitoring(self):
        """Stop all monitoring and save what was learned. Safe to call twice."""
        with self._lifecycle_lock:
            self._stop_monitoring()

    def _stop_monitoring(self):
        self._running = False
        self._stop_event.set()
        self.capture_engine.stop()
        if self.review is not None:
            self.review.stop()
        self.feature_store.shutdown()
        self.save_state()
        try:
            self.pcap_writer.cleanup()
        except Exception as e:
            logger.debug("PCAP writer cleanup error: %s", e)
        logger.info("Monitoring stopped. Data saved.")

    def save_learned(self):
        """
        Write what monitoring has learned: devices, incidents and the baselines.

        Only a clean stop used to. Windows restarting for updates, a power cut
        or a killed process is not one, so a week of incidents and everything
        learned about the devices went with it (review, 2026-12-16). The
        analysis loop calls this every LEARNED_SAVE_EVERY_SEC.
        """
        for name, save in (('ML baseline', lambda: self.ml_engine.baseline.save()),
                           ('device learner', lambda: self.device_learner.save()),
                           ('baseline whitelist', lambda: self.baseline_whitelist.save()),
                           ('alert correlator', lambda: self.alert_correlator.save())):
            try:
                save()
            except Exception as e:
                logger.warning("Could not save the %s: %s", name, e)
        self._learned_saved = time.time()

    def save_state(self):
        """
        Write everything that is kept across a restart, without stopping
        anything: a stop does this, and so does Windows ending the session
        (the window is told and has a few seconds).
        """
        try:
            self.alert_manager.save_alerts()
        except Exception as e:
            logger.warning("Could not save the alerts: %s", e)
        self.save_learned()
        try:
            self.ids_engine.uploads.flush(time.time())
            self.ids_engine.uploads.save(force=True)
        except Exception as e:
            logger.debug("Upload history save error: %s", e)
        try:
            self.exposures.save(force=True)
        except Exception as e:
            logger.debug("Exposures save error: %s", e)
        try:
            if getattr(self, 'activity', None) is not None:
                self.activity.write()
        except Exception as e:
            logger.debug("Activity write error: %s", e)
        if self._remote_watch() is not None:
            self.remote_services.write()
        try:
            self.forensics_db.flush()
        except Exception as e:
            logger.debug("Forensics DB flush error: %s", e)
        history = getattr(self, 'metrics_history', None)
        if history is not None:
            history.save()

    def _history_counters(self):
        """The counters metrics_history turns into rates; None while stopped."""
        engine = getattr(self, 'capture_engine', None)
        if engine is None or not engine.is_running:
            return None
        stats = engine.stats
        alerts = getattr(self, 'alert_manager', None)
        return {'packets': stats.get('packets_captured', 0),
                'bytes': stats.get('bytes_captured', 0),
                'dropped': stats.get('packets_dropped', 0),
                'alerts': alerts.stats.get('total', 0) if alerts is not None else 0}

    def problems(self, cap_stats=None):
        """
        What is wrong with this run that the owner should know and would
        otherwise find only in the log: state files that could not be read,
        review mode that could not start, a capture seeing nothing. One
        sentence each, for the window and the dashboard.
        """
        from src import presentation
        from src.config import broken_state, save_failures
        out = []
        for entry in broken_state():
            kept = (f"It was kept as {entry['set_aside_as']} in NetSentinel's data folder: "
                    f"mend it, put it back under its own name and restart."
                    if entry['set_aside_as'] else
                    "It could not be set aside, so nothing is being saved over it.")
            out.append(f"{entry['file']} could not be read, so NetSentinel is running "
                       f"without its {entry['what']}. {kept}")
        for entry in save_failures():
            minutes = max(1, int((time.time() - entry['since']) // 60))
            out.append(f"{entry['file']} has not saved for {minutes} minutes "
                       f"({entry['error']}), so what it holds is only in memory and goes "
                       f"if NetSentinel stops. Check that the disk has room and that no "
                       f"other program (a backup, an antivirus, a sync folder) holds the file.")
        if self.review_problem:
            out.append(self.review_problem)
        try:
            capture = self.capture_engine.capture_problem()
        except Exception:
            capture = ''
        if capture:
            out.append(capture)
        vault = getattr(self, 'forensics_db', None)
        try:
            read_only = vault is not None and vault.get_stats().get('read_only')
        except Exception:
            read_only = False
        if read_only:
            out.append("The credential vault will not open with this PC's key, so it is "
                       "read-only: nothing new is saved to it, and the old files are kept. "
                       "If forensics.vault_passphrase was set or changed, put the old one "
                       "back; otherwise move the vault's files aside to start a new one.")
        try:
            stats = cap_stats if cap_stats is not None else self.capture_engine.get_stats()
            loss = self._packet_loss(stats)
        except Exception as e:
            logger.debug("Packet loss check failed: %s", e)
            loss = ''
        if loss:
            out.append(loss)
        disk = self._health_disk()
        floor = disk.get('floor_mb') or 0
        if disk.get('free') is not None and floor and disk['free'] < 2 * floor * 1048576:
            out.append(f"Only {presentation.format_bytes(disk['free'])} is free on the disk "
                       f"that holds captures. Below {floor} MB (capture.alert_min_free_mb) "
                       f"alerts are saved without their traffic, and alert captures are never "
                       f"deleted to make room: free some space, or move old ones out of "
                       f"{self._alert_capture_dir()}.")
        notifier = getattr(self, 'notifier', None)
        try:
            notify = notifier.status() if notifier is not None else {}
        except Exception:
            notify = {}
        if notify.get('enabled') and notify.get('last_error'):
            out.append(f"Notifications are failing ({str(notify['last_error'])[:160]}), so "
                       f"alerts are not reaching you. Check Settings, Notifications, and use "
                       f"Send test.")
        return out

    def health(self):
        """
        The Health panel on both dashboards: {'problems': [sentence],
        'rows': [(label, value, hint)]} (presentation.health_rows).
        """
        from src import presentation
        from src.config import last_saved
        try:
            cap = self.capture_engine.get_stats()
        except Exception as e:
            logger.debug("Capture stats unavailable: %s", e)
            cap = {}
        notifier = getattr(self, 'notifier', None)
        try:
            notify = notifier.status() if notifier is not None else None
        except Exception:
            notify = None
        rows = presentation.health_rows(cap, disk=self._health_disk(), last_saved=last_saved(),
                                        notify=notify, autostart=self._autostart_status(),
                                        now=time.time())
        return {'problems': self.problems(cap), 'rows': rows}

    def _health_lock(self):
        lock = self.__dict__.get('_health_mutex')
        if lock is None:
            lock = self.__dict__.setdefault('_health_mutex', threading.Lock())
        return lock

    def _packet_loss(self, stats, now=None):
        """The sentence for packets lost before inspection over the last few
        minutes, or ''. Counts are sampled as the dashboards ask, which they
        do every few seconds while one is open."""
        from src import presentation
        now = time.time() if now is None else now
        window = presentation.LOSS_WINDOW_SEC
        keys = ('start_time', 'packets_captured', 'packets_driver_dropped',
                'packets_dropped_cap', 'packets_dropped_queue', 'packets_sampled_out')
        with self._health_lock():
            samples = self.__dict__.setdefault('_loss_samples', deque())
            while samples and now - samples[0][0] > window:
                samples.popleft()
            if not samples or now - samples[-1][0] >= HEALTH_LOSS_SAMPLE_SEC:
                samples.append((now, {k: stats.get(k) for k in keys}))
            oldest = samples[0]
        # Under a minute of history says too little either way.
        if now - oldest[0] < 60:
            return ''
        loss = presentation.packet_loss(oldest[1], stats)
        return presentation.packet_loss_problem(
            loss, stats.get('max_pps'), minutes=max(1, int((now - oldest[0]) // 60)))

    def _alert_capture_dir(self):
        writer = getattr(self, 'pcap_writer', None)
        if writer is not None:
            return writer.alert_dir
        import os
        from src.config import APP_DIR
        return os.path.join(APP_DIR, 'captures', 'alerts')

    def _health_disk(self, now=None):
        """Bytes used by alert captures, the review folder and the logs, and
        free where captures go; walked at most every HEALTH_DISK_EVERY_SEC."""
        import os
        import shutil
        from src.config import APP_DIR
        now = time.monotonic() if now is None else now
        with self._health_lock():
            cached = self.__dict__.get('_disk_cache')
            if cached is not None and now - cached[0] < HEALTH_DISK_EVERY_SEC:
                return dict(cached[1])
        config = getattr(self, 'config', None)
        floor = config.get('capture', 'alert_min_free_mb', default=1024) if config else 1024
        alerts = self._alert_capture_dir()
        review = getattr(self, 'review', None)
        out = {'alert_captures': _folder_bytes(alerts),
               'review': _folder_bytes(review.directory) if review is not None else None,
               'logs': _folder_bytes(os.path.join(APP_DIR, 'logs')),
               'free': None, 'floor_mb': floor}
        path = os.path.abspath(alerts)
        while not os.path.exists(path) and os.path.dirname(path) != path:
            path = os.path.dirname(path)
        try:
            out['free'] = shutil.disk_usage(path).free
        except (OSError, ValueError):
            pass
        with self._health_lock():
            self._disk_cache = (now, out)
        return dict(out)

    def _autostart_status(self, now=None):
        """autostart.status(), asked at most once a HEALTH_AUTOSTART_EVERY_SEC:
        it runs schtasks, and the dashboard asks every 2 seconds."""
        now = time.monotonic() if now is None else now
        with self._health_lock():
            cached = self.__dict__.get('_autostart_cache')
            if cached is not None and now - cached[0] < HEALTH_AUTOSTART_EVERY_SEC:
                return cached[1]
            # Claimed before asking, so two callers at once run it once.
            self._autostart_cache = (now, cached[1] if cached else None)
        try:
            from src import autostart
            status = autostart.status()
        except Exception as e:
            logger.debug("Start-at-sign-in status unavailable: %s", e)
            status = None
        with self._health_lock():
            self._autostart_cache = (now, status)
        return status

    def network_rows(self):
        """This network, as (label, value) rows for both dashboards."""
        from src import presentation
        try:
            adapter = self.capture_engine.interface_info()
        except Exception as e:
            logger.debug("Adapter lookup failed: %s", e)
            adapter = {}
        env = self.net_env.get_summary()
        # Every address: the summary keeps five of a set, which can leave out
        # the one this PC has on the network it captures.
        env['local_ips'] = list(getattr(self.net_env, 'local_ips', None) or env.get('local_ips') or ())
        return presentation.network_rows(env, adapter)

    def get_dashboard_data(self):
        """Aggregate data for the GUI dashboard."""
        cap_stats = self.capture_engine.get_stats()
        ids_stats = self.ids_engine.get_stats()
        ml_status = self.ml_engine.get_status()
        alert_stats = self.alert_manager.get_stats()

        return {
            'capture': cap_stats,
            'ids': ids_stats,
            'ml': ml_status,
            'alerts': alert_stats,
            'ml_result': self.last_ml_result,
            'is_monitoring': self.capture_engine.is_running,
            'feature_store': self.feature_store.get_storage_stats(),
            'score_history': self.feature_store.get_recent_scores(minutes=90),
            'network_env': self.net_env.get_summary(),
            'device_learner': self.device_learner.get_summary(),
            'baseline_whitelist': self.baseline_whitelist.get_stats(),
            'correlator': self.alert_correlator.get_stats(),
            'pcap_writer': self.pcap_writer.get_buffer_stats(),
            'resources': self.resources.snapshot(),
            'review': ({'enabled': True, 'directory': self.review.directory}
                       if self.review is not None else {'enabled': False}),
            'suppressed_alerts': self.suppressed_alerts,
        }

    def run(self, tk_root=None):
        """Launch the GUI."""
        from src.gui import NetSentinelGUI
        gui = NetSentinelGUI(self, tk_root=tk_root)
        gui.run()


def _folder_bytes(folder, limit=HEALTH_WALK_MAX_ENTRIES):
    """Bytes in a folder and its subfolders, or None when it cannot be read.
    At most `limit` entries are counted."""
    import os
    if not folder:
        return None
    total, seen, pending = 0, 0, [folder]
    try:
        os.stat(folder)
    except OSError:
        return 0 if not os.path.exists(folder) else None
    while pending and seen < limit:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    seen += 1
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
                    if seen >= limit:
                        break
        except OSError:
            continue
    return total

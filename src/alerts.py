"""
Alert Management System
=======================
Stores, filters, and manages security alerts.
Supports desktop notifications and sound alerts.
"""

import os
import json
import time
import logging
import threading
from collections import deque

logger = logging.getLogger("NetSentinel.Alerts")

# How long a change to stored alerts (an acknowledgement, a verdict) waits to
# be written, so that a hundred of them are one write.
SAVE_SOON_SEC = 5
# Rules whose saved evidence can hold a request's URL (forensics.mask_kept_urls).
_KEPT_URL_RULES = frozenset({'FORENSICS-CREDENTIAL', 'FORENSICS-HTTP-ATTACK',
                             'FORENSICS-USER-AGENT', 'FORENSICS-SENSITIVE-DATA'})


class AlertManager:
    """Manages alert storage, filtering, and notifications."""

    def __init__(self, config):
        self.config = config
        self.max_stored = config.get('alerts', 'max_stored', default=5000)
        # Upper case: "high" typed by hand matched no level and turned filtering off.
        self.severity_filter = str(config.get('alerts', 'severity_filter', default='LOW')
                                   or 'LOW').strip().upper()
        self.sound_enabled = config.get('alerts', 'sound_enabled', default=True)
        self.desktop_notify = config.get('alerts', 'desktop_notifications', default=True)

        self._alerts = deque(maxlen=self.max_stored)
        self._lock = threading.Lock()
        self._listeners = []  # GUI callbacks
        # Messages off the PC, when the owner turned them on (src/notify.py).
        self.notifier = None

        # Stats
        self.stats = {
            'total': 0,
            'by_severity': {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0},
            'by_category': {},
            'last_alert_time': 0,
            'rate_history': deque(maxlen=360),  # (timestamp, count) per 10-second bucket
        }
        self._rate_bucket_start = time.time()
        self._rate_bucket_count = 0

        from src.config import ALERTS_DB
        self.db_path = ALERTS_DB
        self._masked_on_load = False
        self._load_alerts()

        # Notification batching: collect HIGH/CRITICAL alerts and send
        # a single desktop notification summarizing them
        self._notify_batch = []
        self._notify_batch_start = 0
        self._notify_batch_interval = 15  # Batch notifications over 15 seconds
        self._notify_timer = None
        self._notify_lock = threading.Lock()
        self._last_sound_time = 0
        self._sound_cooldown = 10  # Min seconds between alert sounds

        self._last_save = time.time()
        self._autosave_interval = 60  # Flush alert history at most once a minute
        self._save_timer = None
        self._save_soon_lock = threading.Lock()
        if self._masked_on_load:
            self.save_soon()            # the file still holds what was masked

    def add_alert(self, alert):
        """Add a new alert to the store. Returns whether it was kept."""
        severity_order = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}
        min_level = severity_order.get(self.severity_filter, 0)
        alert_level = severity_order.get(alert.severity, 0)

        if alert_level < min_level:
            return False  # Below filter threshold

        with self._lock:
            self._alerts.appendleft(alert)
            self.stats['total'] += 1
            self.stats['by_severity'][alert.severity] = \
                self.stats['by_severity'].get(alert.severity, 0) + 1
            self.stats['by_category'][alert.category] = \
                self.stats['by_category'].get(alert.category, 0) + 1
            self.stats['last_alert_time'] = alert.timestamp

            # Alert rate tracking (10-second buckets for trend display)
            now = time.time()
            self._rate_bucket_count += 1
            if now - self._rate_bucket_start >= 10:
                self.stats['rate_history'].append(
                    (self._rate_bucket_start, self._rate_bucket_count))
                self._rate_bucket_start = now
                self._rate_bucket_count = 0

        # Notify listeners (GUI)
        for listener in self._listeners:
            try:
                listener(alert)
            except Exception as e:
                logger.debug("Listener error: %s", e)

        # Desktop notification for HIGH/CRITICAL (batched)
        if alert_level >= 2 and self.desktop_notify:
            self._batch_notification(alert)

        if self.notifier is not None:
            self.notifier.submit(alert)     # queues only; decides by its own settings

        # Sound for CRITICAL (with cooldown to prevent spam)
        if alert.severity == 'CRITICAL' and self.sound_enabled:
            now = time.time()
            if now - self._last_sound_time >= self._sound_cooldown:
                self._last_sound_time = now
                self._play_sound()
        return True

    def get_alert(self, alert_id):
        """The stored alert with this id, or None."""
        with self._lock:
            for alert in self._alerts:
                if alert.id == alert_id:
                    return alert
        return None

    def register_listener(self, callback):
        """Register a callback for new alerts."""
        self._listeners.append(callback)

    def get_alerts(self, limit=100, severity=None, category=None,
                   since=None, acknowledged=None):
        """Query alerts with filters."""
        with self._lock:
            results = list(self._alerts)

        if severity:
            results = [a for a in results if a.severity == severity]
        if category:
            results = [a for a in results if a.category == category]
        if since:
            results = [a for a in results if a.timestamp >= since]
        if acknowledged is not None:
            results = [a for a in results if a.acknowledged == acknowledged]

        return results[:limit]

    def acknowledge_alert(self, alert_id):
        """Mark an alert as acknowledged."""
        with self._lock:
            for alert in self._alerts:
                if alert.id == alert_id:
                    alert.acknowledged = True
                    self.save_soon()
                    return True
        return False

    def rule_record(self):
        """
        Per rule, over the alerts kept: how many there were, how many a person
        called real or a false positive, and how many were only acknowledged.
        false_positive_rate is of the judged ones, None until one is judged.
        Where to work next on detection is the rule whose rate is highest.
        """
        with self._lock:
            items = list(self._alerts)
        out = {}
        for alert in items:
            row = out.setdefault(alert.rule_id, {
                'rule_id': alert.rule_id, 'alerts': 0, 'real': 0, 'false_positive': 0,
                'acknowledged_only': 0, 'open': 0})
            row['alerts'] += 1
            verdict = (alert.evidence or {}).get('your_verdict')
            if verdict in ('real', 'false_positive'):
                row[verdict] += 1
            elif alert.acknowledged:
                row['acknowledged_only'] += 1
            else:
                row['open'] += 1
        for row in out.values():
            judged = row['real'] + row['false_positive']
            row['false_positive_rate'] = round(row['false_positive'] / judged, 3) if judged else None
        return sorted(out.values(), key=lambda r: (-r['alerts'], r['rule_id']))

    def acknowledge_all(self):
        """Mark all alerts as acknowledged."""
        with self._lock:
            for alert in self._alerts:
                alert.acknowledged = True
        self.save_soon()

    def save_soon(self):
        """
        Write the alerts in a few seconds, once, however many changes come in
        that time. An acknowledgement or a verdict used to reach the disk only
        with the next autosave, which runs while monitoring: made with
        monitoring stopped, it waited for Quit.
        """
        with self._save_soon_lock:
            if self._save_timer is not None and self._save_timer.is_alive():
                return
            self._save_timer = threading.Timer(SAVE_SOON_SEC, self.save_alerts)
            self._save_timer.daemon = True
            self._save_timer.start()

    def clear_alerts(self):
        """Clear all stored alerts."""
        with self._lock:
            self._alerts.clear()
            self.stats = {
                'total': 0,
                'by_severity': {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0},
                'by_category': {},
                'last_alert_time': 0,
                'rate_history': self.stats.get('rate_history', deque(maxlen=360)),
            }

    def save_alerts(self):
        """
        Persist alerts to disk atomically.

        Previously capped at 500 while max_stored defaults to 5000, so 90% of history
        was silently dropped at shutdown.
        """
        try:
            from src.config import atomic_write_json
            with self._lock:
                data = [a.to_dict() for a in self._alerts]
            atomic_write_json(self.db_path, data, indent=1)
            self._last_save = time.time()
        except Exception as e:
            logger.error("Failed to save alerts: %s", e)

    def maybe_autosave(self):
        """
        Flush to disk if enough time has passed.

        save_alerts() used to be called only from stop_monitoring(), so a crash or a
        kill lost every alert raised since startup.
        """
        if time.time() - self._last_save >= self._autosave_interval:
            self.save_alerts()

    def _load_alerts(self):
        """
        Load alerts from disk and reconstruct Alert objects. What older versions
        saved unmasked is masked as it loads, and the file written back once
        (save_soon) so it does not stay on disk.
        """
        self._masked_on_load = False
        if os.path.exists(self.db_path):
            try:
                with open(self.db_path, encoding='utf-8') as f:
                    data = json.load(f)
                from src.file_scan import remask
                from src.forensics import mask_kept_urls
                from src.ids_engine import Alert
                if not isinstance(data, list):
                    raise ValueError('the file does not hold a list of alerts')
                # Newest first in the file: with a lower alerts.max_stored than
                # last time, all of it went through the deque and the oldest
                # were the ones kept.
                for item in data[:self.max_stored]:
                    evidence = item.get('evidence') or {}
                    if item.get('rule_id') == 'FORENSICS-CREDENTIAL' and 'value' in evidence:
                        # Masked before 1.17.0: the first characters and the length.
                        before = evidence['value']
                        evidence['value'] = remask(before)
                        self._masked_on_load |= evidence['value'] != before
                    if item.get('rule_id') in _KEPT_URL_RULES and isinstance(evidence, dict):
                        # A request's URL, with whatever password its query
                        # string held, was kept as it was before forensics masked it.
                        self._masked_on_load |= mask_kept_urls(evidence)
                    alert = Alert(
                        rule_id=item.get('rule_id', ''),
                        severity=item.get('severity', 'LOW'),
                        title=item.get('title', ''),
                        description=item.get('description', ''),
                        src_ip=item.get('src_ip', ''),
                        dst_ip=item.get('dst_ip', ''),
                        src_port=item.get('src_port', 0),
                        dst_port=item.get('dst_port', 0),
                        protocol=item.get('protocol', ''),
                        evidence=item.get('evidence', {}),
                        category=item.get('category', ''),
                    )
                    alert.timestamp = item.get('timestamp', time.time())
                    alert.acknowledged = item.get('acknowledged', False)
                    # The file is written newest-first and _alerts is newest-first, so
                    # append (not appendleft) preserves the order. appendleft reversed it.
                    self._alerts.append(alert)
                    self.stats['total'] += 1
                    self.stats['by_severity'][alert.severity] = \
                        self.stats['by_severity'].get(alert.severity, 0) + 1
                    self.stats['by_category'][alert.category] = \
                        self.stats['by_category'].get(alert.category, 0) + 1
                logger.info("Loaded %d historical alerts", len(self._alerts))
                if self._masked_on_load and hasattr(self, '_save_soon_lock'):
                    self.save_soon()
            except Exception as e:
                # Not left for the next autosave to write an empty list over.
                from src.config import set_aside
                set_aside(self.db_path, e, 'alert history')
                self._alerts.clear()

    def export_alerts(self, filepath, format='json', severity=None,
                     category=None, since=None, until=None, alerts=None):
        """Export alerts to a file with optional filters. Returns number exported.
        alerts: these (Alert objects) instead of every one kept, as the desktop
        window's filter matched them."""
        if alerts is not None:
            data = [a.to_dict() for a in alerts]
        else:
            with self._lock:
                data = [a.to_dict() for a in self._alerts]

        # Apply filters
        if severity:
            data = [a for a in data if a['severity'] == severity]
        if category:
            data = [a for a in data if a['category'] == category]
        if since:
            data = [a for a in data if a['timestamp'] >= since]
        if until:
            data = [a for a in data if a['timestamp'] <= until]

        if not data:
            return 0

        if format == 'json':
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, default=str)
        elif format == 'csv':
            import csv
            # Flatten evidence dict into top-level columns for CSV
            flat_rows = []
            for row in data:
                flat = {k: v for k, v in row.items() if k != 'evidence'}
                evidence = row.get('evidence', {})
                if isinstance(evidence, dict):
                    for ek, ev in evidence.items():
                        # Stringify complex values
                        if isinstance(ev, (list, dict)):
                            flat[f'evidence_{ek}'] = json.dumps(ev, default=str)
                        else:
                            flat[f'evidence_{ek}'] = ev
                flat_rows.append(flat)

            # Collect all keys across all rows
            all_keys = []
            seen = set()
            for row in flat_rows:
                for k in row.keys():
                    if k not in seen:
                        all_keys.append(k)
                        seen.add(k)

            with open(filepath, 'w', newline='', encoding='utf-8') as f:
                from src.presentation import spreadsheet_safe
                writer = csv.DictWriter(f, fieldnames=all_keys, extrasaction='ignore')
                writer.writeheader()
                writer.writerows({k: spreadsheet_safe(v) for k, v in row.items()}
                                 for row in flat_rows)

        return len(data)

    def get_alert_rate(self, minutes=60):
        """Return alert rate history as list of (timestamp, count) for the given window."""
        cutoff = time.time() - (minutes * 60)
        with self._lock:
            return [(ts, count) for ts, count in self.stats['rate_history']
                    if ts >= cutoff]

    def _batch_notification(self, alert):
        """
        Batch desktop notifications to avoid spam.

        A timer does the flushing. Flushing only when the *next* alert arrives meant a
        burst followed by silence — exactly what an incident looks like — was never
        delivered at all.
        """
        with self._notify_lock:
            self._notify_batch.append(alert)
            if not self._notify_batch_start:
                self._notify_batch_start = time.time()
            if self._notify_timer is None or not self._notify_timer.is_alive():
                self._notify_timer = threading.Timer(
                    self._notify_batch_interval, self._flush_notifications)
                self._notify_timer.daemon = True
                self._notify_timer.start()

    def _flush_notifications(self):
        """Send the pending notification batch. Runs on a timer thread."""
        with self._notify_lock:
            batch = self._notify_batch
            self._notify_batch = []
            self._notify_batch_start = 0
            self._notify_timer = None

        if not batch:
            return
        try:
            if len(batch) == 1:
                self._desktop_notify(batch[0])
            elif len(batch) > 1:
                # Summarize the batch
                crit = sum(1 for a in batch if a.severity == 'CRITICAL')
                high = sum(1 for a in batch if a.severity == 'HIGH')
                summary = f"{len(batch)} alerts"
                parts = []
                if crit:
                    parts.append(f"{crit} CRITICAL")
                if high:
                    parts.append(f"{high} HIGH")
                if parts:
                    summary += f" ({', '.join(parts)})"
                self._desktop_notify_text("NetSentinel Alert Batch", summary)
        except Exception as e:
            logger.debug("Notification flush error: %s", e)

    def _desktop_notify_text(self, title, message):
        """Send a desktop notification with custom text."""
        try:
            from plyer import notification
            notification.notify(
                title=title,
                message=message[:200],
                app_name="NetSentinel",
                timeout=10,
            )
        except Exception:
            pass

    def _desktop_notify(self, alert):
        """Send a desktop notification."""
        try:
            from plyer import notification
            notification.notify(
                title=f"[{alert.severity}] {alert.title}",
                message=alert.description[:200],
                app_name="NetSentinel",
                timeout=10,
            )
        except Exception as e:
            # plyer raises ImportError when absent and NotImplementedError on
            # unsupported platforms; neither should reach the caller, which is on
            # the packet path.
            logger.debug("Desktop notification unavailable: %s", e)

    def _play_sound(self):
        """Play an alert sound."""
        try:
            if os.name == 'nt':
                import winsound
                winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
            else:
                print('\a')  # Terminal bell
        except Exception:
            pass

    def get_stats(self):
        """Return alert statistics with rate trend."""
        with self._lock:
            unack = sum(1 for a in self._alerts if not a.acknowledged)
            # Current rate: alerts in last 60 seconds
            now = time.time()
            recent = sum(1 for a in self._alerts if now - a.timestamp < 60)
        return {
            **{k: (dict(v) if isinstance(v, dict) else v)
               for k, v in self.stats.items() if k != 'rate_history'},
            'unacknowledged': unack,
            'stored': len(self._alerts),
            'alerts_per_minute': recent,
            'rate_history': list(self.stats['rate_history'])[-60:],  # Last 10 min of buckets
        }

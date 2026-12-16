"""
Telling the owner about an alert when they are not at the PC.
=============================================================
Until now a HIGH or CRITICAL alert showed a desktop notification and nothing
else: running headless on a server, or with the owner away, nobody was told.
This sends a message to a webhook (ntfy, Home Assistant, Discord, Slack, or
anything that takes JSON) and, or, by email.

It is the third thing that can send something about this network off the PC
(after reverse DNS and VirusTotal lookups), so:

- It is off until notify.enabled, and sends only to the address the owner
  typed in Settings.
- By default a message holds the severity, the rule and its title, and the
  time. Addresses, names and the description go only with
  notify.include_details. Secrets are masked in alerts before they get here.
- The webhook's address and the mail password are credentials: neither is
  ever put in a log line or an error message. Failures are named by kind.
- The webhook must be https, unless it is on this network (a private address
  or a .local name), and a redirect is not followed: the message goes where
  the owner said or nowhere.
- A flood of alerts is not a flood of messages: notify.max_per_hour.

submit() is called on the packet path and only queues; a worker thread sends.
"""

import ipaddress
import json
import logging
import queue
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

logger = logging.getLogger("NetSentinel.Notify")

__all__ = ['Notifier', 'NotifyError', 'webhook_problem', 'FORMATS']

FORMATS = ('json', 'ntfy', 'discord', 'slack')
_RANK = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}
_NTFY_PRIORITY = {'LOW': '2', 'MEDIUM': '3', 'HIGH': '4', 'CRITICAL': '5'}
_LOCAL_SUFFIXES = ('.local', '.lan', '.home.arpa', '.internal', '.localhost')
SEND_TIMEOUT_SEC = 10
QUEUE_MAX = 200


class NotifyError(Exception):
    """Why a message was not sent, in words that hold no address or password."""


def _on_this_network(host):
    host = (host or '').strip('[]').lower()
    if not host:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return '.' not in host or host.endswith(_LOCAL_SUFFIXES) or host == 'localhost'
    return addr.is_private or addr.is_loopback or addr.is_link_local


def webhook_problem(url):
    """Why this webhook address cannot be used, or '' when it can."""
    if not url:
        return 'No webhook address is set.'
    try:
        parts = urlsplit(str(url).strip())
        host = parts.hostname
    except ValueError:
        return 'The webhook address is not a web address.'
    if parts.scheme not in ('http', 'https') or not host:
        return 'The webhook address must start with https:// (or http:// on this network).'
    if parts.scheme == 'http' and not _on_this_network(host):
        return ('A webhook outside this network must be https: over http anyone on the '
                'way could read the alerts.')
    return ''


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _kind(error):
    """An error by kind and, for HTTP, status: never its text, which can hold the address."""
    if isinstance(error, urllib.error.HTTPError):
        return f'the server answered {error.code}'
    if isinstance(error, TimeoutError):
        return 'no answer in time'
    if isinstance(error, urllib.error.URLError):
        return 'could not connect'
    return error.__class__.__name__


class Notifier:

    def __init__(self, config, opener=None, smtp=None, clock=time.time):
        self._opener = opener or urllib.request.build_opener(_NoRedirect)
        self._smtp = smtp
        self._clock = clock
        self._queue = queue.Queue(maxsize=QUEUE_MAX)
        self._thread = None
        self._lock = threading.Lock()
        self._sent_at = []                  # times of messages in the last hour
        self._limit_said = False
        self.stats = {'sent': 0, 'failed': 0, 'held_back': 0, 'last_sent': 0.0,
                      'last_error': ''}
        self.configure(config)

    def configure(self, config):
        # Spelled out, key by key: a test finds settings nothing reads by
        # looking for these calls.
        self.enabled = bool(config.get('notify', 'enabled', default=False))
        self.min_severity = str(config.get('notify', 'min_severity', default='HIGH') or 'HIGH').strip().upper()
        if self.min_severity not in _RANK:
            self.min_severity = 'HIGH'
        self.include_details = bool(config.get('notify', 'include_details', default=False))
        self.webhook_url = str(config.get('notify', 'webhook_url', default='') or '').strip()
        self.webhook_format = str(config.get('notify', 'webhook_format', default='json') or 'json').strip().lower()
        if self.webhook_format not in FORMATS:
            self.webhook_format = 'json'
        self.email_to = str(config.get('notify', 'email_to', default='') or '').strip()
        self.email_from = str(config.get('notify', 'email_from', default='') or '').strip()
        self.smtp_host = str(config.get('notify', 'smtp_host', default='') or '').strip()
        self.smtp_port = int(config.get('notify', 'smtp_port', default=587) or 587)
        self.smtp_user = str(config.get('notify', 'smtp_user', default='') or '')
        self.smtp_password = str(config.get('notify', 'smtp_password', default='') or '')
        self.smtp_security = str(config.get('notify', 'smtp_security', default='starttls') or 'starttls').strip().lower()
        self.max_per_hour = max(1, int(config.get('notify', 'max_per_hour', default=20) or 20))
        self.label = str(config.get('notify', 'label', default='') or '').strip()[:60]

    # ─── What is sent ────────────────────────────────────────────────────

    def message(self, alert):
        """{'title', 'text', 'fields'} for an alert: details only when asked for."""
        severity = str(getattr(alert, 'severity', '') or '')
        severity = getattr(severity, 'name', severity)
        fields = {
            'app': 'NetSentinel',
            'severity': severity,
            'rule': getattr(alert, 'rule_id', ''),
            'title': getattr(alert, 'title', ''),
            'time': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                  time.gmtime(getattr(alert, 'timestamp', None) or self._clock())),
        }
        if self.label:
            fields['from'] = self.label
        text = f"{fields['title']} ({fields['rule']})"
        if self.include_details:
            fields['description'] = str(getattr(alert, 'description', '') or '')[:500]
            for key in ('src_ip', 'dst_ip'):
                value = getattr(alert, key, '')
                if value:
                    fields[key] = value
            if fields['description']:
                text += f"\n{fields['description']}"
        else:
            text += "\nOpen NetSentinel for the details."
        title = f"NetSentinel: {severity}" + (f" on {self.label}" if self.label else '')
        return {'title': title, 'text': text, 'fields': fields}

    # ─── Queueing and limits ─────────────────────────────────────────────

    def wants(self, alert):
        if not self.enabled or not (self.webhook_url or self.email_to):
            return False
        severity = getattr(alert, 'severity', '')
        severity = getattr(severity, 'name', severity)
        return _RANK.get(str(severity), 0) >= _RANK[self.min_severity]

    def submit(self, alert):
        """Queue an alert's message. Never blocks and never raises: packet path."""
        try:
            if not self.wants(alert):
                return False
            self._queue.put_nowait(self.message(alert))
        except queue.Full:
            self.stats['held_back'] += 1
            return False
        except Exception as e:
            logger.debug("Notification not queued: %s", e.__class__.__name__)
            return False
        self._ensure_worker()
        return True

    def _ensure_worker(self):
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._work, daemon=True,
                                                name='NotifyThread')
                self._thread.start()

    def _work(self):
        while True:
            try:
                message = self._queue.get(timeout=30)
            except queue.Empty:
                return                      # started again by the next submit
            try:
                self._send_limited(message)
            except Exception as e:
                logger.debug("Notification worker: %s", e.__class__.__name__)

    def _send_limited(self, message):
        now = self._clock()
        self._sent_at = [t for t in self._sent_at if now - t < 3600]
        if len(self._sent_at) >= self.max_per_hour:
            self.stats['held_back'] += 1
            if not self._limit_said:
                self._limit_said = True
                self._deliver({'title': 'NetSentinel', 'fields': {'app': 'NetSentinel'},
                               'text': f"More than {self.max_per_hour} alerts in an hour: "
                                       f"the rest are not being sent. Open NetSentinel."})
            return False
        self._limit_said = False
        self._sent_at.append(now)
        return self._deliver(message)

    # ─── Sending ─────────────────────────────────────────────────────────

    def _deliver(self, message):
        """Send to every channel that is set. True if all of them took it."""
        errors = []
        for name, send in (('webhook', self._send_webhook), ('email', self._send_email)):
            if not (self.webhook_url if name == 'webhook' else self.email_to):
                continue
            try:
                send(message)
                self.stats['sent'] += 1
                self.stats['last_sent'] = self._clock()
            except NotifyError as e:
                errors.append(f'{name}: {e}')
                self.stats['failed'] += 1
                logger.warning("A notification could not be sent by %s: %s", name, e)
        # After both: the mail going through used to wipe out the webhook's
        # failure, so the Health panel said all was well.
        self.stats['last_error'] = '; '.join(errors)
        return not errors

    def _send_webhook(self, message):
        problem = webhook_problem(self.webhook_url)
        if problem:
            raise NotifyError(problem)
        headers = {'User-Agent': 'NetSentinel'}
        if self.webhook_format == 'ntfy':
            body = message['text'].encode('utf-8')
            severity = message['fields'].get('severity', '')
            # Headers are latin-1: a title from the network is not put in one.
            headers.update({'Title': f"NetSentinel: {severity}".strip(': '),
                            'Priority': _NTFY_PRIORITY.get(severity, '3'),
                            'Content-Type': 'text/plain; charset=utf-8'})
        else:
            if self.webhook_format == 'discord':
                payload = {'content': f"**{message['title']}**\n{message['text']}"[:1900]}
            elif self.webhook_format == 'slack':
                payload = {'text': f"*{message['title']}*\n{message['text']}"}
            else:
                payload = dict(message['fields'], text=message['text'])
            body = json.dumps(payload).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(self.webhook_url, data=body, headers=headers,
                                         method='POST')
        try:
            with self._opener.open(request, timeout=SEND_TIMEOUT_SEC) as response:
                status = getattr(response, 'status', 200)
        except Exception as e:
            # Never the exception's own text: it can hold the address.
            raise NotifyError(_kind(e)) from None
        if not 200 <= status < 300:
            raise NotifyError(f'the server answered {status}')

    def _send_email(self, message):
        if not (self.smtp_host and self.email_to):
            raise NotifyError('the mail server or the address to send to is not set')
        if self.smtp_security not in ('starttls', 'ssl') and not _on_this_network(self.smtp_host):
            raise NotifyError('mail to a server outside this network must be encrypted')
        from email.message import EmailMessage
        mail = EmailMessage()
        mail['Subject'] = message['title']
        mail['From'] = self.email_from or self.smtp_user or self.email_to
        mail['To'] = self.email_to
        mail.set_content(message['text'])
        try:
            import smtplib
            import ssl
            factory = self._smtp
            if self.smtp_security == 'ssl':
                client = (factory or smtplib.SMTP_SSL)(
                    self.smtp_host, self.smtp_port, timeout=SEND_TIMEOUT_SEC,
                    **({} if factory else {'context': ssl.create_default_context()}))
            else:
                client = (factory or smtplib.SMTP)(self.smtp_host, self.smtp_port,
                                                   timeout=SEND_TIMEOUT_SEC)
            try:
                if self.smtp_security == 'starttls':
                    client.starttls(**({} if factory else
                                       {'context': ssl.create_default_context()}))
                if self.smtp_user:
                    client.login(self.smtp_user, self.smtp_password)
                client.send_message(mail)
            finally:
                try:
                    client.quit()
                except Exception:
                    pass
        except NotifyError:
            raise
        except Exception as e:
            # The kind only: an SMTP error can repeat the user name back.
            raise NotifyError(_kind(e)) from None

    def send_test(self):
        """Send one test message now, to every channel that is set. Returns ''
        or why not, for the Settings button."""
        if not (self.webhook_url or self.email_to):
            return 'Set a webhook address or an email address first.'
        ok = self._deliver({'title': 'NetSentinel' + (f" on {self.label}" if self.label else ''),
                            'fields': {'app': 'NetSentinel', 'severity': 'LOW', 'rule': 'TEST',
                                       'title': 'Test message'},
                            'text': 'This is a test from NetSentinel. Alerts will arrive like this.'})
        return '' if ok else (self.stats['last_error'] or 'It could not be sent.')

    def status(self):
        """For the Threat data page: on or off, and how it has gone. No address."""
        channels = [name for name, value in (('webhook', self.webhook_url),
                                             ('email', self.email_to)) if value]
        return dict(self.stats, enabled=self.enabled, channels=channels,
                    min_severity=self.min_severity, include_details=self.include_details)

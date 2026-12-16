"""
Headless mode and the browser dashboard.
=========================================
Runs the detection engine with no GUI and exposes its state over HTTP, so
NetSentinel can live on a Raspberry Pi hanging off a SPAN port instead of only
on the desktop it is watching. The desktop app starts the same server, so the
dashboard is also a browser view of a session with a window.

This needed almost no new code. `NetSentinelApp` never imported tkinter outside
`run()`, and the last piece of display logic moved to `presentation.py`, so the
engine was already headless — it simply had no way to be started or read without
a window.

Design notes
------------
**No configuration.** There is no way to change configuration through this API.
A sensor that can be reconfigured over the network is a liability, and the
failure modes of getting authentication wrong are worse than the inconvenience
of editing config.json.

**A session only from the app.** The page needs the session cookie, and every
/api/ route but /health and /api/metrics, and every POST, need the cookie and
the token. The only way to get either is a link NetSentinel itself opens: the
desktop window's and the tray's Open in Browser make a one-time /open?key=
link, and headless mode prints one to its console (never the log). The page
used to carry the token, so any program on this PC, of any account and without
rights, could fetch it and use the controls of a process running as
Administrator (outside review, 2026-11-14, N1). Then the cookie alone read
every route and fetched the token, and a browser sends a cookie to every port
on 127.0.0.1: any other local server the owner's browser visited got the
session (review, 2026-12-16). Now the link's own page, answered once, carries
the token; its script keeps it in the browser's storage for this address and
port, which another port's pages cannot read, and the dashboard sends it as a
header with every request. The cookie is HttpOnly and SameSite=Strict; both are
per process: after a restart, open the dashboard from NetSentinel again.
/health is a liveness probe; /api/metrics is counters only, for a Prometheus
scraper that holds neither.

**Controls on loopback only.** A POST can, only while the server is bound to a
loopback address, upload files to be scanned, start or stop monitoring,
acknowledge alerts, record verdicts, build a review bundle, run a network audit
and edit the scan ignore list. Turning audits on, like every other setting, stays
in the desktop app. The token travels in a custom header no other site can
send without a CORS preflight this server never answers. Bound to anything
else, the controls and uploads are refused.

**Only its own name.** Requests whose Host header is not a loopback name are
refused while bound to loopback, which stops DNS rebinding from turning a
malicious page into a reader of this API.

**Localhost by default.** The output contains captured credentials, device
inventory and alert history. Binding to 0.0.0.0 requires saying so explicitly,
and logs a warning when you do.

**stdlib only.** `http.server` rather than Flask or FastAPI, because adding a web
framework to a security tool's dependency tree to serve six JSON endpoints is a
bad trade.

Endpoints
---------
    GET /open?key=        a link the app opened: sets the cookie, hands its page
                          the token, goes to /
    GET /                 the dashboard (with the cookie; else how to open it)
    GET /api/session      whether the session is good, and has controls
    POST /api/ticket      a ticket for one download made by address (?ticket=)
    GET /status.txt       human-readable status summary
    GET /health           liveness, for a supervisor or container probe
    GET /api/overview     what the dashboard's overview shows
    GET /api/status       capture, IDS, ML and alert counters
    GET /api/alerts       alerts, newest first: ?limit= ?offset= ?severity= ?q=
                          ?open=1 ?since= ?until=
    GET /api/alerts/capture  the traffic saved around an alert, ?id= (loopback only)
    GET /api/exposures    standing conditions, one per device and issue
    GET /api/rules        per rule: alerts, and how many were judged real or false
    GET /api/verdicts     the false-positive verdicts in force, and what each silences
    GET /api/incidents    correlated incidents
    GET /api/devices      discovered devices on the local network
    GET /api/metrics      Prometheus text exposition
    GET /api/scan         a file scan's progress and report, ?id=
    POST /api/scan/new, /api/scan/upload?id=&name=, /api/scan/upload-batch?id=,
         /api/scan/start?id=, /api/scan/cancel?id=
                          upload files and scan them (token, loopback binds only)
    GET /api/audit        the network audit: choices, progress, last report
    POST /api/monitoring/start, /api/monitoring/stop, /api/alerts/ack?id=,
         /api/alerts/ack-all, /api/alerts/verdict?id=&verdict=,
         /api/exposures/state?id=&state=, /api/review/bundle,
         /api/audit/start?network=&gentle=, /api/audit/cancel,
         /api/scan/ignore (JSON body), /api/scan/unignore?id=
                          controls (token required, loopback binds only)
    GET /api/scan/ignored the file-scan ignore list
"""

import hmac
import http.cookies
import math
import json
import logging
import os
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from src import presentation, shutdown, __version__

WEBUI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'webui')
STATIC_FILES = {
    '/static/app.js': ('app.js', 'application/javascript; charset=utf-8'),
    '/static/open.js': ('open.js', 'application/javascript; charset=utf-8'),
    '/static/style.css': ('style.css', 'text/css; charset=utf-8'),
}
LOOPBACK_NAMES = {'127.0.0.1', 'localhost', '::1'}
DASHBOARD_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; "
                 "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
                 "base-uri 'none'; form-action 'none'")
# The dashboard knows these words: on them it looks for a newer token (another
# tab may have been opened from the app since) and else says to open it again,
# since a page open across a restart holds the old process's one.
TOKEN_REFUSED = 'missing or wrong token'
TOKEN_HEADER = 'X-NetSentinel-Token'
# A download the browser makes by going to an address cannot carry the header:
# it carries a ticket the page asked for instead, good for one request.
TICKET_SECONDS = 60
# And on these, that the page has no session: it says to open it from the app.
SESSION_REFUSED = 'no dashboard session'
SESSION_COOKIE = 'netsentinel_session'
# Readable without a session: a supervisor's liveness probe, and counters with
# no address, name or alert text in them, for a scraper that holds no cookie.
OPEN_ROUTES = frozenset({'/health', '/api/metrics'})
# How long a link the desktop app opens stays usable: one browser start.
OPEN_LINK_SECONDS = 300

logger = logging.getLogger("NetSentinel.Headless")

__all__ = ['HeadlessServer', 'run_headless']

# The most alerts one answer holds; ?offset= reaches the rest.
MAX_ALERT_LIMIT = 1000


class RequestRefused(Exception):
    """A POST the server understood and will not do. `status` is the HTTP code."""

    def __init__(self, message, status=403):
        super().__init__(message)
        self.status = status

# Not 8787, the first choice: localcast and RStudio Server default to it, so
# whichever started second either failed or pushed the dashboard to a random port.
DEFAULT_PORT = 8737

# How long, and how much, to read of a refused POST's body after answering it.
LINGER_SECONDS = 2.0
LINGER_BYTES = 64 * 1024 * 1024

# A file a GET route answers with is sent this much at a time.
SEND_CHUNK = 256 * 1024


class _FileBody:
    """What a GET route returns to have a file on disk sent as the response."""

    def __init__(self, path):
        self.path = path


def _drain(sock):
    """
    Finish the reply, then read and discard what the client is still sending.

    A refused POST is answered before its body is read. Closing a socket with
    unread data makes Windows reset the connection, and the reset throws away
    the reply the browser has not read yet: it showed a network error instead
    of "another scan is running". Answering first and reading afterwards also
    means a client that waits for the answer before sending is never stuck.
    """
    try:
        sock.shutdown(socket.SHUT_WR)
        deadline = time.monotonic() + LINGER_SECONDS
        received = 0
        while received < LINGER_BYTES:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            chunk = sock.recv(65536)
            if not chunk:
                break
            received += len(chunk)
    except OSError:
        pass


class _Handler(BaseHTTPRequestHandler):
    """Routes are resolved against the table in HeadlessServer."""

    server_version = "NetSentinel"
    sys_version = ""          # Do not advertise the Python version.

    _body_unread = False

    # BaseHTTPRequestHandler logs every request to stderr by default.
    def log_message(self, fmt, *args):
        logger.debug("%s - %s", self.address_string(), fmt % args)

    def send_response(self, code, message=None):
        # Every refusal of a POST, from a wrong Host header to a route raising,
        # may leave the body unread, so the connection cannot be reused safely
        # and must be drained before it is closed.
        if getattr(self, 'command', None) == 'POST' and code >= 400:
            self._body_unread = True
            self.close_connection = True
        super().send_response(code, message)

    def finish(self):
        super().finish()
        if self._body_unread:
            _drain(self.connection)

    def _host_allowed(self):
        allowed = self.server.netsentinel_allowed_hosts
        if allowed is None:
            return True
        host = (self.headers.get('Host') or '').strip().lower()
        if host.startswith('['):
            host = host[1:host.find(']')] if ']' in host else host
        else:
            host = host.rsplit(':', 1)[0] if host.count(':') == 1 else host
        if host not in allowed:
            self._send_json({'error': 'unexpected Host header'}, status=421)
            return False
        return True

    def _has_session(self):
        cookies = http.cookies.SimpleCookie()
        try:
            cookies.load(self.headers.get('Cookie') or '')
        except http.cookies.CookieError:
            return False
        morsel = cookies.get(SESSION_COOKIE)
        return morsel is not None and hmac.compare_digest(
            morsel.value.encode(), self.server.netsentinel_session.encode())

    def _has_token(self):
        token = self.headers.get(TOKEN_HEADER) or ''
        return hmac.compare_digest(token.encode(), self.server.netsentinel_token.encode())

    def do_GET(self):
        if not self._host_allowed():
            return
        parsed = urlparse(self.path)
        if parsed.path == '/open':
            key = (parse_qs(parsed.query).get('key') or [''])[0]
            if self.server.netsentinel_redeem(key):
                cookie = (f'{SESSION_COOKIE}={self.server.netsentinel_session}; '
                          'HttpOnly; SameSite=Strict; Path=/')
                # The link's own page: it carries the token, its script keeps
                # it and goes on to / (with the link's #audit).
                self._send_bytes(self.server.netsentinel_opened_page(),
                                 'text/html; charset=utf-8', 200,
                                 {'Set-Cookie': cookie,
                                  'Content-Security-Policy': DASHBOARD_CSP,
                                  'Referrer-Policy': 'no-referrer'})
            else:
                self._send_bytes(self.server.netsentinel_locked_page(), 'text/html; charset=utf-8',
                                 403, {'Content-Security-Policy': DASHBOARD_CSP})
            return
        session = self._has_session()
        if parsed.path in ('/', '/index.html') and not session:
            self._send_bytes(self.server.netsentinel_locked_page(), 'text/html; charset=utf-8',
                             401, {'Content-Security-Policy': DASHBOARD_CSP})
            return
        static = self.server.netsentinel_static(parsed.path)
        if static is not None:
            data, content_type, headers = static
            self._send_bytes(data, content_type, 200, headers)
            return
        route = self.server.netsentinel_routes.get(parsed.path)
        if route is None:
            self._send_json({'error': 'not found', 'path': parsed.path}, status=404)
            return
        params = parse_qs(parsed.query)
        if parsed.path not in OPEN_ROUTES:
            if not session:
                self._send_json({'error': SESSION_REFUSED}, status=401)
                return
            # The cookie alone is not enough: a browser sends it to every port
            # on this address, so any other local server the owner's browser
            # visits holds it. The token never leaves this address and port.
            if not self._has_token() and not self.server.netsentinel_ticket(
                    (params.get('ticket') or [''])[0]):
                self._send_json({'error': TOKEN_REFUSED}, status=403)
                return
        try:
            body, content_type = route(params)
        except Exception as e:
            status = getattr(e, 'status', 500)
            if status != 500:   # a ScanError: the request was wrong, not the server
                self._send_json({'error': str(e)}, status=status)
                return
            logger.exception("Error serving %s", parsed.path)
            self._send_json({'error': 'internal error', 'detail': str(e)}, status=500)
            return

        if isinstance(body, _FileBody):
            self._send_file(body.path, content_type)
        elif content_type == 'application/json':
            self._send_json(body)
        else:
            self._send_text(body, content_type)

    def do_POST(self):
        if not self._host_allowed():
            return
        parsed = urlparse(self.path)
        route = self.server.netsentinel_post_routes.get(parsed.path)
        if route is None:
            known = parsed.path in self.server.netsentinel_routes
            self._send_json({'error': 'method not allowed' if known else 'not found',
                             'path': parsed.path}, status=405 if known else 404)
            return
        if not self._has_session():
            self._send_json({'error': SESSION_REFUSED}, status=401)
            return
        if not self._has_token():
            self._send_json({'error': TOKEN_REFUSED}, status=403)
            return
        origin = self.headers.get('Origin')
        if origin and urlparse(origin).netloc.lower() != (self.headers.get('Host') or '').lower():
            self._send_json({'error': 'cross-origin request refused'}, status=403)
            return
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            length = -1
        if length < 0:
            self._send_json({'error': 'bad Content-Length'}, status=400)
            return
        try:
            payload, status = route(parse_qs(parsed.query), self.rfile, length)
        except Exception as e:
            status = getattr(e, 'status', 500)
            if status == 500:
                logger.exception("Error serving POST %s", parsed.path)
            self._send_json({'error': str(e)}, status=status)
            return
        self._send_json(payload, status=status)

    def _send_json(self, payload, status=200):
        self._send_bytes(json.dumps(payload, indent=2, default=str).encode(),
                         'application/json', status)

    def _send_text(self, text, content_type='text/plain; charset=utf-8', status=200):
        self._send_bytes(text.encode('utf-8'), content_type, status)

    def _send_bytes(self, data, content_type, status, headers=None):
        self._send_headers(status, content_type, len(data), headers)
        self.wfile.write(data)

    def _send_file(self, path, content_type):
        """
        A file, sent a piece at a time, as long as it was when asked for. A
        day of the gateway's log can be hundreds of megabytes, and reading it
        whole, then encoding it, held it in memory twice over.
        """
        try:
            f = open(path, 'rb')
        except OSError:
            self._send_json({'error': 'not found'}, status=404)        # gone since the route looked
            return
        with f:
            left = os.fstat(f.fileno()).st_size
            self._send_headers(200, content_type, left)
            while left > 0:
                chunk = f.read(min(SEND_CHUNK, left))
                if not chunk:
                    # cut shorter while being sent: the length promised is not
                    # coming, so the client must see the connection end
                    self.close_connection = True
                    return
                try:
                    self.wfile.write(chunk)
                except ConnectionError:
                    self.close_connection = True       # the download was cancelled
                    return
                left -= len(chunk)

    def _send_headers(self, status, content_type, length, headers=None):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header('Content-Length', str(length))
        # This serves captured credentials and device inventory. Nothing should
        # cache it, and no page should be able to frame or script against it.
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.end_headers()


class HeadlessServer:
    """Serves a running NetSentinelApp to the browser, with controls on loopback."""

    def __init__(self, app, host='127.0.0.1', port=DEFAULT_PORT):
        self.app = app
        self.host = host
        self.port = port
        self._httpd = None
        self._thread = None
        self.started_at = time.time()
        # Per process, and both only from a link open_url() hands out: the
        # cookie, which the browser sends by itself, and the token, which the
        # link's page gives the browser to keep for this address and port and
        # the dashboard sends as a header. Every route needs both.
        self.token = secrets.token_urlsafe(24)
        self.session = secrets.token_urlsafe(32)
        self._open_keys = {}               # key -> expiry, or None: reusable
        self._tickets = {}                 # ticket -> expiry
        self._open_lock = threading.Lock()
        self._scans = None

        self.routes = {
            '/api/session': self._route_session,
            '/status.txt': self._route_index,
            '/health': self._route_health,
            '/api/overview': self._route_overview,
            '/api/scan': self._route_scan,
            '/api/status': self._route_status,
            '/api/alerts': self._route_alerts,
            '/api/alerts/capture': self._route_alert_capture,
            '/api/exposures': self._route_exposures,
            '/api/rules': self._route_rules,
            '/api/verdicts': self._route_verdicts,
            '/api/incidents': self._route_incidents,
            '/api/devices': self._route_devices,
            '/api/metrics': self._route_metrics,
            '/api/audit': self._route_audit,
            '/api/scan/ignored': self._route_scan_ignored,
            '/api/sources': self._route_sources,
            '/api/history': self._route_history,
            '/api/unifi-logs/devices': self._route_syslog_devices,
            '/api/unifi-logs/export': self._route_syslog_export,
        }
        self.post_routes = {
            '/api/ticket': self._post_ticket,
            '/api/scan/new': self._post_scan_new,
            '/api/scan/upload': self._post_scan_upload,
            '/api/scan/upload-batch': self._post_scan_upload_batch,
            '/api/scan/start': self._post_scan_start,
            '/api/scan/cancel': self._post_scan_cancel,
            '/api/monitoring/start': self._post_monitoring_start,
            '/api/monitoring/stop': self._post_monitoring_stop,
            '/api/alerts/ack': self._post_alert_ack,
            '/api/alerts/ack-all': self._post_alerts_ack_all,
            '/api/alerts/verdict': self._post_alert_verdict,
            '/api/verdicts/remove': self._post_verdict_remove,
            '/api/exposures/state': self._post_exposure_state,
            '/api/review/bundle': self._post_review_bundle,
            '/api/audit/start': self._post_audit_start,
            '/api/audit/cancel': self._post_audit_cancel,
            '/api/scan/ignore': self._post_scan_ignore,
            '/api/scan/unignore': self._post_scan_unignore,
        }

    @property
    def controls_allowed(self):
        return self.host in LOOPBACK_NAMES

    def open_url(self, page='', reusable=False):
        """
        A link that opens the dashboard with a session, at page ('#audit'). Used
        once, within OPEN_LINK_SECONDS, unless reusable: headless mode prints a
        reusable one to its console, since nobody can click a new one there.
        Never log it: the log is in a folder other programs can read.
        """
        key = secrets.token_urlsafe(24)
        now = time.monotonic()
        with self._open_lock:
            self._open_keys = {k: t for k, t in self._open_keys.items()
                               if t is None or t > now}
            self._open_keys[key] = None if reusable else now + OPEN_LINK_SECONDS
        return f'{self.url}open?key={key}{page}'

    def _redeem(self, key):
        if not key:
            return False
        with self._open_lock:
            for known, expires in list(self._open_keys.items()):
                if hmac.compare_digest(known.encode(), key.encode()):
                    if expires is None:
                        return True
                    del self._open_keys[known]
                    return expires > time.monotonic()
        return False

    def _post_ticket(self, params, rfile, length):
        """A ticket for one download the browser makes by address (see TICKET_SECONDS)."""
        ticket = secrets.token_urlsafe(24)
        now = time.monotonic()
        with self._open_lock:
            self._tickets = {t: e for t, e in self._tickets.items() if e > now}
            self._tickets[ticket] = now + TICKET_SECONDS
        return {'ticket': ticket}, 200

    def _redeem_ticket(self, ticket):
        if not ticket:
            return False
        with self._open_lock:
            for known, expires in list(self._tickets.items()):
                if hmac.compare_digest(known.encode(), ticket.encode()):
                    del self._tickets[known]
                    return expires > time.monotonic()
        return False

    def _opened_page(self):
        """
        What a link from the app answers with, once: the token, for its script
        (static/open.js) to keep where only this address and port can read it.
        The dashboard page itself never carries it.
        """
        return (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="netsentinel-token" content="{self.token}">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>NetSentinel Dashboard</title>'
            '<link rel="stylesheet" href="/static/style.css">'
            '<script src="/static/open.js" defer></script></head>'
            '<body><main class="locked"><h1>Opening the dashboard...</h1>'
            '<noscript><p>The dashboard needs JavaScript.</p></noscript>'
            '</main></body></html>').encode('utf-8')

    def _locked_page(self):
        """What / shows without a session: how to open it, and nothing else."""
        return (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>NetSentinel Dashboard</title>'
            '<link rel="stylesheet" href="/static/style.css"></head>'
            '<body><main class="locked"><h1>Open the dashboard from NetSentinel</h1>'
            '<p>For safety the dashboard opens only from NetSentinel itself: click '
            '<b>Open in Browser</b> in its window, or <b>Open dashboard</b> on its tray '
            'icon. Running headless, use the link it printed when it started.</p>'
            '<p>A page left open across a restart of NetSentinel needs opening again '
            'the same way.</p></main></body></html>').encode('utf-8')

    @property
    def url(self):
        host = '127.0.0.1' if self.host in ('0.0.0.0', '::', '') else self.host
        return f"http://{'[' + host + ']' if ':' in host else host}:{self.port}/"

    # ─── Lifecycle ───────────────────────────────────────────────────────

    def start(self, fallback=False):
        """Listen; with fallback, take any free port if the configured one is in use."""
        if self._httpd is not None:
            return self.port

        if self.host not in ('127.0.0.1', 'localhost', '::1'):
            logger.warning(
                "API bound to %s — this exposes captured credentials, device "
                "inventory and alert history to anyone who can reach this host. "
                "Put it behind a firewall or a reverse proxy with authentication.",
                self.host)

        try:
            self._httpd = ThreadingHTTPServer((self.host, self.port), _Handler)
        except OSError:
            if not fallback:
                raise
            logger.info("Port %d is in use; letting the OS choose one.", self.port)
            self._httpd = ThreadingHTTPServer((self.host, 0), _Handler)
        self._httpd.netsentinel_routes = self.routes
        self._httpd.netsentinel_post_routes = self.post_routes
        self._httpd.netsentinel_static = self._static
        self._httpd.netsentinel_token = self.token
        self._httpd.netsentinel_session = self.session
        self._httpd.netsentinel_redeem = self._redeem
        self._httpd.netsentinel_ticket = self._redeem_ticket
        self._httpd.netsentinel_opened_page = self._opened_page
        self._httpd.netsentinel_locked_page = self._locked_page
        self._httpd.netsentinel_allowed_hosts = (
            LOOPBACK_NAMES if self.host in LOOPBACK_NAMES else None)
        self._httpd.daemon_threads = True
        # Port 0 asks the OS to choose; report what it actually gave us.
        self.port = self._httpd.server_address[1]

        # serve_forever polls for the shutdown flag every 0.5s by default, which
        # makes stop() take that long. A tighter interval costs nothing here and
        # keeps shutdown responsive.
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, kwargs={'poll_interval': 0.05},
            daemon=True, name="HeadlessAPI")
        self._thread.start()
        logger.info("API listening on http://%s:%d", self.host, self.port)
        return self.port

    def stop(self):
        if self._httpd is None:
            return
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._httpd = None
        self._thread = None
        if self._scans is not None:
            self._scans.close()
        logger.info("API stopped.")

    # ─── Dashboard ───────────────────────────────────────────────────────

    def _static(self, path):
        """(bytes, content type, headers) for the dashboard's files, else None."""
        if path in ('/', '/index.html'):
            with open(os.path.join(WEBUI_DIR, 'index.html'), encoding='utf-8') as f:
                page = f.read()
            page = page.replace('__NETSENTINEL_VERSION__', __version__)
            return (page.encode('utf-8'), 'text/html; charset=utf-8',
                    {'Content-Security-Policy': DASHBOARD_CSP})
        entry = STATIC_FILES.get(path)
        if entry is None:
            return None
        with open(os.path.join(WEBUI_DIR, entry[0]), 'rb') as f:
            return f.read(), entry[1], {}

    def _route_session(self, params):
        """Whether this page's session is good, and whether it has controls. It
        used to hand the token to anything holding the cookie."""
        return {'controls': self.controls_allowed}, 'application/json'

    def _network_rows(self):
        """This network's rows (NetSentinelApp.network_rows); none rather than no overview."""
        rows = getattr(self.app, 'network_rows', None)
        if rows is None:
            return []
        try:
            return [list(row) for row in rows()]
        except Exception as e:
            logger.debug("Network rows failed: %s", e)
            return []

    def _health(self):
        """What is wrong, and the Health panel's rows (NetSentinelApp.health).
        A failure here costs the panel, never the overview."""
        health = getattr(self.app, 'health', None)
        if health is None:
            return {'problems': [], 'rows': []}
        try:
            got = health()
            return {'problems': [str(p) for p in got.get('problems') or ()],
                    'rows': [[str(x) for x in row] for row in got.get('rows') or ()]}
        except Exception as e:
            logger.debug("Health failed: %s", e)
            return {'problems': [], 'rows': []}

    def _route_overview(self, params):
        data = self.app.get_dashboard_data()
        cap = data.get('capture', {})
        alerts = data.get('alerts', {})
        ml = data.get('ml', {})
        score = (data.get('ml_result') or {}).get('anomaly_score', 0) or 0
        label, colour = presentation.threat_level(score)
        devices = data.get('device_learner', {})
        start = cap.get('start_time') or 0
        talkers = presentation.top_talkers(cap.get('top_talkers'), limit=8)
        geo = getattr(getattr(self.app, 'ids_engine', None), 'geoip', None)
        if geo is not None:
            talkers_out = geo.annotate_talkers(talkers)
        else:
            talkers_out = [{'ip': ip, 'bytes': b} for ip, b in talkers]
        # Shown here, installed only from the desktop app: an install is no
        # control this server has.
        updater = getattr(self.app, 'updater', None)
        update = updater.available.to_dict() if updater is not None and updater.available else None
        return {
            'version': __version__,
            'update': update,
            'monitoring': bool(data.get('is_monitoring')),
            'controls': self.controls_allowed,
            'uptime_sec': int(time.time() - start) if start and data.get('is_monitoring') else 0,
            'capture': {k: cap.get(k, 0) for k in (
                'packets_captured', 'bytes_captured', 'packets_per_sec', 'bytes_per_sec',
                'flows_active', 'packets_dropped', 'packets_dropped_cap',
                'packets_dropped_queue', 'packets_shed', 'sample_rate',
                'packets_sampled_out', 'max_pps')},
            'resources': data.get('resources') or {'available': False},
            'review': data.get('review') or {'enabled': False},
            'suppressed_alerts': data.get('suppressed_alerts', 0),
            'exposures': self._exposure_counts(),
            'alerts': {
                'total': alerts.get('total', 0),
                'unacknowledged': alerts.get('unacknowledged', 0),
                'per_minute': alerts.get('alerts_per_minute', 0),
                'by_severity': alerts.get('by_severity', {}),
            },
            'threat': {'label': label, 'colour': colour, 'score': round(float(score), 4)},
            'protocols': [{'name': n, 'count': c, 'fraction': round(f, 4)}
                          for n, c, f in presentation.protocol_breakdown(cap.get('protocols'))],
            'top_talkers': talkers_out,
            # CC BY 4.0: DB-IP must be credited wherever its data is shown.
            'geoip_attribution': geo.get_stats()['attribution'] if geo is not None else None,
            'network': self._network_rows(),
            'health': self._health(),
            'devices': {'total': devices.get('total_devices', 0),
                        'active_last_hour': devices.get('active_last_hour', 0)},
            'incidents_active': data.get('correlator', {}).get('active_incidents', 0),
            'ml': {'is_trained': bool(ml.get('is_trained')),
                   'baseline_samples': ml.get('baseline_samples', 0)},
        }, 'application/json'

    # ─── File scans ──────────────────────────────────────────────────────

    def _scan_sessions(self):
        if self._scans is None:
            from src.web_scan import ScanSessions
            self._scans = ScanSessions(self._make_analyzer)
        return self._scans

    def _make_analyzer(self):
        """A PcapAnalyzer of the scan's own, so it never clobbers the GUI's results."""
        from src.pcap_analyzer import PcapAnalyzer
        app = self.app
        return PcapAnalyzer(
            app.config,
            **{name: getattr(app, name, None) for name in (
                'ids_engine', 'threat_intel', 'ioc_scanner', 'alert_verifier',
                'net_env', 'forensics_db')})

    def _route_scan(self, params):
        return self._scan_sessions().get(_str_param(params, 'id')), 'application/json'

    def _uploads_allowed(self):
        """Uploads are parsed by a process running as Administrator: loopback only."""
        if not self.controls_allowed:
            raise RequestRefused(
                'Uploading files to scan is only available while the dashboard is '
                'bound to localhost. Use the desktop app, or the machine itself.')

    def _post_scan_new(self, params, body, length):
        self._uploads_allowed()
        return self._scan_sessions().create(), 201

    def _post_scan_upload(self, params, body, length):
        self._uploads_allowed()
        name = _str_param(params, 'name') or 'upload'
        stored = self._scan_sessions().add_file(_str_param(params, 'id'), name, body, length)
        return {'stored': stored}, 201

    def _post_scan_upload_batch(self, params, body, length):
        self._uploads_allowed()
        stored = self._scan_sessions().add_batch(_str_param(params, 'id'), body, length)
        return {'stored': stored}, 201

    def _post_scan_start(self, params, body, length):
        self._uploads_allowed()
        return self._scan_sessions().start(_str_param(params, 'id')), 202

    def _post_scan_cancel(self, params, body, length):
        return self._scan_sessions().cancel(_str_param(params, 'id')), 200

    def _route_syslog_devices(self, params):
        """What each device talked to, from the gateway's log (src/syslog_receiver.py)."""
        receiver = getattr(self.app, 'syslog', None)
        if receiver is None:
            return {'enabled': False, 'devices': [], 'days': []}, 'application/json'
        return {'enabled': receiver.enabled, 'status': receiver.status(),
                'days': receiver.days(), 'devices': receiver.devices()}, 'application/json'

    def _route_syslog_export(self, params):
        """One stored day of the gateway's log, as JSON lines: ?day=YYYY-MM-DD."""
        receiver = getattr(self.app, 'syslog', None)
        day = _str_param(params, 'day') or ''
        if receiver is None or day not in receiver.days():
            raise RequestRefused('No log stored for that day.', 404)
        return _FileBody(receiver.day_path(day)), 'application/x-ndjson; charset=utf-8'

    def _route_history(self, params):
        """Traffic rates for the charts: ?minutes= up to a week (src/metrics_history.py)."""
        history = getattr(self.app, 'metrics_history', None)
        minutes = _int_param(params, 'minutes', 60, 7 * 24 * 60)
        if history is None:
            return {'interval': 5, 'bucket_sec': 5, 'points': [], 'fields': []}, 'application/json'
        return history.series(minutes), 'application/json'

    def _route_rules(self, params):
        """Per rule: alerts, and how many people judged real or a false positive."""
        record = getattr(self.app.alert_manager, 'rule_record', None)
        return {'rules': record() if record is not None else []}, 'application/json'

    def _exposure_counts(self):
        exposures = getattr(self.app, 'exposures', None)
        return exposures.counts() if exposures is not None else None

    def _route_exposures(self, params):
        """Standing conditions, one per device and issue (src/exposures.py)."""
        exposures = getattr(self.app, 'exposures', None)
        return {'exposures': exposures.entries() if exposures is not None else [],
                'counts': self._exposure_counts(),
                'controls': self.controls_allowed}, 'application/json'

    def _post_exposure_state(self, params, body, length):
        """?id=&state=open|accepted|fixed. Accepted: never alerted again unless worse."""
        self._control(length)
        exposures = getattr(self.app, 'exposures', None)
        if exposures is None:
            raise RequestRefused('Exposures are not tracked here.', 404)
        try:
            entry = exposures.set_state(_str_param(params, 'id') or '',
                                        _str_param(params, 'state') or '')
        except KeyError:
            raise RequestRefused('No exposure with that id.', 404) from None
        except ValueError:
            raise RequestRefused('state must be open, accepted or fixed.', 400) from None
        return {'id': entry['id'], 'state': entry['state']}, 200

    def _route_sources(self, params):
        """Every threat data source and whether it is in use (src/data_sources.py)."""
        from src import data_sources
        return {'sources': data_sources.collect(self.app)}, 'application/json'

    def _route_scan_ignored(self, params):
        return {'ignored': self._scan_sessions().ignored()}, 'application/json'

    def _post_scan_ignore(self, params, body, length):
        """A JSON body, {"finding": {...from a report...}, "note": "..."}."""
        if not self.controls_allowed:
            self._control(0)                       # raises the loopback refusal
        if not 0 < length <= 64 * 1024:
            raise RequestRefused('Send the finding as a small JSON body.', 400)
        try:
            data = json.loads(body.read(length).decode('utf-8'))
        except (ValueError, UnicodeDecodeError):
            raise RequestRefused('That was not JSON.', 400) from None
        if not isinstance(data, dict):
            raise RequestRefused('Send a JSON object.', 400)
        self._scan_sessions().ignore(data.get('finding'), str(data.get('note', ''))[:200])
        return {'ignored': True}, 201

    def _post_scan_unignore(self, params, body, length):
        self._control(length)
        self._scan_sessions().unignore(_str_param(params, 'id'))
        return {'removed': True}, 200

    # ─── Controls ────────────────────────────────────────────────────────

    def _control(self, length):
        if not self.controls_allowed:
            raise RequestRefused(
                'Controls are only available while the dashboard is bound to '
                'localhost. Use the desktop app, or the machine itself.')
        if length:
            raise RequestRefused('This request takes no body.', 400)

    def _post_monitoring_start(self, params, body, length):
        self._control(length)
        if not self.app.start_monitoring():
            raise RequestRefused(
                getattr(self.app, 'last_start_error', '') or 'Monitoring did not start.',
                503)
        return {'monitoring': True}, 200

    def _post_monitoring_stop(self, params, body, length):
        self._control(length)
        self.app.stop_monitoring()
        return {'monitoring': False}, 200

    def _post_alert_ack(self, params, body, length):
        self._control(length)
        try:
            alert_id = int(_str_param(params, 'id') or '')
        except ValueError:
            raise RequestRefused('Which alert? Pass ?id=.', 400) from None
        if not self.app.alert_manager.acknowledge_alert(alert_id):
            raise RequestRefused('No alert with that id.', 404)
        return {'acknowledged': alert_id}, 200

    def _post_alerts_ack_all(self, params, body, length):
        self._control(length)
        self.app.alert_manager.acknowledge_all()
        return {'acknowledged': 'all'}, 200

    def _post_alert_verdict(self, params, body, length):
        """?id=&verdict=real|false_positive. A false positive stops that rule for that subject."""
        self._control(length)
        try:
            alert_id = int(_str_param(params, 'id') or '')
        except ValueError:
            raise RequestRefused('Which alert? Pass ?id=.', 400) from None
        verdict = _str_param(params, 'verdict')
        try:
            entry = self.app.record_verdict(alert_id, verdict)
        except KeyError:
            raise RequestRefused('No alert with that id.', 404) from None
        except ValueError:
            raise RequestRefused('verdict must be real or false_positive.', 400) from None
        except LookupError as e:
            raise RequestRefused(str(e), 409) from None
        return {'id': alert_id, 'verdict': verdict,
                'suppressing': entry and {
                    'rule_id': entry['rule_id'], 'kind': entry['kind'], 'value': entry['value'],
                    'subject': presentation.verdict_subject(entry['kind'], entry['value'])}}, 200

    def _verdict_store(self):
        whitelist = getattr(self.app, 'baseline_whitelist', None)
        return getattr(whitelist, 'confirmed', None)

    def _route_verdicts(self, params):
        """
        Every false-positive verdict in force: which rule it silences, and for
        what. A verdict silenced its rule for a whole registrable domain, for
        good, and nothing listed them or could take one back.
        """
        store = self._verdict_store()
        entries = store.entries() if store is not None else []
        return {'controls': self.controls_allowed, 'verdicts': [
            {'key': store.key(e.get('rule_id', ''), e.get('kind', ''), e.get('value', '')),
             'rule_id': e.get('rule_id', ''), 'kind': e.get('kind', ''),
             'value': e.get('value', ''), 'note': e.get('note', ''),
             'added': e.get('added') or 0, 'names_this_pc': bool(e.get('names_this_pc')),
             # In words, as the desktop window says it (src/presentation.py).
             'subject': presentation.verdict_subject(e.get('kind', ''), e.get('value', ''))}
            for e in reversed(entries)]}, 'application/json'

    def _post_verdict_remove(self, params, body, length):
        """?key= from /api/verdicts. The rule alerts for that subject again."""
        self._control(length)
        key = _str_param(params, 'key')
        store = self._verdict_store()
        if not key or store is None or not store.remove(key):
            raise RequestRefused('No such verdict.', 404)
        logger.info("A false-positive verdict was removed from the dashboard: %s", key)
        return {'removed': key}, 200

    # ─── Network audit ───────────────────────────────────────────────────

    def _route_audit(self, params):
        """What the Audit page needs: whether audits are on, the choices, the job."""
        from src import audit
        config = self.app.config
        job = audit.current_job()
        status = job.status() if job is not None else None
        report = job.report if job is not None and status['state'] in ('done', 'cancelled') else None
        return {
            'enabled': bool(config.get('audit', 'enabled', default=False)),
            'controls': self.controls_allowed,
            'choices': audit.local_networks(),
            'saved': audit.saved_networks(config),
            'job': status,
            'report': report,
        }, 'application/json'

    def _post_audit_start(self, params, body, length):
        """?network=CIDR (repeatable)&gentle=1. Audits are enabled in the desktop app."""
        self._control(length)
        from src import audit
        networks = [n for n in params.get('network', []) if n.strip()]
        gentle = (_str_param(params, 'gentle') or '') in ('1', 'true', 'yes')
        try:
            job = audit.start_audit(networks, gentle=gentle, config=self.app.config)
        except audit.AuditDisabled:
            raise RequestRefused(
                'Network audits are off. Turn them on in the desktop app: '
                'Settings → Network audit.', 403) from None
        except audit.AuditBusy as e:
            raise RequestRefused(str(e), 409) from None
        except audit.ScopeError as e:
            raise RequestRefused(str(e), 400) from None
        return job.status(), 202

    def _post_audit_cancel(self, params, body, length):
        self._control(length)
        from src import audit
        job = audit.current_job()
        if job is None:
            raise RequestRefused('No audit is running.', 409)
        job.cancel()
        return job.status(), 200

    def _post_review_bundle(self, params, body, length):
        self._control(length)
        try:
            result = self.app.build_review_bundle()
        except FileNotFoundError as e:
            raise RequestRefused(str(e), 409) from None
        return result, 201

    # ─── Routes ──────────────────────────────────────────────────────────

    def _route_index(self, params):
        data = self.app.get_dashboard_data()
        cap = data.get('capture', {})
        alerts = data.get('alerts', {})
        ml = data.get('ml', {})
        by_sev = alerts.get('by_severity', {})
        # Computed out of line: a multi-line expression inside an f-string needs
        # Python 3.12, and this project supports 3.11.
        threat = presentation.threat_level(
            data.get('ml_result', {}).get('anomaly_score', 0))[0]

        lines = [
            "NetSentinel — headless",
            "=" * 46,
            f"Uptime          {presentation.format_duration(time.time() - self.started_at)}",
            f"Monitoring      {'yes' if data.get('is_monitoring') else 'no'}",
            "",
            "Capture",
            f"  Packets       {presentation.format_number(cap.get('packets_captured', 0))}",
            f"  Rate          {cap.get('packets_per_sec', 0):.0f} pkt/s",
            f"  Bandwidth     {presentation.format_bytes(cap.get('bytes_per_sec', 0))}/s",
            f"  Flows         {cap.get('flows_active', 0)}",
            f"  Dropped       {presentation.format_number(cap.get('packets_dropped', 0))}",
            "",
            "Detection",
            f"  Alerts        {alerts.get('total', 0)} "
            f"(critical {by_sev.get('CRITICAL', 0)}, high {by_sev.get('HIGH', 0)})",
            f"  Unacked       {alerts.get('unacknowledged', 0)}",
            f"  Incidents     {data.get('correlator', {}).get('active_incidents', 0)}",
            f"  Devices       {data.get('device_learner', {}).get('total_devices', 0)}",
            "",
            "ML",
            f"  Trained       {'yes' if ml.get('is_trained') else 'no'}",
            f"  Baseline      {ml.get('baseline_samples', 0)} samples",
            f"  Threat level  {threat}",
            "",
            f"Dashboard: {self.url}",
            "Endpoints: " + "  ".join(sorted(self.routes)),
        ]
        return "\n".join(lines) + "\n", 'text/plain; charset=utf-8'

    def _route_health(self, params):
        running = bool(self.app.capture_engine.is_running)
        return {
            'status': 'ok' if running else 'idle',
            'monitoring': running,
            'uptime_sec': int(time.time() - self.started_at),
        }, 'application/json'

    def _route_status(self, params):
        data = self.app.get_dashboard_data()
        # score_history is a per-second time series; too large for a status call.
        data.pop('score_history', None)
        return data, 'application/json'

    def _route_alerts(self, params):
        """
        ?limit= (up to MAX_ALERT_LIMIT) and ?offset=, newest first, of the
        alerts matching ?severity=, ?category=, ?q= (searched in the alert and
        its evidence), ?open=1 (not acknowledged), ?since= and ?until= (epoch
        seconds). Over every alert stored: it used to look only at the newest
        1,000 of up to 5,000, so an older one could not be found.
        """
        limit = _int_param(params, 'limit', default=50, maximum=MAX_ALERT_LIMIT)
        offset = _int_param(params, 'offset', default=0, maximum=10 ** 9, minimum=0)
        stored = self.app.alert_manager.get_alerts(limit=10 ** 9)
        matching = presentation.filter_alerts(
            stored, category=_str_param(params, 'category'),
            search=_str_param(params, 'q'),
            acknowledged=False if _str_param(params, 'open') in ('1', 'true') else None,
            since=_float_param(params, 'since'), until=_float_param(params, 'until'))
        by_severity = presentation.summarise_alert_counts(matching)
        matching = presentation.sort_alerts(presentation.filter_alerts(
            matching, severity=_str_param(params, 'severity')))
        alerts = matching[offset:offset + limit]
        return {
            'count': len(alerts),
            'total': len(matching),
            'stored': len(stored),
            'counts_by_severity': presentation.summarise_alert_counts(alerts),
            # Of everything the search matches, whatever severity is chosen:
            # what the page's severity buttons count.
            'matching_by_severity': by_severity,
            'alerts': [a.to_dict() for a in alerts],
        }, 'application/json'

    def _route_alert_capture(self, params):
        """
        ?id=: the traffic saved around that alert, as a capture file for
        Wireshark. Loopback only, like the controls: it is raw traffic, and
        can hold what the alerts themselves show masked.
        """
        if not self.controls_allowed:
            raise RequestRefused('Captures are only served while the dashboard is bound '
                                 'to localhost.')
        try:
            alert = self.app.alert_manager.get_alert(int(_str_param(params, 'id') or ''))
        except ValueError:
            raise RequestRefused('Which alert? Pass ?id=.', 400) from None
        path = ((getattr(alert, 'evidence', None) or {}).get('packet_capture')
                if alert is not None else None)
        if not path or not isinstance(path, str):
            raise RequestRefused('No capture was saved for that alert.', 404)
        # Only from the folders alert captures are written to, wherever the
        # stored alert says its file is.
        roots = [getattr(getattr(self.app, 'pcap_writer', None), 'alert_dir', None),
                 getattr(getattr(self.app, 'review', None), 'snippet_dir', None)]
        real = os.path.realpath(path)
        inside = any(root and os.path.dirname(real) == os.path.realpath(root) for root in roots)
        if not inside or not os.path.isfile(real):
            raise RequestRefused('That capture is no longer there.', 404)
        return _FileBody(real), 'application/vnd.tcpdump.pcap'

    def _route_incidents(self, params):
        limit = _int_param(params, 'limit', default=25, maximum=200)
        correlator = self.app.alert_correlator
        incidents = []
        for incident in list(getattr(correlator, '_all_incidents', []))[-limit:]:
            to_dict = getattr(incident, 'to_dict', None)
            incidents.append(to_dict() if to_dict else str(incident))
        incidents.reverse()
        return {
            'count': len(incidents),
            'stats': correlator.get_stats(),
            'incidents': incidents,
        }, 'application/json'

    def _route_devices(self, params):
        summary = self.app.device_learner.get_summary()
        # The UniFi console's names, when it is configured (src/unifi.py); else
        # the name the device gave itself (DHCP, mDNS, LLMNR, NetBIOS), which
        # stays in 'hostname' either way.
        unifi = getattr(self.app, 'unifi', None)
        consoles = unifi is not None and unifi.count
        for device in summary.get('devices', []):
            client = consoles and unifi.client_for(ip=device.get('ip'), mac=device.get('mac'))
            if client:
                device['name'] = client['name']
                device['connection'] = client['connection']
            elif device.get('hostname') and device['hostname'] != '—':
                device['name'] = device['hostname']
        return summary, 'application/json'

    def _route_metrics(self, params):
        """Prometheus text exposition, so this can be scraped like anything else."""
        data = self.app.get_dashboard_data()
        cap = data.get('capture', {})
        alerts = data.get('alerts', {})
        ml = data.get('ml', {})
        by_sev = alerts.get('by_severity', {})

        lines = []

        def metric(name, value, help_text, kind='gauge', labels=''):
            lines.append(f"# HELP netsentinel_{name} {help_text}")
            lines.append(f"# TYPE netsentinel_{name} {kind}")
            lines.append(f"netsentinel_{name}{labels} {value}")

        metric('up', 1 if self.app.capture_engine.is_running else 0,
               'Whether packet capture is running.')
        metric('packets_captured_total', int(cap.get('packets_captured', 0)),
               'Packets observed since start.', 'counter')
        metric('packets_dropped_total', int(cap.get('packets_dropped', 0)),
               'Packets dropped before analysis.', 'counter')
        metric('bytes_captured_total', int(cap.get('bytes_captured', 0)),
               'Bytes observed since start.', 'counter')
        metric('packets_per_second', round(cap.get('packets_per_sec', 0), 2),
               'Current packet rate.')
        metric('flows_active', int(cap.get('flows_active', 0)),
               'Flows currently tracked.')
        metric('alerts_total', int(alerts.get('total', 0)),
               'Alerts raised since start.', 'counter')
        metric('alerts_unacknowledged', int(alerts.get('unacknowledged', 0)),
               'Alerts not yet acknowledged.')

        lines.append("# HELP netsentinel_alerts_by_severity Alerts by severity.")
        lines.append("# TYPE netsentinel_alerts_by_severity counter")
        for level in ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'):
            lines.append(f'netsentinel_alerts_by_severity{{severity="{level}"}} '
                         f'{int(by_sev.get(level, 0))}')

        metric('incidents_active', int(data.get('correlator', {}).get('active_incidents', 0)),
               'Correlated incidents currently open.')
        metric('devices_known', int(data.get('device_learner', {}).get('total_devices', 0)),
               'Devices discovered on the local network.')
        metric('ml_trained', 1 if ml.get('is_trained') else 0,
               'Whether the anomaly model has been trained.')
        metric('ml_baseline_samples', int(ml.get('baseline_samples', 0)),
               'Samples in the statistical baseline.')
        metric('anomaly_score', round(data.get('ml_result', {}).get('anomaly_score', 0), 4),
               'Most recent combined anomaly score.')
        metric('uptime_seconds', int(time.time() - self.started_at),
               'Seconds since the API started.')
        metric('capture_sample_rate', int(cap.get('sample_rate', 1) or 1),
               'Under load, 1 in this many packets is analysed (1 = all).')
        res = data.get('resources') or {}
        if res.get('available'):
            metric('process_cpu_percent', res['cpu_percent'],
                   "This process's share of the machine's CPU.")
            metric('process_resident_memory_bytes', int(res['rss_bytes']),
                   'Resident memory of this process.')

        return "\n".join(lines) + "\n", 'text/plain; version=0.0.4; charset=utf-8'


def _int_param(params, name, default, maximum, minimum=1):
    values = params.get(name)
    if not values:
        return default
    try:
        return max(minimum, min(int(values[0]), maximum))
    except (TypeError, ValueError):
        return default


def _float_param(params, name):
    """A finite number, or None when absent or not one."""
    values = params.get(name)
    try:
        value = float(values[0]) if values else None
    except (TypeError, ValueError):
        return None
    return value if value is not None and math.isfinite(value) else None


def _str_param(params, name):
    values = params.get(name)
    if not values or not values[0]:
        return None
    return values[0].strip().upper() if name == 'severity' else values[0].strip()


def _stop_on_sigterm():
    """Off Windows, SIGTERM (systemd stopping the service) is a clean stop, as
    Ctrl-C is; by default it ended the process with nothing saved. Returns the
    handler it replaced, or None."""
    import signal
    if os.name == 'nt' or threading.current_thread() is not threading.main_thread():
        return None
    try:
        return signal.signal(signal.SIGTERM,
                             lambda signum, frame: shutdown.request('SIGTERM'))
    except (ValueError, OSError):
        return None


def _restore_sigterm(previous):
    if previous is None:
        return
    import signal
    try:
        signal.signal(signal.SIGTERM, previous)
    except (ValueError, OSError):
        pass


def run_headless(app, host='127.0.0.1', port=DEFAULT_PORT, serve_api=True):
    """
    Start monitoring with no GUI and block until interrupted.

    Returns the exit code the process should use.
    """
    server = None
    try:
        if not app.start_monitoring():
            logger.error(
                "%s Packet capture needs Administrator on Windows, root or "
                "CAP_NET_RAW on Linux.",
                getattr(app, 'last_start_error', '') or "Capture failed to start.")
            return 1

        if serve_api:
            server = HeadlessServer(app, host=host, port=port)
            server.start()
            logger.info("Dashboard: %s  Metrics: %sapi/metrics", server.url, server.url)
            # To the console only: the log file is readable by other programs.
            print(f"Open the dashboard with this link (keep it to yourself):\n"
                  f"  {server.open_url(reusable=True)}", flush=True)

        logger.info("Running headless. Press Ctrl-C to stop.")
        previous = _stop_on_sigterm()
        try:
            while not shutdown.requested.is_set():
                time.sleep(1)
        finally:
            _restore_sigterm(previous)
        return 0
    except KeyboardInterrupt:
        logger.info("Interrupted — shutting down.")
        return 0
    finally:
        if server is not None:
            server.stop()
        try:
            app.stop_monitoring()
        except Exception as e:
            logger.error("Error during shutdown: %s", e)

"""
The dashboard opens only from NetSentinel.
==========================================
The outside review of 2026-11-14 (N1): GET / handed the page, with the token
in it, to anything that sent a loopback Host header, so any program on this
PC, of any account and without rights, could fetch the token and use every
control of a process running as Administrator: stop monitoring, mark alerts
false (which silences the rule), accept exposures, start an audit. Every GET
needed only the Host header. Off loopback the page and token went to anyone
who could reach the port, and the upload routes were not behind the loopback
check.

Now the session is a cookie that only a link the app opens hands out; the
page never carries the token; uploads are loopback only.

The review of 2026-12-16: that cookie alone read every route and fetched the
token from /api/session, and a browser sends a cookie to every port on
127.0.0.1, so any other local server the owner's browser visited held the
whole session. Now every route needs the token as well, and the token comes
only from the page a link answers with, once.
"""

import json
import os
import sys
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from test_headless import _ApiTestCase  # noqa: E402


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, cookie=None, token=None):
    """(status, headers, body) without following a redirect, as another program would."""
    opener = urllib.request.build_opener(_NoRedirect)
    headers = {'Cookie': cookie} if cookie else {}
    if token:
        headers['X-NetSentinel-Token'] = token
    request = urllib.request.Request(url, headers=headers)
    try:
        with opener.open(request, timeout=5) as r:
            return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()


class TestAnotherProgram(_ApiTestCase):
    """What a program on this PC gets by asking the port, with no link from the app."""

    def test_the_page_says_to_open_it_from_netsentinel_and_carries_nothing(self):
        status, headers, body = fetch(self.base + '/')
        self.assertEqual(status, 401)
        self.assertIn('Open the dashboard from NetSentinel', body)
        self.assertNotIn(self.server.token, body)
        self.assertNotIn(self.server.session, body)
        self.assertNotIn('Set-Cookie', headers)

    def test_no_data_route_answers(self):
        from src.headless import SESSION_REFUSED
        for path in ('/api/session', '/api/alerts', '/api/overview', '/api/exposures',
                     '/api/devices', '/api/status', '/status.txt', '/api/unifi-logs/devices'):
            with self.subTest(path=path):
                status, _, body = fetch(self.base + path)
                self.assertEqual(status, 401)
                self.assertEqual(json.loads(body)['error'], SESSION_REFUSED)

    def test_no_control_answers_even_with_the_token(self):
        """Guessing or stealing the token is not enough without the cookie."""
        for path in ('/api/monitoring/stop', '/api/alerts/ack-all', '/api/scan/new'):
            with self.subTest(path=path):
                status, _ = self.post(path, session=False)
                self.assertEqual(status, 401)
        self.assertTrue(self.app.capture_engine.is_running)

    def test_a_wrong_cookie_or_key_is_refused(self):
        from src.headless import SESSION_COOKIE
        self.assertEqual(fetch(self.base + '/api/alerts', f'{SESSION_COOKIE}=guess')[0], 401)
        self.assertEqual(fetch(self.base + '/api/alerts', 'malformed;;==')[0], 401)
        self.assertEqual(fetch(self.base + '/open?key=guess')[0], 403)
        self.assertEqual(fetch(self.base + '/open')[0], 403)

    def test_health_metrics_and_the_scripts_need_no_session(self):
        for path in ('/health', '/api/metrics', '/static/app.js', '/static/open.js',
                     '/static/style.css'):
            with self.subTest(path=path):
                self.assertEqual(fetch(self.base + path)[0], 200)


class TestALinkFromTheApp(_ApiTestCase):

    def open(self, url):
        """(the link's page, the cookie it set), as the browser gets them."""
        status, headers, body = fetch(url)
        self.assertEqual(status, 200)
        return body, headers['Set-Cookie']

    def test_it_sets_a_strict_http_only_session_and_hands_its_page_the_token(self):
        body, cookie = self.open(self.server.open_url('#audit'))
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Strict', cookie)
        # The link's page carries the token for its script, which goes on to /
        # keeping the link's #audit.
        self.assertIn(f'<meta name="netsentinel-token" content="{self.server.token}">', body)
        self.assertIn('<script src="/static/open.js"', body)
        session = cookie.split(';')[0]
        self.assertEqual(fetch(self.base + '/', session)[0], 200)
        status, _, answer = fetch(self.base + '/api/session', session, self.server.token)
        self.assertEqual((status, json.loads(answer)), (200, {'controls': True}))

    def test_the_links_script_keeps_the_token_and_opens_the_dashboard(self):
        from src import headless
        with open(os.path.join(headless.WEBUI_DIR, 'open.js'), encoding='utf-8') as f:
            script = f.read()
        self.assertIn("localStorage.setItem('netsentinel-token'", script)
        self.assertIn("location.replace('/' + location.hash)", script)
        with open(os.path.join(headless.WEBUI_DIR, 'app.js'), encoding='utf-8') as f:
            page = f.read()
        self.assertIn("localStorage.getItem('netsentinel-token')", page)
        # Sent with every request, not only POSTs.
        self.assertIn("{ 'X-NetSentinel-Token': token }", page)

    def test_a_link_works_once(self):
        url = self.server.open_url()
        self.open(url)
        self.assertEqual(fetch(url)[0], 403)

    def test_a_link_left_unused_expires(self):
        from src import headless
        url = self.server.open_url()
        later = time.monotonic() + headless.OPEN_LINK_SECONDS + 1
        with mock.patch.object(headless.time, 'monotonic', return_value=later):
            self.assertEqual(fetch(url)[0], 403)

    def test_headless_has_a_link_that_works_again(self):
        """Printed to its console once; nobody can click a new one there."""
        url = self.server.open_url(reusable=True)
        self.open(url)
        self.open(url)

    def test_another_processs_session_does_not_open_this_one(self):
        from src.headless import SESSION_COOKIE, HeadlessServer
        other = HeadlessServer(self.app)
        self.assertEqual(fetch(self.base + '/api/alerts', f'{SESSION_COOKIE}={other.session}')[0],
                         401)

    def test_the_desktop_app_opens_the_link_not_the_bare_address(self):
        gui = _test_support.import_gui(self)
        g = gui.NetSentinelGUI.__new__(gui.NetSentinelGUI)
        g.app = type('App', (), {'web_server': self.server})()
        with mock.patch('webbrowser.open') as opened:
            g._open_dashboard('#audit')
        [url] = opened.call_args[0]
        self.assertIn('/open?key=', url)
        self.assertTrue(url.endswith('#audit'))
        self.open(url)

    def test_headless_prints_the_link_to_the_console_not_the_log(self):
        import io
        from contextlib import redirect_stdout
        from src import headless

        class _App:
            last_start_error = ''

            def start_monitoring(self):
                return True

            def stop_monitoring(self):
                pass

        out = io.StringIO()
        with redirect_stdout(out), mock.patch.object(headless, 'DEFAULT_PORT', 0), \
                mock.patch.object(headless.time, 'sleep', side_effect=KeyboardInterrupt), \
                self.assertLogs('NetSentinel.Headless', level='INFO') as logs:
            self.assertEqual(headless.run_headless(_App(), port=0), 0)
        self.assertIn('/open?key=', out.getvalue())
        self.assertFalse(any('key=' in line for line in logs.output))


class TestTheCookieAloneIsNotASession(_ApiTestCase):
    """
    What another server on 127.0.0.1 holds once the owner's browser has visited
    it: the cookie, which browsers send to every port of an address.
    """

    @property
    def cookie(self):
        from src.headless import SESSION_COOKIE
        return f'{SESSION_COOKIE}={self.server.session}'

    def test_it_reads_no_data(self):
        from src.headless import TOKEN_REFUSED
        for path in ('/api/alerts', '/api/overview', '/api/exposures', '/api/devices',
                     '/api/status', '/status.txt', '/api/unifi-logs/devices', '/api/session'):
            with self.subTest(path=path):
                status, _, body = fetch(self.base + path, self.cookie)
                self.assertEqual(status, 403)
                self.assertEqual(json.loads(body)['error'], TOKEN_REFUSED)
                self.assertNotIn(self.server.token, body)

    def test_nothing_it_can_fetch_carries_the_token(self):
        for path in ('/', '/static/app.js', '/static/open.js', '/health', '/api/metrics'):
            with self.subTest(path=path):
                self.assertNotIn(self.server.token, fetch(self.base + path, self.cookie)[2])
        # And a used link answers nothing again.
        url = self.server.open_url()
        fetch(url)
        status, _, body = fetch(url, self.cookie)
        self.assertEqual(status, 403)
        self.assertNotIn(self.server.token, body)

    def test_it_uses_no_control_and_gets_no_ticket(self):
        for path in ('/api/monitoring/stop', '/api/alerts/ack-all', '/api/ticket'):
            with self.subTest(path=path):
                status, _ = self.post(path, token='')
                self.assertEqual(status, 403)
        self.assertTrue(self.app.capture_engine.is_running)

    def test_the_token_alone_is_not_one_either(self):
        self.assertEqual(fetch(self.base + '/api/alerts', token=self.server.token)[0], 401)

    def test_with_both_the_page_reads_and_controls(self):
        self.assertEqual(fetch(self.base + '/api/alerts', self.cookie, self.server.token)[0], 200)
        self.assertEqual(self.post('/api/alerts/ack-all')[0], 200)


class TestDownloadTickets(_ApiTestCase):
    """A download the browser makes by address cannot send the token header."""

    @property
    def cookie(self):
        from src.headless import SESSION_COOKIE
        return f'{SESSION_COOKIE}={self.server.session}'

    def ticket(self):
        status, body = self.post('/api/ticket')
        self.assertEqual(status, 200)
        return json.loads(body)['ticket']

    def test_a_ticket_stands_in_for_the_token_once(self):
        url = f'{self.base}/api/alerts?ticket={self.ticket()}'
        self.assertEqual(fetch(url, self.cookie)[0], 200)
        self.assertEqual(fetch(url, self.cookie)[0], 403)

    def test_it_still_needs_the_cookie(self):
        self.assertEqual(fetch(f'{self.base}/api/alerts?ticket={self.ticket()}')[0], 401)

    def test_a_made_up_or_old_ticket_is_refused(self):
        from src import headless
        self.assertEqual(fetch(self.base + '/api/alerts?ticket=guess', self.cookie)[0], 403)
        url = f'{self.base}/api/alerts?ticket={self.ticket()}'
        later = time.monotonic() + headless.TICKET_SECONDS + 1
        with mock.patch.object(headless.time, 'monotonic', return_value=later):
            self.assertEqual(fetch(url, self.cookie)[0], 403)


class TestOffLoopback(_ApiTestCase):

    def test_uploads_are_refused_off_loopback(self):
        """Parsed by a process running as Administrator; called directly, so no
        test binds a public address."""
        from src.headless import HeadlessServer, RequestRefused
        public = HeadlessServer(self.app, host='0.0.0.0', port=0)
        for route in (public._post_scan_new, public._post_scan_upload,
                      public._post_scan_upload_batch, public._post_scan_start):
            with self.subTest(route=route.__name__), self.assertRaises(RequestRefused) as ctx:
                route({'id': ['x'], 'name': ['a.txt']}, None, 0)
            self.assertEqual(ctx.exception.status, 403)


if __name__ == '__main__':
    unittest.main()

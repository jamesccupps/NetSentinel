"""
Notifications that leave the PC.
================================
Off by default; to the owner's own webhook or mailbox only; severity, rule
and title unless details are asked for; the webhook's address and the mail
password never in a log line or an error; https unless on this network; no
redirect followed; a flood of alerts is not a flood of messages.

Nothing here touches the internet: the webhook is a fake opener, or a server
on 127.0.0.1 for the redirect case.
"""

import http.server
import json
import os
import sys
import threading
import time
import unittest
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src import notify  # noqa: E402
from src.config import DEFAULT_CONFIG  # noqa: E402
from src.ids_engine import Alert, Severity  # noqa: E402

HOOK = 'https://ntfy.example.net/dummy-topic-not-a-real-one'


class _Config:
    def __init__(self, **values):
        self.values = dict(DEFAULT_CONFIG['notify'], **values)

    def get(self, section, key, default=None):
        return self.values.get(key, default) if section == 'notify' else default


class _Opener:
    """Records what would have been sent; answers 200 or raises what it is given."""

    def __init__(self, error=None, status=200):
        self.requests, self.error, self.status = [], error, status

    def open(self, request, timeout=None):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        opener = self

        class _Response:
            status = opener.status

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        return _Response()


def alert(severity=Severity.HIGH, title='Port Scan Detected'):
    return Alert('PORT-SCAN', severity, title, '192.168.10.66 scanned 40 ports on 192.168.10.5',
                 src_ip='192.168.10.66', dst_ip='192.168.10.5', category='Reconnaissance')


def notifier(opener=None, **settings):
    settings.setdefault('enabled', True)
    settings.setdefault('webhook_url', HOOK)
    return notify.Notifier(_Config(**settings), opener=opener or _Opener())


def body(request):
    return json.loads(request.data.decode('utf-8'))


class TestOffUntilAsked(unittest.TestCase):

    def test_it_is_off_by_default_and_sends_nothing(self):
        self.assertIs(DEFAULT_CONFIG['notify']['enabled'], False)
        self.assertEqual(DEFAULT_CONFIG['notify']['webhook_url'], '')
        opener = _Opener()
        n = notify.Notifier(_Config(webhook_url=HOOK), opener=opener)
        self.assertFalse(n.submit(alert(Severity.CRITICAL)))
        self.assertEqual(opener.requests, [])

    def test_on_with_nowhere_to_send_it_sends_nothing(self):
        n = notifier(webhook_url='')
        self.assertFalse(n.wants(alert(Severity.CRITICAL)))

    def test_only_alerts_at_or_above_the_chosen_level(self):
        n = notifier()                                       # HIGH by default
        self.assertFalse(n.wants(alert(Severity.MEDIUM)))
        self.assertTrue(n.wants(alert(Severity.HIGH)))
        self.assertTrue(notifier(min_severity='low').wants(alert(Severity.LOW)))
        self.assertFalse(notifier(min_severity='nonsense').wants(alert(Severity.MEDIUM)))

    def test_the_alert_store_hands_alerts_over(self):
        from src.alerts import AlertManager
        manager = AlertManager(_test_support.reset_config())
        seen = []
        manager.notifier = type('N', (), {'submit': lambda self, a: seen.append(a)})()
        a = alert()
        manager.add_alert(a)
        self.assertEqual(seen, [a])


class TestWhatLeavesThePC(unittest.TestCase):

    def test_by_default_no_address_or_name_from_the_network(self):
        opener = _Opener()
        n = notifier(opener)
        n._deliver(n.message(alert()))
        sent = opener.requests[0].data.decode('utf-8')
        self.assertIn('PORT-SCAN', sent)
        self.assertIn('Port Scan Detected', sent)
        self.assertNotIn('192.168.10', sent)
        self.assertIn('Open NetSentinel for the details', sent)

    def test_details_only_when_the_owner_turned_them_on(self):
        opener = _Opener()
        n = notifier(opener, include_details=True)
        n._deliver(n.message(alert()))
        sent = body(opener.requests[0])
        self.assertEqual((sent['src_ip'], sent['dst_ip']), ('192.168.10.66', '192.168.10.5'))
        self.assertIn('scanned 40 ports', sent['description'])

    def test_json_names_severity_rule_title_and_time(self):
        opener = _Opener()
        n = notifier(opener, label='office PC')
        n._deliver(n.message(alert(Severity.CRITICAL)))
        sent = body(opener.requests[0])
        self.assertEqual((sent['app'], sent['severity'], sent['rule'], sent['from']),
                         ('NetSentinel', 'CRITICAL', 'PORT-SCAN', 'office PC'))
        self.assertRegex(sent['time'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
        self.assertEqual(opener.requests[0].get_method(), 'POST')

    def test_ntfy_gets_plain_text_and_a_priority(self):
        opener = _Opener()
        n = notifier(opener, webhook_format='ntfy')
        n._deliver(n.message(alert(Severity.CRITICAL)))
        request = opener.requests[0]
        self.assertEqual(request.get_header('Priority'), '5')
        self.assertTrue(request.data.decode('utf-8').startswith('Port Scan Detected (PORT-SCAN)'))

    def test_discord_and_slack_get_their_own_shape(self):
        for fmt, key in (('discord', 'content'), ('slack', 'text')):
            with self.subTest(fmt=fmt):
                opener = _Opener()
                n = notifier(opener, webhook_format=fmt)
                n._deliver(n.message(alert()))
                self.assertIn('Port Scan Detected', body(opener.requests[0])[key])

    def test_a_title_from_the_network_cannot_add_a_header(self):
        opener = _Opener()
        n = notifier(opener, webhook_format='ntfy')
        n._deliver(n.message(alert(title='x\r\nX-Injected: 1')))
        request = opener.requests[0]
        self.assertNotIn('X-injected', dict(request.header_items()))
        self.assertEqual(request.get_header('Title'), 'NetSentinel: HIGH')


class TestWhereItMayGo(unittest.TestCase):

    def test_https_anywhere_and_http_only_on_this_network(self):
        ok = ['https://hooks.example.com/x', 'http://192.168.10.9:8123/api/webhook/x',
              'http://homeassistant.local:8123/api/webhook/x', 'http://127.0.0.1:8080/x',
              'http://nas/x']
        bad = ['http://hooks.example.com/x', 'ftp://example.com/x', 'example.com/x', '',
               'http://93.184.216.34/x', 'https:///nohost']
        for url in ok:
            with self.subTest(url=url):
                self.assertEqual(notify.webhook_problem(url), '')
        for url in bad:
            with self.subTest(url=url):
                self.assertNotEqual(notify.webhook_problem(url), '')

    def test_plain_http_to_the_internet_sends_nothing(self):
        opener = _Opener()
        n = notifier(opener, webhook_url='http://hooks.example.com/secret-path')
        self.assertFalse(n._deliver(n.message(alert())))
        self.assertEqual(opener.requests, [])
        self.assertNotIn('secret-path', n.stats['last_error'])

    def test_a_redirect_is_not_followed(self):
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(self.path)
                self.rfile.read(int(self.headers.get('Content-Length') or 0))
                self.send_response(302)
                self.send_header('Location', f'http://127.0.0.1:{server.server_port}/elsewhere')
                self.send_header('Content-Length', '0')
                self.end_headers()

            def do_GET(self):
                seen.append('GET ' + self.path)
                self.send_response(200)
                self.send_header('Content-Length', '0')
                self.end_headers()

            def log_message(self, *a):
                pass
        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        n = notify.Notifier(_Config(enabled=True,
                                    webhook_url=f'http://127.0.0.1:{server.server_port}/hook'))
        self.assertFalse(n._deliver(n.message(alert())))
        self.assertEqual(seen, ['/hook'])
        self.assertIn('302', n.stats['last_error'])


class TestTheAddressAndPasswordStayOutOfLogs(unittest.TestCase):

    def test_a_failure_is_named_by_kind_not_by_its_text(self):
        error = urllib.error.URLError(f'could not reach {HOOK}')
        n = notifier(_Opener(error=error))
        with self.assertLogs('NetSentinel.Notify', level='WARNING') as logs:
            self.assertFalse(n._deliver(n.message(alert())))
        for text in logs.output + [n.stats['last_error'], n.send_test()]:
            self.assertNotIn('dummy-topic', text)
            self.assertNotIn('ntfy.example.net', text)
        self.assertIn('could not connect', n.stats['last_error'])

    def test_a_refusal_by_the_server_gives_its_status(self):
        n = notifier(_Opener(error=urllib.error.HTTPError(HOOK, 403, 'Forbidden', {}, None)))
        with self.assertLogs('NetSentinel.Notify', level='WARNING'):
            n._deliver(n.message(alert()))
        self.assertEqual(n.stats['last_error'], 'webhook: the server answered 403')

    def test_status_for_the_page_holds_no_address(self):
        n = notifier(email_to='owner@example.com', smtp_password='dummy-password')
        text = json.dumps(n.status())
        for secret in ('dummy-topic', 'ntfy.example.net', 'dummy-password', 'owner@example.com'):
            self.assertNotIn(secret, text)
        self.assertEqual(n.status()['channels'], ['webhook', 'email'])

    def test_a_mail_failure_does_not_repeat_the_login(self):
        class _Smtp:
            def __init__(self, *a, **kw):
                pass

            def starttls(self, **kw):
                pass

            def login(self, user, password):
                raise RuntimeError(f'535 bad credentials for {user} / {password}')

            def quit(self):
                pass
        n = notify.Notifier(_Config(enabled=True, email_to='owner@example.com',
                                    smtp_host='mail.example.com', smtp_user='owner@example.com',
                                    smtp_password='dummy-password'), smtp=_Smtp)
        with self.assertLogs('NetSentinel.Notify', level='WARNING') as logs:
            self.assertFalse(n._deliver(n.message(alert())))
        for text in logs.output + [n.stats['last_error']]:
            self.assertNotIn('dummy-password', text)
            self.assertNotIn('owner@example.com', text)


class TestEmail(unittest.TestCase):

    def mailer(self, **settings):
        sent = []

        class _Smtp:
            def __init__(self, host, port, timeout=None):
                sent.append(('connect', host, port))

            def starttls(self, **kw):
                sent.append(('starttls',))

            def login(self, user, password):
                sent.append(('login', user))

            def send_message(self, mail):
                sent.append(('mail', mail['To'], mail['Subject'], mail.get_content()))

            def quit(self):
                sent.append(('quit',))
        settings = dict(dict(enabled=True, webhook_url='', email_to='owner@example.com',
                             smtp_host='mail.example.com', smtp_user='owner@example.com',
                             smtp_password='dummy-password'), **settings)
        return notify.Notifier(_Config(**settings), smtp=_Smtp), sent

    def test_it_is_sent_encrypted_with_the_login(self):
        n, sent = self.mailer()
        self.assertTrue(n._deliver(n.message(alert())))
        self.assertEqual([step[0] for step in sent], ['connect', 'starttls', 'login', 'mail', 'quit'])
        _, to, subject, text = sent[3]
        self.assertEqual((to, subject), ('owner@example.com', 'NetSentinel: HIGH'))
        self.assertNotIn('192.168.10', text)

    def test_unencrypted_mail_only_to_a_server_on_this_network(self):
        n, sent = self.mailer(smtp_security='none')
        with self.assertLogs('NetSentinel.Notify', level='WARNING'):
            self.assertFalse(n._deliver(n.message(alert())))
        self.assertEqual(sent, [])
        n, sent = self.mailer(smtp_security='none', smtp_host='192.168.10.9', smtp_user='')
        self.assertTrue(n._deliver(n.message(alert())))
        self.assertEqual([step[0] for step in sent], ['connect', 'mail', 'quit'])


class TestAFloodOfAlerts(unittest.TestCase):

    def test_the_hourly_limit_holds_and_says_so_once(self):
        opener = _Opener()
        clock = [1_700_000_000.0]
        n = notify.Notifier(_Config(enabled=True, webhook_url=HOOK, max_per_hour=3),
                            opener=opener, clock=lambda: clock[0])
        for _ in range(10):
            n._send_limited(n.message(alert()))
        self.assertEqual(len(opener.requests), 4)            # three alerts and one "no more"
        self.assertIn('not being sent', opener.requests[-1].data.decode('utf-8'))
        self.assertEqual(n.stats['held_back'], 7)
        clock[0] += 3601
        n._send_limited(n.message(alert()))
        self.assertEqual(len(opener.requests), 5)

    def test_submit_only_queues_and_a_worker_sends(self):
        opener = _Opener()
        n = notifier(opener)
        began = time.perf_counter()
        self.assertTrue(n.submit(alert()))
        self.assertLess(time.perf_counter() - began, 0.5)
        deadline = time.time() + 5
        while not opener.requests and time.time() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(opener.requests), 1)

    def test_a_full_queue_drops_and_counts_rather_than_blocking(self):
        n = notifier()
        n._ensure_worker = lambda: None                      # nothing drains it
        for _ in range(notify.QUEUE_MAX + 5):
            n.submit(alert())
        self.assertEqual(n.stats['held_back'], 5)

    def test_one_channel_working_does_not_hide_the_other_failing(self):
        class _Smtp:
            def __init__(self, *a, **kw):
                pass

            def starttls(self, **kw):
                pass

            def send_message(self, mail):
                pass

            def quit(self):
                pass
        n = notify.Notifier(_Config(enabled=True, webhook_url=HOOK, email_to='owner@example.com',
                                    smtp_host='mail.example.com'),
                            opener=_Opener(error=urllib.error.URLError('down')), smtp=_Smtp)
        with self.assertLogs('NetSentinel.Notify', level='WARNING'):
            self.assertFalse(n._deliver(n.message(alert())))
        self.assertEqual(n.stats['last_error'], 'webhook: could not connect')
        self.assertEqual((n.stats['sent'], n.stats['failed']), (1, 1))

    def test_the_test_button_reports_what_happened(self):
        opener = _Opener()
        self.assertEqual(notifier(opener).send_test(), '')
        self.assertIn('This is a test', opener.requests[0].data.decode('utf-8'))
        self.assertIn('first', notifier(webhook_url='').send_test())


if __name__ == '__main__':
    unittest.main()

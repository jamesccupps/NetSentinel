"""
No packet may make a pattern slow.
==================================
Forensics runs regular expressions over payloads that anyone on the network
can send, and Python's `re` holds the interpreter while it works: while one
search runs, capture, the dashboard and the window all stand still.

Two patterns for the parking protocol, `<SenderId>\\s*([^<]+)\\s*</SenderId>`
and the same for AccountId, took time that grew with the cube of a run of
spaces: 0.3 s for 800 of them, hours for a full datagram. The header patterns
(`User-Agent:\\s*(.+?)(?:\\r?\\n)` and nine like it) grew with the square: 33 s
for one 64 KB payload of "User-Agent:" and spaces with no line end.

The guard at the end runs every pattern forensics holds over hostile payloads
of up to 64 KB, so a new slow pattern fails here and not on someone's network.
Every payload is made up.
"""

import ast
import os
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from test_third_review import T0, http_get, tcp, udp  # noqa: E402

PC = '192.168.10.32'
NAS = '192.168.10.21'
GATE = '192.168.10.90'
SITE = '203.0.113.80'
# Public, as test_masking has them: the cookie check skips private
# destinations, and Python counts the documentation ranges as private.
PUBLIC_SITE, VISITOR = '93.184.216.34', '93.184.216.35'

# Seconds for one search of 64 KB. A pattern that reads its input once takes
# 16 ms at most on the PC this was written on; the ones this file exists for
# took from half a second to hours.
BOUND_AT_64K = 0.25
SIZES = (24, 256, 2048, 16384, 65536)
FILLERS = (b' ', b'<', b'a', b'a: ', b'\r\n', b'0')


def forensics():
    from src.forensics import NetworkForensics
    return NetworkForensics()


def timed(work):
    start = time.perf_counter()
    work()
    return time.perf_counter() - start


def compiled_patterns(module):
    """(name, pattern) for every compiled pattern at a module's top level,
    and inside the lists, tuples and dicts there."""
    found = []

    def walk(name, value, depth):
        if isinstance(value, re.Pattern):
            found.append((name, value))
        elif depth < 3 and isinstance(value, (list, tuple, set, frozenset)):
            for i, item in enumerate(value):
                walk(f'{name}[{i}]', item, depth + 1)
        elif depth < 3 and isinstance(value, dict):
            for key, item in value.items():
                walk(f'{name}[{key!r}]', item, depth + 1)

    for name, value in vars(module).items():
        walk(name, value, 0)
    return found


_GROUP_OPENING = re.compile(rb'\?(?:[:=!>]|<[=!]|P[<=]\w+>?|[aiLmsux-]+[:)])')
_REPEAT = re.compile(rb'\{\d*,?\d*\}')


def literal_runs(source):
    """The stretches of plain text in a pattern's source, in order: for
    `Authorization:\\s*Digest\\s+(.+?)`, "Authorization:" and "Digest"."""
    if isinstance(source, str):
        source = source.encode('utf-8')
    runs, run, i = [], bytearray(), 0

    def flush():
        if run:
            runs.append(bytes(run))
            run.clear()

    while i < len(source):
        c = source[i:i + 1]
        if c == b'\\' and i + 1 < len(source):
            escaped = source[i + 1:i + 2]
            if escaped.isalnum():           # \s, \d, \b, \r: a class, not text
                flush()
            else:
                run += escaped
            i += 2
        elif c == b'[':
            flush()
            i += 1
            i += source[i:i + 1] == b'^'
            i += source[i:i + 1] == b']'
            while i < len(source) and source[i:i + 1] != b']':
                i += 2 if source[i:i + 1] == b'\\' else 1
            i += 1
        elif c == b'(':
            flush()
            opening = _GROUP_OPENING.match(source, i + 1)
            i = opening.end() if opening else i + 1
        elif c == b'{' and _REPEAT.match(source, i):
            flush()
            i = _REPEAT.match(source, i).end()
        elif c in b')|*+?.^$':
            flush()
            i += 1
        else:
            run += c
            i += 1
    flush()
    return runs


def fill(unit, size):
    return (unit * (size // len(unit) + 1))[:size]


def hostile_payloads(pattern, size):
    """
    (what it is, payload) for one pattern: runs of spaces, '<', letters, "a: "
    and line breaks; and each piece of the pattern's own text, and its first
    few pieces together as a line would have them, repeated, followed by each
    of those runs, and alternating with them.
    """
    runs = literal_runs(pattern.pattern)
    heads = []
    for head in runs + [b' '.join(runs[:n]) for n in (2, 3, 4)]:
        if head and head not in heads:
            heads.append(head)
    for filler in FILLERS:
        yield f'{filler!r} repeated', fill(filler, size)
    for head in heads:
        yield f'{head!r} repeated', fill(head, size)
        for filler in FILLERS:
            yield f'{head!r} then {filler!r} repeated', (head + fill(filler, size))[:size]
            yield f'{head + filler!r} repeated', fill(head + filler, size)


def slow_searches(module, bound=BOUND_AT_64K, sizes=SIZES, retries=2):
    """
    One line for each pattern of the module that some hostile payload makes
    slow. Sizes go up in steps and a pattern stops at its first slow one: a
    pattern that takes hours at 64 KB takes seconds at 2 KB, and that is
    enough to know. The time allowed shrinks with the payload, down to a floor
    that timer noise stays under; a search over it by less than a second is
    timed again and the fastest counts, so a busy machine fails nothing.
    """
    slow = []
    for name, pattern in compiled_patterns(module):
        text = isinstance(pattern.pattern, str)
        verdict = None
        for size in sizes:
            allowed = max(bound * size / 65536, 0.05)
            for label, payload in hostile_payloads(pattern, size):
                if text:
                    payload = payload.decode('latin-1')
                took = timed(lambda: pattern.search(payload))
                if allowed < took <= 1.0:
                    took = min([took] + [timed(lambda: pattern.search(payload))
                                         for _ in range(retries)])
                if took > allowed:
                    verdict = (f'{name}: {took:.2f} s for {size} bytes of {label} '
                               f'({pattern.pattern!r})')
                    break
            if verdict:
                slow.append(verdict)
                break
    return slow


class TestTheParkingProtocol(unittest.TestCase):
    """UDP 31769: cleartext XML, read on every payload to or from the port."""

    def test_a_run_of_spaces_after_a_sender_does_not_stall(self):
        f = forensics()
        for tag in (b'<SenderId>', b'<Command>GetTicket</Command><AccountId>'):
            payload = tag + b' ' * 1400
            took = timed(lambda: f.analyze_packet(udp(GATE, 31769, PC, 31769, payload)))
            self.assertLess(took, 0.5, tag)

    def test_the_sender_and_account_are_still_read(self):
        f = forensics()
        f.analyze_packet(udp(GATE, 31769, PC, 31769,
                             b'<Message><Command>GetTicket</Command>'
                             b'<SenderId>  GATE-PC-9 </SenderId>'
                             b'<AccountId>\r\n  ACME-17\r\n</AccountId>'
                             b'<TicketNumber>4411</TicketNumber></Message>'))
        [event] = [e for e in f.timeline if e['type'] == 'parking_cmd']
        self.assertEqual(event['description'],
                         'Parking GetTicket: ticket=4411, gate=GATE-PC-9, account=ACME-17')

    def test_an_empty_sender_falls_back_to_the_address(self):
        f = forensics()
        f.analyze_packet(udp(GATE, 31769, PC, 31769,
                             b'<Command>GetTicket</Command><SenderId>   </SenderId>'))
        [event] = [e for e in f.timeline if e['type'] == 'parking_cmd']
        self.assertIn(f'gate={GATE}', event['description'])

    def test_a_sender_of_any_length_is_cut_for_the_alert(self):
        f = forensics()
        f.analyze_packet(udp(GATE, 31769, PC, 31769,
                             b'<Command>UpdateCreditCard</Command><SenderId>' + b'G' * 5000
                             + b'</SenderId><LastFour>0000</LastFour><CardType>TEST</CardType>'))
        [cred] = list(f.credentials_found)
        self.assertLessEqual(len(cred['extra']['gate_pc']), 100)

    def test_a_card_used_as_a_ticket_is_still_read(self):
        f = forensics()
        f.analyze_packet(udp(GATE, 31769, PC, 31769,
                             b'<Command>GetTicket</Command>'
                             b'<EntryCredential> :0000 </EntryCredential>'))
        self.assertEqual([c['credential_type'] for c in f.credentials_found],
                         ['card_as_ticket'])


class TestHeaderLines(unittest.TestCase):
    """A header is read from the start of its line to the line's end."""

    def test_a_header_with_no_line_end_does_not_stall(self):
        f = forensics()
        for payload in (b'GET / HTTP/1.1\r\nUser-Agent:' + b' ' * 20000,
                        b'GET / HTTP/1.1\r\n' + b'Cookie: ' * 2500,
                        b'GET / HTTP/1.1\r\n' + b'Authorization: Digest ' * 900):
            took = timed(lambda: f.analyze_packet(tcp(PC, 50000, SITE, 80, payload, server=80)))
            self.assertLess(took, 0.5, payload[16:40])

    def test_a_server_reply_with_no_line_end_does_not_stall(self):
        f = forensics()
        payload = b'HTTP/1.1 200 OK\r\nServer:' + b'\r' * 20000
        took = timed(lambda: f.analyze_packet(tcp(NAS, 80, PC, 50000, payload, server=80)))
        self.assertLess(took, 0.5)

    def test_the_user_agent_is_still_read(self):
        f = forensics()
        f.analyze_packet(tcp(PC, 50000, NAS, 80, http_get(NAS, '/', 'sqlmap/1.8'), server=80))
        [item] = [d for d in f.sensitive_data if d['data_type'] == 'Suspicious User Agent']
        self.assertEqual(item['evidence']['user_agent'], 'sqlmap/1.8')

    def test_session_cookies_are_still_named(self):
        f = forensics()
        request = (b'GET / HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: Mozilla/5.0 (X11)\r\n'
                   b'Cookie: theme=dark; sessionid=not-a-real-session\r\n\r\n')
        f.analyze_packet(tcp(PC, 50000, PUBLIC_SITE, 80, request, server=80))
        # A server on this network answering someone outside it.
        reply = (b'HTTP/1.1 200 OK\r\nSet-Cookie: auth_token=not-real; Path=/\r\n\r\n')
        f.analyze_packet(tcp(NAS, 80, VISITOR, 50001, reply, server=80, ts=T0 + 1))
        self.assertEqual([d['evidence']['cookie_names'] for d in f.sensitive_data
                          if d['data_type'] == 'Session Cookie'], ['sessionid', 'auth_token'])

    def test_a_set_cookie_line_is_not_also_a_cookie_line(self):
        from src.forensics import HTTP_COOKIE_RE, HTTP_SET_COOKIE_RE
        line = b'HTTP/1.1 200 OK\r\nSet-Cookie: sid=1\r\n\r\n'
        self.assertIsNone(HTTP_COOKIE_RE.search(line))
        self.assertEqual(HTTP_SET_COOKIE_RE.search(line).group(1), b'sid=1')

    def test_a_digest_login_is_still_read(self):
        f = forensics()
        request = (b'GET /status HTTP/1.1\r\nHost: camera.example\r\n'
                   b'Authorization: Digest username="demo", realm="cam", nonce="00", '
                   b'uri="/status", response="00"\r\n\r\n')
        f.analyze_packet(tcp(PC, 50000, NAS, 80, request, server=80))
        [cred] = [c for c in f.credentials_found if c['protocol'] == 'HTTP Digest Auth']
        self.assertTrue(cred['value'].startswith('demo@cam'))

    def test_a_sip_digest_is_still_read(self):
        f = forensics()
        register = (b'REGISTER sip:pbx.example SIP/2.0\r\n'
                    b'Proxy-Authorization:  Digest username="100", realm="pbx", response="00"\r\n'
                    b'\r\n')
        f.analyze_packet(udp(PC, 5060, NAS, 5060, register))
        self.assertEqual([c['protocol'] for c in f.credentials_found], ['SIP/VoIP'])

    def test_server_software_is_still_read(self):
        f = forensics()
        reply = (b'HTTP/1.1 200 OK\r\nServer: Apache/2.2.3 (CentOS)\r\n'
                 b'X-Powered-By: PHP/5.3.3\r\n\r\n')
        f.analyze_packet(tcp(NAS, 80, PC, 50000, reply, server=80))
        self.assertEqual(f._http_servers[(NAS, 80)],
                         {'server': 'Apache/2.2.3 (CentOS)', 'x_powered_by': 'PHP/5.3.3'})
        [item] = [d for d in f.sensitive_data if d['data_type'] == 'HTTP Server Info']
        self.assertEqual(item['risk'], 'HIGH')

    def test_a_version_cut_off_by_the_end_of_the_packet_is_not_read(self):
        """ "Apache/2.4" from a packet that ended inside "Apache/2.4.58" is another
        version, and versions are matched against known vulnerabilities."""
        f = forensics()
        f.analyze_packet(tcp(NAS, 80, PC, 50000, b'HTTP/1.1 200 OK\r\nServer: Apache/2.4',
                             server=80))
        self.assertEqual(f._http_servers, {})

    def test_a_header_name_inside_another_line_is_not_a_header(self):
        from src.forensics import HTTP_SERVER_RE, HTTP_USER_AGENT_RE
        self.assertIsNone(HTTP_USER_AGENT_RE.search(
            b'GET /?q=User-Agent: nikto HTTP/1.1\r\nHost: example.com\r\n\r\n'))
        self.assertIsNone(HTTP_SERVER_RE.search(
            b'HTTP/1.1 200 OK\r\nX-Note: Server: Apache/1.3\r\n\r\n'))

    def test_a_long_server_header_is_cut(self):
        f = forensics()
        reply = b'HTTP/1.1 200 OK\r\nServer: ' + b'ASP.NET ' * 4000 + b'\r\n\r\n'
        took = timed(lambda: f.analyze_packet(tcp(NAS, 80, PC, 50000, reply, server=80)))
        self.assertLess(took, 0.5)
        self.assertLessEqual(len(f._http_servers[(NAS, 80)]['server']), 200)


class TestAttackPatternsStillMatch(unittest.TestCase):
    """The two patterns with "anything" in the middle were rewritten."""

    def found(self, path):
        f = forensics()
        f.analyze_packet(tcp(PC, 50000, SITE, 80, http_get('shop.example', path, 'Mozilla/5.0'),
                             server=80))
        return [d['evidence']['matched'] for d in f.sensitive_data
                if d['data_type'] == 'HTTP Attack Pattern']

    def test_select_from(self):
        self.assertEqual(self.found('/item?id=1+and+select+name,pw+from+users'),
                         ['SQL Injection attempt'])
        self.assertEqual(self.found('/q?a=select+x&b=select+name+from+users'),
                         ['SQL Injection attempt'])
        self.assertEqual(self.found('/search?q=select+a+sofa'), [])

    def test_wordpress(self):
        self.assertEqual(self.found('/wp-content/uploads/2026/x.php?cmd=1'),
                         ['WordPress exploit probe'])
        self.assertEqual(self.found('/wp-admin/a/wp-login/b.php?x=1'),
                         ['WordPress exploit probe'])
        self.assertEqual(self.found('/wp-admin/index.html'), [])


class TestEveryPatternIsFast(unittest.TestCase):

    def test_the_guard_reads_a_patterns_own_text(self):
        self.assertEqual(literal_runs(rb'Authorization:\s*Digest\s+(.+?)(?:\r?\n)'),
                         [b'Authorization:', b'Digest'])
        self.assertEqual(literal_runs(rb'<SenderId>\s*([^<]+)\s*</SenderId>'),
                         [b'<SenderId>', b'</SenderId>'])
        self.assertEqual(literal_runs(rb'(?:select\+.*\+from|\$\{jndi:)x{2,}'),
                         [b'select+', b'+from', b'${jndi:', b'x'])

    def test_the_guard_catches_the_patterns_this_file_is_about(self):
        """The old patterns, so the guard is known to see what it is for."""
        from types import SimpleNamespace
        old = SimpleNamespace(
            SENDER=re.compile(rb'<SenderId>\s*([^<]+)\s*</SenderId>', re.IGNORECASE),
            LISTED=[(re.compile(rb'User-Agent:\s*(.+?)(?:\r?\n)', re.IGNORECASE),
                     'in a list')],
            FINE=re.compile(rb'Host:\s*(\S+)', re.IGNORECASE))
        slow = slow_searches(old, sizes=(24, 256, 1024, 8192), retries=0)
        self.assertEqual(sorted(line.split(':')[0] for line in slow),
                         ['LISTED[0][0]', 'SENDER'], slow)

    def test_no_pattern_in_forensics_is_slow(self):
        import src.forensics
        self.assertGreater(len(compiled_patterns(src.forensics)), 50)
        self.assertEqual(slow_searches(src.forensics), [])

    def test_every_pattern_in_forensics_is_where_the_guard_looks(self):
        """A pattern given to re.search() as text inside a function is compiled
        where the guard cannot see it."""
        import src.forensics
        with open(src.forensics.__file__, encoding='utf-8') as fh:
            source = fh.read()
        inside = [f'line {call.lineno}'
                  for scope in ast.walk(ast.parse(source))
                  if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
                  for call in ast.walk(scope)
                  if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                  and isinstance(call.func.value, ast.Name) and call.func.value.id == 're']
        self.assertEqual(inside, [], 're. called inside a function in forensics.py')


if __name__ == '__main__':
    unittest.main()

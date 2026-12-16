"""
BRUTE-FORCE counts what looks like failed logins.
=================================================
Counting every short connection to a login service made a web application
that opens a database connection per request, a scripted ssh loop and an SMB
client reconnecting into "Potential Brute Force", all day. A connection is a
login attempt now when the service says in the clear that the login failed
(FTP, SMB, MySQL, PostgreSQL and SQL Server without TLS), or, where it is
encrypted (SSH, RDP, a database over TLS), when it closed within the window
having carried no more than a login exchange each way, from a client that
has held no larger session with that service within the hour. A service that
says the login succeeded, or a server that sent more than a refusal, makes it
a session. Pairs that did this while the baseline was learned are not
reported. Addresses are documentation ones, every credential is fake.
"""

import os
import struct
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import reset_config  # noqa: E402

from test_third_review import T0, tcp  # noqa: E402

PC = '192.168.10.32'
WEB = '192.168.10.40'
NAS = '192.168.10.21'
DB = '192.168.10.50'
EVIL = '192.168.10.66'


def login(client, port, server, service, ts, sent, answers, lasted=0.5, close='FA'):
    """One TCP connection: the handshake, then the client's and the server's
    messages taken in turn, then the close from both ends."""
    packets = [tcp(client, port, server, service, flags='S', server=service, ts=ts),
               tcp(server, service, client, port, flags='SA', server=service, ts=ts + 0.001),
               tcp(client, port, server, service, flags='A', server=service, ts=ts + 0.002)]
    t = ts + 0.01
    for i in range(max(len(sent), len(answers))):
        if i < len(answers):
            packets.append(tcp(server, service, client, port, answers[i], server=service, ts=t))
            t += 0.005
        if i < len(sent):
            packets.append(tcp(client, port, server, service, sent[i], server=service, ts=t))
            t += 0.005
    end = max(t, ts + lasted)
    packets += [tcp(client, port, server, service, flags=close, server=service, ts=end),
                tcp(server, service, client, port, flags=close, server=service, ts=end + 0.001)]
    return packets


def run(connections, baseline=None, **kwargs):
    """Each connection's packets through one engine; the BRUTE-FORCE alerts."""
    from src.ids_engine import IDSEngine
    alerts = []
    ids = IDSEngine(reset_config(), alert_callback=alerts.append)
    ids.lan.state_path = None
    ids.baseline_whitelist = baseline
    for packets in connections:
        for p in packets:
            ids.inspect_packet(p)
    return [a for a in alerts if a.rule_id == 'BRUTE-FORCE']


def blob(n, fill=b'.'):
    return fill * n


# ─── SSH: encrypted, so sizes are what there is ──────────────────────────────
# OpenSSH 9 with the post-quantum key exchange: banner, KEXINIT, the key
# exchange (the server's reply carries its host key and a 1,088-byte
# ciphertext), NEWKEYS and EXT_INFO, then the encrypted authentication.

SSH_CLIENT_HANDSHAKE = [blob(32), blob(1500), blob(1230), blob(16), blob(60)]
SSH_SERVER_HANDSHAKE = [blob(40), blob(1100), blob(1320), blob(320), blob(52)]


def ssh_refused(client, port, server, ts):
    """Hydra's one password per connection: refused, and the client leaves."""
    return login(client, port, server, 22, ts,
                 SSH_CLIENT_HANDSHAKE + [blob(68), blob(132), blob(52)],
                 SSH_SERVER_HANDSHAKE + [blob(76), blob(76)], lasted=0.6)


def ssh_command(client, port, server, ts, output=4000):
    """`ssh host command` with a key: accepted, then OpenSSH's host keys
    announcement, the channel, the command's output and its exit status."""
    return login(client, port, server, 22, ts,
                 SSH_CLIENT_HANDSHAKE + [blob(68), blob(460), blob(720), blob(120),
                                         blob(260), blob(90)],
                 SSH_SERVER_HANDSHAKE + [blob(76), blob(108), blob(36), blob(668),
                                         blob(52), blob(output), blob(120)], lasted=0.4)


class TestSsh(unittest.TestCase):

    def test_password_guessing(self):
        raised = run(ssh_refused(EVIL, 40000 + i, NAS, T0 + i * 0.25) for i in range(400))
        self.assertEqual(len(raised), 1)
        self.assertEqual((raised[0].src_ip, raised[0].dst_ip, raised[0].dst_port),
                         (EVIL, NAS, 22))

    def test_a_scripted_loop_whose_commands_succeed(self):
        """A deployment script running a command over ssh once a second."""
        self.assertEqual(run(ssh_command(PC, 50000 + i, NAS, T0 + i) for i in range(300)), [])

    def test_a_loop_of_quiet_commands_from_a_client_with_a_session(self):
        """Commands that print almost nothing are a login's size; the same
        client's interactive session with the server says it logs in there."""
        connections = [ssh_command(PC, 49000, NAS, T0 - 60, output=20000)]
        connections += [ssh_command(PC, 50000 + i, NAS, T0 + i, output=12)
                        for i in range(100)]
        self.assertEqual(run(connections), [])

    def test_a_loop_of_quiet_commands_alone_still_looks_like_guessing(self):
        """What the network cannot tell apart, and the alert's text says so."""
        raised = run(ssh_command(PC, 50000 + i, NAS, T0 + i, output=12) for i in range(100))
        self.assertEqual(len(raised), 1)
        self.assertIn('cannot be seen', raised[0].evidence['description'])

    def test_a_session_elsewhere_does_not_vouch(self):
        """A session with one server says nothing about guessing at another,
        nor does someone else's session with the same server."""
        connections = [ssh_command(EVIL, 49000, WEB, T0 - 60, output=20000),
                       ssh_command(PC, 49001, NAS, T0 - 60, output=20000)]
        connections += [ssh_refused(EVIL, 40000 + i, NAS, T0 + i * 0.25) for i in range(100)]
        self.assertEqual(len(run(connections)), 1)

    def test_the_session_is_forgotten_after_an_hour(self):
        connections = [ssh_command(EVIL, 49000, NAS, T0 - 4000, output=20000)]
        connections += [ssh_refused(EVIL, 40000 + i, NAS, T0 + i * 0.25) for i in range(100)]
        self.assertEqual(len(run(connections)), 1)

    def test_what_the_client_uploads_is_not_a_login(self):
        """scp of one file after another: the client sends the work."""
        self.assertEqual(run(
            login(PC, 50000 + i, NAS, 22, T0 + i, SSH_CLIENT_HANDSHAKE + [blob(30000)],
                  SSH_SERVER_HANDSHAKE + [blob(76), blob(200)]) for i in range(100)), [])

    def test_only_the_servers_bytes_make_a_session(self):
        """A client padding one connection does not buy quiet for its guesses."""
        connections = [login(EVIL, 39000, NAS, 22, T0 - 60,
                             SSH_CLIENT_HANDSHAKE + [blob(30000)], SSH_SERVER_HANDSHAKE)]
        connections += [ssh_refused(EVIL, 40000 + i, NAS, T0 + i * 0.25) for i in range(100)]
        self.assertEqual(len(run(connections)), 1)

    def test_a_session_that_grows_after_the_window(self):
        """An interactive session past the window still counts for the client."""
        packets = login(PC, 49000, NAS, 22, T0 - 200, SSH_CLIENT_HANDSHAKE,
                        SSH_SERVER_HANDSHAKE)[:-2]
        packets.append(tcp(NAS, 22, PC, 49000, blob(9000), server=22, ts=T0 - 100))
        connections = [packets]
        connections += [ssh_command(PC, 50000 + i, NAS, T0 + i, output=12) for i in range(100)]
        self.assertEqual(run(connections), [])


# ─── The services that answer in the clear ───────────────────────────────────

def pg_message(kind, body):
    return kind + struct.pack('>I', len(body) + 4) + body


PG_AUTH_OK = pg_message(b'R', struct.pack('>I', 0))
PG_READY = (b''.join(pg_message(b'S', b'%s\x00%s\x00' % kv) for kv in (
    (b'server_version', b'16.2'), (b'client_encoding', b'UTF8'), (b'DateStyle', b'ISO, MDY'),
    (b'TimeZone', b'UTC'), (b'integer_datetimes', b'on')))
            + pg_message(b'K', b'\x00\x00\x30\x39\x12\x34\x56\x78') + pg_message(b'Z', b'I'))
PG_REFUSED = pg_message(b'E', b'SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication '
                              b'failed for user "postgres"\x00Fauth.c\x00\x00')
PG_SASL = pg_message(b'R', struct.pack('>I', 10) + b'SCRAM-SHA-256\x00\x00')
PG_SASL_CONTINUE = pg_message(b'R', struct.pack('>I', 11) + blob(84, b'r'))


def pg_refused(client, port, ts):
    return login(client, port, DB, 5432, ts, [blob(82), blob(55), blob(108)],
                 [PG_SASL, PG_SASL_CONTINUE, PG_REFUSED])


def pg_request(client, port, ts):
    """A web application's connection for one request: SCRAM, then a query."""
    final = pg_message(b'R', struct.pack('>I', 12) + blob(54, b'v'))
    return login(client, port, DB, 5432, ts, [blob(82), blob(55), blob(108), blob(140), blob(5)],
                 [PG_SASL, PG_SASL_CONTINUE, final + PG_AUTH_OK + PG_READY, blob(180)])


def smb2(command, status, body=b''):
    message = (b'\xfeSMB' + struct.pack('<HHIHH', 64, 1, status, command, 1)
               + b'\x00' * 48 + body)
    return struct.pack('>I', len(message)) + message


MORE_PROCESSING, LOGON_FAILURE = 0xC0000016, 0xC000006D


def smb_session(client, port, ts, final=0, lasted=2.0):
    """Negotiate, NTLM's two rounds of session setup, then a share listed."""
    answers = [smb2(0, 0, blob(250)), smb2(1, MORE_PROCESSING, blob(300)),
               smb2(1, final, blob(9))]
    sent = [blob(240), blob(160), blob(520)]
    if final == 0:
        answers += [smb2(3, 0, blob(16)), smb2(14, 0, blob(900))]
        sent += [blob(110), blob(140)]
    return login(client, port, NAS, 445, ts, sent, answers, lasted=lasted)


def mysql_packet(seq, body):
    return struct.pack('<I', len(body))[:3] + bytes([seq]) + body


MYSQL_GREETING = mysql_packet(0, b'\x0a8.0.36\x00' + blob(70))
MYSQL_OK = mysql_packet(2, b'\x00\x00\x00\x02\x00\x00\x00')
MYSQL_DENIED = mysql_packet(2, b'\xff' + struct.pack('<H', 1045) + b'#28000'
                            + b"Access denied for user 'root'@'192.168.10.66' "
                              b"(using password: YES)")


def tds(tokens):
    return b'\x04\x01' + struct.pack('>H', len(tokens) + 8) + b'\x00\x00\x01\x00' + tokens


TDS_LOGIN_FAILED = tds(b'\xaa' + struct.pack('<H', 60) + struct.pack('<I', 18456)
                       + b'\x01\x0e' + blob(54) + b'\xfd' + blob(12))
TDS_LOGIN_ACK = tds(b'\xe3' + blob(30) + b'\xad' + struct.pack('<H', 36) + b'\x01'
                    + b'\x74\x00\x00\x04' + blob(31) + b'\xfd' + blob(12))


class TestServicesThatSayIt(unittest.TestCase):

    def test_a_web_application_connecting_for_every_request(self):
        """Ten requests a second for a minute, each on its own connection."""
        self.assertEqual(run(pg_request(WEB, 30000 + i, T0 + i * 0.1) for i in range(600)), [])

    def test_guessing_the_database_password(self):
        raised = run(pg_refused(EVIL, 40000 + i, T0 + i * 0.2) for i in range(50))
        self.assertEqual(len(raised), 1)
        self.assertEqual(raised[0].evidence['refused_logins'], 10)
        self.assertIn('refused', raised[0].evidence['description'])

    def test_a_refused_login_counts_whatever_came_before(self):
        """The service's word beats the client's history with it."""
        connections = [pg_request(EVIL, 39000, T0 - 60)]
        connections += [pg_refused(EVIL, 40000 + i, T0 + i * 0.2) for i in range(50)]
        self.assertEqual(len(run(connections)), 1)

    def test_an_smb_client_reconnecting(self):
        """A file browser whose connection drops and comes back every two seconds."""
        self.assertEqual(run(smb_session(PC, 50000 + i, T0 + i * 2) for i in range(120)), [])

    def test_guessing_smb_passwords(self):
        raised = run(smb_session(EVIL, 40000 + i, T0 + i * 0.3, final=LOGON_FAILURE,
                                 lasted=0.2) for i in range(60))
        self.assertEqual(len(raised), 1)
        self.assertEqual(raised[0].dst_port, 445)

    def test_mysql(self):
        refused = run(login(EVIL, 40000 + i, DB, 3306, T0 + i * 0.2, [blob(180)],
                            [MYSQL_GREETING, MYSQL_DENIED]) for i in range(50))
        self.assertEqual(len(refused), 1)
        accepted = run(login(WEB, 30000 + i, DB, 3306, T0 + i * 0.1, [blob(180), blob(60)],
                             [MYSQL_GREETING, MYSQL_OK, blob(90)]) for i in range(600))
        self.assertEqual(accepted, [])

    def test_sql_server(self):
        refused = run(login(EVIL, 40000 + i, DB, 1433, T0 + i * 0.2, [blob(60), blob(300)],
                            [tds(blob(30)), TDS_LOGIN_FAILED]) for i in range(50))
        self.assertEqual(len(refused), 1)
        accepted = run(login(WEB, 30000 + i, DB, 1433, T0 + i * 0.1, [blob(60), blob(300)],
                             [tds(blob(30)), TDS_LOGIN_ACK]) for i in range(600))
        self.assertEqual(accepted, [])

    def test_ftp(self):
        refused = run(login(EVIL, 40000 + i, NAS, 21, T0 + i * 0.5,
                            [b'USER admin\r\n', b'PASS not-a-real-password\r\n'],
                            [b'220 FTP ready\r\n', b'331 Password required\r\n',
                             b'530 Login incorrect.\r\n']) for i in range(40))
        self.assertEqual(len(refused), 1)
        accepted = run(login(PC, 50000 + i, NAS, 21, T0 + i * 0.5,
                             [b'USER backup\r\n', b'PASS not-a-real-password\r\n', b'QUIT\r\n'],
                             [b'220 FTP ready\r\n', b'331 Password required\r\n',
                              b'230 Login successful.\r\n', b'221 Goodbye.\r\n'])
                       for i in range(40))
        self.assertEqual(accepted, [])


class TestReadingTheVerdict(unittest.TestCase):

    def verdict(self, port, payload):
        from src.ids_engine import _login_verdict
        return _login_verdict(port, payload)

    def test_the_verdicts(self):
        self.assertEqual(self.verdict(5432, PG_AUTH_OK + PG_READY), 'ok')
        self.assertEqual(self.verdict(5432, PG_REFUSED), 'failed')
        self.assertEqual(self.verdict(445, smb2(1, 0)), 'ok')
        self.assertEqual(self.verdict(445, smb2(1, LOGON_FAILURE)), 'failed')
        self.assertIsNone(self.verdict(445, smb2(1, MORE_PROCESSING)))
        self.assertIsNone(self.verdict(445, smb2(5, 0xC0000034)), 'a file not found')
        self.assertEqual(self.verdict(3306, MYSQL_OK), 'ok')
        self.assertEqual(self.verdict(3306, MYSQL_DENIED), 'failed')
        self.assertEqual(self.verdict(1433, TDS_LOGIN_FAILED), 'failed')
        self.assertEqual(self.verdict(1433, TDS_LOGIN_ACK), 'ok')
        self.assertEqual(self.verdict(21, b'230 Login successful.\r\n'), 'ok')
        self.assertEqual(self.verdict(21, b'530-Login incorrect.\r\n530 Bye\r\n'), 'failed')

    def test_encrypted_and_unknown_say_nothing(self):
        record = b'\x17\x03\x03\x00\xff' + blob(255)     # TLS: byte 4 is not MySQL's
        for port in (3306, 5432, 1433, 445, 21):
            self.assertIsNone(self.verdict(port, record), port)
        self.assertIsNone(self.verdict(22, b'230 Login successful.\r\n'))
        self.assertIsNone(self.verdict(3306, None))
        self.assertIsNone(self.verdict(3306, b'\xff'))
        self.assertIsNone(self.verdict(5432, b'R\x00\x00'))


# ─── The learned baseline ────────────────────────────────────────────────────

class _Baseline:
    def __init__(self, learning, learned=()):
        self.is_learning = learning
        self.runs = set(learned)

    def observe_login_run(self, client, server, port):
        self.runs.add((client, server, port))

    def is_learned_login_run(self, client, server, port):
        return (client, server, port) in self.runs


class TestTheBaseline(unittest.TestCase):

    def quiet_loop(self, client=PC, server=NAS):
        return [ssh_command(client, 50000 + i, server, T0 + i, output=12) for i in range(100)]

    def test_a_run_while_learning_is_learned(self):
        baseline = _Baseline(learning=True)
        self.assertEqual(len(run(self.quiet_loop(), baseline)), 1, 'reported while learning')
        self.assertEqual(baseline.runs, {(PC, NAS, 22)})

    def test_a_learned_pair_is_quiet_and_no_other(self):
        baseline = _Baseline(learning=False, learned={(PC, NAS, 22)})
        self.assertEqual(run(self.quiet_loop(), baseline), [])
        self.assertEqual(len(run(self.quiet_loop(server=WEB), baseline)), 1)
        self.assertEqual(len(run(self.quiet_loop(client=EVIL), baseline)), 1)

    def test_nothing_is_learned_after_learning(self):
        baseline = _Baseline(learning=False)
        run(self.quiet_loop(), baseline)
        self.assertEqual(baseline.runs, set())

    def test_the_whitelist_keeps_them(self):
        from src import baseline_whitelist as module
        wl = module.BaselineWhitelist(reset_config())
        self.addCleanup(lambda: os.path.exists(wl._db_path) and os.remove(wl._db_path))
        wl.observe_login_run(PC, NAS, 22)
        wl.observe_login_run('2001:db8::5', '2001:db8::21', 445)
        self.assertTrue(wl.is_learned_login_run(PC, NAS, 22))
        self.assertFalse(wl.is_learned_login_run(PC, NAS, 3389))
        wl.save()
        again = module.BaselineWhitelist(reset_config())
        self.assertTrue(again.is_learned_login_run(PC, NAS, 22))
        self.assertTrue(again.is_learned_login_run('2001:db8::5', '2001:db8::21', 445))
        with mock.patch.object(module, 'MAX_LEARNED_LOGIN_RUNS', 3):
            for n in range(9):
                again.observe_login_run(f'192.168.10.{100 + n}', NAS, 22)
        self.assertEqual(len(again._login_runs), 3)


if __name__ == '__main__':
    unittest.main()
